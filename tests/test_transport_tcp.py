"""Tests for transport/tcp.py: handshake, read collection and writes.

The socket is a pair of deterministic doubles (``FakeReader``/``FakeWriter``)
and ``asyncio.open_connection`` is patched, so every branch — EOF after a
response, the short silence window, reconnect-on-write-failure and the
domain errors — runs without a real network.
"""

import asyncio
import base64
import logging
import struct
from typing import cast
from unittest.mock import AsyncMock, MagicMock

import pytest

from custom_components.pecron_local.const import (
    COLLECT_FAST_SILENCE_S,
    DEFAULT_PORT,
    TSL_TOP,
)
from custom_components.pecron_local.protocol import (
    CMD_WRITE,
    CMD_WRITE_RESULT,
    aes_decrypt,
    aes_encrypt,
    build_packet,
    derive_iv,
    parse_unstuffed,
    unstuff_batch,
)
from custom_components.pecron_local.protocol.report import (
    encode_bytes_item,
    encode_num_item,
)
from custom_components.pecron_local.transport import tcp as tcp_mod
from custom_components.pecron_local.transport.base import (
    TransportAuthError,
    TransportError,
    WriteAckTimeoutError,
    WriteRejectedError,
    inter_packet_timeout,
)
from custom_components.pecron_local.transport.tcp import TcpTransport

HOST = "192.0.2.10"
KEY = bytes(range(16))
KEY_B64 = base64.b64encode(KEY).decode()
IV = b"0123456789abcdef"
IV_STR = "0123456789abcdef"


class FakeReader:
    """asyncio.StreamReader stand-in serving canned chunks; b"" means EOF."""

    def __init__(self, chunks: list[bytes] | None = None) -> None:
        """Store the scripted chunks and the number of reads served."""
        self.chunks = list(chunks or [])
        self.read_count = 0

    async def read(self, _n: int) -> bytes:
        """Return the next scripted chunk (b"" once exhausted)."""
        self.read_count += 1
        if not self.chunks:
            return b""
        return self.chunks.pop(0)


class SilentReader:
    """asyncio.StreamReader stand-in for a host that never answers.

    Models the audit's reachable-but-silent endpoint: the TCP connect
    succeeds, but ``read`` blocks forever so the handshake's wait_for
    guards raise the built-in TimeoutError.
    """

    async def read(self, _n: int) -> bytes:
        """Block forever (cancelled by wait_for)."""
        await asyncio.Event().wait()
        return b""


class FakeWriter:
    """asyncio.StreamWriter stand-in recording writes and close()."""

    def __init__(
        self,
        *,
        write_error: Exception | None = None,
        drain_error: Exception | None = None,
        wait_closed_error: Exception | None = None,
    ) -> None:
        """Configure the writer and any injected write/drain/close failure."""
        self.written: list[bytes] = []
        self.closed = False
        self.write_error = write_error
        self.drain_error = drain_error
        self.wait_closed_error = wait_closed_error

    def write(self, data: bytes) -> None:
        """Record one write (or fail before the frame is handed off)."""
        if self.write_error is not None:
            raise self.write_error
        self.written.append(data)

    async def drain(self) -> None:
        """Flush (or raise the injected error)."""
        if self.drain_error is not None:
            raise self.drain_error

    def close(self) -> None:
        """Mark the stream closed."""
        self.closed = True

    async def wait_closed(self) -> None:
        """Wait for close (or raise the injected error)."""
        if self.wait_closed_error is not None:
            raise self.wait_closed_error


def make_transport(**kwargs) -> TcpTransport:
    """Build a transport with a fast timeout and no real socket."""
    kwargs.setdefault("timeout", 1.0)
    return TcpTransport(HOST, KEY_B64, **kwargs)


def make_wired(
    chunks: list[bytes] | None = None, **kwargs
) -> tuple[TcpTransport, FakeReader, FakeWriter]:
    """Build a transport whose reader/writer are wired manually."""
    transport = make_transport(**kwargs)
    reader = FakeReader(chunks)
    writer = FakeWriter()
    # Duck-typed StreamReader/StreamWriter doubles.
    transport._reader = reader  # type: ignore[assignment]
    transport._writer = writer  # type: ignore[assignment]
    return transport, reader, writer


def connected_transport(
    chunks: list[bytes] | None = None, **kwargs
) -> tuple[TcpTransport, FakeReader, FakeWriter]:
    """A transport that reports connected (encrypted session + writer)."""
    transport, reader, writer = make_wired(chunks, **kwargs)
    transport._encrypted = True
    transport._iv = IV
    transport._first_read_done = True
    return transport, reader, writer


def iv_frame(random_str: bytes = IV) -> bytes:
    """A stuffed cmd-0x7033 frame carrying the random IV in id 1."""
    return build_packet(1, 0x7033, encode_bytes_item(1, random_str))


def login_frame(result: int) -> bytes:
    """A stuffed cmd-0x7035 frame reporting the login result in id 3."""
    return build_packet(2, 0x7035, encode_num_item(3, result))


def decrypt_written(frame: bytes) -> tuple[int, int, bytes]:
    """Unstuff/parse a written packet and decrypt its payload."""
    parsed = parse_unstuffed(bytes(unstuff_batch(frame)))
    payload = aes_decrypt(KEY, IV, parsed["payload"])
    return parsed["packet_id"], parsed["cmd"], payload


def write_ack_frame(
    pid: int, value: int = 0, *, encrypted: bool = True
) -> bytes:
    """An unstuffed cmd-28726 write-result frame carrying the id-1 field.

    ``pid`` must be the pktID of the write under test: the transport only
    accepts a result whose echoed packet id matches the request.
    ``value=0`` is the protocol's success shape; any other value is a rejection.
    ``_recv_packet`` serves unstuffed frames in production, so the mock
    result is unstuffed here (the stuffed on-wire form round-trips through
    ``unstuff_batch``).
    """
    payload = encode_num_item(1, value)
    if encrypted:
        payload = aes_encrypt(KEY, IV, payload)
    return bytes(unstuff_batch(build_packet(pid, CMD_WRITE_RESULT, payload)))


def patch_sleep(monkeypatch) -> list[float]:
    """Replace asyncio.sleep with a recording no-op; return the delay log."""
    delays: list[float] = []
    real_sleep = asyncio.sleep

    async def fake_sleep(delay: float) -> None:
        delays.append(delay)
        await real_sleep(0)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)
    return delays


# ---------------------------------------------------------------------------
# Connection state / pid counter
# ---------------------------------------------------------------------------


def test_connected_requires_encrypted_session_and_writer() -> None:
    """Connected is True only with both the encryption flag and a writer."""
    transport = make_transport()
    assert not transport.connected

    # Duck-typed StreamWriter double.
    transport._writer = FakeWriter()  # type: ignore[assignment]
    assert not transport.connected

    transport._encrypted = True
    assert transport.connected

    transport._writer = None
    assert not transport.connected


def test_next_pid_starts_at_1000_and_wraps() -> None:
    """The pktID counter starts at 1000 and wraps at 65535.

    Deliberately a wider range than the protocol's 16-bit counter, which
    resets when its signed value overflows at 32767
    (the packet-id counter); responses are matched by command, not
    pktID, so the wider range is harmless.
    """
    transport = make_transport()
    assert transport._next_pid() == 1000
    assert transport._next_pid() == 1001

    transport._packet_id = 65533
    assert transport._next_pid() == 65534
    assert transport._next_pid() == 1000


def test_inter_packet_timeout_mirrors_the_documented_model_table() -> None:
    """The collection window follows the documented per-model overrides.

    E3600/E3800-family models get the 5 s window; other known models keep the
    fast window, and an unknown/undetected model gets the default (3 s).
    """
    for model in ("E3600", "E3600LFP", "E3800", "E3800LFP"):
        assert inter_packet_timeout(model) == 5.0, model
    for model in ("E1000LFP", "E1500LFP", "E300", "E3000", "E2000", "WB12200"):
        assert inter_packet_timeout(model) == COLLECT_FAST_SILENCE_S, model
    assert inter_packet_timeout(None) == 3.0
    assert inter_packet_timeout("NEWMODEL") == 3.0


def test_set_controls_updates_decoding_map() -> None:
    """The coordinator pushes the effective controls into the transport."""
    transport = make_transport()
    controls = {"ac_charging_power_ios": {"id": 89, "type": "ENUM"}}
    transport.set_controls(controls)
    assert transport.controls is controls


def test_read_ids_default_to_builtin_tsl_model() -> None:
    """Without a stored TSL the poll targets the built-in TSL_TOP ids."""
    transport = make_transport()
    assert transport.read_ids == sorted(TSL_TOP)

    transport.set_read_ids([89, 50, 89])
    assert transport.read_ids == [89, 50, 89]


# ---------------------------------------------------------------------------
# Scaffolding errors
# ---------------------------------------------------------------------------


async def test_recv_packet_without_reader_raises() -> None:
    """_recv_packet without a socket is a domain error, not an AttributeError."""
    transport = make_transport()
    with pytest.raises(TransportError, match="no active socket"):
        await transport._recv_packet()


async def test_send_raw_without_writer_raises() -> None:
    """_send_raw without a writer raises TransportError."""
    transport = make_transport()
    with pytest.raises(TransportError, match="not connected"):
        await transport._send_raw(b"\xaa\xaa")


async def test_connect_maps_open_connection_failure(monkeypatch) -> None:
    """A refused/timed-out connect becomes TransportError."""

    async def fake_open(*_args, **_kwargs):
        raise OSError("connection refused")

    monkeypatch.setattr(asyncio, "open_connection", fake_open)
    transport = make_transport()
    with pytest.raises(TransportError, match="TCP connect failed"):
        await transport.connect()
    assert transport._reader is None
    assert transport._writer is None


async def test_connect_propagates_cancellation(monkeypatch) -> None:
    """CancelledError during connect is not swallowed into TransportError."""

    async def fake_open(*_args, **_kwargs):
        raise asyncio.CancelledError

    monkeypatch.setattr(asyncio, "open_connection", fake_open)
    transport = make_transport()
    with pytest.raises(asyncio.CancelledError):
        await transport.connect()


async def test_connect_success_performs_handshake(monkeypatch) -> None:
    """connect() opens the socket, handshakes and reports connected."""
    reader = FakeReader([iv_frame(), login_frame(0)])
    writer = FakeWriter()
    seen: list[tuple[str, int]] = []

    async def fake_open(host, port):
        seen.append((host, port))
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", fake_open)
    transport = make_transport()
    await transport.connect()

    assert seen == [(HOST, DEFAULT_PORT)]
    assert transport.connected
    assert transport._iv == derive_iv(IV_STR)

    await transport.disconnect()
    assert writer.closed
    assert transport._reader is None
    assert transport._writer is None


async def test_connect_failure_during_handshake_disconnects(monkeypatch) -> None:
    """A handshake failure closes the freshly opened socket."""
    writer = FakeWriter()

    async def fake_open(*_args, **_kwargs):
        return FakeReader([]), writer

    monkeypatch.setattr(asyncio, "open_connection", fake_open)
    transport = make_transport()
    with pytest.raises(TransportError):
        await transport.connect()
    assert writer.closed
    assert transport._writer is None


async def test_connect_cancellation_during_handshake_closes_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CancelledError mid-handshake closes the freshly opened socket."""
    writer = FakeWriter()

    async def fake_open(*_args, **_kwargs):
        return FakeReader([]), writer

    async def cancelled_handshake() -> None:
        raise asyncio.CancelledError

    monkeypatch.setattr(asyncio, "open_connection", fake_open)
    transport = make_transport()
    monkeypatch.setattr(transport, "_handshake", cancelled_handshake)

    with pytest.raises(asyncio.CancelledError):
        await transport.connect()

    assert writer.closed
    assert transport._writer is None
    assert transport._reader is None


async def test_connect_handshake_timeout_maps_to_transport_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A silent host (accepted socket, no IV reply) is a domain error."""
    writer = FakeWriter()

    async def fake_open(*_args, **_kwargs):
        return SilentReader(), writer

    monkeypatch.setattr(asyncio, "open_connection", fake_open)
    transport = make_transport(timeout=0.05)

    with pytest.raises(TransportError, match="TCP handshake failed"):
        await transport.connect()

    assert writer.closed
    assert transport._writer is None
    assert transport._reader is None
    assert not transport._encrypted


async def test_connect_auth_rejection_keeps_its_type(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A rejected login stays a TransportAuthError through connect()."""
    writer = FakeWriter()

    async def fake_open(*_args, **_kwargs):
        return FakeReader([]), writer

    async def rejected_handshake() -> None:
        raise TransportAuthError("Login rejected (result=1)")

    monkeypatch.setattr(asyncio, "open_connection", fake_open)
    transport = make_transport()
    monkeypatch.setattr(transport, "_handshake", rejected_handshake)

    with pytest.raises(TransportAuthError, match="Login rejected"):
        await transport.connect()

    assert writer.closed
    assert transport._writer is None


# ---------------------------------------------------------------------------
# Handshake
# ---------------------------------------------------------------------------


async def test_handshake_success_sets_iv_and_encrypted() -> None:
    """A 0x7033 IV response plus a zero login result establishes the session."""
    transport, _, _ = make_wired([iv_frame(), login_frame(0)])
    await transport._handshake()
    assert transport._encrypted
    assert transport._iv == derive_iv(IV_STR)


async def test_handshake_wrong_random_command() -> None:
    """A response other than 0x7033 fails the random step."""
    transport, _, _ = make_wired([build_packet(1, 0x9999, b"")])
    with pytest.raises(TransportError, match="Expected 0x7033"):
        await transport._handshake()


async def test_handshake_missing_iv_field() -> None:
    """A 0x7033 frame without the id-1 bytes field fails the handshake."""
    transport, _, _ = make_wired(
        [build_packet(1, 0x7033, encode_num_item(1, 5))]
    )
    with pytest.raises(TransportError, match="No IV"):
        await transport._handshake()


async def test_handshake_invalid_utf8_iv_stays_domain_error() -> None:
    """A corrupt (non-UTF-8) IV fails as TransportError, never UnicodeDecodeError."""
    transport, _, _ = make_wired([iv_frame(b"\xff\xfe")])
    with pytest.raises(TransportError, match="No IV"):
        await transport._handshake()


async def test_handshake_wrong_login_command() -> None:
    """A login response other than 0x7035 fails the login step."""
    transport, _, _ = make_wired([iv_frame(), build_packet(2, 0x9999, b"")])
    with pytest.raises(TransportError, match="Login failed"):
        await transport._handshake()


@pytest.mark.parametrize(
    ("result", "match"),
    [(1, "Login rejected"), (2, "not bound")],
)
async def test_handshake_login_rejected(result: int, match: str) -> None:
    """Non-zero login results (1 fail, 2 unbound) raise with their reason."""
    transport, _, _ = make_wired([iv_frame(), login_frame(result)])
    with pytest.raises(TransportError, match=match):
        await transport._handshake()


async def test_handshake_ignores_non_id3_numeric_fields() -> None:
    """A zero id-3 result wins over another numeric field (protocol parser style).

    the login response parser only reads id 3, so a non-zero field such as a
    server-time must not turn a successful login into an auth failure.
    """
    payload = encode_num_item(3, 0) + encode_num_item(5, 7)
    transport, _, _ = make_wired([iv_frame(), build_packet(2, 0x7035, payload)])

    await transport._handshake()

    assert transport._encrypted


async def test_handshake_login_result_absent_id3_fails() -> None:
    """An absent id-3 result is a login failure, not a success.

    Even when every other field is zero, the protocol parser defaults to
    ``LOGIN_FAILURE`` (1) — matching the login response parser.
    """
    payload = encode_num_item(5, 0)
    transport, _, _ = make_wired([iv_frame(), build_packet(2, 0x7035, payload)])

    with pytest.raises(TransportError, match=r"Login rejected \(result=1\)"):
        await transport._handshake()


# ---------------------------------------------------------------------------
# read() / _do_read
# ---------------------------------------------------------------------------


async def test_read_not_connected_raises() -> None:
    """read() on a transport without a session raises immediately."""
    transport = make_transport()
    with pytest.raises(TransportError, match="Not connected"):
        await transport.read()


async def test_read_cancellation_closes_socket_and_propagates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CancelledError during a read closes the socket, clears the session, and re-raises."""
    transport, _, writer = connected_transport()
    monkeypatch.setattr(transport, "_do_read", AsyncMock(side_effect=asyncio.CancelledError))
    with pytest.raises(asyncio.CancelledError):
        await transport.read()
    assert writer.closed
    assert transport._writer is None
    assert transport._reader is None
    assert not transport._encrypted
    assert transport._iv is None


async def test_read_transport_error_clears_session(monkeypatch: pytest.MonkeyPatch) -> None:
    """A TransportError from the read body closes the socket and propagates."""
    transport, _, writer = connected_transport()
    monkeypatch.setattr(transport, "_do_read", AsyncMock(side_effect=TransportError('peer gone')))
    with pytest.raises(TransportError, match="peer gone"):
        await transport.read()
    assert not transport._encrypted
    assert writer.closed
    assert transport._writer is None
    assert transport._reader is None


async def test_read_generic_error_becomes_transport_error(monkeypatch: pytest.MonkeyPatch) -> None:
    """Unexpected exceptions are wrapped in TransportError and close the socket."""
    transport, _, writer = connected_transport()
    monkeypatch.setattr(transport, "_do_read", AsyncMock(side_effect=ValueError('boom')))
    with pytest.raises(TransportError, match="Read failed: boom"):
        await transport.read()
    assert not transport._encrypted
    assert transport._iv is None
    assert writer.closed
    assert transport._writer is None


async def test_do_read_first_delay_then_returns_kv(monkeypatch) -> None:
    """The first read after connect waits briefly, then returns decoded kv."""
    delays = patch_sleep(monkeypatch)
    encrypted = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    transport, _, writer = connected_transport()
    transport._first_read_done = False
    cast(FakeReader, transport._reader).chunks = [
        build_packet(3, 0x0012, encrypted)
    ]

    kv = await transport._do_read()

    assert kv == {"battery_percentage": 87}
    assert delays and delays[0] == 0.5
    assert transport._first_read_done
    assert len(writer.written) == 1


async def test_do_read_sends_encrypted_explicit_dp_ids(monkeypatch) -> None:
    """The cmd-17 poll carries the explicit dp ids as AES-CBC ciphertext.

    Ground truth: the protocol's session encryption step encrypts every
    non-empty payload once the login opened the encrypt switch; sending the
    id list in clear would be dropped by protocol-conformant firmware.
    """
    patch_sleep(monkeypatch)
    encrypted = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    transport, _, writer = connected_transport(
        [build_packet(7, 0x0012, encrypted)], read_ids=[40, 50, 89]
    )

    assert await transport.read() == {"battery_percentage": 87}

    parsed = parse_unstuffed(bytes(unstuff_batch(writer.written[0])))
    assert parsed["cmd"] == 0x0011
    assert parsed["payload"] != struct.pack(">HHH", 40, 50, 89)
    assert aes_decrypt(KEY, IV, parsed["payload"]) == struct.pack(">HHH", 40, 50, 89)


async def test_no_non_empty_post_login_frame_is_sent_plaintext(monkeypatch) -> None:
    """Every post-login frame with a payload is encrypted end-to-end.

    The plaintext 0x7032/0x7034 login handshake is the only exception; a
    non-empty payload that decrypts to the raw id list proves the frame was
    not sent in clear (AES-CBC would fail on the 6 raw bytes).
    """
    patch_sleep(monkeypatch)
    response = build_packet(7, 0x0012, aes_encrypt(KEY, IV, encode_num_item(1, 87)))
    reader = FakeReader([iv_frame(), login_frame(0), response])
    writer = FakeWriter()

    async def fake_open(*_args, **_kwargs):
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", fake_open)
    transport = make_transport(read_ids=[40, 50])
    await transport.connect()
    await transport.read()

    handshake, post_login = writer.written[:2], writer.written[2:]
    assert [parse_unstuffed(bytes(unstuff_batch(f)))["cmd"] for f in handshake] == [
        0x7032,
        0x7034,
    ]
    assert len(post_login) == 1
    parsed = parse_unstuffed(bytes(unstuff_batch(post_login[0])))
    assert parsed["cmd"] == 0x0011
    assert aes_decrypt(KEY, derive_iv(IV_STR), parsed["payload"]) == struct.pack(
        ">HH", 40, 50
    )


async def test_do_read_drops_stale_pending_frames(monkeypatch) -> None:
    """Frames parked by a previous read never leak into the next one."""
    patch_sleep(monkeypatch)
    fresh = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    stale = aes_encrypt(KEY, IV, encode_num_item(1, 50))
    transport, _, _ = connected_transport([build_packet(2, 0x0012, fresh)])
    transport._pending_frames.append(build_packet(1, 0x0012, stale))
    transport._rx_raw = b"\xaa"
    transport._rx_unstuffed.extend(b"\xaa\xaa")

    kv = await transport._do_read()

    assert kv == {"battery_percentage": 87}
    assert transport._pending_frames == []
    assert transport._rx_raw == b""
    assert not transport._rx_unstuffed


async def test_do_read_resets_partial_stream_from_timed_out_read(
    monkeypatch,
) -> None:
    """Leftovers from a timed-out read cannot swallow the next response.

    A timed-out collection can leave a plausible partial header in
    ``_rx_unstuffed``; without the per-request purge it would consume the
    next response's header and checksum-fail every frame of that poll.
    """
    patch_sleep(monkeypatch)
    fresh = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    transport, _, _ = connected_transport([build_packet(2, 0x0012, fresh)])
    # A false header claiming a 12-byte frame: the next 8 bytes received
    # would complete it and eat the real frame's header.
    transport._rx_unstuffed.extend(b"\xaa\xaa\x00\x08")

    kv = await transport._do_read()

    assert kv == {"battery_percentage": 87}
    assert not transport._rx_unstuffed


async def test_do_read_retries_once_on_empty_then_succeeds(monkeypatch) -> None:
    """An empty first collection triggers one 1 s retry with a new pktID."""
    delays = patch_sleep(monkeypatch)
    transport, _, writer = connected_transport()
    collect = AsyncMock(side_effect=[[], [(1, "NUM", 87)]])
    monkeypatch.setattr(transport, "_collect_data_packets", collect)

    kv = await transport._do_read()

    assert kv == {"battery_percentage": 87}
    assert collect.await_count == 2
    assert 1.0 in delays
    first_pid = parse_unstuffed(bytes(unstuff_batch(writer.written[0])))["packet_id"]
    second_pid = parse_unstuffed(bytes(unstuff_batch(writer.written[1])))["packet_id"]
    assert second_pid == first_pid + 1


async def test_do_read_returns_empty_after_second_empty(monkeypatch) -> None:
    """Two empty collections return {} without raising."""
    patch_sleep(monkeypatch)
    transport, _, _ = connected_transport()
    collect = AsyncMock(side_effect=[[], []])
    monkeypatch.setattr(transport, "_collect_data_packets", collect)

    assert await transport._do_read() == {}
    assert collect.await_count == 2


async def test_do_read_retries_after_lone_write_result_then_eof(
    monkeypatch,
) -> None:
    """A first collection that saw only a 28726 then EOF still retries.

    Pins the pre-S6 behaviour for the corner case: the skipped frame does
    not count as received data, but it does tolerate the EOF, so _do_read
    sends the read a second time and succeeds.
    """
    patch_sleep(monkeypatch)
    encrypted = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    transport, reader, writer = connected_transport(
        [build_packet(9, CMD_WRITE_RESULT, b"\x00\x00")]
    )
    sends = 0
    real_send = transport._send_raw

    async def send_with_retry_data(data: bytes) -> None:
        nonlocal sends
        sends += 1
        if sends == 2:
            # The retry's response arrives only after the first collection
            # hit EOF (a single-reader fake cannot know the read boundary).
            reader.chunks.append(build_packet(7, 0x0012, encrypted))
        await real_send(data)

    monkeypatch.setattr(transport, "_send_raw", send_with_retry_data)

    kv = await transport._do_read()

    assert kv == {"battery_percentage": 87}
    assert sends == 2
    assert len(writer.written) == 2


async def test_do_read_full_path_decrypts_and_maps(monkeypatch) -> None:
    """A real encrypted 0x0012 response decodes end-to-end via read()."""
    patch_sleep(monkeypatch)
    encrypted = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    transport, _, _ = connected_transport([build_packet(7, 0x0012, encrypted)])

    assert await transport.read() == {"battery_percentage": 87}


# ---------------------------------------------------------------------------
# _collect_data_packets
# ---------------------------------------------------------------------------


async def test_collect_encrypted_and_plaintext_packets() -> None:
    """Encrypted 0x0012/0x0014 packets are decrypted; bad crypto falls back raw."""
    encrypted = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    # 17 bytes cannot be an AES block: decryption fails and the plaintext
    # parse path must still surface the field.
    plaintext = encode_num_item(2, 12) + b"\x00" * 13
    transport, _, _ = connected_transport(
        [
            build_packet(1, 0x0012, encrypted),
            build_packet(2, 0x0014, plaintext),
        ]
    )

    fields = await transport._collect_data_packets()

    assert (1, "NUM", 87) in fields
    assert (2, "NUM", 12) in fields


async def test_collect_skips_interleaved_write_result() -> None:
    """A 28726 between telemetry packets does not truncate the snapshot."""
    first = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    second = aes_encrypt(KEY, IV, encode_num_item(2, 12))
    transport, _, _ = connected_transport(
        [
            build_packet(1, 0x0012, first),
            build_packet(9, CMD_WRITE_RESULT, b"\x00\x00"),
            build_packet(2, 0x0012, second),
        ]
    )

    fields = await transport._collect_data_packets()

    assert (1, "NUM", 87) in fields
    assert (2, "NUM", 12) in fields


async def test_collect_write_result_does_not_count_as_received(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A skipped 28726 must not shorten the first-packet wait.

    Without the fix, ``received`` is set before the command switch, so the
    wait after the skipped result drops to the model's fast silence window
    (E1000LFP: 0.5 s) instead of the 3 s first-packet timeout.
    """
    encrypted = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    transport, _, _ = connected_transport(model="E1000LFP")
    calls = 0
    timeouts: list[float] = []
    real_wait_for = asyncio.wait_for

    async def recv() -> bytes:
        nonlocal calls
        calls += 1
        if calls == 1:
            return build_packet(9, CMD_WRITE_RESULT, b"\x00\x00")
        if calls == 2:
            return build_packet(1, 0x0012, encrypted)
        raise TimeoutError

    async def recording_wait_for(coro, timeout=None):
        timeouts.append(timeout)
        return await real_wait_for(coro, timeout=timeout)

    monkeypatch.setattr(transport, "_recv_packet", recv)
    monkeypatch.setattr(asyncio, "wait_for", recording_wait_for)

    assert await transport._collect_data_packets() == [(1, "NUM", 87)]
    assert timeouts[0] == tcp_mod._PER_PACKET_TIMEOUT_S
    assert timeouts[1] == tcp_mod._PER_PACKET_TIMEOUT_S
    assert timeouts[2] == COLLECT_FAST_SILENCE_S


async def test_collect_eof_after_lone_write_result_returns_empty() -> None:
    """EOF after only a skipped 28726 is tolerated, not an error.

    A lone write result is not received read data (S6), so the collection
    stays empty and returns [] — the caller's retry then runs exactly as
    it did before the skip was introduced; only EOF before any frame is a
    real failure.
    """
    transport, reader, _ = connected_transport(
        [build_packet(9, CMD_WRITE_RESULT, b"\x00\x00")]
    )

    assert await transport._collect_data_packets() == []
    assert reader.read_count == 2  # the skipped frame, then EOF


async def test_collect_eof_after_data_returns_collected() -> None:
    """EOF after at least one packet is a normal end of response."""
    encrypted = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    transport, reader, _ = connected_transport(
        [build_packet(1, 0x0012, encrypted)]
    )

    fields = await transport._collect_data_packets()

    assert fields == [(1, "NUM", 87)]
    # The reader returned the frame and then EOF.
    assert reader.read_count == 2


async def test_collect_every_frame_of_a_long_response() -> None:
    """A response with more than ten frames loses none of its tail."""
    encrypted = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    chunk = b"".join(
        build_packet(pid, 0x0012, encrypted) for pid in range(1, 16)
    )
    transport, _, _ = connected_transport([chunk])

    fields = await transport._collect_data_packets()

    assert fields == [(1, "NUM", 87)] * 15


async def test_collect_eof_without_data_raises() -> None:
    """EOF before any packet is a real failure."""
    transport, _, _ = connected_transport([])
    with pytest.raises(TransportError, match="Connection closed"):
        await transport._collect_data_packets()


async def test_collect_stops_on_silence_window(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A timeout before the first packet ends with the collected fields."""
    encrypted = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    transport, _, _ = connected_transport([build_packet(1, 0x0012, encrypted)])
    calls = 0

    async def first_then_timeout():
        nonlocal calls
        calls += 1
        if calls == 1:
            return build_packet(2, 0x0012, encrypted)
        raise TimeoutError

    monkeypatch.setattr(transport, "_recv_packet", first_then_timeout)

    assert await transport._collect_data_packets() == [(1, "NUM", 87)]


async def test_collect_keeps_late_packet_inside_model_window(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A second packet arriving after the old 0.5 s fast window is kept.

    Ground truth: E3600/E3800-family firmware sends its telemetry packets
    3-4 s apart (the established transport behavior), so the loop
    must wait the model's inter-packet window, not the fast silence. The
    E3800LFP window (5 s) is the real resolved value; the second packet
    deliberately arrives 0.6 s after the first, which the old fast window
    would have dropped.
    """
    first = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    second = aes_encrypt(KEY, IV, encode_num_item(2, 42))
    transport, _, _ = connected_transport(model="E3800LFP")
    calls = 0

    async def late_second_packet() -> bytes:
        nonlocal calls
        calls += 1
        if calls == 1:
            return build_packet(1, 0x0012, first)
        if calls == 2:
            await asyncio.sleep(0.6)
            return build_packet(2, 0x0012, second)
        raise TimeoutError

    monkeypatch.setattr(transport, "_recv_packet", late_second_packet)

    fields = await transport._collect_data_packets()

    assert (1, "NUM", 87) in fields
    assert (2, "NUM", 42) in fields


async def test_collect_absolute_deadline_bounds_streaming_device(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A device streaming frames cannot keep the collection alive forever.

    The deadline returns the fields collected so far, tail included. The
    derived helper is replaced with a tiny cap: the real formula is pinned
    separately, and this test only proves the loop honors the cap.
    """
    first = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    second = aes_encrypt(KEY, IV, encode_num_item(2, 42))
    frames = [
        build_packet(1, 0x0012, first),
        build_packet(2, 0x0012, second),
    ]
    transport, _, _ = connected_transport()
    calls = 0

    async def endless_packets() -> bytes:
        nonlocal calls
        frame = frames[calls % len(frames)]
        calls += 1
        return frame

    monkeypatch.setattr(transport, "_recv_packet", endless_packets)
    monkeypatch.setattr(tcp_mod, "_collect_deadline", lambda _silence: 0.05)

    fields = await asyncio.wait_for(
        transport._collect_data_packets(), timeout=5.0
    )

    assert (1, "NUM", 87) in fields
    assert (2, "NUM", 42) in fields


def test_collect_deadline_scales_with_the_model_window() -> None:
    """The absolute cap follows the model window and never drops below 15 s.

    Fast (0.5 s) and unknown (3 s) models keep the historical 15 s bound
    (3 s first packet + 4 x 3 s window); the 5 s E3600/E3800-family window
    gets 3 + 4 x 5 = 23 s, enough for a 4-packet response whose first
    packet is slow.
    """
    assert tcp_mod._collect_deadline(COLLECT_FAST_SILENCE_S) == 15.0
    assert tcp_mod._collect_deadline(3.0) == 15.0
    assert tcp_mod._collect_deadline(5.0) == 23.0
    assert tcp_mod._collect_deadline(0.0) == 15.0


class VirtualClock:
    """``loop.time()`` stand-in advanced by scripted packet arrivals."""

    def __init__(self, start: float = 1000.0) -> None:
        """Start the virtual monotonic clock at ``start`` seconds."""
        self.t = start

    def time(self) -> float:
        """Return the current virtual time."""
        return self.t


class TcpAsyncioShim:
    """Virtual clock + waits confined to transport/tcp.py's ``asyncio``.

    Replacing the real ``asyncio`` attributes would also hijack the
    pytest/HA teardown, which must keep using the real event loop; tcp.py
    only calls ``get_running_loop`` and ``wait_for`` in this path.
    """

    def __init__(
        self, clock: VirtualClock, gaps: list[float], waits: list[float | None]
    ) -> None:
        """Store the virtual clock, the scripted arrival gaps and the log."""
        self._clock = clock
        self._gaps = iter(gaps)
        self._waits = waits

    def get_running_loop(self) -> VirtualClock:
        """Return the virtual clock as the loop."""
        return self._clock

    async def wait_for(self, coro, timeout=None):
        """Wait a scripted virtual gap; time out when it exceeds ``timeout``."""
        delay = next(self._gaps)
        self._waits.append(timeout)
        if timeout is not None and delay > timeout:
            coro.close()
            raise TimeoutError
        self._clock.t += delay
        return await coro


async def test_collect_4_packet_slow_model_inside_derived_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A delayed 4-packet E3800LFP response loses no packet to the cap.

    Virtual time plus scripted waits, so nothing really sleeps: the first
    packet arrives after 2.5 s and the following packets 4.2 s apart
    (15.1 s total), which the old flat 15 s cap cut at the fourth packet.
    """
    encrypted = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    packets = [build_packet(pid, 0x0012, encrypted) for pid in range(1, 5)]
    transport, _, _ = connected_transport(model="E3800LFP")
    calls = 0

    async def fake_recv() -> bytes:
        nonlocal calls
        if calls >= len(packets):
            raise TimeoutError
        packet = packets[calls]
        calls += 1
        return packet

    waits: list[float | None] = []
    shim = TcpAsyncioShim(
        VirtualClock(), [2.5, 4.2, 4.2, 4.2, 4.2], waits
    )
    monkeypatch.setattr(transport, "_recv_packet", fake_recv)
    monkeypatch.setattr(tcp_mod, "asyncio", shim)

    fields = await transport._collect_data_packets()

    window = inter_packet_timeout("E3800LFP")
    assert fields == [(1, "NUM", 87)] * 4
    assert waits == [tcp_mod._PER_PACKET_TIMEOUT_S, window, window, window, window]


async def test_collect_fast_model_terminates_at_the_silence_window(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A fast single-packet model ends one 0.5 s window after its packet."""
    encrypted = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    transport, _, _ = connected_transport(model="E1000LFP")
    calls = 0

    async def fake_recv() -> bytes:
        nonlocal calls
        calls += 1
        if calls == 1:
            return build_packet(1, 0x0012, encrypted)
        raise TimeoutError

    waits: list[float | None] = []
    shim = TcpAsyncioShim(VirtualClock(), [0.1, 0.5], waits)
    monkeypatch.setattr(transport, "_recv_packet", fake_recv)
    monkeypatch.setattr(tcp_mod, "asyncio", shim)

    fields = await transport._collect_data_packets()

    assert fields == [(1, "NUM", 87)]
    assert waits == [tcp_mod._PER_PACKET_TIMEOUT_S, COLLECT_FAST_SILENCE_S]


async def test_collect_short_ack_is_skipped_then_non_data_ends_loop() -> None:
    """Short/empty payloads are skipped; a non-0x0012/14 command ends collection."""
    # 17 bytes cannot decrypt AND parses to zero fields (leading tag type 6
    # is undefined, which stops the TTLV parser immediately).
    undecryptable = bytes([0x00, 0x2E]) + b"\x00" * 15
    transport, _, _ = connected_transport(
        [
            build_packet(1, 0x0012, b""),
            build_packet(2, 0x0012, undecryptable),
            build_packet(3, 0x0013, b"\x01" * 20),
        ]
    )
    assert await transport._collect_data_packets() == []


async def test_collect_swallows_plaintext_parse_failure(monkeypatch) -> None:
    """A failure in the plaintext fallback parser is contained."""
    transport, _, _ = connected_transport()
    # 17 bytes fail AES and are then fed to the (patched) TTLV parser.
    undecryptable = bytes([0x00, 0x2E]) + b"\x00" * 15
    monkeypatch.setattr(
        tcp_mod, "parse_fields", MagicMock(side_effect=ValueError("bad"))
    )
    calls = 0

    async def first_then_timeout():
        nonlocal calls
        calls += 1
        if calls == 1:
            return build_packet(1, 0x0012, undecryptable)
        raise TimeoutError

    monkeypatch.setattr(transport, "_recv_packet", first_then_timeout)
    assert await transport._collect_data_packets() == []


async def test_collect_without_iv_skips_payload_and_times_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Without an IV, non-empty payloads are skipped (no crypto attempted)."""
    transport, _, _ = connected_transport(
        [build_packet(1, 0x0012, b"\x01" * 20)]
    )
    transport._iv = None
    calls = 0

    async def first_then_timeout():
        nonlocal calls
        calls += 1
        if calls == 1:
            return build_packet(1, 0x0012, b"\x01" * 20)
        raise TimeoutError

    monkeypatch.setattr(transport, "_recv_packet", first_then_timeout)
    assert await transport._collect_data_packets() == []


# ---------------------------------------------------------------------------
# write()
# ---------------------------------------------------------------------------


async def test_write_bool_encrypts_bool_item(monkeypatch: pytest.MonkeyPatch) -> None:
    """A BOOL write uses the type-1 TTLV tag with a 0/1 value.

    The device's 28726 success result must arrive for write() to return.
    """
    transport, _, writer = connected_transport()
    monkeypatch.setattr(
        transport, "_recv_packet", AsyncMock(return_value=write_ack_frame(transport._packet_id + 1))
    )
    await transport.write(40, True, "bool")

    _, cmd, raw = decrypt_written(writer.written[-1])
    assert cmd == 0x0013
    assert struct.unpack(">H", raw[:2])[0] == (40 << 3) | 1


@pytest.mark.parametrize(
    ("value", "encoded"), [(3, b"\x00\x03"), (0, b"\x00\x00")]
)
async def test_write_enum_encrypts_numeric_item(
    value: int, encoded: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An ENUM write uses the protocol's type-2 numeric value encoding.

    Ground truth: the enum value encoder/the numeric encoder emit
    ``[(sign<<7)|(len-1)] + magnitude``, so index 3 is ``00 03`` and index
    0 is ``00 00`` (the type-2 value encoder).
    """
    transport, _, writer = connected_transport()
    monkeypatch.setattr(
        transport, "_recv_packet", AsyncMock(return_value=write_ack_frame(transport._packet_id + 1))
    )
    await transport.write(89, value, "ENUM")

    _, _, raw = decrypt_written(writer.written[-1])
    assert struct.unpack(">H", raw[:2])[0] == (89 << 3) | 2
    assert raw[2:] == encoded


async def test_write_waits_for_28726_ignoring_other_frames(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Interleaved non-result frames are skipped until the 28726 result."""
    transport, _, _ = connected_transport()
    recv = AsyncMock(
        side_effect=[
            build_packet(8, 0x0014, b"\x01" * 16),  # post-write settings report
            write_ack_frame(transport._packet_id + 1),
        ]
    )
    monkeypatch.setattr(transport, "_recv_packet", recv)

    await transport.write(89, 1, "ENUM")

    assert recv.await_count == 2


async def test_write_accepts_plaintext_28726(monkeypatch: pytest.MonkeyPatch) -> None:
    """A 28726 payload that is not valid ciphertext is parsed as-is."""
    transport, _, _ = connected_transport()
    monkeypatch.setattr(
        transport,
        "_recv_packet",
        AsyncMock(return_value=write_ack_frame(transport._packet_id + 1, encrypted=False)),
    )

    await transport.write(89, 0, "ENUM")


async def test_write_ignores_late_result_for_an_earlier_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A 28726 for another pktID never confirms or rejects this write."""
    transport, _, _ = connected_transport()
    expected = transport._packet_id + 1
    recv = AsyncMock(
        side_effect=[
            write_ack_frame(expected - 1, value=5),  # stale rejection
            write_ack_frame(expected),  # the actual result
        ]
    )
    monkeypatch.setattr(transport, "_recv_packet", recv)

    await transport.write(89, 1, "ENUM")

    assert recv.await_count == 2


async def test_write_no_echo_deadline_accepts_success_shape(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """No pktID echo: the deadline accepts a shape-only success, once.

    A mismatched success shape during the wait is a tentative confirmation
    only at the deadline; the warning is emitted once per session and the
    next write in the same session succeeds the same way without warning.
    """
    transport, _, _ = connected_transport()
    monkeypatch.setattr(tcp_mod, "WRITE_ACK_TIMEOUT_S", 0.01)

    monkeypatch.setattr(
        transport,
        "_recv_packet",
        AsyncMock(side_effect=[write_ack_frame(7), TimeoutError]),
    )
    with caplog.at_level(logging.WARNING):
        await transport.write(89, 1, "ENUM")
        assert not transport._write_pid_echo_seen

        monkeypatch.setattr(
            transport,
            "_recv_packet",
            AsyncMock(side_effect=[write_ack_frame(7), TimeoutError]),
        )
        await transport.write(89, 0, "ENUM")

    warnings = [
        record
        for record in caplog.records
        if "does not echo pktIDs" in record.getMessage()
    ]
    assert len(warnings) == 1
    assert not transport._write_pid_echo_seen


async def test_write_no_echo_rejection_shape_stays_unconfirmed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stale mismatched rejection shape never rejects this write.

    With no pktID echo seen, the tentative path only ever accepts a
    success shape; a rejection shape stays unconfirmed.
    """
    transport, _, _ = connected_transport()
    monkeypatch.setattr(tcp_mod, "WRITE_ACK_TIMEOUT_S", 0.01)
    monkeypatch.setattr(
        transport,
        "_recv_packet",
        AsyncMock(side_effect=[write_ack_frame(7, value=5), TimeoutError]),
    )

    with pytest.raises(WriteAckTimeoutError, match="no 28726 write result"):
        await transport.write(89, 1, "ENUM")


async def test_write_echo_seen_session_keeps_strict_matching(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Once a session echoed a pktID, a stale shape-only success cannot confirm.

    The first matching result proves the echo; the later mismatched success
    is a stale reply and must not be accepted even at the deadline.
    """
    transport, _, _ = connected_transport()
    monkeypatch.setattr(tcp_mod, "WRITE_ACK_TIMEOUT_S", 0.01)
    monkeypatch.setattr(
        transport,
        "_recv_packet",
        AsyncMock(return_value=write_ack_frame(transport._packet_id + 1)),
    )

    await transport.write(89, 1, "ENUM")
    assert transport._write_pid_echo_seen

    monkeypatch.setattr(
        transport,
        "_recv_packet",
        AsyncMock(side_effect=[write_ack_frame(7), TimeoutError]),
    )
    with pytest.raises(WriteAckTimeoutError, match="no 28726 write result"):
        await transport.write(89, 0, "ENUM")


async def test_write_no_echo_later_rejection_clears_tentative_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stale success followed by this write's rejection stays unconfirmed.

    While echo is unproven the latest mismatched shape is the tentative
    candidate: the rejection shape clears the earlier success, so the
    deadline raises instead of confirming a write the device rejected.
    """
    transport, _, _ = connected_transport()
    monkeypatch.setattr(tcp_mod, "WRITE_ACK_TIMEOUT_S", 0.01)
    expected = transport._packet_id + 1
    monkeypatch.setattr(
        transport,
        "_recv_packet",
        AsyncMock(
            side_effect=[
                write_ack_frame(expected - 1),  # stale success
                write_ack_frame(expected - 1, value=5),  # own rejection
                TimeoutError,
            ]
        ),
    )

    with pytest.raises(WriteAckTimeoutError, match="no 28726 write result"):
        await transport.write(89, 1, "ENUM")


async def test_write_no_echo_later_success_after_rejection_is_tentative(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The reverse ordering keeps the latest shape: the success is accepted.

    Pins the chosen policy — a mismatched rejection never commits anything
    by itself, so a later mismatched success still becomes the tentative
    candidate accepted at the deadline.
    """
    transport, _, _ = connected_transport()
    monkeypatch.setattr(tcp_mod, "WRITE_ACK_TIMEOUT_S", 0.01)
    expected = transport._packet_id + 1
    monkeypatch.setattr(
        transport,
        "_recv_packet",
        AsyncMock(
            side_effect=[
                write_ack_frame(expected - 1, value=5),  # stale rejection
                write_ack_frame(expected - 1),  # own success
                TimeoutError,
            ]
        ),
    )

    await transport.write(89, 1, "ENUM")

    assert not transport._write_pid_echo_seen


async def test_write_reject_raises_write_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A 28726 non-success payload fails the write and closes the session."""
    transport, _, writer = connected_transport()
    monkeypatch.setattr(
        transport, "_recv_packet", AsyncMock(return_value=write_ack_frame(transport._packet_id + 1, value=5))
    )

    with pytest.raises(WriteRejectedError, match="rejected"):
        await transport.write(89, 1, "ENUM")

    assert writer.closed
    assert transport._writer is None
    assert not transport._encrypted


async def test_write_empty_28726_is_a_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """An empty 28726 payload is not the success shape (explicit reject)."""
    transport, _, _ = connected_transport()
    monkeypatch.setattr(
        transport,
        "_recv_packet",
        AsyncMock(
            return_value=build_packet(
                transport._packet_id + 1, CMD_WRITE_RESULT, b""
            )
        ),
    )

    with pytest.raises(WriteRejectedError):
        await transport.write(89, 1, "ENUM")


async def test_write_ack_timeout_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No 28726 within the window is an unconfirmed write, not a retry."""
    transport, _, writer = connected_transport()
    monkeypatch.setattr(tcp_mod, "WRITE_ACK_TIMEOUT_S", 0.01)

    async def no_result() -> bytes:
        raise TimeoutError

    monkeypatch.setattr(transport, "_recv_packet", no_result)

    with pytest.raises(WriteAckTimeoutError, match="no 28726 write result"):
        await transport.write(89, 1, "ENUM")

    assert writer.closed
    assert transport._writer is None


async def test_write_ack_window_already_expired(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The bounded loop fails without reading once the window has passed."""
    transport, _, _ = connected_transport()
    monkeypatch.setattr(tcp_mod, "WRITE_ACK_TIMEOUT_S", 0.0)
    recv = AsyncMock()
    monkeypatch.setattr(transport, "_recv_packet", recv)

    with pytest.raises(WriteAckTimeoutError, match="no 28726 write result"):
        await transport.write(89, 1, "ENUM")

    recv.assert_not_awaited()


async def test_write_eof_while_waiting_is_unconfirmed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """EOF after the command without a 28726 is unconfirmed, not a rejection."""
    transport, _, writer = connected_transport()
    monkeypatch.setattr(
        transport,
        "_recv_packet",
        AsyncMock(side_effect=TransportError("Connection closed")),
    )

    with pytest.raises(WriteAckTimeoutError, match="Connection closed"):
        await transport.write(89, 1, "ENUM")

    assert writer.closed


async def test_write_reconnects_once_on_oserror(monkeypatch: pytest.MonkeyPatch) -> None:
    """A dead socket during a write is retried once on a fresh connection."""
    transport, _, _ = connected_transport()
    reconnect = AsyncMock()

    async def fake_connect_locked() -> None:
        transport._encrypted = True
        # Duck-typed StreamWriter double.
        transport._writer = FakeWriter()  # type: ignore[assignment]
        await reconnect()

    monkeypatch.setattr(transport, "_connect_locked", fake_connect_locked)
    do_write = AsyncMock(side_effect=[OSError("reset"), None])
    monkeypatch.setattr(transport, "_do_write", do_write)

    await transport.write(1, 1, "ENUM")

    assert reconnect.await_count == 1
    assert do_write.await_count == 2
    assert transport._encrypted


async def test_write_connection_error_while_waiting_is_not_retried(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A connection error during the result wait is unconfirmed, never retried.

    The cmd-19 frame was already sent, so retrying would deliver it twice.
    """
    transport, _, writer = connected_transport()
    monkeypatch.setattr(transport, "_connect_locked", AsyncMock())
    monkeypatch.setattr(
        transport,
        "_recv_packet",
        AsyncMock(side_effect=ConnectionResetError("reset by peer")),
    )

    with pytest.raises(WriteAckTimeoutError, match="reset by peer"):
        await transport.write(89, 1, "ENUM")

    assert len(writer.written) == 1
    assert decrypt_written(writer.written[0])[1] == CMD_WRITE


async def test_write_drain_failure_is_unconfirmed_and_not_resent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A drain() failure after writer.write() must not re-send the frame.

    writer.write() already handed the frame to the transport, so a retry
    could deliver the datapoint write twice: the write is reported as
    unconfirmed (WriteAckTimeoutError), exactly one frame is written and
    no reconnect/retry happens.
    """
    transport, _, writer = connected_transport()
    writer.drain_error = OSError("broken pipe")
    connect = AsyncMock()
    monkeypatch.setattr(transport, "_connect_locked", connect)

    with pytest.raises(WriteAckTimeoutError, match="not flushed"):
        await transport.write(89, 1, "ENUM")

    assert len(writer.written) == 1
    assert writer.closed
    connect.assert_not_awaited()


async def test_write_retries_when_frame_was_never_handed_off(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A pre-hand-off failure still retries once on a fresh connection.

    writer.write() raising means the frame never reached the transport, so
    the S2 retry policy applies; the failed writer records no frame.
    """
    transport, _, writer = connected_transport()
    writer.write_error = OSError("write before hand-off")

    fresh = FakeWriter()

    async def fake_connect_locked() -> None:
        transport._encrypted = True
        # Duck-typed StreamWriter double.
        transport._writer = fresh  # type: ignore[assignment]
        transport._iv = IV

    monkeypatch.setattr(transport, "_connect_locked", fake_connect_locked)

    async def recv() -> bytes:
        return write_ack_frame(transport._packet_id)

    monkeypatch.setattr(transport, "_recv_packet", recv)

    await transport.write(89, 1, "ENUM")

    assert writer.written == []
    assert len(fresh.written) == 1


async def test_write_oserror_twice_raises_and_closes_socket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A second connection failure surfaces and releases the socket."""
    transport, _, writer = connected_transport()
    monkeypatch.setattr(transport, "_connect_locked", AsyncMock())  # leaves it disconnected
    monkeypatch.setattr(transport, "_do_write", AsyncMock(side_effect=[OSError('one'), OSError('two')]))

    with pytest.raises(TransportError, match="Write failed: two"):
        await transport.write(1, 1, "ENUM")

    assert writer.closed
    assert transport._writer is None
    assert not transport._encrypted


async def test_write_generic_error_raises_without_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    """A non-connection error fails immediately and closes the socket."""
    transport, _, writer = connected_transport()
    monkeypatch.setattr(transport, "_do_write", AsyncMock(side_effect=ValueError('bad value')))

    with pytest.raises(TransportError, match="Write failed: bad value"):
        await transport.write(1, 1, "ENUM")
    assert writer.closed
    assert transport._writer is None
    assert not transport._encrypted


async def test_write_connect_failure_reports_unreachable(monkeypatch: pytest.MonkeyPatch) -> None:
    """An unreachable device is reported as a connect failure."""
    transport = make_transport()
    monkeypatch.setattr(transport, "_connect_locked", AsyncMock(side_effect=TransportError('refused')))
    with pytest.raises(TransportError, match="device unreachable"):
        await transport.write(1, 1, "ENUM")


async def test_write_handshake_timeout_reports_unreachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A silent host's handshake timeout never escapes write() raw."""
    writer = FakeWriter()

    async def fake_open(*_args, **_kwargs):
        return SilentReader(), writer

    monkeypatch.setattr(asyncio, "open_connection", fake_open)
    transport = make_transport(timeout=0.05)

    with pytest.raises(TransportError, match="device unreachable"):
        await transport.write(1, 1, "ENUM")

    assert writer.closed
    assert transport._writer is None


async def test_write_propagates_cancellation(monkeypatch: pytest.MonkeyPatch) -> None:
    """CancelledError during a write closes the socket and is never wrapped."""
    transport, _, writer = connected_transport()
    monkeypatch.setattr(transport, "_do_write", AsyncMock(side_effect=asyncio.CancelledError))
    with pytest.raises(asyncio.CancelledError):
        await transport.write(1, 1, "ENUM")
    assert writer.closed
    assert transport._writer is None
    assert transport._reader is None
    assert not transport._encrypted


# ---------------------------------------------------------------------------
# disconnect()
# ---------------------------------------------------------------------------


async def test_disconnect_closes_and_resets_state() -> None:
    """Disconnect closes the writer and clears every piece of session state."""
    transport, _, writer = connected_transport([b"\xaa\x55"])
    transport._pending_frames.append(b"\xaa\xaa")
    transport._rx_raw = b"\xaa"
    transport._encrypted = True

    await transport.disconnect()

    assert writer.closed
    assert transport._writer is None
    assert transport._reader is None
    assert not transport._encrypted
    assert transport._iv is None
    assert not transport._first_read_done
    assert transport._rx_raw == b""
    assert not transport._rx_unstuffed
    assert transport._pending_frames == []

    # Idempotent: a second disconnect is a no-op.
    await transport.disconnect()
    assert transport._writer is None


async def test_disconnect_resets_write_echo_state() -> None:
    """The echo/no-echo session flags never survive a disconnect."""
    transport, _, _ = connected_transport()
    transport._write_pid_echo_seen = True
    transport._write_no_echo_warned = True

    await transport.disconnect()

    assert transport._write_pid_echo_seen is False
    assert transport._write_no_echo_warned is False


async def test_connect_resets_write_echo_state_before_handshake(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """connect() clears the echo state before the new session starts."""
    transport, _, _ = connected_transport()
    transport._write_pid_echo_seen = True
    transport._write_no_echo_warned = True

    async def boom(_host, _port):
        raise OSError("no route")

    monkeypatch.setattr(asyncio, "open_connection", boom)

    with pytest.raises(TransportError, match="TCP connect failed"):
        await transport.connect()

    assert transport._write_pid_echo_seen is False
    assert transport._write_no_echo_warned is False


async def test_no_echo_warning_reemitted_after_session_restart(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A fresh session re-learns (and re-warns) the shape-only fallback.

    The first session's acceptance must not leak into the second: with the
    session flags reset, the second write again needs no echo and warns
    again.
    """
    transport, _, _ = connected_transport()
    monkeypatch.setattr(tcp_mod, "WRITE_ACK_TIMEOUT_S", 0.01)

    async def no_echo_write() -> None:
        monkeypatch.setattr(
            transport,
            "_recv_packet",
            AsyncMock(side_effect=[write_ack_frame(7), TimeoutError]),
        )
        await transport.write(89, 1, "ENUM")

    with caplog.at_level(logging.WARNING):
        await no_echo_write()
        assert transport._write_no_echo_warned is True
        await transport.disconnect()
        assert transport._write_no_echo_warned is False
        assert transport._write_pid_echo_seen is False
        # Fresh session on the same transport object.
        transport._encrypted = True
        transport._iv = IV
        # Duck-typed StreamWriter double.
        transport._writer = FakeWriter()
        await no_echo_write()

    warnings = [
        record
        for record in caplog.records
        if "does not echo pktIDs" in record.getMessage()
    ]
    assert len(warnings) == 2


async def test_disconnect_suppresses_client_close_errors() -> None:
    """A failing wait_closed still clears the session."""
    transport = make_transport()
    # Duck-typed StreamReader/StreamWriter doubles.
    transport._reader = FakeReader()  # type: ignore[assignment]
    transport._writer = FakeWriter(  # type: ignore[assignment]
        wait_closed_error=OSError("already closed")
    )
    transport._encrypted = True

    await transport.disconnect()

    assert transport._writer is None
    assert not transport._encrypted


async def test_disconnect_waits_for_in_flight_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """disconnect() serializes with an in-flight read instead of cutting it."""
    transport, _, writer = connected_transport()
    started = asyncio.Event()
    release = asyncio.Event()

    async def blocked_read() -> dict:
        started.set()
        await release.wait()
        return {}

    monkeypatch.setattr(transport, "_do_read", blocked_read)

    read_task = asyncio.create_task(transport.read())
    await started.wait()
    disconnect_task = asyncio.create_task(transport.disconnect())
    await asyncio.sleep(0)
    # The read still owns the session: the writer is not closed under it.
    assert not writer.closed
    assert not disconnect_task.done()

    release.set()
    await read_task
    await disconnect_task
    assert writer.closed
    assert transport._reader is None
    assert transport._writer is None
