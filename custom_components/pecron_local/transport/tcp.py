"""Async TCP transport for Pecron devices on port 6607 (AES-CBC encrypted TTLV)."""
import asyncio
import base64
import contextlib
import logging
import struct
from typing import cast, override

from custom_components.pecron_local.const import DEFAULT_PORT
from custom_components.pecron_local.protocol import (
    CMD_READ,
    CMD_WRITE,
    CMD_WRITE_RESULT,
    aes_decrypt,
    build_login_payload,
    build_packet,
    build_read_payload,
    derive_iv,
    encode_num_item,
    encrypt_packet,
    extract_frames,
    extract_iv_from_fields,
    fields_to_kv,
    held_aa_completes_frame,
    parse_fields,
    parse_unstuffed,
    parse_write_result,
    unstuff_increment,
    verify_frame,
)
from custom_components.pecron_local.transport.base import (
    WRITE_ACK_TIMEOUT_S,
    PecronTransport,
    TransportAuthError,
    TransportError,
    WriteAckTimeoutError,
    WriteRejectedError,
    inter_packet_timeout,
)
from custom_components.pecron_local.tsl import poll_datapoint_ids

_LOGGER = logging.getLogger(__name__)

# Timeout for the first response packet of a read: the device may need a
# moment after the read command before it starts sending.
_PER_PACKET_TIMEOUT_S = 3.0
# Floor for a collection's absolute wall-clock cap (see _collect_deadline).
# The historical flat cap was 15 s = the first-packet wait plus four 3 s
# unknown-model windows, so the fast/unknown models keep their old bound
# while the 5 s-window family gets the longer derived cap.
_COLLECT_DEADLINE_FLOOR_S = 15.0


def _collect_deadline(inter_packet_s: float) -> float:
    """Absolute wall-clock cap for one collection on a model.

    The loop resets its silence window after every packet, so a device
    streaming data frames faster than the window would otherwise keep a
    poll alive indefinitely; on expiry the fields collected so far are
    still returned and parsed. The cap is derived from the model's
    inter-packet window instead of a flat 15 s: a documented
    E3600/E3800-family response spans up to four packets (one first-packet
    wait plus three 3-4 s gaps), and the flat cap could cut off the last
    packet when the first packet is late. One first-packet wait plus four
    full inter-packet windows covers that shape with headroom; the floor
    keeps the fast/unknown models bounded exactly as before.
    """
    return max(
        _COLLECT_DEADLINE_FLOOR_S,
        _PER_PACKET_TIMEOUT_S + 4 * inter_packet_s,
    )


class TcpTransport(PecronTransport):
    """Async TCP transport for the device's TTLV session.

    Observed firmware behaviour: the device may close the socket after a
    response. Reads tolerate EOF once a response packet was collected (the
    collected data is returned and the session flags stay live); EOF with
    nothing collected fails the read and clears the session, so the next
    poll reconnects and performs a fresh handshake. An EOF after a
    collected response is absorbed by the coordinator's second attempt.
    """

    def __init__(
        self,
        host: str,
        auth_key_b64: str,
        port: int = DEFAULT_PORT,
        timeout: float = 10.0,
        controls: dict | None = None,
        read_ids: list[int] | None = None,
        model: str | None = None,
    ) -> None:
        """Store the endpoint, auth key and an empty session state."""
        self.host = host
        self.port = port
        self._ident = f"{host}:{port}"
        self.auth_key = base64.b64decode(auth_key_b64)
        self.timeout = timeout
        self.controls = controls
        self.read_ids = poll_datapoint_ids() if read_ids is None else list(read_ids)
        self.model = model

        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._iv: bytes | None = None
        self._encrypted = False
        # pktID counter: starts at 1000 and wraps at 65535 into the 16-bit
        # wire field. Deliberately wider than the protocol's 16-bit counter,
        # which resets when its signed value overflows at 32767
        # (the packet-id counter); read responses are matched by command
        # and framing (write results are matched by the echoed pktID in
        # _await_write_result), so the wider range is harmless.
        self._packet_id = 999
        self._lock = asyncio.Lock()
        self._first_read_done = False
        # Persistent stream-reassembly state (cleared on disconnect).
        self._rx_raw = b""
        self._rx_unstuffed = bytearray()
        self._pending_frames: list[bytes] = []
        # Session-level echo learning for write results: True once a 28726
        # echoed the request pktID in this session (strict matching from
        # then on), while `_write_no_echo_warned` logs the shape-only
        # fallback once per session. Both reset with the session.
        self._write_pid_echo_seen = False
        self._write_no_echo_warned = False
        # True once the most recent _send_raw call handed its frame to the
        # writer (before drain()). write() uses it to tell a pre-send link
        # failure apart from a drain failure after the frame was handed
        # off: only the former is safe to retry.
        self._send_handed_off = False

    @property
    @override
    def connected(self) -> bool:
        """True when the handshake succeeded and the socket is still held."""
        return self._encrypted and self._writer is not None

    def _next_pid(self) -> int:
        self._packet_id += 1
        if self._packet_id >= 65535:
            self._packet_id = 1000
        return self._packet_id

    async def _handshake(self) -> None:
        # Step 1: request random IV
        await self._send_raw(build_packet(self._next_pid(), 0x7032))
        resp_raw = await asyncio.wait_for(self._recv_packet(), timeout=self.timeout)
        resp = parse_unstuffed(resp_raw)
        if resp.get("cmd") != 0x7033:
            raise TransportError(f"Expected 0x7033, got 0x{resp.get('cmd', 0):04x}")

        fields = parse_fields(resp["payload"])
        random_str = extract_iv_from_fields(fields)
        if not random_str:
            raise TransportError("No IV in 0x7033 response")

        # Step 2: login
        login_pkt = build_packet(
            self._next_pid(), 0x7034, build_login_payload(self.auth_key, random_str)
        )
        await self._send_raw(login_pkt)
        resp_raw = await asyncio.wait_for(self._recv_packet(), timeout=self.timeout)
        resp = parse_unstuffed(resp_raw)
        if resp.get("cmd") != 0x7035:
            raise TransportError(
                f"Login failed — expected 0x7035, got 0x{resp.get('cmd', 0):04x}"
            )

        fields = parse_fields(resp["payload"])
        # Login result: only the id-3 NUM field. The login response parser
        # reads exactly id 3 and ignores every other item, so another numeric
        # field (e.g. a future server-time) must not fail the login. The
        # parser defaults to failure (1) when id 3 is absent.
        result = 1
        for fid, ftype, fval in fields:
            if fid == 3 and ftype == "NUM":
                result = int(fval)
        # Results 1 (fail) and 2 (unbound) are permanent credential failures
        # (TransportAuthError), not transient link failures.
        if result == 2:
            raise TransportAuthError("TCP: device is not bound (result=2)")
        if result != 0:
            raise TransportAuthError(f"Login rejected (result={result})")

        self._iv = derive_iv(random_str)
        self._encrypted = True
        _LOGGER.debug("%s: handshake complete", self._ident)

    @override
    async def disconnect(self) -> None:
        """Close the socket and clear every piece of session state.

        Serialized with read()/write() through ``_lock``: a config-flow
        suspend or shutdown must not close the writer while a poll is
        mid-exchange, and a read holding the lock finishes under its own
        timeouts before the socket closes.
        """
        async with self._lock:
            await self._disconnect_locked()

    async def _disconnect_locked(self) -> None:
        """disconnect() body; the session lock is already held."""
        self._encrypted = False
        self._iv = None
        self._first_read_done = False
        self._write_pid_echo_seen = False
        self._write_no_echo_warned = False
        self._rx_raw = b""
        self._rx_unstuffed.clear()
        self._pending_frames.clear()
        if self._writer:
            with contextlib.suppress(Exception):
                self._writer.close()
                await self._writer.wait_closed()
        self._reader = None
        self._writer = None

    async def _send_raw(self, data: bytes) -> None:
        if self._writer is None:
            raise TransportError("TCP write failed: not connected")
        self._send_handed_off = False
        self._writer.write(data)
        # Marked immediately after writer.write(): a later drain() failure
        # does not prove the frame never reached the socket, so the write
        # path must treat it as an unconfirmed write, not retry it.
        self._send_handed_off = True
        await self._writer.drain()
        _LOGGER.debug("%s: wrote %d bytes: %s", self._ident, len(data), data.hex())

    async def _recv_packet(self) -> bytes:
        """Read one complete (checksum-verified, unstuffed) frame.

        The wire stream is byte-stuffed (0xAA 0x55 pairs), so a frame
        occupies more raw bytes than its unstuffed length; frames are
        reassembled through the shared stream machinery (protocol/report.py)
        instead of counting raw bytes. Extra frames extracted from one chunk
        are parked in ``_pending_frames`` so nothing is lost between calls.

        Callers own the deadline by wrapping this coroutine in
        ``asyncio.wait_for``: reads use different timeouts for the first
        packet and the silence window, so the timeout stays out of the
        frame-assembly loop.

        Response matching is deliberately by command/framing, not by the
        echoed pktID ground truth documents: only
        one request is in flight per session (read()/write() hold ``_lock``)
        and the firmware interleaves device-initiated frames, so requiring a
        pktID match could drop valid telemetry; a late response is bounded
        by the read's silence window and the next read drains stale frames.
        This applies to read responses only — cmd-28726 write results are
        matched by the echoed pktID in ``_await_write_result``.
        """
        if self._reader is None:
            raise TransportError("Not connected: no active socket")
        while True:
            if self._pending_frames:
                frame = self._pending_frames.pop(0)
                if verify_frame(frame):
                    _LOGGER.debug(
                        "%s: received %d bytes: %s",
                        self._ident, len(frame), frame.hex(),
                    )
                    return frame
                _LOGGER.debug(
                    "%s: dropping frame with bad checksum (%d bytes): %s",
                    self._ident,
                    len(frame),
                    frame.hex(),
                )
                continue
            chunk = await self._reader.read(4096)
            if not chunk:
                raise TransportError("Connection closed")
            data = self._rx_raw + chunk
            unstuffed, consumed = unstuff_increment(data)
            self._rx_raw = data[consumed:]
            self._rx_unstuffed += unstuffed
            self._pending_frames.extend(extract_frames(self._rx_unstuffed))
            if held_aa_completes_frame(self._rx_unstuffed, self._rx_raw):
                # The held-back 0xAA is the final byte of the frame just
                # extracted around (frames are length-delimited), not the
                # start of a stuffed pair — flush it so the frame is served
                # without waiting for another packet.
                self._rx_unstuffed += self._rx_raw
                self._rx_raw = b""
                self._pending_frames.extend(extract_frames(self._rx_unstuffed))

    @override
    async def read(self) -> dict:
        """Send a read command and return the decoded kv dict."""
        if not self.connected:
            raise TransportError("Not connected")
        async with self._lock:
            try:
                return await self._do_read()
            except asyncio.CancelledError:
                # HA is shutting down or reloading — close the socket, not
                # just the session flags: a read cancelled mid-flight would
                # otherwise leak the connection until the next connect or
                # disconnect. _disconnect_locked is awaited with the session
                # lock already held by this read(), so no other I/O races it.
                with contextlib.suppress(Exception):
                    await self._disconnect_locked()
                raise
            except TransportError:
                # The session ended mid-read (link drop, or the firmware
                # closed the socket after the response). Close it now rather
                # than leaving the writer open until the next connect: EOF
                # after a collected response is handled inside
                # _collect_data_packets and never reaches here, so this
                # branch is always a dead session.
                with contextlib.suppress(Exception):
                    await self._disconnect_locked()
                raise
            except Exception as exc:
                # An unexpected read failure leaves the session state
                # unknown; close it like the other failure branches.
                with contextlib.suppress(Exception):
                    await self._disconnect_locked()
                raise TransportError(f"Read failed: {exc}") from exc

    def _read_packet(self) -> bytes:
        """Frame the cmd-17 poll with the session-encrypted id list.

        Ground truth: after login the session encryption step encrypts every
        non-empty payload while ``encryptSwitch`` is open, and cmd 17 is
        built through the same encoder (``encodeReadPayloadToBuffer``).
        Sending the id list in clear would be discarded by protocol-conformant
        firmware; only the pre-login handshake frames stay plaintext.
        """
        return encrypt_packet(
            self._next_pid(),
            CMD_READ,
            self.auth_key,
            cast(bytes, self._iv),
            build_read_payload(self.read_ids),
        )

    def _reset_rx_stream(self) -> None:
        """Drop reassembly state before a new request is sent.

        A timed-out or partly-consumed previous response can leave bytes in
        the raw/unstuffed buffers; parsing them as part of the next response
        would misattribute or swallow it. ``_pending_frames`` from a previous
        read are stale by definition here (the new request has not been sent
        yet), so they are dropped too.

        Bytes still buffered inside the ``StreamReader`` cannot be inspected
        through a public API; a stale partial frame there is aligned away by
        ``extract_frames``' ``AA AA`` resync and ``verify_frame``'s checksum
        check on the next read, so no private-attribute drain is needed.
        """
        if self._pending_frames or self._rx_unstuffed or self._rx_raw:
            _LOGGER.debug(
                "%s: dropping stale stream state before a new request",
                self._ident,
            )
        self._rx_raw = b""
        self._rx_unstuffed.clear()
        self._pending_frames.clear()

    async def _do_read(self) -> dict:
        # Brief delay after handshake — some firmware drops the connection if a
        # read arrives too fast. Only wait on the first read after each connect.
        if not self._first_read_done:
            await asyncio.sleep(0.5)
            self._first_read_done = True

        self._reset_rx_stream()
        await self._send_raw(self._read_packet())
        all_fields = await self._collect_data_packets()

        if not all_fields:
            # Device sometimes needs a moment to prepare data — retry once.
            _LOGGER.debug(
                "%s: no fields on first read — retrying in 1 s", self._ident
            )
            await asyncio.sleep(1.0)
            self._reset_rx_stream()
            await self._send_raw(self._read_packet())
            all_fields = await self._collect_data_packets()

        if not all_fields:
            _LOGGER.debug(
                "%s: no fields in read (even after retry)", self._ident
            )
            return {}

        return fields_to_kv(all_fields, controls=self.controls)

    async def _collect_data_packets(self) -> list:
        """Collect response packets after a read command has been sent.

        Both 0x0012 and 0x0014 must be parsed: 0x0012 is normally a bare ACK,
        but E1000LFP firmware sends telemetry as 0x0012 packets with an
        encrypted payload. Skipping 0x0012 entirely drops E1000LFP telemetry.

        The first packet may take up to ``_PER_PACKET_TIMEOUT_S``; once any
        packet arrived the loop waits the model's inter-packet window
        (``inter_packet_timeout``) for the next one — 5 s for E3600/E3800
        family firmware, which sends its extra telemetry packets 3-4 s
        apart, and the fast 0.5 s window for the models documented as
        single-packet. Some firmware closes the socket right
        after the response (observed behaviour), so EOF after at least one
        complete frame returns the collected fields — even when that frame
        was a skipped write result, which still leaves the collection empty
        and triggers the caller's retry. EOF before any frame is a real
        failure and propagates. The overall loop is additionally
        capped by ``_collect_deadline(silence)`` so a device streaming
        faster than the silence window cannot keep the poll alive forever.
        """
        all_fields: list = []
        # "a frame arrived" (EOF tolerance) is deliberately separate from
        # "data received" (first-packet timeout selection): a lone skipped
        # 28726 must not count as received read data, but EOF right after
        # it is still a normal end of response, exactly like before.
        frame_seen = False
        received = False
        silence = inter_packet_timeout(self.model)
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _collect_deadline(silence)
        # Loop until the silence window, EOF, the absolute deadline or a
        # non-data command — a fixed frame cap would park the tail of a long
        # response in _pending_frames and misattribute it to the next read.
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            timeout = min(
                silence if received else _PER_PACKET_TIMEOUT_S, remaining
            )
            try:
                resp_raw = await asyncio.wait_for(
                    self._recv_packet(), timeout=timeout
                )
            except TimeoutError:
                break
            except TransportError:
                if not frame_seen:
                    raise
                # Socket closed after a frame — collected data is valid, and
                # a lone skipped 28726 returns [] so the caller retries.
                break
            frame_seen = True
            resp = parse_unstuffed(resp_raw)
            cmd = resp.get("cmd", 0)
            if cmd == CMD_WRITE_RESULT:
                # A write result interleaved with telemetry is not a read
                # terminator: it belongs to a serialized write (reads and
                # writes share ``_lock``), so it can only be a late result
                # for an earlier write. It is also not received read data:
                # counting it would cut the next wait from the first-packet
                # timeout down to the fast-model silence window.
                continue
            received = True
            payload = resp.get("payload", b"")
            if cmd in (0x0012, 0x0014):
                if not payload or len(payload) < 16 or self._iv is None:
                    continue
                try:
                    decrypted = aes_decrypt(self.auth_key, self._iv, payload)
                    all_fields.extend(parse_fields(decrypted))
                except (ValueError, struct.error):
                    # Some firmware sends unencrypted payloads.
                    with contextlib.suppress(ValueError, struct.error):
                        all_fields.extend(parse_fields(payload))
            else:
                break
        return all_fields

    @override
    async def write(self, data_point_id: int, value: int, ctrl_type: str) -> None:
        """Send a datapoint write (BOOL/ENUM), reconnecting once if needed."""
        async with self._lock:
            for attempt in (1, 2):
                if not self.connected:
                    try:
                        await self._connect_locked()
                    except TransportError as exc:
                        raise TransportError(
                            "Write failed: device unreachable"
                        ) from exc
                try:
                    await self._do_write(data_point_id, value, ctrl_type)
                except asyncio.CancelledError:
                    # Mirror read(): a write cancelled mid-flight (HA
                    # shutdown/reload, config-flow timeout) closes the
                    # socket instead of leaking it.
                    with contextlib.suppress(Exception):
                        await self._disconnect_locked()
                    raise
                except (WriteAckTimeoutError, WriteRejectedError):
                    # The write frame was delivered and the device either
                    # rejected it or stayed silent: never retry
                    # automatically (a retry could apply the write twice).
                    # Close the session like any other write failure so the
                    # caller's read-back verification reconnects with a
                    # fresh handshake, and keep the typed error intact for
                    # the entity layer's fallback decision.
                    await self._disconnect_locked()
                    raise
                except (ConnectionError, OSError) as exc:
                    # The socket died before the write frame was handed to
                    # the transport (an error during the result wait is
                    # already converted to WriteAckTimeoutError inside
                    # _await_write_result, and writer.write() is the only
                    # hand-off point). Close the socket now so the firmware
                    # slot is released immediately, then retry once on a
                    # fresh connection. A drain() failure after the hand-off
                    # must never be retried: the device may have received
                    # the frame, so the write is unconfirmed instead.
                    handed_off = self._send_handed_off
                    await self._disconnect_locked()
                    if handed_off:
                        raise WriteAckTimeoutError(
                            f"write frame handed to the transport but not "
                            f"flushed ({exc})"
                        ) from exc
                    if attempt == 2:
                        raise TransportError(f"Write failed: {exc}") from exc
                except Exception as exc:
                    # Same immediate release for any other write failure.
                    await self._disconnect_locked()
                    raise TransportError(f"Write failed: {exc}") from exc
                else:
                    return

    async def _connect_locked(self) -> None:
        """Connect (lock already held)."""
        await self._disconnect_locked()
        try:
            self._reader, self._writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port),
                timeout=self.timeout,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            raise TransportError(f"TCP connect failed: {exc}") from exc

        try:
            await self._handshake()
        except asyncio.CancelledError:
            # A cancelled (shutdown/reload, config-flow timeout) handshake
            # must release the freshly opened socket: CancelledError is a
            # BaseException, so the old TransportError-only handler let it
            # escape and leaked the writer until process exit. read() and
            # write() already close on cancellation; this mirrors them.
            await self._disconnect_locked()
            raise
        except TransportError:
            # Handshake-domain failures (wrong IV/login frame, EOF, rejected
            # credentials) are already typed; preserve them as-is so
            # TransportAuthError keeps triggering the reauth flow.
            await self._disconnect_locked()
            raise
        except Exception as exc:
            # A built-in TimeoutError from the two step wait_for guards (host
            # accepts TCP but never answers) or any other OS/socket error
            # must surface as TransportError: the coordinator only retries,
            # fails over and records link quality for domain errors, and the
            # entity translation path only maps TransportError.
            await self._disconnect_locked()
            raise TransportError(f"TCP handshake failed: {exc}") from exc

    # connect() wraps the locked connect for external callers.
    @override
    async def connect(self) -> None:
        """Establish the socket and perform the handshake."""
        async with self._lock:
            await self._connect_locked()

    async def _do_write(self, data_point_id: int, value: int, ctrl_type: str) -> None:
        ctrl_type = ctrl_type.upper()
        if ctrl_type == "BOOL":
            raw_payload = struct.pack(">H", (data_point_id << 3) | (1 if value else 0))
        else:
            # ENUM writes use the protocol's numeric type-2 value encoding:
            # the type-2 value encoder → the enum value encoder
            # → the numeric encoder emits [(sign<<7)|(len-1)] + magnitude, e.g.
            # index 3 → ``00 03`` and index 0 → ``00 00`` — not a bare byte.
            raw_payload = encode_num_item(data_point_id, value)

        pid = self._next_pid()
        pkt = encrypt_packet(
            pid,
            CMD_WRITE,
            self.auth_key,
            cast(bytes, self._iv),
            raw_payload,
        )
        # A timed-out previous response can leave frames parked in the
        # reassembly buffers; the write result must not be confused with
        # one of them (including a stale 28726 from an earlier write).
        self._reset_rx_stream()
        await self._send_raw(pkt)
        await self._await_write_result(pid)

    async def _await_write_result(self, expected_pid: int) -> None:
        """Wait for the device's cmd-28726 result of the write just sent.

        The protocol's write-result parser accepts a write only after a
        28726 frame carrying exactly the single NUM success field (id 1,
        value 0) **for the request's pktID** and allows 30 s before the
        values are re-sent through the cloud; here the wait is bounded by
        WRITE_ACK_TIMEOUT_S. The pktID echo is assumed from the protocol's
        write-result behavior — no captured 28726
        frame verifies what the firmware echoes — so a result for another
        pktID (a late answer to a previous, timed-out write) is ignored
        while waiting, but when the deadline expires without a single
        pktID match ever seen in this session and the latest mismatched
        28726 seen during this wait was a success shape, that shape is
        accepted as a tentative confirmation (the firmware does not echo
        pktIDs); a later mismatched rejection clears the candidate so a
        stale success can never mask this write's own rejection. Once any
        result echoed a pktID, strict matching applies for the rest of the
        session so stale results cannot confirm or reject. Frames of other
        commands (settings reports, pushes, heartbeats) are ignored while
        waiting — the firmware interleaves them with the result.

        Raises:
            WriteAckTimeoutError: no matching 28726 result within the
                window, or the socket died before one arrived. The write is
                unconfirmed, not failed.
            WriteRejectedError: a matching 28726 frame whose payload is not
                the success shape — the device explicitly rejected the
                write.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + WRITE_ACK_TIMEOUT_S
        tentative_success = False
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            try:
                resp_raw = await asyncio.wait_for(
                    self._recv_packet(), timeout=remaining
                )
            except TimeoutError:
                break
            except TransportError as exc:
                # EOF or a desynced stream while waiting: the frame was
                # sent, so this is an unconfirmed write, not a rejection.
                raise WriteAckTimeoutError(
                    f"no 28726 write result ({exc})"
                ) from exc
            except (ConnectionError, OSError) as exc:
                # The write frame was already sent: a connection error
                # during the wait is unconfirmed, never retried (a retry
                # would deliver the write twice).
                raise WriteAckTimeoutError(
                    f"no 28726 write result ({exc})"
                ) from exc
            resp = parse_unstuffed(resp_raw)
            cmd = resp.get("cmd", 0)
            if cmd != CMD_WRITE_RESULT:
                continue
            success = parse_write_result(
                cmd, self._decrypt_write_result(resp.get("payload", b""))
            )
            if resp.get("packet_id") != expected_pid:
                # A result for another pktID must not decide this write. It
                # only updates the no-echo fallback candidate: the latest
                # mismatched shape wins, so a success shape sets the
                # tentative candidate while a rejection shape clears it. A
                # stale success therefore cannot mask this write's own later
                # rejection; the deadline then yields WriteAckTimeoutError
                # (unconfirmed), never a false success.
                tentative_success = bool(success)
                _LOGGER.debug(
                    "%s: ignoring 28726 for pktID %s while waiting for %s "
                    "(late result of an earlier write)",
                    self._ident,
                    resp.get("packet_id"),
                    expected_pid,
                )
                continue
            # A pktID match is decisive and proves this session echoes.
            self._write_pid_echo_seen = True
            if success:
                return
            raise WriteRejectedError("device rejected the write (28726 result)")
        if tentative_success and not self._write_pid_echo_seen:
            self._accept_shape_only_result()
            return
        raise WriteAckTimeoutError(
            f"no 28726 write result within {WRITE_ACK_TIMEOUT_S:g}s"
        )

    def _accept_shape_only_result(self) -> None:
        """Tentatively confirm a shape-only success on a non-echoing session.

        A 28726 success shape arrived during the wait but no result of this
        session has ever echoed the request pktID, so the firmware does not
        echo pktIDs and the shape is the only correlation available. The
        warning is logged once per session; read-back verification remains
        the entity layer's oracle.
        """
        if not self._write_no_echo_warned:
            self._write_no_echo_warned = True
            _LOGGER.warning(
                "%s: firmware does not echo pktIDs; accepting 28726 by shape "
                "for this session",
                self._ident,
            )

    def _decrypt_write_result(self, payload: bytes) -> bytes:
        """Decrypt a 28726 payload, tolerating unencrypted firmware.

        The session is encrypted after login, so the result is normally
        AES-CBC; the poll path already tolerates firmware that leaves
        payloads in clear, and the result parser must not fail on such a
        frame (it would look like a rejection).
        """
        if not payload or self._iv is None:
            return payload
        try:
            return aes_decrypt(self.auth_key, self._iv, payload)
        except (ValueError, struct.error):
            return payload
