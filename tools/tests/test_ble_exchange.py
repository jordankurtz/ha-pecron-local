"""Raw ``QuecClient`` session mechanics against a fake GATT transport.

No hardware: the client's own frame reassembly, pktID matching, tolerant
command filtering, session decryption, handshake/login and auto-response
code paths run against an in-process transport double that records writes
and scripts notifications. This is where "match the echoed pktID first,
accept a single tolerated-command frame with a different pktID as a
fallback" (``ble.QuecClient`` docstring) is actually exercised.
"""
from collections.abc import Callable
import re
import time
from typing import Any, cast
import unittest

from pecron_provision import ble
from pecron_provision.ble import QuecClient
from pecron_provision.const import BLE_CHAR_UUID
from pecron_provision.protocol import (
    aes_decrypt,
    aes_encrypt,
    build_packet,
    derive_iv,
    encode_num_item,
    parse_fields,
    parse_unstuffed,
    unstuff_batch,
)
from pecron_provision.protocol.report import encode_bytes_item

ADDRESS = "AA:BB:CC:DD:EE:FF"
RAW = bytes.fromhex("00112233445566778899aabbccddeeff")
RANDOM = "abcdefghijklmnop"

CMD_IV_REQUEST = 28722
CMD_IV_RESPONSE = 28723
CMD_LOGIN = 28724
CMD_LOGIN_RESPONSE = 28725
CMD_BIND = 28695
CMD_BIND_RESPONSE = 28696
CMD_STATUS = 28692
CMD_HEARTBEAT_PING = 28727
CMD_HEARTBEAT_CONFIG = 28729
CMD_DATA_REPORT = 28773
CMD_DATA_REPORT_ACK = 28774
CMD_TIME_SYNC = 28768
CMD_TIME_SYNC_ACK = 28769


class FakeGattTransport:
    """Minimal ``BleakClient`` double: records writes, runs a responder."""

    def __init__(self) -> None:
        """Start connected with a large MTU and no scripted responder."""
        self.is_connected = True
        self.mtu_size = 2048
        self.writes: list[bytes] = []
        self.responder: Callable[[bytes], None] | None = None
        self.write_error: Exception | None = None

    async def write_gatt_char(
        self, characteristic: str, data: bytes, response: bool = True
    ) -> None:
        """Record one outgoing chunk and let the responder script a reply."""
        del response
        assert characteristic == BLE_CHAR_UUID
        chunk = bytes(data)
        self.writes.append(chunk)
        if self.write_error is not None:
            raise self.write_error
        if self.responder is not None:
            self.responder(chunk)

    async def disconnect(self) -> None:
        """Mark the link down."""
        self.is_connected = False


def frame_cmd(frame: bytes) -> int:
    """Return the command id of a stuffed frame."""
    return int(parse_unstuffed(bytes(unstuff_batch(frame)))["cmd"])


class ExchangeCase(unittest.IsolatedAsyncioTestCase):
    """Shared setup for the client-level exchange tests."""

    def make_client(self) -> tuple[QuecClient, FakeGattTransport]:
        """Build a QuecClient wired to a recording GATT double."""
        client = QuecClient(ADDRESS)
        transport = FakeGattTransport()
        client._client = cast(Any, transport)
        return client, transport

    def reply(
        self,
        client: QuecClient,
        written: bytes,
        cmd: int,
        payload: bytes = b"",
        *,
        packet_id_offset: int = 0,
    ) -> None:
        """Enqueue a frame that echoes (or offsets) the request's pktID."""
        parsed = parse_unstuffed(bytes(unstuff_batch(written)))
        client._queue.put_nowait(
            build_packet(parsed["packet_id"] + packet_id_offset, cmd, payload)
        )


class PktIdMatching(ExchangeCase):
    """Replies are matched by echoed pktID with a tolerant command filter."""

    async def test_request_without_a_connection_raises(self) -> None:
        """A disconnected client refuses to send."""
        client = QuecClient(ADDRESS)
        with self.assertRaises(ble.BleToolError):
            await client.request(CMD_BIND, timeout=0.01)

    async def test_matching_pkt_id_and_tolerated_command_is_returned(self) -> None:
        """28690 and 28696 are both accepted reply ids for a 28695 request."""
        client, transport = self.make_client()

        def responder(written: bytes) -> None:
            self.reply(client, written, 28690, bytes.fromhex("000a0000"))

        transport.responder = responder
        response = await client.request(
            CMD_BIND, timeout=0.5, accept_cmds={28690, 28696}
        )
        sent = parse_unstuffed(bytes(unstuff_batch(transport.writes[0])))
        assert response.cmd == 28690
        assert response.packet_id == sent["packet_id"]
        assert response.fields == [(1, "NUM", 0)]

    async def test_unaccepted_commands_are_observed_but_skipped(self) -> None:
        """A 28692 status frame is observed, then the real reply is used."""
        client, transport = self.make_client()
        observed: list[int] = []

        def responder(written: bytes) -> None:
            self.reply(client, written, CMD_STATUS, encode_num_item(10, 16))
            self.reply(client, written, CMD_BIND_RESPONSE, b"\x00\x21")

        transport.responder = responder
        response = await client.request(
            CMD_BIND,
            timeout=0.5,
            accept_cmds={28690, CMD_BIND_RESPONSE},
            observe=lambda frame: observed.append(frame.cmd),
        )
        assert response.cmd == CMD_BIND_RESPONSE
        # Every received frame is observed, including the accepted one.
        assert observed == [CMD_STATUS, CMD_BIND_RESPONSE]

    async def test_single_mismatched_pkt_id_is_accepted_with_a_warning(self) -> None:
        """One tolerated-command frame with another pktID is the fallback."""
        client, transport = self.make_client()
        transport.responder = lambda written: self.reply(
            client, written, 28690, bytes.fromhex("000a0000"), packet_id_offset=1
        )
        with self.assertLogs("pecron_provision.ble", level="WARNING") as logs:
            response = await client.request(
                CMD_BIND, timeout=0.05, accept_cmds={28690}
            )
        assert response.cmd == 28690
        assert any("pktID mismatch" in line for line in logs.output)

    async def test_two_mismatched_pkt_ids_time_out(self) -> None:
        """More than one unmatched candidate is ambiguous, not accepted."""
        client, transport = self.make_client()

        def responder(written: bytes) -> None:
            self.reply(client, written, 28690, b"", packet_id_offset=1)
            self.reply(client, written, 28690, b"", packet_id_offset=2)

        transport.responder = responder
        with self.assertRaises(ble.BleTimeoutError):
            await client.request(CMD_BIND, timeout=0.05, accept_cmds={28690})

    async def test_timeout_names_the_commands_observed(self) -> None:
        """The timeout error lists the commands seen while waiting."""
        client, transport = self.make_client()
        transport.responder = lambda written: self.reply(
            client, written, CMD_STATUS, encode_num_item(10, 16)
        )
        with self.assertRaisesRegex(ble.BleTimeoutError, "28692"):
            await client.request(CMD_BIND, timeout=0.05, accept_cmds={28690})

    async def test_ble_write_failure_becomes_a_tool_error(self) -> None:
        """An OSError from the GATT write is wrapped in BleToolError."""
        client, transport = self.make_client()
        transport.write_error = OSError("adapter gone")
        with self.assertRaises(ble.BleToolError):
            await client.request(CMD_BIND, timeout=0.05)

    async def test_bad_checksum_frames_are_dropped_without_dumping_them(self) -> None:
        """The debug log names the drop but never the frame bytes.

        A corrupted frame can carry the plaintext credential; --verbose
        must not leak it (regression for ``frame.hex()`` in the drop log).
        """
        client, _transport = self.make_client()
        frame = bytearray(build_packet(3, CMD_BIND_RESPONSE, RAW))
        frame[4] ^= 0xFF
        with self.assertLogs("pecron_provision.ble", level="DEBUG") as logs:
            responses = client._feed(bytes(frame))
        assert responses == []
        assert any("bad checksum" in line for line in logs.output)
        joined = "\n".join(logs.output)
        assert RAW.hex() not in joined
        assert str(RAW) not in joined

    async def test_writes_are_chunked_at_mtu_minus_three(self) -> None:
        """The 23-byte default MTU chunks writes to 20 bytes (protocol behavior).

        Evidence: the GATT write chunking rule in the protocol, per
        the vendored ``_write_frame`` docstring.
        """
        client, transport = self.make_client()
        transport.mtu_size = 23
        with self.assertRaises(ble.BleTimeoutError):
            await client.request(CMD_BIND, b"\x00" * 50, timeout=0.01)
        assert len(transport.writes) >= 2
        assert all(len(chunk) == 20 for chunk in transport.writes[:-1])


class SessionCrypto(ExchangeCase):
    """Session encryption, handshake and login results."""

    async def test_authenticated_replies_are_decrypted(self) -> None:
        """With a session key the payload is AES-decrypted and flagged."""
        client, transport = self.make_client()
        client._session_key = bytes(range(16))
        client._iv = derive_iv(RANDOM)

        def responder(written: bytes) -> None:
            payload = aes_encrypt(
                client._session_key or b"", client._iv or b"", encode_num_item(3, 0)
            )
            self.reply(client, written, CMD_LOGIN_RESPONSE, payload)

        transport.responder = responder
        response = await client.request(
            CMD_LOGIN, timeout=0.5, accept_cmds={CMD_LOGIN_RESPONSE}
        )
        assert response.encrypted is True
        assert response.fields == [(3, "NUM", 0)]

    async def test_plaintext_reply_on_a_session_survives(self) -> None:
        """A plaintext status frame on an encrypted session is not decrypted."""
        client, transport = self.make_client()
        client._session_key = bytes(range(16))
        client._iv = derive_iv(RANDOM)
        transport.responder = lambda written: self.reply(
            client, written, CMD_STATUS, encode_num_item(10, 16)
        )
        response = await client.request(
            CMD_STATUS, timeout=0.5, accept_cmds={CMD_STATUS}
        )
        assert response.encrypted is False
        assert response.fields == [(10, "NUM", 16)]

    async def test_handshake_random_extracts_the_id1_string(self) -> None:
        """28722 -> 28723 returns the device's random id1 BYTES string."""
        client, transport = self.make_client()
        transport.responder = lambda written: self.reply(
            client, written, CMD_IV_RESPONSE, encode_bytes_item(1, RANDOM.encode())
        )
        assert await client.handshake_random(timeout=0.5) == RANDOM

    async def test_login_success_sets_the_session_and_iv(self) -> None:
        """Result 0 authenticates with the binding code as the AES key."""
        client, transport = self.make_client()

        def responder(written: bytes) -> None:
            cmd = frame_cmd(written)
            if cmd == CMD_IV_REQUEST:
                self.reply(
                    client,
                    written,
                    CMD_IV_RESPONSE,
                    encode_bytes_item(1, RANDOM.encode()),
                )
            elif cmd == CMD_LOGIN:
                self.reply(client, written, CMD_LOGIN_RESPONSE, encode_num_item(3, 0))

        transport.responder = responder
        result = await client.login(RAW, timeout=0.5)
        assert result == 0
        assert client.authenticated
        assert client._session_key == RAW
        assert client._iv == derive_iv(RANDOM)
        await client.disconnect()
        assert not transport.is_connected

    async def _assert_login_result_raises(self, result: int, message: str) -> None:
        """Run a login whose device reply carries the given id3 result."""
        client, transport = self.make_client()

        def responder(written: bytes) -> None:
            cmd = frame_cmd(written)
            if cmd == CMD_IV_REQUEST:
                self.reply(
                    client,
                    written,
                    CMD_IV_RESPONSE,
                    encode_bytes_item(1, RANDOM.encode()),
                )
            elif cmd == CMD_LOGIN:
                self.reply(
                    client, written, CMD_LOGIN_RESPONSE, encode_num_item(3, result)
                )

        transport.responder = responder
        with self.assertRaisesRegex(ble.BleAuthError, message):
            await client.login(RAW, timeout=0.5)
        assert not client.authenticated

    async def test_login_unbound_and_rejected_results_raise(self) -> None:
        """Result 2 is "not bound"; any other non-zero result is rejected."""
        await self._assert_login_result_raises(2, "not bound")
        await self._assert_login_result_raises(1, "rejected")

    def test_derive_iv_pads_with_zeros_and_truncates(self) -> None:
        """The IV is the random string padded with NULs or cut to 16 bytes.

        Evidence: the protocol passes the random string to
        the session setup as a 16-byte IV; the vendored
        ``derive_iv`` is defensive about other lengths.
        """
        assert derive_iv("short") == b"short" + b"\x00" * 11
        assert derive_iv("0123456789abcdefEXTRA") == b"0123456789abcdef"


class Heartbeat(ExchangeCase):
    """The protocol's 28729 config and the quiet-window ping skip."""

    async def test_login_sends_the_28729_heartbeat_config_once(self) -> None:
        """protocol ``heartbeat setup`` arms the link with 28729 {30, 1}.

        Evidence: the heartbeat config. The config
        is encrypted once the session key exists, so the device-side
        payload reads back as ``id1 == 30, id2 == 1``.
        """
        client, transport = self.make_client()

        def responder(written: bytes) -> None:
            cmd = frame_cmd(written)
            if cmd == CMD_IV_REQUEST:
                self.reply(
                    client,
                    written,
                    CMD_IV_RESPONSE,
                    encode_bytes_item(1, RANDOM.encode()),
                )
            elif cmd == CMD_LOGIN:
                self.reply(client, written, CMD_LOGIN_RESPONSE, encode_num_item(3, 0))

        transport.responder = responder
        assert await client.login(RAW, timeout=0.5) == 0
        commands = [frame_cmd(frame) for frame in transport.writes]
        assert commands == [CMD_IV_REQUEST, CMD_LOGIN, CMD_HEARTBEAT_CONFIG]
        config = parse_unstuffed(bytes(unstuff_batch(transport.writes[2])))
        plaintext = aes_decrypt(
            client._session_key or b"", client._iv or b"", config["payload"]
        )
        assert parse_fields(plaintext) == [(1, "NUM", 30), (2, "NUM", 1)]
        await client.disconnect()

    async def test_heartbeat_config_failure_is_non_fatal(self) -> None:
        """A failed 28729 write must not fail the login."""
        client, transport = self.make_client()

        def responder(written: bytes) -> None:
            cmd = frame_cmd(written)
            if cmd == CMD_IV_REQUEST:
                self.reply(
                    client,
                    written,
                    CMD_IV_RESPONSE,
                    encode_bytes_item(1, RANDOM.encode()),
                )
            elif cmd == CMD_LOGIN:
                self.reply(client, written, CMD_LOGIN_RESPONSE, encode_num_item(3, 0))
                transport.write_error = OSError("link dropped")

        transport.responder = responder
        assert await client.login(RAW, timeout=0.5) == 0
        assert client.authenticated
        await client.disconnect()

    async def test_heartbeat_tick_skips_a_recent_write(self) -> None:
        """28727 is skipped inside the 2.5 s quiet window, sent after it.

        Evidence: integration transport ``_heartbeat_loop``
        (``HEARTBEAT_QUIET_S``); the protocol only arms the device side.
        """
        client, transport = self.make_client()
        client._last_write_time = time.monotonic()
        await client._heartbeat_tick()
        assert transport.writes == []
        client._last_write_time = time.monotonic() - ble.HEARTBEAT_QUIET_S - 1.0
        await client._heartbeat_tick()
        assert [frame_cmd(frame) for frame in transport.writes] == [
            CMD_HEARTBEAT_PING
        ]


class AutoResponses(ExchangeCase):
    """Device pushes are ACKed and time-sync requests answered."""

    async def test_data_report_and_time_sync_get_auto_answers(self) -> None:
        """28773 -> 28774 ACK; 28768 -> encrypted 28769 answer."""
        client, transport = self.make_client()
        client._session_key = bytes(range(16))
        client._iv = derive_iv(RANDOM)

        def responder(written: bytes) -> None:
            parsed = parse_unstuffed(bytes(unstuff_batch(written)))
            if parsed["cmd"] != CMD_BIND:
                return
            pid = parsed["packet_id"]
            client._queue.put_nowait(build_packet(pid, CMD_DATA_REPORT))
            client._queue.put_nowait(build_packet(pid, CMD_TIME_SYNC))
            client._queue.put_nowait(
                build_packet(pid, CMD_BIND_RESPONSE, bytes.fromhex("000a0000"))
            )

        transport.responder = responder
        response = await client.request(
            CMD_BIND, timeout=0.5, accept_cmds={CMD_BIND_RESPONSE}
        )
        assert response.cmd == CMD_BIND_RESPONSE
        commands = [frame_cmd(frame) for frame in transport.writes]
        assert commands == [CMD_BIND, CMD_DATA_REPORT_ACK, CMD_TIME_SYNC_ACK]
        parsed = parse_unstuffed(bytes(unstuff_batch(transport.writes[2])))
        plaintext = aes_decrypt(
            client._session_key or b"", client._iv or b"", parsed["payload"]
        )
        fields = parse_fields(plaintext)
        assert fields[0][0] == 1 and fields[0][1] == "NUM"
        assert fields[1][0] == 2 and fields[1][1] == "BYTES"
        assert re.fullmatch(r"[+-]\d{2}:\d{2}", fields[1][2].decode())


if __name__ == "__main__":
    unittest.main()
