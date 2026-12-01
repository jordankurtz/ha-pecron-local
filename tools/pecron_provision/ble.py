"""Standalone BLE client for Pecron/Quectel provisioning (bleak only).

This is NOT the integration's transport: it has no Home Assistant and no
ESPHome-proxy support, because an out-of-band recovery tool must work with
a plain local Bluetooth adapter on a machine that has no HA running.

Session mechanics (handshake, framing, chunked writes) are vendored from
the integration's protocol transport; the provisioning-specific
request/response plumbing (echoed pktID matching, tolerant command-id
filtering, observed status frames) is new for this tool.

EXPERIMENTAL: never validated against live hardware from this tool.
"""
import asyncio
from collections.abc import Callable, Iterable
import contextlib
from dataclasses import dataclass, field as dataclass_field
from datetime import datetime
import logging
import time
from typing import Self

from bleak import BleakClient, BleakScanner
from bleak.backends.characteristic import BleakGATTCharacteristic
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData
from bleak.exc import BleakError

from .const import BLE_CHAR_UUID, BLE_COMPANY_ID, TSL_TOP
from .protocol import (
    CMD_DATA_REPORT,
    CMD_DATA_REPORT_ACK,
    CMD_HEARTBEAT_CONFIG,
    CMD_READ,
    CMD_READ_RESP,
    CMD_REPORT,
    CMD_TIME_SYNC,
    CMD_TIME_SYNC_ACK,
    CMD_WRITE,
    CMD_WRITE_RESULT,
    aes_decrypt,
    build_heartbeat_config_payload,
    build_login_payload,
    build_packet,
    build_read_payload,
    build_time_sync_payload,
    chunk_bytes,
    derive_iv,
    encode_num_item,
    encrypt_packet,
    extract_frames,
    extract_iv_from_fields,
    fields_to_kv,
    held_aa_completes_frame,
    parse_fields,
    parse_unstuffed,
    unstuff_increment,
    verify_frame,
)
from .provision import CMD_DEVICE_STATUS, parse_quec_advertisement

_LOGGER = logging.getLogger(__name__)

# Session commands for the plaintext handshake, matching the integration's
# transport/ble.py handshake.
CMD_IV_REQUEST = 28722  # 0x7032
CMD_IV_RESPONSE = 28723  # 0x7033
CMD_LOGIN = 28724  # 0x7034
CMD_LOGIN_RESPONSE = 28725  # 0x7035
CMD_HEARTBEAT_PING = 28727  # 0x7037

# Empty pings keep the GATT link alive (the device drops a silent link).
HEARTBEAT_INTERVAL_S = 27.0

# A ping is skipped when any frame was written within this window, so the
# keep-alive never collides with real traffic (integration transport
# behavior; protocol ``heartbeat setup`` only arms the device side).
HEARTBEAT_QUIET_S = 2.5

# A bind/netconfig wait may run for two minutes; the queue only buffers
# notifications until the request loop drains them, so an unbounded queue
# is fine and never drops chunks (which would corrupt frame reassembly).
_NOTIFY_QUEUE_MAX = 1024


class BleToolError(Exception):
    """Raised when the BLE session fails (connect/write/timeout)."""


class BleAuthError(BleToolError):
    """Raised when the device rejects the binding code during login."""


class BleTimeoutError(BleToolError):
    """Raised when no matching response frame arrives in time."""


@dataclass(slots=True)
class QuecAdvertisement:
    """A parsed QUEC_BLE advertisement."""

    address: str
    name: str | None
    rssi: int
    version: int
    product_key: str
    device_key: str
    status: int
    flags: int


@dataclass(slots=True)
class Response:
    """One complete, checksum-valid frame received from the device."""

    cmd: int
    packet_id: int
    payload: bytes
    raw: bytes
    fields: list[tuple] = dataclass_field(default_factory=list)
    encrypted: bool = False


async def scan_quec(timeout: float = 10.0) -> list[QuecAdvertisement]:
    """Scan for QUEC_BLE advertisements (company 0x5551 with an "EC" payload).

    The manufacturer payload is parsed with the vendored advertisement
    parser; non-Quectel advertisers are ignored. Returns one entry per
    advertising address.
    """
    discovered: dict[str, tuple[BLEDevice, AdvertisementData]] = (
        await BleakScanner.discover(timeout=timeout, return_adv=True)
    )
    found: list[QuecAdvertisement] = []
    for address, (device, advertisement) in discovered.items():
        payload = advertisement.manufacturer_data.get(BLE_COMPANY_ID)
        info = parse_quec_advertisement(payload)
        if info is None:
            continue
        found.append(
            QuecAdvertisement(
                address=address,
                name=advertisement.local_name or device.name,
                rssi=advertisement.rssi,
                version=int(info["version"]),
                product_key=str(info["product_key"]),
                device_key=str(info["device_key"]),
                status=int(info["status"]),
                flags=int(info["flags"]),
            )
        )
    return found


class QuecClient:
    """Single GATT session against one device.

    Only one request is in flight at a time. ``request`` matches a reply by
    its echoed pktID first and filters commands tolerantly (the Quectel
    protocol itself disagrees on some response ids — see ``provision``); a
    single tolerated-command frame whose pktID differs is accepted with a
    warning so devices that do not echo pktID still work.
    """

    def __init__(
        self,
        address: str,
        *,
        connect_timeout: float = 30.0,
        log: logging.Logger | None = None,
    ) -> None:
        """Store the target address; no connection is made yet."""
        self.address = address
        self._connect_timeout = connect_timeout
        self._log = log or _LOGGER
        self._client: BleakClient | None = None
        self._queue: asyncio.Queue[bytes] = asyncio.Queue(_NOTIFY_QUEUE_MAX)
        self._rx_raw = b""
        self._frame_buffer = bytearray()
        self._session_key: bytes | None = None
        self._iv: bytes | None = None
        self._packet_id = 999
        self._request_lock = asyncio.Lock()
        self._write_lock = asyncio.Lock()
        self._heartbeat_task: asyncio.Task[None] | None = None
        self._last_write_time = 0.0

    @property
    def connected(self) -> bool:
        """True while the GATT link is up and notifications are subscribed."""
        return self._client is not None and self._client.is_connected

    @property
    def authenticated(self) -> bool:
        """True once a successful login established the AES session."""
        return self._session_key is not None and self._iv is not None

    async def __aenter__(self) -> Self:
        """Connect and return this client (async context manager)."""
        await self.connect()
        return self

    async def __aexit__(self, *_exc_info: object) -> None:
        """Release the GATT link."""
        await self.disconnect()

    # ------------------------------------------------------------------
    # Connection
    # ------------------------------------------------------------------

    async def connect(self) -> None:
        """Find the device by address and open a notified GATT session."""
        device = await BleakScanner.find_device_by_address(
            self.address, timeout=self._connect_timeout
        )
        if device is None:
            raise BleToolError(
                f"{self.address}: not found — is the device awake, advertising, "
                "and not connected to another client?"
            )
        client = BleakClient(
            device,
            disconnected_callback=self._on_disconnect,
            timeout=self._connect_timeout,
        )
        try:
            await client.connect()
            await client.start_notify(BLE_CHAR_UUID, self._on_notify)
        except (BleakError, OSError, EOFError, TimeoutError, RuntimeError) as exc:
            with contextlib.suppress(BleakError, OSError, EOFError, RuntimeError):
                await client.disconnect()
            raise BleToolError(f"{self.address}: BLE connect failed: {exc}") from exc
        self._client = client
        self._session_key = None
        self._iv = None
        self._rx_raw = b""
        self._frame_buffer.clear()
        self._last_write_time = 0.0
        self._log.debug("%s: connected (mtu=%s)", self.address, client.mtu_size)

    async def disconnect(self) -> None:
        """Cancel the heartbeat and release the GATT link."""
        task, self._heartbeat_task = self._heartbeat_task, None
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        client, self._client = self._client, None
        self._session_key = None
        self._iv = None
        if client is not None:
            with contextlib.suppress(BleakError, OSError, EOFError, RuntimeError):
                await client.disconnect()

    def _on_notify(self, _characteristic: BleakGATTCharacteristic, data: bytearray) -> None:
        try:
            self._queue.put_nowait(bytes(data))
        except asyncio.QueueFull:  # pragma: no cover - defensive, request loop drains
            self._log.warning("%s: notification queue full — dropping chunk", self.address)

    def _on_disconnect(self, _client: BleakClient) -> None:
        self._log.debug("%s: disconnected", self.address)

    # ------------------------------------------------------------------
    # Frame I/O
    # ------------------------------------------------------------------

    def _next_pkt_id(self) -> int:
        self._packet_id += 1
        if self._packet_id >= 65535:
            self._packet_id = 1000
        return self._packet_id

    async def _write_frame(self, data: bytes) -> None:
        """Write one framed packet, chunked at ``mtu - 3`` (protocol behaviour)."""
        async with self._write_lock:
            client = self._client
            if client is None or not client.is_connected:
                raise BleToolError("not connected")
            mtu = client.mtu_size or 23
            try:
                for chunk in chunk_bytes(data, max(20, mtu - 3)):
                    await client.write_gatt_char(BLE_CHAR_UUID, chunk, response=True)
            except (BleakError, OSError, EOFError, RuntimeError, TimeoutError) as exc:
                raise BleToolError(f"BLE write failed: {exc}") from exc
            self._last_write_time = time.monotonic()

    def _decrypt(self, payload: bytes) -> tuple[bytes, bool]:
        if not payload or self._session_key is None or self._iv is None:
            return payload, False
        try:
            return aes_decrypt(self._session_key, self._iv, payload), True
        except ValueError:
            # Invalid PKCS7 padding: the payload was not encrypted (some
            # status/handshake frames are plaintext).
            return payload, False

    def _drain(self) -> None:
        while not self._queue.empty():
            self._queue.get_nowait()
        self._rx_raw = b""
        self._frame_buffer.clear()

    def _feed(self, chunk: bytes) -> list[Response]:
        """Reassemble complete frames from a notification chunk."""
        data = self._rx_raw + chunk
        unstuffed, consumed = unstuff_increment(data)
        self._rx_raw = data[consumed:]
        self._frame_buffer += unstuffed
        frames = extract_frames(self._frame_buffer)
        if held_aa_completes_frame(self._frame_buffer, self._rx_raw):
            self._frame_buffer += self._rx_raw
            self._rx_raw = b""
            frames += extract_frames(self._frame_buffer)
        responses: list[Response] = []
        for frame in frames:
            if not verify_frame(frame):
                # Never dump the raw frame: a corrupt frame can still carry
                # the credential or credential material (id9 family), and
                # --verbose must not defeat the masking promise.
                self._log.debug(
                    "dropping frame with bad checksum (%d bytes)", len(frame)
                )
                continue
            parsed = parse_unstuffed(frame)
            payload, encrypted = self._decrypt(parsed["payload"])
            responses.append(
                Response(
                    cmd=parsed["cmd"],
                    packet_id=parsed["packet_id"],
                    payload=payload,
                    raw=frame,
                    fields=parse_fields(payload) if payload else [],
                    encrypted=encrypted,
                )
            )
        return responses

    async def _auto_respond(self, response: Response) -> None:
        """ACK device pushes and answer time-sync requests while waiting."""
        try:
            if response.cmd == CMD_DATA_REPORT:
                await self._write_frame(
                    build_packet(self._next_pkt_id(), CMD_DATA_REPORT_ACK)
                )
            elif (
                response.cmd == CMD_TIME_SYNC
                and self._session_key is not None
                and self._iv is not None
            ):
                offset = datetime.now().astimezone().strftime("%z")
                tz = f"{offset[:3]}:{offset[3:]}"
                payload = build_time_sync_payload(int(time.time() * 1000), tz)
                await self._write_frame(
                    encrypt_packet(
                        self._next_pkt_id(),
                        CMD_TIME_SYNC_ACK,
                        self._session_key,
                        self._iv,
                        payload,
                    )
                )
        except BleToolError as exc:
            self._log.debug("auto-response failed: %s", exc)

    async def _exchange(
        self,
        cmd: int,
        payload: bytes,
        *,
        timeout: float,
        accept_cmds: Iterable[int] | None = None,
        encrypted: bool | None = None,
        observe: Callable[[Response], None] | None = None,
        silence: float | None = None,
    ) -> list[Response]:
        """Send one frame and collect matching response frames.

        ``silence`` None returns on the first pktID-matched frame; a float
        keeps collecting until that many seconds of silence (after the
        first match) or the absolute ``timeout``, whichever comes first.
        """
        async with self._request_lock:
            if not self.connected:
                raise BleToolError("not connected")
            self._drain()
            packet_id = self._next_pkt_id()
            use_encryption = (
                self.authenticated if encrypted is None else encrypted
            )
            if use_encryption and self._session_key is not None and self._iv is not None:
                frame = encrypt_packet(
                    packet_id, cmd, self._session_key, self._iv, payload
                )
            else:
                frame = build_packet(packet_id, cmd, payload)
            await self._write_frame(frame)

            loop = asyncio.get_running_loop()
            deadline = loop.time() + timeout
            idle_deadline: float | None = None
            accepted: list[Response] = []
            candidates: list[Response] = []
            observed_cmds: set[int] = set()
            while True:
                now = loop.time()
                if now >= deadline:
                    break
                wait = deadline - now
                if idle_deadline is not None:
                    wait = min(wait, max(idle_deadline - now, 0.001))
                try:
                    chunk = await asyncio.wait_for(self._queue.get(), timeout=wait)
                except TimeoutError:
                    break
                for response in self._feed(chunk):
                    await self._auto_respond(response)
                    observed_cmds.add(response.cmd)
                    if observe is not None:
                        observe(response)
                    if accept_cmds is not None and response.cmd not in accept_cmds:
                        continue
                    if response.packet_id == packet_id:
                        accepted.append(response)
                        if silence is None:
                            return accepted
                        if idle_deadline is None:
                            idle_deadline = loop.time() + silence
                    else:
                        candidates.append(response)
            if accepted:
                return accepted
            if len(candidates) == 1:
                self._log.warning(
                    "%s: response pktID mismatch (sent %d got %d cmd 0x%04X) — "
                    "accepting the single tolerated-cmd frame",
                    self.address,
                    packet_id,
                    candidates[0].packet_id,
                    candidates[0].cmd,
                )
                return candidates
            raise BleTimeoutError(
                f"no response for cmd {cmd} (pktID {packet_id}) within {timeout:g}s; "
                f"observed cmds: {sorted(observed_cmds) or 'none'}"
            )

    async def request(
        self,
        cmd: int,
        payload: bytes = b"",
        *,
        timeout: float,
        accept_cmds: Iterable[int] | None = None,
        encrypted: bool | None = None,
        observe: Callable[[Response], None] | None = None,
    ) -> Response:
        """Send a frame and return the first matching response."""
        responses = await self._exchange(
            cmd,
            payload,
            timeout=timeout,
            accept_cmds=accept_cmds,
            encrypted=encrypted,
            observe=observe,
        )
        return responses[0]

    # ------------------------------------------------------------------
    # Session handshake
    # ------------------------------------------------------------------

    async def handshake_random(self, timeout: float = 5.0) -> str:
        """Send the 28722 IV request and return the device's random string."""
        response = await self.request(
            CMD_IV_REQUEST, timeout=timeout, accept_cmds={CMD_IV_RESPONSE}
        )
        random_str = extract_iv_from_fields(response.fields)
        if not random_str:
            raise BleToolError("could not extract IV from the 28723 response")
        return random_str

    async def login(self, binding_code: bytes, timeout: float = 5.0) -> int:
        """Run the IV + login handshake with a 16-byte binding code.

        Result 0 = authenticated; result 2 = device not bound; anything
        else = rejected credential (``BleAuthError``).
        """
        random_str = await self.handshake_random(timeout=timeout)
        response = await self.request(
            CMD_LOGIN,
            build_login_payload(binding_code, random_str),
            timeout=timeout,
            accept_cmds={CMD_LOGIN_RESPONSE},
        )
        result = 1
        for field_id, field_type, value in response.fields:
            if field_id == 3 and field_type == "NUM":
                result = int(value)
        if result == 2:
            raise BleAuthError("device is not bound (login result=2)")
        if result != 0:
            raise BleAuthError(f"login rejected (result={result})")
        self._session_key = binding_code
        self._iv = derive_iv(random_str)
        await self._send_heartbeat_config()
        self._start_heartbeat()
        return result

    async def _send_heartbeat_config(self) -> None:
        """Send the protocol's 28729 heartbeat config once after login.

        Protocol behavior: the heartbeat setup arms the device with 28729
        ``{id1: 30, id2: 1}`` (the heartbeat builder), encrypted once a
        session key exists. A failure is non-fatal: the empty 28727 pings
        still keep the link
        alive. The device's echoed config reply is absorbed as an
        unaccepted frame by the next request's drain.
        """
        key, iv = self._session_key, self._iv
        if key is None or iv is None:
            return
        try:
            await self._write_frame(
                encrypt_packet(
                    self._next_pkt_id(),
                    CMD_HEARTBEAT_CONFIG,
                    key,
                    iv,
                    build_heartbeat_config_payload(30, 1),
                )
            )
        except BleToolError as exc:
            self._log.debug(
                "%s: heartbeat config failed (non-fatal): %s", self.address, exc
            )

    def _start_heartbeat(self) -> None:
        if self._heartbeat_task is not None and not self._heartbeat_task.done():
            return
        self._heartbeat_task = asyncio.create_task(
            self._heartbeat_loop(), name=f"pecron-provision-heartbeat-{self.address}"
        )

    async def _heartbeat_loop(self) -> None:
        while True:
            await asyncio.sleep(HEARTBEAT_INTERVAL_S)
            with contextlib.suppress(BleToolError, asyncio.CancelledError):
                await self._heartbeat_tick()

    async def _heartbeat_tick(self) -> None:
        """Send one 28727 ping unless a write happened recently.

        The quiet window (``HEARTBEAT_QUIET_S``) mirrors the integration's
        transport: a provisioning wait may be writing frames the whole
        time, and a ping on top of real traffic can collide with it.
        """
        if time.monotonic() - self._last_write_time < HEARTBEAT_QUIET_S:
            return
        await self._write_frame(build_packet(self._next_pkt_id(), CMD_HEARTBEAT_PING))

    # ------------------------------------------------------------------
    # Telemetry / writes
    # ------------------------------------------------------------------

    async def read_telemetry(
        self,
        dp_ids: Iterable[int] | None = None,
        *,
        window: float = 12.0,
        silence: float = 1.0,
    ) -> dict:
        """Poll cmd 17 and merge every response payload into a kv dict."""
        ids = sorted(dp_ids) if dp_ids is not None else sorted(TSL_TOP)
        responses = await self._exchange(
            CMD_READ,
            build_read_payload(ids),
            timeout=window,
            accept_cmds={CMD_READ_RESP, CMD_REPORT},
            silence=silence,
        )
        all_fields: list[tuple] = []
        for response in responses:
            all_fields.extend(response.fields)
        return fields_to_kv(all_fields)

    async def write_enum(self, dp_id: int, value: int, *, timeout: float = 5.0) -> Response:
        """Send a cmd-19 enum/BOOL write on the encrypted session."""
        return await self.request(
            CMD_WRITE,
            encode_num_item(dp_id, value),
            timeout=timeout,
            accept_cmds={CMD_WRITE_RESULT},
            encrypted=True,
        )


__all__ = [
    "CMD_DEVICE_STATUS",
    "CMD_HEARTBEAT_CONFIG",
    "BleAuthError",
    "BleTimeoutError",
    "BleToolError",
    "QuecAdvertisement",
    "QuecClient",
    "Response",
    "scan_quec",
]
