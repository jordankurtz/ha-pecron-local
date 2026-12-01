"""BLE transport for Pecron devices via HA's managed bluetooth stack.

Resolves the device through ``homeassistant.components.bluetooth`` so
connections work on all platforms (including macOS) and through ESPHome
Bluetooth proxies, and uses ``bleak-retry-connector`` for reliable
connection establishment.

Session mechanics follow the Pecron/Quectel protocol:

- every connection performs the random→login handshake (fresh AES IV);
- a heartbeat config (cmd 28729) is sent once and empty pings (cmd 28727)
  follow every 27 s — without them the device drops the link;
- a router task consumes all GATT notifications, reassembling frames split
  across chunks: read responses (cmd 18/20) feed the pending read, while
  device-initiated datapoint pushes (cmd 28773) are ACKed (cmd 28774) and
  handed to the coordinator for immediate state updates;
- writes larger than ``mtu - 3`` are sent as sequential chunks (the protocol's
  write behavior), so small-MTU adapters (BlueZ MTU 23) work too.

Pecron firmware tolerates short-lived connections, so per-poll connect is
the default; ``keep_alive`` keeps the session — and the router's push
path — alive between polls. ``reuse_write_session`` keeps the connection
open after a control write so the immediate post-write refresh can reuse
the same session.
"""
import asyncio
import base64
import contextlib
from importlib import import_module
import logging
import struct
import time
from typing import cast, override

from bleak import BleakClient
from bleak.exc import BleakError
from bleak_retry_connector import BleakClientWithServiceCache, establish_connection
from homeassistant.components import bluetooth
from homeassistant.util import dt as dt_util

from custom_components.pecron_local.const import BLE_CHAR_UUID, KEEP_ALIVE_STALE_SECONDS
from custom_components.pecron_local.protocol import (
    CMD_DATA_REPORT,
    CMD_DATA_REPORT_ACK,
    CMD_HEARTBEAT,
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
    data_report_to_kv,
    derive_iv,
    encode_num_item,
    encrypt_packet,
    extract_frames,
    extract_iv_from_fields,
    fields_to_kv,
    held_aa_completes_frame,
    parse_data_report,
    parse_fields,
    parse_unstuffed,
    parse_write_result,
    unstuff_batch,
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

# Absolute window for one read collection: long enough for a multi-packet
# model to deliver its documented 5 s inter-packet gap, short enough that a
# lost session cannot hold the poll open. The silence window inside it is
# model-aware (inter_packet_timeout) and never extends the absolute cap, so
# a device streaming notifications cannot keep the read alive forever.
_READ_WINDOW_S = 12.0
# BLE notifications arrive over the same GATT link without the network
# gaps a TCP stream can have; the historical ~1 s silence already
# collected the validated E1000LFP responses, so keep it as a floor for
# the fast-window models while a documented inter-packet window (3 s
# unknown / 5 s E3600-E3800 family) still applies above it.
_BLE_MIN_SILENCE_S = 1.0

# Error fragments raised by bleak-esphome when the cached GATT services are
# unusable (stale cache without the CCCD descriptor, or the proxy wiped its
# service list). The remedy is one fresh connect, preceded by the backend's
# per-device cache clear where one exists (BlueZ only).
_CACHE_STALE_MARKERS = (
    "characteristic client config descriptor",
    "failed to get services from remote esp",
    "no such characteristic",
)

# Heartbeat cadence (protocol: config once, ping every 27 s unless a write
# happened in the last 2.5 s — the heartbeat manager).
HEARTBEAT_INTERVAL_S = 27.0
HEARTBEAT_QUIET_S = 2.5
# A failed ping is retried with exponential backoff (5 s, 10 s, ... capped
# at the normal interval). After this many consecutive failures the session
# is marked dead so the next poll reconnects instead of trusting a link the
# device has already dropped.
HEARTBEAT_MAX_FAILURES = 3
HEARTBEAT_RETRY_BACKOFF_S = 5.0

# Bounded notification backlog. The router drains this promptly in normal
# operation; a full queue means the event loop was blocked long enough for a
# notification storm to pile up. Chunks are never dropped (that would corrupt
# frame reassembly) — the session is declared lost and torn down so the next
# poll reconnects with a fresh stream.
NOTIFY_QUEUE_MAX = 256


def _is_cache_stale_error(message: str) -> bool:
    """Return True when an error string points at a stale GATT cache."""
    err = message.lower()
    return any(marker in err for marker in _CACHE_STALE_MARKERS)


class BleTransport(PecronTransport):
    """BLE transport using a BLEDevice resolved from the HA bluetooth manager."""

    def __init__(
        self,
        hass,
        mac: str,
        auth_key_b64: str,
        controls: dict | None = None,
        keep_alive: bool = False,
        reuse_write_session: bool = True,
        push_callback=None,
        read_ids: list[int] | None = None,
        model: str | None = None,
    ) -> None:
        """Store the device identity, options and an empty session state."""
        self.hass = hass
        self.mac = mac
        self.auth_key = base64.b64decode(auth_key_b64)
        self.controls = controls
        self.keep_alive = keep_alive
        self.reuse_write_session = reuse_write_session
        self.read_ids = poll_datapoint_ids() if read_ids is None else list(read_ids)
        self.model = model
        # Coordinator callback for device-initiated pushes (cmd 28773 and
        # spontaneous reports); wired by async_setup_entry.
        self.push_callback = push_callback

        self._client: BleakClient | None = None
        self._iv: bytes | None = None
        # pktID counter: starts at 1000 and wraps at 65535 into the 16-bit
        # wire field. Deliberately wider than the protocol's 16-bit counter,
        # which resets when its signed value overflows at 32767
        # (the packet-id counter); read responses are matched by command
        # and framing (write results are matched by the echoed pktID, see
        # `_handle_frame`), so the wider range is harmless.
        self._packet_id = 999
        self._connect_lock = asyncio.Lock()
        # Serializes read()/write() I/O so a coordinator poll and a user
        # write cannot interleave writes. The router task runs outside this
        # lock (push acks and time-sync replies must not block on reads).
        self._op_lock = asyncio.Lock()
        # Serializes every GATT write (multi-chunk frames included): the
        # handshake, reads/writes, heartbeat config/ping, push ACKs and the
        # time-sync reply all take it around the actual write. The protocol
        # relies on serialized write futures for exactly this
        #; without it a router ACK could split a
        # multi-chunk poll command and corrupt both frames.
        self._write_lock = asyncio.Lock()
        self._notify_queue: asyncio.Queue[bytes] = asyncio.Queue(
            maxsize=NOTIFY_QUEUE_MAX
        )
        # Router stream state (stuffed tail + unstuffed frame buffer).
        self._rx_raw = b""
        self._frame_buffer = bytearray()
        self._router_task: asyncio.Task | None = None
        self._heartbeat_task: asyncio.Task | None = None
        # Fatal-error teardown task (kept referenced until it completes).
        self._teardown_task: asyncio.Task | None = None
        self._last_write_time = 0.0
        # Read collector fed by the router.
        self._read_active = False
        self._read_payloads: list[bytes] = []
        self._read_event = asyncio.Event()
        self._last_data_time: float = 0.0
        self._session_active = False
        # Write-result collector fed by the router (cmd 28726): the result
        # is deposited while write() waits on the event. Only the result of
        # the write currently in flight is accepted (`_write_waiting`).
        self._write_ack: bool | None = None
        self._write_ack_event = asyncio.Event()
        self._write_waiting = False
        # pktID the armed write was sent with: the router only deposits a
        # 28726 result whose echoed pktID matches, so a late result of an
        # earlier (timed-out) write cannot confirm or reject this one.
        self._write_waiting_pid: int | None = None
        # Session-level echo learning for write results (see
        # `_handle_frame`/`_await_write_ack`): True once a 28726 echoed the
        # armed pktID (strict matching from then on), True while a
        # shape-only success may be tentatively accepted at the deadline,
        # and `_write_no_echo_warned` logs that fallback once per session.
        # All three reset with the session.
        self._write_pid_echo_seen = False
        self._write_tentative_success = False
        self._write_no_echo_warned = False

    @property
    @override
    def connected(self) -> bool:
        """True while the session, GATT link and frame router are all alive.

        A finished router task means no notification will ever be dispatched
        again — the session is treated as lost even though the GATT link is
        still up (fail-fast instead of a 12 s read timeout).
        """
        return (
            self._session_active
            and self._client is not None
            and self._client.is_connected
            and not (self._router_task and self._router_task.done())
        )

    def _next_pid(self) -> int:
        self._packet_id += 1
        if self._packet_id >= 65535:
            self._packet_id = 1000
        return self._packet_id

    def _on_notify(self, _characteristic, data: bytearray) -> None:
        try:
            self._notify_queue.put_nowait(bytes(data))
        except asyncio.QueueFull:
            # The router could not keep up (blocked loop or a notification
            # storm). Dropping chunks would desynchronise frame reassembly,
            # so treat the session as lost and tear it down; the next poll
            # reconnects with a fresh stream.
            _LOGGER.warning(
                "%s: notification queue full (max %d) — dropping session",
                self.mac,
                NOTIFY_QUEUE_MAX,
            )
            self._session_active = False
            self._read_event.set()  # wake any pending read so it fails fast
            self._schedule_teardown()
            return
        self._last_data_time = time.monotonic()

    def _on_disconnect(self, _client: BleakClient) -> None:
        _LOGGER.debug("%s: disconnected", self.mac)
        self._session_active = False

    @override
    async def connect(self) -> None:
        """Establish a GATT connection and authenticate."""
        async with self._connect_lock:
            await self._async_connect()

    async def _async_connect(self) -> None:
        if self.connected and self._session_active:
            return
        await self._disconnect_client()

        try:
            ble_device = bluetooth.async_ble_device_from_address(
                self.hass, self.mac, connectable=True
            )
        except RuntimeError as exc:
            # The bluetooth manager is not set (no adapter / integration not
            # loaded): classify it as a link/configuration failure like the
            # other call sites do, instead of leaking a raw RuntimeError.
            raise TransportError("bluetooth manager unavailable") from exc
        if ble_device is None:
            raise TransportError(
                f"BLE device {self.mac} not found in the Home Assistant "
                "bluetooth manager — check that it is advertising and that "
                "a connectable adapter or proxy can see it"
            )

        try:
            self._client = await self._connect_and_notify(ble_device)
        except asyncio.CancelledError:
            await self._disconnect_client()
            raise
        except Exception as exc:
            # ANY backend failure (BleakError/timeout/OSError, but also
            # runtime errors from esphome/remote backends or from the
            # notify subscription) must release a partially-established
            # GATT link before surfacing as TransportError.
            await self._disconnect_client()
            raise TransportError(f"BLE connect failed: {exc}") from exc

        try:
            while not self._notify_queue.empty():
                self._notify_queue.get_nowait()
            _LOGGER.debug(
                "%s: connected (mtu_size=%s)", self.mac, self._client.mtu_size
            )
            await self._handshake()
        except asyncio.CancelledError:
            await self._disconnect_client()
            raise
        except TransportError:
            await self._disconnect_client()
            raise
        except Exception as exc:
            await self._disconnect_client()
            raise TransportError(f"BLE handshake failed: {exc}") from exc
        self._session_active = True
        # Seed the keep-alive watchdog: the link was just proven alive.
        self._last_data_time = time.monotonic()

        # Frame router consumes all notifications from here on (read
        # responses, 28773 pushes, heartbeat echoes, time-sync requests).
        # HA-tracked background tasks so diagnostics show them; disconnect()
        # still cancels and awaits both.
        self._router_task = self.hass.async_create_background_task(
            self._router_loop(), name=f"pecron-ble-router-{self.mac}"
        )
        # Heartbeat config + periodic pings keep the link alive.
        try:
            await self._send_heartbeat_config()
        except TransportError as exc:
            _LOGGER.debug(
                "%s: heartbeat config failed (non-fatal): %s", self.mac, exc
            )
        self._heartbeat_task = self.hass.async_create_background_task(
            self._heartbeat_loop(), name=f"pecron-ble-heartbeat-{self.mac}"
        )

    async def _establish(self, ble_device) -> BleakClient:
        """Establish a connection (bleak-retry-connector handles retries)."""
        return await establish_connection(
            BleakClientWithServiceCache,
            ble_device,
            self.mac,
            disconnected_callback=self._on_disconnect,
            max_attempts=2,
        )

    async def _subscribe(self, client: BleakClient) -> None:
        """Enable notifications, releasing the link if the subscribe fails."""
        try:
            await client.start_notify(BLE_CHAR_UUID, self._on_notify)
        except BaseException:
            with contextlib.suppress(Exception):
                await client.disconnect()
            raise

    async def _connect_and_notify(self, ble_device) -> BleakClient:
        """Connect + subscribe with a stale-service-cache fallback.

        ESPHome v3/REMOTE_CACHING proxies can serve a cached GATT service
        collection that is unusable — without the CCCD descriptor (the error
        then surfaces from ``start_notify``) or with a wiped service list
        (the error surfaces from ``establish_connection``). The remedy is
        clearing the per-process GATT cache for this device, then one fresh
        connect. The retry also uses ``BleakClientWithServiceCache``: on
        non-Linux backends a plain ``BleakClient`` still receives the cached
        services, defeating the fallback.
        """
        try:
            client = await self._establish(ble_device)
            await self._subscribe(client)
        except BleakError as exc:
            if not _is_cache_stale_error(str(exc)):
                raise
            _LOGGER.debug(
                "%s: stale GATT service cache: %s — clearing and retrying",
                self.mac, exc,
            )
            await self._clear_service_cache(ble_device)
            client = await self._establish(ble_device)
            await self._subscribe(client)
        return client

    async def _clear_service_cache(self, ble_device) -> None:
        """Clear this device's per-process GATT service cache when possible.

        A real per-device clear exists only on BlueZ, through
        ``bleak_retry_connector.bluez.clear_cache``: the pinned bleak has no
        ``BleakClient.clear_cache`` (BRC's client wrapper logs a warning and
        returns False) and ESPHome proxies keep no client-side cache to
        clear. The helper returns False when there is nothing to clear
        (non-Linux host, proxy device, no cached services). A missing
        helper, a backend failure or a no-op clear is logged and never
        aborts the caller's fresh reconnect — the reconnect is the actual
        remedy, clearing only avoids re-serving the stale services.
        """
        try:
            # Imported lazily: bleak_retry_connector.bluez only exists on
            # installs that ship the BlueZ backend. import_module + attribute
            # access surface a missing module/helper as ImportError/
            # AttributeError (an import statement cannot be caught here
            # without moving the failure to module import time).
            clear_cache = import_module("bleak_retry_connector.bluez").clear_cache
        except (ImportError, AttributeError) as exc:
            _LOGGER.debug(
                "%s: GATT cache clearing unavailable (%s) — reconnecting "
                "fresh",
                self.mac,
                exc,
            )
            return
        try:
            cleared = await clear_cache(ble_device.address)
        except Exception as exc:  # noqa: BLE001
            # Best-effort: any backend error (D-Bus, discovery, adapter
            # teardown) is logged, not silently swallowed, and the fresh
            # reconnect below still runs.
            _LOGGER.debug(
                "%s: GATT cache clear failed (%s) — reconnecting fresh",
                self.mac,
                exc,
            )
            return
        if not cleared:
            _LOGGER.debug(
                "%s: no GATT cache cleared (non-BlueZ or nothing cached) — "
                "reconnecting fresh",
                self.mac,
            )

    async def _send_heartbeat_config(self) -> None:
        """Send the 28729 heartbeat config once per connection.

        The device answers with an echoed-pktID frame carrying the result
        (id3 == 0 = success) — the router absorbs it.
        """
        payload = build_heartbeat_config_payload(interval_s=30, enable=1)
        pkt = encrypt_packet(
            self._next_pid(),
            CMD_HEARTBEAT_CONFIG,
            self.auth_key,
            cast(bytes, self._iv),
            payload,
        )
        await self._write_frame(pkt)

    async def _heartbeat_loop(self) -> None:
        """Ping the device every 27 s (cmd 28727, empty payload).

        Skipped when another write happened within the last 2.5 s so the
        ping never collides with real traffic; the device's 28728 echo is
        absorbed by the router. A failed ping does not kill the loop: it
        is retried with exponential backoff, and after
        ``HEARTBEAT_MAX_FAILURES`` consecutive failures the session is
        marked dead (``connected`` turns False) so the next poll
        reconnects with a fresh handshake instead of trusting a link the
        device has already dropped.
        """
        failures = 0
        while True:
            delay = HEARTBEAT_INTERVAL_S
            if failures:
                delay = min(
                    HEARTBEAT_RETRY_BACKOFF_S * (2 ** (failures - 1)),
                    HEARTBEAT_INTERVAL_S,
                )
            await asyncio.sleep(delay)
            if time.monotonic() - self._last_write_time < HEARTBEAT_QUIET_S:
                continue
            try:
                await self._write_frame(build_packet(self._next_pid(), CMD_HEARTBEAT))
                failures = 0
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                # A failed ping — TransportError or an unexpected backend
                # error — must never kill the heartbeat task; it counts
                # toward the failure budget and backs off like any other.
                failures += 1
                if failures >= HEARTBEAT_MAX_FAILURES:
                    _LOGGER.warning(
                        "%s: heartbeat failed %d time(s) in a row (%s) — "
                        "marking the session dead so the next poll reconnects",
                        self.mac,
                        failures,
                        exc,
                    )
                    self._session_active = False
                    return
                _LOGGER.debug(
                    "%s: heartbeat failed (%d/%d): %s — retrying with backoff",
                    self.mac,
                    failures,
                    HEARTBEAT_MAX_FAILURES,
                    exc,
                )

    async def _handshake(self) -> None:
        """IV request + login, identical flow to TCP."""
        await self._write_frame(build_packet(self._next_pid(), 0x7032))
        raw = await self._collect_indications(wait=5.0)
        if not raw:
            raise TransportError("BLE: no IV response")

        random_str = None
        for pkt in self._parse_indication_frames(raw):
            if pkt.get("cmd") == 0x7033:
                fields = parse_fields(pkt.get("payload", b""))
                random_str = extract_iv_from_fields(fields)
                break
        if not random_str:
            raise TransportError("BLE: could not extract IV")

        login_pkt = build_packet(
            self._next_pid(), 0x7034, build_login_payload(self.auth_key, random_str)
        )
        await self._write_frame(login_pkt)
        raw = await self._collect_indications(wait=5.0)

        for pkt in self._parse_indication_frames(raw):
            if pkt.get("cmd") == 0x7035:
                fields = parse_fields(pkt.get("payload", b""))
                # Login result: only the id-3 NUM field. The login response
                # parser reads exactly id 3 and ignores every other item, so
                # another numeric field (e.g. a future server-time) must not
                # fail the login. The parser defaults to failure (1) when id 3
                # is absent. Results 1 (fail) and 2
                # (unbound) are permanent credential failures
                # (TransportAuthError), not transient link failures.
                result = 1
                for fid, ftype, fval in fields:
                    if fid == 3 and ftype == "NUM":
                        result = int(fval)
                if result == 2:
                    raise TransportAuthError(
                        "BLE: device is not bound (result=2)"
                    )
                if result != 0:
                    raise TransportAuthError(
                        f"BLE: login rejected (result={result})"
                    )
                self._iv = derive_iv(random_str)
                self._session_active = True
                _LOGGER.debug("%s: handshake complete", self.mac)
                return
        raise TransportError("BLE: login response not received or rejected")

    @override
    async def disconnect(self) -> None:
        """Cancel the session tasks and release the GATT link."""
        async with self._connect_lock:
            await self._disconnect_client()

    async def _disconnect_client(self) -> None:
        self._session_active = False
        self._read_active = False
        self._iv = None
        self._write_pid_echo_seen = False
        self._write_tentative_success = False
        self._write_no_echo_warned = False
        for task in (self._router_task, self._heartbeat_task):
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
        self._router_task = None
        self._heartbeat_task = None
        while not self._notify_queue.empty():
            self._notify_queue.get_nowait()
        self._rx_raw = b""
        self._frame_buffer.clear()
        if self._client:
            with contextlib.suppress(Exception):
                await self._client.disconnect()
            self._client = None

    # ------------------------------------------------------------------
    # Frame router: reassembly + dispatch of all notifications
    # ------------------------------------------------------------------

    async def _router_loop(self) -> None:
        """Consume all notifications: reassemble frames and dispatch them."""
        try:
            while True:
                chunk = await self._notify_queue.get()
                data = self._rx_raw + chunk
                unstuffed, consumed = unstuff_increment(data)
                self._rx_raw = data[consumed:]
                self._frame_buffer += unstuffed
                frames = extract_frames(self._frame_buffer)
                if held_aa_completes_frame(self._frame_buffer, self._rx_raw):
                    # The held-back 0xAA is the last byte of the frame just
                    # extracted around, not the start of a stuffed pair:
                    # flush it so the frame never waits for the next
                    # notification (frames are length-delimited).
                    self._frame_buffer += self._rx_raw
                    self._rx_raw = b""
                    frames += extract_frames(self._frame_buffer)
                for frame in frames:
                    # Per-frame containment: one malformed frame must not
                    # kill the router (a dead router hangs every read for the
                    # full 12 s window and silences pushes/acks/time-sync).
                    try:
                        await self._handle_frame(frame)
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:  # noqa: BLE001
                        _LOGGER.warning(
                            "%s: dropping malformed frame (%d bytes): %s",
                            self.mac, len(frame), exc,
                        )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            _LOGGER.warning(
                "%s: frame router crashed: %s — tearing down session",
                self.mac, exc,
            )
            self._session_active = False
            self._read_event.set()  # wake any pending read so it fails fast
            self._schedule_teardown()

    def _schedule_teardown(self) -> None:
        """Tear the session down in a tracked background task.

        A task (rather than an inline await) is required because
        ``_disconnect_client`` cancels-and-awaits the router task, which
        would self-join if run from the router itself. HA task tracking
        keeps it visible to diagnostics and keeps the task alive so it cannot
        be garbage-collected mid-teardown. A teardown already
        in flight wins (generation scoping is handled in the teardown).
        """
        if self._teardown_task is not None and not self._teardown_task.done():
            return
        self._teardown_task = self.hass.async_create_background_task(
            self._async_teardown(self._client),
            name=f"pecron-ble-teardown-{self.mac}",
        )

    async def _async_teardown(self, client: BleakClient | None) -> None:
        """Tear the session down after a fatal router error.

        Runs in its own task so `_disconnect_client`'s cancel-and-await of
        the (already finished) router task never self-joins. The crashed
        client is captured and checked under the lock: a connect() that
        won the lock and established a new session is not torn down by the
        stale crash (generation scoping).
        """
        async with self._connect_lock:
            if self._client is not client:
                return
            await self._disconnect_client()

    async def _handle_frame(self, frame: bytes) -> None:
        """Dispatch one complete frame.

        Frame matching is deliberately by command, not by the echoed pktID
        described in the protocol: only one
        request is in flight per session and the device interleaves
        device-initiated frames (28773/28768), so a pktID filter could drop
        valid telemetry; the read window bounds a late response instead.
        Write results are the exception — the protocol correlates them by
        pktID, assumed from its write-result path but not verified against a
        captured 28726 frame from live hardware — with a shape-only fallback
        for firmware that never echoes (see `_await_write_ack`).
        """
        if not verify_frame(frame):
            _LOGGER.debug(
                "%s: dropping frame with bad checksum (%d bytes): %s",
                self.mac, len(frame), frame.hex(),
            )
            return
        _LOGGER.debug("%s: received %d bytes: %s", self.mac, len(frame), frame.hex())
        parsed = parse_unstuffed(frame)
        cmd = parsed["cmd"]
        payload = self._decrypt_payload(parsed["payload"])
        self._last_data_time = time.monotonic()

        if cmd in (CMD_READ_RESP, CMD_REPORT):
            if self._read_active:
                self._read_payloads.append(payload)
                self._read_event.set()
            else:
                # Spontaneous full datapoint report between polls.
                self._deliver_push_fields(payload)
            return
        if cmd == CMD_DATA_REPORT:
            await self._handle_data_report(payload)
            return
        if cmd == CMD_TIME_SYNC:
            await self._handle_time_sync()
            return
        if cmd == CMD_WRITE_RESULT:
            if self._write_waiting and parsed["packet_id"] == self._write_waiting_pid:
                # A pktID match is decisive and proves this session echoes;
                # strict matching applies for the rest of the session.
                self._write_pid_echo_seen = True
                if not self._write_ack_event.is_set():
                    # Idempotent deposit: the first same-pktID result wins.
                    # A duplicate with the opposite shape must not overwrite
                    # an already committed success (or rejection) — the
                    # device's first answer is authoritative.
                    self._write_ack = parse_write_result(cmd, payload)
                    self._write_ack_event.set()
            elif self._write_waiting:
                # A late result for an earlier (timed-out) write: it must
                # not confirm or reject the write that is waiting now. It
                # only updates the no-echo fallback candidate, and the
                # latest mismatched shape wins: a success shape sets the
                # tentative candidate while a rejection shape clears it. A
                # stale success therefore cannot mask this write's own later
                # rejection; the deadline then yields WriteAckTimeoutError
                # (unconfirmed), never a false success.
                if not self._write_ack_event.is_set():
                    self._write_tentative_success = bool(
                        parse_write_result(cmd, payload)
                    )
                _LOGGER.debug(
                    "%s: ignoring 28726 for pktID %s while waiting for %s",
                    self.mac,
                    parsed["packet_id"],
                    self._write_waiting_pid,
                )
            else:
                # Late/unsolicited result (e.g. for a write that already
                # timed out): nothing is waiting, so absorb it.
                _LOGGER.debug(
                    "%s: ignoring unsolicited 28726 write result", self.mac
                )
            return
        # 28728 heartbeat echo / 28729 config reply / anything else: absorb.
        _LOGGER.debug(
            "%s: absorbed cmd (cmd=0x%04x, pid=%s)",
            self.mac, cmd, parsed["packet_id"],
        )

    def _decrypt_payload(self, payload: bytes) -> bytes:
        if not payload or self._iv is None:
            return payload
        try:
            return aes_decrypt(self.auth_key, self._iv, payload)
        except Exception:  # noqa: BLE001
            # Some payloads arrive unencrypted.
            return payload

    async def _handle_data_report(self, payload: bytes) -> None:
        """ACK (28774, new counter pktID, empty payload) and ingest a push."""
        try:
            await self._write_frame(
                build_packet(self._next_pid(), CMD_DATA_REPORT_ACK)
            )
        except TransportError as exc:
            _LOGGER.debug("%s: failed to ack data report: %s", self.mac, exc)
        if not payload or self.push_callback is None:
            return
        try:
            kv = data_report_to_kv(parse_data_report(payload), self.controls)
        except Exception as exc:  # noqa: BLE001
            _LOGGER.debug("%s: failed to parse data report: %s", self.mac, exc)
            return
        if kv:
            _LOGGER.debug("%s: push update (%d keys): %s", self.mac, len(kv), sorted(kv))
            try:
                self.push_callback(kv)
            except Exception as exc:  # noqa: BLE001
                _LOGGER.debug("%s: push callback failed: %s", self.mac, exc)

    async def _handle_time_sync(self) -> None:
        """Answer the device's 28768 time request with 28769 {unix_ms, tz}."""
        offset = dt_util.now().strftime("%z")  # "+0200" / "-0700"
        tz = f"{offset[:3]}:{offset[3:]}"
        payload = build_time_sync_payload(int(time.time() * 1000), tz)
        pkt = encrypt_packet(
            self._next_pid(),
            CMD_TIME_SYNC_ACK,
            self.auth_key,
            cast(bytes, self._iv),
            payload,
        )
        try:
            await self._write_frame(pkt)
        except TransportError as exc:
            _LOGGER.debug("%s: failed to answer time sync: %s", self.mac, exc)

    def _deliver_push_fields(self, payload: bytes) -> None:
        """Deliver a spontaneous read-style report (cmd 18/20) as a push."""
        if not payload or self.push_callback is None:
            return
        try:
            all_fields = parse_fields(payload)
            if not all_fields:
                return
            kv = fields_to_kv(all_fields, controls=self.controls)
            if kv:
                _LOGGER.debug("%s: push report (%d keys): %s", self.mac, len(kv), sorted(kv))
                self.push_callback(kv)
        except Exception as exc:  # noqa: BLE001
            _LOGGER.debug("%s: failed to parse push report: %s", self.mac, exc)

    # ------------------------------------------------------------------
    # I/O
    # ------------------------------------------------------------------

    def _parse_indication_frames(self, raw: bytes) -> list[dict]:
        """Parse complete frames from a collected (final) notification batch.

        The raw batch is unstuffed through the shared stream machinery —
        unlike a live stream, a trailing lone 0xAA is flushed because the
        batch is final. Bad-checksum frames are dropped, consistent with
        the router.
        """
        frames: list[dict] = []
        for frame in extract_frames(unstuff_batch(raw)):
            if not verify_frame(frame):
                _LOGGER.debug(
                    "%s: dropping handshake frame with bad checksum (%d bytes): %s",
                    self.mac,
                    len(frame),
                    frame.hex(),
                )
                continue
            _LOGGER.debug("%s: received %d bytes: %s", self.mac, len(frame), frame.hex())
            frames.append(parse_unstuffed(frame))
        return frames

    async def _collect_indications(self, wait: float = 5.0) -> bytes:
        """Collect queued notification bytes (pre-router handshake use only)."""
        accumulated = b""
        deadline = asyncio.get_running_loop().time() + wait
        while True:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                break
            try:
                chunk = await asyncio.wait_for(
                    self._notify_queue.get(), timeout=min(remaining, 1.0)
                )
                accumulated += chunk
                deadline = asyncio.get_running_loop().time() + 2.0
            except TimeoutError:
                if accumulated:
                    break
        return accumulated

    async def _write_frame(self, data: bytes) -> None:
        """Serialize and write one frame (multi-chunk writes stay atomic).

        Every protocol write funnels through here — the handshake, reads,
        control writes, heartbeat config/ping, push ACKs and the time-sync
        reply. The protocol never lets two frames interleave because it relies
        on serialized write futures; without this
        lock a router ACK could split a poll's multi-chunk cmd-17 frame.
        The lock is held only around the actual write, so the router task
        never blocks on a read's collection window.
        """
        async with self._write_lock:
            await self._write_char(data)

    async def _write_char(self, data: bytes) -> None:
        """Write a frame to the characteristic, chunked at ``mtu - 3``.

        The protocol chunks GATT writes the same way, so adapters that only
        negotiate a small MTU
        (BlueZ stays at 23) work without an explicit MTU exchange.
        """
        if self._client is None:
            raise TransportError("BLE write failed: not connected")
        client = self._client
        try:
            mtu = client.mtu_size or 23
            chunks = chunk_bytes(data, max(20, mtu - 3))
            for chunk in chunks:
                await client.write_gatt_char(BLE_CHAR_UUID, chunk, response=True)
        except Exception as exc:
            # Every backend failure must become a domain TransportError:
            # bleak maps most errors already, but proxy/dbus backends can
            # raise raw RuntimeError/EOFError and the heartbeat task treats
            # TransportError as a retryable ping failure instead of dying.
            # CancelledError is a BaseException and still propagates.
            raise TransportError(f"BLE write failed: {exc}") from exc
        self._last_write_time = time.monotonic()
        _LOGGER.debug("%s: wrote %d bytes: %s", self.mac, len(data), data.hex())

    @override
    async def read(self) -> dict:
        """Send a read command over the session and return the decoded kv dict."""
        async with self._op_lock:
            if not self.connected:
                raise TransportError("Not connected")
            try:
                return await self._do_read()
            except TransportError:
                self._session_active = False
                raise
            except Exception as exc:
                self._session_active = False
                raise TransportError(f"BLE read failed: {exc}") from exc

    async def _do_read(self) -> dict:
        # The coordinator connects before read() in per-poll mode; keep-alive
        # mode only reconnects here when the link has gone stale.
        if self.keep_alive and (
            time.monotonic() - self._last_data_time > KEEP_ALIVE_STALE_SECONDS
        ):
            _LOGGER.debug("%s: keep-alive link stale — reconnecting", self.mac)
            await self.connect()

        self._read_payloads = []
        self._read_active = True
        self._read_event.clear()
        try:
            # Ground truth: after login the session encryption step encrypts
            # every non-empty payload (encryptSwitch), including the cmd-17
            # id list built via encodeReadPayloadToBuffer; only the login
            # handshake frames are plaintext.
            await self._write_frame(
                encrypt_packet(
                    self._next_pid(),
                    CMD_READ,
                    self.auth_key,
                    cast(bytes, self._iv),
                    build_read_payload(self.read_ids),
                )
            )
            payloads = await self._collect_read_payloads(window=_READ_WINDOW_S)
        finally:
            self._read_active = False

        if not payloads:
            raise TransportError("BLE: no read response")
        self._last_data_time = time.monotonic()

        all_fields: list[tuple] = []
        for payload in payloads:
            if payload:
                all_fields.extend(parse_fields(payload))

        if not self.keep_alive:
            await self.disconnect()

        if not all_fields:
            _LOGGER.debug("%s: no parseable fields", self.mac)
            return {}

        return fields_to_kv(all_fields, controls=self.controls)

    async def _collect_read_payloads(self, window: float) -> list[bytes]:
        """Collect router-delivered read payloads until the collection ends.

        A payload resets the idle (inter-packet) deadline to the model's
        documented window — 5 s for the E3600/E3800 family, at least 1 s
        for the other models — while the absolute ``window`` never moves:
        a device streaming notifications can extend the read only up to
        the absolute cap, not indefinitely. The read still fails fast when
        the session dies mid-read (router crash, disconnect callback).
        """
        collected: list[bytes] = []
        loop = asyncio.get_running_loop()
        absolute_deadline = loop.time() + window
        silence = max(_BLE_MIN_SILENCE_S, inter_packet_timeout(self.model))
        idle_deadline: float | None = None
        while True:
            # Fail fast when the session died mid-read (router crash,
            # disconnect callback) instead of waiting out the whole window.
            if not self.connected:
                raise TransportError("BLE: session lost during read")
            now = loop.time()
            if now >= absolute_deadline:
                break
            # An already-expired idle deadline yields a non-positive
            # timeout: wait_for then raises immediately and the collected
            # payloads end the read below.
            timeout = absolute_deadline - now
            if idle_deadline is not None:
                timeout = min(timeout, idle_deadline - now)
            try:
                await asyncio.wait_for(
                    self._read_event.wait(), timeout=timeout
                )
            except TimeoutError:
                if collected:
                    break
                continue
            if not self.connected:
                raise TransportError("BLE: session lost during read")
            self._read_event.clear()
            while self._read_payloads:
                collected.append(self._read_payloads.pop(0))
            if collected:
                idle_deadline = loop.time() + silence
        return collected

    @override
    async def write(self, data_point_id: int, value: int, ctrl_type: str) -> None:
        """Send a datapoint write (BOOL/ENUM), connecting first if needed."""
        async with self._op_lock:
            if not self.connected:
                # Per-poll mode: coordinator only connects before read(). A
                # write triggered between polls must establish its own
                # connection.
                await self.connect()
            ctrl_type = ctrl_type.upper()
            if ctrl_type == "BOOL":
                raw_payload = struct.pack(">H", (data_point_id << 3) | (1 if value else 0))
            else:
                # ENUM writes use the protocol's numeric type-2 value encoding
                # (the type-2 value encoder →
                # the enum value encoder → the numeric encoder): index 3 →
                # ``00 03``, index 0 → ``00 00``. Same helper as TCP.
                raw_payload = encode_num_item(data_point_id, value)

            pid = self._next_pid()
            try:
                pkt = encrypt_packet(
                    pid,
                    CMD_WRITE,
                    self.auth_key,
                    cast(bytes, self._iv),
                    raw_payload,
                )
            except Exception as exc:
                raise TransportError(f"BLE encrypt failed: {exc}") from exc
            # Arm the write-result collector before the frame goes out: the
            # router dispatches notifications concurrently with this
            # coroutine, so a fast 28726 must not be dropped because the
            # wait had not started yet. The pktID is armed too so a late
            # result of an earlier write is ignored by the router.
            self._write_ack = None
            self._write_ack_event.clear()
            self._write_waiting = True
            self._write_waiting_pid = pid
            self._write_tentative_success = False
            try:
                try:
                    await self._write_frame(pkt)
                except TransportError:
                    self._session_active = False
                    raise
                await self._await_write_ack()
            finally:
                self._write_waiting = False
                self._write_waiting_pid = None
                if not self.keep_alive and not self.reuse_write_session:
                    # The write is done (confirmed, rejected or
                    # unconfirmed): release the GATT link exactly like the
                    # successful path did before, including on failure.
                    await self.disconnect()

    async def _await_write_ack(self) -> None:
        """Wait for the router to deliver the cmd-28726 result of this write.

        The device's write result and the post-write settings report
        (0x0014) arrive through the router; the result is deposited by
        ``_handle_frame`` and this wait is bounded by
        ``WRITE_ACK_TIMEOUT_S``. It fails fast when the session dies
        instead of waiting out the whole window. The pktID echo is assumed
        from the protocol's write-result behavior (not verified on live
        hardware): when the deadline expires without a pktID match ever
        seen in this session and the latest mismatched 28726 seen during
        this wait was a success shape, that shape is accepted as a
        tentative confirmation (the firmware does not echo pktIDs); a
        later mismatched rejection clears the candidate so a stale success
        can never mask this write's own rejection. Once a result echoed a
        pktID, strict matching applies so stale results cannot confirm or
        reject.

        Raises:
            WriteAckTimeoutError: no 28726 result within the window (or the
                session was lost while waiting). Unconfirmed, not failed.
            WriteRejectedError: the 28726 payload is not the protocol's success
                shape — the device explicitly rejected the write.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + WRITE_ACK_TIMEOUT_S
        while not self._write_ack_event.is_set():
            if not self.connected:
                raise WriteAckTimeoutError(
                    "no 28726 write result (BLE session lost)"
                )
            remaining = deadline - loop.time()
            if remaining <= 0:
                if self._write_tentative_success and not self._write_pid_echo_seen:
                    self._accept_shape_only_result()
                    return
                raise WriteAckTimeoutError(
                    f"no 28726 write result within {WRITE_ACK_TIMEOUT_S:g}s"
                )
            try:
                await asyncio.wait_for(
                    self._write_ack_event.wait(), timeout=min(remaining, 1.0)
                )
            except TimeoutError:
                continue
        if self._write_ack is not True:
            raise WriteRejectedError("device rejected the write (28726 result)")

    def _accept_shape_only_result(self) -> None:
        """Tentatively confirm a shape-only success on a non-echoing session.

        The router saw a 28726 success shape (single NUM id1 == 0) for this
        write but no result of this session has ever echoed the request
        pktID, so the firmware does not echo pktIDs and the shape is the
        only correlation available. The warning is logged once per session;
        read-back verification remains the entity layer's oracle.
        """
        if not self._write_no_echo_warned:
            self._write_no_echo_warned = True
            _LOGGER.warning(
                "%s: firmware does not echo pktIDs; accepting 28726 by shape "
                "for this session",
                self.mac,
            )
