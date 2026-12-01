"""Tests for transport/ble.py: lifecycle, handshake, router and I/O.

``establish_connection``, the Home Assistant bluetooth lookup and the timer
primitives are replaced with deterministic doubles, so every branch — the
handshake results, notification dispatch, the heartbeat retry/backoff and
the failure cleanup — runs without a radio or real waiting.
"""

import asyncio
import base64
from collections.abc import Callable
import contextlib
import logging
import struct
import time
from types import SimpleNamespace
from typing import cast
from unittest.mock import AsyncMock, MagicMock

from bleak import BleakClient
from bleak.exc import BleakError
from bleak_retry_connector import BleakClientWithServiceCache, bluez as bluez_mod
from homeassistant.components import bluetooth
from homeassistant.core import HomeAssistant
import pytest

from custom_components.pecron_local.const import BLE_CHAR_UUID, KEEP_ALIVE_STALE_SECONDS
from custom_components.pecron_local.protocol import (
    CMD_DATA_REPORT,
    CMD_DATA_REPORT_ACK,
    CMD_HEARTBEAT_CONFIG,
    CMD_READ_RESP,
    CMD_REPORT,
    CMD_TIME_SYNC,
    CMD_TIME_SYNC_ACK,
    CMD_WRITE_RESULT,
    aes_decrypt,
    aes_encrypt,
    build_packet,
    build_read_payload,
    derive_iv,
    encrypt_packet,
    parse_fields,
    parse_unstuffed,
    unstuff_batch,
    verify_frame,
)
from custom_components.pecron_local.protocol.report import (
    encode_bytes_item,
    encode_num_item,
)
from custom_components.pecron_local.transport import ble as ble_mod
from custom_components.pecron_local.transport.base import (
    TransportError,
    WriteAckTimeoutError,
    WriteRejectedError,
)
from custom_components.pecron_local.transport.ble import (
    HEARTBEAT_MAX_FAILURES,
    NOTIFY_QUEUE_MAX,
    BleTransport,
)
from helpers import ADDRESS, TEST_AUTH_KEY_B64, encode_struct_item

KEY = base64.b64decode(TEST_AUTH_KEY_B64)
IV = b"0123456789abcdef"
IV_STR = "0123456789abcdef"


class FakeClient:
    """Minimal ``BleakClient`` double recording notify/write/disconnect."""

    def __init__(
        self,
        *,
        is_connected: bool = True,
        mtu_size: int = 23,
        start_notify_error: BaseException | None = None,
        write_error: Exception | None = None,
        disconnect_error: Exception | None = None,
    ) -> None:
        """Configure the double's state and injected failures."""
        self.is_connected = is_connected
        self.mtu_size = mtu_size
        self.start_notify_error = start_notify_error
        self.write_error = write_error
        self.disconnect_error = disconnect_error
        self.notify_calls: list[tuple[str, Callable[..., None]]] = []
        self.notify_callback: Callable[..., None] | None = None
        self.write_calls: list[tuple[str, bytes]] = []
        self.disconnect_calls = 0
        self.on_write: Callable[[bytes], None] | None = None

    async def start_notify(self, uuid: str, callback: Callable[..., None]) -> None:
        """Record the subscription and optionally raise."""
        self.notify_calls.append((uuid, callback))
        if self.start_notify_error is not None:
            raise self.start_notify_error
        self.notify_callback = callback

    async def write_gatt_char(self, uuid: str, data: bytes, response: bool = True) -> None:
        """Record the write, optionally raise, and feed the responder."""
        if self.write_error is not None:
            raise self.write_error
        self.write_calls.append((uuid, data))
        if self.on_write is not None:
            self.on_write(bytes(data))

    async def disconnect(self) -> None:
        """Count the disconnect and optionally raise."""
        self.disconnect_calls += 1
        self.is_connected = False
        if self.disconnect_error is not None:
            raise self.disconnect_error


class LiveTask:
    """Router-task double that is never done and cancels without an await hang."""

    def __init__(self) -> None:
        """Start in the running state."""
        self.cancelled = False

    def done(self) -> bool:
        """The placeholder router never finishes on its own."""
        return False

    def cancel(self) -> None:
        """Mark the task cancelled."""
        self.cancelled = True

    def __await__(self):
        """Wait until cancelled, then return without raising."""

        async def _wait() -> None:
            while not self.cancelled:
                await asyncio.sleep(0)

        return _wait().__await__()


def cast_client(client: object) -> BleakClient:
    """Cast a client double to the declared ``BleakClient`` type."""
    return cast(BleakClient, client)


def cast_task(task: object) -> asyncio.Task:
    """Cast a task double to the declared ``asyncio.Task`` type."""
    return cast(asyncio.Task, task)


def make_transport(
    hass: HomeAssistant,
    *,
    keep_alive: bool = False,
    reuse_write_session: bool = True,
    push_callback=None,
) -> BleTransport:
    """Build a transport with the test key and address."""
    return BleTransport(
        hass,
        ADDRESS,
        TEST_AUTH_KEY_B64,
        keep_alive=keep_alive,
        reuse_write_session=reuse_write_session,
        push_callback=push_callback,
    )


def connected_transport(
    hass: HomeAssistant, *, keep_alive: bool = False, **kwargs
) -> tuple[BleTransport, FakeClient, LiveTask]:
    """A connected transport with a placeholder router task."""
    transport = make_transport(hass, keep_alive=keep_alive, **kwargs)
    client = FakeClient()
    transport._client = cast_client(client)
    transport._session_active = True
    transport._iv = IV
    transport.auth_key = KEY
    router = LiveTask()
    transport._router_task = cast_task(router)
    return transport, client, router


def iv_frame(random_str: bytes = IV) -> bytes:
    """A stuffed cmd-0x7033 frame carrying the random IV in id 1."""
    return build_packet(1, 0x7033, encode_bytes_item(1, random_str))


def login_frame(result: int) -> bytes:
    """A stuffed cmd-0x7035 frame carrying the login result in id 3."""
    return build_packet(2, 0x7035, encode_num_item(3, result))


def data_report_payload(dp: int, dtype: int, value: bytes) -> bytes:
    """A cmd-28773 report struct for one datapoint."""
    return (
        encode_struct_item(1, 3)
        + encode_num_item(1, dp)
        + encode_num_item(2, dtype)
        + encode_bytes_item(3, value)
    )


def write_result_frame(pid: int = 9, value: int = 0) -> bytes:
    """An encrypted cmd-28726 write-result frame (0 = success).

    ``pid`` must echo the pktID of the write under test: the router only
    deposits a result whose packet id matches the armed write.
    """
    return build_packet(
        pid, CMD_WRITE_RESULT, aes_encrypt(KEY, IV, encode_num_item(1, value))
    )


def install_responder(
    transport: BleTransport,
    client: FakeClient,
    *,
    iv: bytes = IV,
    login_result: int = 0,
) -> None:
    """Make the fake client answer the handshake writes like the device."""

    def on_write(data: bytes) -> None:
        parsed = parse_unstuffed(bytes(unstuff_batch(data)))
        if parsed["cmd"] == 0x7032:
            transport._on_notify(None, bytearray(iv_frame(iv)))
        elif parsed["cmd"] == 0x7034:
            transport._on_notify(None, bytearray(login_frame(login_result)))

    client.on_write = on_write


def wire_connect(
    monkeypatch: pytest.MonkeyPatch,
    *,
    client: FakeClient | None = None,
    device: object | None = None,
) -> tuple[FakeClient, object, AsyncMock]:
    """Patch the HA lookup + establish_connection for a connect() call."""
    client = FakeClient() if client is None else client
    device = object() if device is None else device
    monkeypatch.setattr(
        bluetooth,
        "async_ble_device_from_address",
        MagicMock(return_value=device),
    )
    establish = AsyncMock(return_value=client)
    monkeypatch.setattr(ble_mod, "establish_connection", establish)
    return client, device, establish


async def spin_until(predicate: Callable[[], bool], *, attempts: int = 200) -> None:
    """Yield to the loop until ``predicate`` is true (or fail the test)."""
    for _ in range(attempts):
        if predicate():
            return
        await asyncio.sleep(0)
    raise AssertionError("condition was not met in time")


@pytest.fixture
def fast_wait_for(monkeypatch: pytest.MonkeyPatch) -> None:
    """Cap every wait_for at 10 ms so idle windows do not cost real seconds."""
    real_wait_for = asyncio.wait_for

    async def fast(coro, timeout=None):
        return await real_wait_for(coro, timeout=0.01)

    monkeypatch.setattr(asyncio, "wait_for", fast)


@pytest.fixture
def fast_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Record requested delays and yield immediately."""
    delays: list[float] = []
    real_sleep = asyncio.sleep

    async def fake_sleep(delay: float) -> None:
        delays.append(delay)
        await real_sleep(0)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)
    return delays


# ---------------------------------------------------------------------------
# connected property / pid counter / callbacks
# ---------------------------------------------------------------------------


def test_connected_property_tracks_session_and_link(hass: HomeAssistant) -> None:
    """Connected requires the session flag, the GATT link and a live router."""
    transport = make_transport(hass)
    assert not transport.connected

    transport._session_active = True
    transport._client = cast_client(FakeClient())
    assert transport.connected

    transport._client = cast_client(FakeClient(is_connected=False))
    assert not transport.connected

    transport._client = cast_client(FakeClient())
    transport._router_task = None
    assert transport.connected


async def test_connected_false_when_router_task_done(hass: HomeAssistant) -> None:
    """A finished router means pushes/reads are dead, so connected is False."""
    transport = make_transport(hass)
    transport._session_active = True
    transport._client = cast_client(FakeClient())
    router = asyncio.create_task(asyncio.sleep(0))
    await router
    transport._router_task = router
    assert not transport.connected


def test_next_pid_wraps_at_65535(hass: HomeAssistant) -> None:
    """The pktID counter starts at 1000 and wraps at 65535.

    Deliberately a wider range than the protocol's 16-bit counter, which
    resets when its signed value overflows at 32767
    (the packet-id counter); responses are matched by command, not
    pktID, so the wider range is harmless.
    """
    transport = make_transport(hass)
    assert transport._next_pid() == 1000
    transport._packet_id = 65534
    assert transport._next_pid() == 1000


def test_on_notify_queues_bytes_and_updates_timestamp(
    hass: HomeAssistant,
) -> None:
    """A notification is queued as bytes and refreshes the watchdog."""
    transport = make_transport(hass)
    transport._last_data_time = 0.0
    transport._on_notify(None, bytearray(b"\x01\x02"))
    assert transport._notify_queue.get_nowait() == b"\x01\x02"
    assert transport._last_data_time > 0.0


def test_on_disconnect_clears_session(hass: HomeAssistant) -> None:
    """The bleak disconnect callback drops the session flag."""
    transport = make_transport(hass)
    transport._session_active = True
    transport._on_disconnect(cast_client(FakeClient()))
    assert not transport._session_active


def test_is_cache_stale_error_detection() -> None:
    """Documented fragments match case-insensitively; others do not."""
    for marker in (
        "characteristic client config descriptor",
        "failed to get services from remote esp",
        "no such characteristic",
    ):
        assert ble_mod._is_cache_stale_error(f"BleakError: {marker.upper()}")
    assert not ble_mod._is_cache_stale_error("connection failed")


# ---------------------------------------------------------------------------
# connect() / cleanup
# ---------------------------------------------------------------------------


async def test_connect_short_circuits_live_session(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An already-connected transport never re-establishes."""
    transport = make_transport(hass)
    transport._session_active = True
    transport._client = cast_client(FakeClient())
    establish = AsyncMock()
    monkeypatch.setattr(ble_mod, "establish_connection", establish)

    await transport.connect()

    establish.assert_not_awaited()


async def test_connect_missing_device(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A device absent from the bluetooth manager raises TransportError."""
    monkeypatch.setattr(
        bluetooth,
        "async_ble_device_from_address",
        MagicMock(return_value=None),
    )
    establish = AsyncMock()
    monkeypatch.setattr(ble_mod, "establish_connection", establish)
    transport = make_transport(hass)

    with pytest.raises(TransportError, match="not found"):
        await transport.connect()

    establish.assert_not_awaited()
    assert transport._client is None


async def test_connect_maps_missing_bt_manager(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A missing bluetooth manager surfaces as TransportError, not RuntimeError."""
    monkeypatch.setattr(
        bluetooth,
        "async_ble_device_from_address",
        MagicMock(side_effect=RuntimeError("no manager")),
    )
    transport = make_transport(hass)

    with pytest.raises(TransportError, match="bluetooth manager unavailable"):
        await transport.connect()

    assert transport._client is None


@pytest.mark.parametrize(
    "error",
    [BleakError("boom"), TimeoutError("timeout"), OSError("os"), RuntimeError("backend")],
)
async def test_connect_maps_establish_errors_and_cleans_up(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    """Every backend error becomes TransportError with no client left behind."""
    monkeypatch.setattr(
        bluetooth,
        "async_ble_device_from_address",
        MagicMock(return_value=object()),
    )
    monkeypatch.setattr(
        ble_mod, "establish_connection", AsyncMock(side_effect=error)
    )
    transport = make_transport(hass)

    with pytest.raises(TransportError, match="BLE connect failed"):
        await transport.connect()

    assert transport._client is None


async def test_connect_disconnects_partial_client_on_subscribe_error(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A non-Bleak error during subscribe still releases the GATT link."""
    client = FakeClient(start_notify_error=RuntimeError("gatt boom"))
    wire_connect(monkeypatch, client=client)
    transport = make_transport(hass)

    with pytest.raises(TransportError, match="BLE connect failed"):
        await transport.connect()

    assert client.disconnect_calls == 1
    assert transport._client is None


async def test_connect_cleans_up_on_generic_handshake_error(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A non-TransportError from the handshake disconnects and wraps."""
    client, _, _ = wire_connect(monkeypatch)
    transport = make_transport(hass)
    monkeypatch.setattr(
        transport, "_handshake", AsyncMock(side_effect=RuntimeError("hs boom"))
    )

    with pytest.raises(TransportError, match="BLE handshake failed"):
        await transport.connect()

    assert client.disconnect_calls == 1
    assert transport._client is None


async def test_connect_cleans_up_on_cancelled_handshake(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cancellation during the handshake disconnects and propagates."""
    client, _, _ = wire_connect(monkeypatch)
    transport = make_transport(hass)
    monkeypatch.setattr(
        transport, "_handshake", AsyncMock(side_effect=asyncio.CancelledError)
    )

    with pytest.raises(asyncio.CancelledError):
        await transport.connect()

    assert client.disconnect_calls == 1
    assert transport._client is None


async def test_connect_propagates_transport_error_from_handshake(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A TransportError from the handshake is passed through unchanged."""
    client, _, _ = wire_connect(monkeypatch)
    transport = make_transport(hass)
    monkeypatch.setattr(
        transport, "_handshake", AsyncMock(side_effect=TransportError("no iv"))
    )

    with pytest.raises(TransportError, match="no iv"):
        await transport.connect()

    assert client.disconnect_calls == 1


async def test_connect_cancellation_before_client_established(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Cancellation during establish disconnects (no client) and propagates."""
    monkeypatch.setattr(
        bluetooth,
        "async_ble_device_from_address",
        MagicMock(return_value=object()),
    )
    monkeypatch.setattr(
        ble_mod,
        "establish_connection",
        AsyncMock(side_effect=asyncio.CancelledError),
    )
    transport = make_transport(hass)

    with pytest.raises(asyncio.CancelledError):
        await transport.connect()

    assert transport._client is None


async def test_connect_success_wires_handshake_router_and_heartbeat(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, fast_wait_for
) -> None:
    """A full connect performs the handshake and starts router + heartbeat."""
    client = FakeClient(mtu_size=185)
    device = object()
    transport = make_transport(hass)
    client, device, establish = wire_connect(
        monkeypatch, client=client, device=device
    )
    install_responder(transport, client)
    # A stale notification queued during establish must be drained.
    def establish_with_stale(*_a, **_kw):
        transport._notify_queue.put_nowait(b"stale")
        return client

    establish.side_effect = establish_with_stale

    await transport.connect()

    assert transport.connected
    assert transport._iv == derive_iv(IV_STR)
    assert transport._router_task is not None
    assert not transport._router_task.done()
    assert transport._heartbeat_task is not None
    assert establish.await_args is not None
    args, kwargs = establish.await_args.args, establish.await_args.kwargs
    assert args[0] is BleakClientWithServiceCache
    assert args[1] is device
    assert args[2] == ADDRESS
    assert kwargs == {
        "disconnected_callback": transport._on_disconnect,
        "max_attempts": 2,
    }
    assert client.notify_calls[0][0] == BLE_CHAR_UUID
    cmds = [
        parse_unstuffed(bytes(unstuff_batch(data)))["cmd"]
        for _uuid, data in client.write_calls
    ]
    assert cmds == [0x7032, 0x7034, CMD_HEARTBEAT_CONFIG]

    await transport.disconnect()

    assert client.disconnect_calls == 1
    assert transport._router_task is None
    assert transport._heartbeat_task is None
    assert transport._client is None


async def test_connect_and_notify_stale_cache_retry(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stale-cache BleakError triggers the cache clear and one retry."""
    client = FakeClient()
    device = object()
    monkeypatch.setattr(
        bluetooth,
        "async_ble_device_from_address",
        MagicMock(return_value=device),
    )
    stale = BleakError("no such characteristic")
    establish = AsyncMock(side_effect=[stale, client])
    monkeypatch.setattr(ble_mod, "establish_connection", establish)
    transport = make_transport(hass)
    clear = AsyncMock()
    monkeypatch.setattr(transport, "_clear_service_cache", clear)

    result = await transport._connect_and_notify(device)

    assert result is cast_client(client)
    assert establish.await_count == 2
    clear.assert_awaited_once_with(device)


async def test_connect_and_notify_non_stale_bleak_error_propagates(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A BleakError that does not look like a stale cache is not retried."""
    error = BleakError("connection failed")
    monkeypatch.setattr(ble_mod, "establish_connection", AsyncMock(side_effect=error))
    transport = make_transport(hass)

    with pytest.raises(BleakError, match="connection failed"):
        await transport._connect_and_notify(object())


async def test_subscribe_releases_link_on_failure(hass: HomeAssistant) -> None:
    """A start_notify failure disconnects the freshly established client."""
    transport = make_transport(hass)
    client = FakeClient(start_notify_error=BleakError("subscribe failed"))

    with pytest.raises(BleakError):
        await transport._subscribe(cast_client(client))

    assert client.disconnect_calls == 1


async def test_clear_service_cache_calls_bluez_helper(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real BlueZ clear is awaited with the resolved device address."""
    clear = AsyncMock(return_value=True)
    monkeypatch.setattr(bluez_mod, "clear_cache", clear)
    transport = make_transport(hass)

    await transport._clear_service_cache(SimpleNamespace(address=ADDRESS))

    clear.assert_awaited_once_with(ADDRESS)


async def test_clear_service_cache_missing_helper_logged(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A missing clear helper is logged and never crashes the retry."""
    monkeypatch.delattr(bluez_mod, "clear_cache")
    transport = make_transport(hass)

    with caplog.at_level(logging.DEBUG):
        await transport._clear_service_cache(SimpleNamespace(address=ADDRESS))

    assert any("clearing unavailable" in line for line in caplog.messages)


async def test_clear_service_cache_missing_module_logged(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A missing BlueZ module (non-BlueZ install) is logged and tolerated."""
    monkeypatch.setattr(
        ble_mod, "import_module", MagicMock(side_effect=ImportError("no bluez"))
    )
    transport = make_transport(hass)

    with caplog.at_level(logging.DEBUG):
        await transport._clear_service_cache(SimpleNamespace(address=ADDRESS))

    assert any("clearing unavailable" in line for line in caplog.messages)


async def test_clear_service_cache_backend_error_logged_not_swallowed(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A backend failure is logged instead of being silently suppressed."""
    clear = AsyncMock(side_effect=RuntimeError("bus down"))
    monkeypatch.setattr(bluez_mod, "clear_cache", clear)
    transport = make_transport(hass)

    with caplog.at_level(logging.DEBUG):
        await transport._clear_service_cache(SimpleNamespace(address=ADDRESS))

    assert any("clear failed" in line for line in caplog.messages)
    assert any("bus down" in line for line in caplog.messages)


async def test_clear_service_cache_noop_clear_logged(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """False (non-BlueZ, proxy or nothing cached) is logged and tolerated."""
    clear = AsyncMock(return_value=False)
    monkeypatch.setattr(bluez_mod, "clear_cache", clear)
    transport = make_transport(hass)

    with caplog.at_level(logging.DEBUG):
        await transport._clear_service_cache(SimpleNamespace(address=ADDRESS))

    assert any("no GATT cache cleared" in line for line in caplog.messages)


# ---------------------------------------------------------------------------
# handshake
# ---------------------------------------------------------------------------


async def test_handshake_success(hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch) -> None:
    """A 0x7033 IV reply plus a zero login result activates the session."""
    transport = make_transport(hass)
    transport._client = cast_client(FakeClient())
    collect = AsyncMock(side_effect=[iv_frame(), login_frame(0)])
    monkeypatch.setattr(transport, "_collect_indications", collect)

    await transport._handshake()

    assert transport._session_active
    assert transport._iv == derive_iv(IV_STR)
    assert collect.await_count == 2


async def test_handshake_no_iv_response(hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch) -> None:
    """No notification at all fails the random step."""
    transport = make_transport(hass)
    transport._client = cast_client(FakeClient())
    monkeypatch.setattr(transport, "_collect_indications", AsyncMock(return_value=b''))

    with pytest.raises(TransportError, match="no IV response"):
        await transport._handshake()


async def test_handshake_missing_iv_field(hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch) -> None:
    """A 0x7033 frame without an id-1 bytes value fails."""
    transport = make_transport(hass)
    transport._client = cast_client(FakeClient())
    monkeypatch.setattr(transport, "_collect_indications", AsyncMock(side_effect=[build_packet(1, 28723, encode_num_item(1, 5))]))

    with pytest.raises(TransportError, match="could not extract IV"):
        await transport._handshake()


async def test_handshake_invalid_utf8_iv_is_domain_error(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A corrupt IV (non-UTF-8) raises TransportError, not UnicodeDecodeError."""
    transport = make_transport(hass)
    transport._client = cast_client(FakeClient())
    monkeypatch.setattr(transport, "_collect_indications", AsyncMock(side_effect=[iv_frame(b'\xff\xfe')]))

    with pytest.raises(TransportError, match="could not extract IV"):
        await transport._handshake()


@pytest.mark.parametrize(
    ("result", "match"),
    [(1, "login rejected"), (2, "not bound")],
)
async def test_handshake_login_rejected(
    hass: HomeAssistant, result: int, match: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Login results 1 (fail) and 2 (unbound) surface with their reason."""
    transport = make_transport(hass)
    transport._client = cast_client(FakeClient())
    monkeypatch.setattr(transport, "_collect_indications", AsyncMock(side_effect=[iv_frame(), login_frame(result)]))

    with pytest.raises(TransportError, match=match):
        await transport._handshake()


async def test_handshake_ignores_non_id3_numeric_fields(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A zero id-3 result wins over another numeric field (protocol parser style).

    the login response parser only reads id 3, so a non-zero field such as a
    server-time must not turn a successful login into an auth failure.
    """
    transport = make_transport(hass)
    transport._client = cast_client(FakeClient())
    payload = encode_num_item(3, 0) + encode_num_item(5, 7)
    collect = AsyncMock(side_effect=[iv_frame(), build_packet(2, 0x7035, payload)])
    monkeypatch.setattr(transport, "_collect_indications", collect)

    await transport._handshake()

    assert transport._session_active


async def test_handshake_login_result_absent_id3_fails(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An absent id-3 result is a login failure, not a success.

    Even when every other field is zero, the protocol parser defaults to
    ``LOGIN_FAILURE`` (1) — matching the login response parser.
    """
    transport = make_transport(hass)
    transport._client = cast_client(FakeClient())
    payload = encode_num_item(5, 0)
    collect = AsyncMock(side_effect=[iv_frame(), build_packet(2, 0x7035, payload)])
    monkeypatch.setattr(transport, "_collect_indications", collect)

    with pytest.raises(TransportError, match=r"login rejected \(result=1\)"):
        await transport._handshake()


async def test_handshake_login_response_missing(hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch) -> None:
    """A missing 0x7035 reply fails the login step."""
    transport = make_transport(hass)
    transport._client = cast_client(FakeClient())
    monkeypatch.setattr(transport, "_collect_indications", AsyncMock(side_effect=[iv_frame(), b'']))

    with pytest.raises(TransportError, match="login response not received"):
        await transport._handshake()


async def test_collect_indications_accumulates_and_idles(
    hass: HomeAssistant, fast_wait_for
) -> None:
    """Queued chunks are concatenated; the collector stops after a short idle."""
    transport = make_transport(hass)
    transport._notify_queue.put_nowait(b"aa")
    transport._notify_queue.put_nowait(b"bb")

    assert await transport._collect_indications(wait=5.0) == b"aabb"


async def test_collect_indications_returns_empty_after_deadline(
    hass: HomeAssistant, fast_wait_for
) -> None:
    """An empty queue returns b"" once the overall deadline passes."""
    transport = make_transport(hass)
    assert await transport._collect_indications(wait=0.02) == b""


# ---------------------------------------------------------------------------
# router
# ---------------------------------------------------------------------------


async def test_router_flushes_frame_final_aa_in_one_notification(
    hass: HomeAssistant,
) -> None:
    """A notification whose frame ends in 0xAA is dispatched immediately."""
    transport = make_transport(hass)
    transport._session_active = True
    transport._client = cast_client(FakeClient())
    transport._last_data_time = 0.0
    frame = build_packet(1, 0x7038, b"\x01\xaa")
    assert frame.endswith(b"\xaa")
    transport._notify_queue.put_nowait(frame)

    task = asyncio.create_task(transport._router_loop())
    transport._router_task = task
    try:
        # Without the held-AA flush the frame waits for a second
        # notification, so this never becomes true.
        await spin_until(lambda: transport._last_data_time > 0.0)
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


async def test_writes_never_interleave(hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch) -> None:
    """A router ACK cannot start while a read's write is still in flight."""
    transport, _client, _router = connected_transport(hass)
    started: list[bytes] = []
    first_started = asyncio.Event()
    release = asyncio.Event()

    async def blocking_write(data: bytes) -> None:
        started.append(data)
        if len(started) == 1:
            first_started.set()
            await release.wait()

    monkeypatch.setattr(transport, "_write_char", blocking_write)
    monkeypatch.setattr(
        transport,
        "_collect_read_payloads",
        AsyncMock(return_value=[encode_num_item(1, 87)]),
    )

    read_task = asyncio.create_task(transport.read())
    await asyncio.wait_for(first_started.wait(), timeout=1)
    ack_task = asyncio.create_task(transport._handle_data_report(b""))
    # Let the ACK reach the write path while the read's write is blocked:
    # before serialization it would start a second interleaved write.
    for _ in range(3):
        await asyncio.sleep(0)
    assert len(started) == 1

    release.set()
    await read_task
    await ack_task

    cmds = [
        parse_unstuffed(bytes(unstuff_batch(frame)))["cmd"] for frame in started
    ]
    assert cmds == [0x0011, CMD_DATA_REPORT_ACK]


async def test_router_dispatches_reads_push_time_sync_and_unknown(
    hass: HomeAssistant,
) -> None:
    """All notification classes are routed to their handlers."""
    pushes: list[dict] = []
    transport = make_transport(hass, push_callback=pushes.append)
    client = FakeClient(mtu_size=512)
    transport._client = cast_client(client)
    transport._session_active = True
    transport._iv = IV
    transport.auth_key = KEY
    transport._read_active = True

    encrypted_num = aes_encrypt(KEY, IV, encode_num_item(1, 87))
    report = data_report_payload(40, 1, encode_num_item(1, 1))
    transport._notify_queue.put_nowait(
        bytes(build_packet(1, CMD_READ_RESP, encrypted_num))
    )
    transport._notify_queue.put_nowait(
        bytes(build_packet(2, CMD_REPORT, encrypted_num))
    )
    transport._notify_queue.put_nowait(
        bytes(build_packet(3, CMD_DATA_REPORT, aes_encrypt(KEY, IV, report)))
    )
    transport._notify_queue.put_nowait(bytes(build_packet(4, CMD_TIME_SYNC, b"")))
    transport._notify_queue.put_nowait(bytes(build_packet(5, 0x7038, b"")))

    task = asyncio.create_task(transport._router_loop())
    transport._router_task = task
    try:
        await spin_until(
            lambda: len(transport._read_payloads) == 2
            and pushes == [{"ac_switch_hm": True}]
        )
        # 28773 ack + 28769 time-sync answer.
        await spin_until(lambda: len(client.write_calls) == 2)
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    # _handle_frame stores decrypted payloads for the active read.
    assert transport._read_payloads == [encode_num_item(1, 87)] * 2
    cmds = [
        parse_unstuffed(bytes(unstuff_batch(data)))["cmd"]
        for _uuid, data in client.write_calls
    ]
    assert cmds == [CMD_DATA_REPORT_ACK, CMD_TIME_SYNC_ACK]


async def test_handle_frame_drops_bad_checksum(hass: HomeAssistant) -> None:
    """A bad checksum is logged and dropped before any dispatch."""
    transport = make_transport(hass)
    bad = bytearray(build_packet(2, 0x0012, b"\x02"))
    bad[4] ^= 0xFF
    before = transport._last_data_time

    await transport._handle_frame(bytes(bad))

    assert transport._last_data_time == before
    assert transport._read_payloads == []


async def test_router_contains_handler_errors(hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch) -> None:
    """A handler exception never kills the router."""
    transport = make_transport(hass)
    transport._session_active = True
    transport._client = cast_client(FakeClient())
    handler = AsyncMock(side_effect=[RuntimeError("handler boom"), None, None])
    monkeypatch.setattr(transport, "_handle_frame", handler)
    good = build_packet(1, 0x0012, b"\x01")
    for _ in range(3):
        transport._notify_queue.put_nowait(bytes(good))

    task = asyncio.create_task(transport._router_loop())
    transport._router_task = task
    try:
        await spin_until(lambda: handler.await_count == 3)
        assert not task.done()
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


async def test_router_crash_tears_down_session(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A fatal stream error marks the session dead and disconnects the client."""
    transport = make_transport(hass)
    client = FakeClient()
    transport._client = cast_client(client)
    transport._session_active = True
    transport._iv = IV
    monkeypatch.setattr(
        ble_mod,
        "unstuff_increment",
        MagicMock(side_effect=RuntimeError("stream boom")),
    )
    transport._notify_queue.put_nowait(b"\x00")

    task = asyncio.create_task(transport._router_loop())
    transport._router_task = task
    try:
        await spin_until(lambda: not transport._session_active)
        await spin_until(lambda: client.disconnect_calls == 1)
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    assert transport._client is None
    assert transport._read_event.is_set()


async def test_notification_queue_overflow_drops_session(
    hass: HomeAssistant,
) -> None:
    """A full notification queue tears the session down instead of dropping chunks."""
    transport = make_transport(hass)
    client = FakeClient()
    transport._client = cast_client(client)
    transport._session_active = True
    for _ in range(NOTIFY_QUEUE_MAX):
        transport._notify_queue.put_nowait(b"\x00")

    transport._on_notify(None, bytearray(b"\x01"))

    assert not transport._session_active
    assert transport._read_event.is_set()
    assert transport._teardown_task is not None
    await transport._teardown_task
    assert client.disconnect_calls == 1
    assert transport._client is None


async def test_schedule_teardown_is_single_flight(hass: HomeAssistant) -> None:
    """A teardown already in flight is not scheduled twice."""
    transport = make_transport(hass)
    client = FakeClient()
    transport._client = cast_client(client)
    transport._session_active = True

    # Hold the connect lock so the first teardown cannot complete before the
    # second schedule call (the task still covers the real teardown path).
    async with transport._connect_lock:
        transport._schedule_teardown()
        first = transport._teardown_task
        assert first is not None
        transport._schedule_teardown()
        assert transport._teardown_task is first
        assert not first.done()

    await first
    assert client.disconnect_calls == 1


async def test_router_crash_teardown_is_generation_scoped(
    hass: HomeAssistant,
) -> None:
    """A stale crash teardown never disconnects a racing connect's session."""
    transport = make_transport(hass)
    crashed = FakeClient()
    transport._client = cast_client(crashed)
    transport._session_active = True
    transport._iv = IV
    captured = transport._client

    # A racing connect() won the lock and established a new session while
    # the crash teardown was still queued.
    replacement = FakeClient()
    transport._client = cast_client(replacement)

    await transport._async_teardown(captured)

    assert transport._client is cast_client(replacement)
    assert transport._session_active
    assert replacement.disconnect_calls == 0


async def test_router_task_cancellation_propagates(hass: HomeAssistant) -> None:
    """Cancelling the router task surfaces CancelledError to the caller."""
    transport = make_transport(hass)
    task = asyncio.create_task(transport._router_loop())
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_handle_frame_decrypts_and_routes_read_payload(
    hass: HomeAssistant,
) -> None:
    """_handle_frame decrypts payloads and appends active-read data."""
    transport = make_transport(hass)
    transport._iv = IV
    transport.auth_key = KEY
    transport._read_active = True
    payload = encode_num_item(1, 87)
    frame = build_packet(1, CMD_READ_RESP, aes_encrypt(KEY, IV, payload))

    await transport._handle_frame(frame)

    assert transport._read_payloads == [payload]
    assert transport._read_event.is_set()


async def test_handle_frame_absorbs_unknown_commands(hass: HomeAssistant) -> None:
    """Heartbeat echoes and unknown commands are silently absorbed."""
    transport = make_transport(hass)
    await transport._handle_frame(build_packet(1, CMD_HEARTBEAT_CONFIG, b""))


async def test_decrypt_payload_without_iv_passes_through(
    hass: HomeAssistant,
) -> None:
    """Without a session IV the payload is returned unchanged."""
    transport = make_transport(hass)
    assert transport._decrypt_payload(b"\x01\x02") == b"\x01\x02"


async def test_decrypt_payload_falls_back_to_plaintext(
    hass: HomeAssistant,
) -> None:
    """An unencrypted payload that fails AES is returned unchanged."""
    transport = make_transport(hass)
    transport._iv = IV
    transport.auth_key = KEY
    assert transport._decrypt_payload(b"\x01\x02") == b"\x01\x02"


# ---------------------------------------------------------------------------
# data reports / time sync / push delivery
# ---------------------------------------------------------------------------


async def test_handle_data_report_acks_and_pushes(hass: HomeAssistant) -> None:
    """A 28773 report is ACKed and its values are delivered to the coordinator."""
    pushes: list[dict] = []
    transport = make_transport(hass, push_callback=pushes.append)
    client = FakeClient()
    transport._client = cast_client(client)
    report = data_report_payload(40, 1, encode_num_item(1, 1))

    await transport._handle_data_report(report)

    assert pushes == [{"ac_switch_hm": True}]
    assert len(client.write_calls) == 1
    assert (
        parse_unstuffed(bytes(unstuff_batch(client.write_calls[0][1])))["cmd"]
        == CMD_DATA_REPORT_ACK
    )


async def test_handle_data_report_ack_failure_is_logged(
    hass: HomeAssistant, caplog
) -> None:
    """A failing ACK write does not stop push ingestion."""
    pushes: list[dict] = []
    transport = make_transport(hass, push_callback=pushes.append)
    transport._client = cast_client(FakeClient(write_error=BleakError("ack fail")))

    with caplog.at_level(logging.DEBUG):
        await transport._handle_data_report(
            data_report_payload(40, 1, encode_num_item(1, 1))
        )

    assert pushes == [{"ac_switch_hm": True}]
    assert any("failed to ack data report" in m for m in caplog.messages)


async def test_handle_data_report_parse_and_callback_failures(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    """Parse errors and callback errors are contained and logged."""
    transport = make_transport(hass, push_callback=lambda _kv: None)
    transport._client = cast_client(FakeClient())

    # Empty payload → only the ACK, no push.
    await transport._handle_data_report(b"")

    monkeypatch.setattr(
        ble_mod, "parse_data_report", MagicMock(side_effect=ValueError("bad"))
    )
    with caplog.at_level(logging.DEBUG):
        await transport._handle_data_report(b"\x01")
    monkeypatch.undo()
    assert any("failed to parse data report" in m for m in caplog.messages)

    def boom(_kv: dict) -> None:
        raise RuntimeError("callback boom")

    transport.push_callback = boom
    with caplog.at_level(logging.DEBUG):
        await transport._handle_data_report(
            data_report_payload(40, 1, encode_num_item(1, 1))
        )
    assert any("push callback failed" in m for m in caplog.messages)


async def test_handle_data_report_without_callback_skips_push(
    hass: HomeAssistant,
) -> None:
    """Without a push callback only the ACK is written."""
    transport = make_transport(hass, push_callback=None)
    client = FakeClient()
    transport._client = cast_client(client)

    await transport._handle_data_report(
        data_report_payload(40, 1, encode_num_item(1, 1))
    )

    assert len(client.write_calls) == 1


async def test_handle_time_sync_sends_ack(hass: HomeAssistant) -> None:
    """The 28768 request is answered with an encrypted 28769 payload."""
    transport = make_transport(hass)
    client = FakeClient(mtu_size=512)
    transport._client = cast_client(client)
    transport._iv = IV
    transport.auth_key = KEY

    await transport._handle_time_sync()

    parsed = parse_unstuffed(bytes(unstuff_batch(client.write_calls[0][1])))
    assert parsed["cmd"] == CMD_TIME_SYNC_ACK
    fields = parse_fields(aes_decrypt(KEY, IV, parsed["payload"]))
    assert [fid for fid, _t, _v in fields] == [1, 2]


async def test_handle_time_sync_failure_logged(
    hass: HomeAssistant, caplog
) -> None:
    """A failing time-sync answer is logged, never raised."""
    transport = make_transport(hass)
    transport._client = cast_client(FakeClient(write_error=BleakError("nope")))
    transport._iv = IV
    transport.auth_key = KEY

    with caplog.at_level(logging.DEBUG):
        await transport._handle_time_sync()

    assert any("failed to answer time sync" in m for m in caplog.messages)


async def test_deliver_push_fields_paths(hass: HomeAssistant) -> None:
    """Spontaneous report delivery handles absent/empty/broken payloads."""
    pushes: list[dict] = []
    transport = make_transport(hass, push_callback=pushes.append)

    transport._deliver_push_fields(b"")
    transport._deliver_push_fields(encode_num_item(999, 1))
    # Unknown leading tag type stops the parser with zero fields.
    transport._deliver_push_fields(b"\x00\x2e\x00\x00")

    # No callback → nothing delivered.
    transport.push_callback = None
    transport._deliver_push_fields(encode_num_item(1, 87))

    transport.push_callback = pushes.append
    transport._deliver_push_fields(encode_num_item(1, 87))
    assert pushes == [{"battery_percentage": 87}]


async def test_deliver_push_fields_parse_failure_logged(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    """A parse failure inside push delivery is contained."""
    transport = make_transport(hass, push_callback=lambda _kv: None)
    monkeypatch.setattr(
        ble_mod, "parse_fields", MagicMock(side_effect=RuntimeError("bad"))
    )
    with caplog.at_level(logging.DEBUG):
        transport._deliver_push_fields(b"\x01")
    assert any("failed to parse push report" in m for m in caplog.messages)


async def test_parse_indication_frames_drops_bad_checksum(
    hass: HomeAssistant,
) -> None:
    """Valid frames parse; bad checksums are dropped."""
    transport = make_transport(hass)
    bad = bytearray(build_packet(2, 0x0012, b"\x01"))
    bad[4] ^= 0xFF
    raw = build_packet(1, 0x7033, encode_bytes_item(1, IV)) + bytes(bad)

    frames = transport._parse_indication_frames(raw)

    assert len(frames) == 1
    assert frames[0]["cmd"] == 0x7033


# ---------------------------------------------------------------------------
# _write_char
# ---------------------------------------------------------------------------


async def test_write_char_requires_client(hass: HomeAssistant) -> None:
    """Writing without a client raises TransportError."""
    transport = make_transport(hass)
    with pytest.raises(TransportError, match="not connected"):
        await transport._write_char(b"\x01")


async def test_write_char_chunks_by_mtu(hass: HomeAssistant) -> None:
    """Writes are chunked at mtu - 3 (floored at 20), sequentially."""
    for mtu, expected in ((23, [20, 20, 5]), (0, [20, 20, 5]), (100, [45])):
        transport = make_transport(hass)
        client = FakeClient(mtu_size=mtu)
        transport._client = cast_client(client)
        await transport._write_char(b"x" * 45)
        assert [len(data) for _uuid, data in client.write_calls] == expected


@pytest.mark.parametrize(
    "error",
    [
        BleakError("ble"),
        TimeoutError("timeout"),
        OSError("os"),
        RuntimeError("backend"),
        EOFError("eof"),
    ],
)
async def test_write_char_maps_backend_errors(
    hass: HomeAssistant, error: Exception
) -> None:
    """Every backend error (bleak, timeout, OS, raw backend) becomes TransportError."""
    transport = make_transport(hass)
    transport._client = cast_client(FakeClient(write_error=error))
    with pytest.raises(TransportError, match="BLE write failed"):
        await transport._write_char(b"\x01")


async def test_send_heartbeat_config_encrypts_payload(hass: HomeAssistant) -> None:
    """The 28729 config carries {id1: 30, id2: 1}, session-encrypted."""
    transport = make_transport(hass)
    client = FakeClient(mtu_size=512)
    transport._client = cast_client(client)
    transport._iv = IV
    transport.auth_key = KEY

    await transport._send_heartbeat_config()

    parsed = parse_unstuffed(bytes(unstuff_batch(client.write_calls[0][1])))
    assert parsed["cmd"] == CMD_HEARTBEAT_CONFIG
    fields = parse_fields(aes_decrypt(KEY, IV, parsed["payload"]))
    assert fields == [(1, "NUM", 30), (2, "NUM", 1)]


async def test_send_heartbeat_config_maps_failure(hass: HomeAssistant) -> None:
    """A failed config write raises TransportError (handled by the caller)."""
    transport = make_transport(hass)
    transport._client = cast_client(FakeClient(write_error=BleakError("nope")))
    transport._iv = IV
    transport.auth_key = KEY
    with pytest.raises(TransportError):
        await transport._send_heartbeat_config()


# ---------------------------------------------------------------------------
# heartbeat loop
# ---------------------------------------------------------------------------


async def test_heartbeat_loop_skips_recent_write(
    hass: HomeAssistant, fast_sleep: list[float],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A write within the quiet window suppresses the ping."""
    transport = make_transport(hass)
    transport._last_write_time = time.monotonic()
    write_char = AsyncMock()
    monkeypatch.setattr(transport, "_write_char", write_char)

    task = asyncio.create_task(transport._heartbeat_loop())
    try:
        # Several loop turns: the quiet check must keep suppressing the ping.
        for _ in range(5):
            await asyncio.sleep(0)
        assert fast_sleep
        assert write_char.await_count == 0
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


async def test_heartbeat_loop_quiet_gate_is_2_5_s(
    hass: HomeAssistant, fast_sleep: list[float],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A write 2.4 s ago suppresses the ping; 2.6 s ago sends it.

    Ground truth: the 27 s ping is skipped while
    the last GATT write was < 2.5 s ago. Pinning both literal sides catches
    any drift of the quiet-gate constant.
    """
    transport = make_transport(hass)
    write_char = AsyncMock()
    monkeypatch.setattr(transport, "_write_char", write_char)

    transport._last_write_time = time.monotonic() - 2.4
    task = asyncio.create_task(transport._heartbeat_loop())
    try:
        for _ in range(5):
            await asyncio.sleep(0)
        assert write_char.await_count == 0
        # The loop waited its 27 s ping interval but skipped the write.
        assert 27.0 in fast_sleep
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    transport._last_write_time = time.monotonic() - 2.6
    task = asyncio.create_task(transport._heartbeat_loop())
    try:
        await spin_until(lambda: write_char.await_count == 1)
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


async def test_heartbeat_loop_backoff_and_death(
    hass: HomeAssistant, fast_sleep: list[float],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Consecutive failures back off and finally mark the session dead.

    Unexpected backend errors (not ``TransportError``) count the same way:
    a failed ping never kills the heartbeat task.
    """
    transport = make_transport(hass)
    transport._session_active = True
    write_char = AsyncMock(
        side_effect=[RuntimeError("backend"), TransportError("link down"), EOFError()]
    )
    monkeypatch.setattr(transport, "_write_char", write_char)

    await asyncio.wait_for(transport._heartbeat_loop(), timeout=5)

    assert write_char.await_count == HEARTBEAT_MAX_FAILURES
    assert not transport._session_active
    # Ground-truth cadence: 27 s interval first, then 5 s and 10 s of backoff.
    assert fast_sleep[:3] == [27.0, 5.0, 10.0]


async def test_heartbeat_loop_resets_failures_after_success(
    hass: HomeAssistant, fast_sleep: list[float],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """One successful ping resets the backoff before the next failure run."""
    transport = make_transport(hass)
    transport._session_active = True
    write_char = AsyncMock(
        side_effect=[
            TransportError("one"),
            None,
            TransportError("two"),
            TransportError("three"),
            TransportError("four"),
        ]
    )
    monkeypatch.setattr(transport, "_write_char", write_char)

    await asyncio.wait_for(transport._heartbeat_loop(), timeout=5)

    assert write_char.await_count == 5
    assert not transport._session_active
    # Fresh failure after a success restarts at the 27 s interval and the
    # 5 s/10 s backoff literals (ground truth), never at the reset constant.
    assert fast_sleep[:5] == [27.0, 5.0, 27.0, 5.0, 10.0]


async def test_heartbeat_cancellation_propagates(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, fast_sleep
) -> None:
    """Cancellation during a ping propagates instead of being swallowed."""
    transport = make_transport(hass)
    started = asyncio.Event()

    async def blocking_write(_frame: bytes) -> None:
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(transport, "_write_char", blocking_write)
    task = asyncio.create_task(transport._heartbeat_loop())
    try:
        await asyncio.wait_for(started.wait(), timeout=5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    finally:
        if not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task


async def test_router_handler_cancellation_propagates(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CancelledError from a frame handler kills the router (never contained)."""
    transport = make_transport(hass)
    transport._session_active = True
    transport._client = cast_client(FakeClient())
    monkeypatch.setattr(
        transport, "_handle_frame", AsyncMock(side_effect=asyncio.CancelledError)
    )
    transport._notify_queue.put_nowait(bytes(build_packet(1, 0x0012, b"")))

    task = asyncio.create_task(transport._router_loop())
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_handle_frame_spontaneous_report_goes_to_push(
    hass: HomeAssistant,
) -> None:
    """A report outside an active read is delivered as a push."""
    pushes: list[dict] = []
    transport = make_transport(hass, push_callback=pushes.append)
    transport._iv = IV
    transport.auth_key = KEY
    frame = build_packet(
        1, CMD_REPORT, aes_encrypt(KEY, IV, encode_num_item(1, 87))
    )

    await transport._handle_frame(frame)

    assert pushes == [{"battery_percentage": 87}]


# ---------------------------------------------------------------------------
# connect: heartbeat config failure is non-fatal
# ---------------------------------------------------------------------------


async def test_connect_tolerates_heartbeat_config_failure(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, fast_wait_for, caplog
) -> None:
    """A failed 28729 config does not abort the connected session."""
    client = FakeClient(mtu_size=185)
    client, _, _ = wire_connect(monkeypatch, client=client)
    transport = make_transport(hass)
    install_responder(transport, client)
    monkeypatch.setattr(
        transport,
        "_send_heartbeat_config",
        AsyncMock(side_effect=TransportError("cfg fail")),
    )

    with caplog.at_level(logging.DEBUG):
        await transport.connect()
    try:
        assert transport.connected
        assert transport._heartbeat_task is not None
        assert any("heartbeat config failed" in m for m in caplog.messages)
    finally:
        await transport.disconnect()


# ---------------------------------------------------------------------------
# read()
# ---------------------------------------------------------------------------


async def test_read_not_connected_raises(hass: HomeAssistant) -> None:
    """A read without a session fails immediately."""
    transport = make_transport(hass)
    with pytest.raises(TransportError, match="Not connected"):
        await transport.read()


async def test_read_success_disconnects_without_keep_alive(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A per-poll read returns kv and closes the GATT link."""
    transport, client, _router = connected_transport(hass)
    payload = encode_num_item(1, 87)
    monkeypatch.setattr(transport, "_collect_read_payloads", AsyncMock(return_value=[payload]))
    monkeypatch.setattr(transport, "_write_char", AsyncMock())

    kv = await transport.read()

    assert kv == {"battery_percentage": 87}
    assert client.disconnect_calls == 1
    assert transport._client is None


async def test_read_sends_encrypted_explicit_dp_ids(hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch) -> None:
    """The cmd-17 poll carries the configured dp ids as AES-CBC ciphertext.

    Ground truth: the session encryption step encrypts every non-empty payload
    after login, including the cmd-17 id list (encodeReadPayloadToBuffer).
    """
    transport, _client, _router = connected_transport(hass)
    transport.read_ids = [40, 89]
    payload = encode_num_item(1, 87)
    monkeypatch.setattr(transport, "_collect_read_payloads", AsyncMock(return_value=[payload]))
    write_char = AsyncMock()
    monkeypatch.setattr(transport, "_write_char", write_char)

    await transport.read()

    assert write_char.await_args is not None
    parsed = parse_unstuffed(bytes(unstuff_batch(write_char.await_args.args[0])))
    assert parsed["cmd"] == 0x0011
    assert parsed["payload"] != struct.pack(">HH", 40, 89)
    assert aes_decrypt(KEY, IV, parsed["payload"]) == struct.pack(">HH", 40, 89)


async def test_read_keep_alive_reuses_session(hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch) -> None:
    """keep_alive reads leave the session up."""
    transport, client, _router = connected_transport(hass, keep_alive=True)
    monkeypatch.setattr(transport, "_collect_read_payloads", AsyncMock(return_value=[encode_num_item(1, 87)]))
    monkeypatch.setattr(transport, "_write_char", AsyncMock())
    transport._last_data_time = time.monotonic()

    kv = await transport.read()

    assert kv == {"battery_percentage": 87}
    assert client.disconnect_calls == 0
    assert transport._client is not None


async def test_read_keep_alive_reconnects_when_stale(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stale keep-alive link reconnects before reading."""
    transport, _client, _router = connected_transport(hass, keep_alive=True)
    monkeypatch.setattr(transport, "_collect_read_payloads", AsyncMock(return_value=[encode_num_item(1, 87)]))
    monkeypatch.setattr(transport, "_write_char", AsyncMock())
    transport._last_data_time = time.monotonic() - KEEP_ALIVE_STALE_SECONDS - 1
    connect = AsyncMock()
    monkeypatch.setattr(transport, "connect", connect)

    await transport.read()

    connect.assert_awaited_once()


async def test_read_no_payloads_marks_session_lost(hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch) -> None:
    """An empty collection raises and marks the session dead."""
    transport, _client, _router = connected_transport(hass)
    monkeypatch.setattr(transport, "_collect_read_payloads", AsyncMock(return_value=[]))
    monkeypatch.setattr(transport, "_write_char", AsyncMock())

    with pytest.raises(TransportError, match="no read response"):
        await transport.read()

    assert not transport._session_active


async def test_read_generic_error_wrapped_and_session_lost(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unexpected read errors become TransportError and drop the session."""
    transport, _client, _router = connected_transport(hass)
    monkeypatch.setattr(transport, "_collect_read_payloads", AsyncMock(side_effect=ValueError('boom')))
    monkeypatch.setattr(transport, "_write_char", AsyncMock())

    with pytest.raises(TransportError, match="BLE read failed"):
        await transport.read()

    assert not transport._session_active


async def test_read_empty_payload_list_returns_empty_kv(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A payloadless report yields {} instead of failing."""
    transport, _client, _router = connected_transport(hass)
    monkeypatch.setattr(transport, "_collect_read_payloads", AsyncMock(return_value=[b'']))
    monkeypatch.setattr(transport, "_write_char", AsyncMock())

    assert await transport.read() == {}


# ---------------------------------------------------------------------------
# _collect_read_payloads
# ---------------------------------------------------------------------------


async def test_collect_read_payloads_returns_delivered(
    hass: HomeAssistant, fast_wait_for
) -> None:
    """Router-delivered payloads are drained until the idle break."""
    transport, _client, _router = connected_transport(hass)
    transport._read_payloads = [b"one", b"two"]
    transport._read_event.set()

    payloads = await transport._collect_read_payloads(window=10.0)

    assert payloads == [b"one", b"two"]


async def test_collect_read_payloads_fails_fast_when_session_lost(
    hass: HomeAssistant,
) -> None:
    """A dead session fails immediately instead of waiting out the window."""
    transport = make_transport(hass)
    with pytest.raises(TransportError, match="session lost"):
        await transport._collect_read_payloads(window=1.0)


async def test_collect_read_payloads_fails_fast_after_event(
    hass: HomeAssistant, fast_wait_for
) -> None:
    """A session that dies while waiting raises right after the wakeup."""
    transport, _client, _router = connected_transport(hass)

    class FlipEvent:
        """Event double that kills the session when awaited."""

        def clear(self) -> None:
            """No-op clear."""

        def set(self) -> None:
            """No-op set."""

        async def wait(self) -> bool:
            """Drop the session as the notification would arrive."""
            transport._session_active = False
            return True

    # Duck-typed Event double (set/clear/wait).
    transport._read_event = FlipEvent()  # type: ignore[assignment]

    with pytest.raises(TransportError, match="session lost"):
        await transport._collect_read_payloads(window=1.0)


async def test_collect_read_payloads_times_out_without_data(
    hass: HomeAssistant, fast_wait_for
) -> None:
    """The window closes and returns [] when nothing arrives."""
    transport, _client, _router = connected_transport(hass)
    assert await transport._collect_read_payloads(window=0.02) == []


async def test_collect_read_payloads_keeps_late_packet_inside_model_window(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second payload after the old ~1 s idle break is still kept.

    Ground truth: E3600/E3800-family devices deliver one response in
    several packets (the established transport behavior); the BLE
    collection waits the model's window after each delivery instead of
    ending ~1 s after the first one.
    """
    transport, _client, _router = connected_transport(hass)
    # An unknown/splitter-class window, capped by the absolute window.
    monkeypatch.setattr(ble_mod, "inter_packet_timeout", lambda _model: 2.0)

    async def deliver_late() -> None:
        await asyncio.sleep(1.2)
        transport._read_payloads.append(b"late")
        transport._read_event.set()

    transport._read_payloads.append(b"first")
    transport._read_event.set()
    task = asyncio.create_task(deliver_late())

    payloads = await transport._collect_read_payloads(window=3.0)
    await task

    assert payloads == [b"first", b"late"]


async def test_collect_read_payloads_streaming_respects_absolute_window(
    hass: HomeAssistant,
) -> None:
    """A device streaming notifications cannot extend the read forever.

    Every delivery used to push the deadline 2 s out; the absolute window
    must cap the read instead, returning what was collected so far.
    """
    transport, _client, _router = connected_transport(hass)

    class StreamingEvent:
        """Event double that delivers one payload per wakeup."""

        def clear(self) -> None:
            """No-op clear."""

        def set(self) -> None:
            """No-op set."""

        async def wait(self) -> bool:
            """Deliver a payload and report the wakeup."""
            transport._read_payloads.append(b"stream")
            return True

    # Duck-typed Event double (clear/set/wait).
    transport._read_event = StreamingEvent()  # type: ignore[assignment]

    payloads = await asyncio.wait_for(
        transport._collect_read_payloads(window=0.05), timeout=5.0
    )

    assert payloads  # partial deliveries are still returned


# ---------------------------------------------------------------------------
# write()
# ---------------------------------------------------------------------------


async def test_write_reuses_session_by_default(hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch) -> None:
    """reuse_write_session keeps the link up after a write."""
    transport, client, _router = connected_transport(hass)
    write_char = AsyncMock()
    monkeypatch.setattr(transport, "_write_char", write_char)
    monkeypatch.setattr(transport, "_await_write_ack", AsyncMock())

    await transport.write(40, True, "BOOL")

    write_char.assert_awaited_once()
    assert write_char.await_args is not None
    frame = write_char.await_args.args[0]
    assert parse_unstuffed(bytes(unstuff_batch(frame)))["cmd"] == 0x0013
    assert client.disconnect_calls == 0


@pytest.mark.parametrize(
    ("value", "encoded"), [(3, b"\x00\x03"), (0, b"\x00\x00")]
)
async def test_write_enum_encrypts_numeric_item(
    hass: HomeAssistant, value: int, encoded: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An ENUM write uses the protocol's type-2 numeric value encoding.

    Ground truth: the enum value encoder/the numeric encoder emit
    ``[(sign<<7)|(len-1)] + magnitude``, so index 3 is ``00 03`` and index
    0 is ``00 00`` (the type-2 value encoder).
    """
    transport, _client, _router = connected_transport(hass)
    write_char = AsyncMock()
    monkeypatch.setattr(transport, "_write_char", write_char)
    monkeypatch.setattr(transport, "_await_write_ack", AsyncMock())

    await transport.write(89, value, "ENUM")

    assert write_char.await_args is not None
    frame = write_char.await_args.args[0]
    parsed = parse_unstuffed(bytes(unstuff_batch(frame)))
    raw = aes_decrypt(KEY, IV, parsed["payload"])
    assert int.from_bytes(raw[:2], "big") == (89 << 3) | 2
    assert raw[2:] == encoded


async def test_write_disconnects_when_reuse_disabled(hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch) -> None:
    """Without keep_alive/reuse_write_session the link closes after writing."""
    transport, client, _router = connected_transport(
        hass, reuse_write_session=False
    )
    monkeypatch.setattr(transport, "_write_char", AsyncMock())
    monkeypatch.setattr(transport, "_await_write_ack", AsyncMock())

    await transport.write(40, False, "BOOL")

    assert client.disconnect_calls == 1
    assert transport._client is None


async def test_write_connects_on_demand(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A write between polls establishes its own session."""
    transport = make_transport(hass)
    client = FakeClient()
    router = LiveTask()

    async def fake_connect() -> None:
        transport._client = cast_client(client)
        transport._session_active = True
        transport._iv = IV
        transport.auth_key = KEY
        transport._router_task = cast_task(router)

    monkeypatch.setattr(transport, "connect", fake_connect)
    write_char = AsyncMock()
    monkeypatch.setattr(transport, "_write_char", write_char)
    monkeypatch.setattr(transport, "_await_write_ack", AsyncMock())

    await transport.write(40, True, "BOOL")

    write_char.assert_awaited_once()
    assert client.disconnect_calls == 0


async def test_write_encrypt_failure(hass: HomeAssistant) -> None:
    """Encryption with a corrupt IV becomes TransportError."""
    transport, _client, _router = connected_transport(hass)
    transport._iv = b"short"
    with pytest.raises(TransportError, match="encrypt failed"):
        await transport.write(40, True, "BOOL")


async def test_write_failure_clears_session(hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch) -> None:
    """A write failure drops the session and raises TransportError."""
    transport, _client, _router = connected_transport(hass)
    monkeypatch.setattr(transport, "_write_char", AsyncMock(side_effect=TransportError('gone')))

    with pytest.raises(TransportError, match="gone"):
        await transport.write(40, True, "BOOL")

    assert not transport._session_active


async def test_write_waits_for_28726_result(
    hass: HomeAssistant,
) -> None:
    """The router-delivered 28726 success result completes the write."""
    transport, client, _router = connected_transport(hass)
    client.mtu_size = 247  # one GATT write per frame (the protocol's MTU)
    transport._router_task = asyncio.create_task(transport._router_loop())

    def on_write(data: bytes) -> None:
        parsed = parse_unstuffed(bytes(unstuff_batch(data)))
        if parsed["cmd"] == 0x0013:
            transport._on_notify(
                None,
                bytearray(write_result_frame(pid=parsed["packet_id"])),
            )

    client.on_write = on_write
    await transport.write(40, True, "BOOL")

    assert client.disconnect_calls == 0
    assert transport._write_ack is True
    await transport.disconnect()


async def test_write_ignores_result_for_another_pktid(
    hass: HomeAssistant,
) -> None:
    """A 28726 with a foreign pktID never arms the waiting write.

    The foreign frame is handed to the router while the wait is armed and
    must leave it unarmed, so deleting the pktID comparison fails this test
    even though the matching result arrives right after.
    """
    transport, _client, _router = connected_transport(hass)
    transport._write_waiting = True
    transport._write_waiting_pid = 1000

    await transport._handle_frame(
        bytes(unstuff_batch(write_result_frame(1001, value=5)))
    )

    assert transport._write_ack is None
    assert not transport._write_ack_event.is_set()

    await transport._handle_frame(
        bytes(unstuff_batch(write_result_frame(1000)))
    )

    assert transport._write_ack is True
    assert transport._write_ack_event.is_set()


async def test_write_no_echo_deadline_accepts_success_shape(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """No pktID echo: the deadline accepts a shape-only success, once.

    The warning is emitted once per session and the next write in the same
    session succeeds the same way without warning again.
    """
    transport, client, _router = connected_transport(hass)
    client.mtu_size = 247  # one GATT write per frame (the protocol's MTU)
    monkeypatch.setattr(ble_mod, "WRITE_ACK_TIMEOUT_S", 0.02)
    transport._router_task = asyncio.create_task(transport._router_loop())

    def on_write(data: bytes) -> None:
        parsed = parse_unstuffed(bytes(unstuff_batch(data)))
        if parsed["cmd"] == 0x0013:
            transport._on_notify(
                None,
                bytearray(write_result_frame(parsed["packet_id"] + 1)),
            )

    client.on_write = on_write
    with caplog.at_level(logging.WARNING):
        await transport.write(40, True, "BOOL")
        assert not transport._write_pid_echo_seen
        await transport.write(40, False, "BOOL")

    warnings = [
        record
        for record in caplog.records
        if "does not echo pktIDs" in record.getMessage()
    ]
    assert len(warnings) == 1
    assert not transport._write_pid_echo_seen
    await transport.disconnect()


async def test_write_no_echo_rejection_shape_stays_unconfirmed(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stale mismatched rejection shape never rejects this write.

    With no pktID echo seen, the tentative path only ever accepts a
    success shape; a rejection shape stays unconfirmed.
    """
    transport, client, _router = connected_transport(hass)
    client.mtu_size = 247  # one GATT write per frame (the protocol's MTU)
    monkeypatch.setattr(ble_mod, "WRITE_ACK_TIMEOUT_S", 0.02)
    transport._router_task = asyncio.create_task(transport._router_loop())

    def on_write(data: bytes) -> None:
        parsed = parse_unstuffed(bytes(unstuff_batch(data)))
        if parsed["cmd"] == 0x0013:
            transport._on_notify(
                None,
                bytearray(
                    write_result_frame(parsed["packet_id"] + 1, value=5)
                ),
            )

    client.on_write = on_write
    with pytest.raises(WriteAckTimeoutError, match="no 28726 write result"):
        await transport.write(40, True, "BOOL")

    await transport.disconnect()


async def test_write_echo_seen_session_keeps_strict_matching(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Once a session echoed a pktID, a stale shape-only success cannot confirm.

    The first matching result proves the echo; the later mismatched success
    is a stale reply and must not be accepted even at the deadline.
    """
    transport, client, _router = connected_transport(hass)
    client.mtu_size = 247  # one GATT write per frame (the protocol's MTU)
    monkeypatch.setattr(ble_mod, "WRITE_ACK_TIMEOUT_S", 0.02)
    transport._router_task = asyncio.create_task(transport._router_loop())
    writes = 0

    def on_write(data: bytes) -> None:
        nonlocal writes
        parsed = parse_unstuffed(bytes(unstuff_batch(data)))
        if parsed["cmd"] == 0x0013:
            writes += 1
            if writes == 1:
                transport._on_notify(
                    None, bytearray(write_result_frame(parsed["packet_id"]))
                )
            else:
                transport._on_notify(
                    None,
                    bytearray(write_result_frame(parsed["packet_id"] + 1)),
                )

    client.on_write = on_write
    await transport.write(40, True, "BOOL")
    assert transport._write_pid_echo_seen

    with pytest.raises(WriteAckTimeoutError, match="no 28726 write result"):
        await transport.write(40, False, "BOOL")

    await transport.disconnect()


async def test_write_no_echo_later_rejection_clears_tentative_success(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stale success followed by this write's rejection stays unconfirmed.

    While echo is unproven the latest mismatched shape is the tentative
    candidate: the rejection shape clears the earlier success, so the
    deadline raises instead of confirming a write the device rejected.
    """
    transport, client, _router = connected_transport(hass)
    client.mtu_size = 247  # one GATT write per frame (the protocol's MTU)
    monkeypatch.setattr(ble_mod, "WRITE_ACK_TIMEOUT_S", 0.02)
    transport._router_task = asyncio.create_task(transport._router_loop())

    def on_write(data: bytes) -> None:
        parsed = parse_unstuffed(bytes(unstuff_batch(data)))
        if parsed["cmd"] == 0x0013:
            pid = parsed["packet_id"]
            transport._on_notify(None, bytearray(write_result_frame(pid + 1)))
            transport._on_notify(
                None, bytearray(write_result_frame(pid + 1, value=5))
            )

    client.on_write = on_write
    with pytest.raises(WriteAckTimeoutError, match="no 28726 write result"):
        await transport.write(40, True, "BOOL")

    assert transport._write_tentative_success is False
    await transport.disconnect()


async def test_write_no_echo_later_success_after_rejection_is_tentative(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reverse ordering keeps the latest shape: the success is accepted.

    Pins the chosen policy — a mismatched rejection never commits anything
    by itself, so a later mismatched success still becomes the tentative
    candidate accepted at the deadline.
    """
    transport, client, _router = connected_transport(hass)
    client.mtu_size = 247  # one GATT write per frame (the protocol's MTU)
    monkeypatch.setattr(ble_mod, "WRITE_ACK_TIMEOUT_S", 0.02)
    transport._router_task = asyncio.create_task(transport._router_loop())

    def on_write(data: bytes) -> None:
        parsed = parse_unstuffed(bytes(unstuff_batch(data)))
        if parsed["cmd"] == 0x0013:
            pid = parsed["packet_id"]
            transport._on_notify(
                None, bytearray(write_result_frame(pid + 1, value=5))
            )
            transport._on_notify(None, bytearray(write_result_frame(pid + 1)))

    client.on_write = on_write
    await transport.write(40, True, "BOOL")

    assert transport._write_tentative_success is True
    assert not transport._write_pid_echo_seen
    await transport.disconnect()


async def test_write_duplicate_same_pid_rejection_keeps_success(
    hass: HomeAssistant,
) -> None:
    """A duplicate same-pktID rejection cannot overwrite a committed success.

    Both frames are queued before the waiter resumes, so the second frame
    reaches the router while the first success is already committed.
    """
    transport, client, _router = connected_transport(hass)
    client.mtu_size = 247  # one GATT write per frame (the protocol's MTU)
    transport._router_task = asyncio.create_task(transport._router_loop())

    def on_write(data: bytes) -> None:
        parsed = parse_unstuffed(bytes(unstuff_batch(data)))
        if parsed["cmd"] == 0x0013:
            pid = parsed["packet_id"]
            transport._on_notify(None, bytearray(write_result_frame(pid)))
            transport._on_notify(
                None, bytearray(write_result_frame(pid, value=5))
            )

    client.on_write = on_write
    await transport.write(40, True, "BOOL")

    assert transport._write_ack is True
    await transport.disconnect()


async def test_write_duplicate_same_pid_rejection_then_success_keeps_rejection(
    hass: HomeAssistant,
) -> None:
    """The duplicate policy is first-wins in both directions.

    A same-pktID rejection followed by a same-pktID success must reject:
    the device's first answer is authoritative (pre-fdbc595 the router
    overwrote the committed result, so this ordering returned success).
    """
    transport, client, _router = connected_transport(hass)
    client.mtu_size = 247  # one GATT write per frame (the protocol's MTU)
    transport._router_task = asyncio.create_task(transport._router_loop())

    def on_write(data: bytes) -> None:
        parsed = parse_unstuffed(bytes(unstuff_batch(data)))
        if parsed["cmd"] == 0x0013:
            pid = parsed["packet_id"]
            transport._on_notify(
                None, bytearray(write_result_frame(pid, value=5))
            )
            transport._on_notify(None, bytearray(write_result_frame(pid)))

    client.on_write = on_write
    with pytest.raises(WriteRejectedError, match="rejected"):
        await transport.write(40, True, "BOOL")

    assert transport._write_ack is False
    await transport.disconnect()


async def test_write_rejected_result_raises(
    hass: HomeAssistant,
) -> None:
    """A 28726 non-success result surfaces as WriteRejectedError."""
    transport, client, _router = connected_transport(hass)
    client.mtu_size = 247  # one GATT write per frame (the protocol's MTU)
    transport._router_task = asyncio.create_task(transport._router_loop())

    def on_write(data: bytes) -> None:
        parsed = parse_unstuffed(bytes(unstuff_batch(data)))
        if parsed["cmd"] == 0x0013:
            transport._on_notify(
                None,
                bytearray(write_result_frame(parsed["packet_id"], value=5)),
            )

    client.on_write = on_write
    with pytest.raises(WriteRejectedError, match="rejected"):
        await transport.write(40, True, "BOOL")

    await transport.disconnect()


async def test_write_ack_timeout_raises(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No 28726 within the window is an unconfirmed write."""
    transport, _client, _router = connected_transport(hass)
    monkeypatch.setattr(ble_mod, "WRITE_ACK_TIMEOUT_S", 0.02)

    with pytest.raises(WriteAckTimeoutError, match="no 28726 write result"):
        await transport.write(40, True, "BOOL")


async def test_write_session_lost_while_waiting_fails_fast(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A session dying during the wait fails immediately, not after the window."""
    transport, client, _router = connected_transport(hass)
    monkeypatch.setattr(ble_mod, "WRITE_ACK_TIMEOUT_S", 30.0)

    def on_write(_data: bytes) -> None:
        transport._session_active = False

    client.on_write = on_write
    with pytest.raises(WriteAckTimeoutError, match="BLE session lost"):
        await transport.write(40, True, "BOOL")


async def test_unsolicited_write_result_is_absorbed(
    hass: HomeAssistant, caplog: pytest.LogCaptureFixture
) -> None:
    """A 28726 with no write waiting is logged and dropped."""
    transport, _client, _router = connected_transport(hass)

    with caplog.at_level(logging.DEBUG):
        await transport._handle_frame(bytes(unstuff_batch(write_result_frame())))

    assert "ignoring unsolicited 28726" in caplog.text


# ---------------------------------------------------------------------------
# disconnect()
# ---------------------------------------------------------------------------


async def test_disconnect_resets_write_echo_session_state(
    hass: HomeAssistant,
) -> None:
    """Echo/no-echo session flags never survive a client teardown."""
    transport, _client, _router = connected_transport(hass)
    transport._write_pid_echo_seen = True
    transport._write_tentative_success = True
    transport._write_no_echo_warned = True

    await transport.disconnect()

    assert transport._write_pid_echo_seen is False
    assert transport._write_tentative_success is False
    assert transport._write_no_echo_warned is False


async def test_teardown_resets_write_echo_session_state(
    hass: HomeAssistant,
) -> None:
    """The router-crash teardown path clears the echo state too.

    ``_async_teardown`` is the fatal-error session reset; it must clear
    the same flags as an explicit disconnect.
    """
    transport, _client, _router = connected_transport(hass)
    transport._write_pid_echo_seen = True
    transport._write_tentative_success = True
    transport._write_no_echo_warned = True

    await transport._async_teardown(transport._client)

    assert transport._write_pid_echo_seen is False
    assert transport._write_tentative_success is False
    assert transport._write_no_echo_warned is False
    assert transport._client is None


async def test_no_echo_warning_reemitted_after_session_restart(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A fresh session re-learns (and re-warns) the shape-only fallback.

    The first session's acceptance must not leak into the second: with the
    session flags reset, the second write again needs no echo and warns
    again.
    """
    transport, client, _router = connected_transport(hass)
    client.mtu_size = 247  # one GATT write per frame (the protocol's MTU)
    monkeypatch.setattr(ble_mod, "WRITE_ACK_TIMEOUT_S", 0.02)
    transport._router_task = asyncio.create_task(transport._router_loop())

    def on_write(data: bytes) -> None:
        parsed = parse_unstuffed(bytes(unstuff_batch(data)))
        if parsed["cmd"] == 0x0013:
            transport._on_notify(
                None,
                bytearray(write_result_frame(parsed["packet_id"] + 1)),
            )

    client.on_write = on_write
    with caplog.at_level(logging.WARNING):
        await transport.write(40, True, "BOOL")
        assert transport._write_no_echo_warned is True
        await transport.disconnect()
        assert transport._write_no_echo_warned is False
        assert transport._write_pid_echo_seen is False
        # Fresh session on the same transport object.
        fresh = FakeClient()
        fresh.mtu_size = 247
        fresh.on_write = on_write
        transport._client = cast_client(fresh)
        transport._session_active = True
        transport._iv = IV
        transport._router_task = asyncio.create_task(transport._router_loop())
        await transport.write(40, False, "BOOL")
        await transport.disconnect()

    warnings = [
        record
        for record in caplog.records
        if "does not echo pktIDs" in record.getMessage()
    ]
    assert len(warnings) == 2


async def test_disconnect_clears_tasks_queue_and_client(
    hass: HomeAssistant,
) -> None:
    """Disconnect cancels tasks, drains the queue and drops the client."""
    transport = make_transport(hass)
    client = FakeClient(disconnect_error=BleakError("already gone"))
    transport._client = cast_client(client)
    transport._session_active = True
    transport._iv = IV
    transport._notify_queue.put_nowait(b"pending")
    transport._rx_raw = b"\xaa"
    transport._frame_buffer += b"\xaa\xaa"
    transport._read_active = True

    await transport.disconnect()

    assert transport._notify_queue.empty()
    assert client.disconnect_calls == 1
    assert transport._client is None
    assert transport._iv is None
    assert transport._rx_raw == b""
    assert not transport._frame_buffer
    assert not transport._read_active


async def test_disconnect_cancels_router_and_heartbeat(
    hass: HomeAssistant,
) -> None:
    """Running router/heartbeat tasks are cancelled and awaited."""
    transport = make_transport(hass)
    router = asyncio.create_task(asyncio.Event().wait())
    heartbeat = asyncio.create_task(asyncio.Event().wait())
    transport._router_task = router
    transport._heartbeat_task = heartbeat

    await transport.disconnect()

    assert router.cancelled()
    assert heartbeat.cancelled()
    assert transport._router_task is None
    assert transport._heartbeat_task is None


def test_build_read_payload_and_encrypt_packet_helpers() -> None:
    """The packet helpers build the raw id payload and verifiable AES frames."""
    assert build_read_payload([50, 89]) == struct.pack(">HH", 50, 89)
    assert build_read_payload([]) == b""

    enc_frame = bytes(unstuff_batch(encrypt_packet(1, 0x0011, KEY, IV, b"\x01")))
    assert verify_frame(enc_frame)
    parsed = parse_unstuffed(enc_frame)
    assert parsed["cmd"] == 0x0011
    assert parsed["payload"] != b"\x01"
    assert aes_decrypt(KEY, IV, parsed["payload"]) == b"\x01"
