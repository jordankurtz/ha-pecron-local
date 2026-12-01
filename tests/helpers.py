"""Shared helpers for the test suite (real integration modules)."""

import asyncio
import base64
import struct
from types import SimpleNamespace
from typing import Any, cast, override

from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData
from bluetooth_data_tools import monotonic_time_coarse
from homeassistant.components.bluetooth import BluetoothServiceInfoBleak
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity import Entity
from homeassistant.helpers.entity_platform import async_get_platforms
import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

import custom_components.pecron_local as init_mod
from custom_components.pecron_local.cloud import CloudSession
from custom_components.pecron_local.const import (
    BLE_COMPANY_ID,
    CONF_AUTH_KEY,
    CONF_HOST,
    DEFAULT_EFFICIENCY_FLOOR_PCT,
    DEFAULT_POLL_INTERVAL,
    DOMAIN,
)
from custom_components.pecron_local.coordinator import PecronCoordinator
from custom_components.pecron_local.transport.base import PecronTransport

__all__ = [
    "ADDRESS",
    "OTHER_ADDRESS",
    "TEST_AUTH_KEY_B64",
    "TEST_HOST",
    "FakeTransport",
    "FakeTransportFactory",
    "GatedAsyncio",
    "encode_struct_item",
    "get_entity",
    "make_coordinator",
    "make_entry",
    "make_service_info",
    "quec_advertisement_payload",
    "setup_entry_with_platforms",
]


def encode_struct_item(item_id: int, count: int) -> bytes:
    """Build a TTLV STRUCT item: key (id<<3)|4 + u16 child count.

    Test-only fixture builder: production only consumes STRUCT items
    (parse_data_report), it never builds them.
    """
    return struct.pack(">H", (item_id << 3) | 4) + struct.pack(">H", count)

ADDRESS = "AA:BB:CC:DD:EE:FF"
OTHER_ADDRESS = "11:22:33:44:55:66"
TEST_HOST = "192.0.2.10"
# 16-byte key, base64 encoded (the shape the config flow validates).
TEST_AUTH_KEY_B64 = base64.b64encode(b"pecron-test-key!").decode()

# The example E1000LFP advertisement:
# "EC" | ver=2 | pkLen=6 | "p11vxg" | dkLen=6 | dk | status | flags.
SAMPLE_ADV = bytes.fromhex("454300020670313176786706a1b2c3d4e5f6040714")


def quec_advertisement_payload(
    *,
    product_key: str = "p11vxg",
    device_key: str = "a1b2c3d4e5f6",
    version: int = 2,
    status: int = 0x04,
    flags: int = 0x0714,
) -> bytes:
    """Build a Quectel manufacturer payload (company 21841, "EC" tag).

    Layout: ``"EC" | version u16 BE | pkLen | product key | dkLen |
    device key raw bytes | status u8 | flags u16 BE`` (see
    ``tsl.parse_quec_advertisement``). The defaults reproduce the
    example E1000LFP advertisement.
    """
    product = product_key.encode("ascii")
    device = bytes.fromhex(device_key)
    return (
        b"EC"
        + version.to_bytes(2, "big")
        + bytes([len(product)])
        + product
        + bytes([len(device)])
        + device
        + bytes([status])
        + flags.to_bytes(2, "big")
    )


def make_service_info(
    *,
    address: str = ADDRESS,
    name: str = "QUEC_BLE",
    manufacturer_data: dict[int, bytes] | None = None,
    service_data: dict[str, bytes] | None = None,
    service_uuids: list[str] | None = None,
    rssi: int = -55,
    time: float | None = None,
    connectable: bool = True,
) -> BluetoothServiceInfoBleak:
    """Build a real BluetoothServiceInfoBleak advertisement fixture.

    Defaults to the example E1000LFP Quectel advertisement
    (product key ``p11vxg``); ``advertisement`` carries the same
    manufacturer data because the config flow reads it through
    ``discovery_info.advertisement.manufacturer_data``.
    """
    if manufacturer_data is None:
        manufacturer_data = {BLE_COMPANY_ID: SAMPLE_ADV}
    manufacturer = dict(manufacturer_data)
    services = {} if service_data is None else dict(service_data)
    uuids = [] if service_uuids is None else list(service_uuids)
    advertisement = AdvertisementData(
        local_name=name,
        manufacturer_data=manufacturer,
        service_data=services,
        service_uuids=uuids,
        tx_power=None,
        rssi=rssi,
        platform_data=(),
    )
    return BluetoothServiceInfoBleak(
        name=name,
        address=address,
        rssi=rssi,
        manufacturer_data=manufacturer,
        service_data=services,
        service_uuids=uuids,
        source="local",
        device=cast(BLEDevice, SimpleNamespace(address=address, name=name)),
        advertisement=advertisement,
        connectable=connectable,
        time=monotonic_time_coarse() if time is None else time,
        tx_power=None,
    )


def make_entry(
    hass: HomeAssistant,
    *,
    data: dict[str, Any] | None = None,
    options: dict[str, Any] | None = None,
    title: str = "Pecron Mock",
    unique_id: str | None = None,
    version: int = 1,
) -> MockConfigEntry:
    """Create a MockConfigEntry for the integration and register it on hass.

    Defaults to a TCP entry (host + auth key); pass ``data`` for Bluetooth-only,
    cloud or migration variants. ``version`` supports migration tests
    (MockConfigEntry defaults to the v1 schema).
    """
    if data is None:
        data = {CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST}
    entry = MockConfigEntry(
        domain=DOMAIN,
        title=title,
        data=data,
        options=options or {},
        unique_id=unique_id,
        version=version,
    )
    entry.add_to_hass(hass)
    return entry


def make_coordinator(
    hass: HomeAssistant,
    *,
    data: dict[str, Any] | None = None,
    options: dict[str, Any] | None = None,
    title: str = "Pecron Mock",
    transports: list[PecronTransport] | None = None,
    poll_interval: int = DEFAULT_POLL_INTERVAL,
    effective_controls: dict | None = None,
    efficiency_floor_pct: float = DEFAULT_EFFICIENCY_FLOOR_PCT,
    cloud_session: CloudSession | None = None,
) -> tuple[PecronCoordinator, MockConfigEntry]:
    """Build a real coordinator around fake transports (no I/O).

    Returns ``(coordinator, entry)`` like the test harness. The
    coordinator constructor only stores state — the caller decides when
    (and whether) to run a refresh.
    """
    entry = make_entry(hass, data=data, options=options, title=title)
    coordinator = PecronCoordinator(
        hass,
        entry,
        [FakeTransport()] if transports is None else transports,
        poll_interval=poll_interval,
        effective_controls=effective_controls,
        efficiency_floor_pct=efficiency_floor_pct,
        cloud_session=cloud_session,
    )
    return coordinator, entry


class FakeTransport(PecronTransport):
    """Controllable stand-in for the real TCP/BLE transports.

    Records every call. ``read_results`` are returned in order; the last
    entry repeats once the queue is exhausted. Errors can be injected per
    operation to exercise the coordinator's retry/failover paths.

    ``connected`` is a plain attribute (overriding the base-class property)
    so tests can flip it directly as well as via connect/disconnect.
    """

    connected: bool = False

    def __init__(
        self,
        *,
        controls: dict | None = None,
        read_results: list[dict] | None = None,
        connect_error: Exception | None = None,
        read_error: Exception | None = None,
        write_error: Exception | None = None,
        model: str | None = None,
    ) -> None:
        """Store the scripted results and start disconnected."""
        self.controls = controls
        self.model = model
        self.read_results = list(read_results or [])
        self.connect_error = connect_error
        self.read_error = read_error
        self.write_error = write_error
        self.connected = False
        self.connect_calls = 0
        self.disconnect_calls = 0
        self.read_calls = 0
        self.writes: list[tuple[int, object, str]] = []

    @override
    async def connect(self) -> None:
        """Open the fake session (or raise the injected error)."""
        self.connect_calls += 1
        if self.connect_error is not None:
            raise self.connect_error
        self.connected = True

    @override
    async def disconnect(self) -> None:
        """Close the fake session."""
        self.disconnect_calls += 1
        self.connected = False

    @override
    async def read(self) -> dict:
        """Return the next scripted read result (or raise the injected error)."""
        self.read_calls += 1
        if self.read_error is not None:
            raise self.read_error
        if not self.read_results:
            return {}
        if len(self.read_results) > 1:
            return dict(self.read_results.pop(0))
        return dict(self.read_results[0])

    @override
    async def write(
        self, data_point_id: int, value: object, ctrl_type: str
    ) -> None:
        """Record a write (or raise the injected error)."""
        self.writes.append((data_point_id, value, ctrl_type))
        if self.write_error is not None:
            raise self.write_error


class FakeTransportFactory:
    """Callable replacement for the module-bound transport classes.

    Patch ``custom_components.pecron_local.TcpTransport`` /
    ``BleTransport`` (or the ``config_flow`` module attributes) with an
    instance of this so the integration builds ``FakeTransport`` objects
    instead of real sockets/radios. Every construction is recorded.
    """

    def __init__(self, read_results: list[dict] | None = None) -> None:
        """Start with no created transports; script reads when provided."""
        self.read_results = list(read_results or [])
        self.created: list[FakeTransport] = []
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    def __call__(self, *args: Any, **kwargs: Any) -> FakeTransport:
        """Build and record a fake transport."""
        self.calls.append((args, dict(kwargs)))
        transport = FakeTransport(
            controls=kwargs.get("controls"), model=kwargs.get("model")
        )
        if self.read_results:
            transport.read_results = list(self.read_results)
        self.created.append(transport)
        return transport


async def setup_entry_with_platforms(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
    *,
    data: dict[str, Any] | None = None,
    options: dict[str, Any] | None = None,
    read_results: list[dict] | None = None,
    title: str = "Pecron Mock",
) -> tuple[MockConfigEntry, FakeTransportFactory]:
    """Load a real entry and let the platforms create their entities.

    Both module-bound transport classes are replaced with recording fake
    factories (a host-only entry only builds the TCP one), the entry is set
    up through HA so every platform runs its real ``async_setup_entry``,
    and the TCP factory is returned for write/read scripting.
    """
    tcp_factory = FakeTransportFactory(read_results=read_results)
    ble_factory = FakeTransportFactory(read_results=read_results)
    monkeypatch.setattr(init_mod, "TcpTransport", tcp_factory)
    monkeypatch.setattr(init_mod, "BleTransport", ble_factory)
    entry = make_entry(hass, data=data, options=options, title=title)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return entry, tcp_factory


class GatedAsyncio:
    """Stand-in for a module's ``asyncio`` whose sleep waits on a gate.

    The platform modules call ``asyncio.sleep`` through their module-level
    import, so replacing just that module attribute
    (``monkeypatch.setattr(switch_mod, "asyncio", gated)``) pauses the
    post-write verification without touching the real event loop or other
    integrations.
    """

    def __init__(self) -> None:
        """Start with a closed gate."""
        self.gate = asyncio.Event()

    async def sleep(self, _seconds: float) -> None:
        """Block until the test opens the gate."""
        await self.gate.wait()

    def release(self) -> None:
        """Open the gate so pending sleeps complete."""
        self.gate.set()


def get_entity(hass: HomeAssistant, platform: str, entry_id: str, key: str) -> Entity:
    """Return the loaded entity with unique id ``{entry_id}_{key}``.

    Disabled-by-default entities are registered but not added to the state
    machine, so they are not reachable here; look those up in the entity
    registry instead (``async_get_entity_id``).
    """
    unique_id = f"{entry_id}_{key}"
    for entity_platform in async_get_platforms(hass, DOMAIN):
        if entity_platform.domain != platform:
            continue
        for entity in entity_platform.entities.values():
            if entity.unique_id == unique_id:
                return entity
    raise AssertionError(f"entity {platform}.{key} was not loaded")
