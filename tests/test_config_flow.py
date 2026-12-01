"""Home Assistant-level config, reauth, reconfigure and options flow tests.

Every test drives the real flow classes through ``hass.config_entries``
with the module-bound cloud/transport/scan names patched, so the flows'
own validation, probe, entry-update and reload semantics run for real
(no socket, no radio, no cloud).
"""

import asyncio
import base64
import ipaddress
import itertools
import json
from pathlib import Path
import re
import struct
from types import SimpleNamespace
from typing import Any, cast, override
from unittest.mock import AsyncMock, MagicMock

from homeassistant.components import bluetooth, network as hass_network
from homeassistant.config_entries import (
    SOURCE_BLUETOOTH,
    SOURCE_REAUTH,
    SOURCE_RECONFIGURE,
    SOURCE_USER,
    ConfigEntryState,
    ConfigFlowResult,
)
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import device_registry as dr, selector
from homeassistant.helpers.device_registry import DeviceEntry
import pytest
from pytest_homeassistant_custom_component.common import mock_component

from conftest import inject_advertisement
import custom_components.pecron_local as init_mod
from custom_components.pecron_local import config_flow
from custom_components.pecron_local.cloud import CloudAuthError
from custom_components.pecron_local.const import (
    BLE_COMPANY_ID,
    CONF_AUTH_KEY,
    CONF_DEVICE_KEY,
    CONF_EFFICIENCY_FLOOR_PCT,
    CONF_EMAIL,
    CONF_ENUM_VIA_CLOUD,
    CONF_EXTERNAL_BATTERY_ENABLED,
    CONF_EXTERNAL_BATTERY_POWER_ENTITY,
    CONF_EXTERNAL_BATTERY_SOC_ENTITY,
    CONF_HOST,
    CONF_KEEP_ALIVE,
    CONF_MAC,
    CONF_MODEL,
    CONF_PASSWORD,
    CONF_POLL_INTERVAL,
    CONF_PREFERRED_TRANSPORT,
    CONF_PRODUCT_KEY,
    CONF_REGION,
    CONF_REUSE_WRITE_SESSION,
    CONF_TSL,
    DEFAULT_POLL_INTERVAL,
    DOMAIN,
    REGIONS,
    TransportPreference,
)
from custom_components.pecron_local.protocol import build_packet, byte_stuff
from custom_components.pecron_local.protocol.report import encode_bytes_item
from custom_components.pecron_local.transport.base import (
    PecronTransport,
    TransportAuthError,
    TransportError,
)
from helpers import (
    ADDRESS,
    OTHER_ADDRESS,
    TEST_AUTH_KEY_B64,
    TEST_HOST,
    FakeTransportFactory,
    make_entry,
    make_service_info,
    quec_advertisement_payload,
)


def _as_streams(
    reader: object, writer: object
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Cast the duck-typed stream doubles to the fingerprint signature."""
    return cast(asyncio.StreamReader, reader), cast(asyncio.StreamWriter, writer)


OTHER_HOST = "192.0.2.20"
FOUND_HOST = "192.0.2.55"
DEVICE_KEY = "A1B2C3D4E5F6"
OTHER_DEVICE_KEY = "AABBCCDDEEFF"
NEW_AUTH_KEY_B64 = base64.b64encode(b"rotated-auth-key").decode()

IV_RESPONSE = build_packet(1000, 0x7033, encode_bytes_item(1, b"random-string-1"))


def _raw_frame(
    cmd: int, payload: bytes = b"", packet_id: int = 1, *, bad_checksum: bool = False
) -> bytes:
    """Build an unstuffed frame, optionally with a corrupted checksum."""
    inner = struct.pack(">HH", packet_id, cmd) + payload
    length = len(inner) + 1
    checksum = sum(inner) & 0xFF
    if bad_checksum:
        checksum ^= 0xFF
    return (
        b"\xaa\xaa" + struct.pack(">H", length) + bytes([checksum]) + inner
    )


BAD_CHECKSUM_FRAME = byte_stuff(_raw_frame(0x7033, bad_checksum=True))


# ---------------------------------------------------------------------------
# Doubles
# ---------------------------------------------------------------------------


class _FakeTransport:
    """Minimal transport double for the config-flow connection probe."""

    def __init__(
        self,
        *,
        connect_error: Exception | None = None,
        read_result: dict | None = None,
        read_error: Exception | None = None,
        disconnect_error: Exception | None = None,
    ) -> None:
        """Configure the scripted probe behaviour."""
        self.connect_error = connect_error
        self.read_result = {} if read_result is None else read_result
        self.read_error = read_error
        self.disconnect_error = disconnect_error
        self.connected = False
        self.connect_calls = 0
        self.read_calls = 0
        self.disconnect_calls = 0

    async def connect(self) -> None:
        """Open the fake session (or raise the injected error)."""
        self.connect_calls += 1
        if self.connect_error is not None:
            raise self.connect_error
        self.connected = True

    async def read(self) -> dict:
        """Return the scripted read result (or raise the injected error)."""
        self.read_calls += 1
        if self.read_error is not None:
            raise self.read_error
        return self.read_result

    async def disconnect(self) -> None:
        """Close the fake session (or raise the injected error)."""
        self.disconnect_calls += 1
        self.connected = False
        if self.disconnect_error is not None:
            raise self.disconnect_error


class _TransportFactory:
    """Callable replacement for config_flow.TcpTransport / BleTransport."""

    def __init__(self, **kwargs: Any) -> None:
        """Store the transport-kwargs applied to every created double."""
        self.kwargs = kwargs
        self.created: list[_FakeTransport] = []
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    def __call__(self, *args: Any, **kwargs: Any) -> _FakeTransport:
        """Build and record a transport double."""
        self.calls.append((args, dict(kwargs)))
        transport = _FakeTransport(**self.kwargs)
        self.created.append(transport)
        return transport


class _Probe:
    """The patched probe transports for a test."""

    def __init__(self, tcp: _TransportFactory, ble: _TransportFactory) -> None:
        """Store both factories."""
        self.tcp = tcp
        self.ble = ble


@pytest.fixture
def probe(monkeypatch: pytest.MonkeyPatch) -> _Probe:
    """Patch the probe transports and the bluetooth lookups they use."""
    tcp = _TransportFactory()
    ble = _TransportFactory()
    monkeypatch.setattr(config_flow, "TcpTransport", tcp)
    monkeypatch.setattr(config_flow, "BleTransport", ble)
    monkeypatch.setattr(
        bluetooth,
        "async_ble_device_from_address",
        lambda *args, **kwargs: SimpleNamespace(address=ADDRESS),
    )
    monkeypatch.setattr(
        config_flow, "async_discovered_service_info", lambda *args, **kwargs: []
    )
    # Entry reloads scheduled by update-and-abort must fail as domain
    # errors too instead of reaching for real sockets or radios.
    monkeypatch.setattr(
        init_mod,
        "TcpTransport",
        _TransportFactory(connect_error=TransportError("not in test")),
    )
    monkeypatch.setattr(
        init_mod,
        "BleTransport",
        _TransportFactory(connect_error=TransportError("not in test")),
    )
    return _Probe(tcp, ble)


class _FakeReader:
    """StreamReader double serving canned chunks; empty list means EOF."""

    def __init__(self, chunks: list[bytes] | None = None) -> None:
        """Store the scripted chunks."""
        self.chunks = list(chunks or [])

    async def read(self, _n: int) -> bytes:
        """Return the next scripted chunk."""
        if not self.chunks:
            return b""
        return self.chunks.pop(0)


class _HangingReader:
    """StreamReader double that never returns, to exercise timeouts."""

    async def read(self, _n: int) -> bytes:
        """Block until cancelled by the enclosing timeout."""
        await asyncio.Event().wait()
        raise AssertionError("unreachable")


class _FakeWriter:
    """StreamWriter double recording writes and close()."""

    def __init__(self, *, drain_error: Exception | None = None) -> None:
        """Start with no writes; optionally fail every drain."""
        self.written: list[bytes] = []
        self.closed = False
        self.drain_error = drain_error

    def write(self, data: bytes) -> None:
        """Record one write."""
        self.written.append(data)

    async def drain(self) -> None:
        """Flush (or raise the injected connection error)."""
        if self.drain_error is not None:
            raise self.drain_error

    def close(self) -> None:
        """Mark the writer closed."""
        self.closed = True

    async def wait_closed(self) -> None:
        """Wait for the close (no-op)."""


def _patch_cloud(
    monkeypatch: pytest.MonkeyPatch,
    *,
    login: AsyncMock | None = None,
    devices: list[dict] | None = None,
    auth_key: str | None = TEST_AUTH_KEY_B64,
    auth_error: Exception | None = None,
    tsl: dict | None = None,
    tsl_error: Exception | None = None,
) -> dict[str, Any]:
    """Patch every module-bound cloud call used by the flow."""
    patched = {
        "cloud_login": login
        or AsyncMock(return_value={"token": "tok", "uid": "u", "expires_at": 0.0}),
        "fetch_user_devices": AsyncMock(return_value=list(devices or [])),
        "fetch_auth_key": (
            AsyncMock(side_effect=auth_error)
            if auth_error is not None
            else AsyncMock(return_value=auth_key)
        ),
        "fetch_product_tsl": (
            AsyncMock(side_effect=tsl_error)
            if tsl_error is not None
            else AsyncMock(return_value={} if tsl is None else tsl)
        ),
    }
    for name, mock in patched.items():
        monkeypatch.setattr(config_flow, name, mock)
    return patched


def _patch_scan(
    monkeypatch: pytest.MonkeyPatch,
    *,
    subnets: list[ipaddress.IPv4Network] | None = None,
    found: list[dict] | None = None,
) -> None:
    """Replace the LAN scan with a deterministic fake."""

    async def fake_subnets(_hass: HomeAssistant) -> list[ipaddress.IPv4Network]:
        return (
            subnets
            if subnets is not None
            else [ipaddress.IPv4Network("192.0.2.0/24")]
        )

    async def fake_scan(_subnets: list[ipaddress.IPv4Network]) -> list[dict]:
        return list(found or [])

    monkeypatch.setattr(config_flow, "_async_local_subnets", fake_subnets)
    monkeypatch.setattr(config_flow, "scan_for_devices", fake_scan)


def _entry_data(**overrides: Any) -> dict[str, Any]:
    """Default TCP entry data with overrides."""
    data: dict[str, Any] = {
        CONF_AUTH_KEY: TEST_AUTH_KEY_B64,
        CONF_HOST: TEST_HOST,
        CONF_MAC: None,
    }
    data.update(overrides)
    return data


async def _start_user(hass: HomeAssistant) -> ConfigFlowResult:
    """Start a user-sourced config flow."""
    return await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )


async def _configure(
    hass: HomeAssistant, flow_id: str, data: dict
) -> ConfigFlowResult:
    """Submit one flow step."""
    return await hass.config_entries.flow.async_configure(flow_id, user_input=data)


async def _start_reconfigure(hass: HomeAssistant, entry) -> ConfigFlowResult:
    """Start a reconfigure flow for ``entry``."""
    return await hass.config_entries.flow.async_init(
        DOMAIN,
        context={"source": SOURCE_RECONFIGURE, "entry_id": entry.entry_id},
    )


async def _start_reauth(hass: HomeAssistant, entry) -> ConfigFlowResult:
    """Start a reauth flow for ``entry`` (as HA's auth-failure path does)."""
    return await hass.config_entries.flow.async_init(
        DOMAIN,
        context={
            "source": SOURCE_REAUTH,
            "entry_id": entry.entry_id,
            "unique_id": entry.unique_id,
        },
        data=dict(entry.data),
    )


async def _start_options(hass: HomeAssistant, entry) -> ConfigFlowResult:
    """Start the options flow for ``entry``."""
    return await hass.config_entries.options.async_init(entry.entry_id)


async def _configure_options(
    hass: HomeAssistant, flow_id: str, data: dict
) -> ConfigFlowResult:
    """Submit the options form."""
    return await hass.config_entries.options.async_configure(flow_id, user_input=data)


def _flow_for(hass: HomeAssistant, flow_id: str) -> config_flow.PecronLocalConfigFlow:
    """Return the live flow handler object for ``flow_id``."""
    return cast(config_flow.PecronLocalConfigFlow, hass.config_entries.flow._progress[flow_id])


def _marker_value(schema, marker) -> Any:
    """Value of the first schema key whose name matches ``marker.schema``."""
    for key in schema.schema:
        if getattr(key, "schema", key) == marker:
            return schema.schema[key]
    raise AssertionError(f"{marker} not in schema")


def _marker_for(schema, name: str):
    """Return the schema marker with the given field name."""
    for key in schema.schema:
        if getattr(key, "schema", key) == name:
            return key
    raise AssertionError(f"{name} not in schema")


# ---------------------------------------------------------------------------
# LAN scan helpers and fingerprint
# ---------------------------------------------------------------------------


async def test_local_subnets_from_enabled_adapters(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Disabled adapters are skipped and duplicate subnets collapsed."""
    adapters = [
        {
            "enabled": False,
            "ipv4": [{"address": "10.9.9.9", "network_prefix": 24}],
        },
        {
            "enabled": True,
            "ipv4": [
                {"address": "192.168.1.10", "network_prefix": 24},
                {"address": "10.1.0.1", "network_prefix": 16},
            ],
        },
        {
            "enabled": True,
            "ipv4": [{"address": "192.168.1.11", "network_prefix": 24}],
        },
    ]
    monkeypatch.setattr(
        hass_network,
        "async_get_adapters",
        AsyncMock(return_value=adapters),
    )

    subnets = await config_flow._async_local_subnets(hass)

    assert [str(subnet) for subnet in subnets] == ["192.168.1.0/24", "10.1.0.0/16"]


def test_probe_order_strides_and_interleaves() -> None:
    """A /16 is strided over the whole range and subnets interleave."""
    big = config_flow._probe_order([ipaddress.IPv4Network("10.0.0.0/16")])

    assert list(itertools.islice(big, 3)) == [
        "10.0.0.1",
        "10.0.0.129",
        "10.0.1.1",
    ]

    pair = config_flow._probe_order(
        [
            ipaddress.IPv4Network("10.0.0.0/24"),
            ipaddress.IPv4Network("10.0.1.0/24"),
        ]
    )
    assert list(itertools.islice(pair, 4)) == [
        "10.0.0.1",
        "10.0.1.1",
        "10.0.0.2",
        "10.0.1.2",
    ]

    assert list(config_flow._probe_order([])) == []


def test_unique_hosts_deduplicates() -> None:
    """Overlapping subnets never probe the same host twice."""
    assert list(config_flow._unique_hosts(iter(["a", "a", "b", "a", "b"]))) == [
        "a",
        "b",
    ]


async def test_fingerprint_accepts_valid_exchange() -> None:
    """A stuffed 0x7033 response with id1 random fingerprints as Pecron."""
    reader = _FakeReader([IV_RESPONSE[:5], IV_RESPONSE[5:]])
    writer = _FakeWriter()

    assert (
        await config_flow._async_fingerprint_pecron(*_as_streams(reader, writer))
        is True
    )
    assert len(writer.written) == 1


async def test_fingerprint_flushes_held_final_aa() -> None:
    """A 0x7033 frame whose final byte is a held 0xAA still fingerprints.

    The final byte is the second byte of 'ê' (C3 AA): the wire value ends
    in 0xAA, so ``unstuff_increment`` holds it back until the flush. The
    IV stays valid UTF-8, proving the response is dispatched correctly.
    """
    frame = build_packet(1000, 0x7033, encode_bytes_item(1, b"random\xc3\xaa"))
    reader = _FakeReader([frame[:-1], frame[-1:]])
    writer = _FakeWriter()

    assert (
        await config_flow._async_fingerprint_pecron(*_as_streams(reader, writer))
        is True
    )


async def test_fingerprint_rejects_wrong_cmd_then_accepts() -> None:
    """Frames for other commands are skipped, a bad checksum is dropped."""
    reader = _FakeReader(
        [build_packet(1, 0x0012), BAD_CHECKSUM_FRAME, IV_RESPONSE]
    )
    writer = _FakeWriter()

    assert (
        await config_flow._async_fingerprint_pecron(*_as_streams(reader, writer))
        is True
    )


async def test_fingerprint_rejects_missing_iv_and_eof_and_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No random field, EOF and silence all fingerprint as not-Pecron."""
    no_iv = build_packet(1000, 0x7033, encode_bytes_item(2, b"x"))
    assert (
        await config_flow._async_fingerprint_pecron(
            *_as_streams(_FakeReader([no_iv]), _FakeWriter())
        )
        is False
    )

    assert (
        await config_flow._async_fingerprint_pecron(
            *_as_streams(_FakeReader([]), _FakeWriter())
        )
        is False
    )

    monkeypatch.setattr(config_flow, "SCAN_FINGERPRINT_TIMEOUT", 0.01)
    assert (
        await config_flow._async_fingerprint_pecron(
            *_as_streams(_HangingReader(), _FakeWriter())
        )
        is False
    )


async def test_scan_for_devices_only_returns_verified_hosts(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The probe verifies the handshake; refused/unverified hosts are skipped."""
    writers: dict[str, _FakeWriter] = {}

    async def fake_open(ip: str, port: int):
        assert port == 6607
        if ip == "192.0.2.1":
            writers[ip] = _FakeWriter()
            return _FakeReader([IV_RESPONSE]), writers[ip]
        if ip == "192.0.2.2":
            # Port open, but the service never answers the handshake.
            writers[ip] = _FakeWriter()
            return _FakeReader([]), writers[ip]
        if ip == "192.0.2.3":
            # Port open, but the probe exchange dies mid-write: one broken
            # host must not abort the whole sweep.
            writers[ip] = _FakeWriter(
                drain_error=ConnectionResetError("peer reset")
            )
            return _FakeReader([IV_RESPONSE]), writers[ip]
        raise OSError("unreachable")

    monkeypatch.setattr(asyncio, "open_connection", fake_open)

    found = await config_flow.scan_for_devices(
        [ipaddress.IPv4Network("192.0.2.0/29")]
    )

    assert found == [{"host": "192.0.2.1", "name": "Pecron"}]
    assert all(writer.closed for writer in writers.values())


async def test_scan_for_devices_caps_probes_without_materialising(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A /16 probes exactly SCAN_MAX_PROBES addresses and never more."""
    probed: list[str] = []

    async def fake_open(ip: str, port: int):
        probed.append(ip)
        return _FakeReader([]), _FakeWriter()

    monkeypatch.setattr(asyncio, "open_connection", fake_open)

    found = await config_flow.scan_for_devices(
        [ipaddress.IPv4Network("10.0.0.0/16")]
    )

    assert found == []
    assert len(probed) == config_flow.SCAN_MAX_PROBES


# ---------------------------------------------------------------------------
# User step, manual host/MAC and auth method (create flow)
# ---------------------------------------------------------------------------


async def test_user_step_offers_scan_before_device(hass: HomeAssistant) -> None:
    """The initial form offers the scan checkbox before the device picker."""
    result = await _start_user(hass)

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "user"
    data_schema = result["data_schema"]
    assert data_schema is not None
    keys = list(data_schema.schema)
    assert [key.schema for key in keys] == ["scan", "device"]
    selectable = _marker_value(result["data_schema"], "device")
    assert isinstance(selectable, selector.SelectSelector)
    assert selectable.config["translation_key"] == "device"
    options = cast(list[selector.SelectOptionDict], selectable.config["options"])
    assert [option["value"] for option in options] == ["manual_ip", "manual_mac"]


async def test_user_step_scan_populates_and_offers_found(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The scan checkbox runs the sweep and lists the fingerprinted device."""
    _patch_scan(monkeypatch, found=[{"host": FOUND_HOST, "name": "Pecron"}])

    result = await _start_user(hass)
    result = await _configure(
        hass, result["flow_id"], {"device": "manual_ip", "scan": True}
    )

    assert result["step_id"] == "user"
    selectable = _marker_value(result["data_schema"], "device")
    found = selectable.config["options"][0]
    assert found["value"] == FOUND_HOST
    assert found["label"] == f"Pecron ({FOUND_HOST})"


async def test_user_step_routes_choices(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Manual and discovered selections open their steps."""
    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_ip"})
    assert result["step_id"] == "manual_host"

    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_mac"})
    assert result["step_id"] == "manual_mac"

    _patch_scan(monkeypatch, found=[{"host": FOUND_HOST, "name": "Pecron"}])
    result = await _start_user(hass)
    result = await _configure(
        hass, result["flow_id"], {"device": "manual_ip", "scan": True}
    )
    result = await _configure(hass, result["flow_id"], {"device": FOUND_HOST})
    assert result["step_id"] == "auth_method"
    assert _flow_for(hass, result["flow_id"])._host == FOUND_HOST


async def test_manual_host_rejects_invalid_then_accepts(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """The IP field validates IPv4 before continuing."""
    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_ip"})

    result = await _configure(hass, result["flow_id"], {"host": "999.1.1.1"})
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"host": "invalid_host"}

    result = await _configure(hass, result["flow_id"], {"host": OTHER_HOST})
    assert result["step_id"] == "auth_method"
    assert _flow_for(hass, result["flow_id"])._host == OTHER_HOST


async def test_manual_mac_rejects_invalid_then_accepts(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """The Bluetooth address is normalized when valid."""
    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_mac"})

    result = await _configure(hass, result["flow_id"], {"mac": "nope"})
    assert result["errors"] == {"mac": "invalid_mac"}

    result = await _configure(hass, result["flow_id"], {"mac": ADDRESS.lower()})
    assert result["step_id"] == "auth_method"
    assert _flow_for(hass, result["flow_id"])._mac == ADDRESS


async def test_manual_mac_uses_cached_advertisement(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cached advertisement supplies the title and product key."""
    monkeypatch.setattr(
        config_flow,
        "async_discovered_service_info",
        lambda *args, **kwargs: [
            make_service_info(address=OTHER_ADDRESS, name="Other"),
            make_service_info(address=ADDRESS, name="QUEC_BLE_2269"),
        ],
    )

    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_mac"})
    result = await _configure(hass, result["flow_id"], {"mac": ADDRESS})

    flow = _flow_for(hass, result["flow_id"])
    assert flow._device_key == DEVICE_KEY
    assert flow._discovered_name == "E1000LFP (QUEC_BLE_2269)"


async def test_manual_mac_handles_missing_bluetooth_manager(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without a bluetooth manager the identity stays unknown."""
    monkeypatch.setattr(
        config_flow,
        "async_discovered_service_info",
        MagicMock(side_effect=RuntimeError("BluetoothManager has not been set")),
    )

    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_mac"})
    result = await _configure(hass, result["flow_id"], {"mac": ADDRESS})

    assert result["step_id"] == "auth_method"
    assert _flow_for(hass, result["flow_id"])._discovered_name is None


async def test_create_manual_key_tcp_only(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A TCP-only manual key entry has no unique id and dedupes on host."""
    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_ip"})
    result = await _configure(hass, result["flow_id"], {"host": TEST_HOST})
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})

    result = await _configure(hass, result["flow_id"], {"auth_key": TEST_AUTH_KEY_B64})

    assert result["type"] is FlowResultType.CREATE_ENTRY
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    assert entry.unique_id is None
    assert entry.title == f"Pecron ({TEST_HOST})"
    assert entry.data[CONF_HOST] == TEST_HOST
    assert entry.data[CONF_MAC] is None
    assert entry.data[CONF_AUTH_KEY] == TEST_AUTH_KEY_B64
    assert entry.data[CONF_PREFERRED_TRANSPORT] is TransportPreference.TCP
    assert CONF_MODEL not in entry.data
    assert probe.tcp.created[0].connect_calls == 1
    assert probe.tcp.created[0].disconnect_calls == 1


async def test_create_manual_key_with_models(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """Explicit product-key and name-only model picks reach the entry."""
    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_mac"})
    result = await _configure(hass, result["flow_id"], {"mac": ADDRESS})
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})

    result = await _configure(
        hass,
        result["flow_id"],
        {"auth_key": TEST_AUTH_KEY_B64, "model": "p11vxg"},
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    assert entry.unique_id == ADDRESS.lower()
    assert entry.data[CONF_PRODUCT_KEY] == "p11vxg"
    assert entry.data[CONF_MODEL] == "E1000LFP"
    assert entry.data[CONF_PREFERRED_TRANSPORT] is TransportPreference.BLE

    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_ip"})
    result = await _configure(hass, result["flow_id"], {"host": TEST_HOST})
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})
    result = await _configure(
        hass,
        result["flow_id"],
        {"auth_key": TEST_AUTH_KEY_B64, "model": "E2000"},
    )

    entry = hass.config_entries.async_entries(DOMAIN)[1]
    assert entry.data[CONF_MODEL] == "E2000"
    assert entry.data[CONF_PRODUCT_KEY] is None
    assert entry.title == f"Pecron E2000 ({TEST_HOST})"


async def test_create_manual_key_rejects_malformed_base64(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """Non-base64 and wrong-length keys are rejected before the probe."""
    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_ip"})
    result = await _configure(hass, result["flow_id"], {"host": TEST_HOST})
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})

    result = await _configure(hass, result["flow_id"], {"auth_key": "not base64!!"})
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"auth_key": "invalid_auth_key"}

    short = base64.b64encode(b"short-key").decode()
    result = await _configure(hass, result["flow_id"], {"auth_key": short})
    assert result["errors"] == {"auth_key": "invalid_auth_key"}
    assert not probe.tcp.calls


async def test_create_probe_detects_model(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A successful probe applies the model detected from device_manual."""
    probe.tcp.kwargs.update(
        read_result={
            "device_manual": (
                "https://aiot-cdn.quectel.com/paas2/cdn/"
                "PECRON_E1000LFP_user_manual(100V~120V).pdf"
            )
        }
    )

    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_ip"})
    result = await _configure(hass, result["flow_id"], {"host": TEST_HOST})
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})
    result = await _configure(hass, result["flow_id"], {"auth_key": TEST_AUTH_KEY_B64})

    entry = hass.config_entries.async_entries(DOMAIN)[0]
    assert entry.data[CONF_MODEL] == "E1000LFP"
    assert entry.data[CONF_PRODUCT_KEY] == "p11vxg"


async def test_create_probe_failure_reshows_and_recovers(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A failed probe re-shows the key form with the failed connection named."""
    probe.tcp.kwargs.update(connect_error=TransportError("nope"))

    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_ip"})
    result = await _configure(hass, result["flow_id"], {"host": TEST_HOST})
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})

    result = await _configure(hass, result["flow_id"], {"auth_key": TEST_AUTH_KEY_B64})

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "manual_key"
    assert result["errors"] == {"base": "cannot_connect"}
    assert result["description_placeholders"] == {"connection": "Wi-Fi (local TCP)"}

    # The flow stays recoverable: a working probe then creates the entry.
    probe.tcp.kwargs.clear()
    result = await _configure(hass, result["flow_id"], {"auth_key": TEST_AUTH_KEY_B64})

    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_connection_probe_ble_paths(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The BLE probe handles missing manager, missing device and failures."""
    result = await _start_user(hass)
    flow = _flow_for(hass, result["flow_id"])

    # Neither target configured: no transport is attempted.
    assert await flow._async_test_connection(TEST_AUTH_KEY_B64) is False
    assert flow._probe_failure == ""

    flow._mac = ADDRESS
    monkeypatch.setattr(
        bluetooth,
        "async_ble_device_from_address",
        MagicMock(side_effect=RuntimeError("no manager")),
    )
    assert await flow._async_test_connection(TEST_AUTH_KEY_B64) is False
    assert flow._probe_failure == "Bluetooth"

    monkeypatch.setattr(
        bluetooth, "async_ble_device_from_address", lambda *args, **kwargs: None
    )
    assert await flow._async_test_connection(TEST_AUTH_KEY_B64) is False

    monkeypatch.setattr(
        bluetooth,
        "async_ble_device_from_address",
        lambda *args, **kwargs: SimpleNamespace(address=ADDRESS),
    )
    probe.ble.kwargs.update(connect_error=TransportError("auth rejected"))
    assert await flow._async_test_connection(TEST_AUTH_KEY_B64) is False
    assert flow._probe_failure == "Bluetooth"

    probe.ble.kwargs.clear()
    assert await flow._async_test_connection(TEST_AUTH_KEY_B64) is True
    assert probe.ble.created[-1].disconnect_calls == 1


async def test_probe_reports_both_failed_connections(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """With host and MAC configured, both failed transports are named."""
    probe.tcp.kwargs.update(connect_error=TransportError("no tcp"))
    probe.ble.kwargs.update(connect_error=TransportError("no ble"))
    entry = make_entry(hass, data=_entry_data(**{CONF_MAC: ADDRESS}), unique_id=ADDRESS.lower())

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})
    result = await _configure(hass, result["flow_id"], {"auth_key": TEST_AUTH_KEY_B64})

    assert result["type"] is FlowResultType.FORM
    assert result["description_placeholders"] == {
        "connection": "Wi-Fi (local TCP) and Bluetooth"
    }


async def test_probe_failed_abort_without_form(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """With no form to re-show, a failed probe aborts cleanly."""
    result = await _start_user(hass)
    flow = _flow_for(hass, result["flow_id"])

    result = flow._probe_failed()

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "cannot_connect"
    assert result["description_placeholders"] == {
        "connection": "the configured connection"
    }


async def test_probe_cuts_off_tcp_at_overall_budget(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A TCP host that accepts but never answers is bounded by the budget."""
    monkeypatch.setattr(config_flow, "CONFIG_FLOW_TCP_PROBE_BUDGET_S", 0.01)
    blocked = asyncio.Event()
    created: list[_FakeTransport] = []

    class SilentTransport(_FakeTransport):
        """Probe double whose connect never completes."""

        @override
        async def connect(self) -> None:
            self.connect_calls += 1
            self.connected = True
            await blocked.wait()

    def silent_factory(*_args: Any, **_kwargs: Any) -> SilentTransport:
        transport = SilentTransport()
        created.append(transport)
        return transport

    monkeypatch.setattr(config_flow, "TcpTransport", silent_factory)

    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_ip"})
    result = await _configure(hass, result["flow_id"], {"host": TEST_HOST})
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})
    result = await _configure(
        hass, result["flow_id"], {"auth_key": TEST_AUTH_KEY_B64}
    )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "cannot_connect"}
    assert result["description_placeholders"] == {"connection": "Wi-Fi (local TCP)"}
    assert [transport.connect_calls for transport in created] == [1]
    assert [transport.disconnect_calls for transport in created] == [1]


async def test_probe_cuts_off_ble_at_overall_budget(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A connectable BLE device that never answers is bounded by the budget."""
    monkeypatch.setattr(config_flow, "CONFIG_FLOW_BLE_PROBE_BUDGET_S", 0.01)
    blocked = asyncio.Event()
    created: list[_FakeTransport] = []

    class SilentTransport(_FakeTransport):
        """Probe double whose connect never completes."""

        @override
        async def connect(self) -> None:
            self.connect_calls += 1
            self.connected = True
            await blocked.wait()

    def silent_factory(*_args: Any, **_kwargs: Any) -> SilentTransport:
        transport = SilentTransport()
        created.append(transport)
        return transport

    monkeypatch.setattr(config_flow, "BleTransport", silent_factory)

    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_mac"})
    result = await _configure(hass, result["flow_id"], {"mac": ADDRESS})
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})
    result = await _configure(
        hass, result["flow_id"], {"auth_key": TEST_AUTH_KEY_B64}
    )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "cannot_connect"}
    assert result["description_placeholders"] == {"connection": "Bluetooth"}
    assert [transport.connect_calls for transport in created] == [1]
    assert [transport.disconnect_calls for transport in created] == [1]


async def test_apply_report_model_never_fails_the_probe(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """Read errors, empty reads and unknown URLs leave the model unset."""
    result = await _start_user(hass)
    flow = _flow_for(hass, result["flow_id"])

    transport = _FakeTransport(read_error=RuntimeError("boom"))
    await flow._async_apply_report_model(cast(PecronTransport, transport))
    assert flow._detected_model is None

    await flow._async_apply_report_model(
        cast(PecronTransport, _FakeTransport(read_result={}))
    )
    assert flow._detected_model is None

    await flow._async_apply_report_model(
        cast(
            PecronTransport,
            _FakeTransport(
                read_result={"device_manual": "https://example.invalid/manual.pdf"}
            ),
        )
    )
    assert flow._detected_model is None


# ---------------------------------------------------------------------------
# Credentials auth path
# ---------------------------------------------------------------------------


async def _reach_credentials(hass: HomeAssistant) -> ConfigFlowResult:
    """Drive the create flow to the credentials form."""
    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_ip"})
    await _configure(hass, result["flow_id"], {"host": TEST_HOST})
    return await _configure(
        hass, result["flow_id"], {"auth_method": "credentials"}
    )


async def test_credentials_single_device_creates_entry(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A one-device account stores credentials, keys, region and TSL."""
    _patch_cloud(
        monkeypatch,
        devices=[
            {
                "product_key": "p11vxg",
                "device_key": DEVICE_KEY,
                "name": "E1000LFP_2269",
            }
        ],
        tsl={"properties": {"ac_switch_hm": {"id": 40}}},
    )

    result = await _reach_credentials(hass)
    result = await _configure(
        hass,
        result["flow_id"],
        {"email": "a@b.c", "password": "pw", "region": "eu"},
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    assert entry.unique_id == f"cloud:{DEVICE_KEY}"
    assert entry.data[CONF_EMAIL] == "a@b.c"
    assert entry.data[CONF_PASSWORD] == "pw"
    assert entry.data[CONF_REGION] == "eu"
    assert entry.data[CONF_DEVICE_KEY] == DEVICE_KEY
    assert entry.data[CONF_TSL] == {"properties": {"ac_switch_hm": {"id": 40}}}
    assert entry.title == "Pecron E1000LFP (E1000LFP_2269)"

    # Region labels come from const.REGIONS, not the raw keys.
    region_selector = _marker_value(
        (await _reach_credentials(hass))["data_schema"], "region"
    )
    assert region_selector.container["eu"] == REGIONS["eu"]["name"]


async def test_credentials_tsl_failure_is_non_fatal(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed productTSL fetch does not fail setup."""
    _patch_cloud(
        monkeypatch,
        devices=[
            {"product_key": "p11vxg", "device_key": DEVICE_KEY, "name": "E"}
        ],
        tsl_error=CloudAuthError("no tsl"),
    )

    result = await _reach_credentials(hass)
    result = await _configure(
        hass, result["flow_id"], {"email": "a@b.c", "password": "pw", "region": "na"}
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert hass.config_entries.async_entries(DOMAIN)[0].data[CONF_TSL] == {}


async def test_credentials_no_devices(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty account re-shows the form with no_devices_found."""
    _patch_cloud(monkeypatch, devices=[])

    result = await _reach_credentials(hass)
    result = await _configure(
        hass, result["flow_id"], {"email": "a@b.c", "password": "pw", "region": "na"}
    )

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "credentials"
    assert result["errors"] == {"base": "no_devices_found"}


async def test_credentials_cloud_errors(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rejected logins and unexpected errors map to login_failed."""
    _patch_cloud(
        monkeypatch,
        login=AsyncMock(side_effect=CloudAuthError("bad credentials")),
    )
    result = await _reach_credentials(hass)
    result = await _configure(
        hass, result["flow_id"], {"email": "a@b.c", "password": "pw", "region": "na"}
    )
    assert result["errors"] == {"base": "login_failed"}

    _patch_cloud(
        monkeypatch,
        login=AsyncMock(side_effect=RuntimeError("unexpected")),
    )
    result = await _configure(
        hass, result["flow_id"], {"email": "a@b.c", "password": "pw", "region": "na"}
    )
    assert result["errors"] == {"base": "login_failed"}


async def test_credentials_step_aggregate_budget_expires(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A slow cloud chain is cut by the aggregate budget, re-showing the form."""
    cloud = _patch_cloud(monkeypatch)
    monkeypatch.setattr(config_flow, "CLOUD_CREDENTIALS_BUDGET_S", 0.01)

    async def slow_devices(*_args, **_kwargs):
        await asyncio.sleep(0.05)
        return []

    cloud["fetch_user_devices"].side_effect = slow_devices

    result = await _reach_credentials(hass)
    result = await _configure(
        hass, result["flow_id"], {"email": "a@b.c", "password": "pw", "region": "na"}
    )

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "credentials"
    assert result["errors"] == {"base": "cloud_timeout"}


async def test_pick_cloud_device_fetch_budget_expires(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A slow authKey/TSL fetch in the picker re-shows the form, not a hang."""
    cloud = _patch_cloud(
        monkeypatch,
        devices=[
            {"product_key": "p11vxg", "device_key": DEVICE_KEY, "name": "One"},
            {"product_key": "p11vxg", "device_key": OTHER_DEVICE_KEY, "name": "Two"},
        ],
    )
    monkeypatch.setattr(config_flow, "CLOUD_CREDENTIALS_BUDGET_S", 0.01)

    async def slow_fetch(*_args, **_kwargs):
        await asyncio.sleep(0.05)
        return TEST_AUTH_KEY_B64

    cloud["fetch_auth_key"].side_effect = slow_fetch

    result = await _reach_credentials(hass)
    result = await _configure(
        hass, result["flow_id"], {"email": "a@b.c", "password": "pw", "region": "na"}
    )
    assert result["step_id"] == "pick_cloud_device"
    result = await _configure(hass, result["flow_id"], {"device_key": DEVICE_KEY})

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "pick_cloud_device"
    assert result["errors"] == {"base": "cloud_timeout"}


async def test_credentials_multi_device_pick_and_create(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Several devices open the picker; the selected one is fetched."""
    _patch_cloud(
        monkeypatch,
        devices=[
            {"product_key": "p11vxg", "device_key": DEVICE_KEY, "name": "One"},
            {"product_key": "p11vxg", "device_key": OTHER_DEVICE_KEY, "name": "Two"},
        ],
    )

    result = await _reach_credentials(hass)
    result = await _configure(
        hass, result["flow_id"], {"email": "a@b.c", "password": "pw", "region": "na"}
    )

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "pick_cloud_device"
    picker = _marker_value(result["data_schema"], "device_key")
    assert set(picker.container) == {DEVICE_KEY, OTHER_DEVICE_KEY}

    result = await _configure(hass, result["flow_id"], {"device_key": OTHER_DEVICE_KEY})

    assert result["type"] is FlowResultType.CREATE_ENTRY
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    assert entry.data[CONF_DEVICE_KEY] == OTHER_DEVICE_KEY
    assert entry.title == "Pecron E1000LFP (Two)"


async def test_pick_cloud_device_auth_key_failure_aborts(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing authKey fetch after picking aborts with auth_key_fetch_failed."""
    cloud = _patch_cloud(
        monkeypatch,
        devices=[
            {"product_key": "p11vxg", "device_key": DEVICE_KEY, "name": "One"},
            {"product_key": "p11vxg", "device_key": OTHER_DEVICE_KEY, "name": "Two"},
        ],
        auth_error=CloudAuthError("no key"),
    )

    result = await _reach_credentials(hass)
    result = await _configure(
        hass, result["flow_id"], {"email": "a@b.c", "password": "pw", "region": "na"}
    )
    result = await _configure(hass, result["flow_id"], {"device_key": DEVICE_KEY})

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "auth_key_fetch_failed"
    assert cloud["fetch_auth_key"].await_count == 1


async def test_pick_cloud_device_unexpected_failure_reshows_form(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A non-CloudAuthError fetch failure re-shows the picker with an error."""
    cloud = _patch_cloud(
        monkeypatch,
        devices=[
            {"product_key": "p11vxg", "device_key": DEVICE_KEY, "name": "One"},
            {"product_key": "p11vxg", "device_key": OTHER_DEVICE_KEY, "name": "Two"},
        ],
        auth_error=RuntimeError("malformed response"),
    )

    result = await _reach_credentials(hass)
    result = await _configure(
        hass, result["flow_id"], {"email": "a@b.c", "password": "pw", "region": "na"}
    )
    result = await _configure(hass, result["flow_id"], {"device_key": DEVICE_KEY})

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "pick_cloud_device"
    assert result["errors"] == {"base": "auth_key_fetch_failed"}
    assert cloud["fetch_auth_key"].await_count == 1
    picker = _marker_value(result["data_schema"], "device_key")
    assert set(picker.container) == {DEVICE_KEY, OTHER_DEVICE_KEY}


async def test_auth_method_reconfigure_offers_keep(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """Reconfigure offers the keep option; a create never does."""
    entry = make_entry(hass, data=_entry_data(), unique_id=None)
    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ""}
    )

    assert result["step_id"] == "auth_method"
    selectable = _marker_value(result["data_schema"], "auth_method")
    assert isinstance(selectable, selector.SelectSelector)
    assert selectable.config["translation_key"] == "auth_method"
    assert list(selectable.config["options"]) == ["keep", "credentials", "manual"]

    no_key = make_entry(
        hass, data={CONF_HOST: TEST_HOST}, unique_id=None, title="Pecron NoKey"
    )
    result = await _start_reconfigure(hass, no_key)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ""}
    )
    selectable = _marker_value(result["data_schema"], "auth_method")
    assert "keep" not in selectable.config["options"]


# ---------------------------------------------------------------------------
# Bluetooth discovery
# ---------------------------------------------------------------------------


async def test_bluetooth_manager_advertisement_starts_discovery_flow(
    hass: HomeAssistant, enable_bluetooth
) -> None:
    """A real advertisement injected into the manager starts the flow."""
    inject_advertisement(hass, make_service_info())

    # The discovery flow is created in a background task: poll a bounded
    # number of loop turns instead of assuming a single block_till_done.
    flows: list[Any] = []
    for _ in range(50):
        flows = [
            item
            for item in hass.config_entries.flow.async_progress_by_handler(DOMAIN)
            if item["context"]["source"] == SOURCE_BLUETOOTH
        ]
        if flows:
            break
        await asyncio.sleep(0.01)

    assert len(flows) == 1
    assert flows[0]["context"]["title_placeholders"] == {
        "name": "E1000LFP (QUEC_BLE)"
    }
    assert flows[0]["step_id"] == "auth_method"


async def test_bluetooth_discovery_starts_auth_method(hass: HomeAssistant) -> None:
    """A Quectel advertisement pre-fills identity and titles the flow."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN,
        context={"source": SOURCE_BLUETOOTH},
        data=make_service_info(),
    )

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "auth_method"
    flow = _flow_for(hass, result["flow_id"])
    assert flow._product_key == "p11vxg"
    assert flow._device_key == DEVICE_KEY
    assert result["description_placeholders"] is None
    progress = [
        item
        for item in hass.config_entries.flow.async_progress_by_handler(DOMAIN)
        if item["flow_id"] == result["flow_id"]
    ][0]
    assert progress["context"]["title_placeholders"] == {
        "name": "E1000LFP (QUEC_BLE)"
    }


async def test_bluetooth_discovery_without_payload(hass: HomeAssistant) -> None:
    """An unrecognised manufacturer payload still offers authentication."""
    info = make_service_info(
        manufacturer_data={BLE_COMPANY_ID: b"\x45\x43\x00"}
    )

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_BLUETOOTH}, data=info
    )

    assert result["step_id"] == "auth_method"
    flow = _flow_for(hass, result["flow_id"])
    assert flow._device_key is None
    assert flow._discovered_name == "(QUEC_BLE)"


async def test_bluetooth_discovery_already_configured(
    hass: HomeAssistant,
) -> None:
    """A discovered address already configured aborts."""
    make_entry(hass, data=_entry_data(), unique_id=ADDRESS.lower())

    result = await hass.config_entries.flow.async_init(
        DOMAIN,
        context={"source": SOURCE_BLUETOOTH},
        data=make_service_info(),
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


async def test_bluetooth_discovery_deduplicates_cloud_entry(
    hass: HomeAssistant,
) -> None:
    """The advertised device key catches an entry created via the cloud."""
    make_entry(
        hass,
        data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_DEVICE_KEY: DEVICE_KEY},
        unique_id=f"cloud:{DEVICE_KEY}",
    )

    result = await hass.config_entries.flow.async_init(
        DOMAIN,
        context={"source": SOURCE_BLUETOOTH},
        data=make_service_info(),
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


async def test_manual_mac_deduplicates_cloud_entry_by_device_key(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cached advertisement's device key catches a cloud-configured unit."""
    make_entry(
        hass,
        data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_DEVICE_KEY: DEVICE_KEY},
        unique_id=f"cloud:{DEVICE_KEY}",
    )
    monkeypatch.setattr(
        config_flow,
        "async_discovered_service_info",
        lambda *args, **kwargs: [make_service_info(address=ADDRESS)],
    )

    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_mac"})
    result = await _configure(hass, result["flow_id"], {"mac": ADDRESS})
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})
    result = await _configure(hass, result["flow_id"], {"auth_key": TEST_AUTH_KEY_B64})

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


async def test_duplicate_host_and_address_abort_before_probing(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """Duplicates abort without creating or connecting a probe transport."""
    make_entry(hass, data=_entry_data(), unique_id=None)
    make_entry(
        hass,
        data=_entry_data(**{CONF_MAC: ADDRESS}),
        unique_id=ADDRESS.lower(),
        title="Pecron BLE",
    )

    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_ip"})
    result = await _configure(hass, result["flow_id"], {"host": TEST_HOST})
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})
    result = await _configure(
        hass, result["flow_id"], {"auth_key": TEST_AUTH_KEY_B64}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"

    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_mac"})
    result = await _configure(hass, result["flow_id"], {"mac": ADDRESS})
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})
    result = await _configure(
        hass, result["flow_id"], {"auth_key": TEST_AUTH_KEY_B64}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"

    assert probe.tcp.created == []
    assert probe.ble.created == []


async def test_bluetooth_discovery_ble_probe_failure(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A discovery whose BLE probe fails re-shows the key form."""
    probe.ble.kwargs.update(connect_error=TransportError("auth rejected"))

    result = await hass.config_entries.flow.async_init(
        DOMAIN,
        context={"source": SOURCE_BLUETOOTH},
        data=make_service_info(),
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})
    result = await _configure(hass, result["flow_id"], {"auth_key": TEST_AUTH_KEY_B64})

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "manual_key"
    assert result["errors"] == {"base": "cannot_connect"}
    assert result["description_placeholders"] == {"connection": "Bluetooth"}


async def test_discovery_titles_model_only_name(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A BLE name equal to the model is not repeated in the title."""
    info = make_service_info(name="E1000LFP")

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_BLUETOOTH}, data=info
    )
    flow = _flow_for(hass, result["flow_id"])

    assert flow._discovered_name == "E1000LFP"
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})
    result = await _configure(hass, result["flow_id"], {"auth_key": TEST_AUTH_KEY_B64})

    entry = hass.config_entries.async_entries(DOMAIN)[0]
    assert entry.title == "Pecron E1000LFP"


# ---------------------------------------------------------------------------
# Reconfigure
# ---------------------------------------------------------------------------


async def test_reconfigure_prefills_and_rejects_empty(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """The form shows stored values; empty and malformed input is rejected."""
    entry = make_entry(
        hass, data=_entry_data(**{CONF_MAC: ADDRESS}), unique_id=ADDRESS.lower()
    )

    result = await _start_reconfigure(hass, entry)
    assert result["step_id"] == "reconfigure"
    schema = result["data_schema"]
    assert _marker_for(schema, CONF_HOST).description == {
        "suggested_value": TEST_HOST
    }
    assert _marker_for(schema, CONF_MAC).description == {
        "suggested_value": ADDRESS
    }

    result = await _configure(hass, result["flow_id"], {CONF_HOST: "", CONF_MAC: ""})
    assert result["errors"] == {"base": "invalid_connection"}

    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: "not-an-ip", CONF_MAC: ADDRESS}
    )
    assert result["errors"] == {"base": "invalid_host"}

    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: "nope"}
    )
    assert result["errors"] == {"base": "invalid_mac"}


async def test_reconfigure_tcp_only_gains_unique_id(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A TCP-only entry persists the MAC as unique id when reconfigured."""
    entry = make_entry(hass, data=_entry_data(), unique_id=None)

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS.lower()}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})
    result = await _configure(hass, result["flow_id"], {"auth_key": TEST_AUTH_KEY_B64})

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert entry.unique_id == ADDRESS.lower()
    assert entry.data[CONF_MAC] == ADDRESS
    assert entry.data[CONF_AUTH_KEY] == TEST_AUTH_KEY_B64


async def test_reconfigure_keep_auth_key(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """The keep option probes and saves with the stored key."""
    entry = make_entry(
        hass, data=_entry_data(**{CONF_MAC: ADDRESS}), unique_id=ADDRESS.lower()
    )

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: OTHER_HOST, CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["type"] is FlowResultType.ABORT
    assert entry.data[CONF_HOST] == OTHER_HOST
    assert entry.data[CONF_AUTH_KEY] == TEST_AUTH_KEY_B64
    assert entry.unique_id == ADDRESS.lower()
    # The unchanged Bluetooth address keeps the stored title verbatim.
    assert entry.title == "Pecron Mock"


async def test_reconfigure_changed_mac_must_connect_even_when_tcp_works(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A changed Bluetooth address must connect even if the unchanged TCP does."""
    entry = make_entry(
        hass,
        data=_entry_data(**{CONF_MAC: OTHER_ADDRESS}),
        unique_id=OTHER_ADDRESS.lower(),
    )
    probe.ble.kwargs.update(connect_error=TransportError("no device"))

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "reconfigure"
    assert result["errors"] == {"base": "cannot_connect"}
    assert result["description_placeholders"] == {"connection": "Bluetooth"}
    # The unchanged TCP was probed first, but its success did not
    # short-circuit the newly entered Bluetooth address.
    assert probe.tcp.created
    assert probe.ble.created


async def test_reconfigure_changed_host_must_connect_even_when_ble_works(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A changed IP must connect even if the unchanged Bluetooth does."""
    entry = make_entry(
        hass,
        data=_entry_data(**{CONF_MAC: ADDRESS}),
        unique_id=ADDRESS.lower(),
    )
    probe.tcp.kwargs.update(connect_error=TransportError("no route"))

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: OTHER_HOST, CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "cannot_connect"}
    assert result["description_placeholders"] == {
        "connection": "Wi-Fi (local TCP)"
    }
    # The Bluetooth fallback answered; the untested new IP still fails.
    assert len(probe.ble.created) == 1


async def test_reconfigure_both_media_changed_require_both(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """When both addresses are new, both transports must connect."""
    entry = make_entry(hass, data=_entry_data(), unique_id=None)

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: OTHER_HOST, CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert entry.data[CONF_HOST] == OTHER_HOST
    assert entry.data[CONF_MAC] == ADDRESS
    assert len(probe.tcp.created) == 1
    assert len(probe.ble.created) == 1


async def test_reconfigure_unchanged_media_keep_fallback(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """An unchanged dead IP does not block saving the working Bluetooth address."""
    entry = make_entry(
        hass,
        data=_entry_data(**{CONF_MAC: ADDRESS}),
        unique_id=ADDRESS.lower(),
    )
    probe.tcp.kwargs.update(connect_error=TransportError("no route"))

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert len(probe.tcp.created) == 1
    assert len(probe.ble.created) == 1


async def test_reconfigure_keep_malformed_stored_key_reports_cannot_connect(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A malformed stored key re-shows the form instead of crashing the flow."""
    entry = make_entry(
        hass,
        data=_entry_data(**{CONF_AUTH_KEY: "not base64!!", CONF_MAC: ADDRESS}),
        unique_id=ADDRESS.lower(),
    )

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "reconfigure"
    assert result["errors"] == {"base": "cannot_connect"}
    assert result["description_placeholders"] == {
        "connection": "Wi-Fi (local TCP) and Bluetooth"
    }
    # The key is rejected before any transport is constructed.
    assert probe.tcp.created == []
    assert probe.ble.created == []


async def test_credentials_malformed_cloud_key_reports_cannot_connect(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A malformed cloud-fetched key never reaches the probe transports."""
    _patch_cloud(
        monkeypatch,
        devices=[
            {"name": "Pecron E1000LFP", "product_key": "p11vxg", "device_key": DEVICE_KEY}
        ],
        auth_key="not base64!!",
    )

    result = await _start_user(hass)
    result = await _configure(hass, result["flow_id"], {"device": "manual_ip"})
    result = await _configure(hass, result["flow_id"], {"host": TEST_HOST})
    result = await _configure(hass, result["flow_id"], {"auth_method": "credentials"})
    result = await _configure(
        hass,
        result["flow_id"],
        {"email": "a@b.c", "password": "pw", "region": "na"},
    )

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "credentials"
    assert result["errors"] == {"base": "cannot_connect"}
    assert result["description_placeholders"] == {"connection": "Wi-Fi (local TCP)"}
    assert probe.tcp.created == []
    assert probe.ble.created == []


async def test_reconfigure_refreshes_title_on_mac_change(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A cloud-identity entry renamed onto a new Bluetooth address re-titles.

    No live detection runs, so the persisted model must survive into the
    refreshed title.
    """
    entry = make_entry(
        hass,
        data=_entry_data(
            **{
                CONF_HOST: None,
                CONF_MAC: OTHER_ADDRESS,
                CONF_DEVICE_KEY: DEVICE_KEY,
                CONF_MODEL: "E1000LFP",
            }
        ),
        unique_id=f"cloud:{DEVICE_KEY}",
        title="Pecron E1000LFP (11:22:33:44:55:66)",
    )

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: "", CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["reason"] == "reconfigure_successful"
    assert entry.data[CONF_MAC] == ADDRESS
    assert entry.unique_id == f"cloud:{DEVICE_KEY}"
    assert entry.title == f"Pecron E1000LFP ({ADDRESS})"


async def test_reconfigure_refreshes_title_on_model_detection(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A model detected by the reconfigure probe refreshes the title."""
    entry = make_entry(
        hass,
        data=_entry_data(**{CONF_HOST: None, CONF_MAC: ADDRESS}),
        unique_id=ADDRESS.lower(),
        title=f"Pecron ({ADDRESS})",
    )
    probe.ble.kwargs.update(
        read_result={
            "device_manual": (
                "https://aiot-cdn.quectel.com/paas2/cdn/"
                "PECRON_E1000LFP_user_manual(100V~120V).pdf"
            )
        }
    )

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: "", CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["reason"] == "reconfigure_successful"
    assert entry.data[CONF_MODEL] == "E1000LFP"
    assert entry.title == f"Pecron E1000LFP ({ADDRESS})"


async def test_reconfigure_preserves_stored_identity(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A manual-key reconfigure keeps cloud/model/region/TSL from the entry."""
    entry = make_entry(
        hass,
        data=_entry_data(
            **{
                CONF_MAC: ADDRESS,
                CONF_DEVICE_KEY: DEVICE_KEY,
                CONF_PRODUCT_KEY: "p11vxg",
                CONF_MODEL: "E1000LFP",
                CONF_REGION: "eu",
                CONF_EMAIL: "a@b.c",
                CONF_PASSWORD: "pw",
                CONF_TSL: {"ac_switch_hm": {"id": 40}},
            }
        ),
        unique_id=ADDRESS.lower(),
    )

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: OTHER_HOST, CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["reason"] == "reconfigure_successful"
    assert entry.data[CONF_DEVICE_KEY] == DEVICE_KEY
    assert entry.data[CONF_PRODUCT_KEY] == "p11vxg"
    assert entry.data[CONF_MODEL] == "E1000LFP"
    assert entry.data[CONF_REGION] == "eu"
    assert entry.data[CONF_EMAIL] == "a@b.c"
    assert entry.data[CONF_PASSWORD] == "pw"
    assert entry.data[CONF_TSL] == {"ac_switch_hm": {"id": 40}}


async def test_reconfigure_removes_mac_clears_unique_id(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """Removing the Bluetooth address clears the stale identity."""
    entry = make_entry(
        hass, data=_entry_data(**{CONF_MAC: ADDRESS}), unique_id=ADDRESS.lower()
    )

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ""}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["type"] is FlowResultType.ABORT
    assert entry.unique_id is None
    assert entry.data[CONF_MAC] is None


async def test_reconfigure_wrong_device_aborts(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A MAC identity cannot be swapped for a different device."""
    entry = make_entry(
        hass, data=_entry_data(**{CONF_MAC: OTHER_ADDRESS}), unique_id=OTHER_ADDRESS.lower()
    )

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "wrong_device"


async def test_reconfigure_duplicate_mac_aborts(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A MAC owned by another entry cannot be adopted."""
    make_entry(hass, data=_entry_data(**{CONF_MAC: ADDRESS}), unique_id=ADDRESS.lower())
    entry = make_entry(
        hass, data=_entry_data(), unique_id=None, title="Pecron Second"
    )

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})
    result = await _configure(hass, result["flow_id"], {"auth_key": TEST_AUTH_KEY_B64})

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


async def test_reconfigure_replaces_registry_connection(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """The reconfigure flow replaces the registry's Bluetooth connection."""
    entry = make_entry(
        hass,
        data=_entry_data(**{CONF_MAC: OTHER_ADDRESS, CONF_DEVICE_KEY: DEVICE_KEY}),
        unique_id=f"cloud:{DEVICE_KEY}",
    )
    registry = dr.async_get(hass)
    device = registry.async_get_or_create(
        config_entry_id=entry.entry_id,
        identifiers={(DOMAIN, entry.entry_id)},
        connections={("bluetooth", OTHER_ADDRESS.lower())},
    )

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["reason"] == "reconfigure_successful"
    updated = registry.async_get(device.id)
    assert updated is not None
    assert cast(DeviceEntry, updated).connections == {
        ("bluetooth", ADDRESS.lower())
    }


async def test_reconfigure_removing_mac_clears_registry_connection(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """Removing the Bluetooth address empties the registry connection set."""
    entry = make_entry(
        hass,
        data=_entry_data(**{CONF_MAC: ADDRESS, CONF_DEVICE_KEY: DEVICE_KEY}),
        unique_id=f"cloud:{DEVICE_KEY}",
    )
    registry = dr.async_get(hass)
    device = registry.async_get_or_create(
        config_entry_id=entry.entry_id,
        identifiers={(DOMAIN, entry.entry_id)},
        connections={("bluetooth", ADDRESS.lower())},
    )

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ""}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["reason"] == "reconfigure_successful"
    updated = registry.async_get(device.id)
    assert updated is not None
    assert cast(DeviceEntry, updated).connections == set()


async def test_reconfigure_cloud_entry_keeps_cloud_identity(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """Adding a MAC to a cloud entry keeps the cloud unique id."""
    entry = make_entry(
        hass,
        data=_entry_data(**{CONF_MAC: None, CONF_DEVICE_KEY: DEVICE_KEY}),
        unique_id=f"cloud:{DEVICE_KEY}",
    )

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["type"] is FlowResultType.ABORT
    assert entry.unique_id == f"cloud:{DEVICE_KEY}"
    assert entry.data[CONF_MAC] == ADDRESS


async def test_reconfigure_cloud_entry_device_key_mismatch(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cached advertisement with another device key refuses the swap."""
    monkeypatch.setattr(
        config_flow,
        "async_discovered_service_info",
        lambda *args, **kwargs: [
            make_service_info(
                address=ADDRESS,
                manufacturer_data={
                    BLE_COMPANY_ID: quec_advertisement_payload(
                        device_key="aabbccddeeff"
                    )
                },
            )
        ],
    )
    entry = make_entry(
        hass,
        data=_entry_data(**{CONF_MAC: None, CONF_DEVICE_KEY: DEVICE_KEY}),
        unique_id=f"cloud:{DEVICE_KEY}",
    )

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "wrong_device"


async def test_reconfigure_cloud_entry_same_device_key_proceeds(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A matching advertisement device key allows the MAC update."""
    monkeypatch.setattr(
        config_flow,
        "async_discovered_service_info",
        lambda *args, **kwargs: [make_service_info(address=ADDRESS)],
    )
    entry = make_entry(
        hass,
        data=_entry_data(**{CONF_MAC: None, CONF_DEVICE_KEY: DEVICE_KEY}),
        unique_id=f"cloud:{DEVICE_KEY}",
    )

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert entry.unique_id == f"cloud:{DEVICE_KEY}"


async def test_reconfigure_credentials_updates_account(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A credentials reconfigure overwrites email/password/region and TSL."""
    entry = make_entry(
        hass,
        data=_entry_data(
            **{
                CONF_EMAIL: "old@b.c",
                CONF_PASSWORD: "old",
                CONF_REGION: "na",
                CONF_DEVICE_KEY: DEVICE_KEY,
                CONF_PRODUCT_KEY: "p11vxg",
                CONF_MODEL: "E1000LFP",
                CONF_MAC: ADDRESS,
            }
        ),
        unique_id=ADDRESS.lower(),
    )
    _patch_cloud(
        monkeypatch,
        devices=[
            {
                "product_key": "p11vxg",
                "device_key": DEVICE_KEY,
                "name": "E1000LFP_2269",
            }
        ],
        tsl={"ac_switch_hm": {"id": 40}},
    )

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS}
    )
    result = await _configure(hass, result["flow_id"], {"auth_method": "credentials"})
    result = await _configure(
        hass, result["flow_id"], {"email": "new@b.c", "password": "new", "region": "eu"}
    )

    assert result["type"] is FlowResultType.ABORT
    assert entry.data[CONF_EMAIL] == "new@b.c"
    assert entry.data[CONF_PASSWORD] == "new"
    assert entry.data[CONF_REGION] == "eu"
    assert entry.data[CONF_TSL] == {"ac_switch_hm": {"id": 40}}


async def test_reconfigure_suspends_and_resumes_loaded_entry(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """The loaded coordinator is suspended for the probe and resumed on abort."""
    entry = make_entry(hass, data=_entry_data(), unique_id=None)
    coordinator = MagicMock()
    coordinator.async_suspend_for_config_flow = AsyncMock()
    coordinator.async_resume = MagicMock()
    entry.runtime_data = coordinator
    probe.tcp.kwargs.update(connect_error=TransportError("offline"))

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ""}
    )
    # Suspended once by the reconfigure step, re-armed by auth_method.
    assert coordinator.async_suspend_for_config_flow.await_count == 2

    result = await _configure(hass, result["flow_id"], {"auth_method": "keep"})

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "cannot_connect"}
    # A failed probe keeps the suspend window armed (re-armed before probes).
    assert coordinator.async_suspend_for_config_flow.await_count >= 3
    coordinator.async_resume.assert_not_called()


async def test_reconfigure_suspend_noops_for_unloaded_and_none(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """An unloaded entry (missing or None runtime_data) suspends nothing."""
    entry = make_entry(hass, data=_entry_data(), unique_id=None)

    result = await _start_reconfigure(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ""}
    )
    assert result["step_id"] == "auth_method"

    entry2 = make_entry(hass, data=_entry_data(), unique_id=None, title="Second")
    entry2.runtime_data = None
    result = await _start_reconfigure(hass, entry2)
    result = await _configure(
        hass, result["flow_id"], {CONF_HOST: TEST_HOST, CONF_MAC: ""}
    )
    assert result["step_id"] == "auth_method"


# ---------------------------------------------------------------------------
# Reauthentication
# ---------------------------------------------------------------------------


async def test_reauth_triggered_by_start_reauth_updates_entry(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """The HA auth-failure trigger opens reauth and a new key is saved."""
    entry = make_entry(hass, data=_entry_data(), unique_id=None)
    coordinator = MagicMock()
    coordinator.async_suspend_for_config_flow = AsyncMock()
    coordinator.async_resume = MagicMock()
    entry.runtime_data = coordinator

    entry.async_start_reauth(hass)
    await hass.async_block_till_done()

    flows = hass.config_entries.flow.async_progress_by_handler(DOMAIN)
    assert len(flows) == 1
    assert flows[0]["context"]["source"] == SOURCE_REAUTH
    assert flows[0]["step_id"] == "reauth_confirm"
    # Suspended once by the reauth step, re-armed by reauth_confirm.
    assert coordinator.async_suspend_for_config_flow.await_count == 2

    result = await _configure(hass, flows[0]["flow_id"], {"auth_method": "manual"})
    assert result["step_id"] == "manual_key"

    result = await _configure(hass, result["flow_id"], {"auth_key": NEW_AUTH_KEY_B64})

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reauth_successful"
    assert entry.data[CONF_AUTH_KEY] == NEW_AUTH_KEY_B64
    assert entry.data[CONF_HOST] == TEST_HOST


async def test_reauth_started_by_auth_failure_during_setup(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rejected transport login during setup triggers the reauth flow."""
    factory = _TransportFactory(connect_error=TransportAuthError("login rejected"))
    monkeypatch.setattr(init_mod, "TcpTransport", factory)
    monkeypatch.setattr(init_mod, "BleTransport", factory)
    entry = make_entry(hass, data=_entry_data(), unique_id=None)

    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    assert entry.state is ConfigEntryState.SETUP_ERROR
    flows = hass.config_entries.flow.async_progress_by_handler(DOMAIN)
    assert len(flows) == 1
    assert flows[0]["context"]["source"] == SOURCE_REAUTH
    assert flows[0]["step_id"] == "reauth_confirm"


async def test_reauth_invalid_key_reshows(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A malformed reauth key re-shows the form without probing."""
    entry = make_entry(hass, data=_entry_data(), unique_id=None)

    result = await _start_reauth(hass, entry)
    assert result["step_id"] == "reauth_confirm"
    selectable = _marker_value(result["data_schema"], "auth_method")
    assert list(selectable.config["options"]) == ["manual", "credentials"]

    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})
    result = await _configure(hass, result["flow_id"], {"auth_key": "!!!"})

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "manual_key"
    assert result["errors"] == {"auth_key": "invalid_auth_key"}


async def test_reauth_manual_model_pick(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A reauth can correct the model and only updates credential material."""
    entry = make_entry(hass, data=_entry_data(), unique_id=None)

    result = await _start_reauth(hass, entry)
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})
    result = await _configure(
        hass,
        result["flow_id"],
        {"auth_key": NEW_AUTH_KEY_B64, "model": "p11vxg"},
    )

    assert result["reason"] == "reauth_successful"
    assert entry.data[CONF_PRODUCT_KEY] == "p11vxg"
    assert entry.data[CONF_MODEL] == "E1000LFP"


async def test_reauth_credentials_path(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The account path re-verifies credentials and refreshes the TSL."""
    entry = make_entry(
        hass,
        data=_entry_data(
            **{
                CONF_EMAIL: "old@b.c",
                CONF_PASSWORD: "old",
                CONF_REGION: "na",
                CONF_DEVICE_KEY: DEVICE_KEY,
                CONF_PRODUCT_KEY: "p11vxg",
            }
        ),
        unique_id=f"cloud:{DEVICE_KEY}",
    )
    _patch_cloud(
        monkeypatch,
        devices=[
            {
                "product_key": "p11vxg",
                "device_key": DEVICE_KEY,
                "name": "E1000LFP_2269",
            }
        ],
        tsl={"ac_switch_hm": {"id": 40}},
    )

    result = await _start_reauth(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {"auth_method": "credentials"}
    )
    result = await _configure(
        hass,
        result["flow_id"],
        {"email": "new@b.c", "password": "new", "region": "eu"},
    )

    assert result["reason"] == "reauth_successful"
    assert entry.data[CONF_EMAIL] == "new@b.c"
    assert entry.data[CONF_PASSWORD] == "new"
    assert entry.data[CONF_REGION] == "eu"
    assert entry.data[CONF_AUTH_KEY] == TEST_AUTH_KEY_B64
    assert entry.data[CONF_TSL] == {"ac_switch_hm": {"id": 40}}
    assert entry.unique_id == f"cloud:{DEVICE_KEY}"


async def test_reauth_wrong_device_account_aborts(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The account path resolving another device aborts wrong_device."""
    entry = make_entry(
        hass,
        data=_entry_data(**{CONF_DEVICE_KEY: DEVICE_KEY}),
        unique_id=None,
    )
    _patch_cloud(
        monkeypatch,
        devices=[
            {
                "product_key": "p11vxg",
                "device_key": OTHER_DEVICE_KEY,
                "name": "Other",
            }
        ],
    )

    result = await _start_reauth(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {"auth_method": "credentials"}
    )
    result = await _configure(
        hass, result["flow_id"], {"email": "a@b.c", "password": "pw", "region": "na"}
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "wrong_device"


async def test_reauth_probe_failure_reshows_credentials(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed reauth probe names the connection and stays recoverable."""
    entry = make_entry(hass, data=_entry_data(), unique_id=None)
    _patch_cloud(
        monkeypatch,
        devices=[
            {"product_key": "p11vxg", "device_key": DEVICE_KEY, "name": "E"}
        ],
    )
    probe.tcp.kwargs.update(connect_error=TransportError("offline"))

    result = await _start_reauth(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {"auth_method": "credentials"}
    )
    result = await _configure(
        hass, result["flow_id"], {"email": "a@b.c", "password": "pw", "region": "na"}
    )

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "credentials"
    assert result["errors"] == {"base": "cannot_connect"}
    placeholders = result["description_placeholders"]
    assert placeholders is not None
    assert placeholders["connection"] == "Wi-Fi (local TCP)"


async def test_reauth_manual_key_without_model(
    hass: HomeAssistant, probe: _Probe
) -> None:
    """A plain manual reauth updates only the stored auth key."""
    entry = make_entry(
        hass,
        data=_entry_data(**{CONF_PRODUCT_KEY: "p11vxg", CONF_MODEL: "E1000LFP"}),
        unique_id=None,
    )

    result = await _start_reauth(hass, entry)
    result = await _configure(hass, result["flow_id"], {"auth_method": "manual"})
    result = await _configure(hass, result["flow_id"], {"auth_key": NEW_AUTH_KEY_B64})

    assert result["reason"] == "reauth_successful"
    assert entry.data[CONF_AUTH_KEY] == NEW_AUTH_KEY_B64
    assert entry.data[CONF_PRODUCT_KEY] == "p11vxg"
    assert entry.data[CONF_MODEL] == "E1000LFP"


async def test_reauth_resume_on_wrong_device(
    hass: HomeAssistant, probe: _Probe, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A wrong-device reauth abort resumes the suspended coordinator."""
    entry = make_entry(
        hass,
        data=_entry_data(**{CONF_DEVICE_KEY: DEVICE_KEY}),
        unique_id=None,
    )
    coordinator = MagicMock()
    coordinator.async_suspend_for_config_flow = AsyncMock()
    coordinator.async_resume = MagicMock()
    entry.runtime_data = coordinator
    _patch_cloud(
        monkeypatch,
        devices=[
            {
                "product_key": "p11vxg",
                "device_key": OTHER_DEVICE_KEY,
                "name": "Other",
            }
        ],
    )

    result = await _start_reauth(hass, entry)
    result = await _configure(
        hass, result["flow_id"], {"auth_method": "credentials"}
    )
    result = await _configure(
        hass, result["flow_id"], {"email": "a@b.c", "password": "pw", "region": "na"}
    )

    assert result["reason"] == "wrong_device"
    coordinator.async_resume.assert_called_once()


# ---------------------------------------------------------------------------
# Options flow
# ---------------------------------------------------------------------------


def _select_schema_value(schema, name: str):
    """Validator for a named options field."""
    return _marker_value(schema, name)


async def test_options_schema_hides_ble_fields_without_mac(
    hass: HomeAssistant,
) -> None:
    """A TCP-only entry has no keep-alive/write-session/enum-via-cloud fields."""
    entry = make_entry(hass, data=_entry_data(), unique_id=None)

    result = await _start_options(hass, entry)

    assert result["type"] is FlowResultType.FORM
    data_schema = result["data_schema"]
    assert data_schema is not None
    names = {getattr(key, "schema", key) for key in data_schema.schema}
    assert CONF_KEEP_ALIVE not in names
    assert CONF_REUSE_WRITE_SESSION not in names
    assert CONF_ENUM_VIA_CLOUD not in names
    assert {
        CONF_POLL_INTERVAL,
        CONF_PREFERRED_TRANSPORT,
        CONF_EFFICIENCY_FLOOR_PCT,
        CONF_EXTERNAL_BATTERY_ENABLED,
    } <= names

    transport = _select_schema_value(result["data_schema"], CONF_PREFERRED_TRANSPORT)
    assert isinstance(transport, selector.SelectSelector)
    assert transport.config["translation_key"] == "preferred_transport"
    assert list(transport.config["options"]) == ["ble", "tcp"]


async def test_options_schema_shows_ble_and_cloud_fields(
    hass: HomeAssistant,
) -> None:
    """A BLE entry with stored credentials shows every option."""
    entry = make_entry(
        hass,
        data=_entry_data(
            **{
                CONF_MAC: ADDRESS,
                CONF_EMAIL: "a@b.c",
                CONF_PASSWORD: "pw",
            }
        ),
        unique_id=ADDRESS.lower(),
    )

    result = await _start_options(hass, entry)

    data_schema = result["data_schema"]
    assert data_schema is not None
    names = {getattr(key, "schema", key) for key in data_schema.schema}
    assert {
        CONF_KEEP_ALIVE,
        CONF_REUSE_WRITE_SESSION,
        CONF_ENUM_VIA_CLOUD,
    } <= names


async def test_options_defaults_reflect_effective_configuration(
    hass: HomeAssistant,
) -> None:
    """Suggested values come from options → data → defaults."""
    entry = make_entry(
        hass,
        data=_entry_data(**{CONF_MAC: ADDRESS}, **{CONF_POLL_INTERVAL: 45}),
        options={CONF_KEEP_ALIVE: True},
        unique_id=ADDRESS.lower(),
    )

    result = await _start_options(hass, entry)
    schema = result["data_schema"]

    assert _marker_for(schema, CONF_POLL_INTERVAL).description["suggested_value"] == 45
    assert (
        _marker_for(schema, CONF_KEEP_ALIVE).description["suggested_value"] is True
    )
    assert (
        _marker_for(schema, CONF_PREFERRED_TRANSPORT).description["suggested_value"]
        == TransportPreference.TCP
    )


async def test_options_validation_error_reshows(
    hass: HomeAssistant,
) -> None:
    """Enabling the external battery requires a power entity."""
    entry = make_entry(hass, data=_entry_data(), unique_id=None)

    result = await _start_options(hass, entry)
    result = await _configure_options(
        hass,
        result["flow_id"],
        {
            CONF_POLL_INTERVAL: 30,
            CONF_PREFERRED_TRANSPORT: TransportPreference.TCP,
            CONF_EFFICIENCY_FLOOR_PCT: 80,
            CONF_EXTERNAL_BATTERY_ENABLED: True,
        },
    )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {
        CONF_EXTERNAL_BATTERY_POWER_ENTITY: "external_entity_required"
    }


async def test_options_save_applies_and_reloads(hass: HomeAssistant) -> None:
    """Saving stores the options and a reopened form shows them again."""
    entry = make_entry(
        hass, data=_entry_data(**{CONF_MAC: ADDRESS}), unique_id=ADDRESS.lower()
    )

    result = await _start_options(hass, entry)
    result = await _configure_options(
        hass,
        result["flow_id"],
        {
            CONF_POLL_INTERVAL: 60,
            CONF_PREFERRED_TRANSPORT: TransportPreference.BLE,
            CONF_KEEP_ALIVE: True,
            CONF_REUSE_WRITE_SESSION: False,
            CONF_EFFICIENCY_FLOOR_PCT: 50,
            CONF_EXTERNAL_BATTERY_ENABLED: True,
            CONF_EXTERNAL_BATTERY_POWER_ENTITY: "sensor.external_power",
        },
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options[CONF_POLL_INTERVAL] == 60
    assert entry.options[CONF_KEEP_ALIVE] is True
    assert entry.options[CONF_EXTERNAL_BATTERY_POWER_ENTITY] == "sensor.external_power"

    reopened = await _start_options(hass, entry)
    assert (
        _marker_for(reopened["data_schema"], CONF_POLL_INTERVAL).description[
            "suggested_value"
        ]
        == 60
    )


async def test_options_effective_options_chain(hass: HomeAssistant) -> None:
    """_effective_options resolves options first, then data, then defaults."""
    entry = make_entry(
        hass,
        data=_entry_data(**{CONF_POLL_INTERVAL: 45}),
        options={CONF_POLL_INTERVAL: 60, CONF_KEEP_ALIVE: True},
        unique_id=None,
    )
    result = await _start_options(hass, entry)
    flow = cast(
        config_flow.PecronOptionsFlow,
        hass.config_entries.options._progress[result["flow_id"]],
    )

    effective = flow._effective_options()

    assert effective[CONF_POLL_INTERVAL] == 60
    assert effective[CONF_PREFERRED_TRANSPORT] == TransportPreference.TCP
    assert effective[CONF_KEEP_ALIVE] is True
    assert effective[CONF_REUSE_WRITE_SESSION] is True
    assert effective[CONF_EFFICIENCY_FLOOR_PCT] == 80
    assert effective[CONF_EXTERNAL_BATTERY_ENABLED] is False
    assert effective[CONF_ENUM_VIA_CLOUD] is False


async def test_options_save_reloads_coordinator_with_new_values(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Saving options reloads the entry into a coordinator built from them."""
    factory = FakeTransportFactory(read_results=[{"battery_percentage": 50}])
    monkeypatch.setattr(init_mod, "TcpTransport", factory)
    monkeypatch.setattr(init_mod, "BleTransport", factory)
    entry = make_entry(hass, data=_entry_data(), unique_id=None)

    entry.mock_state(hass, ConfigEntryState.SETUP_IN_PROGRESS)
    async with entry.setup_lock:
        assert await init_mod.async_setup_entry(hass, entry) is True
    entry.mock_state(hass, ConfigEntryState.LOADED)
    mock_component(hass, DOMAIN)
    original = entry.runtime_data
    assert original.update_interval.total_seconds() == DEFAULT_POLL_INTERVAL

    result = await _start_options(hass, entry)
    result = await _configure_options(
        hass,
        result["flow_id"],
        {
            CONF_POLL_INTERVAL: 60,
            CONF_PREFERRED_TRANSPORT: TransportPreference.TCP,
            CONF_EFFICIENCY_FLOOR_PCT: 80,
            CONF_EXTERNAL_BATTERY_ENABLED: False,
        },
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY

    await hass.async_block_till_done()

    reloaded = entry.runtime_data
    assert reloaded is not original
    assert reloaded.update_interval.total_seconds() == 60


# ---------------------------------------------------------------------------
# Translations
# ---------------------------------------------------------------------------


def test_translation_files_are_key_identical() -> None:
    """strings.json and translations/en.json carry the same keys and values."""
    component = (
        Path(__file__).resolve().parents[1]
        / "custom_components"
        / "pecron_local"
    )
    strings = json.loads((component / "strings.json").read_text(encoding="utf-8"))
    english = json.loads(
        (component / "translations" / "en.json").read_text(encoding="utf-8")
    )

    assert strings == english


def test_translation_keys_cover_flow_steps_errors_and_aborts() -> None:
    """Every step/error/abort the flow uses has translated copy."""
    component = (
        Path(__file__).resolve().parents[1]
        / "custom_components"
        / "pecron_local"
    )
    strings = json.loads((component / "strings.json").read_text(encoding="utf-8"))
    config = strings["config"]

    for step_id in config["step"]:
        assert hasattr(
            config_flow.PecronLocalConfigFlow, f"async_step_{step_id}"
        ), step_id
    for key in (
        "login_failed",
        "invalid_auth_key",
        "invalid_mac",
        "invalid_host",
        "no_devices_found",
        "cannot_connect",
        "invalid_connection",
        "auth_key_fetch_failed",
    ):
        assert key in config["error"], key
    for key in (
        "already_configured",
        "auth_key_fetch_failed",
        "cannot_connect",
        "reconfigure_successful",
        "reauth_successful",
        "wrong_device",
    ):
        assert key in config["abort"], key
    assert "external_entity_required" in strings["options"]["error"]
    assert strings["selector"]["preferred_transport"]["options"] == {
        "ble": "Bluetooth",
        "tcp": "Wi-Fi (local TCP)",
    }
    assert strings["selector"]["auth_method"]["options"] == {
        "keep": "Keep the current auth key",
        "credentials": "Sign in with Pecron account",
        "manual": "Enter auth key manually",
    }
    assert strings["selector"]["device"]["options"] == {
        "manual_ip": "Enter an IP address manually",
        "manual_mac": "Enter a Bluetooth address manually",
    }
    # Every model picker value has a translated label (proper nouns kept).
    assert set(strings["selector"]["model"]["options"]) == set(
        config_flow._MODEL_OPTIONS
    )

    options = strings["options"]["step"]["init"]
    for key in (
        CONF_POLL_INTERVAL,
        CONF_PREFERRED_TRANSPORT,
        CONF_KEEP_ALIVE,
        CONF_REUSE_WRITE_SESSION,
        CONF_EFFICIENCY_FLOOR_PCT,
        CONF_EXTERNAL_BATTERY_ENABLED,
        CONF_EXTERNAL_BATTERY_POWER_ENTITY,
        CONF_EXTERNAL_BATTERY_SOC_ENTITY,
        CONF_ENUM_VIA_CLOUD,
    ):
        assert key in options["data"], key

    # Every placeholder used by config/options copy is supplied by the flow.
    placeholders = set(re.findall(r"{(\w+)}", json.dumps(config) + json.dumps(options)))
    assert placeholders <= {"name", "connection"}
