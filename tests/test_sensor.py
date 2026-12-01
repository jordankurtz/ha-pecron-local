"""Tests for sensor.py: setup filtering, values, diagnostics and pack fields."""

from datetime import UTC, datetime

from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
import pytest

import custom_components.pecron_local as init_mod
from custom_components.pecron_local.const import (
    CONF_AUTH_KEY,
    CONF_EXTERNAL_BATTERY_ENABLED,
    CONF_EXTERNAL_BATTERY_POWER_ENTITY,
    CONF_HOST,
    CONF_MAC,
    CONF_PRODUCT_KEY,
    DOMAIN,
)
from custom_components.pecron_local.coordinator import PecronCoordinator
from custom_components.pecron_local.sensor import (
    ALL_SENSOR_DESCRIPTIONS,
    DIAGNOSTIC_SENSORS,
    PACK_SENSOR_PROPS,
    PecronDiagnosticSensor,
    PecronPackSensor,
    PecronSensor,
    PecronSensorDescription,
    _pack_field,
)
from helpers import (
    ADDRESS,
    TEST_AUTH_KEY_B64,
    TEST_HOST,
    FakeTransport,
    FakeTransportFactory,
    get_entity,
    make_coordinator,
    make_entry,
    setup_entry_with_platforms,
)

BASE_READ = {
    "battery_percentage": 55,
    "host_packet_data_jdb": {
        "host_packet_electric_percentage": 55,
        "host_packet_voltage": 51.2,
        "host_packet_current": -2.0,
        "host_packet_temp": 25,
    },
    "total_input_power": 100.0,
    "total_output_power": 50.0,
    "device_status_hm": 2,
}

PACKS_READ = {
    "charging_pack_data_jdb": [
        {"charging_pack_battery": 90, "charging_pack_voltage": 51.0},
        {"charging_pack_battery": 91, "charging_pack_voltage": 51.1},
        {"charging_pack_battery": 92, "charging_pack_voltage": 51.2},
        {"charging_pack_battery": 93, "charging_pack_voltage": 51.3},
        {"charging_pack_battery": 94, "charging_pack_voltage": 51.4},
    ],
}


def _sensor(hass: HomeAssistant, key: str) -> tuple[PecronSensor, PecronCoordinator]:
    """Build a real sensor entity for one key around a fresh coordinator."""
    coordinator, entry = make_coordinator(hass)
    description = next(d for d in ALL_SENSOR_DESCRIPTIONS if d.key == key)
    return PecronSensor(coordinator, entry, description), coordinator


def _diagnostic(
    hass: HomeAssistant, key: str
) -> tuple[PecronDiagnosticSensor, PecronCoordinator]:
    """Build a real diagnostic sensor entity for one key."""
    coordinator, entry = make_coordinator(hass)
    description = next(d for d in DIAGNOSTIC_SENSORS if d.key == key)
    return PecronDiagnosticSensor(coordinator, entry, description), coordinator


def test_sensor_native_value_paths(hass: HomeAssistant) -> None:
    """Battery/raw/derived values resolve through the analytics data layer."""
    entity, coordinator = _sensor(hass, "battery")

    coordinator.data = {}
    assert entity.native_value is None

    # Effective SoC injected by analytics.compute while the external
    # battery option is on.
    coordinator.data = {"battery": 61.5}
    assert entity.native_value == 61.5

    # External off: raw host-packet path.
    coordinator.data = {
        "host_packet_data_jdb": {"host_packet_electric_percentage": 48}
    }
    assert entity.native_value == 48

    # Derived keys (not in SENSOR_FIELDS) resolve by their own key.
    efficiency, coordinator = _sensor(hass, "charge_efficiency")
    coordinator.data = {"charge_efficiency": 92.0}
    assert efficiency.native_value == 92.0

    power, coordinator = _sensor(hass, "power")
    coordinator.data = {"power": -12.5}
    assert power.native_value == -12.5


def test_device_status_sensor_labels_and_inference(hass: HomeAssistant) -> None:
    """device_status decodes the raw code, prefers inference and survives junk."""
    entity, coordinator = _sensor(hass, "device_status")

    coordinator.data = {"device_status_hm": 2}
    assert entity.native_value == "dc_discharge"

    coordinator.data = {"device_status_hm": 0, "device_status_inferred": "charging"}
    assert entity.native_value == "charging"

    coordinator.data = {"device_status_hm": "not-a-code"}
    assert entity.native_value is None

    coordinator.data = {"device_status_hm": None}
    assert entity.native_value is None


def test_diagnostic_sensor_values_and_attributes(hass: HomeAssistant) -> None:
    """Diagnostics read injected keys and expose their context attributes."""
    link, coordinator = _diagnostic(hass, "link_quality")
    coordinator.data = {}
    assert link.native_value is None

    coordinator.data = {"link_quality": 97}
    assert link.native_value == 97
    assert link.extra_state_attributes == {"active_transport": None}

    coordinator.active_transport = FakeTransport()
    assert link.extra_state_attributes == {"active_transport": "FakeTransport"}

    rssi, coordinator = _diagnostic(hass, "signal_strength")
    coordinator.data = {"signal_strength": -55}
    assert rssi.native_value == -55
    assert rssi.extra_state_attributes is None

    coordinator._last_known_rssi = -60
    coordinator._last_rssi_seen = datetime(2026, 9, 18, 12, 0, tzinfo=UTC)
    assert rssi.extra_state_attributes == {
        "last_known_rssi": -60,
        "last_seen": "2026-09-18T12:00:00+00:00",
    }


def test_pack_field_branches() -> None:
    """_pack_field handles missing/malformed packs, status 4 and fallback."""
    assert _pack_field({}, 0, "battery") is None
    assert _pack_field({"charging_pack_data_jdb": "nope"}, 0, "battery") is None
    assert _pack_field({"charging_pack_data_jdb": []}, 0, "battery") is None
    assert _pack_field({"charging_pack_data_jdb": [None]}, 0, "battery") is None

    disconnected = {"charging_pack_status": 4}
    assert _pack_field({"charging_pack_data_jdb": [disconnected]}, 0, "battery") is None
    assert (
        _pack_field({"charging_pack_data_jdb": [disconnected]}, 0, "status")
        == "no_connection"
    )

    def with_status(status: object) -> object:
        return _pack_field(
            {"charging_pack_data_jdb": [{"charging_pack_status": status}]},
            0,
            "status",
        )

    assert with_status(1) == "cascade_charging"
    assert with_status(9) == "status_9"
    assert with_status("junk") is None

    # The canonical "temperature" field maps to the device's "temp" sub-key.
    assert (
        _pack_field(
            {"charging_pack_data_jdb": [{"charging_pack_temp": 21}]}, 0, "temperature"
        )
        == 21
    )
    assert (
        _pack_field(
            {"charging_pack_data_jdb": [{"charging_pack_voltage": 50.4}]},
            0,
            "voltage",
        )
        == 50.4
    )


def test_pack_sensor_reads_coordinator_data(hass: HomeAssistant) -> None:
    """The per-pack sensor reads its index/field from the pack list."""
    coordinator, entry = make_coordinator(hass)
    description = PecronSensorDescription(
        key="pack_0_temperature",
        translation_key="pack_temperature",
        **PACK_SENSOR_PROPS["temperature"],
    )
    entity = PecronPackSensor(coordinator, entry, 0, "temperature", description)

    coordinator.data = {}
    assert entity.native_value is None

    coordinator.data = {"charging_pack_data_jdb": [{"charging_pack_temp": 23}]}
    assert entity.native_value == 23


async def test_setup_creates_all_sensors_with_packs_and_external_battery(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Full platform setup exposes the descriptions, packs and diagnostics."""
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        options={
            CONF_EXTERNAL_BATTERY_ENABLED: True,
            CONF_EXTERNAL_BATTERY_POWER_ENTITY: "sensor.ext_power",
        },
        read_results=[{**BASE_READ, **PACKS_READ}],
    )

    battery = get_entity(hass, "sensor", entry.entry_id, "battery")
    assert battery.native_value == 55
    assert get_entity(hass, "sensor", entry.entry_id, "host_battery") is not None
    assert get_entity(hass, "sensor", entry.entry_id, "voltage").native_value == 51.2
    assert get_entity(hass, "sensor", entry.entry_id, "device_status").native_value == (
        "dc_discharge"
    )
    assert get_entity(hass, "sensor", entry.entry_id, "link_quality") is not None

    # No MAC: the RSSI diagnostic is skipped on TCP-only entries.
    registry = er.async_get(hass)
    assert (
        registry.async_get_entity_id(
            "sensor", DOMAIN, f"{entry.entry_id}_signal_strength"
        )
        is None
    )

    # Packs: only the first four of the five observed packs are exposed,
    # all disabled by default.
    for index in range(4):
        for field in ("battery", "voltage", "current", "temperature", "status"):
            entity_id = registry.async_get_entity_id(
                "sensor", DOMAIN, f"{entry.entry_id}_pack_{index}_{field}"
            )
            assert entity_id is not None, (index, field)
            pack_entry = registry.async_get(entity_id)
            assert pack_entry is not None
            assert (
                pack_entry.disabled_by is er.RegistryEntryDisabler.INTEGRATION
            )
    assert (
        registry.async_get_entity_id(
            "sensor", DOMAIN, f"{entry.entry_id}_pack_4_battery"
        )
        is None
    )

    # Diagnostic categories on the enabled diagnostics/derived entities.
    for key in ("wasted_power", "charge_efficiency", "link_quality"):
        entity = get_entity(hass, "sensor", entry.entry_id, key)
        assert entity.entity_category is EntityCategory.DIAGNOSTIC


async def test_setup_hides_model_sensors_and_host_battery_by_default(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The E1000LFP hides its extra temperatures; host_battery needs the option."""
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        data={
            CONF_AUTH_KEY: TEST_AUTH_KEY_B64,
            "host": "192.0.2.10",
            CONF_PRODUCT_KEY: "p11vxg",
        },
        read_results=[BASE_READ],
    )

    registry = er.async_get(hass)
    for hidden in (
        "battery_temperature",
        "charging_plate_temperature",
        "inverter_temperature",
    ):
        assert (
            registry.async_get_entity_id(
                "sensor", DOMAIN, f"{entry.entry_id}_{hidden}"
            )
            is None
        ), hidden
    # External battery option off: no Host battery view.
    assert (
        registry.async_get_entity_id(
            "sensor", DOMAIN, f"{entry.entry_id}_host_battery"
        )
        is None
    )


async def test_setup_with_mac_creates_signal_strength(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A Bluetooth-capable entry exposes the RSSI diagnostic."""
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        data={
            CONF_AUTH_KEY: TEST_AUTH_KEY_B64,
            "host": "192.0.2.10",
            CONF_MAC: ADDRESS,
        },
        read_results=[BASE_READ],
    )

    assert get_entity(hass, "sensor", entry.entry_id, "signal_strength") is not None


async def _register_zombie(hass: HomeAssistant, entry, key: str) -> None:
    """Register a leftover entity-registry row for a dropped condition."""
    er.async_get(hass).async_get_or_create(
        domain="sensor",
        platform=DOMAIN,
        unique_id=f"{entry.entry_id}_{key}",
        config_entry=entry,
        suggested_object_id=key,
    )


async def test_setup_keeps_condition_dependent_rows(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rows for option/condition-gated sensors survive a setup."""
    entry = make_entry(
        hass,
        data={CONF_HOST: TEST_HOST, "auth_key": TEST_AUTH_KEY_B64},
    )
    for key in (
        "host_battery",
        "signal_strength",
        "pack_1_battery",
        "pack_1_temperature",
        "pack_2_voltage",
    ):
        await _register_zombie(hass, entry, key)

    factory = FakeTransportFactory(
        read_results=[
            {**BASE_READ, "charging_pack_data_jdb": [{"charging_pack_battery": 90}]}
        ]
    )
    monkeypatch.setattr(init_mod, "TcpTransport", factory)
    monkeypatch.setattr(init_mod, "BleTransport", factory)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    registry = er.async_get(hass)
    # These can come back (option toggle, reconfigure, hot-plugged pack), so
    # their registry rows keep customizations and history: HA shows them as
    # "no longer provided" while the condition is off instead of forgetting
    # them. Only schema renames and model-hidden sensors are pruned.
    for key in (
        "host_battery",
        "signal_strength",
        "pack_1_battery",
        "pack_1_temperature",
        "pack_2_voltage",
    ):
        assert (
            registry.async_get_entity_id(
                "sensor", DOMAIN, f"{entry.entry_id}_{key}"
            )
            is not None
        ), key
    # The still-observed pack and the unconditional sensors are created.
    assert (
        registry.async_get_entity_id(
            "sensor", DOMAIN, f"{entry.entry_id}_pack_0_battery"
        )
        is not None
    )
    assert get_entity(hass, "sensor", entry.entry_id, "battery") is not None


async def test_setup_keeps_pack_rows_when_sample_has_no_pack_shape(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sample without a pack list does not drop persisted pack entities."""
    entry = make_entry(
        hass,
        data={CONF_HOST: TEST_HOST, "auth_key": TEST_AUTH_KEY_B64},
    )
    await _register_zombie(hass, entry, "pack_0_battery")
    await _register_zombie(hass, entry, "host_battery")

    factory = FakeTransportFactory(read_results=[BASE_READ])
    monkeypatch.setattr(init_mod, "TcpTransport", factory)
    monkeypatch.setattr(init_mod, "BleTransport", factory)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    registry = er.async_get(hass)
    # The settings-shaped sample carries no packs: the persisted row stays.
    assert (
        registry.async_get_entity_id(
            "sensor", DOMAIN, f"{entry.entry_id}_pack_0_battery"
        )
        is not None
    )
    # host_battery is independent of the pack shape and its row also stays:
    # disabling the external-battery option must not drop registry rows.
    assert (
        registry.async_get_entity_id(
            "sensor", DOMAIN, f"{entry.entry_id}_host_battery"
        )
        is not None
    )


async def test_setup_removes_model_hidden_sensor_zombies(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rows for sensors the detected model does not report are dropped."""
    entry = make_entry(
        hass,
        data={
            CONF_HOST: TEST_HOST,
            CONF_AUTH_KEY: TEST_AUTH_KEY_B64,
            CONF_PRODUCT_KEY: "p11vxg",
        },
    )
    for key in (
        "battery_temperature",
        "charging_plate_temperature",
        "inverter_temperature",
    ):
        await _register_zombie(hass, entry, key)

    factory = FakeTransportFactory(read_results=[BASE_READ])
    monkeypatch.setattr(init_mod, "TcpTransport", factory)
    monkeypatch.setattr(init_mod, "BleTransport", factory)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    registry = er.async_get(hass)
    for key in (
        "battery_temperature",
        "charging_plate_temperature",
        "inverter_temperature",
    ):
        assert (
            registry.async_get_entity_id(
                "sensor", DOMAIN, f"{entry.entry_id}_{key}"
            )
            is None
        ), key
    # A sensor the model does report stays available.
    assert get_entity(hass, "sensor", entry.entry_id, "battery") is not None
