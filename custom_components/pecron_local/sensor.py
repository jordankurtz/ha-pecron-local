"""Sensor platform for Pecron Local."""

from dataclasses import dataclass
from typing import Any, cast, override

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import (
    PERCENTAGE,
    SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
    EntityCategory,
    UnitOfElectricCurrent,
    UnitOfElectricPotential,
    UnitOfFrequency,
    UnitOfPower,
    UnitOfTemperature,
    UnitOfTime,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .analytics import get_field
from .const import (
    CONF_EXTERNAL_BATTERY_ENABLED,
    CONF_MAC,
    DEVICE_STATUS_LABELS,
    PACK_STATUS_LABELS,
    SENSOR_FIELDS,
)
from .coordinator import PecronConfigEntry, PecronCoordinator
from .entity import (
    PecronEntity,
    async_migrate_entity_unique_ids,
    async_remove_entities_for_keys,
)

PARALLEL_UPDATES = 0


@dataclass(frozen=True, kw_only=True)
class PecronSensorDescription(SensorEntityDescription):
    """Sensor description for Pecron telemetry fields."""


# Units and display precision follow the validated rounding
# (the established publish-state behavior) and bms_ble conventions; state values stay raw
# and are only formatted for display (better for long-term statistics).
# Every description carries a translation_key equal to its canonical key, so
# HA names the entity from strings.json — including the names that match a
# standard sensor entity-component generic (battery → "Battery", voltage,
# current, temperature, signal_strength). voltage/current additionally pin
# their icon here because their device classes have no default MDI icon.
_BASE_SENSORS: list[PecronSensorDescription] = [
    PecronSensorDescription(
        key="battery",
        translation_key="battery",
        device_class=SensorDeviceClass.BATTERY,
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
    ),
    PecronSensorDescription(
        key="host_battery",
        translation_key="host_battery",
        device_class=SensorDeviceClass.BATTERY,
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
    ),
    PecronSensorDescription(
        key="voltage",
        translation_key="voltage",
        device_class=SensorDeviceClass.VOLTAGE,
        native_unit_of_measurement=UnitOfElectricPotential.VOLT,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=1,
        icon="mdi:lightning-bolt",
    ),
    PecronSensorDescription(
        key="current",
        translation_key="current",
        device_class=SensorDeviceClass.CURRENT,
        native_unit_of_measurement=UnitOfElectricCurrent.AMPERE,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=2,
        icon="mdi:current-dc",
    ),
    PecronSensorDescription(
        key="temperature",
        translation_key="temperature",
        device_class=SensorDeviceClass.TEMPERATURE,
        native_unit_of_measurement=UnitOfTemperature.CELSIUS,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
    ),
    PecronSensorDescription(
        key="battery_temperature",
        translation_key="battery_temperature",
        device_class=SensorDeviceClass.TEMPERATURE,
        native_unit_of_measurement=UnitOfTemperature.CELSIUS,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
    ),
    PecronSensorDescription(
        key="charging_plate_temperature",
        translation_key="charging_plate_temperature",
        device_class=SensorDeviceClass.TEMPERATURE,
        native_unit_of_measurement=UnitOfTemperature.CELSIUS,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
    ),
    PecronSensorDescription(
        key="inverter_temperature",
        translation_key="inverter_temperature",
        device_class=SensorDeviceClass.TEMPERATURE,
        native_unit_of_measurement=UnitOfTemperature.CELSIUS,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
    ),
    PecronSensorDescription(
        key="total_input_power",
        translation_key="total_input_power",
        device_class=SensorDeviceClass.POWER,
        native_unit_of_measurement=UnitOfPower.WATT,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
    ),
    PecronSensorDescription(
        key="total_output_power",
        translation_key="total_output_power",
        device_class=SensorDeviceClass.POWER,
        native_unit_of_measurement=UnitOfPower.WATT,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
    ),
    PecronSensorDescription(
        key="ac_input_power",
        translation_key="ac_input_power",
        device_class=SensorDeviceClass.POWER,
        native_unit_of_measurement=UnitOfPower.WATT,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
    ),
    PecronSensorDescription(
        key="ac_output_power",
        translation_key="ac_output_power",
        device_class=SensorDeviceClass.POWER,
        native_unit_of_measurement=UnitOfPower.WATT,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
    ),
    PecronSensorDescription(
        key="dc_input_power",
        translation_key="dc_input_power",
        device_class=SensorDeviceClass.POWER,
        native_unit_of_measurement=UnitOfPower.WATT,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
    ),
    PecronSensorDescription(
        key="dc_output_power",
        translation_key="dc_output_power",
        device_class=SensorDeviceClass.POWER,
        native_unit_of_measurement=UnitOfPower.WATT,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
    ),
    PecronSensorDescription(
        key="ac_output_voltage",
        translation_key="ac_output_voltage",
        device_class=SensorDeviceClass.VOLTAGE,
        native_unit_of_measurement=UnitOfElectricPotential.VOLT,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
    ),
    PecronSensorDescription(
        key="ac_output_frequency",
        translation_key="ac_output_frequency",
        device_class=SensorDeviceClass.FREQUENCY,
        native_unit_of_measurement=UnitOfFrequency.HERTZ,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=1,
    ),
    PecronSensorDescription(
        key="ac_power_factor",
        translation_key="ac_power_factor",
        device_class=SensorDeviceClass.POWER_FACTOR,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=2,
    ),
    PecronSensorDescription(
        key="time_to_empty",
        translation_key="time_to_empty",
        device_class=SensorDeviceClass.DURATION,
        native_unit_of_measurement=UnitOfTime.MINUTES,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
    ),
    PecronSensorDescription(
        key="time_to_full",
        translation_key="time_to_full",
        device_class=SensorDeviceClass.DURATION,
        native_unit_of_measurement=UnitOfTime.MINUTES,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=0,
    ),
    PecronSensorDescription(
        key="device_status",
        translation_key="device_status",
        device_class=SensorDeviceClass.ENUM,
        options=list(DEVICE_STATUS_LABELS.values()),
    ),
    # Derived analytics (see analytics.py)
    PecronSensorDescription(
        key="power",
        translation_key="power",
        device_class=SensorDeviceClass.POWER,
        native_unit_of_measurement=UnitOfPower.WATT,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=1,
    ),
    PecronSensorDescription(
        key="wasted_power",
        translation_key="wasted_power",
        device_class=SensorDeviceClass.POWER,
        native_unit_of_measurement=UnitOfPower.WATT,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=1,
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
]

_EFFICIENCY_KEYS = [
    "charge_efficiency",
    "discharge_efficiency",
    "ac_charge_efficiency",
    "dc_charge_efficiency",
    "ac_discharge_efficiency",
    "dc_discharge_efficiency",
    "inverter_efficiency",
    "dc_converter_efficiency",
]

# The whole efficiency family is diagnostic-grade: derived ratios that only
# compute during meaningful energy flow, not primary readings.
_EFFICIENCY_SENSORS = [
    PecronSensorDescription(
        key=key,
        translation_key=key,
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=1,
        entity_category=EntityCategory.DIAGNOSTIC,
    )
    for key in _EFFICIENCY_KEYS
]

# Diagnostic sensors are read from coordinator data (injected by
# analytics.with_diagnostics at every data-producing site) so the
# always_update=False comparison sees them move and dispatches fire.
DIAGNOSTIC_SENSORS: list[PecronSensorDescription] = [
    PecronSensorDescription(
        key="link_quality",
        translation_key="link_quality",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
    PecronSensorDescription(
        key="signal_strength",
        translation_key="signal_strength",
        device_class=SensorDeviceClass.SIGNAL_STRENGTH,
        native_unit_of_measurement=SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
    ),
]

# Per-port (DC5521 / GX16MF) detail fields are only available via cloud MQTT
# (see TSL_STRUCT in const.py) — no local-transport sensors for them.

PACK_SENSOR_KEYS = ["battery", "voltage", "current", "temperature", "status"]

PACK_SENSOR_PROPS: dict[str, dict] = {
    "battery": {
        "device_class": SensorDeviceClass.BATTERY,
        "native_unit_of_measurement": PERCENTAGE,
        "state_class": SensorStateClass.MEASUREMENT,
        "suggested_display_precision": 0,
    },
    "voltage": {
        "device_class": SensorDeviceClass.VOLTAGE,
        "native_unit_of_measurement": UnitOfElectricPotential.VOLT,
        "state_class": SensorStateClass.MEASUREMENT,
        "suggested_display_precision": 1,
    },
    "current": {
        "device_class": SensorDeviceClass.CURRENT,
        "native_unit_of_measurement": UnitOfElectricCurrent.AMPERE,
        "state_class": SensorStateClass.MEASUREMENT,
        "suggested_display_precision": 2,
    },
    "temperature": {
        "device_class": SensorDeviceClass.TEMPERATURE,
        "native_unit_of_measurement": UnitOfTemperature.CELSIUS,
        "state_class": SensorStateClass.MEASUREMENT,
        "suggested_display_precision": 0,
    },
    "status": {"device_class": None, "native_unit_of_measurement": None},
}

ALL_SENSOR_DESCRIPTIONS = _BASE_SENSORS + _EFFICIENCY_SENSORS

# External DC-bus battery (options flow): the external power and SoC fold
# into the derived family and the "Battery" sensor (see analytics.compute)
# — no mirror entities are created, the source entities live on their own
# integrations. "Host battery" stays visible in that mode as the
# internal-pack view.


class PecronSensor(PecronEntity, SensorEntity):
    """Sensor reading a path (raw or computed) from coordinator data."""

    entity_description: PecronSensorDescription

    def __init__(
        self,
        coordinator: PecronCoordinator,
        entry: PecronConfigEntry,
        description: PecronSensorDescription,
    ) -> None:
        """Initialize the sensor from its description."""
        super().__init__(coordinator, entry, description.key)
        self.entity_description = description

    @property
    @override
    def native_value(self) -> Any:
        """Raw or computed value for the sensor's field."""
        if not self.coordinator.data:
            return None
        if self.entity_description.key == "battery":
            # Effective SoC (analytics.compute): averaged with the external
            # expansion pack while its SoC source reports; falls back to the
            # raw device path when the key is absent (external off) or None
            # (SoC entity unknown/unavailable).
            effective = self.coordinator.data.get("battery")
            if effective is not None:
                return effective
        raw = get_field(
            self.coordinator.data,
            SENSOR_FIELDS.get(self.entity_description.key, [(self.entity_description.key,)]),
        )
        if self.entity_description.key == "device_status":
            # Firmware freezes at "Shut Down" while charging in passthrough;
            # the coordinator's inference overrides the raw label.
            inferred = self.coordinator.data.get("device_status_inferred")
            if inferred:
                return inferred
            if raw is None:
                return None
            try:
                return DEVICE_STATUS_LABELS.get(int(cast(Any, raw)))
            except (TypeError, ValueError):
                return None
        # Values stay raw; suggested_display_precision handles formatting.
        return raw


class PecronDiagnosticSensor(PecronEntity, SensorEntity):
    """Diagnostic sensor reading coordinator data (link quality, RSSI)."""

    entity_description: PecronSensorDescription

    def __init__(
        self,
        coordinator: PecronCoordinator,
        entry: PecronConfigEntry,
        description: PecronSensorDescription,
    ) -> None:
        """Initialize the diagnostic sensor from its description."""
        super().__init__(coordinator, entry, description.key)
        self.entity_description = description

    @property
    @override
    def native_value(self) -> Any:
        """Value injected into coordinator data by the diagnostics layer."""
        if not self.coordinator.data:
            return None
        return self.coordinator.data.get(self.entity_description.key)

    @property
    @override
    def extra_state_attributes(self) -> dict[str, Any] | None:
        """Diagnostic context (cached RSSI, active transport)."""
        if self.entity_description.key == "signal_strength":
            # State is the LIVE advertisement RSSI: None (unknown) once the
            # bluetooth manager's unavailable sweep drops the device (it is
            # not advertising while our keep-alive GATT session is up). The
            # cached last-known pair keeps the reading interpretable.
            last_seen = self.coordinator.last_rssi_seen
            rssi = self.coordinator.last_known_rssi
            if rssi is None or last_seen is None:
                return None
            return {"last_known_rssi": rssi, "last_seen": last_seen.isoformat()}
        # Link quality counts poll + push success over ANY transport — with
        # a TCP fallback a dead Bluetooth link can still yield 100 %. This
        # attribute shows which transport carried the data.
        transport = self.coordinator.active_transport
        return {"active_transport": type(transport).__name__ if transport else None}


def _pack_field(kv: dict, index: int, field: str) -> Any:
    packs = kv.get("charging_pack_data_jdb")
    if not isinstance(packs, list) or index >= len(packs):
        return None
    pack = packs[index]
    if not isinstance(pack, dict):
        return None
    # Canonical entity field → device-native sub-key (charging_pack_temp).
    raw_field = "temp" if field == "temperature" else field
    status = pack.get("charging_pack_status")
    if status == 4 and field != "status":
        # Pack reports "No Connection" — all telemetry is meaningless.
        return None
    if field == "status":
        try:
            status_num = int(cast(Any, status))
        except (TypeError, ValueError):
            return None
        label = PACK_STATUS_LABELS.get(status_num)
        if label:
            return label
        return f"status_{status_num}"
    return pack.get(f"charging_pack_{raw_field}")


class PecronPackSensor(PecronEntity, SensorEntity):
    """Per-battery-pack sensor (pack 0-3).

    Diagnostic-grade per-pack detail most users don't want cluttering the
    dashboard: created disabled by default (per-entity enable in the entity
    settings). Existing registrations keep their persisted enabled state.
    """

    _attr_entity_registry_enabled_default = False

    entity_description: PecronSensorDescription

    def __init__(
        self,
        coordinator: PecronCoordinator,
        entry: PecronConfigEntry,
        pack_index: int,
        field: str,
        description: PecronSensorDescription,
    ) -> None:
        """Initialize the per-pack sensor for one pack index and field."""
        super().__init__(coordinator, entry, f"pack_{pack_index}_{field}")
        self.entity_description = description
        self._pack_index = pack_index
        self._pack_field = field

    @property
    @override
    def native_value(self) -> Any:
        """Requested field of the pack's entry in the pack list."""
        return _pack_field(self.coordinator.data or {}, self._pack_index, self._pack_field)


# Canonical-name re-keys: pre-alignment entity keys → keys that match the
# published names (entity ids and history are preserved by the re-key).
# Entities no longer published: their registry entries are dropped at setup
# so no "no longer provided" zombies linger.
REMOVED_ENTITY_KEYS = ("charge_power", "discharge_power")

# Per-pack entities are keyed pack_<n>_<field>; the temp field re-keys too.
PACK_KEY_RENAMES = {
    f"pack_{i}_temp": f"pack_{i}_temperature" for i in range(4)
}
SENSOR_KEY_RENAMES = {
    "battery_percent": "battery",
    "host_battery_percent": "host_battery",
    "battery_temp": "battery_temperature",
    "charging_plate_temp": "charging_plate_temperature",
    "inverter_temp": "inverter_temperature",
    "ac_output_hz": "ac_output_frequency",
    "ac_output_pf": "ac_power_factor",
    "remain_time": "time_to_empty",
    "remain_charging_time": "time_to_full",
    "device_status_hm": "device_status",
    "battery_power": "power",
}


async def async_setup_entry(
    hass: HomeAssistant, entry: PecronConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    """Create sensors, diagnostics and per-pack entities for a loaded entry."""
    async_migrate_entity_unique_ids(
        hass, "sensor", entry, {**SENSOR_KEY_RENAMES, **PACK_KEY_RENAMES}
    )
    coordinator: PecronCoordinator = entry.runtime_data
    external_enabled = entry.options.get(CONF_EXTERNAL_BATTERY_ENABLED)
    packs = (coordinator.data or {}).get("charging_pack_data_jdb")
    # Only permanent removals are pruned: keys retired by a schema rename
    # (REMOVED_ENTITY_KEYS) and sensors the persisted detected model does not
    # report. Condition-gated entities (host_battery, signal_strength,
    # per-pack indexes) are deliberately NOT registry-removed: their
    # condition can come back (option toggle, reconfigure, hot-plugged
    # pack), and HA keeps the registry row with its customizations while the
    # entity is simply not provided.
    removed_keys: list[str] = list(REMOVED_ENTITY_KEYS)
    removed_keys.extend(
        desc.key
        for desc in ALL_SENSOR_DESCRIPTIONS
        if not coordinator.sensor_supported(desc.key)
    )
    async_remove_entities_for_keys(hass, "sensor", entry, tuple(removed_keys))

    entities: list[SensorEntity] = [
        PecronSensor(coordinator, entry, desc)
        for desc in ALL_SENSOR_DESCRIPTIONS
        # Hide sensors the detected model does not report (the E1000LFP has
        # no top-level battery/charging-plate/inverter temperature ids).
        # "Host battery" only exists when the external expansion battery is
        # enabled — with it off, "Battery" already shows the host reading.
        if coordinator.sensor_supported(desc.key)
        and (external_enabled or desc.key != "host_battery")
    ]

    for desc in DIAGNOSTIC_SENSORS:
        if desc.key == "signal_strength" and not entry.data.get(CONF_MAC):
            # RSSI needs a BLE device; TCP-only entries skip this sensor.
            continue
        entities.append(PecronDiagnosticSensor(coordinator, entry, desc))

    # Per-pack sensors: only create if packs were observed in the first sample.
    if isinstance(packs, list):
        for index in range(min(len(packs), 4)):
            for field in PACK_SENSOR_KEYS:
                props = dict(PACK_SENSOR_PROPS[field])
                entities.append(
                    PecronPackSensor(
                        coordinator,
                        entry,
                        index,
                        field,
                        PecronSensorDescription(
                            key=f"pack_{index}_{field}",
                            translation_key=f"pack_{field}",
                            **props,
                        ),
                    )
                )

    async_add_entities(entities)
