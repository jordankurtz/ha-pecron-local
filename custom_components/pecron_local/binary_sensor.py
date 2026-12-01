"""Binary sensor platform for Pecron Local."""

from dataclasses import dataclass
from typing import override

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
    BinarySensorEntityDescription,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .analytics import get_field, is_on
from .const import SENSOR_FIELDS
from .coordinator import PecronConfigEntry, PecronCoordinator
from .entity import PecronEntity

PARALLEL_UPDATES = 0


@dataclass(frozen=True, kw_only=True)
class PecronBinarySensorDescription(BinarySensorEntityDescription):
    """Binary sensor description."""


BINARY_SENSOR_DESCRIPTIONS: list[PecronBinarySensorDescription] = [
    # UPS mode is read-only on the E1000LFP: firmware ignores write commands
    # for ups_status_hm, so it is exposed as a binary_sensor rather than a
    # switch (matching the established model behavior).
    PecronBinarySensorDescription(
        key="ups_mode",
        translation_key="ups_mode",
    ),
    # Expansion-pack connectivity is per-battery detail (Pecron
    # add-on batteries only): disabled by default like the per-pack
    # sensors — enable it per entity in the entity settings.
    PecronBinarySensorDescription(
        key="expansion_pack",
        translation_key="expansion_pack",
        device_class=BinarySensorDeviceClass.CONNECTIVITY,
        entity_registry_enabled_default=False,
    ),
]


class PecronBinarySensor(PecronEntity, BinarySensorEntity):
    """Binary sensor reading a BOOL field from coordinator data."""

    entity_description: PecronBinarySensorDescription

    def __init__(
        self,
        coordinator: PecronCoordinator,
        entry: PecronConfigEntry,
        description: PecronBinarySensorDescription,
    ) -> None:
        """Initialize the binary sensor from its description."""
        super().__init__(coordinator, entry, description.key)
        self.entity_description = description

    @property
    @override
    def is_on(self) -> bool | None:
        """Current BOOL state, or None while the field is absent."""
        if not self.coordinator.data:
            return None
        raw = get_field(
            self.coordinator.data,
            SENSOR_FIELDS.get(self.entity_description.key, [(self.entity_description.key,)]),
        )
        if raw is None:
            return None
        return is_on(raw)


async def async_setup_entry(
    hass: HomeAssistant, entry: PecronConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    """Create the binary sensor entities for a loaded entry."""
    coordinator: PecronCoordinator = entry.runtime_data
    async_add_entities(
        [
            PecronBinarySensor(coordinator, entry, desc)
            for desc in BINARY_SENSOR_DESCRIPTIONS
        ]
    )
