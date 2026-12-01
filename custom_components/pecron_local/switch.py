"""Switch platform for Pecron Local."""

import asyncio
from dataclasses import dataclass
import logging
import time
from typing import override

from homeassistant.components.switch import SwitchEntity, SwitchEntityDescription
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .analytics import get_field, is_on
from .const import DOMAIN, SENSOR_FIELDS
from .coordinator import PecronConfigEntry, PecronCoordinator
from .entity import (
    PecronEntity,
    async_migrate_entity_unique_ids,
    async_remove_entities_for_keys,
)
from .transport.base import TransportError, WriteAckTimeoutError, WriteRejectedError

_LOGGER = logging.getLogger(__name__)

PARALLEL_UPDATES = 1

# Post-write read-back verification budget (same policy as select.py): the
# first read after a write can return a stale snapshot, so verify after
# LOCAL_VERIFY_SETTLE_S and, on a stale read, once more after
# LOCAL_VERIFY_RETRY_S. Both pauses fit inside the 30 s default poll
# interval (DEFAULT_POLL_INTERVAL). The first refresh goes through the
# coordinator's single-flight path (coordinator.async_verify_refresh).
LOCAL_VERIFY_SETTLE_S = 1.0
LOCAL_VERIFY_RETRY_S = 1.5


@dataclass(frozen=True, kw_only=True)
class PecronSwitchDescription(SwitchEntityDescription):
    """Switch description with a writable data point ID.

    ``key`` is the canonical entity key (matches the published name);
    ``code`` is the device's TSL control code used for control lookups
    and writes.
    """

    code: str
    data_point_id: int


# Note: UPS mode is intentionally absent — the E1000LFP firmware ignores
# writes to ups_status_hm, so it is exposed read-only on the binary_sensor
# platform instead. Touch lock and eco mode are hidden on the E1000LFP via
# MODEL_CONTROLS (not in the device's RW control list).
# key = canonical entity key (matches the published name); code = the
# device's TSL control code used for control lookups and writes.
SWITCH_DESCRIPTIONS: list[PecronSwitchDescription] = [
    PecronSwitchDescription(
        key="ac_output",
        translation_key="ac_output",
        code="ac_switch_hm",
        data_point_id=40,
    ),
    PecronSwitchDescription(
        key="dc_output",
        translation_key="dc_output",
        code="dc_switch_hm",
        data_point_id=38,
    ),
    PecronSwitchDescription(
        key="touch_panel_lock",
        translation_key="touch_panel_lock",
        code="device_touch_locking_as",
        data_point_id=42,
    ),
    PecronSwitchDescription(
        key="auto_screen_light",
        translation_key="auto_screen_light",
        code="auto_light_flag_as",
        data_point_id=43,
    ),
    PecronSwitchDescription(
        key="eco_mode",
        translation_key="eco_mode",
        code="eco_quite_mode_as",
        data_point_id=44,
    ),
]


class PecronSwitch(PecronEntity, SwitchEntity):
    """Writable BOOL control with optimistic state and read-back verification."""

    entity_description: PecronSwitchDescription

    def __init__(
        self,
        coordinator: PecronCoordinator,
        entry: PecronConfigEntry,
        description: PecronSwitchDescription,
    ) -> None:
        """Initialize the switch from its description."""
        super().__init__(coordinator, entry, description.key)
        self.entity_description = description
        # Optimistic state while a write is being verified against the device.
        self._optimistic: bool | None = None

    @property
    def _data_point_id(self) -> int:
        # Live lookup: a late model detection re-maps the data point ID
        # (e.g. per-model overrides) without recreating the entity.
        return self.coordinator.control_id(
            self.entity_description.code, self.entity_description.data_point_id
        )

    @property
    def _switch_state(self) -> bool | None:
        if not self.coordinator.data:
            return None
        val = get_field(
            self.coordinator.data,
            SENSOR_FIELDS[self.entity_description.key],
        )
        return is_on(val) if val is not None else None

    @property
    @override
    def is_on(self) -> bool | None:
        """Device state, or the pending optimistic state during a write."""
        if self._optimistic is not None:
            return self._optimistic
        return self._switch_state

    @override
    async def async_turn_on(self, **kwargs) -> None:
        """Turn the control on."""
        await self._send_write(True)

    @override
    async def async_turn_off(self, **kwargs) -> None:
        """Turn the control off."""
        await self._send_write(False)

    async def _send_write(self, value: bool) -> None:
        transport = self.coordinator.active_transport
        if transport is None:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="no_transport",
            )
        try:
            await transport.write(self._data_point_id, value, "BOOL")
        except WriteAckTimeoutError as exc:
            # No cmd-28726 result within the ack window: unconfirmed, not
            # failed. Some firmware may never send the write result, so the
            # read-back verification below stays the judge (BOOL writes
            # never use the cloud).
            _LOGGER.debug(
                "BOOL write for %s not acknowledged (dp %s) — read-back "
                "verification decides: %s",
                self.entity_description.key,
                self._data_point_id,
                exc,
            )
        except WriteRejectedError as exc:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="write_failed",
            ) from exc
        except TransportError as exc:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="write_failed",
            ) from exc
        # Optimistic state: the UI reflects the command immediately while the
        # tracked verification task confirms or reverts it. The task is not
        # awaited so a slow verification never blocks the service call (or a
        # later write), and it is cancelled if the entity is removed first.
        since = time.monotonic()
        self._optimistic = value
        self.async_write_ha_state()
        self.async_start_verification_task(self._async_verify_write(value, since))

    async def _async_verify_write(self, value: bool, since: float) -> None:
        """Read-back verification.

        The first read after a write can return a stale snapshot, so
        refresh, check, refresh again after a short settle delay, then
        accept whatever the device reports. The first refresh goes through
        the coordinator's single-flight verify path (concurrent verifiers
        coalesce); the mismatch retry polls unconditionally.
        """
        await asyncio.sleep(LOCAL_VERIFY_SETTLE_S)
        state: bool | None = None
        for attempt in (1, 2):
            if attempt == 1:
                await self.coordinator.async_verify_refresh(since)
            else:
                await self.coordinator.async_refresh()
            state = self._switch_state
            if state is not None and state == value:
                break
            if attempt == 1:
                await asyncio.sleep(LOCAL_VERIFY_RETRY_S)
        self._optimistic = None
        if state is not None and state != value:
            _LOGGER.warning(
                "Device rejected %s command (dp %s) — reports %s",
                self.entity_description.key,
                self._data_point_id,
                state,
            )
        self.async_write_ha_state()


# Canonical-name re-keys (see sensor.py SENSOR_KEY_RENAMES); the device's
# TSL control codes move to the description ``code`` field.
SWITCH_KEY_RENAMES = {
    "ac_switch_hm": "ac_output",
    "dc_switch_hm": "dc_output",
    "device_touch_locking_as": "touch_panel_lock",
    "auto_light_flag_as": "auto_screen_light",
    "eco_quite_mode_as": "eco_mode",
}


async def async_setup_entry(
    hass: HomeAssistant, entry: PecronConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    """Create the switch entities the detected model supports."""
    async_migrate_entity_unique_ids(hass, "switch", entry, SWITCH_KEY_RENAMES)
    coordinator: PecronCoordinator = entry.runtime_data
    # A control the detected model no longer provides must not linger as a
    # restored "no longer provided" registry zombie: a model detected after
    # setup relocates the entry, and HA never prunes registry rows itself.
    unsupported = tuple(
        desc.key
        for desc in SWITCH_DESCRIPTIONS
        if not coordinator.control_supported(desc.code)
    )
    async_remove_entities_for_keys(hass, "switch", entry, unsupported)
    async_add_entities(
        [
            PecronSwitch(coordinator, entry, desc)
            for desc in SWITCH_DESCRIPTIONS
            if coordinator.control_supported(desc.code)
        ]
    )
