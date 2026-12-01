"""Select platform for Pecron Local."""

import asyncio
from dataclasses import dataclass, field
import logging
import time
from typing import Any, cast, override

from homeassistant.components.select import SelectEntity, SelectEntityDescription
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .cloud import CloudWriteError
from .const import (
    AC_CHARGING_POWER_OPTIONS,
    AC_FREQUENCY_OPTIONS,
    AC_VOLTAGE_OPTIONS,
    AUTO_OFF_OPTIONS,
    DOMAIN,
    SCREEN_BRIGHTNESS_OPTIONS,
    STANDBY_TIMEOUT_OPTIONS,
)
from .coordinator import PecronConfigEntry, PecronCoordinator
from .entity import (
    PecronEntity,
    async_migrate_entity_unique_ids,
    async_remove_entities_for_keys,
)
from .transport.base import TransportError, WriteAckTimeoutError, WriteRejectedError

_LOGGER = logging.getLogger(__name__)

PARALLEL_UPDATES = 1

# Post-write read-back verification budgets. They are deliberately explicit
# and consistent with the transports/coordinator: the first read after a
# write can race the device's own settle time, so a local write is verified
# after a short pause (LOCAL_VERIFY_SETTLE_S) and, on a stale read, once more
# after LOCAL_VERIFY_RETRY_S — well inside the 30 s default poll interval
# (DEFAULT_POLL_INTERVAL) so the verification task never delays the next
# scheduled poll meaningfully. The first refresh goes through the
# coordinator's single-flight path (coordinator.async_verify_refresh).
LOCAL_VERIFY_SETTLE_S = 1.0
LOCAL_VERIFY_RETRY_S = 1.5
# Cloud writes are relayed REST API -> device cloud session -> firmware, so
# the local read-back lags by several seconds and cannot be used as a quick
# accept/reject oracle. Wait CLOUD_VERIFY_SETTLE_S, then poll up to
# CLOUD_VERIFY_ATTEMPTS times with CLOUD_VERIFY_POLL_S between refreshes
# (worst case ~12 s plus device round trips, spanning at least one regular
# poll interval). The window is bounded so a cloud write never leaves the
# optimistic state latched.
CLOUD_VERIFY_SETTLE_S = 3.0
CLOUD_VERIFY_POLL_S = 3.0
CLOUD_VERIFY_ATTEMPTS = 4


@dataclass(frozen=True, kw_only=True)
class PecronSelectDescription(SelectEntityDescription):
    """Select description with a writable data point ID and options.

    ``key`` is the canonical entity key (matches the published name);
    ``code`` is the device's TSL control code used for control lookups,
    option resolution and writes.
    """

    code: str
    data_point_id: int
    options: list[str] = field(default_factory=list)


# key = canonical entity key (matches the published name); code = the
# device's TSL control code used for control lookups and writes.
# AC output voltage/frequency are not writable on the E1000LFP (not in its
# RW control list) — they are hidden on that model via MODEL_CONTROLS and
# remain available on models that support them.
SELECT_DESCRIPTIONS: list[PecronSelectDescription] = [
    PecronSelectDescription(
        key="ac_charging_power",
        translation_key="ac_charging_power",
        code="ac_charging_power_ios",
        # Default for E300/E3800 family; E1000LFP (p11vxg) resolves 89 via
        # effective controls (see coordinator.control_id).
        data_point_id=50,
        options=AC_CHARGING_POWER_OPTIONS,
    ),
    PecronSelectDescription(
        key="screen_brightness",
        translation_key="screen_brightness",
        code="machine_screen_light_as",
        data_point_id=45,
        options=SCREEN_BRIGHTNESS_OPTIONS,
    ),
    PecronSelectDescription(
        key="standby_timeout",
        translation_key="standby_timeout",
        code="device_standy_times_as",
        # Default 51; E1000LFP resolves 90 via effective controls.
        data_point_id=51,
        options=STANDBY_TIMEOUT_OPTIONS,
    ),
    PecronSelectDescription(
        key="ac_output_voltage",
        translation_key="ac_output_voltage",
        code="ac_output_voltage_io",
        data_point_id=32,
        options=AC_VOLTAGE_OPTIONS,
    ),
    PecronSelectDescription(
        key="ac_output_frequency",
        translation_key="ac_output_frequency",
        code="ac_output_frequency_io",
        data_point_id=33,
        options=AC_FREQUENCY_OPTIONS,
    ),
    PecronSelectDescription(
        key="auto_off_timer",
        translation_key="auto_off_timer",
        code="noastime_io",
        data_point_id=34,
        options=AUTO_OFF_OPTIONS,
    ),
]


class PecronSelect(PecronEntity, SelectEntity):
    """Writable ENUM control with optimistic state and read-back verification."""

    entity_description: PecronSelectDescription

    def __init__(
        self,
        coordinator: PecronCoordinator,
        entry: PecronConfigEntry,
        description: PecronSelectDescription,
    ) -> None:
        """Initialize the select from its description."""
        super().__init__(coordinator, entry, description.key)
        self.entity_description = description
        # Optimistic option while a write is being verified against the device.
        self._optimistic: str | None = None

    @property
    def _data_point_id(self) -> int:
        # Live lookup: a late model detection re-maps the data point ID
        # (E1000LFP: ac charging power 89, standby timeout 90).
        return self.coordinator.control_id(
            self.entity_description.code, self.entity_description.data_point_id
        )

    @property
    def _options(self) -> list[str]:
        # Live lookup so per-model tables (E1000LFP 4-step AC charging
        # power) apply as soon as the model is detected.
        return self.coordinator.control_options(
            self.entity_description.code, self.entity_description.options
        )

    @property
    @override
    def options(self) -> list[str]:
        """Selectable option labels for the current model."""
        return self._options

    def _value_to_option(self, value: object) -> str | None:
        try:
            return self._options[int(cast(Any, value))]
        except (IndexError, TypeError, ValueError):
            return None

    @property
    @override
    def current_option(self) -> str | None:
        """Device option, or the pending optimistic option during a write."""
        if self._optimistic is not None:
            return self._optimistic
        if not self.coordinator.data:
            return None
        val = self.coordinator.data.get(self.entity_description.code)
        if val is None:
            return None
        return self._value_to_option(val)

    @override
    async def async_select_option(self, option: str) -> None:
        """Write the option locally or through the cloud, then verify it.

        Delivery policy: the forced-cloud option writes through the cloud
        REST API; otherwise the local link is tried first, and a write the
        device rejects or does not acknowledge is automatically re-sent
        through the cloud when credentials are stored (the same recovery
        path the protocol uses). An unanswered write without a stored
        session is treated as unconfirmed, so the read-back verification
        below stays the judge.
        """
        try:
            idx = self._options.index(option)
        except ValueError as exc:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="invalid_option",
            ) from exc
        via_cloud = await self._async_deliver_write(idx)
        # Optimistic state: the UI reflects the command immediately while the
        # tracked verification task confirms or reverts it. The task is not
        # awaited so a slow verification never blocks the service call (or a
        # later write), and it is cancelled if the entity is removed first.
        since = time.monotonic()
        self._optimistic = option
        self.async_write_ha_state()
        if via_cloud:
            self.async_start_verification_task(self._async_verify_cloud_write(option))
        else:
            self.async_start_verification_task(
                self._async_verify_write(idx, option, since)
            )

    async def _async_deliver_write(self, idx: int) -> bool:
        """Deliver the ENUM write; True when the cloud route was used.

        The cloud route is used when the forced-cloud option is on, when
        the device explicitly rejects the local write, or when the local
        write is not acknowledged (28726) and a cloud session exists.

        Caller-visible latency: the local write waits up to
        ``WRITE_ACK_TIMEOUT_S`` (8 s) holding the transport lock, and the
        automatic fallback may add two cloud round trips (per-request 15 s
        timeout, retried once after a token refresh), so a worst-case
        ``select.select_option`` service call can take about a minute.
        """
        if self.coordinator.enum_via_cloud:
            _LOGGER.debug(
                "Enum write for %s forced through the cloud route",
                self.entity_description.key,
            )
            await self._async_cloud_write(idx)
            return True

        transport = self.coordinator.active_transport
        if transport is None:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="no_transport",
            )
        try:
            await transport.write(self._data_point_id, idx, "ENUM")
        except WriteAckTimeoutError as exc:
            if not self.coordinator.cloud_enum_available:
                _LOGGER.info(
                    "Local write for %s not acknowledged (dp %s, %s) and no "
                    "cloud session stored — read-back verification decides",
                    self.entity_description.key,
                    self._data_point_id,
                    exc,
                )
                return False
            _LOGGER.info(
                "Local write for %s not acknowledged (dp %s, %s) — re-sending "
                "through the cloud route",
                self.entity_description.key,
                self._data_point_id,
                exc,
            )
            await self._async_cloud_write(idx)
            return True
        except WriteRejectedError as exc:
            if not self.coordinator.cloud_enum_available:
                raise HomeAssistantError(
                    translation_domain=DOMAIN,
                    translation_key="write_failed",
                ) from exc
            _LOGGER.info(
                "Local write for %s rejected by the device (dp %s) — "
                "re-sending through the cloud route",
                self.entity_description.key,
                self._data_point_id,
            )
            await self._async_cloud_write(idx)
            return True
        except TransportError as exc:
            # A local delivery failure (link/encryption) keeps the previous
            # behaviour: only a device rejection or a missing write result
            # triggers the cloud fallback.
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="write_failed",
            ) from exc
        return False

    async def _async_cloud_write(self, idx: int) -> None:
        """Send the ENUM through the coordinator with translated errors."""
        try:
            await self.coordinator.async_cloud_write_enum(
                self.entity_description.code, idx
            )
        except CloudWriteError as exc:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="cloud_write_failed",
            ) from exc

    async def _async_verify_write(self, idx: int, option: str, since: float) -> None:
        """Read-back verification for a local write.

        The first read after a write can return a stale snapshot, and a
        specific firmware may still ignore an ENUM write (local writes use
        the protocol's type-2 value encoding) — refresh twice with a settle delay
        and accept whatever the device reports. The first refresh goes
        through the coordinator's single-flight verify path (concurrent
        verifiers coalesce); the mismatch retry polls unconditionally.
        """
        await asyncio.sleep(LOCAL_VERIFY_SETTLE_S)
        device_option: str | None = None
        for attempt in (1, 2):
            if attempt == 1:
                await self.coordinator.async_verify_refresh(since)
            else:
                await self.coordinator.async_refresh()
            val = (self.coordinator.data or {}).get(self.entity_description.code)
            device_option = self._value_to_option(val) if val is not None else None
            if device_option == option:
                break
            if attempt == 1:
                await asyncio.sleep(LOCAL_VERIFY_RETRY_S)
        self._optimistic = None
        if device_option is not None and device_option != option:
            _LOGGER.warning(
                "Device rejected %s command (dp %s, requested %s) — reports %s",
                self.entity_description.key,
                self._data_point_id,
                option,
                device_option,
            )
        self.async_write_ha_state()

    async def _async_verify_cloud_write(self, option: str) -> None:
        """Verification for a cloud-routed write.

        The command travels REST API -> device cloud session -> firmware, so
        the local read-back can lag the write by several seconds. Poll the
        coordinator within a bounded window and accept the value as soon as
        the device reports it. If the window expires with a different value,
        the optimistic state is dropped without a rejection warning: a local
        read-back cannot prove a cloud command failed, and the next regular
        poll re-reads the device state anyway.
        """
        device_option: str | None = None
        await asyncio.sleep(CLOUD_VERIFY_SETTLE_S)
        for _attempt in range(CLOUD_VERIFY_ATTEMPTS):
            await self.coordinator.async_refresh()
            val = (self.coordinator.data or {}).get(self.entity_description.code)
            device_option = self._value_to_option(val) if val is not None else None
            if device_option == option:
                break
            await asyncio.sleep(CLOUD_VERIFY_POLL_S)
        self._optimistic = None
        if device_option is not None and device_option != option:
            _LOGGER.debug(
                "Cloud write for %s not visible in the local read-back yet "
                "(requested %s, device reports %s) — the next poll re-reads it",
                self.entity_description.key,
                option,
                device_option,
            )
        self.async_write_ha_state()


# Canonical-name re-keys (see sensor.py SENSOR_KEY_RENAMES); the device's
# TSL control codes move to the description ``code`` field.
SELECT_KEY_RENAMES = {
    "ac_charging_power_ios": "ac_charging_power",
    "machine_screen_light_as": "screen_brightness",
    "device_standy_times_as": "standby_timeout",
    "ac_output_voltage_io": "ac_output_voltage",
    "ac_output_frequency_io": "ac_output_frequency",
    "noastime_io": "auto_off_timer",
}


async def async_setup_entry(
    hass: HomeAssistant, entry: PecronConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    """Create the select entities the detected model supports."""
    async_migrate_entity_unique_ids(hass, "select", entry, SELECT_KEY_RENAMES)
    coordinator: PecronCoordinator = entry.runtime_data
    # A control the detected model no longer provides must not linger as a
    # restored "no longer provided" registry zombie: a model detected after
    # setup relocates the entry, and HA never prunes registry rows itself.
    unsupported = tuple(
        desc.key
        for desc in SELECT_DESCRIPTIONS
        if not coordinator.control_supported(desc.code)
    )
    async_remove_entities_for_keys(hass, "select", entry, unsupported)
    async_add_entities(
        [
            PecronSelect(coordinator, entry, desc)
            for desc in SELECT_DESCRIPTIONS
            if coordinator.control_supported(desc.code)
        ]
    )
