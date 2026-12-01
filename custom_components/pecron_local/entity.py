"""Base entity for the Pecron Local integration."""

import asyncio
from collections.abc import Coroutine
import contextlib
from typing import Any, cast, override

from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import (
    CONNECTION_BLUETOOTH,
    DeviceInfo,
    async_get as async_get_device_registry,
    format_mac,
)
from homeassistant.helpers.entity_registry import async_get as async_get_entity_registry
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import (
    CONF_DEVICE_KEY,
    CONF_MAC,
    CONF_MODEL,
    CONF_PRODUCT_KEY,
    DOMAIN,
    PRODUCT_MODELS,
)
from .coordinator import PecronConfigEntry, PecronCoordinator


def device_connections(mac: str | None) -> set[tuple[str, str]]:
    """Registry connections for a connected MAC (empty without one)."""
    if not mac:
        return set()
    # "bluetooth" is the BLE connection key (not "mac", which is reserved
    # for Wi-Fi/Ethernet). The registry auto-formats only NETWORK_MAC
    # values, so the explicit format_mac() stays — lowercase colon form is
    # what the Bluetooth manager uses.
    return {(CONNECTION_BLUETOOTH, format_mac(mac))}


def device_name(entry: PecronConfigEntry) -> str | None:
    """Return the registry device name without the manufacturer prefix.

    Config-flow titles are "<brand> <model> (<unique>)" and DeviceInfo
    already carries ``manufacturer="Pecron"``; keeping the prefix would
    render "Pecron ... by Pecron" in the registry. Only a separate-word
    "Pecron " prefix is stripped (case-insensitive) and an exact "Pecron"
    title falls through to the model map; a title like "PecronX" is a
    user's own name and stays untouched. Only the display name is
    stripped — the device identifier stays keyed on the entry id.
    """
    title = entry.title.strip() if entry.title else ""
    if title:
        if title[:7].lower() == "pecron ":
            stripped = title[7:].strip(" -–—:")
            if stripped:
                return stripped
        elif title.lower() != "pecron":
            return title
    return PRODUCT_MODELS.get(cast(str, entry.data.get(CONF_PRODUCT_KEY))) or None


def async_sync_device_connections(
    hass: HomeAssistant, entry: PecronConfigEntry
) -> None:
    """Replace the registry device's connection set from the entry's MAC.

    HA merges the ``connections`` from ``DeviceInfo`` and never removes a
    value, so reconfiguring a MAC (A→B, or B→none) would leave stale
    Bluetooth connections on the registry device. The reconfigure flow
    calls this after persisting the new data so the registered set matches
    the configured MAC exactly; removing the MAC yields an empty set. A
    device that was never registered (platform setup not reached yet) is a
    no-op.
    """
    device_registry = async_get_device_registry(hass)
    device = device_registry.async_get_device_by_identifier(
        (DOMAIN, entry.entry_id), entry.entry_id
    )
    if device is None:
        return
    device_registry.async_update_device(
        device.id, new_connections=device_connections(entry.data.get(CONF_MAC))
    )


def async_migrate_entity_unique_ids(
    hass: HomeAssistant, platform: str, entry: PecronConfigEntry, renames: dict[str, str]
) -> None:
    """Re-key renamed entities onto their canonical unique ids.

    Runs once per entry at platform setup, before entities are created:
    the registered old-id entity is re-keyed (entity id and history
    preserved); if the new id is already registered (a partial earlier
    swap) the stale orphan is dropped instead of colliding.
    """
    entity_registry = async_get_entity_registry(hass)
    for old_key, new_key in renames.items():
        old_unique_id = f"{entry.entry_id}_{old_key}"
        old_entity_id = entity_registry.async_get_entity_id(
            platform, DOMAIN, old_unique_id
        )
        if old_entity_id is None:
            continue
        new_unique_id = f"{entry.entry_id}_{new_key}"
        if entity_registry.async_get_entity_id(platform, DOMAIN, new_unique_id):
            entity_registry.async_remove(old_entity_id)
            continue
        entity_registry.async_update_entity(
            old_entity_id, new_unique_id=new_unique_id
        )


def async_remove_entities_for_keys(
    hass: HomeAssistant, platform: str, entry: PecronConfigEntry, keys: tuple[str, ...]
) -> None:
    """Drop registry entries for entity keys that are permanently gone.

    Runs once per entry at platform setup, before entities are created.
    Callers must pass only *permanent* removals (retired keys, controls or
    sensors the persisted detected model does not provide). Condition-gated
    entities keep their row: their condition can come back, and Home
    Assistant retains customizations and history while the entity is simply
    not provided.
    """
    entity_registry = async_get_entity_registry(hass)
    for key in keys:
        entity_id = entity_registry.async_get_entity_id(
            platform, DOMAIN, f"{entry.entry_id}_{key}"
        )
        if entity_id is not None:
            entity_registry.async_remove(entity_id)


class PecronEntity(CoordinatorEntity["PecronCoordinator"]):
    """Base entity keyed on the config entry, unavailable when no data.

    Entity unique IDs and the device identifier are derived from the config
    entry ID so reconfiguring the entry (e.g. adding a Bluetooth address to
    a TCP-only setup) never re-keys entities or spawns a second device; the
    MAC is exposed as a registry connection instead (replaced, not merged,
    via ``async_sync_device_connections`` on reconfigure).
    """

    _attr_has_entity_name = True

    def __init__(self, coordinator: PecronCoordinator, entry: PecronConfigEntry, key: str) -> None:
        """Initialize the entity, its unique id and device registry info."""
        super().__init__(coordinator)
        self._key = key
        # Post-write verification task (switch/select only): tracked so an
        # unload/reload during the verification window cancels it instead of
        # leaving a dangling task that calls async_write_ha_state() on a
        # removed entity.
        self._verify_task: asyncio.Task[None] | None = None
        mac = entry.data.get(CONF_MAC)
        product_key = entry.data.get(CONF_PRODUCT_KEY)
        model = PRODUCT_MODELS.get(cast(str, product_key)) or entry.data.get(CONF_MODEL)
        self._attr_unique_id = f"{entry.entry_id}_{key}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)},
            connections=device_connections(mac),
            # Unique per unit, without the brand: the entry title carries
            # the model + BLE name / address / account name (see the
            # config-flow titles) and manufacturer is already "Pecron".
            name=device_name(entry),
            manufacturer="Pecron",
            model=model,
            # Cloud/advertised device key (12-hex); shown as serial number.
            serial_number=entry.data.get(CONF_DEVICE_KEY),
        )

    @override
    async def async_added_to_hass(self) -> None:
        """Reset the verification slot when the entity is (re)added."""
        await super().async_added_to_hass()
        self._verify_task = None

    @override
    async def async_will_remove_from_hass(self) -> None:
        """Cancel a pending write verification before the entity goes away.

        An options/reconfigure reload during the verification window would
        otherwise leave the task running against a detached entity; cancel
        it (and wait for the cancellation to land) so it can never reach
        ``async_write_ha_state()`` with ``hass`` unset.
        """
        task = self._verify_task
        self._verify_task = None
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        await super().async_will_remove_from_hass()

    def async_start_verification_task(
        self, target: Coroutine[Any, Any, None]
    ) -> None:
        """Run a post-write verification as a tracked background task.

        A newer write supersedes the previous verification (last write
        wins); the task is also registered on the config entry, so an entry
        unload cancels it even before entity teardown reaches this entity.
        """
        previous = self._verify_task
        if previous is not None and not previous.done():
            previous.cancel()
        self._verify_task = self.coordinator.config_entry.async_create_background_task(
            self.hass,
            target,
            f"pecron_local verify {self.entity_id}",
        )
