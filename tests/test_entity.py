"""Tests for entity.py: identity, device registry and migration helpers."""

from typing import cast

from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr, entity_registry as er
from homeassistant.helpers.device_registry import DeviceEntry, DeviceInfo

from custom_components.pecron_local.const import (
    CONF_DEVICE_KEY,
    CONF_HOST,
    CONF_MAC,
    CONF_PRODUCT_KEY,
    DOMAIN,
)
from custom_components.pecron_local.entity import (
    PecronEntity,
    async_migrate_entity_unique_ids,
    async_remove_entities_for_keys,
    async_sync_device_connections,
    device_connections,
    device_name,
)
from helpers import ADDRESS, TEST_HOST, make_coordinator, make_entry

KEY = "battery"
DEVICE_KEY = "a1b2c3d4e5f6"
TITLE = f"Pecron E1000LFP ({ADDRESS})"


def test_device_connections_formats_mac_and_handles_none() -> None:
    """The Bluetooth connection uses format_mac; no MAC means no connection."""
    assert device_connections(None) == set()
    assert device_connections("") == set()
    assert device_connections(ADDRESS) == {("bluetooth", ADDRESS.lower())}
    assert device_connections(ADDRESS.lower().replace(":", "")) == {
        ("bluetooth", ADDRESS.lower())
    }


async def test_device_name_strips_brand_and_falls_back(hass: HomeAssistant) -> None:
    """Titles lose the Pecron prefix; model/no-model fallbacks apply."""
    entry = make_entry(hass, title=TITLE)
    assert device_name(entry) == f"E1000LFP ({ADDRESS})"

    entry = make_entry(hass, title="Pecron")
    assert device_name(entry) is None

    entry = make_entry(
        hass, title="Pecron", data={CONF_PRODUCT_KEY: "p11vxg"}
    )
    assert device_name(entry) == "E1000LFP"

    entry = make_entry(
        hass, title="Pecron E1500LFP", data={CONF_PRODUCT_KEY: "p11vxg"}
    )
    assert device_name(entry) == "E1500LFP"

    entry = make_entry(hass, title="Custom station")
    assert device_name(entry) == "Custom station"

    entry = make_entry(hass, title="PecronX")
    assert device_name(entry) == "PecronX"


async def test_entity_identity_and_device_info(hass: HomeAssistant) -> None:
    """Unique id is entry-keyed; device info carries model, serial, MAC."""
    coordinator, entry = make_coordinator(
        hass,
        title=TITLE,
        data={
            "auth_key": "a2V5",
            CONF_HOST: TEST_HOST,
            CONF_MAC: ADDRESS,
            CONF_PRODUCT_KEY: "p11vxg",
            CONF_DEVICE_KEY: DEVICE_KEY,
        },
    )

    entity = PecronEntity(coordinator, entry, KEY)

    assert entity.unique_id == f"{entry.entry_id}_{KEY}"
    info = cast(DeviceInfo, entity.device_info)
    assert info["identifiers"] == {(DOMAIN, entry.entry_id)}
    assert info["connections"] == {("bluetooth", ADDRESS.lower())}
    assert info["name"] == f"E1000LFP ({ADDRESS})"
    assert info["manufacturer"] == "Pecron"
    assert info["model"] == "E1000LFP"
    assert info["serial_number"] == DEVICE_KEY


async def test_entity_without_mac_has_no_connection(hass: HomeAssistant) -> None:
    """A TCP-only entry has no Bluetooth connection and no brand prefix."""
    coordinator, entry = make_coordinator(
        hass,
        title="Pecron E1000LFP",
        data={"auth_key": "a2V5", CONF_HOST: TEST_HOST},
    )

    entity = PecronEntity(coordinator, entry, KEY)

    info = cast(DeviceInfo, entity.device_info)
    assert info["connections"] == set()
    assert info["name"] == "E1000LFP"


async def test_sync_device_connections_replaces_stale_set(
    hass: HomeAssistant,
) -> None:
    """Reconfigure replaces (not merges) the registry connection set."""
    entry = make_entry(hass, data={"auth_key": "a2V5", CONF_HOST: TEST_HOST})
    registry = dr.async_get(hass)
    device = registry.async_get_or_create(
        config_entry_id=entry.entry_id,
        identifiers={(DOMAIN, entry.entry_id)},
        connections={("bluetooth", "11:22:33:44:55:66")},
    )

    hass.config_entries.async_update_entry(
        entry, data={**entry.data, CONF_MAC: ADDRESS}
    )
    async_sync_device_connections(hass, entry)

    updated = registry.async_get(device.id)
    assert updated is not None
    assert cast(DeviceEntry, updated).connections == {("bluetooth", ADDRESS.lower())}

    hass.config_entries.async_update_entry(
        entry, data={**entry.data, CONF_MAC: None}
    )
    async_sync_device_connections(hass, entry)

    cleared = registry.async_get(device.id)
    assert cleared is not None
    assert cast(DeviceEntry, cleared).connections == set()


async def test_sync_device_connections_without_device_is_noop(
    hass: HomeAssistant,
) -> None:
    """An unregistered entry syncs nothing instead of raising."""
    entry = make_entry(hass, data={"auth_key": "a2V5", CONF_HOST: TEST_HOST})

    async_sync_device_connections(hass, entry)

    assert (
        dr.async_get(hass).async_get_device_by_identifier(
            (DOMAIN, entry.entry_id), entry.entry_id
        )
        is None
    )


def _register_entity(hass: HomeAssistant, entry, unique_id: str) -> str:
    """Register a bare sensor registry entry and return its entity id."""
    registry = er.async_get(hass)
    return registry.async_get_or_create(
        domain="sensor",
        platform=DOMAIN,
        unique_id=unique_id,
        config_entry=entry,
        suggested_object_id=unique_id,
    ).entity_id


async def test_migrate_entity_unique_ids_rekeys(hass: HomeAssistant) -> None:
    """An old-id entity is re-keyed to its canonical unique id."""
    entry = make_entry(hass)
    old_unique_id = f"{entry.entry_id}_battery_percent"
    new_unique_id = f"{entry.entry_id}_battery"
    old_id = _register_entity(hass, entry, old_unique_id)

    async_migrate_entity_unique_ids(
        hass, "sensor", entry, {"battery_percent": "battery"}
    )

    registry = er.async_get(hass)
    assert registry.async_get_entity_id("sensor", DOMAIN, old_unique_id) is None
    assert registry.async_get_entity_id("sensor", DOMAIN, new_unique_id) == old_id
    rekeyed = registry.async_get(old_id)
    assert rekeyed is not None
    assert rekeyed.unique_id == new_unique_id


async def test_migrate_entity_unique_ids_drops_collision(
    hass: HomeAssistant,
) -> None:
    """When the new id already exists, the stale old-id entity is removed."""
    entry = make_entry(hass)
    old_entity_id = _register_entity(hass, entry, f"{entry.entry_id}_old_key")
    new_entity_id = _register_entity(hass, entry, f"{entry.entry_id}_new_key")

    async_migrate_entity_unique_ids(
        hass, "sensor", entry, {"old_key": "new_key"}
    )

    registry = er.async_get(hass)
    assert registry.async_get(old_entity_id) is None
    assert registry.async_get(new_entity_id) is not None
    assert (
        registry.async_get_entity_id(
            "sensor", DOMAIN, f"{entry.entry_id}_old_key"
        )
        is None
    )


async def test_migrate_entity_unique_ids_missing_old_is_noop(
    hass: HomeAssistant,
) -> None:
    """No registered old id means no re-key and no error."""
    entry = make_entry(hass)

    async_migrate_entity_unique_ids(
        hass, "sensor", entry, {"missing": "renamed"}
    )

    assert (
        er.async_get(hass).async_get_entity_id(
            "sensor", DOMAIN, f"{entry.entry_id}_renamed"
        )
        is None
    )


async def test_remove_entities_for_keys_drops_and_skips(
    hass: HomeAssistant,
) -> None:
    """Removed keys lose their registry entry; absent keys are ignored."""
    entry = make_entry(hass)
    entity_id = _register_entity(hass, entry, f"{entry.entry_id}_charge_power")

    async_remove_entities_for_keys(
        hass, "sensor", entry, ("charge_power", "discharge_power")
    )

    assert er.async_get(hass).async_get(entity_id) is None
