"""Tests for binary_sensor.py: setup, enabled defaults and BOOL decoding."""

from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
import pytest

from custom_components.pecron_local.binary_sensor import (
    BINARY_SENSOR_DESCRIPTIONS,
    PecronBinarySensor,
)
from custom_components.pecron_local.const import DOMAIN
from helpers import get_entity, make_coordinator, setup_entry_with_platforms


def test_binary_sensor_decodes_every_bool_encoding(hass: HomeAssistant) -> None:
    """is_on accepts booleans, numbers and the ON/1 strings; None stays None."""
    coordinator, entry = make_coordinator(hass)
    description = next(
        d for d in BINARY_SENSOR_DESCRIPTIONS if d.key == "ups_mode"
    )
    entity = PecronBinarySensor(coordinator, entry, description)

    coordinator.data = None
    assert entity.is_on is None

    coordinator.data = {"ups_status_hm": None}
    assert entity.is_on is None

    for raw, expected in (
        (True, True),
        (1, True),
        ("ON", True),
        ("1", True),
        (False, False),
        (0, False),
        ("off", False),
    ):
        coordinator.data = {"ups_status_hm": raw}
        assert entity.is_on is expected, raw


async def test_setup_creates_enabled_ups_and_disabled_expansion_pack(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """UPS mode is enabled; expansion pack is disabled by default."""
    entry, _factory = await setup_entry_with_platforms(
        hass, monkeypatch, read_results=[{"ups_status_hm": 1}]
    )

    ups = get_entity(hass, "binary_sensor", entry.entry_id, "ups_mode")
    assert ups.is_on is True
    assert hass.states.get(ups.entity_id) is not None

    registry = er.async_get(hass)
    pack_entity_id = registry.async_get_entity_id(
        "binary_sensor", DOMAIN, f"{entry.entry_id}_expansion_pack"
    )
    assert pack_entity_id is not None
    pack_entry = registry.async_get(pack_entity_id)
    assert pack_entry is not None
    assert pack_entry.disabled_by is er.RegistryEntryDisabler.INTEGRATION
    # Disabled entities are registered but not added to the state machine.
    assert hass.states.get(pack_entity_id) is None
