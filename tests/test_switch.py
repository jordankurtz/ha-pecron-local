"""Tests for switch.py: model filtering, writes and verification lifecycle."""

import asyncio
import logging
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er
import pytest

from custom_components.pecron_local.const import CONF_AUTH_KEY, CONF_PRODUCT_KEY, DOMAIN
import custom_components.pecron_local.switch as switch_mod
from custom_components.pecron_local.switch import SWITCH_DESCRIPTIONS, PecronSwitch
from custom_components.pecron_local.transport.base import (
    TransportError,
    WriteAckTimeoutError,
    WriteRejectedError,
)
from helpers import (
    TEST_AUTH_KEY_B64,
    GatedAsyncio,
    get_entity,
    make_coordinator,
    setup_entry_with_platforms,
)

BASE_READ = {"ac_switch_hm": 0, "dc_switch_hm": 1}
E1000_URL = (
    "https://aiot-cdn.quectel.com/paas2/cdn/"
    "PECRON_E1000LFP_user_manual(100V~120V)_20240801.pdf"
)
E1000_DATA = {
    CONF_AUTH_KEY: TEST_AUTH_KEY_B64,
    "host": "192.0.2.10",
    CONF_PRODUCT_KEY: "p11vxg",
}


def _switch(hass: HomeAssistant, key: str, **kwargs: Any) -> tuple[PecronSwitch, Any]:
    """Build a real switch entity for one key around a fresh coordinator."""
    coordinator, entry = make_coordinator(hass, **kwargs)
    description = next(d for d in SWITCH_DESCRIPTIONS if d.key == key)
    return PecronSwitch(coordinator, entry, description), coordinator


def test_switch_state_optimistic_and_data_point_id(hass: HomeAssistant) -> None:
    """is_on reads the BOOL field, optimistic wins, dp id follows the model."""
    entity, coordinator = _switch(hass, "ac_output")

    assert entity.is_on is None

    coordinator.data = {"ac_switch_hm": 0}
    assert entity.is_on is False

    entity._optimistic = True
    assert entity.is_on is True

    assert entity._data_point_id == 40
    coordinator.effective_controls = {"ac_switch_hm": {"id": 77}}
    assert entity._data_point_id == 77


async def test_setup_filters_switches_per_model(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unknown models expose every switch; the E1000LFP hides two."""
    entry, _factory = await setup_entry_with_platforms(
        hass, monkeypatch, read_results=[BASE_READ]
    )
    for key in (
        "ac_output",
        "dc_output",
        "touch_panel_lock",
        "auto_screen_light",
        "eco_mode",
    ):
        assert get_entity(hass, "switch", entry.entry_id, key) is not None, key

    e1000_entry, _factory = await setup_entry_with_platforms(
        hass, monkeypatch, data=E1000_DATA, read_results=[BASE_READ]
    )
    registry = er.async_get(hass)
    assert get_entity(hass, "switch", e1000_entry.entry_id, "ac_output") is not None
    assert get_entity(hass, "switch", e1000_entry.entry_id, "dc_output") is not None
    assert (
        get_entity(hass, "switch", e1000_entry.entry_id, "auto_screen_light")
        is not None
    )
    for hidden in ("touch_panel_lock", "eco_mode"):
        assert (
            registry.async_get_entity_id(
                "switch", DOMAIN, f"{e1000_entry.entry_id}_{hidden}"
            )
            is None
        ), hidden


async def test_model_detection_reload_prunes_hidden_switches(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A model detected after setup removes its hidden switch registry rows.

    Starts with no product key (full control set) so the two E1000LFP
    controls are registered, then feeds a poll that detects the model and
    schedules the reload: the reload's platform setup must prune the now
    unsupported keys instead of leaving restored zombies.
    """
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        read_results=[BASE_READ, {**BASE_READ, "device_manual": E1000_URL}],
    )
    for key in ("touch_panel_lock", "eco_mode"):
        assert get_entity(hass, "switch", entry.entry_id, key) is not None

    await entry.runtime_data.async_refresh()
    await hass.async_block_till_done()

    assert entry.data[CONF_PRODUCT_KEY] == "p11vxg"
    registry = er.async_get(hass)
    for hidden in ("touch_panel_lock", "eco_mode"):
        assert (
            registry.async_get_entity_id(
                "switch", DOMAIN, f"{entry.entry_id}_{hidden}"
            )
            is None
        ), hidden
    # The supported controls survive the model-change reload.
    assert get_entity(hass, "switch", entry.entry_id, "ac_output") is not None
    assert get_entity(hass, "switch", entry.entry_id, "dc_output") is not None


async def test_turn_on_writes_optimistically_and_confirms(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The optimistic state is visible while the verification task runs."""
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        read_results=[{"ac_switch_hm": 0}, {"ac_switch_hm": 1}],
    )
    transport = entry.runtime_data.active_transport
    entity = get_entity(hass, "switch", entry.entry_id, "ac_output")
    assert entity.is_on is False

    gated = GatedAsyncio()
    monkeypatch.setattr(switch_mod, "asyncio", gated)

    await entity.async_turn_on()

    assert transport.writes == [(40, True, "BOOL")]
    assert entity.is_on is True  # optimistic while verification is pending
    task = entity._verify_task
    assert task is not None and not task.done()

    gated.release()
    await task

    assert entity._optimistic is None
    assert entity.is_on is True  # device confirmed the new state


async def test_verification_rejection_warns_and_reverts(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A device that reports the old value triggers the warning and revert."""
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        read_results=[{"ac_switch_hm": 0}, {"ac_switch_hm": 0}],
    )
    entity = get_entity(hass, "switch", entry.entry_id, "ac_output")

    gated = GatedAsyncio()
    monkeypatch.setattr(switch_mod, "asyncio", gated)

    with caplog.at_level(logging.WARNING):
        await entity.async_turn_on()
        gated.release()
        await entity._verify_task

    assert entity._optimistic is None
    assert entity.is_on is False
    assert "Device rejected ac_output command" in caplog.text


async def test_turn_off_transport_error_maps_to_ha_error(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing BOOL write surfaces as the translated write_failed error."""
    entry, _factory = await setup_entry_with_platforms(
        hass, monkeypatch, read_results=[BASE_READ]
    )
    transport = entry.runtime_data.active_transport
    entity = get_entity(hass, "switch", entry.entry_id, "dc_output")
    transport.write_error = TransportError("link gone")

    with pytest.raises(HomeAssistantError) as exc_info:
        await entity.async_turn_off()

    assert exc_info.value.translation_key == "write_failed"
    assert transport.writes == [(38, False, "BOOL")]
    assert entity._optimistic is None


async def test_unacknowledged_bool_write_keeps_readback_verification(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A missing 28726 keeps the read-back verification (unconfirmed, not failed)."""
    entry, _factory = await setup_entry_with_platforms(
        hass, monkeypatch, read_results=[{"ac_switch_hm": 0}, {"ac_switch_hm": 1}]
    )
    transport = entry.runtime_data.active_transport
    transport.write_error = WriteAckTimeoutError("no ack")
    entity = get_entity(hass, "switch", entry.entry_id, "ac_output")

    gated = GatedAsyncio()
    monkeypatch.setattr(switch_mod, "asyncio", gated)

    await entity.async_turn_on()

    assert transport.writes == [(40, True, "BOOL")]
    assert entity.is_on is True  # optimistic while verifying

    gated.release()
    await entity._verify_task
    assert entity._optimistic is None
    assert entity.is_on is True  # read-back confirmed the write


async def test_rejected_bool_write_maps_to_write_failed(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A 28726 rejection fails the switch write immediately."""
    entry, _factory = await setup_entry_with_platforms(
        hass, monkeypatch, read_results=[BASE_READ]
    )
    transport = entry.runtime_data.active_transport
    transport.write_error = WriteRejectedError("nope")
    entity = get_entity(hass, "switch", entry.entry_id, "ac_output")

    with pytest.raises(HomeAssistantError) as exc_info:
        await entity.async_turn_on()

    assert exc_info.value.translation_key == "write_failed"
    assert transport.writes == [(40, True, "BOOL")]
    assert entity._optimistic is None


async def test_write_without_transport_raises_no_transport(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No active transport yields the translated no_transport error."""
    entry, _factory = await setup_entry_with_platforms(
        hass, monkeypatch, read_results=[BASE_READ]
    )
    entry.runtime_data.active_transport = None
    entity = get_entity(hass, "switch", entry.entry_id, "ac_output")

    with pytest.raises(HomeAssistantError) as exc_info:
        await entity.async_turn_on()

    assert exc_info.value.translation_key == "no_transport"


async def test_new_write_supersedes_pending_verification(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second command cancels the first, still-running verification."""
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        read_results=[{"ac_switch_hm": 0}, {"ac_switch_hm": 1}],
    )
    entity = get_entity(hass, "switch", entry.entry_id, "ac_output")

    gated = GatedAsyncio()
    monkeypatch.setattr(switch_mod, "asyncio", gated)

    await entity.async_turn_on()
    first = entity._verify_task
    assert first is not None

    await entity.async_turn_off()
    second = entity._verify_task
    assert second is not None and second is not first

    with pytest.raises(asyncio.CancelledError):
        await first

    gated.release()
    await second
    assert entity._verify_task is second


async def test_entity_removal_cancels_pending_verification(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Entity teardown cancels the verification task."""
    entry, _factory = await setup_entry_with_platforms(
        hass, monkeypatch, read_results=[{"ac_switch_hm": 0}, {"ac_switch_hm": 1}]
    )
    entity = get_entity(hass, "switch", entry.entry_id, "ac_output")

    gated = GatedAsyncio()
    monkeypatch.setattr(switch_mod, "asyncio", gated)

    await entity.async_turn_on()
    task = entity._verify_task
    assert task is not None

    await entity.async_will_remove_from_hass()

    assert entity._verify_task is None
    assert task.done() and task.cancelled()
    assert entity._optimistic is True  # never touched again by the dead task

    gated.release()
    await asyncio.sleep(0)


async def test_reload_during_verification_cancels_task(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An entry reload during the verification window leaves no dangling task."""
    entry, _factory = await setup_entry_with_platforms(
        hass, monkeypatch, read_results=[{"ac_switch_hm": 0}, {"ac_switch_hm": 1}]
    )
    entity = get_entity(hass, "switch", entry.entry_id, "ac_output")

    gated = GatedAsyncio()
    monkeypatch.setattr(switch_mod, "asyncio", gated)

    await entity.async_turn_on()
    task = entity._verify_task
    assert task is not None

    assert await hass.config_entries.async_reload(entry.entry_id) is True
    await hass.async_block_till_done()

    assert task.done() and task.cancelled()
    gated.release()
