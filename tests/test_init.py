"""Home Assistant-level setup, unload, migration and state-listener tests.

Every test drives the real ``async_setup_entry``/``async_unload_entry``
with the module-bound transport classes replaced by ``FakeTransport``
factories, so the coordinator, first-refresh semantics and cleanup paths
run for real (no socket, no radio).
"""

import logging
import threading
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import (
    ConfigEntryAuthFailed,
    ConfigEntryError,
    ConfigEntryNotReady,
)
from homeassistant.helpers.event import async_track_state_change_event
import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

import custom_components.pecron_local as init_mod
from custom_components.pecron_local import (
    _external_state_value,
    async_migrate_entry,
    async_remove_config_entry_device,
    async_setup_entry,
    async_unload_entry,
)
from custom_components.pecron_local.cloud import CloudSession
from custom_components.pecron_local.const import (
    CONF_AUTH_KEY,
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
    CONF_REGION,
    CONF_REUSE_WRITE_SESSION,
    DOMAIN,
    TransportPreference,
)
from custom_components.pecron_local.transport.base import (
    TransportAuthError,
    TransportError,
)
from helpers import (
    ADDRESS,
    TEST_AUTH_KEY_B64,
    TEST_HOST,
    FakeTransport,
    FakeTransportFactory,
    make_entry,
)


def _failing_factory(error: Exception) -> tuple[Any, list[FakeTransport]]:
    """Factory whose transports always fail the read with ``error``."""
    created: list[FakeTransport] = []

    def factory(*args: Any, **kwargs: Any) -> FakeTransport:
        transport = FakeTransport(controls=kwargs.get("controls"), read_error=error)
        created.append(transport)
        return transport

    return factory, created


async def _setup(hass: HomeAssistant, entry: MockConfigEntry) -> bool:
    """Call async_setup_entry with HA's setup state and lock held.

    HA drives ``async_setup_entry`` while holding the entry's setup lock and
    with the state in SETUP_IN_PROGRESS; holding the lock here keeps
    ``async_forward_entry_setups`` on its in-setup path.
    """
    async with entry.setup_lock:
        entry.mock_state(hass, ConfigEntryState.SETUP_IN_PROGRESS)
        return await async_setup_entry(hass, entry)


async def _unload(hass: HomeAssistant, entry: MockConfigEntry) -> bool:
    """Unload a loaded entry through HA (runs on_unload + detaches data)."""
    entry.mock_state(hass, ConfigEntryState.LOADED)
    return await hass.config_entries.async_unload(entry.entry_id)


# ---------------------------------------------------------------------------
# Migration
# ---------------------------------------------------------------------------


async def test_migrate_v1_normalizes_missing_connection_keys(
    hass: HomeAssistant,
) -> None:
    """A v1 entry without host/mac gains explicit None keys and version 2."""
    entry = make_entry(hass, data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64}, version=1)

    assert await async_migrate_entry(hass, entry) is True

    assert entry.version == 2
    assert entry.data[CONF_HOST] is None
    assert entry.data[CONF_MAC] is None
    assert entry.data[CONF_AUTH_KEY] == TEST_AUTH_KEY_B64


async def test_migrate_v1_keeps_existing_connection_keys(
    hass: HomeAssistant,
) -> None:
    """Existing host/mac values survive the v1→v2 normalization."""
    entry = make_entry(
        hass,
        data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS},
        version=1,
    )

    assert await async_migrate_entry(hass, entry) is True

    assert entry.version == 2
    assert entry.data[CONF_HOST] == TEST_HOST
    assert entry.data[CONF_MAC] == ADDRESS


async def test_migrate_current_version_is_noop(hass: HomeAssistant) -> None:
    """A v2 entry is left untouched."""
    entry = make_entry(hass, data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64}, version=2)

    assert await async_migrate_entry(hass, entry) is True
    assert entry.version == 2
    assert CONF_HOST not in entry.data


async def test_migrate_future_version_is_rejected(hass: HomeAssistant) -> None:
    """An entry from a newer schema cannot be migrated down."""
    entry = make_entry(hass, data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64}, version=3)

    assert await async_migrate_entry(hass, entry) is False
    assert entry.version == 3


# ---------------------------------------------------------------------------
# Setup: success, ordering and transport construction
# ---------------------------------------------------------------------------


@pytest.fixture
def tcp_factory(monkeypatch: pytest.MonkeyPatch) -> FakeTransportFactory:
    """Patch the module-bound TcpTransport with a recording fake factory."""
    factory = FakeTransportFactory(read_results=[{"battery_percentage": 87}])
    monkeypatch.setattr(init_mod, "TcpTransport", factory)
    return factory


@pytest.fixture
def ble_factory(monkeypatch: pytest.MonkeyPatch) -> FakeTransportFactory:
    """Patch the module-bound BleTransport with a recording fake factory."""
    factory = FakeTransportFactory()
    monkeypatch.setattr(init_mod, "BleTransport", factory)
    return factory


async def test_setup_tcp_preferred_orders_transports_and_loads(
    hass: HomeAssistant, tcp_factory: FakeTransportFactory, ble_factory: FakeTransportFactory
) -> None:
    """Default (TCP-preferred) setup builds TCP first, polls and unloads."""
    entry = make_entry(
        hass,
        data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS},
    )

    assert await _setup(hass, entry) is True

    coordinator = entry.runtime_data
    assert coordinator.active_transport is tcp_factory.created[0]
    assert coordinator.data["battery_percentage"] == 87
    # Both transports were built with the effective controls; the BLE
    # transport received the coordinator's push callback.
    assert tcp_factory.created[0].controls == coordinator.effective_controls
    assert ble_factory.created[0].push_callback == coordinator.push_kv

    assert await _unload(hass, entry) is True
    # HA's DataUpdateCoordinator also registers async_shutdown via
    # entry.async_on_unload, so the transports may be released twice; what
    # matters is that they are released at all and runtime data is gone.
    assert tcp_factory.created[0].disconnect_calls >= 1
    assert ble_factory.created[0].disconnect_calls >= 1
    assert not hasattr(entry, "runtime_data")


async def test_setup_ble_preferred_orders_transports(
    hass: HomeAssistant, tcp_factory: FakeTransportFactory, ble_factory: FakeTransportFactory
) -> None:
    """A BLE-preferred entry polls through the BLE fake first."""
    ble_factory.read_results = [{"battery_percentage": 42}]
    entry = make_entry(
        hass,
        data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS},
        options={CONF_PREFERRED_TRANSPORT: TransportPreference.BLE},
    )

    assert await _setup(hass, entry) is True

    coordinator = entry.runtime_data
    assert coordinator.active_transport is ble_factory.created[0]
    assert coordinator.data["battery_percentage"] == 42
    assert await _unload(hass, entry) is True


async def test_setup_reads_options_with_data_fallback(
    hass: HomeAssistant, tcp_factory: FakeTransportFactory, ble_factory: FakeTransportFactory
) -> None:
    """Poll interval falls back to entry data when not in options."""
    entry = make_entry(
        hass,
        data={
            CONF_AUTH_KEY: TEST_AUTH_KEY_B64,
            CONF_HOST: TEST_HOST,
            CONF_POLL_INTERVAL: 45,
        },
    )

    assert await _setup(hass, entry) is True

    coordinator = entry.runtime_data
    assert coordinator.update_interval.total_seconds() == 45
    assert await _unload(hass, entry) is True


async def test_setup_ble_options_forwarded_to_transport(
    hass: HomeAssistant, tcp_factory: FakeTransportFactory, ble_factory: FakeTransportFactory
) -> None:
    """Keep-alive/reuse/efficiency options reach the BLE fake transport."""
    ble_factory.read_results = [{"battery_percentage": 10}]
    entry = make_entry(
        hass,
        data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_MAC: ADDRESS},
        options={
            CONF_KEEP_ALIVE: True,
            CONF_REUSE_WRITE_SESSION: False,
            CONF_EFFICIENCY_FLOOR_PCT: 50,
        },
    )

    assert await _setup(hass, entry) is True

    _args, kwargs = ble_factory.calls[0]
    assert kwargs["keep_alive"] is True
    assert kwargs["reuse_write_session"] is False
    assert entry.runtime_data.efficiency_floor_pct == 50
    assert await _unload(hass, entry) is True


async def test_setup_missing_host_and_mac_raises_config_entry_error(
    hass: HomeAssistant, caplog: pytest.LogCaptureFixture
) -> None:
    """An entry with no connection data aborts instead of retrying forever."""
    entry = make_entry(hass, data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64})

    with caplog.at_level(logging.WARNING), pytest.raises(
        ConfigEntryError, match="No connection data"
    ):
        await _setup(hass, entry)

    assert "neither an IP address nor a Bluetooth address" in caplog.text
    assert not hasattr(entry, "runtime_data")


# ---------------------------------------------------------------------------
# Setup: failure semantics and cleanup
# ---------------------------------------------------------------------------


async def test_setup_missing_auth_key_raises_translated_config_entry_error(
    hass: HomeAssistant,
) -> None:
    """A migrated entry without an auth key fails cleanly, not with KeyError."""
    entry = make_entry(hass, data={CONF_HOST: TEST_HOST})

    with pytest.raises(ConfigEntryError) as err:
        await _setup(hass, entry)

    assert err.value.translation_domain == DOMAIN
    assert err.value.translation_key == "stored_auth_key_invalid"
    assert not hasattr(entry, "runtime_data")


async def test_setup_malformed_auth_key_raises_translated_config_entry_error(
    hass: HomeAssistant,
) -> None:
    """A hand-edited non-base64 auth key fails cleanly, not with binascii."""
    entry = make_entry(
        hass, data={CONF_AUTH_KEY: "not base64!!", CONF_HOST: TEST_HOST}
    )

    with pytest.raises(ConfigEntryError) as err:
        await _setup(hass, entry)

    assert err.value.translation_key == "stored_auth_key_invalid"
    assert not hasattr(entry, "runtime_data")


async def test_setup_invalid_auth_key_with_credentials_is_reauth_recoverable(
    hass: HomeAssistant,
) -> None:
    """Stored account credentials turn the invalid key into a reauth trigger."""
    entry = make_entry(
        hass,
        data={
            CONF_AUTH_KEY: "short",
            CONF_HOST: TEST_HOST,
            CONF_EMAIL: "user@example.com",
            CONF_PASSWORD: "pw",
            CONF_REGION: "na",
        },
    )

    with pytest.raises(ConfigEntryAuthFailed) as err:
        await _setup(hass, entry)

    assert err.value.translation_domain == DOMAIN
    assert err.value.translation_key == "stored_auth_key_invalid"
    assert not hasattr(entry, "runtime_data")


async def test_setup_passes_stored_tsl_ids_to_the_poll(
    hass: HomeAssistant, tcp_factory: FakeTransportFactory
) -> None:
    """Setup derives the cmd-17 id list from the stored authoritative TSL."""
    entry = make_entry(
        hass,
        data={
            CONF_AUTH_KEY: TEST_AUTH_KEY_B64,
            CONF_HOST: TEST_HOST,
            "tsl": {"ac_switch_hm": {"id": 77}, "ac_charging_power_ios": {"id": 89}},
        },
    )

    assert await _setup(hass, entry) is True

    _args, kwargs = tcp_factory.calls[0]
    assert kwargs["read_ids"] == [77, 89]
    assert await _unload(hass, entry) is True


async def test_setup_passes_stored_model_to_the_transport(
    hass: HomeAssistant, tcp_factory: FakeTransportFactory
) -> None:
    """A stored model name reaches the transport's collection-window policy."""
    entry = make_entry(
        hass,
        data={
            CONF_AUTH_KEY: TEST_AUTH_KEY_B64,
            CONF_HOST: TEST_HOST,
            CONF_MODEL: "E3800LFP",
        },
    )

    assert await _setup(hass, entry) is True

    _args, kwargs = tcp_factory.calls[0]
    assert kwargs["model"] == "E3800LFP"
    assert tcp_factory.created[0].model == "E3800LFP"
    assert await _unload(hass, entry) is True


async def test_setup_transient_first_refresh_failure_cleans_up(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A transient first-poll failure is ConfigEntryNotReady and cleans up."""
    factory, created = _failing_factory(TransportError("link down"))
    monkeypatch.setattr(init_mod, "TcpTransport", factory)
    entry = make_entry(hass, data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST})

    with pytest.raises(ConfigEntryNotReady):
        await _setup(hass, entry)

    assert not hasattr(entry, "runtime_data")
    assert created[0].disconnect_calls >= 1


async def test_setup_rejected_auth_key_raises_config_entry_auth_failed(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Login result 1/2 surfaces as ConfigEntryAuthFailed (no retry loop)."""
    factory, created = _failing_factory(
        TransportAuthError("Login rejected (result=1)")
    )
    monkeypatch.setattr(init_mod, "TcpTransport", factory)
    entry = make_entry(hass, data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST})

    with pytest.raises(ConfigEntryAuthFailed, match="Login rejected"):
        await _setup(hass, entry)

    assert not hasattr(entry, "runtime_data")
    assert created[0].disconnect_calls >= 1


async def test_setup_platform_failure_cleans_up_runtime_data(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A platform failing after the poll detaches runtime data and shuts down."""
    factory = FakeTransportFactory(read_results=[{"battery_percentage": 87}])
    monkeypatch.setattr(init_mod, "TcpTransport", factory)
    entry = make_entry(hass, data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST})
    monkeypatch.setattr(
        hass.config_entries,
        "async_forward_entry_setups",
        AsyncMock(side_effect=RuntimeError("platform boom")),
    )

    with pytest.raises(RuntimeError, match="platform boom"):
        await _setup(hass, entry)

    assert not hasattr(entry, "runtime_data")
    assert factory.created[0].disconnect_calls == 1


# ---------------------------------------------------------------------------
# Cloud session wiring
# ---------------------------------------------------------------------------


async def test_setup_enum_via_cloud_with_credentials_builds_session(
    hass: HomeAssistant, tcp_factory: FakeTransportFactory, ble_factory: FakeTransportFactory
) -> None:
    """Cloud credentials plus the option build a CloudSession."""
    entry = make_entry(
        hass,
        data={
            CONF_AUTH_KEY: TEST_AUTH_KEY_B64,
            CONF_HOST: TEST_HOST,
            CONF_EMAIL: "user@example.com",
            CONF_PASSWORD: "secret",
            CONF_REGION: "eu",
        },
        options={CONF_ENUM_VIA_CLOUD: True},
    )

    assert await _setup(hass, entry) is True

    coordinator = entry.runtime_data
    assert isinstance(coordinator.cloud_session, CloudSession)
    assert coordinator.enum_via_cloud is True
    assert await _unload(hass, entry) is True


async def test_setup_credentials_without_option_builds_fallback_session(
    hass: HomeAssistant, tcp_factory: FakeTransportFactory, ble_factory: FakeTransportFactory
) -> None:
    """Stored credentials build the session for automatic fallback.

    The route is not forced (the option is off) but a session exists, so a
    rejected or unacknowledged local enum write can be re-sent through the
    cloud.
    """
    entry = make_entry(
        hass,
        data={
            CONF_AUTH_KEY: TEST_AUTH_KEY_B64,
            CONF_HOST: TEST_HOST,
            CONF_EMAIL: "user@example.com",
            CONF_PASSWORD: "secret",
            CONF_REGION: "eu",
        },
    )

    assert await _setup(hass, entry) is True

    coordinator = entry.runtime_data
    assert isinstance(coordinator.cloud_session, CloudSession)
    assert coordinator.enum_via_cloud is False
    assert coordinator.cloud_enum_available is True
    assert await _unload(hass, entry) is True


async def test_setup_enum_via_cloud_without_credentials_warns(
    hass: HomeAssistant, tcp_factory: FakeTransportFactory, ble_factory: FakeTransportFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The option without credentials logs a warning and stays local."""
    entry = make_entry(
        hass,
        data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST},
        options={CONF_ENUM_VIA_CLOUD: True},
    )

    with caplog.at_level(logging.WARNING):
        assert await _setup(hass, entry) is True

    assert entry.runtime_data.cloud_session is None
    assert "no account credentials" in caplog.text
    assert await _unload(hass, entry) is True


# ---------------------------------------------------------------------------
# External-battery state listeners
# ---------------------------------------------------------------------------


def _external_state(state: str | None) -> Any:
    """Build a minimal State-like object for _external_state_value."""
    if state is None:
        return None
    return SimpleNamespace(state=state)


def test_external_state_value_paths() -> None:
    """None/unavailable/unknown/non-numeric are unusable; numbers convert."""
    assert _external_state_value(None) is None
    assert _external_state_value(_external_state("unavailable")) is None
    assert _external_state_value(_external_state("unknown")) is None
    assert _external_state_value(_external_state("not-a-number")) is None
    assert _external_state_value(_external_state("12.5")) == 12.5


async def test_external_battery_seeds_and_tracks_state_changes(
    hass: HomeAssistant, tcp_factory: FakeTransportFactory, ble_factory: FakeTransportFactory
) -> None:
    """Seeding reads current states; later changes update the coordinator."""
    hass.states.async_set("sensor.ext_power", "12.5")
    hass.states.async_set("sensor.ext_soc", "not-a-number")
    entry = make_entry(
        hass,
        data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST},
        options={
            CONF_EXTERNAL_BATTERY_ENABLED: True,
            CONF_EXTERNAL_BATTERY_POWER_ENTITY: "sensor.ext_power",
            CONF_EXTERNAL_BATTERY_SOC_ENTITY: "sensor.ext_soc",
        },
    )

    assert await _setup(hass, entry) is True
    coordinator = entry.runtime_data
    assert coordinator.external_battery_power == 12.5
    assert coordinator.external_battery_soc is None

    hass.states.async_set("sensor.ext_power", "unavailable")
    hass.states.async_set("sensor.ext_soc", "42")
    await hass.async_block_till_done()

    assert coordinator.external_battery_power is None
    assert coordinator.external_battery_soc == 42.0

    # Unload drops the listener (registered via entry.async_on_unload).
    assert await _unload(hass, entry) is True
    hass.states.async_set("sensor.ext_soc", "10")
    await hass.async_block_till_done()
    assert coordinator.external_battery_soc == 42.0


async def test_external_battery_without_entities_is_noop(
    hass: HomeAssistant, tcp_factory: FakeTransportFactory, ble_factory: FakeTransportFactory
) -> None:
    """Enabled external battery without linked entities does nothing."""
    entry = make_entry(
        hass,
        data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST},
        options={CONF_EXTERNAL_BATTERY_ENABLED: True},
    )

    assert await _setup(hass, entry) is True
    assert entry.runtime_data.external_battery_power is None
    assert entry.runtime_data.external_battery_soc is None
    assert await _unload(hass, entry) is True


async def test_external_battery_listener_marshals_worker_thread_events(
    hass: HomeAssistant,
    tcp_factory: FakeTransportFactory,
    ble_factory: FakeTransportFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A listener invoked from a worker thread runs on the event loop.

    Source integrations may fire the state change off-loop; the boundary
    guard must marshal the callback so ``_apply`` writes and the recompute
    both run on the loop (an off-loop entity write raises HA's
    non-thread-safe RuntimeError in production).
    """
    captured: list[Any] = []

    def capture(hass_obj, entities, update_callback):
        captured.append(update_callback)
        return async_track_state_change_event(hass_obj, entities, update_callback)

    monkeypatch.setattr(init_mod, "async_track_state_change_event", capture)
    hass.states.async_set("sensor.ext_power", "12.5")
    entry = make_entry(
        hass,
        data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST},
        options={
            CONF_EXTERNAL_BATTERY_ENABLED: True,
            CONF_EXTERNAL_BATTERY_POWER_ENTITY: "sensor.ext_power",
        },
    )

    assert await _setup(hass, entry) is True
    coordinator = entry.runtime_data
    assert len(captured) == 1

    # Record every recompute call and the thread it ran on: the marshalled
    # callback must call it exactly once, on the event loop.
    calls: list[int] = []
    original_recompute = coordinator.async_recompute_external

    def recompute_spy() -> None:
        calls.append(threading.get_ident())
        original_recompute()

    monkeypatch.setattr(coordinator, "async_recompute_external", recompute_spy)

    event = SimpleNamespace(
        data={"entity_id": "sensor.ext_power", "new_state": _external_state("7.5")}
    )
    errors: list[BaseException] = []

    def invoke_off_loop() -> None:
        try:
            captured[0](event)
        except BaseException as exc:  # noqa: BLE001 - recorded for the assertion
            errors.append(exc)

    thread = threading.Thread(target=invoke_off_loop)
    thread.start()
    thread.join()
    await hass.async_block_till_done()

    assert errors == []
    assert coordinator.external_battery_power == 7.5
    assert calls == [hass.loop_thread_id]
    assert await _unload(hass, entry) is True


# ---------------------------------------------------------------------------
# Unload and device removal
# ---------------------------------------------------------------------------


async def test_unload_entry_without_runtime_data_is_safe(
    hass: HomeAssistant,
) -> None:
    """Unloading an entry that never loaded runtime data does not raise."""
    entry = make_entry(hass, data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST})

    assert await async_unload_entry(hass, entry) is True


async def test_remove_config_entry_device_is_allowed(hass: HomeAssistant) -> None:
    """Manual device removal is always allowed (stale-devices rule)."""
    entry = make_entry(hass)
    device_entry = MagicMock()

    assert await async_remove_config_entry_device(hass, entry, device_entry) is True


async def test_reload_entry_rebuilds_transports(
    hass: HomeAssistant, tcp_factory: FakeTransportFactory, ble_factory: FakeTransportFactory
) -> None:
    """A full HA setup+reload unloads cleanly and builds fresh transports."""
    entry = make_entry(
        hass,
        data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS},
    )

    assert await hass.config_entries.async_setup(entry.entry_id) is True
    assert entry.state is ConfigEntryState.LOADED
    assert len(tcp_factory.created) == 1

    assert await hass.config_entries.async_reload(entry.entry_id) is True

    assert entry.state is ConfigEntryState.LOADED
    assert len(tcp_factory.created) == 2
    assert tcp_factory.created[0].disconnect_calls >= 1
    assert entry.runtime_data.active_transport is tcp_factory.created[1]

    assert await hass.config_entries.async_unload(entry.entry_id) is True
