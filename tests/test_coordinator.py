"""Tests for coordinator.py: failover, control lookups and cloud writes.

The coordinator is built around real ``FakeTransport`` objects; only the
cloud REST boundary and the bluetooth service-info lookup are patched.
"""

import asyncio
from datetime import UTC, datetime
import threading
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

from homeassistant.components import bluetooth
from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed
from homeassistant.helpers.update_coordinator import UpdateFailed
from homeassistant.util import dt as dt_util
import pytest

from custom_components.pecron_local import coordinator as coordinator_mod
from custom_components.pecron_local.cloud import CloudAuthError, CloudWriteError
from custom_components.pecron_local.const import (
    AC_CHARGING_POWER_OPTIONS,
    AC_CHARGING_POWER_OPTIONS_4STEP,
    CONF_AUTH_KEY,
    CONF_DEVICE_KEY,
    CONF_ENUM_VIA_CLOUD,
    CONF_HOST,
    CONF_MAC,
    CONF_MODEL,
    CONF_PRODUCT_KEY,
    CONF_REGION,
    SCREEN_BRIGHTNESS_OPTIONS,
)
from custom_components.pecron_local.transport.base import (
    TransportAuthError,
    TransportError,
)
from custom_components.pecron_local.transport.tcp import TcpTransport
from custom_components.pecron_local.tsl import (
    build_effective_controls,
    poll_datapoint_ids,
)
from helpers import (
    ADDRESS,
    TEST_AUTH_KEY_B64,
    TEST_HOST,
    FakeTransport,
    make_coordinator,
)

E1000_URL = (
    "https://aiot-cdn.quectel.com/paas2/cdn/"
    "PECRON_E1000LFP_user_manual(100V~120V)_20240801.pdf"
)
E1500_URL = (
    "https://aiot-cdn.quectel.com/paas2/cdn/PECRON_E1500LFP_user_manual.pdf"
)
FROZEN = datetime(2026, 9, 18, 12, 0, tzinfo=UTC)


class FakeCloudSession:
    """Minimal CloudSession stand-in for the write path (network boundary)."""

    def __init__(
        self, *, token: str = "tok", error: Exception | None = None
    ) -> None:
        """Store the token or the login error to raise."""
        self.token = token
        self.error = error
        self.invalidated = 0

    async def async_get_token(self, hass: Any) -> str:
        """Return the token or raise the scripted login error."""
        if self.error is not None:
            raise self.error
        return self.token

    def invalidate_token(self) -> None:
        """Record a token invalidation."""
        self.invalidated += 1


def _entry_data(**overrides: Any) -> dict[str, Any]:
    """Cloud-capable entry data (product/device/region identity present)."""
    data: dict[str, Any] = {
        CONF_AUTH_KEY: TEST_AUTH_KEY_B64,
        CONF_HOST: TEST_HOST,
        CONF_PRODUCT_KEY: "p11vxg",
        CONF_DEVICE_KEY: "a1b2c3d4e5f6",
        CONF_REGION: "na",
    }
    data.update(overrides)
    return data


async def test_successful_update_disconnects_inactive_transport(
    hass: HomeAssistant,
) -> None:
    """A connected non-active transport is dropped after a successful poll."""
    active = FakeTransport(read_results=[{"battery_percentage": 87}])
    inactive = FakeTransport()
    inactive.connected = True
    coordinator, _entry = make_coordinator(hass, transports=[active, inactive])

    data = await coordinator._async_update_data()

    assert data["battery_percentage"] == 87
    assert coordinator.active_transport is active
    assert active.disconnect_calls == 0
    assert inactive.disconnect_calls == 1
    assert inactive.connected is False


async def test_successful_update_leaves_disconnected_transports_alone(
    hass: HomeAssistant,
) -> None:
    """A transport that is not connected needs no disconnect call."""
    active = FakeTransport(read_results=[{"battery_percentage": 87}])
    idle = FakeTransport()
    coordinator, _entry = make_coordinator(hass, transports=[active, idle])

    await coordinator._async_update_data()

    assert idle.disconnect_calls == 0


async def test_successful_failover_disconnects_the_other_transport(
    hass: HomeAssistant, monkeypatch
) -> None:
    """After failover, the previously connected transport is released."""
    first = FakeTransport(read_error=TransportError("down"))
    second = FakeTransport(read_results=[{"battery_percentage": 42}])
    second.connected = True
    coordinator, _entry = make_coordinator(hass, transports=[first, second])

    async def no_sleep(_delay: float) -> None:
        return

    monkeypatch.setattr(
        "custom_components.pecron_local.coordinator.asyncio.sleep", no_sleep
    )

    data = await coordinator._async_update_data()

    assert data["battery_percentage"] == 42
    assert coordinator.active_transport is second
    assert first.disconnect_calls == 2
    assert second.disconnect_calls == 0


async def test_shutdown_disconnects_every_transport(
    hass: HomeAssistant,
) -> None:
    """async_shutdown cleans up all transports, including already-closed ones."""
    first = FakeTransport()
    second = FakeTransport()
    coordinator, _entry = make_coordinator(hass, transports=[first, second])

    with patch.object(
        type(coordinator).__mro__[1], "async_shutdown", new=AsyncMock()
    ):
        await coordinator.async_shutdown()

    assert first.disconnect_calls == 1
    assert second.disconnect_calls == 1


async def test_cloud_token_without_session_raises_write_error(
    hass: HomeAssistant,
) -> None:
    """The missing-cloud-session guard raises CloudWriteError, not AssertionError."""
    coordinator, _entry = make_coordinator(hass)
    assert coordinator.cloud_session is None

    with pytest.raises(CloudWriteError, match="No cloud session"):
        await coordinator._async_cloud_token()


# ---------------------------------------------------------------------------
# Control and sensor lookups
# ---------------------------------------------------------------------------


async def test_control_id_options_and_supported(hass: HomeAssistant) -> None:
    """Effective controls drive ids, option tables and model gating."""
    coordinator, _entry = make_coordinator(
        hass,
        data=_entry_data(),
        effective_controls=build_effective_controls(None, "p11vxg"),
    )

    assert coordinator.control_id("ac_charging_power_ios", 50) == 89
    assert coordinator.control_id("not_a_control", 7) == 7
    coordinator.effective_controls["bad_id"] = {"id": "89"}
    assert coordinator.control_id("bad_id", 7) == 7

    assert (
        coordinator.control_options(
            "ac_charging_power_ios", AC_CHARGING_POWER_OPTIONS
        )
        == AC_CHARGING_POWER_OPTIONS_4STEP
    )
    assert (
        coordinator.control_options(
            "machine_screen_light_as", SCREEN_BRIGHTNESS_OPTIONS
        )
        == SCREEN_BRIGHTNESS_OPTIONS
    )

    assert coordinator.control_supported("machine_screen_light_as") is True
    assert coordinator.control_supported("eco_quite_mode_as") is False


async def test_sensor_supported_hides_e1000_temperatures(
    hass: HomeAssistant,
) -> None:
    """Model-hidden sensors are excluded only for the known product key."""
    coordinator, _entry = make_coordinator(hass, data=_entry_data())
    assert coordinator.sensor_supported("temperature") is True
    assert coordinator.sensor_supported("battery_temperature") is False

    unknown, _entry = make_coordinator(
        hass, data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST}
    )
    assert unknown.sensor_supported("battery_temperature") is True


async def test_enum_via_cloud_property(hass: HomeAssistant) -> None:
    """The option forces the cloud route; credentials enable the fallback."""
    coordinator, _entry = make_coordinator(hass)
    assert coordinator.enum_via_cloud is False
    assert coordinator.cloud_enum_available is False

    # A stored session enables automatic fallback without forcing the route.
    cloud, _entry = make_coordinator(hass, cloud_session=FakeCloudSession())
    assert cloud.enum_via_cloud is False
    assert cloud.cloud_enum_available is True

    # The explicit option (plus a session) forces every enum write to cloud.
    forced, _entry = make_coordinator(
        hass,
        options={CONF_ENUM_VIA_CLOUD: True},
        cloud_session=FakeCloudSession(),
    )
    assert forced.enum_via_cloud is True


# ---------------------------------------------------------------------------
# Cloud token and write path
# ---------------------------------------------------------------------------


async def test_cloud_token_rejected_credentials_start_reauth(
    hass: HomeAssistant,
) -> None:
    """A cloud 401-equivalent maps to ConfigEntryAuthFailed + reauth."""
    session = FakeCloudSession(error=CloudAuthError("bad credentials"))
    coordinator, entry = make_coordinator(hass, cloud_session=session)

    with (
        patch.object(entry, "async_start_reauth_if_available") as start_reauth,
        pytest.raises(ConfigEntryAuthFailed, match="bad credentials"),
    ):
        await coordinator._async_cloud_token()

    start_reauth.assert_called_once_with(hass)


async def test_cloud_token_transient_error_stays_write_error(
    hass: HomeAssistant,
) -> None:
    """A transient HTTP failure is a CloudWriteError, not an auth failure."""
    session = FakeCloudSession(error=RuntimeError("connection reset"))
    coordinator, _entry = make_coordinator(hass, cloud_session=session)

    with pytest.raises(CloudWriteError, match="Cloud login error"):
        await coordinator._async_cloud_token()


async def test_cloud_write_enum_requires_session_and_identity(
    hass: HomeAssistant,
) -> None:
    """The write rejects a missing session and missing cloud identity."""
    coordinator, _entry = make_coordinator(hass, data=_entry_data())
    with pytest.raises(CloudWriteError, match="No cloud session"):
        await coordinator.async_cloud_write_enum("ac_charging_power_ios", 1)

    no_identity, _entry = make_coordinator(
        hass,
        data=_entry_data(**{CONF_DEVICE_KEY: None, CONF_REGION: None}),
        cloud_session=FakeCloudSession(),
    )
    with pytest.raises(CloudWriteError, match="Missing cloud identity"):
        await no_identity.async_cloud_write_enum("ac_charging_power_ios", 1)


async def test_cloud_write_enum_maps_alias_and_succeeds(
    hass: HomeAssistant,
) -> None:
    """A successful write uses the cloud code and cached token once."""
    session = FakeCloudSession()
    coordinator, _entry = make_coordinator(
        hass, data=_entry_data(), cloud_session=session
    )

    with patch.object(
        coordinator_mod, "cloud_set_properties", new=AsyncMock(return_value=True)
    ) as set_properties:
        await coordinator.async_cloud_write_enum("device_touch_locking_as", 2)

    set_properties.assert_awaited_once_with(
        hass, "tok", "na", "p11vxg", "a1b2c3d4e5f6", {"false_touch_us": 2}
    )
    assert session.invalidated == 0


async def test_cloud_write_enum_retries_with_fresh_token(
    hass: HomeAssistant,
) -> None:
    """A rejected cached token is invalidated and retried once."""
    session = FakeCloudSession()
    coordinator, _entry = make_coordinator(
        hass, data=_entry_data(), cloud_session=session
    )

    with patch.object(
        coordinator_mod,
        "cloud_set_properties",
        new=AsyncMock(side_effect=[False, True]),
    ) as set_properties:
        await coordinator.async_cloud_write_enum("ac_charging_power_ios", 3)

    assert set_properties.await_count == 2
    assert session.invalidated == 1


async def test_cloud_write_enum_rejects_after_retry(hass: HomeAssistant) -> None:
    """Two cloud rejections surface as CloudWriteError."""
    session = FakeCloudSession()
    coordinator, _entry = make_coordinator(
        hass, data=_entry_data(), cloud_session=session
    )

    with patch.object(
        coordinator_mod,
        "cloud_set_properties",
        new=AsyncMock(return_value=False),
    ), pytest.raises(CloudWriteError, match="Cloud rejected"):
        await coordinator.async_cloud_write_enum("ac_charging_power_ios", 3)

    assert session.invalidated == 1


# ---------------------------------------------------------------------------
# Link quality and RSSI tracking
# ---------------------------------------------------------------------------


async def test_link_quality_percentage(hass: HomeAssistant) -> None:
    """An empty history reads 100 %; new evidence moves the average."""
    coordinator, _entry = make_coordinator(hass)
    assert coordinator.link_quality == 100

    coordinator._link_quality.append(False)
    assert coordinator.link_quality == 0

    coordinator._link_quality.append(True)
    assert coordinator.link_quality == 50


async def test_signal_strength_without_mac_or_manager(
    hass: HomeAssistant,
) -> None:
    """No MAC (or no running bluetooth manager) means unknown RSSI."""
    coordinator, _entry = make_coordinator(hass)
    assert coordinator.signal_strength is None

    with_mac, _entry = make_coordinator(
        hass,
        data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS},
    )
    # No bluetooth manager is set up in this test: the guard returns None
    # instead of failing the poll.
    assert with_mac.signal_strength is None


async def test_signal_strength_manager_teardown_returns_none(
    hass: HomeAssistant,
) -> None:
    """A bluetooth manager that raises (teardown/startup) means unknown RSSI."""
    coordinator, _entry = make_coordinator(
        hass,
        data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS},
    )

    with patch.object(
        bluetooth,
        "async_last_service_info",
        side_effect=RuntimeError("bluetooth manager not set up"),
    ):
        assert coordinator.signal_strength is None


async def test_tracked_signal_strength_caches_last_known(
    hass: HomeAssistant,
) -> None:
    """A live reading updates the cache; a lost device keeps it."""
    coordinator, _entry = make_coordinator(
        hass,
        data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST, CONF_MAC: ADDRESS},
    )

    with (
        patch.object(
            dt_util, "utcnow", return_value=FROZEN
        ),
        patch.object(
            bluetooth,
            "async_last_service_info",
            return_value=SimpleNamespace(rssi=-61),
        ),
    ):
        assert coordinator._tracked_signal_strength() == -61

    assert coordinator.last_known_rssi == -61
    assert coordinator.last_rssi_seen == FROZEN

    with patch.object(
        bluetooth,
        "async_last_service_info",
        return_value=None,
    ):
        assert coordinator._tracked_signal_strength() is None

    assert coordinator.last_known_rssi == -61
    assert coordinator.last_rssi_seen == FROZEN


# ---------------------------------------------------------------------------
# Model detection and the settings-shape reload
# ---------------------------------------------------------------------------


async def test_detect_model_persists_and_schedules_reload(
    hass: HomeAssistant,
) -> None:
    """A loaded entry reloads when the detected controls changed."""
    transport = FakeTransport()
    coordinator, entry = make_coordinator(
        hass, transports=[transport], data=_entry_data()
    )
    coordinator._cache["device_manual"] = E1000_URL

    with patch.object(
        hass.config_entries, "async_schedule_reload"
    ) as schedule_reload:
        entry.mock_state(hass, ConfigEntryState.LOADED)
        assert coordinator._async_detect_model() is True
        schedule_reload.assert_called_once_with(entry.entry_id)

    assert entry.data[CONF_MODEL] == "E1000LFP"
    assert entry.data[CONF_PRODUCT_KEY] == "p11vxg"
    assert coordinator.effective_controls["ac_charging_power_ios"]["id"] == 89
    assert transport.controls is coordinator.effective_controls
    # The poll target follows the detected model too (no stored TSL here).
    assert transport.read_ids == poll_datapoint_ids({}, "p11vxg")
    # ... and so does the telemetry collection window.
    assert transport.model == "E1000LFP"

    # Already-persisted detection never fires again.
    with patch.object(
        hass.config_entries, "async_schedule_reload"
    ) as schedule_reload:
        assert coordinator._async_detect_model() is False
        schedule_reload.assert_not_called()


async def test_model_and_pack_detection_schedule_one_reload(
    hass: HomeAssistant,
) -> None:
    """A model change and a pack change in one sample queue a single reload."""
    coordinator, entry = make_coordinator(hass, data=_entry_data())
    coordinator._cache["device_manual"] = E1000_URL
    coordinator._cache["charging_pack_data_jdb"] = [{}]
    entry.mock_state(hass, ConfigEntryState.LOADED)

    with patch.object(
        hass.config_entries, "async_schedule_reload"
    ) as schedule_reload:
        assert coordinator._async_detect_model() is True
        assert coordinator._async_detect_packs() is True
        schedule_reload.assert_called_once_with(entry.entry_id)
    assert coordinator._reload_scheduled is True

    # The flag resets while the reload unloads the coordinator, so the next
    # coordinator instance can schedule its own reload.
    await coordinator.async_shutdown()
    assert coordinator._reload_scheduled is False


async def test_detect_model_without_product_key_needs_no_reload(
    hass: HomeAssistant,
) -> None:
    """A model without a product-key mapping leaves the controls unchanged."""
    coordinator, entry = make_coordinator(
        hass,
        data={CONF_AUTH_KEY: TEST_AUTH_KEY_B64, CONF_HOST: TEST_HOST},
        effective_controls=build_effective_controls(None, None),
    )
    coordinator._cache["device_manual"] = E1500_URL
    entry.mock_state(hass, ConfigEntryState.LOADED)

    with patch.object(
        hass.config_entries, "async_schedule_reload"
    ) as schedule_reload:
        assert coordinator._async_detect_model() is True
        schedule_reload.assert_not_called()

    assert entry.data[CONF_MODEL] == "E1500LFP"
    assert CONF_PRODUCT_KEY not in entry.data


async def test_detect_model_not_loaded_does_not_reload(
    hass: HomeAssistant,
) -> None:
    """Detection while the entry is not fully set up still persists."""
    coordinator, entry = make_coordinator(hass, data=_entry_data())
    coordinator._cache["device_manual"] = E1000_URL

    with patch.object(
        hass.config_entries, "async_schedule_reload"
    ) as schedule_reload:
        assert coordinator._async_detect_model() is True
        schedule_reload.assert_not_called()

    assert entry.data[CONF_MODEL] == "E1000LFP"


async def test_detect_model_without_manual_url(hass: HomeAssistant) -> None:
    """No manual URL means no detection."""
    coordinator, _entry = make_coordinator(hass, data=_entry_data())
    assert coordinator._async_detect_model() is False


async def test_detect_packs_reloads_once_when_more_appear(
    hass: HomeAssistant,
) -> None:
    """A later sample with more packs schedules exactly one reload."""
    coordinator, entry = make_coordinator(hass, data=_entry_data())

    # No pack shape at all leaves the baseline untouched.
    assert coordinator._async_detect_packs() is False
    coordinator._cache["charging_pack_data_jdb"] = "nope"
    assert coordinator._async_detect_packs() is False

    # The first sample establishes the baseline during setup: the platforms
    # build exactly those entities, so no reload is needed yet.
    entry.mock_state(hass, ConfigEntryState.SETUP_IN_PROGRESS)
    coordinator._cache["charging_pack_data_jdb"] = [{}]
    assert coordinator._async_detect_packs() is True

    entry.mock_state(hass, ConfigEntryState.LOADED)
    with patch.object(
        hass.config_entries, "async_schedule_reload"
    ) as schedule_reload:
        # More packs (clamped to the four platform entities) reload once.
        coordinator._cache["charging_pack_data_jdb"] = [{}, {}, {}, {}, {}]
        assert coordinator._async_detect_packs() is True
        schedule_reload.assert_called_once_with(entry.entry_id)

        # A stable sample never reloads again; fewer packs never remove
        # entities through a reload.
        assert coordinator._async_detect_packs() is False
        coordinator._cache["charging_pack_data_jdb"] = [{}]
        assert coordinator._async_detect_packs() is False
        schedule_reload.assert_called_once_with(entry.entry_id)


async def test_poll_with_new_packs_schedules_reload(
    hass: HomeAssistant,
) -> None:
    """A poll that reports more packs than the setup sample schedules a reload."""
    transport = FakeTransport(
        read_results=[
            {"charging_pack_data_jdb": [{"charging_pack_battery": 90}]},
            {
                "charging_pack_data_jdb": [
                    {"charging_pack_battery": 90},
                    {"charging_pack_battery": 91},
                ]
            },
        ]
    )
    coordinator, entry = make_coordinator(
        hass, transports=[transport], data=_entry_data()
    )
    entry.mock_state(hass, ConfigEntryState.SETUP_IN_PROGRESS)
    await coordinator._async_update_data()
    entry.mock_state(hass, ConfigEntryState.LOADED)

    with patch.object(
        hass.config_entries, "async_schedule_reload"
    ) as schedule_reload:
        await coordinator._async_update_data()

    schedule_reload.assert_called_once_with(entry.entry_id)


# ---------------------------------------------------------------------------
# Suspend / resume and push ingestion
# ---------------------------------------------------------------------------


async def test_suspend_and_resume_paths(hass: HomeAssistant) -> None:
    """Suspension disconnects transports and serves cached data; resume clears it."""
    transport = FakeTransport()
    transport.connected = True
    coordinator, _entry = make_coordinator(hass, transports=[transport])
    coordinator.data = {"battery_percentage": 42}

    await coordinator.async_suspend_for_config_flow()
    assert transport.disconnect_calls == 1
    assert coordinator.active_transport is None
    assert coordinator._suspended() is True

    # A suspended poll is a quiet no-op: the last-known data is returned
    # (entities stay available) and no transport is touched.
    assert await coordinator._async_update_data() == {"battery_percentage": 42}
    assert transport.read_calls == 0

    coordinator.async_resume()
    assert coordinator._suspended() is False


async def test_suspension_during_poll_prevents_reconnect(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A suspension landing between attempts stops the poll from reconnecting.

    The config flow releases the BLE slot while a poll is between its two
    attempts; the retry must observe ``_suspended`` instead of re-acquiring
    the connection under the flow's probe.
    """
    failing = FakeTransport(connect_error=TransportError("down"))
    other = FakeTransport(read_results=[{"battery_percentage": 87}])
    coordinator, _entry = make_coordinator(hass, transports=[failing, other])
    coordinator.data = {"battery_percentage": 1}

    async def suspend_instead_of_backoff(_delay: float) -> None:
        await coordinator.async_suspend_for_config_flow()

    monkeypatch.setattr(
        "custom_components.pecron_local.coordinator.asyncio.sleep",
        suspend_instead_of_backoff,
    )

    assert await coordinator._async_update_data() == {"battery_percentage": 1}
    # The poll never re-acquired the failing transport nor touched the
    # fallback one: the cached data is served while the flow probes.
    assert failing.connect_calls == 1
    assert other.connect_calls == 0
    assert other.read_calls == 0


async def test_push_kv_ignores_empty_and_shutdown_frames(
    hass: HomeAssistant,
) -> None:
    """Empty and shutdown-window frames never touch the published data."""
    coordinator, _entry = make_coordinator(hass)

    coordinator.push_kv({})
    coordinator.push_kv(
        {
            "battery_percentage": 0,
            "total_input_power": 0,
            "total_output_power": 0,
            "remain_time": 0,
        }
    )

    assert coordinator.data is None
    assert not coordinator._link_quality


async def test_push_kv_merges_and_dispatches(hass: HomeAssistant) -> None:
    """A real push merges, counts as link evidence and updates listeners."""
    coordinator, _entry = make_coordinator(hass)
    listener = MagicMock()
    unsub = coordinator.async_add_listener(listener)

    coordinator.push_kv({"battery_percentage": 42})

    assert coordinator.data["battery_percentage"] == 42
    assert list(coordinator._link_quality) == [True]
    listener.assert_called_once()
    # Drop the listener so the refresh timer async_set_updated_data
    # scheduled is cancelled again (no lingering timer after the test).
    unsub()


# ---------------------------------------------------------------------------
# Post-write verification and external recompute
# ---------------------------------------------------------------------------


async def test_async_verify_refresh_single_flight(hass: HomeAssistant) -> None:
    """Writes before the last successful poll skip the refresh."""
    coordinator, _entry = make_coordinator(hass)
    coordinator._last_success_monotonic = 100.0
    refresh = AsyncMock()
    with patch.object(coordinator, "async_refresh", refresh):
        await coordinator.async_verify_refresh(50.0)
        refresh.assert_not_awaited()

        await coordinator.async_verify_refresh(200.0)
        refresh.assert_awaited_once()


async def test_async_recompute_external_updates_listeners(
    hass: HomeAssistant,
) -> None:
    """A recompute publishes derived values to listeners."""
    coordinator, _entry = make_coordinator(hass)
    coordinator._cache = {"battery_percentage": 30}
    listener = MagicMock()
    unsub = coordinator.async_add_listener(listener)

    coordinator.async_recompute_external()

    assert coordinator.data["battery_percentage"] == 30
    assert coordinator.data["link_quality"] == 100
    listener.assert_called_once()
    unsub()


async def test_async_recompute_external_from_worker_thread(
    hass: HomeAssistant,
) -> None:
    """Off-loop callers are re-dispatched onto the event loop.

    Some integrations deliver state changes from worker threads; HA's
    loop-only contract makes an off-loop ``async_update_listeners`` raise a
    non-thread-safe RuntimeError (observed in production), so the whole
    recompute must be marshalled instead of running on the caller's thread.
    """
    coordinator, _entry = make_coordinator(hass)
    coordinator._cache = {"battery_percentage": 30}
    calls: list[int] = []
    listener = MagicMock(side_effect=lambda: calls.append(threading.get_ident()))
    unsub = coordinator.async_add_listener(listener)

    thread = threading.Thread(target=coordinator.async_recompute_external)
    thread.start()
    thread.join()
    await hass.async_block_till_done()

    assert coordinator.data["battery_percentage"] == 30
    assert coordinator.data["link_quality"] == 100
    listener.assert_called_once()
    # The listener (and therefore the entity state write) ran on the loop.
    assert calls == [hass.loop_thread_id]
    unsub()


# ---------------------------------------------------------------------------
# Update loop: empty reads, zero frames, auth failures and full failure
# ---------------------------------------------------------------------------


async def test_update_data_empty_read_retries_then_fails(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unparseable read reconnects once and finally raises UpdateFailed."""

    async def no_sleep(_delay: float) -> None:
        return

    monkeypatch.setattr(asyncio, "sleep", no_sleep)
    transport = FakeTransport()  # no scripted results -> {}
    coordinator, _entry = make_coordinator(hass, transports=[transport])

    with pytest.raises(UpdateFailed, match="All transports failed"):
        await coordinator._async_update_data()

    assert transport.connect_calls == 2
    assert transport.read_calls == 2
    assert transport.disconnect_calls == 2
    assert coordinator.active_transport is None
    # One failed poll = one link-quality failure (not one per retry).
    assert list(coordinator._link_quality) == [False]


async def test_update_data_suppresses_shutdown_zero_frame(
    hass: HomeAssistant,
) -> None:
    """The shutdown-window zero frame keeps the last known-good cache."""
    zero_frame = {
        "battery_percentage": 0,
        "total_input_power": 0,
        "total_output_power": 0,
        "remain_time": 0,
    }
    transport = FakeTransport(read_results=[zero_frame])
    coordinator, _entry = make_coordinator(hass, transports=[transport])

    data = await coordinator._async_update_data()

    assert coordinator._cache == {}
    assert data["link_quality"] == 100
    assert list(coordinator._link_quality) == [True]


async def test_update_data_auth_error_raises_config_entry_auth_failed(
    hass: HomeAssistant,
) -> None:
    """A rejected auth key stops the poll immediately and releases the link."""
    transport = FakeTransport(
        read_error=TransportAuthError("Login rejected (result=1)")
    )
    coordinator, _entry = make_coordinator(hass, transports=[transport])

    with pytest.raises(ConfigEntryAuthFailed, match="Login rejected"):
        await coordinator._async_update_data()

    assert transport.disconnect_calls == 1
    assert coordinator.active_transport is None
    assert not coordinator._link_quality


async def test_update_data_all_transports_fail(hass: HomeAssistant) -> None:
    """Every transport's error is reported in the final UpdateFailed."""
    first = FakeTransport(connect_error=TransportError("no route"))
    second = FakeTransport(read_error=TransportError("timeout"))
    coordinator, _entry = make_coordinator(hass, transports=[first, second])

    with pytest.raises(UpdateFailed) as err:
        await coordinator._async_update_data()

    assert "FakeTransport: no route" in str(err.value)
    assert "FakeTransport: timeout" in str(err.value)
    assert coordinator.active_transport is None
    assert list(coordinator._link_quality) == [False]


class SilentTcpReader:
    """StreamReader double for a TCP endpoint that never answers."""

    async def read(self, _n: int) -> bytes:
        """Block until the handshake's wait_for timeout cancels the read."""
        await asyncio.Event().wait()
        return b""


class SilentTcpWriter:
    """StreamWriter double for the accepted-but-silent socket."""

    def __init__(self) -> None:
        """Start open."""
        self.closed = False

    def write(self, _data: bytes) -> None:
        """Accept one outbound frame (the silent host never replies)."""

    async def drain(self) -> None:
        """Flush immediately."""

    def close(self) -> None:
        """Mark the stream closed."""
        self.closed = True

    async def wait_closed(self) -> None:
        """Complete the close handshake immediately."""


def make_silent_tcp(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[TcpTransport, SilentTcpWriter]:
    """Real TcpTransport whose open_connection yields a silent host pair."""
    writer = SilentTcpWriter()

    async def fake_open(*_args, **_kwargs):
        return SilentTcpReader(), writer

    monkeypatch.setattr(asyncio, "open_connection", fake_open)
    return TcpTransport(TEST_HOST, TEST_AUTH_KEY_B64, timeout=0.05), writer


async def test_tcp_handshake_timeout_fails_over_to_ble(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A silent TCP endpoint fails over to BLE instead of aborting the poll.

    Regression test for the audit finding: the raw TimeoutError from the
    TCP handshake must surface as TransportError, or the coordinator's
    per-transport loop dies before the fallback transport, the retry and
    the link-quality accounting ever run.
    """
    tcp, writer = make_silent_tcp(monkeypatch)
    ble = FakeTransport(read_results=[{"battery_percentage": 77}])
    coordinator, _entry = make_coordinator(hass, transports=[tcp, ble])

    async def no_sleep(_delay: float) -> None:
        return

    monkeypatch.setattr(
        "custom_components.pecron_local.coordinator.asyncio.sleep", no_sleep
    )

    data = await coordinator._async_update_data()

    assert data["battery_percentage"] == 77
    assert coordinator.active_transport is ble
    assert ble.connect_calls == 1
    assert ble.read_calls == 1
    assert list(coordinator._link_quality) == [True]
    # The silent TCP session was released on every failed attempt.
    assert writer.closed
    assert tcp._writer is None


async def test_tcp_handshake_timeout_records_failure_when_all_fail(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The mapped handshake error reaches UpdateFailed, not a raw TimeoutError."""
    tcp, _writer = make_silent_tcp(monkeypatch)
    ble = FakeTransport(read_error=TransportError("ble gone"))
    coordinator, _entry = make_coordinator(hass, transports=[tcp, ble])

    async def no_sleep(_delay: float) -> None:
        return

    monkeypatch.setattr(
        "custom_components.pecron_local.coordinator.asyncio.sleep", no_sleep
    )

    with pytest.raises(UpdateFailed) as err:
        await coordinator._async_update_data()

    assert "TCP handshake failed" in str(err.value)
    assert "ble gone" in str(err.value)
    assert coordinator.active_transport is None
    assert list(coordinator._link_quality) == [False]


async def test_disconnect_inactive_suppresses_errors(hass: HomeAssistant) -> None:
    """A failing disconnect on the inactive transport never breaks the poll."""

    class FailingDisconnect(FakeTransport):
        """Transport whose disconnect raises like a dead adapter."""

        async def disconnect(self) -> None:
            """Record the call and raise."""
            self.disconnect_calls += 1
            raise RuntimeError("adapter gone")

    active = FakeTransport(read_results=[{"battery_percentage": 50}])
    inactive = FailingDisconnect()
    inactive.connected = True
    coordinator, _entry = make_coordinator(hass, transports=[active, inactive])

    data = await coordinator._async_update_data()

    assert data["battery_percentage"] == 50
    assert inactive.disconnect_calls == 1
