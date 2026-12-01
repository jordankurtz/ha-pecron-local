"""Tests for select.py: model filtering, options, writes and verification."""

import logging
from typing import Any
from unittest.mock import AsyncMock, MagicMock, call

from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er
import pytest

from custom_components.pecron_local import coordinator as coordinator_mod
from custom_components.pecron_local.const import (
    CONF_DEVICE_KEY,
    CONF_ENUM_VIA_CLOUD,
    CONF_PRODUCT_KEY,
    CONF_REGION,
    DOMAIN,
)
from custom_components.pecron_local.protocol import (
    CMD_WRITE_RESULT,
    aes_encrypt,
    build_packet,
    unstuff_batch,
)
from custom_components.pecron_local.protocol.report import encode_num_item
import custom_components.pecron_local.select as select_mod
from custom_components.pecron_local.select import SELECT_DESCRIPTIONS, PecronSelect
from custom_components.pecron_local.transport.base import (
    TransportError,
    WriteAckTimeoutError,
    WriteRejectedError,
)
from custom_components.pecron_local.transport.tcp import TcpTransport
from custom_components.pecron_local.tsl import build_effective_controls
from helpers import (
    TEST_AUTH_KEY_B64,
    TEST_HOST,
    GatedAsyncio,
    get_entity,
    make_coordinator,
    setup_entry_with_platforms,
)

E1000_DATA = {
    "auth_key": TEST_AUTH_KEY_B64,
    "host": TEST_HOST,
    CONF_PRODUCT_KEY: "p11vxg",
}
E1000_URL = (
    "https://aiot-cdn.quectel.com/paas2/cdn/"
    "PECRON_E1000LFP_user_manual(100V~120V)_20240801.pdf"
)
CLOUD_DATA = {
    **E1000_DATA,
    CONF_DEVICE_KEY: "a1b2c3d4e5f6",
    CONF_REGION: "na",
}
# The forced-cloud route ("always cloud") is the explicit option; stored
# credentials alone enable the automatic fallback tested below.
CLOUD_OPTIONS = {CONF_ENUM_VIA_CLOUD: True}


class FakeCloudSession:
    """Minimal CloudSession stand-in (network boundary)."""

    def __init__(self) -> None:
        """Start with no token fetched and no invalidations."""
        self.invalidated = 0

    async def async_get_token(self, _hass: Any) -> str:
        """Return a static token."""
        return "tok"

    def invalidate_token(self) -> None:
        """Count rejected-token invalidations."""
        self.invalidated += 1


def _select(hass: HomeAssistant, key: str, **kwargs: Any) -> tuple[PecronSelect, Any]:
    """Build a real select entity for one key around a fresh coordinator."""
    coordinator, entry = make_coordinator(hass, **kwargs)
    description = next(d for d in SELECT_DESCRIPTIONS if d.key == key)
    return PecronSelect(coordinator, entry, description), coordinator


def test_options_current_option_and_data_point_id(hass: HomeAssistant) -> None:
    """Options follow the model; current_option decodes, optimistic wins."""
    coordinator, entry = make_coordinator(
        hass,
        data={CONF_PRODUCT_KEY: "p11vxg"},
        effective_controls=build_effective_controls({}, "p11vxg"),
    )
    description = next(
        d for d in SELECT_DESCRIPTIONS if d.key == "ac_charging_power"
    )
    entity = PecronSelect(coordinator, entry, description)

    assert entity.options == ["25%", "50%", "75%", "100%"]
    assert entity._data_point_id == 89  # E1000LFP override

    entity._optimistic = "50%"
    assert entity.current_option == "50%"
    entity._optimistic = None

    coordinator.data = None
    assert entity.current_option is None

    coordinator.data = {"ac_charging_power_ios": 2}
    assert entity.current_option == "75%"

    coordinator.data = {"ac_charging_power_ios": 99}
    assert entity.current_option is None

    coordinator.data = {"ac_charging_power_ios": "junk"}
    assert entity.current_option is None

    coordinator.data = {}
    assert entity.current_option is None

    # Unknown model: the canonical 10-step table and dp 50.
    fallback, _coordinator = _select(hass, "ac_charging_power")
    assert len(fallback.options) == 11
    assert fallback._data_point_id == 50


async def test_setup_filters_selects_per_model(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unknown models expose every select; the E1000LFP hides two."""
    entry, _factory = await setup_entry_with_platforms(
        hass, monkeypatch, read_results=[{"battery_percentage": 50}]
    )
    for key in (
        "ac_charging_power",
        "screen_brightness",
        "standby_timeout",
        "ac_output_voltage",
        "ac_output_frequency",
        "auto_off_timer",
    ):
        assert get_entity(hass, "select", entry.entry_id, key) is not None, key

    e1000_entry, _factory = await setup_entry_with_platforms(
        hass, monkeypatch, data=E1000_DATA, read_results=[{"battery_percentage": 50}]
    )
    registry = er.async_get(hass)
    for key in (
        "ac_charging_power",
        "screen_brightness",
        "standby_timeout",
        "auto_off_timer",
    ):
        assert get_entity(hass, "select", e1000_entry.entry_id, key) is not None, key
    for hidden in ("ac_output_voltage", "ac_output_frequency"):
        assert (
            registry.async_get_entity_id(
                "select", DOMAIN, f"{e1000_entry.entry_id}_{hidden}"
            )
            is None
        ), hidden


async def test_model_detection_reload_prunes_hidden_selects(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A model detected after setup removes its hidden select registry rows.

    Starts with no product key (full control set) so the two E1000LFP
    selects are registered, then feeds a poll that detects the model and
    schedules the reload: the reload's platform setup must prune the now
    unsupported keys instead of leaving restored zombies.
    """
    read = {"battery_percentage": 50}
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        read_results=[read, {**read, "device_manual": E1000_URL}],
    )
    for key in ("ac_output_voltage", "ac_output_frequency"):
        assert get_entity(hass, "select", entry.entry_id, key) is not None

    await entry.runtime_data.async_refresh()
    await hass.async_block_till_done()

    assert entry.data[CONF_PRODUCT_KEY] == "p11vxg"
    registry = er.async_get(hass)
    for hidden in ("ac_output_voltage", "ac_output_frequency"):
        assert (
            registry.async_get_entity_id(
                "select", DOMAIN, f"{entry.entry_id}_{hidden}"
            )
            is None
        ), hidden
    # The supported selects survive the model-change reload.
    assert get_entity(hass, "select", entry.entry_id, "ac_charging_power") is not None
    assert get_entity(hass, "select", entry.entry_id, "standby_timeout") is not None


async def test_local_write_optimistic_success(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A local ENUM write records the dp/id and confirms via read-back."""
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        read_results=[{"ac_charging_power_ios": 0}, {"ac_charging_power_ios": 5}],
    )
    transport = entry.runtime_data.active_transport
    entity = get_entity(hass, "select", entry.entry_id, "ac_charging_power")

    gated = GatedAsyncio()
    monkeypatch.setattr(select_mod, "asyncio", gated)

    await entity.async_select_option("50%")

    assert transport.writes == [(50, 5, "ENUM")]
    assert entity.current_option == "50%"  # optimistic while pending
    task = entity._verify_task
    assert task is not None and not task.done()

    gated.release()
    await task

    assert entity._optimistic is None
    assert entity.current_option == "50%"


async def test_local_verification_rejection_warns(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A device that ignores the write reverts and logs the warning."""
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        read_results=[{"ac_charging_power_ios": 0}, {"ac_charging_power_ios": 0}],
    )
    entity = get_entity(hass, "select", entry.entry_id, "ac_charging_power")

    gated = GatedAsyncio()
    monkeypatch.setattr(select_mod, "asyncio", gated)

    with caplog.at_level(logging.WARNING):
        await entity.async_select_option("50%")
        gated.release()
        await entity._verify_task

    assert entity._optimistic is None
    assert entity.current_option == "0%"
    assert "Device rejected ac_charging_power command (dp 50" in caplog.text


async def test_write_error_paths(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Invalid options, missing transports and transport errors stay translated."""
    entry, _factory = await setup_entry_with_platforms(
        hass, monkeypatch, read_results=[{"battery_percentage": 50}]
    )
    coordinator = entry.runtime_data
    transport = coordinator.active_transport
    entity = get_entity(hass, "select", entry.entry_id, "ac_charging_power")

    with pytest.raises(HomeAssistantError) as invalid:
        await entity.async_select_option("999%")
    assert invalid.value.translation_key == "invalid_option"

    coordinator.active_transport = None
    with pytest.raises(HomeAssistantError) as missing:
        await entity.async_select_option("50%")
    assert missing.value.translation_key == "no_transport"

    coordinator.active_transport = transport
    transport.write_error = TransportError("link gone")
    with pytest.raises(HomeAssistantError) as failed:
        await entity.async_select_option("50%")
    assert failed.value.translation_key == "write_failed"
    assert transport.writes == [(50, 5, "ENUM")]


async def test_cloud_write_success_uses_cloud_not_local(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cloud option writes via REST and confirms from the local read-back."""
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        data=CLOUD_DATA,
        options=CLOUD_OPTIONS,
        read_results=[{"ac_charging_power_ios": 0}, {"ac_charging_power_ios": 1}],
    )
    coordinator = entry.runtime_data
    coordinator.cloud_session = FakeCloudSession()
    cloud_write = AsyncMock(return_value=True)
    monkeypatch.setattr(coordinator_mod, "cloud_set_properties", cloud_write)
    transport = coordinator.active_transport
    entity = get_entity(hass, "select", entry.entry_id, "ac_charging_power")

    gated = GatedAsyncio()
    monkeypatch.setattr(select_mod, "asyncio", gated)

    await entity.async_select_option("50%")

    assert transport.writes == []  # never written locally
    assert cloud_write.await_args is not None
    assert cloud_write.await_args.args[-1] == {"ac_charging_power_ios": 1}
    assert entity.current_option == "50%"

    gated.release()
    await entity._verify_task
    assert entity.current_option == "50%"


async def test_cloud_write_failure_maps_to_cloud_write_failed(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rejected cloud write retries once, then raises the translated error."""
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        data=CLOUD_DATA,
        options=CLOUD_OPTIONS,
        read_results=[{"battery_percentage": 50}],
    )
    coordinator = entry.runtime_data
    session = FakeCloudSession()
    coordinator.cloud_session = session
    cloud_write = AsyncMock(return_value=False)
    monkeypatch.setattr(coordinator_mod, "cloud_set_properties", cloud_write)
    entity = get_entity(hass, "select", entry.entry_id, "ac_charging_power")

    with pytest.raises(HomeAssistantError) as exc_info:
        await entity.async_select_option("50%")

    assert exc_info.value.translation_key == "cloud_write_failed"
    assert cloud_write.await_args_list == [
        call(
            hass,
            "tok",
            "na",
            "p11vxg",
            "a1b2c3d4e5f6",
            {"ac_charging_power_ios": 1},
        ),
        call(
            hass,
            "tok",
            "na",
            "p11vxg",
            "a1b2c3d4e5f6",
            {"ac_charging_power_ios": 1},
        ),
    ]
    assert session.invalidated == 1
    assert entity._optimistic is None


async def test_cloud_verification_adopts_a_lagging_readback(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A cloud write that the device applies late is adopted, not reverted."""
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        data=CLOUD_DATA,
        options=CLOUD_OPTIONS,
        read_results=[
            {"ac_charging_power_ios": 0},
            {"ac_charging_power_ios": 0},
            {"ac_charging_power_ios": 1},
        ],
    )
    coordinator = entry.runtime_data
    coordinator.cloud_session = FakeCloudSession()
    monkeypatch.setattr(
        coordinator_mod, "cloud_set_properties", AsyncMock(return_value=True)
    )
    entity = get_entity(hass, "select", entry.entry_id, "ac_charging_power")

    gated = GatedAsyncio()
    monkeypatch.setattr(select_mod, "asyncio", gated)

    with caplog.at_level(logging.DEBUG):
        await entity.async_select_option("50%")
        gated.release()
        await entity._verify_task

    assert entity._optimistic is None
    assert entity.current_option == "50%"
    assert "Device rejected" not in caplog.text


async def test_cloud_verification_timeout_reverts_without_warning(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A cloud write never seen locally reverts silently after the window."""
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        data=CLOUD_DATA,
        options=CLOUD_OPTIONS,
        read_results=[{"ac_charging_power_ios": 0}, {"ac_charging_power_ios": 0}],
    )
    coordinator = entry.runtime_data
    coordinator.cloud_session = FakeCloudSession()
    monkeypatch.setattr(
        coordinator_mod, "cloud_set_properties", AsyncMock(return_value=True)
    )
    entity = get_entity(hass, "select", entry.entry_id, "ac_charging_power")

    gated = GatedAsyncio()
    monkeypatch.setattr(select_mod, "asyncio", gated)

    with caplog.at_level(logging.DEBUG):
        await entity.async_select_option("50%")
        gated.release()
        await entity._verify_task

    assert entity._optimistic is None
    assert entity.current_option == "25%"
    assert "Device rejected" not in caplog.text
    assert "not visible in the local read-back yet" in caplog.text


# --- automatic cloud fallback (local write rejected or unacknowledged) ---


async def test_local_ack_timeout_with_credentials_falls_back_to_cloud(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An unacknowledged local write is re-sent through the cloud."""
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        data=CLOUD_DATA,
        read_results=[{"ac_charging_power_ios": 0}, {"ac_charging_power_ios": 1}],
    )
    coordinator = entry.runtime_data
    coordinator.cloud_session = FakeCloudSession()
    cloud_write = AsyncMock(return_value=True)
    monkeypatch.setattr(coordinator_mod, "cloud_set_properties", cloud_write)
    transport = coordinator.active_transport
    transport.write_error = WriteAckTimeoutError("no ack")
    entity = get_entity(hass, "select", entry.entry_id, "ac_charging_power")

    gated = GatedAsyncio()
    monkeypatch.setattr(select_mod, "asyncio", gated)

    with caplog.at_level(logging.INFO):
        await entity.async_select_option("50%")

    assert transport.writes == [(89, 1, "ENUM")]
    assert cloud_write.await_args is not None
    assert cloud_write.await_args.args[-1] == {"ac_charging_power_ios": 1}
    assert "re-sending through the cloud route" in caplog.text

    gated.release()
    await entity._verify_task
    assert entity._optimistic is None
    assert entity.current_option == "50%"


async def test_no_echo_tentative_success_skips_cloud_fallback(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A no-echo shape-only confirmation is a delivered write, not a fallback.

    Credentials are stored, so a WriteAckTimeoutError would re-send the
    ENUM through the cloud and duplicate the command; the real transport's
    tentative acceptance must prevent that.
    """
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        data=CLOUD_DATA,
        read_results=[{"ac_charging_power_ios": 0}],
    )
    coordinator = entry.runtime_data
    coordinator.cloud_session = FakeCloudSession()
    assert coordinator.cloud_enum_available
    cloud_write = AsyncMock(return_value=True)
    monkeypatch.setattr(coordinator_mod, "cloud_set_properties", cloud_write)

    transport = TcpTransport(TEST_HOST, TEST_AUTH_KEY_B64)
    transport._encrypted = True
    transport._iv = b"0123456789abcdef"
    monkeypatch.setattr(transport, "_writer", MagicMock())
    monkeypatch.setattr(
        transport,
        "_recv_packet",
        AsyncMock(
            side_effect=[
                bytes(
                    unstuff_batch(
                        build_packet(
                            7,
                            CMD_WRITE_RESULT,
                            aes_encrypt(
                                transport.auth_key,
                                transport._iv,
                                encode_num_item(1, 0),
                            ),
                        )
                    )
                ),
                TimeoutError,
            ]
        ),
    )
    monkeypatch.setattr(transport, "_send_raw", AsyncMock())
    coordinator.active_transport = transport
    entity = get_entity(hass, "select", entry.entry_id, "ac_charging_power")

    with caplog.at_level(logging.WARNING):
        via_cloud = await entity._async_deliver_write(1)

    assert via_cloud is False
    cloud_write.assert_not_awaited()
    assert "does not echo pktIDs" in caplog.text
    assert transport._write_pid_echo_seen is False


async def test_local_rejection_with_credentials_falls_back_to_cloud(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A device-rejected local write is re-sent through the cloud."""
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        data=CLOUD_DATA,
        read_results=[{"ac_charging_power_ios": 0}, {"ac_charging_power_ios": 1}],
    )
    coordinator = entry.runtime_data
    coordinator.cloud_session = FakeCloudSession()
    cloud_write = AsyncMock(return_value=True)
    monkeypatch.setattr(coordinator_mod, "cloud_set_properties", cloud_write)
    transport = coordinator.active_transport
    transport.write_error = WriteRejectedError("nope")
    entity = get_entity(hass, "select", entry.entry_id, "ac_charging_power")

    gated = GatedAsyncio()
    monkeypatch.setattr(select_mod, "asyncio", gated)

    with caplog.at_level(logging.INFO):
        await entity.async_select_option("50%")

    assert transport.writes == [(89, 1, "ENUM")]
    assert cloud_write.await_count == 1
    assert "rejected by the device" in caplog.text

    gated.release()
    await entity._verify_task
    assert entity.current_option == "50%"


async def test_local_ack_timeout_without_credentials_verifies_locally(
    hass: HomeAssistant,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """No cloud session: an unanswered write is verified by local read-back."""
    entry, _factory = await setup_entry_with_platforms(
        hass,
        monkeypatch,
        data=E1000_DATA,
        read_results=[{"ac_charging_power_ios": 0}, {"ac_charging_power_ios": 1}],
    )
    transport = entry.runtime_data.active_transport
    transport.write_error = WriteAckTimeoutError("no ack")
    entity = get_entity(hass, "select", entry.entry_id, "ac_charging_power")

    gated = GatedAsyncio()
    monkeypatch.setattr(select_mod, "asyncio", gated)

    with caplog.at_level(logging.INFO):
        await entity.async_select_option("50%")

    assert transport.writes == [(89, 1, "ENUM")]
    assert "no cloud session stored" in caplog.text
    assert entity.current_option == "50%"  # optimistic while verifying

    gated.release()
    await entity._verify_task
    assert entity._optimistic is None
    assert entity.current_option == "50%"  # read-back confirmed it


async def test_local_rejection_without_credentials_raises(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No cloud session: a device rejection maps to write_failed."""
    entry, _factory = await setup_entry_with_platforms(
        hass, monkeypatch, data=E1000_DATA, read_results=[{"battery_percentage": 50}]
    )
    transport = entry.runtime_data.active_transport
    transport.write_error = WriteRejectedError("nope")
    entity = get_entity(hass, "select", entry.entry_id, "ac_charging_power")

    with pytest.raises(HomeAssistantError) as exc_info:
        await entity.async_select_option("50%")

    assert exc_info.value.translation_key == "write_failed"
    assert transport.writes == [(89, 1, "ENUM")]
    assert entity._optimistic is None


async def test_local_link_failure_does_not_use_cloud_fallback(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A plain transport failure keeps the local write_failed mapping."""
    entry, _factory = await setup_entry_with_platforms(
        hass, monkeypatch, data=CLOUD_DATA, read_results=[{"battery_percentage": 50}]
    )
    coordinator = entry.runtime_data
    coordinator.cloud_session = FakeCloudSession()
    cloud_write = AsyncMock(return_value=True)
    monkeypatch.setattr(coordinator_mod, "cloud_set_properties", cloud_write)
    transport = coordinator.active_transport
    transport.write_error = TransportError("link gone")
    entity = get_entity(hass, "select", entry.entry_id, "ac_charging_power")

    with pytest.raises(HomeAssistantError) as exc_info:
        await entity.async_select_option("50%")

    assert exc_info.value.translation_key == "write_failed"
    assert cloud_write.await_count == 0


async def test_cloud_fallback_failure_maps_to_cloud_write_failed(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rejected local write whose cloud fallback fails stays translated."""
    entry, _factory = await setup_entry_with_platforms(
        hass, monkeypatch, data=CLOUD_DATA, read_results=[{"battery_percentage": 50}]
    )
    coordinator = entry.runtime_data
    coordinator.cloud_session = FakeCloudSession()
    monkeypatch.setattr(
        coordinator_mod, "cloud_set_properties", AsyncMock(return_value=False)
    )
    transport = coordinator.active_transport
    transport.write_error = WriteRejectedError("nope")
    entity = get_entity(hass, "select", entry.entry_id, "ac_charging_power")

    with pytest.raises(HomeAssistantError) as exc_info:
        await entity.async_select_option("50%")

    assert exc_info.value.translation_key == "cloud_write_failed"
    assert entity._optimistic is None
