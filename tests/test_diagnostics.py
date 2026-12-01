"""Diagnostics tests: loaded vs not-loaded payloads and redaction."""

import json

from homeassistant.core import HomeAssistant
from homeassistant.helpers.redact import REDACTED

from custom_components.pecron_local.const import (
    CONF_AUTH_KEY,
    CONF_DEVICE_KEY,
    CONF_EMAIL,
    CONF_EXTERNAL_BATTERY_POWER_ENTITY,
    CONF_HOST,
    CONF_MAC,
    CONF_PASSWORD,
)
from custom_components.pecron_local.coordinator import PecronCoordinator
from custom_components.pecron_local.diagnostics import (
    async_get_config_entry_diagnostics,
)
from helpers import ADDRESS, TEST_HOST, FakeTransport, make_entry

SECRETS = {
    CONF_AUTH_KEY: "c2VjcmV0LWF1dGgta2V5",
    CONF_HOST: TEST_HOST,
    CONF_MAC: ADDRESS,
    CONF_DEVICE_KEY: "a1b2c3d4e5f6",
    CONF_EMAIL: "user@example.com",
    CONF_PASSWORD: "hunter2",
}


async def test_diagnostics_loaded_redacts_every_secret(
    hass: HomeAssistant,
) -> None:
    """A loaded entry reports state with credentials and ids redacted."""
    entry = make_entry(
        hass,
        data=dict(SECRETS),
        options={CONF_EXTERNAL_BATTERY_POWER_ENTITY: "sensor.ext_power"},
    )
    coordinator = PecronCoordinator(hass, entry, [FakeTransport()])
    coordinator.data = {
        "battery_percentage": 87,
        "device_manual": "https://cdn.example/PECRON_E1000LFP.pdf",
        "auth_key": "leaked?",
    }
    entry.runtime_data = coordinator

    diagnostics = await async_get_config_entry_diagnostics(hass, entry)

    assert diagnostics["loaded"] is True
    assert diagnostics["config_entry"][CONF_AUTH_KEY] == REDACTED
    assert diagnostics["config_entry"][CONF_EMAIL] == REDACTED
    assert diagnostics["config_entry"][CONF_PASSWORD] == REDACTED
    assert diagnostics["config_entry"][CONF_MAC] == REDACTED
    assert diagnostics["config_entry"][CONF_HOST] == REDACTED
    assert diagnostics["config_entry"][CONF_DEVICE_KEY] == REDACTED
    assert diagnostics["options"][CONF_EXTERNAL_BATTERY_POWER_ENTITY] == REDACTED
    assert diagnostics["coordinator_data"]["device_manual"] == REDACTED
    assert diagnostics["coordinator_data"]["battery_percentage"] == 87
    assert diagnostics["last_error"] is None
    assert diagnostics["last_update_success"] is True
    assert diagnostics["external_battery"]["enabled"] is False

    dumped = json.dumps(diagnostics)
    for secret in (
        SECRETS[CONF_AUTH_KEY],
        SECRETS[CONF_DEVICE_KEY],
        SECRETS[CONF_EMAIL],
        SECRETS[CONF_PASSWORD],
        ADDRESS,
        TEST_HOST,
        "sensor.ext_power",
        "PECRON_E1000LFP",
    ):
        assert secret not in dumped


async def test_diagnostics_last_error_is_redacted(hass: HomeAssistant) -> None:
    """The serialized last transport error masks every stored secret value."""
    entry = make_entry(hass, data=dict(SECRETS))
    coordinator = PecronCoordinator(hass, entry, [FakeTransport()])
    coordinator.data = {}
    coordinator.last_exception = RuntimeError(
        f"All transports failed — {SECRETS[CONF_HOST]}:6607 rejected "
        f"{SECRETS[CONF_AUTH_KEY]} for {SECRETS[CONF_MAC]}"
    )
    entry.runtime_data = coordinator

    diagnostics = await async_get_config_entry_diagnostics(hass, entry)

    assert isinstance(diagnostics["last_error"], str)
    dumped = json.dumps(diagnostics)
    for secret in (
        SECRETS[CONF_HOST],
        SECRETS[CONF_AUTH_KEY],
        SECRETS[CONF_MAC],
    ):
        assert secret not in dumped
    assert REDACTED in diagnostics["last_error"]


async def test_diagnostics_not_loaded_returns_minimal_redacted_payload(
    hass: HomeAssistant,
) -> None:
    """An unloaded/failed entry returns entry data only, never raising."""
    entry = make_entry(
        hass,
        data=dict(SECRETS),
        options={CONF_EXTERNAL_BATTERY_POWER_ENTITY: "sensor.ext_power"},
    )

    diagnostics = await async_get_config_entry_diagnostics(hass, entry)

    assert diagnostics["loaded"] is False
    assert diagnostics["config_entry"][CONF_AUTH_KEY] == REDACTED
    assert diagnostics["options"][CONF_EXTERNAL_BATTERY_POWER_ENTITY] == REDACTED
    assert "coordinator_data" not in diagnostics
