"""Diagnostics support for Pecron Local."""

from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.redact import REDACTED, async_redact_data

from .const import (
    CONF_AUTH_KEY,
    CONF_DEVICE_KEY,
    CONF_EMAIL,
    CONF_EXTERNAL_BATTERY_ENABLED,
    CONF_EXTERNAL_BATTERY_POWER_ENTITY,
    CONF_EXTERNAL_BATTERY_SOC_ENTITY,
    CONF_HOST,
    CONF_MAC,
    CONF_PASSWORD,
)
from .coordinator import PecronConfigEntry, PecronCoordinator

TO_REDACT = {
    CONF_AUTH_KEY,
    CONF_DEVICE_KEY,
    CONF_EMAIL,
    CONF_EXTERNAL_BATTERY_POWER_ENTITY,
    CONF_EXTERNAL_BATTERY_SOC_ENTITY,
    CONF_HOST,
    CONF_MAC,
    CONF_PASSWORD,
    # Raw telemetry keys surfaced in coordinator_data (compute() preserves
    # the cache verbatim): the product-manual URL from dp 52, and the
    # linked source-entity ids mirrored into the external-battery block.
    "device_manual",
    "power_entity",
    "soc_entity",
}


def _redacted_error_text(text: str, entry: PecronConfigEntry) -> str:
    """Mask stored secret values embedded in a free-form error message.

    ``async_redact_data`` masks whole values under known keys only; a
    transport error rewrites those values into prose (``10.0.0.1:6607``,
    an auth key), so the stored secret strings are replaced explicitly.
    """
    redacted = text
    for container in (entry.data, entry.options):
        for key, value in container.items():
            if key in TO_REDACT and isinstance(value, str) and value:
                redacted = redacted.replace(value, REDACTED)
    return redacted


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: PecronConfigEntry
) -> dict[str, Any]:
    """Return diagnostics for a config entry.

    HA's diagnostics handler does not check the config entry state, and
    ``runtime_data`` is absent while a setup is retrying/failed or after
    an unload, so a not-loaded entry returns a minimal redacted payload
    instead of raising.
    """
    config_entry = async_redact_data(dict(entry.data), TO_REDACT)
    options = async_redact_data(dict(entry.options), TO_REDACT)
    coordinator: PecronCoordinator | None = getattr(entry, "runtime_data", None)
    if coordinator is None:
        return {
            "loaded": False,
            "config_entry": config_entry,
            "options": options,
        }
    return {
        "loaded": True,
        "config_entry": config_entry,
        "options": options,
        "coordinator_data": async_redact_data(coordinator.data, TO_REDACT),
        "active_transport": (
            type(coordinator.active_transport).__name__
            if coordinator.active_transport
            else None
        ),
        "link_quality_percent": coordinator.link_quality,
        "signal_strength_dbm": coordinator.signal_strength,
        "last_error": (
            _redacted_error_text(str(coordinator.last_exception), entry)
            if coordinator.last_exception is not None
            else None
        ),
        "last_update_success": coordinator.last_update_success,
        "update_interval": (
            coordinator.update_interval.total_seconds()
            if coordinator.update_interval
            else None
        ),
        "efficiency_floor_pct": coordinator.efficiency_floor_pct,
        "external_battery": async_redact_data(
            {
                "enabled": bool(entry.options.get(CONF_EXTERNAL_BATTERY_ENABLED)),
                "power_entity": entry.options.get(CONF_EXTERNAL_BATTERY_POWER_ENTITY),
                "soc_entity": entry.options.get(CONF_EXTERNAL_BATTERY_SOC_ENTITY),
                "last_power_w": coordinator.external_battery_power,
                "last_soc": coordinator.external_battery_soc,
            },
            TO_REDACT,
        ),
    }
