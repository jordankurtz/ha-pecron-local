"""Coherence: every entity key resolves in the data layer and strings.

Regression guard for two failure classes seen live:

- Switch state reads use strict ``SENSOR_FIELDS[key]`` access -- an
  entity key missing from SENSOR_FIELDS raises KeyError and the switch
  shows unavailable ("Auto Screen Light" after the canonical-key
  refactor dropped the dissolved _SWITCH_FIELD_MAP paths).
- HA names entities via ``translation_key`` only; a description without
  one registers unnamed and receives a generic numeric entity_id.

The sweeps run against the real description lists and the real platform
setup (including the per-pack f-string entities), never source text.
"""

import json
from pathlib import Path
from typing import Any

from homeassistant.core import HomeAssistant

from custom_components.pecron_local import (
    binary_sensor as binary_sensor_mod,
    select as select_mod,
    sensor as sensor_mod,
    switch as switch_mod,
)
from custom_components.pecron_local.analytics import compute, with_diagnostics
from custom_components.pecron_local.const import (
    CONF_AUTH_KEY,
    CONF_EXTERNAL_BATTERY_ENABLED,
    CONF_HOST,
    CONF_MAC,
    SENSOR_FIELDS,
)
from helpers import ADDRESS, TEST_AUTH_KEY_B64, TEST_HOST, make_coordinator

COMPONENT_DIR = (
    Path(__file__).resolve().parents[1] / "custom_components" / "pecron_local"
)

STRINGS = json.loads((COMPONENT_DIR / "strings.json").read_text(encoding="utf-8"))

DESCRIPTION_SETS: dict[str, list[Any]] = {
    "sensor": sensor_mod.ALL_SENSOR_DESCRIPTIONS + sensor_mod.DIAGNOSTIC_SENSORS,
    "binary_sensor": binary_sensor_mod.BINARY_SENSOR_DESCRIPTIONS,
    "switch": switch_mod.SWITCH_DESCRIPTIONS,
    "select": select_mod.SELECT_DESCRIPTIONS,
}


def _strings_for(platform: str) -> dict:
    """The strings.json entity block for one platform."""
    return STRINGS["entity"][platform]


def test_every_description_has_canonical_translation_key() -> None:
    """translation_key == key and exists in strings.json for the platform."""
    for platform, descriptions in DESCRIPTION_SETS.items():
        for desc in descriptions:
            assert desc.translation_key == desc.key, platform
            assert desc.translation_key in _strings_for(platform), (
                f"{platform}: translation_key {desc.translation_key!r} missing "
                "from strings.json"
            )


def test_switch_keys_use_strict_sensor_fields_lookup() -> None:
    """Switch state reads use SENSOR_FIELDS[key]: missing keys break them."""
    for desc in switch_mod.SWITCH_DESCRIPTIONS:
        assert desc.key in SENSOR_FIELDS, (
            f"switch key {desc.key!r} missing from SENSOR_FIELDS -- "
            "_switch_state raises KeyError and the entity goes unavailable"
        )


def test_sensor_and_binary_keys_resolve_in_data_layer() -> None:
    """Sensor/binary keys resolve in SENSOR_FIELDS or analytics output."""
    analytics_keys = set(with_diagnostics(compute({}, None), 100, None))
    for platform in ("sensor", "binary_sensor"):
        for desc in DESCRIPTION_SETS[platform]:
            assert desc.key in SENSOR_FIELDS or desc.key in analytics_keys, (
                f"{platform}: key {desc.key!r} resolves neither in "
                "SENSOR_FIELDS nor in an analytics-injected cache key"
            )


async def test_platform_setup_entities_are_translated(hass: HomeAssistant) -> None:
    """Every entity the platforms create (packs included) has strings copy."""
    coordinator, entry = make_coordinator(
        hass,
        data={
            CONF_AUTH_KEY: TEST_AUTH_KEY_B64,
            CONF_HOST: TEST_HOST,
            CONF_MAC: ADDRESS,
        },
        options={CONF_EXTERNAL_BATTERY_ENABLED: True},
    )
    coordinator.data = {
        "charging_pack_data_jdb": [{"charging_pack_status": 0}],
    }
    entry.runtime_data = coordinator

    for platform, module in (
        ("sensor", sensor_mod),
        ("binary_sensor", binary_sensor_mod),
        ("switch", switch_mod),
        ("select", select_mod),
    ):
        captured: list[Any] = []
        await module.async_setup_entry(hass, entry, captured.extend)
        assert captured, platform
        for entity in captured:
            desc = entity.entity_description
            assert desc.translation_key in _strings_for(platform), (
                f"{platform}: {desc.key!r} -> {desc.translation_key!r} "
                "missing from strings.json"
            )
            # Pack entities share one translation key across their indexes;
            # every other description names the entity with its own key.
            if not desc.key.startswith("pack_"):
                assert desc.translation_key == desc.key, platform
