"""Tests for analytics.py merge semantics and zero-frame suppression.

These encode the validated merge and publish behavior that pecron_local must
match:

- fresh readings always update the cache, including legitimate zeros
  (component powers, current, temperatures, SoC, device status) -- only
  ``voltage`` (never 0 V on a live bus) and the aggregate/remaining fields
  (zeros rejected in HOST-shape packets only) are guarded;
- BOOL fields always propagate; pack lists always replace;
- local fix-ups: battery_percentage mirrors the host %, pack battery/status
  swap (both directions);
- the shutdown-window zero-frame is detected on the raw read.
"""

from custom_components.pecron_local.analytics import (
    is_shutdown_zero_frame,
    merge_into_cache,
)

META_IN = "total_input_accepted"
META_OUT = "total_output_accepted"


def host_packet(battery=87, voltage=12.5, current=-10.0, temp=25, status=0):
    """Build a HOST-shape packet fragment."""
    return {
        "host_packet_data_jdb": {
            "host_packet_electric_percentage": battery,
            "host_packet_voltage": voltage,
            "host_packet_current": current,
            "host_packet_temp": temp,
            "host_packet_status": status,
        }
    }


# --- Legitimate zeros must overwrite cached non-zero values (C1 fix) ---


def test_merge_ac_output_power_zero_overwrites() -> None:
    """A zero AC output power is a fresh reading, not a placeholder."""
    cache = {"ac_data_output_hm": {"ac_output_power": 500.0}}
    merged, _ = merge_into_cache(cache, {"ac_data_output_hm": {"ac_output_power": 0}})
    assert merged["ac_data_output_hm"]["ac_output_power"] == 0


def test_merge_dc_input_power_zero_overwrites() -> None:
    """A zero DC input power overwrites the cached value."""
    cache = {"dc_data_input_hm": {"dc_input_power": 120.0}}
    merged, _ = merge_into_cache(cache, {"dc_data_input_hm": {"dc_input_power": 0}})
    assert merged["dc_data_input_hm"]["dc_input_power"] == 0


def test_merge_current_zero_overwrites() -> None:
    """A zero current overwrites the cached value."""
    merged, _ = merge_into_cache({"current": -20.0}, {"current": 0})
    assert merged["current"] == 0


def test_merge_temperature_zero_overwrites() -> None:
    """A zero temperature overwrites the cached value."""
    merged, _ = merge_into_cache({"temperature": 25}, {"temperature": 0})
    assert merged["temperature"] == 0


def test_merge_device_status_zero_overwrites() -> None:
    """A zero device status overwrites the cached value."""
    merged, _ = merge_into_cache({"device_status_hm": 3}, {"device_status_hm": 0})
    assert merged["device_status_hm"] == 0


def test_merge_soc_zero_overwrites_without_host() -> None:
    """A standalone SoC zero overwrites without a host packet."""
    merged, _ = merge_into_cache({"battery_percentage": 87}, {"battery_percentage": 0})
    assert merged["battery_percentage"] == 0


def test_merge_control_values_update() -> None:
    """Control values propagate on change."""
    merged, _ = merge_into_cache(
        {"ac_charging_power_ios": 0}, {"ac_charging_power_ios": 3}
    )
    assert merged["ac_charging_power_ios"] == 3


# --- Placeholder guards match the validated behavior exactly ---


def test_merge_voltage_zero_rejected() -> None:
    """A zero voltage never overwrites a cached live reading."""
    merged, _ = merge_into_cache({"voltage": 12.5}, {"voltage": 0})
    assert merged["voltage"] == 12.5


def test_merge_voltage_real_value_accepted() -> None:
    """A real voltage reading overwrites the cache."""
    merged, _ = merge_into_cache({"voltage": 12.5}, {"voltage": 13.2})
    assert merged["voltage"] == 13.2


def test_merge_voltage_zero_accepted_when_no_cached_value() -> None:
    """A zero voltage never enters an empty cache either."""
    merged, _ = merge_into_cache({}, {"voltage": 0})
    assert "voltage" not in merged


def test_merge_nested_host_voltage_zero_rejected() -> None:
    """The nested host-packet voltage follows the same guard."""
    merged, _ = merge_into_cache(
        {"host_packet_data_jdb": {"host_packet_voltage": 12.5}},
        {"host_packet_data_jdb": {"host_packet_voltage": 0.0}},
    )
    assert merged["host_packet_data_jdb"]["host_packet_voltage"] == 12.5


def test_merge_host_shape_totals_zero_rejected() -> None:
    """HOST-shape zero totals are placeholders and keep the cache."""
    cache = {"total_input_power": 500, "total_output_power": 300, "remain_time": 60}
    kv = dict(host_packet(), total_input_power=0, total_output_power=0, remain_time=0)
    merged, meta = merge_into_cache(cache, kv)
    assert merged["total_input_power"] == 500
    assert merged["total_output_power"] == 300
    assert merged["remain_time"] == 60
    assert not meta[META_IN]
    assert not meta[META_OUT]


def test_merge_overall_shape_totals_zero_accepted() -> None:
    """An overall-shape zero total is a genuine reading."""
    kv = {"total_input_power": 0, "total_output_power": 0, "remain_time": 0}
    merged, meta = merge_into_cache({"total_input_power": 500}, kv)
    assert merged["total_input_power"] == 0
    assert merged["remain_time"] == 0
    assert meta[META_IN]


def test_merge_host_shape_nonzero_totals_accepted() -> None:
    """HOST-shape non-zero totals are accepted and flagged."""
    kv = dict(host_packet(), total_input_power=200)
    merged, meta = merge_into_cache({}, kv)
    assert merged["total_input_power"] == 200
    assert meta[META_IN]


def test_merge_none_values_skipped() -> None:
    """None reads are skipped, keeping the cached value."""
    merged, _ = merge_into_cache({"voltage": 12.5}, {"voltage": None})
    assert merged["voltage"] == 12.5


def test_merge_bool_false_propagates() -> None:
    """BOOL False propagates (it is a real state, not a placeholder)."""
    merged, _ = merge_into_cache({"ac_switch_hm": True}, {"ac_switch_hm": False})
    assert merged["ac_switch_hm"] is False


def test_merge_bool_field_zero_propagates() -> None:
    """A BOOL-typed field carrying 0 propagates."""
    merged, _ = merge_into_cache({"ups_status_hm": True}, {"ups_status_hm": 0})
    assert merged["ups_status_hm"] == 0


def test_merge_pack_list_replaces_cache() -> None:
    """Pack lists always replace the cached list."""
    cache = {"charging_pack_data_jdb": [{"charging_pack_battery": 50}]}
    merged, _ = merge_into_cache(cache, {"charging_pack_data_jdb": []})
    assert merged["charging_pack_data_jdb"] == []


def test_merge_meta_flags_set_on_fresh_totals() -> None:
    """Fresh totals set both acceptance flags."""
    _, meta = merge_into_cache({}, {"total_input_power": 300, "total_output_power": 100})
    assert meta[META_IN]
    assert meta[META_OUT]


# --- Per-packet fix-ups ---


def test_local_fixup_battery_percentage_mirrors_host_when_zero() -> None:
    """A zero top-level SoC mirrors a positive host-packet percentage."""
    kv = dict(host_packet(battery=87), battery_percentage=0)
    merged, _ = merge_into_cache({}, kv)
    assert merged["battery_percentage"] == 87


def test_local_fixup_battery_percentage_zero_stays_without_host() -> None:
    """Without a host percentage the zero stays untouched."""
    merged, _ = merge_into_cache({}, {"battery_percentage": 0})
    assert merged["battery_percentage"] == 0


def test_local_fixup_pack_swap_battery_zero() -> None:
    """Battery 0 + status in 5..100 is the swapped order."""
    kv = {"charging_pack_data_jdb": [
        {"charging_pack_battery": 0, "charging_pack_status": 63}
    ]}
    merged, _ = merge_into_cache({}, kv)
    pack = merged["charging_pack_data_jdb"][0]
    assert pack["charging_pack_battery"] == 63
    assert pack["charging_pack_status"] == 0


def test_local_fixup_pack_swap_status_zero() -> None:
    """Status 0 + battery in 5..100 is the swapped order (other direction)."""
    kv = {"charging_pack_data_jdb": [
        {"charging_pack_battery": 63, "charging_pack_status": 0}
    ]}
    merged, _ = merge_into_cache({}, kv)
    pack = merged["charging_pack_data_jdb"][0]
    assert pack["charging_pack_battery"] == 0
    assert pack["charging_pack_status"] == 63


def test_local_fixup_pack_no_swap_for_normal_values() -> None:
    """Normal pack values pass through untouched."""
    kv = {"charging_pack_data_jdb": [
        {"charging_pack_battery": 87, "charging_pack_status": 1}
    ]}
    merged, _ = merge_into_cache({}, kv)
    pack = merged["charging_pack_data_jdb"][0]
    assert pack["charging_pack_battery"] == 87
    assert pack["charging_pack_status"] == 1


# --- the shutdown-window zero-frame is suppressed ---


def test_shutdown_zero_frame_detected() -> None:
    """Fresh 0% with zeroed power and remain time is the shutdown frame."""
    kv = {
        "battery_percentage": 0,
        "total_input_power": 0,
        "total_output_power": 0,
        "remain_time": 0,
    }
    assert is_shutdown_zero_frame(kv)


def test_shutdown_missing_remain_counts_as_zero() -> None:
    """A missing remain time counts as zero."""
    kv = {"battery_percentage": 0, "total_input_power": 0, "total_output_power": 0}
    assert is_shutdown_zero_frame(kv)


def test_shutdown_host_soc_prevents_suppression() -> None:
    """A positive host SoC prevents suppression."""
    kv = dict(
        host_packet(battery=5),
        battery_percentage=0,
        total_input_power=0,
        total_output_power=0,
        remain_time=0,
    )
    assert not is_shutdown_zero_frame(kv)


def test_shutdown_component_power_prevents_suppression() -> None:
    """AC component power prevents suppression."""
    kv = {
        "battery_percentage": 0,
        "total_input_power": 0,
        "total_output_power": 0,
        "remain_time": 0,
        "ac_data_output_hm": {"ac_output_power": 120},
    }
    assert not is_shutdown_zero_frame(kv)


def test_shutdown_dc_component_power_prevents_suppression() -> None:
    """DC component power prevents suppression."""
    kv = {
        "battery_percentage": 0,
        "total_input_power": 0,
        "total_output_power": 0,
        "remain_time": 0,
        "dc_data_input_hm": {"dc_input_power": 60},
    }
    assert not is_shutdown_zero_frame(kv)


def test_shutdown_sentinel_remain_prevents_suppression() -> None:
    """The 65535 sentinel is not a zero remain time."""
    kv = {
        "battery_percentage": 0,
        "total_input_power": 0,
        "total_output_power": 0,
        "remain_time": 65535,
    }
    assert not is_shutdown_zero_frame(kv)


def test_shutdown_missing_battery_prevents_suppression() -> None:
    """Without a battery reading the frame is not a shutdown zero-frame."""
    kv = {"total_input_power": 0, "total_output_power": 0, "remain_time": 0}
    assert not is_shutdown_zero_frame(kv)


def test_shutdown_nonzero_totals_prevent_suppression() -> None:
    """Non-zero totals prevent suppression."""
    kv = {
        "battery_percentage": 0,
        "total_input_power": 100,
        "total_output_power": 0,
        "remain_time": 0,
    }
    assert not is_shutdown_zero_frame(kv)


# --- Pack fix-up input hygiene ---


def test_local_fixup_skips_non_dict_and_non_numeric_packs() -> None:
    """Junk pack entries never raise or get rewritten."""
    kv = {
        "charging_pack_data_jdb": [
            42,
            {"charging_pack_battery": "not-a-number", "charging_pack_status": "?"},
            {"charging_pack_battery": 0, "charging_pack_status": 63},
        ]
    }

    merged, _meta = merge_into_cache({}, kv)

    packs = merged["charging_pack_data_jdb"]
    assert packs[0] == 42
    assert packs[1]["charging_pack_battery"] == "not-a-number"
    assert packs[2]["charging_pack_battery"] == 63
    assert packs[2]["charging_pack_status"] == 0
