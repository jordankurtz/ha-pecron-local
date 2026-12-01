"""Tests for analytics.py compute() derived-math parity with validated behavior."""

from custom_components.pecron_local.analytics import compute, is_on, with_diagnostics

META_IN = "total_input_accepted"
META_OUT = "total_output_accepted"

META_FRESH = {META_IN: True, META_OUT: True}
META_STALE = {META_IN: False, META_OUT: False}


def cache(
    voltage=12.5,
    current=-20.0,
    soc=87,
    ac_in=0.0,
    dc_in=0.0,
    ac_out=300.0,
    dc_out=0.0,
    total_in=None,
    total_out=None,
    packs=None,
    add_bat=None,
    device_status=None,
    ups_mode=None,
    remain_time=None,
):
    """Build a plugin-shaped cache dict for compute() input."""
    c = {
        "voltage": voltage,
        "current": current,
        "battery_percentage": soc,
        "ac_data_input_hm": {"ac_power": ac_in},
        "dc_data_input_hm": {"dc_input_power": dc_in},
        "ac_data_output_hm": {"ac_output_power": ac_out},
        "dc_data_output_hm": {"dc_output_power": dc_out},
    }
    if total_in is not None:
        c["total_input_power"] = total_in
    if total_out is not None:
        c["total_output_power"] = total_out
    if packs is not None:
        c["charging_pack_data_jdb"] = packs
    if add_bat is not None:
        c["add_bat_status_hm"] = add_bat
    if device_status is not None:
        c["device_status_hm"] = device_status
    if ups_mode is not None:
        c["ups_status_hm"] = ups_mode
    if remain_time is not None:
        c["remain_time"] = remain_time
    return c


# Standalone re-aggregation parity: standalone re-aggregation vs fill-once for expansion
# packs. "Expansion pack attached" is the device's own dp-39 flag
# (add_bat_status_hm), NOT charging_pack_data_jdb slot occupancy: the
# E1000LFP reports internal pack slots with status 0 ("no charge"), not 4
# ("no connection"), so a slot-presence test misclassified it as a pack
# device and left stale totals after AC unplug.


def test_standalone_reaggregates_when_total_stale() -> None:
    """Frozen top-level totals re-aggregate from components when stale."""
    # Top-level total frozen at 1329W while components read zero.
    c = cache(
        total_in=1329.0, total_out=500.0,
        ac_in=0.0, dc_in=0.0, ac_out=0.0, dc_out=0.0,
    )
    data = compute(c, dict(META_STALE))
    assert data["total_input_power"] == 0.0
    assert data["total_output_power"] == 0.0


def test_standalone_respects_fresh_top_level() -> None:
    """A freshly accepted top-level total wins over the component sum."""
    c = cache(total_in=200.0, ac_in=100.0, dc_in=50.0)
    data = compute(c, dict(META_FRESH))
    assert data["total_input_power"] == 200.0


def test_standalone_reaggregates_from_components() -> None:
    """Stale totals are repaired by summing the component readings."""
    c = cache(ac_in=100.0, dc_in=50.0, ac_out=120.0, dc_out=30.0)
    data = compute(c, dict(META_STALE))
    assert data["total_input_power"] == 150.0
    assert data["total_output_power"] == 150.0


def test_meta_none_keeps_cached_total() -> None:
    """Without a fresh packet (meta None) the cached total is kept."""
    c = cache(total_in=200.0, ac_in=0.0, dc_in=0.0)
    data = compute(c, None)
    assert data["total_input_power"] == 200.0


def test_fill_once_when_never_seen() -> None:
    """A missing top-level total is filled from the component sum."""
    c = cache(ac_in=100.0, dc_in=50.0)
    data = compute(c, dict(META_STALE))
    assert data["total_input_power"] == 150.0


def test_missing_components_leave_total_unknown() -> None:
    """No totals and no components stays None instead of fabricating 0."""
    c = {"voltage": 12.5, "current": -1.0}
    data = compute(c, dict(META_STALE))
    assert data["total_input_power"] is None


def test_expansion_pack_keeps_fill_once_total() -> None:
    """An attached expansion pack keeps the fill-once top-level reading."""
    packs = [{"charging_pack_battery": 87, "charging_pack_status": 1}]
    c = cache(total_in=500.0, ac_in=100.0, dc_in=50.0, packs=packs, add_bat=True)
    data = compute(c, dict(META_STALE))
    assert data["total_input_power"] == 500.0


def test_expansion_pack_cloud_on_string_keeps_fill_once_total() -> None:
    """Cloud-shaped "ON" also counts as an attached expansion pack."""
    c = cache(total_in=500.0, ac_in=100.0, dc_in=50.0, add_bat="ON")
    data = compute(c, dict(META_STALE))
    assert data["total_input_power"] == 500.0


def test_internal_pack_slots_are_standalone() -> None:
    """E1000LFP internal slots (status 0, battery 4) are not expansion packs.

    Live local sample: two slots with charging_pack_status 0 ("no charge")
    and charging_pack_battery 4 while add_bat_status_hm is false. The old
    slot-presence test counted them as occupied and skipped the stale-total
    repair (the reported wasted_power/device_status hang).
    """
    packs = [
        {
            "charging_pack_num": 0,
            "charging_pack_battery": 4,
            "charging_pack_voltage": 0,
            "charging_pack_current": 0,
            "charging_pack_temp": 0,
            "charging_pack_status": 0,
        },
        {
            "charging_pack_num": 0,
            "charging_pack_battery": 4,
            "charging_pack_voltage": 0,
            "charging_pack_current": 0,
            "charging_pack_temp": 0,
            "charging_pack_status": 0,
        },
    ]
    c = cache(
        total_in=500.0, ac_in=100.0, dc_in=50.0, packs=packs, add_bat=False
    )
    data = compute(c, dict(META_STALE))
    assert data["total_input_power"] == 150.0


def test_charging_slot_without_expansion_flag_is_standalone() -> None:
    """Slot occupancy alone never disables the stale-total repair."""
    packs = [{"charging_pack_battery": 87, "charging_pack_status": 1}]
    c = cache(total_in=500.0, ac_in=100.0, dc_in=50.0, packs=packs, add_bat=False)
    data = compute(c, dict(META_STALE))
    assert data["total_input_power"] == 150.0


def test_missing_expansion_flag_is_standalone() -> None:
    """A device that never reports dp 39 gets the standalone repair."""
    c = cache(total_in=500.0, ac_in=100.0, dc_in=50.0)
    data = compute(c, dict(META_STALE))
    assert data["total_input_power"] == 150.0


# --- Battery power (V x I) ---


def test_negative_current_is_discharge() -> None:
    """Negative current means discharge; power is negative."""
    data = compute(cache(voltage=12.5, current=-20.0, ac_out=0.0), dict(META_FRESH))
    assert data["power"] == -250.0


def test_positive_current_discharge_heuristic() -> None:
    """No external input but load flowing -> positive current is discharge."""
    c = cache(voltage=12.5, current=20.0, ac_out=300.0, total_in=0.0, total_out=300.0)
    data = compute(c, dict(META_FRESH))
    assert data["power"] == -250.0


def test_positive_current_with_input_is_charge() -> None:
    """Positive current with external input is charging."""
    c = cache(voltage=12.5, current=20.0, ac_in=200.0, ac_out=0.0)
    data = compute(c, dict(META_FRESH))
    assert data["power"] == 250.0


def test_zero_current() -> None:
    """Zero current yields zero power."""
    data = compute(cache(current=0.0, ac_out=0.0), dict(META_FRESH))
    assert data["power"] == 0.0


def test_invalid_battery_nulls_derived() -> None:
    """A cache without voltage/current nulls the derived family."""
    data = compute({"battery_percentage": 50}, dict(META_FRESH))
    for key in ("power", "wasted_power",
                "charge_efficiency", "inverter_efficiency"):
        assert data[key] is None


# --- Efficiencies ---


def test_charge_efficiency_clamped_to_100() -> None:
    """bat_charge 250W from 200W AC in -> 125% -> clamped to 100."""
    c = cache(voltage=12.5, current=20.0, ac_in=200.0, ac_out=0.0)
    data = compute(c, dict(META_FRESH))
    assert data["charge_efficiency"] == 100.0


def test_charge_efficiency_floor_rejects_noise() -> None:
    """bat_charge 12.5W from 200W in -> 6.25% -> below the 80% floor."""
    c = cache(voltage=12.5, current=1.0, ac_in=200.0, ac_out=0.0)
    data = compute(c, dict(META_FRESH))
    assert data["charge_efficiency"] is None


def test_discharge_efficiency() -> None:
    """250W battery discharge, 300W AC out, no input -> clamped to 100."""
    c = cache(voltage=12.5, current=-20.0, ac_out=300.0, ac_in=0.0)
    data = compute(c, dict(META_FRESH))
    assert data["discharge_efficiency"] == 100.0


def test_discharge_efficiency_realistic() -> None:
    """250W discharge, 230W AC out -> 92%."""
    c = cache(voltage=12.5, current=-20.0, ac_out=230.0, ac_in=0.0)
    data = compute(c, dict(META_FRESH))
    assert data["discharge_efficiency"] == 92.0


def test_discharge_efficiency_solar_supplement() -> None:
    """Battery supplementing solar: (out - in) / discharge, not out/(in+discharge)."""
    c = cache(voltage=50.0, current=-0.9, dc_in=60.0, dc_out=100.0,
              ac_out=0.0, total_in=60.0, total_out=100.0)
    data = compute(c, dict(META_FRESH))
    assert data["discharge_efficiency"] == 88.9   # (100 - 60) / 45.0
    assert data["dc_discharge_efficiency"] == 88.9


def test_discharge_efficiency_rejects_input_dominated() -> None:
    """Solar covers the output; the old code reported 61.3 %."""
    c = cache(voltage=53.62, current=-0.19, dc_in=99.0, dc_out=67.0,
              ac_out=0.0, total_in=99.0, total_out=67.0)
    data = compute(c, dict(META_FRESH), external_power_w=40.7,
                   efficiency_floor_pct=50)
    assert data["discharge_efficiency"] is None
    assert data["dc_discharge_efficiency"] is None


def test_ac_discharge_efficiency_solar_supplement() -> None:
    """AC path, battery covering part of the output."""
    c = cache(voltage=50.0, current=-2.0, dc_in=50.0, ac_out=120.0, dc_out=0.0,
              total_in=50.0, total_out=120.0)
    data = compute(c, dict(META_FRESH), efficiency_floor_pct=50)
    assert data["ac_discharge_efficiency"] == 70.0   # (120 - 50) / 100
    assert data["discharge_efficiency"] == 70.0


def test_discharge_efficiency_guard_margin() -> None:
    """The >= MIN_POWER_W supply margin gates the branch (boundary semantics)."""
    # supply 4 W < 5 W -> None even though 4/5 = 80 % would pass the floor
    c = cache(voltage=50.0, current=-0.1, dc_in=60.0, dc_out=64.0,
              ac_out=0.0, total_in=60.0, total_out=64.0)
    assert compute(c, dict(META_FRESH))["discharge_efficiency"] is None
    # supply exactly 5 W -> accepted
    c = cache(voltage=50.0, current=-0.1, dc_in=60.0, dc_out=65.0,
              ac_out=0.0, total_in=60.0, total_out=65.0)
    assert compute(c, dict(META_FRESH))["discharge_efficiency"] == 100.0


def test_ac_charge_efficiency_requires_dc_zero() -> None:
    """AC-charge efficiency is only isolated when DC input is zero."""
    c = cache(voltage=12.5, current=20.0, ac_in=200.0, dc_in=50.0, ac_out=0.0)
    data = compute(c, dict(META_FRESH))
    assert data["ac_charge_efficiency"] is None
    assert data["charge_efficiency"] == 100.0


def test_bypass_blocks_ac_discharge_and_inverter() -> None:
    """In bypass only the DC path efficiency is emitted."""
    # In bypass the AC output is relayed from mains; only the DC path is
    # measured from the DC bus (dc_bus_out = dc_out).
    c = cache(
        voltage=12.5, current=-8.0, ac_out=300.0, dc_out=90.0,
        ac_in=0.0, ups_mode=True,
    )
    data = compute(c, dict(META_FRESH))
    assert data["ac_discharge_efficiency"] is None
    assert data["inverter_efficiency"] is None
    # DC path stays live in bypass: 90W DC out from 100W battery discharge.
    assert data["dc_discharge_efficiency"] == 90.0


def test_bypass_detected_from_raw_ups_status_hm() -> None:
    """The local transport reports UPS mode as the raw ups_status_hm BOOL."""
    c = cache(voltage=12.5, current=-20.0, ac_out=300.0, ac_in=0.0)
    c["ups_status_hm"] = True
    data = compute(c, dict(META_FRESH))
    assert data["ac_discharge_efficiency"] is None
    assert data["inverter_efficiency"] is None


def test_wasted_power() -> None:
    """In 200 AC, out 0, charging 250 -> max(0, ...) floors."""
    c = cache(voltage=12.5, current=20.0, ac_in=200.0, ac_out=0.0)
    data = compute(c, dict(META_FRESH))
    assert data["wasted_power"] == 0.0


# --- Remaining-time cleanup ---


def test_remain_sentinel_nulled() -> None:
    """The 65535 sentinel is nulled."""
    data = compute(cache(remain_time=65535), dict(META_FRESH))
    assert data["remain_time"] is None


def test_remain_negative_nulled() -> None:
    """Negative remain times are nulled."""
    data = compute(cache(remain_time=-1), dict(META_FRESH))
    assert data["remain_time"] is None


def test_remain_short_time_with_high_soc_distrusted() -> None:
    """Short times with a mostly-full battery are distrusted over local."""
    data = compute(cache(soc=80, remain_time=3), dict(META_FRESH))
    assert data["remain_time"] is None


def test_remain_short_time_with_low_soc_kept() -> None:
    """Short times with a low battery are kept."""
    data = compute(cache(soc=30, remain_time=3), dict(META_FRESH))
    assert data["remain_time"] == 3


def test_remain_short_time_at_soc_boundary_kept() -> None:
    """SoC exactly 50 is kept (the validated behavior distrusts only > 50)."""
    data = compute(cache(soc=50, remain_time=3), dict(META_FRESH))
    assert data["remain_time"] == 3


def test_remain_normal_time_kept() -> None:
    """Normal remain times pass through."""
    data = compute(cache(remain_time=120), dict(META_FRESH))
    assert data["remain_time"] == 120


# --- Device status inference ---


def test_inference_charging_wins() -> None:
    """Power in from a shutdown code -> charging."""
    c = cache(device_status=0, ac_in=200.0, ac_out=300.0, total_in=200.0, total_out=300.0)
    data = compute(c, dict(META_FRESH))
    assert data["device_status_inferred"] == "charging"


def test_inference_ac_discharge_inferred() -> None:
    """AC output dominating with no input -> ac_discharge."""
    c = cache(device_status=0, ac_out=300.0, dc_out=10.0, total_out=310.0)
    data = compute(c, dict(META_FRESH))
    assert data["device_status_inferred"] == "ac_discharge"


def test_inference_dc_discharge_inferred() -> None:
    """DC-only output with no input -> dc_discharge."""
    c = cache(device_status=0, ac_out=0.0, dc_out=100.0, total_out=100.0)
    data = compute(c, dict(META_FRESH))
    assert data["device_status_inferred"] == "dc_discharge"


def test_inference_requires_total_out_gate() -> None:
    """Fresh top-level total_out of 0 is respected (behavior parity)."""
    # Even though ac_out reads 300 the inference must not fire.
    c = cache(device_status=0, ac_out=300.0, dc_out=0.0, total_out=0.0)
    data = compute(c, dict(META_FRESH))
    assert data["device_status_inferred"] is None


def test_inference_no_inference_when_idle() -> None:
    """No power movement -> no inferred status."""
    c = cache(device_status=0, ac_out=0.0, dc_out=0.0)
    data = compute(c, dict(META_FRESH))
    assert data["device_status_inferred"] is None


def test_inference_non_shutdown_status() -> None:
    """Only the shutdown code triggers inference."""
    c = cache(device_status=1, ac_in=200.0, total_in=200.0)
    data = compute(c, dict(META_FRESH))
    assert data["device_status_inferred"] is None


# --- External DC-bus battery math (expansion port battery) ---
#
# Sign convention: external power W positive = charging the external
# battery, negative = discharging. Device-measured values (totals, V x I,
# device status) must never change -- only the derived battery/efficiency
# family folds the external contribution in.


def test_external_no_external_is_regression_identical() -> None:
    """compute(cache, meta) stays byte-identical to device-only math."""
    c = cache(voltage=25.0, current=4.0, ac_in=300.0, ac_out=100.0,
              total_in=300.0, total_out=100.0)
    data = compute(c, dict(META_FRESH))
    assert compute(c, dict(META_FRESH)) == compute(c, dict(META_FRESH), None, None)
    assert "external_battery_power" not in data
    assert "battery_percent" not in data


def test_external_none_mid_stream_falls_back_to_device_only() -> None:
    """A source entity going unavailable falls back to device-only math."""
    c = cache(voltage=25.0, current=4.0, ac_in=300.0, ac_out=100.0,
              total_in=300.0, total_out=100.0)
    assert compute(c, dict(META_FRESH), None, None) == compute(c, dict(META_FRESH))


def test_external_charging_combined_efficiency() -> None:
    """bat_charge 100W + ext 50W charging -> combined numerator."""
    # total_in 300W, dc_bus_out 100W -> charge_efficiency =
    # (150+100)/300 = 83.3% (66.7% device-only, rejected by the 80% floor).
    c = cache(voltage=25.0, current=4.0, ac_in=300.0, ac_out=100.0,
              total_in=300.0, total_out=100.0)
    data = compute(c, dict(META_FRESH), external_power_w=50.0)
    assert data["charge_efficiency"] == 83.3
    assert data["ac_charge_efficiency"] == 83.3
    assert data["discharge_efficiency"] is None


def test_external_discharging_combined_denominators() -> None:
    """The discharge denominator uses the combined battery term."""
    # bat_discharge 100W + ext 50W discharging -> 120/150 = 80.0%.
    c = cache(voltage=25.0, current=-4.0, ac_in=0.0, ac_out=120.0,
              total_out=120.0)
    data = compute(c, dict(META_FRESH), external_power_w=-50.0)
    assert data["discharge_efficiency"] == 80.0
    assert data["ac_discharge_efficiency"] == 80.0
    assert data["charge_efficiency"] is None


def test_external_combined_power_split_signs() -> None:
    """Battery power folds the external contribution with signs preserved."""
    base = {
        "voltage": 25.0, "current": 4.0, "ac_in": 300.0, "ac_out": 100.0,
        "total_in": 300.0, "total_out": 100.0,
    }
    charging = compute(cache(**base), dict(META_FRESH), external_power_w=50.0)
    assert charging["power"] == 150.0
    # No mirror entity: the external power value is not emitted into the
    # data (the source entity lives on its own integration).
    assert "external_battery_power" not in charging
    # Negative external power = discharging the external battery.
    discharge_cache = cache(voltage=25.0, current=-4.0, ac_out=120.0,
                            total_out=120.0)
    discharging = compute(discharge_cache, dict(META_FRESH),
                          external_power_w=-50.0)
    assert discharging["power"] == -150.0


def test_external_wasted_power_with_ext_terms() -> None:
    """Wasted power accounts for the external bus contribution."""
    # Idle device, external battery discharging 50W into the bus:
    # 50W in, nothing out -> 50W wasted.
    c = cache(voltage=25.0, current=0.0, ac_in=0.0, ac_out=0.0)
    data = compute(c, dict(META_FRESH), external_power_w=-50.0)
    assert data["wasted_power"] == 50.0
    # External charging 50W with the device idle: the out-side term
    # floors the loss at 0 (no negative waste).
    data = compute(c, dict(META_FRESH), external_power_w=50.0)
    assert data["wasted_power"] == 0.0


def test_external_activity_gate_triggered_by_ext_alone() -> None:
    """External movement alone opens the activity gate."""
    c = cache(voltage=25.0, current=0.0, ac_in=0.0, ac_out=190.0,
              total_out=190.0)
    data = compute(c, dict(META_FRESH), external_power_w=-200.0)
    # Device-only discharge family stays closed (bat_discharge 0).
    assert data["discharge_efficiency"] is None
    # inverter_input = (0 + 200) - 0 - 0 = 200 -> 190/200 = 95%.
    assert data["inverter_efficiency"] == 95.0
    assert data["wasted_power"] == 10.0


def test_external_battery_percent_effective_averaged() -> None:
    """Effective battery SoC averages device and external percentages."""
    c = cache(soc=87, voltage=25.0, current=0.0)
    data = compute(c, dict(META_FRESH), external_power_w=0.0, external_soc=50.0)
    assert data["battery"] == 68.5


def test_external_efficiency_floor_default_rejects_idle_polluted_ratio() -> None:
    """The default 80% floor rejects an idle-polluted blended ratio."""
    # Measured scenario: DC load 68 W, blended battery discharge
    # 103.9 W (internal 68.5 + external 35.4; ~36 W inverter idle draw
    # is unmeasured) -> blended discharge efficiency 65.5 %, rejected
    # by the default 80 % floor.
    c = cache(voltage=53.103, current=-1.29, ac_out=0.0, dc_out=68.0,
              total_out=68.0)
    rejected = compute(c, dict(META_FRESH), external_power_w=-35.365)
    assert rejected["discharge_efficiency"] is None  # default 80
    assert (
        compute(
            c, dict(META_FRESH), external_power_w=-35.365, efficiency_floor_pct=None
        )["discharge_efficiency"]
        is None
    )


def test_external_efficiency_floor_configurable() -> None:
    """Same scenario with the floor lowered to 50 % surfaces the ratio."""
    c = cache(voltage=53.103, current=-1.29, ac_out=0.0, dc_out=68.0,
              total_out=68.0)
    data = compute(
        c, dict(META_FRESH), external_power_w=-35.365, efficiency_floor_pct=50
    )
    assert data["discharge_efficiency"] == 65.5
    assert data["dc_discharge_efficiency"] == 65.5
    assert data["dc_converter_efficiency"] == 65.5


def test_external_efficiency_floor_boundary_accepted() -> None:
    """Pct == floor is accepted (unchanged boundary semantics)."""
    c = cache(voltage=25.0, current=-4.0, ac_out=0.0, dc_out=80.0,
              total_out=80.0)
    data = compute(c, dict(META_FRESH), efficiency_floor_pct=80)
    assert data["discharge_efficiency"] == 80.0


def test_external_battery_percent_effective_none_when_soc_missing() -> None:
    """Device SoC absent with external present -> explicit None."""
    c = {"voltage": 25.0, "current": 0.0}
    data = compute(c, dict(META_FRESH), external_power_w=0.0, external_soc=50.0)
    assert data["battery"] is None
    # No SOC entity configured -> the key is absent entirely (output
    # stays identical to device-only math).
    data = compute(cache(soc=87), dict(META_FRESH), external_power_w=0.0)
    assert "battery_percent" not in data
    assert data.get("battery") is None


def test_external_power_unknown_soc_still_averages() -> None:
    """Unknown external power still averages an external SoC."""
    # Power entity unknown (None): battery power falls back to
    # internal-only (host battery power) while the SoC signal is
    # independent and still averages with the external pack.
    c = cache(soc=87, voltage=25.0, current=4.0, ac_in=300.0, ac_out=100.0,
              total_in=300.0, total_out=100.0)
    data = compute(c, dict(META_FRESH), external_power_w=None, external_soc=50.0)
    device_only = compute(c, dict(META_FRESH))
    assert data["power"] == device_only["power"]
    assert "external_battery_power" not in data
    assert data["battery"] == 68.5


# --- Coordinator diagnostic injection (link quality, RSSI) ---


def test_diagnostics_sets_both_keys_and_returns_same_dict() -> None:
    """with_diagnostics mutates and returns the same dict."""
    data = {"battery_percentage": 87}
    result = with_diagnostics(data, 100, -60)
    assert result is data
    assert data["link_quality"] == 100
    assert data["signal_strength"] == -60


def test_diagnostics_empty_dict() -> None:
    """Diagnostics can be injected into an empty dict."""
    data: dict = {}
    result = with_diagnostics(data, 50, None)
    assert result is data
    assert data["link_quality"] == 50
    assert data["signal_strength"] is None


def test_diagnostics_compute_result_derived_family_untouched() -> None:
    """The two diagnostic keys are the only additions to compute output."""
    c = cache(voltage=25.0, current=4.0, ac_in=300.0, ac_out=100.0,
              total_in=300.0, total_out=100.0)
    bare = compute(c, dict(META_FRESH))
    injected = with_diagnostics(
        compute(c, dict(META_FRESH), None, None), 100, -60
    )
    assert {
        k: v for k, v in injected.items()
        if k not in ("link_quality", "signal_strength")
    } == bare
    assert injected["link_quality"] == 100
    assert injected["signal_strength"] == -60


# --- One truthiness helper for every transport encoding ---


def test_is_on_accepts_every_transport_encoding() -> None:
    """Local 1/True and cloud "ON"/"1" all read as on."""
    on_values: tuple[object, ...] = (True, 1, 1.0, "ON", "on", "1")
    off_values: tuple[object, ...] = (False, 0, 0.0, "off", "0", "2", None, "")
    for value in on_values:
        assert is_on(value), value
    for value in off_values:
        assert not is_on(value), value


# --- Sentinel cleanup and status inference without V x I ---


def test_sentinel_and_status_cleanup_without_battery_power() -> None:
    """A poll without voltage/current still cleans sentinels and infers."""
    c = cache(voltage=None, current=None, device_status=0, total_in=200.0)
    c["remain_time"] = 65535
    c["remain_charging_time"] = 65535

    data = compute(c, dict(META_FRESH))

    assert "power" not in c
    assert data["remain_time"] is None
    assert data["remain_charging_time"] is None
    assert data["device_status_inferred"] == "charging"


def test_negative_remain_times_are_nulled_without_battery_power() -> None:
    """Negative remaining times are invalid and cleaned regardless of V/I."""
    c = cache(voltage=None, current=None)
    c["remain_time"] = -5
    c["remain_charging_time"] = -1

    data = compute(c, dict(META_FRESH))

    assert data["remain_time"] is None
    assert data["remain_charging_time"] is None


def test_short_remain_time_distrust_without_battery_power() -> None:
    """The bogus short-time/high-SoC rule also applies without V/I."""
    c = cache(voltage=None, current=None, soc=80)
    c["remain_time"] = 3

    data = compute(c, dict(META_FRESH))

    assert data["remain_time"] is None


def test_status_inference_without_voltage_current_dc_discharge() -> None:
    """Inference runs on the cached totals even with no V/I block."""
    c = cache(
        voltage=None,
        current=None,
        device_status=0,
        ac_out=0.0,
        dc_out=40.0,
        total_out=40.0,
    )

    data = compute(c, dict(META_FRESH))

    assert data["device_status_inferred"] == "dc_discharge"


def test_status_inference_discharge_with_zero_components_is_none() -> None:
    """total_out > 0 with both components zero yields no inferred direction."""
    c = cache(
        device_status=0,
        ac_out=0.0,
        dc_out=0.0,
        total_out=40.0,
    )

    data = compute(c, dict(META_FRESH))

    assert data["device_status_inferred"] is None


def test_dc_charge_efficiency_from_dc_input() -> None:
    """DC-only charging produces the isolated DC charge efficiency."""
    c = cache(
        voltage=12.5,
        current=10.0,
        ac_in=0.0,
        dc_in=100.0,
        ac_out=0.0,
        dc_out=0.0,
        total_in=100.0,
        total_out=0.0,
    )

    data = compute(c, dict(META_FRESH))

    assert data["dc_charge_efficiency"] == 100.0
    assert data["ac_charge_efficiency"] is None
