"""End-to-end pipeline tests: merge -> compute across polls, coordinator-style.

These validate the contract between merge_into_cache (meta flags) and
compute (re-aggregation) over realistic multi-poll sequences for a
standalone E1000LFP.
"""

from custom_components.pecron_local.analytics import (
    compute,
    is_shutdown_zero_frame,
    merge_into_cache,
)


def telemetry(current=10.0, ac_in=200.0, ac_out=0.0, dc_out=0.0, host_bat=50,
              voltage=12.5, total_in=None, total_out=None,
              add_bat=None, packs=None, device_status=1):
    """Build a local-transport packet for one poll."""
    kv = {
        "host_packet_data_jdb": {
            "host_packet_electric_percentage": host_bat,
            "host_packet_voltage": voltage,
            "host_packet_current": current,
        },
        "current": current,
        "ac_data_input_hm": {"ac_power": ac_in},
        "dc_data_input_hm": {"dc_input_power": 0},
        "ac_data_output_hm": {"ac_output_power": ac_out},
        "dc_data_output_hm": {"dc_output_power": dc_out},
        "device_status_hm": device_status,
    }
    if add_bat is not None:
        kv["add_bat_status_hm"] = add_bat
    if packs is not None:
        kv["charging_pack_data_jdb"] = packs
    if total_in is not None:
        kv["total_input_power"] = total_in
    if total_out is not None:
        kv["total_output_power"] = total_out
    return kv


def poll(cache, meta, kv):
    """Run one coordinator cycle: suppress/merge then compute."""
    if kv and not is_shutdown_zero_frame(kv):
        cache, meta = merge_into_cache(cache, kv)
    return cache, meta, compute(cache, meta)


def test_charging_then_unplug_reaches_zero() -> None:
    """The issue-#48 scenario: stale totals must not linger."""
    cache: dict = {}
    meta = {"total_input_accepted": False, "total_output_accepted": False}

    # Poll 1: charging from AC, genuine top-level totals arrive.
    cache, meta, data = poll(cache, meta, telemetry(
        current=10.0, ac_in=200.0, total_in=200.0, total_out=0.0,
    ))
    assert data["total_input_power"] == 200.0
    assert data["power"] == 125.0

    # Poll 2: host-shape packet with placeholder-zero totals; AC
    # unplugged (components zero, battery discharging).
    cache, meta, data = poll(cache, meta, telemetry(
        current=-5.0, ac_in=0.0, total_in=0, total_out=0,
    ))
    # Totals re-aggregate from the components instead of freezing.
    assert data["total_input_power"] == 0.0
    assert data["total_output_power"] == 0.0
    assert data["power"] == -62.5


def test_shutdown_zero_frame_keeps_last_state() -> None:
    """A shutdown-window zero-frame is suppressed and recovery works."""
    cache: dict = {}
    meta = {"total_input_accepted": False, "total_output_accepted": False}
    cache, meta, data = poll(cache, meta, telemetry(
        current=-5.0, ac_in=0.0, ac_out=120.0, total_in=0.0, total_out=120.0,
    ))
    assert data["total_output_power"] == 120.0

    # Shutdown-window zero-frame: poll succeeds, cache untouched.
    zero_frame = {
        "battery_percentage": 0,
        "total_input_power": 0,
        "total_output_power": 0,
        "remain_time": 0,
    }
    assert is_shutdown_zero_frame(zero_frame)
    cache, meta, data = poll(cache, meta, zero_frame)
    assert data["total_output_power"] == 120.0

    # ...and the device is reachable again afterwards.
    cache, meta, data = poll(cache, meta, telemetry(
        current=-5.0, ac_in=0.0, ac_out=120.0, total_in=0.0, total_out=120.0,
        host_bat=20,
    ))
    assert data["total_output_power"] == 120.0


def test_switch_echo_propagates_between_polls() -> None:
    """BOOL False and status 4 land despite being falsy/zero."""
    cache: dict = {}
    meta = {"total_input_accepted": False, "total_output_accepted": False}
    cache, meta, data = poll(cache, meta, telemetry())
    cache, meta, data = poll(
        cache, meta, {"ac_switch_hm": False, "device_status_hm": 4}
    )
    assert cache["ac_switch_hm"] is False
    assert cache["device_status_hm"] == 4
    assert data["device_status_hm"] == 4


# Live E1000LFP local sample: two internal pack slots with status 0
# ("no charge") and battery 4 while add_bat_status_hm is false.
E1000_INTERNAL_PACKS = [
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


def test_e1000lfp_internal_pack_slots_do_not_freeze_totals() -> None:
    """The reported hang: internal pack slots must not disable the repair.

    The device reports its internal slots with status 0, not 4 ("no
    connection"). Counting them as occupied skipped the issue-#48
    re-aggregation, so after AC unplug the cached 250 W total survived:
    wasted_power read ~259 W and the shut-down code inferred "charging"
    until a reload cleared the cache.
    """
    cache: dict = {}
    meta = {"total_input_accepted": False, "total_output_accepted": False}

    # Poll 1: charging from AC. The firmware reports Shut Down (0) while
    # actively operating, so the inferred direction is what HA shows.
    cache, meta, data = poll(cache, meta, telemetry(
        current=2.6, ac_in=250.0, voltage=53.1, total_in=250.0, total_out=65.0,
        add_bat=False, packs=E1000_INTERNAL_PACKS, device_status=0,
    ))
    assert data["total_input_power"] == 250.0
    assert data["wasted_power"] == 46.9
    assert data["device_status_inferred"] == "charging"

    # Poll 2: grid lost. The host-shape packet carries a placeholder-zero
    # total (suppressed by the host-zero guard) while the components read
    # zero and the battery discharges into the 65 W DC load.
    cache, meta, data = poll(cache, meta, telemetry(
        current=-1.4, ac_in=0.0, dc_out=65.0, voltage=53.0,
        total_in=0, total_out=65.0,
        add_bat=False, packs=E1000_INTERNAL_PACKS, device_status=0,
    ))
    assert data["total_input_power"] == 0.0
    assert data["wasted_power"] == 9.2
    assert data["device_status_inferred"] == "dc_discharge"
