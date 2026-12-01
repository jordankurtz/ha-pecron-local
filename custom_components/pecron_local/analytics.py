"""Derived-math and data-hygiene layer for Pecron telemetry.

The zero-preserving merge semantics and the derived formulas (DC-bus model,
totals re-aggregation, efficiency family) are validated against E1000LFP
telemetry.

Physical model: everything feeds a common DC bus. In UPS/bypass mode the
device relays mains AC around the bus, so ``total_output_power`` includes
bypass AC while ``total_input_power`` does not — any formula treating
``total_output_power`` as a DC-bus quantity must subtract bypass first.

Merge semantics (matching the established publish-state behavior): fresh readings always
update the cache — including legitimate zeros — except for placeholder
zeros: ``voltage`` (a live bus is never 0 V) and the aggregate/remaining
fields when a HOST-shape packet carries a zero. The standalone-PPS totals
re-aggregation then repairs stale top-level readings from the components;
"standalone" is the device's own dp-39
``add_bat_status_hm`` ("expansion pack attached") flag, not
``charging_pack_data_jdb`` slot occupancy (the E1000LFP's internal slots
report status 0, which is not "no connection").
"""

from .const import (
    BOOL_FIELDS,
    DEFAULT_EFFICIENCY_FLOOR_PCT,
    DEVICE_STATUS_LABELS,
    HOST_SHAPE_ZERO_FIELDS,
    MIN_POWER_W,
    REMAIN_TIME_LOCAL_MAX_RELIABLE,
    REMAIN_TIME_MIN_SOC_FOR_DISTRUST,
    REMAIN_TIME_SENTINEL,
    SENSOR_FIELDS,
)

META_TOTAL_INPUT_ACCEPTED = "total_input_accepted"
META_TOTAL_OUTPUT_ACCEPTED = "total_output_accepted"

# Voltage readings at both SENSOR_FIELDS["voltage"] paths (top-level and the
# host-packet leaf) are guarded: a live bus is never 0 V, so a zero is a
# settings-packet placeholder (known firmware quirk).
_VOLTAGE_KEYS = frozenset({"voltage", "host_packet_voltage"})


def get_field(kv: dict, paths: list[tuple]) -> object | None:
    """Look up the first present path in a nested kv dict."""
    for path in paths:
        node: object = kv
        for part in path:
            if not isinstance(node, dict) or part not in node:
                node = None
                break
            node = node[part]
        if node is not None:
            return node
    return None


def _num(val: object) -> float | None:
    try:
        # Non-numeric objects are rejected by the except below.
        return float(val)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def is_on(val: object) -> bool:
    """Truthiness for device BOOL fields regardless of transport encoding.

    Accepts every encoding the transports surface: native booleans, the
    numeric 1 (local TTLV), and the "ON"/"1" strings the cloud stores.
    Shared by the derived math (``_is_bypass``) and the switch and
    binary-sensor platforms so the same value never decodes differently.
    """
    if isinstance(val, str):
        return val.upper() == "ON" or val == "1"
    return val == 1


def merge_into_cache(cache: dict, kv: dict) -> tuple[dict, dict]:
    """Merge a fresh read into the cached kv.

    Returns ``(merged_cache, meta)`` where meta records whether the top-level
    totals were freshly accepted from this read (used by ``compute`` for the
    standalone re-aggregation decision). Placeholder rules:

    - ``voltage``: a zero never overwrites (a live bus is always > 0 V).
    - ``total_input_power``/``total_output_power``/``remain_time``/
      ``remain_charging_time``: a zero is rejected only in HOST-shape
      packets; an overall-shape zero is a genuine reading.
    - BOOL fields (and bool-typed values) always update so switch states
      propagate. Lists (battery packs) always replace. Nested STRUCT dicts
      merge leaf-by-leaf with the same rules. Everything else always
      updates, including zeros.
    """
    kv = dict(kv)
    _fix_local_kv(kv)
    meta = {META_TOTAL_INPUT_ACCEPTED: False, META_TOTAL_OUTPUT_ACCEPTED: False}
    packet_has_host = bool(
        isinstance(kv.get("host_packet_data_jdb"), dict)
        and kv["host_packet_data_jdb"]
    )
    merged = dict(cache)
    _merge_dict(merged, kv, packet_has_host, meta)
    return merged, meta


def _merge_dict(dst: dict, src: dict, packet_has_host: bool, meta: dict) -> None:
    for key, value in src.items():
        if isinstance(value, list):
            dst[key] = value
            continue
        if isinstance(value, dict):
            if not isinstance(dst.get(key), dict):
                dst[key] = {}
            _merge_dict(dst[key], value, packet_has_host, meta)
            continue
        if value is None:
            continue
        if isinstance(value, bool) or key in BOOL_FIELDS:
            dst[key] = value
            continue
        if key in _VOLTAGE_KEYS:
            # 0.0 V is never a real bus reading — settings-only packets carry
            # a placeholder (known firmware quirk).
            num = _num(value)
            if num is not None and num > 0:
                dst[key] = value
            continue
        if key in HOST_SHAPE_ZERO_FIELDS and packet_has_host and value == 0:
            # Placeholder zero in a host-shape packet — keep the cached value
            # (the validated behavior's host-zero guard). An overall-shape zero passes.
            continue
        if key == "total_input_power":
            meta[META_TOTAL_INPUT_ACCEPTED] = True
        elif key == "total_output_power":
            meta[META_TOTAL_OUTPUT_ACCEPTED] = True
        dst[key] = value


def _fix_local_kv(kv: dict) -> None:
    """Apply the established per-packet fix-ups to a fresh local read.

    Both run before the merge/publish step: the top-level
    ``battery_percentage`` is not computed
    by firmware locally (mirror the host packet percentage), and pack
    battery/status fields can arrive swapped (both directions).
    """
    if kv.get("battery_percentage") == 0:
        host_pct = get_field(
            kv, [("host_packet_data_jdb", "host_packet_electric_percentage")]
        )
        host_num = _num(host_pct)
        if host_pct is not None and host_num is not None and host_num > 0:
            kv["battery_percentage"] = host_pct

    packs = kv.get("charging_pack_data_jdb")
    if not isinstance(packs, list):
        return
    for pack in packs:
        if not isinstance(pack, dict):
            continue
        try:
            pack_battery = int(float(pack.get("charging_pack_battery", 0)))
            pack_status = int(float(pack.get("charging_pack_status", 0)))
        except (TypeError, ValueError):
            continue
        # Status enum: 0=no charge, 1=cascade charging, 2=balance no
        # charge, 3=balanced charging, 4=no connection — NOT percentages.
        if pack_battery == 0 and 5 <= pack_status <= 100:
            pack["charging_pack_battery"] = pack_status
            pack["charging_pack_status"] = 0
        elif pack_status == 0 and 5 <= pack_battery <= 100:
            pack["charging_pack_status"] = pack_battery
            pack["charging_pack_battery"] = 0


def is_shutdown_zero_frame(kv: dict) -> bool:
    """Detect the local shutdown-window zero-frame.

    When the inverter gates off during a low-battery shutdown, local
    transports return a frame with a fresh 0% battery but zeroed power and
    remaining-time. Those zeros clobber the last-known-good values for the
    1-2 minute shutdown window, so the frame is suppressed: callers skip
    the cache merge entirely and entities hold their previous state.
    """
    battery = _num(get_field(kv, SENSOR_FIELDS["battery"]))
    if battery is None or battery != 0:
        return False

    total_in = _num(kv.get("total_input_power")) or 0.0
    total_out = _num(kv.get("total_output_power")) or 0.0
    # Effective totals with the component fallback (behavior parity).
    ac_in = _num(get_field(kv, SENSOR_FIELDS["ac_input_power"])) or 0.0
    dc_in = _num(get_field(kv, SENSOR_FIELDS["dc_input_power"])) or 0.0
    ac_out = _num(get_field(kv, SENSOR_FIELDS["ac_output_power"])) or 0.0
    dc_out = _num(get_field(kv, SENSOR_FIELDS["dc_output_power"])) or 0.0
    if total_in == 0 and ac_in + dc_in > 0:
        total_in = ac_in + dc_in
    if total_out == 0 and ac_out + dc_out > 0:
        total_out = ac_out + dc_out
    if total_in > 0 or total_out > 0:
        return False

    remain = _num(kv.get("remain_time"))
    # Raw remain: absent (treated as 0) and 0 count as zero; the 65535
    # sentinel does not trigger suppression because the raw value is used.
    return remain is None or remain <= 0


def _sane_efficiency_pct(pct: float, floor: float) -> float | None:
    """Reject implausible converter efficiencies (idle AC-passthrough noise).

    The floor is load-bearing: a real publish can still pass the activity
    gate during the idle phase, so the floor — not just the gate — blocks
    the junk. Configurable per entry (default 80 %): lowering it surfaces
    ratios polluted by unmeasured loads, e.g. the inverter's idle draw
    while AC output runs without an AC load.
    """
    if pct < floor:
        return None
    return min(100.0, round(pct, 1))


def _is_bypass(cache: dict) -> bool:
    """UPS/bypass detection.

    The local transport reports UPS mode as the raw ``ups_status_hm`` BOOL
    (TTLV id 27); ``ups_mode``/``bypass_enable`` cover cloud-sourced "ON"
    strings and the E3800 bypass flag.
    """
    return (
        is_on(cache.get("ups_mode"))
        or is_on(cache.get("ups_status_hm"))
        or is_on(cache.get("bypass_enable"))
    )


def _clean_remain_times(data: dict) -> None:
    """Null sentinel/negative remaining times and distrust bogus short ones.

    ``65535`` is the firmware's "unknown" sentinel (~45 days) and negative
    values are invalid; both become None. A very short remaining time
    (<= 5 min) reported while the battery is mostly full is computed from
    a skewed in/out delta and is bogus over the local transport.
    """
    for key in ("remain_time", "remain_charging_time"):
        val = _num(data.get(key))
        if val is None or val >= REMAIN_TIME_SENTINEL or val < 0:
            data[key] = None

    soc = _num(get_field(data, [
        ("host_packet_data_jdb", "host_packet_electric_percentage"),
        ("battery_percentage",),
    ]))
    remain = _num(data.get("remain_time"))
    if (
        remain is not None
        and remain <= REMAIN_TIME_LOCAL_MAX_RELIABLE
        and (soc or 0.0) > REMAIN_TIME_MIN_SOC_FOR_DISTRUST
    ):
        data["remain_time"] = None


def _infer_device_status(
    data: dict, total_in: float, total_out: float, ac_out: float, dc_out: float
) -> None:
    """Infer a shut-down device's real direction from the power flows.

    The firmware reports code 0 ("shut down") while the unit is actively
    charging/discharging; infer the effective status from the totals
    (behavior parity: the discharge branch requires total_out > 0).
    """
    status_raw = data.get("device_status_hm")
    if status_raw is None:
        return
    status_num = _num(status_raw)
    code = (
        DEVICE_STATUS_LABELS.get(int(status_num))
        if status_num is not None
        else None
    )
    if code != "shut_down":
        data["device_status_inferred"] = None
        return
    if total_in > 0:
        data["device_status_inferred"] = "charging"
    elif total_out > 0:
        # Power going out and none coming in -> discharging. Pick AC vs DC
        # by which output dominates.
        if ac_out > dc_out:
            data["device_status_inferred"] = "ac_discharge"
        elif dc_out > 0:
            data["device_status_inferred"] = "dc_discharge"
        else:
            data["device_status_inferred"] = None
    else:
        data["device_status_inferred"] = None


def compute(
    cache: dict,
    meta: dict | None = None,
    external_power_w: float | None = None,
    external_soc: float | None = None,
    efficiency_floor_pct: float | None = None,
) -> dict:
    """Return a processed copy of the cache with derived values.

    Adds: battery power split, bypass-aware DC bus model, the efficiency
    family, wasted power, total-power AC+DC fallback, pack fixes and
    device-status inference. Raw keys are preserved.

    ``meta`` carries the per-poll totals acceptance flags from
    ``merge_into_cache``; ``None`` means no fresh packet arrived this poll.

    ``external_power_w``/``external_soc`` model a non-Pecron battery on the
    expansion-port DC bus (after the internal BMS): W with positive =
    charging the external battery, negative = discharging, plus its SoC %.
    It is invisible to the device's own sensors, so device-measured values
    (totals, V x I, device status) are never modified — only the derived
    battery/efficiency family folds the external contribution in. With
    ``external_power_w=None`` the output is identical to device-only math.
    """
    data = dict(cache)
    # Efficiency reporting minimum (options flow; None -> default 80 %).
    floor = (
        DEFAULT_EFFICIENCY_FLOOR_PCT
        if efficiency_floor_pct is None
        else efficiency_floor_pct
    )

    # --- External DC-bus battery -----------------------------------------
    # The external power is a math input only — no pass-through key is
    # emitted (the source entity lives on its own integration/device).
    if external_power_w is not None:
        ext_charge = max(external_power_w, 0.0)
        ext_discharge = max(-external_power_w, 0.0)
    else:
        ext_charge = ext_discharge = 0.0

    bat_soc = _num(get_field(data, SENSOR_FIELDS["battery"]))
    if external_soc is not None:
        # Effective "Battery" SoC: averaged with the external pack when the
        # device reading exists. Emitted only while an external SoC source
        # reports (byte-identity for external-off); None when the device
        # reading is missing — the sensor then falls back to the raw device
        # path (SoC entity unknown/unavailable).
        data["battery"] = (
            round((bat_soc + external_soc) / 2, 1) if bat_soc is not None else None
        )

    # --- Total power handling ---------------------------------------------
    # Expansion pack attached? dp 39 ``add_bat_status_hm`` is the device's
    # own "expansion pack attached" flag. Deliberately NOT inferred from
    # ``charging_pack_data_jdb`` slot occupancy: the E1000LFP reports its
    # internal pack slots with status 0 ("no charge"), not 4 ("no
    # connection"), so a slot-presence test misclassifies the unit as a
    # pack device and skips the issue-#48 total re-aggregation below —
    # leaving a stale top-level total after AC unplug (wasted_power and
    # device_status_inferred then keep using the old AC/charging term).
    has_expansion_pack = is_on(data.get("add_bat_status_hm"))

    ac_in_raw = _num(get_field(data, SENSOR_FIELDS["ac_input_power"]))
    dc_in_raw = _num(get_field(data, SENSOR_FIELDS["dc_input_power"]))
    ac_out_raw = _num(get_field(data, SENSOR_FIELDS["ac_output_power"]))
    dc_out_raw = _num(get_field(data, SENSOR_FIELDS["dc_output_power"]))

    total_in = _num(data.get("total_input_power"))
    total_out = _num(data.get("total_output_power"))

    # Standalone PPS: re-aggregate from the (always-updating) components
    # whenever the top-level total was not freshly accepted this poll —
    # firmware totals freeze when AC unplugs.
    # Devices with an attached expansion pack keep the fill-once top-level
    # reading (their top-level total can include pack contributions the
    # AC/DC components do not carry).
    if (
        total_in is None
        or (
            not has_expansion_pack
            and meta is not None
            and not meta.get(META_TOTAL_INPUT_ACCEPTED)
        )
    ) and ac_in_raw is not None and dc_in_raw is not None:
        total_in = ac_in_raw + dc_in_raw
    if (
        total_out is None
        or (
            not has_expansion_pack
            and meta is not None
            and not meta.get(META_TOTAL_OUTPUT_ACCEPTED)
        )
    ) and ac_out_raw is not None and dc_out_raw is not None:
        total_out = ac_out_raw + dc_out_raw

    data["total_input_power"] = total_in
    data["total_output_power"] = total_out
    total_in_v = total_in or 0.0
    total_out_v = total_out or 0.0

    ac_in = ac_in_raw or 0.0
    dc_in = dc_in_raw or 0.0
    ac_out = ac_out_raw or 0.0
    dc_out = dc_out_raw or 0.0

    # --- Battery power (V x I) with sign conventions --------------------
    # Voltage/current arrive nested in host_packet_data_jdb over the local
    # transports and as flat keys from cloud-shaped values — resolve via the
    # SENSOR_FIELDS paths (the same paths are used for both shapes).
    voltage = _num(get_field(data, SENSOR_FIELDS["voltage"]))
    current = _num(get_field(data, SENSOR_FIELDS["current"]))
    bat_power = bat_charge = bat_discharge = None
    if voltage is not None and current is not None and voltage > 0:
        raw_bat_power = voltage * current
        if current < 0:
            # Negative current = discharge.
            bat_discharge = abs(raw_bat_power)
            bat_charge = 0.0
            bat_power = -bat_discharge
        elif current > 0:
            # Heuristic: some devices report positive current during battery
            # discharge when there is no external input.
            if total_out_v > total_in_v and total_in_v == 0:
                bat_discharge = raw_bat_power
                bat_charge = 0.0
                bat_power = -bat_discharge
            else:
                bat_charge = raw_bat_power
                bat_discharge = 0.0
                bat_power = raw_bat_power
        else:
            bat_power = bat_charge = bat_discharge = 0.0
        # Combined split: the external battery hangs on the same bus, so
        # the device-facing battery power plus its (external) power.
        combined_power = (
            bat_power + external_power_w if external_power_w is not None else bat_power
        )
        data["power"] = round(combined_power, 1)

    # Null all derived keys when the battery block is invalid (mirrors the
    # validated else-branch) so stale values never linger.
    eff_keys = (
        "power",
        "charge_efficiency", "discharge_efficiency", "ac_charge_efficiency",
        "dc_charge_efficiency", "ac_discharge_efficiency",
        "dc_discharge_efficiency", "wasted_power", "inverter_efficiency",
        "dc_converter_efficiency",
    )
    for key in eff_keys:
        data.setdefault(key, None)

    # Sentinel cleanup + status inference are independent of the V x I
    # block, so they run before the battery-power early return below: a
    # poll without voltage/current must not leak `remain_time = 65535`
    # (~45 days) or skip the inferred device status.
    _clean_remain_times(data)
    _infer_device_status(data, total_in_v, total_out_v, ac_out, dc_out)

    if bat_power is None:
        return data

    # --- Bypass-aware DC bus model --------------------------------------
    is_bypass = _is_bypass(data)
    dc_bus_out = dc_out if is_bypass else total_out_v

    # Combined internal + external battery terms for the efficiency family
    # (the external battery sits on the DC bus after the internal BMS).
    combined_charge = (bat_charge or 0.0) + ext_charge
    combined_discharge = (bat_discharge or 0.0) + ext_discharge

    # What the input does not cover is the battery's contribution to the
    # bus. With no input this equals ``dc_bus_out`` (the classic no-input
    # ratio); with solar supplement it isolates the battery's marginal
    # supply; an input-dominated bus (solar covers the output, or the pack
    # is charging) yields a non-positive supply and no discharge reading.
    battery_supply = dc_bus_out - total_in_v

    # --- Activity gate ---------------------------------------------------
    # Converter genuinely does work when the battery is moving or a DC/solar
    # input is present. Deliberately excludes AC-input-only idle passthrough.
    active = (
        (bat_discharge or 0.0) >= MIN_POWER_W
        or (bat_charge or 0.0) >= MIN_POWER_W
        or dc_in >= MIN_POWER_W
        or ext_charge >= MIN_POWER_W
        or ext_discharge >= MIN_POWER_W
    )

    # --- Blended efficiencies -------------------------------------------
    # Charge ratios compare the pack's accepted charge (plus whatever the
    # bus delivers) against the input. Discharge ratios compare the
    # battery's marginal supply (``battery_supply``: output not covered by
    # input) against the combined discharge, so feeding solar into the same
    # bus cannot dilute them into a solar-utilisation ratio.
    if (bat_charge or 0.0) > 0 and total_in_v >= MIN_POWER_W:
        pct = (combined_charge + dc_bus_out) / total_in_v * 100
        data["charge_efficiency"] = _sane_efficiency_pct(pct, floor)

    if (
        (bat_discharge or 0.0) >= MIN_POWER_W
        and dc_bus_out >= MIN_POWER_W
        and battery_supply >= MIN_POWER_W
    ):
        pct = battery_supply / combined_discharge * 100
        data["discharge_efficiency"] = _sane_efficiency_pct(pct, floor)

    # --- Isolated AC/DC efficiencies ------------------------------------
    if ac_in >= MIN_POWER_W and dc_in == 0 and (bat_charge or 0.0) > 0:
        pct = (combined_charge + dc_bus_out) / ac_in * 100
        data["ac_charge_efficiency"] = _sane_efficiency_pct(pct, floor)

    if dc_in >= MIN_POWER_W and ac_in == 0 and (bat_charge or 0.0) > 0:
        pct = (combined_charge + dc_bus_out) / dc_in * 100
        data["dc_charge_efficiency"] = _sane_efficiency_pct(pct, floor)

    if is_bypass:
        pass  # ac_discharge_efficiency stays None: AC is relayed, not inverted
    elif (
        ac_out >= MIN_POWER_W
        and dc_out == 0
        and (bat_discharge or 0.0) >= MIN_POWER_W
        and battery_supply >= MIN_POWER_W
    ):
        pct = battery_supply / combined_discharge * 100
        data["ac_discharge_efficiency"] = _sane_efficiency_pct(pct, floor)

    if (
        dc_out >= MIN_POWER_W
        and (is_bypass or ac_out == 0)
        and (bat_discharge or 0.0) >= MIN_POWER_W
        and battery_supply >= MIN_POWER_W
    ):
        pct = battery_supply / combined_discharge * 100
        data["dc_discharge_efficiency"] = _sane_efficiency_pct(pct, floor)

    # --- System loss (DC-bus only) ---------------------------------------
    total_power_in = total_in_v + combined_discharge
    total_power_out = dc_bus_out + combined_charge
    data["wasted_power"] = round(max(0.0, total_power_in - total_power_out), 1)

    # --- Path efficiencies (inverter / DC-DC) ----------------------------
    # Fire whenever the respective output is active regardless of battery
    # direction (solar-powered loads); require `active` so idle AC
    # passthrough cannot fabricate a ratio.
    if not is_bypass and dc_out == 0 and ac_out >= MIN_POWER_W and active:
        inverter_input = total_power_in - combined_charge - dc_out
        if inverter_input >= MIN_POWER_W:
            data["inverter_efficiency"] = _sane_efficiency_pct(
                ac_out / inverter_input * 100, floor
            )

    ac_from_bus = 0.0 if is_bypass else ac_out
    if dc_out >= MIN_POWER_W and (is_bypass or ac_out == 0) and active:
        dc_conv_input = total_power_in - combined_charge - ac_from_bus
        if dc_conv_input >= MIN_POWER_W:
            data["dc_converter_efficiency"] = _sane_efficiency_pct(
                dc_out / dc_conv_input * 100, floor
            )

    return data


def with_diagnostics(
    data: dict, link_quality: int, signal_strength: int | None
) -> dict:
    """Attach coordinator diagnostic values (link quality, RSSI) to data.

    Applied after ``compute`` at every data-producing site so the
    ``always_update=False`` comparison sees diagnostic changes: a moved
    RSSI/link-quality makes data differ and triggers a listener dispatch.

    Known tradeoff: RSSI wiggle (±1-3 dBm between advertisements) causes
    one listener dispatch per poll even when telemetry is identical — the
    price of a fresh sensor; identical-valued entities are deduped by the
    state machine anyway.
    """
    data["link_quality"] = link_quality
    data["signal_strength"] = signal_strength
    return data
