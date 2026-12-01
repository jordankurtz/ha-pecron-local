"""Tests for model detection and per-model control gating (tsl.py)."""

from custom_components.pecron_local.const import (
    AC_CHARGING_POWER_OPTIONS,
    AC_CHARGING_POWER_OPTIONS_4STEP,
    DEVICE_STATUS_LABELS,
    MODEL_CONTROL_OVERRIDES,
    MODEL_HIDDEN_SENSORS,
    STANDBY_TIMEOUT_OPTIONS,
    STANDBY_TIMEOUT_OPTIONS_E1000,
    TSL_TOP,
)
from custom_components.pecron_local.tsl import (
    build_effective_controls,
    detect_model,
    model_supports_control,
    parse_quec_advertisement,
    poll_datapoint_ids,
    resolve_select_options,
)

E1000_URL = (
    "https://aiot-cdn.quectel.com/paas2/cdn/"
    "PECRON_E1000LFP_user_manual(100V~120V)_20240801.pdf"
)


# --- detect_model ---


def test_detect_model_e1000lfp_url() -> None:
    """The E1000LFP manual URL maps to product key p11vxg."""
    assert detect_model(E1000_URL) == ("p11vxg", "E1000LFP")


def test_detect_model_e1500lfp_url_no_known_product_key() -> None:
    """A known name without a product key mapping returns None for the key."""
    url = "https://aiot-cdn.quectel.com/paas2/cdn/PECRON_E1500LFP_user_manual.pdf"
    assert detect_model(url) == (None, "E1500LFP")


def test_detect_model_f3000lfp_url_no_known_product_key() -> None:
    """The F3000LFP is recognized by name and uses the generic product key."""
    url = "https://aiot-cdn.quectel.com/paas2/cdn/PECRON_F3000LFP_user_manual.pdf"
    assert detect_model(url) == (None, "F3000LFP")


def test_detect_model_e3000_not_matched_as_e300() -> None:
    """Longest names match first: E3000 must never match as E300."""
    url = "https://example.com/PECRON_E3000_user_manual.pdf"
    assert detect_model(url) == (None, "E3000")


def test_detect_model_unknown_url() -> None:
    """An unknown manual URL yields (None, None)."""
    assert detect_model("https://example.com/manual.pdf") == (None, None)


def test_detect_model_none_and_non_string() -> None:
    """Non-string manual values are rejected."""
    assert detect_model(None) == (None, None)
    # Deliberate invalid input for the runtime type guard.
    assert detect_model(123) == (None, None)  # type: ignore[arg-type]


def test_detect_model_case_insensitive() -> None:
    """Model matching is case-insensitive."""
    assert detect_model("https://x/pecron_e1000lfp_manual.pdf") == (
        "p11vxg",
        "E1000LFP",
    )


# --- The E1000LFP RW control list: dp 34/38/40/43/45/89/90 ---
# (dp 100 high_frequency_reporting is RW on the device but has no entity in
# this integration, so it is deliberately absent from MODEL_CONTROLS.)


def test_model_control_e1000lfp_supported() -> None:
    """The E1000LFP supports the documented control set."""
    for code in (
        "ac_switch_hm",
        "dc_switch_hm",
        "auto_light_flag_as",
        "machine_screen_light_as",
        "ac_charging_power_ios",
        "device_standy_times_as",
        "noastime_io",
    ):
        assert model_supports_control("p11vxg", code), code


def test_model_control_e1000lfp_unsupported() -> None:
    """The E1000LFP does not support the rest of the control set."""
    for code in (
        "device_touch_locking_as",
        "eco_quite_mode_as",
        "ac_output_voltage_io",
        "ac_output_frequency_io",
        "ups_status_hm",
    ):
        assert not model_supports_control("p11vxg", code), code


def test_model_control_e1000lfp_excludes_unmodelled_high_frequency_reporting() -> None:
    """Data point 100 is writable but has no entity here."""
    assert not model_supports_control("p11vxg", "high_frequency_reporting")


def test_model_control_unknown_model_supports_everything() -> None:
    """Models without a control list support everything."""
    assert model_supports_control("zzz", "ac_output_voltage_io")


def test_model_control_no_model_key_supports_everything() -> None:
    """A missing product key supports everything."""
    assert model_supports_control(None, "device_touch_locking_as")


# --- Per-model data point and option overrides ---


def test_model_override_e1000lfp_ids() -> None:
    """E1000LFP overrides the E3800 default data point ids."""
    controls = build_effective_controls(None, "p11vxg")
    assert controls["ac_charging_power_ios"]["id"] == 89
    assert controls["device_standy_times_as"]["id"] == 90


def test_model_override_default_ids() -> None:
    """Without a product key the static E3800 ids apply."""
    controls = build_effective_controls(None, None)
    assert controls["ac_charging_power_ios"]["id"] == 50
    assert controls["device_standy_times_as"]["id"] == 51


def test_model_override_e1000lfp_4_step_charge_power() -> None:
    """E1000LFP uses the 4-step charge-power option table."""
    options = resolve_select_options(
        "ac_charging_power_ios", AC_CHARGING_POWER_OPTIONS, "p11vxg", None
    )
    assert options == AC_CHARGING_POWER_OPTIONS_4STEP


def test_model_override_default_10_step_charge_power() -> None:
    """Other models use the 10-step charge-power option table."""
    options = resolve_select_options(
        "ac_charging_power_ios", AC_CHARGING_POWER_OPTIONS, None, None
    )
    assert options == AC_CHARGING_POWER_OPTIONS


def test_model_override_e1000lfp_standby_timeout_labels() -> None:
    """p11vxg TSL: 0=30Minute, 1=2Hour, 2=6Hour, 3=24Hour, 4=7Day."""
    options = resolve_select_options(
        "device_standy_times_as", STANDBY_TIMEOUT_OPTIONS, "p11vxg", None
    )
    assert options == STANDBY_TIMEOUT_OPTIONS_E1000
    assert options == ["30m", "2h", "6h", "24h", "7d"]


def test_model_override_default_standby_timeout() -> None:
    """Other models use the static standby-timeout option table."""
    options = resolve_select_options(
        "device_standy_times_as", STANDBY_TIMEOUT_OPTIONS, None, None
    )
    assert options == STANDBY_TIMEOUT_OPTIONS


def test_model_override_tsl_specs_fallback() -> None:
    """Cloud ENUM specs override defaults when no per-model table exists."""
    # ENUM specs shape from the productTSL response: a list of
    # {dataType, name, value} label objects, sorted by value.
    specs = [
        {"dataType": "ENUM", "name": "25%", "value": "0"},
        {"dataType": "ENUM", "name": "100%", "value": "3"},
        {"dataType": "ENUM", "name": "50%", "value": "1"},
        {"dataType": "ENUM", "name": "75%", "value": "2"},
    ]
    options = resolve_select_options(
        "ac_charging_power_ios", AC_CHARGING_POWER_OPTIONS, "other", specs
    )
    assert options == ["25%", "50%", "75%", "100%"]


def test_model_override_device_status_labels() -> None:
    """TSL: 5 = protection status (was "conservation" in older revisions)."""
    assert DEVICE_STATUS_LABELS[5] == "protection"


def test_model_override_e1000lfp_hidden_sensors() -> None:
    """The E1000LFP hides the pack-less temperature sensors."""
    hidden = MODEL_HIDDEN_SENSORS["p11vxg"]
    assert "battery_temperature" in hidden
    assert "charging_plate_temperature" in hidden
    assert "inverter_temperature" in hidden
    assert "temperature" not in hidden


# --- The example E1000LFP advertisement ---

SAMPLE_ADV = bytes.fromhex(
    # "EC" | ver=2 | pkLen=6 | "p11vxg" | dkLen=6 | dk | status | flags
    "454300020670313176786706a1b2c3d4e5f6040714"
)


def test_quec_example_advertisement() -> None:
    """The example advertisement parses into its documented fields."""
    adv = parse_quec_advertisement(SAMPLE_ADV)
    assert adv is not None
    assert adv["version"] == 2
    assert adv["product_key"] == "p11vxg"
    assert adv["device_key"] == "a1b2c3d4e5f6"
    # status 0x04: bit2 = isWifiConfig
    assert adv["status"] == 0x04
    # flags 0x0714: bit8 (dk trailing-0 cleanup) set, endpointType=3
    assert adv["flags"] == 0x0714


def test_quec_trailing_zero_cleanup() -> None:
    """Dk ending in 0 with flags bit8 set drops one trailing '0'."""
    adv = parse_quec_advertisement(
        bytes.fromhex("45430001") + bytes([1]) + b"p"
        + bytes([2]) + b"\x12\x60" + bytes([0x00]) + b"\x01\x00"
    )
    assert adv is not None
    assert adv["device_key"] == "126"


def test_quec_uppercase_flag() -> None:
    """Flags bit12 uppercases the hex dk."""
    adv = parse_quec_advertisement(
        bytes.fromhex("45430001") + bytes([1]) + b"p"
        + bytes([1]) + b"\xab" + bytes([0x00]) + b"\x10\x00"
    )
    assert adv is not None
    assert adv["device_key"] == "AB"


def test_quec_rejects_non_quec_payload() -> None:
    """Non-QUEC payloads and short payloads are rejected."""
    assert parse_quec_advertisement(b"XY0102030405") is None
    assert parse_quec_advertisement(None) is None
    assert parse_quec_advertisement(b"EC") is None
    assert parse_quec_advertisement(b"EC" + b"\x00" * 6) is None
    # The 9-byte layout (empty pk and dk) reconstructs to 11 bytes after the
    # protocol's "QU" prepend, below the protocol decoder's 12-byte guard.
    assert (
        parse_quec_advertisement(
            b"EC" + (2).to_bytes(2, "big") + bytes([0, 0, 0]) + b"\x00\x00"
        )
        is None
    )


def test_quec_accepts_sdk_minimum_payload() -> None:
    """The 10-byte on-air minimum (one product-key byte) is accepted.

    Reconstructed with "QU" that is exactly the 12 bytes
    the protocol decoder requires; a real E1000LFP payload is longer.
    """
    minimal = (
        b"EC"
        + (2).to_bytes(2, "big")
        + bytes([1])
        + b"p"
        + bytes([0])
        + bytes([0])
        + b"\x00\x00"
    )
    assert len(minimal) == 10

    adv = parse_quec_advertisement(minimal)

    assert adv is not None
    assert adv["version"] == 2
    assert adv["product_key"] == "p"
    assert adv["device_key"] == ""
    assert adv["status"] == 0
    assert adv["flags"] == 0


# --- Malformed advertisement lengths ---


def test_quec_rejects_overlong_product_key() -> None:
    """A product-key length beyond the payload is rejected."""
    data = (
        b"EC"
        + (2).to_bytes(2, "big")
        + bytes([200])
        + b"p"
        + bytes([1])
        + b"\x01"
        + bytes([0])
        + b"\x00\x00"
    )
    assert parse_quec_advertisement(data) is None


def test_quec_rejects_overlong_device_key() -> None:
    """A device-key length beyond the payload is rejected."""
    data = (
        b"EC"
        + (2).to_bytes(2, "big")
        + bytes([1])
        + b"p"
        + bytes([200])
        + b"\x01"
        + bytes([0])
        + b"\x00\x00"
    )
    assert parse_quec_advertisement(data) is None


# --- TSL blob merge into effective controls ---


def test_build_effective_controls_applies_tsl_ids_specs_and_aliases() -> None:
    """Cloud TSL overrides ids/specs and resolves the cloud-code alias."""
    tsl = {
        "ac_charging_power_ios": {"id": 91},
        "machine_screen_light_as": {"id": 45, "specs": {"enum": ["a", "b"]}},
        "false_touch_us": {"id": 42},
        "unknown_cloud_code": {"id": 999},
    }

    effective = build_effective_controls(tsl, None)

    assert effective["ac_charging_power_ios"]["id"] == 91
    assert effective["machine_screen_light_as"]["specs"] == {"enum": ["a", "b"]}
    assert effective["device_touch_locking_as"]["id"] == 42
    assert "unknown_cloud_code" not in effective


def test_resolve_select_options_bad_specs_fall_back() -> None:
    """Malformed specs are skipped and the defaults returned."""
    options = resolve_select_options(
        "ac_charging_power_ios",
        ["default"],
        None,
        ["not-a-dict", {"name": "A", "value": "not-an-int"}],
    )
    assert options == ["default"]


def test_resolve_select_options_legacy_enum_blob() -> None:
    """The legacy {"enum": [...]} blob is accepted; empty falls back."""
    assert resolve_select_options(
        "code", ["default"], None, {"enum": ["a", "b"]}
    ) == ["a", "b"]
    assert (
        resolve_select_options("code", ["default"], None, {"enum": []})
        == ["default"]
    )


# --- cmd-17 poll id set ---


def test_poll_ids_use_stored_tsl_ids_sorted_and_unique() -> None:
    """A stored TSL blob is the authority; ids are sorted and deduplicated."""
    tsl = {
        "ac_charging_power_ios": {"id": 91},
        "machine_screen_light_as": {"id": 45},
        "ac_switch_hm": {"id": 40},
        "alias_property": {"id": 45},
        "no_id": {"specs": None},
        "not_a_dict": "junk",
    }

    ids = poll_datapoint_ids(tsl, "p11vxg")

    assert ids == [40, 45, 91]


def test_poll_ids_fall_back_to_builtin_model_and_overrides() -> None:
    """Without a usable TSL the built-in ids plus model overrides apply."""
    assert poll_datapoint_ids(None, None) == sorted(TSL_TOP)
    assert poll_datapoint_ids({}, "p11vxg") == sorted(
        set(TSL_TOP) | set(MODEL_CONTROL_OVERRIDES["p11vxg"].values())
    )
    # A TSL blob with no valid id entries falls through to the built-ins.
    assert poll_datapoint_ids({"no_id": {}}, None) == sorted(TSL_TOP)


def test_resolve_select_options_keeps_missing_name_slot_aligned() -> None:
    """An entry without a name keeps its index (value fallback label)."""
    specs = [
        {"dataType": "ENUM", "name": "low", "value": "0"},
        {"dataType": "ENUM", "value": "1"},
        {"dataType": "ENUM", "name": "high", "value": "2"},
    ]

    options = resolve_select_options("code", ["default"], None, specs)

    assert options == ["low", "1", "high"]
    # Index 1 keeps the device's value-1 slot instead of shifting "high" to 1.
    assert options.index("high") == 2
