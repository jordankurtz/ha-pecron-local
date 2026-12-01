"""Constants for the Pecron Local integration."""

from enum import StrEnum

from homeassistant.const import Platform

DOMAIN = "pecron_local"

PLATFORMS: list[Platform] = [
    Platform.SENSOR,
    Platform.BINARY_SENSOR,
    Platform.SWITCH,
    Platform.SELECT,
]

CONF_AUTH_KEY = "auth_key"
CONF_HOST = "host"
CONF_MAC = "mac"
CONF_POLL_INTERVAL = "poll_interval"

# Cloud account credentials (entry data). Stored only when setup went
# through the "Sign in with Pecron account" path, so the token can be
# re-fetched for optional cloud ENUM writes; redacted in diagnostics.
CONF_EMAIL = "email"
CONF_PASSWORD = "password"
CONF_PREFERRED_TRANSPORT = "preferred_transport"
CONF_KEEP_ALIVE = "keep_alive"
CONF_REUSE_WRITE_SESSION = "reuse_write_session"
CONF_EFFICIENCY_FLOOR_PCT = "efficiency_floor_pct"
CONF_REGION = "region"
CONF_DEVICE_KEY = "device_key"
CONF_PRODUCT_KEY = "product_key"
CONF_MODEL = "model"
CONF_TSL = "tsl"

# External expansion battery (options flow only): a non-Pecron battery on
# the device's DC bus (expansion port, after the internal BMS) — invisible
# to the device's own V x I telemetry, so its power is folded into the
# derived battery/efficiency family externally.
CONF_EXTERNAL_BATTERY_ENABLED = "external_battery_enabled"
CONF_EXTERNAL_BATTERY_POWER_ENTITY = "external_battery_power_entity"
CONF_EXTERNAL_BATTERY_SOC_ENTITY = "external_battery_soc_entity"

# Route ENUM select writes through the Pecron cloud REST API (options flow
# only, requires stored credentials). Local enum writes use the protocol's type-2
# value encoding; the cloud route stays available as an option for firmware
# that still ignores a particular enum setting. Read-back verification
# always stays local.
CONF_ENUM_VIA_CLOUD = "enum_via_cloud"

DEFAULT_POLL_INTERVAL = 30
DEFAULT_PORT = 6607
# Keep-alive defaults OFF: while the GATT session is up the device cannot
# advertise, so Signal strength goes unknown (the bluetooth manager's
# unavailable sweep drops it from history) and the adapter stays tied up.
# Enable to avoid a full connect+handshake per poll and receive continuous
# datapoint pushes between polls.
DEFAULT_KEEP_ALIVE = False
DEFAULT_REUSE_WRITE_SESSION = True

MIN_POLL_INTERVAL = 10

# Coordinator sleep between reconnect attempts of the SAME transport
# (saturated Bluetooth adapters need a moment to release the connection
# slot). No delay on transport failover (BLE→TCP). One second: the whole
# poll still has to fit inside the next update interval.
RETRY_BACKOFF_S = 1.0

# Telemetry collection windows (transport/tcp.py and transport/ble.py).
#
# The protocol reads a response with a per-packet socket timeout: 3.0 s for
# models that reply with a single packet, overridden to 5.0 s for E3600/
# E3600LFP/E3800/E3800LFP, which spread one snapshot over 3-4 packets with
# documented 3-4 s gaps. Mirroring that table keeps the integration's fast
# path for the models documented as single-packet while waiting long enough
# for a late packet on the documented splitters; an unknown model falls back
# to the default so a newly seen device is never cut off early.
INTER_PACKET_TIMEOUT_DEFAULT_S = 3.0
INTER_PACKET_TIMEOUT_OVERRIDES_S: dict[str, float] = {
    "E3600": 5.0,
    "E3600LFP": 5.0,
    "E3800": 5.0,
    "E3800LFP": 5.0,
}
# Fast path: models documented as single-packet end a
# collection this long after the last packet instead of paying the full
# per-model window on every poll.
COLLECT_FAST_SILENCE_S = 0.5


class TransportPreference(StrEnum):
    """Preferred transport order."""

    TCP = "tcp"
    BLE = "ble"


# Keep-alive watchdog: force-disconnect if no data for this long. Four
# heartbeat intervals (4 x 27 s = 108 s) plus margin — the device drops
# the link without the pings, so a mostly-full minute of silence beyond
# the pings means the session is already gone.
KEEP_ALIVE_STALE_SECONDS = 120.0

# Config-flow suspension window (300 s = 5 minutes). While a reconfigure or
# reauth flow probes the connection, the running coordinator suspends (drops
# its transports — a held GATT session keeps the device from advertising and
# occupies the proxy/adapter connection slot, which makes the probe fail on
# BLE-only entries). The window is re-armed before every probe, so 5 minutes
# comfortably covers filling several forms; it auto-expires so an abandoned
# flow cannot leave the entry dead, and the flow resumes the coordinator
# immediately on abort.
CONFIG_FLOW_SUSPEND_S = 300.0

# Derived-math validity thresholds.
MIN_POWER_W = 5.0
# Sanity floor for the efficiency family: ratios below it are rejected as
# noise. Configurable per entry (options flow) — 10 %-80 % in 10 % steps;
# lowering it surfaces ratios polluted by unmeasured loads (e.g. the
# inverter's idle draw while AC output runs without an AC load).
DEFAULT_EFFICIENCY_FLOOR_PCT = 80.0
# Options-flow choices: 10 %-80 % in 10 % steps (value → dropdown label).
EFFICIENCY_FLOOR_OPTIONS = {
    80: "80 %",
    70: "70 %",
    60: "60 %",
    50: "50 %",
    40: "40 %",
    30: "30 %",
    20: "20 %",
    10: "10 %",
}

# Device sentinel values.
REMAIN_TIME_SENTINEL = 65535
# remain_time values this low with a high SoC are unreliable over local.
REMAIN_TIME_LOCAL_MAX_RELIABLE = 5
REMAIN_TIME_MIN_SOC_FOR_DISTRUST = 50

# TSL numeric ID → TSL code (from the TSL top-level table)
TSL_TOP: dict[int, str] = {
    1: "battery_percentage",
    2: "remain_time",
    3: "remain_charging_time",
    4: "total_input_power",
    5: "total_output_power",
    27: "ups_status_hm",
    28: "dc_data_input_hm",
    29: "ac_data_input_hm",
    30: "dc_data_output_hm",
    31: "ac_data_output_hm",
    32: "ac_output_voltage_io",
    33: "ac_output_frequency_io",
    34: "noastime_io",
    35: "host_packet_data_jdb",
    36: "charging_pack_data_jdb",
    37: "device_status_hm",
    38: "dc_switch_hm",
    39: "add_bat_status_hm",
    40: "ac_switch_hm",
    41: "device_mode_info",
    42: "device_touch_locking_as",
    43: "auto_light_flag_as",
    44: "eco_quite_mode_as",
    45: "machine_screen_light_as",
    46: "ups_start_charge_value_as",
    47: "battery_temp",
    48: "charging_plate_temp",
    49: "inverter_temp",
    50: "ac_charging_power_ios",
    51: "device_standy_times_as",
    52: "device_manual",
    55: "dc_charging_power_enable",
    56: "bypass_enable",
    86: "battery_coding_us",
    87: "beep_voice_us",
    89: "battery_indicator_us",
    90: "FAULT_ALARM_ENUM",
    91: "battery_heating_mode",
    92: "charging_limit_voltage",
    93: "discharge_limiting_voltage",
    94: "charging_current_limit",
    95: "discharge_limiting_current",
    100: "high_frequency_reporting",
}

TSL_STRUCT: dict[str, dict[int, str]] = {
    # Matches the TSL_STRUCT table exactly. Sub-field IDs
    # beyond these are not confirmed for local transport and must not be
    # invented — unknown sub-IDs decode as "field_<id>" and are ignored.
    "host_packet_data_jdb": {
        1: "host_packet_electric_percentage",
        2: "host_packet_voltage",
        3: "host_packet_current",
        4: "host_packet_temp",
        5: "host_packet_status",
    },
    "ac_data_output_hm": {
        1: "ac_output_hz",
        2: "ac_output_voltage",
        3: "ac_output_pf",
        4: "ac_output_power",
    },
    "dc_data_output_hm": {1: "dc_output_power"},
    "ac_data_input_hm": {1: "ac_power"},
    # Only sub-ID 1 (dc_input_power) is confirmed for local transport —
    # per-port detail fields (DC5521/GX16MF) come from cloud MQTT only, so
    # their local sub-IDs are unknown and NOT mapped here.
    "dc_data_input_hm": {1: "dc_input_power"},
    "charging_pack_data_jdb": {
        1: "charging_pack_num",
        2: "charging_pack_battery",
        3: "charging_pack_voltage",
        4: "charging_pack_current",
        5: "charging_pack_temp",
        6: "charging_pack_status",
    },
}

# TSL codes whose STRUCT payload is an array of structs (one element per
# charging pack) instead of a single struct. Kept here with the rest of the
# schema so the generic TTLV parser does not special-case a domain key.
TSL_ARRAY_CODES: frozenset[str] = frozenset({"charging_pack_data_jdb"})

# Cloud TSL code → HA code aliases (cloud uses a different code name for the
# same control that HA calls something else).
CLOUD_TSL_ALIASES: dict[str, str] = {
    "false_touch_us": "device_touch_locking_as",
}

# Per-model data point ID overrides. Static CONTROLS defaults match the
# E300/E3800 family; the E1000LFP (product key p11vxg) assigns different IDs.
MODEL_CONTROL_OVERRIDES: dict[str, dict[str, int]] = {
    "p11vxg": {
        "ac_charging_power_ios": 89,
        "device_standy_times_as": 90,
    },
}

# Product key → marketing model name (for DeviceInfo.model).
PRODUCT_MODELS: dict[str, str] = {
    "p11vxg": "E1000LFP",
}

# Model names matched in the local `device_manual` URL (dp 52, RO TEXT,
# e.g. "https://aiot-cdn.quectel.com/paas2/cdn/PECRON_E1000LFP_user_manual...").
# Longest names first so "E3000" is not matched as "E300".
MODEL_URL_NAMES: list[str] = [
    "E1000LFP", "F3000LFP", "E1500LFP", "E3800LFP", "E3600LFP",
    "E3000", "E2000", "E300", "WB12200",
]

# Model name → product key (only keys with known per-model overrides).
MODEL_URL_PATTERNS: dict[str, str] = {
    "E1000LFP": "p11vxg",
}

# Product key → writable control codes supported by that model's firmware.
# From the E1000LFP control dump:
# dp 34/38/40/43/45/89/90/100 are RW; touch lock (42), eco mode (44),
# AC output voltage (32) and frequency (33) are NOT writable on the E1000.
# Models without an entry expose the full control set.
MODEL_CONTROLS: dict[str, frozenset[str]] = {
    "p11vxg": frozenset({
        "noastime_io",
        "dc_switch_hm",
        "ac_switch_hm",
        "auto_light_flag_as",
        "machine_screen_light_as",
        "ac_charging_power_ios",
        "device_standy_times_as",
    }),
}

# Product key → sensor entity keys the model does not report. The E1000LFP
# has no top-level battery/charging-plate/inverter temperature datapoints
# (ids 47/48/49 are absent from its live TSL and control dump) — its battery
# temperature arrives as host_packet_temp inside the host-packet struct,
# which the primary "temperature" sensor reads.
MODEL_HIDDEN_SENSORS: dict[str, frozenset[str]] = {
    "p11vxg": frozenset({
        "battery_temperature",
        "charging_plate_temperature",
        "inverter_temperature",
    }),
}

# Quectel BLE advertisement company ID (0x5551). The manufacturer payload
# starts with ASCII "EC" — the firmware omits the leading "QU" of the QUEC
# tag on air and the device protocol prepends the company-ID bytes at scan
# time.
BLE_COMPANY_ID = 21841

# Sensor field lookup: logical name → list of (key path) to try in kv dict
SENSOR_FIELDS: dict[str, list[tuple]] = {
    "battery": [
        ("host_packet_data_jdb", "host_packet_electric_percentage"),
        ("battery_percentage",),
    ],
    "host_battery": [
        ("host_packet_data_jdb", "host_packet_electric_percentage"),
    ],
    "voltage": [
        ("host_packet_data_jdb", "host_packet_voltage"),
        ("voltage",),
    ],
    "current": [("host_packet_data_jdb", "host_packet_current"), ("current",)],
    "temperature": [
        ("host_packet_data_jdb", "host_packet_temp"),
        ("battery_temp",),
    ],
    "battery_temperature": [("battery_temp",)],
    "charging_plate_temperature": [("charging_plate_temp",)],
    "inverter_temperature": [("inverter_temp",)],
    "device_status": [("device_status_hm",)],
    "total_input_power": [("total_input_power",)],
    "total_output_power": [("total_output_power",)],
    "ac_input_power": [("ac_data_input_hm", "ac_power")],
    "ac_output_power": [("ac_data_output_hm", "ac_output_power")],
    "dc_input_power": [("dc_data_input_hm", "dc_input_power")],
    "dc_output_power": [("dc_data_output_hm", "dc_output_power")],
    "ac_output_voltage": [("ac_data_output_hm", "ac_output_voltage")],
    "ac_output_frequency": [("ac_data_output_hm", "ac_output_hz")],
    "ac_power_factor": [("ac_data_output_hm", "ac_output_pf")],
    "time_to_empty": [("remain_time",)],
    "time_to_full": [("remain_charging_time",)],
    "ac_output": [("ac_switch_hm",)],
    "dc_output": [("dc_switch_hm",)],
    "auto_screen_light": [("auto_light_flag_as",)],
    "touch_panel_lock": [("device_touch_locking_as",)],
    "eco_mode": [("eco_quite_mode_as",)],
    "ups_mode": [("ups_status_hm",)],
    "expansion_pack": [("add_bat_status_hm",)],
}

# Enum decode tables
DEVICE_STATUS_LABELS: dict[int, str] = {
    0: "shut_down", 1: "charging", 2: "dc_discharge",
    3: "ac_discharge", 4: "standby", 5: "protection",
}

# Expansion-pack status enum (the pack-status labels):
# 0=no charge, 1=cascade charging, 2=balance no charge, 3=balanced
# charging, 4=no connection.
PACK_STATUS_LABELS: dict[int, str] = {
    0: "no_charge",
    1: "cascade_charging",
    2: "balance_no_charge",
    3: "balanced_charging",
    4: "no_connection",
}

# Fields where a zero is a legitimate state and must not be filtered as a
# placeholder (keeps switch False states through the cache merge).
BOOL_FIELDS: frozenset[str] = frozenset({
    "ac_switch_hm", "dc_switch_hm", "ups_status_hm", "bypass_enable",
    "device_touch_locking_as", "auto_light_flag_as", "eco_quite_mode_as",
    "add_bat_status_hm", "beep_voice_us",
})

# Aggregate/remaining-time fields whose zero readings in HOST-shape packets
# are placeholders (host-zero guard); a zero from
# an overall-shape packet is a genuine reading and is accepted.
HOST_SHAPE_ZERO_FIELDS: frozenset[str] = frozenset({
    "total_input_power",
    "total_output_power",
    "remain_time",
    "remain_charging_time",
})

# Control definitions: TSL code → {id, type, desc}
CONTROLS: dict[str, dict] = {
    "ac_switch_hm": {"id": 40, "type": "BOOL", "desc": "AC output"},
    "dc_switch_hm": {"id": 38, "type": "BOOL", "desc": "DC output"},
    "ups_status_hm": {"id": 27, "type": "BOOL", "desc": "UPS mode"},
    "device_touch_locking_as": {"id": 42, "type": "BOOL", "desc": "Touch lock"},
    "auto_light_flag_as": {"id": 43, "type": "BOOL", "desc": "Auto screen light"},
    "eco_quite_mode_as": {"id": 44, "type": "BOOL", "desc": "Eco/quiet mode"},
    "machine_screen_light_as": {"id": 45, "type": "ENUM", "desc": "Screen brightness"},
    "ac_charging_power_ios": {"id": 50, "type": "ENUM", "desc": "AC charging power"},
    "device_standy_times_as": {"id": 51, "type": "ENUM", "desc": "Standby timeout"},
    "ac_output_voltage_io": {"id": 32, "type": "ENUM", "desc": "AC output voltage"},
    "ac_output_frequency_io": {"id": 33, "type": "ENUM", "desc": "AC output frequency"},
    "noastime_io": {"id": 34, "type": "ENUM", "desc": "Auto-off time"},
}

# Select option label tables (translation keys resolved in the frontend).
AC_CHARGING_POWER_OPTIONS: list[str] = [
    "0%", "10%", "20%", "30%", "40%", "50%", "60%", "70%", "80%", "90%", "100%"
]
# E1000-class firmware only accepts 4 charge-power steps (device indices 0-3);
# indices 4-10 are invalid and intermediate values are misinterpreted. The
# captured live TSL for p11vxg confirms it: tests/fixtures/tsl_p11vxg.json
# `ac_charging_power_ios` (dp 89) specs are exactly 25/50/75/100 % at
# indices 0-3.
AC_CHARGING_POWER_OPTIONS_4STEP: list[str] = ["25%", "50%", "75%", "100%"]
SCREEN_BRIGHTNESS_OPTIONS: list[str] = ["5%", "20%", "50%", "80%", "100%"]
STANDBY_TIMEOUT_OPTIONS: list[str] = [
    "24h", "48h", "7d", "14d", "always_on",
]
AC_VOLTAGE_OPTIONS: list[str] = ["100V", "110V", "120V", "220V", "230V", "240V"]
AC_FREQUENCY_OPTIONS: list[str] = ["50Hz", "60Hz"]
AUTO_OFF_OPTIONS: list[str] = ["off", "1h", "2h", "3h", "4h"]
# E1000LFP standby enum per the p11vxg TSL
# (tests/fixtures/tsl_p11vxg.json, `device_standy_times_as` dp 90):
# 0=30min, 1=2H, 2=6H, 3=24H, 4=7D.
STANDBY_TIMEOUT_OPTIONS_E1000: list[str] = ["30m", "2h", "6h", "24h", "7d"]

# Per-model select option tables: TSL code → options for that model.
# Overrides AC_CHARGING_POWER_OPTIONS (the E3800-family 10-step default)
# and STANDBY_TIMEOUT_OPTIONS (the E3800/WB labels) for the E1000LFP.
MODEL_SELECT_OPTIONS: dict[str, dict[str, list[str]]] = {
    "p11vxg": {
        "ac_charging_power_ios": AC_CHARGING_POWER_OPTIONS_4STEP,
        "device_standy_times_as": STANDBY_TIMEOUT_OPTIONS_E1000,
    },
}

# Cloud API regions
REGIONS: dict[str, dict] = {
    "na": {
        "name": "North America",
        "base_url": "https://iot-api.landecia.com",
        "user_domain": "C.DM.10351.1",
        "user_domain_secret": "FA5ZHXSka8y9GHvU91Hz1vWvaDSHE2mGW5B7bpn3fXTW",
        "user_domain_fallback": "U.DM.10351.1",
        "user_domain_secret_fallback": "HARsQXfeex8vxyaPRAM8fyjqqVuH2uxAGQ3inJ8XxTiB",
    },
    "eu": {
        "name": "Europe",
        "base_url": "https://iot-api.acceleronix.io",
        "user_domain": "C.DM.10351.1",
        "user_domain_secret": "FA5ZHXSka8y9GHvU91Hz1vWvaDSHE2mGW5B7bpn3fXTW",
    },
    "cn": {
        "name": "China",
        "base_url": "https://iot-api.quectelcn.com",
        "user_domain": "C.DM.5903.1",
        "user_domain_secret": "EufftRJSuWuVY7c6txzGifV9bJcfXHAFa7hXY5doXSn7",
    },
}

BLE_CHAR_UUID = "00009c40-0000-1000-8000-00805f9b34fb"
