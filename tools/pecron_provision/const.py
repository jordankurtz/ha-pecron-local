"""Constants for the standalone Pecron out-of-band provisioning tool.

VENDORED SUBSET of ``custom_components/pecron_local/const.py``: only the
pure data tables the tool needs (protocol datapoint maps, cloud region
endpoints and BLE identifiers). The Home Assistant-specific constants
(``Platform``, config-entry keys, entity tables) are deliberately not
copied so this package stays importable without Home Assistant. Keep the
copied tables in sync manually with the source file above.
"""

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
# charging pack) instead of a single struct.
TSL_ARRAY_CODES: frozenset[str] = frozenset({"charging_pack_data_jdb"})

# Cloud API regions (base URL + end-user domain secrets from the vendored
# integration copy). The same vendor data the protocol uses.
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

# Quectel BLE advertisement company ID (0x5551). The manufacturer payload
# starts with ASCII "EC" — the firmware omits the leading "QU" of the QUEC
# tag on air and the device protocol prepends the company-ID bytes at scan time.
BLE_COMPANY_ID = 21841

# GATT characteristic the protocol writes commands to and subscribes to for
# notifications (both directions on the same characteristic).
BLE_CHAR_UUID = "00009c40-0000-1000-8000-00805f9b34fb"
