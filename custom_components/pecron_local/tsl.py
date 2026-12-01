"""Effective control (data point ID) and select-option resolution."""

from .const import (
    CLOUD_TSL_ALIASES,
    CONTROLS,
    MODEL_CONTROL_OVERRIDES,
    MODEL_CONTROLS,
    MODEL_SELECT_OPTIONS,
    MODEL_URL_NAMES,
    MODEL_URL_PATTERNS,
    TSL_TOP,
)


def detect_model(device_manual: str | None) -> tuple[str | None, str | None]:
    """Return (product_key, model_name) parsed from the local device_manual URL.

    The device reports its manual URL (dp 52) in local telemetry; it embeds
    the marketing model name, e.g. ".../PECRON_E1000LFP_user_manual(100V~120V)....pdf".
    Longest names are matched first so "E3000" never matches as "E300".
    """
    if not isinstance(device_manual, str):
        return None, None
    url = device_manual.upper()
    for name in MODEL_URL_NAMES:
        if name in url:
            return MODEL_URL_PATTERNS.get(name), name
    return None, None


def model_supports_control(product_key: str | None, code: str) -> bool:
    """Return True when the model's firmware can write this control.

    Models without a MODEL_CONTROLS entry support the full control set.
    """
    if not product_key:
        return True
    supported = MODEL_CONTROLS.get(product_key)
    return supported is None or code in supported


def ha_to_cloud_code(ha_code: str) -> str:
    """Map an HA control code to the cloud TSL code for cloud writes.

    Reverse of CLOUD_TSL_ALIASES; the cloud uses the same code name as HA
    for every control except the aliased ones.
    """
    for cloud_code, ha_key in CLOUD_TSL_ALIASES.items():
        if ha_key == ha_code:
            return cloud_code
    return ha_code


def parse_quec_advertisement(data: bytes | None) -> dict | None:
    """Parse a Quectel BLE advertisement payload (company 0x5551 = 21841).

    The firmware omits the leading "QU" of the QUEC tag on air (saving two
    advertising bytes) and the device protocol prepends the company-ID bytes (51 55)
    at scan time, so the payload HA hands us starts with ASCII "EC".
    Layout:

        "EC" | version u16 BE | pkLen | pk ASCII | dkLen | dk raw bytes |
        status u8 | flags u16 BE

    flags bit8 drops a trailing '0' of the hex dk; bit12 uppercases it.
    The dk is returned lowercase (the caller normalizes to the cloud's
    uppercase convention). The advertisement format rejects anything shorter than 12 bytes on its
    *reconstructed* buffer, i.e. fewer than 10 bytes on air after the 2-byte
    tag suffix. The fixed on-air layout is 9 bytes (2 tag + 2
    version + 1 pkLen + 1 dkLen + 1 status + 2 flags), so a 9-byte payload
    with both key lengths zero reconstructs to 11 and is structurally
    invalid for the protocol.
    """
    if not isinstance(data, (bytes, bytearray)) or len(data) < 10:
        return None
    data = bytes(data)
    if data[:2] != b"EC":
        return None
    version = int.from_bytes(data[2:4], "big")
    pos = 4
    pk_len = data[pos]
    pos += 1
    if pos + pk_len + 1 > len(data):
        return None
    product_key = data[pos: pos + pk_len].decode("ascii", errors="replace")
    pos += pk_len
    dk_len = data[pos]
    pos += 1
    if pos + dk_len + 3 > len(data):
        return None
    device_key = data[pos: pos + dk_len].hex()
    pos += dk_len
    status = data[pos]
    pos += 1
    # Big-endian here follows the documented on-air layout and worked
    # example in the protocol (flags 0x0714, bit 8 set). The
    # protocol combines the same two bytes in the opposite order; the
    # divergence is currently harmless because callers treat the device key
    # case-insensitively and the example E1000LFP key has no trailing zero
    # to trim.
    flags = int.from_bytes(data[pos: pos + 2], "big")
    if flags & 0x0100 and device_key.endswith("0"):
        device_key = device_key[:-1]
    if flags & 0x1000:
        device_key = device_key.upper()
    return {
        "version": version,
        "product_key": product_key,
        "device_key": device_key,
        "status": status,
        "flags": flags,
    }


def build_effective_controls(
    tsl: dict | None = None, product_key: str | None = None
) -> dict:
    """Merge cloud TSL IDs and per-model overrides into canonical CONTROLS.

    Different Pecron models assign different data point IDs to the same
    controls (e.g. the E1000LFP uses IDs 89/90 where the E3800 family uses
    50/51). Precedence: cloud TSL (authoritative, per-device) → static model
    overrides (by product key) → static CONTROLS defaults.
    """
    effective = {k: dict(v) for k, v in CONTROLS.items()}

    if product_key and product_key in MODEL_CONTROL_OVERRIDES:
        for code, dp_id in MODEL_CONTROL_OVERRIDES[product_key].items():
            if code in effective:
                effective[code]["id"] = dp_id

    if tsl:
        cloud_to_ha: dict[str, str] = {k: k for k in CONTROLS}
        cloud_to_ha.update(CLOUD_TSL_ALIASES)
        for cloud_code, info in tsl.items():
            ha_key = cloud_to_ha.get(cloud_code)
            if ha_key and ha_key in effective:
                effective[ha_key]["id"] = info["id"]
                if "specs" in info:
                    effective[ha_key]["specs"] = info["specs"]

    return effective


def poll_datapoint_ids(
    tsl: dict | None = None, product_key: str | None = None
) -> list[int]:
    """Return the sorted, unique dp ids a cmd-17 poll must request.

    Ground truth: commands 17/49 take a plain
    payload list of BE u16 datapoint ids, and only cmd 49 documents
    ``empty = all`` — the protocol polls cmd 17 with the ids from the TSL
    model. The stored cloud TSL blob (``entry.data[CONF_TSL]``) is the
    per-device authority; without one, fall back to the built-in TSL_TOP
    table plus the detected model's id overrides.
    """
    if tsl:
        ids = {
            info["id"]
            for info in tsl.values()
            if isinstance(info, dict) and isinstance(info.get("id"), int)
        }
        if ids:
            return sorted(ids)
    ids = set(TSL_TOP)
    if product_key:
        ids.update(MODEL_CONTROL_OVERRIDES.get(product_key, {}).values())
    return sorted(ids)


def resolve_select_options(
    code: str,
    default_options: list[str],
    product_key: str | None = None,
    tsl_specs: dict | list | None = None,
) -> list[str]:
    """Resolve the option table for a select control.

    Precedence: per-model overrides (MODEL_SELECT_OPTIONS) → cloud TSL specs
    → the static default options for the control.

    TSL specs come from the live productTSL response: ENUM/BOOL specs are a
    list of ``{dataType, name, value}`` label objects (sorted by value so
    the list index matches the device enum index); the legacy blob format
    (``{"enum": [...]}``) is also accepted.
    """
    if product_key and product_key in MODEL_SELECT_OPTIONS:
        options = MODEL_SELECT_OPTIONS[product_key].get(code)
        if options:
            return list(options)
    if isinstance(tsl_specs, list) and tsl_specs:
        try:
            entries = sorted(
                (s for s in tsl_specs if isinstance(s, dict)),
                key=lambda s: int(s.get("value", 0)),
            )
            # One label per entry: the list index must stay aligned with
            # the device enum index, so an entry without a name keeps its
            # slot with its value as the fallback label instead of being
            # dropped (which would shift every later option).
            options = [
                str(s["name"]) if s.get("name") is not None else str(s.get("value", 0))
                for s in entries
            ]
            if options:
                return options
        except (TypeError, ValueError):
            pass
    if isinstance(tsl_specs, dict) and "enum" in tsl_specs:
        options = list(tsl_specs["enum"])
        if options:
            return options
    return default_options
