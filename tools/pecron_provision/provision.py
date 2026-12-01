"""Pure provisioning logic for the out-of-band Pecron tool.

Everything in this module is a software-only protocol implementation based
on the integration's protocol package. It contains no BLE, HTTP or Home
Assistant imports, so it can be exercised offline.

EXPERIMENTAL / UNVERIFIED: the binding and Wi-Fi provisioning paths in
this module have never been validated against live hardware from this
tool. Payload shapes, field ids, response command ids and the plaintext
presence of the credential (id9) are speculative until a device confirms
them. See ``README.md`` in this package for the full unverified list.
"""
import base64
import binascii
import hashlib

from .protocol import aes_encrypt, parse_fields
from .protocol.report import encode_bytes_item, encode_num_item

# --------------------------------------------------------------------------
# Command ids (decimal)
# --------------------------------------------------------------------------
# Protocol constants disagree on the bind response id: the protocol
# list 28690 (0x7012) while some constants say 28696 (0x7018). The tool
# accepts both and matches primarily by echoed pktID; see
# ble.QuecClient.request.
CMD_BIND = 28695  # 0x7017 — bind / unbind / reset request
CMD_BIND_RESP: tuple[int, ...] = (28690, 28696)  # 0x7012 / 0x7018 (ambiguous)
CMD_NETCONFIG = 28688  # 0x7010 — plaintext pre-login Wi-Fi provisioning
CMD_NETCONFIG_RESP: tuple[int, ...] = (28689, 28690, 28696)  # response id not confirmed
CMD_NETCONFIG_V2 = 28757  # 0x7055 — authenticated (or v2-obfuscated) net config
CMD_NETCONFIG_V2_RESP = 28758  # 0x7056 — id12 == false means refused
CMD_DEVICE_STATUS = 28692  # 0x7014 — id10 status, id11 error

# Device net-config status values (28692 id10), matching the protocol's
# status table; README.md and VALIDATION.md use the same values.
NET_STATUS: dict[int, str] = {
    16: "scanning",
    32: "connecting",
    48: "cloud authing",
    64: "cloud login",
    80: "cloud resting",
    96: "cloud binding",
    0xFFFE: "success",
    0xFFFF: "fail",
}

# Device net-config error values (28692 id11), documented only: these four
# codes were not found in any protocol (the verified part is the
# NET_STATUS table above). They are kept for human diagnostics only — no
# decision logic depends on them — and unknown codes are always shown
# numerically rather than guessed. VALIDATION.md records the provenance.
NET_ERRORS: dict[int, str] = {
    257: "connect failed",
    259: "wrong password",
    262: "DHCP failed",
    265: "no internet",
}

# Default MCC per cloud region. UNVERIFIED: the client derives MCC from the
# phone's network; the tool uses the region's country-code fallback unless
# --mcc is given.
REGION_DEFAULT_MCC: dict[str, int] = {"na": 310, "eu": 262, "cn": 460}


def parse_quec_advertisement(data: bytes | None) -> dict | None:
    """Parse a Quectel BLE advertisement payload (company 0x5551 = 21841).

    VENDORED COPY of ``custom_components/pecron_local/tsl.py``
    ``parse_quec_advertisement`` (docstring trimmed). It stays standalone
    here because the tool must work without the integration installed.

    The firmware omits the leading "QU" of the QUEC tag on air (saving two
    advertising bytes) and the device protocol prepends the company-ID bytes
    (51 55) at scan time, so the payload starts with ASCII "EC". Layout:

        "EC" | version u16 BE | pkLen | pk ASCII | dkLen | dk raw bytes |
        status u8 | flags u16 (protocol: little-endian)

    Protocol fidelity (deliberate divergence from the integration and from
    the protocol): the documented decoder combines the two on-air flag
    bytes little-endian — ``flags = later << 8 | earlier``, where ``later``
    is the second byte. That swaps which on-air bits the protocol's checks
    see: bit 8 (drop a trailing '0' of the hex dk) and bit 12 (uppercase the
    dk) now come from the *second* on-air byte. The integration keeps the
    documented big-endian reading (flags 0x0714 in its E1000LFP
    advertisement); this tool follows the little-endian convention. On that
    example advertisement the two readings only disagree on the dk case,
    which firmware treats case-insensitively. See ``VALIDATION.md``
    "advertisement flags".

    The advertisement format rejects anything shorter than 12 bytes on its
    *reconstructed* buffer, i.e. fewer than 10 bytes on air after the 2-byte
    tag prefix. Returns None when the payload is not a valid Quectel
    advertisement.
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
    flags = data[pos] | (data[pos + 1] << 8)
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


# --------------------------------------------------------------------------
# Binding-code helpers
# --------------------------------------------------------------------------

BINDING_CODE_BYTES = 16


def parse_binding_code(text: str) -> bytes:
    """Parse a binding code/auth key from base64, hex or a prefixed string.

    Accepted forms (the credential is always exactly 16 raw bytes):
    ``base64:<b64>``, ``hex:<32 hex chars>``, a bare 32-hex-char string or
    a bare base64 string. Raises ValueError when no form yields 16 bytes.
    """
    value = text.strip()
    if not value:
        raise ValueError("empty binding code")
    if value.startswith("hex:"):
        return _from_hex(value[4:])
    if value.startswith(("b64:", "base64:")):
        return _from_base64(value.split(":", 1)[1])
    if len(value) == 32 and all(c in "0123456789abcdefABCDEF" for c in value):
        return _from_hex(value)
    return _from_base64(value)


def _from_hex(text: str) -> bytes:
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise ValueError(f"not valid hex: {text!r}") from exc
    if len(raw) != BINDING_CODE_BYTES:
        raise ValueError(
            f"binding code must be {BINDING_CODE_BYTES} bytes, got {len(raw)}"
        )
    return raw


def _from_base64(text: str) -> bytes:
    """Decode base64, retrying once with the missing ``=`` padding restored.

    INTEROP: standard base64 encoding emits padding (the only shape the
    client produces), but a server or config file may carry the unpadded
    22-char form; append ``=`` to the next multiple of four before rejecting
    it.
    """
    candidates = [text]
    padded = text + "=" * (-len(text) % 4)
    if padded != text:
        candidates.append(padded)
    last_error: Exception | None = None
    for candidate in candidates:
        try:
            raw = base64.b64decode(candidate, validate=True)
        except (binascii.Error, ValueError) as exc:
            last_error = exc
            continue
        if len(raw) != BINDING_CODE_BYTES:
            raise ValueError(
                f"binding code must decode to {BINDING_CODE_BYTES} bytes, got {len(raw)}"
            )
        return raw
    raise ValueError(f"not valid base64: {text!r}") from last_error


def normalize_binding_code(value: object) -> bytes | None:
    """Best-effort decode of a device-supplied credential into 16 raw bytes.

    SPECULATIVE: the credential retrieved from a device response (``id9``)
    may be raw 16 bytes, base64 text or 32 hex characters. No live device
    has confirmed which form actually arrives — every plausible form is
    attempted and ``None`` is returned when none fits.
    """
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) == BINDING_CODE_BYTES:
            return raw
        try:
            return _from_base64(raw.decode("ascii", errors="strict"))
        except (ValueError, UnicodeDecodeError):
            pass
        try:
            return _from_hex(raw.decode("ascii", errors="strict"))
        except (ValueError, UnicodeDecodeError):
            return None
    if isinstance(value, str):
        try:
            return parse_binding_code(value)
        except ValueError:
            return None
    return None


def normalize_cloud_binding_code(value: object) -> bytes | None:
    """Best-effort decode of the cloud's ``deviceInfo.bindingCode``.

    INFERRED (not byte-exact): the protocol's login credential handling
    base64-encodes the UTF-8 bytes of ``bindingCode`` and the BLE login
    (the login request builder) base64-decodes that argument again, so
    the credential bytes are exactly the UTF-8 bytes of the string. The
    raw 16-byte string is therefore tried first; the generic base64/hex
    normaliser is the fallback in case firmware stores the key encoded.
    """
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if len(raw) == BINDING_CODE_BYTES:
            return raw
        return normalize_binding_code(raw)
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        if len(encoded) == BINDING_CODE_BYTES:
            return encoded
        return normalize_binding_code(value)
    return None


def mask_secret(text: str, reveal: bool = False) -> str:
    """Mask the middle of a secret for display, unless ``reveal`` is set."""
    if reveal or not text:
        return text
    if len(text) <= 12:
        return f"{text[0]}...{text[-1]}"
    return f"{text[:6]}...{text[-6:]}"


def display_material(text: str, reveal: bool = False) -> str:
    """Render credential material for console display (masked by default).

    Response fields id3/id4/id5/id10/id13 are documented as encrypted or
    server-derived material; a device may put anything in them, including a
    plaintext credential. Console output masks them unless ``reveal`` is
    set, matching the README's masking promise.
    """
    return text if reveal else mask_secret(text)


def encode_text_field(field_id: int, text: str) -> bytes:
    """Encode a BYTES TTLV field from text."""
    return encode_bytes_item(field_id, text.encode("utf-8"))


# --------------------------------------------------------------------------
# Request payload builders (binding)
# --------------------------------------------------------------------------


def build_bind_plain() -> bytes:
    """Bind request ``{id1: 1}`` — the protocol's default bind command."""
    return encode_num_item(1, 1)


def build_bind_legacy(code: bytes) -> bytes:
    """Bind request with a client-chosen code ``{id1: 1, id3: code}``.

    SPECULATIVE: the client builder exists but has no caller in the documented protocol, so
    the field type/meaning of a host-supplied binding code is unverified.
    """
    return encode_num_item(1, 1) + encode_bytes_item(3, code)


def build_bind_v2(reset_code: bytes) -> bytes:
    """Bind request ``{id1: 1, id7: resetCode}`` (v2 path).

    SPECULATIVE: the reset code field (id7) is passed through as BYTES; a
    firmware expecting a numeric field will not decode this.
    """
    return encode_num_item(1, 1) + encode_bytes_item(7, reset_code)


def build_unbind(is_init: bool = False) -> bytes:
    """Unbind request ``{id1: 2, id6: 2 when is_init else 1}``.

    Protocol fidelity: the unbind command
    builds ``id1 = 2`` and ``id6 = init flag ? 2 : 1``. The values 0 and the
    earlier ``0|1`` tool range were never sent by the protocol; ``is_init`` is
    the protocol's own flag (the caller passes whether the unbind is part of
    device initialization). The *meaning* of the flag on the firmware side
    remains unverified, but the on-wire mapping is verified against the protocol.
    """
    return encode_num_item(1, 2) + encode_num_item(6, 2 if is_init else 1)


def build_reset(certificate: bytes) -> bytes:
    """Reset request ``{id1: 3, id7: resetCertificate}``.

    WARNING: without a vendor-issued reset certificate this request is
    unverified; a bogus certificate must not be assumed harmless.
    """
    return encode_num_item(1, 3) + encode_bytes_item(7, certificate)


# --------------------------------------------------------------------------
# Request payload builders (Wi-Fi provisioning)
# --------------------------------------------------------------------------


def build_netconfig_28688(
    ssid: str,
    password: str,
    duration: int,
    url: str,
    mcc: int,
) -> bytes:
    """Build the pre-login plaintext net config (cmd 28688).

    Fields: ``{id1: ssid, id2: pwd?, id11: duration?, id13: url,
    id12: mcc}``.

    Protocol fidelity: id2 is omitted when the password is empty, id11
    (the WiFi pairing timeout) only when ``duration > 0``, and id12 only
    when a URL and MCC are supplied. The timeout comes from the pairing
    flow (60-120 s; 120 s is used by the net-config-then-bind step).

    WARNING: this path sends the Wi-Fi password in plaintext over the air.
    """
    payload = encode_text_field(1, ssid)
    if password:
        payload += encode_text_field(2, password)
    if duration > 0:
        payload += encode_num_item(11, duration)
    payload += encode_text_field(13, url)
    payload += encode_num_item(12, mcc)
    return payload


def build_netconfig_28757(
    ssid: str,
    password: str,
    mcc: int,
    url: str,
    reset_certificate: bytes | None = None,
) -> bytes:
    """Build the session net config (cmd 28757) for an authenticated session.

    Fields: ``{id1: ssid, id5: pwd, id6: mcc, id7: url,
    id11: resetCertificate?}``. The password is plaintext inside the frame
    payload, so the frame must be sent over the encrypted session (after
    login).
    """
    payload = encode_text_field(1, ssid)
    payload += encode_text_field(5, password)
    payload += encode_num_item(6, mcc)
    payload += encode_text_field(7, url)
    if reset_certificate is not None:
        payload += encode_bytes_item(11, reset_certificate)
    return payload


def v2_password_cipher(product_key: str, device_key: str) -> tuple[bytes, bytes]:
    """Derive the v2 net-config AES key/IV from the public advert keys.

    key = SHA256(pk + dk)[0:16], iv = SHA256(pk + dk)[16:32]. The inputs
    are public in the BLE advertisement, so this is obfuscation only, NOT
    confidentiality.
    """
    digest = hashlib.sha256(f"{product_key}{device_key}".encode()).digest()
    return digest[:16], digest[16:32]


def v2_encrypt_password(product_key: str, device_key: str, password: str) -> bytes:
    """AES-CBC/PKCS5-encrypt a Wi-Fi password for the v2 (unencrypted session) path."""
    key, iv = v2_password_cipher(product_key, device_key)
    return aes_encrypt(key, iv, password.encode("utf-8"))


def build_netconfig_28757_v2enc(
    ssid: str,
    product_key: str,
    device_key: str,
    password: str,
    mcc: int,
    url: str,
    reset_certificate: bytes | None = None,
) -> bytes:
    """Cmd 28757 v2 variant: password in ``id13``, obfuscated with public keys.

    Used when the BLE session is NOT encrypted (no login). ``id5`` is
    omitted and the encrypted password rides ``id13``.

    Field order is protocol-faithful: the v2 net-config field order emits
    ``id1, id13, id6, id7, id11`` (id13 cipher before the numeric MCC).
    """
    payload = encode_text_field(1, ssid)
    payload += encode_bytes_item(
        13, v2_encrypt_password(product_key, device_key, password)
    )
    payload += encode_num_item(6, mcc)
    payload += encode_text_field(7, url)
    if reset_certificate is not None:
        payload += encode_bytes_item(11, reset_certificate)
    return payload


# --------------------------------------------------------------------------
# Response parsing
# --------------------------------------------------------------------------


def render_value(field_type: str, value: object) -> str:
    """Render a parsed TTLV value for human output."""
    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return value.hex()
    return str(value)


def _numeric(value: object) -> int | None:
    if isinstance(value, bool):
        return 0 if value else 1
    if isinstance(value, (int, float)):
        return int(value)
    return None


def _credential_text(raw: bytes | None) -> str | None:
    if raw is None:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.hex()


def parse_bind_response(payload: bytes) -> dict:
    """Parse a bind/unbind/reset response (cmd 28690 or 28696).

    Returns a dict with:
    - ``result``: the id2 numeric result (0 = ok) or None when absent,
    - ``accepted``: True when result == 0, or (result absent) a credential
      (id9) was present — SPECULATIVE fallback,
    - ``binding_code``: normalised 16-byte credential or None,
    - ``id9``: the raw id9 value rendered as text, or None,
    - ``materials``: id3/id4/id5/id10 rendered as text (encrypted material),
    - ``fields``: every parsed (id, type, value) tuple for raw display.
    """
    fields = parse_fields(payload)
    result: int | None = None
    id9_raw: bytes | None = None
    id9_text: str | None = None
    materials: dict[int, str] = {}
    for field_id, field_type, value in fields:
        if field_id == 2:
            result = _numeric(value)
        elif field_id == 9:
            if isinstance(value, (bytes, bytearray)):
                id9_raw = bytes(value)
                id9_text = _credential_text(id9_raw)
            else:
                id9_text = render_value(field_type, value)
        elif field_id in (3, 4, 5, 10):
            materials[field_id] = render_value(field_type, value)
    binding_code = normalize_binding_code(id9_raw) if id9_raw is not None else None
    if result is not None:
        accepted = result == 0
    else:
        accepted = id9_raw is not None
    return {
        "result": result,
        "accepted": accepted,
        "binding_code": binding_code,
        "id9": id9_text,
        "materials": materials,
        "fields": fields,
    }


def cloud_bind_material(payload: bytes) -> dict:
    """Extract the 28695 fields the cloud bind endpoints consume.

    Protocol fidelity: the device binding step reads, by TTLV id
    (the TTLV item reader = UTF-8 decode of a BYTES item):
    ``id2`` result (must be 0), ``id3`` encryptedBindingCode, ``id4``
    encryptedNewBindingSecret for PureBt / encryptedBindingSecret for
    NearField, ``id5`` encryptedOldBindingSecret and ``id10`` random. The
    values are passed through exactly as the protocol passes them to
    ``deviceBindingByPureBt`` / ``deviceBindingByNearField``.
    """
    result: int | None = None
    strings: dict[int, str] = {}
    for field_id, field_type, value in parse_fields(payload):
        if field_id == 2:
            result = _numeric(value)
        elif field_id in (3, 4, 5, 10):
            if isinstance(value, (bytes, bytearray)):
                strings[field_id] = bytes(value).decode("utf-8", errors="replace")
            else:
                strings[field_id] = render_value(field_type, value)
    return {
        "result": result,
        "encrypted_binding_code": strings.get(3),
        "encrypted_new_binding_secret": strings.get(4),
        "encrypted_old_binding_secret": strings.get(5),
        "random": strings.get(10),
    }


def parse_netconfig_response(payload: bytes, *, v2: bool = False) -> dict:
    """Parse a net-config response (28688 family or 28758).

    Protocol fidelity: the 28688 path (``v2=False``) accepts only
    ``id4 == true`` (the net-config response check returns id9 when
    id4 is true and raises otherwise) — there is no id2 shortcut in the
    protocol, so none is granted here. The 28758 path (``v2=True``) is refused
    only when ``id12 == false``; any other response is accepted
    (the net-config response check). ``id2`` is parsed into ``result``
    for diagnostics only — it no longer decides acceptance on either path.
    A credential (id9) is normalised when present.
    """
    fields = parse_fields(payload)
    id2: int | None = None
    id4_true = False
    id12_false = False
    id9_raw: bytes | None = None
    id9_text: str | None = None
    materials: dict[int, str] = {}
    for field_id, field_type, value in fields:
        if field_id == 2:
            id2 = _numeric(value)
        elif field_id == 4:
            id4_true = value is True
        elif field_id == 9:
            if isinstance(value, (bytes, bytearray)):
                id9_raw = bytes(value)
                id9_text = _credential_text(id9_raw)
            else:
                id9_text = render_value(field_type, value)
        elif field_id == 12:
            id12_false = value is False
        elif field_id in (3, 5, 10, 13):
            materials[field_id] = render_value(field_type, value)
    if v2:
        accepted, via = (not id12_false), ("id12!=false" if not id12_false else "")
    elif id4_true:
        accepted, via = True, "id4"
    else:
        accepted, via = False, ""
    binding_code = normalize_binding_code(id9_raw) if id9_raw is not None else None
    return {
        "accepted": accepted,
        "via": via,
        "refused": id12_false,
        "result": id2,
        "binding_code": binding_code,
        "id9": id9_text,
        "materials": materials,
        "fields": fields,
    }


def parse_device_status(payload: bytes) -> dict:
    """Parse a 28692 status frame: id10 = status, id11 = optional error code."""
    status: int | None = None
    error: int | None = None
    for field_id, _field_type, value in parse_fields(payload):
        if field_id == 10:
            status = _numeric(value)
        elif field_id == 11:
            error = _numeric(value)
    return {
        "status": status,
        "status_label": status_label(status),
        "error": error,
        "error_label": error_label(error),
    }


def status_label(code: int | None) -> str:
    """Human label for a 28692 id10 status value."""
    if code is None:
        return "unknown"
    return NET_STATUS.get(code, f"unknown(0x{code:04X})")


def error_label(code: int | None) -> str:
    """Human label for a 28692 id11 error value."""
    if code is None or code == 0:
        return "none"
    return NET_ERRORS.get(code, f"unknown({code})")


def encode_local_enum(dp_id: int, value: int) -> bytes:
    """Local enum write payload: the protocol's type-2 numeric TTLV encoding."""
    return encode_num_item(dp_id, value)


def field_debug_lines(fields: list[tuple], reveal: bool = False) -> list[str]:
    """Render parsed TTLV fields as ``id=N type=T value=V`` lines.

    BYTES values are replaced by a length placeholder unless ``reveal`` is
    set, because a response can carry the device credential itself (id9)
    or credential material (id3/id4/id5/id10/id13). This renderer feeds
    the default console output, so it must not defeat the README's masking
    promise (see ``VALIDATION.md``).
    """
    lines = []
    for field_id, field_type, value in fields:
        if isinstance(value, (bytes, bytearray)) and not reveal:
            rendered = f"<{len(value)} bytes masked; pass --reveal to display>"
        else:
            rendered = render_value(field_type, value)
        lines.append(
            f"id={field_id} type={field_type} value={rendered}"
        )
    return lines
