"""Session-frame and device-report helpers for the Quectel TTLV protocol.

Implements the session mechanics defined by the Pecron/Quectel protocol
(Quectel smart-home protocol):

- stream frame extraction with byte-unstuffing across notification chunks
  (one BLE notification can carry a partial frame, a full frame, or several),
- cmd 28773 datapoint-report parsing and per-TSL-dataType value decoding,
- heartbeat (28729 / 28727) and time-sync (28769) payload builders,
- GATT write chunking at ``mtu - 3`` (the protocol's GATT write rule),
- the cloud ``productTSL`` properties[] → CONF_TSL blob transform.

All functions are pure (no Home Assistant imports) and unit-testable.

VENDORED COPY of ``custom_components/pecron_local/protocol/report.py``.
Only the ``custom_components`` imports were rewritten to the vendored
``pecron_provision.const`` table and the sibling protocol package. This
module is part of the standalone out-of-band provisioning tool and must
never import Home Assistant or the integration package. Keep it in sync
manually with the source file above.
"""
import struct

from ..const import TSL_STRUCT as STRUCT_SUBMAPS, TSL_TOP
from .fields import parse_fields

# Command ids (decimal; the protocol). CMD_READ (17) lives in
# framing.py next to build_read_payload.
CMD_READ_RESP = 18  # 0x0012
CMD_WRITE = 19  # 0x0013 — TLS write
CMD_REPORT = 20  # 0x0014 — full datapoint report
CMD_WRITE_RESULT = 28726  # 0x7036 — device result for a cmd-19 write
CMD_HEARTBEAT = 28727  # 0x7037 — empty ping (BLE + LAN TCP)
CMD_HEARTBEAT_CONFIG = 28729  # 0x7039 — {interval_s, enable} (encrypted)
CMD_TIME_SYNC = 28768  # 0x7060 — device asks for the time
CMD_TIME_SYNC_ACK = 28769  # 0x7061 — {unix_ms, tz} (encrypted)
CMD_DATA_REPORT = 28773  # 0x7065 — device-initiated datapoint push
CMD_DATA_REPORT_ACK = 28774  # 0x7066 — protocol ack for a data report

# TSL data type ids.
TSL_BOOL = 1
TSL_INT = 2
TSL_FLOAT = 3
TSL_DOUBLE = 4
TSL_ENUM = 5
TSL_TEXT = 6
TSL_DATE = 7
TSL_STRUCT = 8
TSL_ARRAY = 9

# Sanity bound for frame lengths (device_manual TEXT is ≤ 2048 bytes).
MAX_FRAME_LEN = 2100


# --------------------------------------------------------------------------
# Stream handling (notifications → complete unstuffed frames)
# --------------------------------------------------------------------------


def unstuff_increment(data: bytes) -> tuple[bytes, int]:
    """Unstuff a chunk of the stuffed stream, holding a possible partial pair.

    The firmware escapes ``AA AA``/``AA 55`` pairs by inserting ``55`` after
    the first ``AA`` (framing.byte_stuff). A chunk ending in a lone ``AA`` may
    pair with the next chunk's ``55``, so that byte is held back: the caller
    keeps ``data[consumed:]`` (empty or a single ``AA``) and prepends it to
    the next chunk.
    """
    end = len(data)
    if end and data[end - 1] == 0xAA:
        end -= 1
    out = bytearray()
    i = 0
    while i < end:
        out.append(data[i])
        if data[i] == 0xAA and i + 1 < end and data[i + 1] == 0x55:
            i += 2
        else:
            i += 1
    return bytes(out), end


def unstuff_batch(raw: bytes) -> bytearray:
    """Unstuff a complete (final) batch of stuffed stream bytes.

    Unlike unstuff_increment, a held-back trailing 0xAA is flushed: the
    batch is final, so a trailing lone 0xAA is data, not the start of a
    stuffed pair.
    """
    buf = bytearray()
    unstuffed, consumed = unstuff_increment(raw)
    buf += unstuffed
    if consumed < len(raw):
        buf += raw[consumed:]
    return buf


def held_aa_completes_frame(frame_buffer: bytearray, held: bytes) -> bool:
    """True when a held-back raw ``AA`` is the final byte of a complete frame.

    ``unstuff_increment`` holds a chunk-final ``0xAA`` because it may pair
    with a following ``0x55`` (byte stuffing spans chunks). But frames are
    length-delimited: when the unstuffed buffer already holds a valid
    partial frame that is exactly one byte short, that held ``AA`` is frame
    data, not a stuffing prefix. Emitting it lets the frame dispatch
    without waiting for the next notification/packet.

    Safe by construction: ``byte_stuff`` never inserts a ``0x55`` after a
    frame's last byte, so a held ``AA`` that completes a frame cannot be a
    pair prefix. Even a hypothetical cross-frame stuffing artifact would be
    discarded by ``extract_frames``' ``AA AA`` header resync, not corrupt
    the stream.
    """
    if held != b"\xaa" or len(frame_buffer) < 4:
        return False
    if frame_buffer[0] != 0xAA or frame_buffer[1] != 0xAA:
        return False
    total = 4 + ((frame_buffer[2] << 8) | frame_buffer[3])
    return len(frame_buffer) == total - 1


def extract_frames(buf: bytearray) -> list[bytes]:
    """Extract complete unstuffed frames, consuming them from ``buf``.

    Frames are ``AA AA + len(2) + csum + pktID(2) + cmd(2) + payload``. The
    length field makes extraction deterministic — embedded ``AA AA`` bytes in
    payloads never cause resyncs. An incomplete tail stays in ``buf``.
    """
    frames: list[bytes] = []
    while True:
        idx = buf.find(b"\xaa\xaa")
        if idx < 0:
            # No header: keep a possible partial header (lone trailing AA).
            if buf and buf[-1] == 0xAA:
                del buf[:-1]
            else:
                buf.clear()
            break
        if idx:
            del buf[:idx]
        if len(buf) < 4:
            break
        pkt_len = (buf[2] << 8) | buf[3]
        if not 5 <= pkt_len <= MAX_FRAME_LEN:
            # False header inside garbage — resync one byte at a time.
            del buf[:1]
            continue
        total = 4 + pkt_len
        if len(buf) < total:
            break
        frames.append(bytes(buf[:total]))
        del buf[:total]
    return frames


def verify_frame(frame: bytes) -> bool:
    """Verify header and checksum of an unstuffed frame.

    csum = sum(pktID..payload) & 0xFF.
    """
    if len(frame) < 9 or frame[0] != 0xAA or frame[1] != 0xAA:
        return False
    return (sum(frame[5:]) & 0xFF) == frame[4]


def parse_unstuffed(frame: bytes) -> dict:
    """Parse an unstuffed frame into {cmd, packet_id, payload} (no csum check)."""
    pkt_len = (frame[2] << 8) | frame[3]
    return {
        "cmd": struct.unpack(">H", frame[7:9])[0],
        "packet_id": struct.unpack(">H", frame[5:7])[0],
        "payload": frame[9: 4 + pkt_len],
    }


# --------------------------------------------------------------------------
# cmd 28726 TLS-write results
# --------------------------------------------------------------------------


def parse_write_result(cmd: int, payload: bytes) -> bool | None:
    """Interpret a device frame as the result of a cmd-19 datapoint write.

    The protocol's write-result parser accepts a write only when the response carries exactly one TTLV NUM field ``id == 1``
    with value ``0``; a response of any other shape fails the write. The protocol correlates the response with the pending write by pktID and
    waits up to 30 s before it re-sends the values through the cloud.

    Returns:
        True  — ``cmd`` is ``CMD_WRITE_RESULT`` and the payload is exactly
            the protocol's success field.
        False — ``cmd`` is ``CMD_WRITE_RESULT`` with any other payload
            (missing field, extra fields, wrong type, non-zero value):
            the device explicitly rejected the write.
        None  — ``cmd`` is not ``CMD_WRITE_RESULT``, i.e. this frame is not
            a write result at all.
    """
    if cmd != CMD_WRITE_RESULT:
        return None
    fields = parse_fields(payload)
    if (
        len(fields) == 1
        and fields[0][0] == 1
        and fields[0][1] == "NUM"
        and fields[0][2] == 0
    ):
        return True
    return False


# --------------------------------------------------------------------------
# TTLV value encoding (shared with the report parser and payload builders)
# --------------------------------------------------------------------------


def decode_number(data: bytes) -> int | float | None:
    """Decode a TTLV type-2 value: (neg<<7)|(decimals<<3)|(len-1) + BE bytes.

    Mirrors fields.parse_fields: an int when the decimals nibble is zero,
    a float otherwise.
    """
    if not data:
        return None
    meta = data[0]
    neg = (meta >> 7) & 1
    decimals = (meta >> 3) & 0x0F
    length = (meta & 0x07) + 1
    if len(data) < 1 + length:
        return None
    val = int.from_bytes(data[1: 1 + length], "big")
    if decimals:
        val = val / (10**decimals)
    return -val if neg else val


def encode_number(value: int, decimals: int = 0) -> bytes:
    """Encode a TTLV type-2 value (minimal big-endian magnitude)."""
    neg = 1 if value < 0 else 0
    mag = abs(value)
    length = max(1, (mag.bit_length() + 7) // 8)
    meta = (neg << 7) | (decimals << 3) | (length - 1)
    return bytes([meta]) + mag.to_bytes(length, "big")


def encode_num_item(item_id: int, value: int, decimals: int = 0) -> bytes:
    """Build a TTLV NUM item: key (id<<3)|2 + value."""
    return struct.pack(">H", (item_id << 3) | 2) + encode_number(value, decimals)


def encode_bytes_item(item_id: int, data: bytes) -> bytes:
    """Build a TTLV BYTES item: key (id<<3)|3 + u16 length + data."""
    return struct.pack(">H", (item_id << 3) | 3) + struct.pack(">H", len(data)) + data


def build_heartbeat_config_payload(interval_s: int = 30, enable: int = 1) -> bytes:
    """Build cmd 28729 {id1: interval_s, id2: enable} (session-encrypted on send)."""
    return encode_num_item(1, interval_s) + encode_num_item(2, enable)


def build_time_sync_payload(unix_ms: int, tz: str) -> bytes:
    """Build cmd 28769 {id1: unix milliseconds, id2: tz like '+02:00' / '-07:00'}."""
    return encode_num_item(1, unix_ms) + encode_bytes_item(2, tz.encode())


def chunk_bytes(data: bytes, size: int) -> list[bytes]:
    """Split data into sequential chunks of at most ``size`` bytes."""
    size = max(1, size)
    return [data[i: i + size] for i in range(0, len(data), size)]


# --------------------------------------------------------------------------
# cmd 28773 datapoint reports (device-initiated push)
# --------------------------------------------------------------------------


def parse_data_report(payload: bytes) -> list[tuple[int, int, bytes]]:
    """Parse a decrypted cmd-28773 payload into (dp_id, tsl_data_type, value).

    Payload = a list of TTLV struct items, each with children
    ``{id1: dp_id (int), id2: TSL dataType (int), id3: value (bytes)}``. The per-report struct's own tag id is ignored, as it is not part of
    the report value.
    """
    items = parse_fields(payload)
    reports: list[tuple[int, int, bytes]] = []
    i = 0
    while i < len(items):
        _fid, ftype, fval = items[i]
        if ftype != "STRUCT":
            i += 1
            continue
        children = items[i + 1: i + 1 + fval]
        i += 1 + fval
        dp: int | None = None
        dtype: int | None = None
        value = b""
        for cid, ctype, cval in children:
            if cid == 1 and ctype == "NUM" and isinstance(cval, (int, float)):
                dp = int(cval)
            elif cid == 2 and ctype == "NUM" and isinstance(cval, (int, float)):
                dtype = int(cval)
            elif cid == 3 and ctype == "BYTES":
                value = cval
        if dp is not None and dtype is not None:
            reports.append((dp, dtype, value))
    return reports


def _consume_tree(items: list, start: int, count: int) -> tuple[list, int]:
    """Consume ``count`` direct children from ``items[start:]``.

    A child that is itself a STRUCT marker expands to its own subtree first
    (its count spans its direct children) — the same element-counting the
    poll parser (fields.fields_to_kv) walks for the pack array. Returns
    ``(nodes, next_index)``.
    """
    nodes: list = []
    i = start
    remaining = count
    while remaining > 0 and i < len(items):
        fid, ftype, fval = items[i]
        if ftype == "STRUCT":
            children, i = _consume_tree(items, i + 1, fval)
            nodes.append((fid, "STRUCT", children))
        else:
            nodes.append((fid, ftype, fval))
            i += 1
        remaining -= 1
    return nodes, i


def _tree(items: list) -> list:
    """Build a tree from flat parsed items, honoring STRUCT child counts."""
    nodes: list = []
    i = 0
    while i < len(items):
        fid, ftype, fval = items[i]
        if ftype == "STRUCT":
            children, i = _consume_tree(items, i + 1, fval)
            nodes.append((fid, "STRUCT", children))
        else:
            nodes.append((fid, ftype, fval))
            i += 1
    return nodes


def _convert_tree(nodes: list, sub_map: dict) -> dict | list:
    """Convert a struct/array value tree to a dict or list of dicts."""
    if nodes and all(ftype == "STRUCT" for _fid, ftype, _val in nodes):
        # Array of structs (e.g. charging packs): each node is one element.
        out: list = []
        for _fid, _ftype, children in nodes:
            element: dict = {}
            for cid, ctype, cval in children:
                key = sub_map.get(cid, f"field_{cid}")
                if ctype == "STRUCT":
                    element[key] = _convert_tree([(cid, ctype, cval)], sub_map)
                else:
                    element[key] = cval
            out.append(element)
        return out
    out_dict: dict = {}
    for fid, ftype, val in nodes:
        key = sub_map.get(fid, f"field_{fid}")
        if ftype == "STRUCT":
            out_dict[key] = _convert_tree(val, sub_map)
        else:
            out_dict[key] = val
    return out_dict


def _convert_value_items(items: list, sub_map: dict) -> dict | list:
    """Convert parsed TTLV items of a STRUCT/ARRAY value to a dict or list."""
    tree = _tree(items)
    # A single wrapping struct around an array → unwrap (the protocol's array
    # encoding may or may not repeat a wrapper; both forms decode the same).
    if len(tree) == 1 and tree[0][1] == "STRUCT":
        inner = _convert_tree(tree[0][2], sub_map)
        if isinstance(inner, list):
            return inner
        return {sub_map.get(tree[0][0], f"field_{tree[0][0]}"): inner}
    return _convert_tree(tree, sub_map)


def decode_report_value(data_type: int, value: bytes, sub_map: dict) -> object | None:
    """Decode a 28773 value by its TSL dataType."""
    if not value:
        return None
    if data_type == TSL_BOOL:
        num = decode_number(value)
        return None if num is None else bool(num)
    if data_type in (TSL_INT, TSL_FLOAT, TSL_DOUBLE, TSL_ENUM, TSL_DATE):
        return decode_number(value)
    if data_type == TSL_TEXT:
        return value.decode("utf-8", errors="replace")
    if data_type in (TSL_STRUCT, TSL_ARRAY):
        return _convert_value_items(parse_fields(value), sub_map)
    return None


def data_report_to_kv(
    reports: list[tuple[int, int, bytes]], controls: dict | None = None
) -> dict:
    """Convert parsed data reports into a kv fragment (dp id → TSL code).

    Uses the same id→code precedence as fields.fields_to_kv: the effective
    (per-model) controls mapping first, then the static TSL_TOP table.
    """
    id_to_code: dict[int, str] = {}
    if controls:
        for code, info in controls.items():
            if isinstance(info, dict) and isinstance(info.get("id"), int):
                id_to_code[info["id"]] = code
    kv: dict = {}
    for dp, dtype, value in reports:
        code = id_to_code.get(dp, TSL_TOP.get(dp))
        if not code:
            continue
        decoded = decode_report_value(
            dtype, value, STRUCT_SUBMAPS.get(code, {}) if dtype in (TSL_STRUCT, TSL_ARRAY) else {}
        )
        if decoded is not None:
            kv[code] = decoded
    return kv


# --------------------------------------------------------------------------
# Cloud productTSL → CONF_TSL blob
# --------------------------------------------------------------------------


def tsl_properties_to_blob(properties: list) -> dict:
    """Convert a cloud productTSL ``properties[]`` list to the CONF_TSL blob.

    Shape of the p11vxg ``productTSL`` response: each property is
    ``{id, code, name, dataType, subType, specs, ...}`` — ENUM/BOOL specs are
    lists of ``{dataType, name, value}`` label objects, INT/FLOAT specs are
    dicts (unit/min/max/multiple), STRUCT specs are child lists.
    """
    blob: dict = {}
    for prop in properties:
        code = prop.get("code")
        dp_id = prop.get("id")
        if not code or dp_id is None:
            continue
        try:
            int_id = int(dp_id)
        except (TypeError, ValueError):
            continue
        entry = {"id": int_id, "specs": prop.get("specs")}
        if prop.get("dataType"):
            entry["dataType"] = prop["dataType"]
        if prop.get("subType"):
            entry["subType"] = prop["subType"]
        blob[code] = entry
    return blob
