"""Tests for protocol/report.py (session frames and device-report push).

Grounded in the protocol: stuffed streams split across notifications,
frame extraction, csum verification, 28773 report parsing per TSL dataType,
heartbeat/time-sync payload builders, write chunking, and the productTSL
blob transform.
"""

import json
from pathlib import Path
import struct

from custom_components.pecron_local.protocol.framing import build_packet
from custom_components.pecron_local.protocol.report import (
    CMD_WRITE,
    CMD_WRITE_RESULT,
    TSL_ARRAY,
    TSL_BOOL,
    TSL_ENUM,
    TSL_INT,
    TSL_STRUCT,
    TSL_TEXT,
    build_heartbeat_config_payload,
    build_time_sync_payload,
    chunk_bytes,
    data_report_to_kv,
    decode_number,
    decode_report_value,
    encode_bytes_item,
    encode_num_item,
    encode_number,
    extract_frames,
    held_aa_completes_frame,
    parse_data_report,
    parse_unstuffed,
    parse_write_result,
    tsl_properties_to_blob,
    unstuff_batch,
    unstuff_increment,
    verify_frame,
)
from helpers import encode_struct_item


def make_frame(pid: int, cmd: int, payload: bytes = b"") -> bytes:
    """Unstuffed frame bytes (header + len + csum + pid + cmd + payload)."""
    inner = struct.pack(">HH", pid, cmd) + payload
    csum = sum(inner) & 0xFF
    return b"\xaa\xaa" + struct.pack(">H", len(inner) + 1) + bytes([csum]) + inner


def feed(chunks: list[bytes]) -> list[bytes]:
    """Feed chunks through the router's stream pipeline; return frames."""
    out = []
    rx_raw = b""
    buf = bytearray()
    for chunk in chunks:
        data = rx_raw + chunk
        unstuffed, consumed = unstuff_increment(data)
        rx_raw = data[consumed:]
        buf += unstuffed
        frames = extract_frames(buf)
        if held_aa_completes_frame(buf, rx_raw):
            buf += rx_raw
            rx_raw = b""
            frames += extract_frames(buf)
        out.extend(frames)
    return out


# --- Stream handling ---


def test_stream_full_stuffed_roundtrip_split_1_byte() -> None:
    """A stuffed frame fed one byte at a time survives reassembly."""
    payload = bytes([0xAA, 0xAA, 0x55, 0x00, 0x12])  # marker collisions
    frame = build_packet(1000, 0x7032, payload)  # stuffed on-wire form
    chunks = [frame[i:i + 1] for i in range(len(frame))]
    frames = feed(chunks)
    assert len(frames) == 1
    assert verify_frame(frames[0])
    parsed = parse_unstuffed(frames[0])
    assert parsed["cmd"] == 0x7032
    assert parsed["packet_id"] == 1000
    assert parsed["payload"] == payload


def test_stream_two_frames_one_chunk() -> None:
    """Two frames in one chunk both surface in order."""
    f1 = make_frame(1001, 18, b"\x01\x02")
    f2 = make_frame(1002, 20, b"\x03\x04")
    frames = feed([f1 + f2])
    assert len(frames) == 2
    assert parse_unstuffed(frames[1])["cmd"] == 20


def test_stream_frame_split_across_chunks() -> None:
    """A frame split mid-body reassembles across chunks."""
    f = make_frame(1003, 28773, b"\x00" * 32)
    mid = len(f) // 2
    frames = feed([f[:mid], f[mid:]])
    assert len(frames) == 1


def test_stream_stuffed_pair_split_across_chunks() -> None:
    """A chunk ending in a lone AA pairs with the next chunk's 55."""
    # Original data "AA 55" is stuffed to "AA 55 55"; splitting after
    # the first AA must still unstuff to exactly one AA + one 55.
    unstuffed, consumed = unstuff_increment(b"\xaa")
    assert (unstuffed, consumed) == (b"", 0)
    unstuffed, consumed = unstuff_increment(b"\xaa" + b"\x55\x55")
    assert unstuffed == b"\xaa\x55"
    assert consumed == 3


def test_stream_garbage_resync() -> None:
    """Leading garbage is skipped and the frame still extracted."""
    f = make_frame(1004, 18, b"\x01")
    frames = feed([b"\x00\xff\x10" + f])
    assert len(frames) == 1
    assert parse_unstuffed(frames[0])["packet_id"] == 1004


def test_stream_bad_csum_dropped() -> None:
    """A frame with a corrupted checksum verifies False."""
    f = bytearray(make_frame(1005, 18, b"\x01"))
    f[4] ^= 0xFF
    buf = bytearray()
    buf += bytes(f)
    frames = extract_frames(buf)
    assert len(frames) == 1
    assert not verify_frame(frames[0])


def test_stream_partial_tail_kept() -> None:
    """A partial frame stays buffered instead of being dropped."""
    f = make_frame(1006, 20, b"\x01\x02\x03")
    buf = bytearray(f[:6])
    frames = extract_frames(buf)
    assert frames == []
    assert len(buf) == 6


def test_stream_false_header_resyncs_one_byte_at_a_time() -> None:
    """A header-shaped prefix with an impossible length is skipped, frame kept."""
    # 0x0001 as length is below the minimum frame length, so extract_frames
    # must drop one byte and keep scanning instead of treating it as a frame.
    f = make_frame(1007, 18, b"\x01")
    buf = bytearray(b"\xaa\xaa\x00\x01" + f)
    frames = extract_frames(buf)
    assert len(frames) == 1
    assert parse_unstuffed(frames[0])["packet_id"] == 1007


def test_verify_frame_rejects_short_and_bad_header() -> None:
    """Frames shorter than 9 bytes or with a wrong header never verify."""
    assert not verify_frame(b"")
    assert not verify_frame(b"\xaa\xaa\x00\x07\x00\x03\xe8")
    bad_header = bytearray(make_frame(1008, 18))
    bad_header[0] = 0x00
    assert not verify_frame(bytes(bad_header))


# --- unstuff_batch ---


def test_unstuff_trailing_aa_flushed_for_final_batch() -> None:
    """A frame-final lone AA is flushed only by the final batch pass."""
    # A frame whose payload ends in 0xAA: byte-stuffing does NOT
    # escape a frame-final AA, so the stuffed batch ends with a lone
    # AA. unstuff_increment holds it back (live-stream semantics -- it
    # may pair with the next chunk's 0x55); the batch is final, so
    # unstuff_batch must flush it or the frame stays incomplete.
    payload = bytes([0x00, 0x01, 0xAA])
    wire = build_packet(1000, 0x7032, payload)
    assert wire.endswith(b"\xaa")
    unstuffed, consumed = unstuff_increment(wire)
    assert consumed < len(wire)
    buf = bytearray()
    buf += unstuffed
    assert extract_frames(buf) == []  # incomplete without flush
    frames = extract_frames(unstuff_batch(wire))
    assert len(frames) == 1
    assert verify_frame(frames[0])
    assert frames[0].endswith(b"\xaa")
    assert parse_unstuffed(frames[0])["payload"] == payload


def test_stream_trailing_aa_completes_within_one_chunk() -> None:
    """A frame whose final byte is 0xAA is delivered from one chunk."""
    payload = bytes([0x00, 0x01, 0xAA])
    wire = build_packet(1010, 0x7032, payload)
    assert wire.endswith(b"\xaa")

    frames = feed([wire])

    assert len(frames) == 1
    assert verify_frame(frames[0])
    assert parse_unstuffed(frames[0])["payload"] == payload


def test_held_aa_completes_frame_detection() -> None:
    """Only a held AA that is one byte short of a header-led frame counts."""
    payload = bytes([0x00, 0x01, 0xAA])
    wire = build_packet(1011, 0x7032, payload)
    unstuffed, _consumed = unstuff_increment(wire)
    partial = bytearray(unstuffed)

    assert held_aa_completes_frame(partial, b"\xaa")
    # Two bytes short: the held byte is not the frame's final byte.
    assert not held_aa_completes_frame(partial[:-1], b"\xaa")
    # A non-AA held byte is normal data, never a completion.
    assert not held_aa_completes_frame(partial, b"\x55")
    # No buffer / partial header / wrong header never count.
    assert not held_aa_completes_frame(bytearray(), b"\xaa")
    assert not held_aa_completes_frame(bytearray(b"\xaa\xaa\x00"), b"\xaa")
    assert not held_aa_completes_frame(bytearray(b"\x00\x01\x00\x05"), b"\xaa")
    # An already-complete frame needs no flush.
    assert not held_aa_completes_frame(bytearray(unstuff_batch(wire)), b"\xaa")


def test_unstuff_batch_equivalence_on_non_aa_ending_data() -> None:
    """Without a trailing 0xAA the batch matches the incremental pass."""
    payload = bytes([0xAA, 0x55, 0xAA, 0xAA, 0x00, 0x12, 0x55])
    wire = build_packet(1001, 0x7033, payload)
    unstuffed, consumed = unstuff_increment(wire)
    assert consumed == len(wire)
    assert bytes(unstuff_batch(wire)) == unstuffed
    assert unstuff_batch(b"\xaa\x55\x01\x02") == bytearray(b"\xaa\x01\x02")
    # A trailing lone 0xAA in raw (non-frame) data is flushed as data.
    assert unstuff_batch(b"\x01\xaa") == bytearray(b"\x01\xaa")


# --- Value codec ---


def test_codec_number_roundtrips() -> None:
    """Integer magnitudes round-trip through the varint codec."""
    for val in (0, 1, 30, 255, 65535, 28722, 1750000000000):
        assert decode_number(encode_number(val)) == val, val


def test_codec_negative_number() -> None:
    """Negative values keep their sign through the codec."""
    assert decode_number(encode_number(-7)) == -7


def test_codec_decimal_number() -> None:
    """12.5 -> significand 125 with 1 decimal (fields.py encoding)."""
    assert decode_number(encode_number(125, decimals=1)) == 12.5


def test_codec_zero_encoding() -> None:
    """Zero encodes as meta byte (len-1 = 0) + one magnitude byte."""
    assert encode_number(0) == b"\x00\x00"
    assert decode_number(b"\x00\x00") == 0


def test_codec_empty_and_truncated_return_none() -> None:
    """An empty value or a length claim beyond the buffer decodes to None."""
    assert decode_number(b"") is None
    # Meta byte claims 8 magnitude bytes; only one is present.
    assert decode_number(b"\x07\x01") is None


def test_heartbeat_config_payload() -> None:
    """{id1: 30, id2: 1}: u16 keys + varint values."""
    assert build_heartbeat_config_payload().hex().upper() == "000A001E00120001"


def test_time_sync_payload() -> None:
    """Time-sync: varint unix_ms item followed by a tz text item."""
    payload = build_time_sync_payload(1750000000000, "+02:00")
    # item1: key (1<<3)|2, then varint; item2: key (2<<3)|3 + len + tz
    assert payload[0:2] == struct.pack(">H", (1 << 3) | 2)
    assert decode_number(payload[2:]) == 1750000000000
    tz_start = 2 + len(encode_number(1750000000000))
    assert payload[tz_start:tz_start + 2] == struct.pack(">H", (2 << 3) | 3)
    assert payload[tz_start + 4:] == b"+02:00"


def test_chunk_bytes() -> None:
    """Writes chunk at the requested size with a short tail."""
    assert [len(c) for c in chunk_bytes(b"x" * 77, 20)] == [20, 20, 20, 17]
    assert [len(c) for c in chunk_bytes(b"x" * 77, 244)] == [77]


# --- 28773 data reports ---


def report_payload(dp: int, dtype: int, value: bytes) -> bytes:
    """One 28773 report struct: {id1: dp, id2: type, id3: value}."""
    return (
        encode_struct_item(1, 3)
        + encode_num_item(1, dp)
        + encode_num_item(2, dtype)
        + encode_bytes_item(3, value)
    )


def test_data_report_parse_single() -> None:
    """A single report struct parses to (dp, type, value)."""
    payload = report_payload(89, TSL_ENUM, encode_number(2))
    reports = parse_data_report(payload)
    assert reports == [(89, TSL_ENUM, encode_number(2))]


def test_data_report_parse_multiple() -> None:
    """Multiple report structs parse in order."""
    payload = report_payload(1, TSL_INT, encode_number(87)) + \
        report_payload(40, TSL_BOOL, encode_number(1))
    reports = parse_data_report(payload)
    assert [r[0] for r in reports] == [1, 40]


def test_data_report_kv_scalar_remap() -> None:
    """An ENUM report maps to its HA control code."""
    controls = {"ac_charging_power_ios": {"id": 89, "type": "ENUM"}}
    kv = data_report_to_kv(
        [(89, TSL_ENUM, encode_number(3))], controls
    )
    assert kv == {"ac_charging_power_ios": 3}


def test_data_report_kv_bool() -> None:
    """A BOOL report decodes to a Python bool."""
    kv = data_report_to_kv([(40, TSL_BOOL, encode_number(1))], {})
    assert kv == {"ac_switch_hm": True}


def test_data_report_kv_text() -> None:
    """A TEXT report decodes to a string."""
    kv = data_report_to_kv(
        [(52, TSL_TEXT, b"manual-url")], {}
    )
    assert kv == {"device_manual": "manual-url"}


def test_data_report_kv_float() -> None:
    """A float inside a STRUCT value decodes with its decimals."""
    # host_packet voltage pushed: dp 35 is a STRUCT -- check a float
    # inside a struct value instead.
    nested = encode_num_item(2, 1255, decimals=1)  # host_packet_voltage
    kv = data_report_to_kv(
        [(35, TSL_STRUCT, nested)], {}
    )
    assert kv == {"host_packet_data_jdb": {"host_packet_voltage": 125.5}}


def test_data_report_kv_array_of_structs() -> None:
    """A pack array decodes to a list of pack dicts."""
    # Pack array: two pack structs (marker counts its direct children --
    # the same flat nesting the poll parser walks for packs).
    pack1 = (
        encode_struct_item(0, 2)
        + encode_num_item(2, 87)   # charging_pack_battery
        + encode_num_item(6, 1)    # charging_pack_status
    )
    pack2 = (
        encode_struct_item(0, 2)
        + encode_num_item(2, 50)
        + encode_num_item(6, 2)
    )
    kv = data_report_to_kv(
        [(36, TSL_ARRAY, pack1 + pack2)], {}
    )
    packs = kv["charging_pack_data_jdb"]
    assert len(packs) == 2
    assert packs[0]["charging_pack_battery"] == 87
    assert packs[0]["charging_pack_status"] == 1
    assert packs[1]["charging_pack_battery"] == 50


def test_data_report_kv_array_wrapped_in_struct() -> None:
    """The same array wrapped in a single outer struct is unwrapped."""
    pack = encode_struct_item(0, 2) + encode_num_item(2, 87) + encode_num_item(6, 1)
    wrapped = encode_struct_item(1, 1) + pack
    kv = data_report_to_kv([(36, TSL_ARRAY, wrapped)], {})
    packs = kv["charging_pack_data_jdb"]
    assert isinstance(packs, list)
    assert packs[0]["charging_pack_battery"] == 87


def test_data_report_unknown_dp_skipped() -> None:
    """Reports for unmapped data points are dropped."""
    kv = data_report_to_kv([(9999, TSL_INT, encode_number(1))], {})
    assert kv == {}


def test_data_report_skips_non_struct_items() -> None:
    """Top-level non-struct items are ignored, later report structs still parse."""
    payload = encode_num_item(9, 5) + report_payload(
        89, TSL_ENUM, encode_number(2)
    )
    assert parse_data_report(payload) == [(89, TSL_ENUM, encode_number(2))]


def test_data_report_nested_struct_inside_array_element() -> None:
    """A struct child of an array element decodes through the nested branch."""
    inner = encode_struct_item(5, 1) + encode_num_item(1, 7)
    pack = encode_struct_item(0, 2) + encode_num_item(2, 87) + inner
    kv = data_report_to_kv([(36, TSL_ARRAY, pack + pack)], {})
    packs = kv["charging_pack_data_jdb"]
    assert len(packs) == 2
    assert packs[0]["charging_pack_battery"] == 87
    # The nested struct is decoded recursively (as a one-element list).
    assert packs[0]["charging_pack_temp"] == [{"charging_pack_num": 7}]


def test_data_report_nested_struct_inside_dict_and_wrapper() -> None:
    """A struct inside a struct value decodes and the wrapper key is kept."""
    value = (
        encode_struct_item(1, 2)
        + encode_num_item(2, 1255, decimals=1)
        + encode_struct_item(9, 1)
        + encode_num_item(1, 3)
    )
    kv = data_report_to_kv([(35, TSL_STRUCT, value)], {})
    host = kv["host_packet_data_jdb"]["host_packet_electric_percentage"]
    assert host["host_packet_voltage"] == 125.5
    assert host["field_9"] == {"host_packet_electric_percentage": 3}


def test_decode_report_value_empty_and_unknown_type() -> None:
    """Empty values and unknown TSL dataTypes decode to None."""
    assert decode_report_value(TSL_INT, b"", {}) is None
    assert decode_report_value(99, encode_number(1), {}) is None


# --- productTSL blob transform ---


def test_tsl_blob_real_transform() -> None:
    """The vendored p11vxg productTSL transforms into the TSL blob."""
    tsl_file = Path(__file__).resolve().parent / "fixtures" / "tsl_p11vxg.json"
    data = json.loads(tsl_file.read_text())
    blob = tsl_properties_to_blob(data["data"]["properties"])
    assert len(blob) == 23
    assert blob["ac_charging_power_ios"]["id"] == 89
    assert blob["device_standy_times_as"]["id"] == 90
    assert blob["high_frequency_reporting"]["id"] == 100
    # ENUM specs: list of {dataType, name, value} label objects.
    assert [s["value"] for s in blob["ac_charging_power_ios"]["specs"]] == [
        "0", "1", "2", "3",
    ]
    assert [s["name"] for s in blob["device_standy_times_as"]["specs"]] == [
        "30Minute", "2Hour", "6Hour", "24Hour", "7Day",
    ]


def test_tsl_blob_skips_incomplete_and_invalid_properties() -> None:
    """Properties without a code/id or with a non-numeric id are dropped."""
    blob = tsl_properties_to_blob(
        [
            {"code": "ok", "id": 7},
            {"code": "", "id": 8},
            {"code": "no_id"},
            {"code": "bad_id", "id": "not-a-number"},
            {"code": "none_id", "id": None},
        ]
    )
    assert blob == {"ok": {"id": 7, "specs": None}}


# --- cmd 28726 write results ---


def test_write_result_success_shape() -> None:
    """Exactly one NUM field id 1 value 0 is the protocol's success shape."""
    assert parse_write_result(CMD_WRITE_RESULT, encode_num_item(1, 0)) is True


def test_write_result_reject_shapes() -> None:
    """Any other 28726 payload is an explicit rejection."""
    # Non-zero value.
    assert parse_write_result(CMD_WRITE_RESULT, encode_num_item(1, 1)) is False
    # Missing the id-1 field.
    assert parse_write_result(CMD_WRITE_RESULT, encode_num_item(2, 0)) is False
    # Wrong type on id 1 (type-1 BOOL item).
    assert parse_write_result(CMD_WRITE_RESULT, struct.pack(">H", (1 << 3) | 1)) is False
    # Extra fields: exactly one field is required.
    assert (
        parse_write_result(
            CMD_WRITE_RESULT, encode_num_item(1, 0) + encode_num_item(2, 0)
        )
        is False
    )
    # Empty payload (28726 present, nothing recognizable).
    assert parse_write_result(CMD_WRITE_RESULT, b"") is False


def test_write_result_absent_is_none() -> None:
    """A frame of any other command is not a write result."""
    assert parse_write_result(18, encode_num_item(1, 0)) is None
    assert parse_write_result(CMD_WRITE, encode_num_item(1, 0)) is None
