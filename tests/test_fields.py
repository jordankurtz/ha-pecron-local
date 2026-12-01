"""Tests for protocol/fields.py (TTLV parsing and kv conversion)."""

import logging
import struct
import sys

from custom_components.pecron_local.protocol.fields import (
    extract_iv_from_fields,
    fields_to_kv,
    parse_fields,
)


def num_field(fid: int, value: int, decimals: int = 0, sign: int = 0) -> bytes:
    """Build a TTLV NUM field: tag(2) + meta(1) + big-endian value."""
    tag = (fid << 3) | 2
    nbytes = max(1, (value.bit_length() + 7) // 8)
    meta = (sign << 7) | (decimals << 3) | (nbytes - 1)
    return struct.pack(">H", tag) + bytes([meta]) + value.to_bytes(nbytes, "big")


def bytes_field(fid: int, value: bytes) -> bytes:
    """Build a TTLV BYTES field: tag(2) + length(2) + value."""
    tag = (fid << 3) | 3
    return struct.pack(">H", tag) + struct.pack(">H", len(value)) + value


def struct_field(fid: int, count: int) -> bytes:
    """Build a TTLV STRUCT marker: tag(2) + direct-child count(2)."""
    tag = (fid << 3) | 4
    return struct.pack(">H", tag) + struct.pack(">H", count)


# --- parse_fields ---


def test_parse_num_with_decimals() -> None:
    """A NUM field with decimals yields a scaled float."""
    parsed = parse_fields(num_field(1, 123, decimals=1))
    assert parsed == [(1, "NUM", 12.3)]


def test_parse_num_negative() -> None:
    """The NUM sign bit yields a negative value."""
    parsed = parse_fields(num_field(1, 5, sign=1))
    assert parsed == [(1, "NUM", -5)]


def test_parse_num_integer() -> None:
    """A plain NUM field yields an int."""
    parsed = parse_fields(num_field(4, 500))
    assert parsed == [(4, "NUM", 500)]


def test_parse_bool_true_false() -> None:
    """BOOL tags 1/0 parse to True/False."""
    tag_on = struct.pack(">H", (40 << 3) | 1)
    tag_off = struct.pack(">H", (40 << 3) | 0)
    assert parse_fields(tag_on) == [(40, "BOOL", True)]
    assert parse_fields(tag_off) == [(40, "BOOL", False)]


def test_parse_bytes_field() -> None:
    """A BYTES field carries its raw payload."""
    payload = struct.pack(">H", (2 << 3) | 3) + struct.pack(">H", 2) + b"ab"
    assert parse_fields(payload) == [(2, "BYTES", b"ab")]


def test_parse_two_fields() -> None:
    """Consecutive fields parse in order."""
    payload = num_field(1, 87) + num_field(2, 12)
    assert parse_fields(payload) == [(1, "NUM", 87), (2, "NUM", 12)]


# --- Silent truncation breaks warn and keep behavior unchanged ---


def test_truncated_num_keeps_partial_fields_and_warns(caplog) -> None:
    """A truncated NUM keeps the complete prefix and warns."""
    # Complete field first, then a NUM whose value bytes are cut off:
    # the partial result stays and a warning names the corruption.
    payload = num_field(4, 500) + num_field(2, 500)[:-1]
    with caplog.at_level(logging.WARNING):
        parsed = parse_fields(payload)
    assert parsed == [(4, "NUM", 500)]
    assert any("truncated" in line for line in caplog.messages)


def test_num_meta_byte_missing_warns(caplog) -> None:
    """Payload ending at the tag word warns and returns no fields."""
    payload = struct.pack(">H", (2 << 3) | 2)
    with caplog.at_level(logging.WARNING):
        assert parse_fields(payload) == []
    assert any("truncated" in line for line in caplog.messages)


def test_truncated_bytes_length_word_warns(caplog) -> None:
    """A BYTES tag without its length word warns, keeping prior fields."""
    payload = num_field(1, 87) + struct.pack(">H", (2 << 3) | 3) + b"\x00"
    with caplog.at_level(logging.WARNING):
        parsed = parse_fields(payload)
    assert parsed == [(1, "NUM", 87)]
    assert any("truncated" in line for line in caplog.messages)


def test_bytes_oversized_dlen_excluded_and_warns(caplog) -> None:
    """Dlen claiming more bytes than present must not yield a short value."""
    # Regression for the silent-slice bug: the value must NOT enter the
    # field list as a short corrupt value; a warning is logged instead.
    tag = struct.pack(">H", (2 << 3) | 3)
    payload = tag + struct.pack(">H", 10) + b"ab"
    with caplog.at_level(logging.WARNING):
        parsed = parse_fields(payload)
    assert parsed == []
    assert any("truncated" in line for line in caplog.messages)


def test_truncated_struct_count_word_warns(caplog) -> None:
    """A STRUCT tag without its count word warns, keeping prior fields."""
    payload = num_field(1, 87) + struct.pack(">H", (36 << 3) | 4) + b"\x00"
    with caplog.at_level(logging.WARNING):
        parsed = parse_fields(payload)
    assert parsed == [(1, "NUM", 87)]
    assert any("truncated" in line for line in caplog.messages)


def test_unknown_tag_type_warns(caplog) -> None:
    """Tag types 6/7 are undefined in the TTLV encoding."""
    payload = struct.pack(">H", (5 << 3) | 6) + b"\x00\x01"
    with caplog.at_level(logging.WARNING):
        parsed = parse_fields(payload)
    assert parsed == []
    assert any("unknown type" in line for line in caplog.messages)


def test_single_trailing_byte_warns_and_keeps_fields(caplog) -> None:
    """A lone trailing byte is an incomplete tag word, not a silent drop."""
    payload = num_field(4, 500) + b"\x01"
    with caplog.at_level(logging.WARNING):
        parsed = parse_fields(payload)
    assert parsed == [(4, "NUM", 500)]
    assert any("truncated" in line for line in caplog.messages)
    assert any("tag word" in line for line in caplog.messages)


# --- extract_iv_from_fields ---


def test_extract_iv_decodes_utf8_bytes() -> None:
    """The id-1 BYTES value is the random IV string."""
    fields = [(1, "BYTES", b"0123456789abcdef"), (2, "NUM", 5)]
    assert extract_iv_from_fields(fields) == "0123456789abcdef"


def test_extract_iv_returns_none_without_bytes() -> None:
    """No id-1 BYTES field (or an empty list) yields None."""
    assert extract_iv_from_fields([]) is None
    assert extract_iv_from_fields([(1, "NUM", 5)]) is None


def test_extract_iv_invalid_utf8_returns_none(caplog) -> None:
    """A corrupt IV never leaks UnicodeDecodeError; it warns and returns None."""
    with caplog.at_level(logging.WARNING):
        assert extract_iv_from_fields([(1, "BYTES", b"\xff\xfe")]) is None
    assert any("not valid UTF-8" in line for line in caplog.messages)


# --- fields_to_kv ---


def test_kv_top_level_code() -> None:
    """A top-level NUM maps to its canonical sensor key."""
    kv = fields_to_kv([(1, "NUM", 87)])
    assert kv == {"battery_percentage": 87}


def test_kv_struct_nests_subfields() -> None:
    """A STRUCT marker nests its following leaves."""
    kv = fields_to_kv([(29, "STRUCT", 1), (1, "NUM", 500.0)])
    assert kv == {"ac_data_input_hm": {"ac_power": 500.0}}


def test_kv_controls_remap_e1000lfp_ids() -> None:
    """Runtime controls remap ids; static defaults apply without them."""
    controls = {"ac_charging_power_ios": {"id": 89, "type": "ENUM"}}
    kv = fields_to_kv([(89, "NUM", 2)], controls=controls)
    assert kv == {"ac_charging_power_ios": 2}
    # Static TSL_TOP default for the E3800 family is id 50.
    kv = fields_to_kv([(50, "NUM", 2)], controls=None)
    assert kv == {"ac_charging_power_ios": 2}


def test_kv_unknown_id_ignored() -> None:
    """Ids outside the TSL map are dropped."""
    kv = fields_to_kv([(9999, "NUM", 1)])
    assert kv == {}


def test_kv_pack_array() -> None:
    """Pack structs become a list of pack dicts."""
    kv = fields_to_kv(
        [
            (36, "STRUCT", 1),
            (0, "STRUCT", 6),
            (2, "NUM", 87),
            (3, "NUM", 12.5),
            (6, "NUM", 1),
        ]
    )
    assert kv == {
        "charging_pack_data_jdb": [
            {
                "charging_pack_battery": 87,
                "charging_pack_voltage": 12.5,
                "charging_pack_status": 1,
            }
        ]
    }


def test_kv_bytes_decoded_as_string() -> None:
    """BYTES leaves decode as text."""
    kv = fields_to_kv([(1, "BYTES", b"87")])
    assert kv == {"battery_percentage": "87"}


def test_kv_non_utf8_bytes_falls_back_to_hex() -> None:
    """A BYTES leaf that is not UTF-8 is surfaced as hex."""
    kv = fields_to_kv([(1, "BYTES", b"\xff\x00")])
    assert kv == {"battery_percentage": "ff00"}


def test_kv_unmapped_struct_subtree_is_drained() -> None:
    """A STRUCT for an unmapped id is dropped with its whole subtree.

    The child count declares one child, so the following id-1 field belongs
    to the struct and must not decode as a top-level battery reading.
    """
    kv = fields_to_kv([(9999, "STRUCT", 1), (1, "NUM", 42)])
    assert kv == {}


def test_kv_unmapped_struct_collision_vector() -> None:
    """The audit's collision vector: unmapped children never surface.

    Without draining the subtree, the struct's children (ids 1 and 2)
    collide with the top-level battery/remain-time ids and produce
    ``{'battery_percentage': 77, 'remain_time': 42}``.
    """
    payload = struct_field(60, 2) + num_field(1, 77) + num_field(2, 42)
    fields = parse_fields(payload)
    assert fields == [(60, "STRUCT", 2), (1, "NUM", 77), (2, "NUM", 42)]
    assert fields_to_kv(fields) == {}


def test_kv_unmapped_struct_nested_subtree_is_drained() -> None:
    """Nested STRUCT children of an unmapped struct are drained too."""
    payload = (
        struct_field(60, 1)
        + struct_field(7, 1)
        + num_field(1, 42)
    )
    assert fields_to_kv(parse_fields(payload)) == {}


def test_kv_unmapped_struct_count_beyond_fields() -> None:
    """A truncated subtree drain stops at the end of the payload."""
    assert fields_to_kv([(60, "STRUCT", 5), (7, "NUM", 1)]) == {}


def test_kv_nested_struct_under_mapped_code_is_consumed() -> None:
    """A nested STRUCT under a mapped code is consumed, not leaked.

    The nested struct's children restart at 1, so leaving them in the flat
    stream decoded the grandchild (id 1) as ``battery_percentage`` on top
    of the parent struct's value (audit N2).
    """
    payload = (
        struct_field(29, 2)
        + num_field(1, 10)
        + struct_field(3, 1)
        + num_field(1, 999)
    )
    fields = parse_fields(payload)
    assert fields == [
        (29, "STRUCT", 2), (1, "NUM", 10), (3, "STRUCT", 1), (1, "NUM", 999),
    ]
    assert fields_to_kv(fields) == {
        "ac_data_input_hm": {"ac_power": 10, "field_3": {"ac_power": 999}},
    }

    # A genuine field after the nested subtree still decodes (no over-drain).
    fields.append((1, "NUM", 7))
    assert fields_to_kv(fields)["battery_percentage"] == 7


def test_kv_nested_struct_mixed_with_leaves_recurses() -> None:
    """A nested struct whose own child is a struct converts recursively."""
    payload = (
        struct_field(29, 1)
        + struct_field(3, 2)
        + num_field(1, 5)
        + struct_field(4, 1)
        + num_field(1, 9)
    )
    assert fields_to_kv(parse_fields(payload)) == {
        "ac_data_input_hm": {
            "field_3": {
                "ac_power": 5,
                "field_4": {"ac_power": 9},
            },
        },
    }


def test_kv_nested_struct_with_zero_children() -> None:
    """A nested STRUCT with a zero child count stores an empty dict."""
    payload = struct_field(29, 1) + struct_field(3, 0)
    assert fields_to_kv(parse_fields(payload)) == {
        "ac_data_input_hm": {"field_3": {}},
    }


def test_kv_nested_array_of_structs_under_mapped_code() -> None:
    """A nested all-STRUCT child becomes a list, nested structs recurse.

    Mirrors report._convert_tree: the array elements' own STRUCT children
    convert recursively (as one-element lists).
    """
    payload = (
        struct_field(35, 2)
        + num_field(1, 90)
        + struct_field(9, 2)
        + struct_field(0, 2)
        + num_field(2, 87)
        + struct_field(5, 1)
        + num_field(1, 7)
        + struct_field(0, 1)
        + num_field(2, 50)
    )
    assert fields_to_kv(parse_fields(payload)) == {
        "host_packet_data_jdb": {
            "host_packet_electric_percentage": 90,
            "field_9": [
                {
                    "host_packet_voltage": 87,
                    "host_packet_status": [{"host_packet_electric_percentage": 7}],
                },
                {"host_packet_voltage": 50},
            ],
        },
    }


def test_kv_adversarial_nested_chain_does_not_recurse() -> None:
    """A concatenated chain of nested STRUCT markers cannot exhaust the stack.

    Transports concatenate per-frame field lists before ``fields_to_kv``, so
    an adversarial stream can carry more nested markers than the Python
    recursion limit. The walk caps its converted depth and drains the rest
    on an explicit stack; the drain still stops exactly at the end of the
    declared subtree, so the following top-level field survives.
    """
    depth = sys.getrecursionlimit() + 350
    payload = struct_field(60, 1) * depth + num_field(1, 7) + num_field(2, 42)
    fields = parse_fields(payload)
    assert len(fields) == depth + 2
    assert fields_to_kv(fields) == {"remain_time": 42}


def test_kv_adversarial_nested_chain_under_mapped_code_does_not_recurse() -> None:
    """The same deep chain under a mapped id converts without recursing over.

    The depth cap bounds the conversion walk too: the mapped struct's value
    is built (truncated at the cap) instead of raising, and the sibling
    field after the subtree is decoded normally.
    """
    depth = sys.getrecursionlimit() + 350
    payload = struct_field(29, 1) * depth + num_field(1, 7) + num_field(2, 42)
    kv = fields_to_kv(parse_fields(payload))
    assert set(kv) == {"ac_data_input_hm", "remain_time"}
    assert kv["remain_time"] == 42


def test_kv_mixed_unmapped_outer_mapped_inner_chain_drains_exactly() -> None:
    """An unmapped deep chain wrapping mapped structs drains completely.

    The id-60 subtree hits the depth cap while mapped id-29 structs are
    still pending inside it, so the iterative drain must keep consuming
    descendants of the pushed markers. If the drain stops tracking them,
    the leftover id-29 structs surface as top-level ``ac_data_input_hm``
    values instead of only the field after the subtree.
    """
    payload = (
        struct_field(60, 1)
        + struct_field(29, 1) * 40
        + num_field(1, 7)
        + num_field(2, 42)
    )
    assert fields_to_kv(parse_fields(payload)) == {"remain_time": 42}


def test_kv_flat_struct_and_pack_array_unchanged() -> None:
    """Documented flat structs and the pack array decode exactly as before."""
    struct_payload = (
        struct_field(35, 5)
        + num_field(1, 87)
        + num_field(2, 125, decimals=1)
        + num_field(3, 5, decimals=2)
        + num_field(4, 21)
        + num_field(5, 1)
    )
    assert fields_to_kv(parse_fields(struct_payload)) == {
        "host_packet_data_jdb": {
            "host_packet_electric_percentage": 87,
            "host_packet_voltage": 12.5,
            "host_packet_current": 0.05,
            "host_packet_temp": 21,
            "host_packet_status": 1,
        },
    }

    pack_payload = (
        struct_field(36, 2)
        + struct_field(0, 3)
        + num_field(2, 87)
        + num_field(3, 125, decimals=1)
        + num_field(6, 1)
        + struct_field(0, 3)
        + num_field(2, 50)
        + num_field(3, 120, decimals=1)
        + num_field(6, 2)
    )
    assert fields_to_kv(parse_fields(pack_payload)) == {
        "charging_pack_data_jdb": [
            {
                "charging_pack_battery": 87,
                "charging_pack_voltage": 12.5,
                "charging_pack_status": 1,
            },
            {
                "charging_pack_battery": 50,
                "charging_pack_voltage": 12.0,
                "charging_pack_status": 2,
            },
        ],
    }
