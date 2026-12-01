"""Byte-exact TTLV vectors for the provisioning payloads and parsers.

Every expected byte string below is derived by hand from the TTLV wire
rules implemented in ``pecron_provision/protocol/``:

- tag word = ``(id << 3) | type`` (2 bytes, big-endian),
- type 2 (NUM) value = 1 meta byte ``(neg << 7) | (decimals << 3) |
  (length - 1)`` followed by ``length`` big-endian magnitude bytes,
- type 3 (BYTES) value = ``u16`` length followed by the raw bytes,
- type 0/1 (BOOL) value = no payload bytes.

Shapes that the Pecron/Quectel protocol pinned down exactly (for example
``dp89 index 3`` = ``02 CA 00 03``) are frozen as golden vectors with the
evidence named in the test. If a builder changes, these tests fail.
"""
import struct
import sys
import unittest

from pecron_provision import ble as ble_mod, provision
from pecron_provision.const import BLE_CHAR_UUID, BLE_COMPANY_ID
from pecron_provision.protocol import (
    aes_decrypt,
    build_packet,
    build_read_payload,
    byte_stuff,
    encode_num_item,
    fields_to_kv,
    parse_fields,
    parse_write_result,
    unstuff_batch,
    verify_frame,
)
from pecron_provision.protocol.report import (
    MAX_FRAME_LEN,
    decode_number,
    encode_bytes_item,
    encode_number,
    extract_frames,
    parse_unstuffed,
)

# Fixed inputs used by the golden vectors.
CODE = bytes.fromhex("00112233445566778899aabbccddeeff")
CERT = b"CERT"
SSID = "MyNet"
PASSWORD = "secret"
URL = "https://iot-api.landecia.com"
PRODUCT_KEY = "p11vxg"
DEVICE_KEY = "aabbccddeeff"


class BindPayloadVectors(unittest.TestCase):
    """Cmd 28695 bind/unbind/reset payloads are byte-exact."""

    def test_plain_bind_is_single_id1_num_one(self) -> None:
        """``{id1: 1}``: tag ``(1<<3)|2 = 0x000A``, meta 0, magnitude 1.

        Evidence: the protocol's default bind command, per the protocol
        summary quoted in ``provision.build_bind_plain``.
        """
        assert provision.build_bind_plain() == bytes.fromhex("000a0001")

    def test_legacy_bind_carries_id3_bytes(self) -> None:
        """``{id1:1, id3:code}``: id3 tag ``(3<<3)|3 = 0x001B``.

        Evidence: ``provision.build_bind_legacy`` documents the protocol
        builder with no caller in the documented protocol (SPECULATIVE semantics, but
        the wire shape is the normal BYTES item).
        """
        assert provision.build_bind_legacy(CODE) == bytes.fromhex(
            "000a0001001b001000112233445566778899aabbccddeeff"
        )

    def test_v2_bind_carries_id7_reset_code(self) -> None:
        """``{id1:1, id7:resetCode}``: id7 tag ``(7<<3)|3 = 0x003B``."""
        assert provision.build_bind_v2(CODE) == bytes.fromhex(
            "000a0001003b001000112233445566778899aabbccddeeff"
        )

    def test_unbind_non_init_sends_id6_one(self) -> None:
        """``{id1:2, id6:1}``: id6 tag ``(6<<3)|2 = 0x0032``, NUM 1.

        Evidence: the unbind command builds ``id1 = 2`` and
        ``id6 = init flag ? 2 : 1``; 1 is the non-init flag. The tool never
        sends 0 (the pre-fix value was not in the protocol).
        """
        assert provision.build_unbind(False) == bytes.fromhex("000a000200320001")

    def test_unbind_is_init_sends_id6_two(self) -> None:
        """``{id1:2, id6:2}``: the protocol's ``init flag == true`` unbind."""
        assert provision.build_unbind(True) == bytes.fromhex("000a000200320002")

    def test_reset_carries_id7_certificate(self) -> None:
        """``{id1:3, id7:resetCertificate}``: id7 BYTES with u16 length 4."""
        assert provision.build_reset(CERT) == bytes.fromhex(
            "000a0003003b000443455254"
        )


class NetconfigVectors(unittest.TestCase):
    """Cmd 28688/28757 Wi-Fi provisioning payloads are byte-exact."""

    def test_28688_full_payload(self) -> None:
        """``{id1:ssid, id2:pwd, id11:duration, id13:url, id12:mcc}``.

        Tags: id1 ``0x000B``, id2 ``0x0013``, id11 NUM ``0x005A``,
        id13 ``0x006B``, id12 NUM ``0x0062``. duration=120 is NUM meta 0,
        magnitude 0x78; mcc=310 needs two magnitude bytes (meta 1,
        0x0136).
        """
        assert provision.build_netconfig_28688(
            SSID, PASSWORD, 120, URL, 310
        ) == bytes.fromhex(
            "000b00054d794e6574"
            "00130006736563726574"
            "005a0078"
            "006b001c68747470733a2f2f696f742d6170692e6c616e64656369612e636f6d"
            "0062010136"
        )

    def test_28688_omits_id2_when_password_empty(self) -> None:
        """An empty Wi-Fi password drops the id2 BYTES item entirely."""
        assert provision.build_netconfig_28688(
            SSID, "", 120, URL, 310
        ) == bytes.fromhex(
            "000b00054d794e6574"
            "005a0078"
            "006b001c68747470733a2f2f696f742d6170692e6c616e64656369612e636f6d"
            "0062010136"
        )

    def test_28688_omits_id11_when_duration_not_positive(self) -> None:
        """The net-config builder adds id11 only ``if (time > 0)``.

        A zero duration must drop the id11 NUM item rather than encode a
        zero on the wire (the pre-fix tool always sent it).
        """
        assert provision.build_netconfig_28688(
            SSID, PASSWORD, 0, URL, 310
        ) == bytes.fromhex(
            "000b00054d794e6574"
            "00130006736563726574"
            "006b001c68747470733a2f2f696f742d6170692e6c616e64656369612e636f6d"
            "0062010136"
        )

    def test_28757_session_payload(self) -> None:
        """``{id1:ssid, id5:pwd, id6:mcc, id7:url}``.

        Tags: id5 ``0x002B``, id6 NUM ``0x0032``, id7 ``0x003B``.
        """
        assert provision.build_netconfig_28757(
            SSID, PASSWORD, 310, URL
        ) == bytes.fromhex(
            "000b00054d794e6574"
            "002b0006736563726574"
            "0032010136"
            "003b001c68747470733a2f2f696f742d6170692e6c616e64656369612e636f6d"
        )

    def test_28757_appends_optional_id11_certificate(self) -> None:
        """A reset certificate rides id11 BYTES, tag ``(11<<3)|3``."""
        assert provision.build_netconfig_28757(
            SSID, PASSWORD, 310, URL, CERT
        ) == bytes.fromhex(
            "000b00054d794e6574"
            "002b0006736563726574"
            "0032010136"
            "003b001c68747470733a2f2f696f742d6170692e6c616e64656369612e636f6d"
            "005b000443455254"
        )

    def test_v2_cipher_key_iv_and_ciphertext(self) -> None:
        """v2 uses ``SHA256(pk+dk)[0:16]`` / ``[16:32]`` as AES-CBC key/IV.

        Golden key/IV are the SHA-256 of the ASCII advert keys
        ``p11vxg`` + ``aabbccddeeff``; the ciphertext was cross-checked
        against ``openssl enc -aes-128-cbc`` (PKCS#7) for the 15-byte
        password ``secret-password`` (one 0x01 pad byte).
        """
        key, iv = provision.v2_password_cipher(PRODUCT_KEY, DEVICE_KEY)
        assert key == bytes.fromhex("ec711d89ebad7ccc02fcf5f409315651")
        assert iv == bytes.fromhex("4f1b74e6b7336228d5ff057a2bb843af")
        ciphertext = bytes.fromhex("808e8daaa0ac31d7093e0b33208dd10a")
        encrypted = provision.v2_encrypt_password(
            PRODUCT_KEY, DEVICE_KEY, "secret-password"
        )
        assert encrypted == ciphertext
        assert aes_decrypt(key, iv, encrypted) == b"secret-password"

    def test_28757_v2enc_puts_cipher_in_id13(self) -> None:
        """The v2 variant omits id5 and carries the cipher as id13 BYTES.

        Tag id13 ``(13<<3)|3 = 0x006B``, u16 length 16. Field order is
        protocol-faithful: the v2 net-config field order emits
        ``id1, id13, id6, id7, id11`` — the id13 cipher comes before the
        numeric MCC (the pre-fix tool emitted id1, id6, id7, id13).
        """
        assert provision.build_netconfig_28757_v2enc(
            SSID, PRODUCT_KEY, DEVICE_KEY, "secret-password", 310, URL
        ) == bytes.fromhex(
            "000b00054d794e6574"
            "006b0010808e8daaa0ac31d7093e0b33208dd10a"
            "0032010136"
            "003b001c68747470733a2f2f696f742d6170692e6c616e64656369612e636f6d"
        )


class NetconfigResponseVectors(unittest.TestCase):
    """28688/28758 response acceptance follows the protocol checks."""

    def test_28688_requires_id4_true(self) -> None:
        """Only ``id4 == true`` accepts the 28688 net config.

        Evidence: the net-config response check returns the id9
        credential when id4 is true and raises otherwise. There is no id2
        shortcut in the protocol, so a bare ``id2 == 0`` must not be accepted.
        """
        assert provision.parse_netconfig_response(b"\x00\x21")["accepted"] is True
        assert provision.parse_netconfig_response(b"\x00\x60")["accepted"] is False
        bare_result = provision.parse_netconfig_response(
            encode_num_item(2, 0)
        )
        assert bare_result["accepted"] is False

    def test_28758_is_refused_only_when_id12_false(self) -> None:
        """The net-config response check refuses on id12 == false."""
        accepted = provision.parse_netconfig_response(b"\x00\x61", v2=True)
        assert accepted["accepted"] is True
        assert accepted["refused"] is False
        refused = provision.parse_netconfig_response(b"\x00\x60", v2=True)
        assert refused["accepted"] is False
        assert refused["refused"] is True

    def test_id9_is_normalised_on_both_paths(self) -> None:
        """A response credential normalises to the 16 raw bytes."""
        parsed = provision.parse_netconfig_response(
            b"\x00\x21" + encode_bytes_item(9, CODE)
        )
        assert parsed["binding_code"] == CODE
        assert parsed["id9"] == CODE.hex()


class WriteResultVectors(unittest.TestCase):
    """Cmd 28726 write results: exactly one NUM id1 == 0 is success."""

    def test_success_is_single_num_id1_zero(self) -> None:
        """``{id1: 0}`` = ``00 0A 00 00`` (tag id1 NUM, meta 0, value 0).

        Evidence: the write-result parser accepts a
        write only for that exact field shape (parse_write_result
        docstring).
        """
        assert parse_write_result(28726, bytes.fromhex("000a0000")) is True

    def test_nonzero_value_is_rejected(self) -> None:
        """``{id1: 1}`` is a device-issued rejection, not a success."""
        assert parse_write_result(28726, bytes.fromhex("000a0001")) is False

    def test_extra_fields_are_rejected(self) -> None:
        """A second TTLV item fails the protocol's "exactly one field" check."""
        assert parse_write_result(
            28726, bytes.fromhex("000a000000320000")
        ) is False

    def test_wrong_value_type_is_rejected(self) -> None:
        """A BOOL id1 (tag ``(1<<3)|1 = 0x0009``) is not a NUM field."""
        assert parse_write_result(28726, bytes.fromhex("0009")) is False

    def test_empty_payload_is_rejected(self) -> None:
        """No fields at all is a rejection, not a success."""
        assert parse_write_result(28726, b"") is False

    def test_other_commands_are_not_write_results(self) -> None:
        """A non-28726 frame returns None (not a write result at all)."""
        assert parse_write_result(28692, bytes.fromhex("000a0000")) is None


class StatusVectors(unittest.TestCase):
    """Cmd 28692 status/error mapping and its byte shapes."""

    def test_success_status_frame_vector(self) -> None:
        """id10 NUM 0xFFFE = ``00 52 01 FF FE`` (tag ``(10<<3)|2``).

        Evidence: the 28692 status table in the tool README and the protocol
        status table (``NET_STATUS``).
        """
        assert parse_fields(bytes.fromhex("005201fffe")) == [(10, "NUM", 0xFFFE)]
        parsed = provision.parse_device_status(bytes.fromhex("005201fffe"))
        assert parsed["status"] == 0xFFFE
        assert parsed["status_label"] == "success"
        assert parsed["error"] is None
        assert parsed["error_label"] == "none"

    def test_fail_with_wrong_password_vector(self) -> None:
        """id10 0xFFFF + id11 259 = ``00 5A 01 01 03`` (tag ``(11<<3)|2``)."""
        payload = bytes.fromhex("005201ffff005a010103")
        assert parse_fields(payload) == [(10, "NUM", 0xFFFF), (11, "NUM", 259)]
        parsed = provision.parse_device_status(payload)
        assert parsed["status_label"] == "fail"
        assert parsed["error"] == 259
        assert parsed["error_label"] == "wrong password"

    def test_named_status_and_error_tables(self) -> None:
        """Every documented status/error code maps to its label.

        Evidence: the 28692 tables defined by the protocol
        summary (``NET_STATUS`` / ``NET_ERRORS`` in provision.py).
        """
        expected_status = {
            16: "scanning",
            32: "connecting",
            48: "cloud authing",
            64: "cloud login",
            80: "cloud resting",
            96: "cloud binding",
            0xFFFE: "success",
            0xFFFF: "fail",
        }
        assert expected_status == provision.NET_STATUS
        assert provision.NET_ERRORS == {
            257: "connect failed",
            259: "wrong password",
            262: "DHCP failed",
            265: "no internet",
        }
        for code, label in expected_status.items():
            assert provision.status_label(code) == label

    def test_unknown_and_missing_codes_render_honestly(self) -> None:
        """Unknown codes print numerically instead of being guessed."""
        assert provision.status_label(None) == "unknown"
        assert provision.status_label(0x1234) == "unknown(0x1234)"
        assert provision.error_label(None) == "none"
        assert provision.error_label(0) == "none"
        assert provision.error_label(999) == "unknown(999)"


class TtlvRoundTrips(unittest.TestCase):
    """TTLV encode/decode round-trips and the protocol's exact dp89 vector."""

    def test_dp89_enum_index_vector_is_frozen(self) -> None:
        """``dp89 index 3`` = ``02 CA 00 03`` (protocol shape).

        Hand derivation: ``(89 << 3) | 2 = 714 = 0x02CA``; NUM meta
        ``(0<<7)|(0<<3)|(1-1) = 0x00``; magnitude ``0x03``.
        """
        assert encode_num_item(89, 3) == bytes.fromhex("02ca0003")
        assert parse_fields(bytes.fromhex("02ca0003")) == [(89, "NUM", 3)]

    def test_number_roundtrip_across_widths(self) -> None:
        """Values round-trip with the minimal big-endian magnitude."""
        for value in (0, 1, 3, 255, 256, 310, 65535, 0xFFFE, 100000):
            encoded = encode_number(value)
            assert parse_fields(
                encode_num_item(37, value)
            ) == [(37, "NUM", value)], value
            assert decode_number(encoded) == value
        assert encode_number(310) == bytes.fromhex("010136")
        assert encode_number(0) == bytes.fromhex("0000")

    def test_negative_and_decimal_numbers_roundtrip(self) -> None:
        """The meta byte carries the sign and the decimal shift.

        -5 with 1 decimal: meta ``(1<<7)|(1<<3)|0 = 0x88``, magnitude 5
        decodes to -0.5. 12.34 with 2 decimals needs 2 magnitude bytes.
        """
        assert encode_number(-5, decimals=1) == bytes.fromhex("8805")
        assert decode_number(bytes.fromhex("8805")) == -0.5
        assert parse_fields(encode_num_item(48, -5, decimals=1)) == [
            (48, "NUM", -0.5)
        ]
        payload = encode_num_item(47, 1234, decimals=2)
        assert parse_fields(payload) == [(47, "NUM", 12.34)]

    def test_bool_bytes_and_struct_items(self) -> None:
        """BOOL true/false tags and BYTES lengths decode as documented."""
        assert parse_fields(bytes.fromhex("0021")) == [(4, "BOOL", True)]
        assert parse_fields(bytes.fromhex("0060")) == [(12, "BOOL", False)]
        assert encode_bytes_item(9, b"\x00\x11") == bytes.fromhex("004b00020011")
        assert parse_fields(bytes.fromhex("004b00020011")) == [
            (9, "BYTES", b"\x00\x11")
        ]

    def test_truncated_payload_returns_what_was_decoded(self) -> None:
        """A cut-off NUM meta byte keeps the fields decoded so far."""
        with self.assertLogs("pecron_provision.protocol.fields", level="WARNING"):
            assert parse_fields(bytes.fromhex("000a0001005201")) == [
                (1, "NUM", 1)
            ]

    def test_unknown_tag_type_stops_parsing(self) -> None:
        """Type 7 is unknown: parsing stops at the tag word."""
        assert parse_fields(bytes.fromhex("000f0011")) == []

    def test_read_payload_is_the_dp_id_list(self) -> None:
        """Cmd 17's payload is a plain list of BE u16 ids."""
        assert build_read_payload([50, 89, 40]) == bytes.fromhex("003200590028")


class FieldsToKvVectors(unittest.TestCase):
    """fields_to_kv drains unmapped/nested struct subtrees instead of leaking.

    The audit vectors: an unmapped top-level struct's children (ids restart
    at 1) were reparsed as top-level tags and collided with known ids, and
    a mapped struct's nested struct leaked its grandchild the same way.
    """

    @staticmethod
    def _struct_field(dp_id: int, count: int) -> bytes:
        return struct.pack(">HH", (dp_id << 3) | 4, count)

    def test_unmapped_struct_children_do_not_leak_as_top_level_ids(self) -> None:
        """``[(60, STRUCT, 2), (1, 77), (2, 42)]`` decodes to ``{}``.

        Without draining, ids 1 and 2 collide with battery_percentage and
        remain_time and produce ``{'battery_percentage': 77,
        'remain_time': 42}``.
        """
        payload = (
            self._struct_field(60, 2)
            + encode_num_item(1, 77)
            + encode_num_item(2, 42)
        )
        assert parse_fields(payload) == [
            (60, "STRUCT", 2), (1, "NUM", 77), (2, "NUM", 42)
        ]
        assert fields_to_kv(parse_fields(payload)) == {}

    def test_nested_struct_under_mapped_code_is_consumed(self) -> None:
        """A nested struct's grandchild stays inside its parent.

        The nested id-3 struct's id-1 child must decode under field_3, not
        as a top-level battery_percentage.
        """
        payload = (
            self._struct_field(29, 2)
            + encode_num_item(1, 10)
            + self._struct_field(3, 1)
            + encode_num_item(1, 999)
        )
        assert fields_to_kv(parse_fields(payload)) == {
            "ac_data_input_hm": {"ac_power": 10, "field_3": {"ac_power": 999}},
        }

    def test_adversarial_nested_chain_does_not_recurse(self) -> None:
        """A chain deeper than the recursion limit drains without raising."""
        depth = sys.getrecursionlimit() + 350
        payload = (
            self._struct_field(60, 1) * depth
            + encode_num_item(1, 7)
            + encode_num_item(2, 42)
        )
        assert fields_to_kv(parse_fields(payload)) == {"remain_time": 42}

    def test_mixed_unmapped_outer_mapped_inner_chain_drains_exactly(self) -> None:
        """An unmapped deep chain wrapping mapped structs drains completely.

        The id-60 subtree hits the depth cap while mapped id-29 structs are
        still pending inside it, so the iterative drain must keep consuming
        descendants of the pushed markers. If the drain stops tracking
        them, the leftover id-29 structs surface as top-level
        ``ac_data_input_hm`` values instead of only the field after the
        subtree.
        """
        payload = (
            self._struct_field(60, 1)
            + self._struct_field(29, 1) * 40
            + encode_num_item(1, 7)
            + encode_num_item(2, 42)
        )
        assert fields_to_kv(parse_fields(payload)) == {"remain_time": 42}

    def test_adversarial_mapped_nested_chain_does_not_recurse(self) -> None:
        """A mapped chain deeper than the recursion limit drains without raising.

        The cap bounds the conversion walk too: the mapped struct's value
        is built (truncated at the cap) instead of raising, and the sibling
        after the subtree decodes normally.
        """
        depth = sys.getrecursionlimit() + 350
        payload = (
            self._struct_field(29, 1) * depth
            + encode_num_item(1, 7)
            + encode_num_item(2, 42)
        )
        kv = fields_to_kv(parse_fields(payload))
        assert set(kv) == {"ac_data_input_hm", "remain_time"}
        assert kv["remain_time"] == 42


class FramingVectors(unittest.TestCase):
    """Frame layout, checksum and byte stuffing are byte-exact."""

    def test_write_result_frame_vector(self) -> None:
        """``AA AA | len | crc | pktID | cmd | payload`` for cmd 28726.

        Hand derivation: inner = ``03 E7 | 70 36 | 00 0A 00 00``;
        crc8 = sum(inner) & 0xFF = 0x9A; length = len(inner) + 1 = 9.
        """
        frame = build_packet(999, 28726, bytes.fromhex("000a0000"))
        assert frame == bytes.fromhex("aaaa00099a03e77036000a0000")
        assert verify_frame(frame)
        assert parse_unstuffed(frame) == {
            "cmd": 28726,
            "packet_id": 999,
            "payload": bytes.fromhex("000a0000"),
        }

    def test_byte_stuffing_only_after_the_header(self) -> None:
        """AA AA / AA 55 pairs gain a 0x55 after the first AA (from byte 2).

        Evidence: the firmware's stuffing rule, implemented identically
        in the vendored framing module (byte_stuff docstring).
        """
        assert byte_stuff(b"\xaa\xaa") == b"\xaa\xaa"
        assert byte_stuff(
            bytes.fromhex("aaaa0010aaaa00aa5500")
        ) == bytes.fromhex("aaaa0010aa55aa00aa555500")

    def test_byte_stuffing_escapes_a_marker_length_high_byte(self) -> None:
        """A raw[2] of 0x55/0xAA gains the escape 0x55 right after the header.

        Real frames never reach it (payload <= 2048 -> length <= 2053 ->
        len_hi <= 0x08), but the decoder scans from index 0: the unescaped
        boundary ``AA AA 55 ...`` would read ``AA 55`` as an escape pair
        and lose the length high byte.
        """
        for len_hi in (0x55, 0xAA):
            raw = bytes([0xAA, 0xAA, len_hi, 0x00, 0x11, 0x22, 0x33])
            self.assertEqual(
                byte_stuff(raw),
                bytes([0xAA, 0xAA, 0x55, len_hi, 0x00, 0x11, 0x22, 0x33]),
            )
            self.assertEqual(bytes(unstuff_batch(byte_stuff(raw))), raw)
        normal = bytes([0xAA, 0xAA, 0x00, 0x08, 0x11, 0x22, 0x33])
        self.assertEqual(byte_stuff(normal), normal)

    def test_stream_extraction_keeps_partial_tail(self) -> None:
        """Two frames split a stream; an incomplete tail stays buffered."""
        first = build_packet(3, 28722)
        second = build_packet(4, 28726, bytes.fromhex("000a0000"))
        buf = bytearray(first + second[:5])
        assert extract_frames(buf) == [first]
        assert bytes(buf) == second[:5]
        assert not verify_frame(b"\x00\x01\x02")

    def test_frame_length_sanity_bound(self) -> None:
        """MAX_FRAME_LEN is the parser's header sanity bound."""
        assert MAX_FRAME_LEN == 2100
        buf = bytearray(b"\xaa\xaa" + b"\xff\xff" + b"\x00" * 8)
        assert extract_frames(buf) == []


class AdvertisementVectors(unittest.TestCase):
    """The QUEC advertisement parser follows the protocol's little-endian flags.

    The integration deliberately keeps the big-endian reading documented in
    the protocol (example E1000LFP advertisement); this tool
    follows the documented little-endian decoder instead. The two readings
    disagree on the dk transformation only when the flag bytes happen to set
    the *other* half of the pair (see VALIDATION.md).
    """

    def test_example_e1000lfp_advertisement_parses(self) -> None:
        """The example advertisement, decoded with the protocol's LE flags.

        Payload (company 0x5551, "EC" tag): version 2, pk "p11vxg",
        dk hex "a1b2c3d4e5f6", status 0x04, on-air flags bytes ``07 14``.
        Protocol fidelity: the protocol decoder combines the pair
        little-endian (``later << 8 | earlier``) → 0x1407, whose bit 12 is
        set, so the protocol uppercases the dk. The integration's big-endian
        reading gives 0x0714 (bit 8 set, bit 12 clear) and keeps the dk
        lowercase; the example key has no trailing zero, so both agree on the
        hex digits and only the case differs. Evidence: integration
        ``tests/helpers.py`` SAMPLE_ADV (synthetic sample).
        """
        assert provision.parse_quec_advertisement(
            bytes.fromhex("454300020670313176786706a1b2c3d4e5f6040714")
        ) == {
            "version": 2,
            "product_key": "p11vxg",
            "device_key": "A1B2C3D4E5F6",
            "status": 0x04,
            "flags": 0x1407,
        }

    def test_flags_pair_is_combined_little_endian(self) -> None:
        """A vector that only the protocol's LE combination explains.

        On-air flags ``01 00``: BE gives 0x0100 (bit 8 set → trim a
        trailing '0' of dk ``1230`` to ``123``); the protocol's LE gives 0x0001
        (bit 8 clear), so the dk stays ``1230``. Evidence:
        the protocol decoder's little-endian combination.
        """
        assert provision.parse_quec_advertisement(
            bytes.fromhex("4543000200021230000100")
        ) == {
            "version": 2,
            "product_key": "",
            "device_key": "1230",
            "status": 0,
            "flags": 0x0001,
        }

    def test_flags_bit_twelve_uppercases_from_the_second_byte(self) -> None:
        """On-air flags ``00 10``: LE 0x1000 sets bit 12 (uppercase dk)."""
        assert provision.parse_quec_advertisement(
            bytes.fromhex("454300020002abcd000010")
        ) == {
            "version": 2,
            "product_key": "",
            "device_key": "ABCD",
            "status": 0,
            "flags": 0x1000,
        }

    def test_ten_byte_on_air_minimum_is_accepted(self) -> None:
        """The protocol's 12-byte reconstructed minimum is 10 bytes on air.

        the protocol decoder returns an empty info when
        ``data.length < 12``; the protocol's buffer is the on-air payload plus
        the 2-byte "QU" prefix. The smallest structurally valid advert is
        therefore 10 bytes on air (pkLen 0 + dkLen 1); 9 bytes is invalid.
        """
        minimal = bytes.fromhex("454300020001aa000100")
        parsed = provision.parse_quec_advertisement(minimal)
        assert parsed is not None
        assert parsed["device_key"] == "aa"
        assert provision.parse_quec_advertisement(minimal[:-1]) is None

    def test_non_quectel_payloads_are_ignored(self) -> None:
        """A payload without the "EC" tag (or truncated) parses to None."""
        assert provision.parse_quec_advertisement(b"XX" + b"\x00" * 8) is None
        assert provision.parse_quec_advertisement(b"EC\x00") is None
        assert provision.parse_quec_advertisement(None) is None


class BleModuleConstants(unittest.TestCase):
    """Session command ids carried by the tool's BLE client."""

    def test_session_command_ids(self) -> None:
        """28722..28725 + 28727/28729 are the handshake/heartbeat commands.

        Evidence: tool README command table, the integration's BLE
        handshake (transport/ble.py ``_handshake``) and the protocol's
        heartbeat setup (28729 config).
        """
        assert ble_mod.CMD_IV_REQUEST == 28722
        assert ble_mod.CMD_IV_RESPONSE == 28723
        assert ble_mod.CMD_LOGIN == 28724
        assert ble_mod.CMD_LOGIN_RESPONSE == 28725
        assert ble_mod.CMD_HEARTBEAT_PING == 28727
        assert ble_mod.CMD_HEARTBEAT_CONFIG == 28729
        assert ble_mod.HEARTBEAT_INTERVAL_S == 27.0
        assert ble_mod.HEARTBEAT_QUIET_S == 2.5
        assert provision.CMD_BIND == 28695
        assert provision.CMD_NETCONFIG == 28688
        assert provision.CMD_NETCONFIG_V2 == 28757
        assert provision.CMD_NETCONFIG_V2_RESP == 28758
        assert provision.CMD_DEVICE_STATUS == 28692
        assert provision.CMD_BIND_RESP == (28690, 28696)

    def test_ble_gatt_identifiers(self) -> None:
        """The GATT data characteristic and company id are the protocol's values.

        Evidence: the data characteristic UUID /
        ``BleConstant.DEFAULT_*_UUID`` and the QUEC company id 0x5551
        (21841) the scanner filters on.
        """
        assert BLE_CHAR_UUID == "00009c40-0000-1000-8000-00805f9b34fb"
        assert BLE_COMPANY_ID == 21841
