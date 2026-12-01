"""Tests for protocol/framing.py (TTLV framing and byte stuffing)."""

import struct

from custom_components.pecron_local.protocol.crypto import aes_decrypt
from custom_components.pecron_local.protocol.framing import (
    build_packet,
    build_read_payload,
    byte_stuff,
    encrypt_packet,
)
from custom_components.pecron_local.protocol.report import (
    parse_unstuffed,
    unstuff_batch,
    verify_frame,
)


def test_read_payload_carries_the_dp_id_list() -> None:
    """Cmd 17's payload is the explicit BE u16 dp ids (only cmd 49 is empty=all)."""
    payload = build_read_payload([50, 89, 40])
    assert payload == struct.pack(">HHH", 50, 89, 40)
    assert payload != b""


def test_encrypted_read_frame_roundtrips_the_dp_id_list() -> None:
    """After login the cmd-17 payload travels as AES-CBC ciphertext.

    Ground truth: the session encryption step encrypts every non-empty payload
    once encryptSwitch is open, including the cmd-17 id list built via
    encodeReadPayloadToBuffer.
    """
    key = bytes(range(16))
    iv = b"0123456789abcdef"
    raw_payload = build_read_payload([50, 89, 40])
    frame = bytes(unstuff_batch(encrypt_packet(7, 0x0011, key, iv, raw_payload)))
    parsed = parse_unstuffed(frame)
    assert parsed["cmd"] == 0x0011
    assert parsed["packet_id"] == 7
    assert parsed["payload"] != raw_payload
    assert verify_frame(frame)
    assert aes_decrypt(key, iv, parsed["payload"]) == raw_payload


def test_payload_roundtrip_with_markers() -> None:
    """Payload bytes colliding with markers survive byte stuffing both ways."""
    payload = bytes([0xAA, 0xAA, 0x55, 0x00, 0x12, 0x00])
    pkt = build_packet(3, 0x7032, payload)
    parsed = parse_unstuffed(bytes(unstuff_batch(pkt)))
    assert parsed["cmd"] == 0x7032
    assert parsed["packet_id"] == 3
    assert parsed["payload"] == payload
    assert verify_frame(bytes(unstuff_batch(pkt)))


def test_byte_stuff_inserts_after_marker_pairs() -> None:
    """0xAA 0xAA / 0xAA 0x55 gain a 0x55 after the first 0xAA (from byte 2 on)."""
    # len_hi 0x00 is not marker-like, so the header boundary adds nothing;
    # the in-loop pairs below still get their escape byte.
    raw = b"\xaa\xaa" + b"\x00\x10" + b"\xaa\xaa\x00\xaa\x55\x00"
    assert byte_stuff(raw) == (
        b"\xaa\xaa\x00\x10\xaa\x55\xaa\x00\xaa\x55\x55\x00"
    )


def test_byte_stuff_escapes_a_marker_length_high_byte() -> None:
    """A raw[2] of 0x55/0xAA gains the escape 0x55 right after the header.

    Lengths this large are unreachable for real frames (payload <= 2048 ->
    length <= 2053 -> len_hi <= 0x08), but unstuff scans from index 0 and
    would otherwise read the AA -> raw[2] boundary as an ``AA 55`` escape
    pair and drop raw[2].
    """
    for len_hi in (0x55, 0xAA):
        raw = bytes([0xAA, 0xAA, len_hi, 0x00, 0x11, 0x22, 0x33])
        stuffed = byte_stuff(raw)
        assert stuffed == bytes(
            [0xAA, 0xAA, 0x55, len_hi, 0x00, 0x11, 0x22, 0x33]
        )
        assert bytes(unstuff_batch(stuffed)) == raw


def test_byte_stuff_skips_a_normal_length_high_byte() -> None:
    """A normal len_hi (0x00) is not marker-like, so no escape is inserted."""
    raw = bytes([0xAA, 0xAA, 0x00, 0x08, 0x11, 0x22, 0x33])
    assert byte_stuff(raw) == raw


def test_build_packet_frames_roundtrip_byte_identically() -> None:
    """Builder frames (len_hi <= 0x08) stuff and unstuff byte-identically."""
    for size in (0, 2048, 2100):
        payload = bytes((i * 7 + 3) & 0xFF for i in range(size))
        pkt = build_packet(7, 0x0011, payload)
        inner = struct.pack(">HH", 7, 0x0011) + payload
        raw = (
            b"\xaa\xaa"
            + struct.pack(">H", len(inner) + 1)
            + bytes([sum(inner) & 0xFF])
            + inner
        )
        assert raw[2] <= 0x08
        assert pkt[2] == raw[2]
        assert byte_stuff(raw) == pkt
        assert bytes(unstuff_batch(pkt)) == raw
        assert verify_frame(raw)
        assert parse_unstuffed(raw) == {
            "cmd": 0x0011,
            "packet_id": 7,
            "payload": payload,
        }


def test_byte_stuff_unstuff_roundtrip() -> None:
    """Stuff/unstuff round-trips marker-like sequences inside frames."""
    # The 3rd byte of a real frame is the length high byte (0x00-0x08), so the
    # stream parser's holdback logic never sees an escaped 0xAA at byte 2.
    for raw in (
        b"\xaa\xaa\x00\x02\x55\xaa\x55\x00",
        b"\xaa\xaa\x01\xaa\x55\xaa\x00",
        b"\xaa\xaa\x00\xaa\xaa\xaa\x55\x00",
    ):
        assert bytes(unstuff_batch(byte_stuff(raw))) == raw


def test_length_covers_inner_plus_crc() -> None:
    """The length field counts inner bytes plus the CRC byte."""
    pkt = build_packet(1, 0x0011, b"\x01\x02")
    unstuffed = bytes(unstuff_batch(pkt))
    length = struct.unpack(">H", unstuffed[2:4])[0]
    # inner = pid(2) + cmd(2) + payload(2); +1 for the crc byte.
    assert length == 2 + 2 + 2 + 1


def test_parse_unstuffed_reads_header_fields() -> None:
    """The shared frame parser exposes pid/cmd/payload of a built packet."""
    pkt = build_packet(1234, 0x7032, b"\xde\xad")
    parsed = parse_unstuffed(bytes(unstuff_batch(pkt)))
    assert parsed == {"cmd": 0x7032, "packet_id": 1234, "payload": b"\xde\xad"}


def test_encrypt_packet_roundtrips_payload() -> None:
    """encrypt_packet frames the AES-CBC ciphertext and keeps the checksum valid."""
    key = bytes(range(16))
    iv = b"0123456789abcdef"
    raw_payload = b"\x01\x02\x03\x04"
    pkt = encrypt_packet(5, 0x0013, key, iv, raw_payload)
    frame = bytes(unstuff_batch(pkt))
    assert verify_frame(frame)
    parsed = parse_unstuffed(frame)
    assert parsed["packet_id"] == 5
    assert parsed["cmd"] == 0x0013
    assert aes_decrypt(key, iv, parsed["payload"]) == raw_payload
