"""Regression tests for TcpTransport._recv_packet stream reassembly.

The wire stream is byte-stuffed (0xAA 0x55 pairs) while the frame length
field counts UNSTUFFED bytes, so a frame carrying escape pairs occupies
more raw bytes than its length field. These tests pin the reassembly
against truncation and frame loss (the old raw-byte-counting reader
broke on exactly these fixtures) and against double-unstuffing at the
parse call sites (the old parse_packet unstuffed an already-unstuffed
frame, corrupting payloads that contain 0xAA 0x55).
"""

import base64

import pytest

from custom_components.pecron_local.protocol.framing import build_packet
from custom_components.pecron_local.protocol.report import parse_unstuffed
from custom_components.pecron_local.transport.base import TransportError
from custom_components.pecron_local.transport.tcp import TcpTransport


class FakeReader:
    """asyncio.StreamReader stand-in serving canned chunks; b"" means EOF."""

    def __init__(self, chunks: list[bytes]) -> None:
        """Store the scripted chunks and reset the read counter."""
        self.chunks = list(chunks)
        self.read_count = 0

    async def read(self, _n: int) -> bytes:
        """Return the next scripted chunk (b"" after the last)."""
        self.read_count += 1
        if not self.chunks:
            return b""
        return self.chunks.pop(0)


def make_transport(chunks: list[bytes]) -> tuple[TcpTransport, FakeReader]:
    """Build a TcpTransport wired to a FakeReader."""
    transport = TcpTransport(
        host="10.0.0.1",
        auth_key_b64=base64.b64encode(bytes(16)).decode(),
    )
    reader = FakeReader(chunks)
    # Duck-typed StreamReader double.
    transport._reader = reader  # type: ignore[assignment]
    return transport, reader


# Payload carrying both escape pairs (AA 55 and AA AA) plus marker-like
# bytes -- the worst case for a raw-byte-counting reader.
ESCAPE_PAYLOAD = bytes([0xAA, 0x55, 0xAA, 0xAA, 0x00, 0x12, 0x55])


async def test_multi_frame_no_loss_with_escapes() -> None:
    """Multi-frame streams with escape pairs reassemble without loss."""
    payloads = [
        ESCAPE_PAYLOAD,
        bytes([0x00, 0xAA, 0x55, 0x01]),
        bytes([0xAA, 0x55]),
    ]
    f1_wire = build_packet(1001, 0x7033, payloads[0])
    f2_wire = build_packet(1002, 0x0012, payloads[1])
    f3_wire = build_packet(1003, 0x0014, payloads[2])
    # The wire fixtures genuinely carry escape pairs: the stuffed form
    # is longer than the unstuffed frame (4 + length field).
    for wire in (f1_wire, f2_wire, f3_wire):
        assert len(wire) > 4 + int.from_bytes(wire[2:4], "big")
    assert b"\xaa\x55" in ESCAPE_PAYLOAD
    # f3 is split inside a stuffed pair (chunk 1 ends in a lone AA that
    # pairs with chunk 2's 0x55) -- the holdback path across chunks.
    transport, _ = make_transport(
        [f1_wire, f2_wire, f3_wire[:10], f3_wire[10:]]
    )
    for expected in payloads:
        frame = await transport._recv_packet()
        assert parse_unstuffed(frame)["payload"] == expected


async def test_bad_checksum_frame_skipped() -> None:
    """A bad-checksum frame is skipped without losing later frames."""
    p1 = bytes([0xAA, 0x55, 0x00])
    p2 = bytes([0x00, 0xAA, 0x55, 0x01])
    p3 = bytes([0xAA, 0x55])
    f2_wire = bytearray(build_packet(2002, 0x0014, p2))
    f2_wire[4] ^= 0xFF  # csum byte (wire[4] for small frames)
    chunk = (
        build_packet(2001, 0x0012, p1)
        + bytes(f2_wire)
        + build_packet(2003, 0x0012, p3)
    )
    transport, reader = make_transport([chunk])
    frame1 = await transport._recv_packet()
    frame3 = await transport._recv_packet()
    assert parse_unstuffed(frame1)["payload"] == p1
    assert parse_unstuffed(frame3)["payload"] == p3
    # Everything arrived in one chunk -- no further reads happened.
    assert reader.read_count == 1


async def test_eof_mid_frame_raises() -> None:
    """EOF mid-frame surfaces as TransportError."""
    wire = build_packet(3001, 0x0012, ESCAPE_PAYLOAD)
    # The partial chunk ends in a lone AA (held back by the stream
    # unstuffing); EOF must still surface as TransportError.
    transport, _ = make_transport([wire[:10], b""])
    with pytest.raises(TransportError):
        await transport._recv_packet()


async def test_trailing_aa_frame_served_from_one_chunk() -> None:
    """A frame whose final byte is 0xAA is served without another read."""
    payload = bytes([0x00, 0x01, 0xAA])
    wire = build_packet(5001, 0x0012, payload)
    assert wire.endswith(b"\xaa")
    transport, reader = make_transport([wire])

    frame = await transport._recv_packet()

    assert parse_unstuffed(frame)["payload"] == payload
    # Without the held-AA flush the frame stays incomplete and the reader
    # is called again (hitting EOF here).
    assert reader.read_count == 1


async def test_pending_frames_served_without_reading() -> None:
    """A second frame from the same chunk is served from _pending_frames."""
    p1 = bytes([0x01, 0xAA, 0x55])
    p2 = bytes([0x00, 0x12, 0x34])
    wire = build_packet(4001, 0x0012, p1) + build_packet(4002, 0x0014, p2)
    transport, reader = make_transport([wire, b"\xff"])
    frame1 = await transport._recv_packet()
    assert reader.read_count == 1
    frame2 = await transport._recv_packet()
    # The second frame came from _pending_frames -- no further read
    # happened (a read would have consumed the leftover chunk).
    assert reader.read_count == 1
    assert reader.chunks == [b"\xff"]
    assert parse_unstuffed(frame1)["payload"] == p1
    assert parse_unstuffed(frame2)["payload"] == p2
