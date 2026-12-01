"""TTLV wire framing: packet build and byte stuffing.

VENDORED COPY of ``custom_components/pecron_local/protocol/framing.py``.
This module is part of the standalone out-of-band provisioning tool and
must never import Home Assistant or the integration package. Keep it in
sync manually with the source file above when the integration changes.
"""

from collections.abc import Iterable
import struct

from .crypto import aes_encrypt

# CMD_TLS_READ: the payload is a plain list of
# big-endian u16 datapoint ids — only cmd 49 documents "empty = all".
CMD_READ = 17  # 0x0011


def byte_stuff(raw: bytes) -> bytes:
    """Escape 0xAA 0x55/0xAA pairs inside a frame by inserting a 0x55.

    The input is assumed to be a whole frame carrying the ``AA AA`` prefix
    (both call sites prepend it). The scan starts at ``raw[2]`` so the
    header's own pair stays intact, and the boundary pair between the
    header and the length high byte is escaped explicitly: when raw[2] is
    0x55/0xAA the inserted 0x55 lands right after the header's second
    0xAA. Without that prefix the output is not the inverse of
    ``unstuff_batch``, which scans from index 0.
    """
    out = bytearray(raw[:2])
    if len(raw) > 2 and raw[1] == 0xAA and raw[2] in (0x55, 0xAA):
        out.append(0x55)
    i = 2
    while i < len(raw):
        out.append(raw[i])
        if i < len(raw) - 1 and raw[i] == 0xAA and raw[i + 1] in (0x55, 0xAA):
            out.append(0x55)
        i += 1
    return bytes(out)


def build_packet(packet_id: int, cmd: int, payload: bytes = b"") -> bytes:
    """Build a framed packet: AA AA [len:2BE] [crc8] [pid:2BE] [cmd:2BE] [payload]."""
    inner = struct.pack(">HH", packet_id, cmd) + payload
    crc = sum(inner) & 0xFF
    length = len(inner) + 1
    return byte_stuff(
        b"\xaa\xaa" + struct.pack(">H", length) + bytes([crc]) + inner
    )


def build_read_payload(dp_ids: Iterable[int]) -> bytes:
    """Raw cmd-17 payload: the explicit list of BE u16 datapoint ids.

    Ground truth: the payload of read commands
    17/49 is a plain list of BE u16 ids; only cmd 49 documents
    ``empty = all``. The protocol therefore never sends an empty cmd 17 — the
    poll carries the explicit ids of the effective TSL model
    (``tsl.poll_datapoint_ids``).

    Once the session is encrypted the caller transports this payload
    through ``encrypt_packet``: the session encryption step routes cmd 17
    through ``encodeReadPayloadToBuffer`` and then AES-CBC encrypts every
    non-empty payload while ``encryptSwitch`` is open (after login).
    """
    return b"".join(struct.pack(">H", dp_id) for dp_id in dp_ids)


def encrypt_packet(packet_id: int, cmd: int, key: bytes, iv: bytes, raw_payload: bytes) -> bytes:
    """Build a framed packet with an AES-CBC-encrypted payload (writes)."""
    enc_payload = aes_encrypt(key, iv, raw_payload)
    inner = struct.pack(">HH", packet_id, cmd) + enc_payload
    crc = sum(inner) & 0xFF
    length = len(inner) + 1
    return byte_stuff(b"\xaa\xaa" + struct.pack(">H", length) + bytes([crc]) + inner)
