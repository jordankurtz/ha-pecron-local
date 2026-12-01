"""Tests for protocol/crypto.py (AES-CBC, IV derivation, login payload)."""

import base64
import hashlib
import struct

from custom_components.pecron_local.protocol.crypto import (
    aes_decrypt,
    aes_encrypt,
    build_login_payload,
    decode_auth_key,
    derive_iv,
)

KEY = bytes(range(16))
IV = b"0123456789abcdef"


def test_aes_roundtrip() -> None:
    """AES-CBC encrypt/decrypt round-trips with PKCS7 padding."""
    data = b"hello world"
    enc = aes_encrypt(KEY, IV, data)
    assert len(enc) % 16 == 0
    assert aes_decrypt(KEY, IV, enc) == data


def test_aes_empty_roundtrip() -> None:
    """An empty plaintext pads to one full block."""
    enc = aes_encrypt(KEY, IV, b"")
    assert len(enc) == 16
    assert aes_decrypt(KEY, IV, enc) == b""


def test_derive_iv_pads_short() -> None:
    """Short auth keys are zero-padded to 16 bytes."""
    assert derive_iv("abc") == b"abc".ljust(16, b"\x00")


def test_derive_iv_truncates_long() -> None:
    """Long auth keys are truncated to 16 bytes."""
    assert derive_iv("x" * 20) == b"x" * 16


def test_derive_iv_exact() -> None:
    """An exact 16-byte auth key passes through unchanged."""
    assert derive_iv("0123456789abcdef") == b"0123456789abcdef"


def test_decode_auth_key_accepts_valid_str_and_bytes() -> None:
    """A 16-byte base64 key decodes identically from str and bytes."""
    encoded = base64.b64encode(KEY).decode()
    assert decode_auth_key(encoded) == KEY
    assert decode_auth_key(encoded.encode()) == KEY


def test_decode_auth_key_rejects_bad_input() -> None:
    """Non-strings, malformed base64 and wrong lengths return None."""
    assert decode_auth_key(None) is None
    assert decode_auth_key(123) is None
    assert decode_auth_key("not base64!!") is None
    assert decode_auth_key(base64.b64encode(b"short").decode()) is None


def test_login_payload_structure() -> None:
    """The login payload frames the SHA-256 login hash with TTLV header.

    The login request carries TTLV id 2, type 3, so the request tag word must
    be ``(2 << 3) | 3`` (0x13). The cmd-28725 response carries the result in
    id 3; the id-3 mention in the protocol describes that response, not
    this request.
    """
    key = bytes(16)
    payload = build_login_payload(key, "random-string")
    (tag,) = struct.unpack(">H", payload[0:2])
    assert tag == 0x13
    (length,) = struct.unpack(">H", payload[2:4])
    login_hash = payload[4:].decode()
    assert length == len(login_hash)
    assert length == 64
    expected = hashlib.sha256(
        f"{key.hex()};random-string".encode()
    ).hexdigest()
    assert login_hash == expected
