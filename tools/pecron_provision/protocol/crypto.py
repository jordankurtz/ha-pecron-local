"""AES-CBC and login-key derivation helpers for Pecron local transport.

VENDORED COPY of ``custom_components/pecron_local/protocol/crypto.py``.
This module is part of the standalone out-of-band provisioning tool and
must never import Home Assistant or the integration package. Keep it in
sync manually with the source file above when the integration changes.
"""

import base64
import hashlib
import struct

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# The device session is AES-128-CBC with key = base64decode(authKey)
#, so a valid auth key decodes to exactly 16 bytes.
AUTH_KEY_BYTES = 16


def decode_auth_key(raw: object) -> bytes | None:
    """Decode a base64 auth key, or None when malformed or not 16 bytes.

    ``validate=True`` rejects non-alphabet characters instead of silently
    dropping them (plain b64decode accepts many malformed keys). Shared by
    the config flow's validation and setup's stored-key guard.
    """
    if not isinstance(raw, (str, bytes)):
        return None
    try:
        key = base64.b64decode(raw, validate=True)
    except ValueError:
        return None
    if len(key) != AUTH_KEY_BYTES:
        return None
    return key


def aes_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """AES-CBC encrypt ``data`` with PKCS7 padding."""
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    enc = cipher.encryptor()
    return enc.update(padded) + enc.finalize()


def aes_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """AES-CBC decrypt ``data`` and strip PKCS7 padding."""
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    padded = dec.update(data) + dec.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def derive_iv(random_str: str) -> bytes:
    """Pad or truncate the device's random string to a 16-byte AES IV."""
    iv = random_str.encode("utf-8")
    if len(iv) < 16:
        iv = iv.ljust(16, b"\x00")
    return iv[:16]


def build_login_payload(auth_key: bytes, random_str: str) -> bytes:
    """Build the cmd-28724 login payload: TTLV item id 2, type 3.

    Protocol behavior: the login *request* carries the digest as TTLV item
    id 2, type 3. The cmd-28725 *response* carries the result in id 3 (the
    login response parser reads id 3), so the protocol mentions
    both ids. The same id 2 is used by the transport implementations.

    Payload: ``id2,type3 = ASCII(digest)`` with
    ``digest = SHA256(hex(base64decode(pwd)) + ";" + random)``.
    """
    auth_hex = auth_key.hex()
    login_hash = hashlib.sha256(f"{auth_hex};{random_str}".encode()).hexdigest()
    tag_word = (2 << 3) | 3
    return struct.pack(">H", tag_word) + struct.pack(">H", len(login_hash)) + login_hash.encode("utf-8")
