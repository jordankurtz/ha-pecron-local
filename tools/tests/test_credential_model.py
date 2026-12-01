"""Credential-model tests: login derivation, validation, masking, storage.

The password shape is the protocol's: the cloud stores
``Base64(binding_code)`` and the login digest is
``SHA256(hex(Base64decode(password)) + ";" + random)``
(``protocol/crypto.py`` docstring for ``build_login_payload``, itself
mirroring the documented login request format). The binding code
is always exactly 16 raw bytes; the store and export must keep it at 0600.
"""
import base64
import contextlib
import hashlib
import io
import json
from pathlib import Path
import stat
import tempfile
from typing import override
import unittest

from pecron_provision import cli, provision, store
from pecron_provision.protocol import build_login_payload, decode_auth_key
from pecron_provision.protocol.crypto import AUTH_KEY_BYTES
from pecron_provision.protocol.report import encode_bytes_item, encode_num_item

RAW = bytes.fromhex("00112233445566778899aabbccddeeff")
RAW_B64 = base64.b64encode(RAW).decode("ascii")
RANDOM = "abcdefghijklmnop"
# SHA256("00112233445566778899aabbccddeeff;abcdefghijklmnop") as ASCII hex.
LOGIN_DIGEST = "33b285579d5f97eef323eab31d2488ec5c4353023ae0f362fa6254c1b241420d"


class LoginDerivation(unittest.TestCase):
    """The login payload matches the protocol formula byte for byte."""

    def test_base64_password_decodes_to_the_raw_binding_code(self) -> None:
        """``Base64(binding_code)`` is what the protocol stores as the password."""
        assert decode_auth_key(RAW_B64) == RAW
        assert provision.parse_binding_code(RAW_B64) == RAW

    def test_login_payload_equals_the_protocol_formula(self) -> None:
        """Digest = SHA256(hex(raw) + ";" + random), sent as id2/type3.

        Expected item: tag ``(2<<3)|3 = 0x0013``, u16 length 64 (0x0040),
        then the 64 ASCII hex digest characters.
        """
        key = decode_auth_key(RAW_B64)
        assert key is not None
        payload = build_login_payload(key, RANDOM)
        expected_digest = hashlib.sha256(
            f"{RAW.hex()};{RANDOM}".encode()
        ).hexdigest()
        assert expected_digest == LOGIN_DIGEST
        assert payload == bytes.fromhex("00130040") + LOGIN_DIGEST.encode("ascii")

    def test_login_digest_changes_with_the_random_string(self) -> None:
        """The device-chosen random string is part of the digest."""
        assert build_login_payload(RAW, RANDOM) != build_login_payload(
            RAW, "pppppppppppppppp"
        )


class BindingCodeValidator(unittest.TestCase):
    """Exactly 16 raw bytes are accepted; every other length is rejected."""

    def test_byte_constant_is_sixteen(self) -> None:
        """The validator and the model agree on the 16-byte length."""
        assert provision.BINDING_CODE_BYTES == 16
        assert AUTH_KEY_BYTES == 16

    def test_decode_auth_key_accepts_sixteen_bytes(self) -> None:
        """Base64 str and bytes forms of a 16-byte key both decode."""
        assert decode_auth_key(RAW_B64) == RAW
        assert decode_auth_key(base64.b64encode(RAW)) == RAW

    def test_decode_auth_key_rejects_other_lengths(self) -> None:
        """15 and 17 raw bytes are rejected even when the base64 is valid."""
        assert decode_auth_key(base64.b64encode(RAW[:15]).decode()) is None
        assert decode_auth_key(base64.b64encode(RAW + b"\x00").decode()) is None

    def test_decode_auth_key_rejects_malformed_and_non_text(self) -> None:
        """Non-alphabet input and non-text values are rejected, not raised."""
        assert decode_auth_key("!!!not-base64!!!") is None
        assert decode_auth_key("") is None
        assert decode_auth_key(None) is None
        assert decode_auth_key(12345) is None

    def test_parse_binding_code_accepts_every_documented_form(self) -> None:
        """``hex:``/``base64:``/``b64:`` prefixes, bare hex and bare base64."""
        assert provision.parse_binding_code(f"hex:{RAW.hex()}") == RAW
        assert provision.parse_binding_code(f"base64:{RAW_B64}") == RAW
        assert provision.parse_binding_code(f"b64:{RAW_B64}") == RAW
        assert provision.parse_binding_code(RAW.hex()) == RAW
        assert provision.parse_binding_code(RAW.hex().upper()) == RAW
        assert provision.parse_binding_code(f"  {RAW_B64}  ") == RAW

    def test_unpadded_base64_is_padded_before_decoding(self) -> None:
        """A 22-char unpadded 16-byte form is accepted via the padded retry."""
        unpadded = RAW_B64.rstrip("=")
        assert len(unpadded) == 22
        assert provision.parse_binding_code(unpadded) == RAW
        assert provision.normalize_binding_code(unpadded) == RAW
        assert provision.normalize_cloud_binding_code(unpadded) == RAW

    def test_parse_binding_code_rejects_wrong_lengths_and_garbage(self) -> None:
        """Wrong byte counts and non-encodings raise ValueError."""
        for text in ("", "hex:abcd", "0" * 31, "zz!!", "not base64 at all"):
            with self.assertRaises(ValueError):
                provision.parse_binding_code(text)

    def test_normalize_binding_code_accepts_device_value_shapes(self) -> None:
        """Raw bytes, base64 text/bytes and hex text/bytes all normalize.

        SPECULATIVE on the device side (no live device has confirmed which
        shape id9 arrives in — ``normalize_binding_code`` docstring), but
        every accepted shape must round-trip to the same 16 bytes.
        """
        assert provision.normalize_binding_code(RAW) == RAW
        assert provision.normalize_binding_code(RAW_B64) == RAW
        assert provision.normalize_binding_code(RAW.hex()) == RAW
        assert provision.normalize_binding_code(RAW_B64.encode()) == RAW
        assert provision.normalize_binding_code(RAW.hex().encode()) == RAW

    def test_normalize_binding_code_returns_none_when_nothing_fits(self) -> None:
        """Values that are not a 16-byte credential normalize to None."""
        assert provision.normalize_binding_code(b"\x00" * 8) is None
        assert provision.normalize_binding_code("short") is None
        assert provision.normalize_binding_code(12345) is None
        assert provision.normalize_binding_code(None) is None


class CloudBindMaterial(unittest.TestCase):
    """28695 cloud-bind material and the cloud bindingCode normaliser."""

    def test_material_maps_the_ttlv_ids(self) -> None:
        """id2 result; id3/id4/id5/id10 as UTF-8 strings (protocol ids, not order).

        Evidence: the device binding step reads those ids
        through the TTLV item reader.
        """
        payload = (
            encode_num_item(2, 0)
            + encode_bytes_item(3, b"EBC")
            + encode_bytes_item(4, b"NEW")
            + encode_bytes_item(5, b"OLD")
            + encode_bytes_item(10, b"RND")
        )
        assert provision.cloud_bind_material(payload) == {
            "result": 0,
            "encrypted_binding_code": "EBC",
            "encrypted_new_binding_secret": "NEW",
            "encrypted_old_binding_secret": "OLD",
            "random": "RND",
        }

    def test_material_missing_fields_are_none(self) -> None:
        """An absent id is None, exactly like the protocol's null list item."""
        material = provision.cloud_bind_material(encode_num_item(2, 1))
        assert material == {
            "result": 1,
            "encrypted_binding_code": None,
            "encrypted_new_binding_secret": None,
            "encrypted_old_binding_secret": None,
            "random": None,
        }

    def test_cloud_binding_code_prefers_raw_utf8_bytes(self) -> None:
        """A 16-char bindingCode is the credential's UTF-8 bytes.

        INFERRED from the protocol's login credential handling: the protocol
        base64-encodes the binding code's UTF-8 bytes and the login
        base64-decodes it again, so raw string bytes are tried first.
        """
        text = "0123456789abcdef"
        assert provision.normalize_cloud_binding_code(text) == text.encode()
        assert provision.normalize_cloud_binding_code(RAW) == RAW

    def test_cloud_binding_code_falls_back_to_base64_and_hex(self) -> None:
        """Encoded forms still normalise when the raw bytes are not 16."""
        assert provision.normalize_cloud_binding_code(RAW_B64) == RAW
        assert provision.normalize_cloud_binding_code(RAW.hex()) == RAW

    def test_cloud_binding_code_rejects_other_shapes(self) -> None:
        """Anything that cannot yield 16 bytes returns None."""
        assert provision.normalize_cloud_binding_code("short") is None
        assert provision.normalize_cloud_binding_code(b"\x00" * 8) is None
        assert provision.normalize_cloud_binding_code(12345) is None
        assert provision.normalize_cloud_binding_code(None) is None


class SecretMasking(unittest.TestCase):
    """Masking hides the middle of a secret unless reveal is requested."""

    def test_masking_shape_for_short_and_long_secrets(self) -> None:
        """<= 12 chars keep the first/last char; longer keep 6+6."""
        assert provision.mask_secret("") == ""
        assert provision.mask_secret("abcd") == "a...d"
        assert provision.mask_secret("abcdefghijkl") == "a...l"
        assert provision.mask_secret("abcdefghijklm") == "abcdef...hijklm"

    def test_reveal_returns_the_input_unchanged(self) -> None:
        """``reveal=True`` is the explicit opt-in to full display."""
        assert provision.mask_secret("abcdefghijklm", reveal=True) == "abcdefghijklm"


class CredentialStore(unittest.TestCase):
    """The store writes 0600/0700, merges per device and round-trips."""

    @override
    def setUp(self) -> None:
        """Provide a private temporary directory for each test."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.store_path = self.tmp / "state" / "credentials.json"

    def _entry(self, address: str = "AA:BB:CC:DD:EE:FF", dk: str = "0011223344") -> dict:
        return store.make_entry(
            binding_code=RAW,
            address=address,
            product_key="p11vxg",
            device_key=dk,
            source="unit-test",
        )

    def test_make_entry_encodes_both_text_forms(self) -> None:
        """The entry carries base64 and hex of the same raw credential."""
        entry = self._entry()
        assert entry["binding_code_b64"] == RAW_B64
        assert entry["binding_code_hex"] == RAW.hex()
        assert entry["address"] == "AA:BB:CC:DD:EE:FF"
        assert entry["product_key"] == "p11vxg"
        assert entry["device_key"] == "0011223344"
        assert entry["captured_at"]

    def test_write_private_creates_locked_down_file(self) -> None:
        """A new store file is 0600 and its directory is 0700."""
        store.write_private(self.store_path, "{}\n")
        assert stat.S_IMODE(self.store_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(self.store_path.parent.stat().st_mode) == 0o700
        assert self.store_path.read_text(encoding="utf-8") == "{}\n"

    def test_write_private_tightens_a_preexisting_file(self) -> None:
        """A file created world-readable is re-chmodded to 0600."""
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        self.store_path.write_text("old", encoding="utf-8")
        self.store_path.chmod(0o644)
        store.write_private(self.store_path, "new")
        assert stat.S_IMODE(self.store_path.stat().st_mode) == 0o600
        assert self.store_path.read_text(encoding="utf-8") == "new"

    def test_save_capture_replaces_per_device_and_appends_others(self) -> None:
        """Same address+device key replaces; a different device appends."""
        first = self._entry()
        store.save_capture(self.store_path, first)
        replacement = self._entry()
        replacement["source"] = "second-capture"
        store.save_capture(self.store_path, replacement)
        entries = store.load_entries(self.store_path)
        assert len(entries) == 1
        assert entries[0]["source"] == "second-capture"
        other = self._entry(address="11:22:33:44:55:66", dk="aabbccddeeff")
        store.save_capture(self.store_path, other)
        assert len(store.load_entries(self.store_path)) == 2

    def test_load_entries_missing_file_is_empty(self) -> None:
        """A missing store is an empty store, not an error."""
        assert store.load_entries(self.store_path) == []

    def test_load_entries_rejects_malformed_documents(self) -> None:
        """Broken JSON, non-objects and non-list credentials raise."""
        self.store_path.parent.mkdir(parents=True, exist_ok=True)
        for text in ("not json", "[]", '{"credentials": 3}'):
            self.store_path.write_text(text, encoding="utf-8")
            with self.assertRaises(store.StoreError):
                store.load_entries(self.store_path)

    def test_select_entries_matches_case_insensitively(self) -> None:
        """Address and device-key filters fold case."""
        entries = [
            self._entry(),
            self._entry(address="11:22:33:44:55:66", dk="aabbccddeeff"),
        ]
        assert len(store.select_entries(entries, "aa:bb:cc:dd:ee:ff")) == 1
        assert len(store.select_entries(entries, None, "AABBCCDDEEFF")) == 1
        assert store.select_entries(entries, "no:match") == []


class KeyCli(unittest.TestCase):
    """``key show``/``key export`` mask by default and export as 0600."""

    @override
    def setUp(self) -> None:
        """Provide a private temporary directory for each test."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.store_path = self.tmp / "credentials.json"
        self.entry = store.make_entry(
            binding_code=RAW,
            address="AA:BB:CC:DD:EE:FF",
            product_key="p11vxg",
            device_key="0011223344",
            source="unit-test",
        )
        store.save_capture(self.store_path, self.entry)

    def _run(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def _run_no_error(self, argv: list[str]) -> tuple[int, str]:
        code, out, err = self._run(argv)
        assert code == 0, err
        return code, out

    def test_key_show_masks_by_default(self) -> None:
        """The default output never contains the full base64 credential."""
        _, out = self._run_no_error(self._show_argv())
        document = json.loads(out)
        shown = document["credentials"][0]["binding_code_b64"]
        assert shown != RAW_B64
        assert shown == provision.mask_secret(RAW_B64)
        assert RAW_B64 not in out

    def test_key_show_reveal_displays_the_full_key(self) -> None:
        """``--reveal`` prints the full credential in text and JSON."""
        _, out = self._run_no_error([*self._show_argv(), "--reveal"])
        assert RAW_B64 in out
        document = json.loads(out)
        assert document["credentials"][0]["binding_code_b64"] == RAW_B64

    def test_key_export_writes_full_credential_with_0600(self) -> None:
        """The export document is complete and the file is 0600."""
        export_path = self.tmp / "export.json"
        _, out = self._run_no_error(
            ["key", "export", "--store", str(self.store_path), "--out", str(export_path)]
        )
        assert "0600 permissions" in out
        assert stat.S_IMODE(export_path.stat().st_mode) == 0o600
        document = json.loads(export_path.read_text(encoding="utf-8"))
        assert document["credentials"][0]["binding_code_b64"] == RAW_B64
        assert "note" in document

    def test_key_export_to_stdout_prints_without_writing(self) -> None:
        """``--out -`` streams the document and touches no file."""
        _, out = self._run_no_error(
            ["key", "export", "--store", str(self.store_path), "--out", "-"]
        )
        document = json.loads(out)
        assert document["credentials"][0]["binding_code_b64"] == RAW_B64

    def test_key_export_refuses_an_ambiguous_selection(self) -> None:
        """Two matching credentials demand a narrower filter."""
        other = self.entry | {
            "address": "11:22:33:44:55:66",
            "device_key": "aabbccddeeff",
        }
        store.save_capture(self.store_path, other)
        code, _, err = self._run(
            ["key", "export", "--store", str(self.store_path), "--out", "-"]
        )
        assert code == 1
        assert "credentials matched" in err

    def _show_argv(self) -> list[str]:
        return ["key", "show", "--store", str(self.store_path), "--json"]
