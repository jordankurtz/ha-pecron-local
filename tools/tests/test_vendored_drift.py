"""Optional in-repo drift check: vendored protocol vs integration protocol.

The tool's ``protocol/`` package is a vendored copy of
``custom_components/pecron_local/protocol/`` (intentionally differing only
in the VENDORED COPY docstring header and rewritten imports). This test
imports both copies side by side and compares their exported constants and
behavior, so drift in the integration shows up as a failure instead of
silently shipping.

Skipped with a reason when the integration source tree is not present —
the normal case for an out-of-tree copy of ``tools/``.
"""
from collections.abc import Callable
import copy
import importlib
from pathlib import Path
import struct
import sys
from types import ModuleType
from typing import ClassVar, override
import unittest

_INTEGRATION_PROTOCOL = "custom_components.pecron_local.protocol"
_VENDORED_PROTOCOL = "pecron_provision.protocol"
_OUT_OF_TREE_REASON = (
    "integration source tree not present — out-of-tree tools copy "
    "(drift check is in-repo only)"
)

RAW = bytes.fromhex("00112233445566778899aabbccddeeff")
RANDOM = "abcdefghijklmnop"


class VendoredDrift(unittest.TestCase):
    """Behavioral equality between the vendored and integration protocol."""

    integration_protocol: ClassVar[ModuleType]
    integration_report: ClassVar[ModuleType]
    integration_crypto: ClassVar[ModuleType]
    integration_fields: ClassVar[ModuleType]
    integration_framing: ClassVar[ModuleType]
    integration_const: ClassVar[ModuleType]
    vendored_protocol: ClassVar[ModuleType]
    vendored_report: ClassVar[ModuleType]
    vendored_crypto: ClassVar[ModuleType]
    vendored_fields: ClassVar[ModuleType]
    vendored_framing: ClassVar[ModuleType]
    vendored_const: ClassVar[ModuleType]

    @override
    @classmethod
    def setUpClass(cls) -> None:
        """Import both copies, or skip cleanly when only the tool is present."""
        repo_root = Path(__file__).resolve().parents[2]
        integration_report = (
            repo_root / "custom_components" / "pecron_local" / "protocol" / "report.py"
        )
        if not integration_report.is_file():
            raise unittest.SkipTest(_OUT_OF_TREE_REASON)
        sys.path.insert(0, str(repo_root))
        try:
            cls.integration_protocol = importlib.import_module(_INTEGRATION_PROTOCOL)
            cls.integration_report = importlib.import_module(
                f"{_INTEGRATION_PROTOCOL}.report"
            )
            cls.integration_crypto = importlib.import_module(
                f"{_INTEGRATION_PROTOCOL}.crypto"
            )
            cls.integration_fields = importlib.import_module(
                f"{_INTEGRATION_PROTOCOL}.fields"
            )
            cls.integration_framing = importlib.import_module(
                f"{_INTEGRATION_PROTOCOL}.framing"
            )
            cls.integration_const = importlib.import_module(
                "custom_components.pecron_local.const"
            )
            cls.vendored_protocol = importlib.import_module(_VENDORED_PROTOCOL)
            cls.vendored_report = importlib.import_module(f"{_VENDORED_PROTOCOL}.report")
            cls.vendored_crypto = importlib.import_module(f"{_VENDORED_PROTOCOL}.crypto")
            cls.vendored_fields = importlib.import_module(f"{_VENDORED_PROTOCOL}.fields")
            cls.vendored_framing = importlib.import_module(
                f"{_VENDORED_PROTOCOL}.framing"
            )
            cls.vendored_const = importlib.import_module("pecron_provision.const")
        except ImportError as exc:
            raise unittest.SkipTest(
                f"integration package not importable in this environment: {exc}"
            ) from exc

    def assert_same(
        self, name: str, *args: object, **kwargs: object
    ) -> None:
        """Call a re-exported protocol function on both copies and compare."""
        integration_fn = getattr(self.integration_protocol, name)
        vendored_fn = getattr(self.vendored_protocol, name)
        self.assertEqual(
            integration_fn(*copy.deepcopy(args), **copy.deepcopy(kwargs)),
            vendored_fn(*copy.deepcopy(args), **copy.deepcopy(kwargs)),
            f"{name} drifted between the integration and the vendored copy",
        )

    def assert_same_fn(
        self,
        integration_fn: Callable[..., object],
        vendored_fn: Callable[..., object],
        *args: object,
    ) -> None:
        """Call two specific functions (submodule exports) and compare."""
        self.assertEqual(
            integration_fn(*copy.deepcopy(args)),
            vendored_fn(*copy.deepcopy(args)),
            f"{vendored_fn} drifted from the integration copy",
        )

    def test_exported_api_surface_matches(self) -> None:
        """The public ``__all__`` of both protocol packages is identical."""
        self.assertEqual(
            set(self.integration_protocol.__all__),
            set(self.vendored_protocol.__all__),
        )

    def test_command_and_type_constants_match(self) -> None:
        """Command ids and TSL data types are identical in both copies."""
        for module_name, names in (
            (
                "report",
                (
                    "CMD_READ_RESP",
                    "CMD_WRITE",
                    "CMD_REPORT",
                    "CMD_WRITE_RESULT",
                    "CMD_HEARTBEAT",
                    "CMD_HEARTBEAT_CONFIG",
                    "CMD_TIME_SYNC",
                    "CMD_TIME_SYNC_ACK",
                    "CMD_DATA_REPORT",
                    "CMD_DATA_REPORT_ACK",
                    "MAX_FRAME_LEN",
                    "TSL_BOOL",
                    "TSL_INT",
                    "TSL_FLOAT",
                    "TSL_DOUBLE",
                    "TSL_ENUM",
                    "TSL_TEXT",
                    "TSL_DATE",
                    "TSL_STRUCT",
                    "TSL_ARRAY",
                ),
            ),
            ("framing", ("CMD_READ",)),
        ):
            integration_module = importlib.import_module(
                f"{_INTEGRATION_PROTOCOL}.{module_name}"
            )
            vendored_module = importlib.import_module(
                f"{_VENDORED_PROTOCOL}.{module_name}"
            )
            for name in names:
                self.assertEqual(
                    getattr(integration_module, name),
                    getattr(vendored_module, name),
                    f"{module_name}.{name} drifted",
                )

    def test_const_tables_match(self) -> None:
        """The vendored const subset agrees with the integration const."""
        for name in (
            "TSL_TOP",
            "TSL_STRUCT",
            "TSL_ARRAY_CODES",
            "REGIONS",
            "BLE_COMPANY_ID",
            "BLE_CHAR_UUID",
        ):
            self.assertEqual(
                getattr(self.integration_const, name),
                getattr(self.vendored_const, name),
                f"{name} drifted",
            )

    def test_subtree_depth_cap_matches(self) -> None:
        """The subtree walk depth cap is identical in both copies.

        The cap is private to ``fields``, so it is not covered by the
        exported-constant check: a lowered vendored cap would silently
        truncate mapped deep chains differently from the integration.
        """
        self.assertEqual(
            self.integration_fields._MAX_STRUCT_DEPTH,
            self.vendored_fields._MAX_STRUCT_DEPTH,
            "_MAX_STRUCT_DEPTH drifted between the integration and vendored copy",
        )

    def test_ttlv_parsing_and_encoding_matches(self) -> None:
        """parse_fields/fields_to_kv/encode_* agree on real payloads."""
        num = self.vendored_report.encode_num_item
        byt = self.vendored_report.encode_bytes_item
        self.assert_same("parse_fields", num(1, 87) + num(47, 253))
        self.assert_same(
            "parse_fields", bytes.fromhex("02ca0003005201fffe005a010103")
        )
        self.assert_same("parse_fields", num(48, -5, 1) + byt(9, RAW))
        self.assert_same("parse_fields", b"\x00\x0a")
        simple = self.vendored_report.parse_fields(
            num(1, 87) + num(47, 253) + num(89, 3)
        )
        self.assert_same("fields_to_kv", simple)
        self.assert_same(
            "fields_to_kv",
            simple,
            {"battery_percentage": {"id": 1}, "remain_time": {"id": 1}},
        )
        struct_payload = (
            struct.pack(">H", (31 << 3) | 4)
            + struct.pack(">H", 2)
            + num(1, 5000, 2)
            + num(2, 2300, 2)
        )
        self.assert_same("parse_fields", struct_payload)
        self.assert_same(
            "fields_to_kv", self.vendored_report.parse_fields(struct_payload)
        )
        iv_payload = byt(1, RANDOM.encode())
        self.assert_same(
            "extract_iv_from_fields", self.vendored_fields.parse_fields(iv_payload)
        )
        self.assert_same("extract_iv_from_fields", [])
        self.assert_same_fn(
            self.integration_report.encode_number,
            self.vendored_report.encode_number,
            65534,
        )
        self.assert_same_fn(
            self.integration_report.decode_number,
            self.vendored_report.decode_number,
            bytes.fromhex("8805"),
        )
        self.assert_same("encode_num_item", 12, 310)
        self.assert_same_fn(
            self.integration_report.encode_bytes_item,
            self.vendored_report.encode_bytes_item,
            7,
            RAW,
        )

    def test_fields_to_kv_struct_vectors_match(self) -> None:
        """Unmapped-STRUCT and nested-STRUCT vectors decode identically.

        These are the exact audit vectors behind the divergence this test
        now guards: without the subtree drain/conversion, the vendored copy
        returned ``{'battery_percentage': 77, 'remain_time': 42}`` for the
        collision payload and leaked the id-29 grandchild as a top-level
        battery percentage.
        """
        num = self.vendored_report.encode_num_item

        def struct_field(dp_id: int, count: int) -> bytes:
            return struct.pack(">HH", (dp_id << 3) | 4, count)

        collision = struct_field(60, 2) + num(1, 77) + num(2, 42)
        self.assert_same("parse_fields", collision)
        self.assert_same(
            "fields_to_kv", self.vendored_report.parse_fields(collision)
        )

        nested = (
            struct_field(29, 2)
            + num(1, 10)
            + struct_field(3, 1)
            + num(1, 999)
        )
        self.assert_same("parse_fields", nested)
        self.assert_same(
            "fields_to_kv", self.vendored_report.parse_fields(nested)
        )

        deep = (
            struct_field(60, 1) * (sys.getrecursionlimit() + 350)
            + num(1, 7)
            + num(2, 42)
        )
        self.assert_same(
            "fields_to_kv", self.vendored_report.parse_fields(deep)
        )

        # A mapped chain converts (unlike the discarded unmapped one), so
        # its value shape exposes any difference between the two caps.
        mapped_deep = struct_field(29, 1) * 10 + num(1, 7) + num(2, 42)
        self.assert_same(
            "fields_to_kv", self.vendored_report.parse_fields(mapped_deep)
        )
        mapped_beyond_cap = struct_field(29, 1) * 40 + num(1, 7) + num(2, 42)
        self.assert_same(
            "fields_to_kv", self.vendored_report.parse_fields(mapped_beyond_cap)
        )

    def test_fields_to_kv_documented_structs_match(self) -> None:
        """Every documented struct code and the pack array decode identically.

        A component↔tool differential over the flat documented structs plus
        the documented array-of-struct pack payload, so a conversion change
        in one copy shows up here.
        """
        num = self.vendored_report.encode_num_item
        array_codes = self.integration_const.TSL_ARRAY_CODES
        for code, sub_map in self.integration_const.TSL_STRUCT.items():
            if code in array_codes:
                continue
            dp_id = next(
                dp
                for dp, name in self.integration_const.TSL_TOP.items()
                if name == code
            )
            payload = struct.pack(">HH", (dp_id << 3) | 4, len(sub_map))
            for sub_id in sub_map:
                payload += num(sub_id, 100 + sub_id)
            self.assert_same(
                "fields_to_kv", self.vendored_report.parse_fields(payload)
            )

        array_dp = next(
            dp
            for dp, name in self.integration_const.TSL_TOP.items()
            if name in array_codes
        )
        pack = struct.pack(">HH", (array_dp << 3) | 4, 2)
        for battery, status in ((87, 1), (50, 2)):
            pack += struct.pack(">HH", 0 << 3 | 4, 3)
            pack += num(2, battery) + num(3, 125, 1) + num(6, status)
        self.assert_same(
            "fields_to_kv", self.vendored_report.parse_fields(pack)
        )

    def test_payload_builders_match(self) -> None:
        """Heartbeat, time-sync, login, packet and chunk builders agree."""
        self.assert_same("build_heartbeat_config_payload", 30, 1)
        self.assert_same("build_time_sync_payload", 1700000000000, "+02:00")
        self.assert_same("build_login_payload", RAW, RANDOM)
        self.assert_same("chunk_bytes", b"abcdefghij", 3)
        self.assert_same("build_packet", 7, 28726, bytes.fromhex("000a0000"))
        self.assert_same("build_read_payload", [50, 89, 40])
        self.assert_same("byte_stuff", bytes.fromhex("aaaa0010aaaa00aa5500"))
        self.assert_same("derive_iv", "short")
        self.assert_same("decode_auth_key", "!!!not-base64!!!")
        self.assert_same("decode_auth_key", RAW.hex())
        key = bytes(range(16))
        iv = bytes(range(16, 32))
        self.assert_same("aes_encrypt", key, iv, b"plaintext-value")
        self.assert_same("aes_encrypt", key, iv, b"")
        self.assert_same("encrypt_packet", 3, 17, key, iv, b"\x00\x32\x00\x59")

    def test_report_parsing_matches(self) -> None:
        """28773 report parsing and value decoding agree."""
        report_payload = (
            struct.pack(">H", (1 << 3) | 4)
            + struct.pack(">H", 3)
            + self.vendored_report.encode_num_item(1, 89)
            + self.vendored_report.encode_num_item(2, 5)
            + self.vendored_report.encode_bytes_item(3, b"\x00\x03")
        )
        self.assert_same("parse_data_report", report_payload)
        reports = self.integration_report.parse_data_report(report_payload)
        self.assert_same("data_report_to_kv", reports)
        self.assert_same_fn(
            self.integration_report.decode_report_value,
            self.vendored_report.decode_report_value,
            5,
            b"\x00\x02",
            {},
        )
        self.assert_same(
            "parse_write_result", 28726, bytes.fromhex("000a0000")
        )
        self.assert_same(
            "parse_write_result", 28726, bytes.fromhex("000a0001")
        )
        self.assert_same("parse_write_result", 28692, b"")

    def test_tsl_blob_transform_matches(self) -> None:
        """Cloud productTSL properties transform identically."""
        properties = [
            {
                "id": 89,
                "code": "battery_indicator_us",
                "dataType": "ENUM",
                "specs": [{"name": "25%", "value": 0}],
            },
            {"id": "1", "code": "battery_percentage", "specs": None},
            {"id": None, "code": "skipped"},
            {"id": "not-a-number", "code": "skipped"},
        ]
        self.assert_same("tsl_properties_to_blob", properties)

    def test_stream_framing_matches(self) -> None:
        """Frame extraction, unstuffing and checksum verification agree."""
        frame = self.vendored_protocol.build_packet(
            9, 28726, bytes.fromhex("000a0000")
        )
        self.assert_same("parse_unstuffed", frame)
        self.assert_same("verify_frame", frame)
        self.assert_same("verify_frame", b"\x00\x01")
        self.assert_same("unstuff_increment", b"\xaa\xaa\x00\x10\xaa")
        self.assert_same("unstuff_batch", b"\xaa\xaa\x00\x10\xaa\x55\x00")
        buf = bytes(frame) + frame[:5]
        self.assert_same("extract_frames", bytearray(buf))
        self.assert_same("held_aa_completes_frame", bytearray(frame[:-1]), b"\xaa")
        self.assert_same("held_aa_completes_frame", bytearray(), b"\xaa")


if __name__ == "__main__":
    unittest.main()
