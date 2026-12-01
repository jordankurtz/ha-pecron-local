"""Software-only smoke check for the out-of-band provisioning tool.

No hardware and no network are used. It proves:
1. every tool module imports without Home Assistant / custom_components,
2. no tool source imports those packages,
3. ``--help`` works for the CLI and every subcommand,
4. ``scan`` runs through a deterministic fake scanner (JSON output),
5. the pure payload/response helpers round-trip offline,
6. credential export/store writes with 0600 permissions and masks by
   default.

Run from the ``tools/`` directory (or with ``PYTHONPATH=tools``):

    ../.venv/bin/python -m pecron_provision.smoke
"""
import base64
import contextlib
import io
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

from . import ble, cli, provision, store
from .protocol import aes_decrypt, encode_num_item, parse_fields
from .protocol.report import encode_bytes_item

TOOLS_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = TOOLS_DIR.parent
PYTHON = sys.executable

SUBCOMMANDS = [
    "scan",
    "probe",
    "login-test",
    "bind",
    "wifi",
    "unbind",
    "reset",
    "enum-write",
    "cloud-info",
    "key",
    "key show",
    "key export",
]

IMPORT_SNIPPET = """
import sys
import pecron_provision
import pecron_provision.ble
import pecron_provision.cli
import pecron_provision.cloud
import pecron_provision.const
import pecron_provision.modes
import pecron_provision.output
import pecron_provision.provision
import pecron_provision.protocol
import pecron_provision.protocol.crypto
import pecron_provision.protocol.fields
import pecron_provision.protocol.framing
import pecron_provision.protocol.report
import pecron_provision.store
assert "homeassistant" not in sys.modules, "homeassistant import leaked"
for name in list(sys.modules):
    assert not name.startswith("custom_components"), f"component import leaked: {name}"
"""


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args, cwd=TOOLS_DIR, capture_output=True, text=True, check=False
    )


def check_imports() -> list[str]:
    """Import every module in a fresh interpreter and check the module graph."""
    result = _run([PYTHON, "-c", IMPORT_SNIPPET])
    errors = []
    if "RuntimeWarning" in result.stderr:
        # The relative venv path warning is cosmetic; ignore it.
        pass
    if result.returncode != 0:
        errors.append(f"import check failed: {result.stderr.strip()}")
    return errors


_FORBIDDEN_IMPORT = re.compile(
    r"^\s*(?:import|from)\s+(homeassistant|custom_components)\b", re.MULTILINE
)


def check_forbidden_references() -> list[str]:
    """Flag real import statements of HA / the integration in tool sources.

    Docstring/comment mentions of the vendored source paths are expected
    and allowed; only import statements are forbidden.
    """
    errors: list[str] = []
    for path in sorted(TOOLS_DIR.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        errors.extend(
            f"{path.relative_to(REPO_ROOT)} imports {match.group(1)!r}"
            for match in _FORBIDDEN_IMPORT.finditer(text)
        )
    return errors


def check_help() -> list[str]:
    """Every subcommand must render help successfully."""
    errors = []
    result = _run([PYTHON, "-m", "pecron_provision", "--help"])
    if result.returncode != 0:
        errors.append(f"top-level --help failed: {result.stderr.strip()}")
    for subcommand in SUBCOMMANDS:
        result = _run([PYTHON, "-m", "pecron_provision", *subcommand.split(), "--help"])
        if result.returncode != 0:
            errors.append(f"{subcommand} --help failed: {result.stderr.strip()}")
    return errors


def check_fake_scan() -> list[str]:
    """Run the scan command against a deterministic in-process fake scanner."""

    async def fake_scan(timeout: float = 10.0) -> list[ble.QuecAdvertisement]:
        del timeout
        return [
            ble.QuecAdvertisement(
                address="AA:BB:CC:DD:EE:FF",
                name="QUEC_BLE",
                rssi=-47,
                version=2,
                product_key="p11vxg",
                device_key="0011223344",
                status=0,
                flags=0x0714,
            )
        ]

    original = ble.scan_quec
    ble.scan_quec = fake_scan
    try:
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = cli.main(["scan", "--json"])
        data = json.loads(buffer.getvalue())
    finally:
        ble.scan_quec = original
    errors = []
    if code != 0:
        errors.append(f"fake scan exited {code}")
    if data.get("count") != 1:
        errors.append(f"fake scan count mismatch: {data}")
    device = (data.get("devices") or [{}])[0]
    if device.get("product_key") != "p11vxg" or device.get("device_key") != "0011223344":
        errors.append(f"fake scan parsed the wrong advertisement: {device}")
    return errors


def check_pure_helpers() -> list[str]:
    """Round-trip the offline payload builders/parsers and the store."""
    errors: list[str] = []

    raw = provision.parse_binding_code("hex:00112233445566778899aabbccddeeff")
    if len(raw) != 16:
        errors.append("hex binding code did not decode to 16 bytes")
    if provision.parse_binding_code(base64.b64encode(raw).decode()) != raw:
        errors.append("base64 binding code disagrees with hex")
    if provision.normalize_binding_code(raw) != raw:
        errors.append("raw 16-byte credential did not normalize")
    if provision.normalize_binding_code(raw.hex()) != raw:
        errors.append("hex credential did not normalize")

    bind_fields = parse_fields(provision.build_bind_plain())
    if bind_fields != [(1, "NUM", 1)]:
        errors.append(f"unexpected plain bind fields: {bind_fields}")

    v2_blob = provision.build_netconfig_28757_v2enc(
        "MyNet", "p11vxg", "aabbccddeeff", "secret-password", 310, "https://example"
    )
    v2_fields = parse_fields(v2_blob)
    encrypted = next((v for i, t, v in v2_fields if i == 13 and t == "BYTES"), None)
    if not isinstance(encrypted, bytes):
        errors.append("v2 payload has no encrypted id13")
    else:
        key, iv = provision.v2_password_cipher("p11vxg", "aabbccddeeff")
        if aes_decrypt(key, iv, encrypted) != b"secret-password":
            errors.append("v2 password did not decrypt with the public keys")

    status = provision.parse_device_status(
        encode_num_item(10, 0xFFFE) + encode_num_item(11, 259)
    )
    if status["status_label"] != "success" or status["error_label"] != "wrong password":
        errors.append(f"status parse mismatch: {status}")

    accepted = provision.parse_netconfig_response(
        b"\x00\x21" + encode_bytes_item(9, raw)
    )
    if not accepted["accepted"] or accepted["via"] != "id4":
        errors.append(f"id4-true netconfig did not parse as accepted: {accepted}")
    if accepted["binding_code"] != raw:
        errors.append("id9 credential did not normalize from the response")
    refused = provision.parse_netconfig_response(b"\x00\x60")
    if not refused["refused"] or refused["accepted"]:
        errors.append(f"id12-false netconfig did not parse as refused: {refused}")

    return errors


def check_store_and_masking() -> list[str]:
    """Store/export permissions (0600) and default masking of secrets."""
    errors: list[str] = []
    key = bytes(range(16))
    with tempfile.TemporaryDirectory() as tmp:
        store_path = Path(tmp) / "store" / "credentials.json"
        entry = store.make_entry(
            binding_code=key,
            address="AA:BB:CC:DD:EE:FF",
            product_key="p11vxg",
            device_key="0011223344",
            source="smoke",
        )
        store.save_capture(store_path, entry)
        mode = stat.S_IMODE(store_path.stat().st_mode)
        if mode != 0o600:
            errors.append(f"store permissions are {oct(mode)}, expected 0o600")

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = cli.main(["key", "show", "--store", str(store_path)])
        shown = buffer.getvalue()
        if code != 0:
            errors.append(f"key show exited {code}")
        if entry["binding_code_b64"] in shown:
            errors.append("key show revealed the full credential without --reveal")

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = cli.main(["key", "show", "--store", str(store_path), "--reveal"])
        revealed = buffer.getvalue()
        if code != 0 or entry["binding_code_b64"] not in revealed:
            errors.append("key show --reveal did not display the credential")

        export_path = Path(tmp) / "export.json"
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = cli.main(
                [
                    "key",
                    "export",
                    "--store",
                    str(store_path),
                    "--out",
                    str(export_path),
                ]
            )
        if code != 0:
            errors.append(f"key export exited {code}")
        exported = json.loads(export_path.read_text(encoding="utf-8"))
        exported_key = exported["credentials"][0]["binding_code_b64"]
        if exported_key != entry["binding_code_b64"]:
            errors.append("exported credential does not match the store entry")
        mode = stat.S_IMODE(export_path.stat().st_mode)
        if mode != 0o600:
            errors.append(f"export permissions are {oct(mode)}, expected 0o600")
    return errors


def main() -> int:
    """Run every software-only check and report the result."""
    checks = [
        ("imports-isolated", check_imports),
        ("no-ha-references", check_forbidden_references),
        ("cli-help", check_help),
        ("fake-scan", check_fake_scan),
        ("pure-helpers", check_pure_helpers),
        ("store-masking", check_store_and_masking),
    ]
    failed = False
    for name, check in checks:
        errors = check()
        if errors:
            failed = True
            print(f"FAIL {name}")
            for error in errors:
                print(f"  - {error}")
        else:
            print(f"PASS {name}")
    print("smoke check:", "FAILED" if failed else "ALL PASS")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
