"""Credential store for binding codes captured by the provisioning tool.

EXPERIMENTAL: the store keeps the device credential in plaintext JSON with
0600 permissions. That credential is the device's local AES key — anyone
who reads the file can control the device over BLE/TCP. Treat exports like
a password and keep offline backups.
"""
import base64
from datetime import UTC, datetime
import json
import os
from pathlib import Path

DEFAULT_STORE = Path.home() / ".config" / "pecron_provision" / "credentials.json"
STORE_VERSION = 1
_PRIVATE_FILE_MODE = 0o600
_PRIVATE_DIR_MODE = 0o700


class StoreError(Exception):
    """Raised when the credential store cannot be read or written."""


def write_private(path: Path, text: str) -> None:
    """Write ``text`` to ``path`` with 0600 permissions (parents 0700).

    Uses ``os.open`` so the file is never created with looser permissions,
    and re-applies ``chmod`` so a pre-existing file is tightened too.
    """
    try:
        path.parent.mkdir(mode=_PRIVATE_DIR_MODE, parents=True, exist_ok=True)
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            _PRIVATE_FILE_MODE,
        )
        try:
            handle = os.fdopen(descriptor, "w", encoding="utf-8")
        except BaseException:
            os.close(descriptor)
            raise
        with handle:
            handle.write(text)
        path.chmod(_PRIVATE_FILE_MODE)
    except OSError as exc:
        raise StoreError(f"cannot write {path}: {exc}") from exc


def load_entries(path: Path) -> list[dict]:
    """Load stored credential entries; a missing file is an empty store."""
    if not path.exists():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise StoreError(f"cannot read {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise StoreError(f"malformed store {path}: expected a JSON object")
    entries = raw.get("credentials", [])
    if not isinstance(entries, list):
        raise StoreError(f"malformed store {path}: credentials is not a list")
    return [entry for entry in entries if isinstance(entry, dict)]


def select_entries(
    entries: list[dict], address: str | None = None, device_key: str | None = None
) -> list[dict]:
    """Filter stored entries by BLE address and/or device key (case-insensitive)."""
    selected = entries
    if address:
        wanted = address.lower()
        selected = [e for e in selected if str(e.get("address", "")).lower() == wanted]
    if device_key:
        wanted = device_key.lower()
        selected = [
            e for e in selected if str(e.get("device_key", "")).lower() == wanted
        ]
    return selected


def make_entry(
    *,
    binding_code: bytes,
    address: str | None,
    product_key: str | None,
    device_key: str | None,
    source: str,
    mode: str | None = None,
) -> dict:
    """Build a store/export entry for a captured credential."""
    entry = {
        "captured_at": datetime.now(UTC).isoformat(),
        "source": source,
        "address": address or "",
        "product_key": product_key or "",
        "device_key": device_key or "",
        "binding_code_b64": base64.b64encode(binding_code).decode("ascii"),
        "binding_code_hex": binding_code.hex(),
    }
    if mode:
        entry["mode"] = mode
    return entry


def save_capture(path: Path, entry: dict) -> Path:
    """Merge a captured credential into the store and write it back.

    Entries with the same address and device key are replaced; anything
    else is appended. Returns the store path.
    """
    entries = load_entries(path)
    kept = [
        existing
        for existing in entries
        if not (
            str(existing.get("address", "")).lower()
            == str(entry.get("address", "")).lower()
            and str(existing.get("device_key", "")).lower()
            == str(entry.get("device_key", "")).lower()
        )
    ]
    kept.append(entry)
    document = {
        "version": STORE_VERSION,
        "note": (
            "EXPERIMENTAL out-of-band credential store. binding_code_b64 is "
            "the device's local AES key (base64). Treat this file like a "
            "password and keep an offline backup."
        ),
        "credentials": kept,
    }
    write_private(path, json.dumps(document, indent=2, sort_keys=True) + "\n")
    return path
