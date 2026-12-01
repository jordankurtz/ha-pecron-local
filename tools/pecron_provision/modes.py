"""Subcommand implementations for the provisioning tool.

Each ``run_*`` function maps to one CLI command and returns a process exit
code. The functions print through ``output.emit`` and wrap device/cloud
failures into exceptions the CLI knows how to report.

EXPERIMENTAL: the binding and Wi-Fi flows have not been validated against
live hardware. See ``README.md`` in this package.
"""
import argparse
import base64
from collections.abc import Callable
from dataclasses import asdict
import json
from pathlib import Path
import sys

from . import ble, cloud, output, provision, store
from .ble import Response
from .const import REGIONS
from .protocol import parse_write_result

# Host-side wait budgets documented for the protocol: 120 s for the plaintext
# 28688 net-config and 60 s for the 28757 session net-config.
NETCONFIG_28688_TIMEOUT_S = 120.0
NETCONFIG_28757_TIMEOUT_S = 60.0
BIND_TIMEOUT_S = 60.0
UNBIND_TIMEOUT_S = 30.0
WRITE_ACK_TIMEOUT_S = 5.0


def _binary(text: str) -> bytes:
    """Decode a CLI binary argument (``hex:``/``base64:`` prefix or utf-8)."""
    if text.startswith("hex:"):
        return bytes.fromhex(text[4:])
    if text.startswith(("b64:", "base64:")):
        return base64.b64decode(text.split(":", 1)[1], validate=True)
    return text.encode("utf-8")


def _resolve_password(args: argparse.Namespace) -> str:
    """Read the account password from ``--password`` or stdin."""
    if getattr(args, "password_stdin", False):
        value = sys.stdin.readline().rstrip("\n")
        if not value:
            raise ValueError("no password received on stdin")
        return value
    password = getattr(args, "password", None)
    if not password:
        raise ValueError("pass --password or --password-stdin")
    return password


def _status_observer(lines: list[str]) -> Callable[[Response], None]:
    """Build an observer that prints 28692 net-config status frames."""

    def observe(response: Response) -> None:
        if response.cmd != provision.CMD_DEVICE_STATUS:
            return
        status = provision.parse_device_status(response.payload)
        lines.append(
            "device status: "
            f"{status['status_label']} (error: {status['error_label']})"
        )

    return observe


def _resolve_region_url_mcc(args: argparse.Namespace) -> tuple[str, int]:
    url = args.url or REGIONS[args.region]["base_url"]
    mcc = args.mcc or provision.REGION_DEFAULT_MCC[args.region]
    return url, mcc


async def _resolve_advert_keys(args: argparse.Namespace) -> tuple[str, str]:
    """Return (product_key, device_key) from args or a fresh scan."""
    product_key = getattr(args, "pk", None)
    device_key = getattr(args, "dk", None)
    if product_key and device_key:
        return product_key, device_key
    found = await ble.scan_quec(timeout=getattr(args, "scan_timeout", 3.0))
    advert = next(
        (a for a in found if a.address.lower() == args.address.lower()), None
    )
    if advert is None or not advert.product_key or not advert.device_key:
        raise ValueError(
            "could not read pk/dk from an advertisement — pass --pk and --dk "
            "or run `scan` and wake the device"
        )
    return advert.product_key, advert.device_key


def _capture(
    args: argparse.Namespace,
    lines: list[str],
    payload: dict,
    *,
    binding_code: bytes,
    address: str,
    product_key: str | None,
    device_key: str | None,
    source: str,
    mode: str | None = None,
) -> None:
    """Report a captured credential, store it, and attach it to the payload."""
    entry = store.make_entry(
        binding_code=binding_code,
        address=address,
        product_key=product_key,
        device_key=device_key,
        source=source,
        mode=mode,
    )
    reveal = bool(getattr(args, "reveal", False))
    masked_b64 = provision.mask_secret(entry["binding_code_b64"], reveal=reveal)
    masked_hex = provision.mask_secret(entry["binding_code_hex"], reveal=reveal)
    lines.append(f"credential captured ({source}): {masked_b64}")
    lines.append(f"  hex: {masked_hex}")
    if not reveal:
        lines.append("  (masked; re-run with --reveal to display the full key)")
    payload["credential"] = {
        "binding_code_b64": masked_b64,
        "binding_code_hex": masked_hex,
        "source": source,
    }
    if reveal:
        payload["credential"]["binding_code_b64_revealed"] = entry["binding_code_b64"]
    if not getattr(args, "no_store", False):
        path = store.save_capture(args.store, entry)
        lines.append(f"stored in {path} (0600 permissions)")
    else:
        lines.append("not stored (--no-store)")


# --------------------------------------------------------------------------
# scan / probe / login-test
# --------------------------------------------------------------------------


async def run_scan(args: argparse.Namespace) -> int:
    """Scan for QUEC_BLE advertisements and print their parsed fields."""
    advertisements = await ble.scan_quec(timeout=args.timeout)
    payload = {
        "count": len(advertisements),
        "devices": [asdict(advertisement) for advertisement in advertisements],
    }
    lines = [f"found {len(advertisements)} QUEC_BLE device(s) in {args.timeout:g}s"]
    lines.extend(
        f"- {advertisement.address}  rssi={advertisement.rssi} dBm  "
        f"name={advertisement.name!r}  "
        f"pk={advertisement.product_key or '(none)'}  "
        f"dk={advertisement.device_key or '(none)'}  "
        f"fw_version={advertisement.version}  "
        f"status=0x{advertisement.status:02X}  "
        f"flags=0x{advertisement.flags:04X}"
        for advertisement in advertisements
    )
    if not advertisements:
        lines.append(
            "  none found — check the local Bluetooth adapter, keep the device "
            "awake and make sure any other client is disconnected"
        )
    output.emit(args.json, payload, lines)
    return 0


async def run_probe(args: argparse.Namespace) -> int:
    """Connect, run the IV handshake and optionally login + read telemetry."""
    lines: list[str] = []
    payload: dict = {"address": args.address}
    if not args.no_scan:
        found = await ble.scan_quec(timeout=args.scan_timeout)
        advert = next(
            (a for a in found if a.address.lower() == args.address.lower()), None
        )
        if advert is None:
            lines.append("advert: not seen during the scan (continuing anyway)")
            payload["advertisement"] = None
        else:
            lines.append(
                f"advert: pk={advert.product_key} dk={advert.device_key} "
                f"fw={advert.version} status=0x{advert.status:02X} "
                f"flags=0x{advert.flags:04X} rssi={advert.rssi}"
            )
            payload["advertisement"] = asdict(advert)
    async with ble.QuecClient(
        args.address, connect_timeout=args.connect_timeout
    ) as client:
        random_str = await client.handshake_random()
        lines.append(f"IV handshake: ok ({len(random_str)}-char random string)")
        payload["iv_handshake"] = "ok"
        if args.key is None:
            lines.append("login: skipped (pass --key to authenticate)")
            payload["login"] = "skipped"
        else:
            await client.login(args.key)
            lines.append("login: ok (result=0)")
            payload["login"] = "ok"
            telemetry = await client.read_telemetry(window=args.read_timeout)
            lines.append(f"telemetry: {len(telemetry)} field(s)")
            lines.extend(
                f"  {name} = {telemetry[name]}" for name in sorted(telemetry)
            )
            payload["telemetry"] = telemetry
    output.emit(args.json, payload, lines)
    return 0


async def run_login_test(args: argparse.Namespace) -> int:
    """Verify that a binding code authenticates against the device."""
    async with ble.QuecClient(
        args.address, connect_timeout=args.connect_timeout
    ) as client:
        await client.login(args.key)
    output.emit(
        args.json,
        {"address": args.address, "login": "ok"},
        ["login: ok — the binding code authenticates this device"],
    )
    return 0


# --------------------------------------------------------------------------
# bind / wifi
# --------------------------------------------------------------------------


def _bind_payload(args: argparse.Namespace) -> tuple[bytes, str]:
    if args.legacy_code is not None:
        code = _binary(args.legacy_code)
        return (
            provision.build_bind_legacy(code),
            f"legacy host-supplied code ({len(code)} bytes) [SPECULATIVE]",
        )
    if args.reset_code is not None:
        code = _binary(args.reset_code)
        return (
            provision.build_bind_v2(code),
            f"v2 with reset code ({len(code)} bytes) [SPECULATIVE]",
        )
    return provision.build_bind_plain(), "plain {id1:1}"


async def _send_netconfig_28688(
    client: ble.QuecClient,
    args: argparse.Namespace,
    lines: list[str],
    *,
    source: str,
) -> dict:
    if not args.ssid:
        raise ValueError("28688 net config needs --ssid")
    url, mcc = _resolve_region_url_mcc(args)
    duration = args.duration if args.duration is not None else 120
    payload = provision.build_netconfig_28688(
        args.ssid, args.password, duration, url, mcc
    )
    lines.append(
        f"netconfig 28688: ssid={args.ssid!r} url={url} mcc={mcc} "
        f"duration={duration}s (password sent PLAINTEXT on air)"
    )
    response = await client.request(
        provision.CMD_NETCONFIG,
        payload,
        timeout=args.timeout or NETCONFIG_28688_TIMEOUT_S,
        accept_cmds=provision.CMD_NETCONFIG_RESP,
        observe=_status_observer(lines),
    )
    parsed = provision.parse_netconfig_response(response.payload)
    _report_netconfig(
        lines,
        parsed,
        response,
        source,
        reveal=bool(getattr(args, "reveal", False)),
    )
    return parsed


def _report_netconfig(
    lines: list[str],
    parsed: dict,
    response: Response,
    source: str,
    *,
    reveal: bool = False,
) -> None:
    lines.append(
        f"netconfig response: cmd=0x{response.cmd:04X} "
        f"accepted={parsed['accepted']}"
        + (f" (via {parsed['via']})" if parsed["via"] else "")
        + (" [device refused: id12 == false]" if parsed["refused"] else "")
    )
    lines.extend(
        f"  id{field_id} = "
        f"{provision.display_material(parsed['materials'][field_id], reveal)}"
        for field_id in sorted(parsed["materials"])
    )
    lines.extend(
        f"  {line}"
        for line in provision.field_debug_lines(parsed["fields"], reveal=reveal)
    )
    parsed["source"] = source


async def run_bind(args: argparse.Namespace) -> int:
    """Bind the device (optionally around a Wi-Fi net-config step)."""
    lines: list[str] = []
    payload: dict = {"address": args.address, "mode": args.mode}
    async with ble.QuecClient(
        args.address, connect_timeout=args.connect_timeout
    ) as client:
        captured_code: bytes | None = None
        netconfig: dict | None = None
        if args.mode == "wifi-then-bind":
            netconfig = await _send_netconfig_28688(
                client, args, lines, source="28688.id9 (before bind)"
            )
            captured_code = netconfig["binding_code"]
            if not netconfig["accepted"]:
                lines.append("wifi-then-bind aborted: net config was not accepted")
                output.emit(args.json, payload, lines)
                return 1
        bind_data, description = _bind_payload(args)
        lines.append(f"bind request: {description}")
        response = await client.request(
            provision.CMD_BIND,
            bind_data,
            timeout=args.timeout or BIND_TIMEOUT_S,
            accept_cmds=provision.CMD_BIND_RESP,
            observe=_status_observer(lines),
        )
        parsed = provision.parse_bind_response(response.payload)
        lines.append(
            f"bind response: cmd=0x{response.cmd:04X} "
            f"result={parsed['result']} accepted={parsed['accepted']}"
        )
        reveal = bool(getattr(args, "reveal", False))
        lines.extend(
            f"  id{field_id} = "
            f"{provision.display_material(parsed['materials'][field_id], reveal)}"
            for field_id in sorted(parsed["materials"])
        )
        lines.extend(
            f"  {line}"
            for line in provision.field_debug_lines(parsed["fields"], reveal=reveal)
        )
        payload["bind"] = {
            "result": parsed["result"],
            "accepted": parsed["accepted"],
        }
        if parsed["binding_code"] is not None and captured_code is None:
            captured_code = parsed["binding_code"]
        if args.mode == "bind-then-wifi":
            # protocol mode 2 (bindAndNetConfig): bind first, then the net-config step,
            # which always sends 28757 (V3 uses the v2 net-config field order / the v2
            # cipher; non-V3 uses the v1 net-config builder) — never the plaintext 28688
            # (that is the protocol's mode-3 command). Log in with the captured
            # id9 when the bind supplied one, or use --key; otherwise fall
            # back to the v2 public-key cipher.
            netconfig = await _send_netconfig_28757(
                client,
                args,
                lines,
                session_key=captured_code,
            )
            payload["netconfig"] = {
                "accepted": netconfig["accepted"],
                "refused": netconfig["refused"],
            }
            if netconfig["binding_code"] is not None:
                captured_code = netconfig["binding_code"]
        if args.verify_login and captured_code is not None:
            await client.login(captured_code)
            lines.append("verify login: ok (the captured credential works)")
            payload["verify_login"] = "ok"
    if captured_code is not None:
        _capture(
            args,
            lines,
            payload,
            binding_code=captured_code,
            address=args.address,
            # ``bind`` gained --pk/--dk for the mode-2 v2 fallback; they stay
            # optional, so a capture without them stores empty identity.
            product_key=getattr(args, "pk", None),
            device_key=getattr(args, "dk", None),
            source="bind/wifi response id9",
            mode=args.mode,
        )
    elif not args.json:
        lines.append(
            "no plaintext credential (id9) was present in the responses — "
            "this is the most likely outcome if the device derives its key "
            "server-side; the bind may still have succeeded"
        )
    output.emit(args.json, payload, lines)
    return 0


# --------------------------------------------------------------------------
# register / cloud-bind
# --------------------------------------------------------------------------


def _store_account(path: Path, email: str, password: str, region: str) -> None:
    """Persist account credentials with 0600 permissions (explicit opt-in).

    Only called when the user passes ``--store-account``; the file holds the
    account password in plaintext, mirroring the credential store's threat
    model. Nothing is written by default.
    """
    document = {
        "note": (
            "EXPERIMENTAL Pecron account file. The password is stored in "
            "plaintext; treat this file like a password."
        ),
        "email": email,
        "password": password,
        "region": region,
    }
    store.write_private(path, json.dumps(document, indent=2, sort_keys=True) + "\n")


async def run_register(args: argparse.Namespace) -> int:
    """Create a Pecron account by email (real account, explicit consent).

    Flow (protocol-faithful): without ``--code`` the tool checks the email
    (``checkEmailRegister``), refuses when it is already registered, and
    requests the verification email (``sendEmail`` emailType=1). With
    ``--code`` it submits ``emailPwdRegister``. The password is never
    logged or persisted unless ``--store-account`` is given.
    """
    if not getattr(args, "accept_terms", False):
        raise ValueError(
            "account creation requires --accept-terms: this creates a REAL "
            "Pecron account and sends a verification email"
        )
    if bool(args.privacy_version) != bool(args.service_version):
        raise ValueError(
            "pass both --privacy-version and --service-version (or neither) — "
            "the protocol v2 register needs both consent records"
        )
    password = _resolve_password(args)
    lines = [
        f"WARNING: this creates a real Pecron account for {args.email} on "
        f"{REGIONS[args.region]['base_url']} and sends a verification email. "
        "Only continue if you own this email address."
    ]
    payload: dict = {"email": args.email, "region": args.region}
    async with cloud.CloudClient(args.region, language=args.language) as client:
        if not args.code:
            registered = await client.check_email_register(args.email)
            payload["already_registered"] = registered
            if registered:
                lines.append(
                    "this email is already registered — use `cloud-info` to "
                    "log in with the existing password (registration skipped)"
                )
                output.emit(args.json, payload, lines)
                return 1
            await client.send_register_email_code(args.email)
            payload["code_sent"] = True
            lines.append(f"verification code sent to {args.email}")
            lines.append(
                "re-run the same command with --code <code> to finish "
                "registration"
            )
        else:
            await client.register_by_email(
                args.email,
                args.code,
                password,
                nationality=args.nationality,
                lang=args.lang,
                timezone=args.timezone,
                privacy_version=args.privacy_version,
                service_version=args.service_version,
            )
            payload["registered"] = True
            lines.append("account created: the cloud accepted the registration")
    if getattr(args, "store_account", None) is not None:
        _store_account(args.store_account, args.email, password, args.region)
        lines.append(f"account saved to {args.store_account} (0600 permissions)")
    else:
        lines.append(
            "the account password was NOT stored — save it in your password "
            "manager now (pass --store-account FILE to keep a local copy)"
        )
    output.emit(args.json, payload, lines)
    return 0


def _pick_reset_code(
    credentials: dict, product_key: str, device_key: str
) -> str | None:
    """Select the device's ``resetCredentials`` from a reset-credential reply.

    Protocol fidelity: the reset-info fallback scans
    ``successList`` and keeps the **last** ``resetCredentials`` without any
    pk/dk filtering. The request carries exactly one device, so a pk/dk
    match is the same entry the protocol would take; this helper additionally
    prefers a matching entry when a server echoes extra ones, and otherwise
    falls back to the last successful entry exactly like the protocol. That
    pk/dk-first difference is deliberate and pinned by the multi-entry
    tests.
    """
    success = credentials.get("success", [])
    for item in success:
        if (
            isinstance(item, dict)
            and str(item.get("pk")) == product_key
            and str(item.get("dk")) == device_key
            and item.get("resetCredentials")
        ):
            return str(item["resetCredentials"])
    fallback = [
        str(item["resetCredentials"])
        for item in success
        if isinstance(item, dict) and item.get("resetCredentials")
    ]
    return fallback[-1] if fallback else None


def _require_bind_material(material: dict) -> None:
    """Raise when the 28695 reply lacks material the cloud bind needs.

    Protocol fidelity: the device binding step rejects the
    response unless ``id2 == 0`` **and** ``id3`` (encryptedBindingCode) is
    non-null for *both* the pure-BT and near-field branches; ``id4``
    (new/near secret) and ``id10`` (random) feed both request builders.
    """
    missing = [
        key
        for key in (
            "encrypted_binding_code",
            "encrypted_new_binding_secret",
            "random",
        )
        if not material.get(key)
    ]
    if missing:
        raise ValueError(
            "the device's 28695 response is missing cloud-bind material "
            f"({', '.join(missing)}) — cannot register the binding"
        )


async def run_cloud_bind(args: argparse.Namespace) -> int:
    """Bind the device locally and register the binding in the Pecron cloud.

    Variants (device binding): ``pure-bt``
    (V2) sends ``28695`` first, maps ``id3``/``id4``/``id5``/``id10`` into
    ``deviceBindingByPureBt`` and prefers the cloud
    ``deviceInfo.bindingCode`` for the credential (device ``id9`` is the
    fallback); ``near-field`` (V3) fetches the reset credential from
    ``batchGetPureBtResetCredentials``, sends
    ``28695 {id1:1, id7:resetCode}``, maps ``id4``/``id10`` into
    ``deviceBindingByNearField`` and prefers the returned ``authKey``
    (``id9`` fallback). A missing/failed reset credential is not fatal by
    default: the protocol's reset-info fallback swallows the failure and binds with
    a plain ``{id1:1}``, and so does this tool; ``--require-reset-code``
    restores the explicit abort and ``--no-reset-code`` skips the fetch
    entirely (protocol ``provisioning mode 3``).
    """
    if args.variant == "pure-bt" and (
        args.no_reset_code or bool(getattr(args, "require_reset_code", False))
    ):
        raise ValueError(
            "--no-reset-code/--require-reset-code only apply to "
            "--variant near-field"
        )
    token = args.token
    if token is None and not args.email:
        raise ValueError(
            "cloud bind needs --email with --password/--password-stdin, "
            "or an existing --token"
        )
    lines: list[str] = []
    payload: dict = {"address": args.address, "variant": args.variant}
    async with cloud.CloudClient(args.region, language=args.language) as cloud_client:
        if token is None:
            password = _resolve_password(args)
            login = await cloud_client.login(args.email, password)
            token = login["token"]
            payload["uid"] = login.get("uid")
            lines.append("cloud login: ok")
        product_key, device_key = await _resolve_advert_keys(args)
        payload["product_key"] = product_key
        payload["device_key"] = device_key
        credential: bytes | None = None
        source = ""
        async with ble.QuecClient(
            args.address, connect_timeout=args.connect_timeout
        ) as client:
            reset_code: str | None = None
            if args.variant == "near-field" and not args.no_reset_code:
                credentials: dict = {"success": [], "fail": []}
                fetch_error: str | None = None
                try:
                    credentials = (
                        await cloud_client.batch_get_pure_bt_reset_credentials(
                            token, [(product_key, device_key)]
                        )
                    )
                except cloud.CloudError as exc:
                    fetch_error = str(exc)
                reset_code = _pick_reset_code(credentials, product_key, device_key)
                payload["reset_credentials"] = reset_code is not None
                if reset_code is None:
                    failed = [
                        str(item.get("msg", ""))
                        for item in credentials.get("fail", [])
                        if isinstance(item, dict)
                    ]
                    message = (
                        "cloud reset credential fetch returned no credential "
                        f"for {device_key}"
                        + (f" (device messages: {failed})" if failed else "")
                        + (f" (fetch failed: {fetch_error})" if fetch_error else "")
                    )
                    if getattr(args, "require_reset_code", False):
                        lines.append(message + " — aborting (--require-reset-code)")
                        output.emit(args.json, payload, lines)
                        return 1
                    lines.append(
                        message
                        + " — continuing with a plain bind, like the protocol's "
                        "reset-info fallback"
                    )
                else:
                    lines.append(
                        "cloud reset credential: fetched "
                        f"({len(reset_code)} chars, not displayed)"
                    )
            if reset_code is not None:
                bind_data = provision.build_bind_v2(reset_code.encode("utf-8"))
                description = "v2 {id1:1, id7:resetCode}"
            else:
                bind_data = provision.build_bind_plain()
                description = "plain {id1:1}"
            lines.append(f"bind request: 28695 {description}")
            response = await client.request(
                provision.CMD_BIND,
                bind_data,
                timeout=args.timeout or BIND_TIMEOUT_S,
                accept_cmds=provision.CMD_BIND_RESP,
                observe=_status_observer(lines),
            )
            parsed = provision.parse_bind_response(response.payload)
            material = provision.cloud_bind_material(response.payload)
            lines.append(
                f"bind response: cmd=0x{response.cmd:04X} "
                f"result={material['result']} accepted={parsed['accepted']}"
            )
            payload["bind_result"] = material["result"]
            if material["result"] != 0:
                lines.append(
                    "cloud bind aborted: the device rejected the 28695 bind "
                    "(result != 0)"
                )
                output.emit(args.json, payload, lines)
                return 1
            _require_bind_material(material)
            if args.variant == "near-field":
                data = await cloud_client.bind_device_by_near_field(
                    token,
                    product_key=product_key,
                    device_key=device_key,
                    random=str(material["random"]),
                    encrypted_binding_secret=str(
                        material["encrypted_new_binding_secret"]
                    ),
                    device_name=args.device_name,
                    capabilities_bitmask=args.capabilities,
                )
                lines.append("cloud bind (deviceBindingByNearField): accepted")
                auth_key = data.get("authKey")
                if isinstance(auth_key, str) and auth_key:
                    try:
                        credential = provision.parse_binding_code(auth_key)
                        source = "deviceBindingByNearField authKey"
                    except ValueError:
                        lines.append(
                            "cloud authKey is not a 16-byte credential form — "
                            "not captured"
                        )
                if credential is None and parsed["binding_code"] is not None:
                    credential = parsed["binding_code"]
                    source = "28695 response id9 (fallback after near-field bind)"
                    lines.append(
                        "cloud authKey unavailable or unusable — falling back "
                        "to the device's 28695 id9 credential"
                    )
            else:
                await cloud_client.bind_device_by_pure_bt(
                    token,
                    product_key=product_key,
                    device_key=device_key,
                    encrypted_binding_code=str(material["encrypted_binding_code"]),
                    random=str(material["random"]),
                    encrypted_new_binding_secret=str(
                        material["encrypted_new_binding_secret"]
                    ),
                    encrypted_old_binding_secret=material.get(
                        "encrypted_old_binding_secret"
                    ),
                    device_name=args.device_name,
                    capabilities_bitmask=args.capabilities,
                )
                lines.append("cloud bind (deviceBindingByPureBt): accepted")
                info: dict = {}
                try:
                    info = await cloud_client.fetch_device_info(
                        token, product_key, device_key
                    )
                except cloud.CloudError as exc:
                    lines.append(
                        "cloud deviceInfo fetch failed "
                        f"({exc}) — trying the device's id9 fallback"
                    )
                binding_code = info.get("bindingCode") if info else None
                if binding_code:
                    credential = provision.normalize_cloud_binding_code(
                        binding_code
                    )
                    if credential is not None:
                        source = "cloud deviceInfo.bindingCode"
                    else:
                        lines.append(
                            "cloud deviceInfo.bindingCode is not a 16-byte "
                            "credential form — not captured"
                        )
                elif info:
                    lines.append(
                        "cloud deviceInfo carries no bindingCode for this device"
                    )
                if credential is None and parsed["binding_code"] is not None:
                    credential = parsed["binding_code"]
                    source = "28695 response id9 (fallback after pure-bt bind)"
                    lines.append(
                        "cloud credential unavailable — falling back to the "
                        "device's 28695 id9 credential"
                    )
            if args.verify_login and credential is not None:
                await client.login(credential)
                lines.append("verify login: ok (the captured credential works)")
                payload["verify_login"] = "ok"
    if credential is not None:
        _capture(
            args,
            lines,
            payload,
            binding_code=credential,
            address=args.address,
            product_key=product_key,
            device_key=device_key,
            source=source,
            mode=f"cloud-{args.variant}",
        )
    else:
        lines.append(
            "the cloud accepted the binding but no credential was recovered — "
            "run `cloud-info --auth-key PK DK` to fetch/rotate the auth key"
        )
    output.emit(args.json, payload, lines)
    return 0


async def run_wifi(args: argparse.Namespace) -> int:
    """Provision Wi-Fi credentials via the plaintext 28688 or session 28757 path."""
    lines: list[str] = []
    payload: dict = {"address": args.address, "mode": args.mode}
    async with ble.QuecClient(
        args.address, connect_timeout=args.connect_timeout
    ) as client:
        if args.mode == "28688":
            parsed = await _send_netconfig_28688(
                client, args, lines, source="28688.id9"
            )
        else:
            parsed = await _send_netconfig_28757(client, args, lines)
            payload["netconfig"] = {
                "accepted": parsed["accepted"],
                "refused": parsed["refused"],
            }
    if parsed["binding_code"] is not None:
        _capture(
            args,
            lines,
            payload,
            binding_code=parsed["binding_code"],
            address=args.address,
            product_key=args.pk,
            device_key=args.dk,
            source="28688/28757 response id9",
            mode=args.mode,
        )
    output.emit(args.json, payload, lines)
    return 0 if parsed["accepted"] else 1


async def _send_netconfig_28757(
    client: ble.QuecClient,
    args: argparse.Namespace,
    lines: list[str],
    *,
    session_key: bytes | None = None,
) -> dict:
    """Send the protocol's authenticated/session net config (cmd 28757).

    With a session key (the captured id9 credential or ``--key``) the tool
    logs in and sends ``id5`` inside the AES session. Without one it falls
    back to the protocol's v2 variant, which obfuscates the password in ``id13``
    with the public advertisement keys — obfuscation, not confidentiality.
    """
    url, mcc = _resolve_region_url_mcc(args)
    reset_certificate_value = getattr(args, "reset_certificate", None)
    reset_certificate = (
        _binary(reset_certificate_value) if reset_certificate_value else None
    )
    if session_key is None:
        session_key = getattr(args, "key", None)
    if session_key is not None:
        await client.login(session_key)
        payload = provision.build_netconfig_28757(
            args.ssid,
            args.password,
            mcc,
            url,
            reset_certificate,
        )
        encrypted: bool | None = True
        lines.append(
            f"netconfig 28757: ssid={args.ssid!r} url={url} mcc={mcc} "
            "(encrypted session, password in id5)"
        )
    else:
        product_key, device_key = await _resolve_advert_keys(args)
        payload = provision.build_netconfig_28757_v2enc(
            args.ssid,
            product_key,
            device_key,
            args.password,
            mcc,
            url,
            reset_certificate,
        )
        encrypted = False
        lines.append(
            f"netconfig 28757 (v2-enc): ssid={args.ssid!r} url={url} mcc={mcc} "
            "(unencrypted session, password AES-obfuscated in id13 with the "
            "public advert keys — NOT confidential)"
        )
    response = await client.request(
        provision.CMD_NETCONFIG_V2,
        payload,
        timeout=args.timeout or NETCONFIG_28757_TIMEOUT_S,
        accept_cmds={provision.CMD_NETCONFIG_V2_RESP},
        encrypted=encrypted,
        observe=_status_observer(lines),
    )
    parsed = provision.parse_netconfig_response(response.payload, v2=True)
    _report_netconfig(
        lines,
        parsed,
        response,
        "28757 response",
        reveal=bool(getattr(args, "reveal", False)),
    )
    return parsed


# --------------------------------------------------------------------------
# unbind / reset
# --------------------------------------------------------------------------


async def run_unbind(args: argparse.Namespace) -> int:
    """Send the unbind request ``{id1:2, id6:2|1}``.

    Protocol fidelity: id6 is the init flag — 2 when the caller is
    initializing, 1 otherwise (never 0).
    """
    is_init = bool(args.init) if args.id6 is None else args.id6 == 2
    flag = 2 if is_init else 1
    lines: list[str] = []
    payload: dict = {"address": args.address, "id6": flag, "is_init": is_init}
    async with ble.QuecClient(
        args.address, connect_timeout=args.connect_timeout
    ) as client:
        response = await client.request(
            provision.CMD_BIND,
            provision.build_unbind(is_init),
            timeout=args.timeout or UNBIND_TIMEOUT_S,
            accept_cmds=provision.CMD_BIND_RESP,
            observe=_status_observer(lines),
        )
        parsed = provision.parse_bind_response(response.payload)
        lines.append(
            f"unbind request: {{id1:2, id6:{flag}}} (init flag={is_init})"
        )
        lines.append(
            f"unbind response: cmd=0x{response.cmd:04X} "
            f"result={parsed['result']} accepted={parsed['accepted']}"
        )
        lines.extend(
            f"  {line}"
            for line in provision.field_debug_lines(
                parsed["fields"], reveal=bool(getattr(args, "reveal", False))
            )
        )
        payload["result"] = parsed["result"]
        payload["accepted"] = parsed["accepted"]
    output.emit(args.json, payload, lines)
    return 0


async def run_reset(args: argparse.Namespace) -> int:
    """Send the reset request ``{id1:3, id7:resetCertificate}``."""
    certificate = (
        Path(args.certificate_file).read_bytes()
        if args.certificate_file
        else _binary(args.certificate or "")
    )
    lines: list[str] = []
    payload: dict = {"address": args.address, "certificate_bytes": len(certificate)}
    async with ble.QuecClient(
        args.address, connect_timeout=args.connect_timeout
    ) as client:
        response = await client.request(
            provision.CMD_BIND,
            provision.build_reset(certificate),
            timeout=args.timeout or UNBIND_TIMEOUT_S,
            accept_cmds=provision.CMD_BIND_RESP,
            observe=_status_observer(lines),
        )
        parsed = provision.parse_bind_response(response.payload)
        lines.append(
            f"reset response: cmd=0x{response.cmd:04X} "
            f"result={parsed['result']} accepted={parsed['accepted']}"
        )
        lines.extend(
            f"  {line}"
            for line in provision.field_debug_lines(
                parsed["fields"], reveal=bool(getattr(args, "reveal", False))
            )
        )
        payload["result"] = parsed["result"]
        payload["accepted"] = parsed["accepted"]
    output.emit(args.json, payload, lines)
    return 0


# --------------------------------------------------------------------------
# enum-write / cloud-info
# --------------------------------------------------------------------------


async def run_enum_write(args: argparse.Namespace) -> int:
    """Write a raw datapoint value locally (cmd 19) or via the cloud REST API."""
    if args.cloud:
        return await _enum_write_cloud(args)
    return await _enum_write_local(args)


async def _enum_write_local(args: argparse.Namespace) -> int:
    if args.address is None or args.key is None:
        raise ValueError("local enum write needs --address and --key")
    lines: list[str] = []
    payload: dict = {"dp": args.dp, "value": args.value, "route": "local"}
    async with ble.QuecClient(
        args.address, connect_timeout=args.connect_timeout
    ) as client:
        await client.login(args.key)
        response = await client.write_enum(
            args.dp, args.value, timeout=args.ack_timeout or WRITE_ACK_TIMEOUT_S
        )
        accepted = parse_write_result(response.cmd, response.payload)
        if accepted:
            lines.append("enum write: accepted (cmd 28726 result id1 == 0)")
        else:
            lines.append(
                "enum write: REJECTED by the device (28726 payload is not the "
                "protocol's success shape)"
            )
        payload["accepted"] = bool(accepted)
        if args.read_back:
            telemetry = await client.read_telemetry([args.dp], window=6.0)
            lines.extend(
                f"read-back: {name} = {telemetry[name]}"
                for name in sorted(telemetry)
            )
            payload["read_back"] = telemetry
    output.emit(args.json, payload, lines)
    return 0 if accepted else 1


async def _enum_write_cloud(args: argparse.Namespace) -> int:
    password = _resolve_password(args)
    if not args.pk or not args.dk:
        raise ValueError("cloud enum write needs --pk and --dk")
    lines: list[str] = []
    payload: dict = {"dp": args.dp, "value": args.value, "route": "cloud"}
    async with cloud.CloudClient(args.region, language=args.language) as client:
        login = await client.login(args.email, password)
        ok, detail = await client.batch_control_device(
            login["token"], args.pk, args.dk, {str(args.dp): args.value}
        )
    lines.append(f"cloud enum write: {'accepted' if ok else 'rejected'} — {detail}")
    payload["accepted"] = ok
    payload["detail"] = detail
    output.emit(args.json, payload, lines)
    return 0 if ok else 1


async def run_cloud_info(args: argparse.Namespace) -> int:
    """Log in and inspect the account's devices / auth key / TSL."""
    password = _resolve_password(args)
    lines: list[str] = []
    payload: dict = {"region": args.region}
    async with cloud.CloudClient(args.region, language=args.language) as client:
        login = await client.login(args.email, password)
        lines.append("cloud login: ok")
        payload["uid"] = login.get("uid")
        payload["expires_at"] = login.get("expires_at")
        devices = await client.fetch_user_devices(login["token"])
        payload["devices"] = devices
        lines.append(f"devices: {len(devices)}")
        lines.extend(
            f"- {device['name']}  pk={device['product_key']}  "
            f"dk={device['device_key']}"
            for device in devices
        )
        if args.auth_key:
            product_key, device_key = args.auth_key
            auth_key = await client.fetch_auth_key(
                login["token"], product_key, device_key, regenerate=args.regenerate
            )
            payload["auth_key_b64"] = provision.mask_secret(
                auth_key, reveal=args.reveal
            )
            lines.append(
                f"authKey for {device_key}: "
                f"{provision.mask_secret(auth_key, reveal=args.reveal)}"
            )
        if args.tsl:
            properties = await client.fetch_product_tsl(login["token"], args.tsl)
            payload["tsl_properties"] = len(properties)
            lines.append(f"productTSL for {args.tsl}: {len(properties)} properties")
    output.emit(args.json, payload, lines)
    return 0


# --------------------------------------------------------------------------
# key show / export
# --------------------------------------------------------------------------


def _key_entries(args: argparse.Namespace) -> list[dict]:
    if args.key is not None:
        return [
            store.make_entry(
                binding_code=args.key,
                address=args.address,
                product_key=None,
                device_key=args.device_key,
                source="command line",
            )
        ]
    entries = store.select_entries(
        store.load_entries(args.store), args.address, args.device_key
    )
    if not entries:
        raise ValueError(
            f"no stored credential in {args.store}; run bind/wifi first or "
            "pass --key"
        )
    return entries


def run_key(args: argparse.Namespace) -> int:
    """Show or export stored (or directly supplied) credentials."""
    entries = _key_entries(args)
    if args.key_action == "export":
        return _key_export(args, entries)
    return _key_show(args, entries)


def _key_show(args: argparse.Namespace, entries: list[dict]) -> int:
    lines: list[str] = []
    payload: dict = {"count": len(entries), "credentials": []}
    for entry in entries:
        b64 = str(entry.get("binding_code_b64", ""))
        hex_code = str(entry.get("binding_code_hex", ""))
        shown_b64 = b64 if args.reveal else provision.mask_secret(b64)
        shown_hex = hex_code if args.reveal else provision.mask_secret(hex_code)
        lines.append(
            f"- address={entry.get('address', '?')} "
            f"dk={entry.get('device_key', '?')} "
            f"pk={entry.get('product_key', '?')} "
            f"captured={entry.get('captured_at', '?')} "
            f"source={entry.get('source', '?')}"
        )
        lines.append(f"  binding_code (base64): {shown_b64}")
        lines.append(f"  binding_code (hex):    {shown_hex}")
        payload["credentials"].append(
            {
                "address": entry.get("address"),
                "device_key": entry.get("device_key"),
                "product_key": entry.get("product_key"),
                "captured_at": entry.get("captured_at"),
                "source": entry.get("source"),
                "binding_code_b64": shown_b64,
                "binding_code_hex": shown_hex,
            }
        )
    if not args.reveal:
        lines.append("(masked; pass --reveal to display the full key)")
    output.emit(args.json, payload, lines)
    return 0


def _key_export(args: argparse.Namespace, entries: list[dict]) -> int:
    if len(entries) != 1:
        raise ValueError(
            f"{len(entries)} credentials matched — narrow with --address, "
            "--device-key or --key before exporting"
        )
    entry = entries[0]
    document = {
        "note": (
            "EXPERIMENTAL export of a Pecron device credential. "
            "binding_code_b64 is the device's local AES key; anyone holding "
            "it can control the device. Keep it offline and back it up."
        ),
        "credentials": [entry],
    }
    text = json.dumps(document, indent=2, sort_keys=True) + "\n"
    if str(args.out) == "-":
        print(text, end="")
        return 0
    store.write_private(args.out, text)
    print(f"exported 1 credential to {args.out} (0600 permissions)")
    return 0
