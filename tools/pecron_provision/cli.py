"""Command-line interface for the standalone provisioning tool.

Run from the ``tools/`` directory:

    ../.venv/bin/python -m pecron_provision --help
    ../.venv/bin/python -m pecron_provision scan
"""
import argparse
import asyncio
import inspect
import logging
from pathlib import Path
import sys

from . import __version__, modes
from .ble import BleToolError
from .cloud import CloudError
from .const import REGIONS
from .provision import parse_binding_code
from .store import DEFAULT_STORE, StoreError

EPILOG = """\
examples:
  scan a device and note its address / product key / device key
    python -m pecron_provision scan --timeout 10
  bind without Wi-Fi and export the credential
    python -m pecron_provision bind --address AA:BB:CC:DD:EE:FF --mode ble-only --reveal
  provision Wi-Fi with the pre-login plaintext command
    python -m pecron_provision wifi --address AA:BB:CC:DD:EE:FF --ssid MyNet --password secret
  verify a credential
    python -m pecron_provision login-test --address AA:BB:CC:DD:EE:FF --key <base64|hex>
  export the stored key with 0600 permissions
    python -m pecron_provision key export --out ~/pecron-key.json
  (experimental) create a real Pecron cloud account (sends a verification email)
    python -m pecron_provision register --email me@example.com --password-stdin --accept-terms
  (experimental) cloud-assisted bind (V3 near-field, uses the returned authKey)
    python -m pecron_provision cloud-bind --address AA:BB:CC:DD:EE:FF \\
        --variant near-field --email me@example.com --password-stdin

WARNING: this tool is EXPERIMENTAL and unverified against live hardware.
Read README.md before using it for real recovery work.
"""


def _code(text: str) -> bytes:
    try:
        return parse_binding_code(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _add_common(sub: argparse.ArgumentParser) -> None:
    sub.add_argument(
        "--json",
        action="store_true",
        help="print a machine-readable JSON document instead of text",
    )
    sub.add_argument(
        "--verbose", action="store_true", help="debug logging on stderr"
    )
    sub.add_argument(
        "--store",
        type=Path,
        default=DEFAULT_STORE,
        help=f"credential store path (default: {DEFAULT_STORE})",
    )
    sub.add_argument(
        "--no-store",
        action="store_true",
        help="do not write captured credentials to the store",
    )
    sub.add_argument(
        "--reveal",
        action="store_true",
        help="display secrets unmasked (the full binding code)",
    )


def _add_connection(sub: argparse.ArgumentParser, *, key_required: bool = False) -> None:
    sub.add_argument("--address", required=True, help="BLE address of the device")
    sub.add_argument(
        "--connect-timeout",
        type=float,
        default=30.0,
        help="seconds to wait for the advertisement and GATT connect (default: 30)",
    )
    sub.add_argument(
        "--key",
        type=_code,
        required=key_required,
        default=None,
        help=(
            "binding code/auth key: base64, 32 hex chars, or hex:/base64: "
            "prefixed"
        ),
    )


def _add_password(sub: argparse.ArgumentParser, *, required: bool = True) -> None:
    group = sub.add_mutually_exclusive_group(required=required)
    group.add_argument(
        "--password",
        default=None if required else "",
        help="account password (visible in the process list — prefer --password-stdin)",
    )
    group.add_argument(
        "--password-stdin",
        action="store_true",
        help="read the account password from the first stdin line",
    )


def _add_region(sub: argparse.ArgumentParser) -> None:
    sub.add_argument(
        "--region",
        choices=sorted(REGIONS),
        default="na",
        help="cloud region (default: na)",
    )
    sub.add_argument(
        "--language",
        default=None,
        help="optional language header for cloud calls (e.g. en)",
    )


def _add_wifi_args(sub: argparse.ArgumentParser) -> None:
    sub.add_argument("--ssid", required=True, help="2.4 GHz Wi-Fi SSID")
    sub.add_argument(
        "--password",
        default="",
        help="Wi-Fi password (empty for an open network); sent PLAINTEXT by 28688",
    )
    _add_region(sub)
    sub.add_argument(
        "--duration",
        type=int,
        default=None,
        help=(
            "28688 WiFi-pairing timeout in seconds (the protocol uses 120, validated "
            "60–120); omitted on the wire when 0. 28757 has no on-wire "
            "duration — its response budget is --timeout (default 60)"
        ),
    )
    sub.add_argument(
        "--url", default=None, help="cloud/MQ URL (default: the region base URL)"
    )
    sub.add_argument(
        "--mcc", type=int, default=None, help="mobile country code override"
    )
    sub.add_argument(
        "--scan-timeout",
        type=float,
        default=3.0,
        help="advertisement scan timeout when pk/dk are needed (default: 3)",
    )
    sub.add_argument("--pk", default=None, help="product key override")
    sub.add_argument("--dk", default=None, help="device key override")
    sub.add_argument(
        "--reset-certificate",
        default=None,
        help="optional reset certificate for 28757 id11 (hex:/base64:/text)",
    )
    sub.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="response wait budget (default: 120 s for 28688, 60 s for 28757)",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the full argparse command tree."""
    parser = argparse.ArgumentParser(
        prog="pecron_provision",
        description=(
            "Experimental out-of-band provisioning for Pecron power stations: "
            "scan, bind, Wi-Fi-provision and export credentials over a local "
            "Bluetooth adapter, without Home Assistant or an ESPHome proxy."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command")

    scan = subparsers.add_parser(
        "scan", help="scan for QUEC_BLE advertisements"
    )
    _add_common(scan)
    scan.add_argument(
        "--timeout", type=float, default=10.0, help="scan duration (default: 10 s)"
    )
    scan.set_defaults(func=modes.run_scan)

    probe = subparsers.add_parser(
        "probe", help="connect, handshake and optionally read telemetry"
    )
    _add_common(probe)
    _add_connection(probe)
    probe.add_argument(
        "--scan-timeout", type=float, default=3.0, help="advertisement scan timeout"
    )
    probe.add_argument(
        "--read-timeout", type=float, default=12.0, help="telemetry read window"
    )
    probe.add_argument(
        "--no-scan", action="store_true", help="skip the advertisement scan"
    )
    probe.set_defaults(func=modes.run_probe)

    login_test = subparsers.add_parser(
        "login-test", help="verify that a binding code authenticates"
    )
    _add_common(login_test)
    _add_connection(login_test, key_required=True)
    login_test.set_defaults(func=modes.run_login_test)

    bind = subparsers.add_parser(
        "bind", help="bind the device (optionally with a Wi-Fi step)"
    )
    _add_common(bind)
    _add_connection(bind)
    bind.add_argument(
        "--mode",
        choices=["ble-only", "bind-then-wifi", "wifi-then-bind"],
        default="ble-only",
        help=(
            "binding-mode mapping (default: ble-only): ble-only = 28695 only; "
            "bind-then-wifi = 28695 then 28757 (provisioning mode 2); "
            "wifi-then-bind = 28688 then 28695 (provisioning mode 3, minus the cloud bind)"
        ),
    )
    bind.add_argument("--ssid", default=None, help="Wi-Fi SSID (Wi-Fi modes)")
    bind.add_argument(
        "--password", default="", help="Wi-Fi password (Wi-Fi modes)"
    )
    bind.add_argument(
        "--region",
        choices=sorted(REGIONS),
        default="na",
        help="cloud region for the net-config URL (default: na)",
    )
    bind.add_argument("--url", default=None, help="cloud/MQ URL override")
    bind.add_argument("--mcc", type=int, default=None, help="MCC override")
    bind.add_argument(
        "--duration",
        type=int,
        default=None,
        help=(
            "28688 WiFi-pairing timeout override (used by wifi-then-bind; "
            "28757 has no on-wire duration)"
        ),
    )
    bind.add_argument("--pk", default=None, help="product key (28757 v2 fallback)")
    bind.add_argument("--dk", default=None, help="device key (28757 v2 fallback)")
    bind.add_argument(
        "--scan-timeout",
        type=float,
        default=3.0,
        help="advertisement scan timeout when pk/dk are needed (default: 3)",
    )
    bind.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="bind response budget in seconds (default: 60)",
    )
    bind.add_argument(
        "--legacy-code",
        default=None,
        help="SPECULATIVE: send a host-chosen id3 binding code",
    )
    bind.add_argument(
        "--reset-code",
        default=None,
        help="SPECULATIVE: v2 bind with an id7 reset code",
    )
    bind.add_argument(
        "--verify-login",
        action="store_true",
        help="after binding, verify the captured credential with a login",
    )
    bind.set_defaults(func=modes.run_bind)

    wifi = subparsers.add_parser("wifi", help="provision Wi-Fi credentials")
    _add_common(wifi)
    _add_connection(wifi)
    _add_wifi_args(wifi)
    wifi.add_argument(
        "--mode",
        choices=["28688", "28757"],
        default="28688",
        help=(
            "28688: pre-login plaintext net config (default); "
            "28757: session/v2-obfuscated net config"
        ),
    )
    wifi.set_defaults(func=modes.run_wifi)

    unbind = subparsers.add_parser("unbind", help="send the unbind request")
    _add_common(unbind)
    _add_connection(unbind)
    unbind_flag = unbind.add_mutually_exclusive_group()
    unbind_flag.add_argument(
        "--init",
        action="store_true",
        help=(
            "send the protocol's init flag=true unbind (id6=2); the default is the "
            "non-init unbind (id6=1)"
        ),
    )
    unbind_flag.add_argument(
        "--id6",
        type=int,
        choices=[1, 2],
        default=None,
        help=(
            "raw id6 override (the unbind builder: 1 = non-init, "
            "2 = init flag); prefer --init"
        ),
    )
    unbind.add_argument(
        "--timeout", type=float, default=None, help="response budget (default: 30 s)"
    )
    unbind.set_defaults(func=modes.run_unbind)

    reset = subparsers.add_parser(
        "reset", help="send the reset request with a vendor certificate"
    )
    _add_common(reset)
    _add_connection(reset)
    certificate = reset.add_mutually_exclusive_group(required=True)
    certificate.add_argument(
        "--certificate",
        default=None,
        help="reset certificate text (hex:/base64:/plain)",
    )
    certificate.add_argument(
        "--certificate-file",
        type=Path,
        default=None,
        help="read the reset certificate bytes from a file",
    )
    reset.add_argument(
        "--timeout", type=float, default=None, help="response budget (default: 30 s)"
    )
    reset.set_defaults(func=modes.run_reset)

    enum_write = subparsers.add_parser(
        "enum-write", help="write a raw datapoint value locally or via the cloud"
    )
    _add_common(enum_write)
    route = enum_write.add_mutually_exclusive_group()
    route.add_argument(
        "--local", action="store_true", help="use the local BLE session (default)"
    )
    route.add_argument(
        "--cloud", action="store_true", help="use the cloud batchControlDevice route"
    )
    enum_write.add_argument(
        "--dp", type=int, required=True, help="datapoint id / TSL id"
    )
    enum_write.add_argument(
        "--value", type=int, required=True, help="raw value (enum index or 0/1)"
    )
    enum_write.add_argument("--address", default=None, help="local BLE address")
    enum_write.add_argument(
        "--key", type=_code, default=None, help="local binding code"
    )
    enum_write.add_argument(
        "--connect-timeout", type=float, default=30.0, help="GATT connect budget"
    )
    enum_write.add_argument(
        "--ack-timeout",
        type=float,
        default=None,
        help="28726 write-result budget (default: 5 s)",
    )
    enum_write.add_argument(
        "--read-back",
        action="store_true",
        help="read the datapoint back after an accepted local write",
    )
    enum_write.add_argument("--email", default=None, help="cloud account email")
    _add_password(enum_write, required=False)
    _add_region(enum_write)
    enum_write.add_argument("--pk", default=None, help="product key (cloud route)")
    enum_write.add_argument("--dk", default=None, help="device key (cloud route)")
    enum_write.set_defaults(func=modes.run_enum_write)

    cloud_info = subparsers.add_parser(
        "cloud-info",
        help="(extra) log in to the Pecron cloud and inspect devices/authKey/TSL",
    )
    _add_common(cloud_info)
    cloud_info.add_argument("--email", required=True, help="cloud account email")
    _add_password(cloud_info, required=True)
    _add_region(cloud_info)
    cloud_info.add_argument(
        "--auth-key",
        nargs=2,
        metavar=("PK", "DK"),
        default=None,
        help="fetch the auth key for a product/device key pair",
    )
    cloud_info.add_argument(
        "--regenerate",
        action="store_true",
        help="WARNING: rotate the key (invalidates any existing client credential)",
    )
    cloud_info.add_argument(
        "--tsl", default=None, metavar="PK", help="fetch the product TSL"
    )
    cloud_info.set_defaults(func=modes.run_cloud_info)

    register = subparsers.add_parser(
        "register",
        help="create a REAL Pecron cloud account (experimental; sends email)",
    )
    register.add_argument(
        "--json",
        action="store_true",
        help="print a machine-readable JSON document instead of text",
    )
    register.add_argument(
        "--verbose", action="store_true", help="debug logging on stderr"
    )
    register.add_argument("--email", required=True, help="account email to create")
    _add_password(register, required=True)
    _add_region(register)
    register.add_argument(
        "--code",
        default=None,
        help=(
            "verification code from the email sent by the first run; without "
            "it the tool only checks the email and requests the code"
        ),
    )
    register.add_argument(
        "--nationality",
        type=int,
        default=None,
        help="optional nationality id (the protocol omits it; see README)",
    )
    register.add_argument(
        "--lang", type=int, default=None, help="optional language id (the protocol omits it)"
    )
    register.add_argument(
        "--timezone",
        type=int,
        default=None,
        help="optional timezone id (the protocol omits it)",
    )
    register.add_argument(
        "--privacy-version",
        default=None,
        help="optional privacy-policy version (switches to the protocol v2 register)",
    )
    register.add_argument(
        "--service-version",
        default=None,
        help="optional service-terms version (switches to the protocol v2 register)",
    )
    register.add_argument(
        "--accept-terms",
        action="store_true",
        help=(
            "REQUIRED: acknowledge that this creates a real vendor account and "
            "sends a verification email"
        ),
    )
    register.add_argument(
        "--store-account",
        type=Path,
        default=None,
        help=(
            "write email/password/region to this file with 0600 permissions; "
            "off by default (the password is never stored otherwise)"
        ),
    )
    register.set_defaults(func=modes.run_register)

    cloud_bind = subparsers.add_parser(
        "cloud-bind",
        help=(
            "cloud-assisted bind: 28695, then deviceBindingByPureBt / "
            "deviceBindingByNearField"
        ),
    )
    _add_common(cloud_bind)
    cloud_bind.add_argument(
        "--address", required=True, help="BLE address of the device"
    )
    cloud_bind.add_argument(
        "--connect-timeout",
        type=float,
        default=30.0,
        help="seconds to wait for the advertisement and GATT connect (default: 30)",
    )
    cloud_bind.add_argument(
        "--variant",
        choices=["pure-bt", "near-field"],
        required=True,
        help=(
            "pure-bt = V2 deviceBindingByPureBt (credential from cloud "
            "deviceInfo, else id9); near-field = V3 deviceBindingByNearField "
            "(credential from authKey, else id9)"
        ),
    )
    cloud_bind.add_argument(
        "--email", default=None, help="cloud account email (or pass --token)"
    )
    _add_password(cloud_bind, required=False)
    cloud_bind.add_argument(
        "--token",
        default=None,
        help="existing access token; skips the account login",
    )
    _add_region(cloud_bind)
    cloud_bind.add_argument(
        "--device-name", default=None, help="device name to register in the cloud"
    )
    cloud_bind.add_argument(
        "--capabilities",
        type=int,
        default=0,
        help="capabilitiesBitmask (0 omits the field, like the protocol default)",
    )
    reset_code_flag = cloud_bind.add_mutually_exclusive_group()
    reset_code_flag.add_argument(
        "--no-reset-code",
        action="store_true",
        help=(
            "near-field only: skip the batchGetPureBtResetCredentials fetch "
            "(protocol provisioning mode 3 path sends a plain {id1:1})"
        ),
    )
    reset_code_flag.add_argument(
        "--require-reset-code",
        action="store_true",
        help=(
            "near-field only: abort when no reset credential is returned; "
            "the default is the reset-info fallback (plain {id1:1})"
        ),
    )
    cloud_bind.add_argument(
        "--verify-login",
        action="store_true",
        help="after binding, verify the captured credential with a BLE login",
    )
    cloud_bind.add_argument("--pk", default=None, help="product key override")
    cloud_bind.add_argument("--dk", default=None, help="device key override")
    cloud_bind.add_argument(
        "--scan-timeout",
        type=float,
        default=3.0,
        help="advertisement scan timeout when pk/dk are needed (default: 3)",
    )
    cloud_bind.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="28695 response budget in seconds (default: 60)",
    )
    cloud_bind.set_defaults(func=modes.run_cloud_bind)

    key = subparsers.add_parser(
        "key", help="show or export stored credentials"
    )
    key_subparsers = key.add_subparsers(dest="key_action", required=True)

    key_show = key_subparsers.add_parser("show", help="show stored credentials")
    _add_common(key_show)
    key_show.add_argument("--address", default=None)
    key_show.add_argument("--device-key", default=None)
    key_show.add_argument("--key", type=_code, default=None)
    key_show.set_defaults(func=modes.run_key)

    key_export = key_subparsers.add_parser(
        "export", help="export one credential with 0600 permissions"
    )
    _add_common(key_export)
    key_export.add_argument(
        "--out",
        type=Path,
        required=True,
        help="output file path, or - for stdout",
    )
    key_export.add_argument("--address", default=None)
    key_export.add_argument("--device-key", default=None)
    key_export.add_argument("--key", type=_code, default=None)
    key_export.set_defaults(func=modes.run_key)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Parse arguments and dispatch to the selected mode."""
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if getattr(args, "verbose", False) else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    handler = getattr(args, "func", None)
    if handler is None:
        parser.print_help()
        return 2
    try:
        if inspect.iscoroutinefunction(handler):
            return asyncio.run(handler(args))
        return handler(args)
    except KeyboardInterrupt:
        print("aborted by user", file=sys.stderr)
        return 130
    except (BleToolError, CloudError, StoreError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


__all__ = ["build_parser", "main"]
