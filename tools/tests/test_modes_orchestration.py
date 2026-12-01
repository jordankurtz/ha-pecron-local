"""Mode-orchestration tests with a deterministic fake BLE client.

No hardware and no network: ``modes.run_*`` execute the real CLI parsing and
orchestration code, but ``ble.QuecClient`` is replaced by ``FakeQuecClient``,
which records every request and returns a scripted response. This pins the
order of the protocol steps (28695 bind, 28688 plaintext net config, 28757
session/v2 net config), the payloads, the reply wait budgets, status-frame
observation and the CLI error paths.
"""
import base64
import contextlib
import io
import json
from pathlib import Path
import tempfile
from typing import Any, ClassVar, Self, override
import unittest
from unittest.mock import patch

from pecron_provision import ble, cli, cloud, provision, store
from pecron_provision.ble import Response
from pecron_provision.protocol import encode_num_item
from pecron_provision.protocol.report import encode_bytes_item

ADDRESS = "AA:BB:CC:DD:EE:FF"
SSID = "MyNet"
WIFI_PASSWORD = "secret"
URL = "https://iot-api.landecia.com"
MCC = 310
RAW = bytes.fromhex("00112233445566778899aabbccddeeff")
RAW_B64 = base64.b64encode(RAW).decode("ascii")
PK = "p11vxg"
DK = "aabbccddeeff"

# Cross-fake call log for ordering assertions: ("ble"|"cloud", step).
FLOW: list[tuple[str, str]] = []


def bind_material_response(
    result: int = 0,
    *,
    encrypted_binding_code: bytes = b"EBC",
    encrypted_new_binding_secret: bytes = b"NEW",
    encrypted_old_binding_secret: bytes | None = b"OLD",
    random: bytes = b"RND",
    credential: bytes | None = None,
) -> Response:
    """Build a scripted 28695 cloud-bind reply (id2/3/4/5/10, optional id9)."""
    payload = encode_num_item(2, result)
    payload += encode_bytes_item(3, encrypted_binding_code)
    payload += encode_bytes_item(4, encrypted_new_binding_secret)
    if encrypted_old_binding_secret is not None:
        payload += encode_bytes_item(5, encrypted_old_binding_secret)
    payload += encode_bytes_item(10, random)
    if credential is not None:
        payload += encode_bytes_item(9, credential)
    return Response(cmd=28690, packet_id=1, payload=payload, raw=b"")


def bind_response(
    result: int = 0,
    credential: bytes | None = None,
    cmd: int = 28696,
) -> Response:
    """Build a scripted 28695 bind reply (id2 result, optional id9)."""
    payload = encode_num_item(2, result)
    if credential is not None:
        payload += encode_bytes_item(9, credential)
    return Response(cmd=cmd, packet_id=1, payload=payload, raw=b"")


def netconfig_response(
    credential: bytes | None = None,
    *,
    accepted: bool = True,
    cmd: int = 28690,
) -> Response:
    """Build a scripted 28688 net-config reply (id4 true / id12 false)."""
    payload = b"\x00\x21" if accepted else b"\x00\x60"
    if credential is not None:
        payload += encode_bytes_item(9, credential)
    return Response(cmd=cmd, packet_id=2, payload=payload, raw=b"")


def netconfig_v2_ok(cmd: int = 28758) -> Response:
    """Build a scripted 28757 reply carrying ``id12 == true``.

    Protocol fidelity: the net-config response check refuses the net config
    only when id12 is false; any other 28758 is a success. The old scripted
    ``id2 == 0`` no longer decides anything (28688 requires id4 true).
    """
    return Response(cmd=cmd, packet_id=3, payload=bytes.fromhex("0061"), raw=b"")


def status_frame(status: int, error: int | None = None) -> Response:
    """Build a scripted 28692 status push frame."""
    payload = encode_num_item(10, status)
    if error is not None:
        payload += encode_num_item(11, error)
    return Response(cmd=28692, packet_id=0, payload=payload, raw=b"")


class FakeQuecClient:
    """Deterministic stand-in for ``ble.QuecClient`` with a reply script.

    The script is class-level so tests can arm it *before* the CLI
    constructs the client inside ``cli.main``; each instance copies it and
    the captured instance is returned by ``ModeCliCase.run_cli``.
    """

    instances: ClassVar[list[FakeQuecClient]] = []
    script_replies: ClassVar[dict[int, list[Response]]] = {}
    script_status_frames: ClassVar[list[Response]] = []
    script_telemetry: ClassVar[dict[str, Any]] = {}
    script_write_enum_reply: ClassVar[Response | None] = None

    @classmethod
    def reset_script(cls) -> None:
        """Drop every scripted reply/observation."""
        cls.instances.clear()
        cls.script_replies = {}
        cls.script_status_frames = []
        cls.script_telemetry = {}
        cls.script_write_enum_reply = None
        FLOW.clear()

    def __init__(
        self,
        address: str,
        *,
        connect_timeout: float = 30.0,
        log: object = None,
    ) -> None:
        """Record the constructor call and copy the armed script."""
        self.address = address
        self.connect_timeout = connect_timeout
        del log
        self.calls: list[dict[str, Any]] = []
        self.logins: list[bytes] = []
        self.replies = {
            cmd: list(responses)
            for cmd, responses in FakeQuecClient.script_replies.items()
        }
        self.status_frames = list(FakeQuecClient.script_status_frames)
        self.telemetry = dict(FakeQuecClient.script_telemetry)
        self.write_enum_reply = FakeQuecClient.script_write_enum_reply
        FakeQuecClient.instances.append(self)

    async def __aenter__(self) -> Self:
        """Enter the session (the fake connects instantly)."""
        return self

    async def __aexit__(self, *_exc_info: object) -> None:
        """Leave the session (nothing to release)."""
        return

    async def login(self, binding_code: bytes, timeout: float = 5.0) -> int:
        """Record the credential and always succeed."""
        del timeout
        self.logins.append(binding_code)
        FLOW.append(("ble", "login"))
        return 0

    async def request(
        self,
        cmd: int,
        payload: bytes = b"",
        *,
        timeout: float,
        accept_cmds: object = None,
        encrypted: bool | None = None,
        observe: object = None,
    ) -> Response:
        """Record the request, emit status frames and return the next reply."""
        self.calls.append(
            {
                "cmd": cmd,
                "payload": payload,
                "timeout": timeout,
                "accept_cmds": accept_cmds,
                "encrypted": encrypted,
            }
        )
        FLOW.append(("ble", f"request:{cmd}"))
        for frame in self.status_frames:
            if callable(observe):
                observe(frame)
        queue = self.replies.get(cmd)
        if not queue:
            raise ble.BleTimeoutError(
                f"scripted timeout for cmd {cmd} (pktID n/a) within {timeout:g}s"
            )
        return queue.pop(0)

    async def read_telemetry(
        self,
        dp_ids: object = None,
        *,
        window: float = 12.0,
        silence: float = 1.0,
    ) -> dict[str, Any]:
        """Record the poll and return the scripted telemetry."""
        del window, silence
        self.calls.append({"cmd": "read_telemetry", "dp_ids": dp_ids})
        return dict(self.telemetry)

    async def write_enum(
        self, dp_id: int, value: int, *, timeout: float = 5.0
    ) -> Response:
        """Record the enum write and return the scripted result frame."""
        self.calls.append(
            {"cmd": "write_enum", "dp": dp_id, "value": value, "timeout": timeout}
        )
        if self.write_enum_reply is None:
            raise AssertionError("no scripted write_enum reply")
        return self.write_enum_reply


class FakeCloudClient:
    """Deterministic stand-in for ``cloud.CloudClient`` with a reply script.

    ``responses`` maps method name → return value or Exception to raise;
    every call is recorded in ``instances[-1].calls`` and appended to the
    shared ``FLOW`` log so ordering against the BLE fake can be asserted.
    """

    instances: ClassVar[list[FakeCloudClient]] = []
    responses: ClassVar[dict[str, Any]] = {}

    @classmethod
    def reset_script(cls) -> None:
        """Drop every instance and scripted cloud response."""
        cls.instances.clear()
        cls.responses = {}

    def __init__(
        self,
        region_key: str = "na",
        *,
        language: str | None = None,
        timeout_s: float = 15.0,
    ) -> None:
        """Record the constructor and capture the class-level script."""
        self.region_key = region_key
        self.language = language
        self.timeout_s = timeout_s
        self.calls: list[dict[str, Any]] = []
        self.script = dict(FakeCloudClient.responses)
        FakeCloudClient.instances.append(self)

    async def __aenter__(self) -> Self:
        """Enter the session."""
        return self

    async def __aexit__(self, *_exc_info: object) -> None:
        """Leave the session."""

    def _answer(self, name: str, default: Any, **kwargs: Any) -> Any:
        self.calls.append({"method": name, **kwargs})
        FLOW.append(("cloud", name))
        answer = self.script.get(name, default)
        if isinstance(answer, Exception):
            raise answer
        return answer

    async def login(self, email: str, password: str) -> dict:
        """Return a scripted token (password recorded for leak assertions)."""
        return self._answer(
            "login",
            {"token": "t0k", "uid": 7, "expires_at": 0.0},
            email=email,
            password=password,
        )

    async def check_email_register(self, email: str) -> bool:
        """Return the scripted already-registered flag (default False)."""
        return self._answer("check_email_register", False, email=email)

    async def send_register_email_code(self, email: str) -> dict:
        """Return the scripted send-code reply (default code 200)."""
        return self._answer("send_register_email_code", {"code": 200}, email=email)

    async def register_by_email(
        self, email: str, code: str, password: str, **kwargs: Any
    ) -> dict:
        """Record the registration call (password kept for leak assertions)."""
        return self._answer(
            "register_by_email",
            {"code": 200},
            email=email,
            code=code,
            password=password,
            **kwargs,
        )

    async def batch_get_pure_bt_reset_credentials(
        self, token: str, devices: list[tuple[str, str]]
    ) -> dict:
        """Return the scripted reset-credential reply."""
        return self._answer(
            "batch_get_pure_bt_reset_credentials",
            {"success": [], "fail": []},
            token=token,
            devices=devices,
        )

    async def bind_device_by_pure_bt(self, token: str, **kwargs: Any) -> dict:
        """Return the scripted PureBt bind reply (empty data by default)."""
        return self._answer("bind_device_by_pure_bt", {}, token=token, **kwargs)

    async def bind_device_by_near_field(self, token: str, **kwargs: Any) -> dict:
        """Return the scripted NearField reply (authKey by default)."""
        return self._answer(
            "bind_device_by_near_field", {"authKey": RAW_B64}, token=token, **kwargs
        )

    async def fetch_device_info(
        self, token: str, product_key: str, device_key: str
    ) -> dict:
        """Return the scripted deviceInfo record (empty by default)."""
        return self._answer(
            "fetch_device_info",
            {},
            token=token,
            product_key=product_key,
            device_key=device_key,
        )


class ModeCliCase(unittest.TestCase):
    """Base case that runs the CLI against a scripted fake BLE client."""

    @override
    def setUp(self) -> None:
        """Provide a temporary store and a clean fake registry."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        FakeQuecClient.reset_script()
        FakeCloudClient.reset_script()

    def run_cli(self, argv: list[str]) -> tuple[int, str, str, FakeQuecClient | None]:
        """Run ``cli.main`` with the fake client and capture its streams."""
        out, err = io.StringIO(), io.StringIO()
        with (
            patch.object(ble, "QuecClient", FakeQuecClient),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = cli.main(argv)
        client = FakeQuecClient.instances[-1] if FakeQuecClient.instances else None
        return code, out.getvalue(), err.getvalue(), client

    def run_cli_with_cloud(
        self, argv: list[str]
    ) -> tuple[int, str, str, FakeQuecClient | None, FakeCloudClient | None]:
        """Run ``cli.main`` with both fake BLE and fake cloud clients."""
        out, err = io.StringIO(), io.StringIO()
        with (
            patch.object(ble, "QuecClient", FakeQuecClient),
            patch.object(cloud, "CloudClient", FakeCloudClient),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = cli.main(argv)
        client = FakeQuecClient.instances[-1] if FakeQuecClient.instances else None
        cloud_client = (
            FakeCloudClient.instances[-1] if FakeCloudClient.instances else None
        )
        return code, out.getvalue(), err.getvalue(), client, cloud_client

    def bind_argv(self, *extra: str) -> list[str]:
        """Build a ``bind`` argv with address and JSON output."""
        return ["bind", "--address", ADDRESS, "--json", *extra]


class BindOrchestration(ModeCliCase):
    """``bind`` modes choose the right payloads and capture credentials."""

    def test_ble_only_sends_28695_and_masks_the_captured_credential(self) -> None:
        """ble-only: one 28695 request, masked id9 capture, no store writes."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_response(0, RAW)
        ]
        code, out, err, client = self.run_cli(
            self.bind_argv("--mode", "ble-only", "--no-store")
        )
        assert code == 0, err
        assert client is not None
        assert len(client.calls) == 1
        call = client.calls[0]
        assert call["cmd"] == provision.CMD_BIND
        assert call["payload"] == provision.build_bind_plain()
        assert call["accept_cmds"] == provision.CMD_BIND_RESP
        assert call["timeout"] == 60.0
        document = json.loads(out)
        assert document["bind"] == {"result": 0, "accepted": True}
        assert document["credential"]["binding_code_b64"] == provision.mask_secret(
            RAW_B64
        )
        assert RAW_B64 not in out

    def test_reveal_prints_the_full_credential(self) -> None:
        """``--reveal`` is the explicit opt-in to the full base64 key."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_response(0, RAW)
        ]
        code, out, err, _ = self.run_cli(
            self.bind_argv("--mode", "ble-only", "--no-store", "--reveal")
        )
        assert code == 0, err
        document = json.loads(out)
        assert document["credential"]["binding_code_b64"] == RAW_B64
        assert document["credential"]["binding_code_b64_revealed"] == RAW_B64

    def test_legacy_and_v2_bind_payloads_are_selected_by_flags(self) -> None:
        """``--legacy-code`` sends id3; ``--reset-code`` sends id7."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [bind_response(0)]
        code, _, err, client = self.run_cli(
            self.bind_argv(
                "--mode", "ble-only", "--no-store", "--legacy-code", f"hex:{RAW.hex()}"
            )
        )
        assert code == 0, err
        assert client is not None
        assert client.calls[0]["payload"] == provision.build_bind_legacy(RAW)
        FakeQuecClient.script_replies[provision.CMD_BIND] = [bind_response(0)]
        code, _, err, client = self.run_cli(
            self.bind_argv(
                "--mode", "ble-only", "--no-store", "--reset-code", f"hex:{RAW.hex()}"
            )
        )
        assert code == 0, err
        assert client is not None
        assert client.calls[0]["payload"] == provision.build_bind_v2(RAW)

    def test_missing_id9_reports_the_cloud_only_outcome(self) -> None:
        """A successful bind without id9 has no credential to capture."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [bind_response(0)]
        code, out, err, _ = self.run_cli(
            ["bind", "--address", ADDRESS, "--mode", "ble-only", "--no-store"]
        )
        assert code == 0, err
        assert "no plaintext credential (id9)" in out

    def test_verify_login_authenticates_with_the_captured_credential(self) -> None:
        """``--verify-login`` reuses id9 as the login key after binding."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_response(0, RAW)
        ]
        code, out, err, client = self.run_cli(
            self.bind_argv("--mode", "ble-only", "--no-store", "--verify-login")
        )
        assert code == 0, err
        assert client is not None
        assert client.logins == [RAW]
        assert json.loads(out)["verify_login"] == "ok"

    def test_bind_then_wifi_sends_28695_then_encrypted_28757(self) -> None:
        """bind-then-wifi = provisioning mode 2: bind, then 28757 (never 28688).

        Evidence: the bind-then-net-config flow calls the device binding
        step, then the net-config step, which always sends 28757 (the v1
        builder or the v2 field order). The bind's id9 credential logs the
        session in, so the net config rides the encrypted session (id5)
        rather than the v2 cipher.
        """
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_response(0, RAW)
        ]
        FakeQuecClient.script_replies[provision.CMD_NETCONFIG_V2] = [
            netconfig_v2_ok()
        ]
        code, out, err, client = self.run_cli(
            self.bind_argv(
                "--mode",
                "bind-then-wifi",
                "--ssid",
                SSID,
                "--password",
                WIFI_PASSWORD,
                "--store",
                str(self.tmp / "credentials.json"),
            )
        )
        assert code == 0, err
        assert client is not None
        assert client.logins == [RAW]
        assert [call["cmd"] for call in client.calls] == [
            provision.CMD_BIND,
            provision.CMD_NETCONFIG_V2,
        ]
        netconfig = client.calls[1]
        assert netconfig["payload"] == provision.build_netconfig_28757(
            SSID, WIFI_PASSWORD, MCC, URL
        )
        assert netconfig["encrypted"] is True
        assert netconfig["timeout"] == 60.0
        assert netconfig["accept_cmds"] == {provision.CMD_NETCONFIG_V2_RESP}
        document = json.loads(out)
        assert document["netconfig"] == {"accepted": True, "refused": False}
        stored = store.load_entries(self.tmp / "credentials.json")
        assert stored[0]["binding_code_b64"] == RAW_B64

    def test_bind_then_wifi_without_id9_uses_the_v2_cipher(self) -> None:
        """No id9 and no --key: 28757 falls back to the public-key cipher."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [bind_response(0)]
        FakeQuecClient.script_replies[provision.CMD_NETCONFIG_V2] = [
            netconfig_v2_ok()
        ]
        code, _, err, client = self.run_cli(
            self.bind_argv(
                "--mode",
                "bind-then-wifi",
                "--ssid",
                SSID,
                "--password",
                WIFI_PASSWORD,
                "--pk",
                PK,
                "--dk",
                DK,
                "--no-store",
            )
        )
        assert code == 0, err
        assert client is not None
        assert client.logins == []
        call = client.calls[1]
        assert call["cmd"] == provision.CMD_NETCONFIG_V2
        assert call["encrypted"] is False
        assert call["payload"] == provision.build_netconfig_28757_v2enc(
            SSID, PK, DK, WIFI_PASSWORD, MCC, URL
        )

    def test_wifi_then_bind_sends_28688_then_28695(self) -> None:
        """wifi-then-bind: net config first, then bind."""
        FakeQuecClient.script_replies[provision.CMD_NETCONFIG] = [
            netconfig_response(RAW)
        ]
        FakeQuecClient.script_replies[provision.CMD_BIND] = [bind_response(0)]
        code, _, err, client = self.run_cli(
            self.bind_argv(
                "--mode",
                "wifi-then-bind",
                "--ssid",
                SSID,
                "--password",
                WIFI_PASSWORD,
                "--no-store",
            )
        )
        assert code == 0, err
        assert client is not None
        assert [call["cmd"] for call in client.calls] == [
            provision.CMD_NETCONFIG,
            provision.CMD_BIND,
        ]

    def test_wifi_then_bind_aborts_when_netconfig_is_refused(self) -> None:
        """A refused 28688 (id12 == false) stops before the bind step."""
        FakeQuecClient.script_replies[provision.CMD_NETCONFIG] = [
            netconfig_response(None, accepted=False)
        ]
        code, out, err, client = self.run_cli(
            [
                "bind",
                "--address",
                ADDRESS,
                "--mode",
                "wifi-then-bind",
                "--ssid",
                SSID,
                "--password",
                WIFI_PASSWORD,
                "--no-store",
            ]
        )
        assert code == 1, err
        assert "wifi-then-bind aborted" in out
        assert client is not None
        assert [call["cmd"] for call in client.calls] == [provision.CMD_NETCONFIG]

    def test_status_frames_are_observed_during_waits(self) -> None:
        """28692 pushes are rendered while a bind response is awaited."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [bind_response(0)]
        FakeQuecClient.script_status_frames = [
            status_frame(16),
            status_frame(32),
            status_frame(0xFFFE),
        ]
        code, out, err, _ = self.run_cli(
            ["bind", "--address", ADDRESS, "--mode", "ble-only", "--no-store"]
        )
        assert code == 0, err
        assert "device status: scanning (error: none)" in out
        assert "device status: connecting (error: none)" in out
        assert "device status: success (error: none)" in out


class SecretRedaction(ModeCliCase):
    """Credential material never reaches stdout/stderr without --reveal.

    Regression for the pre-fix behavior where the field-debug lines and
    the materials summary rendered the raw id9 bytes (hex or UTF-8) even
    in masked mode, defeating the README's masking promise. Every path is
    run with ``--verbose`` so the debug logging configuration is active
    too.
    """

    def assert_no_secret(self, text: str) -> None:
        """Assert neither credential encoding appears anywhere in ``text``."""
        assert RAW.hex() not in text
        assert RAW_B64 not in text

    def test_bind_text_output_masks_id9_even_with_verbose(self) -> None:
        """ble-only text output masks the credential and its debug lines."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_response(0, RAW)
        ]
        code, out, err, _ = self.run_cli(
            [
                "bind",
                "--address",
                ADDRESS,
                "--mode",
                "ble-only",
                "--no-store",
                "--verbose",
            ]
        )
        assert code == 0, err
        self.assert_no_secret(out + err)
        assert "credential captured (bind/wifi response id9)" in out
        assert "bytes masked" in out

    def test_bind_material_fields_are_masked_too(self) -> None:
        """id3/id4/id5/id10 material is masked alongside id9."""
        payload = (
            encode_num_item(2, 0)
            + encode_bytes_item(9, RAW)
            + encode_bytes_item(3, b"material-bytes")
        )
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            Response(cmd=28696, packet_id=1, payload=payload, raw=b"")
        ]
        code, out, err, _ = self.run_cli(
            [
                "bind",
                "--address",
                ADDRESS,
                "--mode",
                "ble-only",
                "--no-store",
                "--verbose",
            ]
        )
        assert code == 0, err
        self.assert_no_secret(out + err)
        assert "material-bytes" not in out

    def test_wifi_text_output_masks_id9_even_with_verbose(self) -> None:
        """28688 text output masks the credential and its debug lines."""
        FakeQuecClient.script_replies[provision.CMD_NETCONFIG] = [
            netconfig_response(RAW)
        ]
        code, out, err, _ = self.run_cli(
            [
                "wifi",
                "--address",
                ADDRESS,
                "--ssid",
                SSID,
                "--password",
                WIFI_PASSWORD,
                "--mode",
                "28688",
                "--no-store",
                "--verbose",
            ]
        )
        assert code == 0, err
        self.assert_no_secret(out + err)
        assert "credential captured (28688/28757 response id9)" in out

    def test_unbind_output_masks_id9_and_leaves_no_raw_field_dump(self) -> None:
        """Unbind's response debug lines hide the id9 BYTES value."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_response(0, RAW)
        ]
        code, out, err, _ = self.run_cli(
            [
                "unbind",
                "--address",
                ADDRESS,
                "--init",
                "--no-store",
                "--verbose",
            ]
        )
        assert code == 0, err
        self.assert_no_secret(out + err)
        assert "unbind request: {id1:2, id6:2} (init flag=True)" in out
        assert "bytes masked" in out

    def test_reset_output_masks_id9(self) -> None:
        """Reset's response debug lines hide the id9 BYTES value."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_response(0, RAW)
        ]
        code, out, err, _ = self.run_cli(
            [
                "reset",
                "--address",
                ADDRESS,
                "--certificate",
                "hex:43455254",
                "--no-store",
                "--verbose",
            ]
        )
        assert code == 0, err
        self.assert_no_secret(out + err)
        assert "bytes masked" in out

    def test_reveal_is_the_only_way_the_debug_line_shows_bytes(self) -> None:
        """``--reveal`` explicitly renders the raw field values."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_response(0, RAW)
        ]
        code, out, err, _ = self.run_cli(
            [
                "bind",
                "--address",
                ADDRESS,
                "--mode",
                "ble-only",
                "--no-store",
                "--reveal",
            ]
        )
        assert code == 0, err
        assert RAW_B64 in out
        assert f"id=9 type=BYTES value={RAW.hex()}" in out


class WifiOrchestration(ModeCliCase):
    """``wifi`` modes implement 28688, encrypted 28757 and v2 28757."""

    def test_28688_netconfig_only(self) -> None:
        """Wifi --mode 28688: one plaintext request, id9 captured."""
        FakeQuecClient.script_replies[provision.CMD_NETCONFIG] = [
            netconfig_response(RAW)
        ]
        code, out, err, client = self.run_cli(
            [
                "wifi",
                "--address",
                ADDRESS,
                "--ssid",
                SSID,
                "--password",
                WIFI_PASSWORD,
                "--mode",
                "28688",
                "--no-store",
                "--json",
            ]
        )
        assert code == 0, err
        assert client is not None
        assert client.calls[0]["payload"] == provision.build_netconfig_28688(
            SSID, WIFI_PASSWORD, 120, URL, MCC
        )
        assert client.calls[0]["timeout"] == 120.0
        document = json.loads(out)
        assert document["credential"]["binding_code_b64"] == provision.mask_secret(
            RAW_B64
        )

    def test_28757_with_key_logs_in_then_sends_encrypted_payload(self) -> None:
        """Wifi --mode 28757 --key: login first, then an encrypted request."""
        FakeQuecClient.script_replies[provision.CMD_NETCONFIG_V2] = [
            netconfig_v2_ok()
        ]
        code, _, err, client = self.run_cli(
            [
                "wifi",
                "--address",
                ADDRESS,
                "--ssid",
                SSID,
                "--password",
                WIFI_PASSWORD,
                "--mode",
                "28757",
                "--key",
                f"hex:{RAW.hex()}",
                "--no-store",
                "--json",
            ]
        )
        assert code == 0, err
        assert client is not None
        assert client.logins == [RAW]
        call = client.calls[0]
        assert call["cmd"] == provision.CMD_NETCONFIG_V2
        assert call["payload"] == provision.build_netconfig_28757(
            SSID, WIFI_PASSWORD, MCC, URL
        )
        assert call["encrypted"] is True
        assert call["timeout"] == 60.0
        assert call["accept_cmds"] == {provision.CMD_NETCONFIG_V2_RESP}

    def test_28757_v2enc_without_key_uses_the_public_advert_keys(self) -> None:
        """Wifi --mode 28757 without --key: no login, v2 id13 cipher."""
        FakeQuecClient.script_replies[provision.CMD_NETCONFIG_V2] = [
            netconfig_v2_ok()
        ]
        code, _, err, client = self.run_cli(
            [
                "wifi",
                "--address",
                ADDRESS,
                "--ssid",
                SSID,
                "--password",
                WIFI_PASSWORD,
                "--mode",
                "28757",
                "--pk",
                PK,
                "--dk",
                DK,
                "--no-store",
                "--json",
            ]
        )
        assert code == 0, err
        assert client is not None
        assert client.logins == []
        call = client.calls[0]
        assert call["encrypted"] is False
        assert call["payload"] == provision.build_netconfig_28757_v2enc(
            SSID, PK, DK, WIFI_PASSWORD, MCC, URL
        )

    def test_refused_28758_returns_failure(self) -> None:
        """A 28758 with id12 == false exits 1."""
        FakeQuecClient.script_replies[provision.CMD_NETCONFIG_V2] = [
            Response(
                cmd=provision.CMD_NETCONFIG_V2_RESP,
                packet_id=3,
                payload=b"\x00\x60",
                raw=b"",
            )
        ]
        code, _, err, _ = self.run_cli(
            [
                "wifi",
                "--address",
                ADDRESS,
                "--ssid",
                SSID,
                "--password",
                WIFI_PASSWORD,
                "--mode",
                "28757",
                "--key",
                f"hex:{RAW.hex()}",
                "--no-store",
                "--json",
            ]
        )
        assert code == 1, err

    def test_status_transitions_include_wrong_password_failure(self) -> None:
        """The 28692 fail status and 259 error render as named labels."""
        FakeQuecClient.script_replies[provision.CMD_NETCONFIG] = [
            netconfig_response(RAW)
        ]
        FakeQuecClient.script_status_frames = [
            status_frame(16),
            status_frame(32),
            status_frame(48),
            status_frame(0xFFFF, 259),
            status_frame(0xFFFE),
        ]
        code, out, err, _ = self.run_cli(
            [
                "wifi",
                "--address",
                ADDRESS,
                "--ssid",
                SSID,
                "--password",
                WIFI_PASSWORD,
                "--no-store",
            ]
        )
        assert code == 0, err
        assert "device status: cloud authing (error: none)" in out
        assert "device status: fail (error: wrong password)" in out
        assert "device status: success (error: none)" in out

    def test_timeout_error_is_reported_and_exits_nonzero(self) -> None:
        """A missing response becomes a CLI error, never a crash."""
        code, _, err, _ = self.run_cli(
            [
                "wifi",
                "--address",
                ADDRESS,
                "--ssid",
                SSID,
                "--password",
                WIFI_PASSWORD,
                "--no-store",
            ]
        )
        assert code == 1
        assert "error:" in err
        assert "scripted timeout" in err


class DestructiveAndWriteOrchestration(ModeCliCase):
    """unbind/reset/enum-write payloads and their success codes."""

    def test_unbind_default_sends_the_non_init_flag(self) -> None:
        """``unbind`` (no flag) sends the protocol's non-init ``{id1:2, id6:1}``."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [bind_response(0)]
        code, out, err, client = self.run_cli(
            ["unbind", "--address", ADDRESS, "--no-store", "--json"]
        )
        assert code == 0, err
        assert client is not None
        assert client.calls[0]["cmd"] == provision.CMD_BIND
        assert client.calls[0]["payload"] == provision.build_unbind(False)
        assert client.calls[0]["timeout"] == 30.0
        document = json.loads(out)
        assert document["accepted"] is True
        assert document["is_init"] is False
        assert document["id6"] == 1

    def test_unbind_init_sends_the_is_init_flag(self) -> None:
        """``unbind --init`` sends ``{id1:2, id6:2}`` (protocol init flag=true)."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [bind_response(0)]
        code, out, err, client = self.run_cli(
            ["unbind", "--address", ADDRESS, "--init", "--no-store", "--json"]
        )
        assert code == 0, err
        assert client is not None
        assert client.calls[0]["payload"] == provision.build_unbind(True)
        document = json.loads(out)
        assert document["is_init"] is True
        assert document["id6"] == 2

    def test_reset_sends_the_certificate_as_id7(self) -> None:
        """``reset --certificate hex:...`` sends ``{id1:3, id7:cert}``."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [bind_response(0)]
        code, _, err, client = self.run_cli(
            [
                "reset",
                "--address",
                ADDRESS,
                "--certificate",
                "hex:43455254",
                "--no-store",
                "--json",
            ]
        )
        assert code == 0, err
        assert client is not None
        assert client.calls[0]["payload"] == provision.build_reset(b"CERT")

    def test_enum_write_accepts_the_protocol_success_shape(self) -> None:
        """A single NUM id1 == 0 from 28726 is an accepted write."""
        FakeQuecClient.script_write_enum_reply = Response(
            cmd=28726, packet_id=4, payload=bytes.fromhex("000a0000"), raw=b""
        )
        FakeQuecClient.script_telemetry = {"battery_indicator_us": 3}
        code, out, err, client = self.run_cli(
            [
                "enum-write",
                "--dp",
                "89",
                "--value",
                "3",
                "--address",
                ADDRESS,
                "--key",
                f"hex:{RAW.hex()}",
                "--read-back",
                "--no-store",
                "--json",
            ]
        )
        assert code == 0, err
        assert client is not None
        assert client.logins == [RAW]
        write = next(c for c in client.calls if c["cmd"] == "write_enum")
        assert write["dp"] == 89
        assert write["value"] == 3
        assert write["timeout"] == 5.0
        document = json.loads(out)
        assert document["accepted"] is True
        assert document["read_back"] == {"battery_indicator_us": 3}

    def test_enum_write_rejects_any_other_28726_shape(self) -> None:
        """A non-success 28726 payload exits 1."""
        FakeQuecClient.script_write_enum_reply = Response(
            cmd=28726, packet_id=4, payload=bytes.fromhex("000a0001"), raw=b""
        )
        code, out, err, _ = self.run_cli(
            [
                "enum-write",
                "--dp",
                "89",
                "--value",
                "3",
                "--address",
                ADDRESS,
                "--key",
                f"hex:{RAW.hex()}",
                "--no-store",
                "--json",
            ]
        )
        assert code == 1, err
        assert json.loads(out)["accepted"] is False


class RegisterOrchestration(ModeCliCase):
    """``register`` checks/sends/registers and never leaks the password."""

    EMAIL = "user@example.com"
    PASSWORD = "hunter2"

    def register_argv(self, *extra: str) -> list[str]:
        """Build the explicit-consent register argv."""
        return [
            "register",
            "--email",
            self.EMAIL,
            "--password",
            self.PASSWORD,
            "--accept-terms",
            *extra,
        ]

    def test_without_code_checks_then_sends_the_email_code(self) -> None:
        """Check → send (protocol order); password never printed."""
        FakeCloudClient.responses["check_email_register"] = False
        code, out, err, _, cloud_client = self.run_cli_with_cloud(
            self.register_argv()
        )
        assert code == 0, err
        assert cloud_client is not None
        assert [call["method"] for call in cloud_client.calls] == [
            "check_email_register",
            "send_register_email_code",
        ]
        assert "verification code sent" in out
        assert self.PASSWORD not in out + err
        assert "--code" in out

    def test_already_registered_aborts_before_sending(self) -> None:
        """A True check result refuses to register and sends nothing."""
        FakeCloudClient.responses["check_email_register"] = True
        code, out, err, _, cloud_client = self.run_cli_with_cloud(
            self.register_argv()
        )
        assert code == 1, err
        assert cloud_client is not None
        assert [call["method"] for call in cloud_client.calls] == [
            "check_email_register"
        ]
        assert "already registered" in out

    def test_code_path_registers_with_all_inputs(self) -> None:
        """With --code the tool posts emailPwdRegister directly."""
        code, out, err, _, cloud_client = self.run_cli_with_cloud(
            self.register_argv("--code", "123456")
        )
        assert code == 0, err
        assert cloud_client is not None
        call = cloud_client.calls[0]
        assert call["method"] == "register_by_email"
        assert call["email"] == self.EMAIL
        assert call["code"] == "123456"
        assert call["password"] == self.PASSWORD
        assert self.PASSWORD not in out + err

    def test_optional_ids_are_forwarded(self) -> None:
        """--nationality/--lang/--timezone reach the client call."""
        _, _, err, _, cloud_client = self.run_cli_with_cloud(
            self.register_argv(
                "--code",
                "123456",
                "--nationality",
                "44",
                "--lang",
                "2",
                "--timezone",
                "8",
            )
        )
        assert err == ""
        assert cloud_client is not None
        call = cloud_client.calls[0]
        assert call["nationality"] == 44
        assert call["lang"] == 2
        assert call["timezone"] == 8

    def test_wrong_code_error_is_reported_without_the_password(self) -> None:
        """A vendor rejection exits 1 and never echoes the password."""
        FakeCloudClient.responses["register_by_email"] = cloud.CloudRegisterError(
            "emailPwdRegister failed (code 1003): bad code"
        )
        code, out, err, _, _ = self.run_cli_with_cloud(
            self.register_argv("--code", "000000")
        )
        assert code == 1
        assert "error:" in err
        assert "1003" in err
        assert self.PASSWORD not in out + err

    def test_network_error_is_reported(self) -> None:
        """A sendEmail transport failure exits 1 with a clear error."""
        FakeCloudClient.responses["send_register_email_code"] = (
            cloud.CloudRegisterError("sendEmail failed: dns")
        )
        code, _, err, _, _ = self.run_cli_with_cloud(self.register_argv())
        assert code == 1
        assert "dns" in err

    def test_accept_terms_is_required(self) -> None:
        """Without --accept-terms nothing is sent."""
        argv = [
            "register",
            "--email",
            self.EMAIL,
            "--password",
            self.PASSWORD,
        ]
        code, _, err, _, cloud_client = self.run_cli_with_cloud(argv)
        assert code == 1
        assert "accept-terms" in err
        assert cloud_client is None

    def test_store_account_is_explicit_and_0600(self) -> None:
        """--store-account writes the password with 0600; default does not."""
        FakeCloudClient.responses["check_email_register"] = False
        account = self.tmp / "account.json"
        code, out, err, _, _ = self.run_cli_with_cloud(
            self.register_argv("--store-account", str(account))
        )
        assert code == 0, err
        assert account.exists()
        assert (account.stat().st_mode & 0o777) == 0o600
        document = json.loads(account.read_text(encoding="utf-8"))
        assert document["email"] == self.EMAIL
        assert document["password"] == self.PASSWORD
        assert self.PASSWORD not in out + err

    def test_default_does_not_store_the_password(self) -> None:
        """Without --store-account no account file appears."""
        FakeCloudClient.responses["check_email_register"] = False
        account = self.tmp / "account.json"
        self.run_cli_with_cloud(self.register_argv())
        assert not account.exists()
        assert "NOT stored" in self.run_cli_with_cloud(self.register_argv())[1]


    def test_consent_versions_must_be_paired(self) -> None:
        """Only one consent version is a usage error, not a silent V1."""
        argv = self.register_argv(
            "--code", "123456", "--privacy-version", "2024-01"
        )
        code, _, err, _, cloud_client = self.run_cli_with_cloud(argv)
        assert code == 1
        assert "service-version" in err
        assert cloud_client is None


class CloudBindOrchestration(ModeCliCase):
    """``cloud-bind`` ordering, material mapping and credential export.

    The fake BLE and fake cloud clients share ``FLOW`` so the tests can
    assert the protocol's step order: reset-credential fetch (V3 only) before
    the 28695 request, and the cloud bind after it.
    """

    EMAIL = "user@example.com"
    PASSWORD = "hunter2"

    def cloud_argv(self, *extra: str) -> list[str]:
        """Build a cloud-bind argv that skips the advertisement scan."""
        return [
            "cloud-bind",
            "--address",
            ADDRESS,
            "--variant",
            "pure-bt",
            "--email",
            self.EMAIL,
            "--password",
            self.PASSWORD,
            "--pk",
            PK,
            "--dk",
            DK,
            "--no-store",
            "--json",
            *extra,
        ]

    def test_pure_bt_binds_then_fetches_device_info_credential(self) -> None:
        """28695 → deviceBindingByPureBt → deviceInfo.bindingCode capture."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response()
        ]
        FakeCloudClient.responses["fetch_device_info"] = {
            "bindingCode": RAW_B64
        }
        code, out, err, ble_client, cloud_client = self.run_cli_with_cloud(
            self.cloud_argv()
        )
        assert code == 0, err
        assert ble_client is not None
        assert cloud_client is not None
        expected_flow = [
            ("cloud", "login"),
            ("ble", f"request:{provision.CMD_BIND}"),
            ("cloud", "bind_device_by_pure_bt"),
            ("cloud", "fetch_device_info"),
        ]
        assert expected_flow == FLOW
        bind = cloud_client.calls[1]
        assert bind["product_key"] == PK
        assert bind["device_key"] == DK
        assert bind["encrypted_binding_code"] == "EBC"
        assert bind["encrypted_new_binding_secret"] == "NEW"
        assert bind["encrypted_old_binding_secret"] == "OLD"
        assert bind["random"] == "RND"
        assert bind["device_name"] is None
        assert bind["capabilities_bitmask"] == 0
        assert ble_client.calls[0]["payload"] == provision.build_bind_plain()
        document = json.loads(out)
        assert document["credential"]["binding_code_b64"] == provision.mask_secret(
            RAW_B64
        )
        assert RAW_B64 not in out

    def test_pure_bt_prefers_the_cloud_binding_code_over_id9(self) -> None:
        """After a successful cloud bind the cloud record wins over id9."""
        other = bytes.fromhex("ffeeddccbbaa99887766554433221100")
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response(credential=other)
        ]
        FakeCloudClient.responses["fetch_device_info"] = {"bindingCode": RAW_B64}
        code, out, err, _, cloud_client = self.run_cli_with_cloud(
            self.cloud_argv()
        )
        assert code == 0, err
        assert cloud_client is not None
        assert [call["method"] for call in cloud_client.calls] == [
            "login",
            "bind_device_by_pure_bt",
            "fetch_device_info",
        ]
        document = json.loads(out)
        assert document["credential"]["source"] == "cloud deviceInfo.bindingCode"
        assert document["credential"]["binding_code_b64"] == provision.mask_secret(
            RAW_B64
        )
        assert base64.b64encode(other).decode() not in out

    def test_pure_bt_forwards_device_name_and_capabilities(self) -> None:
        """--device-name/--capabilities reach the cloud bind call."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response(credential=RAW)
        ]
        _, _, err, _, cloud_client = self.run_cli_with_cloud(
            self.cloud_argv(
                "--device-name", "My Station", "--capabilities", "5"
            )
        )
        assert err == ""
        assert cloud_client is not None
        bind = cloud_client.calls[1]
        assert bind["device_name"] == "My Station"
        assert bind["capabilities_bitmask"] == 5

    def test_near_field_fetches_reset_code_before_the_28695(self) -> None:
        """V3 order: reset credential → 28695(id7) → deviceBindingByNearField."""
        FakeCloudClient.responses["batch_get_pure_bt_reset_credentials"] = {
            "success": [
                {"pk": PK, "dk": DK, "resetCredentials": "RESETCODE", "msg": None}
            ],
            "fail": [],
        }
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response()
        ]
        code, out, err, ble_client, cloud_client = self.run_cli_with_cloud(
            self.cloud_argv("--variant", "near-field")
        )
        assert code == 0, err
        assert ble_client is not None
        assert cloud_client is not None
        expected_flow = [
            ("cloud", "login"),
            ("cloud", "batch_get_pure_bt_reset_credentials"),
            ("ble", f"request:{provision.CMD_BIND}"),
            ("cloud", "bind_device_by_near_field"),
        ]
        assert expected_flow == FLOW
        assert ble_client.calls[0]["payload"] == provision.build_bind_v2(
            b"RESETCODE"
        )
        bind = cloud_client.calls[2]
        assert bind["encrypted_binding_secret"] == "NEW"
        assert bind["random"] == "RND"
        assert "encrypted_binding_code" not in bind
        document = json.loads(out)
        assert document["credential"]["binding_code_b64"] == provision.mask_secret(
            RAW_B64
        )
        assert document["credential"]["source"] == (
            "deviceBindingByNearField authKey"
        )

    def test_near_field_no_reset_code_sends_a_plain_bind(self) -> None:
        """--no-reset-code mirrors the protocol provisioning mode==3 path."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response()
        ]
        code, _, err, ble_client, cloud_client = self.run_cli_with_cloud(
            self.cloud_argv("--variant", "near-field", "--no-reset-code")
        )
        assert code == 0, err
        assert ble_client is not None
        assert cloud_client is not None
        assert ble_client.calls[0]["payload"] == provision.build_bind_plain()
        assert "batch_get_pure_bt_reset_credentials" not in [
            call["method"] for call in cloud_client.calls
        ]

    def test_missing_reset_code_continues_with_a_plain_bind(self) -> None:
        """The reset-info fallback: no credential → plain bind, not abort."""
        FakeCloudClient.responses["batch_get_pure_bt_reset_credentials"] = {
            "success": [],
            "fail": [{"pk": PK, "dk": DK, "resetCredentials": None, "msg": "nope"}],
        }
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response()
        ]
        code, out, err, ble_client, cloud_client = self.run_cli_with_cloud(
            self.cloud_argv("--variant", "near-field")
        )
        assert code == 0, err
        assert ble_client is not None
        assert cloud_client is not None
        assert ble_client.calls[0]["payload"] == provision.build_bind_plain()
        assert json.loads(out)["reset_credentials"] is False
        assert cloud_client.calls[1]["method"] == (
            "batch_get_pure_bt_reset_credentials"
        )
        text_argv = [
            arg
            for arg in self.cloud_argv("--variant", "near-field")
            if arg != "--json"
        ]
        code, text_out, err, _, _ = self.run_cli_with_cloud(text_argv)
        assert code == 0, err
        assert "continuing with a plain bind" in text_out

    def test_reset_code_fetch_error_continues_with_a_plain_bind(self) -> None:
        """A transport/vendor failure in the fetch is non-fatal too (V1)."""
        FakeCloudClient.responses["batch_get_pure_bt_reset_credentials"] = (
            cloud.CloudBindError("batchGetPureBtResetCredentials failed: down")
        )
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response()
        ]
        code, out, err, ble_client, _ = self.run_cli_with_cloud(
            self.cloud_argv("--variant", "near-field")
        )
        assert code == 0, err
        assert ble_client is not None
        assert ble_client.calls[0]["payload"] == provision.build_bind_plain()
        assert json.loads(out)["reset_credentials"] is False

    def test_reset_code_fetch_error_aborts_with_require_reset_code(self) -> None:
        """--require-reset-code aborts on a fetch error as well."""
        FakeCloudClient.responses["batch_get_pure_bt_reset_credentials"] = (
            cloud.CloudBindError("batchGetPureBtResetCredentials failed: down")
        )
        code, _, err, ble_client, _ = self.run_cli_with_cloud(
            self.cloud_argv("--variant", "near-field", "--require-reset-code")
        )
        assert code == 1, err
        assert ble_client is not None
        assert ble_client.calls == []

    def test_pure_bt_device_info_error_falls_back_to_id9(self) -> None:
        """A failed deviceInfo fetch still lets the id9 fallback capture."""
        FakeCloudClient.responses["fetch_device_info"] = cloud.CloudBindError(
            "deviceInfo failed: down"
        )
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response(credential=RAW)
        ]
        code, out, err, _, _ = self.run_cli_with_cloud(self.cloud_argv())
        assert code == 0, err
        document = json.loads(out)
        assert document["credential"]["source"] == (
            "28695 response id9 (fallback after pure-bt bind)"
        )

    def test_require_reset_code_aborts_before_the_28695(self) -> None:
        """--require-reset-code restores the explicit abort on a miss."""
        FakeCloudClient.responses["batch_get_pure_bt_reset_credentials"] = {
            "success": [],
            "fail": [{"pk": PK, "dk": DK, "resetCredentials": None, "msg": "nope"}],
        }
        code, out, err, ble_client, _ = self.run_cli_with_cloud(
            self.cloud_argv("--variant", "near-field", "--require-reset-code")
        )
        assert code == 1, err
        assert ble_client is not None
        assert ble_client.calls == []
        assert json.loads(out)["reset_credentials"] is False

    def test_no_reset_code_is_rejected_for_pure_bt(self) -> None:
        """--no-reset-code is near-field only; pure-bt fails before any call."""
        code, _, err, _, cloud_client = self.run_cli_with_cloud(
            self.cloud_argv("--no-reset-code")
        )
        assert code == 1
        assert "near-field" in err
        assert cloud_client is None

    def test_missing_id2_aborts_before_the_cloud_bind(self) -> None:
        """The protocol rejects a 28695 reply without id2; no cloud bind follows."""
        payload = (
            encode_bytes_item(3, b"EBC")
            + encode_bytes_item(4, b"NEW")
            + encode_bytes_item(10, b"RND")
        )
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            Response(cmd=28690, packet_id=1, payload=payload, raw=b"")
        ]
        code, out, err, _, cloud_client = self.run_cli_with_cloud(
            self.cloud_argv()
        )
        assert code == 1, err
        assert cloud_client is not None
        assert [call["method"] for call in cloud_client.calls] == ["login"]
        assert json.loads(out)["bind_result"] is None

    def test_missing_id4_aborts_before_the_cloud_bind(self) -> None:
        """A 28695 reply without id4 (new secret) cannot build a cloud bind."""
        payload = (
            encode_num_item(2, 0)
            + encode_bytes_item(3, b"EBC")
            + encode_bytes_item(10, b"RND")
        )
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            Response(cmd=28690, packet_id=1, payload=payload, raw=b"")
        ]
        code, _, err, _, cloud_client = self.run_cli_with_cloud(self.cloud_argv())
        assert code == 1
        assert "encrypted_new_binding_secret" in err
        assert cloud_client is not None
        assert [call["method"] for call in cloud_client.calls] == ["login"]

    def test_near_field_missing_encrypted_binding_code_is_rejected(self) -> None:
        """the binding step requires id3 non-null for near-field too (V3)."""
        FakeCloudClient.responses["batch_get_pure_bt_reset_credentials"] = {
            "success": [
                {"pk": PK, "dk": DK, "resetCredentials": "RESETCODE"}
            ],
            "fail": [],
        }
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response(encrypted_binding_code=b"")
        ]
        code, _, err, _, cloud_client = self.run_cli_with_cloud(
            self.cloud_argv("--variant", "near-field")
        )
        assert code == 1
        assert "encrypted_binding_code" in err
        assert cloud_client is not None
        assert "bind_device_by_near_field" not in [
            call["method"] for call in cloud_client.calls
        ]

    def test_pure_bt_falls_back_to_id9_when_the_cloud_has_no_binding_code(
        self,
    ) -> None:
        """After a cloud bind, id9 is the fallback when the cloud has no code."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response(credential=RAW)
        ]
        code, out, err, _, _ = self.run_cli_with_cloud(self.cloud_argv())
        assert code == 0, err
        document = json.loads(out)
        assert document["credential"]["source"] == (
            "28695 response id9 (fallback after pure-bt bind)"
        )
        assert document["credential"]["binding_code_b64"] == provision.mask_secret(
            RAW_B64
        )

    def test_near_field_prefers_auth_key_over_id9(self) -> None:
        """Both sources present: the cloud authKey wins (protocol precedence)."""
        other = bytes.fromhex("ffeeddccbbaa99887766554433221100")
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response(credential=other)
        ]
        code, out, err, _, _ = self.run_cli_with_cloud(
            self.cloud_argv("--variant", "near-field")
        )
        assert code == 0, err
        document = json.loads(out)
        assert document["credential"]["source"] == (
            "deviceBindingByNearField authKey"
        )
        assert document["credential"]["binding_code_b64"] == provision.mask_secret(
            RAW_B64
        )
        assert base64.b64encode(other).decode() not in out

    def test_near_field_falls_back_to_id9_when_auth_key_is_unusable(self) -> None:
        """A raw 16-char authKey is not a base64 credential → id9 fallback.

        Pins the strict ``parse_binding_code`` form (base64/hex) against the
        lenient cloud-bindingCode normaliser.
        """
        FakeCloudClient.responses["bind_device_by_near_field"] = {
            "authKey": "0123456789abcdef"
        }
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response(credential=RAW)
        ]
        code, out, err, _, _ = self.run_cli_with_cloud(
            self.cloud_argv("--variant", "near-field")
        )
        assert code == 0, err
        document = json.loads(out)
        assert document["credential"]["source"] == (
            "28695 response id9 (fallback after near-field bind)"
        )
        assert document["credential"]["binding_code_b64"] == provision.mask_secret(
            RAW_B64
        )

    def test_reset_code_prefers_the_matching_pk_dk_entry(self) -> None:
        """A multi-entry successList selects the entry for this device."""
        FakeCloudClient.responses["batch_get_pure_bt_reset_credentials"] = {
            "success": [
                {"pk": "other", "dk": "other", "resetCredentials": "AAA"},
                {"pk": PK, "dk": DK, "resetCredentials": "BBB"},
                {"pk": "later", "dk": "later", "resetCredentials": "CCC"},
            ],
            "fail": [],
        }
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response()
        ]
        code, _, err, ble_client, _ = self.run_cli_with_cloud(
            self.cloud_argv("--variant", "near-field")
        )
        assert code == 0, err
        assert ble_client is not None
        assert ble_client.calls[0]["payload"] == provision.build_bind_v2(b"BBB")

    def test_reset_code_falls_back_to_the_last_success_entry(self) -> None:
        """No pk/dk match → the protocol's last successful entry is used."""
        FakeCloudClient.responses["batch_get_pure_bt_reset_credentials"] = {
            "success": [
                {"pk": "other", "dk": "other", "resetCredentials": "AAA"},
                {"pk": "later", "dk": "later", "resetCredentials": "CCC"},
            ],
            "fail": [],
        }
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response()
        ]
        code, _, err, ble_client, _ = self.run_cli_with_cloud(
            self.cloud_argv("--variant", "near-field")
        )
        assert code == 0, err
        assert ble_client is not None
        assert ble_client.calls[0]["payload"] == provision.build_bind_v2(b"CCC")

    def test_device_rejection_aborts_without_cloud_bind(self) -> None:
        """A 28695 result != 0 stops before any cloud bind call."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response(result=1)
        ]
        code, out, err, _, cloud_client = self.run_cli_with_cloud(
            self.cloud_argv()
        )
        assert code == 1, err
        assert cloud_client is not None
        assert [call["method"] for call in cloud_client.calls] == ["login"]
        assert json.loads(out)["bind_result"] == 1

    def test_cloud_bind_error_is_reported(self) -> None:
        """A vendor refusal exits 1 with the mapped CloudBindError."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response()
        ]
        FakeCloudClient.responses["bind_device_by_pure_bt"] = cloud.CloudBindError(
            "deviceBindingByPureBt failed (code 4201): already bound"
        )
        code, _, err, _, _ = self.run_cli_with_cloud(self.cloud_argv())
        assert code == 1
        assert "4201" in err

    def test_token_skips_login(self) -> None:
        """--token binds without email/password and without a login call."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response(credential=RAW)
        ]
        code, _, err, _, cloud_client = self.run_cli_with_cloud(
            [
                "cloud-bind",
                "--address",
                ADDRESS,
                "--variant",
                "pure-bt",
                "--token",
                "t0ken",
                "--pk",
                PK,
                "--dk",
                DK,
                "--no-store",
                "--json",
            ]
        )
        assert code == 0, err
        assert cloud_client is not None
        assert "login" not in [call["method"] for call in cloud_client.calls]

    def test_missing_credentials_inputs_are_rejected(self) -> None:
        """No --token and no --email fails before any cloud client exists."""
        code, _, err, _, cloud_client = self.run_cli_with_cloud(
            [
                "cloud-bind",
                "--address",
                ADDRESS,
                "--variant",
                "pure-bt",
                "--pk",
                PK,
                "--dk",
                DK,
                "--no-store",
            ]
        )
        assert code == 1
        assert "--token" in err
        assert cloud_client is None

    def test_no_secret_in_output_even_verbose(self) -> None:
        """Materials, auth keys and the password stay out of the output."""
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response(credential=RAW)
        ]
        code, out, err, _, _ = self.run_cli_with_cloud(
            self.cloud_argv("--verbose")
        )
        assert code == 0, err
        assert RAW_B64 not in out + err
        assert RAW.hex() not in out + err
        assert self.PASSWORD not in out + err
        assert "EBC" not in out  # encrypted material is never echoed

    def test_near_field_auth_key_is_masked_and_revealable(self) -> None:
        """AuthKey never prints raw; --reveal is the explicit opt-in."""
        FakeCloudClient.responses["batch_get_pure_bt_reset_credentials"] = {
            "success": [
                {"pk": PK, "dk": DK, "resetCredentials": "RESETCODE", "msg": None}
            ],
            "fail": [],
        }
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response()
        ]
        code, out, err, _, _ = self.run_cli_with_cloud(
            self.cloud_argv("--variant", "near-field", "--verbose")
        )
        assert code == 0, err
        assert RAW_B64 not in out + err
        code, out, err, _, _ = self.run_cli_with_cloud(
            self.cloud_argv("--variant", "near-field", "--reveal")
        )
        assert code == 0, err
        assert RAW_B64 in out

    def test_credential_is_stored_with_mode_and_source(self) -> None:
        """The store keeps the cloud-bind credential with provenance."""
        store_path = self.tmp / "credentials.json"
        FakeQuecClient.script_replies[provision.CMD_BIND] = [
            bind_material_response(credential=RAW)
        ]
        argv = self.cloud_argv()
        argv.remove("--no-store")
        argv += ["--store", str(store_path)]
        code, _, err, _, _ = self.run_cli_with_cloud(argv)
        assert code == 0, err
        entries = store.load_entries(store_path)
        assert entries[0]["binding_code_b64"] == RAW_B64
        assert entries[0]["mode"] == "cloud-pure-bt"
        assert entries[0]["source"] == (
            "28695 response id9 (fallback after pure-bt bind)"
        )
