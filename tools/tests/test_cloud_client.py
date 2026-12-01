"""Cloud REST client tests against a fake aiohttp session (no network).

Every ``CloudClient`` method is exercised through an in-process session
double that records the method/URL/headers/body and returns a scripted
JSON document. This pins the vendor login crypto (MD5-derived key and the
``last 8 || first 8`` IV order — the mutation the audit found uncaught),
the request shapes and the batchControlDevice JSON/form fallback. No test
opens a socket.
"""
import base64
import hashlib
import json
import os
import secrets
from typing import Any, cast
import unittest
from unittest.mock import patch
import uuid

import aiohttp
from pecron_provision import cloud
from pecron_provision.const import REGIONS
from pecron_provision.protocol import aes_decrypt

REGION = REGIONS["na"]


def make_jwt(uid: int, exp: int) -> str:
    """Build a three-segment token whose payload decodes to uid/exp."""
    header = (
        base64.urlsafe_b64encode(json.dumps({"alg": "none"}).encode())
        .rstrip(b"=")
        .decode()
    )
    payload = (
        base64.urlsafe_b64encode(json.dumps({"uid": uid, "exp": exp}).encode())
        .rstrip(b"=")
        .decode()
    )
    return f"{header}.{payload}.sig"


class FakeResponse:
    """Stand-in for ``aiohttp.ClientResponse`` with one JSON document."""

    def __init__(self, payload: Any) -> None:
        """Store the document returned by ``json()``."""
        self._payload = payload

    async def json(self, content_type: object = None) -> Any:
        """Return the scripted document (ignoring the content type)."""
        del content_type
        return self._payload


class FakeRequestContext:
    """Async context manager around a ``FakeResponse``."""

    def __init__(self, payload: Any) -> None:
        """Wrap the response payload."""
        self._response = FakeResponse(payload)

    async def __aenter__(self) -> FakeResponse:
        """Enter the request."""
        return self._response

    async def __aexit__(self, *_exc_info: object) -> None:
        """Leave the request (nothing to release)."""


class FakeSession:
    """Records requests and pops one scripted response/exception each."""

    def __init__(self, *responses: Any) -> None:
        """Seed the response script in call order."""
        self.script = list(responses)
        self.calls: list[dict[str, Any]] = []
        self.closed = False

    def _next(self, method: str, url: str, **kwargs: Any) -> FakeRequestContext:
        self.calls.append({"method": method, "url": url, **kwargs})
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return FakeRequestContext(item)

    def post(self, url: str, **kwargs: Any) -> FakeRequestContext:
        """Record and answer a POST."""
        return self._next("POST", url, **kwargs)

    def get(self, url: str, **kwargs: Any) -> FakeRequestContext:
        """Record and answer a GET."""
        return self._next("GET", url, **kwargs)

    async def close(self) -> None:
        """Mark the fake session closed."""
        self.closed = True


class CloudCase(unittest.IsolatedAsyncioTestCase):
    """Shared fake-session wiring."""

    def make_client(self, *responses: Any) -> tuple[cloud.CloudClient, FakeSession]:
        """Build a CloudClient wired to a recording fake session."""
        client = cloud.CloudClient("na", language="en")
        session = FakeSession(*responses)
        client._session = cast(Any, session)
        return client, session


class LoginParams(CloudCase):
    """``make_auth_params`` matches the protocol's crypto and signature."""

    def test_fixed_random_pins_the_md5_key_iv_and_cipher(self) -> None:
        """Key = MD5(random)[8:24]; IV = that block's last 8 + first 8.

        Evidence: the MD5-derived key/IV and AES-CBC encryption implemented
        in ``cloud.py``. A reversed IV slice must fail this test.
        """
        with patch.object(secrets, "choice", side_effect=lambda _seq: "A"):
            params = cloud.make_auth_params("user@example.com", "hunter2", REGION)
        md5 = hashlib.md5(b"A" * 16).hexdigest().upper()
        key = md5[8:24].encode()
        iv = (md5[8:24][8:16] + md5[8:24][0:8]).encode()
        assert params["random"] == "A" * 16
        assert params["email"] == "user@example.com"
        assert params["userDomain"] == REGION["user_domain"]
        encrypted = base64.b64decode(params["pwd"])
        assert aes_decrypt(key, iv, encrypted) == b"hunter2"
        expected_signature = hashlib.sha256(
            (
                "user@example.com"
                + params["pwd"]
                + params["random"]
                + REGION["user_domain_secret"]
            ).encode()
        ).hexdigest()
        assert params["signature"] == expected_signature


class LoginFlow(CloudCase):
    """``login`` posts form params and parses the token payload."""

    async def test_login_success_returns_token_uid_and_expiry(self) -> None:
        """A 200 response yields token/uid/expires_at from the JWT."""
        token = make_jwt(uid=42, exp=1700000000)
        client, session = self.make_client(
            {"code": 200, "data": {"accessToken": {"token": token}}}
        )
        result = await client.login("user@example.com", "hunter2")
        assert result == {"token": token, "uid": 42, "expires_at": 1700000000.0}
        call = session.calls[0]
        assert call["method"] == "POST"
        assert call["url"] == (
            REGION["base_url"] + "/v2/enduser/enduserapi/emailPwdLogin"
        )
        for field in ("email", "pwd", "random", "userDomain", "signature"):
            assert field in call["data"]

    async def test_login_failure_raises_with_the_business_code(self) -> None:
        """A non-200 body becomes a CloudAuthError naming the code."""
        client, _ = self.make_client({"code": 1234, "msg": "bad password"})
        with self.assertRaisesRegex(cloud.CloudAuthError, "code 1234"):
            await client.login("user@example.com", "hunter2")

    async def test_login_retries_the_fallback_domain(self) -> None:
        """A domain-retry code re-posts against the fallback user domain."""
        token = make_jwt(uid=7, exp=1)
        client, session = self.make_client(
            {"code": 5015, "msg": "wrong domain"},
            {"code": 200, "data": {"accessToken": {"token": token}}},
        )
        result = await client.login("user@example.com", "hunter2")
        assert result["uid"] == 7
        assert len(session.calls) == 2
        assert session.calls[0]["data"]["userDomain"] == REGION["user_domain"]
        assert (
            session.calls[1]["data"]["userDomain"]
            == REGION["user_domain_fallback"]
        )

    async def test_login_without_fallback_does_not_retry(self) -> None:
        """A region without a fallback secret surfaces the error once."""
        client = cloud.CloudClient("cn")
        session = FakeSession({"code": 5015, "msg": "wrong domain"})
        client._session = cast(Any, session)
        with self.assertRaises(cloud.CloudAuthError):
            await client.login("user@example.com", "hunter2")
        assert len(session.calls) == 1


class HeaderShape(CloudCase):
    """The identity header carries truthful identity in the protocol's 4-slot shape."""

    def test_client_info_is_four_bracketed_slots(self) -> None:
        """The default identifies this tool, not an invented client build."""
        value = cloud.client_info_header()
        assert value.startswith("[pecron_provision][standalone][python")
        assert value.endswith("]")
        groups = [part for part in value.split("][") if part]
        assert len(groups) == 4

    def test_env_override_wins(self) -> None:
        """``PECRON_CLIENT_INFO`` lets a client identity tuple be supplied."""
        with patch.dict(os.environ, {"PECRON_CLIENT_INFO": "[m][mf][dev][12]"}):
            assert cloud.client_info_header() == "[m][mf][dev][12]"
        with patch.dict(os.environ):
            os.environ.pop("PECRON_CLIENT_INFO", None)
            assert cloud.client_info_header().startswith("[pecron_provision]")

    async def test_headers_carry_auth_random_client_info_and_language(self) -> None:
        """Authorization, quec-random-url, identity and language are set."""
        client, _ = self.make_client()
        headers = client._headers("t0ken")
        assert headers["Authorization"] == "t0ken"
        uuid.UUID(headers["quec-random-url"])
        assert headers["app-info"] == cloud.client_info_header()
        assert headers["language"] == "en"
        no_language = cloud.CloudClient("na")
        assert "language" not in no_language._headers("t")


class UserDevices(CloudCase):
    """``fetch_user_devices`` normalises the device list."""

    async def test_device_list_is_normalised(self) -> None:
        """productKey/deviceKey filter and names fall back to Unknown."""
        client, session = self.make_client(
            {
                "code": 200,
                "data": {
                    "list": [
                        {
                            "productKey": "p1",
                            "deviceKey": "d1",
                            "productName": "Pecron E1000",
                        },
                        {"productKey": "p2", "deviceKey": "d2"},
                        {"productKey": "", "deviceKey": "dropped"},
                    ]
                },
            }
        )
        devices = await client.fetch_user_devices("tok")
        assert devices == [
            {"product_key": "p1", "device_key": "d1", "name": "Pecron E1000"},
            {"product_key": "p2", "device_key": "d2", "name": "Unknown"},
        ]
        assert session.calls[0]["url"] == (
            REGION["base_url"] + "/v2/binding/enduserapi/userDeviceList"
        )
        assert session.calls[0]["headers"]["Authorization"] == "tok"

    async def test_business_error_raises(self) -> None:
        """A non-200 list response raises CloudAuthError."""
        client, _ = self.make_client({"code": 500, "msg": "nope"})
        with self.assertRaisesRegex(cloud.CloudAuthError, "device list failed"):
            await client.fetch_user_devices("tok")


class AuthKey(CloudCase):
    """``fetch_auth_key`` and its regenerate fallback."""

    async def test_get_auth_key_posts_pk_dk(self) -> None:
        """The primary endpoint returns data.authKey (form body, documented only).

        The integration uses this endpoint as a form POST; the
        protocol does not contain it.
        """
        client, session = self.make_client(
            {"code": 200, "data": {"authKey": "QUJDRA=="}}
        )
        assert await client.fetch_auth_key("tok", "p1", "d1") == "QUJDRA=="
        assert session.calls[0]["url"].endswith("/v2/binding/enduserapi/getAuthKey")
        assert session.calls[0]["data"] == {"pk": "p1", "dk": "d1"}
        assert "params" not in session.calls[0]

    async def test_regenerate_uses_query_params_on_the_rotate_endpoint(self) -> None:
        """The rotate endpoint uses protocol query params and no body.

        Evidence: the auth-key endpoint builds a POST with
        ``query parameters(pk, dk)`` and a null body; the first attempt
        (getAuthKey) keeps the integration's form shape.
        """
        client, session = self.make_client(
            {"code": 500, "msg": "no"},
            {"code": 200, "data": {"authKey": "Uk9U"}},
        )
        assert (
            await client.fetch_auth_key("tok", "p1", "d1", regenerate=True)
            == "Uk9U"
        )
        endpoints = [call["url"].rsplit("/", 1)[-1] for call in session.calls]
        assert endpoints == ["getAuthKey", "regenerateAuthKey"]
        first, second = session.calls
        assert first["data"] == {"pk": "p1", "dk": "d1"}
        assert "params" not in first
        assert second["params"] == {"pk": "p1", "dk": "d1"}
        assert "data" not in second

    async def test_missing_auth_key_raises(self) -> None:
        """A 200 body without authKey is an error, not an empty key."""
        client, _ = self.make_client({"code": 200, "data": {}})
        with self.assertRaisesRegex(cloud.CloudAuthError, "no authKey"):
            await client.fetch_auth_key("tok", "p1", "d1")


class ProductTsl(CloudCase):
    """``fetch_product_tsl`` returns the properties list."""

    async def test_properties_are_returned(self) -> None:
        """The GET carries pk and returns data.properties."""
        client, session = self.make_client(
            {"code": 200, "data": {"properties": [{"id": 89, "code": "x"}]}}
        )
        assert await client.fetch_product_tsl("tok", "p1") == [
            {"id": 89, "code": "x"}
        ]
        assert session.calls[0]["params"] == {"pk": "p1"}
        assert session.calls[0]["url"].endswith(
            "/v2/binding/enduserapi/productTSL"
        )

    async def test_missing_properties_is_an_empty_list(self) -> None:
        """A body without properties is not an error."""
        client, _ = self.make_client({"code": 200, "data": {}})
        assert await client.fetch_product_tsl("tok", "p1") == []


class BatchControl(CloudCase):
    """``batch_control_device`` JSON body and form fallback."""

    async def test_json_body_is_the_protocol_shape(self) -> None:
        """Data is a JSON list, deviceList names the device, type is 2."""
        client, session = self.make_client({"code": 200})
        accepted, detail = await client.batch_control_device(
            "tok", "p1", "d1", {"89": 3}
        )
        assert accepted is True
        assert detail == "accepted (json body)"
        body = session.calls[0]["json"]
        assert body == {
            "data": json.dumps([{"89": 3}]),
            "deviceList": [{"productKey": "p1", "deviceKey": "d1"}],
            "type": 2,
        }

    async def test_form_fallback_carries_the_vendor_defaults(self) -> None:
        """A rejected JSON body retries form-encoded vendor defaults."""
        client, session = self.make_client(
            {"code": 500, "msg": "json no"},
            {"code": 200},
        )
        accepted, detail = await client.batch_control_device(
            "tok", "p1", "d1", {"89": 3}
        )
        assert accepted is True
        assert detail == "accepted (form fallback)"
        form = session.calls[1]["data"]
        assert form["json"] == json.dumps([{"89": 3}])
        assert form["deviceList"] == json.dumps(
            [{"productKey": "p1", "deviceKey": "d1"}]
        )
        assert form["cacheTime"] == "86400"
        assert form["isCache"] == "2"
        assert form["isCover"] == "2"
        assert form["dataFormat"] == "2"
        assert form["type"] == "2"

    async def test_form_fallback_can_be_disabled(self) -> None:
        """allow_form_fallback=False reports the JSON failure once."""
        client, session = self.make_client({"code": 500, "msg": "json no"})
        accepted, detail = await client.batch_control_device(
            "tok", "p1", "d1", {"89": 3}, allow_form_fallback=False
        )
        assert accepted is False
        assert "json body rejected (code 500)" in detail
        assert len(session.calls) == 1

    async def test_network_errors_are_wrapped_in_the_detail(self) -> None:
        """Aiohttp errors do not escape as raw exceptions."""
        client, _ = self.make_client(
            aiohttp.ClientError("dial failed"),
            aiohttp.ClientError("dial failed again"),
        )
        accepted, detail = await client.batch_control_device(
            "tok", "p1", "d1", {"89": 3}
        )
        assert accepted is False
        assert "json body failed" in detail
        assert "form fallback failed" in detail


class ClientLifecycle(CloudCase):
    """The session property guards and context-manager close behavior."""

    def test_session_property_requires_the_context(self) -> None:
        """Using the client before __aenter__ raises CloudError."""
        client = cloud.CloudClient("na")
        with self.assertRaises(cloud.CloudError):
            _ = client.session

    def test_unknown_region_is_rejected(self) -> None:
        """An unknown region key fails fast."""
        with self.assertRaises(cloud.CloudError):
            cloud.CloudClient("mars")

    async def test_context_manager_opens_and_closes_the_session(self) -> None:
        """The real context manager creates a session and closes it."""
        client = cloud.CloudClient("na")
        async with client:
            assert client.session is not None
        with self.assertRaises(cloud.CloudError):
            _ = client.session


class CheckEmailRegister(CloudCase):
    """``check_email_register`` GET shape and boolean semantics."""

    async def test_true_means_already_registered(self) -> None:
        """GET carries email/userDomain; data==true is returned unchanged.

        Evidence: the email-check endpoint (GET url params)
        and the registration handler (true → already-registered
        error before sending a code).
        """
        client, session = self.make_client({"code": 200, "data": True})
        assert await client.check_email_register("user@example.com") is True
        call = session.calls[0]
        assert call["method"] == "GET"
        assert call["url"] == (
            REGION["base_url"]
            + "/v2/enduser/enduserapi/checkEmailRegister"
        )
        assert call["params"] == {
            "email": "user@example.com",
            "userDomain": REGION["user_domain"],
        }
        assert "Authorization" not in call["headers"]
        assert call["headers"]["app-info"] == cloud.client_info_header()
        uuid.UUID(call["headers"]["quec-random-url"])

    async def test_false_means_not_registered(self) -> None:
        """data==false is a plain False, not an error."""
        client, _ = self.make_client({"code": 200, "data": False})
        assert await client.check_email_register("user@example.com") is False

    async def test_non_boolean_data_is_rejected(self) -> None:
        """The protocol declares boolean response type; null/{}/string must not read False."""
        cases: tuple[object, ...] = (None, {}, "true")
        for bad in cases:
            client, _ = self.make_client({"code": 200, "data": bad})
            with self.assertRaisesRegex(cloud.CloudRegisterError, "non-boolean"):
                await client.check_email_register("user@example.com")

    async def test_string_business_code_is_coerced_to_int(self) -> None:
        """A numeric string code is accepted exactly like the protocol numeric coercion."""
        client, _ = self.make_client({"code": "200", "data": True})
        assert await client.check_email_register("user@example.com") is True

    async def test_business_error_raises(self) -> None:
        """A non-200 body becomes CloudRegisterError with the code."""
        client, _ = self.make_client({"code": 5101, "msg": "bad email"})
        with self.assertRaisesRegex(cloud.CloudRegisterError, "code 5101"):
            await client.check_email_register("user@example.com")

    async def test_network_error_raises(self) -> None:
        """A transport failure is wrapped, never a raw aiohttp error."""
        client, _ = self.make_client(aiohttp.ClientError("dial failed"))
        with self.assertRaisesRegex(cloud.CloudRegisterError, "dial failed"):
            await client.check_email_register("user@example.com")


class SendRegisterEmailCode(CloudCase):
    """``send_register_email_code`` uses the protocol's v2 mail endpoint."""

    async def test_form_is_the_protocol_shape(self) -> None:
        """POST /v2/mail/enduserapi/v2/sendEmail with emailType=1."""
        client, session = self.make_client({"code": 200, "data": None})
        body = await client.send_register_email_code("user@example.com")
        assert body["code"] == 200
        call = session.calls[0]
        assert call["method"] == "POST"
        assert call["url"] == (
            REGION["base_url"] + "/v2/mail/enduserapi/v2/sendEmail"
        )
        assert call["data"] == {
            "email": "user@example.com",
            "emailType": "1",
            "userDomain": REGION["user_domain"],
        }
        assert "Authorization" not in call["headers"]

    async def test_business_error_raises(self) -> None:
        """An emailType/registration refusal surfaces the code."""
        client, _ = self.make_client({"code": 1002, "msg": "too many"})
        with self.assertRaisesRegex(cloud.CloudRegisterError, "code 1002"):
            await client.send_register_email_code("user@example.com")

    async def test_network_error_raises(self) -> None:
        """A timeout is wrapped as CloudRegisterError."""
        client, _ = self.make_client(TimeoutError("slow"))
        with self.assertRaisesRegex(cloud.CloudRegisterError, "slow"):
            await client.send_register_email_code("user@example.com")


class RegisterByEmail(CloudCase):
    """``register_by_email`` crypto, body fields and the v2 consent path."""

    async def test_form_body_crypto_and_no_signature(self) -> None:
        """V1 body = code/pwd/email/random/userDomain; pwd is AES; no signature.

        Evidence: the email-registration endpoint (form body, fields
        exactly these five when the optional ids are null) and
        the registration flow (passes nulls). Unlike
        login there is no ``signature`` field.
        """
        with patch.object(secrets, "choice", side_effect=lambda _seq: "A"):
            client, session = self.make_client({"code": 200, "data": None})
            body = await client.register_by_email(
                "user@example.com", "123456", "hunter2"
            )
        assert body["code"] == 200
        call = session.calls[0]
        assert call["method"] == "POST"
        assert call["url"] == (
            REGION["base_url"] + "/v2/enduser/enduserapi/emailPwdRegister"
        )
        form = call["data"]
        assert set(form) == {"code", "pwd", "email", "random", "userDomain"}
        assert form["code"] == "123456"
        assert form["email"] == "user@example.com"
        assert form["random"] == "A" * 16
        assert form["userDomain"] == REGION["user_domain"]
        md5 = hashlib.md5(b"A" * 16).hexdigest().upper()
        key = md5[8:24].encode()
        iv = (md5[8:24][8:16] + md5[8:24][0:8]).encode()
        assert aes_decrypt(key, iv, base64.b64decode(form["pwd"])) == b"hunter2"

    async def test_optional_ids_are_sent_as_strings(self) -> None:
        """nationality/lang/timezone are stringified when supplied."""
        client, session = self.make_client({"code": 200, "data": None})
        await client.register_by_email(
            "user@example.com",
            "123456",
            "hunter2",
            nationality=44,
            lang=2,
            timezone=8,
        )
        form = session.calls[0]["data"]
        assert form["nationality"] == "44"
        assert form["lang"] == "2"
        assert form["timezone"] == "8"

    async def test_v2_consent_uses_the_json_register_params(self) -> None:
        """With both versions the protocol v2 endpoint gets registration JSON model.

        Evidence: the email-registration endpoint builds ``agreementList``
        protocolType 1 = privacy, 2 = service, and posts the object as a JSON
        body.
        """
        client, session = self.make_client({"code": 200, "data": None})
        await client.register_by_email(
            "user@example.com",
            "123456",
            "hunter2",
            privacy_version="2024-01",
            service_version="2024-02",
        )
        call = session.calls[0]
        assert call["url"] == (
            REGION["base_url"] + "/v2/enduser/enduserapi/v2/emailPwdRegister"
        )
        params = call["json"]
        assert params["agreementList"] == [
            {"privacyVersion": "2024-01", "protocolType": 1},
            {"privacyVersion": "2024-02", "protocolType": 2},
        ]
        assert set(params) == {
            "agreementList",
            "code",
            "pwd",
            "email",
            "random",
            "userDomain",
        }
        assert "signature" not in params

    async def test_one_sided_consent_is_rejected(self) -> None:
        """Exactly one consent version raises before any request (CLI parity)."""
        client, session = self.make_client()
        with self.assertRaisesRegex(
            ValueError, "privacy_version and service_version"
        ):
            await client.register_by_email(
                "user@example.com",
                "123456",
                "hunter2",
                privacy_version="2024-01",
            )
        assert session.calls == []
        client, session = self.make_client()
        with self.assertRaisesRegex(
            ValueError, "privacy_version and service_version"
        ):
            await client.register_by_email(
                "user@example.com",
                "123456",
                "hunter2",
                service_version="2024-02",
            )
        assert session.calls == []

    async def test_string_business_code_is_coerced_to_int(self) -> None:
        """A numeric string envelope code is accepted like the protocol numeric coercion."""
        client, _ = self.make_client({"code": "200", "data": None})
        body = await client.register_by_email(
            "user@example.com", "123456", "hunter2"
        )
        assert body["code"] == "200"

    async def test_business_error_raises(self) -> None:
        """A wrong verification code surfaces the business code."""
        client, _ = self.make_client({"code": 1003, "msg": "bad code"})
        with self.assertRaisesRegex(cloud.CloudRegisterError, "code 1003"):
            await client.register_by_email(
                "user@example.com", "000000", "hunter2"
            )

    async def test_network_error_raises(self) -> None:
        """A connection failure is wrapped as CloudRegisterError."""
        client, _ = self.make_client(aiohttp.ClientError("refused"))
        with self.assertRaisesRegex(cloud.CloudRegisterError, "refused"):
            await client.register_by_email(
                "user@example.com", "123456", "hunter2"
            )


class ResetCredentials(CloudCase):
    """``batch_get_pure_bt_reset_credentials`` JSON array shape."""

    async def test_json_array_body_and_parsed_lists(self) -> None:
        """POST [{pk,dk}] to batchGetPureBtResetCredentials; parse lists."""
        success = [
            {
                "pk": "p1",
                "dk": "d1",
                "resetCredentials": "RESET",
                "msg": None,
            }
        ]
        client, session = self.make_client(
            {"code": 200, "data": {"successList": success, "failList": []}}
        )
        result = await client.batch_get_pure_bt_reset_credentials(
            "tok", [("p1", "d1")]
        )
        assert result == {"success": success, "fail": []}
        call = session.calls[0]
        assert call["method"] == "POST"
        assert call["url"] == (
            REGION["base_url"]
            + "/v2/binding/enduserapi/batchGetPureBtResetCredentials"
        )
        assert call["json"] == [{"pk": "p1", "dk": "d1"}]
        assert call["headers"]["Authorization"] == "tok"

    async def test_missing_lists_are_empty(self) -> None:
        """A 200 without lists yields empty lists, not an error."""
        client, _ = self.make_client({"code": 200, "data": None})
        result = await client.batch_get_pure_bt_reset_credentials(
            "tok", [("p1", "d1")]
        )
        assert result == {"success": [], "fail": []}

    async def test_business_error_raises(self) -> None:
        """A non-200 body becomes CloudBindError naming the code."""
        client, _ = self.make_client({"code": 5052, "msg": "not bound"})
        with self.assertRaisesRegex(cloud.CloudBindError, "code 5052"):
            await client.batch_get_pure_bt_reset_credentials(
                "tok", [("p1", "d1")]
            )

    async def test_network_error_raises(self) -> None:
        """A transport failure becomes CloudBindError."""
        client, _ = self.make_client(aiohttp.ClientError("down"))
        with self.assertRaisesRegex(cloud.CloudBindError, "down"):
            await client.batch_get_pure_bt_reset_credentials(
                "tok", [("p1", "d1")]
            )


class BindPureBt(CloudCase):
    """``bind_device_by_pure_bt`` fields and protocol signature."""

    async def test_exact_fields_and_signature(self) -> None:
        """Body field names/signature verified against the bindPureBtDevice.

        signature = SHA256(pk + dk + encryptedBindingCode + pwd +
        userDomainSecret); optional fields only when non-empty/>0.
        """
        client, session = self.make_client({"code": 200, "data": None})
        result = await client.bind_device_by_pure_bt(
            "tok",
            product_key="p1",
            device_key="d1",
            encrypted_binding_code="EBC",
            random="RND",
            encrypted_new_binding_secret="NEW",
            encrypted_old_binding_secret="OLD",
            device_name="My Station",
            capabilities_bitmask=5,
        )
        assert result == {}
        call = session.calls[0]
        assert call["url"] == (
            REGION["base_url"] + "/v2/binding/enduserapi/deviceBindingByPureBt"
        )
        assert call["headers"]["Authorization"] == "tok"
        expected_signature = hashlib.sha256(
            ("p1d1EBC" + "" + REGION["user_domain_secret"]).encode()
        ).hexdigest()
        assert call["json"] == {
            "encryptedBindingCode": "EBC",
            "pk": "p1",
            "dk": "d1",
            "pwd": "",
            "random": "RND",
            "deviceName": "My Station",
            "capabilitiesBitmask": "5",
            "encryptedNewBindingSecret": "NEW",
            "encryptedOldBindingSecret": "OLD",
            "signature": expected_signature,
        }

    async def test_non_empty_password_is_inside_the_signature(self) -> None:
        """Pwd participates in SHA256(pk+dk+code+pwd+secret) when non-empty."""
        client, session = self.make_client({"code": 200, "data": None})
        await client.bind_device_by_pure_bt(
            "tok",
            product_key="p1",
            device_key="d1",
            encrypted_binding_code="EBC",
            random="RND",
            encrypted_new_binding_secret="NEW",
            password="pw",
        )
        body = session.calls[0]["json"]
        assert body["pwd"] == "pw"
        expected = hashlib.sha256(
            ("p1d1EBC" + "pw" + REGION["user_domain_secret"]).encode()
        ).hexdigest()
        assert body["signature"] == expected

    async def test_optional_fields_are_omitted(self) -> None:
        """No deviceName/bits/old secret → those keys are absent."""
        client, session = self.make_client({"code": 200, "data": None})
        await client.bind_device_by_pure_bt(
            "tok",
            product_key="p1",
            device_key="d1",
            encrypted_binding_code="EBC",
            random="RND",
            encrypted_new_binding_secret="NEW",
        )
        body = session.calls[0]["json"]
        for absent in (
            "deviceName",
            "capabilitiesBitmask",
            "encryptedOldBindingSecret",
        ):
            assert absent not in body

    async def test_missing_required_material_is_rejected(self) -> None:
        """The protocol's non-null parameters are enforced client-side."""
        client, session = self.make_client()
        with self.assertRaisesRegex(ValueError, "encrypted_binding_code"):
            await client.bind_device_by_pure_bt(
                "tok",
                product_key="p1",
                device_key="d1",
                encrypted_binding_code="",
                random="RND",
                encrypted_new_binding_secret="NEW",
            )
        assert session.calls == []

    async def test_business_error_raises(self) -> None:
        """A bind refusal surfaces the vendor code and message."""
        client, _ = self.make_client({"code": 4201, "msg": "already bound"})
        with self.assertRaisesRegex(cloud.CloudBindError, "code 4201"):
            await client.bind_device_by_pure_bt(
                "tok",
                product_key="p1",
                device_key="d1",
                encrypted_binding_code="EBC",
                random="RND",
                encrypted_new_binding_secret="NEW",
            )

    async def test_network_error_raises(self) -> None:
        """A dropped connection becomes CloudBindError."""
        client, _ = self.make_client(aiohttp.ClientError("reset"))
        with self.assertRaisesRegex(cloud.CloudBindError, "reset"):
            await client.bind_device_by_pure_bt(
                "tok",
                product_key="p1",
                device_key="d1",
                encrypted_binding_code="EBC",
                random="RND",
                encrypted_new_binding_secret="NEW",
            )


class BindNearField(CloudCase):
    """``bind_device_by_near_field`` fields, signature and authKey."""

    async def test_exact_fields_signature_and_auth_key(self) -> None:
        """Signature = SHA256(pk + dk + random + encryptedBindingSecret + s)."""
        client, session = self.make_client(
            {
                "code": 200,
                "data": {
                    "productName": "E1000LFP",
                    "productLogo": None,
                    "bindingMode": 3,
                    "authKey": "QUJDRA==",
                },
            }
        )
        data = await client.bind_device_by_near_field(
            "tok",
            product_key="p1",
            device_key="d1",
            random="RND",
            encrypted_binding_secret="EBS",
            device_name="My Station",
            capabilities_bitmask=2,
        )
        assert data["authKey"] == "QUJDRA=="
        call = session.calls[0]
        assert call["url"] == (
            REGION["base_url"]
            + "/v2/binding/enduserapi/deviceBindingByNearField"
        )
        expected_signature = hashlib.sha256(
            ("p1d1RNDEBS" + REGION["user_domain_secret"]).encode()
        ).hexdigest()
        assert call["json"] == {
            "pk": "p1",
            "dk": "d1",
            "pwd": "",
            "random": "RND",
            "deviceName": "My Station",
            "capabilitiesBitmask": "2",
            "encryptedBindingSecret": "EBS",
            "signature": expected_signature,
        }

    async def test_missing_required_material_is_rejected(self) -> None:
        """Random and encryptedBindingSecret are mandatory in the protocol."""
        client, session = self.make_client()
        with self.assertRaisesRegex(ValueError, "encrypted_binding_secret"):
            await client.bind_device_by_near_field(
                "tok",
                product_key="p1",
                device_key="d1",
                random="RND",
                encrypted_binding_secret="",
            )
        assert session.calls == []

    async def test_business_error_raises(self) -> None:
        """A near-field refusal becomes CloudBindError."""
        client, _ = self.make_client({"code": 4202, "msg": "bad secret"})
        with self.assertRaisesRegex(cloud.CloudBindError, "code 4202"):
            await client.bind_device_by_near_field(
                "tok",
                product_key="p1",
                device_key="d1",
                random="RND",
                encrypted_binding_secret="EBS",
            )


class DeviceInfo(CloudCase):
    """``fetch_device_info`` GET shape and returned record."""

    async def test_get_carries_pk_dk_and_returns_the_record(self) -> None:
        """GET deviceInfo?pk=&dk= returns data (incl. bindingCode)."""
        client, session = self.make_client(
            {"code": 200, "data": {"bindingCode": "BC", "deviceName": "X"}}
        )
        data = await client.fetch_device_info("tok", "p1", "d1")
        assert data == {"bindingCode": "BC", "deviceName": "X"}
        call = session.calls[0]
        assert call["method"] == "GET"
        assert call["url"] == (
            REGION["base_url"] + "/v2/binding/enduserapi/deviceInfo"
        )
        assert call["params"] == {"pk": "p1", "dk": "d1"}
        assert call["headers"]["Authorization"] == "tok"

    async def test_string_business_code_is_coerced_to_int(self) -> None:
        """The binding envelope accepts "200" exactly like the protocol numeric coercion."""
        client, _ = self.make_client(
            {"code": "200", "data": {"bindingCode": "BC"}}
        )
        assert await client.fetch_device_info("tok", "p1", "d1") == {
            "bindingCode": "BC"
        }

    async def test_business_error_raises(self) -> None:
        """A missing device surfaces the vendor code."""
        client, _ = self.make_client({"code": 4301, "msg": "no device"})
        with self.assertRaisesRegex(cloud.CloudBindError, "code 4301"):
            await client.fetch_device_info("tok", "p1", "d1")


if __name__ == "__main__":
    unittest.main()
