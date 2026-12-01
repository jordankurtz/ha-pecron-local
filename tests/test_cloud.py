"""Tests for cloud.py: login, device list, auth key, TSL and cloud writes.

All HTTP goes through ``aioclient_mock`` (the same injectable session the
integration uses), so the real envelope handling, URL paths and error
mapping run without network access. Secrets must never reach the logs.
"""

import base64
import hashlib
import json
import logging
import secrets
import uuid

import aiohttp
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from homeassistant.core import HomeAssistant
import pytest
from pytest_homeassistant_custom_component.test_util.aiohttp import (
    AiohttpClientMockResponse,
)

from custom_components.pecron_local import cloud
from custom_components.pecron_local.cloud import (
    CloudAuthError,
    CloudSession,
    cloud_login,
    cloud_set_properties,
    fetch_auth_key,
    fetch_product_tsl,
    fetch_user_devices,
)
from custom_components.pecron_local.const import REGIONS

EU = REGIONS["eu"]["base_url"]
NA = REGIONS["na"]["base_url"]
LOGIN_PATH = "/v2/enduser/enduserapi/emailPwdLogin"
AUTH_KEY_SECRET = "dGVzdC1kZXZpY2UtYXV0aC1rZXk="


def assert_auth_headers(headers: dict, token: str = "token") -> None:
    """Assert the authenticated-request headers of the protocol.

    ``Authorization`` is the raw token, ``quec-random-url`` a fresh uuid4,
    the identity header uses the documented bracket shape, and ``language``
    reports the HA UI language.
    """
    assert headers["Authorization"] == token
    assert headers["language"] == "en"
    assert headers["app-info"] == "[HomeAssistant][HomeAssistant][pecron_local][0]"
    random_url = headers["quec-random-url"]
    parsed = uuid.UUID(random_url, version=4)
    assert str(parsed) == random_url


def make_jwt(payload: dict) -> str:
    """Craft a JWT-shaped token (standard base64, unpadded segments)."""
    header = base64.b64encode(b'{"alg":"HS256"}').decode().rstrip("=")
    body = (
        base64.b64encode(json.dumps(payload, separators=(",", ":")).encode())
        .decode()
        .rstrip("=")
    )
    sig = base64.b64encode(b"sig").decode().rstrip("=")
    return f"{header}.{body}.{sig}"


def login_body(expires: int = 2000000000, uid: str = "user-1") -> dict:
    """A successful login envelope."""
    return {
        "code": 200,
        "data": {"accessToken": {"token": make_jwt({"uid": uid, "exp": expires})}},
    }


# ---------------------------------------------------------------------------
# _make_auth_params
# ---------------------------------------------------------------------------


def _decrypt(enc_b64: str, rand: str) -> bytes:
    """Decrypt the login password exactly as the device protocol prescribes."""
    # Same FIPS-safe flag as the production helper: MD5 is vendor-mandated.
    md5 = hashlib.md5(rand.encode(), usedforsecurity=False).hexdigest().upper()
    key = md5[8:24].encode()
    iv = (md5[8:24][8:16] + md5[8:24][0:8]).encode()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    dec = cipher.decryptor()
    padded = dec.update(base64.b64decode(enc_b64)) + dec.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def test_make_auth_params_encrypts_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The password is AES-CBC encrypted and the signature is over the protocol fields."""
    monkeypatch.setattr(secrets, "choice", lambda _alphabet: "Z")
    region = REGIONS["eu"]
    params = cloud._make_auth_params("user@example.com", "hunter2", region)

    assert params["random"] == "Z" * 16
    assert params["userDomain"] == region["user_domain"]
    assert _decrypt(params["pwd"], params["random"]) == b"hunter2"
    expected_sig = hashlib.sha256(
        (
            "user@example.com"
            + params["pwd"]
            + params["random"]
            + region["user_domain_secret"]
        ).encode()
    ).hexdigest()
    assert params["signature"] == expected_sig


# ---------------------------------------------------------------------------
# cloud_login / _do_login
# ---------------------------------------------------------------------------


async def test_cloud_login_success(hass: HomeAssistant, aioclient_mock) -> None:
    """A 200 envelope yields the token, uid and JWT expiry."""
    aioclient_mock.post(EU + LOGIN_PATH, json=login_body(expires=1234567890))

    result = await cloud_login(hass, "e@x.io", "pw", "eu")

    assert result["token"].count(".") == 2
    assert result["uid"] == "user-1"
    assert result["expires_at"] == 1234567890.0
    assert aioclient_mock.call_count == 1
    method, url, data, _headers = aioclient_mock.mock_calls[0]
    assert method.lower() == "post"
    assert str(url).endswith(LOGIN_PATH)
    assert data["email"] == "e@x.io"
    assert {"email", "pwd", "random", "userDomain", "signature"} <= set(data)


async def test_cloud_login_rejects_error_envelope(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A non-200 envelope raises CloudAuthError."""
    aioclient_mock.post(
        EU + LOGIN_PATH, json={"code": 4001, "msg": "bad credentials"}
    )

    with pytest.raises(CloudAuthError, match="code 4001"):
        await cloud_login(hass, "e@x.io", "pw", "eu")


async def test_cloud_login_na_fallback_retries_on_domain_code(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """The retryable domain codes trigger the NA fallback credential set."""
    calls: list[str] = []
    primary = AiohttpClientMockResponse(
        "post", EU, json={"code": 5015, "msg": "wrong domain"}
    )
    success = AiohttpClientMockResponse("post", EU, json=login_body())

    async def side_effect(method, url, data):
        calls.append(data["userDomain"])
        return primary if len(calls) == 1 else success

    aioclient_mock.post(NA + LOGIN_PATH, side_effect=side_effect)

    result = await cloud_login(hass, "e@x.io", "pw", "na")

    assert result["uid"] == "user-1"
    assert calls == [
        REGIONS["na"]["user_domain"],
        REGIONS["na"]["user_domain_fallback"],
    ]


async def test_cloud_login_no_fallback_for_other_codes(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A non-retryable error code is raised without a second attempt."""
    aioclient_mock.post(NA + LOGIN_PATH, json={"code": 4000, "msg": "nope"})

    with pytest.raises(CloudAuthError, match="code 4000"):
        await cloud_login(hass, "e@x.io", "pw", "na")

    assert aioclient_mock.call_count == 1


# ---------------------------------------------------------------------------
# fetch_user_devices
# ---------------------------------------------------------------------------


async def test_fetch_user_devices_parses_list(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """Device entries map to {product_key, device_key, name}; incomplete ones drop."""
    aioclient_mock.get(
        EU + "/v2/binding/enduserapi/userDeviceList",
        json={
            "code": 200,
            "data": {
                "list": [
                    {
                        "productKey": "p11vxg",
                        "deviceKey": "A1B2C3D4E5F6",
                        "productName": "E1000LFP",
                    },
                    {
                        "productKey": "p11vxg",
                        "deviceKey": "AABB",
                        "deviceName": "Fallback name",
                    },
                    {"productKey": "p11vxg"},  # missing dk → dropped
                    {"deviceKey": "CCDD"},  # missing pk → dropped
                ]
            },
        },
    )

    devices = await fetch_user_devices(hass, "token", "eu")

    assert devices == [
        {
            "product_key": "p11vxg",
            "device_key": "A1B2C3D4E5F6",
            "name": "E1000LFP",
        },
        {"product_key": "p11vxg", "device_key": "AABB", "name": "Fallback name"},
    ]
    _method, _url, _data, headers = aioclient_mock.mock_calls[0]
    assert_auth_headers(headers)


async def test_auth_headers_fresh_random_url_per_request(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """Each authenticated request carries its own quec-random-url uuid4."""
    aioclient_mock.get(
        EU + "/v2/binding/enduserapi/userDeviceList",
        json={"code": 200, "data": {"list": []}},
    )

    await fetch_user_devices(hass, "token", "eu")
    await fetch_user_devices(hass, "token", "eu")

    headers = [call[3] for call in aioclient_mock.mock_calls]
    for call_headers in headers:
        assert_auth_headers(call_headers)
    assert headers[0]["quec-random-url"] != headers[1]["quec-random-url"]


async def test_fetch_user_devices_empty_list(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A genuinely empty account returns []."""
    aioclient_mock.get(
        EU + "/v2/binding/enduserapi/userDeviceList",
        json={"code": 200, "data": {"list": []}},
    )
    assert await fetch_user_devices(hass, "token", "eu") == []


async def test_fetch_user_devices_legacy_list_data(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A data payload that is itself a list is accepted (legacy shape)."""
    aioclient_mock.get(
        EU + "/v2/binding/enduserapi/userDeviceList",
        json={
            "code": 200,
            "data": [
                {"productKey": "p", "deviceKey": "d", "deviceName": "N"},
            ],
        },
    )
    devices = await fetch_user_devices(hass, "token", "eu")
    assert devices == [{"product_key": "p", "device_key": "d", "name": "N"}]


async def test_fetch_user_devices_data_without_list_returns_empty(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A success envelope without a device list is treated as empty."""
    aioclient_mock.get(
        EU + "/v2/binding/enduserapi/userDeviceList",
        json={"code": 200, "data": {"count": 0}},
    )
    assert await fetch_user_devices(hass, "token", "eu") == []


async def test_fetch_user_devices_api_error_raises(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A non-200 envelope raises instead of hiding the failure as "no devices"."""
    aioclient_mock.get(
        EU + "/v2/binding/enduserapi/userDeviceList",
        json={"code": 4003, "msg": "token expired"},
    )
    with pytest.raises(CloudAuthError, match="code 4003"):
        await fetch_user_devices(hass, "token", "eu")


async def test_fetch_user_devices_malformed_body_raises(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A JSON body that is not an envelope raises CloudAuthError."""
    aioclient_mock.get(
        EU + "/v2/binding/enduserapi/userDeviceList", json=[1, 2, 3]
    )
    with pytest.raises(CloudAuthError, match="malformed"):
        await fetch_user_devices(hass, "token", "eu")


# ---------------------------------------------------------------------------
# fetch_auth_key
# ---------------------------------------------------------------------------


async def test_fetch_auth_key_read_only_success(
    hass: HomeAssistant, aioclient_mock, caplog
) -> None:
    """The read-only getAuthKey succeeds and its secret never reaches the logs."""
    aioclient_mock.post(
        EU + "/v2/binding/enduserapi/getAuthKey",
        json={"code": 200, "data": {"authKey": AUTH_KEY_SECRET}},
    )

    with caplog.at_level(logging.DEBUG):
        key = await fetch_auth_key(hass, "token", "eu", "p11vxg", "A1B2C3D4E5F6")

    assert key == AUTH_KEY_SECRET
    assert aioclient_mock.call_count == 1
    assert AUTH_KEY_SECRET not in caplog.text
    method, url, data, headers = aioclient_mock.mock_calls[0]
    assert method.lower() == "post"
    assert str(url).endswith("/getAuthKey")
    assert data == {"pk": "p11vxg", "dk": "A1B2C3D4E5F6"}
    assert_auth_headers(headers)


async def test_fetch_auth_key_never_regenerates_by_default(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A failed read does NOT rotate the credential unless opted in."""
    aioclient_mock.post(
        EU + "/v2/binding/enduserapi/getAuthKey",
        json={"code": 4007, "msg": "no key"},
    )

    with pytest.raises(CloudAuthError, match="getAuthKey"):
        await fetch_auth_key(hass, "token", "eu", "p11vxg", "dk")

    assert aioclient_mock.call_count == 1
    assert all(
        "/regenerateAuthKey" not in str(url)
        for _m, url, _d, _h in aioclient_mock.mock_calls
    )


async def test_fetch_auth_key_regenerate_opt_in(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """With regenerate=True the rotation endpoint is the fallback."""
    calls: list[str] = []
    failed = AiohttpClientMockResponse(
        "post", EU, json={"code": 4007, "msg": "no key"}
    )
    rotated = AiohttpClientMockResponse(
        "post", EU, json={"code": 200, "data": {"authKey": AUTH_KEY_SECRET}}
    )

    async def side_effect(method, url, data):
        calls.append(str(url))
        return failed if len(calls) == 1 else rotated

    aioclient_mock.post(EU + "/v2/binding/enduserapi/getAuthKey", side_effect=side_effect)
    aioclient_mock.post(
        EU + "/v2/binding/enduserapi/regenerateAuthKey", side_effect=side_effect
    )

    key = await fetch_auth_key(
        hass, "token", "eu", "p11vxg", "dk", regenerate=True
    )

    assert key == AUTH_KEY_SECRET
    assert calls[0].endswith("/getAuthKey")
    assert calls[1].endswith("/regenerateAuthKey")


async def test_fetch_auth_key_success_payload_without_key(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A 200 envelope without authKey fails the fetch."""
    aioclient_mock.post(
        EU + "/v2/binding/enduserapi/getAuthKey",
        json={"code": 200, "data": {}},
    )
    with pytest.raises(CloudAuthError, match="no authKey"):
        await fetch_auth_key(hass, "token", "eu", "p11vxg", "dk")


async def test_fetch_auth_key_transport_error_becomes_cloud_error(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A transport failure is isolated and surfaces as CloudAuthError."""
    aioclient_mock.post(
        EU + "/v2/binding/enduserapi/getAuthKey",
        exc=aiohttp.ClientError("connection reset"),
    )
    with pytest.raises(CloudAuthError, match="connection reset"):
        await fetch_auth_key(hass, "token", "eu", "p11vxg", "dk")


# ---------------------------------------------------------------------------
# fetch_product_tsl
# ---------------------------------------------------------------------------


async def test_fetch_product_tsl_transforms_properties(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """The productTSL properties become the CONF_TSL blob."""
    aioclient_mock.get(
        EU + "/v2/binding/enduserapi/productTSL",
        json={
            "code": 200,
            "data": {
                "properties": [
                    {
                        "id": 89,
                        "code": "ac_charging_power_ios",
                        "dataType": {"type": "enum"},
                        "specs": [{"value": "0", "name": "25%"}],
                    },
                    {"id": 100, "code": "high_frequency_reporting"},
                ]
            },
        },
    )

    blob = await fetch_product_tsl(hass, "token", "eu", "p11vxg")

    assert blob["ac_charging_power_ios"]["id"] == 89
    assert blob["ac_charging_power_ios"]["specs"] == [{"value": "0", "name": "25%"}]
    assert blob["high_frequency_reporting"]["id"] == 100
    _method, url, _data, headers = aioclient_mock.mock_calls[0]
    assert "pk=p11vxg" in str(url)
    assert_auth_headers(headers)


async def test_fetch_product_tsl_error_raises(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A non-200 TSL fetch raises CloudAuthError."""
    aioclient_mock.get(
        EU + "/v2/binding/enduserapi/productTSL",
        json={"code": 5001, "msg": "unknown product"},
    )
    with pytest.raises(CloudAuthError, match="code=5001"):
        await fetch_product_tsl(hass, "token", "eu", "p11vxg")


async def test_fetch_product_tsl_array_body_raises(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A JSON-array body is a domain auth error, not an AttributeError."""
    aioclient_mock.get(
        EU + "/v2/binding/enduserapi/productTSL",
        json=[1, 2, 3],
    )
    with pytest.raises(CloudAuthError, match=r"code=\?"):
        await fetch_product_tsl(hass, "token", "eu", "p11vxg")


async def test_fetch_product_tsl_non_dict_data_has_no_properties(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A success envelope whose data is not a dict carries no properties."""
    aioclient_mock.get(
        EU + "/v2/binding/enduserapi/productTSL",
        json={"code": 200, "data": [1, 2, 3]},
    )
    assert await fetch_product_tsl(hass, "token", "eu", "p11vxg") == {}


async def test_missing_login_token_raises(monkeypatch) -> None:
    """A login envelope without a token is an auth failure, not a None return."""
    session = CloudSession("e@x.io", "pw", "eu")

    async def fake_login(hass, email, password, region_key):
        return {"token": None, "expires_at": 0}

    monkeypatch.setattr(cloud, "cloud_login", fake_login)

    with pytest.raises(CloudAuthError, match="no token"):
        await session.async_get_token(None)


# ---------------------------------------------------------------------------
# cloud_set_properties
# ---------------------------------------------------------------------------


async def test_cloud_set_properties_success(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A 200 envelope returns True and posts the batch body."""
    aioclient_mock.post(
        EU + "/v2/binding/enduserapi/batchControlDevice", json={"code": 200}
    )

    ok = await cloud_set_properties(
        hass, "token", "eu", "p11vxg", "A1B2C3D4E5F6", {"ac_charging_power_ios": 3}
    )

    assert ok is True
    _method, _url, data, headers = aioclient_mock.mock_calls[0]
    assert data["type"] == 2
    assert data["deviceList"] == [
        {"productKey": "p11vxg", "deviceKey": "A1B2C3D4E5F6"}
    ]
    assert json.loads(data["data"]) == [{"ac_charging_power_ios": 3}]
    assert_auth_headers(headers)


async def test_cloud_set_properties_business_rejection(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A non-200 envelope returns False (gateway rides on HTTP 200)."""
    aioclient_mock.post(
        EU + "/v2/binding/enduserapi/batchControlDevice",
        json={"code": 4001, "msg": "device offline"},
    )
    assert not await cloud_set_properties(
        hass, "token", "eu", "p11vxg", "dk", {"ac_charging_power_ios": 3}
    )


async def test_cloud_set_properties_malformed_body_returns_false(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A JSON-array 200 body fails the write without leaking AttributeError."""
    aioclient_mock.post(
        EU + "/v2/binding/enduserapi/batchControlDevice",
        json=[1, 2, 3],
    )
    assert not await cloud_set_properties(
        hass, "token", "eu", "p11vxg", "dk", {"ac_charging_power_ios": 3}
    )


async def test_cloud_set_properties_http_error(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """An HTTP gateway error returns False without JSON parsing."""
    aioclient_mock.post(
        EU + "/v2/binding/enduserapi/batchControlDevice",
        status=502,
        text="<html>bad gateway</html>",
    )
    assert not await cloud_set_properties(
        hass, "token", "eu", "p11vxg", "dk", {"ac_charging_power_ios": 3}
    )


async def test_cloud_set_properties_transport_error(
    hass: HomeAssistant, aioclient_mock
) -> None:
    """A transport exception returns False, never propagates."""
    aioclient_mock.post(
        EU + "/v2/binding/enduserapi/batchControlDevice",
        exc=aiohttp.ClientError("connection reset"),
    )
    assert not await cloud_set_properties(
        hass, "token", "eu", "p11vxg", "dk", {"ac_charging_power_ios": 3}
    )
