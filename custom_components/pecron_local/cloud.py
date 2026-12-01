"""Pecron/Quectel cloud backend: auth-key fetch and optional ENUM writes.

The auth-key/TSL fetches run only during config flow setup; the optional
CloudSession re-logins lazily for ENUM writes when the user enables the
"route enum through cloud connection" option. Readbacks never use the
cloud.
"""
import asyncio
import base64
import hashlib
import json
import logging
import secrets
import string
import time
import uuid

import aiohttp
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .const import REGIONS
from .protocol import tsl_properties_to_blob

# Total per-request timeout (15 s): covers a slow mobile/regional API round
# trip while keeping the config-flow form responsive — the user can retry
# from the form instead of waiting on a hung connection.
_CLOUD_TIMEOUT = aiohttp.ClientTimeout(total=15)

_LOGGER = logging.getLogger(__name__)

# The client identity header carries the
# ``[<model>][<manufacturer>][<device>][<client_int>]`` shape. The protocol
# fills it from the client build fields; Home Assistant has no standard build
# string, so it identifies itself in the same bracket shape and the backend
# treats the value as opaque client metadata.
_CLIENT_INFO = "[HomeAssistant][HomeAssistant][pecron_local][0]"


def _auth_headers(hass: HomeAssistant, token: str) -> dict[str, str]:
    """Headers for an authenticated Quectel REST call.

    ``Authorization`` is the raw token (no Bearer prefix), every request
    gets a fresh ``quec-random-url`` uuid4, and ``language`` reports the
    Home Assistant UI language.
    """
    return {
        "Authorization": token,
        "quec-random-url": str(uuid.uuid4()),
        "app-info": _CLIENT_INFO,
        "language": hass.config.language,
    }


class CloudAuthError(Exception):
    """Raised when cloud authentication fails."""


class CloudWriteError(Exception):
    """Raised when a cloud ENUM write could not be completed."""


def _jwt_payload(token: str) -> dict:
    """Decode the payload segment of a JWT; {} when unparseable/not a dict.

    JWT segments are base64url (RFC 7515): ``-``/``_`` replace ``+``/``/``,
    so the standard decoder rejects a segment that contains either
    ("Incorrect padding" from binascii.Error). The unpadded segment is
    padded to a multiple of 4 first; malformed input keeps the tolerant
    empty-dict fallback.
    """
    try:
        parts = token.split(".")
        payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(payload_b64))
    except (IndexError, ValueError, TypeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _make_auth_params(email: str, password: str, region: dict) -> dict:
    """Build encrypted login params (matches Pecron device protocol)."""
    rand = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(16))
    # MD5 here is dictated by the vendor login protocol (it salts the AES
    # key/IV), not used for security. ``usedforsecurity=False`` keeps the
    # call working on FIPS-enforced hosts where plain MD5 is disabled.
    md5 = hashlib.md5(rand.encode(), usedforsecurity=False).hexdigest().upper()
    aes_key = md5[8:24].encode()
    iv = (md5[8:24][8:16] + md5[8:24][0:8]).encode()

    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(password.encode()) + padder.finalize()
    cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    enc = cipher.encryptor()
    enc_pwd = base64.b64encode(enc.update(padded) + enc.finalize()).decode()

    sig_input = email + enc_pwd + rand + region["user_domain_secret"]
    signature = hashlib.sha256(sig_input.encode()).hexdigest()
    return {
        "email": email,
        "pwd": enc_pwd,
        "random": rand,
        "userDomain": region["user_domain"],
        "signature": signature,
    }


async def _do_login(session: aiohttp.ClientSession, email: str, password: str, region: dict) -> dict:
    params = _make_auth_params(email, password, region)
    url = region["base_url"] + "/v2/enduser/enduserapi/emailPwdLogin"
    async with session.post(url, data=params, timeout=_CLOUD_TIMEOUT) as resp:
        body = await resp.json(content_type=None)

    if body.get("code") != 200:
        raise CloudAuthError(f"Login failed (code {body.get('code')}): {body.get('msg', body)}")

    token = body["data"]["accessToken"]["token"]
    payload = _jwt_payload(token)
    _LOGGER.debug(
        "Cloud login ok (exp=%s, uid=%s)",
        payload.get("exp") or "none",
        bool(payload.get("uid")),
    )
    return {
        "token": token,
        "uid": payload.get("uid"),
        "expires_at": float(payload.get("exp") or 0.0),
    }


_DOMAIN_RETRY_CODES = {5015, 5031, 5420}


async def cloud_login(hass, email: str, password: str, region_key: str) -> dict:
    """Log in and return {'token', 'uid', 'expires_at'}. Raises CloudAuthError on failure."""
    region = REGIONS[region_key]
    session = async_get_clientsession(hass)
    try:
        return await _do_login(session, email, password, region)
    except CloudAuthError as primary_err:
        fallback_domain = region.get("user_domain_fallback")
        fallback_secret = region.get("user_domain_secret_fallback")
        if not fallback_domain or not fallback_secret:
            raise
        err = str(primary_err)
        if not any(f"code {c}" in err for c in _DOMAIN_RETRY_CODES):
            raise
        fallback_region = {**region, "user_domain": fallback_domain, "user_domain_secret": fallback_secret}
        return await _do_login(session, email, password, fallback_region)


async def fetch_user_devices(hass, token: str, region_key: str) -> list[dict]:
    """Fetch all devices bound to the user's account.

    Returns list of {name, product_key, device_key}. A genuinely empty
    account returns ``[]``; an API failure (non-200 envelope or malformed
    body) raises ``CloudAuthError`` so the config flow reports the failure
    instead of "no devices found".
    """
    region = REGIONS[region_key]
    session = async_get_clientsession(hass)
    url = region["base_url"] + "/v2/binding/enduserapi/userDeviceList"
    async with session.get(
        url, headers=_auth_headers(hass, token), timeout=_CLOUD_TIMEOUT
    ) as resp:
        body = await resp.json(content_type=None)
    if not isinstance(body, dict):
        raise CloudAuthError("device list fetch failed: malformed response")
    if body.get("code") != 200:
        _LOGGER.debug(
            "device list fetch failed: code=%s msg=%s",
            body.get("code"),
            body.get("msg", ""),
        )
        raise CloudAuthError(
            f"device list fetch failed (code {body.get('code')}): "
            f"{body.get('msg', body)}"
        )
    data = body.get("data", {})
    device_list = data.get("list", data) if isinstance(data, dict) else data
    if not isinstance(device_list, list):
        # Success envelope without a device list: treat as an empty account.
        _LOGGER.debug(
            "device list payload has no list (data=%s)",
            type(device_list).__name__,
        )
        return []
    devices = []
    for d in device_list:
        pk = d.get("productKey", "")
        dk = d.get("deviceKey", "")
        name = d.get("productName", d.get("deviceName", "Unknown"))
        if pk and dk:
            devices.append({"product_key": pk, "device_key": dk, "name": name})
    _LOGGER.debug("device list: %d devices", len(devices))
    return devices


async def fetch_auth_key(
    hass,
    token: str,
    region_key: str,
    product_key: str,
    device_key: str,
    *,
    regenerate: bool = False,
) -> str:
    """Fetch the device AES auth key from the cloud (base64 string).

    Always tries the read-only ``getAuthKey`` endpoint first. The
    ``regenerateAuthKey`` endpoint **rotates** the device credential,
    invalidating the key stored by any other client, so it is only called
    when the caller explicitly opts in with ``regenerate=True``. Raises
    CloudAuthError on failure.
    """
    region = REGIONS[region_key]
    session = async_get_clientsession(hass)
    endpoints = ["getAuthKey"]
    if regenerate:
        endpoints.append("regenerateAuthKey")
    last_error: str = "no attempts made"
    for endpoint in endpoints:
        url = region["base_url"] + f"/v2/binding/enduserapi/{endpoint}"
        try:
            async with session.post(
                url,
                data={"pk": product_key, "dk": device_key},
                headers=_auth_headers(hass, token),
                timeout=_CLOUD_TIMEOUT,
            ) as resp:
                body = await resp.json(content_type=None)
        except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
            last_error = f"{endpoint}: {exc}"
            _LOGGER.debug("authKey fetch failed: %s", last_error)
            continue
        if not isinstance(body, dict) or body.get("code") != 200:
            code = body.get("code") if isinstance(body, dict) else "?"
            msg = body.get("msg", "") if isinstance(body, dict) else ""
            last_error = f"{endpoint}: code={code} msg={msg}"
            _LOGGER.debug("authKey fetch failed: %s", last_error)
            continue
        data = body.get("data") or {}
        auth_key = data.get("authKey") if isinstance(data, dict) else None
        if not isinstance(auth_key, str) or not auth_key:
            last_error = f"{endpoint}: response carries no authKey"
            _LOGGER.debug("authKey fetch failed: %s", last_error)
            continue
        # Length only — the authKey itself is the device AES
        # credential and must never reach the logs.
        _LOGGER.debug("authKey fetched via %s (len=%d)", endpoint, len(auth_key))
        return auth_key
    raise CloudAuthError(f"Failed to get authKey for {device_key}: {last_error}")


async def fetch_product_tsl(hass, token: str, region_key: str, product_key: str) -> dict:
    """Fetch the product's TSL datapoint model and return the CONF_TSL blob.

    GET /v2/binding/enduserapi/productTSL?pk= —
    the manufacturer-authoritative dp ids and enum specs, transformed by
    protocol.tsl_properties_to_blob. Raises CloudAuthError on failure.
    """
    region = REGIONS[region_key]
    session = async_get_clientsession(hass)
    url = region["base_url"] + "/v2/binding/enduserapi/productTSL"
    async with session.get(
        url,
        params={"pk": product_key},
        headers=_auth_headers(hass, token),
        timeout=_CLOUD_TIMEOUT,
    ) as resp:
        body = await resp.json(content_type=None)
    if not isinstance(body, dict) or body.get("code") != 200:
        code = body.get("code") if isinstance(body, dict) else "?"
        msg = body.get("msg", "") if isinstance(body, dict) else ""
        raise CloudAuthError(
            f"productTSL for {product_key} failed: code={code} msg={msg}"
        )
    data = body.get("data")
    properties = data.get("properties") if isinstance(data, dict) else None
    if not isinstance(properties, list):
        # Success envelope without a properties[] list: no overrides.
        properties = []
    blob = tsl_properties_to_blob(properties)
    _LOGGER.debug("productTSL fetched for %s (%d properties)", product_key, len(blob))
    return blob


async def cloud_set_properties(
    hass,
    token: str,
    region_key: str,
    product_key: str,
    device_key: str,
    properties: dict,
) -> bool:
    """Set device properties via the cloud REST API (batchControlDevice).

    Cloud ENUM write helper.
    ``properties`` maps cloud TSL control codes to raw values (the ENUM
    index for selects). Returns True when the cloud accepted the command.
    """
    region = REGIONS[region_key]
    session = async_get_clientsession(hass)
    url = region["base_url"] + "/v2/binding/enduserapi/batchControlDevice"
    body = {
        "data": json.dumps([{code: value} for code, value in properties.items()]),
        "deviceList": [{"productKey": product_key, "deviceKey": device_key}],
        "type": 2,
    }
    try:
        async with session.post(
            url, json=body, headers=_auth_headers(hass, token), timeout=_CLOUD_TIMEOUT
        ) as resp:
            if resp.status != 200:
                # Gateway/proxy-level error (the Quectel business error
                # codes ride on HTTP 200) — log the status instead of
                # letting a non-JSON error body fail JSON parsing.
                _LOGGER.warning(
                    "cloud write failed: HTTP %s — keys: %s",
                    resp.status,
                    list(properties),
                )
                return False
            result = await resp.json(content_type=None)
    except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
        # Transport/gateway failure (connection error, timeout, non-JSON
        # error body): the write did not reach the device.
        _LOGGER.warning("cloud write failed: %s", exc)
        return False
    if not isinstance(result, dict) or result.get("code") != 200:
        # A malformed 200 body (JSON array/string/number) must fail the
        # write as a domain outcome instead of leaking AttributeError into
        # the select service call.
        _LOGGER.warning(
            "cloud write rejected: code=%s msg=%s — keys: %s",
            result.get("code") if isinstance(result, dict) else "?",
            result.get("msg", "") if isinstance(result, dict) else "",
            list(properties),
        )
        return False
    _LOGGER.debug(
        "cloud write accepted: code=%s — keys: %s",
        result.get("code"),
        list(properties),
    )
    return True


# Refresh the token this many seconds before its JWT expiry; a 300 s buffer
# avoids racing the expiry on the next cloud write.
_TOKEN_REFRESH_MARGIN_S = 300.0
# Assumed validity when the JWT carries no exp claim, so a tokenless-expiry
# backend cannot cause a login on every write.
_TOKEN_DEFAULT_TTL_S = 3600.0


class CloudSession:
    """Lazy cloud token manager for optional ENUM writes.

    Holds the account credentials stored on the entry and caches the login
    token in memory (never persisted); ``async_get_token`` re-logins only
    when the cached token is missing or within the refresh margin of its
    JWT expiry.
    """

    def __init__(self, email: str, password: str, region_key: str) -> None:
        """Store the account credentials and an empty token cache."""
        self._email = email
        self._password = password
        self._region_key = region_key
        self._token: str | None = None
        self._expires_at: float = 0.0
        self._lock = asyncio.Lock()

    def token_stale(self, now: float) -> bool:
        """True when the cached token is absent or stale at ``now``."""
        if self._token is None:
            return True
        return now >= self._expires_at - _TOKEN_REFRESH_MARGIN_S

    def invalidate_token(self) -> None:
        """Discard the cached token so the next fetch logs in fresh.

        Called when the cloud rejects a write the token should have
        authorized: the token may have been revoked server-side before
        its JWT expiry (e.g. another login invalidated it, or the assumed
        default TTL was optimistic for tokens without an exp claim) —
        waiting out the expiry window would only produce more failures.
        """
        self._token = None
        self._expires_at = 0.0

    async def async_get_token(self, hass) -> str:
        """Return a valid cloud token, re-logging in when stale."""
        async with self._lock:
            if self.token_stale(time.time()):
                data = await cloud_login(
                    hass, self._email, self._password, self._region_key
                )
                self._token = data["token"]
                expires_at = float(data.get("expires_at") or 0.0)
                if expires_at <= 0.0:
                    expires_at = time.time() + _TOKEN_DEFAULT_TTL_S
                    _LOGGER.debug(
                        "Cloud token carries no exp — assuming %ds TTL",
                        _TOKEN_DEFAULT_TTL_S,
                    )
                self._expires_at = expires_at
            token = self._token
        if token is None:
            # A malformed success envelope can carry a null token; surface it
            # as an auth failure instead of returning None to write callers.
            raise CloudAuthError("Cloud login returned no token")
        return token
