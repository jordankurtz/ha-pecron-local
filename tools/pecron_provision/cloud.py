"""Standalone Pecron/Quectel cloud REST client (aiohttp only).

Standalone implementation without any Home Assistant dependency: the caller
owns a standalone ``aiohttp.ClientSession`` created by this class.

Used by the provisioning tool for the cloud-assisted paths: account
login, account registration (``checkEmailRegister`` → ``sendEmail`` code →
``emailPwdRegister``), device list/auth-key/TSL, the ``batchControlDevice``
write, and cloud device binding (``deviceBindingByPureBt`` /
``deviceBindingByNearField`` / ``batchGetPureBtResetCredentials`` /
``deviceInfo``). Request shapes, field names and SHA256 signatures follow
the Quectel protocol (see the individual method docstrings). The
cloud region endpoints/secrets are the same vendor values the integration
and the protocol use.

EXPERIMENTAL: no live cloud round trip has been validated from this tool.
"""
import base64
import hashlib
import json
import logging
import os
import secrets
import string
import sys
from typing import Any, Self
import uuid

import aiohttp

from . import __version__
from .const import REGIONS
from .protocol import aes_encrypt

_LOGGER = logging.getLogger(__name__)

# Total per-request timeout: covers a slow mobile/regional API round trip.
_CLOUD_TIMEOUT_S = 15.0

# The protocol identifies clients with ``[<model>][<manufacturer>][<device>]
# [<client_int>]``. The exact client build values are unavailable to this tool
# (and must not be invented), so the header carries the tool's real
# identity in the same shape. Set ``PECRON_CLIENT_INFO`` to override it with
# a client identity tuple if a server ever demands one.
_CLIENT_INFO_ENV = "PECRON_CLIENT_INFO"


def client_info_header() -> str:
    """Return the client identity header value (truthful, protocol shape).

    Resolution order: the ``PECRON_CLIENT_INFO`` environment override, else
    ``[pecron_provision][standalone][python<M.m>][<tool version>]``.
    """
    override = os.environ.get(_CLIENT_INFO_ENV)
    if override:
        return override
    release = f"{sys.version_info.major}.{sys.version_info.minor}"
    return f"[pecron_provision][standalone][python{release}][{__version__}]"

# Quectel business codes that mean "wrong end-user domain for this
# account": retry once against the region's fallback domain.
_DOMAIN_RETRY_CODES = {5015, 5031, 5420}


class CloudError(Exception):
    """Raised when a cloud request fails."""


class CloudAuthError(CloudError):
    """Raised when cloud authentication or credential fetch fails."""


class CloudRegisterError(CloudError):
    """Raised when account registration / email verification fails."""


class CloudBindError(CloudError):
    """Raised when a cloud device-binding request fails."""


def _jwt_payload(token: str) -> dict:
    """Decode the payload segment of a JWT; {} when unparseable/not a dict."""
    try:
        parts = token.split(".")
        payload_b64 = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.b64decode(payload_b64))
    except (IndexError, ValueError, TypeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _envelope_code(body: Any) -> int | None:
    """Coerce an envelope ``code`` to int, accepting numeric strings.

    Protocol fidelity: the response decoder accepts a numeric string
    (``"200"``) as equivalent to the number. Non-numeric, missing or absent
    codes yield None.
    """
    if not isinstance(body, dict):
        return None
    code = body.get("code")
    if not isinstance(code, (int, float, str)):
        return None
    try:
        return int(code)
    except ValueError:
        return None


def _encrypt_password(password: str) -> tuple[str, str]:
    """AES-encrypt ``password`` exactly like the protocol; returns (pwd, random).

    Protocol fidelity: the login flow and the email-registration endpoint
    both build the AES key/IV from the same 16-char uppercase-MD5
    hex[8:24] digest: key = that string, IV = its last 8 chars + first 8
    chars, AES/CBC/PKCS5, Base64 without line wrapping. The same scheme is
    reused for registration.
    """
    rand = "".join(
        secrets.choice(string.ascii_letters + string.digits) for _ in range(16)
    )
    # MD5 here is dictated by the vendor login protocol (it salts the AES
    # key/IV), not used for security. ``usedforsecurity=False`` keeps the
    # call working on FIPS-enforced hosts.
    md5 = hashlib.md5(rand.encode(), usedforsecurity=False).hexdigest().upper()
    aes_key = md5[8:24].encode()
    iv = (md5[8:24][8:16] + md5[8:24][0:8]).encode()
    # The default base64 encoder used by the client inserts a newline every
    # 76 characters; Python's ``b64encode`` does not. The difference only
    # shows up on very long passwords and the server accepts both forms, so
    # the unwrapped output is kept (documented divergence).
    enc_pwd = base64.b64encode(aes_encrypt(aes_key, iv, password.encode())).decode()
    return enc_pwd, rand


def make_auth_params(email: str, password: str, region: dict) -> dict:
    """Build the vendor's encrypted login params (matches the protocol)."""
    enc_pwd, rand = _encrypt_password(password)
    signature = hashlib.sha256(
        (email + enc_pwd + rand + region["user_domain_secret"]).encode()
    ).hexdigest()
    return {
        "email": email,
        "pwd": enc_pwd,
        "random": rand,
        "userDomain": region["user_domain"],
        "signature": signature,
    }


def _bind_signature(parts: str, region_secret: str) -> str:
    """SHA256 of the concatenated bind fields plus the user-domain secret.

    Protocol fidelity: SHA-256 is emitted as lowercase hex, and both bind
    methods concatenate the fields with no separator: PureBt =
    pk+dk+encryptedBindingCode+pwd,
    NearField = pk+dk+random+encryptedBindingSecret.
    """
    return hashlib.sha256((parts + region_secret).encode()).hexdigest()


class CloudClient:
    """Async context manager owning one aiohttp session and one region."""

    def __init__(
        self,
        region_key: str = "na",
        *,
        language: str | None = None,
        timeout_s: float = _CLOUD_TIMEOUT_S,
    ) -> None:
        """Store region/language; the HTTP session is created on enter."""
        if region_key not in REGIONS:
            raise CloudError(
                f"unknown region {region_key!r} (known: {', '.join(sorted(REGIONS))})"
            )
        self.region_key = region_key
        self.region = REGIONS[region_key]
        self.language = language
        self._timeout_s = timeout_s
        self._session: aiohttp.ClientSession | None = None

    async def __aenter__(self) -> Self:
        """Create the HTTP session."""
        self._session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=self._timeout_s)
        )
        return self

    async def __aexit__(self, *_exc_info: object) -> None:
        """Close the HTTP session."""
        session, self._session = self._session, None
        if session is not None:
            await session.close()

    @property
    def session(self) -> aiohttp.ClientSession:
        """Return the open session or raise when used outside the context."""
        if self._session is None:
            raise CloudError("CloudClient used outside its async context manager")
        return self._session

    def _headers(self, token: str | None = None) -> dict[str, str]:
        """Build the protocol's headers; Authorization only when a token is held."""
        headers = {
            "quec-random-url": str(uuid.uuid4()),
            "app-info": client_info_header(),
        }
        if token:
            headers["Authorization"] = token
        if self.language:
            headers["language"] = self.language
        return headers

    async def _post_json(
        self,
        url: str,
        payload: dict[str, Any] | list[dict[str, str]],
        headers: dict[str, str],
    ) -> Any:
        async with self.session.post(url, json=payload, headers=headers) as response:
            return await response.json(content_type=None)

    async def login(self, email: str, password: str) -> dict:
        """Log in and return {'token', 'uid', 'expires_at'}.

        Retries once against the region's fallback end-user domain when the
        backend answers with a domain-retry business code.
        """
        try:
            return await self._do_login(email, password, self.region)
        except CloudAuthError as primary_error:
            fallback_domain = self.region.get("user_domain_fallback")
            fallback_secret = self.region.get("user_domain_secret_fallback")
            if not fallback_domain or not fallback_secret:
                raise
            message = str(primary_error)
            if not any(f"code {code}" in message for code in _DOMAIN_RETRY_CODES):
                raise
            fallback_region = {
                **self.region,
                "user_domain": fallback_domain,
                "user_domain_secret": fallback_secret,
            }
            _LOGGER.debug("retrying login against fallback end-user domain")
            return await self._do_login(email, password, fallback_region)

    async def _do_login(self, email: str, password: str, region: dict) -> dict:
        params = make_auth_params(email, password, region)
        url = region["base_url"] + "/v2/enduser/enduserapi/emailPwdLogin"
        # Form-encoded login is what the client sends.
        async with self.session.post(url, data=params) as response:
            body = await response.json(content_type=None)
        if not isinstance(body, dict) or body.get("code") != 200:
            code = body.get("code") if isinstance(body, dict) else "?"
            msg = body.get("msg", "") if isinstance(body, dict) else ""
            raise CloudAuthError(f"login failed (code {code}): {msg or body}")
        token = body["data"]["accessToken"]["token"]
        payload = _jwt_payload(token)
        return {
            "token": token,
            "uid": payload.get("uid"),
            "expires_at": float(payload.get("exp") or 0.0),
        }

    # ------------------------------------------------------------------
    # User API (account check / email verification code / registration)
    # ------------------------------------------------------------------

    def _user_url(self, path: str) -> str:
        """Return an absolute end-user API URL for this region."""
        return self.region["base_url"] + "/v2/enduser/enduserapi/" + path

    async def check_email_register(self, email: str) -> bool:
        """Return True when ``email`` already has a Pecron account.

        Protocol fidelity: the email-check endpoint GETs
        ``/v2/enduser/enduserapi/checkEmailRegister`` with query params
        ``email`` and ``userDomain``; the response is declared
        ``boolean response type``, so only a JSON boolean is accepted — any other
        ``data`` is a malformed reply and raises ``CloudRegisterError``.

        The "true = already registered" semantic is **documented only / inferred**:
        it rests on the protocol error code ``error_email_already_registered``
        and the Boolean response type. The cited handler
        (the registration handler) is not in the Quectel protocol
        subset this tool was built from, so it is not verified against the protocol.
        """
        url = self._user_url("checkEmailRegister")
        params = {"email": email, "userDomain": self.region["user_domain"]}
        try:
            async with self.session.get(
                url, params=params, headers=self._headers()
            ) as response:
                body = await response.json(content_type=None)
        except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
            raise CloudRegisterError(f"checkEmailRegister failed: {exc}") from exc
        data = self._register_data(body, "checkEmailRegister")
        if not isinstance(data, bool):
            raise CloudRegisterError(
                "checkEmailRegister returned a non-boolean data field "
                f"({data!r}) — the protocol declares this response boolean"
            )
        return data

    async def send_register_email_code(self, email: str) -> dict:
        """Ask the cloud to email the registration verification code.

        Protocol fidelity: the registration code step calls
        ``sendEmail(type=1, email)`` (the email-send endpoint), a form POST
        to ``/v2/mail/enduserapi/v2/sendEmail`` carrying
        ``email``, ``emailType="1"`` and ``userDomain``. ``emailType`` 2 is
        the password-reset code. The legacy
        ``/enduserapi/sendEmailRegisterCode`` endpoint exists in
        the login flow but has no caller in the client wrapper.
        """
        url = self.region["base_url"] + "/v2/mail/enduserapi/v2/sendEmail"
        form = {
            "email": email,
            "emailType": "1",
            "userDomain": self.region["user_domain"],
        }
        try:
            async with self.session.post(
                url, data=form, headers=self._headers()
            ) as response:
                body = await response.json(content_type=None)
        except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
            raise CloudRegisterError(f"sendEmail failed: {exc}") from exc
        self._register_data(body, "sendEmail")
        return body

    async def register_by_email(
        self,
        email: str,
        code: str,
        password: str,
        *,
        nationality: int | str | None = None,
        lang: int | str | None = None,
        timezone: int | str | None = None,
        privacy_version: str | None = None,
        service_version: str | None = None,
    ) -> dict:
        """Register a new account with the emailed ``code``.

        Protocol fidelity (protocol path): the registration flow calls the
        email-registration endpoint, a form POST to
        ``/v2/enduser/enduserapi/emailPwdRegister`` with fields ``code``,
        ``pwd`` (AES, see ``_encrypt_password``), ``email``, ``random`` and
        ``userDomain``; ``nationality``/``lang``/``timezone`` are only sent
        when supplied and there is **no** ``signature`` field (unlike
        login). When both consent versions are given, the protocol's V2
        endpoint ``/v2/enduser/enduserapi/v2/emailPwdRegister`` is used
        instead with the JSON body ``registration JSON model`` (JSON field
        names), including ``agreementList`` = privacy(protocolType 1) +
        service(protocolType 2).
        Supplying exactly one of ``privacy_version``/``service_version``
        raises ``ValueError``: the protocol never builds a single-entry
        ``agreementList`` and the CLI enforces the same pairing.

        WARNING: this creates a real vendor account and must only be called
        with explicit user consent.
        """
        if (privacy_version is None) != (service_version is None):
            raise ValueError(
                "privacy_version and service_version must be supplied "
                "together — the protocol v2 register needs both consent records"
            )
        enc_pwd, rand = _encrypt_password(password)
        base = {
            "code": code,
            "pwd": enc_pwd,
            "email": email,
            "random": rand,
            "userDomain": self.region["user_domain"],
        }
        optional = {
            "nationality": nationality,
            "lang": lang,
            "timezone": timezone,
        }
        body: dict
        if privacy_version is not None and service_version is not None:
            params: dict[str, Any] = dict(base)
            params.update(
                {key: str(value) for key, value in optional.items() if value is not None}
            )
            params["agreementList"] = [
                {"privacyVersion": privacy_version, "protocolType": 1},
                {"privacyVersion": service_version, "protocolType": 2},
            ]
            url = self._user_url("v2/emailPwdRegister")
            try:
                body = await self._post_json(
                    url, params, headers=self._headers()
                )
            except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
                raise CloudRegisterError(
                    f"emailPwdRegister2 failed: {exc}"
                ) from exc
            self._register_data(body, "emailPwdRegister2")
            return body
        form = dict(base)
        form.update(
            {key: str(value) for key, value in optional.items() if value is not None}
        )
        url = self._user_url("emailPwdRegister")
        try:
            async with self.session.post(
                url, data=form, headers=self._headers()
            ) as response:
                body = await response.json(content_type=None)
        except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
            raise CloudRegisterError(f"emailPwdRegister failed: {exc}") from exc
        self._register_data(body, "emailPwdRegister")
        return body

    @staticmethod
    def _register_data(body: Any, what: str) -> Any:
        """Return ``data`` from a user-API body or raise CloudRegisterError.

        The envelope code is coerced with ``_envelope_code`` so a numeric
        string (``"200"``) is accepted like a protocol integer.
        """
        if _envelope_code(body) != 200:
            code = body.get("code") if isinstance(body, dict) else "?"
            msg = body.get("msg", "") if isinstance(body, dict) else ""
            raise CloudRegisterError(f"{what} failed (code {code}): {msg or body}")
        return body.get("data")

    async def fetch_user_devices(self, token: str) -> list[dict]:
        """Fetch the account's bound devices as {name, product_key, device_key}."""
        url = self.region["base_url"] + "/v2/binding/enduserapi/userDeviceList"
        async with self.session.get(
            url, headers=self._headers(token)
        ) as response:
            body = await response.json(content_type=None)
        if not isinstance(body, dict) or body.get("code") != 200:
            code = body.get("code") if isinstance(body, dict) else "?"
            msg = body.get("msg", "") if isinstance(body, dict) else ""
            raise CloudAuthError(f"device list failed (code {code}): {msg or body}")
        data = body.get("data", {})
        device_list = data.get("list", data) if isinstance(data, dict) else data
        if not isinstance(device_list, list):
            return []
        devices = []
        for device in device_list:
            product_key = device.get("productKey", "")
            device_key = device.get("deviceKey", "")
            name = device.get("productName", device.get("deviceName", "Unknown"))
            if product_key and device_key:
                devices.append(
                    {
                        "product_key": product_key,
                        "device_key": device_key,
                        "name": name,
                    }
                )
        return devices

    async def fetch_auth_key(
        self,
        token: str,
        product_key: str,
        device_key: str,
        *,
        regenerate: bool = False,
    ) -> str:
        """Fetch (or, with ``regenerate=True``, rotate) the device AES key.

        Transport is pinned per endpoint by the available evidence:

        - ``getAuthKey`` is sent **form-encoded** (``data={"pk", "dk"}``),
          the integration's shape. The endpoint is documented only
          with respect to the protocol.
        - ``regenerateAuthKey`` is verified against the protocol: POST with
          ``pk``/``dk`` as **query params** and no request body.

        WARNING: ``regenerate=True`` invalidates the key held by every other
        client.
        """
        key_fields = {"pk": product_key, "dk": device_key}
        attempts: list[tuple[str, dict[str, Any]]] = [("getAuthKey", {"data": key_fields})]
        if regenerate:
            attempts.append(("regenerateAuthKey", {"params": key_fields}))
        last_error = "no attempts made"
        for endpoint, request_kwargs in attempts:
            url = self.region["base_url"] + f"/v2/binding/enduserapi/{endpoint}"
            try:
                async with self.session.post(
                    url,
                    headers=self._headers(token),
                    **request_kwargs,
                ) as response:
                    body = await response.json(content_type=None)
            except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
                last_error = f"{endpoint}: {exc}"
                continue
            if not isinstance(body, dict) or body.get("code") != 200:
                code = body.get("code") if isinstance(body, dict) else "?"
                msg = body.get("msg", "") if isinstance(body, dict) else ""
                last_error = f"{endpoint}: code={code} msg={msg}"
                continue
            data = body.get("data") or {}
            auth_key = data.get("authKey") if isinstance(data, dict) else None
            if not isinstance(auth_key, str) or not auth_key:
                last_error = f"{endpoint}: response carries no authKey"
                continue
            _LOGGER.debug("authKey fetched via %s (len=%d)", endpoint, len(auth_key))
            return auth_key
        raise CloudAuthError(
            f"failed to get authKey for {device_key}: {last_error}"
        )

    # ------------------------------------------------------------------
    # Device binding API (cloud-assisted provisioning)
    # ------------------------------------------------------------------

    def _binding_url(self, path: str) -> str:
        """Return an absolute binding API URL for this region."""
        return self.region["base_url"] + "/v2/binding/enduserapi/" + path

    async def batch_get_pure_bt_reset_credentials(
        self, token: str, devices: list[tuple[str, str]]
    ) -> dict:
        """Fetch reset credentials for PureBt devices from the cloud.

        Protocol fidelity: the reset-credential endpoint POSTs
        a JSON **array** of ``reset-credential entry`` objects
        (``{"pk": ..., "dk": ...}``) to
        ``/v2/binding/enduserapi/batchGetPureBtResetCredentials`` and parses
        ``reset-credential result`` = ``{successList, failList}`` whose entries
        are ``{pk, dk, resetCredentials, msg}``. The client calls this before
        sending ``28695 {id1:1, id7:resetCode}`` for a V3/near-field bind.
        """
        url = self._binding_url("batchGetPureBtResetCredentials")
        payload = [{"pk": pk, "dk": dk} for pk, dk in devices]
        try:
            body = await self._post_json(url, payload, self._headers(token))
        except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
            raise CloudBindError(
                f"batchGetPureBtResetCredentials failed: {exc}"
            ) from exc
        data = self._bind_data(body, "batchGetPureBtResetCredentials")
        success = data.get("successList") if isinstance(data, dict) else None
        fail = data.get("failList") if isinstance(data, dict) else None
        return {
            "success": success if isinstance(success, list) else [],
            "fail": fail if isinstance(fail, list) else [],
        }

    async def bind_device_by_pure_bt(
        self,
        token: str,
        *,
        product_key: str,
        device_key: str,
        encrypted_binding_code: str,
        random: str,
        encrypted_new_binding_secret: str,
        encrypted_old_binding_secret: str | None = None,
        password: str = "",
        device_name: str | None = None,
        capabilities_bitmask: int = 0,
    ) -> dict:
        """Register a PureBt (V2) binding; returns the response ``data``.

        Protocol fidelity: the pure-BT bind endpoint sends a JSON
        object to ``/v2/binding/enduserapi/deviceBindingByPureBt`` with
        exactly ``encryptedBindingCode``, ``pk``, ``dk``, ``pwd``,
        ``random``, optional ``deviceName``/``capabilitiesBitmask``/
        ``encryptedNewBindingSecret``/``encryptedOldBindingSecret`` and
        ``signature`` = SHA256(pk + dk + encryptedBindingCode + pwd +
        userDomainSecret). The response model is ``Unit``: a 200 carries no
        key, so the credential must come from the device's 28695 ``id9`` or
        from ``deviceInfo.bindingCode``.
        """
        for name, value in (
            ("encrypted_binding_code", encrypted_binding_code),
            ("random", random),
            ("encrypted_new_binding_secret", encrypted_new_binding_secret),
        ):
            if not value:
                raise ValueError(f"pure-BT bind needs {name}")
        url = self._binding_url("deviceBindingByPureBt")
        signature = _bind_signature(
            product_key
            + device_key
            + encrypted_binding_code
            + password,
            self.region["user_domain_secret"],
        )
        payload: dict[str, str] = {
            "encryptedBindingCode": encrypted_binding_code,
            "pk": product_key,
            "dk": device_key,
            "pwd": password,
            "random": random,
            "signature": signature,
        }
        if device_name:
            payload["deviceName"] = device_name
        if capabilities_bitmask > 0:
            payload["capabilitiesBitmask"] = str(capabilities_bitmask)
        if encrypted_new_binding_secret:
            payload["encryptedNewBindingSecret"] = encrypted_new_binding_secret
        if encrypted_old_binding_secret:
            payload["encryptedOldBindingSecret"] = encrypted_old_binding_secret
        try:
            body = await self._post_json(url, payload, self._headers(token))
        except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
            raise CloudBindError(f"deviceBindingByPureBt failed: {exc}") from exc
        data = self._bind_data(body, "deviceBindingByPureBt")
        return data if isinstance(data, dict) else {}

    async def bind_device_by_near_field(
        self,
        token: str,
        *,
        product_key: str,
        device_key: str,
        random: str,
        encrypted_binding_secret: str,
        password: str = "",
        device_name: str | None = None,
        capabilities_bitmask: int = 0,
    ) -> dict:
        """Register a NearField (V3) binding; returns ``data`` incl. authKey.

        Protocol fidelity: the near-field bind endpoint sends a JSON
        object to ``/v2/binding/enduserapi/deviceBindingByNearField`` with
        ``pk``, ``dk``, ``pwd``, ``random``, optional ``deviceName`` /
        ``capabilitiesBitmask``, ``encryptedBindingSecret`` and
        ``signature`` = SHA256(pk + dk + random + encryptedBindingSecret +
        userDomainSecret). The response model the near-field bind response
        carries ``productName``/``productLogo``/``bindingMode`` and the
        ``authKey`` the client then uses for BLE login.
        """
        for name, value in (
            ("random", random),
            ("encrypted_binding_secret", encrypted_binding_secret),
        ):
            if not value:
                raise ValueError(f"near-field bind needs {name}")
        url = self._binding_url("deviceBindingByNearField")
        signature = _bind_signature(
            product_key + device_key + random + encrypted_binding_secret,
            self.region["user_domain_secret"],
        )
        payload: dict[str, str] = {
            "pk": product_key,
            "dk": device_key,
            "pwd": password,
            "random": random,
            "encryptedBindingSecret": encrypted_binding_secret,
            "signature": signature,
        }
        if device_name:
            payload["deviceName"] = device_name
        if capabilities_bitmask > 0:
            payload["capabilitiesBitmask"] = str(capabilities_bitmask)
        try:
            body = await self._post_json(url, payload, self._headers(token))
        except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
            raise CloudBindError(
                f"deviceBindingByNearField failed: {exc}"
            ) from exc
        data = self._bind_data(body, "deviceBindingByNearField")
        return data if isinstance(data, dict) else {}

    async def fetch_device_info(
        self, token: str, product_key: str, device_key: str
    ) -> dict:
        """Return the account's device record from the ``deviceInfo`` endpoint.

        Protocol fidelity: the device-info endpoint GETs
        ``/v2/binding/enduserapi/deviceInfo`` with query params ``pk``/``dk``
        and parses the device-info response; its ``bindingCode`` field is the
        credential the protocol base64-encodes before BLE login
        (the protocol's login credential handling).
        """
        url = self._binding_url("deviceInfo")
        params = {"pk": product_key, "dk": device_key}
        try:
            async with self.session.get(
                url, params=params, headers=self._headers(token)
            ) as response:
                body = await response.json(content_type=None)
        except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
            raise CloudBindError(f"deviceInfo failed: {exc}") from exc
        data = self._bind_data(body, "deviceInfo")
        return data if isinstance(data, dict) else {}

    @staticmethod
    def _bind_data(body: Any, what: str) -> Any:
        """Return ``data`` from a binding-API body or raise CloudBindError.

        The envelope code is coerced with ``_envelope_code`` so a numeric
        string (``"200"``) is accepted like a protocol integer.
        """
        if _envelope_code(body) != 200:
            code = body.get("code") if isinstance(body, dict) else "?"
            msg = body.get("msg", "") if isinstance(body, dict) else ""
            raise CloudBindError(f"{what} failed (code {code}): {msg or body}")
        return body.get("data")

    async def fetch_product_tsl(self, token: str, product_key: str) -> list[dict]:
        """Fetch the manufacturer's productTSL ``properties[]`` list."""
        url = self.region["base_url"] + "/v2/binding/enduserapi/productTSL"
        async with self.session.get(
            url, params={"pk": product_key}, headers=self._headers(token)
        ) as response:
            body = await response.json(content_type=None)
        if not isinstance(body, dict) or body.get("code") != 200:
            code = body.get("code") if isinstance(body, dict) else "?"
            msg = body.get("msg", "") if isinstance(body, dict) else ""
            raise CloudAuthError(f"productTSL failed (code {code}): {msg or body}")
        data = body.get("data")
        properties = data.get("properties") if isinstance(data, dict) else None
        return properties if isinstance(properties, list) else []

    async def batch_control_device(
        self,
        token: str,
        product_key: str,
        device_key: str,
        properties: dict[str, int],
        *,
        allow_form_fallback: bool = True,
    ) -> tuple[bool, str]:
        """POST ``batchControlDevice``; retry form-encoded on failure.

        The primary request mirrors the protocol/integration JSON body. The
        fallback posts the vendor's form fields, including a ``json`` field
        with the property list and
        ``cacheTime=86400,isCache=2,isCover=2,dataFormat=2,type=2``.
        Returns ``(accepted, detail)``.
        """
        url = self.region["base_url"] + "/v2/binding/enduserapi/batchControlDevice"
        body = {
            "data": json.dumps([{code: value} for code, value in properties.items()]),
            "deviceList": [
                {"productKey": product_key, "deviceKey": device_key}
            ],
            "type": 2,
        }
        detail = ""
        try:
            result = await self._post_json(url, body, self._headers(token))
            if isinstance(result, dict) and result.get("code") == 200:
                return True, "accepted (json body)"
            code = result.get("code") if isinstance(result, dict) else "?"
            detail = f"json body rejected (code {code})"
        except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
            detail = f"json body failed: {exc}"
        if not allow_form_fallback:
            return False, detail
        _LOGGER.debug("batchControlDevice json path failed: %s — trying form", detail)
        form = {
            "json": json.dumps([{code: value} for code, value in properties.items()]),
            "deviceList": json.dumps(
                [{"productKey": product_key, "deviceKey": device_key}]
            ),
            "cacheTime": "86400",
            "isCache": "2",
            "isCover": "2",
            "dataFormat": "2",
            "type": "2",
        }
        try:
            async with self.session.post(
                url, data=form, headers=self._headers(token)
            ) as response:
                result = await response.json(content_type=None)
        except (aiohttp.ClientError, TimeoutError, ValueError) as exc:
            return False, f"form fallback failed: {exc} (after {detail})"
        if isinstance(result, dict) and result.get("code") == 200:
            return True, "accepted (form fallback)"
        code = result.get("code") if isinstance(result, dict) else "?"
        return False, f"form fallback rejected (code {code}); json: {detail}"
