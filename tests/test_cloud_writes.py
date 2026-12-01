"""Tests for cloud-routed ENUM writes (cloud.py helpers, tsl.py code map).

The network paths (cloud_login / cloud_set_properties) are exercised only
via fakes -- the pure decision logic (JWT expiry parsing, token refresh
window, HA -> cloud code mapping) is what these tests pin down.
"""

import base64
import json
import time

from custom_components.pecron_local import cloud
from custom_components.pecron_local.cloud import (
    CloudAuthError,
    CloudSession,
    CloudWriteError,
)
from custom_components.pecron_local.tsl import ha_to_cloud_code


def make_jwt(payload: dict) -> str:
    """Craft a JWT-shaped token (standard base64, unpadded segments)."""
    header = base64.b64encode(b'{"alg":"HS256"}').decode().rstrip("=")
    # Compact separators keep the segment length predictable for the
    # padding edge cases below.
    body = base64.b64encode(
        json.dumps(payload, separators=(",", ":")).encode()
    ).decode().rstrip("=")
    sig = base64.b64encode(b"sig").decode().rstrip("=")
    return f"{header}.{body}.{sig}"


# --- _jwt_payload decodes the middle segment; padding handled for all %4 ---


def test_jwt_exp_and_uid() -> None:
    """The JWT payload exposes uid and exp."""
    token = make_jwt({"uid": "user1", "exp": 1750000000})
    payload = cloud._jwt_payload(token)
    assert payload["uid"] == "user1"
    assert payload["exp"] == 1750000000


def test_jwt_no_padding_needed() -> None:
    """A len % 4 == 0 body must not gain padding."""
    # Body of 21 bytes -> 28 base64 chars, len % 4 == 0: the padding
    # formula must add nothing here (`-len % 4` yields 0).
    raw = '{"uid":"u","exp":123}'
    assert len(raw) % 3 == 0
    token = make_jwt({"uid": "u", "exp": 123})
    payload = cloud._jwt_payload(token)
    assert payload == {"uid": "u", "exp": 123}


def test_jwt_non_dict_payload_returns_empty() -> None:
    """A JSON-array payload must never leak out of _jwt_payload."""
    # Callers do payload.get(...).
    array_body = base64.b64encode(b"[1,2,3]").decode().rstrip("=")
    token = f"header.{array_body}.sig"
    assert cloud._jwt_payload(token) == {}


def test_jwt_missing_exp() -> None:
    """A payload without exp keeps the key absent."""
    payload = cloud._jwt_payload(make_jwt({"uid": "u"}))
    assert "exp" not in payload


def test_jwt_garbage_token() -> None:
    """Malformed tokens decode to an empty payload."""
    assert cloud._jwt_payload("not-a-jwt") == {}
    assert cloud._jwt_payload("two.segments") == {}
    assert cloud._jwt_payload("") == {}


def test_jwt_urlsafe_segment_with_dash() -> None:
    """A base64url payload containing '-'/'_' decodes instead of falling back.

    ``{"uid":">"}`` encodes to a segment containing ``-``; the standard
    decoder raises binascii.Error on it, which silently dropped the uid/exp
    and made ``CloudSession`` fall back to the assumed 3600 s TTL.
    """
    body = (
        base64.urlsafe_b64encode(
            json.dumps({"uid": ">"}, separators=(",", ":")).encode()
        )
        .decode()
        .rstrip("=")
    )
    assert "-" in body or "_" in body
    token = f"header.{body}.sig"
    assert cloud._jwt_payload(token) == {"uid": ">"}

    exp_body = (
        base64.urlsafe_b64encode(
            json.dumps({"uid": "?", "exp": 1750000000}, separators=(",", ":")).encode()
        )
        .decode()
        .rstrip("=")
    )
    assert "-" in exp_body or "_" in exp_body
    assert cloud._jwt_payload(f"header.{exp_body}.sig") == {
        "uid": "?",
        "exp": 1750000000,
    }


def test_jwt_standard_alphabet_segment_unchanged() -> None:
    """A segment using the standard alphabet (+/) still decodes."""
    for uid in ("~~~", "???"):
        body = (
            base64.b64encode(
                json.dumps({"uid": uid}, separators=(",", ":")).encode()
            )
            .decode()
            .rstrip("=")
        )
        assert "+" in body or "/" in body
        assert cloud._jwt_payload(f"header.{body}.sig") == {"uid": uid}


def test_jwt_malformed_payload_segment_returns_empty() -> None:
    """A middle segment that is not decodable base64/json falls back to {}."""
    assert cloud._jwt_payload("header.$$$.sig") == {}
    assert cloud._jwt_payload("header.aGk.signature.extra") == {}


# --- token_stale: the 300 s refresh window (the established buffer) ---


def test_token_stale_no_token() -> None:
    """A session without a token is always stale."""
    session = CloudSession("e", "p", "na")
    assert session.token_stale(time.time())


def test_token_stale_fresh() -> None:
    """A token far from expiry is not stale."""
    session = CloudSession("e", "p", "na")
    session._token = "tok"
    session._expires_at = time.time() + 1000
    assert not session.token_stale(time.time())


def test_token_stale_inside_refresh_margin() -> None:
    """A token inside the 300 s margin is stale."""
    session = CloudSession("e", "p", "na")
    session._token = "tok"
    session._expires_at = time.time() + 200  # < 300 s margin
    assert session.token_stale(time.time())


def test_token_stale_expired() -> None:
    """An expired token is stale."""
    session = CloudSession("e", "p", "na")
    session._token = "tok"
    session._expires_at = time.time() - 1
    assert session.token_stale(time.time())


# --- async_get_token caches until the refresh window, then re-logins ---


def patch_login(monkeypatch, logins: list[dict], expires_in: float = 10000.0):
    """Patch cloud.cloud_login with a recording fake."""

    async def fake_login(hass, email, password, region_key):
        logins.append(
            {
                "email": email,
                "password": password,
                "region_key": region_key,
                "token": f"tok{len(logins) + 1}",
                "expires_at": time.time() + expires_in,
            }
        )
        return logins[-1]

    monkeypatch.setattr(cloud, "cloud_login", fake_login)


async def test_token_cached_across_calls(monkeypatch) -> None:
    """A fresh token is reused for the next fetch."""
    session = CloudSession("e@x.io", "pw", "eu")
    logins: list[dict] = []
    patch_login(monkeypatch, logins)

    first = await session.async_get_token(None)
    second = await session.async_get_token(None)
    assert first == "tok1"
    assert second == "tok1"
    assert len(logins) == 1
    assert logins[0]["email"] == "e@x.io"
    assert logins[0]["region_key"] == "eu"


async def test_relogin_near_expiry(monkeypatch) -> None:
    """A token landing inside the refresh margin triggers a re-login."""
    session = CloudSession("e@x.io", "pw", "na")
    logins: list[dict] = []
    patch_login(monkeypatch, logins, expires_in=100)

    first = await session.async_get_token(None)
    second = await session.async_get_token(None)
    assert first == "tok1"
    assert second == "tok2"
    assert len(logins) == 2


async def test_missing_exp_assumes_default_ttl(monkeypatch) -> None:
    """A login without exp gets the 1h default and is not immediately stale."""
    session = CloudSession("e@x.io", "pw", "na")
    logins: list[dict] = []

    async def fake_login(hass, email, password, region_key):
        logins.append({"token": "tok1", "expires_at": 0})
        return logins[-1]

    monkeypatch.setattr(cloud, "cloud_login", fake_login)

    token = await session.async_get_token(None)
    assert token == "tok1"
    assert not session.token_stale(time.time())


async def test_invalidate_token_forces_fresh_relogin(monkeypatch) -> None:
    """invalidate_token() marks the token stale so the next fetch re-logins."""
    # A server-side token revocation must not wait out the JWT expiry
    # window.
    session = CloudSession("e@x.io", "pw", "na")
    logins: list[dict] = []
    patch_login(monkeypatch, logins)

    first = await session.async_get_token(None)
    assert not session.token_stale(time.time())
    session.invalidate_token()
    assert session.token_stale(time.time())
    second = await session.async_get_token(None)
    assert first == "tok1"
    assert second == "tok2"
    assert len(logins) == 2


# --- Cloud writes use the cloud TSL code (reverse CLOUD_TSL_ALIASES) ---


def test_ha_to_cloud_identity_codes() -> None:
    """Codes without an alias map to themselves."""
    for code in (
        "ac_charging_power_ios",
        "device_standy_times_as",
        "machine_screen_light_as",
        "noastime_io",
    ):
        assert ha_to_cloud_code(code) == code


def test_ha_to_cloud_alias_maps_reverse() -> None:
    """An aliased HA code maps back to the cloud code."""
    assert ha_to_cloud_code("device_touch_locking_as") == "false_touch_us"


def test_ha_to_cloud_unknown_code_is_identity() -> None:
    """Unknown codes map to themselves."""
    assert ha_to_cloud_code("something_new") == "something_new"


def test_write_error_is_distinct_from_auth_error() -> None:
    """CloudWriteError and CloudAuthError must stay distinct classes."""
    # select.py maps only CloudWriteError to the user-facing error;
    # CloudAuthError from a failed re-login must be wrapped. Neither may
    # be a subclass of the other, or one except clause would swallow both.
    assert not issubclass(CloudWriteError, CloudAuthError)
    assert not issubclass(CloudAuthError, CloudWriteError)
    assert issubclass(CloudWriteError, Exception)
