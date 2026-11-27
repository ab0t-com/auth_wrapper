"""0.1.7 — a sign-in that needs a second step (MFA) is a typed `MFARequired`, and `verify_mfa` completes it.

FOUND in the 0.1.6 source: `client.login` mapped every non-2xx through `map_http_error`, so the auth service's answer to a
CORRECT password in an organization that requires MFA — 403 `{"detail": {"code": "mfa_required", "mfa_token": ...,
"methods": [...]}}` — became a bare `PermissionDeniedError("Auth service returned HTTP 403")`: the caller could not tell
"needs a second step" from "not allowed", and the `mfa_token` that completes the sign-in was unreachable. There was no
call for the second step.

The cases come from `tests/fixtures/mfa_challenge_vectors.json`, the file the Go client library reads too, so the two
libraries read the challenge the same way. Real objects: a real httpx.AsyncClient behind respx, AuthConfig, the
library's FastAPI exception handlers. RED before the change: the import of `MFARequired` / `verify_mfa` fails (every
test), and on a 0.1.6 tree with only the import stubbed, every "mfa" row raises a plain PermissionDeniedError.
"""

from __future__ import annotations

import asyncio
import json
import pathlib

import httpx
import pytest
import respx
from fastapi import FastAPI
from fastapi.testclient import TestClient

import ab0t_auth
from ab0t_auth.client import login, verify_mfa
from ab0t_auth.core import AuthConfig
from ab0t_auth.errors import (
    AuthError,
    AuthServiceError,
    MFARequired,
    PermissionDeniedError,
    RateLimitError,
    TokenInvalidError,
)
from ab0t_auth.middleware import register_auth_exception_handlers

AUTH_URL = "https://auth.test.example.com"
_FILE = json.loads((pathlib.Path(__file__).parent / "fixtures" / "mfa_challenge_vectors.json").read_text())
LOGIN = _FILE["login_replies"]
VERIFY = _FILE["verify"]
VERIFY_REPLIES = VERIFY["replies"]


def _config() -> AuthConfig:
    return AuthConfig(auth_url=AUTH_URL, org_id="org_fict", algorithms=("RS256",), audience="test-api", issuer=AUTH_URL)


def _run(coro_fn):
    async def go():
        async with httpx.AsyncClient() as client:
            return await coro_fn(client)
    return asyncio.run(go())


def _reply(v: dict) -> httpx.Response:
    return httpx.Response(v["status"], content=v["body"].encode(), headers={"Content-Type": "application/json"})


def _no_token_leak(exc: Exception, token: str | None) -> None:
    for text in (str(exc), repr(exc), json.dumps(getattr(exc, "to_dict", dict)()), json.dumps(getattr(exc, "details", {}))):
        assert "mfat_" not in text, text
        if token:
            assert token not in text, text


# ----------------------------------------------------------------------------- login
@pytest.mark.parametrize("v", LOGIN, ids=[v["name"] for v in LOGIN])
def test_login_reply_is_read_as_the_vector_says(v):
    with respx.mock:
        respx.post(f"{AUTH_URL}/auth/login").mock(return_value=_reply(v))
        if v["outcome"] == "tokens":
            out = _run(lambda c: login(c, _config(), "ana@example.com", "pw"))
            assert out.access_token == "example-access"
            return
        with pytest.raises(AuthError) as ei:
            _run(lambda c: login(c, _config(), "ana@example.com", "pw"))
    exc = ei.value
    if v["outcome"] == "mfa":
        assert isinstance(exc, MFARequired), type(exc)
        assert isinstance(exc, PermissionDeniedError)          # 0.1.6 handlers for the 403 still catch it
        assert exc.status_code == 403 and exc.code == "MFA_REQUIRED"
        assert exc.mfa_token == v["mfa_token"]
        assert list(exc.methods) == v["methods"]
        assert exc.enrollment_required is v["enrollment_required"]
        assert exc.expires_in == v["expires_in"]
        assert exc.www_authenticate is None
        _no_token_leak(exc, v["mfa_token"])
    elif v["outcome"] == "forbidden":
        assert isinstance(exc, PermissionDeniedError) and not isinstance(exc, MFARequired), type(exc)
    elif v["outcome"] == "unauthorized":
        assert isinstance(exc, TokenInvalidError), type(exc)
    else:  # pragma: no cover — a new outcome in the shared file must be handled here
        pytest.fail(f"unknown outcome {v['outcome']}")


def test_login_mfa_error_does_not_chain_the_response_that_carries_the_token():
    v = next(x for x in LOGIN if x["name"] == "challenge_any_factor")
    with respx.mock:
        respx.post(f"{AUTH_URL}/auth/login").mock(return_value=_reply(v))
        with pytest.raises(MFARequired) as ei:
            _run(lambda c: login(c, _config(), "ana@example.com", "pw"))
    assert ei.value.__cause__ is None and ei.value.__suppress_context__ is True


# ----------------------------------------------------------------------------- verify_mfa
def test_verify_mfa_sends_the_shared_request_and_returns_the_sign_in():
    ok = next(x for x in VERIFY_REPLIES if x["outcome"] == "tokens")
    req = VERIFY["request"]
    with respx.mock:
        route = respx.post(f"{AUTH_URL}{VERIFY['path']}").mock(return_value=_reply(ok))
        out = _run(lambda c: verify_mfa(c, _config(), req["mfa_token"], req["method"], req["code"]))
    assert route.called and route.call_count == 1
    sent = route.calls.last.request
    assert sent.method == VERIFY["method"]
    assert json.loads(sent.content) == req
    assert "authorization" not in {k.lower() for k in sent.headers.keys()}   # the mfa_token is the credential
    assert out.access_token == ok["access_token"] and out.refresh_token == ok["refresh_token"]
    assert out.user_id == ok["user_id"]


@pytest.mark.parametrize("v", [x for x in VERIFY_REPLIES if x["outcome"] != "tokens"],
                         ids=[x["name"] for x in VERIFY_REPLIES if x["outcome"] != "tokens"])
def test_verify_mfa_errors_are_typed(v):
    req = VERIFY["request"]
    with respx.mock:
        respx.post(f"{AUTH_URL}{VERIFY['path']}").mock(return_value=_reply(v))
        with pytest.raises(AuthError) as ei:
            _run(lambda c: verify_mfa(c, _config(), req["mfa_token"], req["method"], req["code"]))
    exc = ei.value
    want = {"unauthorized": TokenInvalidError, "mfa": MFARequired, "unavailable": AuthServiceError}[v["outcome"]]
    assert isinstance(exc, want), type(exc)
    if v["outcome"] == "mfa":
        assert exc.mfa_token is None
    for text in (str(exc), json.dumps(exc.to_dict())):
        assert req["mfa_token"] not in text and req["code"] not in text


def test_verify_mfa_too_many_codes_is_rate_limited():
    with respx.mock:
        respx.post(f"{AUTH_URL}/auth/mfa/verify").mock(return_value=httpx.Response(
            429, json={"detail": {"error": "mfa_locked", "message": "Too many failed verification attempts. Try again "
                                  "in 900 seconds.", "retry_after": 900}}, headers={"Retry-After": "900"}))
        with pytest.raises(RateLimitError):
            _run(lambda c: verify_mfa(c, _config(), "mfat_example-challenge-token", "totp", "000000"))


def test_verify_mfa_unreachable_is_unavailable():
    with respx.mock:
        respx.post(f"{AUTH_URL}/auth/mfa/verify").mock(side_effect=httpx.ConnectError("refused"))
        with pytest.raises(AuthServiceError) as ei:
            _run(lambda c: verify_mfa(c, _config(), "mfat_example-challenge-token", "totp", "287082"))
    assert ei.value.to_dict() == {"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}


def test_verify_mfa_2xx_without_a_token_is_unavailable():
    with respx.mock:
        respx.post(f"{AUTH_URL}/auth/mfa/verify").mock(return_value=httpx.Response(200, json={"user": {"id": "u"}}))
        with pytest.raises(AuthServiceError):
            _run(lambda c: verify_mfa(c, _config(), "mfat_example-challenge-token", "totp", "287082"))


# ----------------------------------------------------------------------------- the whole sign-in, as a caller writes it
def test_sign_in_with_a_second_step_end_to_end():
    """Ana's company requires MFA: the password raises MFARequired, her app's code completes the sign-in."""
    challenge = next(x for x in LOGIN if x["name"] == "challenge_app_only")
    ok = next(x for x in VERIFY_REPLIES if x["outcome"] == "tokens")

    async def sign_in(client):
        try:
            return await login(client, _config(), "ana@example.com", "pw")
        except MFARequired as exc:
            assert "totp" in exc.methods and not exc.enrollment_required
            return await verify_mfa(client, _config(), exc.mfa_token, "totp", "287082")

    with respx.mock:
        respx.post(f"{AUTH_URL}/auth/login").mock(return_value=_reply(challenge))
        verify = respx.post(f"{AUTH_URL}/auth/mfa/verify").mock(return_value=_reply(ok))
        out = _run(sign_in)
    assert out.access_token == "example-access"
    assert json.loads(verify.calls.last.request.content)["mfa_token"] == "mfat_example-challenge-token"


# ----------------------------------------------------------------------------- rendered by a service
def test_a_service_that_lets_it_propagate_answers_403_without_the_token():
    app = FastAPI()
    register_auth_exception_handlers(app)

    @app.post("/sign-in")
    async def route():
        raise MFARequired(mfa_token="mfat_example-challenge-token", methods=("totp",))

    r = TestClient(app).post("/sign-in")
    assert r.status_code == 403, r.text
    assert "mfat_" not in r.text
    assert r.json()["error"] == "MFA_REQUIRED"
    assert "www-authenticate" not in {k.lower() for k in r.headers.keys()}


def test_exported_at_the_package_root():
    assert ab0t_auth.MFARequired is MFARequired and "MFARequired" in ab0t_auth.__all__
