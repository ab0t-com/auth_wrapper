"""0.1.6 — five error-contract defects, FOUND in the source before the fix.

(1) `AuthServiceError` put `service_url` / `original_error` in `details`, so the internal auth URL and the raw
    transport error reached the 503 body. Now: static body; both kept on the exception and logged server-side.
(2) `InsufficientScopeError` echoed the token's scopes (`details.provided`). Now: `required` only; `.token_scopes`.
(3) A 2xx from auth whose body is not a JSON object escaped as a bare ValueError / AttributeError (a 500, or for the
    JWKS fetch a non-dict returned as if it were a key set). Now: `AuthServiceError` → static 503.
(4) A custom check callback that RAISED was swallowed and answered 403 — a crash or an outage presented as a policy
    deny. Now: its own AuthError / HTTPException propagates; an infrastructure failure → 503; anything else → 500;
    logged with the traceback. Another check's real answer still wins.
(5) `client.check_permission` with no credential raised `AuthServiceError` (a 403 in 0.1.5, a 503 after the 0.1.6 outage fix). A
    missing credential is a client fact, not an outage → 401 `TokenNotFoundError` (RFC 6750 §3.1).

Real objects: AuthConfig, a real httpx.AsyncClient behind respx, the library's own exception handlers, FastAPI
TestClient (raise_server_exceptions=False, so a pre-fix 500 is observed as a 500). Each gate has a control.
Rows marked RED failed before the fix.
"""

from __future__ import annotations

import asyncio
import logging
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
import respx
from structlog.testing import capture_logs
from fastapi import Depends, FastAPI, HTTPException
from fastapi.testclient import TestClient

from ab0t_auth import AuthCheckError, PermissionCheckUnavailableError
from ab0t_auth.client import check_permission, fetch_jwks, validate_token
from ab0t_auth.core import AuthConfig, AuthenticatedUser, AuthMethod, PermissionCheckRequest, TokenType
from ab0t_auth.dependencies import optional_auth, require_auth, require_permission
from ab0t_auth.errors import (
    AuthServiceError,
    InsufficientScopeError,
    PermissionDeniedError,
    TokenNotFoundError,
    map_http_error,
)
from ab0t_auth.guard import AuthGuard
from ab0t_auth.middleware import register_auth_exception_handlers

AUTH_URL = "https://auth.test.ab0t.com"
PERM_URL = f"{AUTH_URL}/permissions/check"
STATIC_503 = {"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}
STATIC_500 = {"error": "AUTH_CHECK_ERROR", "message": "Internal server error"}
INTERNAL_URL = "http://auth-internal.svc.cluster.local:8001/permissions/check"


def _user() -> AuthenticatedUser:
    return AuthenticatedUser(user_id="user_123", email="u@example.com", org_id="org_abc",
                             permissions=("users:read",), roles=("user",),
                             auth_method=AuthMethod.JWT, token_type=TokenType.BEARER)


def _config(fallback: str = "deny") -> AuthConfig:
    return AuthConfig(auth_url=AUTH_URL, org_id="org_abc", algorithms=("RS256",), audience="test-api",
                      issuer=AUTH_URL, permission_check_mode="server", permission_fallback=fallback)


def _guard(config: AuthConfig | None = None) -> AuthGuard:
    guard = MagicMock(spec=AuthGuard)
    guard.config = MagicMock(api_key_header="X-API-Key", header_name="Authorization")
    guard._config = config or _config()
    guard._http_client = httpx.AsyncClient()
    guard._permission_cache = None
    guard.authenticate_or_raise = AsyncMock(return_value=_user())
    return guard


def _client(dependency=None, *, raise_in_route: Exception | None = None) -> TestClient:
    app = FastAPI()
    register_auth_exception_handlers(app)

    if dependency is not None:
        @app.get("/x")
        async def route(user=Depends(dependency)):
            return {"user_id": user.user_id if user else None}
    else:
        @app.get("/x")
        async def route():
            raise raise_in_route

    return TestClient(app, raise_server_exceptions=False)


def _run(coro_fn):
    async def go():
        async with httpx.AsyncClient() as client:
            return await coro_fn(client)
    return asyncio.run(go())


# ============================================================================= (1) AuthServiceError body is static
def test_auth_service_error_body_is_static_and_keeps_the_cause_server_side():
    e = AuthServiceError("Failed to check permission", service_url=INTERNAL_URL, original_error="[Errno 111] refused")
    assert e.to_dict() == STATIC_503                                       # RED: details carried url + error
    assert e.service_url == INTERNAL_URL and e.original_error == "[Errno 111] refused"   # kept for logs
    assert str(e) == "Failed to check permission" and e.status_code == 503
    assert not e.details                                                   # RED: nothing a renderer could leak


def test_auth_service_error_cause_is_logged_once():
    with capture_logs() as logs:
        AuthServiceError("Failed to check permission", service_url=INTERNAL_URL, original_error="refused")
    hits = [r for r in logs if r.get("event") == "auth_service_error"]
    assert len(hits) == 1, logs                                            # RED: never logged
    assert hits[0]["service_url"] == INTERNAL_URL and hits[0]["original_error"] == "refused"  # ab0t-auth-0.1.6: reviewed (log, not body)


def test_a_503_response_does_not_leak_the_internal_url_or_cause():
    r = _client(raise_in_route=AuthServiceError("Failed", service_url=INTERNAL_URL, original_error="refused")).get("/x")
    assert r.status_code == 503
    assert r.json() == STATIC_503                                          # RED
    assert "svc.cluster.local" not in r.text and "refused" not in r.text


def test_control_mapped_5xx_is_the_same_static_503():
    e = map_http_error(502, "Auth service returned HTTP 502")
    assert isinstance(e, AuthServiceError) and e.to_dict() == STATIC_503 and str(e) == "Auth service returned HTTP 502"


# ============================================================================= (2) no scope echo
def test_insufficient_scope_body_names_required_not_the_tokens_scopes():
    e = InsufficientScopeError(required_scopes=["billing:write"], token_scopes=["billing:read", "secret:thing"])
    assert e.to_dict()["details"] == {"required": ["billing:write"]}      # RED: also had "provided"
    assert "secret:thing" not in str(e.to_dict())
    assert e.token_scopes == ["billing:read", "secret:thing"] and e.status_code == 403


def test_control_insufficient_scope_without_required_has_no_details():
    assert "details" not in InsufficientScopeError(token_scopes=["a"]).to_dict()


# ============================================================================= (3) 2xx non-JSON → static 503
BAD_2XX = {
    "html page": httpx.Response(200, text="<html>proxy login</html>"),
    "truncated json": httpx.Response(200, text='{"allowed": tr'),
    "json array": httpx.Response(200, json=[{"allowed": True}]),
    "json string": httpx.Response(200, json="ok"),
}


@pytest.mark.parametrize("shape", list(BAD_2XX))
def test_a_2xx_that_is_not_a_json_object_is_a_static_503_not_a_500(shape):
    guard = _guard()
    with respx.mock:
        respx.post(PERM_URL).mock(return_value=BAD_2XX[shape])
        r = _client(require_permission(guard, "admin:access")).get("/x", headers={"Authorization": "Bearer t"})
    assert r.status_code == 503, (r.status_code, r.text)                  # RED: 500
    assert r.json() == STATIC_503


@pytest.mark.parametrize("shape", list(BAD_2XX))
@pytest.mark.parametrize("call", ["check_permission", "validate_token", "fetch_jwks"])
def test_client_functions_raise_auth_service_error_on_a_bad_2xx(call, shape):
    cfg = _config()
    fn = {
        "check_permission": lambda c: check_permission(c, cfg, "Bearer t", PermissionCheckRequest("u", "a:b")),
        "validate_token": lambda c: validate_token(c, cfg, "Bearer t"),
        "fetch_jwks": lambda c: fetch_jwks(c, cfg),
    }[call]
    with respx.mock:
        respx.route().mock(return_value=BAD_2XX[shape])
        with pytest.raises(AuthServiceError):                              # RED: ValueError / AttributeError / none
            _run(fn)


def test_control_a_valid_2xx_is_still_read():
    with respx.mock:
        respx.post(PERM_URL).mock(return_value=httpx.Response(200, json={"allowed": True}))
        r = _run(lambda c: check_permission(c, _config(), "Bearer t", PermissionCheckRequest("u", "a:b")))
    assert r.allowed is True


# ============================================================================= (4) a raising check is never a deny
def _boom_value(user, request):
    raise ValueError("bug in the callback")


def _boom_timeout(user, request):
    raise TimeoutError("db timed out")


async def _boom_connect(user, request):
    raise httpx.ConnectError("tenant service refused")


def _deny_404(user, request):
    raise HTTPException(status_code=404, detail="Not Found")


def _own_deny(user, request):
    raise PermissionDeniedError("Access denied - different organization")


def _true(user, request):
    return True


def _false(user, request):
    return False


@pytest.mark.parametrize("cb,status,body", [
    (_boom_value, 500, STATIC_500),
    (_boom_timeout, 503, STATIC_503),
    (_boom_connect, 503, STATIC_503),
])
def test_a_check_callback_that_raises_is_500_or_503_by_cause_never_403(cb, status, body):
    r = _client(require_auth(_guard(), check=cb)).get("/x", headers={"Authorization": "Bearer t"})
    assert r.status_code == status, (r.status_code, r.text)               # RED: 403
    assert r.json() == body
    assert "bug in the callback" not in r.text and "refused" not in r.text and "timed out" not in r.text


def test_a_callbacks_own_http_exception_propagates():
    r = _client(require_auth(_guard(), check=_deny_404)).get("/x", headers={"Authorization": "Bearer t"})
    assert r.status_code == 404                                            # RED: 403


def test_control_a_callbacks_own_auth_error_is_still_its_answer():
    r = _client(require_auth(_guard(), check=_own_deny)).get("/x", headers={"Authorization": "Bearer t"})
    assert r.status_code == 403


@pytest.mark.parametrize("mode,checks,status", [
    ("any", [_boom_value, _true], 200),    # control: another check allows → the answer is known
    ("all", [_boom_value, _false], 403),   # control: another check denies → the answer is known
    ("any", [_boom_value, _false], 500),   # RED (was 403): nothing decided, one check could not be evaluated
    ("all", [_boom_timeout, _true], 503),  # RED (was 403)
    ("all", [_true, _true], 200),          # control
])
def test_another_checks_real_answer_still_wins(mode, checks, status):
    r = _client(require_auth(_guard(), checks=checks, check_mode=mode)).get("/x", headers={"Authorization": "Bearer t"})
    assert r.status_code == status, (mode, r.status_code, r.text)


def test_a_raising_callback_is_logged_with_its_traceback(caplog):
    """The callback's exception must be logged WITH its traceback (stdlib logger `ab0t_auth.dependencies`).

    2026-11-27 (found by a mutation run): the first version asserted `exc_info is not None`, which is
    vacuous — `logger.error(..., exc_info=False)` stores `exc_info=False` on the record (stdlib `Logger._log` only
    replaces a TRUTHY value), and `False is not None`. Now asserted on (1) the record's exc_info being the real
    (type, value, traceback) tuple of the callback's ValueError and (2) the EMITTED text (caplog's handler output)
    containing the formatted traceback — with a guard that the capture is non-empty, so neither check can pass
    vacuously. (This logger is stdlib `logging`, not structlog, so caplog does receive it; the non-empty guard proves
    that on every run.)
    """
    caplog.clear()
    with caplog.at_level(logging.ERROR, logger="ab0t_auth.dependencies"):
        r = _client(require_auth(_guard(), check=_boom_value)).get("/x", headers={"Authorization": "Bearer t"})
    assert r.status_code == 500                                            # the callback really ran and raised
    recs = [x for x in caplog.records if x.name == "ab0t_auth.dependencies" and x.levelno == logging.ERROR]
    assert recs, "nothing was captured from ab0t_auth.dependencies at ERROR — the assertions below would be vacuous"
    exc_info = recs[0].exc_info
    assert isinstance(exc_info, tuple) and exc_info[0] is ValueError, exc_info  # RED: False (exc_info=False)
    assert exc_info[2] is not None                                          # a real traceback object
    emitted = caplog.text
    assert emitted.strip(), "caplog emitted no text"
    assert "Traceback (most recent call last)" in emitted                  # RED: no traceback in the output
    assert "ValueError: bug in the callback" in emitted


def test_optional_auth_does_not_downgrade_a_crash_to_anonymous():
    r = _client(optional_auth(_guard(), check=_boom_value)).get("/x", headers={"Authorization": "Bearer t"})
    assert r.status_code == 500                                            # RED: 200 anonymous


def test_flask_runner_classifies_the_same_way():
    from werkzeug.exceptions import NotFound

    from ab0t_auth.flask import _run_auth_checks_sync

    with pytest.raises(AuthCheckError):                                    # RED: PermissionDeniedError
        _run_auth_checks_sync(_user(), lambda u: 1 / 0, None, "all", "Check failed")
    with pytest.raises(PermissionCheckUnavailableError):                   # RED
        _run_auth_checks_sync(_user(), lambda u: (_ for _ in ()).throw(TimeoutError("t")), None, "all", "x")
    with pytest.raises(NotFound):                                          # RED: PermissionDeniedError
        _run_auth_checks_sync(_user(), lambda u: (_ for _ in ()).throw(NotFound()), None, "all", "x")
    with pytest.raises(PermissionDeniedError):                             # control: a real False
        _run_auth_checks_sync(_user(), lambda u: False, None, "all", "x")


def test_decorator_runner_classifies_the_same_way():
    from ab0t_auth.decorators import _run_auth_checks

    req = MagicMock()
    with pytest.raises(PermissionCheckUnavailableError):                   # RED: bare TimeoutError
        asyncio.run(_run_auth_checks(_user(), req, _boom_timeout, None, "all", "x"))
    with pytest.raises(AuthCheckError):                                    # RED: bare ValueError
        asyncio.run(_run_auth_checks(_user(), req, _boom_value, None, "all", "x"))
    assert asyncio.run(_run_auth_checks(_user(), req, None, [_boom_value, _true], "any", "x")) is None   # RED (bare ValueError); another check allows


# ============================================================================= (5) no credential → 401
def test_no_credential_for_a_permission_check_is_401_not_503():
    with respx.mock:
        route = respx.post(PERM_URL).mock(return_value=httpx.Response(200, json={"allowed": True}))
        with pytest.raises(TokenNotFoundError) as ei:                      # RED: AuthServiceError
            _run(lambda c: check_permission(c, _config(), "", PermissionCheckRequest("u", "a:b")))
    assert not route.called and ei.value.status_code == 401


@pytest.mark.parametrize("fallback", ["deny", "client"])
def test_a_server_mode_route_reached_without_a_credential_is_401(fallback):
    """A guard that authenticated the caller some other way (bypass mode, a subclass reading a cookie) left nothing
    to forward to /permissions/check. That is not an outage (no 503) and not a policy answer (no 403)."""
    guard = _guard(_config(fallback))
    with respx.mock:
        route = respx.post(PERM_URL).mock(return_value=httpx.Response(200, json={"allowed": True}))
        r = _client(require_permission(guard, "users:read")).get("/x")    # no Authorization, no X-API-Key
    assert r.status_code == 401, (r.status_code, r.text)                  # RED: 503 (deny) / 200 (client)
    assert r.json()["error"] == "TOKEN_NOT_FOUND" and not route.called


def test_control_an_api_key_is_still_a_credential():
    with respx.mock:
        respx.post(PERM_URL).mock(return_value=httpx.Response(200, json={"allowed": True}))
        r = _run(lambda c: check_permission(c, _config(), "", PermissionCheckRequest("u", "a:b"), api_key="ab0t_sk_x"))
    assert r.allowed is True
