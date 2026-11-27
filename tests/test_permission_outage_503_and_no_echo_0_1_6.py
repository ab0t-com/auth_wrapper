"""0.1.6 — two defects in server-side permission checks (FOUND in the 0.1.5 source).

(a) A server-side permission check that cannot reach the auth service (network error, 5xx) answered **403**
    "Permission check failed: auth service unavailable" — an infrastructure failure dressed as a policy deny.
    Contract: "could not evaluate" is **503** (retryable, static body), never a 403. Still fail-closed: refused.
    `permission_fallback="client"` (opt-in: decide from the token's claims during an outage) is unchanged.
(b) `PermissionDeniedError` put the caller's FULL permission list in the response body
    (`details.user_permissions`). The body keeps `details.required` (like RFC 6750 insufficient_scope) and drops the
    list; it stays on the exception (`.user_permissions`) for server-side logs.

Real objects: AuthConfig, a real httpx.AsyncClient behind respx (the auth service's /permissions/check), the
library's own exception handlers (register_auth_exception_handlers), FastAPI TestClient. Each gate has a control.
Rows marked RED failed before the fix.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
import respx
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from ab0t_auth import PermissionCheckUnavailableError
from ab0t_auth.core import AuthConfig, AuthenticatedUser, AuthMethod, PermissionResult, TokenType
from ab0t_auth.dependencies import (
    require_all_permissions,
    require_any_permission,
    require_auth_and_permission,
    require_permission,
)
from ab0t_auth.errors import AuthServiceError, PermissionDeniedError
from ab0t_auth.guard import AuthGuard
from ab0t_auth.middleware import register_auth_exception_handlers
from ab0t_auth.permissions import verify_any_permission, verify_permission

AUTH_URL = "https://auth.test.ab0t.com"
PERM_URL = f"{AUTH_URL}/permissions/check"
USER_PERMS = ("users:read", "reports:view", "billing:secret-thing")


def _user() -> AuthenticatedUser:
    return AuthenticatedUser(user_id="user_123", email="u@example.com", org_id="org_abc", permissions=USER_PERMS,
                             roles=("user",), auth_method=AuthMethod.JWT, token_type=TokenType.BEARER)


def _config(fallback: str = "deny") -> AuthConfig:
    return AuthConfig(auth_url=AUTH_URL, org_id="org_abc", algorithms=("RS256",), audience="test-api",
                      issuer=AUTH_URL, permission_check_mode="server", permission_fallback=fallback)


def _guard(config: AuthConfig) -> AuthGuard:
    guard = MagicMock(spec=AuthGuard)
    guard.config = MagicMock(api_key_header="X-API-Key", header_name="Authorization")
    guard._config = config
    guard._http_client = httpx.AsyncClient()          # real client; respx answers for the auth service
    guard._permission_cache = None
    guard.authenticate_or_raise = AsyncMock(return_value=_user())
    return guard


def _app(dependency) -> TestClient:
    app = FastAPI()
    register_auth_exception_handlers(app)              # the library's own handlers → body = exc.to_dict()

    @app.get("/x")
    async def route(user: AuthenticatedUser = Depends(dependency)):
        return {"user_id": user.user_id}

    return TestClient(app)


OUTAGES = {
    "network error": dict(side_effect=httpx.ConnectError("connection refused")),
    "auth 500": dict(return_value=httpx.Response(500, json={"error": "boom"})),
    "auth 503": dict(return_value=httpx.Response(503, json={"detail": "Service temporarily unavailable"})),
}


# ----------------------------------------------------------------------------- (a) outage → 503
@pytest.mark.parametrize("outage", list(OUTAGES))
@pytest.mark.parametrize("factory", ["require_permission", "require_any_permission", "require_all_permissions",
                                     "require_auth_and_permission"])
def test_auth_outage_in_a_server_permission_check_is_503_not_403(outage, factory):
    guard = _guard(_config())
    dep = {"require_permission": lambda: require_permission(guard, "admin:access"),
           "require_any_permission": lambda: require_any_permission(guard, "admin:access", "admin:read"),
           "require_all_permissions": lambda: require_all_permissions(guard, "admin:access", "admin:read"),
           "require_auth_and_permission": lambda: require_auth_and_permission(guard, "admin:access")}[factory]()
    with respx.mock:
        respx.post(PERM_URL).mock(**OUTAGES[outage])
        r = _app(dep).get("/x", headers={"Authorization": "Bearer t"})
    assert r.status_code == 503, (r.status_code, r.text)          # RED: was 403
    body = r.json()
    assert body["error"] == "AUTH_SERVICE_ERROR" and body["message"] == "Service temporarily unavailable"
    text = r.text
    assert "auth.test.ab0t.com" not in text and "boom" not in text and "refused" not in text   # static body
    assert "billing:secret-thing" not in text


@pytest.mark.parametrize("allowed,status", [(True, 200), (False, 403)])
def test_control_a_real_answer_is_still_200_or_403(allowed, status):
    guard = _guard(_config())
    with respx.mock:
        respx.post(PERM_URL).mock(return_value=httpx.Response(200, json={"allowed": allowed}))
        r = _app(require_permission(guard, "admin:access")).get("/x", headers={"Authorization": "Bearer t"})
    assert r.status_code == status


@pytest.mark.parametrize("perm,status", [("users:read", 200), ("admin:access", 403)])
def test_control_permission_fallback_client_is_unchanged(perm, status):
    guard = _guard(_config(fallback="client"))
    with respx.mock:
        respx.post(PERM_URL).mock(side_effect=httpx.ConnectError("connection refused"))
        r = _app(require_permission(guard, perm)).get("/x", headers={"Authorization": "Bearer t"})
    assert r.status_code == status           # decided from the token's claims, as before (opt-in)


def test_control_a_patched_verify_returning_a_test_double_keeps_its_403():
    """Consumers patch verify_permission with a double that has no `unavailable` field (or a MagicMock, whose
    attributes are all truthy): that must stay the 0.1.5 answer (403), not become a 503 or an AttributeError."""
    from unittest.mock import patch

    guard = _guard(_config())
    for double in (MagicMock(allowed=False, reason="nope"), type("R", (), {"allowed": False, "reason": "nope"})()):
        with patch("ab0t_auth.dependencies.verify_permission", AsyncMock(return_value=double)):
            r = _app(require_permission(guard, "admin:access")).get("/x", headers={"Authorization": "Bearer t"})
        assert r.status_code == 403, (type(double).__name__, r.status_code, r.text)


def _run(coro_fn):
    async def go():
        async with httpx.AsyncClient() as client:
            return await coro_fn(client)
    return asyncio.run(go())


def test_verify_permission_on_an_outage_is_a_refusal_flagged_unavailable():
    """Direct callers keep a fail-closed refusal (allowed=False); the new flag says it was not a policy answer."""
    with respx.mock:
        respx.post(PERM_URL).mock(side_effect=httpx.ConnectError("x"))
        r = _run(lambda c: verify_permission(c, _config(), "Bearer t", _user(), "admin:access"))
    assert r.allowed is False and r.unavailable is True                   # RED: no flag before
    with respx.mock:
        respx.post(PERM_URL).mock(return_value=httpx.Response(200, json={"allowed": False}))
        r = _run(lambda c: verify_permission(c, _config(), "Bearer t", _user(), "admin:access"))
    assert r.allowed is False and r.unavailable is False                  # control: a real deny


def test_verify_any_permission_unavailable_only_when_nothing_allowed():
    calls = {"n": 0}

    def answer(request):
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.ConnectError("x")
        return httpx.Response(200, json={"allowed": True})

    with respx.mock:
        respx.post(PERM_URL).mock(side_effect=answer)
        r = _run(lambda c: verify_any_permission(c, _config(), "Bearer t", _user(), "a:b", "c:d"))
    assert r.allowed is True                                              # one evaluated permission allows
    with respx.mock:
        respx.post(PERM_URL).mock(side_effect=httpx.ConnectError("x"))
        r = _run(lambda c: verify_any_permission(c, _config(), "Bearer t", _user(), "a:b", "c:d"))
    assert r.allowed is False and r.unavailable is True                   # RED


def test_permission_result_positional_construction_is_unchanged():
    r = PermissionResult(False, "x:y", "no")
    assert r.unavailable is False and PermissionResult.deny("x:y", "no") == r


def test_the_unavailable_error_is_a_static_auth_service_error():
    e = PermissionCheckUnavailableError()
    assert isinstance(e, AuthServiceError) and e.status_code == 503
    assert e.to_dict() == {"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}


# ----------------------------------------------------------------------------- (b) no permission echo
def test_permission_denied_body_names_required_but_not_the_callers_permissions():
    e = PermissionDeniedError("Access denied", required_permission="admin:access", user_permissions=list(USER_PERMS))
    body = e.to_dict()
    assert body["details"] == {"required": "admin:access"}               # RED: also had user_permissions
    assert "billing:secret-thing" not in str(body)
    assert e.user_permissions == list(USER_PERMS)                         # kept server-side


def test_a_403_response_does_not_echo_the_callers_permissions():
    guard = _guard(_config())
    with respx.mock:
        respx.post(PERM_URL).mock(return_value=httpx.Response(200, json={"allowed": False}))
        r = _app(require_permission(guard, "admin:access")).get("/x", headers={"Authorization": "Bearer t"})
    assert r.status_code == 403
    assert r.json()["details"]["required"] == "admin:access"
    assert "user_permissions" not in r.text and "billing:secret-thing" not in r.text   # RED


def test_control_no_details_when_nothing_required():
    assert "details" not in PermissionDeniedError("nope", user_permissions=["a:b"]).to_dict()
