"""0.1.6 — six error-contract defects, FOUND in the source before the fix.

(A) API-key validation during an auth OUTAGE answered 401: `AuthGuard._authenticate_api_key` turned the
    `AuthServiceError` into `AuthResult.fail(e.code, …)` and `authenticate_or_raise` raised `TokenInvalidError` (the
    permission-check outage defect, on the authentication side). Same in the middleware, the route decorators and the Flask extension.
    Now: `AuthResult.unavailable` → 503 static; a real "invalid key" stays 401.
(B) No 401 carried `WWW-Authenticate` (RFC 6750 §3). Now: `Bearer` (no credential, §3.1: no error code) or
    `Bearer error="invalid_token"`, on the library's FastAPI handlers, the middleware and Flask.
(C) `JWKSFetchError` put `jwks_url` in the body (and the raw fetch error in the message). Now: static body.
(D) `client.login` / `client.refresh_token` read `data["access_token"]`: a 2xx without it was a bare KeyError (500);
    an empty / non-string token was returned as a token; a non-object `user` raised AttributeError. Now: AuthServiceError.
(E) A check callback returning a non-bool was read as False (403) by the dependencies / Flask and as TRUTHY (allow) by
    the route decorators. Now: AuthCheckError (500), logged; another check's real answer still wins.
(F) A server-mode deny's `reason` text from the auth service became the 403 message. Now: static; logged.

Real objects: AuthGuard + AuthConfig, a real httpx.AsyncClient behind respx, the library's own exception handlers /
middleware / Flask extension. Each gate has a control. Rows marked RED failed before the fix.
"""

from __future__ import annotations

import asyncio
import logging
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
import respx
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient
from structlog.testing import capture_logs

from ab0t_auth import AuthCheckError
from ab0t_auth.client import login, refresh_token
from ab0t_auth.core import AuthConfig, AuthenticatedUser, AuthMethod, AuthResult, TokenType
from ab0t_auth.dependencies import require_auth, require_permission
from ab0t_auth.errors import (
    AuthServiceError,
    JWKSFetchError,
    PermissionDeniedError,
    TokenExpiredError,
    TokenInvalidError,
    TokenNotFoundError,
)
from ab0t_auth.guard import AuthGuard
from ab0t_auth.middleware import AuthMiddleware, register_auth_exception_handlers
from ab0t_auth.permissions import verify_permission

AUTH_URL = "https://auth.test.ab0t.com"
KEY_URL = f"{AUTH_URL}/auth/validate-api-key"
PERM_URL = f"{AUTH_URL}/permissions/check"
KEY = "ab0t_sk_test_key"
STATIC_503 = {"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}
VALID_KEY = {"valid": True, "user_id": "svc_1", "org_id": "org_abc", "permissions": ["users:read"]}

OUTAGES = {
    "connect error": dict(side_effect=httpx.ConnectError("refused by auth-internal.svc")),
    "timeout": dict(side_effect=httpx.ReadTimeout("read timed out")),
    "auth 500": dict(return_value=httpx.Response(500, text="boom")),
    "auth 503": dict(return_value=httpx.Response(503, json={"detail": "Service temporarily unavailable"})),
    "auth 429": dict(return_value=httpx.Response(429, json={"detail": "slow down"})),
    "auth 404": dict(return_value=httpx.Response(404, json={"detail": "Not Found"})),
    "200 html": dict(return_value=httpx.Response(200, text="<html>proxy</html>")),
}


def _config(**kw) -> AuthConfig:
    base = dict(auth_url=AUTH_URL, org_id="org_abc", algorithms=("RS256",), audience="test-api", issuer=AUTH_URL)
    base.update(kw)
    return AuthConfig(**base)


def _guard(**kw) -> AuthGuard:
    guard = AuthGuard(config=_config(**kw))
    guard._http_client = httpx.AsyncClient()
    guard._initialized = True  # no JWKS client: a bearer is rejected locally; API keys go to respx
    return guard


def _app(dep) -> TestClient:
    app = FastAPI()
    register_auth_exception_handlers(app)

    @app.get("/x")
    async def route(user: AuthenticatedUser = Depends(dep)):
        return {"user_id": user.user_id}

    return TestClient(app, raise_server_exceptions=False)


def _user() -> AuthenticatedUser:
    return AuthenticatedUser(user_id="user_123", org_id="org_abc", permissions=("users:read",),
                             auth_method=AuthMethod.JWT, token_type=TokenType.BEARER)


# ============================================================================= (A) API-key outage → 503
@pytest.mark.parametrize("outage", list(OUTAGES))
def test_an_api_key_that_cannot_be_validated_is_503_not_401(outage):
    guard = _guard()
    with respx.mock:
        respx.post(KEY_URL).mock(**OUTAGES[outage])
        r = _app(require_auth(guard)).get("/x", headers={"X-API-Key": KEY})
    assert r.status_code == 503, (outage, r.status_code, r.text)          # RED: 401
    assert r.json() == STATIC_503
    assert "WWW-Authenticate" not in r.headers                             # not a credential verdict
    assert "svc" not in r.text and "boom" not in r.text and "timed out" not in r.text


@pytest.mark.parametrize("answer,status", [
    (httpx.Response(200, json={"valid": False, "error": "Key revoked"}), 401),
    (httpx.Response(401, json={"detail": "Invalid API key"}), 401),
    (httpx.Response(403, json={"detail": "Forbidden"}), 401),
    (httpx.Response(200, json=VALID_KEY), 200),
])
def test_control_a_real_key_answer_is_unchanged(answer, status):
    guard = _guard()
    with respx.mock:
        respx.post(KEY_URL).mock(return_value=answer)
        r = _app(require_auth(guard)).get("/x", headers={"X-API-Key": KEY})
    assert r.status_code == status, r.text


def test_the_guard_result_is_flagged_unavailable():
    guard = _guard()
    with respx.mock:
        respx.post(KEY_URL).mock(side_effect=httpx.ConnectError("x"))
        result = asyncio.run(guard.authenticate(api_key=KEY))
    assert result.success is False and result.unavailable is True         # RED: no flag
    assert result.error_message == "Service temporarily unavailable"
    with respx.mock:
        respx.post(KEY_URL).mock(return_value=httpx.Response(200, json={"valid": False}))
        result = asyncio.run(guard.authenticate(api_key=KEY))
    assert result.success is False and result.unavailable is False       # control: a real "invalid"


def test_a_guard_without_an_http_client_is_unavailable_not_invalid():
    guard = AuthGuard(config=_config())
    guard._initialized = True
    guard._http_client = None
    result = asyncio.run(guard.authenticate(api_key=KEY))
    assert result.unavailable is True                                       # RED: NOT_INITIALIZED → 401


def test_auth_result_positional_construction_is_unchanged():
    r = AuthResult(False, None, "X", "y")
    assert r.unavailable is False and r == AuthResult.fail("X", "y")


def test_middleware_required_path_answers_503_on_an_outage():
    guard = _guard()
    app = FastAPI()
    app.add_middleware(AuthMiddleware, guard=guard, require_auth_paths=["/x"])

    @app.get("/x")
    async def route():
        return {"ok": True}

    with respx.mock:
        respx.post(KEY_URL).mock(side_effect=httpx.ConnectError("x"))
        r = TestClient(app).get("/x", headers={"X-API-Key": KEY})
    assert r.status_code == 503 and r.json() == STATIC_503                 # RED: 401
    with respx.mock:
        respx.post(KEY_URL).mock(return_value=httpx.Response(200, json={"valid": False}))
        r = TestClient(app).get("/x", headers={"X-API-Key": KEY})
    assert r.status_code == 401                                             # control
    assert r.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'  # RED: no challenge (B)


def test_route_decorator_answers_503_on_an_outage():
    from ab0t_auth.decorators import protected

    guard = _guard()
    app = FastAPI()
    register_auth_exception_handlers(app)
    app.add_middleware(AuthMiddleware, guard=guard)

    @app.get("/x")
    @protected(guard)
    async def route(request: Request, auth_user=None):
        return {"user_id": auth_user.user_id}

    with respx.mock:
        respx.post(KEY_URL).mock(side_effect=httpx.ConnectError("x"))
        r = TestClient(app, raise_server_exceptions=False).get("/x", headers={"X-API-Key": KEY})
    assert r.status_code == 503, r.text                                     # RED: 401


def _flask_app():
    from flask import Flask

    from ab0t_auth.flask import Ab0tAuth, get_current_user, login_required

    app = Flask(__name__)
    auth = Ab0tAuth()
    auth.init_app(app, config=AuthConfig(auth_url=AUTH_URL, enable_jwt_auth=False))

    @app.route("/needs-auth")
    @login_required
    def needs_auth():
        return {"user_id": get_current_user().user_id}

    @app.route("/public")
    def public():
        u = get_current_user()
        return {"user_id": u.user_id if u else None}

    return app


def test_flask_login_required_answers_503_on_an_outage_and_public_routes_keep_working():
    app = _flask_app()
    with patch("ab0t_auth.flask.validate_api_key", AsyncMock(side_effect=AuthServiceError("down"))):
        c = app.test_client()
        r = c.get("/needs-auth", headers={"X-API-Key": KEY})
        assert r.status_code == 503 and r.json == STATIC_503                 # RED: 401
        assert c.get("/public", headers={"X-API-Key": KEY}).json["user_id"] is None   # control: unchanged


def test_flask_control_an_invalid_key_is_401_with_a_challenge():
    from ab0t_auth.core import ApiKeyValidationResponse

    app = _flask_app()
    with patch("ab0t_auth.flask.validate_api_key", AsyncMock(return_value=ApiKeyValidationResponse(valid=False))):
        r = app.test_client().get("/needs-auth", headers={"X-API-Key": KEY})
    assert r.status_code == 401
    assert r.headers["WWW-Authenticate"].startswith("Bearer")                 # RED (B): no challenge


# ============================================================================= (B) WWW-Authenticate on every 401
def test_no_credential_401_has_a_bare_bearer_challenge():
    r = _app(require_auth(_guard())).get("/x")
    assert r.status_code == 401
    assert r.headers["WWW-Authenticate"] == "Bearer"                          # RED


def test_rejected_credential_401_has_invalid_token_challenge():
    with respx.mock:
        respx.post(KEY_URL).mock(return_value=httpx.Response(200, json={"valid": False}))
        r = _app(require_auth(_guard())).get("/x", headers={"X-API-Key": KEY})
    assert r.status_code == 401
    assert r.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'  # RED


@pytest.mark.parametrize("exc,challenge", [
    (TokenNotFoundError(), "Bearer"),
    (TokenInvalidError("x"), 'Bearer error="invalid_token"'),
    (TokenExpiredError(), 'Bearer error="invalid_token"'),
    (PermissionDeniedError(), None),
    (AuthServiceError(), None),
])
def test_the_challenge_is_set_only_on_401s(exc, challenge):
    assert exc.www_authenticate == challenge                                 # RED: no attribute
    app = FastAPI()
    register_auth_exception_handlers(app)

    @app.get("/x")
    async def route():
        raise exc

    r = TestClient(app).get("/x")
    assert r.headers.get("WWW-Authenticate") == challenge


# ============================================================================= (C) static JWKS body
def test_jwks_fetch_error_body_is_static():
    url = "http://auth-internal.svc.cluster.local:8001/.well-known/jwks.json"
    with capture_logs() as logs:
        e = JWKSFetchError(f"Failed to fetch JWKS: [Errno 111] for url '{url}'", jwks_url=url)
    assert e.to_dict() == {"error": "JWKS_FETCH_ERROR", "message": "Service temporarily unavailable"}   # RED
    assert not e.details and e.jwks_url == url and e.status_code == 503
    assert [r for r in logs if r.get("event") == "jwks_fetch_error" and r["jwks_url"] == url]          # RED


# ============================================================================= (D) login / refresh without a token
BAD_TOKEN_REPLIES = {
    "missing": {"refresh_token": "r"},
    "empty": {"access_token": ""},
    "not a string": {"access_token": 12345},
}


@pytest.mark.parametrize("call", ["login", "refresh_token"])
@pytest.mark.parametrize("reply", list(BAD_TOKEN_REPLIES))
def test_a_2xx_without_a_usable_access_token_is_auth_service_error(call, reply):
    async def go():
        async with httpx.AsyncClient() as c:
            if call == "login":
                return await login(c, _config(), "u@example.com", "pw")
            return await refresh_token(c, _config(), "r")

    with respx.mock:
        respx.route().mock(return_value=httpx.Response(200, json=BAD_TOKEN_REPLIES[reply]))
        with pytest.raises(AuthServiceError):                                # RED: KeyError / returned as a token
            asyncio.run(go())


def test_login_tolerates_a_non_object_user_and_control_a_good_reply_is_read():
    async def go():
        async with httpx.AsyncClient() as c:
            return await login(c, _config(), "u@example.com", "pw")

    with respx.mock:
        respx.route().mock(return_value=httpx.Response(200, json={"access_token": "tok", "user": "bob", "user_id": "u1"}))
        r = asyncio.run(go())                                                # RED: AttributeError
    assert r.access_token == "tok" and r.user_id == "u1"


# ============================================================================= (E) non-bool callback → loud 500
def _returns(value):
    def cb(user, request):
        return value
    cb.__name__ = f"returns_{type(value).__name__}"
    return cb


def _true(user, request):
    return True


def _false(user, request):
    return False


def _fake_guard() -> AuthGuard:
    """Authenticates every request as _user() (the callback / the permission answer is what is under test)."""
    guard = MagicMock(spec=AuthGuard)
    guard.config = MagicMock(api_key_header="X-API-Key", header_name="Authorization")
    guard._config = _config()
    guard.authenticate_or_raise = AsyncMock(return_value=_user())
    return guard


@pytest.mark.parametrize("value", [None, "yes", 1, 0, [], _user()])
def test_a_non_bool_callback_return_is_a_500_not_a_403(value):
    r = _app(require_auth(_fake_guard(), check=_returns(value))).get("/x", headers={"Authorization": "Bearer t"})
    assert r.status_code == 500, (value, r.status_code)                     # RED: 403
    assert r.json() == {"error": "AUTH_CHECK_ERROR", "message": "Internal server error"}


@pytest.mark.parametrize("mode,checks,status", [
    ("any", [_returns(None), _true], 200),    # control: another check allows
    ("all", [_returns("yes"), _false], 403),  # control: another check denies
    ("all", [_returns("yes"), _true], 500),   # RED (was 403)
])
def test_another_checks_real_answer_still_wins_over_a_non_bool(mode, checks, status):
    r = _app(require_auth(_fake_guard(), checks=checks, check_mode=mode)).get("/x", headers={"Authorization": "Bearer t"})
    assert r.status_code == status, (mode, r.status_code, r.text)


def test_decorator_runner_no_longer_allows_a_truthy_non_bool(caplog):
    from ab0t_auth.decorators import _run_auth_checks

    with caplog.at_level(logging.ERROR, logger="ab0t_auth.decorators"):
        with pytest.raises(AuthCheckError):                                  # RED: returned None = ALLOWED
            asyncio.run(_run_auth_checks(_user(), MagicMock(), _returns("yes"), None, "all", "x"))
    assert any(r.levelno == logging.ERROR for r in caplog.records if r.name == "ab0t_auth.decorators")   # RED
    assert asyncio.run(_run_auth_checks(_user(), MagicMock(), _true, None, "all", "x")) is None          # control


def test_flask_runner_refuses_a_non_bool_loudly():
    from ab0t_auth.flask import _run_auth_checks_sync

    with pytest.raises(AuthCheckError):                                      # RED: PermissionDeniedError
        _run_auth_checks_sync(_user(), lambda u: None, None, "all", "x")
    with pytest.raises(PermissionDeniedError):                               # control
        _run_auth_checks_sync(_user(), lambda u: False, None, "all", "x")


# ============================================================================= (F) auth's deny reason stays server-side
SECRET_REASON = "User user_123 lacks role billing-admin in org acme-secret-subsidiary"


def test_a_server_deny_reason_from_auth_is_not_the_403_message():
    guard = _fake_guard()
    guard._config = _config(permission_check_mode="server")
    guard._http_client = httpx.AsyncClient()
    guard._permission_cache = None
    with respx.mock:
        respx.post(PERM_URL).mock(return_value=httpx.Response(200, json={"allowed": False, "reason": SECRET_REASON}))
        r = _app(require_permission(guard, "billing:admin")).get("/x", headers={"Authorization": "Bearer t"})
    assert r.status_code == 403
    assert "acme-secret-subsidiary" not in r.text and "billing-admin" not in r.text      # RED
    assert r.json()["details"] == {"required": "billing:admin"}


def test_verify_permission_keeps_the_reason_static_and_logs_auths_text():
    async def go():
        async with httpx.AsyncClient() as c:
            return await verify_permission(c, _config(permission_check_mode="server"), "Bearer t", _user(), "a:b")

    with respx.mock, capture_logs() as logs:
        respx.post(PERM_URL).mock(return_value=httpx.Response(200, json={"allowed": False, "reason": SECRET_REASON}))
        result = asyncio.run(go())
    assert result.allowed is False and result.reason == "Permission denied"  # RED: auth's text
    assert any(r.get("event") == "permission_denied_by_auth" and r.get("auth_reason") == SECRET_REASON for r in logs)


def test_control_a_client_mode_deny_message_is_unchanged():
    r = _app(require_permission(_fake_guard(), "admin:access")).get("/x", headers={"Authorization": "Bearer t"})
    assert r.status_code == 403 and "admin:access" in r.json()["message"]
