"""0.1.6 — the JWT path's error contract, FOUND in the source before the fix.

(1) A JWKS OUTAGE answered 401. PyJWT raises `PyJWKClientError` both for "the key set has no key for this kid" (a bad
    token — 401 is right) and for "the key set could not be fetched / is unusable" (an outage — 503). The library mapped
    every `PyJWKClientError` to `JWKSFetchError`, the guard turned that into a failed AuthResult, and `authenticate()`
    then collapsed it into NO_CREDENTIALS → 401 TOKEN_NOT_FOUND. Now `CooldownPyJWKClient` classifies by WHERE it failed
    — obtaining the set (`JWKSUnavailableError`) vs. matching the kid (plain `PyJWKClientError`) — never by message text;
    an outage is a static 503 on the FastAPI dependencies, the middleware, the route decorators and Flask.
(2) PyJWT's text was the JWT error message (`TokenExpiredError(str(e))`, `map_jwt_error`, `decode_token_unverified`'s
    `details.reason`). Now static; logged. (The auth service's `{"error": ...}` text for a rejected API key: same.)
(3) No RFC 6750 §3.1 `insufficient_scope` challenge on a 403 that names a missing scope / permission. Now set.
(4) A rejected credential got the "no credentials" challenge (`Bearer`): Flask always (`TokenNotFoundError`), FastAPI /
    middleware / route decorators for a rejected bearer token. Now `Bearer error="invalid_token"` (401).

Real objects: a real RSA key + JWK set, a real `CooldownPyJWKClient` (only its `fetch_data` — the network read — is
replaced), real PyJWT verification, AuthGuard / AuthMiddleware / @protected / the Flask extension, respx for the auth
service. Each gate has a control. Rows marked RED failed before the fix.
"""

from __future__ import annotations

import json
import time
from unittest.mock import AsyncMock, patch

import httpx
import jwt as pyjwt
import pytest
import respx
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI, Request
from fastapi.testclient import TestClient
from jwt import PyJWKClientConnectionError, PyJWKClientError
from jwt.algorithms import RSAAlgorithm
from structlog.testing import capture_logs

from ab0t_auth.core import AuthConfig, AuthenticatedUser
from ab0t_auth.dependencies import require_any_permission, require_auth, require_permission
from ab0t_auth.errors import (
    InsufficientScopeError,
    JWKSFetchError,
    PermissionDeniedError,
    TokenExpiredError,
    TokenInvalidError,
    map_jwt_error,
)
from ab0t_auth.guard import AuthGuard
from ab0t_auth.jwt import CooldownPyJWKClient, decode_token_unverified, validate_token_local
from ab0t_auth.middleware import AuthMiddleware, register_auth_exception_handlers

AUTH_URL = "https://auth.test.ab0t.com"
JWKS_URL = f"{AUTH_URL}/.well-known/jwks.json"
KEY_URL = f"{AUTH_URL}/auth/validate-api-key"
STATIC_503 = {"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}
INVALID_TOKEN = 'Bearer error="invalid_token"'

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_JWK = json.loads(RSAAlgorithm.to_jwk(_KEY.public_key()))
_JWK.update({"kid": "real-kid", "use": "sig", "alg": "RS256"})
KEY_SET = {"keys": [_JWK]}


def _config(**kw) -> AuthConfig:
    base = dict(auth_url=AUTH_URL, algorithms=("RS256",), audience="test-api", issuer=AUTH_URL)
    base.update(kw)
    return AuthConfig(**base)


def _token(kid: str = "real-kid", exp_in: int = 300, **claims) -> str:
    now = int(time.time())
    payload = {"sub": "user_123", "aud": "test-api", "iss": AUTH_URL, "iat": now, "exp": now + exp_in,
               "permissions": ["users:read"]}
    payload.update(claims)
    return pyjwt.encode(payload, _KEY, algorithm="RS256", headers={"kid": kid})


def _client(fetch) -> CooldownPyJWKClient:
    """A real CooldownPyJWKClient; only the network read (fetch_data) is replaced by `fetch`."""
    client = CooldownPyJWKClient(JWKS_URL, cache_jwk_set=True, lifespan=300)
    client.fetch_data = fetch  # type: ignore[method-assign]
    return client


def _ok():
    return json.loads(json.dumps(KEY_SET))


def _down():
    raise PyJWKClientConnectionError('Fail to fetch data from the url, err: "<urlopen error [Errno 111] refused>"')


FETCH_FAILURES = {
    "connection error": _down,
    "timeout": lambda: (_ for _ in ()).throw(TimeoutError("timed out")),
    "not a json object": lambda: [1, 2, 3],
    "no signing keys": lambda: {"keys": []},
    "garbage key": lambda: {"keys": [{"kty": "nope", "kid": "x"}]},
}


# ============================================================================= (1a) the distinction, at the fetch layer
@pytest.mark.parametrize("failure", list(FETCH_FAILURES))
def test_a_key_set_that_cannot_be_obtained_is_jwks_unavailable(failure):
    from ab0t_auth.jwt import JWKSUnavailableError                          # RED: does not exist

    client = _client(FETCH_FAILURES[failure])
    with pytest.raises(JWKSUnavailableError):
        client.get_signing_key("real-kid")
    assert issubclass(JWKSUnavailableError, PyJWKClientError)               # existing handlers still catch it


def test_control_an_unknown_kid_in_a_readable_set_is_not_an_outage():
    from ab0t_auth.jwt import JWKSUnavailableError

    client = _client(_ok)
    assert client.get_signing_key("real-kid").key_id == "real-kid"
    with pytest.raises(PyJWKClientError) as ei:
        client.get_signing_key("someone-elses-kid")
    assert not isinstance(ei.value, JWKSUnavailableError)


def test_inside_the_cooldown_after_a_failed_refetch_an_unknown_kid_is_still_an_outage():
    from ab0t_auth.jwt import JWKSUnavailableError

    state = {"up": True}

    def fetch():
        if state["up"]:
            return _ok()
        _down()

    client = _client(fetch)
    assert client.get_signing_key("real-kid")                               # primed
    state["up"] = False
    with pytest.raises(JWKSUnavailableError):                                # the forced refetch fails
        client.get_signing_key("rotated-kid")
    with pytest.raises(JWKSUnavailableError):                                # cooldown: the set may be stale
        client.get_signing_key("rotated-kid")
    assert client.get_signing_key("real-kid").key_id == "real-kid"           # cached keys still serve
    client._ab0t_last_forced_refresh = None                                  # cooldown over, auth is back
    state["up"] = True
    for _ in range(2):  # the refetch succeeded: inside the NEW cooldown an unknown kid is a real unknown kid again
        with pytest.raises(PyJWKClientError) as ei:
            client.get_signing_key("rotated-kid")
        assert not isinstance(ei.value, JWKSUnavailableError)                # control: a real unknown kid


@pytest.mark.parametrize("failure", list(FETCH_FAILURES))
def test_validate_token_local_maps_an_outage_to_jwks_fetch_error(failure):
    with pytest.raises(JWKSFetchError):
        validate_token_local(_token(), _client(FETCH_FAILURES[failure]), _config())


def test_validate_token_local_maps_an_unknown_kid_to_invalid_token():
    with pytest.raises(TokenInvalidError) as ei:                             # RED: JWKSFetchError (503 class)
        validate_token_local(_token(kid="forged-kid"), _client(_ok), _config())
    assert ei.value.details == {"reason": "unknown_kid"} and ei.value.status_code == 401


# ============================================================================= (1b) on the wire: 503 vs 401
def _guard(fetch=_ok, **kw) -> AuthGuard:
    guard = AuthGuard(config=_config(**kw))
    guard._http_client = httpx.AsyncClient()
    guard._jwk_client = _client(fetch)
    guard._initialized = True
    return guard


def _app(dep) -> TestClient:
    app = FastAPI()
    register_auth_exception_handlers(app)

    @app.get("/x")
    async def route(user: AuthenticatedUser = Depends(dep)):
        return {"user_id": user.user_id}

    return TestClient(app, raise_server_exceptions=False)


def _bearer(tok: str) -> dict:
    return {"Authorization": f"Bearer {tok}"}


@pytest.mark.parametrize("failure", list(FETCH_FAILURES))
def test_a_jwks_outage_is_a_503_not_a_401(failure):
    r = _app(require_auth(_guard(FETCH_FAILURES[failure]))).get("/x", headers=_bearer(_token()))
    assert r.status_code == 503, (failure, r.status_code, r.text)           # RED: 401 TOKEN_NOT_FOUND
    assert r.json() == STATIC_503 and "WWW-Authenticate" not in r.headers
    assert "refused" not in r.text and "jwks" not in r.text.lower()


@pytest.mark.parametrize("tok,why", [
    (lambda: _token(kid="forged-kid"), "unknown kid"),
    (lambda: _token(exp_in=-3600), "expired"),
    (lambda: _token(aud="other-service"), "wrong audience"),
    (lambda: "not.a.jwt", "malformed"),
])
def test_a_rejected_bearer_is_401_invalid_token_with_a_static_body(tok, why):
    r = _app(require_auth(_guard())).get("/x", headers=_bearer(tok()))
    assert r.status_code == 401, (why, r.text)
    assert r.headers["WWW-Authenticate"] == INVALID_TOKEN, why                # RED: bare "Bearer" (TOKEN_NOT_FOUND)
    assert r.json() == {"error": "TOKEN_INVALID", "message": "Invalid token"}
    assert "expired" not in r.text.lower() and "audience" not in r.text.lower()


def test_control_a_valid_token_and_no_credential():
    assert _app(require_auth(_guard())).get("/x", headers=_bearer(_token())).status_code == 200
    r = _app(require_auth(_guard())).get("/x")
    assert r.status_code == 401 and r.headers["WWW-Authenticate"] == "Bearer"


def test_a_jwks_outage_beside_a_rejected_api_key_is_still_a_503():
    with respx.mock:
        respx.post(KEY_URL).mock(return_value=httpx.Response(200, json={"valid": False}))
        r = _app(require_auth(_guard(_down))).get("/x", headers={**_bearer(_token()), "X-API-Key": "ab0t_sk_x"})
    assert r.status_code == 503                                              # RED: 401


def test_control_a_jwks_outage_beside_a_valid_api_key_authenticates_with_the_key():
    with respx.mock:
        respx.post(KEY_URL).mock(return_value=httpx.Response(200, json={"valid": True, "user_id": "svc_1"}))
        r = _app(require_auth(_guard(_down))).get("/x", headers={**_bearer(_token()), "X-API-Key": "ab0t_sk_x"})
    assert r.status_code == 200 and r.json()["user_id"] == "svc_1"


def test_middleware_required_path_outage_503_and_rejected_bearer_invalid_token():
    def app_for(guard):
        app = FastAPI()
        app.add_middleware(AuthMiddleware, guard=guard, require_auth_paths=["/x"])

        @app.get("/x")
        async def route():
            return {"ok": True}

        return TestClient(app)

    r = app_for(_guard(_down)).get("/x", headers=_bearer(_token()))
    assert r.status_code == 503 and r.json() == STATIC_503                   # RED: 401
    r = app_for(_guard()).get("/x", headers=_bearer(_token(kid="forged-kid")))
    assert r.status_code == 401 and r.headers["WWW-Authenticate"] == INVALID_TOKEN   # RED: bare Bearer


def test_route_decorator_outage_503_and_rejected_bearer_invalid_token():
    from ab0t_auth.decorators import protected

    def app_for(guard):
        app = FastAPI()
        register_auth_exception_handlers(app)

        @app.get("/x")
        @protected(guard)
        async def route(request: Request, auth_user=None):
            return {"user_id": auth_user.user_id}

        return TestClient(app, raise_server_exceptions=False)

    assert app_for(_guard(_down)).get("/x", headers=_bearer(_token())).status_code == 503   # RED: 401
    r = app_for(_guard()).get("/x", headers=_bearer(_token(kid="forged-kid")))
    assert r.status_code == 401 and r.headers["WWW-Authenticate"] == INVALID_TOKEN          # RED


def _flask_app(fetch=_ok):
    from flask import Flask

    from ab0t_auth.flask import Ab0tAuth, get_current_user, login_required

    app = Flask(__name__)
    auth = Ab0tAuth()
    auth.init_app(app, config=_config())
    auth._jwk_client = _client(fetch)

    @app.route("/needs-auth")
    @login_required
    def needs_auth():
        return {"user_id": get_current_user().user_id}

    return app


def test_flask_jwks_outage_is_503():
    r = _flask_app(_down).test_client().get("/needs-auth", headers=_bearer(_token()))
    assert r.status_code == 503 and r.json == STATIC_503                     # RED: 401


@pytest.mark.parametrize("headers", [
    {"X-API-Key": "ab0t_sk_bad"},
    _bearer("not.a.jwt"),
])
def test_flask_rejected_credential_is_401_invalid_token(headers):
    from ab0t_auth.core import ApiKeyValidationResponse

    with patch("ab0t_auth.flask.validate_api_key", AsyncMock(return_value=ApiKeyValidationResponse(valid=False))):
        r = _flask_app().test_client().get("/needs-auth", headers=headers)
    assert r.status_code == 401
    assert r.headers["WWW-Authenticate"] == INVALID_TOKEN                    # RED: bare "Bearer"


def test_flask_control_no_credential_keeps_the_bare_challenge():
    r = _flask_app().test_client().get("/needs-auth")
    assert r.status_code == 401 and r.headers["WWW-Authenticate"] == "Bearer"


# ============================================================================= (2) static JWT / API-key messages
def test_jwt_error_messages_are_static_and_pyjwt_text_is_logged():
    with capture_logs() as logs, pytest.raises(TokenExpiredError) as ei:
        validate_token_local(_token(exp_in=-3600), _client(_ok), _config(leeway_seconds=0))
    assert ei.value.message == "Token has expired"                           # RED: "Signature has expired"
    assert any(r.get("event") == "jwt_rejected" for r in logs)               # RED: not logged here


@pytest.mark.parametrize("exc,reason", [
    (pyjwt.InvalidSignatureError("Signature verification failed"), "invalid_signature"),
    (pyjwt.DecodeError("Invalid header padding"), "malformed_token"),   # no keyword in the text: typed now
    (pyjwt.InvalidAudienceError("Audience doesn't match"), "invalid_audience"),
    (pyjwt.InvalidIssuerError("Invalid issuer"), "invalid_issuer"),
])
def test_map_jwt_error_keeps_the_reason_and_drops_the_text(exc, reason):
    e = map_jwt_error(exc)
    assert e.message == "Invalid token" and e.details == {"reason": reason}   # RED: PyJWT's text as the message


def test_decode_token_unverified_reason_is_static():
    with pytest.raises(TokenInvalidError) as ei:
        decode_token_unverified("not-a-token")
    assert ei.value.details == {"reason": "malformed_token"}                 # RED: PyJWT's text


def test_a_rejected_api_keys_auth_text_is_not_the_401_message():
    guard = _guard()
    fake_key = "ab0t_sk_" + "live_9f"  # a FAKE key, assembled so no literal key-shaped string sits in a public file
    with respx.mock:
        respx.post(KEY_URL).mock(return_value=httpx.Response(
            200, json={"valid": False, "error": f"Key {fake_key} revoked by admin@acme-secret.example"}))
        r = _app(require_auth(guard)).get("/x", headers={"X-API-Key": fake_key})
    assert r.status_code == 401
    assert "acme-secret" not in r.text and "revoked" not in r.text           # RED
    assert r.json()["message"] == "Invalid API key"


# ============================================================================= (3) insufficient_scope on 403
def test_a_missing_permission_403_carries_the_insufficient_scope_challenge():
    r = _app(require_permission(_guard(), "admin:access")).get("/x", headers=_bearer(_token()))
    assert r.status_code == 403
    assert r.headers["WWW-Authenticate"] == 'Bearer error="insufficient_scope", scope="admin:access"'   # RED


def test_a_one_of_403_has_the_challenge_without_an_ambiguous_scope():
    r = _app(require_any_permission(_guard(), "admin:access", "admin:read")).get("/x", headers=_bearer(_token()))
    assert r.status_code == 403
    assert r.headers["WWW-Authenticate"] == 'Bearer error="insufficient_scope"'                          # RED


@pytest.mark.parametrize("exc,challenge", [
    (InsufficientScopeError(required_scopes=["billing:write", "billing:read"]),
     'Bearer error="insufficient_scope", scope="billing:write billing:read"'),
    (InsufficientScopeError(), 'Bearer error="insufficient_scope"'),
    (PermissionDeniedError("x", required_permission='bad"token'), 'Bearer error="insufficient_scope"'),
    (PermissionDeniedError("Access denied - different organization"), None),   # control: names nothing missing
])
def test_the_insufficient_scope_challenge_values(exc, challenge):
    assert exc.www_authenticate == challenge                                 # RED (403 rows had None)


def test_control_a_permission_allowed_is_200():
    r = _app(require_permission(_guard(), "users:read")).get("/x", headers=_bearer(_token()))
    assert r.status_code == 200
