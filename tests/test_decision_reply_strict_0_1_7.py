"""0.1.7 — a 2xx reply with no JSON-boolean decision is "could not check" (503), never "denied" / "invalid".

FOUND in the 0.1.6 source: `check_permission` read `allowed` with `data.get("allowed") is True`, so a reply of `{}`,
`{"reason": ...}`, `{"allowed": null}` or `{"allowed": "true"}` became a policy deny (403, cached 5 s); the same rule on
`valid` turned such a reply from token / API-key validation into "invalid" (401). 0.1.6 already treated a body that is not
JSON, or not a JSON object, as an outage. A decision reply that does not carry the decision is the same thing: the auth
service did not answer the question. (OpenID AuthZEN's evaluation response makes the decision field REQUIRED for the
same reason.)

The cases come from `tests/fixtures/decision_reply_vectors.json`, the file the Go client library reads too, so the two
libraries cannot drift. Real objects: a real httpx.AsyncClient behind respx, AuthConfig, the library's FastAPI
dependency + exception handlers, a real PermissionCache. Rows whose vector is a JSON object without a boolean decision
were RED before the fix; empty / 204 / array / string / HTML bodies were already 503 in 0.1.6 (controls).
"""

from __future__ import annotations

import asyncio
import json
import pathlib
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
import respx
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from ab0t_auth.cache import PermissionCache
from ab0t_auth.client import check_permission, validate_api_key, validate_token
from ab0t_auth.core import AuthConfig, AuthenticatedUser, AuthMethod, PermissionCheckRequest, TokenType
from ab0t_auth.dependencies import require_permission
from ab0t_auth.errors import AuthServiceError
from ab0t_auth.guard import AuthGuard
from ab0t_auth.middleware import register_auth_exception_handlers

AUTH_URL = "https://auth.test.example.com"
VECTORS = json.loads((pathlib.Path(__file__).parent / "fixtures" / "decision_reply_vectors.json").read_text())["vectors"]


def _response(vector: dict, field: str) -> httpx.Response:
    body = vector["body"].replace("{FIELD}", field).encode()
    return httpx.Response(vector["status"], content=body)


def _config() -> AuthConfig:
    return AuthConfig(auth_url=AUTH_URL, org_id="org_fict", algorithms=("RS256",), audience="test-api",
                      issuer=AUTH_URL, permission_check_mode="server", permission_fallback="deny")


def _run(coro_fn):
    async def go():
        async with httpx.AsyncClient() as client:
            return await coro_fn(client)
    return asyncio.run(go())


# ----------------------------------------------------------------------------- the three client calls
@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_permission_check_reply_is_a_decision_or_unavailable(vector):
    req = PermissionCheckRequest(user_id="user_fict", permission="workspace.read.drive", org_id="org_fict")
    with respx.mock:
        respx.post(f"{AUTH_URL}/permissions/check").mock(return_value=_response(vector, "allowed"))
        if vector["outcome"] == "unavailable":
            with pytest.raises(AuthServiceError):
                _run(lambda c: check_permission(c, _config(), "Bearer t", req))
        else:
            out = _run(lambda c: check_permission(c, _config(), "Bearer t", req))
            assert out.allowed is (vector["outcome"] == "yes")


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_api_key_validation_reply_is_a_decision_or_unavailable(vector):
    with respx.mock:
        respx.post(f"{AUTH_URL}/auth/validate-api-key").mock(return_value=_response(vector, "valid"))
        if vector["outcome"] == "unavailable":
            with pytest.raises(AuthServiceError):
                _run(lambda c: validate_api_key(c, _config(), "ab0t_sk_fictional"))
        else:
            out = _run(lambda c: validate_api_key(c, _config(), "ab0t_sk_fictional"))
            assert out.valid is (vector["outcome"] == "yes")


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_token_validation_reply_is_a_decision_or_unavailable(vector):
    with respx.mock:
        respx.post(f"{AUTH_URL}/auth/validate").mock(return_value=_response(vector, "valid"))
        if vector["outcome"] == "unavailable":
            with pytest.raises(AuthServiceError):
                _run(lambda c: validate_token(c, _config(), "Bearer t"))
        else:
            out = _run(lambda c: validate_token(c, _config(), "Bearer t"))
            assert out.valid is (vector["outcome"] == "yes")


# ----------------------------------------------------------------------------- what the person sees
def _user() -> AuthenticatedUser:
    return AuthenticatedUser(user_id="user_fict", email="dana@fictional-co.example", org_id="org_fict",
                             permissions=(), roles=("user",), auth_method=AuthMethod.JWT, token_type=TokenType.BEARER)


def _app(cache: PermissionCache) -> TestClient:
    guard = MagicMock(spec=AuthGuard)
    guard.config = MagicMock(api_key_header="X-API-Key", header_name="Authorization")
    guard._config = _config()
    guard._http_client = httpx.AsyncClient()
    guard._permission_cache = cache
    guard.authenticate_or_raise = AsyncMock(return_value=_user())
    app = FastAPI()
    register_auth_exception_handlers(app)

    @app.get("/drive")
    async def route(user: AuthenticatedUser = Depends(require_permission(guard, "workspace.read.drive"))):
        return {"user_id": user.user_id}

    return TestClient(app)


def test_an_empty_object_reply_is_503_try_again_and_is_not_cached():
    """A person opens their drive while auth answers `{}`: they get "try again" (503, static), not "no access" (403).
    The next request, with auth healthy, succeeds at once — the non-answer was never cached as a deny."""
    client = _app(PermissionCache())
    with respx.mock:
        route = respx.post(f"{AUTH_URL}/permissions/check")
        route.mock(return_value=httpx.Response(200, json={}))
        first = client.get("/drive", headers={"Authorization": "Bearer t"})
        route.mock(return_value=httpx.Response(200, json={"allowed": True}))
        second = client.get("/drive", headers={"Authorization": "Bearer t"})
    assert first.status_code == 503, (first.status_code, first.text)          # RED: was 403
    assert first.json() == {"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}
    assert second.status_code == 200, (second.status_code, second.text)       # RED: was a cached 403


@pytest.mark.parametrize("allowed,status", [(True, 200), (False, 403)])
def test_control_a_real_decision_is_unchanged(allowed, status):
    client = _app(PermissionCache())
    with respx.mock:
        respx.post(f"{AUTH_URL}/permissions/check").mock(return_value=httpx.Response(200, json={"allowed": allowed}))
        r = client.get("/drive", headers={"Authorization": "Bearer t"})
    assert r.status_code == status


def test_the_vector_file_covers_every_outcome():
    outcomes = {v["outcome"] for v in VECTORS}
    assert outcomes == {"unavailable", "yes", "no"}
    # `field_missing` is the vector whose field is ABSENT by definition — it must NOT carry the
    # placeholder; every other field_/decision_ vector must. (The shared vector file, read by the Go library too, is right.)
    templated = [v for v in VECTORS if v["name"].startswith(("field_", "decision_")) and v["name"] != "field_missing"]
    assert templated and all("{FIELD}" in v["body"] for v in templated)
    assert [v for v in VECTORS if v["name"] == "field_missing"] and all(
        "{FIELD}" not in v["body"] for v in VECTORS if v["name"] == "field_missing"
    )
