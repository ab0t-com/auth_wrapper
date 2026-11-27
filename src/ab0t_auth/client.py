"""
Async HTTP client for Ab0t auth service.

All I/O operations are async for non-blocking performance.
Functions follow functional principles - explicit inputs/outputs.
"""

from __future__ import annotations

from typing import Any

import httpx

from ab0t_auth.cache import bearer_credential
from ab0t_auth.core import (
    ApiKeyValidationResponse,
    AuthConfig,
    IntrospectionResponse,
    LoginResponse,
    PermissionCheckRequest,
    PermissionCheckResponse,
    TokenValidationResponse,
)
from ab0t_auth.errors import (
    AuthServiceError,
    MFARequired,
    TokenNotFoundError,
    map_http_error,
    mfa_required_from_response,
)
from ab0t_auth.http import CancellationSafeAsyncClient

# =============================================================================
# Helpers
# =============================================================================


def _safe_permissions(value: Any) -> tuple[str, ...]:
    """Coerce permissions from response data to a tuple of strings.

    Handles: list, tuple, comma-separated string, None, or missing.
    Prevents tuple("string") from exploding into individual characters.
    """
    if value is None:
        return ()
    if isinstance(value, (list, tuple)):
        return tuple(str(p) for p in value)
    if isinstance(value, str):
        # Comma-separated or space-separated string
        if "," in value:
            return tuple(p.strip() for p in value.split(",") if p.strip())
        return tuple(value.split()) if value.strip() else ()
    return ()


def _parse_permissions(data: dict[str, Any]) -> tuple[str, ...]:
    """Extract permissions from auth service response data.

    Unified parser used by login(), refresh_token(), and validate_token().
    Checks both 'permissions' (array) and 'scope' (OAuth2 space-separated string).
    Always checks 'permissions' first — it's the canonical field from the
    ab0t auth service. 'scope' is the OAuth2 fallback.
    """
    if "permissions" in data:
        return _safe_permissions(data["permissions"])
    if "scope" in data:
        return _safe_permissions(data["scope"])
    return ()


def _http_error_message(e: httpx.HTTPStatusError) -> str:
    """Client-safe message for an auth-service HTTP error.

    Security hardening: str(HTTPStatusError) contains the internal auth URL
    ("... for url 'http://auth:8001/auth/validate-api-key'"), and that text reached the 401/403 body a
    caller sees (guard → AuthResult → TokenInvalidError). Only the status code is exposed.
    """
    return f"Auth service returned HTTP {e.response.status_code}"


def _is_true(value: Any) -> bool:
    """Strict boolean read of an auth-service decision field: only JSON `true` allows."""
    return value is True


def _json_object(response: httpx.Response) -> dict[str, Any]:
    """The JSON object of a 2xx auth-service response, or AuthServiceError (0.1.6).

    A 2xx whose body is not JSON (a proxy's HTML page, a truncated body) or not a JSON object (an array, a string) is
    not an answer: it is an upstream failure → AuthServiceError (503, static body), never a bare ValueError /
    AttributeError escaping as a 500, and never read as a decision. The cause is logged, not returned.
    """
    try:
        data = response.json()
    except ValueError as e:  # json.JSONDecodeError is a ValueError
        raise AuthServiceError(
            "Auth service returned a non-JSON response",
            original_error=f"{type(e).__name__} (HTTP {response.status_code})",
        ) from e
    if not isinstance(data, dict):
        raise AuthServiceError(
            "Auth service returned a non-object JSON response",
            original_error=f"JSON {type(data).__name__} (HTTP {response.status_code})",
        )
    return data


def _decision(data: dict[str, Any], field: str, response: httpx.Response) -> bool:
    """The JSON-boolean decision `field` ("allowed" / "valid") of a 2xx decision reply, or AuthServiceError (0.1.7).

    A reply that does not carry the decision as a JSON boolean (`{}`, the field missing, null, "true", 1) did not answer
    the question: it is "could not check" → AuthServiceError (503, static body, never cached), never a deny or an
    "invalid". Up to 0.1.6 such a reply was read as False. The shape goes to the log, not the response.
    """
    value = data.get(field)
    if not isinstance(value, bool):
        raise AuthServiceError(
            "Auth service reply carried no decision",
            original_error=f"'{field}' is {'missing' if field not in data else type(value).__name__} "
                           f"(HTTP {response.status_code})",
        )
    return value


def _access_token(data: dict[str, Any], response: httpx.Response) -> str:
    """The `access_token` of a 2xx login / refresh answer, or AuthServiceError (0.1.6).

    A 2xx without a usable token (missing, empty, not a string) is not an answer: an upstream failure → AuthServiceError
    (503, static body; cause logged), never a bare KeyError escaping as a 500.
    """
    token = data.get("access_token")
    if not isinstance(token, str) or not token:
        raise AuthServiceError(
            "Auth service returned no access_token",
            original_error=f"access_token {type(token).__name__} (HTTP {response.status_code})",
        )
    return token


def _mfa_required(response: httpx.Response) -> MFARequired | None:
    """0.1.7: the `MFARequired` of a 403 sign-in answer that asks for a second step, else None (any other 403)."""
    if response.status_code != 403:
        return None
    try:
        data = response.json()
    except ValueError:
        return None
    return mfa_required_from_response(response.status_code, data)


def _bearer_header(token: str) -> str:
    """Authorization value to forward for a token that may or may not carry its scheme.

    The token may be the raw Authorization header (`Bearer <t>`, or `bearer <t>`, which authentication accepts because
    the scheme is case-insensitive, RFC 7235 §2.1 / RFC 6750 §2.1) or a bare token. The scheme is removed
    case-insensitively and re-added in canonical form, so the auth service always receives `Bearer <t>` — never
    `Bearer bearer <t>` (up to 0.1.4 the check was case-sensitive). Same rule as the permission-cache fingerprint.
    """
    return f"Bearer {bearer_credential(token)}"


# =============================================================================
# HTTP Client Factory
# =============================================================================


DEFAULT_POOL_TIMEOUT = 5.0
"""Seconds a request may wait for a free connection-pool slot before `httpx.PoolTimeout` (since 0.1.6)."""


def create_http_client(
    *,
    timeout: float = 30.0,
    max_keepalive_connections: int = 10,
    max_connections: int = 100,
    pool_timeout: float = DEFAULT_POOL_TIMEOUT,
) -> httpx.AsyncClient:
    """
    Create configured async HTTP client.

    Factory function - creates client with optimal settings for auth service.

    Since 0.1.6 the client is a `CancellationSafeAsyncClient` (a subclass of `httpx.AsyncClient`): a caller
    cancelled mid-request (e.g. by a client disconnect under starlette's BaseHTTPMiddleware) can no longer strand
    a connection-pool slot, which over time made every auth call fail with `httpx.PoolTimeout`. The wait for a
    pool slot is bounded by `pool_timeout` (never longer than `timeout`) so an exhausted pool fails fast instead
    of holding the request for the full `timeout`. Every other setting is unchanged.
    """
    return CancellationSafeAsyncClient(
        timeout=httpx.Timeout(timeout, pool=min(pool_timeout, timeout)),
        limits=httpx.Limits(
            max_keepalive_connections=max_keepalive_connections,
            max_connections=max_connections,
        ),
        http2=True,
        name="ab0t_auth",
    )


# =============================================================================
# Login Functions
# =============================================================================


async def login(
    client: httpx.AsyncClient,
    config: AuthConfig,
    email: str,
    password: str,
    *,
    org_id: str | None = None,
) -> LoginResponse:
    """
    Authenticate user with email/password.

    Pure async function - all dependencies passed explicitly.

    0.1.7: when the person's organization requires multi-factor authentication, a correct password raises
    `MFARequired` (a `PermissionDeniedError`) carrying `mfa_token`, `methods` and `enrollment_required`; finish the
    sign-in with `verify_mfa(client, config, exc.mfa_token, "totp", code)`. Orgs without MFA are unchanged.
    """
    payload: dict[str, Any] = {
        "email": email,
        "password": password,
    }
    if org_id or config.org_id:
        payload["org_id"] = org_id or config.org_id

    try:
        response = await client.post(
            f"{config.auth_url}/auth/login",
            json=payload,
        )
        response.raise_for_status()
        data = _json_object(response)
        user_obj = data.get("user")
        if not isinstance(user_obj, dict):
            user_obj = {}

        return LoginResponse(
            access_token=_access_token(data, response),
            refresh_token=data.get("refresh_token"),
            token_type=data.get("token_type", "Bearer"),
            expires_in=data.get("expires_in"),
            user_id=user_obj.get("id") or data.get("user_id"),
            email=user_obj.get("email") or data.get("email"),
            org_id=data.get("org_id"),
            permissions=_parse_permissions(data),
        )

    except httpx.HTTPStatusError as e:
        mfa = _mfa_required(e.response)
        if mfa is not None:
            raise mfa from None  # the response carries the mfa_token: not chained onto the exception
        raise map_http_error(e.response.status_code, _http_error_message(e)) from e
    except httpx.RequestError as e:
        raise AuthServiceError(
            "Failed to connect to auth service",
            service_url=config.auth_url,
            original_error=str(e),
        ) from e


async def verify_mfa(
    client: httpx.AsyncClient,
    config: AuthConfig,
    mfa_token: str,
    method: str,
    code: str,
) -> LoginResponse:
    """
    Complete a sign-in that raised `MFARequired` with one second factor (0.1.7). POST /auth/mfa/verify.

    `method` is one of the challenge's `methods`: `"totp"` (the 6-digit code of the person's authenticator app) or
    `"recovery_code"` (one of their single-use recovery codes). Returns the same `LoginResponse` `login()` returns.
    A passkey (`"webauthn"`) needs a browser ceremony and is completed on the hosted sign-in page.

    Errors: a wrong / used code or an expired challenge → `TokenInvalidError` (401); too many wrong codes →
    `RateLimitError` (429); the second step refused → `MFARequired` (no `mfa_token`); the auth service unreachable or
    5xx → `AuthServiceError` (503). The token and the code are never in an error message.
    """
    try:
        response = await client.post(
            f"{config.auth_url}/auth/mfa/verify",
            json={"mfa_token": mfa_token, "method": method, "code": code},
        )
        response.raise_for_status()
        data = _json_object(response)
        user_obj = data.get("user")
        if not isinstance(user_obj, dict):
            user_obj = {}

        return LoginResponse(
            access_token=_access_token(data, response),
            refresh_token=data.get("refresh_token"),
            token_type=data.get("token_type", "Bearer"),
            expires_in=data.get("expires_in"),
            user_id=user_obj.get("id") or data.get("user_id"),
            email=user_obj.get("email") or data.get("email"),
            org_id=data.get("org_id"),
            permissions=_parse_permissions(data),
        )

    except httpx.HTTPStatusError as e:
        mfa = _mfa_required(e.response)
        if mfa is not None:
            raise mfa from None
        raise map_http_error(e.response.status_code, _http_error_message(e)) from e
    except httpx.RequestError as e:
        raise AuthServiceError(
            "Failed to verify the second sign-in step",
            service_url=config.auth_url,
            original_error=str(e),
        ) from e


async def refresh_token(
    client: httpx.AsyncClient,
    config: AuthConfig,
    refresh_token_value: str,
) -> LoginResponse:
    """
    Refresh access token using refresh token.

    Pure async function.
    """
    try:
        response = await client.post(
            f"{config.auth_url}/auth/refresh",
            json={"refresh_token": refresh_token_value},
        )
        response.raise_for_status()
        data = _json_object(response)

        return LoginResponse(
            access_token=_access_token(data, response),
            refresh_token=data.get("refresh_token"),
            token_type=data.get("token_type", "Bearer"),
            expires_in=data.get("expires_in"),
            permissions=_parse_permissions(data),
        )

    except httpx.HTTPStatusError as e:
        raise map_http_error(e.response.status_code, _http_error_message(e)) from e
    except httpx.RequestError as e:
        raise AuthServiceError(
            "Failed to refresh token",
            service_url=config.auth_url,
            original_error=str(e),
        ) from e


# =============================================================================
# Token Validation Functions
# =============================================================================


async def validate_token(
    client: httpx.AsyncClient,
    config: AuthConfig,
    token: str,
) -> TokenValidationResponse:
    """
    Validate token with Ab0t service.

    Server-side validation - authoritative check.
    """
    try:
        # Token may already include a "Bearer " prefix (any case) from the Authorization header
        auth_header = _bearer_header(token)
        response = await client.post(
            f"{config.auth_url}/auth/validate",
            headers={"Authorization": auth_header},
        )
        response.raise_for_status()
        data = _json_object(response)

        return TokenValidationResponse(
            valid=_decision(data, "valid", response),
            user_id=data.get("user_id"),
            email=data.get("email"),
            org_id=data.get("org_id"),
            permissions=_parse_permissions(data),
            expires_at=data.get("expires_at"),
        )

    except httpx.HTTPStatusError as e:
        if e.response.status_code == 401:
            return TokenValidationResponse(
                valid=False,
                error="Token is invalid or expired",
            )
        raise map_http_error(e.response.status_code, _http_error_message(e)) from e
    except httpx.RequestError as e:
        raise AuthServiceError(
            "Failed to validate token",
            service_url=config.auth_url,
            original_error=str(e),
        ) from e


async def validate_api_key(
    client: httpx.AsyncClient,
    config: AuthConfig,
    api_key: str,
) -> ApiKeyValidationResponse:
    """
    Validate API key with Ab0t service.

    Pure async function.
    """
    try:
        response = await client.post(
            f"{config.auth_url}/auth/validate-api-key",
            json={"api_key": api_key},
        )
        response.raise_for_status()
        data = _json_object(response)

        # 0.1.7: an act-as key — keep who is acting (the auth service's is_delegation / acting_as / scope / chain)
        acting = data.get("acting_as")
        is_delegation = data.get("is_delegation") is True and isinstance(acting, str) and bool(acting)
        return ApiKeyValidationResponse(
            valid=_decision(data, "valid", response),
            user_id=data.get("user_id"),
            email=data.get("email"),
            org_id=data.get("org_id"),
            permissions=_safe_permissions(data.get("permissions")),
            error=data.get("error"),
            acting_as=acting if is_delegation else None,
            delegation_scope=_safe_permissions(data.get("delegation_scope")) if is_delegation else (),
            delegation_chain=_safe_permissions(data.get("delegation_chain")) if is_delegation else (),
        )

    except httpx.HTTPStatusError as e:
        if e.response.status_code in (401, 403):
            return ApiKeyValidationResponse(
                valid=False,
                error="Invalid API key",
            )
        raise map_http_error(e.response.status_code, _http_error_message(e)) from e
    except httpx.RequestError as e:
        raise AuthServiceError(
            "Failed to validate API key",
            service_url=config.auth_url,
            original_error=str(e),
        ) from e


# =============================================================================
# Permission Functions
# =============================================================================


async def check_permission(
    client: httpx.AsyncClient,
    config: AuthConfig,
    token: str,
    request: PermissionCheckRequest,
    *,
    api_key: str | None = None,
) -> PermissionCheckResponse:
    """
    Check if user has a specific permission.

    Server-side authoritative permission check.

    Supports both Bearer token and API key authentication:
    - If token is provided, uses Authorization: Bearer header with token
    - If api_key is provided (and no token), sends API key as Bearer token
    """
    payload: dict[str, Any] = {
        "user_id": request.user_id,
        "permission": request.permission,
    }
    if request.org_id or config.org_id:
        payload["org_id"] = request.org_id or config.org_id
    if request.resource_id:
        payload["resource_id"] = request.resource_id
    if request.resource_type:
        payload["resource_type"] = request.resource_type

    try:
        # Support both Bearer token and API key authentication
        # Priority: token > api_key (consistent with authentication order)
        # Note: API key is sent as Bearer token since /permissions/check uses HTTPBearer
        # The bearer credential is read with the same rule as the permission-cache fingerprint
        # (cache.bearer_credential), so the credential forwarded here is the one the cached answer is keyed by.
        if bearer_credential(token):
            headers = {"Authorization": _bearer_header(token)}
        elif api_key:
            headers = {"Authorization": f"Bearer {api_key}"}
        else:
            # 0.1.6: a missing credential is a CLIENT fact (nothing to ask auth with), not an outage → 401
            # (RFC 6750 §3.1: a request that lacks authentication is answered 401). Was AuthServiceError: 403 up to
            # 0.1.5 (the fallback deny), 503 for a moment in 0.1.6. Not caught by verify_permission's outage branch.
            raise TokenNotFoundError(
                "No credentials for permission check",
                expected_header=config.header_name,
            )

        response = await client.post(
            f"{config.auth_url}/permissions/check",
            json=payload,
            headers=headers,
        )
        response.raise_for_status()
        data = _json_object(response)

        return PermissionCheckResponse(
            allowed=_decision(data, "allowed", response),
            permission=request.permission,
            user_id=request.user_id,
            resource_id=request.resource_id,
            reason=data.get("reason"),
        )

    except httpx.HTTPStatusError as e:
        if e.response.status_code == 403:
            return PermissionCheckResponse(
                allowed=False,
                permission=request.permission,
                user_id=request.user_id,
                reason="Permission denied",
            )
        raise map_http_error(e.response.status_code, _http_error_message(e)) from e
    except httpx.RequestError as e:
        raise AuthServiceError(
            "Failed to check permission",
            service_url=config.auth_url,
            original_error=str(e),
        ) from e


async def get_user_permissions(
    client: httpx.AsyncClient,
    config: AuthConfig,
    token: str,
    user_id: str,
) -> tuple[str, ...]:
    """
    Get all permissions for a user.

    Pure async function returning immutable tuple.
    """
    try:
        # Token may already include a "Bearer " prefix (any case) from the Authorization header
        auth_header = _bearer_header(token)
        response = await client.get(
            f"{config.auth_url}/permissions/user/{user_id}",
            headers={"Authorization": auth_header},
        )
        response.raise_for_status()
        data = _json_object(response)

        return _safe_permissions(data.get("permissions"))

    except httpx.HTTPStatusError as e:
        raise map_http_error(e.response.status_code, _http_error_message(e)) from e
    except httpx.RequestError as e:
        raise AuthServiceError(
            "Failed to get user permissions",
            service_url=config.auth_url,
            original_error=str(e),
        ) from e


# =============================================================================
# JWKS Functions
# =============================================================================


async def fetch_jwks(
    client: httpx.AsyncClient,
    config: AuthConfig,
) -> dict[str, Any]:
    """
    Fetch JWKS from Ab0t auth service.

    Pure async function.
    """
    if config.org_id:
        url = f"{config.auth_url}/organizations/{config.org_id}/.well-known/jwks.json"
    else:
        url = f"{config.auth_url}/.well-known/jwks.json"

    try:
        response = await client.get(url)
        response.raise_for_status()
        return _json_object(response)

    except httpx.HTTPStatusError as e:
        raise map_http_error(e.response.status_code, _http_error_message(e)) from e
    except httpx.RequestError as e:
        raise AuthServiceError(
            "Failed to fetch JWKS",
            service_url=url,
            original_error=str(e),
        ) from e


async def fetch_openid_configuration(
    client: httpx.AsyncClient,
    config: AuthConfig,
) -> dict[str, Any]:
    """
    Fetch OpenID Connect discovery document.

    Pure async function.
    """
    url = f"{config.auth_url}/.well-known/openid-configuration"

    try:
        response = await client.get(url)
        response.raise_for_status()
        return _json_object(response)

    except httpx.HTTPStatusError as e:
        raise map_http_error(e.response.status_code, _http_error_message(e)) from e
    except httpx.RequestError as e:
        raise AuthServiceError(
            "Failed to fetch OpenID configuration",
            service_url=url,
            original_error=str(e),
        ) from e


# =============================================================================
# Token Introspection (RFC 7662)
# =============================================================================


async def introspect_token(
    client: httpx.AsyncClient,
    config: AuthConfig,
    token: str,
    *,
    token_type_hint: str = "access_token",
) -> IntrospectionResponse:
    """
    Introspect token using RFC 7662.

    For checking token revocation status.
    Returns IntrospectionResponse with active=False as fail-closed default.
    """
    try:
        response = await client.post(
            f"{config.auth_url}/token/introspect",
            data={
                "token": token,
                "token_type_hint": token_type_hint,
            },
        )
        response.raise_for_status()
        data = _json_object(response)

        return IntrospectionResponse(
            active=_is_true(data.get("active")),
            scope=data.get("scope"),
            client_id=data.get("client_id"),
            username=data.get("username"),
            token_type=data.get("token_type"),
            exp=data.get("exp"),
            iat=data.get("iat"),
            sub=data.get("sub"),
            aud=data.get("aud"),
            iss=data.get("iss"),
            jti=data.get("jti"),
            user_id=data.get("user_id"),
            org_id=data.get("org_id"),
            permissions=_safe_permissions(data.get("permissions")),
        )

    except httpx.HTTPStatusError as e:
        raise map_http_error(e.response.status_code, _http_error_message(e)) from e
    except httpx.RequestError as e:
        raise AuthServiceError(
            "Failed to introspect token",
            service_url=config.auth_url,
            original_error=str(e),
        ) from e
