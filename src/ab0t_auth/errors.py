"""
Error types for Ab0t Auth.

Hierarchy of exceptions for authentication and authorization errors.
Each error type carries structured information for logging and response formatting.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx
import structlog

#: 0.1.6: the ONE client-facing text for "a dependency could not answer" (house error contract: static, no URL, no
#: exception text). The real cause goes to the server log.
SERVICE_UNAVAILABLE_MESSAGE = "Service temporarily unavailable"


@dataclass(frozen=True, slots=True)
class ErrorDetail:
    """Structured error detail for logging and responses."""

    code: str
    message: str
    details: dict[str, Any] | None = None


class AuthError(Exception):
    """
    Base authentication error.

    All auth-related errors inherit from this for unified handling.
    """

    error_code: str = "AUTH_ERROR"
    status_code: int = 401

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code or self.error_code
        self.details = details or {}

    def to_detail(self) -> ErrorDetail:
        """Convert to structured error detail."""
        return ErrorDetail(
            code=self.code,
            message=self.message,
            details=self.details if self.details else None,
        )

    @property
    def www_authenticate(self) -> str | None:
        """0.1.6: the `WWW-Authenticate` challenge for this error's response, or None.

        RFC 6750 §3: every 401 from a bearer-protected resource carries `WWW-Authenticate: Bearer`. A request that
        carried no credential gets no error code (§3.1: "SHOULD NOT include an error code"); any other 401 (invalid,
        expired, malformed, rejected API key) gets `error="invalid_token"`. Static — never an `error_description`.
        Non-401 errors return None. The library's FastAPI / middleware / Flask handlers set it.
        """
        if self.status_code != 401:
            return None
        if self.code in _NO_CREDENTIAL_CODES:
            return "Bearer"
        return 'Bearer error="invalid_token"'

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for JSON response."""
        result: dict[str, Any] = {
            "error": self.code,
            "message": self.message,
        }
        if self.details:
            result["details"] = self.details
        return result


#: 401 codes that mean "no credential was presented" (RFC 6750 §3.1: challenge without an error code).
_NO_CREDENTIAL_CODES = frozenset({"TOKEN_NOT_FOUND", "NO_CREDENTIALS", "AUTH_REQUIRED"})

#: RFC 6750 §3 scope-token = 1*NQCHAR, NQCHAR = %x21 / %x23-5B / %x5D-7E (no space, no `"`, no `\`).
_SCOPE_TOKEN_CHARS = frozenset(chr(c) for c in range(0x21, 0x7F) if c not in (0x22, 0x5C))


def _insufficient_scope_challenge(required: Any) -> str | None:
    """0.1.6: RFC 6750 §3.1 `insufficient_scope` challenge for a 403 that names what was REQUIRED, else None.

    `scope="..."` lists the required tokens (a list → space-delimited) only when each one is a valid scope-token. A
    string is used only when it is ONE token: a comma-joined value ("one of a,b", "roles:a,b") is ambiguous, so the
    challenge is then sent without `scope`. The required value is static per route (it is already in
    `details.required`), so this adds no information about the caller.
    """
    if not required:
        return None
    if isinstance(required, str):
        tokens = [required] if "," not in required else []
    else:
        tokens = [str(t) for t in required if t]
    if tokens and all(t and set(t) <= _SCOPE_TOKEN_CHARS for t in tokens):
        return f'Bearer error="insufficient_scope", scope="{" ".join(tokens)}"'
    return 'Bearer error="insufficient_scope"'


class TokenExpiredError(AuthError):
    """Token has expired."""

    error_code = "TOKEN_EXPIRED"
    status_code = 401

    def __init__(
        self,
        message: str = "Token has expired",
        *,
        expired_at: int | None = None,
    ) -> None:
        details = {"expired_at": expired_at} if expired_at else None
        super().__init__(message, details=details)


class TokenInvalidError(AuthError):
    """Token is malformed or signature invalid."""

    error_code = "TOKEN_INVALID"
    status_code = 401

    def __init__(
        self,
        message: str = "Invalid token",
        *,
        reason: str | None = None,
    ) -> None:
        details = {"reason": reason} if reason else None
        super().__init__(message, details=details)


class TokenNotFoundError(AuthError):
    """No token provided in request."""

    error_code = "TOKEN_NOT_FOUND"
    status_code = 401

    def __init__(
        self,
        message: str = "Authentication token not provided",
        *,
        expected_header: str | None = None,
    ) -> None:
        details = {"expected_header": expected_header} if expected_header else None
        super().__init__(message, details=details)


class PermissionDeniedError(AuthError):
    """User lacks required permission.

    The response body names only what was REQUIRED (`details.required`, like RFC 6750's insufficient_scope). 0.1.6:
    `user_permissions` is no longer put in the body — it told any caller (and anyone who saw the response) the
    caller's full permission list. It is kept on the exception as `.user_permissions` for your own server-side logs.
    """

    error_code = "PERMISSION_DENIED"
    status_code = 403

    def __init__(
        self,
        message: str = "Permission denied",
        *,
        required_permission: str | None = None,
        user_permissions: list[str] | None = None,
    ) -> None:
        details: dict[str, Any] = {}
        if required_permission:
            details["required"] = required_permission
        # server-side only (0.1.6): never in details / to_dict()
        self.user_permissions: list[str] | None = (
            list(user_permissions) if user_permissions is not None else None
        )
        super().__init__(message, details=details if details else None)

    @property
    def www_authenticate(self) -> str | None:
        """0.1.6: RFC 6750 §3.1 — a permission named as REQUIRED is missing → `Bearer error="insufficient_scope"`
        (with `scope=`). A deny that names nothing (a custom check, a policy) gets no challenge."""
        return _insufficient_scope_challenge(self.details.get("required"))


class MFARequired(PermissionDeniedError):
    """0.1.7: the password was right, but the person's organization requires a second sign-in step (MFA).

    Raised by `client.login` when the auth service answers a correct password with 403 and `detail.code`
    `mfa_required` or `mfa_enrollment_required`, and by `client.verify_mfa` when the second step is refused. It is a
    `PermissionDeniedError` (and so an `AuthError`), so code that caught the 0.1.6 403 still catches it.

    - `mfa_token`: the short-lived token (5 minutes) that completes the sign-in with `client.verify_mfa`, or `None` when
      the sign-in cannot continue here (the organization requires MFA and nothing usable is set up — an organization
      admin has to help).
    - `methods`: the second factors the person may use (`"totp"`, `"recovery_code"`, `"webauthn"`).
    - `enrollment_required`: True when nothing is set up yet — the person sets up an authenticator app first (on the
      organization's hosted sign-in page); `verify_mfa` cannot complete such a challenge.
    - `expires_in`: seconds the `mfa_token` stays valid, when the service says.

    The `mfa_token` is a credential: it is never in `str(exc)`, `to_dict()` or `details`.
    """

    error_code = "MFA_REQUIRED"
    status_code = 403

    def __init__(
        self,
        message: str = "Multi-factor authentication required",
        *,
        mfa_token: str | None = None,
        methods: tuple[str, ...] | list[str] = (),
        enrollment_required: bool = False,
        expires_in: int | None = None,
    ) -> None:
        super().__init__(message)
        self.mfa_token: str | None = mfa_token
        self.methods: tuple[str, ...] = tuple(methods)
        self.enrollment_required: bool = enrollment_required
        self.expires_in: int | None = expires_in

    @property
    def www_authenticate(self) -> str | None:
        """No bearer challenge: a second sign-in step is not a missing scope."""
        return None

    def __repr__(self) -> str:
        return (f"MFARequired(methods={self.methods!r}, enrollment_required={self.enrollment_required!r}, "
                f"has_token={self.mfa_token is not None})")


_MFA_CODES = ("mfa_required", "mfa_enrollment_required")


def mfa_required_from_response(status_code: int, data: Any) -> MFARequired | None:
    """0.1.7: the `MFARequired` a 403 body carries, or None when the body is not an MFA answer. Pure function.

    Reads only `detail.code` (`mfa_required` / `mfa_enrollment_required`), `detail.mfa_token` (a non-empty string),
    `detail.methods` (a list of strings) and `detail.expires_in` (an integer); anything else is ignored.
    """
    if status_code != 403 or not isinstance(data, dict):
        return None
    detail = data.get("detail")
    if not isinstance(detail, dict) or detail.get("code") not in _MFA_CODES:
        return None
    token = detail.get("mfa_token")
    raw_methods = detail.get("methods")
    expires_in = detail.get("expires_in")
    return MFARequired(
        mfa_token=token if isinstance(token, str) and token else None,
        methods=tuple(m for m in raw_methods if isinstance(m, str)) if isinstance(raw_methods, list) else (),
        enrollment_required=detail.get("code") == "mfa_enrollment_required",
        expires_in=expires_in if isinstance(expires_in, int) and not isinstance(expires_in, bool) else None,
    )


class InsufficientScopeError(AuthError):
    """Token lacks required scope.

    The body names only what was REQUIRED (`details.required`, like RFC 6750 §3.1 `insufficient_scope` + `scope`).
    0.1.6: the token's own scopes are no longer put in the body (`details.provided` told any caller what the credential
    can do); they are kept on the exception as `.token_scopes` for your own server-side logs.
    """

    error_code = "INSUFFICIENT_SCOPE"
    status_code = 403

    def __init__(
        self,
        message: str = "Insufficient scope",
        *,
        required_scopes: list[str] | None = None,
        token_scopes: list[str] | None = None,
    ) -> None:
        details: dict[str, Any] = {}
        if required_scopes:
            details["required"] = required_scopes
        # server-side only (0.1.6): never in details / to_dict()
        self.token_scopes: list[str] | None = list(token_scopes) if token_scopes is not None else None
        super().__init__(message, details=details if details else None)

    @property
    def www_authenticate(self) -> str | None:
        """0.1.6: RFC 6750 §3.1 `Bearer error="insufficient_scope"` (with `scope=` the required scopes)."""
        return _insufficient_scope_challenge(self.details.get("required")) or 'Bearer error="insufficient_scope"'


class AuthServiceError(AuthError):
    """Error communicating with Ab0t auth service.

    0.1.6: the response body is STATIC — `{"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily
    unavailable"}`. `service_url` / `original_error` (and the descriptive `message`) used to reach the body through
    `details`, telling any caller the internal auth URL and the raw transport error. They are kept on the exception
    (`.service_url`, `.original_error`, `.message`, `str(exc)`) and logged once, server-side, when the error is
    created with them (event `auth_service_error`, logger `ab0t_auth`).
    """

    error_code = "AUTH_SERVICE_ERROR"
    status_code = 503

    def __init__(
        self,
        message: str = "Authentication service unavailable",
        *,
        service_url: str | None = None,
        original_error: str | None = None,
    ) -> None:
        # server-side only (0.1.6): never in details / to_dict()
        self.service_url: str | None = service_url
        self.original_error: str | None = original_error
        super().__init__(message)
        if service_url or original_error:
            structlog.get_logger("ab0t_auth").warning(
                "auth_service_error",
                error=message,
                service_url=service_url,
                original_error=original_error,
            )

    def to_dict(self) -> dict[str, Any]:
        """Static client body (0.1.6): the code and the one unavailable text — never the URL / cause / message."""
        return {"error": self.code, "message": SERVICE_UNAVAILABLE_MESSAGE}


class PermissionCheckUnavailableError(AuthServiceError):
    """0.1.6: a server-side permission check could not be EVALUATED — the auth service was unreachable or answered
    5xx (and `permission_fallback="deny"`). That is an infrastructure failure, not a policy answer: it is a 503
    (retryable), never a 403. The body is static (`AUTH_SERVICE_ERROR`, "Service temporarily unavailable"); the cause
    is logged server-side. Still fail-closed: the request is refused.

    Also raised (0.1.6) when a custom authorization check callback fails for an infrastructure reason (timeout,
    connection error, a dependency's 5xx): the check could not be evaluated."""

    def __init__(self, message: str = SERVICE_UNAVAILABLE_MESSAGE) -> None:
        super().__init__(message)


class AuthCheckError(AuthError):
    """0.1.6: a custom authorization check callback (`check=` / `checks=`) raised an unexpected exception — a
    programming error in the callback, not a policy answer. Answered **500** with a static body
    (`{"error": "AUTH_CHECK_ERROR", "message": "Internal server error"}`); the exception is logged with its traceback.
    Before 0.1.6 it was swallowed and answered as a 403 deny. Still fail-closed: the request is refused."""

    error_code = "AUTH_CHECK_ERROR"
    status_code = 500

    def __init__(self, message: str = "Internal server error") -> None:
        super().__init__(message)


def _is_infrastructure_failure(exc: BaseException) -> bool:
    """A failure to REACH something (timeout, connection, a dependency's 5xx) — "could not evaluate" → 503."""
    if isinstance(exc, (TimeoutError, ConnectionError, httpx.RequestError)):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code >= 500
    return False


def _classify_check_exception(exc: Exception, passthrough: tuple[type[BaseException], ...] = ()) -> Exception:
    """0.1.6: what an exception raised by a custom check callback means — never a silent deny.

    - an `AuthError` (or a framework HTTP exception in `passthrough`) is the callback's own deliberate answer →
      returned unchanged (re-raise it as-is);
    - an infrastructure failure → `PermissionCheckUnavailableError` (503, static);
    - anything else (a bug in the callback) → `AuthCheckError` (500, static).
    Pure function; the caller logs and raises.
    """
    if isinstance(exc, AuthError) or (passthrough and isinstance(exc, passthrough)):
        return exc
    if _is_infrastructure_failure(exc):
        return PermissionCheckUnavailableError()
    return AuthCheckError()


class JWKSFetchError(AuthError):
    """Error fetching JWKS keys.

    0.1.6: the response body is STATIC — `{"error": "JWKS_FETCH_ERROR", "message": "Service temporarily
    unavailable"}`. `jwks_url` (an internal URL) used to reach the body through `details`, and the message carried the
    raw fetch error (`"Failed to fetch JWKS: <httpx error, with the URL>"`). Both stay on the exception (`.jwks_url`,
    `.message`, `str(exc)`) and are logged once when the error is created with a URL (event `jwks_fetch_error`).
    """

    error_code = "JWKS_FETCH_ERROR"
    status_code = 503

    def __init__(
        self,
        message: str = "Failed to fetch JWKS",
        *,
        jwks_url: str | None = None,
    ) -> None:
        # server-side only (0.1.6): never in details / to_dict()
        self.jwks_url: str | None = jwks_url
        super().__init__(message)
        if jwks_url:
            structlog.get_logger("ab0t_auth").warning("jwks_fetch_error", error=message, jwks_url=jwks_url)

    def to_dict(self) -> dict[str, Any]:
        """Static client body (0.1.6): the code and the one unavailable text — never the URL / cause."""
        return {"error": self.code, "message": SERVICE_UNAVAILABLE_MESSAGE}


class ConfigurationError(AuthError):
    """Invalid auth configuration."""

    error_code = "CONFIGURATION_ERROR"
    status_code = 500

    def __init__(
        self,
        message: str = "Invalid authentication configuration",
        *,
        config_key: str | None = None,
    ) -> None:
        details = {"config_key": config_key} if config_key else None
        super().__init__(message, details=details)


class RateLimitError(AuthError):
    """Rate limit exceeded."""

    error_code = "RATE_LIMIT_EXCEEDED"
    status_code = 429

    def __init__(
        self,
        message: str = "Rate limit exceeded",
        *,
        retry_after: int | None = None,
    ) -> None:
        details = {"retry_after": retry_after} if retry_after else None
        super().__init__(message, details=details)


# =============================================================================
# Mesh token-exchange errors (token_for / P3)
# =============================================================================
#
# These are the typed outcomes of token_for — the P3 OAuth 2.0 Token Exchange
# (RFC 8693) that mints a token to act for a signed-in person at another mesh
# service. They are the Python twins of the Go SDK's TokenFor sentinels
# (ErrReauthenticate, ErrNoConnection / *ConsentRequired, ErrScopeNotAllowed,
# ErrClientAuth, ErrClientNotEnabled). "Unavailable" reuses AuthServiceError —
# the library's existing 503 class — so a dependency failure classifies the same
# way everywhere.
#
# Classification uses ONLY the HTTP status and the OAuth `error` / `suberror`
# members — never the free-text `error_description`. Messages carried on these
# exceptions are STATIC; the wire details (code, status, request id) live in
# `.details` for the caller's own logs, never a human-typed reason string.


class MeshTokenError(AuthError):
    """Base for a token_for (P3 token-exchange) failure.

    Carries the wire classification facts (never the free-text description) for
    the caller's own logging.
    """

    error_code = "MESH_TOKEN_ERROR"
    status_code = 400

    def __init__(
        self,
        message: str,
        *,
        wire_error: str | None = None,
        status: int | None = None,
        resource: str | None = None,
        scope: str | None = None,
        request_id: str | None = None,
    ) -> None:
        details: dict[str, Any] = {}
        if wire_error:
            details["wire_error"] = wire_error
        if status is not None:
            details["status"] = status
        if resource is not None:
            details["resource"] = resource
        if scope is not None:
            details["scope"] = scope
        if request_id:
            details["request_id"] = request_id
        super().__init__(message, details=details if details else None)
        self.wire_error = wire_error
        self.status = status
        self.resource = resource
        self.scope = scope
        self.request_id = request_id


class ReauthenticateRequired(MeshTokenError):
    """The person's token was not accepted — expired, revoked, not issued for
    your app, or not acceptable by policy (e.g. they left the organisation).

    Wire: 400 invalid_request or invalid_grant. Get a fresh session (sign the
    person in again) and retry once.
    """

    error_code = "REAUTHENTICATE_REQUIRED"
    status_code = 401

    def __init__(
        self, message: str = "The person's session was not accepted", **kwargs: Any
    ) -> None:
        super().__init__(message, **kwargs)


class NoConnectionError(MeshTokenError):
    """There is no usable connection from your app to that resource, or the
    resource is unknown / malformed.

    Wire: 400 invalid_target (no suberror). An org admin must approve the
    connection; the person cannot fix it.
    """

    error_code = "NO_CONNECTION"
    status_code = 403

    def __init__(
        self, message: str = "No usable connection to that resource", **kwargs: Any
    ) -> None:
        super().__init__(message, **kwargs)


class ConsentRequiredError(MeshTokenError):
    """The person can approve the connection themselves but has not yet done so.

    Wire: 400 invalid_target with ``"suberror": "consent_required"``. Send the
    person through ``authorization_url(...)`` once (a normal authorization
    request with prompt=consent), then call token_for again.

    Deliberately NOT a subclass of NoConnectionError — consent is a different
    outcome (the person can fix it), mirroring the Go SDK where errors.Is for
    ErrNoConnection is false on a consent case.
    """

    error_code = "CONSENT_REQUIRED"
    status_code = 403

    def __init__(
        self,
        message: str = "The person must approve access to that resource",
        *,
        client_id: str | None = None,
        authorization_endpoint: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(message, **kwargs)
        self.client_id = client_id
        self.authorization_endpoint = authorization_endpoint

    def authorization_url(
        self,
        redirect_uri: str,
        *,
        state: str = "",
        code_challenge: str = "",
    ) -> str:
        """Build the authorization request that asks the person to approve:
        response_type=code, your client_id, redirect_uri, the scope, the resource
        (RFC 8707), state, a PKCE S256 code_challenge (RFC 7636) and
        prompt=consent. Create the verifier/challenge with ``new_pkce`` and keep
        the verifier for the code exchange at your redirect URI.
        """
        from urllib.parse import urlencode

        endpoint = self.authorization_endpoint or ""
        params: dict[str, str] = {"response_type": "code"}
        if self.client_id:
            params["client_id"] = self.client_id
        params["redirect_uri"] = redirect_uri
        if self.scope:
            params["scope"] = self.scope
        if self.resource:
            params["resource"] = self.resource
        if state:
            params["state"] = state
        if code_challenge:
            params["code_challenge"] = code_challenge
            params["code_challenge_method"] = "S256"
        params["prompt"] = "consent"
        sep = "&" if "?" in endpoint else "?"
        return f"{endpoint}{sep}{urlencode(params)}"


class ScopeNotAllowedError(MeshTokenError):
    """The requested scope exceeds what your app / the connection / the person
    allows.

    Wire: 400 invalid_scope. Ask for less, or have the ceiling widened.
    """

    error_code = "SCOPE_NOT_ALLOWED"
    status_code = 403

    def __init__(self, message: str = "Requested scope is not allowed", **kwargs: Any) -> None:
        super().__init__(message, **kwargs)


class ClientAuthError(MeshTokenError):
    """Your app's OAuth client credentials were rejected.

    Wire: 401 (or 400) invalid_client. Fix or rotate the secret.
    """

    error_code = "CLIENT_AUTH_FAILED"
    status_code = 401

    def __init__(self, message: str = "Client authentication failed", **kwargs: Any) -> None:
        super().__init__(message, **kwargs)


class ClientNotEnabledError(MeshTokenError):
    """Your app is not registered for the grant type this call needs.

    Wire: 400 unauthorized_client. Register the token-exchange grant type.
    """

    error_code = "CLIENT_NOT_ENABLED"
    status_code = 403

    def __init__(
        self, message: str = "Client is not enabled for this grant type", **kwargs: Any
    ) -> None:
        super().__init__(message, **kwargs)


# =============================================================================
# Error Mapping Functions (Pure)
# =============================================================================


def map_jwt_error(error: Exception) -> AuthError:
    """
    Map PyJWT exceptions to AuthError types.

    Pure function - no side effects.
    """
    # 0.1.6: classified by the PyJWT exception TYPE first (InvalidSignatureError is a DecodeError subclass, so it is
    # checked before it); the historical message-text match below is the fallback for anything else.
    import jwt as _pyjwt

    if isinstance(error, _pyjwt.ExpiredSignatureError):
        return TokenExpiredError("Token has expired")
    if isinstance(error, _pyjwt.InvalidSignatureError):
        return TokenInvalidError("Invalid token", reason="invalid_signature")
    if isinstance(error, _pyjwt.DecodeError):
        return TokenInvalidError("Invalid token", reason="malformed_token")
    if isinstance(error, _pyjwt.InvalidAudienceError):
        return TokenInvalidError("Invalid token", reason="invalid_audience")
    if isinstance(error, _pyjwt.InvalidIssuerError):
        return TokenInvalidError("Invalid token", reason="invalid_issuer")

    error_str = str(error).lower()

    # 0.1.6: STATIC messages — PyJWT's text (e.g. "Signature has expired", "Invalid audience", decode errors that can
    # quote token bytes) was the 401 message. The classification into `reason` is unchanged; the PyJWT text is logged
    # by the caller (jwt.validate_token_local, event `jwt_rejected`), never returned.
    if "expired" in error_str:
        return TokenExpiredError("Token has expired")
    if "signature" in error_str:
        return TokenInvalidError("Invalid token", reason="invalid_signature")
    if "decode" in error_str or "malformed" in error_str:
        return TokenInvalidError("Invalid token", reason="malformed_token")
    if "audience" in error_str:
        return TokenInvalidError("Invalid token", reason="invalid_audience")
    if "issuer" in error_str:
        return TokenInvalidError("Invalid token", reason="invalid_issuer")

    return TokenInvalidError("Invalid token")


def map_http_error(status_code: int, message: str) -> AuthError:
    """
    Map HTTP status codes to AuthError types.

    Pure function - no side effects.
    """
    if status_code == 401:
        return TokenInvalidError(message)
    if status_code == 403:
        return PermissionDeniedError(message)
    if status_code == 429:
        return RateLimitError(message)
    if status_code >= 500:
        return AuthServiceError(message)

    return AuthError(message)
