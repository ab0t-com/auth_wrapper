"""
Core types and schemas for Ab0t Auth.

Pure data structures with no behavior - following functional principles.
All types are immutable dataclasses with full type hints.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Awaitable, Callable, Literal, Sequence, TypeAlias, Union


# =============================================================================
# Type Aliases for Auth Check Callbacks
# =============================================================================

# Auth check callback receives (user, request) and returns bool
# Used for custom authorization logic after authentication
AuthCheck: TypeAlias = Callable[["AuthenticatedUser", Any], bool]
AuthCheckAsync: TypeAlias = Callable[["AuthenticatedUser", Any], Awaitable[bool]]
AuthCheckCallable: TypeAlias = Union[AuthCheck, AuthCheckAsync]

# Flask version (request is global, so only receives user)
AuthCheckSync: TypeAlias = Callable[["AuthenticatedUser"], bool]

# Sequence of checks for multiple check support
AuthChecks: TypeAlias = Sequence[AuthCheckCallable]
AuthChecksSync: TypeAlias = Sequence[AuthCheckSync]


# =============================================================================
# Enums
# =============================================================================


class TokenType(str, Enum):
    """Token type enumeration."""

    BEARER = "Bearer"
    API_KEY = "ApiKey"
    NONE = "None"  # Used for bypass authentication


class AuthMethod(str, Enum):
    """Authentication method used."""

    JWT = "jwt"
    API_KEY = "api_key"
    OAUTH = "oauth"
    BYPASS = "bypass"  # Used for testing/development bypass


# =============================================================================
# Token Claims
# =============================================================================


@dataclass(frozen=True, slots=True)
class TokenClaims:
    """
    Parsed and validated JWT claims.

    Immutable dataclass representing token payload.
    """

    sub: str | None = None
    email: str | None = None
    org_id: str | None = None
    user_id: str | None = None
    permissions: tuple[str, ...] = field(default_factory=tuple)
    roles: tuple[str, ...] = field(default_factory=tuple)
    exp: int | None = None
    iat: int | None = None
    nbf: int | None = None
    iss: str | None = None
    aud: str | tuple[str, ...] | None = None
    jti: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Permission:
    """
    Permission definition.

    Represents a single permission with metadata.
    """

    name: str
    description: str | None = None
    category: str | None = None
    is_sensitive: bool = False


# =============================================================================
# User Context
# =============================================================================


@dataclass(frozen=True, slots=True)
class AuthenticatedUser:
    """
    Authenticated user context.

    Carries all authentication state through the request lifecycle.
    Immutable to prevent accidental mutations.
    """

    user_id: str
    email: str | None = None
    org_id: str | None = None
    permissions: tuple[str, ...] = field(default_factory=tuple)
    roles: tuple[str, ...] = field(default_factory=tuple)
    auth_method: AuthMethod = AuthMethod.JWT
    token_type: TokenType = TokenType.BEARER
    claims: TokenClaims | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    # 0.1.7 — who is ACTING when the request is delegated (RFC 8693 `act`), with the auth service's meaning:
    # `user_id` is the person the request is FOR; `acting_as` is the party acting for them (the outermost actor);
    # `delegation_chain` = (person, newest actor, ..., oldest actor); `delegation_scope` = what was delegated.
    # None / () for an ordinary sign-in. Informational for audit; `permissions` is unchanged.
    acting_as: str | None = None
    delegation_scope: tuple[str, ...] = field(default_factory=tuple)
    delegation_chain: tuple[str, ...] = field(default_factory=tuple)

    @property
    def is_delegation(self) -> bool:
        """True when another party (an assistant / agent) is acting on behalf of `user_id`."""
        return bool(self.acting_as)

    def has_permission(self, permission: str) -> bool:
        """Check if user has a specific permission."""
        return permission in self.permissions

    def has_any_permission(self, *permissions: str) -> bool:
        """Check if user has any of the specified permissions."""
        return any(p in self.permissions for p in permissions)

    def has_all_permissions(self, *permissions: str) -> bool:
        """Check if user has all specified permissions."""
        return all(p in self.permissions for p in permissions)

    def has_role(self, role: str) -> bool:
        """Check if user has a specific role."""
        return role in self.roles


@dataclass(frozen=True, slots=True)
class AuthContext:
    """
    Full authentication context for a request.

    Contains user info plus request-specific metadata.
    """

    user: AuthenticatedUser | None
    is_authenticated: bool
    token: str | None = None
    token_type: TokenType | None = None
    request_id: str | None = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    error: str | None = None


# =============================================================================
# Configuration
# =============================================================================


@dataclass(frozen=True, slots=True)
class AuthConfig:
    """
    Authentication configuration.

    Immutable configuration passed to auth functions.
    """

    auth_url: str
    org_id: str | None = None
    algorithms: tuple[str, ...] = ("RS256", "RS384", "RS512")
    audience: str | tuple[str, ...] | None = None
    issuer: str | None = None
    jwks_cache_ttl: int = 300  # 5 minutes
    token_cache_ttl: int = 60  # 1 minute
    token_cache_max_size: int = 1000
    verify_exp: bool = True
    verify_aud: bool = True
    leeway_seconds: int = 5  # (was 10): refuse a token >5 s past exp locally, never forward it
    header_name: str = "Authorization"
    header_prefix: str = "Bearer"
    api_key_header: str = "X-API-Key"
    enable_api_key_auth: bool = True
    enable_jwt_auth: bool = True
    debug: bool = False
    # Permission verification mode:
    # - "client": Check JWT claims only (default, fast)
    # - "server": Call /permissions/check endpoint (authoritative, real-time)
    permission_check_mode: Literal["client", "server"] = "client"
    # Permission fallback on auth service error:
    # - "deny": Reject the request (fail-closed, recommended for production)
    # - "client": Fall back to JWT claims (fail-open, maintains availability)
    permission_fallback: Literal["deny", "client"] = "deny"
    # Decision-cache TTLs in seconds. A TTL is the revocation latency on this service. 0 disables that cache.
    # Range 0..300 (same as the AB0T_AUTH_*_CACHE_* env vars); a value outside it raises ValueError naming the field
    # when the guard is built (cache.resolve_cache_ttls).
    # None = derived from token_cache_ttl (so token_cache_ttl=0 still disables every cache):
    #   permission: min(token_cache_ttl // 2, 15) -> 15 s by default (allowed answers from /permissions/check)
    #   permission negative: 5 s (denied answers), never longer than the positive TTL
    #   api key: min(token_cache_ttl, 60) -> 60 s by default (valid keys from /auth/validate-api-key)
    #   api key negative: 10 s (rejected keys), never longer than the positive TTL
    permission_cache_ttl: int | None = None
    permission_cache_negative_ttl: int | None = None
    api_key_cache_ttl: int | None = None
    api_key_cache_negative_ttl: int | None = None


# =============================================================================
# API Response Types
# =============================================================================


@dataclass(frozen=True, slots=True)
class LoginResponse:
    """Response from Ab0t login endpoint."""

    access_token: str
    refresh_token: str | None = None
    token_type: str = "Bearer"
    expires_in: int | None = None
    user_id: str | None = None
    email: str | None = None
    org_id: str | None = None
    permissions: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class TokenValidationResponse:
    """Response from Ab0t token validation."""

    valid: bool
    user_id: str | None = None
    email: str | None = None
    org_id: str | None = None
    permissions: tuple[str, ...] = field(default_factory=tuple)
    expires_at: int | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class PermissionCheckResponse:
    """Response from Ab0t permission check."""

    allowed: bool
    permission: str
    user_id: str | None = None
    resource_id: str | None = None
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class ApiKeyValidationResponse:
    """Response from Ab0t API key validation."""

    valid: bool
    user_id: str | None = None
    email: str | None = None
    org_id: str | None = None
    permissions: tuple[str, ...] = field(default_factory=tuple)
    error: str | None = None
    # 0.1.7 — an act-as key: the auth service names the acting party (see AuthenticatedUser.acting_as)
    acting_as: str | None = None
    delegation_scope: tuple[str, ...] = field(default_factory=tuple)
    delegation_chain: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class MeshToken:
    """An access token for exactly ONE mesh resource, as returned by token_for.

    Send it as ``Authorization: Bearer <access_token>`` to that resource only —
    never forward a token received from one service on to another; get your own
    with token_for. Mirrors the Go SDK's ``Token`` type.
    """

    access_token: str
    token_type: str = "Bearer"
    # The resource (RFC 8707) the token was requested for.
    resource: str = ""
    # The granted scope (space-delimited) when the server reported one, else the
    # requested scope.
    scope: str = ""
    # When the token expires (epoch seconds, from expires_in). None when the
    # server did not say; such a token is not cached.
    expires_at: float | None = None

    @property
    def authorization_header(self) -> str:
        """The value for an ``Authorization`` header: ``Bearer <access_token>``."""
        return f"{self.token_type or 'Bearer'} {self.access_token}"


@dataclass(frozen=True, slots=True)
class IntrospectionResponse:
    """Response from RFC 7662 token introspection.

    The 'active' field is the only REQUIRED field per RFC 7662.
    Defaults to False (fail-closed) — if the auth service omits it,
    the token is treated as inactive.
    """

    active: bool = False
    scope: str | None = None
    client_id: str | None = None
    username: str | None = None
    token_type: str | None = None
    exp: int | None = None
    iat: int | None = None
    sub: str | None = None
    aud: str | None = None
    iss: str | None = None
    jti: str | None = None
    # Extra fields not in RFC 7662 but returned by ab0t auth service
    user_id: str | None = None
    org_id: str | None = None
    permissions: tuple[str, ...] = field(default_factory=tuple)


# =============================================================================
# Request Types
# =============================================================================


@dataclass(frozen=True, slots=True)
class PermissionCheckRequest:
    """Request to check permission."""

    user_id: str
    permission: str
    org_id: str | None = None
    resource_id: str | None = None
    resource_type: str | None = None


# =============================================================================
# Result Types (for functional error handling)
# =============================================================================


@dataclass(frozen=True, slots=True)
class AuthResult:
    """
    Result of an authentication operation.

    Functional approach to error handling - contains either
    success value or error information, never both.
    """

    success: bool
    user: AuthenticatedUser | None = None
    error_code: str | None = None
    error_message: str | None = None
    #: 0.1.6: True when the credential could NOT be evaluated (the auth service was unreachable / 5xx / answered
    #: something unusable while validating an API key) — still a refusal (`success` is False, fail-closed), but an
    #: infrastructure failure, not "bad credential": `authenticate_or_raise`, the middleware and the Flask / route
    #: decorators answer it 503 (AuthServiceError), never 401. Appended last: positional use is unchanged.
    unavailable: bool = False

    @classmethod
    def ok(cls, user: AuthenticatedUser) -> "AuthResult":
        """Create successful result."""
        return cls(success=True, user=user)

    @classmethod
    def fail(cls, code: str, message: str) -> "AuthResult":
        """Create failed result."""
        return cls(success=False, error_code=code, error_message=message)

    @classmethod
    def service_unavailable(cls) -> "AuthResult":
        """0.1.6: the credential could not be evaluated (refused; `unavailable=True`; static message)."""
        return cls(success=False, error_code="AUTH_SERVICE_ERROR",
                   error_message="Service temporarily unavailable", unavailable=True)


@dataclass(frozen=True, slots=True)
class PermissionResult:
    """Result of a permission check operation."""

    allowed: bool
    permission: str
    reason: str | None = None
    #: 0.1.6: True when the check could NOT be evaluated (the auth service was unreachable / 5xx) — still a refusal
    #: (`allowed` is False, fail-closed), but an infrastructure failure, not a policy answer: the FastAPI dependencies
    #: answer it 503 (PermissionCheckUnavailableError), never 403. Appended last: positional use is unchanged.
    unavailable: bool = False

    @classmethod
    def grant(cls, permission: str) -> "PermissionResult":
        """Create granted result."""
        return cls(allowed=True, permission=permission)

    @classmethod
    def deny(cls, permission: str, reason: str) -> "PermissionResult":
        """Create denied result."""
        return cls(allowed=False, permission=permission, reason=reason)

    @classmethod
    def service_unavailable(cls, permission: str) -> "PermissionResult":
        """0.1.6: the check could not be evaluated (refused; `unavailable=True`)."""
        return cls(allowed=False, permission=permission,
                   reason="Permission check failed: auth service unavailable", unavailable=True)
