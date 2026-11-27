"""
JWT validation functions for Ab0t Auth.

Pure functions for local JWT validation using JWKS.
Follows RFC 7517 (JWK), RFC 7519 (JWT), and OpenID Connect Discovery.

Revocation note: local verification checks the signature, `exp`/`nbf`, and (when configured) `aud`/`iss` - with NO
network call. It therefore cannot see a server-side logout or session revocation: a revoked access token keeps
verifying locally until its own `exp` (access tokens are short-lived, ~15 min). Where that matters, ask the auth
service, which checks the session: `ab0t_auth.client.introspect_token()` (RFC 7662, `active` is False after logout),
or `permission_check_mode="server"` with `fresh=True` on the sensitive route (POST /permissions/check re-validates
the bearer server-side and bypasses the decision cache).
"""

from __future__ import annotations

import time
from typing import Any

import httpx
import jwt
import structlog
from jwt import PyJWKClient, PyJWKClientError

try:  # PyJWT >= 2.7 types a transport failure of its own fetch; older versions only have PyJWKClientError
    from jwt import PyJWKClientConnectionError as _PyJWKClientConnectionError
except ImportError:  # pragma: no cover - PyJWT < 2.7
    _PyJWKClientConnectionError = None  # type: ignore[assignment,misc]

from ab0t_auth.cache import JWKSCache
from ab0t_auth.core import AuthConfig, AuthenticatedUser, AuthMethod, TokenClaims, TokenType
from ab0t_auth.errors import (
    JWKSFetchError,
    TokenExpiredError,
    TokenInvalidError,
    map_jwt_error,
)

# =============================================================================
# Token Parsing Functions (Pure)
# =============================================================================


def parse_token_header(header_value: str, prefix: str = "Bearer") -> str | None:
    """
    Extract token from Authorization header.

    Pure function - returns None if format invalid.
    """
    if not header_value:
        return None

    parts = header_value.split(maxsplit=1)
    if len(parts) != 2:
        return None

    scheme, token = parts
    if scheme.lower() != prefix.lower():
        return None

    return token if token else None


def decode_token_unverified(token: str) -> TokenClaims:
    """
    Decode token without signature verification.

    WARNING: Only use for inspection, never for authentication.
    Pure function.
    """
    try:
        payload = jwt.decode(
            token,
            options={"verify_signature": False},
        )
        return claims_to_token_claims(payload)
    except jwt.DecodeError as e:
        # 0.1.6: static — PyJWT's text (it can quote the token) went into details.reason; it goes to the log only
        structlog.get_logger("ab0t_auth").info("jwt_decode_failed", error_type=type(e).__name__, detail=str(e))
        raise TokenInvalidError(
            "Failed to decode token",
            reason="malformed_token",
        ) from e


def claims_to_token_claims(payload: dict[str, Any]) -> TokenClaims:
    """
    Convert raw JWT payload to TokenClaims.

    Pure function - transforms data structure.
    """
    # Parse permissions from various formats
    permissions: tuple[str, ...] = ()
    if "permissions" in payload:
        perms = payload["permissions"]
        if isinstance(perms, list):
            permissions = tuple(perms)
    elif "scope" in payload:
        scope = payload["scope"]
        if isinstance(scope, str) and scope:
            permissions = tuple(scope.split())

    # Parse roles
    roles: tuple[str, ...] = ()
    if "roles" in payload:
        r = payload["roles"]
        if isinstance(r, list):
            roles = tuple(r)

    # Handle audience as string or list
    aud = payload.get("aud")
    if isinstance(aud, list):
        aud = tuple(aud)

    return TokenClaims(
        sub=payload.get("sub"),
        email=payload.get("email"),
        org_id=payload.get("org_id"),
        user_id=payload.get("user_id") or payload.get("sub"),
        permissions=permissions,
        roles=roles,
        exp=payload.get("exp"),
        iat=payload.get("iat"),
        nbf=payload.get("nbf"),
        iss=payload.get("iss"),
        aud=aud,
        jti=payload.get("jti"),
        raw=payload,
    )


MAX_DELEGATION_ACTORS = 10
"""Bound on the `act` chain read from a token (the auth service caps chains at 5 actors; this only stops a hostile
token from making the reader walk an unbounded structure)."""


def delegation_from_payload(payload: dict[str, Any]) -> tuple[str | None, tuple[str, ...], tuple[str, ...]]:
    """(acting_as, delegation_scope, delegation_chain) from a JWT payload's RFC 8693 `act` claim (0.1.7).

    Pure function. `acting_as` is the outermost `act.sub`; the chain is (sub, newest actor, ..., oldest actor), at most
    MAX_DELEGATION_ACTORS actors; the scope is the `scope` claim in either wire shape (JSON list or RFC 9068 space-
    delimited string). A missing / malformed `act` (not an object, no string `sub`) is not a delegation: (None, (), ()).
    """
    act = payload.get("act")
    if not isinstance(act, dict) or not isinstance(act.get("sub"), str) or not act.get("sub"):
        return None, (), ()
    sub = payload.get("sub")
    chain: list[str] = [sub] if isinstance(sub, str) and sub else []
    node: Any = act
    while isinstance(node, dict) and isinstance(node.get("sub"), str) and node.get("sub") \
            and len(chain) < MAX_DELEGATION_ACTORS + 1:
        chain.append(node["sub"])
        node = node.get("act")
    raw_scope = payload.get("scope")
    if isinstance(raw_scope, str):
        scope = tuple(raw_scope.split())
    elif isinstance(raw_scope, (list, tuple)):
        scope = tuple(s for s in raw_scope if isinstance(s, str))
    else:
        scope = ()
    return act["sub"], scope, tuple(chain)


def token_claims_to_user(
    claims: TokenClaims, auth_method: AuthMethod = AuthMethod.JWT
) -> AuthenticatedUser:
    """
    Convert TokenClaims to AuthenticatedUser.

    Pure function. 0.1.7: a delegated token (RFC 8693 `act`) also fills acting_as / delegation_scope / delegation_chain.
    """
    user_id = claims.user_id or claims.sub
    if not user_id:
        raise TokenInvalidError("Token missing user identifier (sub or user_id)")

    acting_as, delegation_scope, delegation_chain = delegation_from_payload(claims.raw or {})

    return AuthenticatedUser(
        user_id=user_id,
        email=claims.email,
        org_id=claims.org_id,
        permissions=claims.permissions,
        roles=claims.roles,
        auth_method=auth_method,
        token_type=TokenType.BEARER,
        claims=claims,
        acting_as=acting_as,
        delegation_scope=delegation_scope,
        delegation_chain=delegation_chain,
    )


def is_token_expired(claims: TokenClaims, leeway: int = 0) -> bool:
    """
    Check if token is expired.

    Pure function.
    """
    if claims.exp is None:
        return False

    return time.time() > (claims.exp + leeway)


def is_token_not_yet_valid(claims: TokenClaims, leeway: int = 0) -> bool:
    """
    Check if token is not yet valid (nbf claim).

    Pure function.
    """
    if claims.nbf is None:
        return False

    return time.time() < (claims.nbf - leeway)


# =============================================================================
# JWKS Functions
# =============================================================================


def build_jwks_url(config: AuthConfig) -> str:
    """
    Build JWKS URL from config.

    Pure function.
    """
    if config.org_id:
        return f"{config.auth_url}/organizations/{config.org_id}/.well-known/jwks.json"
    return f"{config.auth_url}/.well-known/jwks.json"


class JWKSUnavailableError(PyJWKClientError):
    """0.1.6: the JWK set could NOT be obtained (fetch failed, timed out, non-JSON / empty / invalid key set) — an
    infrastructure failure, distinct from "the key set was read and has no key for this `kid`" (a bad token).

    Raised by `CooldownPyJWKClient` around its OWN calls to `get_signing_keys()` — classified by WHERE it failed
    (fetching the set vs. matching the kid), never by PyJWT's message text. A subclass of `PyJWKClientError`, so
    existing `except PyJWKClientError` handlers still catch it. `validate_token_local` maps it to `JWKSFetchError`
    (503, static); an unknown kid becomes `TokenInvalidError` (401).
    """


JWKS_UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS = 60.0
"""At most one forced JWKS refetch per minute for an unknown `kid` (was 30 s up to 0.1.3; matches the Go SDK)."""


class CooldownPyJWKClient(PyJWKClient):
    """
    PyJWKClient that refreshes the JWKS for an UNKNOWN `kid` at most once per cooldown window (default 60 s).

    Security hardening: PyJWT 2.8 / 2.11 (this package allows >=2.8) refetch the
    JWK set on EVERY token whose `kid` is not in the cached set. The fetch is synchronous (urllib) and runs on the
    event loop, so an unauthenticated caller sending random-`kid` tokens made the service fetch JWKS once per request
    (30 s default timeout). Key rotation still works: the first unknown kid after the window triggers one refresh.
    The cooldown applies only to the FORCED refetch for an unknown kid; the regular JWKS refresh when the cached set
    is older than `jwks_cache_ttl` is unaffected.
    """

    def __init__(
        self,
        *args: Any,
        refresh_cooldown: float | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        # None = the module default, read at construction time (so it can be tuned before AuthGuard initializes).
        self._ab0t_refresh_cooldown = (
            JWKS_UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS if refresh_cooldown is None else refresh_cooldown
        )
        self._ab0t_last_forced_refresh: float | None = None
        # 0.1.6: did the last forced refetch FAIL? Inside its cooldown an unknown kid then cannot be judged (the set
        # may be stale because of the outage) → JWKSUnavailableError, not "unknown kid".
        self._ab0t_last_forced_refresh_failed: bool = False

    def _ab0t_signing_keys(self, *, refresh: bool) -> Any:
        """The signing keys, or JWKSUnavailableError when the set could not be obtained (any failure here is about
        the KEY SET — transport, payload, no signing keys — never about the token)."""
        try:
            return self.get_signing_keys(refresh=refresh)
        except JWKSUnavailableError:
            raise
        except Exception as e:
            raise JWKSUnavailableError("JWKS key set could not be obtained") from e

    def get_signing_key(self, kid: str) -> Any:
        signing_key = self.match_kid(self._ab0t_signing_keys(refresh=False), kid)
        if signing_key:
            return signing_key

        now = time.monotonic()
        last = self._ab0t_last_forced_refresh
        if last is not None and now - last < self._ab0t_refresh_cooldown:
            if self._ab0t_last_forced_refresh_failed:
                raise JWKSUnavailableError("JWKS key set could not be refreshed (cooldown after a failed refetch)")
            raise PyJWKClientError("Unable to find a signing key that matches the token")
        self._ab0t_last_forced_refresh = now

        try:
            keys = self._ab0t_signing_keys(refresh=True)
        except JWKSUnavailableError:
            self._ab0t_last_forced_refresh_failed = True
            raise
        self._ab0t_last_forced_refresh_failed = False
        signing_key = self.match_kid(keys, kid)
        if not signing_key:
            raise PyJWKClientError("Unable to find a signing key that matches the token")
        return signing_key


def create_jwk_client(config: AuthConfig) -> PyJWKClient:
    """
    Create PyJWKClient for JWKS-based validation.

    Factory function with an unknown-kid refresh cooldown. The fetch timeout stays PyJWT's default (30 s): a 10 s
    bound refused a legitimate login on a loaded stack (JWKS answered in > 10 s), so the timeout
    is left at the default; the cooldown alone bounds the fetch rate.
    """
    jwks_url = build_jwks_url(config)
    return CooldownPyJWKClient(
        jwks_url,
        cache_jwk_set=True,
        lifespan=config.jwks_cache_ttl,
    )


async def fetch_jwks_async(
    client: httpx.AsyncClient,
    config: AuthConfig,
    cache: JWKSCache | None = None,
) -> dict[str, Any]:
    """
    Fetch JWKS asynchronously with optional caching.

    Async function for non-blocking JWKS retrieval.
    """
    # Check cache first
    if cache:
        cached = cache.get(config.auth_url, config.org_id)
        if cached:
            return cached

    jwks_url = build_jwks_url(config)

    try:
        response = await client.get(jwks_url)
        response.raise_for_status()
        keys = response.json()

        # Update cache
        if cache:
            cache.set(config.auth_url, keys, config.org_id, config.jwks_cache_ttl)

        return keys

    except httpx.HTTPError as e:
        raise JWKSFetchError(
            f"Failed to fetch JWKS: {e}",
            jwks_url=jwks_url,
        ) from e


# =============================================================================
# Token Validation Functions
# =============================================================================


def validate_token_local(
    token: str,
    jwk_client: PyJWKClient,
    config: AuthConfig,
) -> TokenClaims:
    """
    Validate JWT locally using JWKS.

    Pure function (given initialized jwk_client).
    No network calls during validation - uses cached keys.
    """
    try:
        # Get signing key from JWKS
        signing_key = jwk_client.get_signing_key_from_jwt(token)

        # Build decode options
        options: dict[str, bool] = {
            "verify_exp": config.verify_exp,
            "verify_aud": config.verify_aud and config.audience is not None,
            "verify_iss": config.issuer is not None,
        }

        # Prepare audience
        audience: str | list[str] | None = None
        if config.audience:
            if isinstance(config.audience, tuple):
                audience = list(config.audience)
            else:
                audience = config.audience

        # Decode and validate
        payload = jwt.decode(
            token,
            signing_key.key,
            algorithms=list(config.algorithms),
            audience=audience,
            issuer=config.issuer,
            leeway=config.leeway_seconds,
            options=options,
        )

        return claims_to_token_claims(payload)

    except jwt.ExpiredSignatureError as e:
        # 0.1.6: static message (was PyJWT's text); the detail goes to the log
        structlog.get_logger("ab0t_auth").info("jwt_rejected", error_type=type(e).__name__, detail=str(e))
        raise TokenExpiredError("Token has expired") from e
    except PyJWKClientError as e:
        if isinstance(e, JWKSUnavailableError) or (
            _PyJWKClientConnectionError is not None and isinstance(e, _PyJWKClientConnectionError)
        ):
            # 0.1.6: the key set could not be obtained — an outage (503), not a verdict on the token
            raise JWKSFetchError(str(e)) from e
        # 0.1.6: the key set was read and has no key for this token's kid — a bad token (401). Was JWKSFetchError.
        structlog.get_logger("ab0t_auth").info("jwt_rejected", error_type=type(e).__name__, detail=str(e))
        raise TokenInvalidError("Invalid token", reason="unknown_kid") from e
    except jwt.PyJWTError as e:
        structlog.get_logger("ab0t_auth").info("jwt_rejected", error_type=type(e).__name__, detail=str(e))
        raise map_jwt_error(e) from e


def validate_and_convert(
    token: str,
    jwk_client: PyJWKClient,
    config: AuthConfig,
) -> AuthenticatedUser:
    """
    Validate token and convert to AuthenticatedUser.

    Combines validation and conversion in single operation.
    """
    claims = validate_token_local(token, jwk_client, config)
    return token_claims_to_user(claims)


# =============================================================================
# Token Validation Pipeline (Functional)
# =============================================================================


def validate_token_pipeline(
    token: str,
    jwk_client: PyJWKClient,
    config: AuthConfig,
) -> tuple[AuthenticatedUser, TokenClaims]:
    """
    Full token validation pipeline.

    Returns both user and claims for complete context.
    Pure function given initialized dependencies.
    """
    # Step 1: Validate and decode
    claims = validate_token_local(token, jwk_client, config)

    # Step 2: Additional validation
    if config.verify_exp and is_token_expired(claims, config.leeway_seconds):
        raise TokenExpiredError("Token has expired", expired_at=claims.exp)

    if is_token_not_yet_valid(claims, config.leeway_seconds):
        raise TokenInvalidError("Token is not yet valid", reason="nbf_claim")

    # Step 3: Convert to user
    user = token_claims_to_user(claims)

    return user, claims


# =============================================================================
# Token Introspection (for revocation checks)
# =============================================================================


def should_introspect(claims: TokenClaims, *, introspect_threshold: int = 300) -> bool:
    """
    Determine if token should be introspected for revocation.

    Returns True for tokens close to expiration or long-lived tokens.
    Pure function.
    """
    if claims.exp is None:
        return True  # Always introspect tokens without expiration

    time_until_exp = claims.exp - time.time()

    # Introspect if close to expiration (might be revoked)
    if time_until_exp < introspect_threshold:
        return True

    # Introspect long-lived tokens (more likely to be revoked)
    if claims.iat:
        token_age = time.time() - claims.iat
        if token_age > 3600:  # More than 1 hour old
            return True

    return False
