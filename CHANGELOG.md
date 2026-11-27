# Changelog

All notable changes to ab0t-auth will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.7] - 2026-11-27

Patch release: one error-contract fix that consumers can see on the wire, and a typed answer for sign-ins that need a
second step (multi-factor authentication). **No code change is required; no public signature changes** (one class and
one function are added). Read `migrations/v0.1.6-to-v0.1.7/MIGRATION.md`.

### Fixed

- **MEDIUM (error contract): a decision reply that carries no decision is a 503, not a deny** (`client.py`). A 2xx from
  `/permissions/check`, `/auth/validate-api-key` or `/auth/validate` whose JSON object has no boolean decision (`{}`,
  `allowed` / `valid` missing, `null`, the string `"true"`, a number) was read as `False`: a server-mode permission check
  answered **403** and cached that "deny" for the negative TTL, and an API key was answered **401 "Invalid API key"**.
  The auth service did not answer the question, so "you may not" was the wrong message (people saw "no access" when the
  truth was "try again"). Such a reply now raises `AuthServiceError` like any other unusable reply (0.1.6 already did
  this for a body that is not JSON or not an object): **503** `{"error": "AUTH_SERVICE_ERROR", "message": "Service
  temporarily unavailable"}`, never cached, the reply's shape logged (event `auth_service_error`). Still fail-closed:
  the request is refused. A real `{"allowed": false}` / `{"valid": false}` is unchanged (403 / 401). With the opt-in
  `permission_fallback="client"`, such a reply now takes that fallback (the permission is read from the person's own
  verified token claims) instead of a deny — the treatment that setting already gave an outage.
- The cases are a shared conformance file (`tests/fixtures/decision_reply_vectors.json`); the Go client library reads
  the same file, so both libraries read a decision reply the same way.

### Added

- **A delegated request says who is acting** (`core.py`, `jwt.py`, `client.py`, `guard.py`, `flask.py`).
  `AuthenticatedUser` gains `acting_as` (the assistant / agent acting for `user_id`, the outermost RFC 8693 `act.sub`),
  `delegation_scope` (what was delegated), `delegation_chain` (`(person, newest actor, ..., oldest actor)`) and the
  property `is_delegation`. They are filled from a delegation JWT's `act` / `scope` claims and from the auth service's
  validate-api-key reply for an act-as key (`ApiKeyValidationResponse` gains the same three fields). Use them to record
  "the assistant changed this for Dana". For an ordinary sign-in they are `None` / `()`; `permissions` is unchanged. The
  Go client library already exposes the same four fields.
- **A sign-in that needs a second step raises `MFARequired`, and `verify_mfa` completes it** (`errors.py`,
  `client.py`). When a person's organization requires multi-factor authentication, the auth service answers their
  correct password with 403 and `detail.code` `mfa_required` (or `mfa_enrollment_required` when nothing is set up yet)
  plus a 5-minute `mfa_token`. `client.login` used to turn that into a plain `PermissionDeniedError` ("Auth service
  returned HTTP 403"), so a caller could not tell "needs a second step" from "not allowed" and could not reach the
  token. It now raises `MFARequired` — a `PermissionDeniedError` subclass (so every handler that caught the 403 still
  catches it), code `MFA_REQUIRED` — with `mfa_token`, `methods` (`totp`, `recovery_code`, `webauthn`),
  `enrollment_required` and `expires_in`. Finish the sign-in with
  `verify_mfa(client, config, exc.mfa_token, "totp", code)` (POST `/auth/mfa/verify`; returns the same `LoginResponse`
  as `login`). `mfa_token` is `None` when the sign-in cannot continue here (the organization requires MFA and nothing
  usable is set up — an admin has to help); `enrollment_required=True` means the person sets up an authenticator app
  first, on the organization's hosted sign-in page. The `mfa_token` is never in `str(exc)`, `to_dict()` or `details`,
  and the HTTP error that carried it is not chained onto the exception. Organizations without MFA see no change. The
  cases are a shared conformance file (`tests/fixtures/mfa_challenge_vectors.json`) that the Go client library reads too.

## [0.1.6] - 2026-11-27

Patch release: one reliability fix in the SDK's outbound HTTP client, and error-contract fixes that **every consumer
can see on the wire**: an auth-service outage while validating an API key, a JWKS outage while verifying a JWT, or an
outage during a server-mode permission check is now a **503** (it was a 401 / 403); a check callback that crashes or returns a non-bool is a **500** / **503** (it was a
403 — or, for a truthy non-bool under the route decorators, an allow); a permission check with no credential is a
**401**; an auth reply that is not JSON or has no `access_token` is a **503** (it was a bare 500); every 401 carries
`WWW-Authenticate` (RFC 6750 §3: `invalid_token` when a credential was rejected) and a 403 for a missing scope /
permission carries `error="insufficient_scope"`; and error bodies no longer carry the caller's permissions or scopes, the
internal auth / JWKS URL, the raw transport error, PyJWT's error text or the auth service's free-text deny / reject
reasons. No public signature is removed or changed;
the new parameter and fields are optional. **No code change is required; nothing stops a service from starting.**
Clients or monitors that treat a 403 from your service as "this caller may not do this" will now see a 503 (retry
later) while auth is unreachable — read `migrations/v0.1.5-to-v0.1.6/MIGRATION.md` (rules F3–F19).

### Fixed

- **MEDIUM (error contract): an auth-service outage in a server-side permission check is a 503, not a 403**
  (`permissions.py`, `dependencies.py`, `core.py`, `errors.py`). With `permission_check_mode="server"` and the default
  `permission_fallback="deny"`, a `/permissions/check` that could not be answered (network error, timeout, auth 5xx)
  made `require_permission` / `require_any_permission` / `require_all_permissions` / `require_auth_and_permission`
  answer **403 "Permission check failed: auth service unavailable"** — an infrastructure failure presented as a policy
  deny: callers stopped retrying, monitors counted it as an authorization problem. These dependencies now raise the new
  `PermissionCheckUnavailableError` (a subclass of `AuthServiceError`): **503**, static body
  `{"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}` (no URL, no exception text; the
  cause is logged). Still fail-closed: the request is refused. Direct callers of `verify_permission` /
  `verify_any_permission` / `verify_all_permissions` still get a refusal (`allowed=False`, same `reason` text) and a
  new flag `PermissionResult.unavailable=True` to tell it apart from a real deny. `permission_fallback="client"`
  (decide from the token's claims during an outage, opt-in) is unchanged.
- **MEDIUM (information disclosure): a 403 no longer echoes the caller's permission list** (`errors.py`).
  `PermissionDeniedError(..., user_permissions=[...])` put the caller's FULL permission list in the response body
  (`details.user_permissions`), on every 403 from the FastAPI dependencies, the decorators and the Flask extension —
  telling any caller (and anything that logs responses) exactly what the credential can do. The body keeps
  `details.required` (what was needed, like RFC 6750 `insufficient_scope`); the list stays on the exception as
  `.user_permissions` for your own server-side logs. The constructor signature is unchanged.
- **MEDIUM (information disclosure): an `AuthServiceError` body is static** (`errors.py`). `service_url` and
  `original_error` went into `details`, so every 503 the library rendered (and every consumer that renders
  `exc.to_dict()`) told the caller the internal auth URL and the raw transport error (`[Errno 111] Connection
  refused`, a JWKS URL, ...); the descriptive message (`"Failed to validate API key"`) went too. `to_dict()` is now
  exactly `{"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}` (also for subclasses). The
  URL and the cause stay on the exception (`.service_url`, `.original_error`; `.message` / `str(exc)` keep the
  descriptive text) and are logged once when the error is created with them (structlog event `auth_service_error`,
  logger `ab0t_auth`). Constructor signature unchanged.
- **MEDIUM (information disclosure): `InsufficientScopeError` no longer echoes the token's scopes** (`errors.py`).
  `details.provided` listed every scope of the credential. The body keeps `details.required`; the token's scopes
  stay on the exception as `.token_scopes`. Constructor signature unchanged.
- **MEDIUM (error contract): an auth reply that is not a JSON object is a static 503, not a bare 500** (`client.py`).
  A 2xx from the auth service whose body was not JSON (a proxy's HTML page, a truncated body) raised a bare
  `ValueError`, and a JSON array / string raised `AttributeError` — both escaped `verify_permission` (which handles
  only `AuthServiceError`) as an unhandled 500; `fetch_jwks` / `fetch_openid_configuration` returned the non-object
  as if it were a document. Every client function now raises `AuthServiceError` (503, static body; the cause is
  logged): a server-mode permission check answers 503 (or decides from the claims under
  `permission_fallback="client"`, as for any outage), API-key validation refuses as before.
- **MEDIUM (error contract): a custom check callback that raises is never a silent 403** (`dependencies.py`,
  `flask.py`, `decorators.py`, `errors.py`). The FastAPI dependencies and the Flask decorators caught any exception
  from a `check=` / `checks=` callback and treated it as `False`, so a bug (`KeyError`) or an outage (a timeout
  calling your tenant store) was answered **403** — and `optional_auth` silently downgraded the caller to anonymous.
  Now, classified by cause: an `AuthError` or framework `HTTPException` the callback raises is its own answer and
  propagates unchanged; an infrastructure failure (`TimeoutError`, `ConnectionError`, `httpx.RequestError`, an
  `httpx.HTTPStatusError` >= 500) is `PermissionCheckUnavailableError` (**503**, static); anything else is the new
  `AuthCheckError` (**500**, static `{"error": "AUTH_CHECK_ERROR", "message": "Internal server error"}`). Logged at
  ERROR with the traceback. A real answer from another check still wins: `check_mode="any"` passes if another check
  returns `True`; `"all"` denies (403) if another check returns `False`. The route decorators (`protected`,
  `permission_required`, ...) let the raw exception escape before; they now classify the same way.
- **LOW (error contract): a permission check with no credential is a 401, not an outage** (`client.py`).
  `client.check_permission` with an empty token and no API key raised `AuthServiceError` "No credentials for
  permission check" — answered 403 by the server-mode dependencies up to 0.1.5 (the fallback deny) and, under
  `permission_fallback="client"`, decided from the token's claims. A missing credential is a client fact (RFC 6750
  §3.1), not an unreachable auth service: it now raises `TokenNotFoundError` (401, same message), regardless of
  `permission_fallback`, without calling auth. Reached when the caller was authenticated without a forwardable
  credential (auth bypass mode, a guard subclass that reads a cookie) or a direct call passes none.
- **MEDIUM (error contract): an auth outage while validating an API key is a 503, not a 401** (`guard.py`, `core.py`,
  `middleware.py`, `decorators.py`, `flask.py`). `AuthGuard._authenticate_api_key` (and the Flask extension's) turned
  every error from `/auth/validate-api-key` — network error, timeout, auth 5xx / 429 / other 4xx, an unusable 2xx, an
  unexpected exception, a guard with no HTTP client — into a failed `AuthResult` with that error's code, and
  `authenticate_or_raise` raised `TokenInvalidError`: **401 "invalid credential" while the truth was "could not
  check"** — the same defect as the permission-check outage above, on the authentication side. Callers dropped valid keys; monitors counted an outage as
  bad credentials. Those cases now return `AuthResult.service_unavailable()` (`unavailable=True`, static message), and
  `authenticate_or_raise` / `require_*` / `get_current_user`, `AuthMiddleware` (on `require_auth_paths`), the route
  decorators and the Flask decorators answer **503** `{"error": "AUTH_SERVICE_ERROR", "message": "Service
  temporarily unavailable"}`. A real answer is unchanged: `{"valid": false}`, auth 401 / 403 → 401. Under Flask's
  `auto_authenticate` and the middleware's non-required paths, a route that does not require auth keeps working
  (the user is `None`), as before. `optional_auth` no longer downgrades such a caller to anonymous: it propagates the
  503, as its docstring always said it does for `AuthServiceError`.
- **LOW (RFC 6750 §3): every 401 carries `WWW-Authenticate`** (`errors.py`, `middleware.py`, `flask.py`). The library's
  FastAPI exception handlers, `AuthMiddleware`'s default error handler and the Flask extension's handler now set
  `WWW-Authenticate: Bearer` when no credential was presented (`TOKEN_NOT_FOUND`, §3.1: no error code) and
  `WWW-Authenticate: Bearer error="invalid_token"` for any other 401. Static, never an `error_description`. The value is
  `AuthError.www_authenticate` (None for non-401 errors) — use it in your own handlers.
- **MEDIUM (information disclosure): a `JWKSFetchError` body is static** (`errors.py`). `jwks_url` went into
  `details`, and the message carried the raw fetch error (`"Failed to fetch JWKS: <httpx error with the URL>"`).
  `to_dict()` is now `{"error": "JWKS_FETCH_ERROR", "message": "Service temporarily unavailable"}`; `.jwks_url` /
  `.message` keep the detail, logged once (`jwks_fetch_error`).
- **MEDIUM (error contract): a login / refresh answer without a usable `access_token` is a static 503** (`client.py`).
  `client.login` / `client.refresh_token` read `data["access_token"]`: a 2xx without it raised a bare `KeyError` (500),
  an empty or non-string token was returned as if it were a token, and a non-object `user` raised `AttributeError`.
  Now: `AuthServiceError` (503, static, cause logged); a non-object `user` is ignored.
- **MEDIUM (error contract): a check callback that returns a non-bool is refused loudly (500)** (`dependencies.py`,
  `flask.py`, `decorators.py`). The FastAPI dependencies and Flask read a non-bool (`None` from a missing `return`,
  a string, an int, an object) as `False` → a silent 403; the route decorators read it as **truthy → allowed**. It is
  a bug in the callback, not an answer: now `AuthCheckError` (500, static), logged at ERROR. As for a raised
  exception, another check's real answer still wins (`"any"` + another `True` → allow; `"all"` + another `False` →
  403).
- **LOW (information disclosure): the auth service's deny reason no longer reaches the 403 body** (`permissions.py`).
  A server-mode deny's free-text `reason` from `/permissions/check` became `PermissionResult.reason` and so the 403
  `message` of every dependency / decorator (it can name orgs, roles, policy). The result's reason is now the static
  `"Permission denied"`; the auth service's text is logged (`permission_denied_by_auth`, `auth_reason=`).
- **MEDIUM (error contract): a JWKS outage while verifying a JWT is a 503, not a 401** (`jwt.py`, `guard.py`,
  `flask.py`). PyJWT raises `PyJWKClientError` both for "the key set has no key for this `kid`" (a bad token) and for
  "the key set could not be fetched / is unusable" (an outage); the library mapped both to `JWKSFetchError`, the guard
  turned it into a failed result, and `authenticate()` collapsed it into "no credentials" → **401 TOKEN_NOT_FOUND**
  while the JWKS endpoint was down. `CooldownPyJWKClient` now classifies by WHERE it failed, not by message text: a
  failure to obtain the set (fetch error, timeout, non-JSON, empty or invalid set) raises the new
  `ab0t_auth.jwt.JWKSUnavailableError` (a `PyJWKClientError` subclass, so existing handlers still catch it); an
  unknown `kid` in a readable set stays a plain `PyJWKClientError`. Inside the refetch cooldown after a FAILED refetch
  an unknown `kid` is also "unavailable" (the set may be stale). `validate_token_local` maps the first to
  `JWKSFetchError` (and PyJWT's own `PyJWKClientConnectionError` too) and an unknown kid to `TokenInvalidError`
  (`reason="unknown_kid"`); the guard / Flask return `AuthResult.service_unavailable()` → **503** static on every
  surface. A JWT that could not be checked is never reported as "no / bad credentials", also when an API key beside it
  is rejected (503); a valid API key beside it still authenticates.
- **LOW (information disclosure): JWT errors carry static messages** (`jwt.py`, `errors.py`). `TokenExpiredError(str(e))`
  and `map_jwt_error` used PyJWT's text as the message (`"Signature has expired"`, `"Invalid audience"`, decode errors),
  and `decode_token_unverified` put it in `details.reason`. Messages are now `"Token has expired"` / `"Invalid token"`;
  `reason` keeps the static classification (`invalid_signature`, `malformed_token`, `invalid_audience`,
  `invalid_issuer`, now by exception type first, message text only as the fallback). PyJWT's text is logged
  (`jwt_rejected`). Same for a rejected API key: the auth service's `{"error": ...}` text no longer becomes the 401
  message (`"Invalid API key"`; logged as `auth_error=`).
- **LOW (RFC 6750 §3.1): a rejected credential gets `error="invalid_token"`; a missing scope gets
  `error="insufficient_scope"`** (`guard.py`, `middleware.py`, `decorators.py`, `flask.py`, `errors.py`). A rejected
  bearer token (expired, bad signature, unknown kid, wrong audience, malformed) answered 401 `TOKEN_NOT_FOUND` with the
  "no credentials" challenge on every surface, and the Flask extension did the same for a rejected API key. Now:
  401 `TOKEN_INVALID` "Invalid token" (Flask: "Invalid credentials") with `WWW-Authenticate: Bearer
  error="invalid_token"`; no credential at all keeps `TOKEN_NOT_FOUND` / `Bearer`. A 403 that names what was required
  (`PermissionDeniedError(required_permission=...)`, `InsufficientScopeError`) now carries `WWW-Authenticate: Bearer
  error="insufficient_scope", scope="<required>"` (`scope` only when it is unambiguous valid scope-tokens — a
  comma-joined "one of" list is sent without it). A deny that names nothing (a custom check, a tenant rule) has no
  challenge.

- **HIGH (availability): the auth client can no longer strand connection-pool slots when a request is cancelled**
  (`client.py`, new `http.py`). httpcore 1.0.9 (the current release; also reproduced with httpx 0.28.1 + anyio 4.16)
  can leave a pool slot marked busy forever when a caller's cancellation lands at a particular instant inside a
  request. The guard keeps one client for the life of the process and uses it inside the request for every API-key
  validation and every server-mode permission check, and starlette's `BaseHTTPMiddleware` cancels the endpoint
  whenever the HTTP client disconnects. Over enough disconnects the pool filled with dead slots and **every** auth
  call raised `httpx.PoolTimeout` (requests refused, fail-closed) until the process was restarted. Upgrading
  httpx/httpcore/anyio does not fix it. `create_http_client()` now returns a `CancellationSafeAsyncClient`: each
  non-streaming request runs in its own task behind `asyncio.shield`, so the cancelled caller returns at once while
  the request finishes (or hits its own timeout) and returns its slot normally. Trade-off: a request whose caller
  was cancelled still completes upstream (auth reads are idempotent). Streaming requests are passed through
  unchanged.
- **MEDIUM: an exhausted pool fails fast.** The wait for a free pool slot was the full request timeout (30 s), so
  once the pool was full every auth call hung 30 s before failing. It is now 5 s (`pool_timeout=`, never longer than
  `timeout`), and a `PoolTimeout` logs `http_pool_exhausted` on the `ab0t_auth.http` logger with the pool's
  connection counts.

### Added

- `ab0t_auth.CancellationSafeAsyncClient` (a subclass of `httpx.AsyncClient`; accepts every `httpx.AsyncClient`
  argument plus `name=` for logs) and `ab0t_auth.pool_stats(client)`. Use them for your own long-lived clients.
- `create_http_client(..., pool_timeout=5.0)` (keyword-only, optional) and `ab0t_auth.client.DEFAULT_POOL_TIMEOUT`.
- `ab0t_auth.PermissionCheckUnavailableError` (subclass of `AuthServiceError`, 503, static message).
- `PermissionResult.unavailable` (bool, default `False`, appended last — positional construction is unchanged) and
  `PermissionResult.service_unavailable(permission)`. `verify_any_permission` sets it only when no permission was
  allowed and at least one could not be evaluated; `verify_all_permissions` returns the first refusal, flag included.
- `PermissionDeniedError.user_permissions` (attribute; server-side only, never rendered).
- `ab0t_auth.AuthCheckError` (500, static message) and `ab0t_auth.errors.SERVICE_UNAVAILABLE_MESSAGE`.
- `AuthServiceError.service_url` / `.original_error` and `InsufficientScopeError.token_scopes` (attributes;
  server-side only, never rendered).
- `AuthResult.unavailable` (bool, default `False`, appended last — positional construction is unchanged) and
  `AuthResult.service_unavailable()`.
- `AuthError.www_authenticate` (the RFC 6750 challenge for a 401, else `None`; `PermissionDeniedError` /
  `InsufficientScopeError` return the `insufficient_scope` challenge) and `JWKSFetchError.jwks_url`.
- `ab0t_auth.jwt.JWKSUnavailableError` (subclass of `PyJWKClientError`).

### Changed (visible on the wire)

- Server-mode permission dependencies during an auth outage: `403` → `503`
  `{"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}`.
- `PermissionDeniedError.to_dict()["details"]`: `{"required": ..., "user_permissions": [...]}` → `{"required": ...}`.
  `details` is still omitted when nothing was required.
- `AuthServiceError.to_dict()`: `{"error": "AUTH_SERVICE_ERROR", "message": <descriptive>, "details": {"service_url",
  "original_error"}}` → `{"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}`.
- `InsufficientScopeError.to_dict()["details"]`: `{"required", "provided"}` → `{"required"}`.
- Auth 2xx that is not a JSON object: unhandled 500 → 503 `AUTH_SERVICE_ERROR`.
- A check callback that raises: 403 `PERMISSION_DENIED` (or anonymous under `optional_auth`; a raw 500 under the
  decorators) → 500 `AUTH_CHECK_ERROR` / 503 `AUTH_SERVICE_ERROR` / the callback's own exception.
- Server-mode permission check with no credential: 403 (or the claims' answer under `permission_fallback="client"`)
  → 401 `TOKEN_NOT_FOUND`.
- API key that cannot be validated (auth outage): 401 `TOKEN_INVALID` (`details.reason` = the error code) → 503
  `AUTH_SERVICE_ERROR`. `AuthResult.error_code` for those cases: `AUTH_SERVICE_ERROR` / `RATE_LIMIT_EXCEEDED` /
  `AUTH_ERROR` / `API_KEY_ERROR` / `NOT_INITIALIZED` → `AUTH_SERVICE_ERROR` (with `unavailable=True`).
- Every 401: + `WWW-Authenticate: Bearer` / `Bearer error="invalid_token"`.
- `JWKSFetchError.to_dict()`: `{"error", "message": <raw fetch error>, "details": {"jwks_url"}}` → static.
- Login / refresh 2xx without a usable `access_token`: `KeyError` (or an empty token) → `AuthServiceError` (503).
- A check callback returning a non-bool: 403 (allow under the route decorators) → 500 `AUTH_CHECK_ERROR`.
- A server-mode deny's 403 `message`: the auth service's `reason` text → `"Permission denied"`.
- A JWT while the JWKS endpoint is down: 401 `TOKEN_NOT_FOUND` → 503 `AUTH_SERVICE_ERROR`.
- A rejected bearer token: 401 `TOKEN_NOT_FOUND` "No valid authentication credentials provided", `Bearer` → 401
  `TOKEN_INVALID` "Invalid token", `Bearer error="invalid_token"`. Flask, any rejected credential: same, "Invalid
  credentials". `AuthResult.error_code` is unchanged (`NO_CREDENTIALS` after a rejected JWT).
- A JWT with an unknown `kid`: `validate_token_local` raises `TokenInvalidError(reason="unknown_kid")` (was
  `JWKSFetchError`).
- A 403 naming a missing permission / scope: + `WWW-Authenticate: Bearer error="insufficient_scope"[, scope=...]`.
- JWT error messages / a rejected API key's message: PyJWT's / the auth service's text → static.

### Unchanged

- The refusal `reason` text on an outage (`"Permission check failed: auth service unavailable"`) — services that
  matched on it keep working; prefer `result.unavailable`.
- `permission_fallback="client"`, client-mode checks (and their deny messages), and 401 for missing/invalid
  credentials (now with the `WWW-Authenticate` challenge).
- Tests that patch `verify_permission` / `verify_any_permission` / `verify_all_permissions` with a double that has no
  `unavailable` field (or a `MagicMock`) keep their 0.1.5 answer: the dependencies read the flag as
  `getattr(result, "unavailable", False) is True`.
- Every other client default: timeout 30 s (connect/read/write), 100 connections, 10 keep-alive, HTTP/2 enabled. The
  object is still an `httpx.AsyncClient` (`isinstance` holds), `guard._http_client` keeps its name, and the Flask
  extension's per-call client works as before.

## [0.1.5] - 2026-10-16

Patch release: four fixes found by an adversarial test pass on 0.1.4. No public signature is removed or changed; the
two new parameters are optional and keyword-only. **Safe to upgrade; nothing in this release stops a service from
starting.** A decision-cache TTL **set in code** outside the documented 0–300 s range is no longer honoured: it is
clamped into range with a warning (see Fixed → TTL range). Read `migrations/v0.1.4-to-v0.1.5/MIGRATION.md`.

### Fixed

- **MEDIUM (security): `resource_type` is now part of the permission-cache key** (`cache.py`, `permissions.py`).
  `verify_permission(..., resource_id=, resource_type=)` sent `resource_type` to `/permissions/check` but cached the
  answer without it, so an `allowed` for `("x.read", resource_type="doc", resource_id="42")` was served for
  `("x.read", resource_type="invoice", resource_id="42")` for up to 15 s (and a denial across types for 5 s) without
  asking the auth service. Every input of the question sent to `/permissions/check` (credential, org, permission,
  resource type, resource id) is now in the key. Affected: direct callers of `verify_permission` that pass
  `resource_type`. The FastAPI dependencies never pass a resource and were not affected.
- **LOW: the permission-cache key is injective** (`cache.py`). The key was the parts joined with `":"`, so a
  permission containing `:` could collide with permission + resource: `("docs:read", resource_id="x")` and
  `("docs:read:x")` shared one entry. The key is now a fixed-length tuple, one slot per input. `invalidate_user(id)`
  now matches the user id exactly (before, a prefix match on `"<id>:"` also dropped the entries of a user whose id
  starts with `"<id>:"`; it never dropped too few).
- **LOW-MEDIUM: a lower-case `bearer` scheme is forwarded correctly** (`client.py`). Authentication accepts the scheme
  case-insensitively (RFC 7235 §2.1 / RFC 6750 §2.1), but `check_permission`, `validate_token` and
  `get_user_permissions` re-prefixed with a case-sensitive check, so `Authorization: bearer <t>` reached the auth
  service as `Bearer bearer <t>` and was refused: in `permission_check_mode="server"` a valid token got a 401/403
  (fail-closed, on a cold cache). The scheme is now removed case-insensitively and re-added as `Bearer <t>`, by the
  same rule that fingerprints the credential for the permission cache, so the cached answer and the forwarded
  credential always match. A whitespace-only bearer now falls back to the API key, like the cache fingerprint
  (before, an empty `Bearer ` was sent).
- **LOW: TTL range — a decision-cache TTL set in code is kept inside the documented range** (`cache.py`). The 0.1.4
  docs give `0–300` for the `AuthConfig` fields `permission_cache_ttl`, `permission_cache_negative_ttl`,
  `api_key_cache_ttl`, `api_key_cache_negative_ttl`, and an env value outside it already raised. A value set in code
  was not checked: `AuthConfig(api_key_cache_ttl=86_400)` let a revoked key keep working for a day. It is now
  **clamped** (above 300 → 300; below 0 → 0, i.e. that cache off — what a negative value already did) and logged once
  at WARNING on the `ab0t_auth.cache` logger, naming the field (`AuthConfig.api_key_cache_ttl=86400 is outside the
  documented 0-300 seconds; using 300. …`). It does not raise: a patch release must not stop a service from
  starting. A later minor release may refuse such values, as the env var does. A non-integer value raises as
  before. Values 0–300 and the env vars behave exactly as before.

### Added

- `resource_type=` (keyword-only, optional) on `verify_any_permission` and `verify_all_permissions` (it is sent with
  every check and keyed, as in `verify_permission`), and on `PermissionCache.get` / `PermissionCache.set`.
- `ab0t_auth.cache.bearer_credential(value)`: the credential inside an Authorization value (scheme removed,
  case-insensitive).

### Changed (internal)

- `ab0t_auth.cache.create_permission_cache_key(...)` returns a tuple (was a `":"`-joined string) and accepts an
  optional `resource_type`. It is not exported from `ab0t_auth` and not documented; code that inspected
  `PermissionCache._cache` keys as strings must treat them as tuples. The cache is in memory only, so no stored data
  changes on upgrade.

## [0.1.4] - 2026-10-16

Released 2026-10-16. Cache defaults aligned with the Go SDK (`auth-sdk-go`) so both SDKs behave the same. No public
signature is removed or changed; everything new is optional and keyword-only. **Defaults change a security
property (revocation latency) — read `migrations/v0.1.3-to-v0.1.4/MIGRATION.md`.** Every TTL is configurable and `0`
disables that cache.

### Changed

- **Permission decision cache (server mode): 30 s → 15 s for `allowed`, and a separate 5 s for `denied`.**
  Up to 0.1.3 both answers lived 30 s (derived as `min(token_cache_ttl // 2, 30)`); now
  `min(token_cache_ttl // 2, 15)` for allowed and 5 s (never above the positive TTL) for denied. A revoked grant now
  stops passing within 15 s (was 30 s); a new grant is seen within 5 s (was 30 s). `PermissionCache()` class default
  `ttl` is now 15, with a new `negative_ttl` field.
- **API-key validation is now cached: 60 s for a valid key, 10 s for a rejected key** (`AuthGuard` and the Flask
  extension). Up to 0.1.3 every request carrying `X-API-Key` called `POST /auth/validate-api-key`. A revoked key can
  now keep working on your service for up to 60 s. Keyed by SHA-256 of the key; errors are never cached.
- **Unknown-`kid` JWKS refetch cooldown: 30 s → 60 s** (`JWKS_UNKNOWN_KID_REFRESH_COOLDOWN_SECONDS`): at most one
  forced refetch per minute, matching the Go SDK. Key rotation still works (the first unknown `kid` after the window
  refetches once). The regular JWKS TTL is unchanged (300 s).

### Added

- Config (all optional; env prefix `AB0T_AUTH_`): `permission_cache_ttl`, `permission_cache_negative_ttl`,
  `api_key_cache_ttl`, `api_key_cache_negative_ttl` (seconds, `0` disables, `0..300`). Unset = derived from
  `token_cache_ttl`, so **`token_cache_ttl=0` still disables every cache**, as before. The four
  `AB0T_AUTH_*_CACHE_*` env vars are honoured however the guard is built (not only via `AuthSettings`); a value set in
  code wins; an invalid value (not 0–300) raises at start-up naming the variable.
- **Per-call `fresh=True` bypass** for sensitive operations: `verify_permission` / `verify_any_permission` /
  `verify_all_permissions`, `AuthGuard.authenticate` / `authenticate_or_raise`, the Flask `Ab0tAuth.authenticate`,
  and the FastAPI dependencies `require_auth`, `require_permission`, `require_any_permission`,
  `require_all_permissions`, `require_auth_and_permission`. Skips the cache read, asks the auth service, stores the
  new answer.
- `ApiKeyCache`, `create_api_key_cache(config)`, `resolve_cache_ttls(config)` and the `DEFAULT_*_CACHE_*TTL` constants
  in `ab0t_auth.cache`; `AuthGuard.invalidate_api_key(key)` / `Ab0tAuth.invalidate_api_key(key)`;
  `AuthGuard.cache_stats()` (hit/miss/size/effective TTLs for the permission and API-key caches).

### Unchanged (verified, now covered by tests)

- Token cache: 60 s default, **never served past the token's `exp`**, only successful validations are cached, an
  expired entry is never served after a failed re-validation (fail closed). `TokenCache(ttl=0)` stores nothing.
- Errors / `429` / `5xx` / network failures are never cached by any cache.
- JWKS TTL default stays 300 s (the design allows up to 10 min; kept shorter because it also bounds how long a
  signing key removed from the JWKS keeps verifying).

### Security note — revocation latency

Local JWT verification has no network call and **does not see a server-side logout or session revocation until the
token's `exp`** (access tokens are ~15 min). For routes that must refuse a logged-out session immediately use
`permission_check_mode="server"` with `fresh=True`, or `ab0t_auth.client.introspect_token()`. See the README section
"Caching and revocation latency".

## [0.1.3] - 2026-10-09

Additive feature release. No behaviour change to existing APIs; safe to upgrade.

### Added

- **`token_for(...)` — a token to call another mesh service for a signed-in person.**
  Performs an OAuth 2.0 Token Exchange (RFC 8693): the person's token is the `subject_token`, your app proves who it
  is with its OWN client credentials (HTTP Basic by default, or `client_secret_post`), exactly one `resource`
  (RFC 8707) is requested, and NO `actor_token` is sent — the authenticated client is the actor. It is the Python twin
  of the Go SDK's `TokenFor` (person-present pattern).

  ```python
  from ab0t_auth import token_for, MeshTokenCache

  tok = await token_for(
      client, config,
      "https://b.service.example", "b.documents.read", person_token,
      client_id=CLIENT_ID, client_secret=CLIENT_SECRET,
      cache=MeshTokenCache(),  # optional
  )
  headers = {"Authorization": tok.authorization_header}
  ```

  - **One resource per token.** Send `tok` only to the resource it was requested for; never forward a token you
    received on to another service — get your own with `token_for`.
  - **Caching** (pass a `MeshTokenCache`): a token is served from memory until 30 s before it expires and never past
    the person's own token expiry; keyed by the client, the resource, the sorted scope set and a hash of the person's
    token (never stored verbatim). Errors are never cached.
  - **No refresh tokens** — renewing is simply calling again.
  - **Only client credentials reach the token endpoint** — a configured service API key is never sent here.

- **Typed outcomes for `token_for`**, classified from the HTTP status and the OAuth `error` / `suberror` members only
  (never the free-text description): `ClientAuthError` (invalid_client), `ClientNotEnabledError` (unauthorized_client),
  `ScopeNotAllowedError` (invalid_scope), `NoConnectionError` (invalid_target), `ConsentRequiredError`
  (invalid_target + `consent_required`, with an `authorization_url(...)` helper and the `new_pkce()` PKCE generator),
  `ReauthenticateRequired` (invalid_request / invalid_grant); a dependency failure (5xx / 429 / network) raises the
  existing `AuthServiceError`. All share the base `MeshTokenError`.

- **`MeshToken`** result type (`access_token`, `token_type`, `resource`, `scope`, `expires_at`,
  `authorization_header`) and **`MeshTokenCache`**.

- **`User-Agent: ab0t-auth/<version>`** is sent on the `token_for` token-endpoint call so SDK adoption can be measured.

## [0.1.2] - 2026-09-26

Security release. Upgrade all server-mode services. Companion auth-service change: `/permissions/check` now answers
for the calling credential (API key or delegation) rather than its owner.

### Upgrade order (READ FIRST)

Upgrade to 0.1.2 **with or before** the auth-service `/permissions/check` change. A 0.1.1 service talking to the
updated auth service caches a narrow key's `allowed:false` under its OWNER's user id, so the owner's login and other
keys are refused on that service for up to 30 s. 0.1.2 works with both the old and the updated auth service.

### Security Fixes

- **HIGH: permission cache keyed by credential + org, not by user id** (`cache.py`, `permissions.py`)
  - The server-mode `PermissionCache` key was `user_id:permission`. An owner's cached `allowed` was served to the
    owner's narrow API key (e.g. a read-only key could perform writes its owner could, for 30 s), and answers were reused across orgs.
  - The key is now `user_id:cred=<sha256 prefix of the presented credential>:org=<org>:permission[:resource]`. The raw
    credential is never stored. With no credential there is no caching. `invalidate_user()` still clears every entry
    for the user.
- **HIGH: the server-mode permission check uses the credential that authenticated the request** (`permissions.py`)
  - When the bearer was rejected locally (wrong audience, another service's token) and the request authenticated with
    `X-API-Key`, `/permissions/check` was still called with the rejected bearer, naming the key's owner. So a narrow
    key plus any login token that auth accepts got the owner's authority. API-key users are now checked with the key,
    and JWT users with the JWT.
- **MEDIUM: JWKS refetch limited for unknown `kid`** (`jwt.py`)
  - With older PyJWT (confirmed on 2.8.0 and 2.11.0; 2.15 has its own cooldown), every token with an unknown `kid` forced a synchronous JWKS
    fetch on the event loop, which an unauthenticated caller could trigger at will. `CooldownPyJWKClient` now allows
    at most one forced refresh per 30 s, and key rotation still works.
- **MEDIUM: an expired JWT is no longer served from the token cache** (`cache.py`)
  - Cache entries are capped at the token's `exp`. Before, they could be served for up to `token_cache_ttl` after it.
- **MEDIUM: `TenantConfig.enforce_org_isolation` now defaults to `True`** (`tenant.py`)
  - With the old default `False`, `validate_org_access` / `check_org_permission` allowed ANY requested org.
- **MEDIUM (config): warning when JWT audience is not verified** (`guard.py`)
  - `AuthGuard.initialize` logs a WARNING when `audience` is unset or `verify_aud` is false. In that state, tokens
    minted for other services are accepted.
- **LOW: `require_auth_and_permission` honours `permission_check_mode="server"`** (`dependencies.py`)
- **LOW: no internal URLs or raw exception text in client-facing errors** (`client.py`, `guard.py`, `flask.py`)
- **LOW: auth-service decision fields must be JSON `true`** (`client.py`)
  - `allowed`, `valid` and `active` now reject truthy non-booleans such as `"false"` or `1`.

### Changed (added 2026-10-08, ships in 0.1.2)

- **Default JWT clock-skew leeway 10 s → 5 s** (`config.py`, `core.py`). A token more than
  5 s past its `exp` is refused locally with a clean 401 instead of being accepted and forwarded to the auth service (seen in production:
  auth answered 401 to an expired token a service had let through). `@authmesh/sdk` 0.4.1 refreshes 30 s early, so
  5 s covers clock skew. Pass `leeway_seconds` explicitly to keep the old value.

### Behaviour notes

- Permission-cache hit rate: repeat checks by the SAME credential in the SAME org still hit the cache. A user's login
  and each of their keys now have separate entries, and checks made without a credential are never cached.
- Code that read `PermissionCache.get(user_id, perm)` directly (user id only) now always misses. This is intentional:
  it falls through to a real check instead of reusing another credential's answer.
- A request that sends BOTH a locally rejected bearer and a valid `X-API-Key` is now authorised with the key's own
  scope.
- `TenantConfig()` with no arguments now enforces org isolation. To keep the old behaviour, pass
  `enforce_org_isolation=False` explicitly. Every ab0t service already sets `True`.
- Decorators (`permission_required`, `permissions_required`), the Flask adapter and `tenant.require_tenant_permission`
  remain client-side only: they use the token or key's own permission list, not `/permissions/check`.
- `__version__` now matches the package version (0.1.1 had shipped `__version__ = "0.1.0"`).

### Upgrade checklist (0.1.1 → 0.1.2)

No public API was renamed or removed. Check these before deploying:
1. **Pin the release commit SHA** in `requirements.txt` (don't track `main`).
2. **Set the JWT audience** (`AB0T_AUTH_AUDIENCE` / `AuthConfig.audience`). Without it the service now logs a WARNING
   at startup, and tokens minted for other services are accepted.
3. **Org isolation:** if you build `TenantConfig()` with no arguments and relied on cross-org access, pass
   `enforce_org_isolation=False` explicitly. Otherwise nothing to do.
4. **Server-mode permissions:** `require_auth_and_permission` now honours `permission_check_mode="server"`. A route
   that used it in server mode is now checked by the auth service (credential's own scope) rather than locally.
5. **Error text:** 401/403/503 response details no longer include internal URLs or exception text. Clients must not
   match on the old strings.
6. **Strict decisions:** the auth service's `allowed` / `valid` / `active` must be JSON `true`. The official auth
   service already sends booleans; a custom or mock auth endpoint that returns `"true"` or `1` will now be denied.

## [0.1.1] - 2026-04-01

### Security Fixes

- **CRITICAL: API key validation no longer hardcodes `valid=True`** (`client.py`)
  - `validate_api_key()` previously ignored the `valid` field from the auth service response and hardcoded `True` for any HTTP 200 — meaning **any string** as `X-API-Key` was accepted
  - Now reads `data.get("valid", False)` — fail-closed
  - The `error` field from the auth service is now captured and propagated
  - Same fix applied to `validate_token()` default (`True` → `False`)
  - Affects both FastAPI and Flask adapters
  - Reported by: Runner backend team (red-team testing)

- **API key auth now rejects null/empty `user_id`** (`guard.py`, `flask.py`)
  - Previously, `valid=true` with `user_id=null` created a shared identity `"api_key_user"` — multiple API keys mapped to the same user with no audit trail
  - Now returns `AuthResult.fail("INVALID_API_KEY")` when `user_id` is missing

- **Server-side permission fallback narrowed from `Exception` to `AuthServiceError`** (`permissions.py`)
  - Previously caught all exceptions (including programming bugs like `TypeError`) and silently fell back to JWT claims
  - Now only catches `AuthServiceError` (network/service errors)
  - Behavior is configurable via new `permission_fallback` setting (see Added below)

- **String permissions no longer explode into characters** (`client.py`)
  - If the auth service returns `permissions: "admin,read"` (string instead of array), `tuple()` previously produced `('a','d','m','i','n',...)` — garbage permissions
  - Now handled by `_safe_permissions()` which splits comma-separated or space-separated strings correctly

- **Middleware path exclusion hardened** (`middleware.py`, `flask.py`)
  - Path matching is now case-insensitive (`/Health` matches `/health`)
  - Trailing slashes are normalized (`/health/` matches `/health`)
  - Wildcard prefix patterns are segment-boundary-aware (`/api/public*` no longer matches `/api/publicly_secret`, only `/api/public/...`)

- **Permissions parsing unified across all client functions** (`client.py`)
  - `login()`, `refresh_token()`, and `validate_token()` now all use `_parse_permissions()` with consistent order: `permissions` field first, `scope` as fallback
  - Previously `login()` checked `scope` first, `validate_token()` checked `permissions` first, and `refresh_token()` only checked `scope` — same response data could produce different results depending on the function

- **`introspect_token()` now returns typed `IntrospectionResponse`** (`client.py`)
  - Previously returned a raw `dict` with no validation of the RFC 7662 `active` field — callers could forget to check it and treat inactive tokens as valid
  - Now returns `IntrospectionResponse` dataclass with `active: bool` defaulting to `False` (fail-closed)

- **Non-bool check callback results logged at ERROR** (`dependencies.py`)
  - Previously logged at WARNING — easy to miss in production logs
  - Now logs at ERROR with the returned value for easier debugging

### Added

- **Permission fallback configuration** (`permission_fallback`)
  - New `AuthConfig` option controlling behavior when server-side permission checks fail
  - `"deny"` (default): Reject the request — fail-closed, recommended for production
  - `"client"`: Fall back to JWT claims — fail-open, maintains availability during outages
  - Environment variable: `AB0T_AUTH_PERMISSION_FALLBACK=deny`
  - A WARNING is logged whenever the fallback triggers, regardless of mode

### Breaking Changes

- API keys with no `user_id` association are now rejected (previously silently authenticated as `"api_key_user"`)
- `permission_fallback` defaults to `"deny"` — services that relied on graceful degradation during auth service outages must explicitly set `permission_fallback="client"`
- Middleware path exclusion patterns like `/api/public*` now require a `/` segment boundary — `/api/publicly_secret` is no longer excluded

### Migration Guide

If you were relying on the old fail-open behavior for permission checks during auth service outages:

```python
# Explicit opt-in to fail-open (old behavior)
auth = AuthGuard(
    auth_url="https://auth.service.ab0t.com",
    permission_fallback="client",  # Fall back to JWT claims on error
)
```

- **Server-side permission checking mode** (`permission_check_mode`)
  - New configuration option to switch between client-side (JWT claims) and server-side (API call) permission verification
  - Environment variable: `AB0T_AUTH_PERMISSION_CHECK_MODE=server`
  - Programmatic: `AuthGuard(auth_url="...", permission_check_mode="server")`
  - Default is `"client"` for backward compatibility
  - Server mode calls `/permissions/check` endpoint for authoritative, real-time verification
  - Enables instant permission revocation without waiting for JWT expiration

### Why Server Mode?

The Ab0t auth service intentionally stores permissions in the database rather than JWT tokens. This design supports:

1. **Instant revocation** - Permissions can be removed immediately without waiting for token expiry
2. **Dynamic org scoping** - Permissions can vary by organization context
3. **Role-based inheritance** - Roles expand to permissions at check time
4. **Real-time updates** - Permission changes take effect immediately

**Recommendation:** Services using `auth.service.ab0t.com` should enable server mode:

```bash
AB0T_AUTH_PERMISSION_CHECK_MODE=server
```

This ensures permission checks are authoritative and reflect the latest state.

## [0.1.0] - 2026-01-15

### Added

- Initial release
- JWT validation with JWKS
- API key authentication
- Permission checking (client-side)
- FastAPI dependencies (`require_auth`, `require_permission`, etc.)
- FastAPI middleware (`AuthMiddleware`)
- FastAPI decorators (`@protected`, `@permission_required`, etc.)
- Token caching with TTL
- JWKS caching with auto-refresh
- Structured logging
- Flask support (`Ab0tAuth` extension)
- Multi-tenancy with nested organizations
- Auth bypass for testing/development
- Check callbacks for dynamic authorization
