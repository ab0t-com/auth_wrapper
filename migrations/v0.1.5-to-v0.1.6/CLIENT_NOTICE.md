# Client notice — ab0t-auth 0.1.6 (patch: auth calls can no longer jam the connection pool; outages (API key, JWKS, permission check) and crashes are 503/500, not 401/403; RFC 6750 challenges on 401 and on 403 insufficient_scope; error bodies no longer leak permissions, scopes, internal URLs or auth's deny reasons)

*Copy/paste to any team whose service depends on `ab0t-auth` (Python, FastAPI or Flask).*

---

**Subject: ab0t-auth 0.1.6: fixes auth calls failing with `httpx.PoolTimeout` after many client disconnects; an auth outage in a server-mode permission check is now a 503 (was 403); an API-key validation or JWKS outage is a 503 (was 401); a rejected token is `TOKEN_INVALID` with `error="invalid_token"`; a crashing or non-bool check callback is a 500/503 (was 403); every 401 has `WWW-Authenticate: Bearer`; a 403 no longer lists the caller's permissions or scopes, and a 503 no longer shows the internal auth URL. No code changes required; nothing stops your service from starting.**

Hi. **ab0t-auth 0.1.6** is a patch release. No function or class signature changes; your code keeps running. It fixes:

| What | 0.1.5 | 0.1.6 |
|---|---|---|
| **Availability (High):** a request cancelled mid-flight (a client disconnect under starlette's `BaseHTTPMiddleware` cancels the endpoint, and the auth check inside it) | could leave a connection-pool slot of the SDK's long-lived client busy forever; after enough of them **every** API-key validation and server-mode permission check raised `httpx.PoolTimeout` (requests refused) until a restart. Upgrading httpx does not fix it | the cancelled caller returns at once; the auth request finishes and frees its slot |
| An exhausted pool | each auth call waited the full 30 s for a slot before failing | fails after 5 s, and logs `http_pool_exhausted` (logger `ab0t_auth.http`) with the pool's counts |
| **Error contract (Medium), server-mode permission checks:** `require_permission` / `require_any_permission` / `require_all_permissions` / `require_auth_and_permission` with `permission_check_mode="server"` when the auth service cannot answer (network error, timeout, auth 5xx) | **403** `"Permission check failed: auth service unavailable"` — an outage presented as "you may not do this" | **503** `{"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}` — retry later. Still refused (fail-closed) |
| **Information disclosure (Medium):** the body of every 403 `PERMISSION_DENIED` | `details` = `{"required": "...", "user_permissions": [ ...the caller's full list... ]}` | `details` = `{"required": "..."}`. The list stays on the exception (`exc.user_permissions`) for your own logs |
| **Information disclosure (Medium):** every 503 `AUTH_SERVICE_ERROR` the library renders | `message` = what failed (`"Failed to validate API key"`) and `details` = `{"service_url": "<internal auth URL>", "original_error": "<raw transport error>"}` | exactly `{"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}`. URL and cause are on the exception (`exc.service_url`, `exc.original_error`) and in your log (event `auth_service_error`) |
| **Information disclosure (Medium):** `InsufficientScopeError` body | `details.provided` = every scope of the token | `details` = `{"required": [...]}`; the token's scopes are `exc.token_scopes` |
| **Error contract (Medium):** a custom `check=` / `checks=` callback that raises | swallowed and answered **403** (or, under `optional_auth`, the caller silently became anonymous) | its own `AuthError` / `HTTPException` propagates; a timeout / connection error / dependency 5xx → **503**; any other exception (a bug) → **500** `{"error": "AUTH_CHECK_ERROR", "message": "Internal server error"}`; logged with the traceback. Another check's real answer still wins |
| **Error contract (Medium):** auth answers 2xx with a body that is not a JSON object (a proxy's HTML page) | unhandled `ValueError` → bare **500** | **503** `AUTH_SERVICE_ERROR` (static), like any outage |
| **Error contract (Low):** a server-mode permission check with no credential to forward (auth bypass mode, a guard subclass that reads a cookie) | **403** (or the claims' answer under `permission_fallback="client"`) | **401** `TOKEN_NOT_FOUND` — auth is not called |
| **Error contract (Medium):** an API key that cannot be validated because auth is unreachable / 5xx / 429 / answers something unusable (FastAPI dependencies, `AuthMiddleware` required paths, route decorators, Flask decorators) | **401** `TOKEN_INVALID` — an outage presented as "bad key" | **503** `AUTH_SERVICE_ERROR` (static). A real "invalid key" answer is still 401 |
| **RFC 6750 §3 (Low):** every 401 | no `WWW-Authenticate` header | `WWW-Authenticate: Bearer` (no credential) or `Bearer error="invalid_token"` |
| **Information disclosure (Medium):** `JWKS_FETCH_ERROR` body | `details.jwks_url` and the raw fetch error in `message` | static `{"error": "JWKS_FETCH_ERROR", "message": "Service temporarily unavailable"}` |
| **Error contract (Medium):** `client.login` / `client.refresh_token` answered 2xx without a usable `access_token` | bare `KeyError` (500), or an empty token returned | `AuthServiceError` (503, static) |
| **Error contract (Medium):** a `check=` callback returns a non-bool (`None`, a string, a number) | read as `False` → **403** (FastAPI, Flask) or as truthy → **allowed** (route decorators) | **500** `AUTH_CHECK_ERROR`, logged — another check's real answer still wins |
| **Information disclosure (Low):** a server-mode deny | the auth service's free-text `reason` was the 403 `message` | `"Permission denied"`; the auth text is logged (`permission_denied_by_auth`) |
| **Error contract (Medium):** a JWT while the JWKS endpoint is unreachable / returns no usable key set | **401** `TOKEN_NOT_FOUND` — an outage presented as "no credentials" | **503** `AUTH_SERVICE_ERROR` (static). A JWT whose `kid` is not in a readable key set is still 401 |
| **RFC 6750 §3.1 (Low):** a rejected bearer token (expired, bad signature, unknown kid, wrong audience), and in Flask a rejected API key | 401 `TOKEN_NOT_FOUND` with the "no credentials" challenge `Bearer` | 401 `TOKEN_INVALID` with `Bearer error="invalid_token"` |
| **RFC 6750 §3.1 (Low):** a 403 that names a missing permission / scope | no challenge | `WWW-Authenticate: Bearer error="insufficient_scope", scope="<required>"` |
| **Information disclosure (Low):** JWT 401 messages; a rejected API key's message | PyJWT's text (`"Signature has expired"`, ...); the auth service's `error` text | `"Token has expired"` / `"Invalid token"` / `"Invalid API key"`; the detail is logged |

**Who is affected:** every service that runs `AuthGuard` behind any `BaseHTTPMiddleware` and authenticates with API
keys or uses `permission_check_mode="server"`. The symptom is a service that slowly starts refusing authenticated
requests with 401/503 and recovers only on restart. **Upgrade.**

**Your callers will see these changes on the wire** (no code change is needed in your service for any of them):

- While auth is unreachable, server-mode permission routes answer **503 instead of 403**. A client, monitor or alert
  that reads a 403 as "permission problem" and a 5xx as "outage" now gets the right signal. If something you own
  treats 503 as fatal or counts only 403s, look at it.
- A 403 body no longer contains `details.user_permissions` (nor `details.provided` for `INSUFFICIENT_SCOPE`). If a
  client, test or dashboard read those fields, they are gone; `details.required` is unchanged.
- A 503 body is always `{"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}` — no
  `details`, no descriptive message. Anything that parsed `details.service_url` / `details.original_error` or matched
  the message (`"Failed to ..."`) must key on `error` instead.
- A route whose `check=` callback crashes answers 500 / 503 instead of 403. If your callback raised on purpose to
  deny, raise `PermissionDeniedError` (or `HTTPException(403)`) — that still propagates as your answer. A callback
  that returns a non-bool (a missing `return` is `None`) is now a 500: return `True` / `False` explicitly.
- While auth is unreachable, a request authenticated by **API key** gets **503 instead of 401**. Clients that drop or
  rotate a key on 401 will no longer do so during an outage — that is the point.
- Every 401 now carries `WWW-Authenticate: Bearer` (RFC 6750 §3). Clients that parse it get the spec answer; nothing
  else changes.
- A 403 from a server-mode check says `"Permission denied"` — the auth service's own wording is no longer shown.
- While your JWKS endpoint is unreachable, requests with a JWT get **503 instead of 401** — clients should retry, not
  force a re-login. A JWT that is simply bad (expired, wrong key) is still 401, now `TOKEN_INVALID` with
  `WWW-Authenticate: Bearer error="invalid_token"` (it was `TOKEN_NOT_FOUND`). Clients that branched on
  `TOKEN_NOT_FOUND` to mean "refresh the token" should treat `TOKEN_INVALID` the same way.
- A 403 for a missing permission now carries `WWW-Authenticate: Bearer error="insufficient_scope"` (RFC 6750 §3.1).

`permission_fallback="client"` (decide from the token's claims during an outage) and client-mode checks are
unchanged. Code that calls `verify_permission` / `verify_any_permission` / `verify_all_permissions` directly still
gets `allowed=False` with the same `reason` text on an outage; 0.1.6 adds `result.unavailable` (`True` = could not be
evaluated) so you can answer 503 yourself — prefer it to matching the reason text.

## What to do

```bash
pip install "ab0t-auth @ git+https://github.com/ab0t-com/auth_wrapper.git@v0.1.6"   # not on PyPI; a PyPI "ab0t-auth" is not ours
```

Then run the read-only migration checker from the kit in the ab0t-auth repository (`migrations/v0.1.5-to-v0.1.6/`):

```bash
./migrate-check.sh /path/to/your/service
```

It lists tests that patch `httpx.AsyncClient` inside `ab0t_auth.client` and exact `type(...) is httpx.AsyncClient`
checks (both stop matching), code or tests that read `details.user_permissions` / `user_permissions`,
`details.service_url` / `original_error` / `provided` from an error body (gone), and tests expecting `AuthServiceError`
for "No credentials for permission check" (now 401), plus advisory spots: `check=` callbacks on routes (a crash is now
500/503), matching the library's 503 message texts, the removed `API_KEY_ERROR` / `NOT_INITIALIZED` codes,
`details.jwks_url`, your own 401 handlers (no challenge), code reading a server deny's `result.reason`, code that expects a 403 on an auth outage, and places where your own code can
use the same pool protection. It never edits your code. `MIGRATION.md` in the same folder has the before → after.

## Watch out for

- **A cancelled auth request still completes upstream.** That is the fix (auth calls are reads). You may see a few
  more requests in the auth service's logs whose caller had already gone.
- **Your own long-lived `httpx.AsyncClient`s have the same exposure.** 0.1.6 exports the fix for them:
  `from ab0t_auth import CancellationSafeAsyncClient` (a drop-in subclass of `httpx.AsyncClient`), with
  `timeout=httpx.Timeout(<t>, pool=<short>)`. A per-request `timeout=<number>` also sets the pool wait to that number.
- **Tests that intercept the SDK's client by patching `httpx.AsyncClient`** inside `ab0t_auth.client` no longer
  intercept it. Patch `ab0t_auth.client.create_http_client` or assign `guard._http_client` instead.
- **Tests that mock an auth outage on a server-mode permission route and expect 403** now get 503. Update the
  expectation (503 is the correct answer; the request is still refused).
- **Tests that assert a crashing check callback gives 403 / `PermissionDeniedError`** now get `AuthCheckError`
  (500) or `PermissionCheckUnavailableError` (503). Update the expectation.
- **Tests that assert `client.check_permission(..., token="")` raises `AuthServiceError`** now get
  `TokenNotFoundError` (401).
- **Tests that mock an API-key validation outage and expect 401** (or `TokenInvalidError`, or an `AuthResult` code
  `API_KEY_ERROR` / `NOT_INITIALIZED`) now get 503 / `AuthServiceError` / `AUTH_SERVICE_ERROR` with
  `result.unavailable is True`.
- **Tests that assert a non-bool callback return gives `PermissionDeniedError` / 403** now get `AuthCheckError` (500).
- **Your own 401 handler** (if you render `AuthError` yourself): add `exc.www_authenticate` as the
  `WWW-Authenticate` header when it is not `None` (it is also set for a 403 `insufficient_scope` in 0.1.6).
- **Tests that expect `JWKSFetchError` for an unknown `kid`** from `validate_token_local` now get `TokenInvalidError`
  (`reason="unknown_kid"`); tests expecting a JWKS outage to be 401 now get 503; tests asserting PyJWT's text as the
  error message now get the static message. `except PyJWKClientError` around `CooldownPyJWKClient` still catches
  both cases (the new `JWKSUnavailableError` is a subclass).
- **Your own exception handlers:** `PermissionCheckUnavailableError` is a subclass of `AuthServiceError`, so a
  handler you registered for `AuthServiceError` (or `AuthError`) already catches it. If you render `PermissionDeniedError`
  yourself and want the caller's permissions in your logs, read `exc.user_permissions` — never put it in the body.

**Rollback:** pin `ab0t-auth` back to `0.1.5` and redeploy. That brings the defects back (and outages become 403s
again). Remove any use of `PermissionCheckUnavailableError`, `AuthCheckError`, `result.unavailable`, `exc.service_url` /
`exc.original_error` / `exc.token_scopes`, `AuthResult.unavailable`, `exc.www_authenticate`, `exc.jwks_url`, `JWKSUnavailableError` first
(0.1.5 has none of them).

Questions? Reply here. Full detail: the `[0.1.6]` section of `CHANGELOG.md` and
`migrations/v0.1.5-to-v0.1.6/MIGRATION.md`.
