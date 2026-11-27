# Migration: ab0t-auth 0.1.5 → 0.1.6

**Patch release. No breaking change to the documented API, and no code change is required.** 0.1.6 hardens the
SDK's outbound HTTP client: a request cancelled mid-flight can no longer strand a connection-pool slot, and an
exhausted pool fails in 5 s instead of 30 s. It also fixes error-contract defects that your **callers see on the
wire**: an auth outage during a server-mode check is a **503** (was a 403 policy deny) and while validating an API key
a **503** (was a 401), and a JWKS outage while verifying a JWT is a **503** (was a 401); a crashing or non-bool check callback is a **500** / **503** (was a 403, or an allow for a truthy
non-bool under the route decorators); a 2xx from auth that is not JSON or has no `access_token` is a **503** (was a
bare 500); a permission check with no credential is a **401**; every 401 carries `WWW-Authenticate` (RFC 6750 §3 —
`invalid_token` when a credential was rejected) and a 403 for a missing permission carries `insufficient_scope`; and
error bodies no longer carry the caller's permissions or scopes, the internal auth / JWKS URL, the raw transport error,
PyJWT's text or the auth service's deny / reject reasons. **Nothing in 0.1.6 stops a service that ran on 0.1.5 from starting.**

Run the checker first. It is read-only, and it exits non-zero while ACTION findings remain:

```bash
./migrate-check.sh /path/to/your/service          # add --strict to also fail on advisory REVIEW findings
```

| Rule | Type | Scope | Before (0.1.5) | After (0.1.6) |
|---|---|---|---|---|
| F1 `cancel-safe-client` | FIX (availability, High) | `create_http_client()`, so `AuthGuard` (API-key validation, server-mode permission checks) and the Flask extension | plain `httpx.AsyncClient`; a request cancelled at the wrong instant (e.g. client disconnect under `BaseHTTPMiddleware`) could leave its pool slot busy forever; once all slots were dead every auth call raised `httpx.PoolTimeout` until restart | `CancellationSafeAsyncClient`: the cancelled caller returns at once; the request completes and returns its slot |
| F2 `pool-wait` | FIX (Medium) | same client | waiting for a pool slot could take the full request timeout (30 s) | at most `pool_timeout` (default 5 s, never longer than `timeout`); `PoolTimeout` logs `http_pool_exhausted` |
| F3 `outage-is-503` | FIX (error contract, Medium) | `require_permission` / `require_any_permission` / `require_all_permissions` / `require_auth_and_permission` with `permission_check_mode="server"`, default `permission_fallback="deny"` | auth unreachable / timeout / 5xx → **403** `PERMISSION_DENIED` "Permission check failed: auth service unavailable" | **503** `PermissionCheckUnavailableError`: `{"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}` (static; cause logged). Still refused |
| F4 `no-permission-echo` | FIX (disclosure, Medium) | every `PermissionDeniedError` body (FastAPI dependencies, decorators, Flask extension, your own raises) | `details.user_permissions` = the caller's full permission list | `details` = `{"required": ...}` only; the list is `exc.user_permissions` (server-side) |
| F5 `static-service-error` | FIX (disclosure, Medium) | every `AuthServiceError` body (and subclasses), wherever rendered | `message` = what failed; `details` = `{"service_url", "original_error"}` (internal URL, raw transport error) | exactly `{"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}`; URL / cause on `exc.service_url` / `exc.original_error`, logged (`auth_service_error`); `str(exc)` unchanged |
| F6 `no-scope-echo` | FIX (disclosure, Medium) | `InsufficientScopeError` body | `details.provided` = the token's scopes | `details` = `{"required": [...]}`; scopes on `exc.token_scopes` |
| F7 `bad-2xx-is-503` | FIX (error contract, Medium) | every `ab0t_auth.client` function (so server-mode permission checks, API-key / token validation, JWKS, discovery) | a 2xx that is not JSON → bare `ValueError`; a JSON array / string → `AttributeError`, or (JWKS / discovery) returned as the document | `AuthServiceError` (503, static, cause logged) |
| F8 `check-callback-by-cause` | FIX (error contract, Medium) | `check=` / `checks=` callbacks on the FastAPI dependencies, the route decorators and the Flask decorators | an exception was treated as `False` → 403 (anonymous under `optional_auth`; a raw exception under the route decorators) | its own `AuthError` / `HTTPException` propagates; infra (`TimeoutError`, `ConnectionError`, `httpx.RequestError`, `HTTPStatusError` >= 500) → 503 `PermissionCheckUnavailableError`; anything else → 500 `AuthCheckError`; logged with the traceback; another check's real answer still wins |
| F9 `no-credential-is-401` | FIX (error contract, Low) | `client.check_permission` (so `verify_permission` and the server-mode dependencies) with no token and no API key | `AuthServiceError` → 403 (claims decide under `permission_fallback="client"`) | `TokenNotFoundError` (401, same message), any fallback; auth is not called |
| A3 `unavailable-flag` | ADD | `PermissionResult.unavailable`, `PermissionResult.service_unavailable()`, `ab0t_auth.PermissionCheckUnavailableError` | — | `unavailable=True` = could not be evaluated (still `allowed=False`); appended last, positional construction unchanged |
| F10 `api-key-outage-is-503` | FIX (error contract, Medium) | API-key authentication: `AuthGuard.authenticate_or_raise` (all FastAPI dependencies), `AuthMiddleware` `require_auth_paths`, the route decorators, the Flask decorators | auth unreachable / timeout / 5xx / 429 / other 4xx / unusable 2xx / unexpected error / no HTTP client → `AuthResult.fail(<code>)` → **401** `TOKEN_INVALID` | `AuthResult.service_unavailable()` (`unavailable=True`, code `AUTH_SERVICE_ERROR`) → **503** static. `{"valid": false}`, auth 401 / 403 → 401 unchanged |
| F11 `www-authenticate` | FIX (RFC 6750 §3, Low) | the library's FastAPI handlers, `AuthMiddleware` default error handler, Flask handler | no challenge on a 401 | `WWW-Authenticate: Bearer` (no credential) / `Bearer error="invalid_token"`; `AuthError.www_authenticate` |
| F12 `static-jwks-error` | FIX (disclosure, Medium) | `JWKSFetchError` body | `details.jwks_url`; message = raw fetch error | `{"error": "JWKS_FETCH_ERROR", "message": "Service temporarily unavailable"}`; `exc.jwks_url`, logged |
| F13 `login-needs-a-token` | FIX (error contract, Medium) | `client.login`, `client.refresh_token` | 2xx without `access_token` → `KeyError`; empty / non-string token returned; non-object `user` → `AttributeError` | `AuthServiceError` (503); a non-object `user` is ignored |
| F14 `non-bool-check-is-500` | FIX (error contract, Medium) | `check=` / `checks=` callbacks (FastAPI dependencies, route decorators, Flask) | non-bool → `False` (403); route decorators: truthy → **allowed** | `AuthCheckError` (500), logged; another check's real answer still wins |
| F15 `static-deny-reason` | FIX (disclosure, Low) | `verify_permission` server-mode deny (so every server-mode 403) | `result.reason` / the 403 message = the auth service's `reason` text | `"Permission denied"`; the auth text is logged (`permission_denied_by_auth`) |
| F16 `jwks-outage-is-503` | FIX (error contract, Medium) | JWT authentication on every surface (FastAPI dependencies, middleware, route decorators, Flask) | the JWK set could not be obtained (fetch error, timeout, non-JSON, empty / invalid set) → `JWKSFetchError` → collapsed into `NO_CREDENTIALS` → **401** `TOKEN_NOT_FOUND` | **503** static. `CooldownPyJWKClient` raises `JWKSUnavailableError` (subclass of `PyJWKClientError`) for a set it could not obtain; an unknown `kid` in a readable set is `TokenInvalidError(reason="unknown_kid")` (401) |
| F17 `static-jwt-messages` | FIX (disclosure, Low) | `validate_token_local`, `map_jwt_error`, `decode_token_unverified`; a rejected API key | PyJWT's text as the message / `details.reason`; the auth service's `error` text as the 401 message | `"Token has expired"` / `"Invalid token"` / `"Invalid API key"`; static `reason`; detail logged |
| F18 `invalid-token-challenge` | FIX (RFC 6750 §3.1, Low) | a rejected bearer token (all surfaces), any rejected credential in Flask | 401 `TOKEN_NOT_FOUND`, `Bearer` | 401 `TOKEN_INVALID`, `Bearer error="invalid_token"` |
| F19 `insufficient-scope-challenge` | FIX (RFC 6750 §3.1, Low) | 403 `PermissionDeniedError` naming `required`, `InsufficientScopeError` | no challenge | `Bearer error="insufficient_scope"[, scope="<required>"]` |
| A5 `auth-result-flag` | ADD | `AuthResult.unavailable`, `AuthResult.service_unavailable()`, `AuthError.www_authenticate`, `JWKSFetchError.jwks_url` | — | flag appended last; positional construction unchanged |
| A4 `check-error` | ADD | `ab0t_auth.AuthCheckError`, `ab0t_auth.errors.SERVICE_UNAVAILABLE_MESSAGE`, `AuthServiceError.service_url` / `.original_error`, `InsufficientScopeError.token_scopes` | — | attributes are server-side only, never rendered |
| A1 `safe-client-export` | ADD | `ab0t_auth.CancellationSafeAsyncClient`, `ab0t_auth.pool_stats` | — | for your own long-lived clients |
| A2 `pool-timeout-param` | ADD (optional) | `create_http_client(..., pool_timeout=)`, `ab0t_auth.client.DEFAULT_POOL_TIMEOUT` | — | keyword-only, default `5.0` |

Unchanged: `permission_fallback="client"` (claims decide during an outage, opt-in), client-mode checks, the outage
`reason` text, `details.required`, 401 for missing/invalid credentials. Unchanged too: timeout 30 s (connect/read/write), 100 connections, 10 keep-alive, HTTP/2, every cache and TTL,
`guard._http_client` (same attribute, still an `httpx.AsyncClient` subclass), the Flask per-call client.

---

## F1: the client is cancellation-safe

| | Before | After |
|---|---|---|
| `type(create_http_client())` | `httpx.AsyncClient` | `ab0t_auth.http.CancellationSafeAsyncClient` (subclass; `isinstance(c, httpx.AsyncClient)` is `True`) |
| Caller cancelled mid-request | the cancel reached httpcore inside the request; at the wrong instant the slot was never released | the request runs in its own task behind `asyncio.shield`; the caller gets `CancelledError` at once; the request finishes and frees its slot |
| Upstream effect of a cancelled request | usually aborted | **completes** (auth calls are reads: validate, check). Accepted trade-off |
| `client.stream(...)` / `send(..., stream=True)` | caller owns the response | unchanged: passed through, not shielded |

Why upgrading httpx does not help: the stranding was reproduced on httpx 0.28.1 + httpcore 1.0.9 (current) + anyio
4.16. It needs a stream of cancellations, which a web service gets for free: every client disconnect cancels the
endpoint (and the auth check inside it) under starlette's `BaseHTTPMiddleware`.

## F2: the pool wait is short

`httpx.Timeout(30)` sets **every** phase to 30 s, including the wait for a free pool slot. 0.1.6 builds
`httpx.Timeout(timeout, pool=min(pool_timeout, timeout))`. Note for your own calls: a per-request `timeout=<number>`
also sets the pool wait to that number. If you call the guard's client yourself with `timeout=10`, the pool wait for
that call is 10 s. Pass `timeout=httpx.Timeout(10, pool=5)` to keep it short (rule R1 below).

## F3: an auth outage in a server-mode permission check is 503

| | Before | After |
|---|---|---|
| `verify_permission(...)` on `AuthServiceError`, fallback `"deny"` | `PermissionResult(allowed=False, reason="Permission check failed: auth service unavailable")` | same, plus `unavailable=True` |
| `verify_any_permission` (none allowed, ≥1 unreachable) | plain deny "User lacks all required permissions" | `unavailable=True` refusal (a real deny on every permission is still a plain deny) |
| `verify_all_permissions` | first refusal | first refusal, flag included |
| FastAPI dependency response | 403 `PERMISSION_DENIED` | 503 `AUTH_SERVICE_ERROR` "Service temporarily unavailable" |
| fallback `"client"` | token claims decide | unchanged |

Why: "could not evaluate" is an infrastructure failure, not a policy answer. A 403 tells the caller to stop retrying
and tells monitors there is an authorization problem; the truth is "retry later". Still fail-closed.

If you call `verify_*` yourself and turn a refusal into a 403, add first:

```python
if result.unavailable:
    raise PermissionCheckUnavailableError()      # from ab0t_auth — 503, static body
```

(Matching `result.reason == "Permission check failed: auth service unavailable"` still works; the flag is the stable
contract.)

## F4: a 403 no longer lists the caller's permissions

`PermissionDeniedError(msg, required_permission=..., user_permissions=[...])` — same signature. `to_dict()` was
`{"error": "PERMISSION_DENIED", "message": msg, "details": {"required": p, "user_permissions": [...]}}`; it is now
`{..., "details": {"required": p}}` (`details` still omitted when nothing was required). The list is on
`exc.user_permissions` — log it server-side if you need it, never return it.

## F5–F7: static 503 bodies

`AuthServiceError(msg, service_url=..., original_error=...)` — same signature. `to_dict()` is now always
`{"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}` (no `details`). Read the cause from
`exc.service_url`, `exc.original_error`, `str(exc)` — or from the `auth_service_error` log line, emitted once when the
error is created with a URL or cause. `InsufficientScopeError(required_scopes=..., token_scopes=...)` — same
signature, body `details` = `{"required": [...]}`, scopes on `exc.token_scopes`. A 2xx from auth that is not a JSON
object is an `AuthServiceError`, so it is handled like any outage (503; claims decide under
`permission_fallback="client"`; API-key validation refuses).

## F8: a check callback that raises is classified, never a deny

| The callback | 0.1.5 | 0.1.6 |
|---|---|---|
| returns `True` / `False` | allow / 403 | unchanged |
| raises `PermissionDeniedError` / any `AuthError` | 403 with `check_error` | **its own error**, unchanged (status from the error) |
| raises `HTTPException(404)` (FastAPI/starlette; werkzeug under Flask) | 403 | **404** (its own answer) |
| raises `TimeoutError` / `ConnectionError` / `httpx.RequestError` / `httpx.HTTPStatusError` >= 500 | 403 | **503** `PermissionCheckUnavailableError` |
| raises anything else (`KeyError`, `TypeError`, ...) | 403 | **500** `AuthCheckError` |
| raises, but another check returns `True` (`check_mode="any"`) / `False` (`"all"`) | 200 / 403 | unchanged — the answer is known |
| raises, under `optional_auth` | anonymous (`None`) | 500 / 503 (as above) |

To deny on purpose from a callback, return `False` or raise `PermissionDeniedError`.

## F9: no credential is a 401

`client.check_permission(client, config, "", request)` with no `api_key` raised `AuthServiceError("No credentials for
permission check")`; it now raises `TokenNotFoundError` (same message, `details.expected_header`). It is reached when
the caller was authenticated without a credential the library can forward (auth bypass mode; a guard subclass that
authenticates from a cookie) or when a direct caller passes none. If your guard authenticates from something other
than `Authorization` / `X-API-Key`, call `verify_permission` yourself with the credential.

## F10: an API key that cannot be validated is a 503

| `/auth/validate-api-key` answers | 0.1.5 | 0.1.6 |
|---|---|---|
| `200 {"valid": true, ...}` | authenticated | unchanged |
| `200 {"valid": false}`, `401`, `403` | 401 `TOKEN_INVALID` | unchanged (now with `WWW-Authenticate`) |
| network error / timeout / `5xx` / `429` / other `4xx` / non-JSON `2xx` | 401 `TOKEN_INVALID` (`details.reason` = the error code) | **503** `AUTH_SERVICE_ERROR`, static |
| an unexpected exception, a guard with no HTTP client | 401 (`API_KEY_ERROR` / `NOT_INITIALIZED`) | **503** |

`AuthGuard.authenticate()` still returns an `AuthResult` (it never raises); check `result.unavailable`. Where no route
requires auth (Flask `auto_authenticate`, `AuthMiddleware` paths not in `require_auth_paths`) the user is `None`, as
before; the decorators then answer 503, not 401. `optional_auth` propagates the 503 (its documented behaviour for
`AuthServiceError`). The JWT path is unchanged in this release (see the CHANGELOG follow-ups).

## F11: WWW-Authenticate on every 401

`AuthError.www_authenticate` is `"Bearer"` for `TOKEN_NOT_FOUND` / `NO_CREDENTIALS` / `AUTH_REQUIRED` (RFC 6750 §3.1:
no error code when no credential was sent), `'Bearer error="invalid_token"'` for any other 401, and `None` otherwise.
The library's handlers set it. If you render `AuthError` with your own handler, add:

```python
headers = {"WWW-Authenticate": exc.www_authenticate} if exc.www_authenticate else {}
```

## F16: a JWKS outage is a 503, an unknown kid is a 401

| The JWK set | 0.1.5 | 0.1.6 |
|---|---|---|
| read, has the token's `kid` | verified | unchanged |
| read, no key for the `kid` (after the one forced refetch) | 401 `TOKEN_NOT_FOUND` | 401 `TOKEN_INVALID`, `invalid_token` |
| could not be fetched / timed out / not JSON / no usable keys | 401 `TOKEN_NOT_FOUND` | **503** `AUTH_SERVICE_ERROR` |
| unknown `kid` inside the refetch cooldown after a FAILED refetch | 401 | **503** (the set may be stale) |
| JWKS down + an API key that is rejected | 401 | **503** (the JWT could not be checked) |
| JWKS down + a valid API key | authenticated by the key | unchanged |

The distinction is made where the failure happens (`CooldownPyJWKClient` obtaining the set vs. matching the `kid`),
not from PyJWT's message text. If you use your own `PyJWKClient` with `validate_token_local`, PyJWT's
`PyJWKClientConnectionError` is also treated as an outage; other failures of a non-`CooldownPyJWKClient` stay 401.

## F12–F15

- `JWKSFetchError(msg, jwks_url=...)` — same signature; body static; read `exc.jwks_url` / `str(exc)` server-side.
- `client.login` / `client.refresh_token`: catch `AuthServiceError` for "auth answered without a token" (was `KeyError`).
- A check callback must return a `bool`. `None` (a missing `return`), `"yes"`, `1`, an object → `AuthCheckError` (500).
- A server-mode deny's `PermissionResult.reason` is `"Permission denied"`. If you displayed or matched the auth
  service's wording, read the `permission_denied_by_auth` log line instead. Client-mode deny reasons are unchanged.

## Checker rules

| Id | Level | Finds | Fix |
|---|---|---|---|
| `patched-factory-constructor` | ACTION | tests that monkeypatch `ab0t_auth.client.httpx.AsyncClient` (or `httpx.AsyncClient` via `ab0t_auth.client`) to intercept the SDK's client | the factory no longer calls `httpx.AsyncClient(...)` directly; patch `ab0t_auth.client.create_http_client`, set `guard._http_client`, or pass an `httpx.MockTransport` to `CancellationSafeAsyncClient` |
| `exact-type-check` | ACTION | `type(x) is httpx.AsyncClient` / `== httpx.AsyncClient` | use `isinstance(x, httpx.AsyncClient)` |
| `reads-user-permissions-detail` | ACTION | code/tests reading `details["user_permissions"]` / `.get("user_permissions")` / `"user_permissions" in ...` from an error body | the field is gone from the body: use `details["required"]`, or `exc.user_permissions` server-side |
| `reads-service-error-detail` | ACTION | code/tests reading `details["service_url"]` / `["original_error"]` / `["provided"]` from an error body | gone from the body: read `exc.service_url` / `exc.original_error` / `exc.token_scopes` server-side |
| `no-credential-expects-service-error` | ACTION | code/tests matching `"No credentials for permission check"` (they expected `AuthServiceError`) | expect `TokenNotFoundError` (401) |
| R4 `check-callback-on-route` | REVIEW | `check=` / `checks=` passed to an ab0t_auth dependency or decorator | a callback that raises now answers 500 / 503 (was 403); to deny, return `False` or raise `PermissionDeniedError` |
| `removed-auth-result-codes` | ACTION | `"API_KEY_ERROR"` / `"NOT_INITIALIZED"` (no longer produced) | expect `error_code == "AUTH_SERVICE_ERROR"` and `result.unavailable is True` |
| `reads-jwks-url-detail` | ACTION | `details["jwks_url"]` / `.get("jwks_url")` from an error body | gone from the body: `exc.jwks_url` server-side |
| `expects-jwks-error-for-unknown-kid` | REVIEW | `JWKSFetchError` handled / expected in a file that uses ab0t_auth's JWT functions | an unknown `kid` is `TokenInvalidError` now; `JWKSFetchError` means the set could not be obtained (503) |
| `branches-on-token-not-found` | REVIEW | `"TOKEN_NOT_FOUND"` in client / test code | a rejected token is `TOKEN_INVALID` now; `TOKEN_NOT_FOUND` = no credential at all |
| R6 `own-auth-error-handler` | REVIEW | your own `add_exception_handler(AuthError ...)` / `register_error_handler(AuthError ...)` | set `WWW-Authenticate` from `exc.www_authenticate` on a 401 |
| R7 `reads-permission-reason` | REVIEW | `.reason` read from a `verify_*` result in a file that uses ab0t_auth | a server-mode deny's reason is now `"Permission denied"` |
| R5 `service-error-message-in-body` | REVIEW | the library's `AuthServiceError` texts (`"Failed to validate API key"`, `"Auth service returned HTTP"`, ...) in a file that uses ab0t_auth | no longer in the body (still `str(exc)`); key on `error == "AUTH_SERVICE_ERROR"` |
| R3 `expects-403-on-outage` | REVIEW | files that use `ab0t_auth` and mention the outage reason text or `AuthServiceError` next to 403 | a server-mode outage is now 503; prefer `result.unavailable` / `PermissionCheckUnavailableError` |
| R1 `per-call-timeout-on-sdk-client` | REVIEW | `._http_client.get/post/...(..., timeout=<number>)` | `timeout=httpx.Timeout(<number>, pool=5.0)` |
| R2 `own-long-lived-client` | REVIEW | your own module-global / attribute `httpx.AsyncClient(...)` | if it is used on a request path, use `ab0t_auth.CancellationSafeAsyncClient(...)` with `httpx.Timeout(t, pool=<short>)` |

## Agent-applicable rule list

1. Run `migrate-check.sh <repo>`. Fix ACTION findings only where the matched object is the ab0t_auth client;
   otherwise append `# ab0t-auth-0.1.6: reviewed` to the line.
2. `patched-factory-constructor`: patch `ab0t_auth.client.create_http_client` (or assign `guard._http_client`)
   instead of `httpx.AsyncClient` inside `ab0t_auth.client`.
3. `exact-type-check`: replace with `isinstance(..., httpx.AsyncClient)`.
4. `reads-user-permissions-detail`: read `details["required"]` instead, or `exc.user_permissions` in server-side
   logging. Update tests that asserted the echoed list.
5. R3: a server-mode outage now answers 503. Update tests that expected 403 on a mocked outage; where your own code
   turns a `verify_*` refusal into a response, check `result.unavailable` first and raise
   `PermissionCheckUnavailableError`.
6. `reads-service-error-detail`: read the attribute on the exception server-side; the body has only `error` and the
   static message. `no-credential-expects-service-error`: expect `TokenNotFoundError`.
7. R4: make sure each callback returns a bool and raises only to deny on purpose (`PermissionDeniedError`). Update
   tests that expected 403 from a crashing callback (now 500 `AuthCheckError` / 503). R5: assert on
   `error == "AUTH_SERVICE_ERROR"`, not the message.
8. `removed-auth-result-codes`: an API-key outage is `AUTH_SERVICE_ERROR` + `unavailable=True` → 503; update tests
   that expected 401 / `TokenInvalidError`. `reads-jwks-url-detail`: use `exc.jwks_url`. R4 also covers non-bool
   returns: make each callback return `True` / `False`. R6: add the challenge header in your own handler (401 and the
   403 `insufficient_scope`). R7: don't depend on the auth service's deny wording. `expects-jwks-error-for-unknown-kid`
   / `branches-on-token-not-found`: an unknown kid / rejected token is `TOKEN_INVALID` (401); a JWKS outage is 503.
9. REVIEW findings are advisory. R1: wrap the number in `httpx.Timeout(n, pool=5.0)`. R2: swap the constructor for
   `ab0t_auth.CancellationSafeAsyncClient` when the client is long-lived and used inside requests.
10. Bump the dependency to 0.1.6 and run the service's test suite. Re-run the checker (expect exit 0).

## Verify

```bash
./migrate-check.sh .                     # exit 0
pip install "ab0t-auth @ git+https://github.com/ab0t-com/auth_wrapper.git@v0.1.6"   # not on PyPI; a PyPI "ab0t-auth" is not ours
pytest                                   # your suite
python -c "import ab0t_auth; from ab0t_auth.client import create_http_client as f; c = f(); print(ab0t_auth.__version__, type(c).__name__, c.timeout.pool)"
# expect: 0.1.6 CancellationSafeAsyncClient 5.0
python -c "from ab0t_auth import PermissionDeniedError as E, PermissionCheckUnavailableError as U; print(E('x', required_permission='a:b', user_permissions=['c:d']).to_dict(), U().status_code)"
# expect: {'error': 'PERMISSION_DENIED', 'message': 'x', 'details': {'required': 'a:b'}} 503
python -c "from ab0t_auth import AuthServiceError as S, AuthCheckError as C; print(S('Failed', service_url='http://auth:8001').to_dict(), C().status_code)"
# expect: {'error': 'AUTH_SERVICE_ERROR', 'message': 'Service temporarily unavailable'} 500   (plus one auth_service_error log line)
python -c "from ab0t_auth import TokenNotFoundError as N, TokenInvalidError as I; from ab0t_auth.core import AuthResult as R; print(N().www_authenticate, I('x').www_authenticate, R.service_unavailable().unavailable)"
# expect: Bearer Bearer error="invalid_token" True
```

## Rollback

Pin `ab0t-auth` back to `0.1.5` and redeploy. If you started importing `CancellationSafeAsyncClient` / `pool_stats`
from `ab0t_auth`, passing `pool_timeout=` to `create_http_client`, or using `PermissionCheckUnavailableError` /
`PermissionResult.unavailable` / `exc.user_permissions` / `AuthCheckError` / `exc.service_url` / `exc.original_error` /
`exc.token_scopes` / `AuthResult.unavailable` / `exc.www_authenticate` / `exc.jwks_url`, remove that first (0.1.5 has
none of them; nor `JWKSUnavailableError`). Rolling back brings the stranded-slot defect, the 403-on-outage, the
401-on-API-key-or-JWKS-outage, the 403-on-crashing-or-non-bool-callback (and the decorators' truthy allow), the bare
500 on a non-JSON or token-less reply, the missing / wrong `WWW-Authenticate` challenges, and the permission / scope /
URL / PyJWT-text / deny-reason echoes back.
