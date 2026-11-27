# Migration — ab0t-auth 0.1.6 → 0.1.7

**Source-breaking: no.** No function or parameter changes. One behaviour change your callers can see, and two additive
ones: `AuthenticatedUser` and `ApiKeyValidationResponse` gain optional delegation fields (`acting_as`, `delegation_scope`,
`delegation_chain`; `AuthenticatedUser.is_delegation`), defaulted to `None` / `()`, so every existing constructor call
keeps working; and a sign-in that needs a second step raises the new `MFARequired` (a `PermissionDeniedError`), completed
with the new `client.verify_mfa` (see "Sign-ins with a second step" below).

## What changed

| Reply from the auth service (2xx) | 0.1.6 | 0.1.7 |
|---|---|---|
| `{"allowed": true}` / `{"valid": true}` | allowed / valid | unchanged |
| `{"allowed": false}` / `{"valid": false}` | 403 / 401 | unchanged |
| `{}`, the field missing, `null`, `"true"`, `1`, `0` | read as **false**: 403 for a server-mode permission check (cached for the negative TTL, 5 s by default), 401 `Invalid API key` for an API key | **503** `AUTH_SERVICE_ERROR` "Service temporarily unavailable", not cached |
| empty body, `204`, an array, a string, HTML | 503 (since 0.1.6) | unchanged |

Calls affected: `check_permission` (and everything built on it: `verify_permission`, `require_permission`,
`require_any_permission`, `require_all_permissions`, `require_auth_and_permission` in server mode),
`validate_api_key` (and API-key authentication in `AuthGuard`, the middleware, the decorators and Flask), and
`validate_token`.

## Why
A reply that does not carry the decision did not answer the question. Reading it as "no" told people they had no access
when the right message was "try again", and the negative cache kept repeating that "no" after the auth service
recovered. Every other unusable reply was already a 503.

## Do I need to do anything?
No. If a monitor or a client of yours treats a 403 from your service as "permission problem" and a 5xx as "outage",
it now gets the right signal for this case.

If your own tests stub the auth service with `{}` or with a reply that has no `allowed` / `valid` field and expect a
deny, give the stub the field (`{"allowed": false}`) or expect `AuthServiceError` / a 503.

## Sign-ins with a second step (multi-factor authentication)
An organization can require MFA. For a person in such an organization, the auth service answers a CORRECT password with
403 and a short-lived `mfa_token`. Only callers of `ab0t_auth.client.login` are affected, and only for those people.

| `login()` gets | 0.1.6 | 0.1.7 |
|---|---|---|
| 403 `{"detail": {"code": "mfa_required", "mfa_token": "mfat_…", "methods": [...]}}` | `PermissionDeniedError` ("Auth service returned HTTP 403"), code `PERMISSION_DENIED` | `MFARequired` (subclass of `PermissionDeniedError`), code `MFA_REQUIRED`, with `.mfa_token`, `.methods`, `.enrollment_required=False`, `.expires_in` |
| 403 `{"detail": {"code": "mfa_enrollment_required", ...}}` | `PermissionDeniedError` | `MFARequired` with `.enrollment_required=True` (the person sets up an authenticator app first, on the organization's hosted sign-in page) |
| 403 `{"detail": {"code": "mfa_required"}}` (no token) | `PermissionDeniedError` | `MFARequired` with `.mfa_token=None` (cannot continue here: an organization admin has to help) |
| any other 403 / 401 / 2xx | unchanged | unchanged |

`except PermissionDeniedError` and `except AuthError` still catch it. If you check `exc.code == "PERMISSION_DENIED"` on a
failed `login()`, also accept `"MFA_REQUIRED"` (or catch `MFARequired` first). To finish the sign-in:

```python
from ab0t_auth import MFARequired
from ab0t_auth.client import login, verify_mfa

try:
    tokens = await login(http, config, email, password)
except MFARequired as exc:
    if exc.mfa_token is None or exc.enrollment_required:
        raise                       # send the person to the organization's hosted sign-in page
    code = await ask_the_person_for_their_6_digit_code()
    tokens = await verify_mfa(http, config, exc.mfa_token, "totp", code)   # or "recovery_code"
```

`verify_mfa` errors: a wrong / used code or an expired challenge → `TokenInvalidError` (401); too many wrong codes →
`RateLimitError` (429); refused → `MFARequired` without a token; unreachable / 5xx → `AuthServiceError` (503). The
`mfa_token` is a credential: it is never in the exception's text or `to_dict()`; do not log it yourself.

## Roll back
Pin `ab0t-auth` back to `@v0.1.6`.
