# Client notice — ab0t-auth 0.1.7 (patch: a decision reply with no decision is "try again" (503), not "no access")

*Copy/paste to any team whose service depends on `ab0t-auth` (Python, FastAPI or Flask).*

---

**Subject: ab0t-auth 0.1.7: when the auth service answers a permission check or a key/token validation without a
yes/no decision (for example `{}`), your service now answers 503 "try again" instead of 403 "no access" / 401 "invalid
key". No code changes required.**

Hi. **ab0t-auth 0.1.7** is a patch release. No function or class signature changes; your code keeps running.

| What | 0.1.6 | 0.1.7 |
|---|---|---|
| A server-mode permission check whose 2xx reply has no boolean `allowed` (`{}`, missing, `null`, `"true"`, a number) | **403** "Permission denied", and that deny was cached for the negative TTL (5 s by default) | **503** `{"error": "AUTH_SERVICE_ERROR", "message": "Service temporarily unavailable"}`, not cached. Still refused |
| API-key validation whose 2xx reply has no boolean `valid` | **401** "Invalid API key" | **503** (static), not cached. Still refused |
| `validate_token` with such a reply | `valid=False` | raises `AuthServiceError` |
| A real `{"allowed": false}` / `{"valid": false}` | 403 / 401 | unchanged |
| The same reply with `permission_fallback="client"` (opt-in) | 403 | the fallback runs: the permission is read from the person's own verified token claims, as during an outage |

**Why:** the person was told "you don't have access" when the truth was "we could not check, try again".

**New (optional):** `user.acting_as`, `user.delegation_scope`, `user.delegation_chain` and `user.is_delegation` tell you
when an assistant or agent is acting for the person (`user.user_id`), so you can record who really made a change.
`None` / empty for an ordinary sign-in.

**New (only if you call `ab0t_auth.client.login`):** when a person's organization requires multi-factor
authentication, their correct password now raises `MFARequired` (a `PermissionDeniedError`, so your existing handler
still catches it) with `.mfa_token`, `.methods` and `.enrollment_required`, instead of a plain "HTTP 403". Finish the
sign-in with `verify_mfa(http, config, exc.mfa_token, "totp", code)`. Organizations that have not turned MFA on see no
change. Nothing else changes.

**Your callers will see:** a 503 (retry later) instead of a 403/401 in this one case. Nothing changes while the auth
service answers normally.

**Tests:** a test that stubs the auth service with `{}` (or a reply without `allowed` / `valid`) and expects a deny
needs the field in the stub (`{"allowed": false}`), or should expect a 503 / `AuthServiceError`.

**Install:** `pip install "ab0t-auth @ git+https://github.com/ab0t-com/auth_wrapper.git@v0.1.7"`. Roll back: pin `@v0.1.6`.
