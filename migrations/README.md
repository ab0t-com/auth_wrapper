# migrations/

One directory per upgrade that needs attention, named `vFROM-to-vTO/`. The layout follows the
Library Migration Kit convention used by the Go SDK (`auth-sdk-go/migrations/`), so Python and Go teams follow the
same steps.

| Kit | What changes | Source-breaking? |
|---|---|---|
| [`v0.1.3-to-v0.1.4/`](v0.1.3-to-v0.1.4/) | Cache defaults aligned with the Go SDK: permission decisions 15 s / 5 s (was 30 s), API keys cached 60 s / 10 s (was uncached), unknown-`kid` JWKS refetch once per 60 s; optional `fresh=True` bypass | No (behavioural: revocation latency) |
| [`v0.1.4-to-v0.1.5/`](v0.1.4-to-v0.1.5/) | Patch: `resource_type` in the permission-cache key (security), injective tuple key, lower-case `bearer` forwarded as `Bearer`, decision-cache TTLs set in code range-checked 0–300 s | No (a TTL set in code outside 0–300 s now stops start-up, as documented) |
| [`v0.1.5-to-v0.1.6/`](v0.1.5-to-v0.1.6/) | Patch: the SDK's HTTP client is cancellation-safe (a cancelled request can no longer strand a pool slot, which ended in every auth call raising `PoolTimeout`); pool wait 5 s instead of 30 s; `CancellationSafeAsyncClient` exported | No (tests that patch `httpx.AsyncClient` inside `ab0t_auth.client` stop intercepting it) |
| [`v0.1.6-to-v0.1.7/`](v0.1.6-to-v0.1.7/) | Patch: a 2xx decision reply without a boolean `allowed` / `valid` (`{}`, missing, `null`, `"true"`) is a 503 "try again", never a 403 deny or a 401 "invalid key", and is not cached; a sign-in that needs a second step (MFA) raises `MFARequired` (a `PermissionDeniedError`), completed with the new `verify_mfa` | No (tests stubbing `{}` and expecting a deny need the field) |

Each kit contains:

- **`MIGRATION.md`**: what changed, why, the before → after of every change, how to opt out, and how to roll back
  (pin back to the FROM version).
- **`migrate-check.sh`**: a read-only checker. Point it at your repo (`./migrate-check.sh /path/to/your/service`).
  It prints each place that needs a look, with the fix, and exits non-zero while ACTION findings remain, so you can
  gate CI on it. It never edits your code.
- **`CLIENT_NOTICE.md`** (when present): copy-pasteable text for teams that depend on the library.

Upgrading across several versions? Apply each kit in order and re-run your tests between them.

The kits live in this repository; they are not part of the installed package. Fetch them from the repository (or a
checkout) at the release tag you are upgrading to.
