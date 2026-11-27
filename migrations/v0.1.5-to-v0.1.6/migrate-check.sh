#!/usr/bin/env bash
# migrate-check.sh — find the places in your service affected by ab0t-auth 0.1.5 -> 0.1.6.
#
# 0.1.6 is a PATCH with NO breaking change to the documented API. It hardens the SDK's outbound HTTP client:
#   - create_http_client() returns CancellationSafeAsyncClient (an httpx.AsyncClient subclass): a request cancelled
#     mid-flight can no longer strand a connection-pool slot (which ended in every auth call raising PoolTimeout)
#   - the wait for a pool slot is 5 s (pool_timeout=), not the full 30 s request timeout
#   - an auth outage in a server-mode permission check answers 503 (PermissionCheckUnavailableError), not 403
#   - a 403 PERMISSION_DENIED body no longer carries details.user_permissions (the caller's permission list)
#   - a 503 AUTH_SERVICE_ERROR body is static (no details.service_url / original_error, no descriptive message);
#     INSUFFICIENT_SCOPE no longer carries details.provided; a 2xx from auth that is not JSON is a 503, not a 500
#   - a check= callback that raises is 500 (AuthCheckError) / 503, never a 403; no credential to check with is a 401
#   - an API key that cannot be validated (auth outage) is a 503, not a 401; every 401 has WWW-Authenticate: Bearer;
#     JWKS_FETCH_ERROR is static; a non-bool check return is a 500; a server deny's reason is "Permission denied"
#   - a JWKS outage on the JWT path is a 503 (an unknown kid is TokenInvalidError, 401); a rejected token is
#     TOKEN_INVALID + `Bearer error="invalid_token"`; a 403 naming a missing permission has `insufficient_scope`
# Nothing stops a service that ran on 0.1.5. This checker looks for tests that intercept the SDK's client by patching
# httpx.AsyncClient inside ab0t_auth.client, exact-type checks against httpx.AsyncClient (both stop matching), and
# reads of details.user_permissions from an error body (gone), plus advisory spots: code/tests that expect a 403 on an
# auth outage, and places where your own code can use the same pool protection. Per finding: file:line, the rule, the fix.
#
# Read-only: it NEVER edits your code, and writes no files. Only bash + grep + find.
#
# Two kinds of finding:
#   ACTION  will misbehave on 0.1.6 -> change it (or mark reviewed). These set the exit code.
#   REVIEW  advisory. Do not affect the exit code (unless --strict).
# Findings are CANDIDATES (textual matches): prefer a false positive to a missed site. When a finding needs no
# change, append a comment containing   ab0t-auth-0.1.6: reviewed   to that line and it is skipped next time.
#
# Usage:   ./migrate-check.sh [--strict] [path-to-your-repo]      (default path: current dir)
# Exit:    0 = no ACTION findings (CI-gateable), 1 = ACTION findings remain, 2 = usage error
# See MIGRATION.md (same directory) for the before -> after of every change.

set -u
set -o pipefail

STRICT=0
TARGET="."
for arg in "$@"; do
  case "$arg" in
    --strict) STRICT=1 ;;
    -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
    -*) echo "unknown option: $arg" >&2; exit 2 ;;
    *) TARGET="$arg" ;;
  esac
done
if [ ! -d "$TARGET" ]; then echo "not a directory: $TARGET" >&2; exit 2; fi

if [ -t 1 ]; then
  GREEN='\033[0;32m'; RED='\033[0;31m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'
else
  GREEN=''; RED=''; YELLOW=''; CYAN=''; BOLD=''; NC=''
fi
REVIEWED_MARK='ab0t-auth-0.1.6: reviewed'
ACTION=0
REVIEW=0

# ---- file sets ------------------------------------------------------------------------------------------------
# Skip VCS/env/build dirs, a vendored copy of the library itself, and the migration kits.
ALL_PY=()
SDK_PY=()
while IFS= read -r f; do
  ALL_PY+=("$f")
  grep -q 'ab0t_auth' "$f" 2>/dev/null && SDK_PY+=("$f")
done < <(find "$TARGET" \( -name .git -o -name .venv -o -name venv -o -name env -o -name node_modules \
              -o -name site-packages -o -name __pycache__ -o -name dist -o -name build -o -name .tox \
              -o -name .mypy_cache -o -name .archive \) -prune -o -type f -name '*.py' -print 2>/dev/null \
         | grep -v '/ab0t_auth/' | grep -v '/migrations/v0\.1\.[0-9]*-to-v0\.1\.[0-9]*/' || true)

echo -e "${BOLD}ab0t-auth 0.1.5 -> 0.1.6 migration check${NC}"
echo    "target: $TARGET   python files: ${#ALL_PY[@]}   using ab0t_auth: ${#SDK_PY[@]}"
if [ "${#SDK_PY[@]}" -eq 0 ]; then
  echo "nothing to check under $TARGET."; exit 0
fi

# check <ACTION|REVIEW> <rule-id> <label> <fix> <sdk|all> <extended-regex> [exclude-regex]
check() {
  local level="$1" id="$2" label="$3" fix="$4" set="$5" pat="$6" exclude="${7:-}"
  local hits="" files=()
  if [ "$set" = "sdk" ]; then files=("${SDK_PY[@]}"); else files=("${ALL_PY[@]}"); fi
  [ "${#files[@]}" -gt 0 ] || return 0
  hits="$(grep -nHE -- "$pat" "${files[@]}" 2>/dev/null | grep -vF "$REVIEWED_MARK" || true)"
  if [ -n "$exclude" ] && [ -n "$hits" ]; then
    hits="$(printf '%s\n' "$hits" | grep -vE -- "$exclude" || true)"
  fi
  [ -n "$hits" ] || return 0
  local n; n="$(printf '%s\n' "$hits" | grep -c .)"
  if [ "$level" = "ACTION" ]; then
    ACTION=$((ACTION + n)); echo -e "\n${YELLOW}● ACTION [$id] ${label}${NC}  ($n)"
  else
    REVIEW=$((REVIEW + n)); echo -e "\n${CYAN}○ REVIEW [$id] ${label}${NC}  ($n)"
  fi
  echo -e "  ${BOLD}fix:${NC} ${fix}"
  printf '%s\n' "$hits" | sed 's/^/    /'
}

COMMENT_LINE='^[^:]*:[0-9]+:[[:space:]]*#'

# ==== ACTION ======================================================================================================
check ACTION patched-factory-constructor \
  "test patches httpx.AsyncClient inside ab0t_auth.client to intercept the SDK's client (0.1.6 builds CancellationSafeAsyncClient; the patch no longer intercepts it)" \
  "patch ab0t_auth.client.create_http_client, or assign guard._http_client, or pass transport=httpx.MockTransport(...) to ab0t_auth.CancellationSafeAsyncClient." \
  sdk "ab0t_auth\.client\.httpx|ab0t_auth\.client\.httpx\.AsyncClient|(setattr|patch(\.object)?)\([^)]*(client_module|ab0t_auth\.client)[^)]*AsyncClient" "$COMMENT_LINE"
check ACTION exact-type-check \
  "exact type check against httpx.AsyncClient (the SDK's client is now a subclass)" \
  "use isinstance(x, httpx.AsyncClient)." \
  sdk "type\(.*\)[[:space:]]*(is|==)[[:space:]]*httpx\.AsyncClient\b|__class__[[:space:]]*(is|==)[[:space:]]*httpx\.AsyncClient\b" "$COMMENT_LINE"

check ACTION reads-user-permissions-detail \
  "reads user_permissions from an error body / to_dict() (0.1.6 no longer puts the caller's permission list in a 403 body)" \
  "use details[\"required\"] (unchanged); server-side, read exc.user_permissions. Update tests that asserted the echoed list." \
  sdk "\[[[:space:]]*[\"']user_permissions[\"'][[:space:]]*\]|get\([[:space:]]*[\"']user_permissions[\"']|[\"']user_permissions[\"'][[:space:]]+in[[:space:]]" "$COMMENT_LINE"

check ACTION reads-service-error-detail \
  "reads service_url / original_error / provided from an error body (0.1.6: a 503 body is static; INSUFFICIENT_SCOPE has no 'provided')" \
  "gone from the body: read exc.service_url / exc.original_error / exc.token_scopes server-side, or key on error == AUTH_SERVICE_ERROR." \
  sdk "\[[[:space:]]*[\"'](service_url|original_error|provided)[\"'][[:space:]]*\]|get\([[:space:]]*[\"'](service_url|original_error|provided)[\"']|[\"'](service_url|original_error)[\"'][[:space:]]+in[[:space:]]" "$COMMENT_LINE"
check ACTION no-credential-expects-service-error \
  "matches 'No credentials for permission check' (0.1.6 raises TokenNotFoundError, 401 - not AuthServiceError)" \
  "expect TokenNotFoundError / 401. A missing credential is a client fact, not an outage." \
  sdk "No credentials for permission check" "$COMMENT_LINE"
check ACTION removed-auth-result-codes \
  "AuthResult code API_KEY_ERROR / NOT_INITIALIZED (0.1.6: an API key that cannot be validated is AUTH_SERVICE_ERROR + result.unavailable, answered 503)" \
  "expect error_code == \"AUTH_SERVICE_ERROR\" and result.unavailable is True; tests that expected 401 / TokenInvalidError on an API-key outage now get 503 / AuthServiceError." \
  sdk "[\"'](API_KEY_ERROR|NOT_INITIALIZED)[\"']" "$COMMENT_LINE"
check ACTION reads-jwks-url-detail \
  "reads jwks_url from an error body (0.1.6: JWKS_FETCH_ERROR body is static)" \
  "read exc.jwks_url server-side." \
  sdk "\[[[:space:]]*[\"']jwks_url[\"'][[:space:]]*\]|get\([[:space:]]*[\"']jwks_url[\"']" "$COMMENT_LINE"

# ==== REVIEW ======================================================================================================
check REVIEW per-call-timeout-on-sdk-client \
  "request with a bare per-request timeout=<number> in a file that uses ab0t_auth (if the client is the SDK's guard._http_client, that also sets its pool wait to <number>)" \
  "pass timeout=httpx.Timeout(<number>, pool=5.0) so an exhausted pool fails fast. Not the SDK's client? mark it reviewed." \
  sdk "\.(get|post|put|patch|delete|request|send)\(.*timeout=[[:space:]]*[A-Za-z_0-9.]+[[:space:]]*[,)]" "$COMMENT_LINE|httpx\.Timeout\(|AsyncClient\(|requests\.|urlopen"
check REVIEW expects-403-on-outage \
  "code/test that ties a 403 to an auth outage, or matches the outage reason text (a server-mode outage is now 503)" \
  "expect 503 (PermissionCheckUnavailableError, body {error: AUTH_SERVICE_ERROR}); in your own verify_* handling check result.unavailable first. The reason text is unchanged." \
  sdk "Permission check failed: auth service unavailable|(AuthServiceError|ConnectError|ConnectTimeout|outage|unreachable).*[^0-9]403([^0-9]|$)|[^0-9]403[^0-9].*(AuthServiceError|ConnectError|ConnectTimeout|outage|unreachable)" "$COMMENT_LINE"
check REVIEW check-callback-on-route \
  "check= / checks= callback on an ab0t_auth dependency or decorator (0.1.6: a callback that RAISES or returns a NON-BOOL answers 500/503, not 403 - nor, under the route decorators, an allow)" \
  "make the callback return True/False (a missing return is None → 500); to deny on purpose return False or raise PermissionDeniedError. Tests expecting 403 from a crashing / non-bool callback now get AuthCheckError (500) / PermissionCheckUnavailableError (503)." \
  sdk "(require_auth|require_permission|require_any_permission|require_all_permissions|require_auth_and_permission|require_permission_pattern|optional_auth|get_current_user|protected|permission_required|permissions_required|login_required|role_required|permission_pattern_required)\(.*checks?[[:space:]]*=" "$COMMENT_LINE"
check REVIEW service-error-message-in-body \
  "the library's AuthServiceError text, which 0.1.6 no longer puts in the 503 body (still str(exc))" \
  "assert / match on error == \"AUTH_SERVICE_ERROR\" (body message is always \"Service temporarily unavailable\")." \
  sdk "Failed to (connect to auth service|refresh token|validate token|validate API key|check permission|get user permissions|fetch JWKS|fetch OpenID configuration|introspect token)|Authentication service unavailable|Auth service returned HTTP" "$COMMENT_LINE"
check REVIEW own-auth-error-handler \
  "your own handler for the library's errors (0.1.6: the library's handlers set WWW-Authenticate on every 401, RFC 6750 §3)" \
  "on a 401, set the header from exc.www_authenticate (None for non-401 errors)." \
  all "(add_exception_handler|register_error_handler)\([^)]*(AuthError|TokenInvalidError|TokenNotFoundError|TokenExpiredError|_auth_errors|auth_exception_handler|auth_error_handler)" "$COMMENT_LINE"
check REVIEW reads-permission-reason \
  "reads .reason from a permission result (0.1.6: a SERVER-mode deny's reason is the static \"Permission denied\"; the auth service's text is only in the log)" \
  "do not display or match the auth service's deny wording; use result.allowed / result.unavailable. Client-mode reasons are unchanged." \
  sdk "result\.reason|\.reason[[:space:]]*(==|!=|in[[:space:]])" "$COMMENT_LINE"
check REVIEW expects-jwks-error-for-unknown-kid \
  "JWKSFetchError handled / expected (0.1.6: an unknown kid is TokenInvalidError reason=unknown_kid, 401; JWKSFetchError now means the key set could not be obtained, 503)" \
  "expect TokenInvalidError for a forged / unknown kid; keep JWKSFetchError (or ab0t_auth.jwt.JWKSUnavailableError) for an outage." \
  sdk "JWKSFetchError" "$COMMENT_LINE|^[^:]*:[0-9]+:[[:space:]]*(from|import)[[:space:]]"
check REVIEW branches-on-token-not-found \
  "TOKEN_NOT_FOUND matched (0.1.6: a REJECTED token is TOKEN_INVALID + invalid_token challenge; TOKEN_NOT_FOUND = no credential at all)" \
  "treat TOKEN_INVALID like TOKEN_NOT_FOUND where you meant 'refresh / re-login'; a JWKS outage is 503 (retry)." \
  all "[\"']TOKEN_NOT_FOUND[\"']" "$COMMENT_LINE"
check REVIEW own-long-lived-client \
  "your own long-lived httpx.AsyncClient (module global or attribute) — same stranded-slot exposure if used inside requests" \
  "use ab0t_auth.CancellationSafeAsyncClient(..., timeout=httpx.Timeout(<t>, pool=<short>)). A per-call 'async with httpx.AsyncClient()' is fine." \
  all "^[[:space:]]*(self\.[A-Za-z_][A-Za-z_0-9]*|_?[A-Za-z_][A-Za-z_0-9]*)[[:space:]]*(:[^=]+)?=[[:space:]]*httpx\.AsyncClient\(" "$COMMENT_LINE"

echo
echo "======================================================"
COUNTED=$ACTION
[ "$STRICT" -eq 1 ] && COUNTED=$((ACTION + REVIEW))
if [ "$COUNTED" -eq 0 ]; then
  echo -e "${GREEN}No ACTION findings.${NC} ($REVIEW advisory REVIEW finding(s) above — read them; they do not fail the check.)"
  echo "NEXT — bump to ab0t-auth 0.1.6 and run your test suite."
  exit 0
fi
echo -e "${RED}${ACTION} ACTION finding(s)${NC} to review/change for 0.1.6 (plus $REVIEW advisory REVIEW finding(s))."
[ "$STRICT" -eq 1 ] && echo "(--strict: REVIEW findings also fail the check.)"
echo "Each block shows the fix. Matches are textual CANDIDATES: change only where the value is the ab0t_auth object"
echo "the rule names; where no change is needed, add the comment '$REVIEWED_MARK' to that line."
echo "NEXT — re-run until it exits 0, then run your test suite. Rollback at any time: pin ab0t-auth back to 0.1.5."
exit 1
