# Test recipes

Tests live in `.seclab/tests/<app>/`, are self-contained, and are re-runnable on every scan. One test file per surface; one test per check inside it, named with the check id so results map back exactly (for example `test_AUTHZ_01_other_user_cannot_read_order`).

Every test reads its target from env vars set by the runner: `SECLAB_BASE_URL_<APP>` (upper-case app name) and the account env vars from config. Never hard-code hosts or credentials.

The test's pass/fail must mean **control present / control missing**. A test that cannot reach a verdict (app down, account missing) must end as an error/skip with a message, never as pass.

## Shared harness

Create once per app and reuse:
- `.seclab/tests/<app>/seclab_harness.(py|ts)`: base URL lookup, a guard that refuses non-allowed hosts (call `seclab.py guard --url` once at session start, or reimplement the host allow-list from config), login helpers per account label, a request throttle honoring `SECLAB_MAX_RPS` when set (the runner's share of the budget; several runners run at once) and `rules.max_requests_per_second` otherwise, evidence capture with token redaction, and cleanup registration.

## API endpoints (backend)

Prefer the project's language so the team can maintain the tests:
- Python projects: `pytest` + `httpx`. The runner passes `--junitxml=<junit_dir>/junit.xml` from its assignment.
- Node/TS projects: `vitest` or `jest` + `fetch`/`undici` (or `supertest` against a running server). Emit JUnit XML.
- Other stacks: `pytest` + `httpx` is the fallback; it only needs Python.

Patterns:
- AUTHN-01: call without credentials, expect 401/403 (or a redirect to login).
- AUTHN-02: send an expired token, a token with a changed signature, and `alg: none`; expect 401 for each.
- AUTHZ-01: user A creates (or owns) object X; user B requests X by id (GET, PUT/PATCH, DELETE as applicable); expect 403/404 and no change to X.
- AUTHZ-02: lowest role calls a higher-role function; expect 403.
- AUTHZ-03: send extra privileged fields (`role`, `is_admin`, `owner_id`, `price`) in the body; expect them ignored or rejected - re-read the object to verify.
- INPUT-01/02: send canary values (single quote, over-long string, wrong type, negative number); expect 4xx with a generic message, never 5xx, never a stack trace or SQL text.
- CORS-01: send `Origin: https://seclab-canary.invalid`; fail if it is echoed in `Access-Control-Allow-Origin` together with `Access-Control-Allow-Credentials: true`.
- SSRF-01: submit a URL pointing to a private or link-local address; expect refusal (4xx/validation error). Do not try to read the response of an internal service.
- RATE-01: up to 30 rapid requests; pass when a 429 or lockout appears; record the threshold observed.

## Web screens (frontend)

Use Playwright (`@playwright/test`, or `pytest-playwright` in Python repos). Install browsers with `npx playwright install chromium` if missing (ask the user first).
- AUTHN-01: open the route in a fresh context; expect redirect to login or no protected data in the DOM.
- AUTHZ-01/02: log in as user B / lower role, open user A's object URL or an admin route; expect denial, and assert A's data is not present in the DOM or in network responses (`page.on('response')`).
- XSS-01: store or pass a markup canary like `<i data-seclab="RUN_ID">x</i>` through the screen's inputs or URL params; assert `page.locator('[data-seclab="RUN_ID"]')` has count 0 and the literal text is visible instead.
- HDR-01, SESS-01: inspect the main document response headers and `context.cookies()`.
- CSRF-01: verify that state-changing requests carry a CSRF token or rely on `SameSite` cookies plus a non-simple content type; a request without the token must be rejected.
- DATA-01: after login, inspect `localStorage`/`sessionStorage` and the URL history for tokens or personal data.
Capture a screenshot and a trace on failure into the evidence directory.

## Mobile screens

Static checks (code-auditor) cover most MASVS items: manifest/Info.plist, network security config, storage APIs, WebView settings, deep-link handlers.

For dynamic screen checks, use Maestro flows (`.seclab/tests/<app>/flows/*.yaml`, run with `maestro test --format junit`). Maestro works for native iOS/Android, Flutter and React Native. If Maestro is not installed, ask the user before installing; otherwise mark the dynamic mobile cells `blocked` with reason `maestro not installed` - do not mark them not applicable.
- AUTHN-01: launch the app logged out, open the screen via deep link; expect the login screen.
- MOB-PLATFORM: open deep links with unexpected/malformed parameters; expect safe handling (no crash, no auth bypass).
- MOB-PRIVACY: on iOS, background the app and check the snapshot; on Android, check `FLAG_SECURE` statically.
- MOB-STORAGE: after login on a simulator/emulator, inspect the app sandbox (`xcrun simctl get_app_container`, `adb shell run-as <pkg>`) for tokens in plain files or preferences.
- Screens that only call APIs: the API surfaces carry the server-side checks; the mobile screen cell for AUTHZ-01/02 verifies the client does not expose other users' data it received (and links to the API surface's test in the result summary).

## Mapping results

The runner maps each executed test to (surface, check) by the check id in the test name and the surface id in a module-level constant: `SECLAB_SURFACE = "api:GET /api/orders/{id}"` (Python) or `export const SECLAB_SURFACE = ...` (TS), or in a Maestro flow's header comment `# seclab-surface: mobile:ProfileScreen`.

## Parallel-safe tests

Several runners execute tests for the same app at the same time.
- Make every test independent: no ordering between tests, no shared module-level state, and unique names for anything it creates (include the `SECLAB_SURFACE` slug and a random suffix).
- Log in per test or per file, not once per session across files; a test must not depend on another runner's session.
- Tests for `isolation: exclusive` checks (AUTHN-03 lockout, SESS-02 session revocation, RATE-01 rate limiting) run alone. Put them in the surface's file like any other test; the scheduler runs them last.
