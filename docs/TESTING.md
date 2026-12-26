# Playwright end-to-end testing and the defects it found

The UI is verified in a real browser, not only in jsdom unit tests. This document
describes the harness, the coverage, and every defect found and fixed during the
first full Playwright pass.

```bash
cd web
npm run test:e2e:chromium      # full suite, Chromium
npm run test:e2e               # Chromium + Firefox + WebKit
npm run test:e2e:report        # last HTML report
```

## 1. Harness

| Concern | Decision |
|---|---|
| Runner | `@playwright/test` (installed into `web/`), `@axe-core/playwright` for accessibility |
| Server | `e2e/start-server.sh` boots `clanker vuln serve` on `127.0.0.1:8789` with `--web-dir dist` |
| Data | A **snapshot** of the scanner cache taken with SQLite `VACUUM INTO`, so tests may create feedback, approvals and scans freely and the developer's real cache is never touched |
| Auth | Two modes, both exercised: the in-memory admin token sent as `X-Guard-Token` by the suite, and a dashboard password (`clanker vuln auth set-password` against a temp `--auth-file`) for the sign-in flow. The auth spec deliberately runs without either |
| Isolation | `workers: 1` because the suite mutates one database (feedback, proposals, scans) |
| Failures | trace + video + screenshot retained under `web/.e2e/artifacts` (git-ignored) |
| Projects | Chromium (full suite), Firefox and WebKit (workflow subset) |

A snapshot, not a copy: the scanner database runs in WAL mode, and a plain `cp`
silently loses the most recent commits (this cost the first improvement spec), so
the harness uses `VACUUM INTO` via Python's sqlite3 module. The deterministic
fixture includes a Thunderbird snap-transition finding (so improvement proposal
tests always have an approvable candidate) and a 101-finding host (so the 100-row
findings-page cap is exercised without a conditional skip).

Helper (`e2e/helpers.ts`) attaches `console`, `pageerror`, `response` and
`requestfailed` listeners and fails a test on any client-side error, any HTTP
≥ 400 (401 excluded — the auth spec provokes it), and any unhandled rejection.

## 2. Coverage

| Spec | What it proves |
|---|---|
| `smoke.spec.ts` | every route renders a level-1 heading with no console/network errors; sidebar navigation reaches every section; `aria-current`; unknown route is recoverable |
| `overview.spec.ts` | metrics equal `/api/overview`; severity legend numbers; priority list sorted by risk and links to the finding; coverage + limitations; improvement indicator; reload stability |
| `vulnerabilities.spec.ts` | table matches the API and is risk-sorted; severity/KEV filters + URL state; result-cap disclosure; `?q=` deep link; detail panel evidence/uncertainty/NVD link; feedback verification (supported *and* unsupported paths) and history persistence; confirm-without-rewrite |
| `assets.spec.ts` | inventory parity; search + filters; detail (packages disclosure, coverage, history); unknown asset error; long host names |
| `scans.spec.ts` | three-step flow; network blocked with a reason; **real scan** with server progress, report link, one job per submit; cancellation stops the scan and stores no report |
| `scan-selection.spec.ts` | Endpoint Scan target selector at **300 / 1,000 / 10,000 assets**: server pagination, filtering, sorting, cross-page quick selection, selection persistence, exact batch submission bodies, IP/severity/connectivity filters and an explicit target-load error state |
| Performance harnesses (Go; opt-in workloads) | `TestReadModelScale` (100–10k endpoints / 100k findings read SLO), `TestScanBatchAndTargetsScale` (100–10k durable batch queue/status/targets), `TestAgentFleetSteadyState` (10k check-in/claim), microbenchmarks for assessment/batch/status, and the SQLite query-plan/read-pool/index tests. Results: [CLANKER_BENCHMARK_RESULTS.md](../CLANKER_BENCHMARK_RESULTS.md). |
| `fix-verify.spec.ts` | Remediation summary cards/navigation; grouped plan review with guidance/preflight/dry-run/findings; Record external fix + queued rescan (never resolution); automatic verification receipt/proof; exceptions return to plan; direct legacy `/fix-verify` route; Team Queue moved to optional Administration (legacy `/remediation?tab=team` still renders optional surface) |
| `reports.spec.ts` | stored assessment list/report parity and all exports; patch coverage/urgent/attention/compliance reports; policy/OS/status filters; expandable details; persisted snapshot export confirmation; legacy assessment reports preserved |
| `qualification.spec.ts` | automated timed usability walkthrough: urgent updates <15s with four KPI cards, specific missing update in 2 transitions, deployment preview in 3 steps, failed/attention target drilldown; logs machine-readable metrics |
| `settings.spec.ts` | settings tabs and persistence via API; feed freshness honesty; agent section shows no fabricated commands; access tab; unknown tab fallback; patch automation policy defaults covered by Vitest |
| `modes.spec.ts` | network: authorisation gate, authorised loopback scan with scope recorded and distro builds never confirmed, expired scope rejected; software: document path scan, SBOM correlation, unsupported document rejected |
| `deployments.spec.ts` | Seeded 300-endpoint deployment history/older failure on page 2, grouped detail/attempts/receipts, truthful pause/cancel in-flight labels, pause before claim/resume fresh task, retry-only-failed independent window, mobile/themes/axe |
| `improvement.spec.ts` | quality metrics + sample caveats; proposal evidence/fixtures/audit trail; approve → deploy → rollback with backend confirmation; rejection requires a written reason |
| `ask.spec.ts` | grounded answers with citations, no privileged requests, improvement questions, Escape + focus return |
| `a11y.spec.ts` | axe (WCAG 2.2 AA tags) on all 12 pages + the finding panel, zero serious/critical; skip link; keyboard navigation; dialog focus trap; keyboard-operable filters; table headers + captions |
| `responsive.spec.ts` | 1920/1366/768/390/320 × pages (including Remediation): no page-level overflow, screenshots; sidebar ↔ mobile drawer; tables scroll internally; mobile dialog fits; dark mode |
| `auth.spec.ts` | token dialog on a fresh browser, rejected token is explained and cleared, correct token unlocks, API 401 without a token, token never rendered as text |

Managed patch platform validation is documented in
[docs/patch-management-platform-pilot.md](patch-management-platform-pilot.md)
and the final supported-lab-scope release gate in
[docs/patch-management-release-qualification-2026-12-26.md](patch-management-release-qualification-2026-12-26.md):
the repeatable supervised lab runbook, required native evidence commands,
supported/not-qualified platform matrix, release gate commands and evidence
validator (`scripts/validate-patch-pilot-evidence.py`). Fake-runner tests are
simulated logic evidence only; no live platform row is PASSED until executed on
an authorized disposable/snapshot-backed host.

Latest local results (2026-12-24, server `0.16.5`, agent `0.5.1`):

- **Go:** `go test -count=1 ./internal/vuln/... ./cmd/clanker-guard-agent` passed,
  including: `regex`/`remediate` acceptance scenario (80 findings → 77 verified,
  2 still present at a changed version, 1 inconclusive; 96.25% rate; partial
  classification; 80 receipts), incomplete-scope non-resolution, manual receipt,
  false-positive Edge 0-action/0-receipt regression, `patchplan` platform/version/
  supersedence tests, managed operation disabled-by-default/opt-in/approval/
  execution/verification/campaign-stop/cancel-retry-rollback tests, the new
  automation-first campaign-from-actions/policy tests (explicit failure on
  ineligible endpoint, scope skipping/reporting, policy save/validation, canary
  concurrency), hostname-change reporting/re-enrollment tests (header mismatch
  409, durable Fleet notice, matching-host clear, legacy report mismatch, agent
  terminal error/header test, watcher exit), retention protection for
  receipt-referenced reports, API contract/permission tests and the existing
  scanner/agent/fleet/improvement/ticketing suites.
- **Web unit tests:** **43 files / 195 tests passed** (`npx vitest run --maxWorkers=2`),
  including the Remediation plan/detail/apply/rescan/verification/exceptions/
  team-queue/managed-update tests, automation-first campaign creation from
  selected/scope actions, patch-policy settings, and embedded Ownership heading
  accessibility, and the Fleet hostname-change banner/badge/re-enroll guidance test; TypeScript lint and production build pass.
- **Playwright Chromium targeted validation:** `fix-verify.spec.ts` 3/3 and
  `settings.spec.ts` 7/7 passed; `a11y.spec.ts` 22/23 passed with the sole Team
  Queue duplicate-h1 failure fixed and verified by a targeted 1/1 pass.
- **Race and static gates:** targeted `go test -race` passed for `api` managed/
  Remediation/permission/contract tests; `go vet`, `gofmt -s`, TypeScript lint,
  production build, `scripts/check-docs-consistency.sh` and
  `scripts/deploy-docker4.test.sh` (8 checks including managed-execution opt-in)
  passed locally.
- **Performance harness (opt-in, measured):** `TestFixVerifyPlanScale` at
  300 / 1,000 / 10,000 endpoints (100,000 findings) passed its SLOs:
  10,000 endpoints → plan page p95 23.9 ms, filtered plan p95 245.5 ms, summary
  p95 88.5 ms; raw output in `docs/quality/performance/fix-verify-scale-final.txt`
  and [CLANKER_BENCHMARK_RESULTS.md](../CLANKER_BENCHMARK_RESULTS.md).
  Existing read-model/scan-batch/agent harnesses remain in
  `scripts/loadtest-read-model.sh` and now include the Fix Plan scale test.
- **Agent release:** agent 0.5.1 built/signed with the release key; all 18
  assets published at `v0.5.1`; local `sha256sum -c SHA256SUMS` and raw Ed25519
  signature verification passed; published `SHA256SUMS`, raw signature, both
  installer URLs, and `gh release view` assets returned 200/18. It adds
  `X-Guard-Hostname` reporting, `hostname-reporting` capability, terminal
  hostname-change guidance in the watcher, and status/health hostname warnings.
- **Managed execution live deployment (2026-12-24):** server `0.16.1` was
  deployed to docker4 with `--enable-managed-patch-execution` and release base
  `v0.5.0`; pre-upgrade backup was verified `0600` + `integrity_check ok`.
  `https://clanker.securenetworks.cloud/api/health` returned 200 with version
  `0.16.1`, `/api/ready` reported ready, `/login` returned 200, and unauthenticated
  `/api/agents` and `/api/patch/status` returned 401. Container environment
  confirmed `CLANKER_GUARD_ENABLE_MANAGED_PATCH_EXECUTION=1` and release base
  `v0.5.0`.
- **Fleet install UI:** the keep-available toggle and one-off `--no-service`
  install variant were removed from Fleet; install commands always add the
  background service so endpoints stay available.
- **Fleet opt-in:** all six enrolled endpoints — `debian13clanker`,
  `ubuntu2204clankertest`, `rocky9clanker`, `WIN-PH8JD1L5MM9` (Windows Server
  2019), `windows11clankertest` and `Windows11ClankerTestVuln` — report agent
  `0.5.0`, `managed_patching=true`, the same agent IDs, and fresh heartbeats. A
  pre-existing duplicate-h1 issue on Team Queue (FixVerify header + Ownership)
  was fixed by rendering the embedded Ownership heading as `h2`.
- **Not executed live:** no administrator-approved package/KB patch operation
  was executed against the production fleet during this rollout; adapter
  execution and full campaign/verification flows are covered by Go tests with a
  fake command runner and HTTP agents. The live server and endpoints are
  enabled and opted in, ready for an administrator-approved campaign.
- CI runs `go vet`, race detector, gosec, full Go tests, Windows PowerShell
  installer checks, frontend build/lint/tests, docs consistency, shell gates and
  the complete Chromium/Firefox/WebKit browser matrix.

## 3. Defects found and fixed

### B-001 — Export controls landed on a 401 JSON page (High)

- **Page:** Report detail, Reports list, "Download Markdown" after a scan.
- **Steps:** serve with `CLANKER_GUARD_TOKEN` set → open a report → click `json`.
- **Expected:** file downloads. **Actual:** navigated to
  `/api/reports/{id}/export?format=json` and rendered `{"error":"missing or invalid X-Guard-Token"}`.
- **Root cause:** exports were plain `<a href>`; browsers do not attach custom
  headers to link navigations, so the token was never sent. The API-level test
  passed because it sent the header itself.
- **Fix:** `downloadFile()`/`downloadReportExport()` in `src/lib/api.ts` fetch the
  export with the token, then save a Blob; the controls are buttons that report
  failures through a toast.
- **Files:** `src/lib/api.ts`, `src/pages/ReportView.tsx`, `src/pages/Reports.tsx`, `src/pages/NewScan.tsx`
- **Regression:** `reports.spec.ts` "export buttons download without leaving the app"
  (parses the downloaded JSON), "the reports list exports rows without navigating away".

### B-002 — Cancelling a scan did not stop it (High)

- **Page:** New scan / Scans.
- **Steps:** start a scan, press "Cancel scan", watch the server log.
- **Expected:** work stops, no report. **Actual:** the job row said `canceled`,
  but the scanner kept running and finished
  (`scan job finished … findings=0 incomplete=true`), and the goroutine tried to
  mark the job `completed`.
- **Root cause:** `scan.Run`/`assess.Engine` never checked `ctx.Err()`, and
  `FinishJob`/`UpdateJobProgress` wrote unconditionally, so a terminal state could
  be overwritten. A report stored after cancellation would have become the newest
  baseline for the host, making the dashboard under-report findings.
- **Fix:** cancellation checks before inventory, before assessment, between
  assessment stages and before persisting; terminal job states are final
  (`WHERE status='running'`); the API logs the cancellation reason.
- **Files:** `internal/vuln/scan/scan.go`, `internal/vuln/assess/engine.go`, `internal/vuln/intel/jobs.go`
- **Regression:** Go `TestRunAbortsWhenCancelled`,
  `TestCancelledScanStaysCancelled`, `TestFinishJobCannotReviveTerminalStates`;
  `scans.spec.ts` "a cancelled scan stops, stays cancelled and records no report".

### B-003 — Small text failed WCAG AA contrast (Serious, a11y)

- axe `color-contrast` on Settings/Overview/vulnerability panel:
  `--fg-subtle` was `#7c8798` → **3.63:1** on white, **3.29:1** on `surface-2`
  (needs 4.5:1).
- **Fix:** `#667080` (5.01:1 / 4.54:1) in light, `#8b97a8` (6.06:1 / 5.44:1) in dark.
- **Files:** `src/styles.css`

### B-004 — In-text links relied on colour alone (Serious, a11y)

- axe `link-in-text-block`: "Review proposals" etc. had 1.12:1 against
  surrounding muted text with underline only on hover.
- **Fix:** prose links are permanently underlined (`underline underline-offset-2`).
- **Files:** all pages/components with inline links.

### B-005 — Form labels were not associated with their controls (Serious, a11y)

- The `Field` component generates a label id, but call sites passed their own
  control id without `htmlFor`, so `getByLabel("Failure threshold")` failed and
  screen readers announced no label.
- **Fix:** explicit `htmlFor` at every `Field` usage.
- **Files:** `src/pages/Settings.tsx`, `src/pages/NewScan.tsx`

### B-006 — Focus was lost when a dialog closed (Medium, a11y)

- After Escape, `document.activeElement` was `<body>`; WCAG 2.4.3 focus order.
- **Fix:** `Drawer`/`Modal` remember the opener and restore focus in
  `onCloseAutoFocus`.
- **Files:** `src/components/ui/Dialog.tsx`
- **Regression:** `a11y.spec.ts` "dialogs trap focus, close on Escape and restore focus".

### B-007 — An unknown Settings tab rendered a blank page (Medium)

- `/settings?tab=nonsense` showed nothing: Radix Tabs had no matching value.
- **Fix:** validate the tab against the known list and fall back to `general`.
- **Regression:** `settings.spec.ts` "unknown tab value falls back to general settings".

### B-008 — Rejecting a proposal used `window.prompt` (Medium)

- Unstyled, blocking, not keyboard/AT friendly, and cancellable into an invalid state.
- **Fix:** a Radix dialog with a required reason; the confirm button stays disabled
  until text is entered; the reason is stored and shown by the API.
- **Files:** `src/pages/Improvement.tsx`
- **Regression:** `improvement.spec.ts` "rejection requires a written reason".

### B-009 — Horizontal overflow at 320 px (Medium, responsive)

- Overview scrolled to 363 px, New scan to 358 px in a 320 px viewport.
- **Root cause:** `className="grid gap-3 sm:grid-cols-2"` has no base column
  definition, so the implicit column is sized `max-content`; the scan-type stepper
  did not wrap.
- **Fix:** explicit `grid-cols-1` on every responsive grid; `flex-wrap` on the stepper.
- **Regression:** `responsive.spec.ts` across five viewports (37 assertions).

### B-010 — "Not proof of security" was missing outside empty states (Low, content)

- Overview and Report detail only said so when there were no findings.
- **Fix:** a permanent statement on the Overview coverage card and the report summary.
- **Regression:** `overview.spec.ts`, `reports.spec.ts`.

### B-011 — A rejected token lost its explanation (Low, UX)

- The "stored token was rejected" message was immediately overwritten by
  follow-up 401s from unauthenticated retries, leaving "requires an API token".
- **Fix:** the rejection reason is sticky until a successful unlock.
- **Regression:** `auth.spec.ts` "the token dialog appears and rejects a wrong token".

### B-013 — Three competing "New Scan" buttons and broken identifier wrapping (Low, visual)

- The sidebar, the top bar and the Overview header all showed a primary
  "New Scan" action on desktop; CVE identifiers hyphen-wrapped mid-string in the
  findings table (`CVE-2023-` / `48795`); the applicability chip rendered
  `validated_behavior` raw.
- **Fix:** one primary action per breakpoint (sidebar ≥ lg, top bar below it);
  the Overview header keeps only its contextual "Review findings"; CVE cells and
  relative times are `whitespace-nowrap`; the chip uses the shared label map.
- **Files:** `src/components/AppShell.tsx`, `src/pages/Overview.tsx`,
  `src/pages/Vulnerabilities.tsx`, `src/pages/AssetDetail.tsx`

### B-014 — "1 finding(s)" copy (Low, content)

- Pluralisation was hand-written in three places (`finding(s)`, `improvement(s)`).
- **Fix:** shared `pluralize()` helper in the UI and proper plural in the Go
  quality note.
- **Files:** `src/lib/format.ts` consumers, `internal/vuln/improve/quality.go`

### B-012 — Test harness dropped recent database commits (Medium, harness)

- Copying `intel.db` without its `-wal` file silently lost feedback, proposals and
  deployed rules, which made improvement tests skip.
- **Fix:** `VACUUM INTO` snapshot. Not an application defect, recorded because it
  would have hidden real regressions.

### Fixed in the previous pass, confirmed by this suite

Empty JSON arrays (`null`) crashing the Overview, and the token gate closing
itself — both now covered by `null-safety.spec`/unit fixtures and `auth.spec.ts`.

## 4. Not covered (stated, not implied)

- Real screen readers (NVDA/JAWS/VoiceOver) and switch access; axe covers roughly
  a third of WCAG criteria.
- Real mobile devices, touch gestures, and OS-level text scaling.
- Visual-regression baselines: screenshots are captured per viewport for review,
  but there is no committed pixel baseline yet (deliberately — no auto-accepting).
- Load/performance budgets (1,888 packages, 713 findings) and long-run memory.
- Email/PDF reporting, SSO, and multi-user concurrency (single-operator app).

## 5. Adding a test

0. Password sign-in has no Playwright spec yet; it is covered by Go tests
   (`internal/vuln/auth`, `internal/vuln/api/auth_test.go`: cookie hardening,
   expiry, CSRF, rate limit, restart survival) and jsdom tests
   (`web/src/test/login.test.tsx`). Verify a real deployment by hand:

   ```bash
   clanker vuln auth set-password --generate     # note the printed password
   CLANKER_GUARD_TOKEN=... clanker vuln serve --listen 0.0.0.0:8787 --web-dir web/dist
   # open http://<host>:8787/ → redirected to /login → sign in → reload stays signed in
   # DevTools → Application → Cookies: guard_session is HttpOnly + SameSite=Strict
   # wrong password 10× → 429 with Retry-After; `clanker vuln auth set-password`
   # again → restart → the old browser session is rejected (key rotated)
   ```

1. Put UI specs in `web/e2e/*.spec.ts` (vitest only collects `src/**/*.test.tsx`).
2. Use `trackIssues(page)` + `expectNoIssues(issues)` in every navigation test.
3. Assert against the API with `apiGet()` rather than hard-coded numbers.
4. Prefer role-based locators (`getByRole`, `getByLabel`) over CSS.
5. If a test mutates state, provision what it needs through the API (see
   `ensurePendingProposal`) instead of depending on fixture ordering.
6. Use a per-project unique marker (e.g. `testInfo.project.name`) for records you
   then look up by text: runs share one database, so a second browser project sees
   the first one's reviews and a strict locator will match twice.
7. Wait for the response you expect (`page.waitForResponse`) when a click triggers
   a refetch; asserting against the previous render is the main source of
   cross-browser flakiness in this suite.
