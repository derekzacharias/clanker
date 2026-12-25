# Reusable review-and-deploy wizard (Prompt 24)

## What it is

One shared wizard replaces the separate Fix Plan request/campaign modals and
connects the Updates and Endpoints workspaces to the immutable deployment
preview API from Prompt 23. It is a review workflow, not a second execution
engine: the browser never builds an execution manifest, and nothing is queued
until an authorized administrator confirms the exact server-returned manifest.

The wizard is a wide, accessible dialog (`web/src/components/DeploymentWizard.tsx`)
rendered over the workspace that opened it, so closing it restores focus to the
trigger and preserves the URL selection on the page behind it. A shared preview
has a dedicated route: `/deployments/review?preview=<PVW-...>`.

## Entry points

- **Updates** (`/updates`): selecting updates or "all matching" and choosing
  `Review & deploy` opens the wizard with the exact update selection/filter
  preserved in the URL. The detail drawer's `Review & deploy` opens the same
  wizard for that single update. In the wizard, step 1 lets the user narrow the
  endpoint side (all endpoints or endpoint filters: search, OS, connectivity,
  freshness, patch status, lifecycle).
- **Endpoints** (`/endpoints`): selecting endpoints or all matching and choosing
  `Deploy` opens the same wizard with the endpoint selection/filter preserved.
  In step 1, the user chooses the update side (all offered updates or update
  filters: search, severity, platform).
- **Remediation / Fix Plan** (`/remediation`, legacy `/fix-verify`): the managed
  `Review & deploy` action on a ready row looks up the exact current offered
  update for that asset (via the endpoint update read API) and opens the same
  wizard with that update and endpoint fixed. If there is no current offered
  update match, the UI explains why and creates nothing; manual `Review & commands`
  and `Record external fix` remain the secondary paths. The old direct Fix Plan
  `Patch with agent` and automation campaign modals were removed from Fix Plan.
  Historical/legacy operation approval/retry/rollback controls remain in the
  Verification tab for finding-derived compatibility.
- **Shared preview** (`/deployments/review?preview=...`): loads the immutable
  preview via `GET /api/patch/deployments/previews/{id}` and jumps to review.
  A non-administrator sees `Request approval` and can copy the read-only link;
  an administrator sees `Approve deployment`. Shared previews hide Back so they
  cannot silently turn into a new broad-scope manifest.

## Three steps

1. **Confirm updates and endpoints.** Shows explicit-selection vs all-matching
   mode, current matching counts from the API, exclusions, and editable filters
   for the configurable side. `Continue to schedule` is disabled with a visible
   reason when nothing matches or the selection is empty.
2. **Schedule and reboot.** Includes name, `Run now` (a bounded window from the
   approval time for the chosen duration) or `Schedule for later` in the
   browser's local timezone (`datetime-local`), with the local timezone and UTC
   start shown. Reboot defaults to the saved policy (`manual` is safest);
   choosing `automatic` shows an explicit warning that an endpoint may restart
   inside the window. Advanced canary endpoints, max concurrency and
   stop-on-failure live behind the `Advanced canary and concurrency` disclosure,
   with the current values always summarized in the disclosure header. The
   missed-window and expiry rules are visible text, not hidden in a tooltip.
   `Preview deployment` calls `POST /api/patch/deployments/preview` with the
   selected scope, explicit UTC window, reboot policy, concurrency, canary count,
   stop-on-failure and name. No jobs exist before this call and the call itself
   creates none.
3. **Review the read-only server preview.** Renders the returned manifest only:
   no client-side reconstruction. It shows exact update/target versions, installed
   baselines, architecture, platform/manager, restart and reboot-pending impact,
   links/CVEs (with explicit no-CVE labels), per-target warnings, paginated
   eligible targets, paginated exclusions with human reason labels and detail,
   exclusion-reason counts, canary hosts/shortfall, batch plan, policy revision,
   manifest digest/snapshot versions, preview expiry, local and UTC schedule,
   dependency/removal warning text, and an explicit rollback-risk statement.
   A single final action is shown: `Approve deployment` for an administrator or
   `Request approval` for an operator/viewer. The latter copies the read-only
   shared preview link and creates no operations or tasks.

Step labels remain visible; Back is editable on steps 2 and 3 and retains the
configuration. Cancel, Back and Escape never create work. At step 3, stale or
changed confirmation responses (`409 preview_stale`) show the server diff
(changes, added/removed/changed targets, added/removed exclusions, policy/
requester/snapshot/schedule/canary flags), disable confirmation, and offer
`Create fresh preview` (plus `Edit schedule` where available). Expired previews,
schedule expiry, kill switch, digest mismatch, already-confirmed previews and
other blockers disable the final action with a visible reason. Preview/network
failures retain the configuration; `Retry approval` resends the same immutable
manifest digest and window so the server's idempotent confirmation returns the
one existing deployment if the first response was lost. Double-clicking the
approve button is guarded by both a component ref and the server's atomic
confirmation reservation, so only one authorized deployment is created.

After successful confirmation the wizard navigates to the current compatible
history view, `/remediation?tab=verification` (managed deployments appear in its
Verification tab until Prompt 25 adds the dedicated Deployments workspace).

## Roles, kill switch and safety

- `api.accessMe()` determines the final action. Viewers and operators can still
  create and inspect a read-only preview and request approval, but cannot
  confirm; administrators see `Approve deployment`. The server enforces the same
  administrator permission and role/requester revalidation from Prompt 23.
- `api.patchStatus()` is checked on open: when managed execution is disabled the
  wizard explains that preview is read-only and confirmation is blocked; the
  server kill switch remains authoritative on confirm. If no endpoint is
  capability-ready, a visible notice explains that exclusions will show the
  endpoint reasons.
- Endpoint opt-in, capability, update freshness, disposition, no-CVE update
  validity, concurrency/canary behavior and maintenance-window enforcement all
  remain server-side. The wizard has no shell, command or URL input and cannot
  create a deployment manifest locally.
- The server-side fixes and legacy fail-closed gates from Prompt 23 are
  unchanged; this work package added no Go production code.

## Accessibility and responsive behavior

- Built with Radix Dialog semantics: focus trap, Escape close, overlay, focus
  restoration to the opener, labelled title/description, scrollable body and
  sticky action footer. Step changes move focus to the new step heading; form
  and API failures use `role="alert"` and receive focus.
- Disabled final actions carry a visible reason through `aria-describedby`.
- Step indicator uses `aria-current="step"`; cards/tables use semantic headings,
  captions and scroll containers so mobile widths do not overflow the page.
- Verified in Chromium at 390×844 inside the wizard for overflow, keyboard
  focus containment and focus restoration; light and dark themes have no
  serious/critical axe findings.

## Test setup and evidence

`web/e2e/start-server.sh` now passes `--enable-managed-patch-execution` for the
disposable test servers so the real preview/confirm API can be exercised in
browser tests; this does not change production defaults or deployment config.

Playwright tests create disposable fake endpoints via the real enrollment/check-in
and update-report APIs with a unique package identity per test/project, so the
300-endpoint fixture and prior runs never collide. No real package is installed.

Commands run:

- `cd web && npm run lint` — passed (`tsc --noEmit` + lint script).
- `cd web && npm run build` — passed.
- `cd web && npx vitest run --maxWorkers=2` — 46 files / 214 tests passed.
  New `src/test/deployment-wizard.test.tsx` covers the three steps, exact
  targets/exclusions/UTC/reboot review, Back configuration retention, cancel
  creating no jobs, preview failure retry, confirm network failure retry,
  stale-diff fresh-preview flow, operator `Request approval` without confirm,
  shared preview confirmation using the server digest, and Escape/overlay focus
  restoration.
- Playwright Chromium:
  - `deployment-wizard.spec.ts` — 2 passed: Updates start with 300-endpoint fixture
    + fake fleet, exact target/exclusion/UTC/reboot review, light axe, double-click
    one confirmation and one campaign with two operations; Endpoints start with
    all-matching selection, update filter/Back retention, exclusion reasons,
    dark-theme axe, mobile overflow/focus trap, Escape focus restoration and
    no jobs from cancel/preview.
  - `roles.spec.ts` — 2 passed including password-mode operator preview with
    `Request approval` (zero operations), copied shared link, and administrator
    shared-preview confirmation creating one operation.
  - `updates.spec.ts`, `endpoints-workspace.spec.ts`, `fix-verify.spec.ts` —
    passed (including direct legacy `/fix-verify` route and existing manual/
    external receipt flow).
  - `responsive.spec.ts`, `a11y.spec.ts`, `smoke.spec.ts` — 88 passed on Chromium.
- `bash scripts/check-docs-consistency.sh` — passed after documentation update.

Environment limits: Firefox and WebKit browser binaries were not run locally
(Chromium is the installed browser); the specs avoid browser-specific logic and
use per-project unique identities for future cross-browser CI. Native live
platform patching/rollback remains BLOCKED pending Prompt 14 disposable hosts;
all patching evidence here is fake-agent/API simulated. The Prompt 22 15-second
human usability trial remains not run and is not claimed by this work package.

## Limitations and next work

- Fixed snapshot/API behavior is Prompt 23; the wizard intentionally does not
  cache previews in local storage or generate manifests offline.
- Deployments still route to the Verification tab until Prompt 25 introduces the
  dedicated Deployments workspace/navigation; recurrence/rings are Prompts 27–28
  and persistent groups are Prompt 26.
- Update dispositions remain independent of deployment authorization; the
  wizard shows server-eligible targets and never treats an approval/hold
  disposition alone as permission to run.
