# Deployments workspace and patch-first navigation (Prompt 25)

## What changed

Patch management now has its own primary workspace instead of hiding managed
deployments under Verification. The primary navigation is six destinations plus
Administration: **Dashboard**, **Endpoints**, **Updates**, **Deployments**,
**Policies**, **Reports**, with **Administration** in the secondary group.
Routine patching works with AI, GitHub/GitLab, ticketing and Ask Guard disabled.

Legacy URLs remain reachable and map to the relevant primary item:
`/assets`, `/assets/:host`, `/fleet` (Endpoints), `/scans` (Reports active),
`/deployments/:id` (Deployments detail), `/remediation`, `/remediation?tab=*`,
`/fix-verify`, `/ownership` (legacy Verification/Team Queue secondary surfaces),
`/vulnerabilities`, `/reports/:id`, and query parameters on existing pages.
`/reports` now renders the Reports workspace directly; scan history remains at
`/scans` and via links from Endpoints and Reports.

## Deployments workspace

### List

`GET /api/patch/campaigns` now supports `scope=active|scheduled|history` in
addition to `state`, `q`, `cursor` and `limit`, and returns true filtered
`total`, `state_counts`, `scope_counts` (active/scheduled/history across the
current search/state filters) and per-campaign summary counts:

- `total_operations`, `total_endpoints`
- `active_operations`, `pending_operations` (approved/queued/awaiting)
- `running_operations`, `verified_operations`, `failed_operations`
- `reboot_required_operations`, `needs_reconciliation_operations`
- `next_event_at` (scheduled/window start or earliest pending operation event)

Active includes `deploying`, `paused` and started `approved` campaigns;
Scheduled holds approved campaigns whose scheduled/start time is in the future
and whose window has not ended; History holds `completed`, `stopped` and
`canceled` campaigns. Invalid scope returns `400 invalid_scope`.

The `/deployments` page renders Active / Scheduled / History tabs with server
totals, search and state filters stored in the URL, cursor pagination and
selection-preserving detail navigation. Each row shows name, truthful state,
target count (operations + endpoint count), verified total, failed count, reboot
count and next event. Counts are buttons that drill into the filtered detail
view (`?campaign=<id>&op_state=<state>`), so an older failure on a later page
remains findable and clickable.

`useLiveData` refreshes the list/detail every 5 seconds, aborts the in-flight
request on dependency change/unmount, pauses polling while the tab is hidden and
backs off exponentially (5s → 10s → 20s → 30s cap) on refresh errors while
keeping the last loaded data visible with an explicit failure banner and manual
retry. Filters, pagination cursor and operation selection live in the URL.

### Detail

The detail view fetches the campaign plus every paginated operation page for the
campaign (no silent 500-row truncation), groups operations by endpoint (host and
agent ID) and sorts updates within each endpoint. Each operation shows explicit
attempt state, attempt number, expected time window, blocked reason/note,
batch/canary progress, truthful ring note (“No rollout ring assigned — rollout
rings arrive in Prompt 28”), restart requirement/reboot-pending report, result
health/before-after values and an operation drawer with:

- immutable attempt history from `GET /api/patch/operations/{id}/attempts`
  (attempt window, approval, change outcome, boot/notice fields)
- result health/evidence and overrun status
- immutable verification receipt links (matching action/asset receipts from
  `GET /api/fix-verify/receipts` and `GET /api/fix-verify/receipts/{id}`),
  including a receipt detail modal and `Open in Verification` link

State labels are deliberately truthful: a paused/canceled/stopped campaign with
a running installer displays `paused · 1 installer still running` (or `canceled ·
1 installer finishing safely`), never a misleading plain “stopped”. An explicit
banner explains that pause/cancel stops new starts while the native installer
already running finishes and records evidence.

### Server-enforced controls

New administrator routes:

- `POST /api/patch/campaigns/{id}/pause` — allowed from `approved`/`deploying`;
  atomically marks campaign `paused`, returns not-yet-started queued operations
  to `approved`, marks their queued unclaimed tasks failed (releasing them so
  the endpoint cannot claim them), and leaves `running` installers untouched.
  `running_operations` stays visible.
- `POST /api/patch/campaigns/{id}/resume` — allowed only from `paused`, requires
  the managed-execution kill switch enabled and `now < window_end`; expired
  windows return `409 campaign_window_expired` without changing state. Resume
  sets the campaign back to approved and immediately runs the queue; queued
  operations from the paused batch receive fresh claimable tasks; paused
  campaigns are skipped by the scheduler and denied at claim (`AuthorizeClaim` /
  `validateAttemptCampaignTx`).
- `POST /api/patch/campaigns/{id}/cancel` — allowed from `approved`,
  `deploying` or `paused`; atomically sets `canceled`, cancels every
  approved/queued operation that has not started (failing their queued tasks),
  and leaves running installers untouched so they can finish safely and record
  their result. Repeating cancel is idempotent.

Retry of failed devices uses the existing independent-attempt endpoint
`POST /api/patch/operations/{id}/retry` with a fresh window, reboot policy and
optional `reason` (stored in the attempt/campaign note and audit). The UI allows
selecting only failed/canceled operations; the retry modal previews the selected
devices and new local/UTC window, then calls retry for just that subset. Other
successful/verification-pending operations are untouched. Needs-reconciliation
or uncertain outcomes remain blocked by the server. Retry of a manifest-bound
operation must end inside the original manifest authorization expiry; otherwise
a fresh deployment preview is required. Rollback uses the existing Prompt 07
endpoint with an administrator reason (`POST /api/patch/operations/{id}/rollback`,
body `reason`); rollback eligibility is shown in the draw and the server remains
authoritative (requires changed/supported/healthy outcome, no later intervening
change, no existing rollback chain).

Statuses: no new schema migration was required for control columns; `paused`
is an additive campaign state value and summary fields are computed on read.

## Policies and Reports

- **Policies** (`/policies`) surfaces the existing persisted patch defaults
  (`GET/PUT /api/patch/policy`) with a clear statement that they only pre-fill
  one-off deployments: no recurring schedule, automatic dispatch or rollout ring
  is created until Prompt 27. Non-administrators can read policies but controls
  are disabled with a role explanation. `/settings?tab=patch` redirects to
  `/policies`.
- **Reports** (`/reports`) is the primary Reports page using existing stored
  assessment reports. It explicitly labels them as vulnerability assessment
  reports, not deployment proof or compliance attestations, and links to
  assessment history (`/scans`), Deployments and Verification receipts.
  `/reports/:id` detail is unchanged.

## Administration and optional features

Administration now has General, Intelligence, **Advanced & optional**, Access
and Audit tabs. Legacy URLs `?tab=integrations|ai|automation|improvement|team`
continue to open the matching section inside Advanced & optional. Sections are:
Ask Guard, Team Queue & ownership (owns `Ownership` embedded and links the
legacy `/remediation?tab=team` view), Ticketing integrations (GitHub/GitLab),
AI & Models, Issue automation, Continuous improvement, and Legacy operational
pages (links to Scans, Findings, Remediation, Verification, Fleet, Assets,
Fix/Verify and Ownership).

Optional defaults for new installs remain off; existing configured integrations,
secrets, routes and audit history are untouched. `automation.DefaultConfig` now
sets `UseAI: false` for new installs (existing saved configs are preserved).
GitHub/GitLab ticketing and AI remain explicit opt-ins, and Ask Guard moved out
of the top bar into Administration → Advanced & optional. Team Queue is no
longer a primary Remediation tab; its legacy URL and `/ownership` still render
the optional queue with a pointer to the canonical Administration location.

## Tests and verification evidence

- Go: new `TestDeploymentCampaignPauseResumeCancelInFlightAndRetrySubset`
  covers pause before start / queued task release, resume inside window, pause
  with in-flight installer + result landing, pause preventing next batch,
  resume starting next batch, failed-batch stop with later batches canceled,
  retry only failed operation with fresh window/reason and successes untouched,
  cancel during in-flight installer with running result accepted + reboot_required
  summary, expired resume rejection, missed-window transition, scope filters,
  true totals and `scope_counts`. New permission route checks added. Also
  `DefaultConfig` optional-AI default test. Ran `go vet ./...` and full
  `go test -count=1 ./internal/vuln/... ./cmd/clanker-guard-agent` (passed).
- Frontend: `npm run lint`, `npm run build`, full `npx vitest run --maxWorkers=2`
  (49 files / 223 tests) and new Deployments/navigation/Policies+Reports tests
  (list tabs/true totals/cursor/filters, grouped detail/attempts/receipt modal/
  rollback reason, retry-subset modal, pause/resume/cancel running labels,
  viewer read-only, live refresh backoff/abort, primary nav + legacy active
  mapping, policy limits/admin edit, reports truthful labeling).
- Playwright Chromium:
  - new `deployments.spec.ts` (2 tests): seeded 300-endpoint/29-archive fixture
    history older failure on page 2, detail grouping/batch/ring/receipt modal,
    pause/resume/cancel with truthful running labels, light/dark axe and mobile
    overflow; real API setup with fake endpoints for pause-before-claim,
    resume-new-task, successful device untouched at verification_pending and
    retry-only-failed with independent window/attempt 2.
  - updated `deployment-wizard.spec.ts` and `roles.spec.ts` to route to the new
    Deployments view and verify operator cannot see deployment mutation controls.
  - `smoke.spec.ts`, `settings.spec.ts`, `ask.spec.ts`, `ticketing.spec.ts`,
    `improvement.spec.ts`, `p2-state.spec.ts`, `a11y.spec.ts` (30 tests),
    `responsive.spec.ts` (49 tests) passed on Chromium.
  - Fixture now seeds realistic deployments across all 300 fixture endpoints
    and one immutable receipt.

Limitations: Chromium only locally (Firefox/WebKit binaries not run); live
platform patching/rollback remains BLOCKED pending Prompt 14 disposable hosts;
all Playwright/agent evidence is fake/simulated. Recurring policies/rings are
still Prompt 27/28; group scope remains Prompt 26. No GitHub issues were closed
based on this work package alone.

## Next

Prompt 26 (persistent endpoint groups) can now reuse the scope filters,
deployment `group` placeholder and Policies defaults.
