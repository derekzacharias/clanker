# Updates workspace and scoped update disposition

This document records the Prompt 20 work package (tracker #38, central Updates
workspace and scoped update disposition; prerequisites Prompts 15-19). It adds
the first update-centric operator workspace at `/updates` and the persisted
update disposition model/API. Deployment authorization, preview/confirmation
and campaign creation remain Prompts 23-24; existing Findings, Remediation and
Exceptions views are retained and linked.

## Backend: update disposition model and API

### Persistence and identity

`internal/vuln/updates/dispositions.go` adds the additive
`update_dispositions` table (`New` creates it idempotently; no destructive
migration) and an `updates.Store` API:

- A disposition is bound to `identity_key` (the stable update identity from
  Prompt 15: provider/platform/update identity/revision/package/architecture/
  KB/target version/target build). A changed target revision is a different
  identity and never inherits an earlier approval/hold/decline.
- Scopes: `global`, `platform` and `endpoint` (canonical endpoint ID). `group`
  is explicitly rejected with `group_scope_unavailable` until Prompt 26; no
  fabricated group data is accepted. Platform scope must equal the update's
  platform; endpoint scope must identify a canonical endpoint currently
  affected by the update (validated through Prompt 19's canonical records).
- State: `pending`, `approved`, `held`, `declined`; `held` and `declined`
  require a non-empty reason. Stored fields: state, reason, actor, server-derived
  `policy_revision` (hash of current patch policy + remediation SLA policy),
  optional `review_at` and `expires_at`, version, created/updated timestamps.
- Effective state: when `expires_at` or `review_at` passes, the record remains
  stored (raw state visible) but its `effective_state`/summary state becomes
  `pending` with `expired_reason` (`expired` or `review_due`). Stale decisions
  never remain effective or authorize anything.
- Duplicate mutation: repeating an identical scope/state/reason/policy/time
  mutation returns the existing row with `unchanged: true` and does not bump
  version or add audit noise. A differing mutation increments `version`; an
  optional `expected_version` mismatch returns `409 disposition_conflict`.
- Summary resolution: global < platform < endpoint-specific (most specific and
  most recently updated wins). Endpoint-scoped decisions that do not resolve
  uniformly across all affected endpoints are reported as `mixed`, never
  overstated as a single update-wide state. Detail responses resolve the
  effective disposition for each endpoint observation.
- **No execution side effect:** disposition writes never call patchops/fleet
  queue functions and never create a patch operation, campaign or endpoint
  task. Responses state `tasks_created: 0` and
  `approval_is_not_deployment_authorization: true`. Risk acceptance of CVEs
  remains in Remediation exceptions and is a separate mechanism.

### Routes and behavior

- `PUT /api/updates/{id}/disposition` (PermAdmin, existing administrator write
  baseline): creates/updates one scoped disposition. Returns disposition,
  created/unchanged, `tasks_created: 0`. Audit action `update.disposition`
  records stable state/scope/raw state/version/policy revision and reason
  (truncated) only for created/changed decisions. Actor comes from the
  authenticated session; operator/viewer are refused (403).
- `GET /api/update-dispositions/{id}` (PermRead): stored records for the exact
  identity plus summary.
- `POST /api/updates/dispositions/bulk` (PermAdmin): one action bar request for
  `explicit_ids` (unique IDs, duplicates rejected) or `all_matching` with
  workbench criteria plus explicit `exclude_ids`. Explicit unknown IDs return
  404 `update_not_found` with `unknown_ids`; zero matches return 400
  `empty_selection`; all targets are scope/input validated before any mutation
  (`400 bulk_validation_failed` with per-update errors leaves state unchanged).
  Results report created/updated/unchanged counts and `tasks_created: 0`; each
  changed target is audited once. Identical repeated bulk mutation is
  idempotent.
- `GET /api/updates` (PermRead): remains backward compatible but now serves the
  workbench read model. Existing base filters (`q`, `os`, `platform`, `vendor`,
  `classification`, `severity`, `source`, `group`, `state`, `source_status`)
  are preserved; `q` also searches affected endpoint hosts/agent IDs. New
  filters: `critical_kev`, `kev`, `overdue`, `reboot_required`, `has_cves`,
  `disposition` (`pending`/`pending_approval`, `approved`, `held`, `declined`,
  `mixed`, `any`), `kind` (`os`/`app`), plus server-side `sort` (`risk` default
  risk-first: KEV, severity, overdue, affected endpoint count, published date,
  then deterministic ID; also `severity`, `endpoints`, `published`, `title`,
  `updated`, `update_id`) and `order`. Default remains offered-only missing
  updates.
  Each item includes server-derived fields: `kev`/`kev_cves` (from the synced
  KEV catalog), `deadline`/`overdue` (earliest actual open remediation due date
  for matching CVEs and affected hosts; absent data stays omitted), 
  `expected_restart` (from observed candidates), `kind`, `disposition` summary.
  No KEV flag or deadline is fabricated. Counts cover the full filtered set
  independent of pagination and include legacy fields plus `kev`, `critical`,
  `overdue`, `reboot_required`, `with_cves`, `non_security`,
  `pending_approval`, `approved`, `held`, `declined`, `mixed`,
  `critical_or_kev`, and maps by disposition/platform/vendor/classification/kind.
  CVE-less/non-security updates remain visible with explicit unknown severity.
- `GET /api/updates/{id}` (PermRead): additive detail enrichment includes
  KEV/deadline/disposition fields, all endpoint observations with effective
  per-endpoint disposition and eligibility reason, `sources` freshness rows and
  `dispositions` records; `item` alias remains for compatibility.

## Frontend: Updates workspace

`web/src/pages/Updates.tsx` (route `/updates`, primary navigation entry
"Updates") reuses the existing design system components (PageHeader, Card,
Table/TableWrap, Badge, Drawer, Modal, Field/Input/Select, Button, Collapsible,
EmptyState/LoadingBlock/ErrorState, Toast, semantic tokens) and existing
library-free router/URL state; no new visual library or hardcoded colours.

- Compact default table columns: selection checkbox, Update/title + target/kind,
  OS/vendor, severity (text + icon + semantic colour), affected endpoints count
  with eligible breakdown/stale-evidence warning, approval/disposition badge
  (pending/approved/held/declined/mixed + expired/review-due note), published
  date (explicit "Not reported" when absent) and restart indicator. Optional
  columns via URL `cols` expose CVE/KEV (grouped CVEs, KEV suffix), deadline
  (or "No deadline") and source. Search (`q`), quick filters (Critical/KEV,
  Overdue, Pending approval, Approved, Held), OS/application type, sort,
  advanced filters (platform, severity, state, source, vendor, classification),
  pagination, optional columns, selection and open detail all persist in the URL
  and survive reload. All counts/filters come from the API.
- Detail drawer (opened by URL `upd_open`, keyboard accessible, Escape closes
  and restores focus): disposition/health badges, candidate/source/freshness
  table, disposition records and per-endpoint states, CVE associations with KEV,
  deadline, reboot impact, affected endpoints table with installed → offered
  versions, evidence status, eligible/ineligible reason (explicit unknown never
  eligible), per-endpoint disposition, and collapsed "Technical details" fallback
  (no raw commands; no raw IDs in default table/primary views). Large endpoint
  lists (e.g. 300 endpoints) disclose "Showing 100 of 300 endpoints" and provide
  a "Show all N endpoints" control instead of silently truncating.
- Bulk selection: page checkbox / individual checkboxes use explicit unique ID
  sets in URL; "Select all N matching" switches to all-matching mode with
  `upd_all=1`; unchecking adds `upd_ex` exclusions; selection count and
  exclusions are shown in a status banner and a single sticky action bar
  (Review & deploy, Approve, Hold, Decline, Clear). Selection state, page and
  filters survive reload. Filter changes reset selection to avoid applying a
  disposition to a different population.
- Review & deploy is intentionally disabled with a visible, associated reason
  (`aria-describedby`): preview/confirmation is not implemented until Prompts
  23-24; approval here records a disposition only and never creates a campaign,
  operation or endpoint task. Approve/Hold/Decline open one dialog with scope
  (global / platform / affected endpoint selector using Prompt 19 canonical
  endpoints), reason, optional review date and expiry date; hold/decline
  require reason client-side and server-side. Errors are shown in the dialog;
  success toast states no deployment task was created and refreshes list/detail.
  Non-admin users see read-only controls and an explicit administrator-required
  notice (server enforces admin permission).
- Related views: Findings, Findings needing investigation, Manual remediation
  and Risk exceptions links keep non-patchable findings and CVE acceptance
  separate and existing `/vulnerabilities`/`/remediation` routes untouched.
  Explicit copy states that update disposition is separate from accepting CVE
  risk, and risk exceptions remain in Remediation.
- States: loading, list error with retry, refresh error with retry, no updates
  ever reported (unknown evidence never clean), filtered-to-nothing with clear
  action, empty detail/source/observation states, stale/partial/unknown evidence
  badges and expired/mixed disposition notices are distinct.

## Tests and verification

- `internal/vuln/api/update_dispositions_test.go`: admin/operator/viewer role
  checks, approve/hold/decline/pending, required reason, duplicate idempotency,
  expected_version conflict, scope validation (global/platform mismatch/group
  deferred/invalid/unknown/unaffected endpoint), endpoint-scoped mixed vs
  uniform resolution, changed revision non-inheritance, review-due and expiry
  effective pending, audit trail and zero `agent_tasks`/`patch_operations`,
  bulk explicit/all-matching/exclusions/duplicate/empty/unknown/validation
  atomicity, 300-endpoint grouping/search/detail, KEV/deadline/overdue/risk-first
  sort/counts, CVE-less visibility. Tests use temporary SQLite stores.
- `web/src/test/updates-workbench.test.tsx`: 300-endpoint grouping, CVE-less
  visibility, optional columns/quick filter API calls/URL, select-all across
  pages/reload/exclusion/bulk request body/no-task toast, detail drawer
  eligible/stale/unknown/excluded reasons and CVE/reboot/technical fallback,
  scoped hold request body, viewer read-only/disabled controls, filtered empty
  state and error retry, dark theme render.
- `web/e2e/updates.spec.ts` (deterministic fixture seeded in
  `web/e2e/fixture/main.go` with a 300-endpoint openssl KEV update with two
  grouped CVEs, curl CVE-less non-security update with stale endpoint, overdue
  bash update, unknown-evidence update and 26 extra updates for a second page):
  Playwright Chromium covers optional columns, CVE-less unknown severity, search
  by host/reload, quick filter/reload, keyboard-open detail + Escape focus,
  300 endpoints disclosure/show-all, stale/unknown ineligible reasons,
  related-view links, both themes with axe scans, no raw commands; select-all
  across pages/reload/exclusion/bulk approve persistence/no tasks; scoped hold
  persistence/reload. `web/e2e/a11y.spec.ts` adds `/updates` to the automated
  serious/critical axe page set (24 tests passed on Chromium; Firefox/WebKit
  are not installed locally, CI covers them).
- Full verification run after the work package: Go vet/full tests, targeted
  race tests for updates/api, docs consistency, Windows/Darwin cross-builds,
  web lint/build, Vitest full suite, and Playwright chromium updates+a11y specs.

## Limitations and next dependencies

Prompt 20 is simulated/backend+frontend proof on temporary stores and final
fixture data; no live endpoint deployment or production approval occurred. No
disposition creates execution work. Group-scoped policy remains Prompt 26;
deployment preview/confirmation and update-centric operation creation remain
Prompt 23-24; live platform pilot evidence remains BLOCKED for Prompt 14.
