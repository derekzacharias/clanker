# Unified Endpoints workspace

This document records the Prompt 21 work package (tracker #38, unified
Endpoints frontend; prerequisites Prompts 19 and 20). It replaces the overlapping
Assets and Fleet primary-navigation destinations with one Endpoints workspace
(`/endpoints` and `/endpoints/:id`) backed by Prompt 19's canonical endpoint
read API, while keeping legacy `/assets`, `/assets/:host` and `/fleet` URLs
working as safe views.

## Navigation and legacy compatibility

- Primary Workflow navigation is now Overview, Endpoints, Updates, Scans,
  Findings, Remediation; Administration is unchanged. Assets and Fleet are no
  longer primary destinations.
- Legacy `/assets`, `/assets/:host`, and `/fleet` routes still render their
  existing pages unchanged. Existing scan/rescan flows, installed software,
  report view, vulnerability trends, remediation links and risk exceptions are
  preserved. Legacy assets can still be opened from an unambiguous endpoint
  through the "Legacy asset detail" link and Diagnostics.
- Stable endpoint detail routes use `/endpoints/:id` (canonical endpoint ID,
  e.g. enrolled agent ID or scan-only opaque ID). Hostnames are accepted only
  when unambiguous; collisions return an explicit error page (API 409) instead
  of auto-merging devices.

## Backend additive read-API enrichment (Prompt 19 compatibility)

`internal/vuln/api/endpoints.go` adds:

- `capabilities` on endpoint records (from enrolled agent protocol capability
  list; used by the UI to gate read-only update-refresh actions).
- `group` set to authoritative `unassigned` for every record until Prompt 26;
  no group data is fabricated.
- `failure=true|false` query filter and `counts.failure` facet count. Failure
  matches identity conflicts, incomplete/stale/unknown assessments, or
  partial/stale/unsupported/unreachable update evidence; ordinary newly
  enrolled/unassessed endpoints remain distinct from failures.
- `internal/vuln/api/update_workbench.go` now enriches endpoint update
  observations in `/api/updates/endpoints/{asset}` (and the legacy alias) with
  catalog identity/title fields (`update_id`, `package_name`, `architecture`,
  `kb`, `target_version`, `title`, `vendor`, `severity`, CVEs) and the effective
  per-endpoint disposition. This lets the endpoint Missing updates tab render
  the shared catalog information without one request per row.
- Update detail observations now include `canonical_endpoint_id` when exactly
  one canonical endpoint matches by agent ID or unique host-only scan identity.
  Ambiguous host-only matches are left unset. The Updates drawer links endpoint
  hostnames directly to `/endpoints/:id?tab=missing-updates`.
- No new database migration was required; all fields are computed from
  existing fleet/report/update data.

## Endpoints workspace (`/endpoints`)

`web/src/pages/Endpoints.tsx`:

- Default compact columns: selection checkbox, Endpoint (host with lifecycle
  badge, non-assessed state badge, hostname-mismatch/collision/conflict labels,
  agent version), OS, Group ("Unassigned"), Connectivity (online/offline/unknown
  plus last seen), Missing updates, Patch status (with stable reason text), and
  Last updated (latest assessment/update/last-seen plus failure reasons).
  Sortable columns drive API sort parameters (`host`, `os`, `last_seen`,
  `updates`, `patch_status`, `last_assessment`) with `aria-sort`; "sort by OS"
  header works from the keyboard.
- Missing updates never displays unknown as 0: unreported update evidence shows
  "Unknown" with a warning tone and notes unknown is never treated as clean.
  Stale/partial/unsupported/unreachable sources show "reported"/source status,
  never eligible/clean. Fresh-complete zero shows "Up to date".
- Filters (URL-persisted, API-driven, exact count): search (`q`), OS family,
  connection, freshness, patch status, reboot pending, failure/attention, and
  lifecycle. Filter changes clear selection/page; active filter count and clear
  action are always visible.
- Persistent multi-selection across pages uses URL `ep_ids` (explicit unique
  selection) or `ep_all=1` with `ep_ex` exclusions. Banner and sticky action
  bar show exact selected count, all-matching mode and exclusion count;
  "Select all N matching" and "Select this page only" switch modes. Selection
  survives paging and reload. "Review selection" calls Prompt 19's
  `/api/endpoints/selection` with current criteria/snapshot (all matching) or
  explicit IDs, then shows a review-only modal with selected/matching/excluded
  counts, snapshot freshness, drift warnings (snapshot/count/missing IDs), and
  no-execution notice. "Deploy" is visibly disabled with an associated reason
  (`aria-describedby`) because the deployment wizard arrives in Prompt 24.
- "Add endpoint" opens `AddEndpointDialog` (`web/src/components/AddEndpointDialog.tsx`):
  existing secure install instructions from `/api/agents`, signed installer and
  SHA-256 verification copy, published artifact version/base URL, OS command
  blocks with copy controls, optional one-off commands disclosure, administrator-
  only expiring single-use enrollment token creation (with label, expiry
  display, copy, token history warning) and an explicit administrator-required
  notice/disabled control for non-admin roles. If no artifact release is
  published, it refuses to show fake commands and explains build/publish steps.
- Distinct loading, error with retry, refresh error, no-endpoints empty, and
  filtered-to-nothing states.

## Endpoint detail (`/endpoints/:id`)

`web/src/pages/EndpointDetail.tsx`:

- Header actions are always visible and never silently disappear: Run
  assessment, Refresh updates, and All endpoints. When blocked, the buttons are
  disabled with visible and `aria-describedby`-associated reasons (revoked,
  decommissioned, scan-only/no agent, missing update-refresh capability,
  identity conflict). Safe actions call existing APIs (`/api/agents/{id}/scan`
  and `/api/agents/{id}/update-refresh`) and show result/cooldown errors in
  toasts; they never deploy or install updates.
- Banners explain hostname change (re-enroll required), shared hostname (no
  auto-merge), revoked credential, decommissioned history and identity conflict.
- Tabs (URL `tab`, keyboard arrow navigation, `role=tablist/tab/tabpanel`):
  1. **Overview** — summary cards (OS, connectivity, assessment, missing
     updates), patch readiness badges and accessible blocker explanation/next
     action, failure list, update/reboot/assessment metadata, and links to
     missing updates, software, deployment history, findings/trends and report.
  2. **Missing updates** — endpoint update observations with source freshness
     cards and shared catalog columns (update title/package/target, installed →
     offered, evidence status, eligibility/ineligibility reason, disposition).
     Rows link into the Updates workspace with the update detail open. Unknown/
     stale evidence is explicitly not clean and not deployable.
  3. **Installed updates & software** — reuses `api.asset` package inventory
     with search/ecosystem filtering and report link; enrolled-but-unassessed
     endpoints show a distinct no-assessment state. Windows installed-update
     history remains in the report/Diagnostics.
  4. **Deployment history** — existing patch operations for the host (state,
     window, attempts, result note) and independent verification receipts with
     links to the evidence report (`/reports/:id`), Remediation and the
     Verification tab; empty states are explicit.
  5. **Vulnerabilities** — retains `AssetVulnerabilityTrends` and the findings
     table with links to `/vulnerabilities`, `/remediation`, risk exceptions
     and non-patchable/manual investigation; no findings are hidden.
  6. **Diagnostics** — technical endpoint/agent identifiers, identity basis,
     capabilities, hostname collision peers, report history links, agent tasks
     and events. Raw IDs/logs appear only here, not in default tables/overview.
- Opening `/endpoints/:id?tab=missing-updates` (or legacy `tab=missing`) from
  the Updates workflow opens the Missing updates tab directly.

## Tests and evidence

- Go: `internal/vuln/api/endpoints_test.go` extended for capabilities, group
  `unassigned`, failure filter/facet exactness, and enriched endpoint update
  observations (catalog title/package/target/severity/CVEs); full
  `go test -count=1 ./internal/vuln/... ./cmd/clanker-guard-agent` and targeted
  race tests passed.
- Vitest: `web/src/test/endpoints-workspace.test.tsx` covers canonical rows,
  unknown-not-zero, scan-only/failure/renamed/collision labels, API filters/sort/
  empty state/clear, select-all across pages with reload/exclusion/selection
  review, disabled Deploy reason, admin Add endpoint signed instructions and
  token minting, viewer no-token notice, detail missing-updates deep link and
  shared catalog fields, safe action POSTs, software/deployment/diagnostics
  tabs, blocker explanation, scan-only disabled actions and unknown update
  evidence.
- Deterministic Playwright Chromium: fixture (`web/e2e/fixture/main.go`) now
  seeds 300 deterministic enrolled endpoints (newly enrolled/unassessed,
  assessed/offline, incomplete/failed, revoked, capable active with
  update-refresh and observations) plus renamed/mismatched and duplicate-name
  revolved/active identity records, while preserving legacy fixture assets.
  `web/e2e/endpoints-workspace.spec.ts` verifies the 300+ endpoint count,
  unknown/stale/failure distinctions, filter/search/sort reload, select-all
  across pages/reload/exclusion/review modal, admin Add endpoint token flow,
  missing updates/software/deployments/diagnostics, safe assessment/refresh
  requests, blocked scan-only reasons, vulnerability trends/findings, revoked
  and renamed states, duplicate-hostname 409 error without auto-merge, legacy
  `/assets` `/assets/:host` `/fleet` URLs, mobile 390px overflow, keyboard
  table sorting, light/dark axe scans, and no console/request issues. Updates
  spec remains green with dynamic total after the fixture addition; smoke and
  a11y suites include `/endpoints` and `/endpoints/AGT-FIXTURE0000` (49 Chromium
  tests passed across a11y+smoke; updated/extended specs passed; Firefox/WebKit
  are not installed locally, CI covers them).
- `web/e2e/start-server.sh` publishes a deterministic release base in token
  mode so signed install instructions are testable; always-focusable scrollable
  command blocks were added to Fleet and Add endpoint for WCAG keyboard axe
  compliance (scrollable region focusable).

## Security and limitations

- Enrollment token creation is administrator-only in UI and API; viewer/operator
  roles see disabled controls and reasons (server enforces). Existing secure
  enrollment, hostname binding, signed release/checksum notes, agent identity,
  opt-in/capability gating and verification flows are unchanged.
- No deployment action exists on this page; Deploy is disabled with a visible
  reason. Group assignment/creation remains Prompt 26; deployment wizard remains
  Prompt 24; live platform validation remains BLOCKED for Prompt 14.
- Playwright proof is deterministic fixture/Chromium; Firefox/WebKit and live
  platform suites remain CI/unavailable locally. No production machines or live
  patch execution were touched.
