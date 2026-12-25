# Patch dashboard and shared metric definitions

This document records the Prompt 22 work package (tracker #38, minimal
operational patch dashboard and shared metric contract; prerequisites Prompts
09, 15, 19, 20, 21). It introduces the reusable `internal/vuln/patchmetrics`
package, the read-only `GET /api/patch/dashboard` endpoint, persisted real daily
snapshots, and the redesigned Overview.

## Shared metric contract (`default-required-security-v1`)

Definitions live in `internal/vuln/patchmetrics/metrics.go` and are intended for
reuse by final reports (Prompt 30). The default policy is explicit until
recurring policies exist (Prompt 27):

- **Required security update:** an offered update candidate with severity
  `critical` or `high` AND either a `Security Updates` classification or at
  least one CVE identifier. Medium/low/unknown and non-security/CVE-less updates
  remain visible in the Updates workspace but are not required by this default
  policy. Multiple CVEs on one update identity still count as one update.
- **Eligible denominator:** active enrolled endpoints (not scan-only, revoked,
  decommissioned, update-only or identity-conflict records) with
  `fresh_complete` update evidence. The denominator includes both compliant and
  non-compliant endpoints. Endpoints without fresh complete evidence are
  reported separately and never silently removed.
- **Compliance:** fresh eligible endpoints with **zero required missing updates**
  divided by the fresh eligible denominator. `percent` is `null` when the
  denominator is zero (`Not assessed`), never a fabricated 0% or green zero.
- **Pending/hold/decline and exceptions:** pending approval still counts when an
  update is required. Approved, held and declined dispositions all keep the
  required update missing until independent verification proves it installed;
  none moves the endpoint into the numerator or removes it from the denominator.
  Already validated assessment evidence and remediation risk-accepted
  exceptions do not remove required updates or change compliance. The response
  exposes `required_by_disposition`, `pending_approval_required`, and
  `pending_approval_endpoints`.
- **Coverage:** mutually exclusive counts over the full scope:
  `total_endpoints = active_enrolled_endpoints + excluded_endpoints`; active
  endpoints split into `eligible_denominator` (fresh complete),
  `not_assessed` (no assessment and no update observation), `stale_or_partial`,
  `unreachable_or_unsupported`, and `unknown_evidence`. `coverage_percent` is
  fresh denominator / total scope endpoints; `active_coverage_percent` is fresh
  denominator / active enrolled endpoints; excluded/unknown are visible
  separately.
- **Endpoints needing updates:** distinct fresh eligible endpoints with at least
  one required applicable missing candidate (= non-compliant endpoints). One
  update identity can affect many endpoints.
- **Urgent updates:** distinct update identities with at least one affected
  system where the update is critical, listed in the synchronized CISA KEV
  catalog, or has an overdue open remediation deadline for a matching CVE and
  host. Open remediation deadlines exclude resolved/false-positive/risk-accepted
  items. Each urgent detail lists reasons (`critical`, `kev`, `overdue`),
  affected endpoint count, earliest known deadline and `deadline_status`
  (`overdue`, `on_track`, `unknown`). Unknown deadlines are counted separately
  (`urgent_unknown_deadline_updates`) and never treated as on time or overdue.
  Urgent groups inspect all offered observations, including stale evidence, so a
  stale system with a critical update still raises urgency while its compliance
  state remains excluded separately.
- **Needs attention:** distinct active/scan-only endpoints (revoked,
  decommissioned and identity-conflicting records are excluded) with one or
  more overlapping reasons:
  - `failure`: failed managed patch operation, incomplete/unknown assessment
    collection, or unreachable/unsupported update source;
  - `pending_reboot`: latest assessment reports a known pending restart;
  - `missed_window`: managed patch operation in `missed_window`;
  - `stale_inventory`: stale/incomplete/unknown assessment or
    stale/partial/unknown/unreachable/unsupported/missing update evidence.
  The response returns unique endpoint count, per-reason counts, overlapping
  endpoint count, total reason assignments and the affected endpoint/reason
  list. Reason counts may sum above the unique endpoint count by design.
- **Recent deployments:** latest managed patch operations (asset, action,
  target, server state, timestamps, result note) from patchops storage.
- **Prioritized actions:** derived only from the metrics above: urgent updates,
  pending required approvals, endpoints needing updates, needs attention, and
  an Add endpoint onboarding action when the scope has no fresh assessed active
  endpoints. Each carries reason, affected endpoint count and a URL filter link.
- **Scope:** the documented default is All endpoints. Group-scoped metrics are
  rejected with `400 invalid_scope` until persistent endpoint groups (Prompt
  26); no group data is fabricated. No time filter is offered because only the
  stored 30-day snapshot series is supported.

## Persisted historical compliance trend

`internal/vuln/patchmetrics/store.go` creates the additive
`patch_metric_snapshots` table idempotently (`EnsureSchema` called at server
startup). Every successful dashboard computation upserts the real snapshot for
the current UTC day (same-day reads update that day rather than creating
artificial intraday points). Stored fields include compliance percent (nullable),
compliant/non-compliant/denominator/total endpoints, endpoints needing updates,
urgent updates, needs attention and required updates.

`GET /api/patch/dashboard` returns the trailing 30 stored daily points ordered
oldest to newest with `history_available` true only when at least two stored
days exist. Zero stored points or a single stored day is shown honestly as "No
historical compliance trend yet"; no points are interpolated or fabricated.
Points with a null percentage are gaps in the chart and render as "Not
assessed", never as zero.

## API

- `GET /api/patch/dashboard` (PermRead): returns `PatchDashboardResponse`
  containing `generated_at`, `scope`, `policy`, `compliance`, coverage,
  `endpoints_needing_updates`, urgent summary/details, `needs_attention`,
  `required_updates_count`, pending approval counts, `freshness`,
  `recent_deployments`, `actions`, `onboarding_required`, and `trend`.
  Query supports only `scope=all` and `group=all`; other values return 400
  `invalid_scope`. A failed store/observation read returns an explicit error;
  the UI shows an error with retry and never fills zeroes.
- Additive Prompt 19/20 read filters/fields used by KPI drill-downs:
  - `GET /api/endpoints?compliance=compliant|non_compliant|unknown` (exact
    compliance state per shared definition); `needs_updates=true|false`;
    `needs_attention=true|false`. Endpoint records include `needs_updates`,
    `needs_attention`, `attention_reasons`, and update counts include
    `required_missing`. Facet counts include the new filters.
  - `GET /api/updates?urgent=true` matches `KEV || critical severity ||
    overdue`. Updates workbench counts include `urgent`; the Updates UI supports
    the quick filter and URL `urgent=1|true`.
  - `GET /api/updates/endpoints/{asset}` already exposes enriched catalog
    identity/severity/CVE fields and per-endpoint disposition; no incompatible
    change was made.
- Every KPI card links to a filtered list whose API total equals the metric:
  compliance → `/endpoints?compliance=non_compliant` (non-compliant endpoint
  count), endpoints needing updates → `/endpoints?needs_updates=true`, urgent
  updates → `/updates?urgent=true`, needs attention →
  `/endpoints?needs_attention=true`. Action links use the same filters plus
  `/updates?disposition=pending`. Recent deployments links to the current
  functional history view (`/remediation?tab=verification`) until the dedicated
  Deployments navigation arrives in Prompt 25.

## Overview UI

`web/src/pages/Overview.tsx` is now the patch-action dashboard:

- PageHeader with scope, active endpoint count, update time and one primary
  action, **Review updates** → `/updates`.
- Compact scope/policy bar showing `Scope: All endpoints`, policy key with
  explanatory tooltip, overall coverage, eligible denominator and excluded
  count. No unsupported group/time controls are shown.
- Maximum four linked KPI cards using the existing `MetricCard` component:
  Patch compliance, Endpoints needing updates, Urgent updates, Needs attention.
  Unknown values render "Not assessed" with neutral (not green) tone.
- "Not assessed" onboarding when the scope has no active fresh-assessed
  endpoints, with **Add endpoint** (`/endpoints?add=1`, which opens the Add
  endpoint dialog) and **Run first scan** (`/scans/new`). A separate warning
  covers active endpoints with no fresh evidence.
- Concise "Freshness and attention" warning with denominator/coverage/freshness
  counts, excluded count, per-reason overlap explanation and one-click endpoints
  filters. Unknown/stale is never styled as compliant.
- One 30-day patch compliance trend, rendered by
  `web/src/components/charts/PatchComplianceTrend.tsx` only from stored
  snapshots. SVG uses chart theme tokens with an accessible `role="img"`
  label/title plus an expandable text table of stored values; missing values are
  gaps, and the chart has no hover-only interaction or colour-only meaning.
- One prioritized action list (reason, affected endpoints, `aria-label`ed
  review links) and recent deployments table (or explicit empty state with a
  link to deployment history).
- Security diagnostics card retains current vulnerability details in an
  expandable disclosure: actionable/critical/high/KEV counts, stale intelligence
  warning, the Application assessment coverage panel and NVD-gap warning,
  priority findings links, coverage/limitations, and links to
  Findings/Remediation/Risk exceptions. Noisy detection improvement banners,
  severity donut, ageing bars, posture gradient card and process strip are no
  longer rendered on the default patch dashboard; the underlying Findings,
  Remediation and Verification screens remain unchanged. `CardHeader` actions
  now wrap on narrow viewports so mobile 320px layouts do not overflow.

## Tests and verification

- `internal/vuln/patchmetrics/metrics_test.go`: policy required candidate
  matrix, exact denominator/compliance/coverage counts, pending/approved/held/
  declined required accounting, multiple CVEs on one urgent identity, KEV/
  critical/overdue/unknown deadline distinction, overlapping attention reasons,
  empty scope null percent/onboarding, and snapshot store history including
  same-day upsert and single-day history unavailability.
- `internal/vuln/api/patch_dashboard_test.go`: seeds exactly 300 canonical
  endpoints (290 active + 4 revoked + 6 scan-only), 24 needing updates, 252
  compliant, 4 stale, 10 unknown/not assessed, multiple CVEs per update, KEV/
  overdue/unknown-deadline urgent groups, overlapping stale/reboot/failure/
  missed-window attention (15 unique, 4 overlap, 19 assignments), pending/
  approved/held/declined dispositions, accepted CVE risk exception non-effect,
  failed/missed operations, recent deployments, real stored two-day history +
  today's snapshot; asserts exact metrics, every KPI drill-down list total,
  group-scope rejection and onboarding/no-history behavior. No green zero:
  empty denominator returns null percent.
- `web/src/test/overview.test.tsx`: four KPI cards/links, policy/freshness/
  attention warnings, prioritized actions, recent deployments, stored trend
  chart accessible table, credential diagnostics disclosure/vulnerability
  details, no-history and empty onboarding Add endpoint navigation, no
  fabricated series on one snapshot, failed dashboard request shows error/retry
  with no 0% and recovers, dark theme render.
- Playwright Chromium: `web/e2e/overview.spec.ts` checks KPI values and every
  drill-down list count against APIs, primary Review updates navigation, stored
  trend chart/table, recent deployment empty state, Security diagnostics
  findings/coverage, absence of improvement/severity/aging noise, mobile
  overflow/dark theme/reload; `web/e2e/responsive.spec.ts` navigation target
  updated to Endpoints; `a11y.spec.ts` continues scanning Overview with the new
  chart and cards. Full Go suite/race, docs consistency, cross-builds, web
  lint/build/Vitest and Chromium specs run after implementation.

## Limitations and next dependencies

- Shared metric definitions/policy are implemented and documented for report
  reuse; recurring policy configuration is Prompt 27, so the default policy is
  fixed and visible. Group scope is Prompt 26; no group filter is fabricated.
  Dedicated Deployments navigation is Prompt 25, so recent deployments links to
  the current functional history view.
- The 15-second human usability trial proposed in the source prompt was **not
  run** (no human participant in this session); we do not claim that measurement.
  Automated proof verifies that one click from the dashboard reaches the
  filtered urgent-updates table and that drill-down counts match.
- Playwright proof is deterministic fixture/Chromium only; Firefox/WebKit and
  live platform validation remain unavailable locally (live platform evidence
  remains BLOCKED for Prompt 14). No production or live patch execution was
  touched.
