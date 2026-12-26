# Patch reporting: Prompt 30 completion

**Status: Completed (supported scope below).** This work was implemented on the
`feat/finish-patch-management` line on top of `026fd94` and is part of the
patch-focused release qualification.

The Reports workspace now has six operational patch report families plus the
shared compliance summary, all backed by server-side queries and shared patch
metric definitions:

- **Coverage and compliance summary** (`coverage`): shared default-policy
  compliance metrics with explicit denominator, dispositions, risk exceptions,
  freshness classes and real stored UTC-day compliance history. The summary
  keeps the legacy metric/value export shape and includes the structured
  compliance object in JSON `items`.
- **Endpoint compliance detail** (`compliance`): one row per canonical endpoint
  with OS lifecycle context (`supported`, `end_of_servicing`, `unsupported`,
  `unknown`), coverage/report status, missing required update IDs/CVEs/severities,
  earliest SLA deadline state, risk-accepted pair count, observed time and
  drilldown endpoint link.
- **Urgent updates** (`urgent`): critical, KEV and overdue candidate rows with
  affected endpoint counts/IDs, operating systems, deadline state/date, vendor,
  KB, revision, source statuses/freshness and risk-accepted endpoint count.
- **Attention** (`attention`): failed/incomplete evidence, missed windows,
  pending reboots and stale/unavailable inventory with OS, lifecycle, observed
  time and endpoint drilldown.
- **Deployment history and failures** (`deployments`): immutable attempt rows
  joined to operation/campaign context, before/after versions/builds, health,
  change outcome, result phase, restart/boot/overrun flags, task IDs, receipt
  IDs, legacy markers and failure-first ordering with campaign links.
- **Installed updates and verified changes** (`installed`): native `installed`
  observations, latest stored Windows KB/CBS/hotfix evidence, and verified or
  changed patch attempts with before/after state and receipt IDs.
- **Independent verification receipts** (`receipts`): all immutable receipts
  with attempt/action/task/sequence/boot/report IDs, outcome, evidence scope,
  reason, severity join and actionable failure-first ordering.

## Shared filters, policy scope and SLA

The Reports panel and server API share filters for endpoint group, saved patch
policy, OS, status, severity, UTC from/to dates and free-text search. Choosing a
saved policy uses its versioned update rules and endpoint group scope/exclusions
(explicit group filter and policy scope intersect); the default policy remains
`default-required-security-v1`. Reports include observed-at timestamps and
freshness/source state, separate ineligible/stale/unknown/excluded populations,
and never report unknown evidence as compliant. Accepted risk exceptions are
counted and displayed separately and never remove a required update from the
compliance denominator/numerator. Endpoint rows distinguish an
end-of-servicing or unsupported OS from a supported host with no applicable
updates.

Every viewed report is persisted as an immutable snapshot (`PRS-*`, SHA-256
digest over snapshot id, kind, generation time, scope, policy, filters, columns
and full rows). Subsequent pages and CSV/JSON exports pass that snapshot id, so
source changes cannot drift the viewed evidence. Snapshots are retained for 90
days and capped at the 500 newest rows; payload digests are verified on load.
Coverage history comes only from real persisted UTC-day metric snapshots and
reports `history_available` only when at least two stored days exist.

Exports are authenticated read routes bounded to 100000 rows, audited as
`patch.report_export` with the snapshot id, neutralise CSV formula prefixes,
preserve structured JSON identifiers, carry snapshot/query/timezone metadata and
do not cross group/policy scope (including revoked-agent work on a reused
hostname and attempt-aware receipt scoping). Assessment reports, old report
detail URLs and assessment exports remain unchanged.

The existing opt-in signed webhook digest is extended with an optional
`notify.patch_digest` setting (default on, configurable in Operations settings)
that includes bounded patch alerts for overdue urgent updates, failed patch
operations and stale/unknown update health. It sends identifiers and counts
only (no package versions or evidence text), remains one message per configured
interval, and tests use local mock receivers only.

## Verification evidence

- `go test -count=1 -timeout=8m ./internal/vuln/... ./cmd/clanker-guard-agent`: passed.
- New API tests: policy update rules/exclusions/group scope, SLA overdue filter,
  risk exceptions separate from compliance, OS end-of-servicing/unsupported
  distinction, pagination and full snapshot export, snapshot digest verification
  and retention, audit logging, receipt/deployment/installed report rows,
  CSV formula neutralisation, auth/invalid filters and reused-hostname scope.
- Targeted race: `go test -race ./internal/vuln/patchmetrics ./internal/vuln/updates ./internal/vuln/patchops ./internal/vuln/remediate` passed; API report/qualification/rollout selection race passed.
- Web: `npm run lint`, `npm run build`, `npx vitest run --maxWorkers=2` (53 files / 231 tests) passed.
- Browser: Playwright Chromium `e2e/reports.spec.ts` passed (11 tests, including
  patch compliance filters/details/export confirmation and legacy assessment
  reports) and `e2e/qualification.spec.ts` passed.
- Docs consistency, `go vet`, `gosec`, cross-builds and existing installer/workflow
  checks passed.

## Known limits

- Human representative usability study remains pending; the automated release
  walkthrough is recorded in the release qualification document.
- Optional digest delivery remains webhook-only (no email/Slack provider); no
  messages are sent during tests because the receiver is mocked/disabled.
- Coverage summary rows are aggregate current-snapshot metrics; shared row
  filters are recorded in metadata and applied to endpoint/detail report kinds.
- Report snapshots are operational evidence retained per the 90-day/500-row
  policy; broader SIEM/report-builder work remains out of scope.
