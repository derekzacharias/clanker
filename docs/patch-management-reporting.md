# Patch reporting: current evidence (Prompt 30, first slice)

**Status: PARTIAL; not release qualification.** This work was prepared on top of
`feat/patch-management-prompts` at `97acd3c9f5baf58fd17bc014ea12cf5faeae39c3`.

The Reports workspace now includes current patch coverage/compliance, critical,
known-exploited and overdue update observations, and endpoints needing attention
(pending reboots, failed or incomplete evidence, missed windows and stale inventory).
The group control uses existing canonical endpoint groups. The existing assessment
list, report detail URLs and exports remain intact. Deployment attempt and receipt
history remain accessible through the existing deployment and verification workspaces.

Coverage uses the shared default security policy and eligible population from the
patch dashboard; stale, unassessed, unreachable, unsupported and excluded endpoints
are shown separately. This is not a custom-policy compliance attestation. Urgent and
attention report items are the full current snapshot, paginated in the UI.

`GET /api/patch/reports/export?kind=coverage|urgent|attention&format=csv|json&group=...`
recalculates the current snapshot when requested, so it includes all rows rather than
the displayed page. Each attachment includes timestamp, scope and policy; JSON keeps
structured data and CSV neutralises spreadsheet formulas, including existing patch
operation CSV exports. The report reads do not approve or dispatch patch tasks.

Remaining Prompt 30 acceptance gates: custom policy update scope/SLA integration,
complete immutable attempt and receipt report packs, installed update history,
OS/status/severity/time filters and stable persisted snapshot export for changing
sources, broader access-scope and historical/retention tests, and optional digests.
Prompt 29 remains separately gated on the trusted application adapter and supervised
Windows application trial. Prompt 31 is HOLD until all required work and evidence pass.

## Verification so far

- `go test -count=1 ./internal/vuln/... ./cmd/clanker-guard-agent`: passed in an isolated writable configuration directory (Go 1.27.5).
- Targeted coverage, report export/authentication, reused-host identity isolation, permission-table and inventory CSV tests: passed. A new route initially failed the route-permission inventory; it now explicitly expects read permission and the full regression suite passes.
- `npm run test`: 228 tests passed across 52 files; `npm run lint` and `npm run build` passed.
- `bash scripts/check-docs-consistency.sh`: passed.
- Added a Chromium/Playwright report download regression to the existing suite. Actual browser execution and broader release qualification are not yet claimed here.
- Existing December 26 live OS evidence bundle validates structurally: 6 PASSED, 3 BLOCKED. No lab or production endpoint was touched by this change.
