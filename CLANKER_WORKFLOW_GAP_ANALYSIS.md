# Clanker Guard Workflow Gap Analysis

**Scope:** strategic pivot from "scan + team remediation queue" to an integrated
vulnerability management, patch management and independently verified remediation
platform.

**Workflow target:** `Scan → Prioritize → Review Fix → Apply → Verify → Proof`.

## 1. Repository review: what actually exists

| Area | Current implementation (verified from source) | Fit with new workflow |
|---|---|---|
| Assessment | `internal/vuln/scan`, `assess`, `apps`, `msrc`, `windows` produce immutable `model.Report` documents with per-scope evidence completeness (`EvidenceCompleteness`). Reports are stored in SQLite `runs` and projected into the materialized read model (`read_model_*`). | Reused unchanged. Detection, applicability, confidence and Windows/build correlation semantics are not modified. |
| Correlation / findings | Findings carry product/version, advisory, fixed version, remediation text, evidence, applicability, confidence, Windows build/KB/supersedes fields. Analyst corrections and false-positive reviews live in the `improve` store and are overlaid on reads (`read_model_analyst`). | Reused. Fix Plan reads work items plus effective applicability so false positives never produce patch actions. |
| Agent / Fleet | `internal/vuln/fleet` stores enrolled agents, enrollment tokens, activity events, scan batches and `agent_tasks` (kind `scan`). Agents long-poll `/api/agents/tasks/claim`, POST check-ins and upload reports. Fleet page and APIs are unchanged. | Reused. Extended with an explicit `managed_patching` participation flag and a narrow `patch` task kind with a structured `patchwire.Operation` payload. |
| Tasks | `agent_tasks` supports one pending task per agent, claim/lease/attempt fencing, cancel queued tasks and durable requeue. | Reused for managed patch tasks. Lease/attempt fencing and idempotent agent adapters prevent duplicate execution. |
| Remediation | `internal/vuln/remediate` derives one item per finding with states, ownership/SLA routing and `pending_verification` on complete-report absence. Previous UI was a team queue (`Queue`, `By upgrade`, `Ownership`) and API said automation was not implemented. | Repurposed: Fix Plan rows are actions, verification is independent, team queue is optional. Legacy `/api/remediation/*` and `/api/ownership/*` remain for compatibility. |
| Verification | Before this change, `POST /api/remediation/{id}/verify` checked a supplied report and `MarkVerified` resolved manually. `pending_verification` was not automatically evaluated against applied actions. | Replaced/extended with durable actions, action-item expectations, automatic three-outcome evaluation (Verified / Still present / Inconclusive) and append-only verification receipts. Manual verification still works and now also writes a receipt. |
| Grouping | Old `remediate.Groups` grouped by asset + product + fixed version (desktop apps by product). `/api/remediation/groups` remains for legacy/ticketing. | New `patchplan.ActionKey` groups compatible corrective actions on one asset and separates confirmed from investigation evidence. Old group API preserved. |
| Patch guidance | `ticketing.BuildPlan` generated a ticket-oriented plan; there was no centralized execution-planning package and no structured dry-run/preflight/rollback coverage across platforms. | New `patchplan` package builds deterministic plans with version semantics (`internal/vuln/version`), exact package/KB targets, preflight, dry-run where supported, restart requirements, operational notes and recovery guidance. |
| Ticketing | GitLab and GitHub Issues adapters live under `ticketing`; both are disabled by default. `TicketPanel` previously considered a disabled/blocked provider configured and rendered controls. | Integration code and API compatibility preserved; UI hides ticket controls unless a provider is ready/configured; Fix & Verify workflow has no ticket dependency. |
| Access / audit | `auth` roles viewer/operator/admin, server-side route permission table, session cookies, token auth, durable hash-chained audit log. | New read endpoints are `read`; apply/rescan are `write`; managed approval/campaign/cancel/retry/rollback are `admin`. Every action is audited. |
| Reporting / trends | Immutable per-asset trend snapshots (`trends`), metrics from SQL (`api/metrics.go`), report exports. Retention prunes raw runs but protects trend snapshots and verified proof. | Extended retention to protect reports referenced by verification receipts. New proof metrics are computed from receipts, action items and current work. |
| Performance | WAL SQLite, single writer + `query_only` read pool, materialized read model, partial indexes, batched scans/report ingestion, durable outbox. | Preserved. Fix Plan streams `remediation_items` through a callback and groups in memory without loading report JSON; list API is paginated server-side. |
| Frontend | React/Vite app with lazy routes, design system, Playwright/Vitest coverage. Nav was Overview → Assets → Fleet → Scans → Findings → Remediation. Overview process strip was Discover → Scan → Review → Assign → Fix → Verify. | New nav: Overview → Assets → Scans → Findings → Fix & Verify → Fleet → Administration. Fleet page kept exactly as-is per product decision. Overview and Fix & Verify reframed to the new workflow. |
| Docs | Existing docs were accurate for the old remediation queue but described old nav/workflow; the attached `Clanker-Guard-Fix-and-Verify-MAX.md` file was not present in the repository, so this specification supplied in the task brief is the authoritative source. | Updated docs and OpenAPI deliverables accompany this change. |

## 2. Gaps between old implementation and target workflow

1. **No Fix Plan action model readable from the work item itself.** Remediation items lacked stored applicability, confidence, Windows required build, package reference, supersedes data and evidence details. Added columns and metadata backfill so planning is deterministic without re-reading report JSON.
2. **No automatic verification outcomes or durable receipts.** An applied update did not create a per-finding expectation; reports did not classify Verified / Still present / Inconclusive; no immutable receipt existed. Added `remediation_actions`, `verification_action_items`, `verification_receipts`, and evaluation inside the report reconciliation transaction.
3. **Version-changing still-vulnerable upgrades could create a duplicate item.** Finding identity includes installed version on Linux; an upgrade to a still-vulnerable version could create a new item while the old pending item disappeared. Added logical item lookup (asset + vulnerability + product + ecosystem) so the old item reopens and is recorded as Still present.
4. **No manual fix plan, exact preflight/dry-run guidance, direct rescan or proof panel.** Added Fix & Verify API/UI, direct asset rescan endpoint, plan detail drawer, Proof & reporting panel, receipts and exceptions.
5. **Old workflow required ownership/SLA/assignment.** Fix Plan, apply and verify now work without an owner or ticket; ownership/SLA/ticketing moved to optional Team Queue.
6. **No managed execution path.** Added explicitly gated server orchestration (`patchops`) and agent platform adapters (`internal/vuln/agent/patch.go`) with dry-run/preflight/verification, idempotency, approvals, maintenance windows, campaigns/batches/canary, concurrency, cancellation, retry, rollback and automatic post-install scan.
7. **Ticketing leaked into core workflow.** Removed ticket dependencies from Fix & Verify; Team Queue ticket controls render only when a ready provider exists and `TicketPanel` returns nothing when no provider is configured.
8. **Overview represented old process and SLA metrics.** Reframed cards and process strip around Ready to patch / Needs investigation / Waiting for verification / Verified recently / Accepted risk and Scan → Prioritize → Review fix → Apply → Verify → Proof.
9. **Flow/lifecycle observability gaps.** Managed operations and campaigns have durable state, audit entries and API readback; proof metrics answer elimination/verification/remaining/reboot/failure/time/regression/intervention questions.

## 3. Reuse / modify / add / complexity decisions

- **Reused unchanged:** assessment engine, matching semantics, report immutability, read model schema, trends, agent enrollment/identity, scan task protocol, audit chain, retention framework, design system, existing Fleet page.
- **Modified additively:** `remediate` (columns, logical identity, verification evaluation, receipts, proof), `fleet` (managed-patching participation and patch task kind), `intel` retention protection, Overview and navigation, `TicketPanel` visibility.
- **New focused packages:** `internal/vuln/patchplan` (deterministic action planning), `internal/vuln/patchops` (managed operation/campaign state machine), `internal/vuln/patchwire` (narrow agent/server payload), `internal/vuln/agent/patch.go` (fixed platform commands with test runner seam).
- **Kept for compatibility:** `/api/remediation/*`, `/api/ownership/*`, `/remediation`, `/ownership`, `/reports`, legacy group actions and ownership component.
- **Intentionally not changed:** confidence/applicability calculations, Windows partial-install semantics, evidence scope semantics, ticketing API contracts, existing configured integrations.

## 4. Documentation validation performed

- Verified every referenced handler, table and JSX page against source.
- Confirmed the specification file named `Clanker-Guard-Fix-and-Verify-MAX.md` was not present on disk; implemented from the full brief in the task message and documented that fact.
- Confirmed agent release publication was intentionally skipped because the task explicitly forbids publishing releases or modifying production endpoints; the source agent changes are validated by unit/API tests only.
