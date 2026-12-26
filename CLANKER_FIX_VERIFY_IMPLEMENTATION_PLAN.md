# Clanker Guard Remediation Implementation Plan

## Current product alignment

The December 25 [implementation prompt backlog](docs/patch-management-prompts/README.md) expands the earlier Fix & Verify implementation into a patch-first product. It supersedes the earlier navigation/preserve-Fleet design decision for future UI work while retaining the historical deliverables and test evidence below. The new sequence prioritizes safe execution, vendor-offered update discovery, unified Endpoints, exact campaign preview, dedicated Deployments, policies and independent proof. Existing #28-37 and roadmap #38 remain the tracking spine. No listed prompt is considered implemented without its own verification.


## 1. Milestones and status

**2026-12-24 review.** P0 through P4 in this table identify delivery milestones.
The [patch management priorities](CLANKER_IMPROVEMENT_BACKLOG.md#patch-management-priorities)
track open defects and release criteria separately. Validate the complete workflow on
disposable systems before expanding rollout.

| Milestone | Scope | Status |
|---|---|---|
| **P0 — Remediation foundation** | Fix Plan action grouping, exact manual guidance/preflight/dry-run/recovery, direct rescan, manual external apply tracking, automatic verification outcomes (Verified/Still present/Inconclusive), receipts, exceptions, optional Team Queue, reframed Overview/API/UI | **Implemented and tested** |
| **P1 — Deterministic patch planning** | Central `patchplan` engine: exact identities, version semantics, distro backports warnings, Windows cumulative supersedence/build checks, dependency/operational notes, restart requirements, preflight, dry-run, recovery, uncertainty gate | **Implemented and tested** |
| **P2 — Controlled endpoint patch execution** | Gated `patchops` request/approve/window/policy, `patchwire` narrow payload, agent fixed adapters (apt/dnf/Windows Update Agent), explicit endpoint opt-in, trusted sources/safe dry-run, idempotent results, audit | **Implemented in source and unit/API tested; live endpoint execution not validated** (task forbids production changes) |
| **P3 — Enterprise patch orchestration** | Individual/bulk approvals (campaigns), maintenance windows/scheduling, canary ordered batches, concurrency limits, health checks, stop-on-failure, safe cancel, retry, rollback, automatic post-install verification, reboot policy | **Implemented in source and unit/API tested; live multi-endpoint deployment not validated** |
| **P4 — Reporting and proof** | Durable receipts, proof metrics (verified/still/inconclusive/rate/remaining/reboot/action/reopened/median time), receipt API/UI, retention protection | **Implemented and tested** |

## 2. Detailed deliverables completed

### Backend
- New `internal/vuln/patchplan` with tests for Debian, RPM, Windows cumulative
  supersedence/restart/build checks, uncertain applicability, no-fix/downgrade,
  unsafe tokens, desktop app/container review, false-positive handling.
- `remediate` migrations/columns, logical finding reuse, action apply, automatic
  verification evaluation, receipts, proof, summary counts, streaming plan rows,
  manual receipt. Acceptance test 77/2/1 and incomplete-scope test added.
- API Remediation handlers + permissions/contract tests; direct rescan; roles.
- Managed execution: `internal/vuln/patchwire`, `internal/vuln/patchops`,
  `internal/vuln/agent/patch.go`, agent CLI opt-in, fleet participation flag,
  task claim payload/result flow, campaign scheduler, admin routes.
- Retention protection for receipt-referenced reports.

### Frontend
- Nav: Overview → Assets → Scans → Findings → Remediation → Fleet → Administration.
- `/fix-verify` with Fix Plan / Verification / Exceptions / Team Queue tabs;
  `/remediation` and `/ownership` legacy routes render it.
- Five interactive summary cards with navigation to matching records.
- Fix Plan rows with impact, exact update, restart/disruption, evidence,
  operational summary, next action; full review drawer with preflight/dry-run/
  guidance/local verification/recovery and traceable findings; Record applied
  modal (clarifies not resolution), direct rescan, risk acceptance modal.
- Verification tab: proof metrics, active actions, pending items, receipts,
  latest-assessment verify action, managed deployments/campaigns (gated).
- Exceptions tab: accepted risk with return-to-plan, false positives.
- Team Queue: optional ownership/work queue and ticket controls only when a
  provider is ready; Ownership component reused.
- Overview reframed cards, posture, next action and process strip.
- Ticket panel hides controls when no provider is configured/ready.
- Fleet page unchanged.

### Documentation
- `CLANKER_WORKFLOW_GAP_ANALYSIS.md` (this cycle)
- `CLANKER_PATCH_MANAGEMENT_ARCHITECTURE.md`
- `CLANKER_FIX_VERIFY_IMPLEMENTATION_PLAN.md`
- Existing README/UI/VULN/API contract/OpenAPI/TESTING/DEPLOYMENT docs updated.

## 3. Acceptance criteria mapping

1. **Admin can identify priority fixes, understand exact update, review impact, apply/authorize, obtain proof:** Fix Plan + Summary cards + Review drawer + Record applied + Rescan + Verification receipts; managed execution adds authorize/approve path.
2. **Manage hundreds of endpoints without per-CVE tickets:** action grouping by asset/package/KB, server-filtered/paginated Fix Plan, campaign bulk approvals/batches, optional Team Queue.
3. **Every unresolved vulnerability has understandable status/evidence/next action:** Fix Plan status/evidence/next action; Verification queue; Exceptions; missing fixed version -> Needs investigation with reason.
4. **Every verified remediation has auditable receipt:** `verification_receipts` immutable append-only, exposed API/UI and retention-protected.
5. **Every managed patch operation authorized/deterministic/recoverable:** disabled by default; endpoint opt-in; admin approval + window; structured validated payload; fixed adapters; idempotent result; cancel/retry/rollback; audit.
6. **Verification integrity:** no closure from apply/install/ticket/manual mark/version change/incomplete scope; three outcomes and partial roll-up; acceptance scenario and Edge regression tested.
7. **GitHub/GitLab policy:** disabled by default on new installs (existing config preserved); config under Administration > Integrations; ticket controls hidden when no provider ready; core flow never calls ticket APIs; provider outage cannot interrupt patch path.
8. **Preserve fleet page:** no edits to Fleet UI/layout.

## 4. Testing plan and executed tests

Executed locally (results recorded in `docs/TESTING.md`):
- `go test ./internal/vuln/... ./cmd/clanker-guard-agent` (unit/integration)
- targeted race tests on new/changed packages
- `web`: `npx vitest run --maxWorkers=2`, `npm run lint`, `npm run build`
- Playwright Chromium suite including new `fix-verify.spec.ts`; browser
  matrix is configured in CI.
- Shell/documentation gates: docs consistency, installer/deploy/workflow tests.
- Agent adapters tested with a fake command runner for apt, dnf and Windows
  Update Agent; server/agent API tested end-to-end against fake HTTP agents.

Automation-first follow-up (0.16.1 / agent 0.5.0):
- Fix Plan makes **Patch with agent** the primary action for ready actions on
  opted-in endpoints, adds row selection and **Automate all ready** campaign
  creation, and surfaces active deployments; manual commands and **Record
  external fix** remain a secondary fallback.
- `GET/PUT /api/patch/policy` stores scheduling defaults; each campaign still
  requires explicit administrator approval.
- `POST /api/patch/campaigns/from-actions` validates selected actions or the
  current ready scope and approves one canary campaign, reporting skipped
  ineligible actions for scope selections.
- Agent 0.5.0 announces the `managed-patching` capability and is published
  signed with the opt-in command and fixed adapters; the server flag remains
  disabled by default.

Not executed / limitations:
- Live managed patch execution on real Debian/Ubuntu/Rocky/RHEL/Windows
  endpoints (server and agent orchestration are covered by unit/integration
  tests with fake agents; adapter commands have a fake-runner seam). Live
  validation is recorded in `docs/TESTING.md` after deployment.
- 10,000-endpoint/100,000-finding multi-hour capacity gates (documented in
  performance backlog; existing harnesses remain runnable with env gating).
- Cross-browser Playwright matrix locally (CI configuration covers Chromium,
  Firefox, WebKit).

## 5. Database migration and rollback

- Migrations are additive and idempotent on start (`ALTER TABLE ... ADD COLUMN`
  with catalogue checks; `CREATE TABLE IF NOT EXISTS`). No destructive cleanup.
- Remediation metadata backfill runs once (`remediation.metadata_version=1`);
  action identities also backfilled when empty.
- Rollback: stop server, restore pre-upgrade SQLite backup (`scripts/deploy-docker4.sh`
  backup conventions / `VACUUM INTO`), start previous binary. New tables/columns
  are ignored by the old binary. Managed execution kill switch: restart without
  `--enable-managed-patch-execution`; queued operations can be cancelled, running
  operations complete/fail and are recorded.

## 6. Outstanding dependencies and next steps

- Confirm the signed agent version, capability and explicit opt-in before each
  test campaign. The [rollout record](docs/TESTING.md) documents enrollment.
  Track actual installation, restart and verification evidence against the
  [release criteria](CLANKER_IMPROVEMENT_BACKLOG.md#release-criteria).
- Validate adapters on disposable Debian 12/13, Ubuntu 22.04/24.04, Rocky/RHEL
  9, Windows 11 and Windows Server 2019/2022 images, including reboot-required
  updates, rollback and lost-acknowledgement retries.
- Execute capacity gates (10k endpoints/100k findings, concurrent patch and
  verification operations, agent reconnect storm) and record results.
- Windows LCU uninstall validation remains blocked on a removable-LCU image
  (existing blocker, unrelated to recovery guidance).
