# Clanker Guard Patch Management Architecture

## 1. Goals and invariants

1. **Verified remediation is the differentiator.** No automatic closure from installation success, ticket closure, manual mark, version change alone, suppression, risk acceptance, or an incomplete assessment.
2. **Evidence-backed planning.** An action exists only from actionable findings, an exact installed component, a published fixed version/KB, and confirmed/validated applicability. A newer version merely existing is never a reason.
3. **Automation-first workflow, managed execution explicitly gated.** Fix & Verify works with scans only, and in 0.16.1 the primary Fix Plan action for ready actions on opted-in endpoints is **Patch with agent** with multi-select/scope campaign approval. Manual commands and **Record external fix** remain a fallback. Managed execution is disabled by default on the server and requires endpoint opt-in + administrator approval + maintenance window.
4. **Reuse the single writer SQLite store and read model.** No second database service is introduced.
5. **No arbitrary remote commands.** Agent receives a structured `patchwire.Operation`; adapters use fixed executables/arguments or fixed built-in Windows Update Agent scripts with validated KB identifiers.
6. **Compat with existing endpoints and Fleet.** Fleet UI remains unchanged; scan tasks and existing APIs remain.

## 2. Current-state vs proposed-state architecture

### Before (legacy remediation)

```text
Agent/CLI scan ──> Report ──> runs + read_model_* ──> UI
                             └─> remediate_items (owner/SLA/state)
                                   └─> manual /verify endpoint only
Team Queue UI: Queue | By upgrade | Ownership
Ticket providers optional but exposed from finding panel
```

### After (Fix & Verify)

```text
                         ┌──────────────────────────────┐
Agent/CLI scan ──> Report│ intel.runs + read model      │──> Overview, Assets, Findings, Scans
                         └──────────────┬───────────────┘
                                        │ deriveReport (transactional)
                                        ▼
                      ┌──────────────────────────────────┐
                      │ remediation_items (per finding)   │
                      │ + actions / expectations / receipts│
                      └──────────────┬───────────────────┘
                                     │ stream + patchplan.Build
                                     ▼
                    Fix & Verify UI /api/fix-verify/*
                    Fix Plan | Verification | Exceptions | Team Queue

Manual path: admin applies exact guidance ──> POST action /apply ──> pending verification
Managed path (off by default):
  action ──> POST /operations (request) ──> admin approve window/policy
         ──> patchops.QueueDue ──> agent_tasks(kind=patch, payload) ──> agent adapter
         ──> patch-result ──> remediation action applied ──> auto scan task
         ──> report evaluation ──> receipt + operation/campaign state
```

## 3. Database changes

### `remediation_items` additive columns (idempotent ALTER migrations)

`applicability`, `confidence`, `required_build`, `package_ref`, `source`, `kev`,
`supersedes_json`, `evidence_json`, `action_key`, `action_id`, `applied_at`,
`applied_by`, `applied_note`, `verification_action_id`. Indexes:
`idx_rem_action(action_id, state)`, `idx_rem_action_key(action_key, state)`.
Startup backfill fills action identity from existing rows and one-time
`remediation.metadata_version=1` backfill re-reconciles latest reports for
legacy metadata.

`action_key` = normalized asset + category + product + ecosystem + fix/no-fix +
confirmed/investigate bucket. `action_id` = `ACT-<16 hex>`; one action groups
compatible findings (e.g. one Windows cumulative update or one package upgrade
regardless of how many CVEs/fixed versions it closes).

### New tables (remediate)

- `remediation_actions`: one applied corrective action snapshot (`plan_json`,
  target, restart, state, baseline report, applied by/at, notes).
- `verification_action_items`: targeted item + latest outcome
  (`pending|verified|still_present|inconclusive`), reason, baseline/outcome report.
- `verification_receipts`: append-only proof per finding/outcome with action,
  asset, vulnerability, product, evidence scope, reporting/baseline/verification
  report IDs, timestamps, source (`report|manual`) and actor. Unique index
  `(action_id, item_id, verification_report_id, source)` makes report retries
  idempotent. Indexed by asset, report and time.

### New tables (patchops)

- `patch_operations`: structured operation state
  (`awaiting_approval → approved → queued → running → applied → verification_pending → verified/partially_verified/still_present/inconclusive`; terminal `failed|canceled|rolled_back`), request/approval actors/timestamps, maintenance window, scheduled time, reboot policy, campaign, task/scan task IDs, plan/result/item snapshots, original operation for rollbacks.
- `patch_campaigns`: name/state/window/schedule/max concurrency/canary count/
  reboot policy/stop-on-failure/note.
- `patch_campaign_items`: campaign operation → ordered batch/position.

### `agents` / `agent_tasks`

- `agents.managed_patching INTEGER NOT NULL DEFAULT 0`; agent reports explicit
  participation on ordinary check-ins. Legacy agents remain false (read-only).
- Existing `agent_tasks` reused with `kind='patch'`; payload is assembled from
  the operation table at claim time, not accepted from a caller.
- Retention: `intel.PruneRuns` now also retains any run referenced by a
  verification receipt (verification/baseline/reporting report IDs).

## 4. Component responsibilities

| Component | Responsibility |
|---|---|
| `internal/vuln/patchplan` | Pure deterministic planner: classification by platform/ecosystem/category, exact version ordering using `internal/vuln/version`, Debian/RPM/Windows KB selection, supersedence, preflight, dry-run, rollback/recovery, restart/operational considerations, applicability certainty gate. |
| `internal/vuln/remediate` | Work items; `ApplyAction` opens expectations only; `evaluateVerificationsTx` runs in report reconcile tx; receipts; summary counts; proof metrics; streaming Fix Plan items; action applies and state sync. |
| `internal/vuln/api/fixverify.go` | Fix Plan grouping/streaming, server pagination, summary cards, action detail/apply, direct rescan, verification queue/receipts, proof, exceptions. |
| `internal/vuln/patchops` | Operation requests/approval, maintenance windows, campaigns/batches/canary, concurrency, idempotent queueing, task completion transaction, verification state sync, cancel/retry/rollback. |
| `internal/vuln/patchwire` | Narrow Operation/Result JSON contract between server and agent (identities only, no commands/URLs). |
| `internal/vuln/agent/patch.go` | Fixed adapters: apt (Debian/Ubuntu), dnf (Rocky/RHEL), Windows Update Agent/KB (workstations/Server). Validates tokens, root check, preflight installed version, safe dry-run, post-install verification, idempotency, health flag. |
| `internal/vuln/fleet` | Agent identity, explicit `managed_patching` check-in flag, patch task claim/running, lease/attempt fencing. |
| `cmd/clanker-guard-agent` | `managed-patching enable|disable|status`, `watch --managed-patching`; runs patch tasks only when opted in; structured result delivery with retries; optional controlled reboot only when operation allowed it. |
| Frontend Fix & Verify | `pages/FixVerify.tsx`, `components/PlanPreview.tsx`, `components/ManagedDeployments.tsx`, Overview workflow/cards, nav/routing. Fleet untouched. |

## 5. Verification semantics

Report reconciliation is one transaction over findings, absences, verification
outcomes, receipts and the host ordering watermark.

For each pending/inconclusive action target on the report host:
1. **Still present** when any finding represents the same vulnerability/product
   (logical match, including a changed installed version or Windows build). A
   previously pending item reopens to `detected`, receipt `still_present`,
   action rolls up partially/independently.
2. **Verified** only when the finding is absent AND
   `report.Metadata.ScopeVerdict(item.EvidenceScope)` declares that evidence
   scope complete. Item becomes `resolved`, `verified_report_id` stored, receipt
   `verified`.
3. **Inconclusive** when absent but the evidence scope is missing/incomplete.
   Item stays `pending_verification`; receipt `inconclusive`; routed for more
   evidence; later complete report re-evaluates it.

Action roll-up: pending → awaiting; all verified → verified; mix → partially
verified; only still present → still_present; only inconclusive → inconclusive.
Manual `POST /api/remediation/{id}/verify` still checks report existence, asset,
newer-than, absence, scope completeness and now writes a manual receipt.

**Acceptance scenario (tested):** 80 targeted findings → 77 verified, 2 still
present (one at changed version), 1 inconclusive (incomplete windows_build
scope) ⇒ 96.25% verification rate, 80 receipts, action `partially_verified`,
2 items detected back in Fix Plan, 1 pending, never classified fully successful.

**Edge regression (tested):** 80 false-positive Microsoft Edge findings
(`not_affected`) produce 0 Fix Plan actions, 0 ready card count, 0 verified
credit and 0 receipts.

## 6. API contracts (new; legacy contracts preserved)

Read (viewer+):
- `GET /api/fix-verify/summary` → `{cards[5], totals, generated, automation}`
- `GET /api/fix-verify/plan?readiness&asset&severity&q&page&page_size` → `{items[plan+agent_id+agent_online+can_rescan], total,page,page_size,pages,generated}`
- `GET /api/fix-verify/actions/{id}` → `{action|null, plan, items[{item,outcome,reason,...}], agent_id, can_rescan, agent_online}`
- `GET /api/fix-verify/verification?asset` → `{actions, pending_items, receipts, totals, proof, generated}`
- `GET /api/fix-verify/proof?days` → ProofMetrics
- `GET /api/fix-verify/receipts?outcome&asset&action&item&days&limit&offset`, `GET .../receipts/{id}`
- `GET /api/fix-verify/exceptions` → accepted risk + false positives
- `GET /api/patch/status`, `/api/patch/policy` (**admin PUT** for saved scheduling defaults), `/api/patch/operations`, `/api/patch/operations/{id}`, `/api/patch/campaigns`, `/api/patch/campaigns/{id}`
- `POST /api/patch/campaigns/from-actions` (**admin**; `action_ids` or ready `scope` → one approved canary campaign with `created` and skipped-reason counts)

Write (operator+):
- `POST /api/fix-verify/actions/{id}/apply {note}` → records external apply; opens verification; never resolves
- `POST /api/fix-verify/assets/{asset}/rescan` → queues scan on enrolled agent (dedupe)
- `POST /api/fix-verify/actions/{id}/operations` → request managed operation (server enabled + endpoint opted in)

Admin:
- `POST /api/patch/operations/{id}/approve {window_start,window_end,scheduled_for?,reboot_policy}`
- `POST /api/patch/operations/{id}/cancel` (queued/approved only; running returns 409)
- `POST /api/patch/operations/{id}/retry {window...}`
- `POST /api/patch/operations/{id}/rollback`
- `POST /api/patch/campaigns {name,operation_ids,window...,max_concurrency,canary_count,reboot_policy,stop_on_failure}`

Agent (bearer token; public auth path with handler auth):
- `POST /api/agents/tasks/claim` returns `task.patch` only for an approved queued operation
- `POST /api/agents/patch-result {task_id, attempt, result}`; stale attempt 409; duplicate attempt idempotent.

## 7. Security requirements and controls

- **Disabled by default:** `EnableManagedPatchExecution` / `--enable-managed-patch-execution` / env `CLANKER_GUARD_ENABLE_MANAGED_PATCH_EXECUTION=1`. Requests/approvals/campaigns answer 409 when disabled.
- **Explicit endpoint participation:** agent config `managed_patching` (off by default), `managed-patching enable`, `watch --managed-patching`; server refuses request/queue if `agents.managed_patching=0`; legacy agents remain scan-only.
- **Authenticated admin approval:** approval/campaign/cancel/retry/rollback routes are admin-only in the central permission table; operations also record actor/time in durable audit log.
- **Maintenance windows & scheduling:** required window start/end; future validation; expired windows fail rather than execute late; scheduled_for must be before window end.
- **Validated identities only:** server validates plan readiness/platform and identifiers; agent re-validates package/version/KB regexes and rejects unsafe tokens before invoking anything; no shell strings, no URLs, no AI output, no caller-supplied scripts.
- **Trusted sources:** apt/dnf use configured vendor package repositories and dry-run must show target present and no package removals; Windows uses Microsoft Update Agent fixed script for the validated KB.
- **Root requirement:** apt/dnf adapters refuse to run unless `id -u` reports 0.
- **Idempotency/duplicate prevention:** task lease/attempt fencing, terminal task states, operation conditional `approved→queued` transition, one pending task per endpoint, agent preflight detects already-installed target and reports `already_applied`, result retries idempotent, no automatic requeue of applied work.
- **Campaign safety:** canary/ordered batches; next batch only after previous batch fully verified; failed health/verification stops campaign and cancels later approved operations; no duplicate batches.
- **Prohibition of unsafe actions:** no automatic reboot unless `reboot_policy=automatic` (manual/defer default); rollback requires admin, supported manager, recorded previous version/KB; running operation cancel returns 409 instead of pretending to stop.
- **Ticketing independence:** no ticket call in Fix Plan/Fix Verify core; ticketing hidden when no provider ready; provider outage cannot block patch operations.

## 8. Recovery / rollback procedures

- **Manual fix:** platform-specific rollback commands in the plan (apt reinstall previous, dnf downgrade previous); Windows guidance requires snapshot/system restore and exact rollup package removal (no destructive default command); container previous tag redeploy; app dependency lockfile/previous version.
- **Managed operation:** failed/canceled operations can be retried with a new maintenance window; applied package/KB operations can be rolled back by admin via a new inverse operation (`wusa /uninstall /kb:...` or previous package version); rollback to a previous version is validated and audited. A rollback operation itself can fail and is recorded.
- **Feature kill switch:** restart server without `--enable-managed-patch-execution` to stop new queueing; in-flight patch tasks cannot be interrupted safely and are allowed to finish; queued operations can be canceled. Data tables remain harmless read-only history when disabled.
- **Database:** all schema changes are additive/idempotent (`CREATE TABLE IF NOT EXISTS`, column ADD). Restoring pre-upgrade SQLite backup removes new tables/columns cleanly; no existing columns are dropped or rewritten except action identity backfill.

## 9. Performance and scale

- Fix Plan streams open work rows through SQLite and groups without parsing
  report JSON; server-side lane/search/severity filters and pagination (max 100
  per page). Summary iterates plan groups only (no per-finding report reads).
- Verification evaluation is one bounded query per report + per-action receipt
  inserts; unique index prevents duplicate receipts on retry.
- Retention protects only referenced proof reports; normal assessment pruning
  continues.
- Benchmarks/load harnesses: existing read-model/scan-batch/agent scale tests
  remain; new `TestFixVerifyPlanScale` covers 300 / 1,000 / 10,000 endpoints and
  100,000 findings. Measured (3 samples, cached revision index):
  10,000 endpoints/100,000 findings → Fix Plan page p95 23.9 ms, filtered plan
  p95 245.5 ms, summary p95 88.5 ms; 1,000 endpoints → 24.5 / 28.6 / 10.3 ms;
  300 endpoints → 44.4 / 18.2 / 8.4 ms. Raw output:
  `docs/quality/performance/fix-verify-scale-final.txt`. First request after a
  remediation change rebuilds the summary index (single full stream); the
  trigger-based revision bump adds ~0.26 ms/row to bulk synthetic seeding,
  documented as a backlog optimization. Remaining live capacity gates (24h soak,
  10k simultaneous held 25s claim long-polls, concurrent exports/intel sync,
  reconnect storm) remain documented but not executed here (see
  `CLANKER_FIX_VERIFY_IMPLEMENTATION_PLAN.md`).
