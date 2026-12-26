# Patch attempt identity and lifecycle invariants

**Status:** implemented by Prompt 01 (tracker [#34](https://github.com/derekzacharias/clanker/issues/34), P1-14).  
**Schema owner:** `internal/vuln/patchops/store.go` (`patch_attempts`, additive `patch_operations.attempt_id`) and `internal/vuln/remediate` (`attempt_id` on `remediation_actions`, `verification_action_items`, `verification_receipts`).

## Identities

| Identity | Owner | Meaning | Mutability |
| --- | --- | --- | --- |
| `action_key` | patchplan / remediation item | Stable grouping key for asset + product/ecosystem/category/fix applicability. Used by the Fix Plan UI. | Never changes for the same grouping scope. |
| `action_id` | patchplan | `ACT-...` hash of `action_key`, kept as the legacy/API grouping identifier. | Stable across repeat fixes. |
| `operation_id` (`POP-...`) | `patch_operations.id` | Stable API identifier for a requested managed operation. | Immutable. |
| `attempt_id` (`PAT-...`) | `patch_attempts.id` | Immutable execution attempt identity. One operation has one or more attempts; each has its own frozen request/target/baseline/scope and authorization snapshot and its own state/result/evidence. | Never reused or rewritten. Created by `RequestOperation`, `RetryOperation` (fresh attempt) and `RollbackOperation` (new operation + attempt). |
| `task_id` + lease attempt | `agent_tasks` | Transport delivery/lease identity. A task row binds to one `attempt_id`; the server validates task owner, task lease attempt, `operation_id` and `attempt_id` on result ingestion. | Task status/lease changes; patch attempt history does not. |
| `scan_task_id` | `patch_operations` / `patch_attempts` | Post-install verification scan task linked to the current attempt. | Set when verification is opened. |
| `remediation action row id` | `remediation_actions.id` | First attempt uses the legacy grouping `action_id` (`ACT-...`) to preserve existing API identifiers. Later attempts use a deterministic scoped ID (`<ACTION_ID>-<hash(attempt_id)>`), so each execution has its own counts/evidence row. Manual replay against an action with managed attempts gets its own scoped row instead of overwriting managed history. | Action lifecycle fields change; attempt association and payload fields are preserved. |
| `receipt_id` (`VR-...`) | `verification_receipts.id` | Immutable verification receipt identity, hashing `action_id`, `attempt_id`, item, verification report, outcome and source. Existing legacy receipt IDs remain valid. | Immutable (insert-or-ignore idempotency). |

## Immutable attempt snapshot

`patch_attempts` freezes at creation/approval:

- Endpoint and executor binding: `asset`, `agent_id`, `platform`, `kind`, `manager`.
- Update target and installed baseline: `package_name`, `installed_version`, `target_version`, `target_build`, `kb`, `previous_version`, `restart_required`, `item_ids_json`, `plan_json`.
- Authorization: `approved_by`, `approved_at`, `window_start`, `window_end`, `scheduled_for`, `reboot_policy`, `allow_reboot`.
- Attempt identity/sequence: `id`, `operation_id`, `attempt_no`, `original_attempt_id` (for a rollback attempt), `legacy` / `legacy_ambiguous`.

Only this attempt's lifecycle fields change while it progresses: `state`, `task_id`, `task_attempt`, `scan_task_id`, `result_json`, observed `before_version`/`after_version`/`before_build`/`after_build`, `already_applied`, `restart_pending`, `outcome_at`, `note`, timestamps. Nothing in the implementation updates a prior attempt row when a retry, later repeat fix, rollback, or final result arrives.

## Lifecycle invariants (binding for Prompts 02–08)

1. **Request / approval (Prompt 02).** `RequestOperation` creates the operation plus attempt 1 with frozen request/target/baseline/scope and state `awaiting_approval`. `ApproveOperation` and `CreateCampaign` freeze approval/window/reboot once on that attempt and never rewrite them. Prompt 02 must treat the attempt's own authorization as the only authority, carry its bounds in the wire payload, and recheck at dispatch, claim and agent start; malformed legacy authorization fails closed. An old attempt's authorization is never a fallback for a retry.
2. **Retry (Prompt 03).** A retry creates a new attempt row (`attempt_no = MAX+1`) under the same operation with a fresh approval/window and the prior target/baseline/scope snapshot. The prior attempt's authorization, state, result and timestamps stay untouched. The operation's current projection points to the new `attempt_id`. Prompt 03 must schedule and claim using that attempt's window, not the parent campaign window.
3. **Receipts (Prompt 04).** Every verification action, action item and receipt carries its execution `attempt_id`. Manual and managed paths must persist item state, counts and attempt-specific receipt in one transaction. Retrying/replaying valid evidence yields exactly one receipt per qualifying attempt/finding/outcome; prior attempts keep their own receipts.
4. **Post-change verification (Prompt 05).** Verification evidence must bind to the exact endpoint, attempt, post-change scan request/task and scope; the current code links `scan_task_id` to the current attempt, and Prompt 05 must turn that link plus causal ordering into the qualifying proof rule. Older/pre-change reports must never verify a later attempt; ambiguous ordering stays open. A new verification receipt includes its attempt ID.
5. **Result recovery (Prompt 06).** Durable result replay is keyed by endpoint + task + attempt + operation + digest. Duplicate or late results may only settle the matching current attempt; tasks/operations/capacity reconcile consistently. An expired lease or unknown attempt cannot mutate a newer attempt.
6. **Rollback (Prompt 07).** Rollback is a new operation/attempt with `original_attempt_id` set to the exact changed attempt. Eligibility must use that attempt's observed change and current state. Attempts marked `legacy_ambiguous` are rejected for rollback (`ErrNotRollbackable`) and verification; do not infer an original attempt from a shared action key.
7. **Canaries (Prompt 08).** Batch planning chooses distinct endpoint identities first, then groups their attempts; attempt state determines batch hold/advance so one host's related work remains atomic per stage.

## Result and evidence matching

- Wire payloads carry `attempt_id` (`patchwire.Operation` and `Result`). The agent copies the operation attempt ID into its result.
- `CompleteOperation` validates the task owner (`agentID`), task kind, lease attempt, unexpired lease, result `operation_id` (when present) and result `attempt_id` (when present), plus task binding. Unknown/wrong attempts or wrong operations return `ErrTaskStale`. The result updates only the operation projection and the matching attempt row; a duplicate delivery is idempotent; a result for a prior task after a retry is rejected because the operation no longer points at that task/attempt.
- `finishManagedVerification` passes the current `attempt_id` to `remediate.ApplyAction`. Verification writes and receipts are keyed by that attempt's scoped action row. `SyncActionStates` joins `patch_operations.attempt_id = remediation_actions.attempt_id` (and requires both the attempt and action not be `legacy_ambiguous`); it no longer synchronizes by shared `action_id`.
- A later fix/attempt therefore cannot move an earlier verified operation back to pending: the earlier attempt's action row keeps its verified state and the earlier operation/attempt row matches only that action row.

## Legacy migration and ambiguity

`patchops.New` performs additive, idempotent migration after `remediate.New` has added its columns:

- Every existing `patch_operations` row without an attempt gets one deterministic legacy attempt ID (`PAT-LEGACY-<hash>`), with fields/result copied from the operation snapshot and `legacy=1`. Existing operation/task/scan/report IDs are preserved.
- Legacy attempts whose `action_id` is shared by more than one legacy operation are marked `legacy_ambiguous=1`.
- Legacy `remediation_actions` rows are linked to a legacy attempt only when exactly one candidate exists (matching `action_id`, or `action_key` + asset); ambiguous rows are marked `legacy_ambiguous=1` with no `attempt_id`. `verification_action_items` and `verification_receipts` are backfilled only from unambiguous action links; ambiguous links stay unbound.
- Ambiguous legacy attempts/actions are preserved for history but cannot grant verification (`evaluateVerificationsTx` skips them; `MarkVerifiedWithReceipt` refuses them) or rollback (`RollbackOperation` returns `ErrNotRollbackable`). They remain visible for reconciliation.
- Repeated startup/migration runs do not create new attempt IDs, duplicate attempts, or change link decisions.

## Read model and API

- `GET /api/patch/operations` and `GET /api/patch/operations/{id}` include `attempt_id` on each operation (current attempt projection).
- `GET /api/patch/operations/{id}/attempts` returns immutable attempt history (`items`, `total`) for authorized readers.
- `remediation_actions`, `verification_action_items` and `verification_receipts` expose `attempt_id` where serialized; `VerificationAction` also exposes `legacy_ambiguous` for operator visibility.
- `remediation_items.action_id`/`action_key` remain the stable Fix Plan grouping fields.
- No new scheduler or queue was introduced; the existing patch scheduler/task lease path remains authoritative.

## Tests and evidence

- `internal/vuln/api/patchops_attempt_test.go`: `TestReviewActionReuse` (two target versions, distinct attempt IDs, first verified history/receipt unchanged, repeat report replay conflict leaves evidence intact), `TestPatchAttemptResultValidationAndHistory` (unknown attempt, wrong operation, wrong endpoint rejected; duplicate result idempotent), `TestRetryCreatesFreshAttemptAndPreservesHistory` (retry creates attempt 2; old attempt frozen; late old result rejected).
- `internal/vuln/patchops/attempt_migration_test.go`: old-schema DB migration, unique vs ambiguous legacy associations, deterministic IDs, idempotent replay, verification/rollback blocked for ambiguous, rollback allowed for unique legacy.
- `internal/vuln/remediate/attempt_identity_test.go`: attempt-scoped remediation action rows and receipts, first attempt history preserved across a repeat fix, idempotent report replay.
- `internal/vuln/agent/patch_test.go`: result carries `attempt_id`.
- Existing patch, remediation, fleet lease, agent and full Go regression suites remain green; see Prompt 01 handoff for exact commands/results.
