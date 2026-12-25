# Safe, verified rollback

**Status:** implemented by Prompt 07 (tracker [#30](https://github.com/derekzacharias/clanker/issues/30), P0-7). Builds on attempts, windows/retries, transactional receipts, verification causality, and result recovery.

## Observed change classification

`patch_attempts.change_outcome` records an explicit observed outcome derived from the final result (and backfilled for unambiguous legacy results during migration):

- `changed` — successful, healthy result with non-empty before/after values that differ (package versions for `apt`/`dnf`, OS build for `windows_update`/`wusa`).
- `noop` — `already_applied=true`, or equal observed before/after values.
- `uncertain` — failed/unhealthy result, missing before/after observation, or unknown state. A `noop` or `uncertain` attempt can never authorize a rollback; only `changed` can.

## Server-side rollback eligibility (`RollbackOperationWithApproval`)

Before creating any rollback operation, the server validates the **exact current attempt** of the source operation:

- operation is in an applied/verification/settled state (not failed/canceled/rolled_back/missing);
- no existing non-failed parent rollback chain for the operation;
- attempt exists, is not `legacy_ambiguous`, has `change_outcome=changed`, and has a successful observed result with recorded before/after values;
- no later successful operation (`applied`, `reboot_required`, `verification_pending`, `verified`, `partially_verified`, `still_present`, `inconclusive`) changed the same asset and package (Linux) or any Windows update (Windows) — intervening updates require reconciliation;
- supported manager only: `apt`/`dnf` need package name plus observed prior/current versions; `windows_update`/`wusa` need KB plus observed prior/current builds; other managers return an explanatory "automated rollback is not supported; use documented recovery path" reason;
- a fresh approval window is required: optional `window_start`/`window_end`/`scheduled_for`/`reboot_policy` body is validated by `parseApproval` (invalid/expired windows rejected), or a backward-compatible one-hour immediate window is created for the authenticated admin request. `approved_by`/`approved_at`/window/policy are recorded on the new operation and attempt; rollback attempts default `allow_reboot=false`.

Rejections are explicit `409` (`ErrNotRollbackable`) messages explaining no change/already applied, uncertain outcome/reconciliation, later intervening operation, missing observed recovery target, or unsupported platform/servicing path.

## New operation and immutable history

- Rollback creates a **new** `patch_operations` row (`kind=rollback`, `original_operation_id` set) and a new immutable attempt (`original_attempt_id` set to the source attempt). The target is the exact observed prior value:
  - Linux: `target_version`/`previous_version` = observed `before_version`; agent rollback preflight/dry-run rechecks exact version availability and fails safely if the trusted repository no longer offers it.
  - Windows: `kb` = installed KB, `target_build` = observed `before_build`; agent uses fixed `wusa /uninstall /kb:...` and verifies KB removal/build, never an arbitrary script; if KB removal is unavailable/fails, rollback fails and reports why. Documented recovery guidance remains available.
- Result ingestion for the rollback attempt records its own observed before/after values, `change_outcome`, and standard/handover states (`applied` then `verification_pending`; `reboot_required` when a restart is pending; `failed` on failure). The original operation and source attempt are **never mutated** by rollback execution, success, or failure.

## Reversal verification and receipt

- On successful rollback adapter result (healthy), a dedicated verification scan task is queued and bound to the rollback attempt (or, for restart-required rollback, queued after a changed boot marker/reconnect via Prompt 05/06).
- When that report derives, `verifyRollbacksFromReport` requires: matching verification task ID/positive task attempt, complete evidence scope (`packages` for APT/DNF; `windows_build`/`windows_updates`/`packages` for Windows), changed boot marker when required, and inventory consistency where present (Linux package at observed prior version; Windows build matching prior build or KB absent). Only then does it record a `rolled_back` receipt (with attempt/task/sequence/boot provenance) and call `MarkRollbackVerified`, transitioning the rollback operation/attempt to `rolled_back` with verification note. The original action/receipt remains intact.
- Failed recovery stays `failed` with no rollback receipt; uncertain/incomplete post-reversal scans leave the rollback pending (not verified).
- Control/API schema additions: attempt `change_outcome`; rollback request optional approval fields; add `rolled_back` receipt outcome and task/sequence/boot provenance fields; `GET /api/patch/operations/{id}/attempts` exposes the attempt outcome and original link.

## UI

- The Rollback control is presented only when the server-supported platform, observed changed result, non-noop/non-uncertain outcome and before/after values are present. For no-op, uncertain, missing-observation, already-rollback/unsupported operations, an explanatory disabled text state is shown instead of an enabled button (e.g., "Rollback unavailable: the patch reported no change (already applied).").
- The confirmation dialog shows the exact observed before → after transition and recovery target; explains that fresh authorization/preflight/dry-run checks apply and that unavailable targets fail safely; manual recovery guidance remains available on the Fix Plan.

## Tests

- `internal/vuln/api/patchops_rollback_test.go`: `TestReviewRollbackAlreadyApplied` (no-op `already_applied` 2.0→2.0 rejected, no rollback op/task created), `TestRollbackActualUpgradeVerifiesAndPreservesOriginal` (expired approval rejected; actual 1.0→2.0 rollback targets exact observed 1.0; successful reversal + independent scan → `rolled_back` receipt with task/sequence provenance; original operation/attempt/receipt unchanged), `TestRollbackRejectsInterveningUnknownAndFailedRecovery` (later 3.0 operation rejected; missing before observation uncertain rejected; failed recovery stays failed with no rollback receipt and original history intact).
- `web/src/test/fix-verify.test.tsx`: no-op operation renders disabled explanatory rollback state and no enabled Rollback button.
- Existing agent rollback adapter tests (APT/DNF/Windows KB removal), migration, prompt 01–06 suites and full Go/web suites remain green; see handoff for exact commands.
