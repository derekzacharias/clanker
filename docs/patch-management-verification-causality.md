# Post-install and post-reboot verification causality

**Status:** implemented by Prompt 05 (tracker [#29](https://github.com/derekzacharias/clanker/issues/29), P0-6). Builds on attempt identity (Prompt 01), window authorization (Prompt 02), retry attempts (Prompt 03), and transactional receipts (Prompt 04).

## Recorded install and evidence provenance

- `patchwire.Operation.Result` records installer `started_at`, `completed_at`, `stage`/result phase, `healthy`, before/after version/build, `restart_pending`, `window_overrun`, and the pre-change host `boot_id`. Agents populate boot markers on Linux via `/proc/sys/kernel/random/boot_id` and reports carry `metadata.boot_id` (assessment scan sets it when available).
- `patch_attempts` freezes/records `installer_started_at`, `installer_finished_at`, `result_phase`, `boot_required`, `boot_marker` after result ingestion. `patch_operations`/attempt states distinguish:
  - `applied` (installed, verification not yet linked) / `verification_pending` (verifying),
  - `reboot_required` (installed, waiting for a new boot marker and fresh post-boot scan),
  - `verified`, `still_present`, `conclusive` outcomes `partially_verified`/`inconclusive`, `failed` (including installed-but-unhealthy proof), `rolled_back`, and `needs_reconciliation` for ambiguous recovery (used by later recovery work).
- `remediation_actions` records `installer_started_at`, `installer_finished_at`, `boot_required`, `boot_marker` and the expected `verification_task_id`. `verification_receipts` additionally records `verification_task_id`, `verification_task_attempt`, `verification_sequence` and `boot_id` for the qualifying evidence.
- `processReportDerivation` fills report metadata `task_id`, `task_attempt` and `sequence` from the authenticated `runs` receipt (not from trust in the report body).

## Qualifying evidence rule (`verificationEvidenceQualifies`)

For every pending verification action, a report is ignored (leaving the item/action open; no verified or still-present receipt) unless:

1. **Attempt binding:** action is not legacy ambiguous.
2. **Reboot gate:** if `boot_required`, report `metadata.boot_id` is non-empty, the recorded pre-change `boot_marker` is non-empty, and the boot markers differ (a changed boot marker). A pre-boot or unknown-boot report is never accepted and never marks still-present/failure.
3. **Task gate:** if `verification_task_id` is bound (normal managed flow and post-reboot scan), report `metadata.task_id` equals it and `metadata.task_attempt > 0`. A delayed, wrong-task, wrong-attempt or overlapping scan cannot affect this attempt.
4. **Freshness fallback (manual/external or legacy):** when no task binding/boot gate exists, the report must start and finish at/after the recorded fix `applied_at`, and distinct from the previous baseline report via existing stale-report logic. A pre-change report delivered late (the `TestReviewLateEvidence` scenario) is ignored.
5. **Scope gate:** existing per-item `evidence_scope` completeness still applies via `ScopeVerdict`; complete scopes produce verified/still-present outcomes, incomplete scopes produce inconclusive/open per existing semantics, and complete + absent finding produces exactly one attempt-specific receipt in the same reconciliation transaction.

The same rule is applied before reopening a pending/applied item from a report that still contains the finding, so a delayed still-present report neither reopens nor blocks a healthy campaign; a genuinely post-change still-present report records `still_present` once. Wrong endpoint/report host is already rejected at ingestion and by asset matching.

## Reboot lifecycle

- A successful `done`/healthy result with `restart_pending=true` transitions the operation/attempt to `reboot_required` and records a pending verification action with `boot_required`/`boot_marker`, **without** queueing a verification scan that could close before reboot.
- On reconnect, the agent check-in carries its current `boot_id`. `handleAgentBoot` finds reboot-required attempts whose recorded marker differs, queues one post-boot verification scan, binds it to the action (`BindVerificationTask`) and marks the operation `verification_pending`; the scan report must then satisfy the reboot + task gates.
- For a manual reboot (or when a fresh post-boot complete report arrives directly with a changed boot marker), the changed boot marker alone qualifies the report; the pre-boot marker and any missing-boot report are rejected.
- Automatic reboot remains gated by Prompt 02 (`CanAutoReboot`: healthy install, restart pending, explicit allow_reboot, no window overrun, valid window at restart time). Result is always delivered before any restart.
- A `done` result with `healthy=false` (installed but unhealthy) stays `failed` with the result proving the after version/health failure; no verification receipt or verified success is produced. `applied`/`verification_pending`/`verified`/`still_present`/`inconclusive`/`reboot_required`/`failed`/`needs_reconciliation` remain distinct statuses. Native install success/no-op alone never creates a receipt.
- Historical attempts remain separate: each attempt/action has its own task binding and receipt; a late report from a prior attempt cannot match a later attempt's expected task.

## Tests

- `internal/vuln/remediate/verification_freshness_test.go`: `TestReviewLateEvidence` (delayed pre-change clean scan ignored; later complete post-change scan verifies once; replay no duplicate), `TestDelayedStillPresentEvidenceDoesNotBlockLaterVerification` (pre-change still-present ignored; post-change still-present recorded once), `TestManualRescanTaskProvenanceOverridesClockSkew` (task-bound fresh scan accepted despite clock skew; wrong task rejected).
- `internal/vuln/api/verification_freshness_test.go`: `TestManagedVerificationFreshnessAndTaskProvenance` (pre-change clean and still-present reports ignored; task-bound scan with sequence verifies; receipt carries task/attempt/sequence; wrong task cannot alter proof), `TestManagedRebootVerificationFlow` (manual and automatic reboot policies: `reboot_required`, no pre-boot scan queued, pre-boot clean report ignored, changed boot + checkin-bound scan or direct post-boot report verifies), `TestManagedHealthFailureShowsInstalledUnhealthyWithoutVerifiedProof`.
- Existing `77 verified / 2 still present / 1 inconclusive`, incomplete-scope, retention, two-attempt history (`TestReviewActionReuse`), prompt 02/03/04 tests and full Go suite remain green; see handoff for exact commands/race/web checks.
