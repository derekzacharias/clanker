# Patch result durability and interrupted-lease recovery

**Status:** implemented by Prompt 06 (tracker [#32](https://github.com/derekzacharias/clanker/issues/32), P1-12). Builds on attempts, windows, retries, transactional receipts, and verification causality.

## Agent-side durable final outcomes

- `internal/vuln/agent/patch_outcome.go` adds `PatchOutcomeQueue`, a bounded per-enrollment queue beside the agent config (`patch-outcomes/`, or `patch-outcomes-<config-base>/` for non-default config files). Records are written atomically (temp → fsync → rename) with `0600` permissions and `0700` directory.
- Each record is bound to endpoint `agent_id`, `server`, `task_id`, positive task attempt, `operation_id`, immutable `attempt_id`, final `patchwire.Result`, canonical SHA-256 digest, and enqueue time. Identical enqueue is idempotent (same path returned); a different result for the same task/attempt/operation/attempt identity returns `ErrPatchOutcomeConflict` and preserves the original record. Maximum 25 entries / 8 MiB; overflow returns `ErrPatchOutcomeQueueFull` with existing unacknowledged evidence never evicted. Corrupt files are quarantined (`.corrupt`), not silently deleted.
- `runPatchTask` persists every final result (success or failure) before upload and removes it only after an authoritative 200 acknowledgement from `/api/agents/patch-result`. Upload retries remain bounded; if an outcome cannot be acknowledged it stays on disk for later replay.
- On reconnect/startup and before each poll, the watcher calls `flushPatchOutcomes`, which replays queued outcomes in order to `CompletePatchResult` and removes each only on acknowledgement. Replay sends the stored result only — it never invokes the installer again. Unrelated scan-task report queue behavior is unchanged.

## Server-side reconciliation

- `fleet.reapExpiredLeases` treats managed patch tasks differently from scans: an expired patch task lease is never automatically requeued/re-delivered (which could run a second installer). It is failed with note `lease expired: patch result unknown; reconciliation required`.
- `patchops.ReconcileExpiredTaskLeases` runs inside `QueueDue` and before claims; it marks any queued/running patch operation whose task failed with a lease-expired/reconciliation note (or whose running task lease is already past expiry) as `needs_reconciliation` with note `task lease expired before authoritative result; installed state unknown; reconciliation required` and a sanitized agent audit event (operation ID only, no tokens/raw output).
- `needs_reconciliation` is not counted as active `queued`/`running`, so global concurrency capacity is released for unrelated eligible hosts. The affected endpoint is held: existing approved operations for that agent are not dispatched (left approved, not failed), a queued task cannot be claimed while another attempt is unresolved, and campaign batches containing a `needs_reconciliation` operation do not advance (dependent canary/later batches wait).
- Retrying a `needs_reconciliation` operation is refused (`ErrNotRetryable`); the unknown install is not repeated automatically.
- A genuine late result with matching sender, task, task attempt, operation ID and immutable attempt ID is accepted once even after lease expiry: `CompleteOperation` allows the failed-lease-expired task status to be finalized by that matching result, clears uncertainty into `applied`/`reboot_required`/`failed` according to the reported outcome, and then follows the normal verification/reboot flow. Duplicate delivery after commit returns `duplicate:true` idempotently; wrong task/attempt/operation/endpoint is rejected with conflict/stale errors and cannot alter a newer attempt or verdict.

## Tests

- `internal/vuln/agent/patch_outcome_test.go`: protected file mode, persistence across reopen, idempotent enqueue/conflict, bounded queue refusal with no eviction, corrupt-file quarantine, safe remove guard.
- `cmd/clanker-guard-agent/patch_outcome_delivery_test.go`: failed delivery retains durable outcome; reconnect drain sends once, deletes only after 200 acknowledgement, and subsequent drain sends nothing.
- `internal/vuln/api/patchops_recovery_test.go`: `TestReviewLostReports` (global concurrency 1, expired lease marks operation/attempt `needs_reconciliation` and task failed, held endpoint stays approved/blocked, unrelated host proceeds in released slot), `TestLateResultAfterLeaseExpiryAcceptedExactlyOnce` (late matching result accepted, wrong-attempt rejected, verification/receipt produced once, duplicate commit-before-ack retry idempotent).
- Existing scan task lease tests (`TestTaskLeaseReturnsWorkFromADeadAgent`, `TestTaskLeaseEventuallyGivesUp`, `TestLateOutcomeFromAnObsoleteAttemptIsRefused`), prompt 01–05 suites and full Go suite remain green; see handoff for exact race/web/docs commands.
