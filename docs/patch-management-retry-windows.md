# Retry attempt scheduling

**Status:** implemented by Prompt 03 (tracker [#31](https://github.com/derekzacharias/clanker/issues/31), P0-8). Builds on [immutable attempts](./patch-management-attempt-identity.md) and [window authorization](./patch-management-window-authorization.md).

## Model

A retry is a fresh, immutable attempt (`attempt_no = previous + 1`, new `attempt_id`) under the same operation and campaign history. It gets its own administrator approval, maintenance window, scheduled time and reboot policy; the prior attempt's authorization, state, result, notes and timestamps are never modified.

The operation's current projection updates to the new attempt (`attempt_id`, `attempt_no`, window, scheduled time, approval, note). Campaign history (`operation.campaign_id`) is preserved, but the parent campaign is **not** reopened or replayed: only the explicitly retried operation runs, and successful endpoints or other batches are untouched.

## Scheduling and authorization precedence

- **Attempt bounds are authoritative.** Retry dispatch, claim and execution use the retry attempt's `window_start`, `window_end` and `scheduled_for`. Campaign window bounds are not used as retry authority.
- **Future retry stays pending.** At dispatch/scheduling, an operation whose attempt window or `scheduled_for` is still in the future is skipped and remains `approved`; it is not expired or queued early. Repeated scheduler ticks are idempotent: the first tick inside the window transitions `approved -> queued` under the existing `WHERE state = approved` guard; later ticks see `queued` and do not create another task.
- **Expired retry fails closed.** A retry whose own window expires before dispatch becomes `missed_window` with the expiry reason (and audit event); queued work that crosses its window before claim is expired by the scheduler/claim path from Prompt 02.
- **Parent campaign history.** A parent campaign stopped by its own window expiry or stop-on-failure no longer cancels an independently approved retry attempt (the campaign remains stopped for its other work); a parent campaign explicitly in `canceled` state revokes the retry. Prompt 02's campaign-state check is aware of retry attempt numbers for this purpose.
- **Campaign batch isolation.** Campaign batch scheduling/stop-on-failure cancellation queries exclude retry attempts (`attempt_no > 1`), while retries are scheduled by the individual-approved query under the global concurrency cap. Thus retrying one failed host never re-runs successful hosts or unrelated batches.
- **Eligibility recheck before retry creation.** `RetryOperation` verifies the prior attempt is not a successful install, not an unhealthy install requiring reconciliation, not an already-applied no-op, and not an uncertain/lost result (lease-expired/interrupted/reconciliation notes); it checks the endpoint agent still exists, is not revoked and has `managed_patching=1`, that open remediation findings still exist for the action, and that the parent campaign is not explicitly canceled. Refusals return explicit conflict reasons (409) and do not mutate prior history.
- **No unknown-result bypass.** Running/unknown lease results remain non-retryable until reconciled; Prompt 06 adds durable result replay/reconciliation.

## API, audit and UI

- `POST /api/patch/operations/{id}/retry` accepts the new window/scheduled/reboot policy, returns the operation with new `attempt_id`/`attempt_no`/window, and is admin-only (unauthenticated requests remain 401).
- `patch.retry` audit now includes asset, new attempt ID, window start/end and actor.
- `Operation` includes `attempt_id` and `attempt_no`; `GET /api/patch/operations/{id}/attempts` returns full prior/new attempt history (state, windows, result, notes, overrun).
- The retry modal shows the exact endpoint/target being retried, prior state/reason, that prior attempt and evidence are preserved, and that successful endpoints/unrelated batches are not repeated; the selected new window fields are the authority. The operation list shows the new attempt/window, note and a fetched attempt-history line for retried operations. Schedule/conflict errors surface through the existing error toast/friendly API error.

## Tests

- `internal/vuln/api/patchops_retry_test.go`: `TestReviewRetryNewWindow` (parent open at noon; retry for 16:00 stays approved at noon/15:59, queues exactly once at exact 16:00, valid claim succeeds, stale prior-attempt result rejected, prior attempt unchanged); `TestReviewRescheduleExpiredCampaign` (parent expired/stopped, retry executes once in own window, parent stays stopped and linked); `TestRetryExpiredWindowAndEligibilityConflicts` (expired retry missed_window, reason/audit, unauthorized/terminal conflicts); `TestRetryBlocksUncertainOutcomeAndSuccessfulTargets` (successful flow not retryable, lease-expired/unhealthy no-op guards, revoked endpoint recheck); `TestCanceledParentCampaignBlocksRetry`.
- Prior Prompt 01/02 regressions (`TestReviewActionReuse`, identity/result validation, `TestReviewWindowAtClaim`, overrun/capacity tests) remain green, along with the full Go suite, targeted race tests, web lint/build/tests and docs consistency checks.
