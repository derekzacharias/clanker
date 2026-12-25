# Approved patch window authorization

**Status:** implemented by Prompt 02 (tracker [#28](https://github.com/derekzacharias/clanker/issues/28), P0-5). Builds on the immutable attempt identity from Prompt 01 ([patch-management-attempt-identity.md](./patch-management-attempt-identity.md)).

## Authoritative authority

The only execution authority for a managed patch is the immutable `patch_attempts` row's **approved, start-inclusive and end-exclusive UTC maintenance window**, bound to the attempt, operation, endpoint (agent) and asset:

- `attempt_id`, `operation_id`, `agent_id`, `asset` — binding.
- `window_start <= now < window_end` in UTC — valid execution window.
- campaign state (when `campaign_id` is set) must be `approved` or `deploying`; a stopped/canceled/completed campaign revokes authorization before execution. Campaign window bounds are **not** used as authority, so later retry attempts can use their own approved window (scheduling for retries is completed in Prompt 03).
- legacy ambiguous attempts remain denied.

Validated authorization is propagated to the agent in `patchwire.Operation.Authorization`:

```json
{
  "attempt_id": "PAT-...",
  "operation_id": "POP-...",
  "agent_id": "AGT-...",
  "asset": "web01",
  "status": "authorized",
  "window_start": "2026-12-25T12:55:00Z",
  "window_end": "2026-12-25T13:00:00Z",
  "reboot_policy": "manual",
  "allow_reboot": false
}
```

`Operation.Wire()` omits `Authorization` when bounds/identity are malformed; the agent treats a missing, malformed, mismatched, revoked or expired authorization as a hard failure before any installer runs. Assessment-only agents continue using the unchanged scan task path.

## Enforcement points

1. **Scheduler dispatch (`QueueDue` / `queueOperationTx`)**: before creating a task, revalidates the current attempt binding, state, UTC window and owning campaign state. Expired/malformed/revoked approved operations transition to `missed_window` or `canceled` with a stored reason and agent event, and never create a task. `QueueDue` also sweeps queued tasks whose authorization expired or was revoked after queueing, marks them `missed_window`/`canceled`, fails the queued task, records the reason/event, and frees concurrency capacity for unrelated work.
2. **Atomic claim (`AuthorizeClaim`)**: clicking claim on an endpoint first claims the transport task through the existing lease path, then atomically revalidates the attempt authorization and campaign state in a patchops transaction. Invalid work is expired (`missed_window` / `canceled`, task failed, reason/event recorded, capacity freed) and the claim endpoint continues to look for eligible work instead of delivering it. A valid claim transitions the operation/attempt to `running` and returns the wire payload with authorization.
3. **Agent start (`ValidatePatchAuthorization` / `RunPatchOperation`)**: checks the authorization binding (status `authorized`, attempt/operation/agent/asset match, expected agent identity when known), rejects missing/malformed bounds, and requires `window_start <= now < window_end`. Every adapter runs only after this gate; a rejection returns a failed result without invoking any command.
4. **Completion and overrun**: an installer that started inside its window may finish after the window closes; the result is accepted and recorded as `window_overrun=true` with an explanatory note on the operation/attempt. It releases running capacity and does not authorize a new installer. The agent sets `patchwire.Result.WindowOverrun` when completion is at/after `window_end`.
5. **Automatic reboot**: after delivering the result, the agent reboots only when `CanAutoReboot` is true — successful install, restart pending, explicit `allow_reboot`, no window overrun, and revalidated authorization still inside the window at restart time. A manual/automatic restart outside the window is withheld and logged; no restart occurs after the cutoff.
6. **Manual/queued cancellation**: cancellation of approved/queued work remains immediate for future starts; a running installer is never interrupted by a window expiry. API authorization (`/api/patch/*` mutations admin-only, unauthenticated calls rejected) is unchanged.

## States and visibility

- New operation/attempt state: `missed_window` (window expired before start, malformed authorization, or valid claim refused because the authorization is no longer valid). Stopped/canceled campaigns use `canceled` with the campaign reason.
- Operations keep `window_start`, `window_end`, `note`, and attempt history; the UI shows the note/reason, maps `missed_window` to the critical tone, and excludes `missed_window`/`failed` from the active-operation count. Attempt history records `window_overrun` and observed completion/outcome details.

## Clock and replay handling

- All bounds are parsed and compared as UTC RFC3339. The server passes its store/API clock through scheduler, claim and result paths; the agent accepts an injected clock for unit tests. Tests cover exact `window_start` (accepted), exact `window_end` (rejected), before-start (rejected), after-cutoff (rejected) and completion overrun.
- Replay/stale protection uses the existing trust path: per-agent bearer credentials, task lease attempt, operation/attempt binding and server result validation (`operation_id`, `attempt_id`, task attempt, owner). No new signing scheme is claimed; there is no signed payload feature. A replayed old task/authorization is rejected by expired bounds or mismatched attempt/lease and cannot mutate a newer attempt.
- Disconnected agents returning after expiry receive no task; the scheduler/claim path marks the queued work missed-window and frees capacity.

## Tests

- `internal/vuln/api/patchops_window_test.go`: `TestReviewWindowAtClaim` (queue 12:59, claim 13:10 rejected; exact beginning accepted; exact ending rejected; malformed bounds; stopped campaign between queue and claim; wrong endpoint; unauthenticated approve; audit/note), `TestClaimPayloadAuthorizationFields` (wire payload bounds/binding/status), `TestWindowClosesDuringRunningInstallerRecordsOverrunAndReleasesCapacity` (overrun recorded, state verification_pending, capacity released), `TestSchedulerExpiresQueuedTaskAndFreesCapacity` (sweep expiry, task failed, next eligible operation queued).
- `internal/vuln/agent/patch_test.go`: `TestPatchAuthorizationBoundaries` (before/start/in-window/end, wrong endpoint, malformed, tampered attempt, revoked), `TestPatchAuthorizationFailsClosedBeforeRunner` (missing/expired authorization produces zero runner calls), `TestPatchWindowOverrunAndRebootWithheld` (overrun completion, automatic reboot withheld at/after cutoff and for wrong endpoint, valid in-window reboot allowed).
- Existing patchops, remediation, fleet lease, agent and full Go suites pass; `gofmt`, `go vet`, targeted race tests, web lint/build/tests and docs consistency are recorded in the Prompt 02 handoff and backlog status.
