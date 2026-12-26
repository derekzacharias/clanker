# Bulk campaign fleet lookup optimization

This document records the Prompt 10 work package (issue #37, P1-17): remove the
per-action full fleet read from bulk managed campaign creation without changing
endpoint eligibility, skipped reasons or API results.

## Problem

`POST /api/patch/campaigns/from-actions` loops over every selected action and
called `buildManagedOperationRequest` for each one. That helper called
`agentForAsset`, which called `fleet.List(ctx)` every time. With 300 actions on
300 agents the request decoded 90,000 agent rows; at 5,000 actions and 5,000
agents it would decode 25,000,000 rows. The same loop also repeated remediation
action-item queries, analyst-state reads and per-action planning.

## Implementation

- Added `fleetAgentIndex` in `internal/vuln/api/agent_index.go`. Bulk campaign
  creation creates one request-scoped index per request via
  `newManagedBuildContext`; the index loads the fleet once on first lookup and
  resolves assets by case-insensitive host.
- Resolution intentionally preserves the historical `agentForAsset` behavior:
  the first non-revoked agent in `fleet.List` order (most recently seen first)
  wins. Duplicate hostname entries are ignored after the first active entry
  rather than silently overwriting the resolved agent ID (the previous
  fixverify map pattern used last-wins). Revoked agents are skipped; missing
  agents still produce `agent_required`; offline but opted-in agents remain
  schedulable exactly as before; opted-out agents still produce
  `endpoint_not_opted_in`.
- The index lives only for one request. Campaign creation still re-reads
  `revoked` and `managed_patching` from the agents table in the
  `CreateCampaign` transaction. Queueing re-checks the current agent row, and
  `AuthorizeClaim` now also re-checks revoked/opted-in capability at claim time;
  the scheduler sweep in `QueueDue` fails an unclaimed queued operation if the
  endpoint is revoked or disables managed patching after queueing. Claim
  authorization still validates the immutable attempt, maintenance window and
  owning campaign.
- Added `remediate.Store.ItemsForActionIDs`, a bounded `IN` query (400 IDs per
  chunk) with the same per-action ordering as `ItemsForActionID`, and used it
  once per bulk request. `buildManagedOperationRequest` shares the already
  loaded analyst overlay through `fixPlanInputFromItemsWithStates` instead of
  re-reading it per action; the background-context analyst lookup inside the
  shared helper is no longer used on the managed request path.
- Campaign cleanup after a partial explicit failure uses a bounded
  background context (5 seconds) so a canceled or timed-out request can still
  cancel operations it already created. A canceled request context creates no
  campaign and no operations.
- Added an additive atomic `fleet.Store.ListCalls()` counter used by tests and
  benchmarks to verify that one bulk request performs one full fleet read. No
  schema migration was required.

API behavior is unchanged: the campaign response, `created`, `skipped` reasons,
cleanup on explicit failure, duplicate action ID handling, canary rules and
permission checks are identical. Direct requests still require the existing
admin/operator authorization; the test suite's permission inventory covers
`POST /api/patch/campaigns/from-actions` as `PermAdmin`. No cached fleet or
authorization state is shared across requests.

## Tests

- `TestReviewBulkFleetLookup300OneListAndMixedEligibility`
  - Seeds 300 agents/actions with offline, opted-out, revoked and missing
    endpoints.
  - Compares the request index resolution against the legacy full-list scan for
    every asset.
  - Runs a scope-based campaign and asserts `Created=270`, `endpoint_not_opted_in=10`,
    `agent_required=20`, and exactly one `fleet.List` call for the 300 actions.
- `TestReviewBulkExplicitCampaign300CompleteAndNoDuplicateTasks`
  - Seeds 150 endpoints with 2 actions each (300 selected actions, multiple
    actions per endpoint) and calls the explicit campaign endpoint.
  - Asserts one fleet read, all 300 operations returned with no duplicates,
    150 logical endpoints in the campaign summary, and no duplicate task
    bindings (`operations with task == distinct tasks == patch tasks`).
- `TestBulkAgentIndexDoesNotOverwriteDuplicateHost` proves first-active
  resolution, revoked-only and missing-host behavior.
- `TestBulkCampaignClaimRevalidatesChangedEndpoint` disables managed patching
  or revokes an endpoint after campaign creation; claim is refused/failed and
  the operation becomes `failed` rather than delivering a patch task.
- `TestBulkCampaignCanceledContextCreatesNothing` verifies cancellation leaks
  no operation.
- `TestBulkItemsForActionIDsMatchesSingles` verifies batched item ordering
  matches the single-action query.
- `TestPatchCampaignScale` is an opt-in harness
  (`CLANKER_GUARD_CAMPAIGN_LOAD_TEST=1`) for full campaign creation at
  300/1,000/5,000 endpoints.

## Benchmarks and query counts

Environment: Linux amd64, Go 1.27.5, Intel Xeon X5650 @ 2.67GHz (8 logical
CPU), 7.2 GiB RAM, `modernc.org/sqlite`, isolated temporary SQLite databases.
All data is simulated fixture data; no real endpoint or installation is
involved. Measurements call the HTTP handler directly and include JSON decode,
lookup, operation/campaign creation, queueing and response serialization; they
exclude network transport and seeding time.

### Lookup-only benchmark

Command:

```bash
go test -run '^$' -bench '^BenchmarkReviewFleetLookup300$' -benchtime=1x -benchmem ./internal/vuln/api
```

300 agents and 300 asset lookups:

| Approach | Latency | Allocated | Allocs/op | Fleet `List` queries |
| --- | ---: | ---: | ---: | ---: |
| Per-action full fleet read | 1,245.43 ms | 184,908,112 B (176.3 MiB) | 3,164,744 | 300 |
| Request-scoped index | 3.64 ms | 616,312 B (0.59 MiB) | 10,549 | 1 |

### Full campaign creation, before vs after

The "before" column was measured at commit `7e304ff` (before this change) in a
detached worktree using the same fixture and request shape; the "after" column
was measured on this branch. Each size created one action per endpoint and one
campaign with all actions explicitly selected, an open maintenance window,
`canary_count=1`, `max_concurrency=4`, `stop_on_failure=true`, and background
jobs disabled. "Action-item queries" counts
`ItemsForActionID`/`ItemsForActionIDs` SQL queries; "fleet queries" counts
full `fleet.List` reads. Per-operation writes and campaign transaction queries
also occur and are included in latency/allocation.

| Endpoints / actions | Before latency | After latency | Before allocation | After allocation | Fleet queries before → after | Action-item queries before → after |
|---:|---:|---:|---:|---:|---:|---:|
| 300 / 300 | 2,256 ms | 736 ms | 167.46 MiB | 14.48 MiB | 300 → 1 | 300 → 1 |
| 1,000 / 1,000 | 15,925 ms | 2,167 ms | 1,633.79 MiB | 47.26 MiB | 1,000 → 1 | 1,000 → 3 |
| 5,000 / 5,000 | 346,699 ms | 11,289 ms | 44,325.19 MiB | 235.53 MiB | 5,000 → 1 | 5,000 → 13 |

The 5,000-endpoint baseline run was retained despite its ~5.8 minute runtime to
avoid reporting extrapolated numbers. The batched item query count is
`ceil(actions/400)`; the fleet read count is always one per request regardless
of action or endpoint count. After optimization, a 150-endpoint/2-action case
(300 actions) also completed with one fleet read and no duplicate operations or
tasks. These are simulated SQLite fixture results, not live patch execution or
production throughput claims.

## Compatibility and security decisions

- No database migration; no API timing or response contract change. The new
  `fleet.Store.ListCalls` method is additive.
- No cross-request cache, no shared mutable selection state, and no
  hostname-only overwrite of agent identity. Duplicate resolution order matches
  the old lookup.
- Fresh revocation, managed-patching opt-in and authorization are revalidated at
  campaign creation, queueing, scheduler sweep and claim time; campaign
  cancellation or endpoint revocation cannot deliver a queued patch task.
- No live endpoint, production service, GitHub state or release flag was
  modified. Platform execution validation remains outside this request
  performance package.
