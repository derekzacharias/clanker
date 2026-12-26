# Distinct-endpoint canary batching

**Status:** implemented by Prompt 08 (tracker [#33](https://github.com/derekzacharias/clanker/issues/33), P1-13). Builds on immutable attempts, window authorization, verification causality and result recovery.

## Campaign planning (`CreateCampaign`)

- All requested operations are validated (`awaiting_approval`) and their endpoint agents checked for eligibility (enrolled, not revoked, `managed_patching=1`); ineligible endpoints fail closed with an explicit reason.
- Operations are grouped by **stable endpoint identity**: `agent_id` when known (so a duplicate hostname with distinct identities remains two endpoints), otherwise normalized asset name. Identity order follows first appearance in the ordered operation list (deterministic); existing endpoint groups are never split.
- `canary_count` is interpreted as **distinct endpoints**, not actions. The canary batch contains every selected action for the first `canary_count` endpoint groups; subsequent batches pack endpoint groups up to `max_concurrency` endpoint groups each (a host with multiple actions stays together even if it exceeds the numeric cap).
- If `canary_count` exceeds the number of distinct eligible endpoints, campaign creation fails with an explicit `canary_shortfall` (HTTP 400 for explicit selections); scope-based automation clamps to the eligible endpoint count and returns a `canary_shortfall` explanation in the response/audit rather than silently treating actions as hosts.
- Campaign read models include server-calculated `canary_endpoints` (display names), `canary_endpoint_ids` (stable identities), `canary_actions`, `canary_reboot_impact` (actions requiring restart) and `total_endpoints`, shown in the campaign list/UI for exact canary scope and reboot impact.

## Batch gating and concurrency

- A batch advances only when every operation in the batch is `verified` (all required canary actions and their post-change/post-boot health and verification evidence, including independent receipts from Prompts 04/05). Any `approved`/`queued`/`running`/`verification_pending`/`reboot_required`/`needs_reconciliation` or unknown/offline item keeps later batches held; failed/still-present/inconclusive or stopped-on-failure behavior continues to stop later batches and cancel pending later work with the existing reason.
- Concurrency continues to use global/campaign caps plus the one-pending-task-per-endpoint lease rule. Repeated scheduler ticks are idempotent; a batch advances once and does not duplicate tasks or start late outside the approved window.
- A failed/uncertain canary remains visible with its reason; a successful canary advances the next batch exactly once. Pending reboot (`reboot_required`) holds later batches until post-boot verification completes.

## UI and compatibility

- Campaign modal labels use **Canary endpoints** (distinct eligible endpoints; all actions on a selected endpoint stay in its canary batch).
- Campaign cards show canary endpoint names, unique count vs total endpoints, action count and anticipated restart impact from server calculations. The legacy `POST /api/patch/campaigns` API remains supported with the same payload shape (plus additive canary summary fields); action selection/legacy labels remain compatible.
- Scope-based `from-actions` campaigns report clamped canary shortfall explicitly; explicit selection fails closed. No recurring policy ring semantics were added (Prompt 27/28 scope).

## Tests

- `internal/vuln/api/patchops_canary_test.go`: `TestReviewCanaryHostCount` (four actions on three hosts, canary_count=2 → exactly two distinct hosts with all actions per host grouped and server summary fields), `TestCanaryShortfallAndAdvanceGating` (explicit shortfall rejected; unverified/reboot-required canary holds later batch; verification advances once without duplicate tasks), plus existing `TestManagedCampaignCanaryStopsOnFailedHealth`, `TestManagedCampaignFromActionsPolicyAndScope` and full Go/web suites.
