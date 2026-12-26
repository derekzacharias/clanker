# Staged rollout rings (Prompt 28)

## Overview

Rollout rings extend reusable patch policies with ordered stages (for example
Pilot → Early → Broad). A ring policy occurrence freezes the resolved
endpoint/update scope, per-update/revision identity, earliest-ring endpoint
assignment and promotion criteria into an immutable deployment preview manifest
and frozen ring state. Promotion is evaluated **per stable update
identity/revision and ring** using independent verification evidence; it reuses
the existing manifest-bound `patchops` operation/campaign queue and scheduler,
not another execution engine.

## Ring configuration (versioned with policy)

`PatchPolicyConfig.rings` holds 2–5 ordered stages (optional; validated with the
rest of the policy draft):

| Field | Meaning |
| --- | --- |
| `name` | Unique readable stage name (Pilot / Early / Broad, etc.). |
| `group_ids` | Explicit endpoint group IDs for the stage; re-evaluated once when the occurrence freezes membership. |
| `wait_after_minutes` | Delay before opening this stage after the prior stage promotes for the same update revision. Must be 0 for the first ring; bounded 0–1440. |
| `min_verified` | Minimum independently verified successful observations required per update identity/revision in this ring (1–1000). |
| `min_success_rate` | Minimum verified/denominator success rate (0.01–1; default 1). Denominator is explicit (see below). |
| `require_no_failures` | Default true: any failed/still-present operation blocks promotion. |
| `require_no_unknown` | Default true: offline, pending reboot, no-op, inconclusive, unknown/pending and excluded slots block promotion. |

Policy validation requires at least one group per stage, unique stage names,
first-stage `wait_after_minutes=0`, and (for approval) automatic approval mode
within server-verified lab scope. Manual-mode ring policies can be saved as
drafts (including the staged template) but approval returns
`409 ring_requires_auto` — so ring templates are draft-only until verified
lab scope exists. The `staged-rollout` template pre-fills Pilot/Early/Broad
stages with placeholder groups (`pilot`, `early`, `broad`) that must be
replaced with real endpoint groups; it never activates automatically.

### Frozen assignment and deduplication

At policy occurrence evaluation, the manifest is built over the union of all
ring groups. Every canonical selected endpoint is assigned to the **earliest**
ring whose groups contain it; overlapping groups never duplicate an endpoint or
produce duplicate operations. `AssignmentsByStage` records unique endpoint
counts per stage. First-ring validation fails closed before any run or work:
missing/archived/unknown groups, an empty ring, or fewer pilot endpoints than
`min_verified` block the occurrence (`empty_ring:<name>`,
`pilot_capacity_insufficient:<name>`, `unknown_group_id`, `group_archived`).
Group membership changes after the occurrence do not expand the frozen run.

## Promotion criteria, evidence and denominators

For each update identity/revision and ring stage with its frozen campaign:

- **Verified** — operation state `verified` with healthy result; only this
  counts as success and toward `min_verified`/success rate.
- **Failed** — `failed`/`still_present` or unhealthy result.
- **Pending reboot** — `reboot_required`.
- **No-op** — `applied` with `already_applied` result.
- **Inconclusive** — `applied` healthy without independent verification,
  `inconclusive`, `needs_reconciliation`, `verification_pending`.
- **Offline** — frozen ring-assigned endpoints excluded as `endpoint_offline`
  in the manifest.
- **Unknown** — queued/approved/running/other nonterminal operations,
  endpoint-level non-offline exclusions, and update-specific target exclusions
  (stale source, held/declined disposition, not offered, missing
  capability/opt-in).
- **Denominator** = frozen eligible manifest target slots for the update/ring
  + endpoint/target exclusion slots assigned to that ring; **no offline,
  pending-reboot, no-op, inconclusive or unknown slot is silently removed**.
  Success rate = verified / denominator (never shown as 100% by hiding
  non-verified slots).

A stage promotes only when denominator > 0, `verified >= min_verified`,
`success_rate >= min_success_rate`, `require_no_failures` sees no failures and
`require_no_unknown` sees no unknown-class slots (default conservative: any
non-verified slot holds promotion). Promotion sets `WaitUntil` on the next
stage (`now + next_stage.wait_after_minutes`) and advances exactly once;
repeated ticks cannot promote twice. Next stage opens only when delay elapsed,
inside the occurrence's authorized maintenance window, and with no active
blackout at open time. The open stage creates a manifest-bound campaign for
the promoted update/revision only (one campaign per update stage with frozen
targets); `patchops` canary/concurrency/window/reboot policy is reused.

## Holds, pauses and fresh authorization

- **Update revision drift** — before opening/promoting, the current catalog
  revision is compared with the frozen update key. A changed revision holds
  promotion (`update_revision_changed_new_pilot_required`); a new policy
  occurrence builds a fresh manifest/pilot rather than expanding the old run.
- **Whole run pause** (`POST /api/patch/rollouts/{id}/pause`) stops future
  stage openings while already queued/running native installers continue. It
  requires administrator permission, records reason/actor/time and audit.
  Resume requires an explicit non-empty reason, fresh administrator review,
  and revalidates that the policy is still enabled at the run's approved
  revision and unexpired; policy edits, expiry or unapproved revisions return
  `409 fresh_authorization_required` / `policy_expired`. Scheduler also
  rechecks policy approval/expiry, server verified target scope and managed
  kill switch at stage-opening boundaries; holds record
  `policy_not_approved`, `auto_approval_unverified`, `managed_execution_disabled`.
- **Pause selected update** (`POST /api/patch/rollouts/{id}/updates/{catalogID}/pause`
  with `revision`, `reason`) holds that update in this and future stages without
  touching other update identities; resume requires fresh admin review/reason
  and valid policy revision. In-flight operations are never killed by either
  pause path. All actions are audited.
- Offline pilot endpoints remain explicit `Offline` slots; later stages never
  start while they hold the pilot. Late reconnect does not silently expand the
  frozen manifest/occurrence; a new occurrence (new scope snapshot) is needed.
- `GET /api/patch/rollouts` / `GET /api/patch/rollouts/{id}` expose compact
  per-stage views: unique assigned endpoints, update count, status, frozen
  promotion criteria, wait/next action, aggregate counts/success rate, hold
  reasons, campaign links and per-update drill-down states. The API is read for
  authenticated readers; pause/resume mutations are administrator-only.

## UI

- **Policies**: policy form/detail gains compact staged ring configuration
  (stage name/groups/min verified/min success rate/wait), preserves the
  `staged-rollout` template as draft-only, and shows ring stages in policy
  detail.
- **Deployments**: a compact "Rollout rings" panel lists frozen runs with
  per-stage table (assigned endpoints, updates, status, promotion criteria,
  wait/next action, verification rates/exceptions, campaign links),
  per-update drilldown (`<details>`) and administrator pause/resume run and
  update controls. Technical per-attempt data stays in campaign detail.

## Tests, fixture and limitations (simulated; no production readiness claim)

- Go `TestRolloutRings*`: Pilot failure blocks later stages; both pilot hosts
  verified promotes exactly once; wait delay enforced; selected-update pause/
  resume fresh review; Broad completion; changed revision creates a new
  occurrence/pilot; offline pilot explicit denominator blocks promotion and
  late reconnect does not expand frozen scope; insufficient first-ring capacity
  blocks before work. Existing policy/group/preview/queue tests remain green.
- Fixture seeds a `Staged Rollout Rings` occurrence with held Pilot campaign;
  Playwright `e2e/rollout-rings.spec.ts` checks stage counts/criteria/hold
  reasons/manifest link and safe pause/resume update/run without in-flight
  disruption. Vitest policy tests update for staged template/configuration.
- Limitations: all execution is fake-clock/fake-agent/DB-simulated; automatic
  ring policy approval/opening remains gated by Prompt 14 server verified lab
  scope (empty default), so production unattended rollout is BLOCKED; no
  external ticket or notification provider; reports remain Prompt 30; release
  qualification Prompt 31.
