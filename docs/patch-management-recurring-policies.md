# Reusable patch policies and maintenance calendars (Prompt 27)

## Overview

Patch policies are versioned, named definitions of **what** to patch, **where**,
**when** and **how** a recurring occurrence is allowed to become a deployment.
They reuse the existing immutable deployment preview manifest and `patchops`
operation/campaign queue; there is no second execution engine, no arbitrary
command support, no repository trust change and no automatic privilege
escalation.

The existing one-off defaults (`GET/PUT /api/patch/policy`, saved window/concurrency/canary/reboot
prefill for the shared wizard) remain intact and compatible. They are a default
template only and never enable recurring execution on upgrade. Adding a policy
requires an explicit administrator create and approve sequence.

## Policy lifecycle and revisions

State machine: `draft` → `enabled` → `paused` → `enabled` (same approved
revision), or `draft`/`enabled`/`paused` → `archived` (immutable history).

- **Create** always produces a `draft` (revision 1). Templates are only
  prefilled draft forms; templates never enable auto approval, automatic reboot
  or offline retries.
- **Update** increments `revision`, replaces rules/scope/schedule, returns an
  enabled or paused policy to `draft`, clears `approved_revision`/approver and
  resets the evaluation watermark. An edited rule can never run under the old
  approval. Expected revision conflicts return `409 policy_revision_conflict`.
- **Approve** approves the exact current revision (optimistic expected revision
  supported) and moves `draft` → `enabled`. Expired policies (`expires_at`)
  fail closed. Approval sets the scheduler watermark to now so occurrences from
  before approval are not replayed.
- **Pause** stops future occurrence dispatch immediately, keeps the approved
  revision and history, and is idempotent. It does **not** interrupt in-flight
  deployments: already queued/running operations and approved previews retain
  their authorization, and native installers finish safely.
- **Resume** only works from `paused` when `approved_revision == revision`, the
  policy is not expired and automatic-approval verification gates still pass;
  it resumes future occurrences only (watermark reset to now).
- **Archive** stops future dispatch and makes the policy immutable while
  revisions, occurrences and audits remain readable. Archiving is idempotent.

Actors and timestamps are stored for create, update, approve, pause, resume and
archive. Every lifecycle transition and scheduler decision appends an audit
entry (`patch.policy_create`, `_update`, `_approve`, `_pause`, `_resume`,
`_archive`, `patch.policy_occurrence_review|queued|blocked|held|skipped|missed|waiting_retry|retry`).
Policy mutations are administrator-only; reads and the read-only calendar
preview are available to authenticated readers (viewer/operator/admin).

### Named templates (safe drafts)

| Template key | Default shape |
| --- | --- |
| `critical-security` | Daily 02:00 UTC, critical/high security-or-CVE OS updates, 60m window, 15m missed cutoff, manual approval, manual reboot, all three allowlisted targets. |
| `weekly-workstations` | Weekly Monday 03:00 UTC, OS + app updates, 60m window, 15m cutoff, manual approval, manual reboot. |
| `monthly-servers` | Monthly day 1 02:00 UTC, OS updates, 120m window, 30m cutoff, manual approval, manual reboot. |

All templates use `group_ids: ["all"]` explicitly (the builtin all-endpoints
group), `allowed_dispositions: ["pending","approved"]`, notification channel
`audit`, and `offline_retry_minutes: 0` / `offline_retry_attempts: 0` (no
unattended retry by default). The editor exposes every default for inspection
before creating the draft.

## Configuration model

A policy config is validated server-side with strict types and allowlists:

- **Scope**: `group_ids` (required, builtin `all`/`new`/`unassessed` or
  persistent group IDs; union deduplicated) and optional `exclude_group_ids`
  (removed after inclusion). Group membership is re-evaluated on every
  occurrence; archived/unknown groups or empty scope fail closed with an
  explicit blocker.
- **Update rules**: `categories` (`os`, `app`), `providers`, `platforms`,
  `vendors`, `classifications`, `severities` (`critical/high/medium/low/unknown`),
  `kev_only`, `require_security_or_cve`, `require_known_cve`, `exclude_update_ids`,
  `exclude_packages`, and `release_delay_hours` (0..8760). Unknown release dates
  fail the delay rule closed. Only offered updates from the normalized update
  catalog are considered.
- **Supported adapter targets**: explicit subset of `debian:apt`, `rhel:dnf`,
  `windows:windows_update`. Anything else is rejected; any target not listed is
  excluded from candidate resolution.
- **Dispositions**: `allowed_dispositions` may only contain `pending` and/or
  `approved`. `held`, `declined`, `mixed` or endpoint-held exclusions add a
  blocker; automatic policies never approve held/declined updates.
- **Approval mode**: `manual` (default; creates a reviewable frozen read-only
  manifest and zero operations/tasks) or `auto` (gated; see below).
- **Schedule**: `recurrence` (`daily`/`weekly`/`monthly`, optional `interval`
  1..12 requiring `start_date`, weekly `weekdays` 0=Sunday..6=Saturday, monthly
  `day_of_month` 1..31 clamped to the month's last day if absent, `time_of_day`
  `HH:MM`, IANA `timezone`, optional local `start_date`).
- **Blackouts**: up to 50 named ranges per policy, either inclusive local date
  ranges (`start_date`/`end_date`) or weekly local time windows (`weekdays`,
  `start_time`, `end_time`, optional overnight crossing midnight), each with
  its own IANA timezone (defaults to the policy timezone). Mixed shapes are
  rejected. Occurrences whose maintenance window overlaps a blackout are
  recorded `skipped` with `blackout:<name>` blockers and never dispatch.
- **Safety bounds**: `maintenance_window_minutes` (5..1440),
  `missed_window_cutoff_minutes` (0..1440 late-start bound for initial
  occurrences), `offline_retry_minutes` (0..window minutes) and
  `offline_retry_attempts` (0..5), `max_concurrency` (1..100), `canary_count`
  (0..100), `stop_on_failure` (default true), `reboot_policy`
  (`manual` default, `defer`, `automatic`), optional `expires_at`.
- **Site calendar and notifications**: optional `site_calendar` short label for
  documented per-site calendar metadata (blackout definitions carry concrete
  non-dispatch ranges) and `notifications` allowlist limited to `audit`
  (approved channel in this release: every lifecycle/occurrence decision is
  audited; no external email provider is configured).

### Fixed DST/timezone handling

The server stores recurrences in UTC instants using IANA timezone rules
(`time/tzdata` embedded for cross-platform builds):

- **Ambiguous fall-back local times** resolve to the **earlier** instant (first
  occurrence before the clock repeats; e.g. 2026-11-01 01:30
  `America/New_York` = 05:30Z EDT, not 06:30Z EST).
- **Nonexistent spring-forward local times** advance to the **first valid
  local minute at or after the nominal time** (e.g. 02:30 on 2026-03-08
  `America/New_York` becomes 03:00 EDT = 07:00Z). Preview responses mark these
  with `nonexistent_time_adjusted: true`.
- **Duration** is elapsed UTC minutes from occurrence start; the UTC window is
  always `window_minutes` after start, so the local end clock can shift across a
  DST transition. Monthly day 31 clamps to the last day of shorter months.
- Calendar previews (`POST /api/policies/preview`) return the next occurrences
  with local start/end, UTC start/end, timezone, duration, blackout flag/reasons
  and adjusted-time flag. The preview is read-only and creates nothing.

## Occurrence identity, resolution and dispatch

Tables (`patch_policies`, `patch_policy_revisions`, `patch_policy_occurrences`)
are created additively and idempotently. The maintenance loop evaluates due
policies on each tick using `s.opts.Now()`; evaluation can also be driven
deterministically in tests with a fake clock.

1. **Watermark and idempotency**: each enabled policy stores
   `last_evaluated_at`. A tick computes recurrence occurrences in
   `(last_evaluated_at, now]`, inserts an occurrence row with a unique key
   `(policy_id, occurrence_at, attempt)` **before** doing work, and updates the
   watermark after processing. Repeated ticks, a scheduler restart with a
   rewound watermark, or two overlapping ticks therefore find the existing
   occurrence and cannot duplicate a preview or deployment.
2. **Preconditions**: policy must be `enabled` at `approved_revision == revision`;
   `expires_at` must be in the future; initial occurrences must fall inside the
   maintenance window and within `missed_window_cutoff_minutes` (otherwise
   recorded `missed` with `missed_window_cutoff` / `window_ended`); blackout
   overlap records `skipped`; unknown/archived/empty groups or no matching
   updates record `blocked` with stable blockers.
3. **Resolution**: offered updates are resolved from the update catalog with
   policy rules, release delay, supported targets and dispositions; endpoints
   are resolved from current group membership. The existing
   `buildDeploymentManifest` builds an immutable manifest with exact target
   revisions/baselines/CVEs, capability/opt-in/window/blackout exclusions,
   warnings, canaries/batches, policy revision and SHA-256 digest. The
   occurrence stores exact `selected_update_ids`, `selected_endpoint_ids`,
   `exclusions_by_reason`, manifest ID/digest, window and blockers.
4. **Conflict dedupe/hold**: before saving/queueing, the scheduler checks other
   active (`review`, `queued`, `waiting_retry`) policy occurrences for an
   overlapping window and intersecting endpoint IDs. A conflict records `held`
   (`schedule_conflict` blocker) and dispatches nothing; deterministic name
   ordering decides which policy gets the first occurrence.
5. **Manual approval mode**: saves the immutable preview manifest as a
   `ready` preview record owned by the approving administrator and records an
   occurrence in state `review` with `preview_id`; zero operations, campaigns or
   tasks are created. An administrator reviews/confirms it through the existing
   read-only preview contract (`/deployments/review?preview=…`), which still
   enforces window, digest, requester and revalidation checks.
6. **Automatic approval mode gating**: automatic approval is allowed only when
   every `supported_targets` entry is present in the server-side verified lab
   platform allowlist (`Options.PatchVerifiedPlatforms` /
   `CLANKER_GUARD_PATCH_VERIFIED_PLATFORMS`, comma-separated
   `debian:apt,rhel:dnf,windows:windows_update`). The allowlist defaults empty:
   until Prompt 14 live disposable-lab evidence is recorded, approval returns
   `409 auto_approval_unverified` with `missing_verified_targets`, and any
   occurrence that somehow reaches evaluation while unverified is recorded
   `blocked` with no queue. The verification gate is rechecked on approve,
   resume and every occurrence; revoking it blocks future occurrences.
7. **Automatic queueing**: when verified, enabled at the approved revision, not
   expired, kill switch enabled, no held/declined/mixed disposition blockers, no
   conflict/blackout/offline retry hold and at least one eligible target, the
   scheduler saves the preview record and queues the exact frozen manifest
   through existing manifest-bound `patchops` operations/campaign
   (`AllowManifestBound: true`), runs the patch queue, and records occurrence
   state `queued` with `campaign_id`, `operation_ids`, manifest ID/digest. The
   operation plan carries the manifest ID/digest/expiry and the agent still
   validates payload digest, expiry and attempt fences.
8. **Offline retry bounds**: automatic occurrences with selected endpoints
   excluded as `endpoint_offline` wait (`waiting_retry`) instead of queueing a
   partial manifest when `offline_retry_minutes > 0` and
   `offline_retry_attempts > 0`. `retry_until = min(window_end,
   occurrence_at + offline_retry_minutes)`. Retry attempts are created only
   after every previously offline endpoint is online/active, with attempt
   numbers `1..offline_retry_attempts`; once the bound or attempts expire the
   occurrence records `missed` (`offline_retry_expired` /
   `offline_retry_exhausted`). No retry can start outside the maintenance
   window. With retry disabled, automatic occurrences with offline endpoints
   are blocked (`offline_retry_not_authorized`) rather than silently partial.
9. **Kill switch and expiry**: disabled managed execution blocks automatic
   queueing (`managed_execution_disabled`); expired policy occurrences record
   `skipped` (`policy_expired`); paused or edited policies do not evaluate due
   occurrences and cannot queue until re-approved.

## Metric definition alignment

Prompt 22 defined the shared default-required-security metric
(`default-required-security-v1`) with fixed required severity/security/CVE
criteria for compliance reporting. With reusable policies, the **authoritative
required-update definition for a policy occurrence** is the approved policy's
explicit update rule (categories/providers/platforms/vendors/classifications/
severities/KEV/security-or-CVE/CVE/release delay/exclusions/supported targets)
intersected with current group scope, disposition rules and endpoint
eligibility. Policy evaluation and occurrences use exactly those rules and record
exact selected/excluded counts; no policy may silently broaden required updates.
The dashboard continues to report the documented shared metric contract and
states its policy key explicitly; it does not invent a second hidden metric.
The one-off defaults endpoint is unchanged (`GET/PUT /api/patch/policy`).

## APIs and compatibility

| Method and path | Permission | Purpose |
| --- | --- | --- |
| `GET /api/policies` | read | List non-archived policies with state/revisions/next run/last run, templates, server-verified platforms and safety notice. |
| `GET /api/policies/templates` | read | Safe draft templates and verified platform note. |
| `POST /api/policies/preview` | read | Read-only calendar preview for a draft/edited config or template key (`after`, `count`). |
| `POST /api/policies` | admin | Create a draft policy (config or template prefill). Audited. |
| `GET /api/policies/{id}` | read | Detail with config, next occurrences, revisions and occurrence/deployment history. |
| `PUT /api/policies/{id}` | admin | Update with optional `expected_revision`; increments revision and returns to draft. Audited. |
| `POST /api/policies/{id}/approve` | admin | Approve exact current revision; auto mode requires verified server target scope. Audited. |
| `POST /api/policies/{id}/pause` | admin | Stop future dispatch; returns `in_flight_notice`; existing deployments continue safely. Audited. |
| `POST /api/policies/{id}/resume` | admin | Resume future occurrences only when approval/expiry/verification still valid. Audited. |
| `POST /api/policies/{id}/archive` | admin | Immutable archive retaining history. Audited. |
| `GET /api/policies/{id}/occurrences` | read | Occurrence/run identity list with manifest/campaign/blockers. |

Error codes: `invalid_policy`, `policy_name_conflict`,
`policy_revision_conflict`, `policy_not_found`, `invalid_policy_state`,
`policy_archived`, `policy_expired`, `auto_approval_unverified`.
Successful responses include flat policy fields plus `next_run`,
`next_run_local`, `next_run_utc`, `next_run_active`, `next_dispatchable_at`,
`auto_approval_ready`, `auto_approval_missing_targets`,
`auto_approval_blocker`, `last_run`, `planned_occurrences`; detail adds
`revisions` and `occurrences`.

### Verification-scope operator setting

`CLANKER_GUARD_PATCH_VERIFIED_PLATFORMS` (or `Options.PatchVerifiedPlatforms`)
is a server-side operator allowlist recording which adapter targets have
completed authorized disposable-lab validation. It defaults empty; setting it
does not itself enable automatic policy approval unless an administrator
explicitly approves an auto-mode policy constrained to those exact targets.
The allowlist is not settable through the unauthenticated or operator API and
is rechecked at dispatch time.

## UI

`/policies` keeps the existing one-off defaults and adds:

- Safe template cards (Critical security, Weekly workstations, Monthly servers)
  opening a prefilled draft form with inspectable defaults.
- Editable policy form: groups/exclude groups, update categories/severities/
  security/CVE/KEV/KEV-only/release delay/vendor/classification/exclusions,
  allowlisted targets, approval mode with explicit auto-gate warning, restart
  policy (manual default), window/cutoff/offline retry bounds/concurrency/
  canary/stop-on-failure/expiry, recurrence/timezone/weekdays/day of month and
  blackout ranges (date range or weekly time window), site calendar label and
  audit notification note.
- Live read-only calendar preview showing local/UTC windows, duration, blackout
  reasons and DST adjustment flag with useful validation errors.
- Policy list showing scope, schedule, approved revision, next run, last run,
  state and role-aware actions; detail modal shows config, lifecycle actions,
  linked immutable manifest ID/digest, preview link for manual review drafts,
  campaign link for queued occurrences, blockers/reasons, occurrence history and
  revision history.
- Pause surfaces the in-flight notice; viewers/operators remain read-only with
  an explicit administrator-required note; URL state persists selected policy
  (`?policy=`).

## Tests and evidence (simulated; live platform remains BLOCKED Prompt 14)

- Unit (`internal/vuln/patchpolicies`): recurrence across DST spring/fall,
  timezone/UTC, weekly/monthly clamping, blackout date/weekly-overnight
  overlap, next dispatchable skip, validation and templates.
- API (`internal/vuln/api/policies_test.go`): lifecycle/role/audit/revision/
  calendar/error tests; manual occurrence → preview only/zero work/idempotent;
  auto gate unverified/verified/held update/queued exact manifest-bound
  operation/campaign/repeat tick and watermark rewind restart idempotency/
  revoked verification/edit active policy/expiry; offline retry within bound
  and expiry; blackout skip; conflict hold; missed cutoff; kill switch;
  unknown group and stale source blocked.
- Web: Vitest `policy-management.test.tsx`, updated policy/one-off tests;
  Playwright Chromium `e2e/policies.spec.ts` covers templates, calendar preview,
  create draft, approve, edit revision, pause with in-flight notice, resume,
  auto gate error, archive, and seeded linked manifest/campaign history;
  fixture seeds draft/enabled policies and linked occurrence history.
- Limitations: all policy execution evidence is fake-clock/fixture-backed;
  automatic approval remains gated in production because Prompt 14 live OS
  validation is still BLOCKED; no outbound email notification provider; rollout
  rings/promotion remain Prompt 28; report exports remain Prompt 30; no GitHub
  issue was closed.
