# Patch management endpoint groups (Prompt 26)

## What groups are

Endpoint groups are persistent, named target populations with a fleet-wide
(`global`) scope, a stable server-generated ID (`GRP-…`), an immutable revision
counter, actor/timestamps and an archive state. They exist so an operator can
review and target a reusable population from Endpoints, Updates, the Dashboard,
the deployment preview/wizard and Deployment tracking without re-selecting
devices one by one on every run.

Membership is always evaluated **on the server from current canonical endpoint
records** (`GET /api/endpoints` read model). The browser never supplies a query
language or trusted member list. Three computed built-in views are always
available and cannot be edited or archived:

| Built-in ID | Meaning |
| --- | --- |
| `all` | Every canonical endpoint record (enrolled agents, scan-only assets and explicit conflict rows). |
| `new` | Active endpoints whose assessment is still `unassessed`. |
| `unassessed` | Endpoints whose assessment is `unassessed`, `incomplete` or `unknown`. |

Persistent groups are stored in additive tables `endpoint_groups` and
`endpoint_group_revisions`. Every create, edit and archive writes an immutable
revision snapshot; schema creation is idempotent at server startup.

## Membership modes

- **Static** (`mode: "static"`): explicit `member_ids` referencing immutable
  canonical endpoint IDs. Device rename keeps membership because identity is the
  endpoint ID. Duplicate IDs are collapsed. Static groups cannot carry dynamic
  filter rules; an empty static group is valid and evaluates to zero members.
- **Dynamic** (`mode: "dynamic"`): an allowlisted JSON filter evaluated
  deterministically against server projections. Unknown JSON attributes are
  rejected (never ignored into a match), values are validated against strict
  enums/token patterns, and an empty dynamic filter is rejected. Dynamic groups
  cannot define static member IDs.

Both modes support explicit `exclude_ids`. An endpoint excluded by a group is
reported in the group's exclusions with `excluded_by_group_rule` and never
counted as a member. Exclusion IDs that are not current canonical records are
reported as unresolved instead of silently disappearing. Exclusions that exist
but do not intersect the base membership are shown as `excluded_not_member`.

### Allowlisted dynamic filter grammar

| Field | Type | Semantics |
| --- | --- | --- |
| `os_family` | enum array | `windows`, `debian`, `rhel`, `macos`, `other`; any-of. |
| `connectivity` | enum array | `online`, `offline`, `unknown`; any-of. |
| `lifecycle` | enum array | `active`, `scan_only`, `revoked`, `decommissioned`; any-of. |
| `assessment_status` | enum array | `assessed`, `unassessed`, `stale`, `incomplete`, `unknown`; any-of. |
| `freshness` | enum array | `fresh`, `stale`, `partial`, `unsupported`, `unavailable`, `unknown`; any-of. |
| `patch_status` | enum array | `eligible`, `no_updates`, `blocked`, `stale`, `unavailable`, `unknown`, `decommissioned`, `no_agent`; any-of. |
| `compliance` | enum array | `compliant`, `non_compliant`, `unknown`; any-of. |
| `type` | enum array | `agent`, `scan_only`, `orphaned_agent`, `update_only`, `conflict`; any-of. |
| `arch` | token array | Exact architecture match, any-of. |
| `distro_id` | token array | Exact distribution ID match, any-of. |
| `capabilities` | capability token array | Every listed agent capability must be present (AND). |
| `tags` | `key:value` tag array | Every listed metadata tag must be present (AND). Tags come from asset ownership metadata: `environment:<value>`, `service:<value>`, `criticality:<value>`, `exposure:<value>`, `team:<value>`. |
| `managed` | boolean | Managed patching opt-in state. |
| `has_updates` | boolean | Offered update observation present. |
| `reboot_pending` | boolean | Reboot pending evidence. |
| `failure` | boolean | Failure/attention evidence (identity conflict, incomplete/stale/unknown assessment or partial/stale/unsupported/unreachable update evidence). |
| `needs_updates` | boolean | Patch metric "needs required updates" state. |
| `needs_attention` | boolean | Patch metric attention population membership. |
| `q` | string (≤100 chars) | Whitespace tokens matched case-insensitively against ID, host, agent ID, OS display, distro and arch. Not a query language. |

Values within one field are OR; different fields are AND. The rule preview
returns exact member counts, exclusions, unresolved IDs and warnings, and never
writes data.

## API contract

All group reads require an authenticated reader (viewer/operator/admin). All
group mutations require the administrator role; the dry-run membership preview
is read-only and available to any authenticated reader.

| Method and path | Permission | Purpose |
| --- | --- | --- |
| `GET /api/groups` | read | List built-in views and persistent groups with current member/exclusion/unresolved counts, revision, mode and evaluation timestamps. `include_archived=true` includes archived history groups. |
| `POST /api/groups/preview` | read | Validate a draft group and return paginated evaluated members, exclusions, unresolved IDs and warnings without saving. |
| `POST /api/groups` | admin | Create a static or dynamic group (or reject unknown/invalid input). Returns the evaluated summary. |
| `GET /api/groups/{id}` | read | Summary plus immutable revision history (`revisions`). Archived groups stay readable. |
| `PUT /api/groups/{id}` | admin | Replace name/description/mode/rules/members/exclusions with optional `expected_revision` optimistic concurrency. Increments revision and appends history. Active groups only. |
| `POST /api/groups/{id}/archive` | admin | Idempotently archive an active group with optional `expected_revision`. The revision increments, the archived snapshot is recorded, and the group becomes read-only targeting history. |
| `GET /api/groups/{id}/members` | read | Paginated (`page`, `page_size` ≤ 200) evaluated members with host/OS/lifecycle/patch state/capabilities/tags, plus exclusions and unresolved IDs. |

Group creation, update and archive are audited as `patch.group_create`,
`patch.group_update` and `patch.group_archive`. Error codes are explicit:
`invalid_group`, `group_name_conflict`, `group_revision_conflict`,
`group_archived`, `unknown_group_id`, `unknown_endpoint_ids`, `group_not_found`.
Group name validation trims whitespace, requires a non-empty human-readable
name (≤80 characters, bounded punctuation), rejects reserved built-in names and
case-insensitive duplicate names among active groups.

## Selection semantics (inclusion, exclusions, deduplication)

- A single group ID (`group=<id>`) is equivalent to include that group.
- Multi-group include (`groups=<id1>,<id2>` on the Endpoints list; `group_ids`
  on the deployment preview; `endpoint_filter.groups`) is the **union** of each
  group's evaluated members, deduplicated by immutable endpoint ID. An endpoint
  that satisfies two groups is counted once.
- Explicit exclusions (`endpoint_exclude_ids`, `endpoint_filter.exclude_groups`,
  `exclude_group_ids`, group-level `exclude_ids`) always win **after** inclusion.
  `exclude_group_ids` removes every current member of those groups from the
  final set.
- Selecting one inclusion source per preview request is enforced: `group_ids`
  cannot be combined with `endpoint_ids` or `endpoint_filter`; `endpoint_ids`
  and `endpoint_filter` remain mutually exclusive. `exclude_group_ids` can
  accompany any inclusion source.
- No duplicate deployments for the same endpoint/update are produced: the
  canonical endpoint/update target key is still frozen and the existing active
  operation guard remains in force.

## Scoped targeting integration

- **Endpoints**: `GET /api/endpoints?group=<id>` (and comma-separated `groups`,
  `exclude_groups`) filters canonical records by exact evaluated membership;
  endpoint records expose `groups` (including archived associations) and a
  legacy `group` name (first active group, otherwise `unassigned`). Unknown
  groups fail with `unknown_group_id`; archived groups fail with
  `group_archived` for new targeting and filtering.
- **Dashboard**: `GET /api/patch/dashboard?group=<id>` scopes all metrics,
  coverage, urgent updates, attention, recent deployments and stored daily trend
  to that group's current members. The snapshot records `scope.type=group`,
  `scope.group_id`, label and note; snapshots/trends are namespaced per group so
  group history never mixes with fleet history. Empty groups are explicit zero
  endpoint coverage with unknown compliance, never 0% compliance.
- **Updates**: `GET /api/updates?group=<id>` (also used by bulk selection
  criteria and preview `update_filter.group`) resolves the group to exact
  canonical observation endpoint IDs (`agent:<id>` or `host:<host>`), so catalog
  items, observation counts, affected endpoint counts and returned observations
  are restricted to group members. Legacy ownership-team filtering (for example
  `group=Payments`) still works when the value does not resolve to an endpoint
  group; explicit `GRP-*` IDs fail closed.
- **Deployment preview/wizard**: a preview can be requested with `group_ids`
  and/or `endpoint_filter.group`/`groups` plus `exclude_group_ids`/
  `exclude_groups`. The manifest freezes evaluated membership and group
  metadata (`scope.group_refs` / `scope.exclude_group_refs`: ID, name, mode,
  revision, member count, builtin/archived). Confirmation re-evaluates current
  membership, revision and archive state; group revision/rename/edit, archive,
  member addition/removal or exclusion changes produce `409 preview_stale` with
  a typed `diff` (`group_refs_changed`, selected endpoint/target diffs) and
  require a fresh preview. Confirmed running deployments keep their frozen
  operation targets; later group edits/archives/new members do not expand or
  alter existing authorization.
- **Deployment tracking**: `GET /api/patch/campaigns?group=<id>` includes
  campaigns with at least one frozen operation for a current group member and
  adjusts filtered/scope counts; `GET /api/patch/operations?group=<id>` and
  operation export apply the same endpoint membership filter. Archived groups
  are rejected for new tracking filters.

## History, archive and compatibility

Archiving never deletes group rows or revisions. The archive transition also
freezes the evaluated member IDs (`archived_member_ids`) so later fleet changes
never expand historical membership; frozen IDs that no longer resolve to a
canonical endpoint remain visible as unresolved. Archived groups remain readable via `GET /api/groups/{id}` and
`GET /api/groups/{id}/members` (and appear in endpoint `groups` associations),
but cannot be edited, archived again as new state, or used for new targeting
filters/previews/confirmations. Existing deployments are untouched because
their operation/attempt targets are already frozen.

Legacy URL and API compatibility is preserved: existing endpoint/update/dashboard
links continue to work, unknown group filters fail explicitly instead of
matching everything, and ownership-team fallback remains only for non-group
values on Updates.

## UI integration

- **Endpoints → Groups tab**: lists built-in and persistent groups with mode,
  exact member/exclusion counts, revision, last evaluated timestamp, archive
  state and actions (View, Use, Edit, Archive). Archived history is shown via an
  explicit toggle and URL state (`tab=groups`, `group_view`, `groups_archived`).
- **Group detail**: paginated members, metadata tags, OS/assessment/patch state,
  exclusions with reasons, unresolved IDs and immutable revision history.
- **Group editor**: simple static endpoint picker (member/exclude checkboxes)
  and allowlisted dynamic rule controls (no freeform query language), live
  membership preview with exact counts/exclusions/warnings, validation errors
  surfaced from the server, optimistic revision on edit. Operators/viewers see a
  read-only explanation instead of mutation controls.
- **Group selectors**: Dashboard scope (`group`), Updates filter (`group`),
  Endpoints filter (`group`), Deployment tracking (`group`) and the deployment
  wizard endpoint filter (`Endpoint group`) all use active groups and persist URL
  state. The wizard preview displays the frozen group refs and evaluated member
  counts.

## Tests and limitations

- Go: `TestEndpointGroupsStaticDynamicMembershipLifecycleAndRoles` covers 300+
  endpoints, static/dynamic membership, duplicate collapse, rename stability,
  tags/capabilities, assigned/unassessed built-ins, exclusions, empty static
  group, invalid rule/name/scope/unknown-field rejection, optimistic revision,
  archive history/immutability, exact endpoint filter counts, multi-group union
  dedupe/exclusion, audit/role enforcement and no-access failures.
  `TestEndpointGroupsPreviewFreezeDriftArchiveAndScopedViews` covers preview
  freeze/revision/new-member drift, stale diffs, multi-group/exclude selection,
  confirmed deployment frozen after archive and later member joins, archived
  preview rejection, Dashboard exact group and empty scopes, Updates group
  count/observation filtering, Deployment tracking campaign/operation filters.
- Web: Vitest `endpoint-groups.test.tsx` covers list/detail/exclusions/history,
  viewer read-only state and archived history loading. Playwright
  `groups.spec.ts` (Chromium) creates a dynamic group through the UI with
  preview/exclusion, uses it from Endpoints/Updates/wizard/Dashboard/Deployments
  with URL persistence, edits history and archives it.
- Evidence is simulated/fixture-backed against temporary stores; no live
  platform change occurred. Group-scoped update dispositions are not a
  disposition scope in this package (dispositions remain global/platform/
  endpoint; group selectors scope affected endpoints), and recurring policy
  evaluation/rollout rings remain Prompt 27/28.
