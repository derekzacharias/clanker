# Canonical endpoint inventory and patch-readiness read API

This document records the Prompt 19 work package (tracker #38, endpoint
inventory consolidation; prerequisites Prompts 09, 10, 11 and 15). It is a
read-only backend consolidation: the existing `/api/assets` and `/api/agents`
responses and UI pages are preserved, and endpoint workspace UI work remains
Prompt 21.

## Identity model

A canonical endpoint record is anchored to the strongest available identity,
never to a hostname display string:

- **Enrolled agent** (`type: agent`, `identity_basis: enrolled_agent_id`):
  canonical ID is the existing enrolled agent ID (`AGT-...`). Assessment runs
  are joined through the report ingestion receipt (`RunRecord.AgentID`), so
  duplicate hostnames and renamed hosts cannot merge two credentials. Revoked
  agents remain as `lifecycle: revoked` records with history retained.
- **Orphaned agent history** (`type: orphaned_agent`): reports whose ingestion
  receipt names an agent that has been deleted/decommissioned remain visible as
  `lifecycle: decommissioned` with `lifecycle_reason: agent_record_missing`.
- **Scan-only asset** (`type: scan_only`, `identity_basis: host_only`):
  reports without an agent receipt are grouped by host only (the only identity
  that source has) and get a deterministic opaque ID `AST-<hash>`. They are
  never attached to an agent row that happens to share the hostname.
- **Update-only endpoint** (`type: update_only`): an observed update snapshot
  with no matching assessment/agent row remains visible with explicit
  unassessed/lifecycle state instead of being dropped.
- **Invalid stored identity** (`type: conflict`): malformed stored agent IDs or
  unusable scan identities are preserved in an explicit `identity_conflict`
  `CONFLICT-<hash>` record with a reason; history is not silently discarded.
- **Hostname collisions** are flagged on every participant
  (`hostname_collision`, `hostname_collision_with`, `hostname_status: shared` or
  `mismatch_and_shared`) without merging records. Legacy hostname detail
  lookup returns `409 ambiguous_endpoint_host` with `candidate_ids` when more
  than one canonical endpoint shares the hostname; a unique hostname still maps
  to the canonical record. Renamed/mismatched agents keep their enrolled
  identity, `host` (enrolled hostname), `reported_hostname`, `hostname_mismatch`
  and `hostname_status: mismatch`.
- Hostname collisions also omit the legacy asset page link
  (`legacy_host_route_unambiguous: false`); canonical links remain available.

Each record distinguishes:

- `enrollment`/identity: `type`, `identity_basis`, `agent_id`, `agent_version`,
  `enrolled_hostname`, `reported_hostname`,
  `lifecycle` (`active`, `revoked`, `scan_only`, `decommissioned`),
  `lifecycle_reason`, `identity_conflict`.
- connectivity: `connectivity` (`online`, `offline`, `unknown`), `online`,
  `connectivity_reason`, `last_seen` (presence uses the existing fleet
  reachable window/held claim waiter).
- assessment: `last_assessment_at`, `last_report_id`, `report_count`,
  `assessment_status` (`assessed`, `unassessed`, `stale`, `incomplete`,
  `unknown`), `collection_status` (`complete`, `incomplete`, `unknown`),
  `assessment_complete`, `assessment_freshness`, `stale`/`stale_reason`,
  `findings`/`actionable`/`critical`/`high`/`kev`, OS/arch fields,
  `os_family`. Older reports without a completeness verdict are `unknown`
  collection, never complete; incomplete/partial evidence is `incomplete`;
  assessments older than the existing 7-day threshold are `stale`.
- update snapshot summary (`updates`): `reported`, aggregate source `status`
  (`fresh_complete`, `partial`, `stale`, `unsupported`, `unreachable`,
  `unknown`), `freshness`, `stale`, `reason`, `observed_at`, `metadata_time`,
  `providers`, `sources`, and counts (`total`, `offered`, `eligible`,
  `excluded`, `hidden`, `installed`, `superseded`, `unknown`, plus state and
  source-status maps). `eligible` counts only offered observations whose source
  is `fresh_complete`; stale/partial/unreachable sources remain non-deployable.
  Missing update evidence is `reported: false`, `status: unknown`, never clean.
- patch readiness: `patch_status`, `patch_eligible`, `patch_ready`,
  `patch_eligibility_reason`, `managed_patching`, `patch_capability`.
  Eligibility is gated on Prompt 11 evidence: an active enrolled agent with
  explicit managed-patching opt-in and a compatible live capability document
  plus a `fresh_complete` update source with at least one eligible candidate.
  Status values are `eligible`, `no_updates`, `blocked` (Prompt 11 reason such
  as `agent_opt_out`, `old_agent_protocol`, `missing_privilege`,
  `unsupported_os`, `unsupported_manager`, ...), `stale` (stale/partial update
  evidence), `unavailable` (unreachable/unsupported update source), `unknown`
  (no fresh update evidence yet), `decommissioned` (revoked/deleted agent) and
  `no_agent` (scan-only/update-only). A fresh candidate on an agent without
  Prompt 11 readiness is never `patch_eligible`.
- compliance: `compliant` only when update evidence is `fresh_complete` and
  eligible count is zero; `non_compliant` when fresh evidence has eligible
  updates; `unknown` for stale/partial/unreachable/unsupported/unknown/missing
  evidence. Unknown state is never compliant.
- reboot pending: `reboot_pending`, `reboot_pending_known`,
  `reboot_pending_reasons` from the latest stored assessment's Windows
  inventory block; absence of that block leaves `reboot_pending_known: false`
  instead of inventing a false report.
- read-only links: `links.self`, `links.updates`, `links.report` (API report
  deep link), `links.enrollment` (`/fleet?agent=...`) and `links.assessment`
  (`/assets/<host>`, only when the legacy host route is unambiguous).

## Routes and responses

- `GET /api/endpoints` (PermRead): canonical list. Query filters:
  `q` (tokenized search), `os` (OS/version/distro substring), `os_family`
  (`windows|debian|rhel|macos|other`), `connectivity`, `lifecycle`,
  `patch_status`, `assessment_status`, `freshness`, `status` (union match over
  lifecycle/readiness/assessment/connectivity/update status/freshness),
  `group` (only `all` until Prompt 26; other values are an explicit
  `invalid_filter`), `managed`, `has_updates`, `reboot_pending`,
  `last_seen_within` (duration such as `24h`/`7d`), `last_seen_after/before`,
  `last_assessment_after/before` (RFC3339), `sort` (`host`, `last_seen`,
  `last_assessment`, `id`, `updates`, `patch_status`, `lifecycle`, `os`, with
  leading `-` for descending; deterministic ID tiebreak), `page`/`page_size`
  (default 50, max 200) and `ids` (explicit unique canonical ID set, comma or
  repeated). Response includes full filtered `total`, `pages`, facet `counts`
  (lifecycle/connectivity/patch_status/assessment_status/os_family/freshness/
  types), normalized `criteria`, `snapshot_version`, and a review-only
  `selection` (`mode`, `criteria`, `snapshot_version`, `matching_count`,
  `endpoint_ids` for explicit sets, base64url `query_token`,
  `review_only: true`, `execution_authorization: false`). Duplicate or invalid
  IDs fail with `duplicate_endpoint_id`/`invalid_endpoint_id`; unknown IDs in
  the list request fail with `unknown_endpoint_id` listing them.
- `GET /api/endpoints/{id}` (PermRead): canonical record detail plus bounded
  report history (up to 100 entries). Accepts a canonical ID or a legacy
  hostname only if exactly one endpoint owns it; ambiguous hostnames return
  `409 ambiguous_endpoint_host`; invalid identifiers return 400; unknown IDs
  return 404. Response embeds the record at top level and as `endpoint` for
  compatibility with both flat and nested clients.
- `POST /api/endpoints/selection` (PermRead; read-only resolution): accepts
  either `query_token` from a list response or explicit `criteria` / `ids`,
  plus optional `snapshot_version` and `expected_count`. It re-evaluates the
  selection against current canonical records and returns `drifted`,
  `drift_reasons` (`snapshot_changed`, `count_changed`,
  `missing_endpoint_ids`), `matched_count`, `matched_endpoint_ids`,
  `missing_endpoint_ids`, current snapshot version and a fresh review-only
  token. Selection tokens are unauthenticated review artifacts, not execution
  authorization; execution paths still require their own authorization checks.
- Legacy `/api/assets`, `/api/assets/{host}`, `/api/agents` and `/api/updates*`
  responses are unchanged. Endpoint ID validation rejects malformed route
  identifiers before matching.

## Implementation and reuse

`internal/vuln/api/endpoints.go` builds records using one fleet `List` read, the
existing read-model repair/projection path (`ensureReadModel`), one bounded
SQLite query for the latest assessment per identity (using receipt `agent_id`
for agent reports and host for scan-only reports) plus one grouped count query,
and the additive `updates.Store.EndpointSummaries` bulk query (no per-endpoint
N+1 read). Fleet identity reconciliation, report host binding, Prompt 11
capability eligibility, Prompt 15 update freshness/state semantics and Prompt
16-18 snapshot validation are reused rather than reimplemented. No schema
migration was required; the update summary is computed from existing update
domain tables. Prompt 26 persistent groups are explicitly not fabricated:
`group` exposes only `all` and rejects other values until that work package.

## Tests and evidence

`internal/vuln/api/endpoints_test.go` seeds 300 enrolled+assessed bulk endpoints
plus special records (enrolled-only, ready+two updates, capability-blocked with
fresh updates, stale assessment+stale update evidence, incomplete collection,
legacy no-completeness report, revoked agent, orphaned/deleted agent, duplicate
hostname revoked+active pair, renamed/mismatched agent, scan-only, removed
scan-only, malformed stored agent identity conflict, Windows pending-reboot
endpoint, and update-only semantics) and verifies:

- canonical reconciliation without false merges and with explicit conflict rows;
- full filtered totals, facet counts, stable non-overlapping pagination across
  two pages and repeat request;
- filters for connectivity, lifecycle, OS family, assessment status, status
  union, last-seen cutoff, group rejection, invalid pagination/sort/ids;
- per-endpoint multiple update counts, eligibility, stale/unknown/compliance
  distinctions, no patch eligibility without Prompt 11 capability evidence;
- detail lookup by canonical ID, unambiguous legacy hostname, ambiguous
  hostname conflict, invalid identifier 400, unknown 404, history/detail links;
- explicit unique-ID selection tokens, execution_authorization false, viewer
  read/selection access with write refusal;
- selection drift after update status change (snapshot_changed), missing
  explicit ID (missing_endpoint_ids), expected count mismatch (count_changed),
  invalid/conflicting tokens and IDs;
- legacy `/api/assets` and `/api/agents` responses still work.

Tests are simulated store/API tests on temporary SQLite stores (no live hosts).
Run `go test -count=1 ./internal/vuln/... ./cmd/clanker-guard-agent`; race
subset for the endpoint/update/store packages; documentation consistency check;
Windows/Darwin cross-builds and the frontend lint/build/test gate because the
OpenAPI contract is checked against the web client contract.

## Limitations and next dependency

Prompt 19 is backend read consolidation only. UI endpoint workspace and
selection flows are Prompt 20-21; persistent groups are Prompt 26; execution
preview/start authorization is Prompt 23. Live platform evidence remains
BLOCKED for Prompt 14 (no disposable lab hosts); this read API is verified with
simulated records. Legacy `/api/assets` still has its historical hostname-based
projection behavior for compatibility and is not rewritten by this package.
