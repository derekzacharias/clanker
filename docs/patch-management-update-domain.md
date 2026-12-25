# Normalized available-update domain, protocol and read model

This document records the Prompt 15 work package (tracker #38, independent
update catalog): the additive available-update domain, agent report protocol,
SQLite read model, scoped paginated APIs, read-only refresh task channel and
planner input for non-CVE updates. Native source discovery adapters (APT/DNF
offered-version collection and WUA exact identity) are Prompts 16–18; the read
UI/workbench is Prompt 20. Those are deliberately not fabricated here.

## Protocol

`model.Report` gains an optional additive `update_observations` array of
`UpdateSnapshot` blocks (`internal/vuln/model/updates.go`):

- `provider` (`apt`, `dnf`, `windows_update`...), `platform`
  (`debian`/`rhel`/`windows`...), native `source` identifier (repository,
  WSUS/WUA), `status` (`fresh_complete`, `partial`, `stale`, `unsupported`,
  `unreachable`, `unknown`), `reason`, `freshness`, `collected_at`,
  `metadata_time`, and `candidates`.
- Each `UpdateCandidate` carries native identity and evidence: `update_id`,
  `revision` or `revision_number`, `package_name`, `architecture`, `kb`,
  `target_version`, `target_build`, `title`, `vendor`, `classifications`,
  `severity` (unknown when no severity evidence), `release_date`, optional
  `source`/`metadata_time`, `supersedes`, `superseded_by`, optional `cves`,
  `state` (`offered` default, `installed`, `hidden`, `excluded`, `superseded`,
  `superseded_by`, `unknown`), `applicability`, `installed_version`,
  `offered_version` and `expected_restart`.

Typed validation runs before an agent report is accepted
(`POST /api/agents/report` returns 400 `invalid_update_observation` for invalid
identifiers/status/candidate identity). Candidates require a native identity —
`update_id`, or `kb`, or `package_name` (in that fallback order). Title and CVE
list are never identity. The deterministic catalog identity is
`provider|platform|update_id|revision|package_name|architecture|kb|target_version|target_build`
(lower-cased where native identifiers are case-insensitive), so the same title
with a different revision or platform stays separate. One update observed on
300 endpoints is one catalog item; multiple CVEs or one no-CVE update both map
to the update identity.

Old/scan-only agents omit `update_observations`. The server records an explicit
`unknown` source (`"no typed update observation in report (old agent or
assessment-only)"`), never a clean fresh snapshot. An agent that does not
advertise the `update-refresh` capability remains assessment-only/unknown.

## Database/read model

Additive idempotent tables (indexes created with the tables) in
`internal/vuln/updates/store.go`:

- `update_catalog`: one row per stable update identity, with latest
  metadata, merged/retained CVE linkage, supersedence evidence, severity,
  vendor/classifications, source, first/last seen; indexed by
  platform/severity, provider/source, vendor and last_seen/id.
- `update_endpoint_observations`: current per-catalog/per-endpoint observation
  (`PRIMARY KEY (catalog_id, endpoint_id)`) with native fields, state,
  applicability, installed/offered version, expected restart, source status,
  freshness, collection time, report/task/attempt/sequence/boot provenance,
  CVEs and superseded-by evidence. Indexed by endpoint/state/observed_at,
  host, catalog/state/source_status and source/provider.
- `update_endpoint_sources`: latest authoritative per-endpoint/provider/source
  snapshot status (`fresh_complete` flag, reason, collection/metadata time,
  provenance, candidate count), keyed by endpoint/provider/source.
- `update_endpoint_source_history` and `update_observation_history`: retained
  history for applied snapshots/observations with replay-safe unique keys
  (`report_id` + endpoint/provider/source and catalog/endpoint/report/source).

Endpoint identity is stable and authenticated: `agent:<lower(agent_id)>` when
the report receipt carries an agent ID (reusing report/task binding and the
existing host-mismatch protection), otherwise `host:<lower(host)>` for local
reports. Report derivation applies the update snapshots through the durable
derivation outbox (`processReportDerivationLocked`), so replay/repair is
idempotent and a derivation failure remains pending rather than silently
dropping observations.

### Freshness and snapshot rules

- `fresh_complete`: authoritative snapshot for that endpoint/provider/source.
  Its candidate set replaces the current observation set for that source
  (absent prior candidates are removed from current observations; history
  remains). A fresh complete **zero** candidate snapshot is explicit clean.
- `partial`, `stale`, `unsupported`, `unreachable`, `unknown`: one failed or
  incomplete refresh never erases prior observed missing candidates and never
  implies clean. Prior rows are retained and marked with the current source
  status/freshness; any candidates carried by a partial snapshot are upserted
  without deleting others.
- Delayed snapshots cannot replace newer evidence: per-source snapshots are
  ordered by `collected_at`, then report `sequence`; older timestamps (or equal
  timestamp with lower/equal sequence from another report) are ignored. Same
  report replay is idempotent.
- Hidden/excluded/superseded/superseded-by/installed states are stored and
  exposed distinctly; only `offered` observations from a `fresh_complete`
  source are deployment-eligible (`eligible_for_deployment=true`). Stale,
  partial, unreachable, unsupported, unknown or non-offered observations carry
  a `blocked_reason` and fail `CurrentCandidate`/operation-reference validation.

## Read APIs

All GET routes require read permission; viewer/operator/admin can read and
unauthenticated requests are rejected. Write refresh routes require write
permission.

- `GET /api/updates`
  Paginated catalog grouped across devices. Query params: `q`, `os`,
  `platform`, `vendor`, `classification`, `severity`, `source`, `group`
  (asset ownership team/group), `state` (default `offered`; use `all` or a
  specific state to inspect hidden/excluded/superseded/installed evidence),
  `source_status`, `page` (default 1), `page_size` (default 20, max 100).
  Returns `items`, accurate filtered `total`, `page`/`page_size`/`pages`,
  aggregate `counts` over the complete filtered set (`updates`, distinct
  `endpoints`, `observations`, distinct `cves`, `by_severity`, `by_state`,
  `by_source_status`) and `generated`. Each item includes exact
  `endpoint_count`, `fresh_endpoint_count`, `deployable_endpoint_count`,
  `deployable`, `state_counts`, `source_status_counts`, endpoint host names,
  operating systems, CVE linkage and full matching observations.
- `GET /api/updates/{id}` returns the catalog item by ID/identity key plus all
  endpoint observations (all states) and nested `item` alias; 404 when absent.
- `GET /api/updates/endpoints/{asset}` (alias `GET /api/assets/{host}/updates`)
  returns the endpoint missing list (default `state=offered`, `state=all`/other
  state allowed), per-source statuses, aggregate `status` (priority
  unreachable/unknown/partial/unsupported/stale over fresh_complete so a failed
  source never looks clean), overall `state_counts`/`source_status_counts`,
  matching `items`, pagination and provenance. An enrolled endpoint with no
  report yet returns `status=unknown` with source `agent-report`; an old report
  returns stored unknown source status. Unknown asset returns 404. Rows are
  strictly endpoint-scoped (one endpoint's observations never leak into
  another).
- `POST /api/updates/refresh` (body `agent_ids`, `asset`, `group`, `force`)
  queues read-only `update_refresh` tasks for selected capable active agents;
  `POST /api/agents/{id}/update-refresh` (optional `force`) queues one.
  Responses report created/existing tasks or skipped reasons
  (`update_refresh_unsupported`, cooldown, revoked); these routes never create
  patch operations or install tasks.
- `GET /api/agents` exposes stored `capabilities` alongside patch capability.

## Refresh task channel and scheduling

- New fleet task kind `update_refresh` (distinct from `scan`/`patch`) through
  the existing authenticated task/claim/report/complete channel; it carries no
  operation payload and cannot become an install task.
- Agents advertise the `update-refresh` capability in check-in
  (`Status.Capabilities`, also sent via the existing client capability header);
  the server stores `agents.capabilities_json`. Old agents/absent capability are
  rejected with 409 `update_refresh_unsupported` and stay assessment-only.
- One concurrent `update_refresh` task per endpoint (queued/running); a repeated
  request returns the existing task with `created=false`.
- Bounded cadence/backoff: default minimum 5 minutes, deterministic jitter up
  to 15%, failure backoff doubles from 5 minutes capped at 6 hours; state is
  persisted in `agent_update_refresh_state` (`last_requested_at`,
  `last_completed_at`, `last_status`, `consecutive_failures`,
  `next_allowed_at`, `last_error`). `force` bypasses cadence but never the
  one-concurrent/capability/revocation checks. Task completion through report
  receipt or task-complete updates the state atomically (receipt path uses the
  same transaction).
- Scheduling hooks: first/periodic check-in (when background jobs are enabled),
  periodic supervised 15-minute scheduler loop, explicit request APIs, after a
  managed install result, and after post-boot verification scheduling. The
  agent watcher recognizes `update_refresh`. Until Prompts 16–18 provide native
  discovery adapters, the watcher currently runs the existing read-only
  assessment path and the server records unknown rather than pretending a
  clean snapshot; typed observation blocks can already be posted in reports.

## Update-centric operation contract and planner input

`updates.UpdateOperationRequest` is the typed reference to a concrete current
candidate and its exact approved observation (catalog/endpoint/host,
`snapshot_observed_at`, fresh_complete/offered status, native identity,
package/KB/target/build, source, CVEs and supersedence). `Validate()` rejects
non-fresh/unknown/stale/non-offered or identity-less references.
`Store.CandidateOperationRequest(ctx, catalogID, endpoint)` resolves only a
current eligible observation and re-checks the source row status.

`patchplan.InputFromUpdateCandidate` turns a concrete candidate into the same
planner Input used by existing plans without requiring an open CVE finding. It
supports a no-CVE Debian/Ubuntu/RHEL/Windows cumulative candidate (and multiple
CVEs mapping to one update) while still going through the normal deterministic
recipe/allowlist gates. Preview/start authorization for update-centric
operations is explicitly deferred to Prompt 23; this prompt does not expose an
operation-start route or bypass patchops approval/window/capability controls.

## Tests and local verification

- `internal/vuln/updates/store_test.go`: idempotent migration, old agent
  unknown vs fresh-complete zero vs partial/unreachable retention, delayed
  snapshot/sequence rejection and replay idempotency, 300-endpoint single
  catalog item/distinct count, multi-CVE union, no-CVE update, same title
  different revision/platform separation, filters/pagination/counts, source
  status transitions, hidden/excluded/superseded distinguishability,
  `CurrentCandidate`/typed request rejection for stale/non-offered evidence,
  and snapshot validation.
- `internal/vuln/fleet/update_refresh_test.go`: capability gate, one concurrent
  refresh, failure backoff/cooldown, force cadence bypass, success reset,
  capability-only scheduler and revoked-agent rejection.
- `internal/vuln/api/updates_test.go`: HTTP report ingestion + grouped catalog,
  filters/group, detail, endpoint alias/isolation, old-agent unknown,
  no-CVE/hidden states, invalid snapshot 400, read-only refresh tasks with no
  patch operations, one concurrent/cooldown/force/unsupported cases, bulk
  refresh, managed-install refresh hook, viewer/operator/admin permission and
  unauthenticated rejection.
- `internal/vuln/patchplan/update_input_test.go`: no-CVE Debian and Windows
  candidate plans reach ready verified plans; multiple CVEs map to one update.

All source/update data in tests is simulated fixture data; no real endpoint
update discovery has run yet (source adapters 16–18; live proof Prompt 14).
