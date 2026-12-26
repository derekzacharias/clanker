# API and frontend contract

The browser client reads fields declared in `web/src/lib/contract-fields.json`.
`internal/vuln/api/contract_test.go` loads that manifest, seeds a deterministic
dataset and fails if any declared field is absent from the corresponding API
response or has the wrong shape. The OpenAPI overview lives in
`docs/openapi.yaml`.

When adding a field the UI depends on, add it to the manifest in the same
change. When removing or renaming an API field, the contract test fails until
the web client is updated, preventing silent UI drift.

Request resilience: `web/src/lib/api.ts` applies a 30-second timeout to JSON
requests (120 seconds to file downloads) with `AbortController`; `useAsync`
aborts its in-flight signal on unmount. Truncated list responses disclose the
cap (`/api/reports`), and paginated findings disclose ranges and totals.
Destructive actions require an accessible `ConfirmDialog`.

Self-service account contract: `GET /api/account` returns the signed-in
principal's profile (`full_name`, `email`, `organization`, `role`,
`permissions`, `application`), while `PATCH /api/account`,
`POST /api/account/password` and `POST /api/account/sessions/revoke-others`
are available to every authenticated password role (viewer included) for the
caller's own account only. Profile and password mutations require a password
session; the deployment API token reports a read-only token principal.

Operational metrics and exports: `GET /api/operations/metrics` (administrator
only) returns Prometheus text with bounded labels (no hostnames/usernames/URLs);
every response includes `X-Request-ID` matching the structured access log.
`GET /api/audit/export?format=jsonl` returns newline-delimited signed audit
entries with `X-Guard-Audit-Signature` and `X-Guard-Audit-Head-Hash`;
see [OBSERVABILITY.md](OBSERVABILITY.md).

Bulk endpoint scan selection: `GET /api/scan-targets` returns a server-filtered,
sorted page (`items`, `total`, `all_total`, `page`, `page_size`, `pages`,
`facets`); `ids_only=1` returns `ids` and `total` for every matching endpoint.
`POST /api/scan-targets/summary` (read permission) summarises up to 10,000
selected agent IDs for the Review step. `POST /api/agents/scan-batch` (write
permission) queues up to 10,000 endpoints, de-duplicates IDs and returns
`accepted`/`errors` with `created`, `already_pending` and `failed` counts.
`POST /api/agents/scan-status` (read permission) returns compact status rows for
up to 10,000 tasks. The selectors read `/api/scan-targets` fields declared in
`contract-fields.json`.

Bulk scan durability and performance: `POST /api/agents/scan-batch` returns a
`batch_id` plus the existing accepted/errors counts. `GET /api/scan-batches/{id}`
(read permission) returns batch metadata and current item statuses from one
joined query; `POST /api/scan-batches/{id}/cancel` (write) cancels queued tasks
and `POST /api/scan-batches/{id}/retry` (write) queues failed/cancelled endpoints
as a fresh batch. `POST /api/agents/scan-status` remains supported for older
clients and uses bounded batched queries. Batch endpoints preserve the
one-pending-scan-per-endpoint rule.

Storage and observability: SQLite uses WAL `synchronous=NORMAL` with a separate
query-only read pool (`Store.ReadDB`); reads never mutate schema. Administrator
metrics now include route latency histograms, DB pool wait stats, runtime and
process gauges, scan queue/read-model backlog, cache lookups, report ingestion
and background loop failures with fixed bounded labels. Profiling endpoints at
`/api/operations/pprof/` require `--enable-pprof` and administrator permission;
they return 404 when disabled. See [OBSERVABILITY.md](OBSERVABILITY.md).

## Remediation APIs (0.16.1; formerly Fix & Verify)

The UI and navigation call this workspace **Remediation**. The `/api/fix-verify/*` paths remain
unchanged for compatibility with existing clients.

Legacy `/api/remediation/*` and `/api/ownership/*` remain available for compatibility. New clients use:

- `GET /api/fix-verify/summary` (**read**) → five cards + totals + automation state.
- `GET /api/fix-verify/plan` (**read**) → paginated deterministic actions; filters `readiness`, `asset`, `severity`, `q`, `page`, `page_size`. Each row embeds the patch plan plus `agent_id`, `agent_online`, `can_rescan`, `managed_supported` and `agent_managed_patching`.
- `GET /api/fix-verify/actions/{id}` (**read**) → stored/open plan and individually traceable findings with outcomes.
- `POST /api/fix-verify/actions/{id}/apply` (**write**) `{note}` → records external remediation and opens verification. It never resolves findings.
- `POST /api/fix-verify/assets/{asset}/rescan` (**write**) → queues the same read-only assessment on the enrolled agent; returns `409 agent_required` when none exists. One pending task per endpoint is preserved.
- `GET /api/fix-verify/verification` (**read**) → applied actions, pending items, receipts, totals and proof.
- `GET /api/fix-verify/proof?days=30` (**read**) → receipts-based proof metrics.
- `GET /api/fix-verify/receipts` and `/api/fix-verify/receipts/{id}` (**read**) → append-only receipts with `verified|still_present|inconclusive`, evidence scope and report IDs.
- `GET /api/fix-verify/exceptions` (**read**) → accepted risk and false positives.

Verification integrity: findings resolve only when absent from a newer same-asset report whose
`ScopeVerdict(item.EvidenceScope)` is complete. Incomplete evidence yields `inconclusive` and keeps
the item pending; still-reported findings (including at a changed installed version) yield
`still_present` and reopen to the Fix Plan. Each outcome writes a receipt; retries are idempotent
by unique `(action_id,item_id,verification_report_id,source)`. Retention protects reports referenced
by receipts.

## Managed patch operations (disabled by default)

- `GET /api/patch/status` (**read**) reports feature disabled by default, max concurrency, opted-in endpoint count and saved `policy`.
- `GET /api/patch/policy` (**read**) and `PUT /api/patch/policy` (**admin**) store scheduling defaults `{window_start_utc, window_minutes, max_concurrency, canary_count, reboot_policy}`. The policy only pre-fills one-off deployment approvals; one administrator approval per campaign remains required. Recurring schedules/rings are not implemented until Prompt 27/28; `/policies` surfaces these defaults with that limit and non-admin read-only state.
- `POST /api/fix-verify/actions/{id}/operations` (**write**) requests an operation for a ready supported action (Debian/Ubuntu apt, Rocky/RHEL dnf, Windows cumulative KB) only when managed execution is enabled and the endpoint reported `managed_patching=true`.
- `POST /api/patch/deployments/preview` (**read**) creates a read-only, expiring immutable deployment preview from `update_ids` or `update_filter`, and `endpoint_ids` or `endpoint_filter`, with optional exclude IDs, schedule/reboot/concurrency/canary/stop defaults, name and `expires_in_minutes` (1–1440). Response returns `preview_id`, canonical `manifest`, `manifest_digest`, expiry, confirmability and blockers. It never creates operations, campaigns or tasks.
- `GET /api/patch/deployments/previews/{id}` (**read**) returns the stored manifest/digest, expiry, confirmation state and committed deployment IDs.
- `POST /api/patch/deployments/previews/{id}/confirm` (and body `preview_id` alias at `POST /api/patch/deployments/confirm`) (**admin**) requires `manifest_digest`, explicit `window_start`/`window_end` matching the manifest, optional matching `scheduled_for`/`reboot_policy`, and authenticated actor. It revalidates requester role, snapshots, policy revision, candidates, membership and dispositions; rejects stale/tampered/expired/changed previews with `409 preview_stale` and a typed `diff` (or precise codes such as `manifest_digest_mismatch`, `preview_expired`, `schedule_expired`, `window_exceeds_manifest_expiry`, `managed_execution_disabled`, `preview_already_confirmed`, `preview_confirmation_in_progress`); idempotent repeated identical confirmation returns `200` with `idempotent:true` and existing deployment IDs; successful creation returns `201` with `deployment_id`/`campaign_id`, `campaign_state` and committed `operation_ids`.
- Preview operations carry `deployment_manifest_id` / `deployment_manifest_digest` / `deployment_manifest_expires_at` and a canonical SHA-256 `payload_digest` in wire authorization. Legacy `POST /api/patch/operations/{id}/approve` and `POST /api/patch/campaigns` reject manifest-bound operations with `409 manifest_confirmation_required`; finding-derived legacy operations remain supported.
- `POST /api/patch/campaigns/from-actions` (**admin**) is the automation-first campaign endpoint. Body: `action_ids` (explicit selection, fails closed on any ineligible action) **or** `scope: {asset?, severity?, q?, readiness:"ready"}` (selects matching ready actions, skipping ineligible actions and reporting counts in `skipped`), plus `name`, `window_start`, `window_end`, `max_concurrency`, `canary_count`, `reboot_policy` and `stop_on_failure` (default true). It creates operation requests, approves them into one campaign and queues eligible work; response includes `campaign`, `created` and optional `skipped`. It remains a finding-derived compatibility path and cannot approve preview-bound operations.
- `POST /api/patch/operations/{id}/approve` (**admin**) requires `{window_start, window_end, scheduled_for?, reboot_policy: manual|defer|automatic}`.
- `POST /api/patch/operations/{id}/cancel|retry|rollback` (**admin**); running cancellation returns `409 cannot_cancel_running`; retry needs a future window when the old one ended; rollback creates a controlled inverse operation with the recorded previous version/KB.
- `GET /api/patch/operations`, `/api/patch/operations/{id}`, `/api/patch/campaigns`, `/api/patch/campaigns/{id}` (**read**). Campaign lists accept `scope=active|scheduled|history`, `state`, `q`, `cursor`, `limit` and return `total`, `state_counts`, `scope_counts` (active/scheduled/history) and per-campaign summary counts `total_operations`, `active_operations`, `pending_operations`, `running_operations`, `verified_operations`, `failed_operations`, `reboot_required_operations`, `needs_reconciliation_operations` and `next_event_at`; invalid scope returns `400 invalid_scope`.
- `POST /api/patch/campaigns` (**admin**) bulk-approves awaiting operations into canary/ordered batches (`max_concurrency`, `canary_count`, `stop_on_failure`). A failed health check or verification outcome stops later batches and cancels approved later work.
- `POST /api/patch/campaigns/{id}/pause` (**admin**) stops new starts: queued unclaimed operations return to approved with their queued tasks failed/released; running installers remain running. `POST /api/patch/campaigns/{id}/resume` (**admin**) requires the managed-execution kill switch enabled and an unexpired campaign window (`409 campaign_window_expired` otherwise) and re-queues approved work. `POST /api/patch/campaigns/{id}/cancel` (**admin**) cancels approved/queued operations, leaves running installers to finish safely, and is idempotent. Invalid states return `409 invalid_campaign_state`. The scheduler skips paused campaigns and claim revalidates campaign state atomically.
- `POST /api/patch/operations/{id}/retry` accepts an independent `window_start`, `window_end`, optional `scheduled_for`, `reboot_policy` and `reason`; it creates a new immutable attempt for a failed/canceled operation only, leaves successful operations untouched, and rejects manifest-bound retries whose new window ends after the manifest expiry. `POST /api/patch/operations/{id}/rollback` accepts optional fresh window/reboot fields and `reason` (required by the Deployments UI; recorded in the operation/attempt note and audit) and remains gated by Prompt 07 eligibility.
- Navigation compatibility: primary UI is Dashboard/Endpoints/Updates/Deployments/Policies/Reports plus Administration; legacy `/assets`, `/assets/{host}`, `/fleet`, `/scans`, `/vulnerabilities`, `/remediation`, `/remediation?tab=*`, `/fix-verify`, `/ownership`, `/reports/{id}` and `/settings?tab=integrations|ai|automation|improvement|team` remain reachable. Optional integrations remain opt-in (new automation configs default `use_ai=false`); existing configured secrets/integrations are preserved and routine patch actions require no AI/ticket provider.
- Agent 0.5.0+ sends `X-Guard-Agent-Capabilities` including `managed-patching` and reports `managed_patching` only after explicit local opt-in; legacy agents remain accepted as scan-only.
- Agent 0.5.1+ sends `X-Guard-Hostname` (the machine's current hostname) on every authenticated request. If it differs from the enrolled host, the server records `hostname_mismatch` on the agent, exposes it in `GET /api/agents` (`fleet.enrolled[].hostname_mismatch`), and rejects the request with `409` `hostname_changed` plus `enrolled_host` and `reported_host`. Legacy agents are detected on report upload (`409` `host_mismatch`, same fields). The notice clears if the enrolled hostname matches again or the endpoint re-enrolls; otherwise the operator revokes the old endpoint, mints a fresh token, and re-enrolls under the new name.
- Agent claim returns `task.patch` (validated identities only) for `kind=patch`; `POST /api/agents/patch-result` (agent bearer auth, public path with handler auth) accepts the structured result with attempt/lease fencing and idempotent duplicate delivery.

Managed execution initial support: apt/dnf package upgrade and rollback, Windows Update Agent KB install and wusa uninstall, fixed executable/argument adapters (no shell, no URLs, no arbitrary scripts/AI output), explicit root check, safe dry-run before apt/dnf changes.
