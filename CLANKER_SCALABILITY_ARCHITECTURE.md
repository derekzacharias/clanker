# Clanker Guard Scalability Architecture

Date: 2026-12-23  
Scope: Clanker Guard dashboard, SQLite cache/read model, endpoint fleet API, assessment engine, browser client, and endpoint agents.  
Related documents: [CLANKER_PERFORMANCE_ASSESSMENT.md](CLANKER_PERFORMANCE_ASSESSMENT.md), [CLANKER_PERFORMANCE_BACKLOG.md](CLANKER_PERFORMANCE_BACKLOG.md), [CLANKER_BENCHMARK_RESULTS.md](CLANKER_BENCHMARK_RESULTS.md).

## 1. Design goals and invariants

The performance work preserves the product's correctness, security and compatibility contracts:

- One assessment and applicability implementation (`internal/vuln/assess`, `internal/vuln/model`). Performance changes are query/batching/transport changes, not alternate verdict logic.
- No false remediation closures: scoped evidence completeness, host binding, immutable findings and conservative legacy handling remain unchanged.
- SQLite stays the default and only required storage engine for standalone servers and agents. A PostgreSQL adapter is an optional future capacity path, not a replacement for the local cache.
- SQLite writes stay serialized. Readers use a separate bounded pool under WAL; a reader connection is `query_only` and never mutates schema or data.
- Batch scan submission preserves at most one pending scan task per endpoint. Repeated requests and retries return existing work instead of stacking jobs.
- Auth, RBAC, replay protection, signed releases, audit chaining and secret handling are unchanged. New profiling endpoints are off by default and administrator-only.
- Dashboard list pages remain server-paginated and return only the page body; the browser does not enumerate all findings or targets to render a page.

## 2. Storage and read-model architecture

### 2.1 SQLite connection topology

`internal/vuln/intel/store.go` opens the cache with WAL, `busy_timeout=30000`, `synchronous=NORMAL` and in-memory temp storage. It keeps:

- **Writer pool (`Store.DB()`):** one connection, `MaxOpenConns=1`. Every write, transaction, migration and schema initialisation goes through it. This preserves SQLite's single-writer semantics inside the process and keeps the database portable across Linux, macOS and Windows.
- **Reader pool (`Store.ReadDB()`):** up to four connections with `query_only(1)` and the same busy timeout, for file-backed databases. Dashboard read handlers, fleet reads, read-model lookups, operational metric queries and scan-target reads use it. In-memory/test databases fall back to the writer handle.

`synchronous=NORMAL` under WAL removes the per-commit fsync that dominated report and task writes while retaining crash recovery of committed transactions from the WAL. The pre-deploy backup and SQLite integrity check remain unchanged.

Only read-only paths use `ReadDB()`. Writes explicitly use `DB()` or a transaction/channel owned by the writer. This is important because a query on the reader pool sees the last committed WAL snapshot, not another connection's uncommitted transaction.

### 2.2 Materialized read model

The durable projection remains:

- `read_model_hosts` — one row per host with summary/packages JSON and precomputed aggregate columns.
- `read_model_findings` — narrow indexed finding rows.
- `read_model_finding_rows` — separate full row JSON so filtering/counting never reads large payloads.
- `read_model_analyst` — analyst effective-applicability overlay copied from the improvement store.
- `read_model_pending` — durable dirty-host outbox; projection failure remains visible and reads return 503 `read_model_lag` rather than fabricated zeros.

Performance changes in this iteration:

1. **Overlay-aware query planning.** `analystOverlayPresent()` checks whether any analyst review exists. When the overlay table is empty, dashboard queries omit the `LEFT JOIN read_model_analyst` and the `COALESCE` effective expression; they query `f.effective` directly. When reviews exist, the join and overlay adjustments run exactly as before. This is a semantics-preserving fast path with a fallback to the joined path on probe error.
2. **Ordered partial indexes for active findings.** `idx_rm_findings_active_risk (risk_score DESC, id ASC) WHERE effective <> 'not_affected'` and `idx_rm_findings_active_severity_risk (severity, risk_score DESC, id ASC) WHERE effective <> 'not_affected'` replace the former single-column `risk` and `severity` indexes for the common active-finding pages. They serve equality filters and the default `ORDER BY risk_score DESC, id` without a temp B-tree while keeping the one-time projection cost close to baseline. Analyst-overlay or `include_not_affected` queries use the general tables and join path. Redundant old single-column/full composite indexes are dropped on upgrade to avoid double maintenance during projection.
3. **Deterministic ordering without redundant keys.** Since `read_model_findings.id` is the primary key, adding `cve` and `asset` after `id` in the `ORDER BY` only forced temp sorting. The query now orders by the indexed key plus `id`; results are still uniquely ordered.
4. **Compact empty JSON handling.** `/api/overview` no longer performs reflection-based JSON unmarshalling for the overwhelmingly common `[]` limitations/errors/incomplete values across every projected host.
5. **Run history index.** `idx_runs_finished (finished_at DESC, id DESC)` supports the global newest-runs query used by activity and exports. `idx_runs_host_finished` remains for per-host projection/history.
6. **Batched scan-job reconciliation.** Active endpoint job reconciliation collects active job IDs and syncs them in bounded `IN` sets instead of one query plus one transaction per job.
7. **NVD schema probe cache.** `feedRows` caches the one-time NVD schema ensure; overview and asset reads no longer execute DDL on every request.
8. **Avoided duplicate remediation scan.** `/api/metrics` passes its already-loaded work items to `GroupItems` instead of re-reading the full remediation table through `Groups`.

### 2.3 Query-plan evidence

SQLite `EXPLAIN QUERY PLAN` before/after for the targeted changes is recorded in `CLANKER_BENCHMARK_RESULTS.md`: runs history switched from a table scan plus temp B-tree to `idx_runs_finished`; priority and filtered vulnerability pages switched from temp B-trees to the ordered composite indexes; batch status switched from a temp B-tree to `idx_agent_scan_batch_items_batch_pos`. No index was added without a plan showing a full scan or temp sort it removes.

### 2.4 PostgreSQL evaluation

A PostgreSQL adapter is **not** introduced in this iteration. The measured SQLite path meets the agreed read SLO at 10,000 endpoints / 100,000 findings and write path throughput improved materially with WAL `synchronous=NORMAL`, batched transactions and the reader pool. Adding a second database dialect now would increase the supported surface, migration risk and CI cost without evidence that current deployments hit SQLite's ceiling.

The concrete criteria for adopting PostgreSQL are:

- Sustained multi-writer contention where the single writer serializes scans, report ingestion, derivations and interactive actions; or
- More than ~10,000 simultaneously connected agents with continuous writes/held long-poll cycles beyond the tested steady-state workload; or
- Multiple dashboard server replicas needing shared storage; or
- Analytical/reporting queries that cannot be satisfied by the materialized read model within the latency SLO.

Migration would require an explicit storage interface, PostgreSQL schema/DDL and migration tests, backup/restore parity, transaction isolation tests, and a feature flag — not a silent dialect swap. Until then SQLite remains the supported default. The existing `docs/quality/READ-MODEL-SCALE.md` documents the earlier capacity harness; this iteration extends it without changing the storage boundary.

## 3. Bulk scan and task architecture

### 3.1 Durable batch records

Two new tables live in the fleet schema:

- `agent_scan_batches` — batch ID (`BATCH-...`), creation time, requested/created/already-pending/failed counts, cancellation stamp.
- `agent_scan_batch_items` — one row per submitted endpoint with position, task ID, created flag and per-endpoint error.

`POST /api/agents/scan-batch` now runs one write transaction:

1. Reaps expired leases once.
2. Resolves requested agents and existing pending tasks using bounded `IN` queries (500 IDs per chunk).
3. Preserves input order and applies the same not-found/revoked/one-pending rules as the single-endpoint queue operation.
4. Inserts new tasks, events, the batch row and batch items with prepared statements inside the transaction.
5. Commits once, then wakes held claim waiters for newly created tasks.

The response keeps the existing `accepted`/`errors`/`created`/`already_pending`/`failed` fields and adds `batch_id`. Old clients ignore the new field; new clients use it for durable status and batch actions.

### 3.2 Status, cancellation and retry

- `GET /api/scan-batches/{id}` returns batch metadata and current item/task/agent state from one joined query ordered by `idx_agent_scan_batch_items_batch_pos`. It requires read permission.
- `POST /api/agents/scan-status` remains available for clients without a batch ID; it now uses bounded `IN` queries instead of one JOIN query per task and preserves request order. It requires read permission.
- `POST /api/scan-batches/{id}/cancel` withdraws queued tasks in the batch in one transaction, records cancellation events and leaves running tasks alone (the pull-only agent protocol cannot interrupt a running scan). It requires write permission.
- `POST /api/scan-batches/{id}/retry` queues a fresh durable batch for failed/cancelled endpoints without rewriting the old batch/task history. It requires write permission.

### 3.3 Frontend and polling

- `queueBatch()` submits up to 10,000 endpoints in one request (the server maximum), with bounded worker concurrency (`BATCH_CONCURRENCY=4`) if larger selections are ever chunked.
- `pollBatchStatus()` uses the durable batch endpoint when a `batchId` is present (one request per poll) and falls back to one `scan-status` request covering up to 10,000 task IDs for older servers.
- Polling pauses while the browser tab is hidden and resumes on `visibilitychange`; completed/failed receipts are retained so only outstanding tasks are polled.
- Offline agents cannot block online agents: tasks are per-agent rows and each agent claims only its own agent ID. Queueing a scan for an offline agent simply leaves one queued task waiting; online agents poll and claim independently.

### 3.4 Server-Sent Events evaluation

SSE was evaluated and intentionally not added in this iteration. The progress model is pull-based: an agent claims a task, uploads a report, and the dashboard needs only occasional status changes until completion. At 10,000 selected endpoints, SSE would add long-lived dashboard connections, proxy/buffering configuration and fan-out state for little latency benefit compared with a single batch-status poll every four seconds. The durable batch status endpoint provides one bounded request per poll and scales better behind the existing reverse proxy. SSE can be revisited if sub-second progress streaming becomes a product requirement; the batch tables already provide the event source needed for it.

## 4. Assessment and intelligence architecture

The engine retains one matching path (`Classify` → `MatchWithPolicy` → `Evaluate`) and all existing policy, backport, Windows, provenance and completeness rules. Performance changes are behind the data access boundary:

- **`AdvisoriesForPackages`:** groups requested packages by ecosystem, queries `advisory_packages` in 400-package bounded `IN` chunks, and decodes each distinct advisory payload once. Offline/cached assessment replaces one query and repeated JSON parse per package with batched queries.
- **`AdvisoriesByIDs`:** online assessment resolves all candidate advisory IDs with bounded `IN` queries and parses each cache entry once before the existing freshness/TTL check. The existing bounded fetch worker pool (`Concurrency`, default 8) and stale-cache warning behavior are unchanged.
- **`KEVForMany` / `EPSSForMany`:** `Finalize` and `EnrichOnly` collect referenced CVE IDs and fetch KEV/EPSS metadata once in bounded chunks instead of two point queries per finding/alias.
- **Cache counters:** `intel.Store` atomically counts advisory cache hits/misses for operational metrics; it does not alter cache decisions.
- **Correctness:** existing fixture tests, reference matching tests, cache-refresh tests, and new batch-vs-single equivalence tests assert the same advisory, KEV, EPSS and assessment results. No detection rule was relaxed.

Deferred engine work (documented in the backlog): reusable compiled CPE/version matcher caches, incremental unchanged-inventory assessment keyed by inventory + intelligence generation, vendor OVAL ingestion, and snapshot generation distribution tuning. These require separate accuracy fixtures and are not claimed as complete.

## 5. Observability architecture

The existing administrator-only `GET /api/operations/metrics` Prometheus endpoint is extended, not replaced. Labels are bounded and never include hostnames, usernames, URLs, task IDs or query strings:

- Existing aggregate HTTP counters/histogram remain.
- New route-pattern HTTP request counters and histograms (`clanker_guard_http_route_requests_total`, `clanker_guard_http_route_request_duration_seconds_{bucket,count,sum}`) use Go ServeMux patterns (or a fixed fallback); operations routes use fixed labels `operations_metrics`/`operations_pprof` so the raw admin path is not exported.
- Runtime gauges: goroutines, heap alloc, runtime sys bytes; Unix process CPU counter (`clanker_guard_process_cpu_seconds_total`); omitted on Windows rather than fabricated.
- SQLite pool gauges/counters for writer and reader pools from `database/sql.DBStats`: open/in-use/idle connections, wait count, wait seconds.
- Domain histograms/counters: agent report ingest count/duration, scan queue wait duration (claimed task requested→claim), read-model projection count/duration.
- Fleet aggregate gauges use one SQL aggregate query instead of loading all agents on each scrape.
- Scan queue depth by status and oldest queued age; read-model pending count and generation; advisory cache hit/miss; background loop failures/panics.
- `pprof` handlers live under `/api/operations/pprof/{name}`, are disabled by default (`Options.EnablePprof` / `--enable-pprof` / `CLANKER_GUARD_ENABLE_PPROF=1`), and require administrator permission when enabled. They are registered so disabled requests return an explicit 404 rather than the SPA shell.

Latency quantiles are computed from Prometheus histograms with `histogram_quantile(0.50|0.95|0.99, ...)`; no sensitive evidence is included in metric labels or scrape output.

## 6. Frontend architecture

- Existing server-side pagination/filtering/sorting for findings, assets, reports, scans and scan targets remains the primary defence against large payloads; table page sizes stay bounded (25/50/100, findings 100).
- Search inputs for vulnerabilities and scan targets are debounced (200ms) so typing does not issue one request per keystroke; `useAsync` still aborts in-flight requests on dependency change/unmount.
- The endpoint batch UI uses one initial batch request and single-request batch status polling where available; background polling pauses when the tab is hidden.
- Route-level code splitting and lazy loading remain in place. No new charting library was introduced; trend rendering stays pure SVG.
- Virtualized tables were not added because server pagination bounds rendered rows; very large remediation/export lists remain a tracked P2 item rather than a speculative rewrite.

## 7. Agent architecture and capacity work

The endpoint agent remains pull-based with a 25-second held claim request, throttled progress updates (1s minimum interval), bounded offline queue (25 reports / 64MB, never evicting unacknowledged evidence), sequence/replay protection and signed updates. Server-side steady-state measurements at 10,000 agents improved because of the storage and read-pool changes; the shared assessment/intel batching also reduces CPU for any agent binary built from this revision.

Agent-specific changes that would require a new signed agent release are kept in the backlog for explicit release validation: reconnect-backoff jitter, report-ID fast path to avoid re-decoding the uploaded report, caching OS identity reads, and Windows Update/WUA collection profiling. Any future agent change must follow the existing build → sign → publish → install → verify rollout policy; it is not silently shipped by this server-only work.

## 8. Security, reliability and failure boundaries

- Every new/changed HTTP route is listed in `internal/vuln/api/permissions.go`; the route-inventory test fails if a route is missing or inherits the wrong permission. Scan batch read/status is read permission; queue/cancel/retry and disabled/enabled profiling are write/admin respectively (profiling admin-only).
- SQL uses generated `?` placeholders for variable lists with values bound as parameters; `#nosec` annotations are limited to the generated placeholders and documented inline.
- Reader pool is strictly `query_only`; schema migration and index replacement use the writer before the pool is created. A read pool open failure fails server startup rather than silently falling back to a shared connection.
- Advisory cache/store and read-model projections keep their existing fail-visible semantics: failed projection remains pending and returns 503; no fake zero results.
- Database backups, 0600 permissions, schema version checks, audit hash chain, replay protection and agent protocol compatibility are unchanged.
- Performance measurements are synthetic harness results on a disposable database, not production data. 24-hour soak, held 10,000-connection long poll and multi-replica PostgreSQL tests remain explicit capacity gates rather than claimed facts.
