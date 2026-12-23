# Clanker Guard Performance Assessment

Date: 2026-12-23  
Repository: `https://github.com/derekzacharias/clanker`  
Working branch: `feature/performance-optimization`  
Baseline commit: `08c64d1` (`master`, server 0.15.70, agent 0.4.31)  
Target environment: enterprise fleets of 300–10,000+ endpoints, local or single-node dashboard with SQLite.

## 1. Executive summary

Clanker Guard already had a materialized read model, server-side pagination for findings, bounded scan concurrency and a durable derivation outbox from earlier work. This pass measured the remaining bottlenecks at 100–10,000 endpoints and implemented the highest-impact, low-risk fixes without changing vulnerability detection, applicability, confidence or security semantics.

Measured results (full numbers and commands in [CLANKER_BENCHMARK_RESULTS.md](CLANKER_BENCHMARK_RESULTS.md)):

- **Report ingestion and task writes:** 10,000 reports took **78.2s → 16.8s** (~4.7× faster) after WAL `synchronous=NORMAL` and the write/read pool separation; agent enrollment 10,000 agents **30.5s → 7.3s**, agent check-in p95 **306 → 144ms**, task claim p95 **619 → 279ms**.
- **Dashboard reads at 10,000 endpoints / 100,000 findings:** overview p50 **794 → 239ms**, vulnerabilities p50 **613 → 174ms**, assets p50 ~267ms (flat/slightly slower; backlogged for SQL pushdown), asset/finding detail stayed ~2–5ms. At 1,000 endpoints overview p50 **105 → 36ms** and vulnerabilities p50 **63 → 16ms**.
- **Bulk scan submission:** 1,000-endpoint batch queue **5.97s → 138ms** (~43× faster); 1,000-task status **216 → 67ms**; 10,000-endpoint queue ~1.9s, batch status ~429ms, single-request task status ~495ms.
- **Assessment engine:** cached 1,000-package assessment **762 → 231ms** (~3.3×); 500-finding KEV/EPSS enrichment **128 → 21.6ms** (~5.9×), with batch-vs-single equivalence tests and all existing detection/backport/Windows fixtures passing.
- **Operational visibility:** route latency histograms, DB pool wait stats, goroutine/memory gauges, scan queue/wait, agent report ingest, read-model backlog/projection, cache hit/miss, background loop failures and opt-in admin-only pprof are now exposed with bounded labels.
- **Browser:** debounced large searches, one-request batch status polling, visibility-paused polling and bounded batch chunk concurrency; existing server pagination and route-level lazy loading retained.

No production deployment was performed in this pass. Regression tests and benchmark results are the review gate; the live dashboard remains on 0.15.70.

## 2. Method and tooling

### 2.1 Environment

- Linux x86_64, 8 vCPU Intel Xeon X5660 @ 2.80GHz, 7.2 GiB RAM.
- Go 1.27.5; `modernc.org/sqlite` pure-Go SQLite driver; Node 22.22.0; Playwright 1.65.1 (Chromium/Firefox/WebKit in CI); Vitest 5.1.2.
- Disposable temporary SQLite databases under `/tmp`/test temp directories. Synthetic fleet generator: 10 findings per endpoint, four severity classes, KEV on first finding, confirmed and needs-investigation mix (the existing `TestReadModelScale` harness).
- No production database, production data or endpoint credentials were used for measurement.

### 2.2 Tools and evidence used

| Tool / method | Use and evidence |
|---|---|
| Go benchmarks | Assessment cached/enrichment (`internal/vuln/assess/perf_test.go`), scan batch queue/status (`internal/vuln/api/scan_perf_test.go`), fixed `BenchmarkReadModelVulnerabilityQuery`. |
| Go pprof | CPU and allocation profiles captured for the cached assessment benchmark (`/tmp/assess-cpu.prof`, `/tmp/assess-mem.prof`); top functions showed SQLite VDBE/syscall work and Assessment/dedupe/advisory allocations, which directed batching and allocation work. |
| Go execution tracing | Runtime trace captured on the assessment unit path (`-trace` artifact) to inspect scheduler/network boundaries; no sustained leak claim is made (24h soak remains a backlog gate). |
| SQLite query plans | `EXPLAIN QUERY PLAN` before/after for runs history, ordered priority/filtered finding pages, and batch status; evidence recorded in the benchmark document. |
| Load harnesses | Existing `TestReadModelScale` and `TestAgentFleetSteadyState`, plus new `TestScanBatchAndTargetsScale`; sizes 100/300/1,000/5,000/10,000 endpoints, configurable via env. |
| Go tests / race | Full unit/integration suite, targeted regression tests for new batch/read-pool/metrics paths, and existing race-detector CI gate. |
| Playwright / Vitest | Existing browser suite (162 tests on Chromium before this pass) and unit tests; new API/UI request behavior covered by `endpoint-batch`, `scan-target-selection`, `endpoint-scan` tests and existing scan-selection Playwright cases. Production build does not ship React DevTools Profiler; React Profiler was therefore not instrumented separately, and frontend gains were validated through request-count assertions, unit tests and browser workflows rather than fabricated render timings. |
| Load/soak limits | Short burst harnesses run locally; 24-hour soak and held 10,000 simultaneous long-poll connections are documented capacity gates not claimed as executed. |

### 2.3 Baseline capture

Baseline was recorded on unmodified `08c64d1` before backend edits. The 10,000-endpoint SQLite read-model run is intentionally expensive; raw baseline/final lines are preserved in `docs/quality/performance-*`/`/tmp` evidence and captured in `CLANKER_BENCHMARK_RESULTS.md`.

## 3. Findings by phase and implementation record

Each completed issue below has source file/function, root cause, fix, risk, measured impact and validation; the same issue IDs appear in [CLANKER_PERFORMANCE_BACKLOG.md](CLANKER_PERFORMANCE_BACKLOG.md) with full risk/validation details.

### P0-1 — SQLite write latency and single-connection read blocking

- **Source:** `internal/vuln/intel/store.go: OpenStore`, `Store.DB`, `Store.Close`.
- **Root cause:** default `synchronous=FULL` made every `SaveRun`/task/checkin commit fsync (10k reports ≈ 78s); one connection serialized dashboard reads behind writes.
- **Fix:** WAL + `synchronous=NORMAL` + `temp_store=MEMORY`; bounded query-only read pool (`ReadDB`, 4 connections); writer stays `MaxOpenConns=1`. Fleet/read-model read paths use the pool; writes/migrations stay on writer.
- **Risk:** WAL NORMAL trades a small power-loss window for committed WAL transactions for much lower commit latency; reader pool is query-only and does not weaken backup/restore or write serialization. Tests explicitly verify reads during an open writer transaction.
- **Measured impact:** 10k ingest **78.2s → 16.8s**; 10k agent steady-state total 98.6s → 40.3s; 1k vulnerabilities p95 64.4 → ~21ms.
- **Validation:** `TestReadPoolReadsWhileWriterTransactionIsOpen`, `TestPerformanceIndexesExist`, full Go tests and load harness.

### P0-2 — Bulk scan queue/status N+1 and wasted per-task work

- **Source:** `internal/vuln/fleet/fleet.go: QueueScansBatch`, `GetBatch`, `CancelBatch`, `RetryBatch`; `internal/vuln/api/scan_targets.go: handleQueueScanBatch`, `handleAgentTaskStatus`; `internal/vuln/api/fleet.go: handleQueueScanBatch`.
- **Root cause:** batch queue looped 1,000 times over per-agent `Get` + pending query + insert + event and called `syncAgentTaskJobs` for every newly queued task even though queued tasks deliberately have no scan-job row; status issued one JOIN per task. Baseline: 5.97s per 1,000 queue, 216ms per 1,000 status.
- **Fix:** durable `agent_scan_batches`/`agent_scan_batch_items`; one transaction with bounded `IN` lookups and prepared inserts; removed per-queued-task job sync; batch ID returned; single joined batch status; batched `scan-status` IN queries; cancel queued tasks and retry failed endpoints as a new batch. One-pending-task-per-endpoint invariant preserved.
- **Risk:** batch transaction is atomic; running tasks cannot be cancelled (pull-only protocol); retry preserves old history; RBAC route table extended and tested.
- **Measured impact:** 1k queue **5.97s → 138ms**, 1k status **216ms → 67ms**; 10k queue ~1.9s, batch status ~429ms, task status ~495ms.
- **Validation:** durable batch/cancel/retry tests, duplicate-prevention tests, concurrent dashboard+batch test, scan scale harness.

### P1-1 — Assessment engine N+1 advisory and enrichment lookups

- **Source:** `internal/vuln/assess/engine.go: Assess`, `fetchOnline`; `internal/vuln/assess/risk.go: enrich`, `Finalize`, `EnrichOnly`; `internal/vuln/intel/store.go`.
- **Root cause:** offline path called `AdvisoriesFor` per package and decoded advisory JSON repeatedly; online cache probe called `AdvisoryByID` per ID; enrichment called `KEVFor`/`EPSSFor` per finding/alias. pprof showed SQLite VDBE and allocation pressure in this path.
- **Fix:** `AdvisoriesForPackages` (400-package chunks, parse-once), `AdvisoriesByIDs` (500-ID chunks), `KEVForMany`/`EPSSForMany` (500-CVE chunks), batch load before scoring. Matching, freshness TTL, stale-cache warnings and provenance rules untouched.
- **Risk:** chunking/parameter bounds and cache freshness parity; covered by equivalence tests and existing OSV refresh/backport/Windows tests.
- **Measured impact:** cached 1k packages **762 → 231ms** (3.3×), enrichment **128 → 21.6ms** (5.9×); allocations down materially.
- **Validation:** `BenchmarkAssessOfflineCachedInventory`, `BenchmarkAssessEnrichOnly`, `TestBatchAdvisoryAndEnrichmentLookupsMatchSingles`, all assess/intel tests.

### P1-2 — Read-model overview/finding scans, overlay joins and temp sorts

- **Source:** `internal/vuln/api/readmodel_queries.go: handleOverviewFast`, `handleVulnerabilitiesFast`, `handleAssetsFast`, `analystOverlayPresent`; `internal/vuln/intel/store.go` schema.
- **Root cause:** overview unmarshalled three JSON list fields per host even when empty; finding queries always joined the analyst overlay and used single-column indexes causing temp B-tree sorts; filtered page ordered by redundant `cve`/`asset` keys after unique `id`; default active filter had no partial covering/ordered index.
- **Fix:** overlay-present probe with exact join fallback; fast empty-list decode; ordered partial indexes for active findings (`WHERE effective <> 'not_affected'`); dropped redundant old single-column indexes; simplified deterministic ordering; read-pool routing; run history index and batched active job reconciliation; cached NVD schema probe; reuse remediation items in `/api/metrics`.
- **Risk:** overlay fallback on probe error; partial indexes have a `WHERE effective <> 'not_affected'` condition and are used only for the matching query; query-plan evidence recorded; existing analyst overlay and scoped completeness tests pass.
- **Measured impact:** 10k overview p50 **794 → 239ms**, vulnerabilities p50 **613 → 174ms**, filtered page p50 **556 → 162ms**; 1k vulnerabilities p95 64 → 24ms; overview p50 105 → 36ms. One-time 10k projection rose 56s → 71s from index maintenance (documented trade-off).
- **Validation:** read-model tests, analyst overlay test, query-plan evidence, scale harness.

### P1-3 — Frontend request amplification and polling

- **Source:** `web/src/lib/endpointBatch.ts`, `web/src/pages/NewScan.tsx: QueuedScans`, `web/src/pages/Scans.tsx`, `web/src/components/ScanTargetSelector.tsx`, `web/src/pages/Vulnerabilities.tsx`, `web/src/lib/useApi.ts`.
- **Root cause:** queueBatch processed 500-endpoint chunks sequentially; pollBatchStatus used 2,000-task chunks; scan queued polling continued while hidden; large search inputs triggered a server request per keystroke.
- **Fix:** one batch request up to 10,000 endpoints with bounded worker concurrency for larger sets; durable batch status when `batch_id` exists with single bounded fallback; visibility-paused polling; 200ms debounced search inputs; `AbortController` cancellation retained.
- **Risk:** older servers without `batch_id` fall back cleanly; response schema remains compatible; UI actions remain keyboard/accessible and error states preserved.
- **Measured impact:** 10k selection queue path 20 sequential requests → 1 request; status 5 chunks → 1 batch request; search request count reduced to one per debounced input; polling traffic stops while tab hidden.
- **Validation:** Vitest batch/selection tests, Playwright scan-selection 300/1,000/10,000 cases, TypeScript/lint/build in CI.

### P1-4 — Observability gaps and profiling exposure

- **Source:** `internal/vuln/api/observability.go`, `api.go` middleware/routes, `permissions.go`, `cmd/vuln.go`, `process_metrics_unix.go`/`windows.go`.
- **Root cause:** aggregate HTTP counters only; no route latency, DB wait, runtime/memory, queue wait/age, read-model backlog, report ingest, cache or background failure metrics; no controlled pprof path.
- **Fix:** bounded route request/duration metrics; runtime/CPU, DB pool, scan queue/wait, report ingest, read-model projection/backlog, cache lookups, background failures; SQL aggregate fleet gauge; admin-only opt-in pprof returning 404 when disabled; no sensitive labels.
- **Risk:** scrape cardinality bounded by fixed routes/names; pprof disabled by default and admin-only; Windows CPU gauge omitted rather than fabricated.
- **Measured impact:** p50/p95/p99 inputs available via histogram_quantile; wait/backlog/failure signals now visible; fleet gauge avoids loading all agents.
- **Validation:** metrics/pprof tests, permission route-inventory test, existing metrics tests. The CI race-detector gate also exposed a pre-existing pointer-copy race in `backgroundStatusNow` (callers serialized live loop status outside its mutex); the copy now happens while holding the lock and is covered by the existing background-loop race test.

### Phase 4/6 findings that remain open or are shared

- **Assessment matching/decode CPU beyond batched lookups:** CPE/version matcher caching, incremental unchanged-inventory scans, vendor OVAL/extra feeds and snapshot generation tuning remain P1/P2 backlog (PERF-B-05, PERF-B-12). No new detection logic was introduced.
- **Agent:** long-poll claim loop (25s), 1s progress throttle and bounded durable offline queue already avoid idle polling and evidence loss. Server-side steady-state at 10k improved 2.45× total. Agent-specific jitter/report-ID fast path/OS metadata caching require a new signed agent release and are tracked in PERF-B-06; they were not silently shipped.
- **PostgreSQL:** no adapter was added. The measured SQLite path meets the 10k read SLO; adoption criteria and required migration/ci plan are in `CLANKER_SCALABILITY_ARCHITECTURE.md` and PERF-B-07.
- **SSE:** evaluated; single-request batch polling was chosen over long-lived connections at current 4s cadence (see architecture decision and PERF-B-09).
- **Remaining capacity gates:** 10,000 simultaneous held 25s claim connections, 24h soak, concurrent exports, intelligence sync during 10k scans, and realistic Windows WUA collection profiling are explicitly not claimed as executed. They are reproducible backlog items with acceptance criteria.

## 4. Correctness and security regression evidence

- Existing vulnerability matching/backport/Windows/MSRC/OSV cache tests pass unchanged; new equivalence tests compare batch vs point lookups and batched vs single enrichment.
- Scoped evidence completeness, host binding, immutable findings, replay protection and remediation closure rules are untouched; existing suite passes. The concurrent-load CI gate exposed a report-ID collision when two scans on one host shared a coarse clock timestamp; `newID` now includes crypto-random entropy while preserving the `SCAN-<timestamp>-<hex>` format, with a uniqueness regression test.
- New routes have explicit permissions: batch status read, batch cancel/retry write, pprof admin-only; route inventory test fails on unlisted routes.
- Metrics tests assert no hostnames, usernames, raw paths/query strings or forbidden admin path labels appear in output.
- Full Go suite, full web unit suite, production build, lint, docs/version consistency, and Playwright browser checks are rerun after changes; exact final counts are in `CLANKER_BENCHMARK_RESULTS.md` and `docs/TESTING.md`.

## 5. Recommended next actions

1. Review the completed benchmark results and regression evidence; only then consider a versioned release/deployment (live remains 0.15.70 on this branch).
2. Implement PERF-B-01 (SQL/cached scan-target projection) and PERF-B-02 (report-storm/projection) with load harness gates before raising the fleet target beyond 10k or enabling multi-writer/PostgreSQL.
3. Run a 24-hour soak and held-long-poll capacity test in a disposable environment before claiming 10,000 simultaneously active scan agents.
4. Any future agent-side optimization must follow the signed agent build/publish/install/verify rollout policy; measure reconnect storms before changing backoff behavior.
