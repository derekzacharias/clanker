# Clanker Guard Benchmark Results

Date: 2026-12-23  
Environment: Linux x86_64, 8 vCPU Intel Xeon X5660 @ 2.80GHz, 7.2 GiB RAM, Go 1.27.5, `modernc.org/sqlite`, Node 22.22.0, Playwright 1.65.1. Synthetic disposable SQLite databases on local filesystem.  
Raw artifacts: [docs/quality/performance/](docs/quality/performance/).  
Commands are reproducible; all baseline values were captured on `08c64d1` before this branch's backend edits, and final values on this branch after all changes.

## 1. Synthetic fleet read model (`TestReadModelScale`)

Command:

```bash
CLANKER_GUARD_LOAD_TEST=1 CLANKER_GUARD_LOAD_SIZES=100,300,1000,5000,10000 \
CLANKER_GUARD_LOAD_SAMPLES=3 \
CLANKER_GUARD_LOAD_REPORT=docs/quality/performance/read-model-final.txt \
go test ./internal/vuln/api -run '^TestReadModelScale$' -count=1 -timeout=600s -v
```

Dataset: 10 findings per endpoint (100 / 3,000 / 10,000 / 50,000 / 100,000 findings), four severity classes, KEV on first finding, confirmed/needs-investigation mix. Times are milliseconds. p95 with 3 samples is nearest-rank (essentially the max, so cold/outlier runs show; p50 is the primary trend).

### Ingest and one-time projection

| Endpoints | Findings | Ingest baseline | Ingest final | Projection baseline | Projection final |
|---:|---:|---:|---:|---:|---:|
| 100 | 1,000 | 947ms | **192ms** | 357ms | 317ms |
| 300 | 3,000 | 2,778ms | **447ms** | 1,201ms | 1,373ms |
| 1,000 | 10,000 | 7,600ms | **2,214ms** | 4,162ms | 4,525ms |
| 5,000 | 50,000 | not run | 8,413ms | not run | 27,752ms |
| 10,000 | 100,000 | 78,188ms | **16,760ms** | 56,216ms | 71,116ms |

Ingest improved **4.7×** at 10,000 endpoints from WAL `synchronous=NORMAL` and the read/write pool separation. The one-time 10,000-host projection is ~26% longer than baseline because the new active-finding indexes are maintained during projected inserts; the trade-off is a 3–4× faster finding/overview read path. Incremental projection remains per-host and small; reducing backfill time is tracked as PERF-B-02/PERF-B-10.

### Read latency (p50 / p95, ms)

| Endpoints | Overview (baseline → final) | Assets (baseline → final) | Vulnerabilities (baseline → final) | Filtered page (baseline → final) | Asset detail (baseline → final) | Finding detail (baseline → final) |
|---:|---|---|---|---|---|---|
| 100 | 16.6 / 59.4 → **15.8 / 152.0*** | 4.4 / 4.7 → 3.0 / 10.1 | 9.0 / 9.3 → **7.0 / 12.0** | 7.7 / 9.8 → **7.7 / 16.6** | 7.8 / 9.2 → 3.8 / 5.9 | 2.0 / 3.2 → 1.9 / 1.9 |
| 300 | 35.3 / 66.7 → **24.4 / 39.6** | 7.6 / 7.7 → 5.5 / 5.9 | 15.0 / 21.7 → **7.5 / 20.6** | 17.6 / 21.4 → **8.9 / 10.1** | 4.1 / 4.7 → 5.1 / 6.4 | 1.8 / 2.2 → 2.3 / 2.6 |
| 1,000 | 105.0 / 126.8 → **36.1 / 57.0** | 16.9 / 25.7 → 20.2 / 26.3 | 62.8 / 64.4 → **15.6 / 24.3** | 62.9 / 64.9 → **12.9 / 14.5** | 5.2 / 9.2 → 4.5 / 10.9 | 1.8 / 2.0 → 1.8 / 1.9 |
| 5,000 | (baseline not run) → 132.6 / 182.4 | → 112.6 / 125.2 | → 84.1 / 84.2 | → 87.6 / 90.4 | → 5.3 / 5.6 | → 1.8 / 2.0 |
| 10,000 | 793.9 / 810.2 → **238.8 / 285.2** | 235.1 / 264.4 → 266.7 / 267.2 | 613.0 / 628.4 → **174.4 / 180.8** | 556.0 / 561.2 → **161.9 / 187.1** | 4.7 / 7.1 → 3.8 / 4.5 | 1.9 / 2.1 → 2.0 / 2.2 |

\* At n=100 with 3 samples one cold/outlier overview request dominates p95; p50 is used for trend. Raw lines are in `read-model-baseline.txt` and `read-model-final.txt`.

Key results at 10,000 endpoints / 100,000 findings:

- Overview p50 **793.9 → 238.8ms (3.3× faster)**, p95 **810.2 → 285.2ms (2.8×)**.
- Vulnerabilities p50 **613.0 → 174.4ms (3.5×)**, p95 **628.4 → 180.8ms (3.5×)**.
- Filtered page p50 **556.0 → 161.9ms (3.4×)**, p95 **561.2 → 187.1ms (3.0×)**.
- Asset detail and finding detail remain bounded single-row/detail paths (~2–5ms p50); asset list at 10k is roughly flat/slightly slower in this run and is tracked for SQL pushdown/caching in PERF-B-01.

## 2. Assessment engine benchmarks

Command:

```bash
go test ./internal/vuln/assess -run '^$' -bench 'BenchmarkAssess' -benchmem -benchtime=3x -count=1
```

Synthetic store: 1,000 PyPI packages × 2 advisories each (2,000 advisories), KEV/EPSS rows for every first CVE; offline cached assessment + KEV/EPSS enrichment; 500 findings for EnrichOnly. Benchmarks include setup outside timed loop as defined by `b.ResetTimer()`; raw outputs are in `docs/quality/performance/assessment-benchmarks.txt`.

| Benchmark | Baseline | Final | Change |
|---|---:|---:|---:|
| `BenchmarkAssessOfflineCachedInventory` (1,000 pkgs, 2,000 advisories) | 762.3ms/op, 25.23MB, 281,083 allocs | **230.9ms/op**, 25.52MB, 238,612 allocs | **3.3× faster**, 42k fewer allocs |
| `BenchmarkAssessEnrichOnly` (500 findings, 500 CVEs) | 128.3ms/op, 1.43MB, 31,505 allocs | **21.6ms/op**, 1.26MB, 14,628 allocs | **5.9× faster**, 53% fewer allocs |

`pprof` CPU/allocation profiles captured on the cached-inventory benchmark are referenced in the assessment document; top flat samples were SQLite VDBE/syscall work and matcher/dedupe/advisory allocations, which directed batching and parse-once work. Correctness equivalence: `TestBatchAdvisoryAndEnrichmentLookupsMatchSingles` compares batched vs single advisory/KEV/EPSS lookups across 450 packages (chunk boundary crossing); all existing `assess`/`intel` tests including OSV refresh, backport, Ubuntu binary and Windows fixtures pass.

## 3. Bulk scan queue and status

### Microbenchmarks

Command:

```bash
go test ./internal/vuln/api -run '^$' -bench 'BenchmarkScan' -benchmem -benchtime=2x -count=1
```

Baseline raw output in `scan-batch-benchmarks.txt`.

| Benchmark (1,000 endpoints) | Baseline | Final | Change |
|---|---:|---:|---:|
| `BenchmarkScanBatchQueue1000` (first call creates, second call already pending) | 5,965.4ms/op, 11.55MB, 235,102 allocs | **138.2ms/op**, 3.46MB, 56,273 allocs | **43.2× faster**, 70% fewer allocs |
| `BenchmarkScanStatus1000` | 216.1ms/op, 3.18MB, 67,557 allocs | **67.4ms/op**, 2.48MB, 37,424 allocs | **3.2× faster** |

### HTTP scale harness (`TestScanBatchAndTargetsScale`)

Commands:

```bash
CLANKER_GUARD_LOAD_TEST=1 CLANKER_GUARD_SCAN_LOAD_SIZES=100,300,1000,5000,10000 \
CLANKER_GUARD_LOAD_REPORT=docs/quality/performance/scan-batch-final.txt \
go test ./internal/vuln/api -run '^TestScanBatchAndTargetsScale$' -count=1 -timeout=180s -v
```

One request queues all endpoints, then `GET /api/scan-batches/{id}` and `POST /api/agents/scan-status` return all statuses, and target page/ids measure `/api/scan-targets`:

| Agents | Queue (single batch) | Batch status (single GET) | Task status (single POST) | Targets page | Targets IDs-only |
|---:|---:|---:|---:|---:|---:|
| 100 | 19ms | 5ms | 4ms | 10ms | 5ms |
| 300 | 38ms | 11ms | 8ms | 15ms | 14ms |
| 1,000 | 131ms | 30ms | 37ms | 48ms | 52ms |
| 5,000 | 889ms | 140ms | 166ms | 220ms | 226ms |
| 10,000 | 1,881ms | 429ms | 495ms | 421ms | 421ms |

The target endpoint still scans fleet projections in Go after loading them; SQL/cache pushdown is PERF-B-01. Durable batch cancellation/retry, duplicate prevention and concurrent dashboard-read behavior are covered by `TestScanBatchDurableStatusCancelRetry` and `TestDashboardReadsConcurrentWithBatchQueue`.

## 4. Agent steady-state load (`TestAgentFleetSteadyState`)

Command:

```bash
CLANKER_GUARD_LOAD_TEST=1 CLANKER_GUARD_AGENT_LOAD_AGENTS=10000 CLANKER_GUARD_AGENT_LOAD_WORKERS=64 \
go test ./internal/vuln/api -run '^TestAgentFleetSteadyState$' -count=1 -timeout=180s -v
```

10,000 agents (64 concurrent HTTP workers, one check-in and one claim per agent), baseline vs final:

| Measure | Baseline | Final | Change |
|---|---:|---:|---:|
| Enrollment | 30,478ms | **7,341ms** | **4.2× faster** |
| Check-in p50 / p95 | 95.6 / 306.3ms | **50.4 / 143.7ms** | **1.9× / 2.1× faster** |
| Claim p50 / p95 | 256.6 / 618.6ms | **137.2 / 278.7ms** | **1.9× / 2.2× faster** |
| Test wall time | 98.6s | **40.3s** | **2.4× faster** |

This uses `wait=0` claims; it does not hold 10,000 simultaneous 25-second long-poll connections (documented remaining capacity gate).

## 5. SQLite query plans

Raw `EXPLAIN QUERY PLAN` text is in `docs/quality/performance/query-plans.txt`. Representative evidence:

- `runs` history (`ORDER BY finished_at DESC, id DESC LIMIT 200`): baseline `SCAN runs` + `USE TEMP B-TREE FOR ORDER BY`; final `SCAN runs USING INDEX idx_runs_finished`.
- Priority top-8 active findings (`WHERE effective <> 'not_affected' ORDER BY risk_score DESC, id LIMIT 8`): baseline `SCAN f USING INDEX idx_rm_findings_risk` + temp B-tree for last term; final `SCAN f USING INDEX idx_rm_findings_active_risk` (ordered partial index, no temp sort).
- Filtered findings page (`severity IN (?)`, active, ordered risk/id): baseline `SEARCH f USING INDEX idx_rm_findings_severity` + temp B-tree; final `SEARCH f USING INDEX idx_rm_findings_active_severity_risk` (ordered partial index, no temp sort).
- Batch status (`WHERE batch_id = ? ORDER BY position`): baseline primary-key lookup on batch_id plus temp B-tree; final `SEARCH i USING INDEX idx_agent_scan_batch_items_batch_pos` with no sort.
- Batch pending lookup uses `idx_agent_tasks_status` on `(agent_id, status)`; the remaining ORDER BY expression still uses a small temp sort for the preference `queued` before `running`, bounded per batch.

No index was added without a plan showing a full scan or temp sort it removes. `TestPerformanceIndexesExist` guards the new indexes.

## 6. Load-test workload coverage matrix

| Workload (Phase 8) | Coverage in this iteration | Evidence / limitation |
|---|---|---|
| Simultaneous endpoint scan requests at 100/300/1k/5k/10k | **Executed** | `TestScanBatchAndTargetsScale` above; single transaction queue, status, targets and concurrent dashboard reads. |
| Mass agent report ingestion | **Partially executed** | Read-model harness ingests 100–100,000 findings through real `SaveRun`; agent steady-state exercises 10k check-in/claim, not 10k simultaneous large report uploads. Tracked PERF-B-02. |
| Mass agent reconnect storm | **Partially executed** | 10k concurrent check-ins/claims with 64 workers before/after above; no held 10k long-poll and no agent jitter change (PERF-B-06). |
| Dashboard navigation during active scans | **Executed at API/unit level** | `TestReadModelConcurrentWritesAndReads` (20 concurrent writers + readers), `TestDashboardReadsConcurrentWithBatchQueue`, read-pool concurrency test, Playwright scan-selection flows; full real-browser navigation under active 10k scan not separately load-profiled. |
| Large vulnerability searches | **Partially executed** | Filtered page and facets measured in scale harness; full-text `instr` search across 100k findings not separately benchmarked (PERF-B-03). |
| Intelligence synchronization during scans | **Not executed as a 10k concurrent load test** | Existing sync/snapshot idempotency tests pass; detach/backpressure behavior stays; tracked PERF-B-12. |
| Concurrent report exports | **Not executed as a load test** | Existing export validity/authenticated download tests pass; streaming workload tracked PERF-B-11. |
| Sustained 24-hour workload | **Not executed** | Environment/time limitation; reproduce with opt-in harness and run in a disposable environment; tracked PERF-B-13. |
| Regression suites | See `docs/TESTING.md` latest local/CI results | Full Go, Web unit, Playwright, lint/build/docs/version and CI browser matrix are required gates. |

## 7. Frontend and browser validation

- Server pagination and lazy routes were already present; this pass adds debounced search (200ms), one-request durable batch status when available, 10,000-endpoint single batch request, bounded chunk concurrency and visibility-paused polling.
- Playwright `scan-selection.spec.ts` covers 300/1,000/10,000 endpoint selection, exact submitted sets, filter/sort persistence and target-load errors; existing `scans.spec.ts`, `vulnerabilities.spec.ts`, `fleet`, account, accessibility and responsive suites remain in the matrix.
- Production build does not include React DevTools Profiler; React render profiling was not separately instrumented. Request-count changes and UI correctness are covered by Vitest/Playwright assertions, not fabricated profiler numbers.

## 8. Accuracy and security validation summary

- Baseline and final detection fixtures in `internal/vuln/assess`, `internal/vuln/intel`, `internal/vuln/scan`, `internal/vuln/msrc`, `internal/vuln/nvd` pass; batch lookup equivalence tests assert identical advisories/KEV/EPSS.
- No finding applicability, backport, Windows patch, evidence-completeness or remediation-closure rule was modified.
- New permissions/routes tested by the route-inventory suite; metrics tests assert bounded labels and no sensitive values; pprof disabled default and admin-only tested.
- Exact final test counts and CI results are updated in `docs/TESTING.md` after the full gate run.

## Remediation plan scale (0.16.0; formerly Fix & Verify)

Harness: `TestFixVerifyPlanScale` (`CLANKER_GUARD_FIXVERIFY_LOAD_TEST=1`,
`CLANKER_GUARD_FIXVERIFY_SIZES=300,1000,10000`, 10 findings per endpoint; 100,000
findings / 10,000 compatible actions at the largest size). 300 and 1,000 rows
were measured after one warm request; 10,000 rows seeded 100,000 remediation
items and its first summary populated the cached action index. Samples: 3.
Raw output: `docs/quality/performance/fix-verify-scale-final.txt`.

| Endpoints / findings / actions | Plan page p50/p95 | Filtered plan p50/p95 | Summary p50/p95 |
|---|---|---|---|
| 300 / 3,000 / 300 | 35.4 / 44.4 ms | 13.7 / 18.2 ms | 6.8 / 8.4 ms |
| 1,000 / 10,000 / 1,000 | 23.9 / 24.5 ms | 24.3 / 28.6 ms | 10.1 / 10.3 ms |
| 10,000 / 100,000 / 10,000 | 22.5 / 23.9 ms | 179.2 / 245.5 ms | 86.0 / 88.5 ms |

Notes and trade-offs:

- The server streams only the lightweight plan metadata from SQLite and builds
  compact summaries for the action index; full guidance commands/evidence are
  built only for the page returned (max 100 rows). The action summaries are
  memoized per server process keyed by a trigger-maintained remediation revision
  and the analyst overlay hash; any remediation insert/update/delete or analyst
  correction invalidates the cache. Filtered requests recompute summaries only
  over matching cached findings.
- Cost moved to the first request after a write and to seeding: inserting
  100,000 synthetic items with the revision trigger took ~47 s in this
  test environment (the single-row trigger update executes per row). Real report
  ingestion remains batched/transactional; this is documented as a performance
  backlog opportunity (replace per-row trigger with explicit store-level revision
  bump if ingest overhead becomes material).
- Single-request verification evaluation/receipt creation for an 80-finding
  action is covered by `TestVerificationAcceptanceScenario77Verified2Still1Inconclusive`
  (80 receipts, 96.25% verification rate, partial verification) and remains
  sub-second in unit tests.
