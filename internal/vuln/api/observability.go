package api

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/http"
	httppprof "net/http/pprof"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
)

// Small, dependency-free observability surface: request IDs in logs/responses
// and a Prometheus text endpoint with bounded-cardinality HTTP + domain
// metrics. Hostnames and user identifiers are deliberately never labels.
const requestIDHeader = "X-Request-ID"

func newRequestID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err == nil {
		return hex.EncodeToString(b)
	}
	return fmt.Sprintf("%x", time.Now().UnixNano())
}

func validRequestID(v string) bool {
	if v == "" || len(v) > 64 {
		return false
	}
	for _, r := range v {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
			r == '-' || r == '_' || r == '.' {
			continue
		}
		return false
	}
	return true
}

func requestIDFor(r *http.Request) string {
	if incoming := strings.TrimSpace(r.Header.Get(requestIDHeader)); validRequestID(incoming) {
		return incoming
	}
	return newRequestID()
}

type httpHistogram struct {
	Buckets []float64
	Counts  []int64
	Count   int64
	Sum     float64
}

type httpMetrics struct {
	mu            sync.Mutex
	requests      map[string]int64
	routeRequests map[string]int64
	routeHists    map[string]*httpHistogram
	hist          httpHistogram
	total         int64
}

var defaultHTTPBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}

func newHTTPMetrics() *httpMetrics {
	return &httpMetrics{
		requests:      make(map[string]int64),
		routeRequests: make(map[string]int64),
		routeHists:    make(map[string]*httpHistogram),
		hist:          httpHistogram{Buckets: defaultHTTPBuckets, Counts: make([]int64, len(defaultHTTPBuckets))},
	}
}

func metricMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodHead, http.MethodOptions:
		return method
	default:
		return "OTHER"
	}
}

func statusClass(code int) string {
	if code < 100 || code >= 600 {
		return "other"
	}
	return fmt.Sprintf("%dxx", code/100)
}

func observeInto(hist *httpHistogram, d time.Duration) {
	secs := d.Seconds()
	hist.Count++
	hist.Sum += secs
	for i, le := range hist.Buckets {
		if secs <= le {
			hist.Counts[i]++
		}
	}
}

func (m *httpMetrics) observe(method string, status int, d time.Duration) {
	if m == nil {
		return
	}
	key := metricMethod(method) + "|" + statusClass(status)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[key]++
	m.total++
	observeInto(&m.hist, d)
}

func (m *httpMetrics) observeRoute(method, route string, status int, d time.Duration) {
	if m == nil {
		return
	}
	if route == "" {
		route = "other"
	}
	reqKey := route + "|" + metricMethod(method) + "|" + statusClass(status)
	histKey := route + "|" + metricMethod(method)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.routeRequests[reqKey]++
	h := m.routeHists[histKey]
	if h == nil {
		h = &httpHistogram{Buckets: defaultHTTPBuckets, Counts: make([]int64, len(defaultHTTPBuckets))}
		m.routeHists[histKey] = h
	}
	observeInto(h, d)
}

// domainMetrics holds fixed-name operational histograms and counters. Names are
// compile-time constants and labels are never derived from hostnames, users or
// request paths, so cardinality is bounded by construction.
type domainMetrics struct {
	mu       sync.Mutex
	counters map[string]int64
	hists    map[string]*httpHistogram
}

func newDomainMetrics() *domainMetrics {
	return &domainMetrics{counters: map[string]int64{}, hists: map[string]*httpHistogram{}}
}

func (m *domainMetrics) add(name string, n int64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.counters[name] += n
	m.mu.Unlock()
}

func (m *domainMetrics) observe(name string, d time.Duration) {
	if m == nil {
		return
	}
	if d < 0 {
		d = 0
	}
	m.mu.Lock()
	h := m.hists[name]
	if h == nil {
		h = &httpHistogram{Buckets: defaultHTTPBuckets, Counts: make([]int64, len(defaultHTTPBuckets))}
		m.hists[name] = h
	}
	observeInto(h, d)
	m.mu.Unlock()
}

func (m *domainMetrics) snapshot() (map[string]int64, map[string]httpHistogram) {
	m.mu.Lock()
	defer m.mu.Unlock()
	counters := make(map[string]int64, len(m.counters))
	for k, v := range m.counters {
		counters[k] = v
	}
	hists := make(map[string]httpHistogram, len(m.hists))
	for k, h := range m.hists {
		hists[k] = httpHistogram{
			Buckets: append([]float64(nil), h.Buckets...),
			Counts:  append([]int64(nil), h.Counts...),
			Count:   h.Count, Sum: h.Sum,
		}
	}
	return counters, hists
}

func writeHistogram(b *strings.Builder, name string, labels map[string]string, h httpHistogram) {
	writeMetricHeader(b, name, "Latency histogram in seconds.", "histogram")
	for i, le := range h.Buckets {
		l := map[string]string{"le": strconv.FormatFloat(le, 'f', -1, 64)}
		for k, v := range labels {
			l[k] = v
		}
		writeGauge(b, name+"_bucket", l, float64(h.Counts[i]))
	}
	inf := map[string]string{"le": "+Inf"}
	for k, v := range labels {
		inf[k] = v
	}
	writeGauge(b, name+"_bucket", inf, float64(h.Count))
	writeGauge(b, name+"_count", labels, float64(h.Count))
	writeGauge(b, name+"_sum", labels, h.Sum)
}

// metricRoute returns a bounded route label. Go's ServeMux records the matched
// pattern on r.Pattern; the operations routes use fixed labels so the raw admin
// path is never exported as a metric value.
func metricRoute(r *http.Request) string {
	path := r.URL.Path
	if path == "/api/operations/metrics" {
		return "operations_metrics"
	}
	if strings.HasPrefix(path, "/api/operations/pprof") {
		return "operations_pprof"
	}
	if r.Pattern != "" {
		return r.Pattern
	}
	switch {
	case path == "/api/health", path == "/api/ready", path == "/api/overview", path == "/api/assets",
		path == "/api/vulnerabilities", path == "/api/scans", path == "/api/reports", path == "/api/agents",
		path == "/api/scan-targets", path == "/api/settings", path == "/api/meta":
		return "GET " + path
	case strings.HasPrefix(path, "/api/assets/"):
		return "GET /api/assets/{host}"
	case strings.HasPrefix(path, "/api/vulnerabilities/"):
		return "GET /api/vulnerabilities/{id}"
	case strings.HasPrefix(path, "/api/reports/"):
		return "GET /api/reports/{id}"
	case strings.HasPrefix(path, "/api/agents/"):
		return "GET /api/agents/{id}"
	case strings.HasPrefix(path, "/api/scan-batches/"):
		return "GET /api/scan-batches/{id}"
	default:
		return "other"
	}
}

type metricsSnapshot struct {
	Requests      map[string]int64
	RouteRequests map[string]int64
	RouteHists    map[string]httpHistogram
	Total         int64
	Buckets       []float64
	Counts        []int64
	Count         int64
	Sum           float64
}

func (m *httpMetrics) snapshot() metricsSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	req := make(map[string]int64, len(m.requests))
	for k, v := range m.requests {
		req[k] = v
	}
	routeReq := make(map[string]int64, len(m.routeRequests))
	for k, v := range m.routeRequests {
		routeReq[k] = v
	}
	routeHists := make(map[string]httpHistogram, len(m.routeHists))
	for k, h := range m.routeHists {
		routeHists[k] = httpHistogram{
			Buckets: append([]float64(nil), h.Buckets...),
			Counts:  append([]int64(nil), h.Counts...),
			Count:   h.Count, Sum: h.Sum,
		}
	}
	counts := append([]int64(nil), m.hist.Counts...)
	return metricsSnapshot{
		Requests: req, RouteRequests: routeReq, RouteHists: routeHists, Total: m.total,
		Buckets: append([]float64(nil), m.hist.Buckets...), Counts: counts,
		Count: m.hist.Count, Sum: m.hist.Sum,
	}
}

func promLabel(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return v
}

func writeMetricHeader(b *strings.Builder, name, help, typ string) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
}

func writeGauge(b *strings.Builder, name string, labels map[string]string, value float64) {
	if len(labels) == 0 {
		fmt.Fprintf(b, "%s %s\n", name, strconv.FormatFloat(value, 'f', -1, 64))
		return
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+`="`+promLabel(labels[k])+`"`)
	}
	fmt.Fprintf(b, "%s{%s} %s\n", name, strings.Join(parts, ","), strconv.FormatFloat(value, 'f', -1, 64))
}

func metricFileSize(path string) float64 {
	if path == "" || path == ":memory:" {
		return 0
	}
	if st, err := os.Stat(path); err == nil {
		return float64(st.Size())
	}
	return 0
}

func normalizeSyncSource(source string) string {
	s := strings.ToLower(strings.TrimSpace(source))
	switch s {
	case "kev", "epss", "nvd", "cves", "cpes", "msrc", "osv":
		return s
	case "redhat", "red hat", "rhel", "rhsa":
		return "redhat"
	case "ubuntu", "usn":
		return "ubuntu"
	case "debian":
		return "debian"
	case "suse", "opensuse", "sles":
		return "suse"
	case "alpine", "alma", "almalinux", "rocky", "fedora", "amazon", "oracle":
		return "linux-distro"
	default:
		return "other"
	}
}

// handleOperationalMetrics serves a Prometheus text scrape. Admin-only:
// operational health numbers are not public and the route is excluded from the
// SPA; the response deliberately has no host, user or URL labels.
func (s *Server) handleOperationalMetrics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := s.opts.Now()
	var b strings.Builder

	writeMetricHeader(&b, "clanker_guard_up", "Server process is serving requests.", "gauge")
	writeGauge(&b, "clanker_guard_up", nil, 1)
	writeMetricHeader(&b, "clanker_guard_uptime_seconds", "Seconds since this server process started.", "gauge")
	writeGauge(&b, "clanker_guard_uptime_seconds", nil, now.Sub(s.started).Seconds())

	if s.metrics != nil {
		snap := s.metrics.snapshot()
		writeMetricHeader(&b, "clanker_guard_http_requests_total", "HTTP requests handled since process start.", "counter")
		keys := make([]string, 0, len(snap.Requests))
		for k := range snap.Requests {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			parts := strings.SplitN(k, "|", 2)
			writeGauge(&b, "clanker_guard_http_requests_total", map[string]string{"method": parts[0], "status_class": parts[1]}, float64(snap.Requests[k]))
		}
		writeMetricHeader(&b, "clanker_guard_http_request_duration_seconds", "HTTP request latency in seconds.", "histogram")
		for i, le := range snap.Buckets {
			writeGauge(&b, "clanker_guard_http_request_duration_seconds_bucket", map[string]string{"le": strconv.FormatFloat(le, 'f', -1, 64)}, float64(snap.Counts[i]))
		}
		writeGauge(&b, "clanker_guard_http_request_duration_seconds_bucket", map[string]string{"le": "+Inf"}, float64(snap.Count))
		writeGauge(&b, "clanker_guard_http_request_duration_seconds_count", nil, float64(snap.Count))
		writeGauge(&b, "clanker_guard_http_request_duration_seconds_sum", nil, snap.Sum)

		writeMetricHeader(&b, "clanker_guard_http_route_requests_total", "HTTP requests by bounded route pattern.", "counter")
		routeKeys := make([]string, 0, len(snap.RouteRequests))
		for k := range snap.RouteRequests {
			routeKeys = append(routeKeys, k)
		}
		sort.Strings(routeKeys)
		for _, k := range routeKeys {
			parts := strings.SplitN(k, "|", 3)
			if len(parts) != 3 {
				continue
			}
			writeGauge(&b, "clanker_guard_http_route_requests_total",
				map[string]string{"route": parts[0], "method": parts[1], "status_class": parts[2]},
				float64(snap.RouteRequests[k]))
		}
		writeMetricHeader(&b, "clanker_guard_http_route_request_duration_seconds", "HTTP request latency by bounded route pattern.", "histogram")
		histKeys := make([]string, 0, len(snap.RouteHists))
		for k := range snap.RouteHists {
			histKeys = append(histKeys, k)
		}
		sort.Strings(histKeys)
		for _, k := range histKeys {
			parts := strings.SplitN(k, "|", 2)
			if len(parts) != 2 {
				continue
			}
			h := snap.RouteHists[k]
			labels := map[string]string{"route": parts[0], "method": parts[1]}
			for i, le := range h.Buckets {
				l := map[string]string{"route": parts[0], "method": parts[1], "le": strconv.FormatFloat(le, 'f', -1, 64)}
				writeGauge(&b, "clanker_guard_http_route_request_duration_seconds_bucket", l, float64(h.Counts[i]))
			}
			writeGauge(&b, "clanker_guard_http_route_request_duration_seconds_bucket",
				map[string]string{"route": parts[0], "method": parts[1], "le": "+Inf"}, float64(h.Count))
			writeGauge(&b, "clanker_guard_http_route_request_duration_seconds_count", labels, float64(h.Count))
			writeGauge(&b, "clanker_guard_http_route_request_duration_seconds_sum", labels, h.Sum)
		}
	}

	// Fleet gauges (counts only; no hostname labels). A single aggregate query
	// avoids loading every enrolled agent on each admin scrape.
	activeAgents, revokedAgents, onlineAgents := 0, 0, 0
	if s.fleet != nil && s.store != nil {
		cutoff := now.Add(-fleet.ReachableWindow).UTC().Format(time.RFC3339)
		_ = s.store.ReadDB().QueryRowContext(ctx, `SELECT
			COALESCE(SUM(CASE WHEN revoked = 0 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN revoked <> 0 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN revoked = 0 AND last_seen IS NOT NULL AND last_seen >= ? THEN 1 ELSE 0 END), 0)
			FROM agents`, cutoff).Scan(&activeAgents, &revokedAgents, &onlineAgents)
	}
	writeMetricHeader(&b, "clanker_guard_agents", "Enrolled endpoint agents by lifecycle/state.", "gauge")
	writeGauge(&b, "clanker_guard_agents", map[string]string{"state": "active"}, float64(activeAgents))
	writeGauge(&b, "clanker_guard_agents", map[string]string{"state": "revoked"}, float64(revokedAgents))
	writeGauge(&b, "clanker_guard_agents", map[string]string{"state": "online"}, float64(onlineAgents))

	// Scan jobs by bounded status set.
	jobCounts := map[string]int{}
	if s.store != nil {
		if rows, err := s.store.DB().QueryContext(ctx, `SELECT status, COUNT(*) FROM scan_jobs GROUP BY status`); err == nil {
			for rows.Next() {
				var st string
				var n int
				if rows.Scan(&st, &n) == nil {
					jobCounts[st] = n
				}
			}
			rows.Close()
		}
	}
	writeMetricHeader(&b, "clanker_guard_scan_jobs", "Scan jobs by current status.", "gauge")
	for _, st := range []string{intel.JobQueued, intel.JobRunning, intel.JobDone, intel.JobFailed, intel.JobCanceled} {
		writeGauge(&b, "clanker_guard_scan_jobs", map[string]string{"status": st}, float64(jobCounts[st]))
	}

	if s.store != nil {
		var runs int64
		var latest string
		if err := s.store.DB().QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(MAX(finished_at), '') FROM runs`).Scan(&runs, &latest); err == nil {
			writeMetricHeader(&b, "clanker_guard_runs_total", "Stored assessments.", "gauge")
			writeGauge(&b, "clanker_guard_runs_total", nil, float64(runs))
			if t, err := time.Parse(time.RFC3339, latest); err == nil {
				writeMetricHeader(&b, "clanker_guard_latest_run_timestamp_seconds", "Unix timestamp of the newest stored assessment.", "gauge")
				writeGauge(&b, "clanker_guard_latest_run_timestamp_seconds", nil, float64(t.Unix()))
			}
		}
		derivations := map[string]int{}
		if rows, err := s.store.DB().QueryContext(ctx, `SELECT status, COUNT(*) FROM report_derivations GROUP BY status`); err == nil {
			for rows.Next() {
				var st string
				var n int
				if rows.Scan(&st, &n) == nil {
					derivations[st] = n
				}
			}
			rows.Close()
		}
		writeMetricHeader(&b, "clanker_guard_derivations", "Report derivations by status.", "gauge")
		for _, st := range []string{"pending", "failed", "done"} {
			writeGauge(&b, "clanker_guard_derivations", map[string]string{"status": st}, float64(derivations[st]))
		}

		writeMetricHeader(&b, "clanker_guard_db_size_bytes", "SQLite intelligence database size.", "gauge")
		writeGauge(&b, "clanker_guard_db_size_bytes", nil, metricFileSize(s.opts.CachePath))
		writeMetricHeader(&b, "clanker_guard_db_wal_size_bytes", "SQLite write-ahead log size.", "gauge")
		writeGauge(&b, "clanker_guard_db_wal_size_bytes", nil, metricFileSize(s.opts.CachePath+"-wal"))

		writeMetricHeader(&b, "clanker_guard_intel_records", "Cached vulnerability intelligence records.", "gauge")
		if n, err := s.store.AdvisoryCount(ctx); err == nil {
			writeGauge(&b, "clanker_guard_intel_records", map[string]string{"source": "advisories"}, float64(n))
		}
		if n, err := s.store.KEVCount(ctx); err == nil {
			writeGauge(&b, "clanker_guard_intel_records", map[string]string{"source": "kev"}, float64(n))
		}
		if n, err := s.store.EPSSCount(ctx); err == nil {
			writeGauge(&b, "clanker_guard_intel_records", map[string]string{"source": "epss"}, float64(n))
		}
		if states, err := s.store.SyncStates(ctx); err == nil {
			writeMetricHeader(&b, "clanker_guard_intel_last_sync_timestamp_seconds", "Unix timestamp of the last recorded sync per source.", "gauge")
			latestBySource := map[string]int64{}
			for _, st := range states {
				if st.LastSync.IsZero() {
					continue
				}
				src := normalizeSyncSource(st.Source)
				if ts := st.LastSync.Unix(); ts > latestBySource[src] {
					latestBySource[src] = ts
				}
			}
			for _, src := range sortedStringKeys(latestBySource) {
				writeGauge(&b, "clanker_guard_intel_last_sync_timestamp_seconds", map[string]string{"source": src}, float64(latestBySource[src]))
			}
		}
	}

	// Process/runtime gauges (no identities).
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	writeMetricHeader(&b, "clanker_guard_goroutines", "Current goroutine count.", "gauge")
	writeGauge(&b, "clanker_guard_goroutines", nil, float64(runtime.NumGoroutine()))
	writeMetricHeader(&b, "clanker_guard_memory_alloc_bytes", "Heap bytes allocated and still in use.", "gauge")
	writeGauge(&b, "clanker_guard_memory_alloc_bytes", nil, float64(ms.Alloc))
	writeMetricHeader(&b, "clanker_guard_memory_sys_bytes", "Bytes obtained from the OS by the Go runtime.", "gauge")
	writeGauge(&b, "clanker_guard_memory_sys_bytes", nil, float64(ms.Sys))
	if cpu := processCPUSeconds(); cpu >= 0 {
		writeMetricHeader(&b, "clanker_guard_process_cpu_seconds_total", "Process CPU time in seconds.", "counter")
		writeGauge(&b, "clanker_guard_process_cpu_seconds_total", nil, cpu)
	}

	if s.store != nil {
		writeMetricHeader(&b, "clanker_guard_db_pool_open_connections", "SQLite pool open connections.", "gauge")
		writeMetricHeader(&b, "clanker_guard_db_pool_in_use_connections", "SQLite pool connections in use.", "gauge")
		writeMetricHeader(&b, "clanker_guard_db_pool_idle_connections", "SQLite pool idle connections.", "gauge")
		writeMetricHeader(&b, "clanker_guard_db_pool_wait_count_total", "SQLite pool waits for a connection.", "counter")
		writeMetricHeader(&b, "clanker_guard_db_pool_wait_seconds_total", "Total time waiting for a SQLite connection.", "counter")
		writePool := func(name string, stats sql.DBStats) {
			labels := map[string]string{"pool": name}
			writeGauge(&b, "clanker_guard_db_pool_open_connections", labels, float64(stats.OpenConnections))
			writeGauge(&b, "clanker_guard_db_pool_in_use_connections", labels, float64(stats.InUse))
			writeGauge(&b, "clanker_guard_db_pool_idle_connections", labels, float64(stats.Idle))
			writeGauge(&b, "clanker_guard_db_pool_wait_count_total", labels, float64(stats.WaitCount))
			writeGauge(&b, "clanker_guard_db_pool_wait_seconds_total", labels, stats.WaitDuration.Seconds())
		}
		writePool("writer", s.store.DB().Stats())
		if s.store.ReadDB() != nil && s.store.ReadDB() != s.store.DB() {
			writePool("reader", s.store.ReadDB().Stats())
		}

		writeMetricHeader(&b, "clanker_guard_intel_cache_lookups_total", "Advisory cache lookups by result.", "counter")
		hit, miss := s.store.CacheStats()
		writeGauge(&b, "clanker_guard_intel_cache_lookups_total", map[string]string{"result": "hit"}, float64(hit))
		writeGauge(&b, "clanker_guard_intel_cache_lookups_total", map[string]string{"result": "miss"}, float64(miss))

		// Scan queue depth and age. Queries are read-only and availability-safe.
		readDB := s.store.ReadDB()
		queueCounts := map[string]int{}
		if rows, err := readDB.QueryContext(ctx, `SELECT status, COUNT(*) FROM agent_tasks WHERE kind = 'scan' GROUP BY status`); err == nil {
			for rows.Next() {
				var st string
				var n int
				if rows.Scan(&st, &n) == nil {
					queueCounts[st] = n
				}
			}
			rows.Close()
		}
		writeMetricHeader(&b, "clanker_guard_scan_queue_depth", "Endpoint scan tasks by current status.", "gauge")
		for _, st := range []string{"queued", "running", "done", "failed"} {
			writeGauge(&b, "clanker_guard_scan_queue_depth", map[string]string{"status": st}, float64(queueCounts[st]))
		}
		var oldest string
		if err := readDB.QueryRowContext(ctx, `SELECT COALESCE(MIN(requested_at), '') FROM agent_tasks WHERE kind = 'scan' AND status = 'queued'`).Scan(&oldest); err == nil && oldest != "" {
			if t, err := time.Parse(time.RFC3339, oldest); err == nil {
				age := now.Sub(t).Seconds()
				if age < 0 {
					age = 0
				}
				writeMetricHeader(&b, "clanker_guard_scan_queue_oldest_seconds", "Age of the oldest queued endpoint scan.", "gauge")
				writeGauge(&b, "clanker_guard_scan_queue_oldest_seconds", nil, age)
			}
		}
		var rmPending, rmGen int64
		_ = readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM read_model_pending`).Scan(&rmPending)
		_ = readDB.QueryRowContext(ctx, `SELECT v FROM read_model_meta WHERE k = 'generation'`).Scan(&rmGen)
		writeMetricHeader(&b, "clanker_guard_read_model_pending", "Hosts awaiting read-model projection.", "gauge")
		writeGauge(&b, "clanker_guard_read_model_pending", nil, float64(rmPending))
		writeMetricHeader(&b, "clanker_guard_read_model_generation", "Current read-model projection generation.", "gauge")
		writeGauge(&b, "clanker_guard_read_model_generation", nil, float64(rmGen))
	}
	if s.domain != nil {
		counters, hists := s.domain.snapshot()
		for _, name := range []string{"agent_reports_total", "read_model_projections_total"} {
			writeMetricHeader(&b, "clanker_guard_"+name, "Count of completed operations.", "counter")
			writeGauge(&b, "clanker_guard_"+name, nil, float64(counters[name]))
		}
		for _, name := range []string{"agent_report_ingest_seconds", "scan_queue_wait_seconds", "read_model_projection_seconds"} {
			if h, ok := hists[name]; ok {
				writeHistogram(&b, "clanker_guard_"+name, nil, h)
			}
		}
	}
	s.bgLoopMu.Lock()
	loops := make([]string, 0, len(s.bgLoops))
	for name := range s.bgLoops {
		loops = append(loops, name)
	}
	sort.Strings(loops)
	loopStats := make([]bgLoopStatus, 0, len(loops))
	for _, name := range loops {
		loopStats = append(loopStats, *s.bgLoops[name])
	}
	s.bgLoopMu.Unlock()
	if len(loopStats) > 0 {
		writeMetricHeader(&b, "clanker_guard_background_loop_failures", "Consecutive failures for each supervised background loop.", "gauge")
		writeMetricHeader(&b, "clanker_guard_background_loop_panics_total", "Recovered panics for each supervised background loop.", "counter")
		for _, st := range loopStats {
			writeGauge(&b, "clanker_guard_background_loop_failures", map[string]string{"loop": st.name}, float64(st.Failures))
			writeGauge(&b, "clanker_guard_background_loop_panics_total", map[string]string{"loop": st.name}, float64(st.Panics))
		}
	}

	// Snapshot state (age/size are gauges; no path exposed).
	s.snapshot.mu.Lock()
	snapPath := s.snapshot.path
	snapBuilt := s.snapshot.builtAt
	snapBuilding := s.snapshot.building
	s.snapshot.mu.Unlock()
	writeMetricHeader(&b, "clanker_guard_intel_snapshot", "Intelligence snapshot state gauges.", "gauge")
	writeGauge(&b, "clanker_guard_intel_snapshot", map[string]string{"state": "building"}, boolFloat(snapBuilding))
	writeMetricHeader(&b, "clanker_guard_intel_snapshot_size_bytes", "Current intelligence snapshot size.", "gauge")
	writeGauge(&b, "clanker_guard_intel_snapshot_size_bytes", nil, metricFileSize(snapPath))
	if !snapBuilt.IsZero() {
		age := now.Sub(snapBuilt).Seconds()
		if age < 0 {
			age = 0
		}
		writeMetricHeader(&b, "clanker_guard_intel_snapshot_age_seconds", "Age of the current intelligence snapshot.", "gauge")
		writeGauge(&b, "clanker_guard_intel_snapshot_age_seconds", nil, age)
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

func boolFloat(v bool) float64 {
	if v {
		return 1
	}
	return 0
}

func sortedStringKeys(m map[string]int64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (s *Server) handleOperationalPprof(w http.ResponseWriter, r *http.Request) {
	if !s.opts.EnablePprof {
		writeError(w, http.StatusNotFound, "not_found", "profiling endpoints are disabled")
		return
	}
	name := r.PathValue("name")
	switch name {
	case "":
		httppprof.Index(w, r)
	case "cmdline":
		httppprof.Cmdline(w, r)
	case "profile":
		httppprof.Profile(w, r)
	case "symbol":
		httppprof.Symbol(w, r)
	case "trace":
		httppprof.Trace(w, r)
	default:
		httppprof.Handler(name).ServeHTTP(w, r)
	}
}
