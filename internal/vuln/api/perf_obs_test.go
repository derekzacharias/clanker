package api

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestOperationalMetricsIncludePerformanceSignalsWithoutSensitiveLabels(t *testing.T) {
	srv, _ := newAuthedServer(t, newClock())
	h := srv.Handler()
	admin := signIn(t, h, "admin", testPassword)
	// Generate per-route latency samples and a scan wait observation.
	for i := 0; i < 2; i++ {
		if code := withCookie(t, h, "GET", "/api/overview", "", admin); code != http.StatusOK {
			t.Fatalf("overview = %d", code)
		}
	}
	srv.domain.add("agent_reports_total", 3)
	srv.domain.observe("agent_report_ingest_seconds", 12*time.Millisecond)
	srv.domain.observe("scan_queue_wait_seconds", 250*time.Millisecond)
	srv.domain.add("read_model_projections_total", 1)
	srv.domain.observe("read_model_projection_seconds", 40*time.Millisecond)

	rec := request(t, h, "GET", "/api/operations/metrics", "", map[string]string{"Cookie": admin.Name + "=" + admin.Value})
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics = %d: %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{
		"clanker_guard_http_route_requests_total{method=\"GET\",route=\"GET /api/overview\",status_class=\"2xx\"}",
		"clanker_guard_http_route_request_duration_seconds_bucket{",
		"clanker_guard_goroutines ",
		"clanker_guard_memory_alloc_bytes ",
		"clanker_guard_memory_sys_bytes ",
		"clanker_guard_db_pool_open_connections{pool=\"writer\"}",
		"clanker_guard_db_pool_wait_count_total{pool=\"writer\"}",
		"clanker_guard_db_pool_wait_seconds_total{pool=\"reader\"}",
		"clanker_guard_scan_queue_depth{status=\"queued\"}",
		"clanker_guard_read_model_pending ",
		"clanker_guard_intel_cache_lookups_total{result=\"hit\"}",
		"clanker_guard_agent_reports_total 3",
		"clanker_guard_agent_report_ingest_seconds_count 1",
		"clanker_guard_scan_queue_wait_seconds_bucket{",
		"clanker_guard_read_model_projections_total 1",
		"clanker_guard_read_model_projection_seconds_count 1",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q\n%s", want, body)
		}
	}
	for _, forbidden := range []string{"/api/operations/metrics", "host=", "path=", "user=", "localhost", "127.0.0.1"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("metrics leaked %q", forbidden)
		}
	}
}

func TestPprofDisabledByDefaultAndAdminOnlyWhenEnabled(t *testing.T) {
	disabled, _ := newAuthedServer(t, newClock())
	h := disabled.Handler()
	admin := signIn(t, h, "admin", testPassword)
	if code := withCookie(t, h, "GET", "/api/operations/pprof/", "", admin); code != http.StatusNotFound {
		t.Fatalf("disabled pprof = %d, want 404", code)
	}

	enabled, _ := newAuthedServer(t, newClock(), func(o *Options) { o.EnablePprof = true })
	if _, err := enabled.auth.AddUser("victor", "viewer-long-password", "viewer"); err != nil {
		t.Fatal(err)
	}
	eh := enabled.Handler()
	eadmin := signIn(t, eh, "admin", testPassword)
	viewer := signIn(t, eh, "victor", "viewer-long-password")
	if code := withCookie(t, eh, "GET", "/api/operations/pprof/", "", viewer); code != http.StatusForbidden {
		t.Fatalf("viewer pprof = %d, want 403", code)
	}
	rec := request(t, eh, "GET", "/api/operations/pprof/", "", map[string]string{"Cookie": eadmin.Name + "=" + eadmin.Value})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "profile") {
		t.Fatalf("admin pprof = %d: %s", rec.Code, rec.Body.String())
	}
}
