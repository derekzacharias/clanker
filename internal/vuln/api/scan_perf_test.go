package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func seedBatchBenchmarkAgents(b testing.TB, srv *Server, n int) []string {
	b.Helper()
	ids := make([]string, 0, n)
	tx, err := srv.store.DB().Begin()
	if err != nil {
		b.Fatal(err)
	}
	defer tx.Rollback()
	now := "2026-12-23T12:00:00Z"
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("AGT-%06d", i)
		ids = append(ids, id)
		if _, err := tx.Exec(`INSERT INTO agents
			(id, host, os, version, token_hash, state, phase, percent, message, findings, last_report_id, enrolled_at, last_seen, revoked)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0)`,
			id, fmt.Sprintf("bench-host-%06d", i), "Linux", "0.4.31", "hash-"+id, "idle", "", 100, "", 0, "", now, now); err != nil {
			b.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
	return ids
}

type benchServer struct {
	*Server
	baseURL string
}

func newLoadServerForBench(b testing.TB) *benchServer {
	b.Helper()
	srv, err := New(Options{
		CachePath: b.TempDir() + "/intel.db", DisableBackgroundJobs: true, ToolVersion: "bench",
		Now: func() time.Time { return time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		b.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	b.Cleanup(func() { ts.Close(); srv.Close() })
	return &benchServer{Server: srv, baseURL: ts.URL}
}

func BenchmarkScanBatchQueue1000(b *testing.B) {
	srv := newLoadServerForBench(b)
	defer srv.Close()
	ids := seedBatchBenchmarkAgents(b, srv.Server, 1000)
	body, _ := json.Marshal(map[string]any{"agent_ids": ids})
	client := &http.Client{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, _ := http.NewRequest(http.MethodPost, srv.baseURL+"/api/agents/scan-batch", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			b.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b.Fatalf("status = %d", resp.StatusCode)
		}
	}
}

func BenchmarkScanStatus1000(b *testing.B) {
	srv := newLoadServerForBench(b)
	defer srv.Close()
	ids := seedBatchBenchmarkAgents(b, srv.Server, 1000)
	body, _ := json.Marshal(map[string]any{"agent_ids": ids})
	client := &http.Client{}
	req, _ := http.NewRequest(http.MethodPost, srv.baseURL+"/api/agents/scan-batch", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		b.Fatal(err)
	}
	var batch struct {
		Accepted []struct {
			TaskID string `json:"task_id"`
		} `json:"accepted"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&batch); err != nil {
		b.Fatal(err)
	}
	resp.Body.Close()
	taskIDs := make([]string, 0, len(batch.Accepted))
	for _, a := range batch.Accepted {
		taskIDs = append(taskIDs, a.TaskID)
	}
	statusBody, _ := json.Marshal(map[string]any{"task_ids": taskIDs})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, _ := http.NewRequest(http.MethodPost, srv.baseURL+"/api/agents/scan-status", bytes.NewReader(statusBody))
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			b.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b.Fatalf("status = %d", resp.StatusCode)
		}
	}
}

func BenchmarkScanTargets10000PageAndIDs(b *testing.B) {
	srv := newLoadServerForBench(b)
	targets := make([]seededTarget, 0, 10000)
	for i := 0; i < 10000; i++ {
		target := seededTarget{id: fmt.Sprintf("AGT-%06d", i), host: fmt.Sprintf("host-%06d", i)}
		switch i % 10 {
		case 0, 1, 2, 3:
			target.scanned, target.complete, target.findings, target.critical = true, true, 1, 1
		case 4, 5:
			target.scanned, target.complete, target.taskStatus = true, false, "failed"
		case 6, 7:
			target.never = true
		case 8:
			target.taskStatus = "queued"
		case 9:
			target.taskStatus = "running"
		}
		targets = append(targets, target)
	}
	seedScanTargets(b, srv.Server, targets)
	client := &http.Client{Timeout: 30 * time.Second}
	paths := []string{"/api/scan-targets?page=2&page_size=50&sort=hostname", "/api/scan-targets?ids_only=1&group=Development"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, path := range paths {
			resp, err := client.Get(srv.baseURL + path)
			if err != nil {
				b.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				b.Fatalf("%s status %d", path, resp.StatusCode)
			}
		}
	}
}

// TestScanBatchAndTargetsScale is the opt-in 100..10,000 endpoint scan
// submission harness. It measures durable batch queueing, one-request batch
// status, single-request task status, target paging and full-selection IDs.
func TestScanBatchAndTargetsScale(t *testing.T) {
	if os.Getenv("CLANKER_GUARD_LOAD_TEST") != "1" {
		t.Skip("set CLANKER_GUARD_LOAD_TEST=1 (or run scripts/loadtest-read-model.sh) to run the scan scale harness")
	}
	raw := strings.TrimSpace(os.Getenv("CLANKER_GUARD_SCAN_LOAD_SIZES"))
	if raw == "" {
		raw = "100,300,1000,5000,10000"
	}
	client := &http.Client{Timeout: 120 * time.Second}
	for _, field := range strings.Split(raw, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(field))
		if err != nil || n <= 0 {
			t.Fatalf("invalid size %q", field)
		}
		t.Run(fmt.Sprintf("agents_%d", n), func(t *testing.T) {
			srv := newLoadServerForBench(t)
			ids := seedBatchBenchmarkAgents(t, srv.Server, n)
			body, _ := json.Marshal(map[string]any{"agent_ids": ids})
			start := time.Now()
			req, _ := http.NewRequest(http.MethodPost, srv.baseURL+"/api/agents/scan-batch", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			var batch struct {
				BatchID  string `json:"batch_id"`
				Accepted []struct {
					AgentID string `json:"agent_id"`
					TaskID  string `json:"task_id"`
				} `json:"accepted"`
				Created int `json:"created"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&batch); err != nil {
				resp.Body.Close()
				t.Fatal(err)
			}
			resp.Body.Close()
			queueDur := time.Since(start)
			if resp.StatusCode != http.StatusOK || len(batch.Accepted) != n || batch.Created != n || batch.BatchID == "" {
				t.Fatalf("queue status=%d accepted=%d created=%d batch=%q", resp.StatusCode, len(batch.Accepted), batch.Created, batch.BatchID)
			}
			taskIDs := make([]string, 0, n)
			for _, a := range batch.Accepted {
				taskIDs = append(taskIDs, a.TaskID)
			}
			start = time.Now()
			rec := request(t, srv.Handler(), http.MethodGet, "/api/scan-batches/"+batch.BatchID, "", nil)
			batchStatusDur := time.Since(start)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"requested":`+strconv.Itoa(n)) {
				t.Fatalf("batch status = %d", rec.Code)
			}
			statusBody, _ := json.Marshal(map[string]any{"task_ids": taskIDs})
			start = time.Now()
			req, _ = http.NewRequest(http.MethodPost, srv.baseURL+"/api/agents/scan-status", bytes.NewReader(statusBody))
			req.Header.Set("Content-Type", "application/json")
			resp, err = client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			var status struct {
				Items []json.RawMessage `json:"items"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&status)
			resp.Body.Close()
			statusDur := time.Since(start)
			if resp.StatusCode != http.StatusOK || len(status.Items) != n {
				t.Fatalf("task status code=%d items=%d want=%d", resp.StatusCode, len(status.Items), n)
			}
			start = time.Now()
			resp, err = client.Get(srv.baseURL + "/api/scan-targets?page=2&page_size=50&sort=hostname")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			pageDur := time.Since(start)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("targets page = %d", resp.StatusCode)
			}
			start = time.Now()
			resp, err = client.Get(srv.baseURL + "/api/scan-targets?ids_only=1&group=Development")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			idsDur := time.Since(start)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("targets ids = %d", resp.StatusCode)
			}
			line := fmt.Sprintf("SCAN_SCALE agents=%d queue_ms=%d batch_status_ms=%d task_status_ms=%d targets_page_ms=%d targets_ids_ms=%d",
				n, queueDur.Milliseconds(), batchStatusDur.Milliseconds(), statusDur.Milliseconds(), pageDur.Milliseconds(), idsDur.Milliseconds())
			t.Log(line)
			appendLoadReport(line)
		})
	}
}
