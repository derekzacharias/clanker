package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
)

func TestPatchOutcomeDrainsAfterFailureAndAcknowledgedOnlyOnce(t *testing.T) {
	var requests atomic.Int32
	var sawTask, sawAttempt string
	var taskAttempt int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agents/patch-result" {
			http.NotFound(w, r)
			return
		}
		n := requests.Add(1)
		var body struct {
			TaskID  string           `json:"task_id"`
			Attempt int              `json:"attempt"`
			Result  patchwire.Result `json:"result"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode: %v", err)
		}
		sawTask, sawAttempt, taskAttempt = body.TaskID, body.Result.AttemptID, body.Attempt
		if n == 1 {
			http.Error(w, "temporary outage", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"operation_id":"POP-1","state":"applied"}`))
	}))
	defer srv.Close()

	configPath := filepath.Join(t.TempDir(), "agent.json")
	cfg := agent.Config{Server: srv.URL, AgentID: "AGT-1", Token: "tok", AllowInsecureHTTP: true}
	// Save config so the queue is scoped beside the enrollment.
	if err := agent.SaveConfig(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	q, err := agent.OpenPatchOutcomeQueue(agent.PatchOutcomeQueuePath(configPath))
	if err != nil {
		t.Fatal(err)
	}
	outcome := patchwire.Result{
		OperationID: "POP-1", AttemptID: "PAT-1", TaskID: "TASK-1",
		Status: "done", Healthy: true, AfterVersion: "2.0",
	}
	if _, err := q.Enqueue(agent.Delivery{AgentID: cfg.AgentID, Server: cfg.Server},
		"POP-1", "PAT-1", "TASK-1", 1, outcome, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	client := agent.New(cfg.Server, cfg.Token)
	// First drain fails; durable evidence remains.
	if err := flushPatchOutcomes(cfg, configPath, client); err == nil {
		t.Fatal("expected first delivery failure")
	}
	if q.Len() != 1 {
		t.Fatalf("failed delivery deleted outcome: len=%d", q.Len())
	}
	// Reconnect drain succeeds and deletes only after acknowledgement.
	if err := flushPatchOutcomes(cfg, configPath, client); err != nil {
		t.Fatal(err)
	}
	if q.Len() != 0 {
		t.Fatalf("acknowledged outcome retained: len=%d", q.Len())
	}
	if requests.Load() != 2 || sawTask != "TASK-1" || taskAttempt != 1 || sawAttempt != "PAT-1" {
		t.Fatalf("requests=%d task=%s attempt=%d result_attempt=%s", requests.Load(), sawTask, taskAttempt, sawAttempt)
	}
	// A subsequent drain sends nothing (no duplicate upload).
	if err := flushPatchOutcomes(cfg, configPath, client); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 2 {
		t.Fatalf("empty drain sent request: %d", requests.Load())
	}
	// Queue file was removed from disk.
	if entries, _ := os.ReadDir(agent.PatchOutcomeQueuePath(configPath)); len(entries) != 0 {
		t.Fatalf("outcome file remains after ack: %v", entries)
	}
}
