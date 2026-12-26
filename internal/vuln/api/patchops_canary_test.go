package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/report"
)

type patchCampaignResponse struct {
	ID                 string   `json:"id"`
	CanaryCount        int      `json:"canary_count"`
	CanaryEndpoints    []string `json:"canary_endpoints"`
	CanaryEndpointIDs  []string `json:"canary_endpoint_ids"`
	CanaryActions      int      `json:"canary_actions"`
	CanaryRebootImpact int      `json:"canary_reboot_impact"`
	TotalEndpoints     int      `json:"total_endpoints"`
	Items              []struct {
		OperationID string `json:"operation_id"`
		Batch       int    `json:"batch"`
		Position    int    `json:"position"`
	} `json:"items"`
}

func canarySetup(t *testing.T, srv *Server, hostsProducts map[string][]string, base time.Time) (map[string]string, map[string]string) {
	t.Helper()
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	tokens := map[string]string{}
	i := 0
	for host, products := range hostsProducts {
		_, token := enrollAgent(t, srv, host)
		markManaged(t, srv, token)
		tokens[host] = token
		var findings []model.Finding
		for _, product := range products {
			i++
			findings = append(findings, packageFinding(host, product, "1.0", "2.0", "CVE-2026-88"+string(rune('0'+i)), "high"))
		}
		postFixReport(t, srv, token, fixReport("SCAN-CAN-"+host, host, base, findings, scopes))
	}
	plan := attemptPlanItems(t, srv)
	actions := map[string]string{}
	for _, it := range plan {
		actions[it.Asset+"/"+it.Product] = it.ActionID
	}
	return tokens, actions
}

func TestReviewCanaryHostCount(t *testing.T) {
	srv := managedPatchServer(t, true)
	base := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	_, actions := canarySetup(t, srv, map[string][]string{
		"host1": {"openssl", "curl"}, "host2": {"openssl"}, "host3": {"openssl"},
	}, base)
	order := []string{"host1/openssl", "host1/curl", "host2/openssl", "host3/openssl"}
	var opIDs []string
	opHost := map[string]string{}
	for _, key := range order {
		op := attemptRequestOperation(t, srv, actions[key])
		opIDs = append(opIDs, op.ID)
		opHost[op.ID] = strings.Split(key, "/")[0]
	}
	start := time.Now().UTC().Add(-time.Minute)
	end := time.Now().UTC().Add(time.Hour)
	body, _ := json.Marshal(map[string]any{
		"name": "canary-hosts", "operation_ids": opIDs,
		"window_start": start.Format(time.RFC3339), "window_end": end.Format(time.RFC3339),
		"max_concurrency": 2, "canary_count": 2, "reboot_policy": "manual", "stop_on_failure": true,
	})
	rec := request(t, srv.Handler(), "POST", "/api/patch/campaigns", string(body), dash())
	if rec.Code != http.StatusCreated {
		t.Fatalf("campaign = %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Campaign patchCampaignResponse `json:"campaign"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	c := created.Campaign
	batch1Hosts := map[string]int{}
	batch1Ops := map[string]bool{}
	for _, it := range c.Items {
		if it.Batch == 1 {
			batch1Hosts[opHost[it.OperationID]]++
			batch1Ops[it.OperationID] = true
		}
	}
	if len(batch1Hosts) != 2 {
		t.Fatalf("canary_count=2 selected %d distinct host(s): %v items=%+v", len(batch1Hosts), batch1Hosts, c.Items)
	}
	if len(c.CanaryEndpoints) != 2 || len(c.CanaryEndpointIDs) != 2 || c.CanaryActions != len(batch1Ops) || c.TotalEndpoints != 3 {
		t.Fatalf("canary summary = endpoints=%v ids=%v actions=%d total=%d", c.CanaryEndpoints, c.CanaryEndpointIDs, c.CanaryActions, c.TotalEndpoints)
	}
	// All actions selected on a chosen canary host stay in the canary batch.
	for _, host := range []string{"host1", "host2"} {
		if batch1Hosts[host] == 0 {
			continue
		}
		want := 1
		if host == "host1" {
			want = 2
		}
		if batch1Hosts[host] != want {
			t.Fatalf("host %s canary actions = %d, want all %d grouped", host, batch1Hosts[host], want)
		}
	}
	if batch1Hosts["host3"] != 0 {
		t.Fatalf("host3 should not be in batch1: %v", batch1Hosts)
	}
}

func TestCanaryShortfallAndAdvanceGating(t *testing.T) {
	t.Run("shortfall rejected for explicit selection", func(t *testing.T) {
		srv := managedPatchServer(t, true)
		base := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
		_, actions := canarySetup(t, srv, map[string][]string{"host1": {"openssl", "curl"}, "host2": {"openssl"}}, base)
		var opIDs []string
		for _, aid := range []string{actions["host1/openssl"], actions["host1/curl"], actions["host2/openssl"]} {
			opIDs = append(opIDs, attemptRequestOperation(t, srv, aid).ID)
		}
		start := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
		end := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
		body, _ := json.Marshal(map[string]any{
			"name": "shortfall", "operation_ids": opIDs,
			"window_start": start, "window_end": end,
			"max_concurrency": 1, "canary_count": 3, "reboot_policy": "manual", "stop_on_failure": true,
		})
		rec := request(t, srv.Handler(), "POST", "/api/patch/campaigns", string(body), dash())
		if rec.Code != http.StatusBadRequest || !strings.Contains(strings.ToLower(rec.Body.String()), "distinct eligible endpoint") {
			t.Fatalf("shortfall campaign = %d: %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("canary verification holds and then advances exactly once", func(t *testing.T) {
		srv := managedPatchServer(t, true)
		base := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
		tokens, actions := canarySetup(t, srv, map[string][]string{"web01": {"openssl"}, "web02": {"openssl"}}, base)
		op1 := attemptRequestOperation(t, srv, actions["web01/openssl"])
		op2 := attemptRequestOperation(t, srv, actions["web02/openssl"])
		body, _ := json.Marshal(map[string]any{
			"name": "advance", "operation_ids": []string{op1.ID, op2.ID},
			"window_start":    time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
			"window_end":      time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
			"max_concurrency": 1, "canary_count": 1, "reboot_policy": "manual", "stop_on_failure": true,
		})
		rec := request(t, srv.Handler(), "POST", "/api/patch/campaigns", string(body), dash())
		if rec.Code != http.StatusCreated {
			t.Fatalf("campaign = %d: %s", rec.Code, rec.Body.String())
		}
		var created struct {
			Campaign patchCampaignResponse `json:"campaign"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &created)
		if len(created.Campaign.CanaryEndpoints) != 1 || created.Campaign.CanaryEndpoints[0] != "web01" {
			t.Fatalf("canary endpoints = %+v", created.Campaign.CanaryEndpoints)
		}
		if got := opFull(t, srv, op1.ID); got.Operation.State != "queued" {
			t.Fatalf("canary op1 = %s, want queued", got.Operation.State)
		}
		if got := opFull(t, srv, op2.ID); got.Operation.State != "approved" {
			t.Fatalf("later op2 = %s, want approved/held", got.Operation.State)
		}
		task := claimAgentTask(t, srv, tokens["web01"])
		if task.ID == "" || task.Patch == nil || task.Patch.ID != op1.ID {
			t.Fatalf("canary task = %+v", task)
		}
		// Installed but not yet verified: later batch must remain held.
		if code, resp := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", tokens["web01"], map[string]any{
			"task_id": task.ID, "attempt": task.Attempt,
			"result": map[string]any{
				"operation_id": task.Patch.ID, "attempt_id": task.Patch.AttemptID,
				"status": "done", "healthy": true, "before_version": "1.0", "after_version": "2.0",
			},
		}); code != http.StatusOK {
			t.Fatalf("canary result = %d: %s", code, resp)
		}
		srv.runPatchQueue(t.Context())
		if got := opFull(t, srv, op2.ID); got.Operation.State != "approved" {
			t.Fatalf("later op2 advanced before verification: %s", got.Operation.State)
		}
		// Post-change verification scan settles the canary and advances batch2 once.
		scan := claimAgentTask(t, srv, tokens["web01"])
		if scan.ID == "" || scan.Kind != "scan" {
			t.Fatalf("canary verification scan = %+v", scan)
		}
		rep := fixReport("SCAN-CAN-VERIFY", "web01", time.Now().UTC().Add(time.Minute), nil, map[string]model.ScopeCompleteness{"packages": {Complete: true}})
		payload, _ := report.MarshalJSON(rep)
		headers := agentHeaders(tokens["web01"])
		headers["X-Guard-Task"] = scan.ID
		headers["X-Guard-Attempt"] = "1"
		if r := request(t, srv.Handler(), "POST", "/api/agents/report", string(payload), headers); r.Code != http.StatusOK {
			t.Fatalf("verify report = %d: %s", r.Code, r.Body.String())
		}
		if got := opFull(t, srv, op1.ID); got.Operation.State != "verified" {
			t.Fatalf("canary op1 after verification = %s", got.Operation.State)
		}
		if got := opFull(t, srv, op2.ID); got.Operation.State != "queued" {
			t.Fatalf("later op2 after canary verified = %s, want queued", got.Operation.State)
		}
		// Repeated queue ticks do not duplicate the later task.
		srv.runPatchQueue(t.Context())
		got2 := claimAgentTask(t, srv, tokens["web02"])
		if got2.ID == "" || got2.Patch == nil || got2.Patch.ID != op2.ID {
			t.Fatalf("later batch task = %+v", got2)
		}
		if extra := claimAgentTask(t, srv, tokens["web02"]); extra.ID != "" {
			t.Fatalf("duplicate later task = %+v", extra)
		}
	})
	t.Run("pending reboot holds later batch", func(t *testing.T) {
		srv := managedPatchServer(t, true)
		base := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
		tokens, actions := canarySetup(t, srv, map[string][]string{"web01": {"openssl"}, "web02": {"openssl"}}, base)
		op1 := attemptRequestOperation(t, srv, actions["web01/openssl"])
		op2 := attemptRequestOperation(t, srv, actions["web02/openssl"])
		body, _ := json.Marshal(map[string]any{
			"name": "reboot-hold", "operation_ids": []string{op1.ID, op2.ID},
			"window_start":    time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
			"window_end":      time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
			"max_concurrency": 1, "canary_count": 1, "reboot_policy": "manual", "stop_on_failure": true,
		})
		if rec := request(t, srv.Handler(), "POST", "/api/patch/campaigns", string(body), dash()); rec.Code != http.StatusCreated {
			t.Fatalf("campaign = %d: %s", rec.Code, rec.Body.String())
		}
		task := claimAgentTask(t, srv, tokens["web01"])
		if task.ID == "" || task.Patch == nil {
			t.Fatalf("task = %+v", task)
		}
		if code, resp := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", tokens["web01"], map[string]any{
			"task_id": task.ID, "attempt": task.Attempt,
			"result": map[string]any{
				"operation_id": task.Patch.ID, "attempt_id": task.Patch.AttemptID,
				"status": "done", "healthy": true, "before_version": "1.0", "after_version": "2.0",
				"restart_pending": true, "boot_id": "boot-old",
			},
		}); code != http.StatusOK {
			t.Fatalf("reboot result = %d: %s", code, resp)
		}
		srv.runPatchQueue(t.Context())
		if got := opFull(t, srv, op1.ID); got.Operation.State != "reboot_required" {
			t.Fatalf("canary op1 = %s, want reboot_required", got.Operation.State)
		}
		if got := opFull(t, srv, op2.ID); got.Operation.State != "approved" {
			t.Fatalf("later op2 advanced before reboot verification: %s", got.Operation.State)
		}
		if extra := claimAgentTask(t, srv, tokens["web02"]); extra.ID != "" {
			t.Fatalf("later batch started before canary reboot proof: %+v", extra)
		}
	})
}
