package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func setManagedTestClock(srv *Server, tm time.Time) {
	clk := func() time.Time { return tm }
	srv.opts.Now = clk
	srv.fleet.SetClock(clk)
	srv.patchops.SetClock(clk)
}

func windowTestServer(t *testing.T) (*Server, string, string, string) {
	t.Helper()
	srv := managedPatchServer(t, true)
	agentID, token := enrollAgent(t, srv, "web01")
	markManaged(t, srv, token)
	base := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	postFixReport(t, srv, token, fixReport("SCAN-WIN-1", "web01", base, []model.Finding{
		packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-8101", "high"),
	}, map[string]model.ScopeCompleteness{"packages": {Complete: true}}))
	plan := attemptPlanItems(t, srv)
	if len(plan) != 1 {
		t.Fatalf("plan = %+v", plan)
	}
	op := attemptRequestOperation(t, srv, plan[0].ActionID)
	return srv, agentID, token, op.ID
}

func TestReviewWindowAtClaim(t *testing.T) {
	start := time.Date(2026, 12, 25, 12, 55, 0, 0, time.UTC)
	end := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)

	t.Run("queued before cutoff claimed after cutoff is rejected", func(t *testing.T) {
		srv, agentID, token, opID := windowTestServer(t)
		setManagedTestClock(srv, start)
		attemptApproveOperation(t, srv, opID, start, end)
		if got := attemptGetOperation(t, srv, opID); got.State != "queued" {
			t.Fatalf("precondition state = %s, want queued", got.State)
		}
		setManagedTestClock(srv, end.Add(10*time.Minute))
		if task := claimAgentTask(t, srv, token); task.ID != "" {
			t.Fatalf("task claimed after cutoff: %+v", task)
		}
		op := attemptGetOperation(t, srv, opID)
		if op.State != "missed_window" {
			t.Fatalf("state = %s, want missed_window", op.State)
		}
		attempts := attemptList(t, srv, opID)
		if len(attempts) != 1 || attempts[0].State != "missed_window" {
			t.Fatalf("attempt = %+v", attempts)
		}
		// Operator-visible reason and audit event.
		var listed struct {
			Items []struct {
				ID    string `json:"id"`
				Note  string `json:"note"`
				State string `json:"state"`
			} `json:"items"`
		}
		dashGet(t, srv.Handler(), "/api/patch/operations/"+opID, &listed)
		var opDetail struct {
			Operation struct {
				Note        string `json:"note"`
				Result      any    `json:"result"`
				WindowStart string `json:"window_start"`
				WindowEnd   string `json:"window_end"`
			} `json:"operation"`
		}
		dashGet(t, srv.Handler(), "/api/patch/operations/"+opID, &opDetail)
		if !strings.Contains(strings.ToLower(opDetail.Operation.Note), "expired") {
			t.Fatalf("missed-window reason missing: %q", opDetail.Operation.Note)
		}
		var events struct {
			Events []struct {
				Message string `json:"message"`
			} `json:"events"`
		}
		dashGet(t, srv.Handler(), "/api/agents/"+agentID+"/events", &events)
		found := false
		for _, ev := range events.Events {
			if strings.Contains(strings.ToLower(ev.Message), "not started") && strings.Contains(strings.ToLower(ev.Message), "expired") {
				found = true
			}
		}
		if !found {
			t.Fatalf("operator audit event for expired claim missing: %+v", events.Events)
		}
	})

	t.Run("exact beginning accepted and payload carries authorization", func(t *testing.T) {
		srv, _, token, opID := windowTestServer(t)
		setManagedTestClock(srv, start)
		attemptApproveOperation(t, srv, opID, start, end)
		task := claimAgentTask(t, srv, token)
		if task.ID == "" || task.Patch == nil {
			t.Fatalf("valid in-window claim failed: %+v", task)
		}
		if extra := claimAgentTask(t, srv, token); extra.ID != "" {
			t.Fatalf("duplicate task claimed: %+v", extra)
		}
	})

	t.Run("exact ending rejected", func(t *testing.T) {
		srv, _, token, opID := windowTestServer(t)
		setManagedTestClock(srv, start)
		attemptApproveOperation(t, srv, opID, start, end)
		setManagedTestClock(srv, end)
		if task := claimAgentTask(t, srv, token); task.ID != "" {
			t.Fatalf("task claimed at exact end boundary: %+v", task)
		}
		if got := attemptGetOperation(t, srv, opID); got.State != "missed_window" {
			t.Fatalf("state = %s, want missed_window", got.State)
		}
	})

	t.Run("malformed attempt bounds fail closed and expire the task", func(t *testing.T) {
		srv, _, token, opID := windowTestServer(t)
		setManagedTestClock(srv, start)
		attemptApproveOperation(t, srv, opID, start, end)
		if _, err := srv.store.DB().Exec(`UPDATE patch_attempts SET window_start = 'not-a-date' WHERE operation_id = ?`, opID); err != nil {
			t.Fatal(err)
		}
		if task := claimAgentTask(t, srv, token); task.ID != "" {
			t.Fatalf("malformed authorization was delivered: %+v", task)
		}
		op := attemptGetOperation(t, srv, opID)
		if op.State != "missed_window" {
			t.Fatalf("state = %s, want missed_window", op.State)
		}
	})

	t.Run("stopped campaign between queue and claim is rejected", func(t *testing.T) {
		srv, _, token, opID := windowTestServer(t)
		setManagedTestClock(srv, start)
		body, _ := json.Marshal(map[string]any{
			"name": "stop-before-claim", "operation_ids": []string{opID},
			"window_start": start.Format(time.RFC3339), "window_end": end.Format(time.RFC3339),
			"max_concurrency": 1, "canary_count": 0, "reboot_policy": "manual", "stop_on_failure": true,
		})
		rec := request(t, srv.Handler(), "POST", "/api/patch/campaigns", string(body), dash())
		if rec.Code != http.StatusCreated {
			t.Fatalf("campaign create = %d: %s", rec.Code, rec.Body.String())
		}
		var created struct {
			Campaign struct {
				ID string `json:"id"`
			} `json:"campaign"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &created)
		if _, err := srv.store.DB().Exec(`UPDATE patch_campaigns SET state = 'stopped' WHERE id = ?`, created.Campaign.ID); err != nil {
			t.Fatal(err)
		}
		setManagedTestClock(srv, start.Add(time.Minute))
		if task := claimAgentTask(t, srv, token); task.ID != "" {
			t.Fatalf("task claimed from stopped campaign: %+v", task)
		}
		op := attemptGetOperation(t, srv, opID)
		var out struct {
			Operation struct {
				State string `json:"state"`
				Note  string `json:"note"`
			} `json:"operation"`
		}
		dashGet(t, srv.Handler(), "/api/patch/operations/"+opID, &out)
		if op.State != "canceled" || !strings.Contains(strings.ToLower(out.Operation.Note), "campaign") {
			t.Fatalf("stopped campaign claim result = %s/%q", op.State, out.Operation.Note)
		}
	})

	t.Run("wrong endpoint cannot claim and unauthorized approve is rejected", func(t *testing.T) {
		srv, _, token, opID := windowTestServer(t)
		_, otherToken := enrollAgent(t, srv, "web02")
		markManaged(t, srv, otherToken)
		setManagedTestClock(srv, start)
		// Unauthenticated approval attempt must not change state.
		rec := request(t, srv.Handler(), "POST", "/api/patch/operations/"+opID+"/approve",
			`{"window_start":"`+start.Format(time.RFC3339)+`","window_end":"`+end.Format(time.RFC3339)+`"}`, nil)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthorized approve = %d, want 401", rec.Code)
		}
		attemptApproveOperation(t, srv, opID, start, end)
		if task := claimAgentTask(t, srv, otherToken); task.ID != "" {
			t.Fatalf("wrong endpoint claimed task: %+v", task)
		}
		task := claimAgentTask(t, srv, token)
		if task.ID == "" {
			t.Fatal("authorized endpoint could not claim in-window task")
		}
	})
}

func TestClaimPayloadAuthorizationFields(t *testing.T) {
	srv, _, token, opID := windowTestServer(t)
	start := time.Date(2026, 12, 25, 12, 55, 0, 0, time.UTC)
	end := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	setManagedTestClock(srv, start)
	attemptApproveOperation(t, srv, opID, start, end)
	// Decode the raw claim response to inspect the wire authorization.
	rec := request(t, srv.Handler(), "POST", "/api/agents/tasks/claim?wait=0", "", agentHeaders(token))
	if rec.Code != http.StatusOK {
		t.Fatalf("claim = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Task struct {
			ID    string `json:"id"`
			Patch *struct {
				ID            string `json:"id"`
				AttemptID     string `json:"attempt_id"`
				AgentID       string `json:"agent_id"`
				Asset         string `json:"asset"`
				Authorization *struct {
					AttemptID   string    `json:"attempt_id"`
					OperationID string    `json:"operation_id"`
					AgentID     string    `json:"agent_id"`
					Asset       string    `json:"asset"`
					Status      string    `json:"status"`
					WindowStart time.Time `json:"window_start"`
					WindowEnd   time.Time `json:"window_end"`
				} `json:"authorization"`
			} `json:"patch"`
		} `json:"task"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	op, err := srv.patchops.GetOperation(t.Context(), opID)
	if err != nil {
		t.Fatal(err)
	}
	if out.Task.Patch == nil || out.Task.Patch.Authorization == nil {
		t.Fatalf("claim payload missing authorization: %s", rec.Body.String())
	}
	auth := out.Task.Patch.Authorization
	if auth.Status != "authorized" || auth.AttemptID != op.AttemptID || auth.OperationID != opID ||
		auth.AgentID != op.AgentID || auth.Asset != op.Asset ||
		!auth.WindowStart.Equal(start) || !auth.WindowEnd.Equal(end) {
		t.Fatalf("authorization = %+v, want attempt %s bounds %s..%s", auth, op.AttemptID, start, end)
	}
}

func TestWindowClosesDuringRunningInstallerRecordsOverrunAndReleasesCapacity(t *testing.T) {
	start := time.Date(2026, 12, 25, 12, 55, 0, 0, time.UTC)
	end := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	srv, _, token, opID := windowTestServer(t)
	setManagedTestClock(srv, start)
	attemptApproveOperation(t, srv, opID, start, end)
	task := claimAgentTask(t, srv, token)
	if task.ID == "" || task.Patch == nil {
		t.Fatalf("claim = %+v", task)
	}
	setManagedTestClock(srv, end.Add(5*time.Minute))
	body, _ := json.Marshal(map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{
			"operation_id": task.Patch.ID, "attempt_id": task.Patch.AttemptID,
			"status": "done", "healthy": true, "before_version": "1.0", "after_version": "2.0",
			"completed_at": end.Add(time.Minute).Format(time.RFC3339),
		},
	})
	rec := request(t, srv.Handler(), "POST", "/api/agents/patch-result", string(body), agentHeaders(token))
	if rec.Code != http.StatusOK {
		t.Fatalf("overrun result = %d: %s", rec.Code, rec.Body.String())
	}
	var opDetail struct {
		Operation struct {
			State  string `json:"state"`
			Note   string `json:"note"`
			Result *struct {
				Status        string `json:"status"`
				WindowOverrun bool   `json:"window_overrun"`
			} `json:"result"`
		} `json:"operation"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations/"+opID, &opDetail)
	if opDetail.Operation.State != "verification_pending" {
		t.Fatalf("overrun operation state = %s, want verification_pending", opDetail.Operation.State)
	}
	if opDetail.Operation.Result == nil || !opDetail.Operation.Result.WindowOverrun {
		t.Fatalf("overrun result flag missing: %+v", opDetail.Operation.Result)
	}
	if !strings.Contains(strings.ToLower(opDetail.Operation.Note), "after the approved window") {
		t.Fatalf("overrun note missing: %q", opDetail.Operation.Note)
	}
	attempts := attemptList(t, srv, opID)
	if len(attempts) != 1 || !attempts[0].WindowOverrun {
		t.Fatalf("attempt overrun record missing: %+v", attempts)
	}
}

func TestSchedulerExpiresQueuedTaskAndFreesCapacity(t *testing.T) {
	srv := managedPatchServer(t, true)
	srv.opts.PatchMaxConcurrency = 1
	start := time.Date(2026, 12, 25, 12, 55, 0, 0, time.UTC)
	end := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	base := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	tokens := map[string]string{}
	for _, host := range []string{"web01", "web02"} {
		_, token := enrollAgent(t, srv, host)
		markManaged(t, srv, token)
		tokens[host] = token
		postFixReport(t, srv, token, fixReport("SCAN-CAP-"+host, host, base, []model.Finding{
			packageFinding(host, "openssl", "1.0", "2.0", "CVE-2026-8201-"+host, "high"),
		}, scopes))
	}
	plan := attemptPlanItems(t, srv)
	byHost := map[string]string{}
	for _, it := range plan {
		byHost[it.Asset] = it.ActionID
	}
	op1 := attemptRequestOperation(t, srv, byHost["web01"])
	op2 := attemptRequestOperation(t, srv, byHost["web02"])
	setManagedTestClock(srv, start)
	attemptApproveOperation(t, srv, op1.ID, start, end)
	if got := attemptGetOperation(t, srv, op1.ID); got.State != "queued" {
		t.Fatalf("op1 = %s, want queued", got.State)
	}
	// At 13:01 expire op1 during normal scheduler sweep and free the slot for op2.
	setManagedTestClock(srv, end.Add(time.Minute))
	op2Start := end
	op2End := end.Add(30 * time.Minute)
	attemptApproveOperation(t, srv, op2.ID, op2Start, op2End)
	if got := attemptGetOperation(t, srv, op1.ID); got.State != "missed_window" {
		t.Fatalf("op1 after sweep = %s, want missed_window", got.State)
	}
	if got := attemptGetOperation(t, srv, op2.ID); got.State != "queued" {
		t.Fatalf("op2 after capacity release = %s, want queued", got.State)
	}
	if task := claimAgentTask(t, srv, tokens["web01"]); task.ID != "" {
		t.Fatalf("expired op1 task was still claimable: %+v", task)
	}
}
