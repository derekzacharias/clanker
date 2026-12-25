package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func retryTestServer(t *testing.T, hosts ...string) (*Server, map[string]string, map[string]string) {
	t.Helper()
	srv := managedPatchServer(t, true)
	tokens := map[string]string{}
	actions := map[string]string{}
	base := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	for i, host := range hosts {
		_, token := enrollAgent(t, srv, host)
		markManaged(t, srv, token)
		tokens[host] = token
		postFixReport(t, srv, token, fixReport("SCAN-RTY-"+host, host, base, []model.Finding{
			packageFinding(host, "openssl", "1.0", "2.0", "CVE-2026-830"+string(rune('1'+i)), "high"),
		}, scopes))
	}
	plan := attemptPlanItems(t, srv)
	for _, it := range plan {
		actions[it.Asset] = it.ActionID
	}
	return srv, tokens, actions
}

func retryOp(t *testing.T, srv *Server, opID, start, end string) attemptTestOperation {
	t.Helper()
	rec := request(t, srv.Handler(), "POST", "/api/patch/operations/"+opID+"/retry",
		`{"window_start":"`+start+`","window_end":"`+end+`","reboot_policy":"manual"}`, dash())
	if rec.Code != http.StatusOK {
		t.Fatalf("retry = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Operation attemptTestOperation `json:"operation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Operation
}

func opFull(t *testing.T, srv *Server, id string) struct {
	Operation struct {
		ID          string `json:"id"`
		AttemptID   string `json:"attempt_id"`
		AttemptNo   int    `json:"attempt_no"`
		State       string `json:"state"`
		Note        string `json:"note"`
		WindowStart string `json:"window_start"`
		WindowEnd   string `json:"window_end"`
		CampaignID  string `json:"campaign_id"`
		TaskID      string `json:"task_id"`
	} `json:"operation"`
} {
	t.Helper()
	var out struct {
		Operation struct {
			ID          string `json:"id"`
			AttemptID   string `json:"attempt_id"`
			AttemptNo   int    `json:"attempt_no"`
			State       string `json:"state"`
			Note        string `json:"note"`
			WindowStart string `json:"window_start"`
			WindowEnd   string `json:"window_end"`
			CampaignID  string `json:"campaign_id"`
			TaskID      string `json:"task_id"`
		} `json:"operation"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations/"+id, &out)
	return out
}

func TestReviewRetryNewWindow(t *testing.T) {
	srv, tokens, actions := retryTestServer(t, "web01")
	noon := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	parentEnd := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	retryStart := time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)
	retryEnd := time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC)
	op := attemptRequestOperation(t, srv, actions["web01"])
	setManagedTestClock(srv, noon)
	body, _ := json.Marshal(map[string]any{
		"name": "retry-window", "operation_ids": []string{op.ID},
		"window_start": noon.Format(time.RFC3339), "window_end": parentEnd.Format(time.RFC3339),
		"max_concurrency": 1, "canary_count": 0, "reboot_policy": "manual", "stop_on_failure": true,
	})
	rec := request(t, srv.Handler(), "POST", "/api/patch/campaigns", string(body), dash())
	if rec.Code != http.StatusCreated {
		t.Fatalf("campaign = %d: %s", rec.Code, rec.Body.String())
	}
	if r := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op.ID+"/cancel", `{}`, dash()); r.Code != http.StatusOK {
		t.Fatalf("cancel = %d: %s", r.Code, r.Body.String())
	}
	prior := attemptList(t, srv, op.ID)
	if len(prior) != 1 || prior[0].State != "canceled" {
		t.Fatalf("prior attempt = %+v", prior)
	}
	// Retry approved at noon for a 16:00 window must stay pending until 16:00.
	retried := retryOp(t, srv, op.ID, retryStart.Format(time.RFC3339), retryEnd.Format(time.RFC3339))
	if retried.State != "approved" {
		t.Fatalf("retry at noon = %+v, want approved (not queued)", retried)
	}
	got := opFull(t, srv, op.ID)
	if got.Operation.AttemptNo != 2 || got.Operation.AttemptID == prior[0].ID || got.Operation.TaskID != "" {
		t.Fatalf("retry projection = %+v", got.Operation)
	}
	if task := claimAgentTask(t, srv, tokens["web01"]); task.ID != "" {
		t.Fatalf("retry claimed at noon before 16:00: %+v", task)
	}
	// 15:59 still waiting; repeated scheduler ticks are idempotent.
	setManagedTestClock(srv, retryStart.Add(-time.Minute))
	srv.runPatchQueue(context.Background())
	if got := opFull(t, srv, op.ID); got.Operation.State != "approved" {
		t.Fatalf("retry at 15:59 = %s, want approved", got.Operation.State)
	}
	// 16:00 exact start: queued once, valid claim succeeds.
	setManagedTestClock(srv, retryStart)
	srv.runPatchQueue(context.Background())
	srv.runPatchQueue(context.Background())
	if got := opFull(t, srv, op.ID); got.Operation.State != "queued" {
		t.Fatalf("retry at 16:00 = %s, want queued", got.Operation.State)
	}
	task := claimAgentTask(t, srv, tokens["web01"])
	if task.ID == "" || task.Patch == nil || task.Patch.AttemptID != retried.AttemptID {
		t.Fatalf("retry claim at 16:00 = %+v attempt=%s", task, retried.AttemptID)
	}
	if extra := claimAgentTask(t, srv, tokens["web01"]); extra.ID != "" {
		t.Fatalf("duplicate retry task: %+v", extra)
	}
	// Prior attempt history and proof remain unchanged.
	after := attemptList(t, srv, op.ID)
	if len(after) != 2 || after[0].ID != prior[0].ID || after[0].State != "canceled" || after[0].AttemptNo != 1 {
		t.Fatalf("attempt history after retry = %+v", after)
	}
	if after[1].ID != retried.AttemptID || after[1].AttemptNo != 2 {
		t.Fatalf("new attempt = %+v", after[1])
	}
	// A stale result referencing the prior attempt cannot modify the retry.
	stale := request(t, srv.Handler(), "POST", "/api/agents/patch-result",
		`{"task_id":"`+task.ID+`","attempt":`+itoa(task.Attempt)+`,"result":{"operation_id":"`+task.Patch.ID+`","attempt_id":"`+prior[0].ID+`","status":"done","healthy":true}}`,
		agentHeaders(tokens["web01"]))
	if stale.Code == http.StatusOK {
		t.Fatalf("stale attempt result accepted: %s", stale.Body.String())
	}
	if got := opFull(t, srv, op.ID); got.Operation.State != "running" {
		t.Fatalf("stale result changed retry state: %s", got.Operation.State)
	}
}

func TestReviewRescheduleExpiredCampaign(t *testing.T) {
	srv, tokens, actions := retryTestServer(t, "web01")
	noon := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	parentEnd := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	retryStart := time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)
	retryEnd := time.Date(2026, 12, 25, 17, 0, 0, 0, time.UTC)
	op := attemptRequestOperation(t, srv, actions["web01"])
	setManagedTestClock(srv, noon)
	body, _ := json.Marshal(map[string]any{
		"name": "expired-parent", "operation_ids": []string{op.ID},
		"window_start": noon.Format(time.RFC3339), "window_end": parentEnd.Format(time.RFC3339),
		"max_concurrency": 1, "canary_count": 0, "reboot_policy": "manual", "stop_on_failure": true,
	})
	rec := request(t, srv.Handler(), "POST", "/api/patch/campaigns", string(body), dash())
	if rec.Code != http.StatusCreated {
		t.Fatalf("campaign = %d: %s", rec.Code, rec.Body.String())
	}
	var camp struct {
		Campaign struct {
			ID string `json:"id"`
		} `json:"campaign"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &camp)
	if r := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op.ID+"/cancel", `{}`, dash()); r.Code != http.StatusOK {
		t.Fatalf("cancel = %d: %s", r.Code, r.Body.String())
	}
	// Let the parent campaign window expire and scheduler stop it.
	setManagedTestClock(srv, parentEnd.Add(5*time.Minute))
	srv.runPatchQueue(context.Background())
	var campaignAfter struct {
		Campaign struct {
			State string `json:"state"`
		} `json:"campaign"`
	}
	dashGet(t, srv.Handler(), "/api/patch/campaigns/"+camp.Campaign.ID, &campaignAfter)
	if campaignAfter.Campaign.State != "stopped" {
		t.Fatalf("parent campaign state = %s, want stopped", campaignAfter.Campaign.State)
	}
	// A fresh retry authorized for 16:00..17:00 must run in its own window even
	// though the parent campaign window is expired/stopped.
	retried := retryOp(t, srv, op.ID, retryStart.Format(time.RFC3339), retryEnd.Format(time.RFC3339))
	if retried.State != "approved" {
		t.Fatalf("retry after parent expiry = %+v", retried)
	}
	setManagedTestClock(srv, retryStart.Add(30*time.Second))
	srv.runPatchQueue(context.Background())
	srv.runPatchQueue(context.Background())
	task := claimAgentTask(t, srv, tokens["web01"])
	if task.ID == "" || task.Patch == nil || task.Patch.AttemptID != retried.AttemptID {
		t.Fatalf("retry did not execute in own window: %+v", task)
	}
	if got := opFull(t, srv, op.ID); got.Operation.CampaignID != camp.Campaign.ID {
		t.Fatalf("retry lost campaign history link: %+v", got.Operation)
	}
	// Parent campaign stays stopped; retry does not reopen or replay it.
	dashGet(t, srv.Handler(), "/api/patch/campaigns/"+camp.Campaign.ID, &campaignAfter)
	if campaignAfter.Campaign.State != "stopped" {
		t.Fatalf("parent campaign reopened by retry: %s", campaignAfter.Campaign.State)
	}
}

func TestRetryExpiredWindowAndEligibilityConflicts(t *testing.T) {
	srv, _, actions := retryTestServer(t, "web01")
	noon := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	op := attemptRequestOperation(t, srv, actions["web01"])
	setManagedTestClock(srv, noon)
	attemptApproveOperation(t, srv, op.ID, noon, noon.Add(time.Hour))
	if r := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op.ID+"/cancel", `{}`, dash()); r.Code != http.StatusOK {
		t.Fatalf("cancel = %d: %s", r.Code, r.Body.String())
	}
	// Retry approved for a window that expires without ever being dispatched.
	start := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)
	end := time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC)
	retried := retryOp(t, srv, op.ID, start.Format(time.RFC3339), end.Format(time.RFC3339))
	setManagedTestClock(srv, end.Add(5*time.Minute))
	srv.runPatchQueue(context.Background())
	got := opFull(t, srv, op.ID)
	if got.Operation.State != "missed_window" {
		t.Fatalf("expired retry state = %s, want missed_window", got.Operation.State)
	}
	if !strings.Contains(strings.ToLower(got.Operation.Note), "expired") {
		t.Fatalf("expired retry reason = %q", got.Operation.Note)
	}
	attempts := attemptList(t, srv, op.ID)
	if len(attempts) != 2 || attempts[0].State != "canceled" || attempts[1].State != "missed_window" || attempts[1].ID != retried.AttemptID {
		t.Fatalf("attempt history = %+v", attempts)
	}
	// Successful/terminal operations cannot be retried.
	if r := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op.ID+"/retry",
		`{"window_start":"`+end.Add(time.Hour).Format(time.RFC3339)+`","window_end":"`+end.Add(2*time.Hour).Format(time.RFC3339)+`"}`, dash()); r.Code != http.StatusConflict {
		t.Fatalf("retry of missed_window = %d: %s (want conflict)", r.Code, r.Body.String())
	}
	// Unauthorized retry request is rejected.
	if r := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op.ID+"/retry", `{}`, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized retry = %d, want 401", r.Code)
	}
}

func TestRetryBlocksUncertainOutcomeAndSuccessfulTargets(t *testing.T) {
	srv, tokens, actions := retryTestServer(t, "web01", "web02")
	noon := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	// Successful endpoint: run full flow to verified, then retry must conflict.
	op1 := attemptRequestOperation(t, srv, actions["web01"])
	setManagedTestClock(srv, noon)
	attemptApproveOperation(t, srv, op1.ID, noon, noon.Add(time.Hour))
	task := claimAgentTask(t, srv, tokens["web01"])
	if task.ID == "" {
		t.Fatal("no task")
	}
	if code, body := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", tokens["web01"], map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{"operation_id": task.Patch.ID, "attempt_id": task.Patch.AttemptID,
			"status": "done", "healthy": true, "before_version": "1.0", "after_version": "2.0"},
	}); code != http.StatusOK {
		t.Fatalf("result = %d: %s", code, body)
	}
	scan := claimAgentTask(t, srv, tokens["web01"])
	if scan.ID == "" {
		t.Fatal("no verification scan")
	}
	// Drain the scan as failed to leave operation verification_pending; retry still blocked.
	if r := request(t, srv.Handler(), "POST", "/api/agents/tasks/complete",
		`{"task_id":"`+scan.ID+`","attempt":`+itoa(scan.Attempt)+`,"status":"failed","note":"test drain"}`,
		agentHeaders(tokens["web01"])); r.Code != http.StatusNoContent && r.Code != http.StatusOK {
		t.Fatalf("drain scan = %d", r.Code)
	}
	if r := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op1.ID+"/retry",
		`{"window_start":"`+noon.Add(2*time.Hour).Format(time.RFC3339)+`","window_end":"`+noon.Add(3*time.Hour).Format(time.RFC3339)+`"}`, dash()); r.Code != http.StatusConflict {
		t.Fatalf("retry of successful operation = %d: %s", r.Code, r.Body.String())
	}

	// Unknown/lost outcome marked failed with a lease-expired note requires reconciliation.
	op2 := attemptRequestOperation(t, srv, actions["web02"])
	setManagedTestClock(srv, noon)
	attemptApproveOperation(t, srv, op2.ID, noon, noon.Add(time.Hour))
	task2 := claimAgentTask(t, srv, tokens["web02"])
	if task2.ID == "" {
		t.Fatal("no web02 task")
	}
	// Simulate an expired lease/unknown result record as the scheduler recovery would.
	if _, err := srv.store.DB().Exec(`UPDATE patch_operations SET state='failed', note='lease expired: the agent did not report back' WHERE id=?`, op2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.DB().Exec(`UPDATE patch_attempts SET state='failed', note='lease expired: the agent did not report back' WHERE id=?`, task2.Patch.AttemptID); err != nil {
		t.Fatal(err)
	}
	r := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op2.ID+"/retry",
		`{"window_start":"`+noon.Add(2*time.Hour).Format(time.RFC3339)+`","window_end":"`+noon.Add(3*time.Hour).Format(time.RFC3339)+`"}`, dash())
	if r.Code != http.StatusConflict || !strings.Contains(strings.ToLower(r.Body.String()), "reconciliation") {
		t.Fatalf("uncertain retry = %d: %s", r.Code, r.Body.String())
	}
	// Endpoint eligibility is rechecked before retry: revoke web02 then fail known.
	if _, err := srv.store.DB().Exec(`UPDATE agents SET revoked=1 WHERE lower(host)=lower('web02')`); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.DB().Exec(`UPDATE patch_operations SET state='failed', note='package repository unavailable' WHERE id=?`, op2.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.DB().Exec(`UPDATE patch_attempts SET state='failed', note='package repository unavailable', result_json='{"operation_id":"`+op2.ID+`","attempt_id":"`+task2.Patch.AttemptID+`","status":"failed","healthy":false}' WHERE id=?`, task2.Patch.AttemptID); err != nil {
		t.Fatal(err)
	}
	r = request(t, srv.Handler(), "POST", "/api/patch/operations/"+op2.ID+"/retry",
		`{"window_start":"`+noon.Add(2*time.Hour).Format(time.RFC3339)+`","window_end":"`+noon.Add(3*time.Hour).Format(time.RFC3339)+`"}`, dash())
	if r.Code != http.StatusConflict || !strings.Contains(strings.ToLower(r.Body.String()), "revoked") {
		t.Fatalf("revoked endpoint retry = %d: %s", r.Code, r.Body.String())
	}
}

func TestCanceledParentCampaignBlocksRetry(t *testing.T) {
	srv, _, actions := retryTestServer(t, "web01")
	noon := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	op := attemptRequestOperation(t, srv, actions["web01"])
	setManagedTestClock(srv, noon)
	body, _ := json.Marshal(map[string]any{
		"name": "canceled-parent", "operation_ids": []string{op.ID},
		"window_start": noon.Format(time.RFC3339), "window_end": noon.Add(time.Hour).Format(time.RFC3339),
		"max_concurrency": 1, "canary_count": 0, "reboot_policy": "manual", "stop_on_failure": true,
	})
	rec := request(t, srv.Handler(), "POST", "/api/patch/campaigns", string(body), dash())
	if rec.Code != http.StatusCreated {
		t.Fatalf("campaign = %d: %s", rec.Code, rec.Body.String())
	}
	var camp struct {
		Campaign struct {
			ID string `json:"id"`
		} `json:"campaign"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &camp)
	if r := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op.ID+"/cancel", `{}`, dash()); r.Code != http.StatusOK {
		t.Fatalf("cancel = %d: %s", r.Code, r.Body.String())
	}
	if _, err := srv.store.DB().Exec(`UPDATE patch_campaigns SET state='canceled' WHERE id=?`, camp.Campaign.ID); err != nil {
		t.Fatal(err)
	}
	r := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op.ID+"/retry",
		`{"window_start":"`+noon.Add(2*time.Hour).Format(time.RFC3339)+`","window_end":"`+noon.Add(3*time.Hour).Format(time.RFC3339)+`"}`, dash())
	if r.Code != http.StatusConflict || !strings.Contains(strings.ToLower(r.Body.String()), "campaign is canceled") {
		t.Fatalf("retry under canceled campaign = %d: %s", r.Code, r.Body.String())
	}
}
