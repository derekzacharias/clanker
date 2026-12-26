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

func TestReviewLostReports(t *testing.T) {
	srv := managedPatchServer(t, true)
	srv.opts.PatchMaxConcurrency = 1
	base := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	noon := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	tokens := map[string]string{}
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	for _, host := range []string{"web01", "web02"} {
		_, token := enrollAgent(t, srv, host)
		markManaged(t, srv, token)
		tokens[host] = token
	}
	postFixReport(t, srv, tokens["web01"], fixReport("SCAN-L-1", "web01", base, []model.Finding{
		packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-8811", "high"),
		packageFinding("web01", "curl", "1.0", "2.0", "CVE-2026-8812", "high"),
	}, scopes))
	postFixReport(t, srv, tokens["web02"], fixReport("SCAN-L-2", "web02", base, []model.Finding{
		packageFinding("web02", "openssl", "1.0", "2.0", "CVE-2026-8813", "high"),
	}, scopes))
	plan := attemptPlanItems(t, srv)
	actions := map[string]string{}
	for _, it := range plan {
		actions[it.Asset+"/"+it.Product] = it.ActionID
	}
	op1 := attemptRequestOperation(t, srv, actions["web01/openssl"])
	held := attemptRequestOperation(t, srv, actions["web01/curl"])
	op2 := attemptRequestOperation(t, srv, actions["web02/openssl"])
	setManagedTestClock(srv, noon)
	attemptApproveOperation(t, srv, op1.ID, noon, noon.Add(time.Hour))
	task1 := claimAgentTask(t, srv, tokens["web01"])
	if task1.ID == "" || task1.Patch == nil {
		t.Fatalf("op1 task = %+v", task1)
	}
	if got := attemptGetOperation(t, srv, op1.ID); got.State != "running" {
		t.Fatalf("op1 state = %s, want running", got.State)
	}
	// Let the first and subsequent task lease windows expire. With global
	// concurrency one, the unrelated web02 work must proceed once op1 is
	// reconciled/hold-marked.
	later := noon.Add(31 * time.Minute)
	setManagedTestClock(srv, later)
	if task := claimAgentTask(t, srv, tokens["web01"]); task.ID != "" {
		t.Fatalf("held endpoint claimed work after lease expiry: %+v", task)
	}
	got := opFull(t, srv, op1.ID)
	if got.Operation.State != "needs_reconciliation" || !strings.Contains(strings.ToLower(got.Operation.Note), "reconciliation") {
		t.Fatalf("op1 after lease expiry = %+v", got.Operation)
	}
	attempts := attemptList(t, srv, op1.ID)
	if len(attempts) != 1 || attempts[0].State != "needs_reconciliation" {
		t.Fatalf("attempt after lease expiry = %+v", attempts)
	}
	var taskStatus, taskNote string
	if err := srv.store.DB().QueryRow(`SELECT status, note FROM agent_tasks WHERE id=?`, task1.ID).Scan(&taskStatus, &taskNote); err != nil {
		t.Fatal(err)
	}
	if taskStatus != "failed" || !strings.Contains(strings.ToLower(taskNote), "reconciliation") {
		t.Fatalf("patch task after lease expiry = %s/%q", taskStatus, taskNote)
	}
	// Held endpoint cannot start another approved operation.
	attemptApproveOperation(t, srv, held.ID, later, later.Add(time.Hour))
	if gotHeld := opFull(t, srv, held.ID); gotHeld.Operation.State != "approved" {
		t.Fatalf("held endpoint op state = %s, want approved (held)", gotHeld.Operation.State)
	}
	// Unrelated eligible host proceeds using the released capacity.
	attemptApproveOperation(t, srv, op2.ID, later, later.Add(time.Hour))
	if got2 := opFull(t, srv, op2.ID); got2.Operation.State != "queued" {
		t.Fatalf("unrelated op2 state = %s, want queued", got2.Operation.State)
	}
	task2 := claimAgentTask(t, srv, tokens["web02"])
	if task2.ID == "" || task2.Patch == nil || task2.Patch.ID != op2.ID {
		t.Fatalf("unrelated endpoint task = %+v", task2)
	}
	if heldTask := claimAgentTask(t, srv, tokens["web01"]); heldTask.ID != "" {
		t.Fatalf("held endpoint later claimed a task: %+v", heldTask)
	}
}

func TestLateResultAfterLeaseExpiryAcceptedExactlyOnce(t *testing.T) {
	srv := managedPatchServer(t, true)
	srv.opts.PatchMaxConcurrency = 1
	_, token := enrollAgent(t, srv, "web01")
	markManaged(t, srv, token)
	base := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	noon := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	postFixReport(t, srv, token, fixReport("SCAN-LATE-R1", "web01", base, []model.Finding{
		packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-8821", "high"),
	}, scopes))
	plan := attemptPlanItems(t, srv)
	op := attemptRequestOperation(t, srv, plan[0].ActionID)
	setManagedTestClock(srv, noon)
	attemptApproveOperation(t, srv, op.ID, noon, noon.Add(2*time.Hour))
	task := claimAgentTask(t, srv, token)
	if task.ID == "" || task.Patch == nil {
		t.Fatalf("task = %+v", task)
	}
	// Expire the task lease and reconcile.
	later := noon.Add(31 * time.Minute)
	setManagedTestClock(srv, later)
	if tsk := claimAgentTask(t, srv, token); tsk.ID != "" {
		t.Fatalf("unexpected reclaimed task: %+v", tsk)
	}
	if got := opFull(t, srv, op.ID); got.Operation.State != "needs_reconciliation" {
		t.Fatalf("op state after expiry = %s", got.Operation.State)
	}
	// The agent's durable outcome queue finally delivers the matching result.
	resultBody, _ := json.Marshal(map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{
			"operation_id": task.Patch.ID, "attempt_id": task.Patch.AttemptID,
			"status": "done", "healthy": true, "before_version": "1.0", "after_version": "2.0",
			"note":         "installed before server outage",
			"started_at":   later.Add(-20 * time.Minute).Format(time.RFC3339),
			"completed_at": later.Add(-10 * time.Minute).Format(time.RFC3339),
		},
	})
	rec := request(t, srv.Handler(), "POST", "/api/agents/patch-result", string(resultBody), agentHeaders(token))
	if rec.Code != http.StatusOK {
		t.Fatalf("late matching result = %d: %s", rec.Code, rec.Body.String())
	}
	if got := opFull(t, srv, op.ID); got.Operation.State != "verification_pending" {
		t.Fatalf("op state after late result = %s, want verification_pending", got.Operation.State)
	}
	// Wrong attempt result is rejected and cannot overwrite state.
	wrongBody, _ := json.Marshal(map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{
			"operation_id": task.Patch.ID, "attempt_id": "PAT-WRONG",
			"status": "failed", "healthy": false, "note": "late stale result",
		},
	})
	if r := request(t, srv.Handler(), "POST", "/api/agents/patch-result", string(wrongBody), agentHeaders(token)); r.Code != http.StatusConflict {
		t.Fatalf("wrong-attempt result = %d: %s", r.Code, r.Body.String())
	}
	// Complete verification scan from the accepted attempt.
	scan := claimAgentTask(t, srv, token)
	if scan.ID == "" || scan.Kind != "scan" {
		t.Fatalf("verification scan = %+v", scan)
	}
	verifyRep := fixReport("SCAN-LATE-R2", "web01", later.Add(time.Minute), nil, scopes)
	verifyRep.Metadata.StartedAt = later.Add(30 * time.Second)
	payload, err := report.MarshalJSON(verifyRep)
	if err != nil {
		t.Fatal(err)
	}
	headers := agentHeaders(token)
	headers["X-Guard-Task"] = scan.ID
	headers["X-Guard-Attempt"] = "1"
	if r := request(t, srv.Handler(), "POST", "/api/agents/report", string(payload), headers); r.Code != http.StatusOK {
		t.Fatalf("verification report = %d: %s", r.Code, r.Body.String())
	}
	if got := opFull(t, srv, op.ID); got.Operation.State != "verified" {
		t.Fatalf("op state after verification = %s, want verified", got.Operation.State)
	}
	var receipts struct {
		Items []struct {
			ID        string `json:"id"`
			AttemptID string `json:"attempt_id"`
			Outcome   string `json:"outcome"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &receipts)
	if len(receipts.Items) != 1 || receipts.Items[0].AttemptID != op.AttemptID || receipts.Items[0].Outcome != "verified" {
		t.Fatalf("receipts = %+v", receipts.Items)
	}
	// Commit-before-ack retry: duplicate delivery is idempotent and preserves one receipt.
	dup := request(t, srv.Handler(), "POST", "/api/agents/patch-result", string(resultBody), agentHeaders(token))
	if dup.Code != http.StatusOK || !strings.Contains(dup.Body.String(), `"duplicate":true`) {
		t.Fatalf("duplicate late result = %d: %s", dup.Code, dup.Body.String())
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &receipts)
	if len(receipts.Items) != 1 {
		t.Fatalf("duplicate result changed receipts: %+v", receipts.Items)
	}
	if got := opFull(t, srv, op.ID); got.Operation.State != "verified" {
		t.Fatalf("duplicate result changed state: %s", got.Operation.State)
	}
}
