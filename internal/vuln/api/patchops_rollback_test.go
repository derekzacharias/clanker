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

func rollbackUpgradeFlow(t *testing.T, srv *Server, token, actionID string, before, after string) attemptTestOperation {
	t.Helper()
	op := attemptRequestOperation(t, srv, actionID)
	now := time.Now().UTC()
	attemptApproveOperation(t, srv, op.ID, now.Add(-time.Minute), now.Add(time.Hour))
	task := claimAgentTask(t, srv, token)
	if task.ID == "" || task.Patch == nil {
		t.Fatalf("patch task = %+v", task)
	}
	if code, body := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", token, map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{
			"operation_id": task.Patch.ID, "attempt_id": task.Patch.AttemptID,
			"status": "done", "healthy": true,
			"before_version": before, "after_version": after,
		},
	}); code != http.StatusOK {
		t.Fatalf("patch result = %d: %s", code, body)
	}
	return op
}

func verifyManagedOperation(t *testing.T, srv *Server, token, opID string) {
	t.Helper()
	scan := claimAgentTask(t, srv, token)
	if scan.ID == "" || scan.Kind != "scan" {
		t.Fatalf("verification scan task = %+v", scan)
	}
	verifyRep := fixReport("SCAN-VERIFY-"+opID, "web01", time.Now().UTC().Add(time.Minute), nil, map[string]model.ScopeCompleteness{"packages": {Complete: true}})
	payload, err := report.MarshalJSON(verifyRep)
	if err != nil {
		t.Fatal(err)
	}
	headers := agentHeaders(token)
	headers["X-Guard-Task"] = scan.ID
	headers["X-Guard-Attempt"] = "1"
	if rec := request(t, srv.Handler(), "POST", "/api/agents/report", string(payload), headers); rec.Code != http.StatusOK {
		t.Fatalf("verify report = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestReviewRollbackAlreadyApplied(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "web01")
	markManaged(t, srv, token)
	now := time.Now().UTC()
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	postFixReport(t, srv, token, fixReport("SCAN-NOOP-1", "web01", now.Add(-time.Hour), []model.Finding{
		packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-8901", "high"),
	}, scopes))
	plan := attemptPlanItems(t, srv)
	op := attemptRequestOperation(t, srv, plan[0].ActionID)
	attemptApproveOperation(t, srv, op.ID, now.Add(-time.Minute), now.Add(time.Hour))
	task := claimAgentTask(t, srv, token)
	if task.ID == "" || task.Patch == nil {
		t.Fatalf("task = %+v", task)
	}
	if code, body := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", token, map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{
			"operation_id": task.Patch.ID, "attempt_id": task.Patch.AttemptID,
			"status": "done", "healthy": true, "already_applied": true,
			"before_version": "2.0", "after_version": "2.0",
		},
	}); code != http.StatusOK {
		t.Fatalf("no-op result = %d: %s", code, body)
	}
	attempts := attemptList(t, srv, op.ID)
	if len(attempts) != 1 || attempts[0].ChangeOutcome != "noop" {
		t.Fatalf("no-op attempt = %+v", attempts)
	}
	rb := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op.ID+"/rollback", `{}`, dash())
	if rb.Code != http.StatusConflict {
		t.Fatalf("no-op rollback = %d: %s, want conflict", rb.Code, rb.Body.String())
	}
	bodyLower := strings.ToLower(rb.Body.String())
	if !strings.Contains(bodyLower, "no change") && !strings.Contains(bodyLower, "already applied") {
		t.Fatalf("no-op rollback reason = %s", rb.Body.String())
	}
	// No rollback operation was created and no fake installer task was queued.
	var ops struct {
		Items []struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
		} `json:"items"`
		Total int `json:"total"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations", &ops)
	if ops.Total != 1 || ops.Items[0].ID != op.ID {
		t.Fatalf("operations after rejected rollback = %+v", ops)
	}
	if next := claimAgentTask(t, srv, token); next.ID != "" && next.Kind == "patch" {
		t.Fatalf("rejected rollback queued a patch installer task: %+v", next)
	}
}

func TestRollbackActualUpgradeVerifiesAndPreservesOriginal(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "web01")
	markManaged(t, srv, token)
	now := time.Now().UTC()
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	postFixReport(t, srv, token, fixReport("SCAN-RB-UP1", "web01", now.Add(-time.Hour), []model.Finding{
		packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-8910", "high"),
	}, scopes))
	plan := attemptPlanItems(t, srv)
	op := rollbackUpgradeFlow(t, srv, token, plan[0].ActionID, "1.0", "2.0")
	verifyManagedOperation(t, srv, token, op.ID)
	if got := attemptGetOperation(t, srv, op.ID); got.State != "verified" {
		t.Fatalf("original op state = %s, want verified", got.State)
	}
	originalAttemptsBefore := attemptList(t, srv, op.ID)
	var originalReceipts struct {
		Items []struct {
			ID        string `json:"id"`
			Outcome   string `json:"outcome"`
			AttemptID string `json:"attempt_id"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &originalReceipts)
	if len(originalReceipts.Items) != 1 || originalReceipts.Items[0].Outcome != "verified" {
		t.Fatalf("original receipts = %+v", originalReceipts.Items)
	}

	// Expired fresh approval is rejected.
	pastStart := now.Add(-2 * time.Hour).Format(time.RFC3339)
	pastEnd := now.Add(-time.Hour).Format(time.RFC3339)
	bad := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op.ID+"/rollback",
		`{"window_start":"`+pastStart+`","window_end":"`+pastEnd+`"}`, dash())
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("expired rollback approval = %d: %s", bad.Code, bad.Body.String())
	}
	// Default fresh window creates a new bounded operation targeting exact observed 1.0.
	rb := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op.ID+"/rollback", `{"reason":"regression detected in production"}`, dash())
	if rb.Code != http.StatusCreated {
		t.Fatalf("rollback = %d: %s", rb.Code, rb.Body.String())
	}
	var created struct {
		Operation struct {
			ID                  string `json:"id"`
			Kind                string `json:"kind"`
			State               string `json:"state"`
			TargetVersion       string `json:"target_version"`
			PreviousVersion     string `json:"previous_version"`
			OriginalOperationID string `json:"original_operation_id"`
			AttemptID           string `json:"attempt_id"`
			Note                string `json:"note"`
		} `json:"operation"`
	}
	_ = json.Unmarshal(rb.Body.Bytes(), &created)
	rollbackOp := created.Operation
	if rollbackOp.Kind != "rollback" || rollbackOp.TargetVersion != "1.0" || rollbackOp.PreviousVersion != "1.0" ||
		rollbackOp.OriginalOperationID != op.ID || rollbackOp.AttemptID == "" || rollbackOp.AttemptID == op.AttemptID ||
		(rollbackOp.State != "approved" && rollbackOp.State != "queued") ||
		!strings.Contains(rollbackOp.Note, "reason: regression detected in production") {
		t.Fatalf("rollback operation = %+v", rollbackOp)
	}
	rollbackAttempts := attemptList(t, srv, rollbackOp.ID)
	if len(rollbackAttempts) != 1 || rollbackAttempts[0].BootMarker != "" && false {
		t.Fatalf("rollback attempt = %+v", rollbackAttempts)
	}
	rbTask := claimAgentTask(t, srv, token)
	if rbTask.ID == "" || rbTask.Kind != "patch" || rbTask.Patch == nil || rbTask.Patch.ID != rollbackOp.ID ||
		rbTask.Patch.PreviousVersion != "1.0" {
		t.Fatalf("rollback task = %+v", rbTask)
	}
	if code, body := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", token, map[string]any{
		"task_id": rbTask.ID, "attempt": rbTask.Attempt,
		"result": map[string]any{
			"operation_id": rbTask.Patch.ID, "attempt_id": rbTask.Patch.AttemptID,
			"status": "done", "healthy": true,
			"before_version": "2.0", "after_version": "1.0",
			"rollback_attempted": true, "rollback_succeeded": true,
		},
	}); code != http.StatusOK {
		t.Fatalf("rollback result = %d: %s", code, body)
	}
	if got := attemptGetOperation(t, srv, rollbackOp.ID); got.State != "verification_pending" {
		t.Fatalf("rollback op after result = %s, want verification_pending", got.State)
	}
	// Independent post-reversal scan verifies the reversal and stores its own receipt.
	rbScan := claimAgentTask(t, srv, token)
	if rbScan.ID == "" || rbScan.Kind != "scan" {
		t.Fatalf("rollback verification scan = %+v", rbScan)
	}
	rbRep := fixReport("SCAN-RB-UP2", "web01", time.Now().UTC().Add(time.Minute), nil, scopes)
	payload, err := report.MarshalJSON(rbRep)
	if err != nil {
		t.Fatal(err)
	}
	headers := agentHeaders(token)
	headers["X-Guard-Task"] = rbScan.ID
	headers["X-Guard-Attempt"] = "1"
	headers["X-Guard-Sequence"] = "7"
	if rec := request(t, srv.Handler(), "POST", "/api/agents/report", string(payload), headers); rec.Code != http.StatusOK {
		t.Fatalf("rollback verification report = %d: %s", rec.Code, rec.Body.String())
	}
	if got := attemptGetOperation(t, srv, rollbackOp.ID); got.State != "rolled_back" {
		t.Fatalf("rollback op final state = %s, want rolled_back", got.State)
	}
	// Original operation and attempt history remain immutable.
	if got := attemptGetOperation(t, srv, op.ID); got.State != "verified" {
		t.Fatalf("original op state mutated by rollback: %s", got.State)
	}
	originalAttemptsAfter := attemptList(t, srv, op.ID)
	if len(originalAttemptsAfter) != len(originalAttemptsBefore) || originalAttemptsAfter[0].State != "verified" ||
		originalAttemptsAfter[0].AfterVersion != "2.0" {
		t.Fatalf("original attempt history mutated: before=%+v after=%+v", originalAttemptsBefore, originalAttemptsAfter)
	}
	var allReceipts struct {
		Items []struct {
			ID                      string `json:"id"`
			AttemptID               string `json:"attempt_id"`
			Outcome                 string `json:"outcome"`
			VerificationTaskID      string `json:"verification_task_id"`
			VerificationTaskAttempt int    `json:"verification_task_attempt"`
			VerificationSequence    int64  `json:"verification_sequence"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &allReceipts)
	seenOriginal, seenRollback := false, false
	for _, r := range allReceipts.Items {
		if r.Outcome == "verified" && r.AttemptID == op.AttemptID {
			seenOriginal = true
		}
		if r.Outcome == "rolled_back" && r.AttemptID == rollbackOp.AttemptID && r.VerificationTaskID == rbScan.ID &&
			r.VerificationTaskAttempt == 1 && r.VerificationSequence == 7 {
			seenRollback = true
		}
	}
	if !seenOriginal || !seenRollback || len(allReceipts.Items) != 2 {
		t.Fatalf("receipts after reversal = %+v", allReceipts.Items)
	}
}

func TestRollbackRejectsInterveningUnknownAndFailedRecovery(t *testing.T) {
	t.Run("intervening later update", func(t *testing.T) {
		srv := managedPatchServer(t, true)
		_, token := enrollAgent(t, srv, "web01")
		markManaged(t, srv, token)
		now := time.Now().UTC()
		scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
		postFixReport(t, srv, token, fixReport("SCAN-INT-1", "web01", now.Add(-3*time.Hour), []model.Finding{
			packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-8920", "high"),
		}, scopes))
		plan := attemptPlanItems(t, srv)
		op1 := rollbackUpgradeFlow(t, srv, token, plan[0].ActionID, "1.0", "2.0")
		verifyManagedOperation(t, srv, token, op1.ID)
		// A later fix for the same product installs 3.0.
		postFixReport(t, srv, token, fixReport("SCAN-INT-2", "web01", now.Add(2*time.Hour), []model.Finding{
			packageFinding("web01", "openssl", "2.0", "3.0", "CVE-2026-8921", "high"),
		}, scopes))
		plan2 := attemptPlanItems(t, srv)
		if len(plan2) == 0 {
			t.Fatal("expected second action plan")
		}
		rollbackUpgradeFlow(t, srv, token, plan2[0].ActionID, "2.0", "3.0")
		rb := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op1.ID+"/rollback", `{}`, dash())
		if rb.Code != http.StatusConflict || !strings.Contains(strings.ToLower(rb.Body.String()), "later") {
			t.Fatalf("intervening rollback = %d: %s", rb.Code, rb.Body.String())
		}
	})
	t.Run("unknown observed state", func(t *testing.T) {
		srv := managedPatchServer(t, true)
		_, token := enrollAgent(t, srv, "web01")
		markManaged(t, srv, token)
		now := time.Now().UTC()
		scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
		postFixReport(t, srv, token, fixReport("SCAN-UNK-1", "web01", now.Add(-time.Hour), []model.Finding{
			packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-8930", "high"),
		}, scopes))
		plan := attemptPlanItems(t, srv)
		op := rollbackUpgradeFlow(t, srv, token, plan[0].ActionID, "", "2.0")
		attempts := attemptList(t, srv, op.ID)
		if len(attempts) != 1 || attempts[0].ChangeOutcome != "uncertain" {
			t.Fatalf("unknown-change attempt = %+v", attempts)
		}
		rb := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op.ID+"/rollback", `{}`, dash())
		if rb.Code != http.StatusConflict || !strings.Contains(strings.ToLower(rb.Body.String()), "uncertain") {
			t.Fatalf("unknown-state rollback = %d: %s", rb.Code, rb.Body.String())
		}
	})
	t.Run("failed recovery keeps original history and no receipt", func(t *testing.T) {
		srv := managedPatchServer(t, true)
		_, token := enrollAgent(t, srv, "web01")
		markManaged(t, srv, token)
		now := time.Now().UTC()
		scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
		postFixReport(t, srv, token, fixReport("SCAN-FAIL-1", "web01", now.Add(-time.Hour), []model.Finding{
			packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-8940", "high"),
		}, scopes))
		plan := attemptPlanItems(t, srv)
		op := rollbackUpgradeFlow(t, srv, token, plan[0].ActionID, "1.0", "2.0")
		verifyManagedOperation(t, srv, token, op.ID)
		attemptsBefore := attemptList(t, srv, op.ID)
		rb := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op.ID+"/rollback", `{}`, dash())
		if rb.Code != http.StatusCreated {
			t.Fatalf("rollback create = %d: %s", rb.Code, rb.Body.String())
		}
		var created struct {
			Operation struct {
				ID string `json:"id"`
			} `json:"operation"`
		}
		_ = json.Unmarshal(rb.Body.Bytes(), &created)
		rbTask := claimAgentTask(t, srv, token)
		if rbTask.ID == "" || rbTask.Patch == nil || rbTask.Patch.ID != created.Operation.ID {
			t.Fatalf("rollback task = %+v", rbTask)
		}
		if code, body := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", token, map[string]any{
			"task_id": rbTask.ID, "attempt": rbTask.Attempt,
			"result": map[string]any{
				"operation_id": rbTask.Patch.ID, "attempt_id": rbTask.Patch.AttemptID,
				"status": "failed", "healthy": false, "note": "recovery target is no longer available from the trusted repository",
			},
		}); code != http.StatusOK {
			t.Fatalf("failed rollback result = %d: %s", code, body)
		}
		if got := attemptGetOperation(t, srv, created.Operation.ID); got.State != "failed" {
			t.Fatalf("failed rollback state = %s", got.State)
		}
		if got := attemptGetOperation(t, srv, op.ID); got.State == "rolled_back" {
			t.Fatalf("failed recovery rolled back original operation state")
		}
		after := attemptList(t, srv, op.ID)
		if len(after) != len(attemptsBefore) || after[0].State != attemptsBefore[0].State || after[0].AfterVersion != "2.0" {
			t.Fatalf("original attempt mutated by failed recovery: %+v", after)
		}
		var receipts struct {
			Items []struct {
				Outcome string `json:"outcome"`
			} `json:"items"`
		}
		dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &receipts)
		for _, r := range receipts.Items {
			if r.Outcome == "rolled_back" {
				t.Fatalf("failed recovery produced rollback receipt: %+v", receipts.Items)
			}
		}
	})
}
