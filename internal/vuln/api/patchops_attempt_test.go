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

type attemptTestPlanItem struct {
	ActionID string `json:"action_id"`
	Asset    string `json:"asset"`
	Product  string `json:"product"`
	Target   string `json:"target_version"`
}

type attemptTestOperation struct {
	ID        string `json:"id"`
	AttemptID string `json:"attempt_id"`
	ActionID  string `json:"action_id"`
	State     string `json:"state"`
	CreatedAt string `json:"created_at"`
}

type attemptTestAttempt struct {
	ID              string `json:"id"`
	OperationID     string `json:"operation_id"`
	AttemptNo       int    `json:"attempt_no"`
	State           string `json:"state"`
	AfterVersion    string `json:"after_version"`
	TaskID          string `json:"task_id"`
	ScanTaskID      string `json:"scan_task_id"`
	Legacy          bool   `json:"legacy"`
	LegacyAmbiguous bool   `json:"legacy_ambiguous"`
	WindowOverrun   bool   `json:"window_overrun"`
	BootRequired    bool   `json:"boot_required"`
	BootMarker      string `json:"boot_marker"`
	ChangeOutcome   string `json:"change_outcome"`
}

func attemptPlanItems(t *testing.T, srv *Server) []attemptTestPlanItem {
	t.Helper()
	var plan struct {
		Items []attemptTestPlanItem `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/plan", &plan)
	return plan.Items
}

func attemptRequestOperation(t *testing.T, srv *Server, actionID string) attemptTestOperation {
	t.Helper()
	rec := request(t, srv.Handler(), "POST", "/api/fix-verify/actions/"+actionID+"/operations", `{}`, dash())
	if rec.Code != http.StatusCreated {
		t.Fatalf("request operation = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Operation attemptTestOperation `json:"operation"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Operation
}

func attemptApproveOperation(t *testing.T, srv *Server, id string, start, end time.Time) {
	t.Helper()
	body := `{"window_start":"` + start.Format(time.RFC3339) + `","window_end":"` + end.Format(time.RFC3339) + `","reboot_policy":"manual"}`
	rec := request(t, srv.Handler(), "POST", "/api/patch/operations/"+id+"/approve", body, dash())
	if rec.Code != http.StatusOK {
		t.Fatalf("approve operation = %d: %s", rec.Code, rec.Body.String())
	}
}

func attemptList(t *testing.T, srv *Server, opID string) []attemptTestAttempt {
	t.Helper()
	var out struct {
		Items []attemptTestAttempt `json:"items"`
		Total int                  `json:"total"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations/"+opID+"/attempts", &out)
	if out.Total != len(out.Items) {
		t.Fatalf("attempts total=%d items=%d", out.Total, len(out.Items))
	}
	return out.Items
}

func attemptGetOperation(t *testing.T, srv *Server, id string) attemptTestOperation {
	t.Helper()
	var out struct {
		Operation attemptTestOperation `json:"operation"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations/"+id, &out)
	return out.Operation
}

func attemptPostResult(t *testing.T, srv *Server, token, taskID string, attempt int, result map[string]any) *http.Response {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"task_id": taskID, "attempt": attempt, "result": result})
	return request(t, srv.Handler(), "POST", "/api/agents/patch-result", string(body), agentHeaders(token)).Result()
}

func attemptPostJSON(t *testing.T, srv *Server, method, path, token string, body map[string]any) (int, string) {
	t.Helper()
	raw, _ := json.Marshal(body)
	rec := request(t, srv.Handler(), method, path, string(raw), agentHeaders(token))
	return rec.Code, rec.Body.String()
}

func TestReviewActionReuse(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "web01")
	markManaged(t, srv, token)
	base := time.Now().UTC().Add(-time.Hour)
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}

	// First patch cycle: openssl -> 2.0.
	postFixReport(t, srv, token, fixReport("SCAN-ATT-1", "web01", base, []model.Finding{
		packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-6101", "high"),
	}, scopes))
	plan1 := attemptPlanItems(t, srv)
	if len(plan1) != 1 {
		t.Fatalf("first plan = %+v", plan1)
	}
	op1 := attemptRequestOperation(t, srv, plan1[0].ActionID)
	if !strings.HasPrefix(op1.AttemptID, "PAT-") {
		t.Fatalf("operation has no immutable attempt_id: %+v", op1)
	}
	attemptApproveOperation(t, srv, op1.ID, time.Now().UTC().Add(-time.Minute), time.Now().UTC().Add(time.Hour))
	task1 := claimAgentTask(t, srv, token)
	if task1.ID == "" || task1.Patch == nil || task1.Patch.AttemptID != op1.AttemptID {
		t.Fatalf("first task = %+v want attempt %s", task1, op1.AttemptID)
	}
	if code, body := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", token, map[string]any{
		"task_id": task1.ID, "attempt": task1.Attempt,
		"result": map[string]any{
			"operation_id": task1.Patch.ID, "attempt_id": task1.Patch.AttemptID,
			"status": "done", "healthy": true, "before_version": "1.0", "after_version": "2.0",
		},
	}); code != http.StatusOK {
		t.Fatalf("first result = %d: %s", code, body)
	}
	scan1 := claimAgentTask(t, srv, token)
	if scan1.ID == "" || scan1.Kind != "scan" {
		t.Fatalf("first verification scan = %+v", scan1)
	}
	uploadTaskReport(t, srv, token, scan1.ID, scan1.Attempt, fixReport("SCAN-ATT-2", "web01", time.Now().UTC(), nil, scopes))
	if got := attemptGetOperation(t, srv, op1.ID); got.State != "verified" {
		t.Fatalf("first operation state = %s, want verified", got.State)
	}
	firstAttempts := attemptList(t, srv, op1.ID)
	if len(firstAttempts) != 1 || firstAttempts[0].ID != op1.AttemptID || firstAttempts[0].State != "verified" || firstAttempts[0].AfterVersion != "2.0" {
		t.Fatalf("first attempt history = %+v", firstAttempts)
	}
	var firstReceipts struct {
		Items []struct {
			ID        string `json:"id"`
			ActionID  string `json:"action_id"`
			AttemptID string `json:"attempt_id"`
			Outcome   string `json:"outcome"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &firstReceipts)
	if len(firstReceipts.Items) != 1 || firstReceipts.Items[0].AttemptID != op1.AttemptID || firstReceipts.Items[0].Outcome != "verified" {
		t.Fatalf("first receipts = %+v", firstReceipts.Items)
	}
	firstReceipt := firstReceipts.Items[0]

	// Second patch cycle for the same action key/product with a different target version.
	postFixReport(t, srv, token, fixReport("SCAN-ATT-3", "web01", time.Now().UTC().Add(time.Minute), []model.Finding{
		packageFinding("web01", "openssl", "1.0", "3.0", "CVE-2026-6102", "high"),
	}, scopes))
	plan2 := attemptPlanItems(t, srv)
	if len(plan2) != 1 || plan2[0].ActionID != plan1[0].ActionID {
		t.Fatalf("second plan action_id=%+v want same action key %s", plan2, plan1[0].ActionID)
	}
	op2 := attemptRequestOperation(t, srv, plan2[0].ActionID)
	if op2.AttemptID == "" || op2.AttemptID == op1.AttemptID || op2.ID == op1.ID {
		t.Fatalf("second operation did not get distinct attempt identity: op1=%+v op2=%+v", op1, op2)
	}
	attemptApproveOperation(t, srv, op2.ID, time.Now().UTC().Add(-time.Minute), time.Now().UTC().Add(time.Hour))
	task2 := claimAgentTask(t, srv, token)
	if task2.ID == "" || task2.Patch == nil || task2.Patch.AttemptID != op2.AttemptID {
		t.Fatalf("second task = %+v", task2)
	}
	if code, body := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", token, map[string]any{
		"task_id": task2.ID, "attempt": task2.Attempt,
		"result": map[string]any{
			"operation_id": task2.Patch.ID, "attempt_id": task2.Patch.AttemptID,
			"status": "done", "healthy": true, "before_version": "1.0", "after_version": "3.0",
		},
	}); code != http.StatusOK {
		t.Fatalf("second result = %d: %s", code, body)
	}
	// The later attempt must not rewrite the first verified operation/attempt.
	if got := attemptGetOperation(t, srv, op1.ID); got.State != "verified" {
		t.Fatalf("first operation was rewritten by later attempt: %s", got.State)
	}
	afterSecond := attemptList(t, srv, op1.ID)
	if len(afterSecond) != 1 || afterSecond[0].State != "verified" || afterSecond[0].AfterVersion != "2.0" {
		t.Fatalf("first attempt history changed after later attempt: %+v", afterSecond)
	}
	secondAttempts := attemptList(t, srv, op2.ID)
	if len(secondAttempts) != 1 || secondAttempts[0].ID != op2.AttemptID || secondAttempts[0].State != "verification_pending" {
		t.Fatalf("second attempt history = %+v", secondAttempts)
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &firstReceipts)
	if len(firstReceipts.Items) != 1 || firstReceipts.Items[0].ID != firstReceipt.ID || firstReceipts.Items[0].AttemptID != op1.AttemptID {
		t.Fatalf("first receipt changed after second attempt: %+v", firstReceipts.Items)
	}

	scan2 := claimAgentTask(t, srv, token)
	if scan2.ID == "" || scan2.Kind != "scan" {
		t.Fatalf("second verification scan = %+v", scan2)
	}
	uploadTaskReport(t, srv, token, scan2.ID, scan2.Attempt, fixReport("SCAN-ATT-4", "web01", time.Now().UTC().Add(2*time.Minute), nil, scopes))
	if got := attemptGetOperation(t, srv, op2.ID); got.State != "verified" {
		t.Fatalf("second operation state = %s, want verified", got.State)
	}
	if got := attemptGetOperation(t, srv, op1.ID); got.State != "verified" {
		t.Fatalf("first operation changed after second verification: %s", got.State)
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &firstReceipts)
	seenAttempts := map[string]bool{}
	for _, r := range firstReceipts.Items {
		if r.Outcome == "verified" {
			seenAttempts[r.AttemptID] = true
		}
	}
	if len(firstReceipts.Items) != 2 || !seenAttempts[op1.AttemptID] || !seenAttempts[op2.AttemptID] {
		t.Fatalf("receipts not attempt-specific: %+v", firstReceipts.Items)
	}
	// Replaying the same report ID is rejected without adding or losing evidence.
	payload, _ := report.MarshalJSON(fixReport("SCAN-ATT-4", "web01", time.Now().UTC().Add(2*time.Minute), nil, scopes))
	replay := request(t, srv.Handler(), "POST", "/api/agents/report", string(payload), agentHeaders(token))
	if replay.Code != http.StatusConflict || !strings.Contains(replay.Body.String(), "report_id_conflict") {
		t.Fatalf("repeat report = %d: %s", replay.Code, replay.Body.String())
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &firstReceipts)
	if len(firstReceipts.Items) != 2 {
		t.Fatalf("repeat report changed receipt count: %+v", firstReceipts.Items)
	}
}

func TestPatchAttemptResultValidationAndHistory(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "web01")
	_, otherToken := enrollAgent(t, srv, "web02")
	markManaged(t, srv, token)
	base := time.Now().UTC().Add(-time.Hour)
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	postFixReport(t, srv, token, fixReport("SCAN-RES-1", "web01", base, []model.Finding{
		packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-6201", "high"),
	}, scopes))
	plan := attemptPlanItems(t, srv)
	op := attemptRequestOperation(t, srv, plan[0].ActionID)
	attemptApproveOperation(t, srv, op.ID, time.Now().UTC().Add(-time.Minute), time.Now().UTC().Add(time.Hour))
	task := claimAgentTask(t, srv, token)
	if task.ID == "" || task.Patch == nil || task.Patch.AttemptID != op.AttemptID {
		t.Fatalf("task = %+v", task)
	}
	// Unknown attempt ID is rejected.
	if code, body := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", token, map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{"operation_id": task.Patch.ID, "attempt_id": "PAT-UNKNOWN", "status": "done", "healthy": true},
	}); code != http.StatusConflict {
		t.Fatalf("unknown attempt result = %d: %s", code, body)
	}
	// Wrong operation ID is rejected.
	if code, body := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", token, map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{"operation_id": "POP-OTHER", "attempt_id": op.AttemptID, "status": "done", "healthy": true},
	}); code != http.StatusConflict {
		t.Fatalf("wrong operation result = %d: %s", code, body)
	}
	// Wrong endpoint token is rejected.
	if code, _ := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", otherToken, map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{"operation_id": task.Patch.ID, "attempt_id": op.AttemptID, "status": "done", "healthy": true},
	}); code == http.StatusOK {
		t.Fatalf("wrong endpoint result accepted")
	}
	good := map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{
			"operation_id": task.Patch.ID, "attempt_id": op.AttemptID,
			"status": "done", "healthy": true, "before_version": "1.0", "after_version": "2.0",
		},
	}
	if code, body := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", token, good); code != http.StatusOK {
		t.Fatalf("valid result = %d: %s", code, body)
	}
	// Duplicate delivery is idempotent and does not add attempts.
	if code, body := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", token, good); code != http.StatusOK || !strings.Contains(body, `"duplicate":true`) {
		t.Fatalf("duplicate result = %d: %s", code, body)
	}
	hist := attemptList(t, srv, op.ID)
	if len(hist) != 1 || hist[0].ID != op.AttemptID || hist[0].State != "verification_pending" {
		t.Fatalf("attempt history after duplicate = %+v", hist)
	}
}

func TestRetryCreatesFreshAttemptAndPreservesHistory(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "web01")
	markManaged(t, srv, token)
	base := time.Now().UTC().Add(-time.Hour)
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	postFixReport(t, srv, token, fixReport("SCAN-RTY-1", "web01", base, []model.Finding{
		packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-6301", "high"),
	}, scopes))
	plan := attemptPlanItems(t, srv)
	op := attemptRequestOperation(t, srv, plan[0].ActionID)
	attemptApproveOperation(t, srv, op.ID, time.Now().UTC().Add(-time.Minute), time.Now().UTC().Add(time.Hour))
	task := claimAgentTask(t, srv, token)
	if code, body := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", token, map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{
			"operation_id": task.Patch.ID, "attempt_id": op.AttemptID,
			"status": "failed", "healthy": false, "note": "repository unavailable",
		},
	}); code != http.StatusOK {
		t.Fatalf("failed result = %d: %s", code, body)
	}
	before := attemptList(t, srv, op.ID)
	if len(before) != 1 || before[0].State != "failed" {
		t.Fatalf("prior attempt = %+v", before)
	}
	// Retry with a future window; the prior attempt row must remain intact.
	start := time.Now().UTC().Add(2 * time.Hour)
	end := time.Now().UTC().Add(3 * time.Hour)
	rec := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op.ID+"/retry",
		`{"window_start":"`+start.Format(time.RFC3339)+`","window_end":"`+end.Format(time.RFC3339)+`"}`, dash())
	if rec.Code != http.StatusOK {
		t.Fatalf("retry = %d: %s", rec.Code, rec.Body.String())
	}
	var retried struct {
		Operation attemptTestOperation `json:"operation"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &retried)
	if retried.Operation.AttemptID == "" || retried.Operation.AttemptID == op.AttemptID {
		t.Fatalf("retry did not create fresh attempt: %+v", retried.Operation)
	}
	after := attemptList(t, srv, op.ID)
	if len(after) != 2 {
		t.Fatalf("attempts after retry = %+v", after)
	}
	if after[0].ID != before[0].ID || after[0].State != before[0].State || after[0].AfterVersion != before[0].AfterVersion || after[0].TaskID != before[0].TaskID {
		t.Fatalf("prior attempt rewritten by retry: before=%+v after=%+v", before[0], after[0])
	}
	if after[1].ID != retried.Operation.AttemptID || after[1].AttemptNo != 2 || after[1].State != "approved" {
		t.Fatalf("new retry attempt = %+v", after[1])
	}
	// A late/old result delivery cannot alter the new attempt.
	lateReq := request(t, srv.Handler(), "POST", "/api/agents/patch-result",
		`{"task_id":"`+task.ID+`","attempt":`+itoa(task.Attempt)+`,"result":{"operation_id":"`+task.Patch.ID+`","attempt_id":"`+op.AttemptID+`","status":"done","healthy":true}}`,
		agentHeaders(token))
	if lateReq.Code == http.StatusOK {
		t.Fatalf("late result for prior attempt was accepted: %s", lateReq.Body.String())
	}
	latest := attemptGetOperation(t, srv, op.ID)
	if latest.State != "approved" || latest.AttemptID != retried.Operation.AttemptID {
		t.Fatalf("late result altered current attempt: %+v", latest)
	}
}
