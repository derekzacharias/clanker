package api

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/report"
)

func TestManagedReceiptFailureRollsBackAndOutboxRecovers(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "web01")
	markManaged(t, srv, token)
	now := time.Now().UTC()
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	base := fixReport("SCAN-TX-M1", "web01", now.Add(-time.Hour), []model.Finding{
		packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-8501", "high"),
	}, scopes)
	postFixReport(t, srv, token, base)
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
			"status": "done", "healthy": true, "before_version": "1.0", "after_version": "2.0",
		},
	}); code != http.StatusOK {
		t.Fatalf("patch result = %d: %s", code, body)
	}
	if got := attemptGetOperation(t, srv, op.ID); got.State != "verification_pending" {
		t.Fatalf("precondition op state = %s", got.State)
	}
	// Inject a managed verification receipt failure. The report itself is
	// accepted and queued in the derivation outbox; remediation transaction rolls back.
	if _, err := srv.store.DB().Exec(`CREATE TRIGGER fail_managed_receipt BEFORE INSERT ON verification_receipts
		BEGIN SELECT RAISE(ABORT, 'injected managed receipt failure'); END`); err != nil {
		t.Fatal(err)
	}
	verifyRep := fixReport("SCAN-TX-M2", "web01", now.Add(time.Minute), nil, scopes)
	payload, err := report.MarshalJSON(verifyRep)
	if err != nil {
		t.Fatal(err)
	}
	scanTask := claimAgentTask(t, srv, token)
	if scanTask.ID == "" || scanTask.Kind != "scan" {
		t.Fatalf("verification scan task = %+v", scanTask)
	}
	uploadHeaders := agentHeaders(token)
	uploadHeaders["X-Guard-Task"] = scanTask.ID
	uploadHeaders["X-Guard-Attempt"] = "1"
	rec := request(t, srv.Handler(), "POST", "/api/agents/report", string(payload), uploadHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("report receipt must remain accepted while derivation fails: %d %s", rec.Code, rec.Body.String())
	}
	var meta struct {
		Derivations struct {
			Pending   int    `json:"pending"`
			Failed    int    `json:"failed"`
			LastError string `json:"last_error"`
		} `json:"derivations"`
	}
	dashGet(t, srv.Handler(), "/api/meta", &meta)
	if meta.Derivations.Pending != 1 || meta.Derivations.Failed != 1 || !strings.Contains(meta.Derivations.LastError, "injected managed receipt failure") {
		t.Fatalf("derivation failure not visible: %+v", meta.Derivations)
	}
	var receipts struct {
		Items []struct {
			ID        string `json:"id"`
			AttemptID string `json:"attempt_id"`
			Outcome   string `json:"outcome"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &receipts)
	if len(receipts.Items) != 0 {
		t.Fatalf("receipt written despite injected failure: %+v", receipts.Items)
	}
	if got := attemptGetOperation(t, srv, op.ID); got.State != "verification_pending" {
		t.Fatalf("operation changed despite failed receipt transaction: %s", got.State)
	}
	// Drop the fault and replay the same upload; outbox repairs idempotently.
	if _, err := srv.store.DB().Exec(`DROP TRIGGER fail_managed_receipt`); err != nil {
		t.Fatal(err)
	}
	rec = request(t, srv.Handler(), "POST", "/api/agents/report", string(payload), uploadHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("repair upload = %d: %s", rec.Code, rec.Body.String())
	}
	dashGet(t, srv.Handler(), "/api/meta", &meta)
	if meta.Derivations.Pending != 0 || meta.Derivations.Failed != 0 {
		t.Fatalf("derivations still pending after repair: %+v", meta.Derivations)
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &receipts)
	if len(receipts.Items) != 1 || receipts.Items[0].Outcome != "verified" || receipts.Items[0].AttemptID != task.Patch.AttemptID {
		t.Fatalf("repaired receipt = %+v want attempt %s", receipts.Items, task.Patch.AttemptID)
	}
	if got := attemptGetOperation(t, srv, op.ID); got.State != "verified" {
		t.Fatalf("operation state after repair = %s, want verified", got.State)
	}
	// Third duplicate upload must not duplicate receipts or change counts.
	rec = request(t, srv.Handler(), "POST", "/api/agents/report", string(payload), uploadHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("duplicate upload = %d: %s", rec.Code, rec.Body.String())
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &receipts)
	if len(receipts.Items) != 1 {
		t.Fatalf("duplicate repair duplicated receipts: %+v", receipts.Items)
	}
}
