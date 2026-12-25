package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/report"
)

func reportPayload(t *testing.T, rep model.Report) string {
	t.Helper()
	b, err := report.MarshalJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestManagedVerificationFreshnessAndTaskProvenance(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "web01")
	markManaged(t, srv, token)
	now := time.Now().UTC()
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	baseTime := now.Add(-3 * time.Hour)
	postFixReport(t, srv, token, fixReport("SCAN-VF-1", "web01", baseTime, []model.Finding{
		packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-8701", "high"),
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
			"status": "done", "healthy": true, "before_version": "1.0", "after_version": "2.0",
			"started_at":   now.Add(-10 * time.Second).Format(time.RFC3339),
			"completed_at": now.Add(-time.Second).Format(time.RFC3339),
		},
	}); code != http.StatusOK {
		t.Fatalf("patch result = %d: %s", code, body)
	}
	if got := attemptGetOperation(t, srv, op.ID); got.State != "verification_pending" {
		t.Fatalf("precondition op state = %s", got.State)
	}
	// Delayed pre-change clean scan (collected before the fix, no matching task)
	// arrives after the fix; it must not verify.
	preClean := fixReport("SCAN-VF-OLD1", "web01", now.Add(-time.Hour), nil, scopes)
	preClean.Metadata.StartedAt = now.Add(-time.Hour - time.Minute)
	if rec := request(t, srv.Handler(), "POST", "/api/agents/report", reportPayload(t, preClean), agentHeaders(token)); rec.Code != http.StatusOK {
		t.Fatalf("old clean report = %d: %s", rec.Code, rec.Body.String())
	}
	if got := attemptGetOperation(t, srv, op.ID); got.State != "verification_pending" {
		t.Fatalf("old clean scan changed operation: %s", got.State)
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
		t.Fatalf("old clean scan produced receipts: %+v", receipts.Items)
	}
	// Delayed pre-change still-present scan must not stop/close the action either.
	preStill := fixReport("SCAN-VF-OLD2", "web01", now.Add(-50*time.Minute), []model.Finding{
		packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-8701", "high"),
	}, scopes)
	preStill.Metadata.StartedAt = now.Add(-51 * time.Minute)
	if rec := request(t, srv.Handler(), "POST", "/api/agents/report", reportPayload(t, preStill), agentHeaders(token)); rec.Code != http.StatusOK {
		t.Fatalf("old still-present report = %d: %s", rec.Code, rec.Body.String())
	}
	if got := attemptGetOperation(t, srv, op.ID); got.State != "verification_pending" {
		t.Fatalf("old still-present scan changed operation: %s", got.State)
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &receipts)
	if len(receipts.Items) != 0 {
		t.Fatalf("old still-present scan produced receipt: %+v", receipts.Items)
	}
	// The queued verification task produces the fresh complete report. Host
	// clock is skewed before the fix, but task/attempt causality qualifies it.
	scanTask := claimAgentTask(t, srv, token)
	if scanTask.ID == "" || scanTask.Kind != "scan" {
		t.Fatalf("verification scan task = %+v", scanTask)
	}
	fresh := fixReport("SCAN-VF-2", "web01", now.Add(-2*time.Minute), nil, scopes)
	fresh.Metadata.StartedAt = now.Add(-3 * time.Minute)
	headers := agentHeaders(token)
	headers["X-Guard-Task"] = scanTask.ID
	headers["X-Guard-Attempt"] = "1"
	headers["X-Guard-Sequence"] = "42"
	rec := request(t, srv.Handler(), "POST", "/api/agents/report", reportPayload(t, fresh), headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("task verification report = %d: %s", rec.Code, rec.Body.String())
	}
	if got := attemptGetOperation(t, srv, op.ID); got.State != "verified" {
		t.Fatalf("operation state = %s, want verified", got.State)
	}
	var detailed struct {
		Items []struct {
			ID                      string `json:"id"`
			AttemptID               string `json:"attempt_id"`
			Outcome                 string `json:"outcome"`
			VerificationTaskID      string `json:"verification_task_id"`
			VerificationTaskAttempt int    `json:"verification_task_attempt"`
			VerificationSequence    int64  `json:"verification_sequence"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &detailed)
	if len(detailed.Items) != 1 || detailed.Items[0].Outcome != "verified" ||
		detailed.Items[0].AttemptID != op.AttemptID || detailed.Items[0].VerificationTaskID != scanTask.ID ||
		detailed.Items[0].VerificationTaskAttempt != 1 || detailed.Items[0].VerificationSequence != 42 {
		t.Fatalf("detailed receipt = %+v", detailed.Items)
	}
	// A report for a wrong task cannot touch this verified action.
	wrong := fixReport("SCAN-VF-3", "web01", now.Add(time.Minute), nil, scopes)
	wrong.Metadata.TaskID = "TASK-WRONG"
	wrong.Metadata.TaskAttempt = 1
	rec = request(t, srv.Handler(), "POST", "/api/agents/report", reportPayload(t, wrong), agentHeaders(token))
	if rec.Code == http.StatusOK {
		// If accepted as a standalone report it must still not alter receipts/action.
		dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &detailed)
		if len(detailed.Items) != 1 {
			t.Fatalf("wrong-task report changed receipts: %+v", detailed.Items)
		}
	}
}

func rebootResultBody(t *testing.T, task claimedTask, bootID string) string {
	t.Helper()
	b, _ := json.Marshal(map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{
			"operation_id": task.Patch.ID, "attempt_id": task.Patch.AttemptID,
			"status": "done", "healthy": true, "before_version": "1.0", "after_version": "2.0",
			"restart_pending": true, "boot_id": bootID,
			"started_at":   time.Now().UTC().Add(-10 * time.Second).Format(time.RFC3339),
			"completed_at": time.Now().UTC().Format(time.RFC3339),
		},
	})
	return string(b)
}

func TestManagedRebootVerificationFlow(t *testing.T) {
	for _, policy := range []string{"manual", "automatic"} {
		t.Run(policy, func(t *testing.T) {
			srv := managedPatchServer(t, true)
			_, token := enrollAgent(t, srv, "web01")
			markManaged(t, srv, token)
			now := time.Now().UTC()
			scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
			postFixReport(t, srv, token, fixReport("SCAN-RB-1-"+policy, "web01", now.Add(-time.Hour), []model.Finding{
				packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-8710-"+policy, "high"),
			}, scopes))
			plan := attemptPlanItems(t, srv)
			op := attemptRequestOperation(t, srv, plan[0].ActionID)
			body := `{"window_start":"` + now.Add(-time.Minute).Format(time.RFC3339) + `","window_end":"` + now.Add(time.Hour).Format(time.RFC3339) + `","reboot_policy":"` + policy + `"}`
			if rec := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op.ID+"/approve", body, dash()); rec.Code != http.StatusOK {
				t.Fatalf("approve = %d: %s", rec.Code, rec.Body.String())
			}
			task := claimAgentTask(t, srv, token)
			if task.ID == "" || task.Patch == nil {
				t.Fatalf("task = %+v", task)
			}
			res := request(t, srv.Handler(), "POST", "/api/agents/patch-result", rebootResultBody(t, task, "boot-old-"+policy), agentHeaders(token))
			if res.Code != http.StatusOK {
				t.Fatalf("reboot result = %d: %s", res.Code, res.Body.String())
			}
			got := opFull(t, srv, op.ID)
			if got.Operation.State != "reboot_required" {
				t.Fatalf("op state = %s, want reboot_required", got.Operation.State)
			}
			attempts := attemptList(t, srv, op.ID)
			if len(attempts) != 1 || !attempts[0].BootRequired || attempts[0].BootMarker != "boot-old-"+policy {
				t.Fatalf("attempt boot info = %+v", attempts)
			}
			// No pre-boot verification task is delivered.
			if preTask := claimAgentTask(t, srv, token); preTask.ID != "" {
				t.Fatalf("pre-boot verification task was queued: %+v", preTask)
			}
			// A pre-boot clean report (same boot id) is ignored and must not resolve.
			pre := fixReport("SCAN-RB-PRE-"+policy, "web01", now.Add(-time.Minute), nil, scopes)
			pre.Metadata.BootID = "boot-old-" + policy
			if rec := request(t, srv.Handler(), "POST", "/api/agents/report", reportPayload(t, pre), agentHeaders(token)); rec.Code != http.StatusOK {
				t.Fatalf("pre-boot report = %d: %s", rec.Code, rec.Body.String())
			}
			if got := opFull(t, srv, op.ID); got.Operation.State != "reboot_required" {
				t.Fatalf("pre-boot report changed operation: %s", got.Operation.State)
			}
			var receipts struct {
				Items []struct {
					ID     string `json:"id"`
					BootID string `json:"boot_id"`
				} `json:"items"`
			}
			dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &receipts)
			if len(receipts.Items) != 0 {
				t.Fatalf("pre-boot report produced receipts: %+v", receipts.Items)
			}

			newBoot := "boot-new-" + policy
			if policy == "automatic" {
				// Reconnected agent with changed boot marker binds a fresh scan.
				checkinBody, _ := json.Marshal(map[string]any{
					"state": "idle", "percent": 100, "message": "back after reboot",
					"managed_patching": true, "boot_id": newBoot,
					"patch_capability": managedTestCapability("debian", "apt"),
				})
				if rec := request(t, srv.Handler(), "POST", "/api/agents/checkin", string(checkinBody), agentHeaders(token)); rec.Code != http.StatusNoContent {
					t.Fatalf("post-boot checkin = %d: %s", rec.Code, rec.Body.String())
				}
				scan := claimAgentTask(t, srv, token)
				if scan.ID == "" || scan.Kind != "scan" {
					t.Fatalf("post-boot verification scan = %+v", scan)
				}
				post := fixReport("SCAN-RB-POST-"+policy, "web01", now.Add(time.Minute), nil, scopes)
				post.Metadata.BootID = newBoot
				headers := agentHeaders(token)
				headers["X-Guard-Task"] = scan.ID
				headers["X-Guard-Attempt"] = "1"
				if rec := request(t, srv.Handler(), "POST", "/api/agents/report", reportPayload(t, post), headers); rec.Code != http.StatusOK {
					t.Fatalf("post-boot report = %d: %s", rec.Code, rec.Body.String())
				}
				dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &receipts)
				if len(receipts.Items) != 1 {
					t.Fatalf("post-boot receipts = %+v", receipts.Items)
				}
			} else {
				// Manual reboot: operator restarted host and a fresh post-boot
				// complete report with changed boot marker verifies without extra task.
				post := fixReport("SCAN-RB-POST-"+policy, "web01", now.Add(time.Minute), nil, scopes)
				post.Metadata.BootID = newBoot
				post.Metadata.StartedAt = now.Add(time.Minute)
				if rec := request(t, srv.Handler(), "POST", "/api/agents/report", reportPayload(t, post), agentHeaders(token)); rec.Code != http.StatusOK {
					t.Fatalf("post-boot report = %d: %s", rec.Code, rec.Body.String())
				}
				dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &receipts)
				if len(receipts.Items) != 1 {
					t.Fatalf("post-boot receipts = %+v", receipts.Items)
				}
			}
			if got := opFull(t, srv, op.ID); got.Operation.State != "verified" {
				t.Fatalf("operation after post-boot evidence = %s, want verified", got.Operation.State)
			}
		})
	}
}

func TestManagedHealthFailureShowsInstalledUnhealthyWithoutVerifiedProof(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "web01")
	markManaged(t, srv, token)
	now := time.Now().UTC()
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	postFixReport(t, srv, token, fixReport("SCAN-HF-1", "web01", now.Add(-time.Hour), []model.Finding{
		packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-8720", "high"),
	}, scopes))
	plan := attemptPlanItems(t, srv)
	op := attemptRequestOperation(t, srv, plan[0].ActionID)
	attemptApproveOperation(t, srv, op.ID, now.Add(-time.Minute), now.Add(time.Hour))
	task := claimAgentTask(t, srv, token)
	if code, body := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", token, map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{
			"operation_id": task.Patch.ID, "attempt_id": task.Patch.AttemptID,
			"status": "done", "healthy": false, "before_version": "1.0", "after_version": "2.0",
			"note": "package installed but service health check failed",
		},
	}); code != http.StatusOK {
		t.Fatalf("health-fail result = %d: %s", code, body)
	}
	var out struct {
		Operation struct {
			State  string `json:"state"`
			Note   string `json:"note"`
			Result *struct {
				Healthy      bool   `json:"healthy"`
				AfterVersion string `json:"after_version"`
				Note         string `json:"note"`
			} `json:"result"`
		} `json:"operation"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations/"+op.ID, &out)
	if out.Operation.State != "failed" || out.Operation.Result == nil || out.Operation.Result.Healthy || out.Operation.Result.AfterVersion != "2.0" {
		t.Fatalf("health failure proof = %+v result=%+v", out.Operation, out.Operation.Result)
	}
	var receipts struct {
		Items []struct{} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &receipts)
	if len(receipts.Items) != 0 {
		t.Fatalf("health failure produced receipts: %+v", receipts.Items)
	}
}
