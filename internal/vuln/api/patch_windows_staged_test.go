package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

type patchResultEvidence struct {
	AfterBuild     string `json:"after_build"`
	RebootRequired bool   `json:"reboot_required"`
	RestartPending bool   `json:"restart_pending"`
	UpdateID       string `json:"update_id"`
	RevisionNumber int    `json:"revision_number"`
}

func windowsStagedTestReport(id, host, bootID, build string, vulnerable bool) model.Report {
	complete := true
	rep := model.Report{
		SchemaVersion: "1.0", ReportID: id,
		Metadata: model.ScanMetadata{
			ToolVersion: "test", Mode: "local", Host: host, Complete: &complete, BootID: bootID,
			EvidenceCompleteness: map[string]model.ScopeCompleteness{
				string(model.EvidenceScopeWindowsBuild):   {Complete: true},
				string(model.EvidenceScopeWindowsUpdates): {Complete: true},
			},
		},
		WindowsDiagnostics: &model.WindowsDiagnostics{
			FullBuild: build, BuildValid: true, AdvisoryFreshness: "fresh",
		},
	}
	if vulnerable {
		f := windowsLifecycleFinding(build)
		f.Asset = host
		f.FixedVersion = "KB5068865"
		f.RequiredBuild = "10.0.22631.6199"
		f.Affected = model.ApplicabilityConfirmed
		f.Confidence = model.ConfidenceHigh
		f.Remediation = "Install KB5068865 from Windows Update. A restart is required for the update to take effect."
		f.Evidence = append(f.Evidence, model.Evidence{Kind: "advisory", Source: "Microsoft Security Update Guide", Detail: "fixed in KB5068865"})
		rep.Findings = []model.Finding{f}
		rep.WindowsDiagnostics.ConfirmedVulnerable = 1
	}
	return rep
}

func TestWindowsStagedResultPersistsPendingRebootAndVerifiesAfterBoot(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "win01")
	winCap := managedTestCapability("windows", "windows_update")
	raw, _ := json.Marshal(map[string]any{
		"state": "idle", "percent": 100, "message": "watching",
		"managed_patching": true, "patch_capability": winCap,
	})
	if rec := request(t, srv.Handler(), "POST", "/api/agents/checkin", string(raw), agentHeaders(token)); rec.Code != http.StatusNoContent {
		t.Fatalf("windows checkin = %d: %s", rec.Code, rec.Body.String())
	}
	now := time.Now().UTC()
	pre := windowsStagedTestReport("SCAN-WIN-PRE", "win01", "boot-old", "10.0.22631.5000", true)
	if rec := postFixReport(t, srv, token, pre); rec.StatusCode != http.StatusOK {
		t.Fatalf("pre report = %d", rec.StatusCode)
	}
	plan := attemptPlanItems(t, srv)
	if len(plan) != 1 {
		t.Fatalf("windows plan = %+v", plan)
	}
	rec := postFromActions(t, srv, map[string]any{
		"action_ids": []string{plan[0].ActionID}, "name": "windows staged",
		"window_start":    now.Add(-time.Minute).Format(time.RFC3339),
		"window_end":      now.Add(time.Hour).Format(time.RFC3339),
		"max_concurrency": 1, "canary_count": 1, "reboot_policy": "automatic", "stop_on_failure": true,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("windows campaign = %d: %s", rec.Code, rec.Body.String())
	}
	task := claimAgentTask(t, srv, token)
	if task.ID == "" || task.Patch == nil {
		t.Fatalf("windows patch task = %+v", task)
	}
	body, _ := json.Marshal(map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{
			"operation_id": task.Patch.ID, "attempt_id": task.Patch.AttemptID,
			"status": "done", "healthy": true, "stage": "installed",
			"before_build": "10.0.22631.5000", "after_build": "10.0.22631.5000",
			"restart_pending": true, "reboot_required": true, "prior_pending_reboot": true,
			"update_id": "11111111-2222-3333-4444-555555555555", "revision_number": 2,
			"download_result_code": 2, "install_result_code": 2, "install_hresult": "0x00000000",
			"boot_id":      "boot-old",
			"started_at":   now.Add(-10 * time.Second).Format(time.RFC3339),
			"completed_at": now.Format(time.RFC3339),
		},
	})
	resultRec := request(t, srv.Handler(), "POST", "/api/agents/patch-result", string(body), agentHeaders(token))
	if resultRec.Code != http.StatusOK {
		t.Fatalf("windows staged result = %d: %s", resultRec.Code, resultRec.Body.String())
	}
	opID := task.Patch.ID
	if got := opFull(t, srv, opID); got.Operation.State != "reboot_required" {
		t.Fatalf("staged operation state = %s, want reboot_required", got.Operation.State)
	}
	attempts := attemptList(t, srv, opID)
	if len(attempts) != 1 || !attempts[0].BootRequired || attempts[0].BootMarker != "boot-old" {
		t.Fatalf("staged attempt = %+v", attempts)
	}
	var detail struct {
		Operation struct {
			Result *patchResultEvidence `json:"result"`
		} `json:"operation"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations/"+opID, &detail)
	if detail.Operation.Result == nil || detail.Operation.Result.AfterBuild != "10.0.22631.5000" || !detail.Operation.Result.RebootRequired || !detail.Operation.Result.RestartPending || detail.Operation.Result.UpdateID != "11111111-2222-3333-4444-555555555555" {
		t.Fatalf("staged result evidence = %+v", detail.Operation.Result)
	}
	// Pre-boot clean report is ignored and does not verify the staged update.
	preClean := windowsStagedTestReport("SCAN-WIN-STILL", "win01", "boot-old", "10.0.22631.5000", false)
	if rec := postFixReport(t, srv, token, preClean); rec.StatusCode != http.StatusOK {
		t.Fatalf("pre-clean report = %d", rec.StatusCode)
	}
	if got := opFull(t, srv, opID); got.Operation.State != "reboot_required" {
		t.Fatalf("pre-boot clean report changed staged state to %s", got.Operation.State)
	}
	// Reconnect with changed boot marker -> post-boot verification scan -> verified.
	raw, _ = json.Marshal(map[string]any{
		"state": "idle", "percent": 100, "message": "back after reboot", "boot_id": "boot-new",
		"managed_patching": true, "patch_capability": winCap,
	})
	if rec := request(t, srv.Handler(), "POST", "/api/agents/checkin", string(raw), agentHeaders(token)); rec.Code != http.StatusNoContent {
		t.Fatalf("post-boot checkin = %d: %s", rec.Code, rec.Body.String())
	}
	scan := claimAgentTask(t, srv, token)
	if scan.ID == "" || scan.Kind != "scan" {
		t.Fatalf("post-boot windows scan = %+v", scan)
	}
	post := windowsStagedTestReport("SCAN-WIN-POST", "win01", "boot-new", "10.0.22631.6199", false)
	headers := agentHeaders(token)
	headers["X-Guard-Task"] = scan.ID
	headers["X-Guard-Attempt"] = "1"
	if rec := request(t, srv.Handler(), "POST", "/api/agents/report", reportPayload(t, post), headers); rec.Code != http.StatusOK {
		t.Fatalf("post-boot report = %d: %s", rec.Code, rec.Body.String())
	}
	if got := opFull(t, srv, opID); got.Operation.State != "verified" {
		t.Fatalf("post-boot windows operation state = %s, want verified", got.Operation.State)
	}
	var receipts struct {
		Items []struct {
			Outcome            string `json:"outcome"`
			BootID             string `json:"boot_id"`
			AttemptID          string `json:"attempt_id"`
			VerificationTaskID string `json:"verification_task_id"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=win01", &receipts)
	if len(receipts.Items) != 1 || receipts.Items[0].Outcome != "verified" || receipts.Items[0].BootID != "boot-new" || receipts.Items[0].VerificationTaskID != scan.ID {
		t.Fatalf("windows verification receipts = %+v", receipts.Items)
	}
}
