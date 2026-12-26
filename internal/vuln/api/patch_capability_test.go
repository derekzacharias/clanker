package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
)

func checkinPatchCapability(t *testing.T, srv *Server, token string, managed bool, cap *patchwire.PatchCapability) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{
		"state": "idle", "percent": 100, "message": "watching",
		"managed_patching": managed, "patch_capability": cap,
	})
	rec := request(t, srv.Handler(), "POST", "/api/agents/checkin", string(raw), agentHeaders(token))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("checkin capability = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestOldAgentRemainsAssessmentOnlyAndScanOnlyFunctional(t *testing.T) {
	srv := managedPatchServer(t, true)
	agentID, token := enrollAgent(t, srv, "old01")
	// Simulate an old agent: opt-in flag present, no patch_capability document.
	rec := request(t, srv.Handler(), "POST", "/api/agents/checkin",
		`{"state":"idle","percent":100,"message":"watching","managed_patching":true}`, agentHeaders(token))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("old checkin = %d: %s", rec.Code, rec.Body.String())
	}
	base := time.Now().UTC().Add(-time.Hour)
	postFixReport(t, srv, token, fixReport("SCAN-OLD-1", "old01", base, []model.Finding{
		packageFinding("old01", "openssl", "1.0", "2.0", "CVE-2026-1101", "high"),
	}, map[string]model.ScopeCompleteness{"packages": {Complete: true}}))
	plan := attemptPlanItems(t, srv)
	if len(plan) != 1 {
		t.Fatalf("plan = %+v", plan)
	}

	var planView struct {
		Items []struct {
			ActionID                string `json:"action_id"`
			CanRescan               bool   `json:"can_rescan"`
			AgentManagedPatching    bool   `json:"agent_managed_patching"`
			AgentPatchReady         bool   `json:"agent_patch_ready"`
			AgentPatchBlockedReason string `json:"agent_patch_blocked_reason"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/plan", &planView)
	if len(planView.Items) != 1 || !planView.Items[0].CanRescan || planView.Items[0].AgentManagedPatching || planView.Items[0].AgentPatchReady ||
		planView.Items[0].AgentPatchBlockedReason != patchwire.BlockedReasonOldProtocol {
		t.Fatalf("old agent plan row = %+v", planView.Items)
	}
	rec = postFromActions(t, srv, map[string]any{
		"action_ids": []string{plan[0].ActionID}, "name": "old agent campaign",
		"window_start":    time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
		"window_end":      time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		"max_concurrency": 1, "canary_count": 1, "reboot_policy": "manual", "stop_on_failure": true,
	})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), patchwire.BlockedReasonOldProtocol) {
		t.Fatalf("old agent campaign = %d: %s", rec.Code, rec.Body.String())
	}
	var ops struct {
		Total int `json:"total"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations", &ops)
	if ops.Total != 0 {
		t.Fatalf("old agent campaign leaked %d operations", ops.Total)
	}

	var status struct {
		Participating int            `json:"participating_endpoints"`
		OptedIn       int            `json:"opted_in_endpoints"`
		Blocked       map[string]int `json:"blocked_endpoints"`
	}
	dashGet(t, srv.Handler(), "/api/patch/status", &status)
	if status.Participating != 0 || status.OptedIn != 1 || status.Blocked[patchwire.BlockedReasonOldProtocol] != 1 {
		t.Fatalf("patch status = %+v", status)
	}
	var fleet struct {
		Fleet struct {
			Enrolled []map[string]any `json:"enrolled"`
		} `json:"fleet"`
	}
	dashGet(t, srv.Handler(), "/api/agents", &fleet)
	if len(fleet.Fleet.Enrolled) != 1 || fleet.Fleet.Enrolled[0]["managed_patch_ready"] != false ||
		fleet.Fleet.Enrolled[0]["managed_patch_blocked_reason"] != patchwire.BlockedReasonOldProtocol {
		t.Fatalf("fleet capability view = %+v", fleet.Fleet.Enrolled)
	}
	// Scan-only agents remain fully functional for assessment requests.
	if rec := request(t, srv.Handler(), "POST", "/api/agents/"+agentID+"/scan", "", dash()); rec.Code != http.StatusAccepted && rec.Code != http.StatusOK {
		t.Fatalf("old agent scan request = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestCapabilityMismatchAndBlockedReasonsGateCampaigns(t *testing.T) {
	srv := managedPatchServer(t, true)
	agentID, token := enrollAgent(t, srv, "blocked01")
	base := time.Now().UTC().Add(-time.Hour)
	postFixReport(t, srv, token, fixReport("SCAN-BLK-1", "blocked01", base, []model.Finding{
		packageFinding("blocked01", "openssl", "1.0", "2.0", "CVE-2026-1102", "high"),
	}, map[string]model.ScopeCompleteness{"packages": {Complete: true}}))
	plan := attemptPlanItems(t, srv)
	if len(plan) != 1 {
		t.Fatalf("plan = %+v", plan)
	}
	blocked := managedTestCapability("debian", "apt")
	blocked.Ready = false
	blocked.BlockedReason = patchwire.BlockedReasonMissingPrivilege
	blocked.Privilege = patchwire.BlockedCheck(patchwire.BlockedReasonMissingPrivilege, time.Now().UTC())
	checkinPatchCapability(t, srv, token, true, &blocked)
	rec := postFromActions(t, srv, map[string]any{
		"action_ids": []string{plan[0].ActionID}, "name": "blocked campaign",
		"window_start":    time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
		"window_end":      time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		"max_concurrency": 1, "canary_count": 1, "reboot_policy": "manual", "stop_on_failure": true,
	})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), patchwire.BlockedReasonMissingPrivilege) {
		t.Fatalf("blocked capability campaign = %d: %s", rec.Code, rec.Body.String())
	}

	// Wrong platform/adapter capability is rejected for this Debian operation.
	wrong := managedTestCapability("windows", "windows_update")
	wrong.ServiceIdentity = patchwire.ServiceWindowsSystemTask
	checkinPatchCapability(t, srv, token, true, &wrong)
	rec = postFromActions(t, srv, map[string]any{
		"action_ids": []string{plan[0].ActionID}, "name": "mismatch campaign",
		"window_start":    time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
		"window_end":      time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		"max_concurrency": 1, "canary_count": 1, "reboot_policy": "manual", "stop_on_failure": true,
	})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), patchwire.BlockedReasonUnsupportedOS) {
		t.Fatalf("platform mismatch campaign = %d: %s", rec.Code, rec.Body.String())
	}

	// Ready capability succeeds and the fleet view reports the eligible endpoint.
	ready := managedTestCapability("debian", "apt")
	checkinPatchCapability(t, srv, token, true, &ready)
	rec = postFromActions(t, srv, map[string]any{
		"action_ids": []string{plan[0].ActionID}, "name": "ready campaign",
		"window_start":    time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
		"window_end":      time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		"max_concurrency": 1, "canary_count": 1, "reboot_policy": "manual", "stop_on_failure": true,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("ready campaign = %d: %s", rec.Code, rec.Body.String())
	}
	var status struct {
		Participating int            `json:"participating_endpoints"`
		OptedIn       int            `json:"opted_in_endpoints"`
		Blocked       map[string]int `json:"blocked_endpoints"`
	}
	dashGet(t, srv.Handler(), "/api/patch/status", &status)
	if status.Participating != 1 || status.OptedIn != 1 || len(status.Blocked) != 0 {
		t.Fatalf("ready status = %+v", status)
	}
	_ = agentID
}

func TestCapabilityDowngradeAfterCampaignFailsClosedAtClaim(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "changedcap01")
	markManaged(t, srv, token)
	base := time.Now().UTC().Add(-time.Hour)
	postFixReport(t, srv, token, fixReport("SCAN-CAP-DOWN", "changedcap01", base, []model.Finding{
		packageFinding("changedcap01", "openssl", "1.0", "2.0", "CVE-2026-1103", "high"),
	}, map[string]model.ScopeCompleteness{"packages": {Complete: true}}))
	plan := attemptPlanItems(t, srv)
	rec := postFromActions(t, srv, map[string]any{
		"action_ids": []string{plan[0].ActionID}, "name": "capability downgrade",
		"window_start":    time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
		"window_end":      time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		"max_concurrency": 1, "canary_count": 1, "reboot_policy": "manual", "stop_on_failure": true,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("campaign = %d: %s", rec.Code, rec.Body.String())
	}
	// Capability becomes stale/blocked while the task is queued. The server
	// must recheck the stored capability at claim/sweep and fail closed.
	downgraded := managedTestCapability("debian", "apt")
	downgraded.Ready = false
	downgraded.BlockedReason = patchwire.BlockedReasonStaleSource
	downgraded.SourceReachability = patchwire.BlockedCheck(patchwire.BlockedReasonStaleSource, time.Now().UTC())
	checkinPatchCapability(t, srv, token, true, &downgraded)

	task := claimAgentTask(t, srv, token)
	if task.ID != "" && task.Patch != nil {
		t.Fatalf("downgraded endpoint received patch task: %+v", task)
	}
	if _, err := srv.patchops.QueueDue(context.Background(), srv.opts.Now(), 4); err != nil {
		t.Fatal(err)
	}
	var out struct {
		Items []struct {
			State string `json:"state"`
			Note  string `json:"note"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations", &out)
	if len(out.Items) != 1 || out.Items[0].State != "failed" || !strings.Contains(out.Items[0].Note, patchwire.BlockedReasonStaleSource) {
		t.Fatalf("operation after capability downgrade = %+v", out.Items)
	}
}
