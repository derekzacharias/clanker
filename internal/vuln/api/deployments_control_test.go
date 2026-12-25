package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
)

func deploymentControlPlan(expires time.Time) string {
	return fmt.Sprintf(`{"deployment_manifest_id":"PVW-CONTROL","deployment_manifest_digest":"sha256:%s","deployment_manifest_expires_at":%q}`,
		strings.Repeat("a", 64), expires.UTC().Format(time.RFC3339))
}

func deploymentControlOp(t *testing.T, srv *Server, agentID, host, asset, label string, expires time.Time) patchops.Operation {
	t.Helper()
	op, err := srv.patchops.RequestOperation(context.Background(), patchops.OperationRequest{
		ActionID: label, ActionKey: "key-" + label, ActionLabel: "Upgrade pkg on " + asset,
		Asset: asset, AgentID: agentID, Platform: "debian", Kind: patchwire.KindPackageUpgrade, Manager: "apt",
		PackageName: "pkg", InstalledVersion: "1.0", TargetVersion: "2.0",
		PlanJSON: deploymentControlPlan(expires), RequestedBy: "admin",
	})
	if err != nil {
		t.Fatalf("request operation %s: %v", label, err)
	}
	return op
}

func deploymentControlCampaign(t *testing.T, srv *Server, name string, opIDs []string, start, end time.Time, maxConcurrency, canary int) patchops.Campaign {
	t.Helper()
	c, err := srv.patchops.CreateCampaign(context.Background(), patchops.CampaignRequest{
		Name: name, OperationIDs: opIDs, WindowStart: start.UTC().Format(time.RFC3339),
		WindowEnd: end.UTC().Format(time.RFC3339), MaxConcurrency: maxConcurrency, CanaryCount: canary,
		RebootPolicy: "manual", StopOnFailure: true, CreatedBy: "admin", AllowManifestBound: true,
	})
	if err != nil {
		t.Fatalf("create campaign %s: %v", name, err)
	}
	return c
}

func deploymentControlCampaignPost(t *testing.T, srv *Server, cookie *http.Cookie, id, action string, wantStatus int) patchops.Campaign {
	t.Helper()
	var out struct {
		Campaign patchops.Campaign `json:"campaign"`
	}
	rec := endpointTestHTTP(t, srv.Handler(), "POST", "/api/patch/campaigns/"+id+"/"+action, "", cookie, &out)
	if rec.Code != wantStatus {
		t.Fatalf("campaign %s %s = %d: %s", id, action, rec.Code, rec.Body.String())
	}
	return out.Campaign
}

func deploymentControlClaim(t *testing.T, srv *Server, token string) claimedTask {
	t.Helper()
	task := claimAgentTask(t, srv, token)
	if task.ID == "" {
		t.Fatalf("expected claimable task but got none")
	}
	return task
}

func deploymentControlResult(t *testing.T, srv *Server, token, taskID string, attempt int, result patchwire.Result) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"task_id": taskID, "attempt": attempt, "result": result})
	rec := request(t, srv.Handler(), "POST", "/api/agents/patch-result", string(body), agentHeaders(token))
	if rec.Code != http.StatusOK {
		t.Fatalf("patch-result = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestDeploymentCampaignPauseResumeCancelInFlightAndRetrySubset(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	ctx := context.Background()
	now := clk.Now().UTC()
	expires := now.Add(4 * time.Hour)

	agents := make([]string, 4)
	tokens := make([]string, 4)
	hosts := make([]string, 4)
	for i := 0; i < 4; i++ {
		host := fmt.Sprintf("control-host-%d", i)
		id, tok := enrollAgent(t, srv, host)
		deploymentCheckin(t, srv, id, "debian", "apt", true, true)
		agents[i], tokens[i], hosts[i] = id, tok, host
	}
	ops := make([]patchops.Operation, 4)
	for i := 0; i < 4; i++ {
		ops[i] = deploymentControlOp(t, srv, agents[i], hosts[i], hosts[i], fmt.Sprintf("ACT-CONTROL-%d", i), expires)
	}
	opIDs := []string{ops[0].ID, ops[1].ID, ops[2].ID, ops[3].ID}
	camp := deploymentControlCampaign(t, srv, "PW25 control alpha", opIDs, now.Add(-time.Minute), now.Add(time.Hour), 1, 1)

	// Queue the canary batch, then pause before any endpoint claims it.
	queued, err := srv.patchops.QueueDue(ctx, now, 4)
	if err != nil || len(queued) != 1 {
		t.Fatalf("initial queue = %d err=%v", len(queued), err)
	}
	oldTaskID := queued[0].Task.ID
	paused := deploymentControlCampaignPost(t, srv, admin, camp.ID, "pause", http.StatusOK)
	if paused.State != patchops.CampaignPaused || paused.RunningOperations != 0 || paused.PendingOperations != 4 || paused.TotalOperations != 4 {
		t.Fatalf("paused campaign = %+v", paused)
	}
	if got := deploymentOpFull(t, srv, ops[0].ID); got.State != patchops.StateApproved || got.TaskID != "" {
		t.Fatalf("paused queued operation = %+v", got)
	}
	var oldTaskStatus string
	if err := srv.store.DB().QueryRow(`SELECT status FROM agent_tasks WHERE id = ?`, oldTaskID).Scan(&oldTaskStatus); err != nil {
		t.Fatal(err)
	}
	if oldTaskStatus != "failed" {
		t.Fatalf("paused queued task status = %s", oldTaskStatus)
	}

	// Resume inside the original window: a fresh claimable task is created.
	resumed := deploymentControlCampaignPost(t, srv, admin, camp.ID, "resume", http.StatusOK)
	if resumed.State != patchops.CampaignDeploying && resumed.State != patchops.CampaignApproved {
		t.Fatalf("resumed campaign state = %s", resumed.State)
	}
	task1 := deploymentControlClaim(t, srv, tokens[0])
	if got := deploymentOpFull(t, srv, ops[0].ID); got.State != patchops.StateRunning {
		t.Fatalf("claimed canary state = %s", got.State)
	}

	// Pause while the native installer is in flight; it must stay running and its result must land.
	paused = deploymentControlCampaignPost(t, srv, admin, camp.ID, "pause", http.StatusOK)
	if paused.State != patchops.CampaignPaused || paused.RunningOperations != 1 || !strings.Contains(paused.Note, "running installer") {
		t.Fatalf("paused in-flight campaign = %+v", paused)
	}
	if got := deploymentOpFull(t, srv, ops[0].ID); got.State != patchops.StateRunning {
		t.Fatalf("in-flight operation changed on pause: %s", got.State)
	}
	deploymentControlResult(t, srv, tokens[0], task1.ID, task1.Attempt, patchwire.Result{
		OperationID: ops[0].ID, AttemptID: ops[0].AttemptID, Status: "done", Stage: "verify", Healthy: true,
		BeforeVersion: "1.0", AfterVersion: "2.0",
	})
	got0 := deploymentOpFull(t, srv, ops[0].ID)
	if got0.State != patchops.StateVerificationPending && got0.State != patchops.StateApplied {
		t.Fatalf("completed in-flight state = %s", got0.State)
	}
	if got0.Result == nil || got0.Result.AfterVersion != "2.0" {
		t.Fatalf("completed in-flight result = %+v", got0.Result)
	}
	// Simulate the independent post-install verification receipt closing the canary attempt.
	if _, err := srv.store.DB().Exec(`UPDATE patch_operations SET state = ? WHERE id = ?`, patchops.StateVerified, ops[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.DB().Exec(`UPDATE patch_attempts SET state = ? WHERE operation_id = ?`, patchops.StateVerified, ops[0].ID); err != nil {
		t.Fatal(err)
	}

	// While paused, the next batch must not start.
	if q, err := srv.patchops.QueueDue(ctx, now, 4); err != nil || len(q) != 0 {
		t.Fatalf("queue while paused = %d err=%v", len(q), err)
	}
	if got := deploymentOpFull(t, srv, ops[1].ID); got.State != patchops.StateApproved {
		t.Fatalf("batch 2 started while paused: %s", got.State)
	}
	// Resume inside the window: batch 2 starts.
	deploymentControlCampaignPost(t, srv, admin, camp.ID, "resume", http.StatusOK)
	if got := deploymentOpFull(t, srv, ops[1].ID); got.State != patchops.StateQueued && got.State != patchops.StateApproved {
		// Resume handler queues immediately; queued is expected.
		t.Fatalf("batch 2 after resume = %s", got.State)
	}
	task2 := deploymentControlClaim(t, srv, tokens[1])
	deploymentControlResult(t, srv, tokens[1], task2.ID, task2.Attempt, patchwire.Result{
		OperationID: ops[1].ID, AttemptID: ops[1].AttemptID, Status: "failed", Healthy: false, Stage: "install",
		BeforeVersion: "1.0", Note: "simulated installer failure",
	})
	// QueueDue stops later batches after the failed batch and leaves the confirmed canary intact.
	if _, err := srv.patchops.QueueDue(ctx, now, 4); err != nil {
		t.Fatal(err)
	}
	stopped, err := srv.patchops.GetCampaign(ctx, camp.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stopped.State != patchops.CampaignStopped || stopped.VerifiedOperations != 1 || stopped.FailedOperations != 1 ||
		stopped.TotalOperations != 4 || stopped.RunningOperations != 0 {
		t.Fatalf("stopped campaign stats = %+v", stopped)
	}
	if got := deploymentOpFull(t, srv, ops[0].ID); got.State != patchops.StateVerified {
		t.Fatalf("successful canary changed: %s", got.State)
	}
	if got := deploymentOpFull(t, srv, ops[1].ID); got.State != patchops.StateFailed {
		t.Fatalf("failed operation = %s", got.State)
	}
	for _, idx := range []int{2, 3} {
		if got := deploymentOpFull(t, srv, ops[idx].ID); got.State != patchops.StateCanceled {
			t.Fatalf("later operation %d = %s", idx, got.State)
		}
	}

	// Retry only the failed operation with a fresh independent approval window.
	retryBody := fmt.Sprintf(`{"window_start":%q,"window_end":%q,"reboot_policy":"manual","reason":"retry only failed host"}`,
		now.Add(10*time.Minute).Format(time.RFC3339), now.Add(40*time.Minute).Format(time.RFC3339))
	retryRec := request(t, srv.Handler(), "POST", "/api/patch/operations/"+ops[1].ID+"/retry", retryBody,
		map[string]string{"Origin": "http://example.com", "Cookie": admin.Name + "=" + admin.Value})
	if retryRec.Code != http.StatusOK {
		t.Fatalf("retry failed subset = %d: %s", retryRec.Code, retryRec.Body.String())
	}
	var retried struct {
		Operation patchops.Operation `json:"operation"`
	}
	if err := json.Unmarshal(retryRec.Body.Bytes(), &retried); err != nil {
		t.Fatal(err)
	}
	if retried.Operation.AttemptNo != 2 || retried.Operation.State != patchops.StateApproved ||
		retried.Operation.WindowStart == nil || !retried.Operation.WindowStart.Equal(now.Add(10*time.Minute)) ||
		!strings.Contains(retried.Operation.Note, "retry only failed host") {
		t.Fatalf("retried operation = %+v", retried.Operation)
	}
	if got := deploymentOpFull(t, srv, ops[0].ID); got.State != patchops.StateVerified || got.AttemptNo != 1 {
		t.Fatalf("successful device touched by retry: %+v", got)
	}
	if got := deploymentOpFull(t, srv, ops[2].ID); got.State != patchops.StateCanceled || got.AttemptNo != 1 {
		t.Fatalf("canceled later operation touched by retry: %+v", got)
	}

	// Cancel while an installer is in flight: queued/approved work is canceled, running can finish.
	agentsD := make([]string, 2)
	tokensD := make([]string, 2)
	opsD := make([]patchops.Operation, 2)
	for i := 0; i < 2; i++ {
		host := fmt.Sprintf("control-cancel-%d", i)
		id, tok := enrollAgent(t, srv, host)
		deploymentCheckin(t, srv, id, "debian", "apt", true, true)
		agentsD[i], tokensD[i] = id, tok
		opsD[i] = deploymentControlOp(t, srv, id, host, host, fmt.Sprintf("ACT-CANCEL-%d", i), expires)
	}
	campD := deploymentControlCampaign(t, srv, "PW25 cancel in flight", []string{opsD[0].ID, opsD[1].ID},
		now.Add(-time.Minute), now.Add(time.Hour), 1, 0)
	if q, err := srv.patchops.QueueDue(ctx, now, 4); err != nil || len(q) == 0 {
		t.Fatalf("cancel campaign queue = %d err=%v", len(q), err)
	}
	taskD := deploymentControlClaim(t, srv, tokensD[0])
	canceled := deploymentControlCampaignPost(t, srv, admin, campD.ID, "cancel", http.StatusOK)
	if canceled.State != patchops.CampaignCanceled || canceled.RunningOperations != 1 || !strings.Contains(canceled.Note, "running installer") {
		t.Fatalf("canceled campaign = %+v", canceled)
	}
	if got := deploymentOpFull(t, srv, opsD[0].ID); got.State != patchops.StateRunning {
		t.Fatalf("running canceled operation = %s", got.State)
	}
	if got := deploymentOpFull(t, srv, opsD[1].ID); got.State != patchops.StateCanceled {
		t.Fatalf("pending canceled operation = %s", got.State)
	}
	deploymentControlResult(t, srv, tokensD[0], taskD.ID, taskD.Attempt, patchwire.Result{
		OperationID: opsD[0].ID, AttemptID: opsD[0].AttemptID, Status: "done", Healthy: true,
		BeforeVersion: "1.0", AfterVersion: "2.0", RestartPending: true,
	})
	afterCancel := deploymentOpFull(t, srv, opsD[0].ID)
	if afterCancel.State != patchops.StateRebootRequired || afterCancel.Result == nil || !afterCancel.Result.RestartPending {
		t.Fatalf("in-flight canceled result = %+v", afterCancel)
	}
	afterCampD, _ := srv.patchops.GetCampaign(ctx, campD.ID)
	if afterCampD.State != patchops.CampaignCanceled || afterCampD.RebootRequiredOperations != 1 {
		t.Fatalf("cancel campaign after result = %+v", afterCampD)
	}

	// Paused campaign cannot resume after its authorization window ends.
	opC := deploymentControlOp(t, srv, agents[2], hosts[2], "control-expired", "ACT-EXPIRE", expires)
	campC := deploymentControlCampaign(t, srv, "PW25 resume expired", []string{opC.ID}, now, now.Add(5*time.Minute), 1, 0)
	deploymentControlCampaignPost(t, srv, admin, campC.ID, "pause", http.StatusOK)
	clk.Advance(10 * time.Minute)
	expiredRec := endpointTestHTTP(t, srv.Handler(), "POST", "/api/patch/campaigns/"+campC.ID+"/resume", "", admin, nil)
	if expiredRec.Code != http.StatusConflict || !strings.Contains(expiredRec.Body.String(), "campaign_window_expired") {
		t.Fatalf("resume expired = %d: %s", expiredRec.Code, expiredRec.Body.String())
	}
	staleC, _ := srv.patchops.GetCampaign(ctx, campC.ID)
	if staleC.State != patchops.CampaignPaused {
		t.Fatalf("expired paused campaign state changed: %s", staleC.State)
	}

	// Missed window transitions to stopped/history when the scheduler sweeps.
	now2 := clk.Now().UTC()
	opE := deploymentControlOp(t, srv, agents[3], hosts[3], "control-missed", "ACT-MISSED", now2.Add(4*time.Hour))
	campE := deploymentControlCampaign(t, srv, "PW25 missed window", []string{opE.ID}, now2, now2.Add(2*time.Minute), 1, 0)
	clk.Advance(3 * time.Minute)
	if _, err := srv.patchops.QueueDue(ctx, clk.Now(), 4); err != nil {
		t.Fatal(err)
	}
	missedCamp, _ := srv.patchops.GetCampaign(ctx, campE.ID)
	if missedCamp.State != patchops.CampaignStopped || !strings.Contains(missedCamp.Note, "maintenance window expired") {
		t.Fatalf("missed campaign = %+v", missedCamp)
	}
	if got := deploymentOpFull(t, srv, opE.ID); got.State != patchops.StateMissedWindow {
		t.Fatalf("missed window operation = %s", got.State)
	}

	// Scoped list filters and true server totals agree with campaign states.
	now3 := clk.Now().UTC()
	opS := deploymentControlOp(t, srv, agents[3], hosts[3], "control-scheduled", "ACT-SCHED", now3.Add(5*time.Hour))
	campS := deploymentControlCampaign(t, srv, "PW25 scheduled", []string{opS.ID}, now3.Add(2*time.Hour), now3.Add(3*time.Hour), 1, 1)
	var scheduled struct {
		Items       []patchops.Campaign `json:"items"`
		Total       int                 `json:"total"`
		ScopeCounts map[string]int      `json:"scope_counts"`
	}
	endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/campaigns?scope=scheduled&q=PW25", "", admin, &scheduled)
	if scheduled.Total != 1 || len(scheduled.Items) != 1 || scheduled.Items[0].ID != campS.ID {
		t.Fatalf("scheduled list = %+v", scheduled)
	}
	if scheduled.ScopeCounts["scheduled"] != 1 || scheduled.ScopeCounts["history"] != 3 || scheduled.ScopeCounts["active"] != 1 {
		// history: stopped A, canceled D, stopped E; active: paused expired C.
		t.Fatalf("scope counts = %+v", scheduled.ScopeCounts)
	}
	if scheduled.Items[0].NextEventAt == nil || !scheduled.Items[0].NextEventAt.Equal(now3.Add(2*time.Hour)) {
		t.Fatalf("scheduled next event = %+v", scheduled.Items[0].NextEventAt)
	}
	var history struct {
		Total       int            `json:"total"`
		StateCounts map[string]int `json:"state_counts"`
		ScopeCounts map[string]int `json:"scope_counts"`
	}
	endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/campaigns?scope=history&q=PW25", "", admin, &history)
	if history.Total != 3 || history.StateCounts[patchops.CampaignStopped] != 2 || history.StateCounts[patchops.CampaignCanceled] != 1 {
		t.Fatalf("history list = %+v", history)
	}
	var active struct {
		Total int `json:"total"`
	}
	endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/campaigns?scope=active&q=PW25", "", admin, &active)
	if active.Total != 1 {
		t.Fatalf("active list total = %d", active.Total)
	}
	badScope := endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/campaigns?scope=nonsense", "", admin, nil)
	if badScope.Code != http.StatusBadRequest || !strings.Contains(badScope.Body.String(), "invalid_scope") {
		t.Fatalf("bad scope = %d: %s", badScope.Code, badScope.Body.String())
	}
}

func deploymentOpFull(t *testing.T, srv *Server, id string) patchops.Operation {
	t.Helper()
	op, err := srv.patchops.GetOperation(context.Background(), id)
	if err != nil {
		t.Fatalf("get operation %s: %v", id, err)
	}
	return op
}
