package api

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/report"
)

func reportMarshal(rep model.Report) ([]byte, error) { return report.MarshalJSON(rep) }

func managedPatchServer(t *testing.T, enabled bool) *Server {
	t.Helper()
	srv, err := New(Options{
		DisableBackgroundJobs:       true,
		CachePath:                   filepath.Join(t.TempDir(), "intel.db"),
		ToolVersion:                 "test",
		Token:                       "dash-token",
		EnableManagedPatchExecution: enabled,
		PatchMaxConcurrency:         4,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	return srv
}

// managedTestCapability builds a fully ready capability document for the
// standard Debian/apt test endpoints. Individual capability tests construct
// blocked or incompatible variants explicitly.
func managedTestCapability(platform, manager string) patchwire.PatchCapability {
	now := time.Now().UTC()
	identity := patchwire.ServiceSystemdSystem
	if platform == "windows" {
		identity = patchwire.ServiceWindowsSystemTask
	}
	return patchwire.PatchCapability{
		ProtocolVersion:     patchwire.CapabilityProtocolVersion,
		ServiceIdentity:     identity,
		Elevated:            true,
		Platform:            platform,
		Adapter:             manager,
		AdapterVersion:      "1",
		Service:             patchwire.OKCheck(now),
		Privilege:           patchwire.OKCheck(now),
		AdapterCheck:        patchwire.OKCheck(now),
		SourceReachability:  patchwire.OKCheck(now),
		UpdateDataFreshness: patchwire.OKCheck(now),
		Ready:               true,
		ObservedAt:          now,
	}
}

func markManaged(t *testing.T, srv *Server, token string) {
	t.Helper()
	cap := managedTestCapability("debian", "apt")
	raw, _ := json.Marshal(map[string]any{
		"state": "idle", "percent": 100, "message": "watching",
		"managed_patching": true, "patch_capability": cap,
	})
	rec := request(t, srv.Handler(), "POST", "/api/agents/checkin", string(raw), agentHeaders(token))
	if rec.Code != 204 {
		t.Fatalf("managed checkin = %d: %s", rec.Code, rec.Body.String())
	}
}

type claimedTask struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	Attempt int    `json:"attempts"`
	Patch   *struct {
		ID              string `json:"id"`
		AttemptID       string `json:"attempt_id"`
		Manager         string `json:"manager"`
		PackageName     string `json:"package_name"`
		Target          string `json:"target_version"`
		KB              string `json:"kb,omitempty"`
		PreviousVersion string `json:"previous_version,omitempty"`
		Rollback        bool   `json:"rollback,omitempty"`
	} `json:"patch"`
}

func claimAgentTask(t *testing.T, srv *Server, token string) claimedTask {
	t.Helper()
	rec := request(t, srv.Handler(), "POST", "/api/agents/tasks/claim?wait=0", "", agentHeaders(token))
	if rec.Code == http.StatusNoContent {
		return claimedTask{}
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("claim = %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Task claimedTask `json:"task"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Task
}

func uploadTaskReport(t *testing.T, srv *Server, token, taskID string, attempt int, rep model.Report) {
	t.Helper()
	payload, err := reportMarshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	h := agentHeaders(token)
	h["X-Guard-Task"] = taskID
	h["X-Guard-Attempt"] = "1"
	if attempt != 1 {
		h["X-Guard-Attempt"] = "1"
	}
	rec := request(t, srv.Handler(), "POST", "/api/agents/report", string(payload), h)
	if rec.Code != 200 {
		t.Fatalf("task report = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestManagedExecutionDisabledByDefault(t *testing.T) {
	srv := fleetServer(t)
	var status struct {
		Enabled bool   `json:"enabled"`
		Reason  string `json:"reason"`
	}
	dashGet(t, srv.Handler(), "/api/patch/status", &status)
	if status.Enabled || !strings.Contains(status.Reason, "disabled by default") {
		t.Fatalf("status = %+v", status)
	}
	rec := request(t, srv.Handler(), "POST", "/api/fix-verify/actions/ACT-x/operations", `{}`, dash())
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "managed_execution_disabled") {
		t.Fatalf("disabled request = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestManagedExecutionRequiresEndpointParticipation(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "web01")
	now := time.Now().UTC().Add(-time.Hour)
	postFixReport(t, srv, token, fixReport("SCAN-MP-OPTIN", "web01", now, []model.Finding{
		packageFinding("web01", "openssl", "3.0.11-1ubuntu3.1", "3.0.13-1ubuntu3.9", "CVE-2026-3001", "high"),
	}, map[string]model.ScopeCompleteness{"packages": {Complete: true}}))
	var plan struct {
		Items []struct {
			ActionID string `json:"action_id"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/plan", &plan)
	if len(plan.Items) != 1 {
		t.Fatalf("plan = %+v", plan)
	}
	rec := request(t, srv.Handler(), "POST", "/api/fix-verify/actions/"+plan.Items[0].ActionID+"/operations", `{}`, dash())
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "endpoint_not_opted_in") {
		t.Fatalf("not opted in request = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestManagedPatchFullFlowApprovalExecutionAndVerification(t *testing.T) {
	srv := managedPatchServer(t, true)
	agentID, token := enrollAgent(t, srv, "web01")
	markManaged(t, srv, token)
	base := time.Now().UTC().Add(-time.Hour)
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	postFixReport(t, srv, token, fixReport("SCAN-MP-1", "web01", base, []model.Finding{
		packageFinding("web01", "openssl", "3.0.11-1ubuntu3.1", "3.0.13-1ubuntu3.9", "CVE-2026-3002", "high"),
	}, scopes))
	var plan struct {
		Items []struct {
			ActionID string `json:"action_id"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/plan", &plan)
	if len(plan.Items) != 1 {
		t.Fatalf("plan = %+v", plan)
	}
	actionID := plan.Items[0].ActionID

	// Request only: nothing may execute before administrator approval.
	req := request(t, srv.Handler(), "POST", "/api/fix-verify/actions/"+actionID+"/operations", `{}`, dash())
	if req.Code != http.StatusCreated {
		t.Fatalf("request operation = %d: %s", req.Code, req.Body.String())
	}
	var requested struct {
		Operation struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"operation"`
	}
	_ = json.Unmarshal(req.Body.Bytes(), &requested)
	if requested.Operation.State != "awaiting_approval" {
		t.Fatalf("requested = %+v", requested.Operation)
	}
	if task := claimAgentTask(t, srv, token); task.ID != "" {
		t.Fatalf("unapproved operation queued a task: %+v", task)
	}

	// Approval with maintenance window queues exactly one patch task.
	start := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	end := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	appr := request(t, srv.Handler(), "POST", "/api/patch/operations/"+requested.Operation.ID+"/approve",
		`{"window_start":"`+start+`","window_end":"`+end+`","reboot_policy":"manual"}`, dash())
	if appr.Code != http.StatusOK {
		t.Fatalf("approve = %d: %s", appr.Code, appr.Body.String())
	}
	var approved struct {
		Operation struct {
			State       string `json:"state"`
			AllowReboot bool   `json:"allow_reboot"`
		} `json:"operation"`
	}
	_ = json.Unmarshal(appr.Body.Bytes(), &approved)
	if approved.Operation.State != "queued" || approved.Operation.AllowReboot {
		t.Fatalf("approved = %+v", approved.Operation)
	}
	task := claimAgentTask(t, srv, token)
	if task.ID == "" || task.Kind != "patch" || task.Patch == nil {
		t.Fatalf("claimed patch task = %+v", task)
	}
	if task.Patch.PackageName != "openssl" || task.Patch.Target != "3.0.13-1ubuntu3.9" || task.Patch.Manager != "apt" {
		t.Fatalf("patch payload = %+v", task.Patch)
	}
	// One pending task invariant: a second claim gets nothing.
	if extra := claimAgentTask(t, srv, token); extra.ID != "" {
		t.Fatalf("duplicate task claimed: %+v", extra)
	}

	// Stale attempt is refused without touching the operation.
	stale := request(t, srv.Handler(), "POST", "/api/agents/patch-result",
		`{"task_id":"`+task.ID+`","attempt":99,"result":{"operation_id":"`+task.Patch.ID+`","status":"done","healthy":true,"after_version":"3.0.13-1ubuntu3.9"}}`,
		agentHeaders(token))
	if stale.Code != http.StatusConflict {
		t.Fatalf("stale attempt = %d: %s", stale.Code, stale.Body.String())
	}
	okBody, _ := json.Marshal(map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{
			"operation_id": task.Patch.ID, "status": "done", "healthy": true,
			"before_version": "3.0.11-1ubuntu3.1", "after_version": "3.0.13-1ubuntu3.9",
			"note": "update installed and verified",
		},
	})
	res := request(t, srv.Handler(), "POST", "/api/agents/patch-result", string(okBody), agentHeaders(token))
	if res.Code != http.StatusOK {
		t.Fatalf("patch result = %d: %s", res.Code, res.Body.String())
	}
	// Duplicate delivery of the same attempt is idempotent.
	dup := request(t, srv.Handler(), "POST", "/api/agents/patch-result", string(okBody), agentHeaders(token))
	if dup.Code != http.StatusOK || !strings.Contains(dup.Body.String(), `"duplicate":true`) {
		t.Fatalf("duplicate result = %d: %s", dup.Code, dup.Body.String())
	}
	var opResp struct {
		Operation struct {
			ID         string `json:"id"`
			State      string `json:"state"`
			AgentID    string `json:"agent_id"`
			ScanTaskID string `json:"scan_task_id"`
		} `json:"operation"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations/"+requested.Operation.ID, &opResp)
	if opResp.Operation.State != "verification_pending" || opResp.Operation.ScanTaskID == "" || opResp.Operation.AgentID != agentID {
		t.Fatalf("operation after install = %+v", opResp.Operation)
	}
	// Verification scan task was queued automatically; claim and upload a complete
	// assessment with no findings.
	scanTask := claimAgentTask(t, srv, token)
	if scanTask.ID == "" || scanTask.Kind != "scan" {
		t.Fatalf("verification scan task = %+v", scanTask)
	}
	second := fixReport("SCAN-MP-2", "web01", time.Now().UTC(), []model.Finding{
		packageFinding("web01", "curl", "8.0", "8.1", "CVE-2026-9999", "low"),
	}, scopes)
	uploadTaskReport(t, srv, token, scanTask.ID, scanTask.Attempt, second)

	// The report settles both the remediation receipt and the managed operation.
	var final struct {
		Operation struct {
			State string `json:"state"`
		} `json:"operation"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations/"+requested.Operation.ID, &final)
	if final.Operation.State != "verified" {
		t.Fatalf("operation final state = %s, want verified", final.Operation.State)
	}
	var receipts struct {
		Items []struct {
			Outcome              string `json:"outcome"`
			VerificationReportID string `json:"verification_report_id"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts?asset=web01", &receipts)
	if len(receipts.Items) != 1 || receipts.Items[0].Outcome != "verified" || receipts.Items[0].VerificationReportID != "SCAN-MP-2" {
		t.Fatalf("receipts = %+v", receipts.Items)
	}
}

func TestManagedCampaignCanaryStopsOnFailedHealth(t *testing.T) {
	srv := managedPatchServer(t, true)
	tokens := map[string]string{}
	actions := map[string]string{}
	for _, host := range []string{"web01", "web02"} {
		_, token := enrollAgent(t, srv, host)
		markManaged(t, srv, token)
		tokens[host] = token
		postFixReport(t, srv, token, fixReport("SCAN-CAMP-"+host, host, time.Now().UTC().Add(-time.Hour), []model.Finding{
			packageFinding(host, "openssl", "3.0.11-1ubuntu3.1", "3.0.13-1ubuntu3.9", "CVE-2026-3100", "high"),
		}, map[string]model.ScopeCompleteness{"packages": {Complete: true}}))
		ops, err := srv.patchops.ListOperations(t.Context(), host, 1)
		_ = ops
		_ = err
	}
	var plan struct {
		Items []struct {
			ActionID string `json:"action_id"`
			Asset    string `json:"asset"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/plan", &plan)
	if len(plan.Items) != 2 {
		t.Fatalf("plan = %+v", plan)
	}
	var opIDs []string
	for _, it := range plan.Items {
		actions[it.Asset] = it.ActionID
		rec := request(t, srv.Handler(), "POST", "/api/fix-verify/actions/"+it.ActionID+"/operations", `{}`, dash())
		if rec.Code != http.StatusCreated {
			t.Fatalf("request %s = %d: %s", it.Asset, rec.Code, rec.Body.String())
		}
		var out struct {
			Operation struct {
				ID string `json:"id"`
			} `json:"operation"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		opIDs = append(opIDs, out.Operation.ID)
	}
	start := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	end := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	campBody, _ := json.Marshal(map[string]any{
		"name": "canary test", "operation_ids": opIDs,
		"window_start": start, "window_end": end,
		"max_concurrency": 1, "canary_count": 1, "reboot_policy": "manual", "stop_on_failure": true,
	})
	camp := request(t, srv.Handler(), "POST", "/api/patch/campaigns", string(campBody), dash())
	if camp.Code != http.StatusCreated {
		t.Fatalf("campaign create = %d: %s", camp.Code, camp.Body.String())
	}
	var created struct {
		Campaign struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"campaign"`
	}
	_ = json.Unmarshal(camp.Body.Bytes(), &created)
	// Exactly one canary task should be queued; the other operation waits.
	var opStates struct {
		Items []struct {
			ID    string `json:"id"`
			State string `json:"state"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations", &opStates)
	queued, approved := 0, 0
	for _, op := range opStates.Items {
		switch op.State {
		case "queued":
			queued++
		case "approved":
			approved++
		}
	}
	if queued != 1 || approved != 1 {
		t.Fatalf("canary initial states: queued=%d approved=%d items=%+v", queued, approved, opStates.Items)
	}
	// Fail the canary health check.
	task := claimAgentTask(t, srv, tokens["web01"])
	if task.ID == "" {
		t.Fatalf("no canary task for web01; tokens=%v", tokens)
	}
	failBody, _ := json.Marshal(map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{"operation_id": task.Patch.ID, "status": "done", "healthy": false,
			"note": "post-install health check failed"},
	})
	fr := request(t, srv.Handler(), "POST", "/api/agents/patch-result", string(failBody), agentHeaders(tokens["web01"]))
	if fr.Code != http.StatusOK {
		t.Fatalf("failed result = %d: %s", fr.Code, fr.Body.String())
	}
	var campAfter struct {
		Campaign struct {
			State string `json:"state"`
		} `json:"campaign"`
	}
	dashGet(t, srv.Handler(), "/api/patch/campaigns/"+created.Campaign.ID, &campAfter)
	if campAfter.Campaign.State != "stopped" {
		t.Fatalf("campaign state = %s, want stopped", campAfter.Campaign.State)
	}
	dashGet(t, srv.Handler(), "/api/patch/operations", &opStates)
	canceled := 0
	for _, op := range opStates.Items {
		if op.State == "canceled" {
			canceled++
		}
	}
	if canceled != 1 {
		t.Fatalf("later batch was not canceled: %+v", opStates.Items)
	}
}

func TestManagedApprovalRequiresFutureWindow(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "web01")
	markManaged(t, srv, token)
	postFixReport(t, srv, token, fixReport("SCAN-MP-WIN", "web01", time.Now().UTC().Add(-time.Hour), []model.Finding{
		packageFinding("web01", "openssl", "3.0.11-1ubuntu3.1", "3.0.13-1ubuntu3.9", "CVE-2026-3201", "high"),
	}, map[string]model.ScopeCompleteness{"packages": {Complete: true}}))
	var plan struct {
		Items []struct {
			ActionID string `json:"action_id"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/plan", &plan)
	req := request(t, srv.Handler(), "POST", "/api/fix-verify/actions/"+plan.Items[0].ActionID+"/operations", `{}`, dash())
	if req.Code != http.StatusCreated {
		t.Fatalf("request = %d: %s", req.Code, req.Body.String())
	}
	var out struct {
		Operation struct {
			ID string `json:"id"`
		} `json:"operation"`
	}
	_ = json.Unmarshal(req.Body.Bytes(), &out)

	// Past window is refused.
	pastStart := time.Now().UTC().Add(-2 * time.Hour).Format(time.RFC3339)
	pastEnd := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)
	bad := request(t, srv.Handler(), "POST", "/api/patch/operations/"+out.Operation.ID+"/approve",
		`{"window_start":"`+pastStart+`","window_end":"`+pastEnd+`"}`, dash())
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("past window = %d: %s", bad.Code, bad.Body.String())
	}
	// Future window is accepted but nothing is queued until it opens.
	start := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	end := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	good := request(t, srv.Handler(), "POST", "/api/patch/operations/"+out.Operation.ID+"/approve",
		`{"window_start":"`+start+`","window_end":"`+end+`"}`, dash())
	if good.Code != http.StatusOK {
		t.Fatalf("future approve = %d: %s", good.Code, good.Body.String())
	}
	var approved struct {
		Operation struct {
			State string `json:"state"`
		} `json:"operation"`
	}
	_ = json.Unmarshal(good.Body.Bytes(), &approved)
	if approved.Operation.State != "approved" {
		t.Fatalf("future window queued early: %+v", approved.Operation)
	}
	if task := claimAgentTask(t, srv, token); task.ID != "" {
		t.Fatalf("future window produced task: %+v", task)
	}
}

func TestManagedCancelRetryAndRollback(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "web01")
	markManaged(t, srv, token)
	postFixReport(t, srv, token, fixReport("SCAN-MP-RR", "web01", time.Now().UTC().Add(-time.Hour), []model.Finding{
		packageFinding("web01", "openssl", "3.0.11-1ubuntu3.1", "3.0.13-1ubuntu3.9", "CVE-2026-3301", "high"),
	}, map[string]model.ScopeCompleteness{"packages": {Complete: true}}))
	var plan struct {
		Items []struct {
			ActionID string `json:"action_id"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/plan", &plan)
	req := request(t, srv.Handler(), "POST", "/api/fix-verify/actions/"+plan.Items[0].ActionID+"/operations", `{}`, dash())
	var created struct {
		Operation struct {
			ID string `json:"id"`
		} `json:"operation"`
	}
	_ = json.Unmarshal(req.Body.Bytes(), &created)
	start := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	end := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	window := `{"window_start":"` + start + `","window_end":"` + end + `"}`
	if r := request(t, srv.Handler(), "POST", "/api/patch/operations/"+created.Operation.ID+"/approve", window, dash()); r.Code != 200 {
		t.Fatalf("approve = %d: %s", r.Code, r.Body.String())
	}
	// Queued operation can be cancelled; existing queued task becomes canceled/failed.
	if r := request(t, srv.Handler(), "POST", "/api/patch/operations/"+created.Operation.ID+"/cancel", `{}`, dash()); r.Code != 200 {
		t.Fatalf("cancel = %d: %s", r.Code, r.Body.String())
	}
	var canceled struct {
		Operation struct {
			State string `json:"state"`
		} `json:"operation"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations/"+created.Operation.ID, &canceled)
	if canceled.Operation.State != "canceled" {
		t.Fatalf("state after cancel = %s", canceled.Operation.State)
	}
	// Retry with a fresh window queues a new task.
	if r := request(t, srv.Handler(), "POST", "/api/patch/operations/"+created.Operation.ID+"/retry", window, dash()); r.Code != 200 {
		t.Fatalf("retry = %d: %s", r.Code, r.Body.String())
	}
	task := claimAgentTask(t, srv, token)
	if task.ID == "" || task.Kind != "patch" {
		t.Fatalf("retry task = %+v", task)
	}
	failBody, _ := json.Marshal(map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{"operation_id": task.Patch.ID, "status": "failed", "healthy": false, "note": "package repository unavailable"},
	})
	if r := request(t, srv.Handler(), "POST", "/api/agents/patch-result", string(failBody), agentHeaders(token)); r.Code != 200 {
		t.Fatalf("failed result = %d: %s", r.Code, r.Body.String())
	}
	var failed struct {
		Operation struct {
			State string `json:"state"`
		} `json:"operation"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations/"+created.Operation.ID, &failed)
	if failed.Operation.State != "failed" {
		t.Fatalf("state after failure = %s", failed.Operation.State)
	}
	// Retry again and finish successfully.
	if r := request(t, srv.Handler(), "POST", "/api/patch/operations/"+created.Operation.ID+"/retry", window, dash()); r.Code != 200 {
		t.Fatalf("second retry = %d: %s", r.Code, r.Body.String())
	}
	task = claimAgentTask(t, srv, token)
	if task.ID == "" {
		t.Fatal("no task after second retry")
	}
	okBody, _ := json.Marshal(map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{"operation_id": task.Patch.ID, "status": "done", "healthy": true,
			"before_version": "3.0.11", "after_version": "3.0.13", "note": "installed"},
	})
	if r := request(t, srv.Handler(), "POST", "/api/agents/patch-result", string(okBody), agentHeaders(token)); r.Code != 200 {
		t.Fatalf("success result = %d: %s", r.Code, r.Body.String())
	}
	// Rollback creates a controlled inverse operation with the recorded previous version and queues it.
	rb := request(t, srv.Handler(), "POST", "/api/patch/operations/"+created.Operation.ID+"/rollback", `{}`, dash())
	if rb.Code != http.StatusCreated {
		t.Fatalf("rollback = %d: %s", rb.Code, rb.Body.String())
	}
	var rollback struct {
		Operation struct {
			ID                  string `json:"id"`
			Kind                string `json:"kind"`
			State               string `json:"state"`
			PreviousVersion     string `json:"previous_version"`
			OriginalOperationID string `json:"original_operation_id"`
		} `json:"operation"`
	}
	_ = json.Unmarshal(rb.Body.Bytes(), &rollback)
	if rollback.Operation.Kind != "rollback" || rollback.Operation.PreviousVersion != "3.0.11" ||
		rollback.Operation.OriginalOperationID != created.Operation.ID ||
		(rollback.Operation.State != "approved" && rollback.Operation.State != "queued") {
		t.Fatalf("rollback operation = %+v", rollback.Operation)
	}
	// The patch-result handler queued an automatic verification scan for the
	// original successful operation, then the rollback task. Drain the scan first.
	scan := claimAgentTask(t, srv, token)
	// A queued scan blocks the patch task until it completes/fails; claim order is FIFO.
	if scan.ID == "" {
		t.Fatal("expected verification scan task")
	}
	// Cancel the verification scan task directly through the agent-complete API as failed to unblock the rollback task.
	failScan := request(t, srv.Handler(), "POST", "/api/agents/tasks/complete",
		`{"task_id":"`+scan.ID+`","attempt":`+itoa(scan.Attempt)+`,"status":"failed","note":"test drain"}`,
		agentHeaders(token))
	if failScan.Code != http.StatusNoContent && failScan.Code != http.StatusOK {
		// CompleteTaskAttempt reports failed without report; 204 expected.
		t.Fatalf("drain scan = %d: %s", failScan.Code, failScan.Body.String())
	}
	rollTask := claimAgentTask(t, srv, token)
	if rollTask.ID == "" || rollTask.Kind != "patch" || rollTask.Patch == nil || rollTask.Patch.Manager != "apt" ||
		rollTask.Patch.PreviousVersion != "3.0.11" {
		t.Fatalf("rollback task = %+v", rollTask)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestManagedCampaignFromActionsPolicyAndScope(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token1 := enrollAgent(t, srv, "web01")
	_, token2 := enrollAgent(t, srv, "web02")
	_, token3 := enrollAgent(t, srv, "web03")
	markManaged(t, srv, token1)
	markManaged(t, srv, token2)
	// web03 deliberately does not opt in.
	base := time.Now().UTC().Add(-time.Hour)
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	for i, pair := range []struct {
		host, token string
	}{{"web01", token1}, {"web02", token2}, {"web03", token3}} {
		postFixReport(t, srv, pair.token, fixReport("SCAN-CAMP-"+pair.host, pair.host, base, []model.Finding{
			packageFinding(pair.host, "openssl", "3.0.11-1ubuntu3.1", "3.0.13-1ubuntu3.9", "CVE-2026-400"+string(rune('1'+i)), "high"),
		}, scopes))
	}
	var allPlan struct {
		Items []struct {
			ActionID             string `json:"action_id"`
			Asset                string `json:"asset"`
			ManagedSupported     bool   `json:"managed_supported"`
			AgentManagedPatching bool   `json:"agent_managed_patching"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/plan", &allPlan)
	if len(allPlan.Items) != 3 {
		t.Fatalf("plan items = %+v", allPlan)
	}
	byAsset := map[string]string{}
	for _, it := range allPlan.Items {
		byAsset[it.Asset] = it.ActionID
		if !it.ManagedSupported {
			t.Fatalf("expected managed_supported for %s", it.Asset)
		}
		if it.Asset == "web03" && it.AgentManagedPatching {
			t.Fatalf("web03 must not report opted in")
		}
		if it.Asset != "web03" && !it.AgentManagedPatching {
			t.Fatalf("expected opted-in flag for %s", it.Asset)
		}
	}

	// Policy defaults are exposed on status and can be saved.
	var status struct {
		Enabled bool        `json:"enabled"`
		Policy  patchPolicy `json:"policy"`
	}
	dashGet(t, srv.Handler(), "/api/patch/status", &status)
	if !status.Enabled || status.Policy.WindowMinutes != 60 || status.Policy.MaxConcurrency != 1 || status.Policy.CanaryCount != 1 || status.Policy.RebootPolicy != "manual" {
		t.Fatalf("default policy = %+v", status.Policy)
	}
	rec := request(t, srv.Handler(), "PUT", "/api/patch/policy",
		`{"window_start_utc":"02:30","window_minutes":90,"max_concurrency":2,"canary_count":0,"reboot_policy":"defer"}`, dash())
	if rec.Code != http.StatusOK {
		t.Fatalf("put policy = %d: %s", rec.Code, rec.Body.String())
	}
	rec = request(t, srv.Handler(), "PUT", "/api/patch/policy",
		`{"window_start_utc":"25:00","window_minutes":90,"max_concurrency":2,"canary_count":0,"reboot_policy":"defer"}`, dash())
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid policy = %d: %s", rec.Code, rec.Body.String())
	}

	// Explicit selection of an ineligible endpoint fails closed without creating operations.
	start := time.Now().UTC().Add(time.Minute).Format(time.RFC3339)
	end := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	rec = request(t, srv.Handler(), "POST", "/api/patch/campaigns/from-actions",
		`{"action_ids":["`+byAsset["web03"]+`"],"name":"bad","window_start":"`+start+`","window_end":"`+end+`","max_concurrency":1,"canary_count":0,"reboot_policy":"manual"}`, dash())
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "endpoint_not_opted_in") {
		t.Fatalf("explicit ineligible = %d: %s", rec.Code, rec.Body.String())
	}
	var opsAfter struct {
		Items []any `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations", &opsAfter)
	if len(opsAfter.Items) != 0 {
		t.Fatalf("ineligible selection leaked operations: %+v", opsAfter.Items)
	}

	// Scope-based automation skips the non-opted-in endpoint and reports it.
	nowStart := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	nowEnd := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	rec = request(t, srv.Handler(), "POST", "/api/patch/campaigns/from-actions",
		`{"scope":{"readiness":"ready"},"name":"Scope campaign","window_start":"`+nowStart+`","window_end":"`+nowEnd+`","max_concurrency":1,"canary_count":1,"reboot_policy":"manual","stop_on_failure":true}`, dash())
	if rec.Code != http.StatusCreated {
		t.Fatalf("scope campaign = %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Campaign struct {
			ID    string `json:"id"`
			State string `json:"state"`
			Items []struct {
				OperationID string `json:"operation_id"`
				Batch       int    `json:"batch"`
			} `json:"items"`
		} `json:"campaign"`
		Created int            `json:"created"`
		Skipped map[string]int `json:"skipped"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Created != 2 || created.Skipped["endpoint_not_opted_in"] != 1 || len(created.Campaign.Items) != 2 {
		t.Fatalf("created = %+v", created)
	}
	// With max_concurrency=1, exactly one of the two opted-in agents receives a patch task.
	var got int
	for _, tok := range []string{token1, token2} {
		if task := claimAgentTask(t, srv, tok); task.ID != "" {
			if task.Kind != "patch" || task.Patch == nil {
				t.Fatalf("unexpected task = %+v", task)
			}
			got++
		}
	}
	if got != 1 {
		t.Fatalf("queued patch tasks = %d, want 1 with concurrency=1", got)
	}
}
