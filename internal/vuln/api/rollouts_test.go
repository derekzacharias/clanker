package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/patchpolicies"
	"github.com/bgdnvk/clanker/internal/vuln/updates"
)

func makeRolloutGroup(t *testing.T, srv *Server, admin *http.Cookie, name string, ids []string) string {
	t.Helper()
	raw := make([]string, 0, len(ids))
	for _, id := range ids {
		raw = append(raw, fmt.Sprintf("%q", id))
	}
	var group endpointGroupSummary
	rec := endpointTestHTTP(t, srv.Handler(), "POST", "/api/groups", fmt.Sprintf(`{"name":%q,"mode":"static","member_ids":[%s]}`, name, strings.Join(raw, ",")), admin, &group)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create group %s = %d: %s", name, rec.Code, rec.Body.String())
	}
	return group.ID
}

func applyRingUpdate(t *testing.T, srv *Server, clk *clock, host, agentID, reportID, revision string, at time.Time) {
	t.Helper()
	cand := dashCandidate("ring-pkg", revision, "high", []string{"Security Updates"}, []string{"CVE-2026-2800"}, "Ring package update")
	deploymentApplySnapshot(t, srv, host, agentID, reportID, at, deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, cand))
}

func markRolloutCampaignOperations(t *testing.T, srv *Server, campaignID, state string, skipIndex int) {
	t.Helper()
	page, err := srv.patchops.ListOperationsPage(context.Background(), patchops.OperationListFilter{CampaignID: campaignID, Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	for i, op := range page.Items {
		if i == skipIndex {
			continue
		}
		result := `{"status":"done","healthy":true,"before_version":"1.0","after_version":"2.0-1","note":"simulated fake-agent verification"}`
		if state == "failed" {
			result = `{"status":"failed","healthy":false,"note":"simulated health check failure"}`
		}
		if state == "reboot_required" {
			result = `{"status":"done","healthy":true,"before_version":"1.0","after_version":"2.0-1","note":"restart required","restart_required":true}`
		}
		if _, err := srv.store.DB().Exec(`UPDATE patch_operations SET state=?, result_json=?, updated_at=? WHERE id=?`,
			state, result, time.Now().UTC().Format(time.RFC3339), op.ID); err != nil {
			t.Fatal(err)
		}
	}
}

func patchopsOperationFilterForCampaign(id string) (f struct{ CampaignID string }) {
	f.CampaignID = id
	return
}

func rolloutByPolicy(t *testing.T, srv *Server, admin *http.Cookie, policyID string) []rolloutView {
	t.Helper()
	var out struct {
		Items []rolloutView `json:"items"`
	}
	rec := policyRequest(t, srv.Handler(), "GET", "/api/patch/rollouts", nil, admin, &out)
	if rec.Code != http.StatusOK {
		t.Fatalf("list rollouts = %d: %s", rec.Code, rec.Body.String())
	}
	res := []rolloutView{}
	for _, item := range out.Items {
		if item.PolicyID == policyID {
			res = append(res, item)
		}
	}
	return res
}

func TestRolloutRingsPilotPromotionPauseResumeWaitAndRevisionNewPilot(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	ctx := context.Background()
	h := srv.Handler()
	srv.opts.PatchVerifiedPlatforms = []string{"debian:apt"}
	at := clk.Now().Add(-10 * time.Minute)
	var hosts []string
	var agentIDs []string
	for _, host := range []string{"ring-host-1", "ring-host-2", "ring-host-3", "ring-host-4"} {
		id := deploymentEnroll(t, srv, host, "Ubuntu 24.04")
		deploymentCheckin(t, srv, id, "debian", "apt", true, true)
		applyRingUpdate(t, srv, clk, host, id, "RING-REP-"+host, "2.0-1", at)
		hosts = append(hosts, host)
		agentIDs = append(agentIDs, id)
	}
	pilot := makeRolloutGroup(t, srv, admin, "Ring Pilot", agentIDs[:2])
	early := makeRolloutGroup(t, srv, admin, "Ring Early", agentIDs[2:3])
	broad := makeRolloutGroup(t, srv, admin, "Ring Broad", agentIDs[3:4])
	cfg := policyConfigForGroup("all", patchpolicies.ApprovalAuto)
	cfg.GroupIDs = nil
	cfg.MaintenanceWindowMinutes = 180
	cfg.MissedWindowCutoffMinutes = 120
	cfg.Rings = []patchpolicies.RingStage{
		{Name: "Pilot", GroupIDs: []string{pilot}, WaitAfterMinutes: 0, MinVerified: 2, MinSuccessRate: 1},
		{Name: "Early", GroupIDs: []string{early}, WaitAfterMinutes: 10, MinVerified: 1, MinSuccessRate: 1},
		{Name: "Broad", GroupIDs: []string{broad}, WaitAfterMinutes: 20, MinVerified: 1, MinSuccessRate: 1},
	}
	var policy policyDetailResponse
	rec := policyRequest(t, h, "POST", "/api/policies", map[string]any{"name": "Ring Rollout Policy", "config": cfg}, admin, &policy)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create ring policy = %d: %s", rec.Code, rec.Body.String())
	}
	cat, _ := srv.updates.ListCatalog(ctx, updates.CatalogFilter{Query: "ring-pkg"})
	if len(cat.Items) != 1 {
		t.Fatalf("ring catalog = %+v", cat.Items)
	}
	ringCatalogID := cat.Items[0].ID
	approved := approvePolicy(t, srv, admin, policy.ID)
	advanceToNextOccurrence(t, clk, approved.Config)
	admin = signIn(t, h, "admin", testPassword)
	refreshPolicyEndpoints(t, srv, agentIDs)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	runs := rolloutByPolicy(t, srv, admin, policy.ID)
	if len(runs) != 1 {
		var dbg policyDetailResponse
		policyRequest(t, h, "GET", "/api/policies/"+policy.ID, nil, admin, &dbg)
		t.Fatalf("rollouts = %+v occurrences=%+v", runs, dbg.Occurrences)
	}
	run := runs[0]
	if run.State != patchpolicies.OccurrenceRingRunning || len(run.Stages) != 3 || (run.Stages[0].Status != "running" && run.Stages[0].Status != "held") ||
		run.Stages[0].AssignedEndpoints != 2 || run.Stages[1].AssignedEndpoints != 1 || len(run.Stages[0].CampaignIDs) != 1 ||
		len(run.Stages[1].CampaignIDs) != 0 || len(run.Stages[2].CampaignIDs) != 0 {
		t.Fatalf("pilot rollout = %+v", run)
	}
	pilotCampaign := run.Stages[0].CampaignIDs[0]
	if deploymentDBCount(t, srv, "patch_operations") != 2 {
		t.Fatalf("pilot ops = %d want 2", deploymentDBCount(t, srv, "patch_operations"))
	}

	// One pilot host fails health: later stages never start, rates use explicit denominator.
	ops, _ := srv.patchops.ListOperationsPage(ctx, patchops.OperationListFilter{CampaignID: pilotCampaign, Limit: 200})
	first := ops.Items[0].ID
	if _, err := srv.store.DB().Exec(`UPDATE patch_operations SET state='verified', result_json=? WHERE id=?`,
		`{"status":"done","healthy":true,"before_version":"1.0","after_version":"2.0-1"}`, first); err != nil {
		t.Fatal(err)
	}
	second := ops.Items[1].ID
	if _, err := srv.store.DB().Exec(`UPDATE patch_operations SET state='failed', result_json=? WHERE id=?`,
		`{"status":"failed","healthy":false}`, second); err != nil {
		t.Fatal(err)
	}
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	run = rolloutByPolicy(t, srv, admin, policy.ID)[0]
	if run.Stages[0].Status != "held" || run.Stages[0].Counts.Verified != 1 || run.Stages[0].Counts.Failed != 1 ||
		run.Stages[0].Counts.Denominator != 2 || !strings.Contains(strings.Join(run.Stages[0].HoldReasons, ","), "failure_present") ||
		run.Stages[1].Status != "pending" || len(run.Stages[1].CampaignIDs) != 0 || deploymentDBCount(t, srv, "patch_operations") != 2 {
		t.Fatalf("failed pilot run = %+v ops=%d", run, deploymentDBCount(t, srv, "patch_operations"))
	}

	// Both pilot hosts verified -> exactly one promotion; Early waits configured period.
	if _, err := srv.store.DB().Exec(`UPDATE patch_operations SET state='verified', result_json=? WHERE id=?`,
		`{"status":"done","healthy":true,"before_version":"1.0","after_version":"2.0-1"}`, second); err != nil {
		t.Fatal(err)
	}
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	run = rolloutByPolicy(t, srv, admin, policy.ID)[0]
	if run.Stages[0].Status != "promoted" || run.Stages[1].Status != "pending" || run.Stages[1].WaitUntil == nil || len(run.Stages[1].CampaignIDs) != 0 {
		t.Fatalf("promoted pilot run = %+v", run)
	}
	// Repeated same-time evaluation cannot promote twice or open Early early.
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	if deploymentDBCount(t, srv, "patch_operations") != 2 {
		t.Fatalf("repeat tick opened stage early: ops=%d", deploymentDBCount(t, srv, "patch_operations"))
	}

	// Wait expires; pause selected update -> no stage opens; resume with fresh admin reason -> opens exactly once.
	clk.Advance(11 * time.Minute)
	admin = signIn(t, h, "admin", testPassword)
	var pausedView rolloutView
	rec = policyRequest(t, h, "POST", "/api/patch/rollouts/"+run.ID+"/updates/"+ringCatalogID+"/pause", map[string]any{"revision": "2.0-1", "reason": "change advisory board hold"}, admin, &pausedView)
	if rec.Code != http.StatusOK || pausedView.State != patchpolicies.OccurrenceRingHeld || pausedView.Stages[1].Status != "paused" {
		t.Fatalf("pause update = %d: %s", rec.Code, rec.Body.String())
	}
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	if deploymentDBCount(t, srv, "patch_operations") != 2 {
		t.Fatalf("paused update opened stage: ops=%d", deploymentDBCount(t, srv, "patch_operations"))
	}
	var resumedView rolloutView
	rec = policyRequest(t, h, "POST", "/api/patch/rollouts/"+run.ID+"/updates/"+ringCatalogID+"/resume", map[string]any{"revision": "2.0-1", "reason": "CAB approved resume"}, admin, &resumedView)
	if rec.Code != http.StatusOK || (resumedView.Stages[1].Status != "running" && resumedView.Stages[1].Status != "held") || len(resumedView.Stages[1].CampaignIDs) != 1 {
		t.Fatalf("resume update = %d: %s", rec.Code, rec.Body.String())
	}
	if deploymentDBCount(t, srv, "patch_operations") != 3 {
		t.Fatalf("early ops = %d want 3", deploymentDBCount(t, srv, "patch_operations"))
	}
	earlyCampaign := resumedView.Stages[1].CampaignIDs[0]
	markRolloutCampaignOperations(t, srv, earlyCampaign, "verified", -1)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	run = rolloutByPolicy(t, srv, admin, policy.ID)[0]
	if run.Stages[1].Status != "promoted" || run.Stages[2].Status != "pending" || run.Stages[2].WaitUntil == nil {
		t.Fatalf("early promotion = %+v", run)
	}
	clk.Advance(21 * time.Minute)
	admin = signIn(t, h, "admin", testPassword)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	run = rolloutByPolicy(t, srv, admin, policy.ID)[0]
	if (run.Stages[2].Status != "running" && run.Stages[2].Status != "held") || len(run.Stages[2].CampaignIDs) != 1 || deploymentDBCount(t, srv, "patch_operations") != 4 {
		t.Fatalf("broad stage = %+v ops=%d", run, deploymentDBCount(t, srv, "patch_operations"))
	}
	broadCampaign := run.Stages[2].CampaignIDs[0]
	markRolloutCampaignOperations(t, srv, broadCampaign, "verified", -1)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	run = rolloutByPolicy(t, srv, admin, policy.ID)[0]
	if run.State != patchpolicies.OccurrenceRingCompleted || run.Stages[2].Status != "promoted" || deploymentDBCount(t, srv, "patch_operations") != 4 || deploymentDBCount(t, srv, "patch_campaigns") != 3 {
		t.Fatalf("completed rollout = %+v ops=%d campaigns=%d", run, deploymentDBCount(t, srv, "patch_operations"), deploymentDBCount(t, srv, "patch_campaigns"))
	}

	// Changed update revision creates a fresh occurrence/pilot, not a Broad expansion.
	at2 := clk.Now().Add(-time.Minute)
	for i, host := range hosts {
		applyRingUpdate(t, srv, clk, host, agentIDs[i], fmt.Sprintf("RING-REP-%s-v3", host), "3.0-1", at2)
	}
	next, _ := patchpolicies.NextOccurrenceAfter(approved.Config, clk.Now())
	clk.t = next.Add(time.Minute)
	admin = signIn(t, h, "admin", testPassword)
	refreshPolicyEndpoints(t, srv, agentIDs)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	runs = rolloutByPolicy(t, srv, admin, policy.ID)
	if len(runs) != 2 {
		t.Fatalf("new revision runs = %d %+v", len(runs), runs)
	}
	fresh := runs[0]
	if fresh.ID == run.ID {
		fresh = runs[1]
	}
	if fresh.ManifestDigest == run.ManifestDigest || (fresh.Stages[0].Status != "running" && fresh.Stages[0].Status != "held") || fresh.Stages[1].Status != "pending" ||
		len(fresh.Updates) != 1 || fresh.Updates[0].Revision != "3.0-1" || deploymentDBCount(t, srv, "patch_operations") != 6 {
		t.Fatalf("fresh revision pilot = %+v ops=%d", fresh, deploymentDBCount(t, srv, "patch_operations"))
	}
}

func TestRolloutRingsOfflinePilotBlocksAndCapacityValidation(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	ctx := context.Background()
	h := srv.Handler()
	srv.opts.PatchVerifiedPlatforms = []string{"debian:apt"}
	at := clk.Now().Add(-10 * time.Minute)
	var ids []string
	for _, host := range []string{"ring-off-1", "ring-off-2", "ring-off-3"} {
		id := deploymentEnroll(t, srv, host, "Ubuntu 24.04")
		deploymentCheckin(t, srv, id, "debian", "apt", true, true)
		applyRingUpdate(t, srv, clk, host, id, "RING-OFF-"+host, "2.0-1", at)
		ids = append(ids, id)
	}
	pilot := makeRolloutGroup(t, srv, admin, "Offline Pilot", ids[:2])
	early := makeRolloutGroup(t, srv, admin, "Offline Early", ids[2:3])
	cfg := policyConfigForGroup("all", patchpolicies.ApprovalAuto)
	cfg.GroupIDs = nil
	cfg.Rings = []patchpolicies.RingStage{
		{Name: "Pilot", GroupIDs: []string{pilot}, WaitAfterMinutes: 0, MinVerified: 1, MinSuccessRate: 1},
		{Name: "Early", GroupIDs: []string{early}, WaitAfterMinutes: 0, MinVerified: 1, MinSuccessRate: 1},
	}
	var policy policyDetailResponse
	rec := policyRequest(t, h, "POST", "/api/policies", map[string]any{"name": "Offline Ring Policy", "config": cfg}, admin, &policy)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create offline ring policy = %d: %s", rec.Code, rec.Body.String())
	}
	approved := approvePolicy(t, srv, admin, policy.ID)
	setPolicyEndpointOffline(t, srv, clk, ids[1])
	advanceToNextOccurrence(t, clk, approved.Config)
	admin = signIn(t, h, "admin", testPassword)
	deploymentCheckin(t, srv, ids[0], "debian", "apt", true, true) // keep host 1 online; host 2 stays offline
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	run := rolloutByPolicy(t, srv, admin, policy.ID)[0]
	if (run.Stages[0].Status != "running" && run.Stages[0].Status != "held") || len(run.Stages[0].CampaignIDs) != 1 {
		t.Fatalf("offline pilot run = %+v", run)
	}
	markRolloutCampaignOperations(t, srv, run.Stages[0].CampaignIDs[0], "verified", -1)
	// Even after the online pilot host verifies, the offline frozen pilot
	// endpoint keeps the denominator explicit and blocks promotion.
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	run = rolloutByPolicy(t, srv, admin, policy.ID)[0]
	if run.Stages[0].Status != "held" || run.Stages[0].Counts.Offline != 1 || run.Stages[0].Counts.Verified != 1 ||
		run.Stages[0].Counts.Denominator != 2 || !strings.Contains(strings.Join(run.Stages[0].HoldReasons, ","), "offline_present") ||
		len(run.Stages[1].CampaignIDs) != 0 {
		t.Fatalf("offline held run = %+v", run)
	}
	// Late reconnect does not expand the frozen manifest; later stages remain blocked.
	deploymentCheckin(t, srv, ids[1], "debian", "apt", true, true)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	run = rolloutByPolicy(t, srv, admin, policy.ID)[0]
	if len(run.Stages[1].CampaignIDs) != 0 || deploymentDBCount(t, srv, "patch_operations") != 1 {
		t.Fatalf("late reconnect expanded frozen run: %+v ops=%d", run, deploymentDBCount(t, srv, "patch_operations"))
	}

	// Insufficient first-ring capacity is rejected before any run/operations.
	onePilot := makeRolloutGroup(t, srv, admin, "Small Pilot", ids[:1])
	cfg2 := policyConfigForGroup("all", patchpolicies.ApprovalAuto)
	cfg2.GroupIDs = nil
	cfg2.Rings = []patchpolicies.RingStage{
		{Name: "Pilot", GroupIDs: []string{onePilot}, MinVerified: 2, MinSuccessRate: 1},
		{Name: "Early", GroupIDs: []string{early}, MinVerified: 1, MinSuccessRate: 1},
	}
	var small policyDetailResponse
	rec = policyRequest(t, h, "POST", "/api/policies", map[string]any{"name": "Small Pilot Policy", "config": cfg2}, admin, &small)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create small pilot policy = %d: %s", rec.Code, rec.Body.String())
	}
	approvedSmall := approvePolicy(t, srv, admin, small.ID)
	advanceToNextOccurrence(t, clk, approvedSmall.Config)
	admin = signIn(t, h, "admin", testPassword)
	deploymentCheckin(t, srv, ids[0], "debian", "apt", true, true)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	var detail policyDetailResponse
	policyRequest(t, h, "GET", "/api/policies/"+small.ID, nil, admin, &detail)
	if len(detail.Occurrences) != 1 || detail.Occurrences[0].State != patchpolicies.OccurrenceBlocked ||
		!strings.Contains(strings.Join(detail.Occurrences[0].Blockers, ","), "pilot_capacity_insufficient") ||
		len(rolloutByPolicy(t, srv, admin, small.ID)) != 0 {
		t.Fatalf("insufficient capacity = %+v runs=%d", detail.Occurrences, len(rolloutByPolicy(t, srv, admin, small.ID)))
	}
	_ = updates.CatalogFilter{}
	_ = json.Marshal
}
