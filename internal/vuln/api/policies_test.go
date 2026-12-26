package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchpolicies"
	"github.com/bgdnvk/clanker/internal/vuln/updates"
)

func policyRequest(t *testing.T, h http.Handler, method, path string, body any, cookie *http.Cookie, out any) *httptest.ResponseRecorder {
	t.Helper()
	payload := ""
	switch b := body.(type) {
	case nil:
	case string:
		payload = b
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		payload = string(raw)
	}
	return endpointTestHTTP(t, h, method, path, payload, cookie, out)
}

func policyConfigForGroup(groupID, mode string) patchpolicies.Config {
	return patchpolicies.Config{
		GroupIDs:                 []string{groupID},
		Update:                   patchpolicies.UpdateRule{Categories: []string{"os"}, Severities: []string{"high", "critical"}, RequireSecurityOrCVE: true},
		AllowedDispositions:      []string{"pending", "approved"},
		SupportedTargets:         []string{"debian:apt"},
		ApprovalMode:             mode,
		Recurrence:               patchpolicies.Recurrence{Frequency: patchpolicies.FreqDaily, TimeOfDay: "02:00", Timezone: "UTC", Interval: 1},
		MaintenanceWindowMinutes: 60, MissedWindowCutoffMinutes: 15,
		MaxConcurrency: 1, CanaryCount: 1, StopOnFailure: true, RebootPolicy: "manual",
		Notifications: []string{"audit"},
	}
}

func createPolicy(t *testing.T, srv *Server, admin *http.Cookie, name, mode, groupID string) policyDetailResponse {
	t.Helper()
	var out policyDetailResponse
	rec := policyRequest(t, srv.Handler(), "POST", "/api/policies", map[string]any{
		"name": name, "description": "test policy", "config": policyConfigForGroup(groupID, mode),
	}, admin, &out)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create policy = %d: %v", rec.Code, out)
	}
	return out
}

func approvePolicy(t *testing.T, srv *Server, admin *http.Cookie, id string) policyDetailResponse {
	t.Helper()
	var out policyDetailResponse
	rec := policyRequest(t, srv.Handler(), "POST", "/api/policies/"+id+"/approve", map[string]any{}, admin, &out)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve policy = %d: %v", rec.Code, out)
	}
	return out
}

func policyFixture(t *testing.T) (*Server, *clock, *http.Cookie, string, string, []string) {
	t.Helper()
	srv, clk, admin := newDeploymentPreviewServer(t)
	ctx := context.Background()
	at := clk.Now().Add(-10 * time.Minute)
	cand := dashCandidate("policy-pkg", "2.0-1", "high", []string{"Security Updates"}, []string{"CVE-2026-2700"}, "Policy package update")
	var memberIDs []string
	for _, host := range []string{"policy-host-1", "policy-host-2"} {
		id := deploymentEnroll(t, srv, host, "Ubuntu 24.04")
		memberIDs = append(memberIDs, id)
		deploymentCheckin(t, srv, id, "debian", "apt", true, true)
		deploymentApplySnapshot(t, srv, host, id, "POL-REP-"+host, at, deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, cand))
	}
	var group endpointGroupSummary
	rec := endpointTestHTTP(t, srv.Handler(), "POST", "/api/groups", fmt.Sprintf(`{"name":"Policy Targets","mode":"static","member_ids":[%q,%q]}`, memberIDs[0], memberIDs[1]), admin, &group)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create policy group = %d: %s", rec.Code, rec.Body.String())
	}
	cat, err := srv.updates.ListCatalog(ctx, updates.CatalogFilter{Query: "policy-pkg"})
	if err != nil || len(cat.Items) != 1 {
		t.Fatalf("catalog lookup: %+v err=%v", cat.Items, err)
	}
	return srv, clk, admin, group.ID, cat.Items[0].ID, memberIDs
}

func refreshPolicyEndpoints(t *testing.T, srv *Server, memberIDs []string) {
	t.Helper()
	for _, id := range memberIDs {
		deploymentCheckin(t, srv, id, "debian", "apt", true, true)
	}
}

func advanceToNextOccurrence(t *testing.T, clk *clock, cfg patchpolicies.Config) time.Time {
	t.Helper()
	next, err := patchpolicies.NextOccurrenceAfter(cfg, clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	clk.t = next.Add(time.Minute)
	return clk.Now()
}

func TestPatchPolicyTemplatesLifecycleCalendarAndRoles(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	if _, err := srv.auth.AddUser("dana", "another-long-password", "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.auth.AddUser("victor", "another-long-password", "viewer"); err != nil {
		t.Fatal(err)
	}
	operator := signIn(t, srv.Handler(), "dana", "another-long-password")
	viewer := signIn(t, srv.Handler(), "victor", "another-long-password")

	var list policyListResponse
	rec := policyRequest(t, srv.Handler(), "GET", "/api/policies", nil, admin, &list)
	if rec.Code != http.StatusOK || len(list.Templates) != 4 || len(list.VerifiedPlatforms) != 0 {
		t.Fatalf("policy list = %d: templates=%d verified=%v", rec.Code, len(list.Templates), list.VerifiedPlatforms)
	}
	keys := map[string]bool{}
	for _, tpl := range list.Templates {
		keys[tpl.Key] = true
	}
	for _, key := range []string{"critical-security", "weekly-workstations", "monthly-servers"} {
		if !keys[key] {
			t.Fatalf("missing template %s", key)
		}
	}
	if rec := policyRequest(t, srv.Handler(), "POST", "/api/policies", map[string]any{"name": "Op Denied", "template_key": "critical-security"}, operator, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("operator create = %d", rec.Code)
	}
	if rec := policyRequest(t, srv.Handler(), "GET", "/api/policies", nil, viewer, &list); rec.Code != http.StatusOK {
		t.Fatalf("viewer list = %d", rec.Code)
	}
	if rec := policyRequest(t, srv.Handler(), "POST", "/api/policies/preview", map[string]any{
		"template_key": "critical-security", "after": clk.Now().Format(time.RFC3339), "count": 2,
	}, viewer, nil); rec.Code != http.StatusOK {
		t.Fatalf("viewer calendar preview = %d", rec.Code)
	}

	// Draft from template: safe manual defaults, next run visible, no occurrences/work.
	var draft policyDetailResponse
	rec = policyRequest(t, srv.Handler(), "POST", "/api/policies", map[string]any{
		"name": "Critical Security Draft", "description": "from template", "template_key": "critical-security",
	}, admin, &draft)
	if rec.Code != http.StatusCreated || draft.State != patchpolicies.StateDraft || draft.Revision != 1 ||
		draft.Config.ApprovalMode != patchpolicies.ApprovalManual || draft.Config.RebootPolicy != "manual" ||
		draft.Config.Recurrence.Frequency != patchpolicies.FreqDaily || draft.NextRun == nil || len(draft.PlannedOccurrences) != 3 ||
		draft.ApprovedRevision != 0 {
		t.Fatalf("template draft = %d: %+v", rec.Code, draft.policySummary)
	}
	if rec := policyRequest(t, srv.Handler(), "POST", "/api/policies", map[string]any{
		"name": "Critical Security Draft", "template_key": "critical-security",
	}, admin, nil); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate policy name = %d", rec.Code)
	}

	// Invalid configs fail closed.
	for _, body := range []any{
		map[string]any{"name": "Bad Target", "config": func() patchpolicies.Config {
			c := policyConfigForGroup("all", "manual")
			c.SupportedTargets = []string{"shell"}
			return c
		}()},
		map[string]any{"name": "Bad Zone", "config": func() patchpolicies.Config {
			c := policyConfigForGroup("all", "manual")
			c.Recurrence.Timezone = "Mars/Base"
			return c
		}()},
		map[string]any{"name": "Bad Notify", "config": func() patchpolicies.Config {
			c := policyConfigForGroup("all", "manual")
			c.Notifications = []string{"email"}
			return c
		}()},
	} {
		if rec := policyRequest(t, srv.Handler(), "POST", "/api/policies", body, admin, nil); rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid policy accepted: %d", rec.Code)
		}
	}
	if rec := policyRequest(t, srv.Handler(), "POST", "/api/policies", `{"name":"Unknown Field","bogus":true}`, admin, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown field policy = %d", rec.Code)
	}

	// Calendar preview exposes local/UTC/DST handling without side effects.
	var calendar policyPreviewResponse
	cfg := policyConfigForGroup("all", "manual")
	cfg.Recurrence = patchpolicies.Recurrence{Frequency: patchpolicies.FreqDaily, TimeOfDay: "02:30", Timezone: "America/New_York"}
	rec = policyRequest(t, srv.Handler(), "POST", "/api/policies/preview", map[string]any{
		"config": cfg, "after": "2026-03-07T12:00:00Z", "count": 2,
	}, admin, &calendar)
	if rec.Code != http.StatusOK || len(calendar.Occurrences) != 2 || calendar.Occurrences[0].UTCStart != "2026-03-08T07:00:00Z" ||
		!calendar.Occurrences[0].NonexistentTimeAdjusted || calendar.DSTHandling == "" || calendar.Timezone != "America/New_York" {
		t.Fatalf("calendar preview = %d: %+v", rec.Code, calendar)
	}

	// Edit increments revision and requires fresh approval; conflict works.
	var updated policyDetailResponse
	rec = policyRequest(t, srv.Handler(), "PUT", "/api/policies/"+draft.ID, map[string]any{
		"name": "Critical Security Draft", "description": "edited", "template_key": "critical-security",
		"config": draft.Config, "expected_revision": 1,
	}, admin, &updated)
	if rec.Code != http.StatusOK || updated.Revision != 2 || updated.State != patchpolicies.StateDraft {
		t.Fatalf("policy update = %d: %+v", rec.Code, updated.policySummary)
	}
	if rec := policyRequest(t, srv.Handler(), "PUT", "/api/policies/"+draft.ID, map[string]any{
		"name": "Stale", "config": draft.Config, "expected_revision": 1,
	}, admin, nil); rec.Code != http.StatusConflict {
		t.Fatalf("stale revision update = %d", rec.Code)
	}
	if rec := policyRequest(t, srv.Handler(), "POST", "/api/policies/"+draft.ID+"/approve", map[string]any{}, operator, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("operator approve = %d", rec.Code)
	}
	approved := approvePolicy(t, srv, admin, draft.ID)
	if approved.State != patchpolicies.StateEnabled || approved.ApprovedRevision != 2 || approved.ApprovedBy != "admin" || !approved.NextRunActive {
		t.Fatalf("approved = %+v", approved.policySummary)
	}

	// Pause stops future dispatch without changing approved revision or in-flight behavior.
	var paused struct {
		Policy         policyDetailResponse `json:"policy"`
		InFlightNotice string               `json:"in_flight_notice"`
	}
	rec = policyRequest(t, srv.Handler(), "POST", "/api/policies/"+draft.ID+"/pause", map[string]any{}, admin, &paused)
	if rec.Code != http.StatusOK || paused.Policy.State != patchpolicies.StatePaused || paused.Policy.NextRunActive ||
		!strings.Contains(paused.InFlightNotice, "in-flight") {
		t.Fatalf("pause = %d: %+v", rec.Code, paused)
	}
	if rec := policyRequest(t, srv.Handler(), "POST", "/api/policies/"+draft.ID+"/resume", map[string]any{}, operator, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("operator resume = %d", rec.Code)
	}
	var resumed policyDetailResponse
	rec = policyRequest(t, srv.Handler(), "POST", "/api/policies/"+draft.ID+"/resume", map[string]any{}, admin, &resumed)
	if rec.Code != http.StatusOK || resumed.State != patchpolicies.StateEnabled || resumed.ApprovedRevision != 2 {
		t.Fatalf("resume = %d: %+v", rec.Code, resumed.policySummary)
	}
	var archived policyDetailResponse
	rec = policyRequest(t, srv.Handler(), "POST", "/api/policies/"+draft.ID+"/archive", map[string]any{}, admin, &archived)
	if rec.Code != http.StatusOK || archived.State != patchpolicies.StateArchived || archived.ArchivedAt == nil {
		t.Fatalf("archive = %d: %+v", rec.Code, archived.policySummary)
	}
	if len(archived.Revisions) < 2 || archived.Revisions[0].State != patchpolicies.StateArchived {
		t.Fatalf("policy revisions = %+v", archived.Revisions)
	}
	if rec := policyRequest(t, srv.Handler(), "PUT", "/api/policies/"+draft.ID, map[string]any{"name": "No", "config": draft.Config}, admin, nil); rec.Code != http.StatusConflict {
		t.Fatalf("archived update = %d", rec.Code)
	}
	var afterArchive policyListResponse
	policyRequest(t, srv.Handler(), "GET", "/api/policies", nil, admin, &afterArchive)
	for _, item := range afterArchive.Items {
		if item.ID == draft.ID {
			t.Fatal("archived policy appeared in default list")
		}
	}
}

func TestPatchPolicyManualReviewAutoGateHeldRevisionAndIdempotency(t *testing.T) {
	srv, clk, admin, groupID, catalogID, memberIDs := policyFixture(t)
	ctx := context.Background()
	h := srv.Handler()
	opsCount := func() int { return deploymentDBCount(t, srv, "patch_operations") }
	campaignCount := func() int { return deploymentDBCount(t, srv, "patch_campaigns") }

	manual := createPolicy(t, srv, admin, "Manual Policy", patchpolicies.ApprovalManual, groupID)
	approvedManual := approvePolicy(t, srv, admin, manual.ID)
	advanceToNextOccurrence(t, clk, approvedManual.Config)
	admin = signIn(t, h, "admin", testPassword)
	refreshPolicyEndpoints(t, srv, memberIDs)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatalf("evaluate manual: %v", err)
	}
	var manualDetail policyDetailResponse
	recDetail := policyRequest(t, h, "GET", "/api/policies/"+manual.ID, nil, admin, &manualDetail)
	if len(manualDetail.Occurrences) != 1 {
		t.Fatalf("manual occurrences = %+v", manualDetail.Occurrences)
	}
	occ := manualDetail.Occurrences[0]
	if occ.State != patchpolicies.OccurrenceReview || occ.PreviewID == "" || occ.ManifestDigest == "" || occ.CampaignID != "" ||
		len(occ.SelectedEndpointIDs) != 2 || len(occ.SelectedUpdateIDs) != 1 || occ.SelectedUpdateIDs[0] != catalogID {
		t.Fatalf("manual occurrence = %+v", occ)
	}
	if opsCount() != 0 || campaignCount() != 0 {
		t.Fatalf("manual policy created work: ops=%d campaigns=%d", opsCount(), campaignCount())
	}
	var previewResp DeploymentPreviewResponse
	rec := endpointTestHTTP(t, h, "GET", "/api/patch/deployments/previews/"+occ.PreviewID, "", admin, &previewResp)
	if rec.Code != http.StatusOK || previewResp.ManifestDigest != occ.ManifestDigest || previewResp.Manifest.Summary.SelectedEndpoints != 2 ||
		previewResp.Manifest.Summary.EligibleTargets != 2 || !previewResp.Manifest.ExpiresAt.After(clk.Now()) {
		t.Fatalf("manual policy preview = %d: %s", rec.Code, rec.Body.String())
	}
	_ = recDetail
	// Repeat tick is idempotent.
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	policyRequest(t, h, "GET", "/api/policies/"+manual.ID, nil, admin, &manualDetail)
	if len(manualDetail.Occurrences) != 1 || opsCount() != 0 {
		t.Fatalf("repeated tick duplicated manual occurrence: %+v", manualDetail.Occurrences)
	}

	// Auto policy activation is gated on server-verified lab scope.
	auto := createPolicy(t, srv, admin, "Auto Policy", patchpolicies.ApprovalAuto, groupID)
	var gate map[string]any
	rec = policyRequest(t, h, "POST", "/api/policies/"+auto.ID+"/approve", map[string]any{}, admin, &gate)
	if rec.Code != http.StatusConflict || gate["code"] != "auto_approval_unverified" || gate["approved"] != false {
		t.Fatalf("auto approve without verified scope = %d: %v", rec.Code, gate)
	}
	var draftCheck policyDetailResponse
	policyRequest(t, h, "GET", "/api/policies/"+auto.ID, nil, admin, &draftCheck)
	if draftCheck.State != patchpolicies.StateDraft || draftCheck.ApprovedRevision != 0 {
		t.Fatalf("gate should leave policy draft: %+v", draftCheck.policySummary)
	}
	srv.opts.PatchVerifiedPlatforms = []string{"debian:apt"}
	approvedAuto := approvePolicy(t, srv, admin, auto.ID)
	if approvedAuto.State != patchpolicies.StateEnabled || approvedAuto.ApprovedRevision != 1 {
		t.Fatalf("auto approved = %+v", approvedAuto.policySummary)
	}

	// Held update prevents automatic queue at the occurrence.
	rec = policyRequest(t, h, "PUT", "/api/updates/"+catalogID+"/disposition", map[string]any{
		"state": "held", "scope": map[string]any{"type": "global"}, "reason": "change freeze",
	}, admin, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("hold update = %d: %s", rec.Code, rec.Body.String())
	}
	advanceToNextOccurrence(t, clk, approvedAuto.Config)
	admin = signIn(t, h, "admin", testPassword)
	refreshPolicyEndpoints(t, srv, memberIDs)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	var autoDetail policyDetailResponse
	policyRequest(t, h, "GET", "/api/policies/"+auto.ID, nil, admin, &autoDetail)
	if len(autoDetail.Occurrences) != 1 {
		t.Fatalf("auto occurrence missing: %+v", autoDetail.Occurrences)
	}
	heldOcc := autoDetail.Occurrences[0]
	if heldOcc.State != patchpolicies.OccurrenceBlocked || heldOcc.CampaignID != "" || opsCount() != 0 || campaignCount() != 0 ||
		!strings.Contains(strings.Join(heldOcc.Blockers, ","), "disposition_not_allowed:held") {
		t.Fatalf("held auto occurrence = %+v ops=%d", heldOcc, opsCount())
	}
	// Restore disposition and let the next occurrence auto-queue.
	rec = policyRequest(t, h, "PUT", "/api/updates/"+catalogID+"/disposition", map[string]any{
		"state": "approved", "scope": map[string]any{"type": "global"}, "reason": "freeze ended",
	}, admin, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve update = %d: %s", rec.Code, rec.Body.String())
	}
	advanceToNextOccurrence(t, clk, approvedAuto.Config)
	admin = signIn(t, h, "admin", testPassword)
	refreshPolicyEndpoints(t, srv, memberIDs)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	policyRequest(t, h, "GET", "/api/policies/"+auto.ID, nil, admin, &autoDetail)
	if len(autoDetail.Occurrences) != 2 {
		t.Fatalf("auto occurrences = %+v", autoDetail.Occurrences)
	}
	queued := autoDetail.Occurrences[0]
	if queued.State != patchpolicies.OccurrenceQueued || queued.CampaignID == "" || len(queued.OperationIDs) != 2 ||
		queued.ManifestID == "" || queued.ManifestDigest == "" || opsCount() != 2 || campaignCount() != 1 {
		t.Fatalf("queued auto occurrence = %+v ops=%d campaigns=%d", queued, opsCount(), campaignCount())
	}
	var campaignResp struct {
		Campaign struct {
			ID              string `json:"id"`
			TotalOperations int    `json:"total_operations"`
			CreatedBy       string `json:"created_by"`
		} `json:"campaign"`
	}
	rec = endpointTestHTTP(t, h, "GET", "/api/patch/campaigns/"+queued.CampaignID, "", admin, &campaignResp)
	if rec.Code != http.StatusOK || campaignResp.Campaign.TotalOperations != 2 || campaignResp.Campaign.CreatedBy != "admin" {
		t.Fatalf("auto policy campaign = %d: %s", rec.Code, rec.Body.String())
	}
	var opResp struct {
		Operation patchopsOperationForPolicy `json:"operation"`
	}
	rec = endpointTestHTTP(t, h, "GET", "/api/patch/operations/"+queued.OperationIDs[0], "", admin, &opResp)
	if rec.Code != http.StatusOK || !strings.Contains(opResp.Operation.PlanJSON, queued.ManifestID) || !strings.Contains(opResp.Operation.PlanJSON, queued.ManifestDigest) {
		t.Fatalf("operation not manifest-bound = %d: %s", rec.Code, rec.Body.String())
	}
	// Repeated tick and simulated scheduler restart (rewind watermark) must not duplicate work.
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	_ = srv.patchPolicies.SetLastEvaluated(ctx, auto.ID, queued.OccurrenceAt.Add(-time.Minute))
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	if opsCount() != 2 || campaignCount() != 1 {
		t.Fatalf("retry tick duplicated auto work: ops=%d campaigns=%d", opsCount(), campaignCount())
	}

	// Revoking server verified scope blocks the next occurrence without queueing.
	srv.opts.PatchVerifiedPlatforms = nil
	advanceToNextOccurrence(t, clk, approvedAuto.Config)
	admin = signIn(t, h, "admin", testPassword)
	refreshPolicyEndpoints(t, srv, memberIDs)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	policyRequest(t, h, "GET", "/api/policies/"+auto.ID, nil, admin, &autoDetail)
	if len(autoDetail.Occurrences) != 3 || autoDetail.Occurrences[0].State != patchpolicies.OccurrenceBlocked ||
		autoDetail.Occurrences[0].Reason != "auto_approval_unverified" || opsCount() != 2 {
		t.Fatalf("revoked verification occurrence = %+v ops=%d", autoDetail.Occurrences[0], opsCount())
	}

	// Editing an enabled policy returns it to draft; no occurrence is dispatched.
	srv.opts.PatchVerifiedPlatforms = []string{"debian:apt"}
	var edited policyDetailResponse
	rec = policyRequest(t, h, "PUT", "/api/policies/"+auto.ID, map[string]any{
		"name": "Auto Policy", "description": "changed while enabled", "config": approvedAuto.Config, "expected_revision": 1,
	}, admin, &edited)
	if rec.Code != http.StatusOK || edited.State != patchpolicies.StateDraft || edited.ApprovedRevision != 0 || edited.Revision != 2 {
		t.Fatalf("edit enabled policy = %d: %+v", rec.Code, edited.policySummary)
	}
	// Cancel prior active campaign operations so a later reapproval could queue cleanly in general.
	advanceToNextOccurrence(t, clk, approvedAuto.Config)
	admin = signIn(t, h, "admin", testPassword)
	refreshPolicyEndpoints(t, srv, memberIDs)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	policyRequest(t, h, "GET", "/api/policies/"+auto.ID, nil, admin, &autoDetail)
	if len(autoDetail.Occurrences) != 3 || opsCount() != 2 {
		t.Fatalf("draft policy dispatched occurrence: %+v", autoDetail.Occurrences)
	}

	// Expired policy approval cannot queue.
	expCfg := policyConfigForGroup(groupID, patchpolicies.ApprovalAuto)
	next, _ := patchpolicies.NextOccurrenceAfter(expCfg, clk.Now())
	exp := next.Add(-1 * time.Hour)
	expCfg.ExpiresAt = &exp
	var expDraft policyDetailResponse
	rec = policyRequest(t, h, "POST", "/api/policies", map[string]any{"name": "Expiring Auto", "config": expCfg}, admin, &expDraft)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create expiring policy = %d", rec.Code)
	}
	expApproved := approvePolicy(t, srv, admin, expDraft.ID)
	clk.t = next.Add(time.Minute)
	admin = signIn(t, h, "admin", testPassword)
	refreshPolicyEndpoints(t, srv, memberIDs)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	var expDetail policyDetailResponse
	policyRequest(t, h, "GET", "/api/policies/"+expDraft.ID, nil, admin, &expDetail)
	if len(expDetail.Occurrences) != 1 || expDetail.Occurrences[0].State != patchpolicies.OccurrenceSkipped ||
		expDetail.Occurrences[0].Reason != "policy_expired" || opsCount() != 2 {
		t.Fatalf("expired policy occurrence = %+v ops=%d", expDetail.Occurrences, opsCount())
	}
	_ = expApproved
}

type patchopsOperationForPolicy struct {
	PlanJSON string `json:"plan_json"`
}

func setPolicyEndpointOffline(t *testing.T, srv *Server, clk *clock, agentID string) {
	t.Helper()
	if _, err := srv.store.DB().Exec(`UPDATE agents SET last_seen=? WHERE id=?`, clk.Now().Add(-4*time.Hour).UTC().Format(time.RFC3339), agentID); err != nil {
		t.Fatal(err)
	}
}

func TestPatchPolicyOfflineRetryWithinBoundsAndExpiry(t *testing.T) {
	srv, clk, admin, _, catalogID, memberIDs := policyFixture(t)
	ctx := context.Background()
	h := srv.Handler()
	srv.opts.PatchVerifiedPlatforms = []string{"debian:apt"}
	_ = catalogID
	targetID := memberIDs[0]
	var oneGroup endpointGroupSummary
	rec := endpointTestHTTP(t, h, "POST", "/api/groups", fmt.Sprintf(`{"name":"Offline Policy Target","mode":"static","member_ids":[%q]}`, targetID), admin, &oneGroup)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create one group = %d: %s", rec.Code, rec.Body.String())
	}
	cfg := policyConfigForGroup(oneGroup.ID, patchpolicies.ApprovalAuto)
	cfg.OfflineRetryMinutes = 30
	cfg.OfflineRetryAttempts = 2
	var policy policyDetailResponse
	rec = policyRequest(t, h, "POST", "/api/policies", map[string]any{"name": "Offline Retry Policy", "config": cfg}, admin, &policy)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create offline policy = %d: %s", rec.Code, rec.Body.String())
	}
	approved := approvePolicy(t, srv, admin, policy.ID)
	setPolicyEndpointOffline(t, srv, clk, targetID)
	advanceToNextOccurrence(t, clk, approved.Config)
	admin = signIn(t, h, "admin", testPassword)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	var detail policyDetailResponse
	policyRequest(t, h, "GET", "/api/policies/"+policy.ID, nil, admin, &detail)
	if len(detail.Occurrences) != 1 {
		t.Fatalf("offline occurrences = %+v", detail.Occurrences)
	}
	waiting := detail.Occurrences[0]
	if waiting.State != patchpolicies.OccurrenceWaitingRetry || waiting.RetryUntil == nil ||
		len(waiting.RetryEndpointIDs) != 1 || waiting.RetryEndpointIDs[0] != targetID || deploymentDBCount(t, srv, "patch_operations") != 0 {
		t.Fatalf("offline waiting occurrence = %+v", waiting)
	}
	// Still offline: no retry attempt is created.
	clk.Advance(10 * time.Minute)
	admin = signIn(t, h, "admin", testPassword)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	policyRequest(t, h, "GET", "/api/policies/"+policy.ID, nil, admin, &detail)
	if len(detail.Occurrences) != 1 || detail.Occurrences[0].State != patchpolicies.OccurrenceWaitingRetry || deploymentDBCount(t, srv, "patch_operations") != 0 {
		t.Fatalf("offline no-op tick created work: %+v", detail.Occurrences)
	}
	// Reconnect inside the explicit retry bound -> retry attempt queues exactly once.
	clk.Advance(time.Minute)
	deploymentCheckin(t, srv, targetID, "debian", "apt", true, true)
	admin = signIn(t, h, "admin", testPassword)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	policyRequest(t, h, "GET", "/api/policies/"+policy.ID, nil, admin, &detail)
	if len(detail.Occurrences) != 2 {
		t.Fatalf("retry occurrences = %+v", detail.Occurrences)
	}
	child := detail.Occurrences[0]
	if child.Attempt != 1 || child.State != patchpolicies.OccurrenceQueued || child.CampaignID == "" || len(child.OperationIDs) != 1 {
		t.Fatalf("retry child = %+v", child)
	}
	if deploymentDBCount(t, srv, "patch_operations") != 1 || deploymentDBCount(t, srv, "patch_campaigns") != 1 {
		t.Fatalf("retry work ops=%d campaigns=%d", deploymentDBCount(t, srv, "patch_operations"), deploymentDBCount(t, srv, "patch_campaigns"))
	}
	// Repeated tick must not duplicate retry work.
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	if deploymentDBCount(t, srv, "patch_operations") != 1 {
		t.Fatalf("retry tick duplicated operations: %d", deploymentDBCount(t, srv, "patch_operations"))
	}

	// Offline retry expiry: second policy waits then misses after the explicit bound.
	cfgExpire := policyConfigForGroup(oneGroup.ID, patchpolicies.ApprovalAuto)
	cfgExpire.OfflineRetryMinutes = 10
	cfgExpire.OfflineRetryAttempts = 2
	var expPolicy policyDetailResponse
	rec = policyRequest(t, h, "POST", "/api/policies", map[string]any{"name": "Offline Retry Expire", "config": cfgExpire}, admin, &expPolicy)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create offline expiry policy = %d: %s", rec.Code, rec.Body.String())
	}
	approvedExp := approvePolicy(t, srv, admin, expPolicy.ID)
	setPolicyEndpointOffline(t, srv, clk, targetID)
	advanceToNextOccurrence(t, clk, approvedExp.Config)
	admin = signIn(t, h, "admin", testPassword)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	policyRequest(t, h, "GET", "/api/policies/"+expPolicy.ID, nil, admin, &detail)
	if len(detail.Occurrences) != 1 || detail.Occurrences[0].State != patchpolicies.OccurrenceWaitingRetry {
		t.Fatalf("offline expiry waiting = %+v", detail.Occurrences)
	}
	clk.Advance(11 * time.Minute)
	admin = signIn(t, h, "admin", testPassword)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	policyRequest(t, h, "GET", "/api/policies/"+expPolicy.ID, nil, admin, &detail)
	if len(detail.Occurrences) != 1 || detail.Occurrences[0].State != patchpolicies.OccurrenceMissed || detail.Occurrences[0].Reason != "offline_retry_expired" {
		t.Fatalf("offline expiry occurrence = %+v", detail.Occurrences)
	}
	if deploymentDBCount(t, srv, "patch_operations") != 1 {
		t.Fatalf("offline expiry queued operations: %d", deploymentDBCount(t, srv, "patch_operations"))
	}
}

func TestPatchPolicyBlackoutConflictMissedCutoffAndDisabled(t *testing.T) {
	srv, clk, admin, groupID, catalogID, memberIDs := policyFixture(t)
	ctx := context.Background()
	h := srv.Handler()
	_ = catalogID
	srv.opts.PatchVerifiedPlatforms = []string{"debian:apt"}

	// Blackout occurrence skips without work.
	blackoutCfg := policyConfigForGroup(groupID, patchpolicies.ApprovalAuto)
	blackoutCfg.Blackouts = []patchpolicies.Blackout{{Name: "Month-end freeze", StartDate: "2026-11-15", EndDate: "2026-11-15", Timezone: "UTC"}}
	var blackout policyDetailResponse
	rec := policyRequest(t, h, "POST", "/api/policies", map[string]any{"name": "Blackout Policy", "config": blackoutCfg}, admin, &blackout)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create blackout policy = %d: %s", rec.Code, rec.Body.String())
	}
	approvedBlackout := approvePolicy(t, srv, admin, blackout.ID)
	advanceToNextOccurrence(t, clk, approvedBlackout.Config) // 2026-11-15 02:01 UTC
	admin = signIn(t, h, "admin", testPassword)
	refreshPolicyEndpoints(t, srv, memberIDs)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	var detail policyDetailResponse
	policyRequest(t, h, "GET", "/api/policies/"+blackout.ID, nil, admin, &detail)
	if len(detail.Occurrences) != 1 || detail.Occurrences[0].State != patchpolicies.OccurrenceSkipped || detail.Occurrences[0].Reason != "blackout" ||
		!strings.Contains(strings.Join(detail.Occurrences[0].Blockers, ","), "blackout:Month-end freeze") || deploymentDBCount(t, srv, "patch_operations") != 0 {
		t.Fatalf("blackout occurrence = %+v", detail.Occurrences)
	}

	// Two policies overlapping the same endpoint/time: first queues, second is held.
	primary := createPolicy(t, srv, admin, "A Conflict Primary", patchpolicies.ApprovalAuto, groupID)
	secondary := createPolicy(t, srv, admin, "B Conflict Secondary", patchpolicies.ApprovalAuto, groupID)
	approvedPrimary := approvePolicy(t, srv, admin, primary.ID)
	approvedSecondary := approvePolicy(t, srv, admin, secondary.ID)
	advanceToNextOccurrence(t, clk, approvedPrimary.Config) // 2026-11-16 02:01 UTC
	admin = signIn(t, h, "admin", testPassword)
	refreshPolicyEndpoints(t, srv, memberIDs)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	_ = approvedSecondary
	var primaryDetail, secondaryDetail policyDetailResponse
	policyRequest(t, h, "GET", "/api/policies/"+primary.ID, nil, admin, &primaryDetail)
	policyRequest(t, h, "GET", "/api/policies/"+secondary.ID, nil, admin, &secondaryDetail)
	if len(primaryDetail.Occurrences) != 1 || primaryDetail.Occurrences[0].State != patchpolicies.OccurrenceQueued || deploymentDBCount(t, srv, "patch_operations") != 2 {
		t.Fatalf("primary conflict occurrence = %+v ops=%d", primaryDetail.Occurrences, deploymentDBCount(t, srv, "patch_operations"))
	}
	if len(secondaryDetail.Occurrences) != 1 || secondaryDetail.Occurrences[0].State != patchpolicies.OccurrenceHeld ||
		secondaryDetail.Occurrences[0].Reason != "schedule_conflict" || !strings.Contains(strings.Join(secondaryDetail.Occurrences[0].Blockers, ","), "schedule_conflict:") ||
		deploymentDBCount(t, srv, "patch_operations") != 2 || deploymentDBCount(t, srv, "patch_campaigns") != 1 {
		t.Fatalf("secondary conflict occurrence = %+v ops=%d campaigns=%d", secondaryDetail.Occurrences, deploymentDBCount(t, srv, "patch_operations"), deploymentDBCount(t, srv, "patch_campaigns"))
	}

	// Missed window cutoff: occurrence is recorded missed without preview/work.
	cutoffCfg := policyConfigForGroup(groupID, patchpolicies.ApprovalAuto)
	cutoffCfg.Recurrence.TimeOfDay = "03:00"
	cutoffCfg.MissedWindowCutoffMinutes = 0
	var cutoffPolicy policyDetailResponse
	rec = policyRequest(t, h, "POST", "/api/policies", map[string]any{"name": "Missed Cutoff Policy", "config": cutoffCfg}, admin, &cutoffPolicy)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create cutoff policy = %d: %s", rec.Code, rec.Body.String())
	}
	approvedCutoff := approvePolicy(t, srv, admin, cutoffPolicy.ID)
	next, _ := patchpolicies.NextOccurrenceAfter(approvedCutoff.Config, clk.Now())
	clk.t = next.Add(5 * time.Minute)
	admin = signIn(t, h, "admin", testPassword)
	refreshPolicyEndpoints(t, srv, memberIDs)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	policyRequest(t, h, "GET", "/api/policies/"+cutoffPolicy.ID, nil, admin, &detail)
	if len(detail.Occurrences) != 1 || detail.Occurrences[0].State != patchpolicies.OccurrenceMissed || detail.Occurrences[0].Reason != "missed_window_cutoff" ||
		deploymentDBCount(t, srv, "patch_operations") != 2 {
		t.Fatalf("missed cutoff occurrence = %+v ops=%d", detail.Occurrences, deploymentDBCount(t, srv, "patch_operations"))
	}

	// Kill switch disabled blocks automatic queueing even when everything else is valid.
	disabledPolicy := createPolicy(t, srv, admin, "Managed Disabled Policy", patchpolicies.ApprovalAuto, groupID)
	approvedDisabled := approvePolicy(t, srv, admin, disabledPolicy.ID)
	srv.opts.EnableManagedPatchExecution = false
	advanceToNextOccurrence(t, clk, approvedDisabled.Config)
	admin = signIn(t, h, "admin", testPassword)
	refreshPolicyEndpoints(t, srv, memberIDs)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	policyRequest(t, h, "GET", "/api/policies/"+disabledPolicy.ID, nil, admin, &detail)
	if len(detail.Occurrences) != 1 || detail.Occurrences[0].State != patchpolicies.OccurrenceBlocked ||
		detail.Occurrences[0].Reason != "managed_execution_disabled" || deploymentDBCount(t, srv, "patch_operations") != 2 {
		t.Fatalf("disabled policy occurrence = %+v ops=%d", detail.Occurrences, deploymentDBCount(t, srv, "patch_operations"))
	}
}

func TestPatchPolicyUnknownGroupAndFailedSourceBlocked(t *testing.T) {
	srv, clk, admin, _, _, _ := policyFixture(t)
	ctx := context.Background()
	h := srv.Handler()

	// Unknown group fails closed at occurrence time without a preview or work.
	unknownCfg := policyConfigForGroup("grp-does-not-exist", patchpolicies.ApprovalManual)
	var unknown policyDetailResponse
	rec := policyRequest(t, h, "POST", "/api/policies", map[string]any{"name": "Unknown Group Policy", "config": unknownCfg}, admin, &unknown)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create unknown group policy = %d: %s", rec.Code, rec.Body.String())
	}
	approved := approvePolicy(t, srv, admin, unknown.ID)
	advanceToNextOccurrence(t, clk, approved.Config)
	admin = signIn(t, h, "admin", testPassword)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	var detail policyDetailResponse
	policyRequest(t, h, "GET", "/api/policies/"+unknown.ID, nil, admin, &detail)
	if len(detail.Occurrences) != 1 || detail.Occurrences[0].State != patchpolicies.OccurrenceBlocked ||
		detail.Occurrences[0].Reason != "unknown_group_id" || deploymentDBCount(t, srv, "patch_operations") != 0 {
		t.Fatalf("unknown group occurrence = %+v", detail.Occurrences)
	}

	// Failed/stale update source cannot produce an eligible automatic queue.
	srv.opts.PatchVerifiedPlatforms = []string{"debian:apt"}
	host := "policy-stale-host"
	agentID := deploymentEnroll(t, srv, host, "Ubuntu 24.04")
	deploymentCheckin(t, srv, agentID, "debian", "apt", true, true)
	cand := dashCandidate("policy-stale-pkg", "3.0-1", "high", []string{"Security Updates"}, []string{"CVE-2026-2701"}, "Stale source package")
	deploymentApplySnapshot(t, srv, host, agentID, "POL-STALE-REP", clk.Now().Add(-5*time.Minute),
		deploymentAptSnapshot(clk.Now().Add(-5*time.Minute), model.UpdateSourceStale, cand))
	var group endpointGroupSummary
	rec = endpointTestHTTP(t, h, "POST", "/api/groups", fmt.Sprintf(`{"name":"Stale Policy Target","mode":"static","member_ids":[%q]}`, agentID), admin, &group)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create stale group = %d: %s", rec.Code, rec.Body.String())
	}
	staleCfg := policyConfigForGroup(group.ID, patchpolicies.ApprovalAuto)
	var stalePolicy policyDetailResponse
	rec = policyRequest(t, h, "POST", "/api/policies", map[string]any{"name": "Stale Source Policy", "config": staleCfg}, admin, &stalePolicy)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create stale policy = %d: %s", rec.Code, rec.Body.String())
	}
	approvedStale := approvePolicy(t, srv, admin, stalePolicy.ID)
	advanceToNextOccurrence(t, clk, approvedStale.Config)
	admin = signIn(t, h, "admin", testPassword)
	deploymentCheckin(t, srv, agentID, "debian", "apt", true, true)
	if err := srv.evaluatePatchPolicies(ctx, clk.Now()); err != nil {
		t.Fatal(err)
	}
	policyRequest(t, h, "GET", "/api/policies/"+stalePolicy.ID, nil, admin, &detail)
	if len(detail.Occurrences) != 1 || detail.Occurrences[0].State != patchpolicies.OccurrenceBlocked ||
		len(detail.Occurrences[0].Blockers) == 0 || deploymentDBCount(t, srv, "patch_operations") != 0 {
		t.Fatalf("stale source occurrence = %+v", detail.Occurrences)
	}
	reason := detail.Occurrences[0].Reason
	if reason != "no_matching_updates" && reason != "no_eligible_targets" && reason != "source_stale" {
		t.Fatalf("stale source reason = %s blockers=%v", reason, detail.Occurrences[0].Blockers)
	}
}
