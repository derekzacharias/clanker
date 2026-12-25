package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/auth"
	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/updates"
)

func newDeploymentPreviewServer(t *testing.T) (*Server, *clock, *http.Cookie) {
	t.Helper()
	clk := newClock()
	srv, _ := newAuthedServer(t, clk, func(o *Options) {
		o.EnableManagedPatchExecution = true
		o.PatchMaxConcurrency = 4
		o.DisableBackgroundJobs = true
	})
	srv.fleet.SetClock(clk.Now)
	srv.updates.SetClock(clk.Now)
	srv.patchops.SetClock(clk.Now)
	admin := signIn(t, srv.Handler(), "admin", testPassword)
	return srv, clk, admin
}

func deploymentEnroll(t *testing.T, srv *Server, host, osName string) string {
	t.Helper()
	ag, _, err := srv.fleet.Enroll(context.Background(), host, osName, "0.5.1", "")
	if err != nil {
		t.Fatalf("enroll %s: %v", host, err)
	}
	return ag.ID
}

func deploymentCheckin(t *testing.T, srv *Server, agentID, platform, manager string, managed, withCapability bool) {
	t.Helper()
	var cap *patchwire.PatchCapability
	if withCapability {
		c := managedTestCapability(platform, manager)
		cap = &c
	}
	osName := "Ubuntu 24.04"
	switch platform {
	case "rhel":
		osName = "Rocky Linux 9.4"
	case "windows":
		osName = "Windows 11 Pro"
	}
	if err := srv.fleet.Checkin(context.Background(), agentID, fleet.Checkin{
		State: fleet.StateIdle, OS: osName, Version: "0.5.1",
		ManagedPatching: managed, PatchCapability: cap, Capabilities: []string{"update-refresh"},
	}); err != nil {
		t.Fatalf("checkin %s: %v", agentID, err)
	}
}

func deploymentApplySnapshot(t *testing.T, srv *Server, host, agentID, reportID string, at time.Time, snap model.UpdateSnapshot) {
	t.Helper()
	rep := model.Report{
		SchemaVersion: "1", ReportID: reportID,
		Metadata: model.ScanMetadata{
			ToolVersion: "test-1.0", Mode: "update_refresh", Host: host,
			StartedAt: at.Add(-time.Minute), FinishedAt: &at,
		},
		Inventory: model.Inventory{
			Asset: model.Asset{Hostname: host, OS: "Ubuntu", OSVersion: "24.04", Arch: "amd64"}, CollectedAt: at,
		},
		UpdateObservations: []model.UpdateSnapshot{snap},
	}
	rec := model.RunRecord{
		ID: reportID, Host: host, AgentID: agentID, StartedAt: at.Add(-time.Minute), FinishedAt: at,
		Mode: "update_refresh", ToolVersion: "test-1.0",
	}
	if err := srv.updates.ApplyReport(context.Background(), rep, rec); err != nil {
		t.Fatalf("apply update report %s: %v", reportID, err)
	}
}

func deploymentAptSnapshot(at time.Time, status string, candidates ...model.UpdateCandidate) model.UpdateSnapshot {
	freshness := "fresh"
	switch status {
	case model.UpdateSourceStale:
		freshness = "stale"
	case model.UpdateSourcePartial:
		freshness = "partial"
	case model.UpdateSourceUnreachable:
		freshness = "unavailable"
	}
	return model.UpdateSnapshot{
		Provider: "apt", Platform: "debian", Source: "dash-main", SourceKind: "native",
		Status: status, Freshness: freshness, CollectedAt: at,
		Product: "Ubuntu 24.04 LTS", Build: "24.04", Architecture: "amd64", Candidates: candidates,
	}
}

func deploymentPostPreview(t *testing.T, srv *Server, cookie *http.Cookie, req DeploymentPreviewRequest) (*http.Response, DeploymentPreviewResponse, []byte) {
	t.Helper()
	payload, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var resp DeploymentPreviewResponse
	rec := endpointTestHTTP(t, srv.Handler(), "POST", "/api/patch/deployments/preview", string(payload), cookie, &resp)
	return rec.Result(), resp, rec.Body.Bytes()
}

func deploymentConfirmPayload(t *testing.T, manifest DeploymentPreviewManifest, overrides map[string]any) string {
	t.Helper()
	payload := map[string]any{
		"preview_id": manifest.ID, "manifest_digest": manifest.Digest,
		"window_start":  manifest.Schedule.WindowStart.UTC().Format(time.RFC3339),
		"window_end":    manifest.Schedule.WindowEnd.UTC().Format(time.RFC3339),
		"reboot_policy": manifest.Schedule.RebootPolicy,
	}
	if manifest.Schedule.ScheduledFor != nil {
		payload["scheduled_for"] = manifest.Schedule.ScheduledFor.UTC().Format(time.RFC3339)
	}
	for k, v := range overrides {
		if v == nil {
			delete(payload, k)
		} else {
			payload[k] = v
		}
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func deploymentConfirmRequest(t *testing.T, srv *Server, cookie *http.Cookie, manifest DeploymentPreviewManifest, overrides map[string]any) (*http.Response, []byte) {
	t.Helper()
	body := deploymentConfirmPayload(t, manifest, overrides)
	rec := endpointTestHTTP(t, srv.Handler(), "POST", "/api/patch/deployments/previews/"+manifest.ID+"/confirm", body, cookie, nil)
	return rec.Result(), rec.Body.Bytes()
}

func deploymentDBCount(t *testing.T, srv *Server, table string) int {
	t.Helper()
	var n int
	if err := srv.store.DB().QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

func TestDeploymentPreview300MixedExactCountsExclusionsAndNoTasksBeforeConfirm(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	ctx := context.Background()
	now := clk.Now()
	at := now.Add(-15 * time.Minute)
	open := dashCandidate("openssl", "3.0.13-1ubuntu3.9", "high", []string{"Security Updates"},
		[]string{"CVE-2026-9001"}, "OpenSSL security update")
	curl := dashCandidate("curl", "8.5.0-2", "unknown", []string{"Updates"}, nil, "curl update")
	held := dashCandidate("heldpkg", "1.2-1", "unknown", []string{"Updates"}, nil, "Held package update")
	curl.CVEs = nil
	held.CVEs = nil
	hd := model.UpdateStateHidden
	_ = hd

	allEndpointIDs := make([]string, 0, 300)
	for i := 0; i < 300; i++ {
		host := fmt.Sprintf("pv-ep-%03d", i)
		id := deploymentEnroll(t, srv, host, "Ubuntu 24.04")
		allEndpointIDs = append(allEndpointIDs, id)
		switch {
		case i < 220: // eligible; first 20 have a second update
			deploymentCheckin(t, srv, id, "debian", "apt", true, true)
			cands := []model.UpdateCandidate{open}
			if i < 20 {
				cands = append(cands, curl)
			}
			deploymentApplySnapshot(t, srv, host, id, fmt.Sprintf("PV-REP-%03d", i), at, deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, cands...))
		case i < 240: // held disposition target exclusion
			deploymentCheckin(t, srv, id, "debian", "apt", true, true)
			deploymentApplySnapshot(t, srv, host, id, fmt.Sprintf("PV-REP-%03d", i), at, deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, held))
		case i < 260: // stale retained candidate source exclusion
			deploymentCheckin(t, srv, id, "debian", "apt", true, true)
			deploymentApplySnapshot(t, srv, host, id, fmt.Sprintf("PV-REP-%03d", i), at, deploymentAptSnapshot(at, model.UpdateSourceStale, open))
		case i < 280: // fresh evidence but old agent capability -> old_agent_protocol
			deploymentCheckin(t, srv, id, "debian", "apt", true, false)
			deploymentApplySnapshot(t, srv, host, id, fmt.Sprintf("PV-REP-%03d", i), at, deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, open))
		case i < 290: // offline endpoint-level exclusion
			deploymentCheckin(t, srv, id, "debian", "apt", true, true)
			deploymentApplySnapshot(t, srv, host, id, fmt.Sprintf("PV-REP-%03d", i), at, deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, open))
			if _, err := srv.store.DB().Exec(`UPDATE agents SET last_seen = ? WHERE id = ?`, now.Add(-48*time.Hour).Format(time.RFC3339), id); err != nil {
				t.Fatal(err)
			}
		default: // unmanaged opt-out endpoint-level exclusion
			deploymentCheckin(t, srv, id, "debian", "apt", false, false)
			deploymentApplySnapshot(t, srv, host, id, fmt.Sprintf("PV-REP-%03d", i), at, deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, open))
		}
	}
	cat, err := srv.updates.ListCatalog(ctx, updates.CatalogFilter{PageSize: 100})
	if err != nil {
		t.Fatal(err)
	}
	byPkg := map[string]model.UpdateCatalogItem{}
	for _, it := range cat.Items {
		byPkg[it.PackageName] = it
	}
	for _, pkg := range []string{"openssl", "curl", "heldpkg"} {
		if _, ok := byPkg[pkg]; !ok {
			t.Fatalf("catalog missing %s: %+v", pkg, cat.Items)
		}
	}
	if _, err := srv.updates.SetDisposition(ctx, updates.DispositionInput{
		CatalogID: byPkg["heldpkg"].ID, ScopeType: "global", State: updates.DispositionHeld,
		Reason: "held for vendor advisory", Actor: "admin", PolicyRevision: "policy-v1:test",
	}); err != nil {
		t.Fatalf("set held disposition: %v", err)
	}
	canary := 5
	maxConc := 4
	req := DeploymentPreviewRequest{
		UpdateIDs:      []string{byPkg["openssl"].ID, byPkg["curl"].ID, byPkg["heldpkg"].ID},
		EndpointIDs:    allEndpointIDs,
		WindowStart:    now.Add(30 * time.Minute).Format(time.RFC3339),
		WindowEnd:      now.Add(2 * time.Hour).Format(time.RFC3339),
		MaxConcurrency: &maxConc, CanaryCount: &canary, Name: "Fleet preview",
	}
	httpResp, resp, rawBody := deploymentPostPreview(t, srv, admin, req)
	if httpResp.StatusCode != http.StatusCreated {
		t.Fatalf("preview = %d: %s", httpResp.StatusCode, rawBody)
	}
	if resp.PreviewID == "" || resp.ManifestDigest == "" || resp.ManifestDigest != resp.Manifest.Digest ||
		len(resp.ManifestDigest) != 71 || !strings.HasPrefix(resp.ManifestDigest, "sha256:") {
		t.Fatalf("preview identity = %+v", resp)
	}
	m := resp.Manifest
	if m.Summary.SelectedEndpoints != 300 || m.Summary.SelectedUpdates != 3 ||
		m.Summary.EligibleEndpoints != 220 || m.Summary.ExcludedEndpoints != 80 ||
		m.Summary.EligibleUpdates != 2 || m.Summary.IneligibleUpdates != 1 ||
		m.Summary.EligibleTargets != 240 || m.Summary.ExcludedTargets != 600 ||
		m.Summary.TargetExclusions != 600 || m.Summary.EndpointExclusions != 20 {
		t.Fatalf("summary = %+v", m.Summary)
	}
	wantReasons := map[string]int{
		"not_offered": 500, "disposition_held": 20, "source_stale": 60,
		"old_agent_protocol": 20, "endpoint_offline": 10, "endpoint_not_opted_in": 10,
	}
	for reason, want := range wantReasons {
		if got := m.Summary.ExclusionsByReason[reason]; got != want {
			t.Errorf("exclusion reason %s = %d, want %d (all=%+v)", reason, got, want, m.Summary.ExclusionsByReason)
		}
	}
	if len(m.Targets) != 240 || len(m.Exclusions) != 620 {
		t.Fatalf("targets=%d exclusions=%d", len(m.Targets), len(m.Exclusions))
	}
	if m.Canaries.Requested != 5 || m.Canaries.Resolved != 5 || len(m.Canaries.EndpointIDs) != 5 || m.Canaries.Shortfall != "" {
		t.Fatalf("canaries = %+v", m.Canaries)
	}
	if len(m.Batches) != 55 || !m.Batches[0].Canary || len(m.Batches[0].EndpointIDs) != 5 || len(m.Batches[1].EndpointIDs) != 4 {
		t.Fatalf("batches = %d first=%+v second=%+v", len(m.Batches), m.Batches[0], m.Batches[1])
	}
	// Exact target fields and no-CVE update stays eligible.
	var openTarget, curlTarget *DeploymentTarget
	for i := range m.Targets {
		tgt := &m.Targets[i]
		if tgt.UpdateID == "openssl" && openTarget == nil {
			openTarget = tgt
		}
		if tgt.UpdateID == "curl" && curlTarget == nil {
			curlTarget = tgt
		}
	}
	if openTarget == nil || openTarget.PackageName != "openssl" || openTarget.TargetVersion != "3.0.13-1ubuntu3.9" ||
		openTarget.PackageArchitecture != "amd64" || len(openTarget.CVEs) != 1 || openTarget.Platform != "debian" ||
		openTarget.Manager != "apt" || openTarget.Kind != patchwire.KindPackageUpgrade || openTarget.ActionID == "" ||
		openTarget.Batch == 0 || openTarget.PlanReadiness != "ready" {
		t.Fatalf("openssl target = %+v", openTarget)
	}
	if curlTarget == nil || len(curlTarget.CVEs) != 0 || curlTarget.Severity != "unknown" ||
		curlTarget.TargetVersion != "8.5.0-2" || curlTarget.PackageArchitecture != "amd64" {
		t.Fatalf("no-CVE curl target = %+v", curlTarget)
	}
	if m.Summary.NoCVETargets != 20 || m.Summary.CVELinkedTargets != 220 {
		t.Fatalf("CVE summary = %+v", m.Summary)
	}
	// Preview is read-only: no operation, campaign, task or disposition change.
	if n := deploymentDBCount(t, srv, "patch_operations"); n != 0 {
		t.Fatalf("preview created %d patch operations", n)
	}
	if n := deploymentDBCount(t, srv, "patch_campaigns"); n != 0 {
		t.Fatalf("preview created %d campaigns", n)
	}
	if n := deploymentDBCount(t, srv, "agent_tasks"); n != 0 {
		t.Fatalf("preview created %d agent tasks", n)
	}
	// Preview can be fetched read-only; its immutable manifest is unchanged.
	var got DeploymentPreviewResponse
	getRec := endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/deployments/previews/"+resp.PreviewID, "", admin, &got)
	if getRec.Code != http.StatusOK || got.ManifestDigest != resp.ManifestDigest || got.State != patchops.PreviewStateReady || !got.Confirmable {
		t.Fatalf("get preview = %d %+v", getRec.Code, got)
	}
}

func TestDeploymentPreviewFilteredSelectionAndSnapshotDrift(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	now := clk.Now()
	at := now.Add(-10 * time.Minute)
	for i := 0; i < 3; i++ {
		host := fmt.Sprintf("filt-%d", i)
		id := deploymentEnroll(t, srv, host, "Ubuntu 24.04")
		deploymentCheckin(t, srv, id, "debian", "apt", true, true)
		deploymentApplySnapshot(t, srv, host, id, fmt.Sprintf("FILT-REP-%d", i), at,
			deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, dashCandidate("filter-pkg", "2.0", "high", []string{"Security Updates"}, []string{"CVE-2026-1000"}, "Filter update")))
	}
	osFamily := "debian"
	var req DeploymentPreviewRequest
	req.UpdateFilter = &updateWorkbenchFilter{Query: "filter-pkg", State: "offered"}
	req.EndpointFilter = &endpointFilterCriteria{OSFamily: osFamily}
	req.WindowStart = now.Add(10 * time.Minute).Format(time.RFC3339)
	req.WindowEnd = now.Add(time.Hour).Format(time.RFC3339)
	httpResp, resp, body := deploymentPostPreview(t, srv, admin, req)
	if httpResp.StatusCode != http.StatusCreated {
		t.Fatalf("filtered preview = %d: %s", httpResp.StatusCode, body)
	}
	if resp.Manifest.Scope.UpdateMode != "filtered" || resp.Manifest.Scope.EndpointMode != "filtered" ||
		resp.Manifest.Summary.SelectedEndpoints != 3 || resp.Manifest.Summary.EligibleEndpoints != 3 ||
		resp.Manifest.Summary.EligibleTargets != 3 || resp.Manifest.Scope.SelectionVersion == "" {
		t.Fatalf("filtered manifest = %+v", resp.Manifest)
	}
	// Snapshot version mismatch is rejected before any preview record is stored.
	bad := req
	bad.EndpointSnapshotVersion = "sha256:not-current"
	badResp, _, badBody := deploymentPostPreview(t, srv, admin, bad)
	if badResp.StatusCode != http.StatusConflict || !strings.Contains(string(badBody), "snapshot_drift") {
		t.Fatalf("snapshot drift = %d: %s", badResp.StatusCode, badBody)
	}
	// Adding a new endpoint changes filtered membership; confirmation rejects with diff.
	extra := deploymentEnroll(t, srv, "filt-extra", "Ubuntu 24.04")
	deploymentCheckin(t, srv, extra, "debian", "apt", true, true)
	deploymentApplySnapshot(t, srv, "filt-extra", extra, "FILT-REP-EXTRA", at,
		deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, dashCandidate("filter-pkg", "2.0", "high", []string{"Security Updates"}, []string{"CVE-2026-1000"}, "Filter update")))
	rec, raw := deploymentConfirmRequest(t, srv, admin, resp.Manifest, nil)
	if rec.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "preview_stale") {
		t.Fatalf("membership drift confirm = %d: %s", rec.StatusCode, raw)
	}
	var conflict DeploymentConflictResponse
	if err := json.Unmarshal(raw, &conflict); err != nil {
		t.Fatal(err)
	}
	if conflict.Diff == nil || !conflict.Diff.Changed || !conflict.Diff.RequiresFreshPreview ||
		!conflict.Diff.ScopeChanged || len(conflict.Diff.SelectedEndpointsAdded) != 1 ||
		len(conflict.Diff.TargetsAdded) != 1 || len(conflict.Diff.Changes) == 0 {
		t.Fatalf("membership diff = %+v", conflict.Diff)
	}
}

func TestDeploymentPreviewConfirmRolesIdempotencyTamperExpiryAndKillSwitch(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	ctx := context.Background()
	now := clk.Now()
	at := now.Add(-10 * time.Minute)
	host := "confirm-host"
	id := deploymentEnroll(t, srv, host, "Ubuntu 24.04")
	deploymentCheckin(t, srv, id, "debian", "apt", true, true)
	noCVE := dashCandidate("confirmpkg", "2.0-1", "unknown", []string{"Updates"}, nil, "Confirm package update")
	noCVE.CVEs = nil
	deploymentApplySnapshot(t, srv, host, id, "CONF-REP-1", at,
		deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, noCVE))
	cat, err := srv.updates.ListCatalog(ctx, updates.CatalogFilter{Query: "confirmpkg"})
	if err != nil || len(cat.Items) != 1 {
		t.Fatalf("catalog lookup: %+v err=%v", cat.Items, err)
	}
	updateID := cat.Items[0].ID
	makePreview := func(cookie *http.Cookie) DeploymentPreviewResponse {
		t.Helper()
		req := DeploymentPreviewRequest{
			UpdateIDs: []string{updateID}, EndpointIDs: []string{id},
			WindowStart: now.Add(time.Minute).Format(time.RFC3339),
			WindowEnd:   now.Add(30 * time.Minute).Format(time.RFC3339),
		}
		rec, resp, raw := deploymentPostPreview(t, srv, cookie, req)
		if rec.StatusCode != http.StatusCreated {
			t.Fatalf("preview create = %d: %s", rec.StatusCode, raw)
		}
		return resp
	}
	// Read-only viewer can create a read-only preview but cannot confirm.
	if _, err := srv.auth.AddUser("victor", "viewer-password-123", auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	viewer := signIn(t, srv.Handler(), "victor", "viewer-password-123")
	viewerPreview := makePreview(viewer)
	if viewerPreview.Manifest.RequesterRole != string(auth.RoleViewer) {
		t.Fatalf("viewer preview role = %q", viewerPreview.Manifest.RequesterRole)
	}
	rec, raw := deploymentConfirmRequest(t, srv, viewer, viewerPreview.Manifest, nil)
	if rec.StatusCode != http.StatusForbidden {
		t.Fatalf("viewer confirm = %d: %s", rec.StatusCode, raw)
	}
	// Requester operator is also not an authorized approver; admin approval succeeds.
	if _, err := srv.auth.AddUser("dana", "operator-password-123", auth.RoleOperator); err != nil {
		t.Fatal(err)
	}
	operator := signIn(t, srv.Handler(), "dana", "operator-password-123")
	opPreview := makePreview(operator)
	rec, raw = deploymentConfirmRequest(t, srv, operator, opPreview.Manifest, nil)
	if rec.StatusCode != http.StatusForbidden {
		t.Fatalf("operator confirm = %d: %s", rec.StatusCode, raw)
	}
	// Admin confirms the operator-requested preview with explicit window.
	rec, raw = deploymentConfirmRequest(t, srv, admin, opPreview.Manifest, nil)
	if rec.StatusCode != http.StatusCreated {
		t.Fatalf("admin confirm operator preview = %d: %s", rec.StatusCode, raw)
	}
	var confirmed DeploymentConfirmResponse
	if err := json.Unmarshal(raw, &confirmed); err != nil {
		t.Fatal(err)
	}
	if confirmed.CampaignID == "" || confirmed.DeploymentID != confirmed.CampaignID || len(confirmed.OperationIDs) != 1 ||
		confirmed.Idempotent || confirmed.CanaryCount != 1 || confirmed.WindowStart.IsZero() {
		t.Fatalf("confirm response = %+v", confirmed)
	}
	if n := deploymentDBCount(t, srv, "patch_operations"); n != 1 {
		t.Fatalf("operations after confirm = %d", n)
	}
	if n := deploymentDBCount(t, srv, "patch_campaigns"); n != 1 {
		t.Fatalf("campaigns after confirm = %d", n)
	}
	// Repeated identical confirmation returns the same deployment and creates nothing new.
	rec, raw = deploymentConfirmRequest(t, srv, admin, opPreview.Manifest, nil)
	if rec.StatusCode != http.StatusOK {
		t.Fatalf("repeat confirm = %d: %s", rec.StatusCode, raw)
	}
	var repeated DeploymentConfirmResponse
	_ = json.Unmarshal(raw, &repeated)
	if !repeated.Idempotent || repeated.CampaignID != confirmed.CampaignID ||
		len(repeated.OperationIDs) != 1 || repeated.OperationIDs[0] != confirmed.OperationIDs[0] {
		t.Fatalf("repeated confirm = %+v", repeated)
	}
	if n := deploymentDBCount(t, srv, "patch_operations"); n != 1 {
		t.Fatalf("repeated confirmation created operations: %d", n)
	}
	if n := deploymentDBCount(t, srv, "patch_campaigns"); n != 1 {
		t.Fatalf("repeated confirmation created campaigns: %d", n)
	}
	// Different confirmation schedule after confirmed is rejected, not replayed.
	otherSchedule := map[string]any{"window_end": now.Add(45 * time.Minute).Format(time.RFC3339)}
	rec, raw = deploymentConfirmRequest(t, srv, admin, opPreview.Manifest, otherSchedule)
	if rec.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "preview_stale") {
		t.Fatalf("changed schedule after confirm = %d: %s", rec.StatusCode, raw)
	}
	// Cookie-authenticated confirmation without a same-origin Origin is refused
	// by the existing CSRF guard.
	adminPreview := makePreview(admin)
	csrfBody := deploymentConfirmPayload(t, adminPreview.Manifest, nil)
	csrfRec := request(t, srv.Handler(), "POST", "/api/patch/deployments/previews/"+adminPreview.Manifest.ID+"/confirm",
		csrfBody, map[string]string{"Cookie": admin.Name + "=" + admin.Value})
	if csrfRec.Code != http.StatusForbidden || !strings.Contains(csrfRec.Body.String(), "cross_site_request") {
		t.Fatalf("cross-site confirm = %d: %s", csrfRec.Code, csrfRec.Body.String())
	}
	// Tampered manifest digest never confirms.
	rec, raw = deploymentConfirmRequest(t, srv, admin, adminPreview.Manifest, map[string]any{"manifest_digest": "sha256:" + strings.Repeat("0", 64)})
	if rec.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "manifest_digest_mismatch") {
		t.Fatalf("tampered digest = %d: %s", rec.StatusCode, raw)
	}
	// Changed schedule requires a fresh preview with a meaningful schedule diff.
	rec, raw = deploymentConfirmRequest(t, srv, admin, adminPreview.Manifest, map[string]any{"window_end": now.Add(40 * time.Minute).Format(time.RFC3339)})
	if rec.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "schedule_changed") || !strings.Contains(string(raw), "schedule_before") {
		t.Fatalf("schedule diff = %d: %s", rec.StatusCode, raw)
	}
	// Kill switch fails closed before any confirmation work is created.
	srv.opts.EnableManagedPatchExecution = false
	rec, raw = deploymentConfirmRequest(t, srv, admin, adminPreview.Manifest, nil)
	if rec.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "managed_execution_disabled") {
		t.Fatalf("kill switch confirm = %d: %s", rec.StatusCode, raw)
	}
	if n := deploymentDBCount(t, srv, "patch_operations"); n != 1 {
		t.Fatalf("kill switch created operations: %d", n)
	}
	srv.opts.EnableManagedPatchExecution = true
	// Preview expiry rejects confirmation with explicit expiry reason.
	expMin := 1
	expReq := DeploymentPreviewRequest{
		UpdateIDs: []string{updateID}, EndpointIDs: []string{id},
		WindowStart:      now.Add(time.Minute).Format(time.RFC3339),
		WindowEnd:        now.Add(2 * time.Hour).Format(time.RFC3339),
		ExpiresInMinutes: &expMin,
	}
	rec, expResp, expRaw := deploymentPostPreview(t, srv, admin, expReq)
	if rec.StatusCode != http.StatusCreated {
		t.Fatalf("expiring preview = %d: %s", rec.StatusCode, expRaw)
	}
	clk.Advance(2 * time.Minute)
	rec, raw = deploymentConfirmRequest(t, srv, admin, expResp.Manifest, nil)
	if rec.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "preview_expired") {
		t.Fatalf("expired preview confirm = %d: %s", rec.StatusCode, raw)
	}
}

func newDeploymentStaleFixture(t *testing.T) (*Server, *clock, *http.Cookie, string, string, string) {
	t.Helper()
	srv, clk, admin := newDeploymentPreviewServer(t)
	ctx := context.Background()
	now := clk.Now()
	at := now.Add(-10 * time.Minute)
	host := "stale-check-host"
	agentID := deploymentEnroll(t, srv, host, "Ubuntu 24.04")
	deploymentCheckin(t, srv, agentID, "debian", "apt", true, true)
	cand := dashCandidate("stalepkg", "2.0-1", "high", []string{"Security Updates"}, []string{"CVE-2026-2000"}, "Stale check update")
	deploymentApplySnapshot(t, srv, host, agentID, "STALE-CHECK-REP-1", at,
		deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, cand))
	cat, err := srv.updates.ListCatalog(ctx, updates.CatalogFilter{Query: "stalepkg"})
	if err != nil || len(cat.Items) != 1 {
		t.Fatalf("catalog lookup: %+v err=%v", cat.Items, err)
	}
	req := DeploymentPreviewRequest{
		UpdateIDs: []string{cat.Items[0].ID}, EndpointIDs: []string{agentID},
		WindowStart: now.Add(time.Minute).Format(time.RFC3339),
		WindowEnd:   now.Add(30 * time.Minute).Format(time.RFC3339),
	}
	rec, resp, raw := deploymentPostPreview(t, srv, admin, req)
	if rec.StatusCode != http.StatusCreated {
		t.Fatalf("fixture preview = %d: %s", rec.StatusCode, raw)
	}
	return srv, clk, admin, host, agentID, resp.Manifest.ID
}

func deploymentLoadPreviewManifest(t *testing.T, srv *Server, admin *http.Cookie, previewID string) DeploymentPreviewManifest {
	t.Helper()
	var resp DeploymentPreviewResponse
	rec := endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/deployments/previews/"+previewID, "", admin, &resp)
	if rec.Code != http.StatusOK {
		t.Fatalf("load preview = %d: %s", rec.Code, rec.Body.String())
	}
	return resp.Manifest
}

func TestDeploymentPreviewConfirmationRejectsStaleChangesWithDiff(t *testing.T) {
	t.Run("candidate revision changed", func(t *testing.T) {
		srv, clk, admin, host, agentID, previewID := newDeploymentStaleFixture(t)
		manifest := deploymentLoadPreviewManifest(t, srv, admin, previewID)
		clk.Advance(30 * time.Second)
		at2 := clk.Now().UTC().Add(-time.Minute)
		newCand := dashCandidate("stalepkg", "3.0-1", "high", []string{"Security Updates"}, []string{"CVE-2026-2000"}, "Stale check update")
		deploymentApplySnapshot(t, srv, host, agentID, "STALE-CHECK-REP-2", at2,
			deploymentAptSnapshot(at2, model.UpdateSourceFreshComplete, newCand))
		rec, raw := deploymentConfirmRequest(t, srv, admin, manifest, nil)
		if rec.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "preview_stale") {
			t.Fatalf("candidate change confirm = %d: %s", rec.StatusCode, raw)
		}
		var conflict DeploymentConflictResponse
		if err := json.Unmarshal(raw, &conflict); err != nil {
			t.Fatal(err)
		}
		if conflict.Diff == nil || !conflict.Diff.Changed || !conflict.Diff.RequiresFreshPreview ||
			len(conflict.Diff.TargetsRemoved) != 1 || len(conflict.Diff.Changes) == 0 ||
			len(conflict.Diff.ExclusionsAdded) != 1 {
			t.Fatalf("candidate diff = %+v", conflict.Diff)
		}
		if n := deploymentDBCount(t, srv, "patch_operations"); n != 0 {
			t.Fatalf("stale preview created operations: %d", n)
		}
	})
	t.Run("eligibility and capability changed", func(t *testing.T) {
		srv, clk, admin, _, agentID, previewID := newDeploymentStaleFixture(t)
		manifest := deploymentLoadPreviewManifest(t, srv, admin, previewID)
		clk.Advance(30 * time.Second)
		deploymentCheckin(t, srv, agentID, "debian", "apt", true, false)
		rec, raw := deploymentConfirmRequest(t, srv, admin, manifest, nil)
		if rec.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "preview_stale") {
			t.Fatalf("eligibility change confirm = %d: %s", rec.StatusCode, raw)
		}
		var conflict DeploymentConflictResponse
		_ = json.Unmarshal(raw, &conflict)
		if conflict.Diff == nil || !conflict.Diff.Changed || len(conflict.Diff.TargetsRemoved) != 1 ||
			len(conflict.Diff.ExclusionsAdded) == 0 {
			t.Fatalf("eligibility diff = %+v", conflict.Diff)
		}
		reasons := map[string]bool{}
		for _, ex := range conflict.Diff.ExclusionsAdded {
			reasons[ex.Reason] = true
		}
		if !reasons["old_agent_protocol"] {
			t.Fatalf("eligibility exclusion reasons = %+v", reasons)
		}
	})
	t.Run("disposition changed to held", func(t *testing.T) {
		srv, clk, admin, _, _, previewID := newDeploymentStaleFixture(t)
		manifest := deploymentLoadPreviewManifest(t, srv, admin, previewID)
		clk.Advance(30 * time.Second)
		ctx := context.Background()
		cat, err := srv.updates.ListCatalog(ctx, updates.CatalogFilter{Query: "stalepkg"})
		if err != nil || len(cat.Items) != 1 {
			t.Fatalf("catalog lookup: %+v err=%v", cat.Items, err)
		}
		if _, err := srv.updates.SetDisposition(ctx, updates.DispositionInput{
			CatalogID: cat.Items[0].ID, ScopeType: "global", State: updates.DispositionHeld,
			Reason: "held for vendor advisory", Actor: "admin", PolicyRevision: "policy-v1:test",
		}); err != nil {
			t.Fatal(err)
		}
		rec, raw := deploymentConfirmRequest(t, srv, admin, manifest, nil)
		if rec.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "preview_stale") {
			t.Fatalf("disposition change confirm = %d: %s", rec.StatusCode, raw)
		}
		var conflict DeploymentConflictResponse
		_ = json.Unmarshal(raw, &conflict)
		if conflict.Diff == nil || !conflict.Diff.Changed || len(conflict.Diff.TargetsRemoved) != 1 ||
			len(conflict.Diff.ExclusionsAdded) != 1 || conflict.Diff.ExclusionsAdded[0].Reason != "disposition_held" {
			t.Fatalf("disposition diff = %+v", conflict.Diff)
		}
	})
	t.Run("policy revision changed", func(t *testing.T) {
		srv, clk, admin, _, _, previewID := newDeploymentStaleFixture(t)
		manifest := deploymentLoadPreviewManifest(t, srv, admin, previewID)
		clk.Advance(30 * time.Second)
		recPolicy := request(t, srv.Handler(), "PUT", "/api/patch/policy",
			`{"window_start_utc":"","window_minutes":90,"max_concurrency":5,"canary_count":1,"reboot_policy":"manual"}`,
			map[string]string{"Origin": "http://example.com", "Cookie": admin.Name + "=" + admin.Value})
		if recPolicy.Code != http.StatusOK {
			t.Fatalf("policy update = %d: %s", recPolicy.Code, recPolicy.Body.String())
		}
		rec, raw := deploymentConfirmRequest(t, srv, admin, manifest, nil)
		if rec.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "preview_stale") {
			t.Fatalf("policy change confirm = %d: %s", rec.StatusCode, raw)
		}
		var conflict DeploymentConflictResponse
		_ = json.Unmarshal(raw, &conflict)
		if conflict.Diff == nil || !conflict.Diff.PolicyRevisionChanged || conflict.Diff.PolicyRevisionBefore == conflict.Diff.PolicyRevisionAfter {
			t.Fatalf("policy diff = %+v", conflict.Diff)
		}
	})
	t.Run("requester role changed", func(t *testing.T) {
		srv, clk, admin, _, agentID, _ := newDeploymentStaleFixture(t)
		if _, err := srv.auth.AddUser("dana", "operator-password-123", auth.RoleOperator); err != nil {
			t.Fatal(err)
		}
		operator := signIn(t, srv.Handler(), "dana", "operator-password-123")
		now := clk.Now()
		cat, err := srv.updates.ListCatalog(context.Background(), updates.CatalogFilter{Query: "stalepkg"})
		if err != nil || len(cat.Items) != 1 {
			t.Fatalf("catalog lookup: %+v err=%v", cat.Items, err)
		}
		req := DeploymentPreviewRequest{
			UpdateIDs: []string{cat.Items[0].ID}, EndpointIDs: []string{agentID},
			WindowStart: now.Add(time.Minute).Format(time.RFC3339),
			WindowEnd:   now.Add(30 * time.Minute).Format(time.RFC3339),
		}
		recPreview, resp, rawPreview := deploymentPostPreview(t, srv, operator, req)
		if recPreview.StatusCode != http.StatusCreated {
			t.Fatalf("operator preview = %d: %s", recPreview.StatusCode, rawPreview)
		}
		if resp.Manifest.RequesterRole != string(auth.RoleOperator) {
			t.Fatalf("requester role = %q", resp.Manifest.RequesterRole)
		}
		if _, err := srv.auth.SetRole("dana", auth.RoleViewer); err != nil {
			t.Fatal(err)
		}
		// A fresh admin session is not required; the admin cookie remains valid.
		admin = signIn(t, srv.Handler(), "admin", testPassword)
		rec, raw := deploymentConfirmRequest(t, srv, admin, resp.Manifest, nil)
		if rec.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "preview_stale") {
			t.Fatalf("requester role change confirm = %d: %s", rec.StatusCode, raw)
		}
		var conflict DeploymentConflictResponse
		_ = json.Unmarshal(raw, &conflict)
		if conflict.Diff == nil || !conflict.Diff.RequesterChanged ||
			conflict.Diff.RequesterBefore != string(auth.RoleOperator) || conflict.Diff.RequesterAfter != string(auth.RoleViewer) {
			t.Fatalf("requester diff = %+v", conflict.Diff)
		}
	})
	t.Run("update approval disposition expires", func(t *testing.T) {
		srv, clk, admin := newDeploymentPreviewServer(t)
		ctx := context.Background()
		now := clk.Now()
		host := "disposition-expiry-host"
		id := deploymentEnroll(t, srv, host, "Ubuntu 24.04")
		deploymentCheckin(t, srv, id, "debian", "apt", true, true)
		cand := dashCandidate("approvalpkg", "2.0-1", "unknown", []string{"Updates"}, nil, "Approval package update")
		cand.CVEs = nil
		at := now.Add(-5 * time.Minute)
		deploymentApplySnapshot(t, srv, host, id, "APPROVAL-EXP-REP", at,
			deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, cand))
		cat, err := srv.updates.ListCatalog(ctx, updates.CatalogFilter{Query: "approvalpkg"})
		if err != nil || len(cat.Items) != 1 {
			t.Fatalf("catalog lookup: %+v err=%v", cat.Items, err)
		}
		expiresAt := now.Add(20 * time.Second)
		if _, err := srv.updates.SetDisposition(ctx, updates.DispositionInput{
			CatalogID: cat.Items[0].ID, ScopeType: "global", State: updates.DispositionApproved,
			Reason: "temporary window approval", Actor: "admin", PolicyRevision: "policy-v1:test",
			ExpiresAt: &expiresAt,
		}); err != nil {
			t.Fatal(err)
		}
		req := DeploymentPreviewRequest{
			UpdateIDs: []string{cat.Items[0].ID}, EndpointIDs: []string{id},
			WindowStart: now.Add(10 * time.Second).Format(time.RFC3339),
			WindowEnd:   now.Add(30 * time.Minute).Format(time.RFC3339),
		}
		recPreview, resp, rawPreview := deploymentPostPreview(t, srv, admin, req)
		if recPreview.StatusCode != http.StatusCreated {
			t.Fatalf("approval preview = %d: %s", recPreview.StatusCode, rawPreview)
		}
		if len(resp.Manifest.Targets) != 1 || resp.Manifest.Targets[0].Disposition.State != updates.DispositionApproved {
			t.Fatalf("approval target = %+v", resp.Manifest.Targets)
		}
		clk.Advance(30 * time.Second)
		rec, raw := deploymentConfirmRequest(t, srv, admin, resp.Manifest, nil)
		if rec.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "preview_stale") {
			t.Fatalf("approval expiry confirm = %d: %s", rec.StatusCode, raw)
		}
		var conflict DeploymentConflictResponse
		_ = json.Unmarshal(raw, &conflict)
		if conflict.Diff == nil || !conflict.Diff.Changed || len(conflict.Diff.TargetsChanged) != 1 ||
			len(conflict.Diff.Changes) == 0 {
			t.Fatalf("approval expiry diff = %+v", conflict.Diff)
		}
		fieldNames := map[string]bool{}
		for _, f := range conflict.Diff.TargetsChanged[0].Fields {
			fieldNames[f.Field] = true
		}
		if !fieldNames["disposition"] {
			t.Fatalf("approval expiry changed fields = %+v", conflict.Diff.TargetsChanged[0].Fields)
		}
		if n := deploymentDBCount(t, srv, "patch_operations"); n != 0 {
			t.Fatalf("expired disposition approval created operations: %d", n)
		}
	})
	t.Run("schedule expiry", func(t *testing.T) {
		srv, clk, admin := newDeploymentPreviewServer(t)
		now := clk.Now()
		host := "schedule-expiry-host"
		id := deploymentEnroll(t, srv, host, "Ubuntu 24.04")
		deploymentCheckin(t, srv, id, "debian", "apt", true, true)
		cand := dashCandidate("schedulepkg", "2.0-1", "unknown", []string{"Updates"}, nil, "Schedule package update")
		cand.CVEs = nil
		at := now.Add(-5 * time.Minute)
		deploymentApplySnapshot(t, srv, host, id, "SCHED-REP", at,
			deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, cand))
		cat, err := srv.updates.ListCatalog(context.Background(), updates.CatalogFilter{Query: "schedulepkg"})
		if err != nil || len(cat.Items) != 1 {
			t.Fatalf("catalog lookup: %+v err=%v", cat.Items, err)
		}
		expMin := 10
		req := DeploymentPreviewRequest{
			UpdateIDs: []string{cat.Items[0].ID}, EndpointIDs: []string{id},
			WindowStart:      now.Add(time.Minute).Format(time.RFC3339),
			WindowEnd:        now.Add(5 * time.Minute).Format(time.RFC3339),
			ExpiresInMinutes: &expMin,
		}
		recPreview, resp, rawPreview := deploymentPostPreview(t, srv, admin, req)
		if recPreview.StatusCode != http.StatusCreated {
			t.Fatalf("schedule preview = %d: %s", recPreview.StatusCode, rawPreview)
		}
		clk.Advance(6 * time.Minute)
		rec, raw := deploymentConfirmRequest(t, srv, admin, resp.Manifest, nil)
		if rec.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "schedule_expired") {
			t.Fatalf("schedule expiry confirm = %d: %s", rec.StatusCode, raw)
		}
		if n := deploymentDBCount(t, srv, "patch_operations"); n != 0 {
			t.Fatalf("expired schedule created operations: %d", n)
		}
	})
}
