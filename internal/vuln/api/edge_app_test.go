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
	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

func edgeAppCapability(now time.Time, ready bool, reason string) patchwire.PatchCapability {
	cap := managedTestCapability("windows", "windows_update")
	cap.ObservedAt = now
	cap.Service = patchwire.OKCheck(now)
	cap.Privilege = patchwire.OKCheck(now)
	cap.AdapterCheck = patchwire.OKCheck(now)
	cap.SourceReachability = patchwire.OKCheck(now)
	cap.UpdateDataFreshness = patchwire.BlockedCheck(patchwire.BlockedReasonStaleUpdateData, now)
	cap.Ready = false
	cap.BlockedReason = patchwire.BlockedReasonStaleUpdateData
	cap.ApplicationAdapters = []patchwire.ApplicationAdapterCapability{{
		AppID: winapps.AppMicrosoftEdge, DisplayName: winapps.EdgeDisplayName,
		Manager: winapps.EdgeManager, Channel: winapps.ChannelStable, Architecture: winapps.ArchX64,
		AdapterVersion: "1", AdapterCheck: patchwire.OKCheck(now),
		SourceReachability: patchwire.OKCheck(now), MetadataFreshness: patchwire.OKCheck(now),
		Ready: ready, BlockedReason: reason, ObservedAt: now,
	}}
	return cap
}

func edgeCheckinAgent(t *testing.T, srv *Server, token string, cap patchwire.PatchCapability) {
	t.Helper()
	raw, _ := json.Marshal(map[string]any{
		"state": "idle", "phase": "idle", "percent": 100, "message": "watching for work",
		"version": "0.5.1", "os": "Windows 11 Pro", "managed_patching": true,
		"patch_capability": cap, "capabilities": []string{"update-refresh", "managed-patching"},
	})
	rec := request(t, srv.Handler(), "POST", "/api/agents/checkin", string(raw), agentHeaders(token))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("edge checkin = %d: %s", rec.Code, rec.Body.String())
	}
}

func edgeApplyObservation(t *testing.T, srv *Server, host, agentID, reportID string, at time.Time, snapshot model.UpdateSnapshot, enrich bool) {
	t.Helper()
	snap := snapshot
	if enrich {
		rep := model.Report{ReportID: reportID, UpdateObservations: []model.UpdateSnapshot{snap}}
		srv.enrichWindowsUpdateObservations(context.Background(), &rep)
		snap = rep.UpdateObservations[0]
	}
	rep := model.Report{
		SchemaVersion: "1", ReportID: reportID,
		Metadata: model.ScanMetadata{
			ToolVersion: "test", Mode: "update_refresh", Host: host,
			StartedAt: at.Add(-time.Minute), FinishedAt: &at,
		},
		Inventory:          model.Inventory{Asset: model.Asset{Hostname: host, OS: "Windows 11 Pro"}, CollectedAt: at},
		UpdateObservations: []model.UpdateSnapshot{snap},
	}
	rec := model.RunRecord{ID: reportID, Host: host, AgentID: agentID, StartedAt: at.Add(-time.Minute), FinishedAt: at, Mode: "update_refresh", ToolVersion: "test"}
	if err := srv.updates.ApplyReport(context.Background(), rep, rec); err != nil {
		t.Fatalf("apply edge update report: %v", err)
	}
}

func TestEdgeCuratedAppUpdateWorkflowPreviewWireAndVerification(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	clk.t = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	admin = signIn(t, srv.Handler(), "admin", testPassword)
	now := clk.Now().UTC()
	agentID, token := enrollAgent(t, srv, "win11")
	edgeCheckinAgent(t, srv, token, edgeAppCapability(now, true, ""))

	installed := winapps.InstalledEdge{
		Found: true, Version: "159.0.4402.55", Channel: winapps.ChannelStable,
		Architecture: winapps.ArchX64, Scope: winapps.ScopeMachine,
		Publisher: "Microsoft Corporation", BinarySignatureOK: true,
	}
	snap := winapps.EdgeUpdateSnapshot(installed, "AMD64", winapps.Default(), now)
	// The server-side enrichment must validate the allowlisted target and fill exact metadata.
	edgeApplyObservation(t, srv, "win11", agentID, "EDGE-REP-1", now, snap, true)

	var list updateWorkbenchListResponse
	rec := endpointTestHTTP(t, srv.Handler(), "GET", "/api/updates?kind=app&source=edge_enterprise", "", admin, &list)
	if rec.Code != http.StatusOK || len(list.Items) != 1 {
		t.Fatalf("edge update list = %d items=%d body=%s", rec.Code, len(list.Items), rec.Body.String())
	}
	item := list.Items[0]
	if item.Provider != winapps.ProviderWindowsApp || item.Kind != "app" || item.TargetVersion != "159.0.4402.78" ||
		!item.Deployable || len(item.CVEs) != 2 || item.Severity != "high" {
		t.Fatalf("edge catalog item = %+v", item)
	}
	if len(item.Observations) != 1 || !item.Observations[0].AdapterSupported || !item.Observations[0].EligibleForDeployment || item.Observations[0].BlockedReason != "" {
		t.Fatalf("edge observation capability enrichment = %+v", item.Observations)
	}

	canary := 0
	maxConc := 1
	req := DeploymentPreviewRequest{
		UpdateIDs: []string{item.ID}, EndpointIDs: []string{agentID},
		WindowStart: now.Add(-time.Minute).Format(time.RFC3339), WindowEnd: now.Add(time.Hour).Format(time.RFC3339),
		CanaryCount: &canary, MaxConcurrency: &maxConc, Name: "Edge stable x64 pilot",
	}
	previewRec, resp, raw := deploymentPostPreview(t, srv, admin, req)
	if previewRec.StatusCode != http.StatusCreated {
		t.Fatalf("edge preview = %d: %s", previewRec.StatusCode, raw)
	}
	if resp.Manifest.Summary.EligibleTargets != 1 || len(resp.Manifest.Targets) != 1 {
		t.Fatalf("edge preview summary = %+v targets=%+v exclusions=%+v", resp.Manifest.Summary, resp.Manifest.Targets, resp.Manifest.Exclusions)
	}
	target := resp.Manifest.Targets[0]
	if target.Provider != winapps.ProviderWindowsApp || target.Manager != winapps.EdgeManager || target.Kind != patchwire.KindApplicationUpgrade ||
		target.ApplicationID != winapps.AppMicrosoftEdge || target.ApplicationChannel != winapps.ChannelStable ||
		target.PackageArchitecture != winapps.ArchX64 || target.PackageName != winapps.EdgeDisplayName ||
		target.TargetVersion != "159.0.4402.78" || target.InstalledVersion != "159.0.4402.55" ||
		target.RestartRequired || len(target.CVEs) != 2 {
		t.Fatalf("edge frozen target = %+v", target)
	}
	if n := deploymentDBCount(t, srv, "patch_operations"); n != 0 {
		t.Fatalf("preview created operations: %d", n)
	}
	confirmRec, confirmRaw := deploymentConfirmRequest(t, srv, admin, resp.Manifest, nil)
	if confirmRec.StatusCode != http.StatusCreated {
		t.Fatalf("edge confirm = %d: %s", confirmRec.StatusCode, confirmRaw)
	}
	var confirmed DeploymentConfirmResponse
	if err := json.Unmarshal(confirmRaw, &confirmed); err != nil {
		t.Fatal(err)
	}
	if len(confirmed.OperationIDs) != 1 {
		t.Fatalf("confirm = %+v", confirmed)
	}

	claim, claimRaw := deploymentClaimTask(t, srv, token)
	if claim.Task.Kind != "patch" || claim.Task.Patch == nil {
		t.Fatalf("edge patch claim = %+v body=%s", claim.Task, claimRaw)
	}
	op := claim.Task.Patch
	if op.Manager != winapps.EdgeManager || op.Kind != patchwire.KindApplicationUpgrade || op.ApplicationID != winapps.AppMicrosoftEdge ||
		op.ApplicationChannel != winapps.ChannelStable || op.PackageArchitecture != winapps.ArchX64 ||
		op.TargetVersion != "159.0.4402.78" || op.UpdateID != winapps.UpdateID(winapps.AppMicrosoftEdge, winapps.ChannelStable, winapps.ArchX64) {
		t.Fatalf("edge wire operation = %+v", op)
	}
	if op.Authorization == nil || op.Authorization.PayloadDigest != patchwire.ComputePayloadDigest(*op) {
		t.Fatalf("edge wire authorization digest = %+v want=%s", op.Authorization, patchwire.ComputePayloadDigest(*op))
	}
	if strings.Contains(string(claimRaw), "http://") || strings.Contains(string(claimRaw), "https://") || strings.Contains(string(claimRaw), "msedge.sf.dl") {
		t.Fatalf("wire payload leaked an installer URL: %s", claimRaw)
	}

	// Simulate the adapter's successful observed result and durable delivery.
	finished := now.Add(2 * time.Minute)
	resultBody, _ := json.Marshal(map[string]any{
		"task_id": claim.Task.ID, "attempt": claim.Task.Attempt,
		"result": map[string]any{
			"operation_id": op.ID, "attempt_id": op.AttemptID, "status": "done", "healthy": true,
			"before_version": "159.0.4402.55", "after_version": "159.0.4402.78",
			"changed": true, "change_state": "installed", "stage": "installed", "completed_at": finished,
			"note": "Microsoft Edge updated via signed Enterprise MSI",
		},
	})
	res := request(t, srv.Handler(), "POST", "/api/agents/patch-result", string(resultBody), agentHeaders(token))
	if res.Code != http.StatusOK {
		t.Fatalf("edge patch result = %d: %s", res.Code, res.Body.String())
	}
	scanTask := claimAgentTask(t, srv, token)
	if scanTask.ID == "" || scanTask.Kind != "scan" {
		t.Fatalf("edge verification scan task = %+v", scanTask)
	}
	verifyFinished := finished.Add(time.Minute)
	verifyRep := model.Report{
		SchemaVersion: "1", ReportID: "SCAN-EDGE-VERIFY",
		Metadata: model.ScanMetadata{
			ToolVersion: "test", Mode: "local", Host: "win11", Complete: boolPtr(true),
			StartedAt: finished.Add(10 * time.Second), FinishedAt: &verifyFinished,
			EvidenceCompleteness: map[string]model.ScopeCompleteness{
				string(model.EvidenceScopePackages): {Complete: true}, string(model.EvidenceScopeApplications): {Complete: true},
			},
			BootID: "WINBOOT-TEST",
		},
		Inventory: model.Inventory{
			Asset: model.Asset{Hostname: "win11", OS: "Windows", OSVersion: "11"}, CollectedAt: verifyFinished,
			Packages: []model.Package{{
				Name: "Microsoft Edge", Version: "159.0.4402.78", Publisher: "Microsoft Corporation",
				Ecosystem: model.EcosystemWindows, Arch: "x64", Scope: "machine",
			}},
		},
	}
	uploadTaskReport(t, srv, token, scanTask.ID, scanTask.Attempt, verifyRep)

	var opDetail struct {
		Operation struct {
			ID         string `json:"id"`
			State      string `json:"state"`
			ScanTaskID string `json:"scan_task_id"`
		} `json:"operation"`
	}
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/operations/"+confirmed.OperationIDs[0], "", admin, &opDetail)
	if rec.Code != http.StatusOK || opDetail.Operation.State != "verified" || opDetail.Operation.ScanTaskID == "" {
		t.Fatalf("edge verified operation = %d %+v body=%s", rec.Code, opDetail.Operation, rec.Body.String())
	}
	var receipts struct {
		Items []struct {
			ID                   string `json:"id"`
			Outcome              string `json:"outcome"`
			VerificationReportID string `json:"verification_report_id"`
			EvidenceScope        string `json:"evidence_scope"`
			Reason               string `json:"reason"`
		} `json:"items"`
	}
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/fix-verify/receipts?asset=win11", "", admin, &receipts)
	if rec.Code != http.StatusOK || len(receipts.Items) != 1 || receipts.Items[0].Outcome != "verified" ||
		receipts.Items[0].EvidenceScope != string(model.EvidenceScopeApplications) ||
		!strings.Contains(receipts.Items[0].Reason, "Microsoft Edge installed at 159.0.4402.78") {
		t.Fatalf("edge receipt = %d %+v", rec.Code, receipts.Items)
	}
}

func boolPtr(b bool) *bool { return &b }

func TestEdgeCuratedAppUnknownCapabilityBlockedAndUnsupportedSnapshot(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	clk.t = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	admin = signIn(t, srv.Handler(), "admin", testPassword)
	now := clk.Now().UTC()
	agentID, token := enrollAgent(t, srv, "win-old")
	// Simulate an older agent that only advertises the OS adapter (no curated app adapter).
	oldCap := managedTestCapability("windows", "windows_update")
	oldCap.ObservedAt = now
	oldCap.Ready = true
	edgeCheckinAgent(t, srv, token, oldCap)
	installed := winapps.InstalledEdge{
		Found: true, Version: "159.0.4402.55", Channel: winapps.ChannelStable,
		Architecture: winapps.ArchX64, Scope: winapps.ScopeMachine,
		Publisher: "Microsoft Corporation", BinarySignatureOK: true,
	}
	snap := winapps.EdgeUpdateSnapshot(installed, "AMD64", winapps.Default(), now)
	edgeApplyObservation(t, srv, "win-old", agentID, "EDGE-OLD-REP", now, snap, true)
	var catalog struct {
		Items []model.UpdateCatalogItem `json:"items"`
	}
	rec := endpointTestHTTP(t, srv.Handler(), "GET", "/api/updates?kind=app&source=edge_enterprise", "", admin, &catalog)
	if rec.Code != http.StatusOK || len(catalog.Items) != 1 {
		t.Fatalf("edge catalog = %d %s", rec.Code, rec.Body.String())
	}
	item := catalog.Items[0]
	if item.Deployable || len(item.Observations) != 1 || item.Observations[0].EligibleForDeployment ||
		item.Observations[0].AdapterSupported || item.Observations[0].BlockedReason != patchwire.BlockedReasonUnsupportedManager {
		t.Fatalf("old agent app observation = %+v item deployable=%v", item.Observations, item.Deployable)
	}
	canary := 0
	req := DeploymentPreviewRequest{
		UpdateIDs: []string{item.ID}, EndpointIDs: []string{agentID},
		WindowStart: now.Add(-time.Minute).Format(time.RFC3339), WindowEnd: now.Add(time.Hour).Format(time.RFC3339),
		CanaryCount: &canary, Name: "Old agent must block app deployment",
	}
	previewRec, resp, raw := deploymentPostPreview(t, srv, admin, req)
	if previewRec.StatusCode != http.StatusCreated || resp.Manifest.Summary.EligibleTargets != 0 || len(resp.Manifest.Exclusions) == 0 ||
		resp.Manifest.Exclusions[0].Reason != patchwire.BlockedReasonUnsupportedManager {
		t.Fatalf("blocked app preview = %d %s", previewRec.StatusCode, raw)
	}
	// Forged / non-allowlisted release identity must be rejected server-side.
	bad := model.Report{ReportID: "REP-BAD", UpdateObservations: []model.UpdateSnapshot{{
		Provider: winapps.ProviderWindowsApp, Platform: "windows", Source: winapps.EdgeSource,
		Status: model.UpdateSourceFreshComplete, Freshness: "fresh", CollectedAt: now,
		Candidates: []model.UpdateCandidate{{
			UpdateID:      winapps.UpdateID(winapps.AppMicrosoftEdge, winapps.ChannelStable, winapps.ArchX64),
			TargetVersion: "999.0.0.0", InstalledVersion: "159.0.4402.55", State: model.UpdateStateOffered,
			PackageName: winapps.EdgePackageID, Architecture: winapps.ArchX64,
		}},
	}}}
	srv.enrichWindowsUpdateObservations(context.Background(), &bad)
	if bad.UpdateObservations[0].Status != model.UpdateSourceUnsupported ||
		!strings.Contains(bad.UpdateObservations[0].Reason, "not_allowlisted") || len(bad.UpdateObservations[0].Candidates) != 0 {
		t.Fatalf("forged app snapshot not rejected: %+v", bad.UpdateObservations[0])
	}
	// Missing Edge is an explicit unsupported source, never clean/zero.
	empty := winapps.EdgeUpdateSnapshot(winapps.InstalledEdge{}, "AMD64", winapps.Default(), now)
	if empty.Status != model.UpdateSourceUnsupported || !strings.Contains(empty.Reason, "not installed") {
		t.Fatalf("missing Edge snapshot = %+v", empty)
	}
	// Capability state for a paid/ready app adapter is visible through the updates API.
	readyCap := edgeAppCapability(now, false, patchwire.BlockedReasonMissingPrivilege)
	edgeCheckinAgent(t, srv, token, readyCap)
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/updates?kind=app&source=edge_enterprise", "", admin, &catalog)
	if rec.Code != http.StatusOK || len(catalog.Items) != 1 ||
		catalog.Items[0].Observations[0].AdapterBlockedReason != patchwire.BlockedReasonMissingPrivilege {
		t.Fatalf("blocked app capability API = %d %+v", rec.Code, catalog.Items)
	}
}
