package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	vulnagent "github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/auth"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/updates"
)

type deploymentClaimResponse struct {
	Task struct {
		ID      string               `json:"id"`
		Kind    string               `json:"kind"`
		Attempt int                  `json:"attempts"`
		Patch   *patchwire.Operation `json:"patch"`
	} `json:"task"`
}

func deploymentClaimTask(t *testing.T, srv *Server, token string) (deploymentClaimResponse, []byte) {
	t.Helper()
	rec := request(t, srv.Handler(), "POST", "/api/agents/tasks/claim?wait=0", "", agentHeaders(token))
	if rec.Code == http.StatusNoContent {
		return deploymentClaimResponse{}, rec.Body.Bytes()
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("claim = %d: %s", rec.Code, rec.Body.String())
	}
	var out deploymentClaimResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("claim decode: %v\n%s", err, rec.Body.String())
	}
	return out, rec.Body.Bytes()
}

func TestDeploymentPreviewNoCVEExactTargetsForAPTDNAndWindowsThroughAgentWire(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	ctx := context.Background()
	now := clk.Now().UTC()
	at := now.Add(-10 * time.Minute)
	aptID, aptToken := enrollAgent(t, srv, "e2e-apt")
	dnfID, dnfToken := enrollAgent(t, srv, "e2e-dnf")
	winID, winToken := enrollAgent(t, srv, "e2e-win")
	deploymentCheckin(t, srv, aptID, "debian", "apt", true, true)
	deploymentCheckin(t, srv, dnfID, "rhel", "dnf", true, true)
	deploymentCheckin(t, srv, winID, "windows", "windows_update", true, true)

	aptSnap := deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, model.UpdateCandidate{
		UpdateID: "curl", Revision: "8.5.0-2", PackageName: "curl", Architecture: "amd64",
		TargetVersion: "8.5.0-2", OfferedVersion: "8.5.0-2", InstalledVersion: "8.5.0-1",
		Title: "Upgrade curl (amd64)", Vendor: "Ubuntu", Classifications: []string{"Updates"},
		Severity: "unknown", Source: "dash-main", State: model.UpdateStateOffered, Applicability: "eligible",
	})
	deploymentApplySnapshot(t, srv, "e2e-apt", aptID, "E2E-APT-REP", at, aptSnap)

	dnfSnap := model.UpdateSnapshot{
		Provider: "dnf", Platform: "rhel", Source: "rocky-baseos", SourceKind: "native",
		Status: model.UpdateSourceFreshComplete, Freshness: "fresh", CollectedAt: at,
		Product: "Rocky Linux 9.4", Build: "9.4", Architecture: "x86_64",
		Candidates: []model.UpdateCandidate{{
			UpdateID: "curl", Revision: "8.0-1.el9", PackageName: "curl", Architecture: "x86_64",
			TargetVersion: "8.0-1.el9", OfferedVersion: "8.0-1.el9", InstalledVersion: "7.76.1-29.el9",
			Title: "Upgrade curl (x86_64)", Vendor: "Rocky", Classifications: []string{"Updates"},
			Severity: "unknown", Source: "rocky-baseos", State: model.UpdateStateOffered, Applicability: "eligible",
		}},
	}
	deploymentApplySnapshot(t, srv, "e2e-dnf", dnfID, "E2E-DNF-REP", at, dnfSnap)

	winSnap := model.UpdateSnapshot{
		Provider: "windows_update", Platform: "windows", Source: "wuauserv", SourceKind: "native",
		Status: model.UpdateSourceFreshComplete, Freshness: "fresh", CollectedAt: at,
		Product: "Windows 11 Pro", Build: "10.0.22631.5000", Architecture: "AMD64",
		Candidates: []model.UpdateCandidate{{
			UpdateID: "11111111-2222-3333-4444-555555555555", Revision: "1", PackageName: "KB5068865",
			Architecture: "x64", KB: "KB5068865", KBs: []string{"KB5068865"},
			TargetVersion: "10.0.22631.6199", TargetBuild: "10.0.22631.6199", OfferedVersion: "10.0.22631.6199",
			InstalledVersion: "10.0.22631.5000", Title: "Windows cumulative update", Vendor: "Microsoft",
			Classifications: []string{"Security Updates"}, Severity: "unknown", Source: "wuauserv",
			State: model.UpdateStateOffered, Applicability: "eligible",
		}},
	}
	deploymentApplySnapshot(t, srv, "e2e-win", winID, "E2E-WIN-REP", at, winSnap)

	cat, err := srv.updates.ListCatalog(ctx, updates.CatalogFilter{PageSize: 100})
	if err != nil {
		t.Fatal(err)
	}
	var aptItem, dnfItem, winItem *model.UpdateCatalogItem
	for i := range cat.Items {
		it := &cat.Items[i]
		switch it.Provider {
		case "apt":
			if it.PackageName == "curl" {
				aptItem = it
			}
		case "dnf":
			if it.PackageName == "curl" {
				dnfItem = it
			}
		case "windows_update":
			winItem = it
		}
	}
	if aptItem == nil || dnfItem == nil || winItem == nil {
		t.Fatalf("missing catalog items: %+v", cat.Items)
	}
	for _, it := range []*model.UpdateCatalogItem{aptItem, dnfItem, winItem} {
		if len(it.CVEs) != 0 || !it.Deployable {
			t.Fatalf("expected no-CVE deployable update: %+v", it)
		}
	}
	canary := 0
	maxConc := 4
	req := DeploymentPreviewRequest{
		UpdateIDs:   []string{aptItem.ID, dnfItem.ID, winItem.ID},
		EndpointIDs: []string{aptID, dnfID, winID},
		WindowStart: now.Add(-time.Minute).Format(time.RFC3339),
		WindowEnd:   now.Add(time.Hour).Format(time.RFC3339),
		CanaryCount: &canary, MaxConcurrency: &maxConc, Name: "No-CVE cross-platform rollout",
	}
	rec, resp, raw := deploymentPostPreview(t, srv, admin, req)
	if rec.StatusCode != http.StatusCreated {
		t.Fatalf("preview = %d: %s", rec.StatusCode, raw)
	}
	if resp.Manifest.Summary.EligibleTargets != 3 || resp.Manifest.Summary.NoCVETargets != 3 ||
		resp.Manifest.Summary.CVELinkedTargets != 0 || len(resp.Manifest.Targets) != 3 ||
		len(resp.Manifest.Canaries.EndpointIDs) != 0 || len(resp.Manifest.Batches) != 1 || len(resp.Manifest.Batches[0].EndpointIDs) != 3 {
		t.Fatalf("preview summary = %+v targets=%+v batches=%+v", resp.Manifest.Summary, resp.Manifest.Targets, resp.Manifest.Batches)
	}
	byPlatform := map[string]DeploymentTarget{}
	for _, tgt := range resp.Manifest.Targets {
		byPlatform[tgt.Platform] = tgt
	}
	aptT, dnfT, winT := byPlatform["debian"], byPlatform["rhel"], byPlatform["windows"]
	if aptT.PackageName != "curl" || aptT.PackageArchitecture != "amd64" || aptT.TargetVersion != "8.5.0-2" ||
		aptT.InstalledVersion != "8.5.0-1" || aptT.UpdateID != "curl" || aptT.Revision != "8.5.0-2" ||
		aptT.Manager != "apt" || aptT.Kind != patchwire.KindPackageUpgrade || len(aptT.CVEs) != 0 {
		t.Fatalf("apt target = %+v", aptT)
	}
	if dnfT.PackageName != "curl" || dnfT.PackageArchitecture != "x86_64" || dnfT.TargetVersion != "8.0-1.el9" ||
		dnfT.InstalledVersion != "7.76.1-29.el9" || dnfT.UpdateID != "curl" || dnfT.Revision != "8.0-1.el9" ||
		dnfT.Manager != "dnf" || dnfT.Kind != patchwire.KindPackageUpgrade || len(dnfT.CVEs) != 0 {
		t.Fatalf("dnf target = %+v", dnfT)
	}
	if winT.UpdateID != "11111111-2222-3333-4444-555555555555" || winT.Revision != "1" ||
		winT.KB != "KB5068865" || winT.TargetBuild != "10.0.22631.6199" ||
		winT.InstalledVersion != "10.0.22631.5000" || winT.Manager != "windows_update" ||
		winT.Kind != patchwire.KindWindowsCumulative || len(winT.CVEs) != 0 {
		t.Fatalf("windows target = %+v", winT)
	}
	confirmRec, confirmRaw := deploymentConfirmRequest(t, srv, admin, resp.Manifest, nil)
	if confirmRec.StatusCode != http.StatusCreated {
		t.Fatalf("confirm = %d: %s", confirmRec.StatusCode, confirmRaw)
	}
	var confirmed DeploymentConfirmResponse
	if err := json.Unmarshal(confirmRaw, &confirmed); err != nil {
		t.Fatal(err)
	}
	if confirmed.CampaignID == "" || len(confirmed.OperationIDs) != 3 || confirmed.Idempotent {
		t.Fatalf("confirm response = %+v", confirmed)
	}
	if n := deploymentDBCount(t, srv, "patch_operations"); n != 3 {
		t.Fatalf("operations = %d", n)
	}
	if n := deploymentDBCount(t, srv, "patch_campaigns"); n != 1 {
		t.Fatalf("campaigns = %d", n)
	}
	claims := map[string]struct {
		agentID string
		token   string
		rec     deploymentClaimResponse
		raw     []byte
	}{
		"debian":  {agentID: aptID, token: aptToken},
		"rhel":    {agentID: dnfID, token: dnfToken},
		"windows": {agentID: winID, token: winToken},
	}
	for platform, c := range claims {
		claim, rawClaim := deploymentClaimTask(t, srv, c.token)
		if claim.Task.ID == "" || claim.Task.Kind != "patch" || claim.Task.Patch == nil {
			t.Fatalf("%s claim = %s", platform, rawClaim)
		}
		op := claim.Task.Patch
		if op.Authorization == nil || op.Authorization.Status != patchwire.AuthorizationStatusAuthorized ||
			op.Authorization.ManifestID != resp.Manifest.ID || op.Authorization.ManifestDigest != resp.Manifest.Digest ||
			op.Authorization.ManifestExpiresAt == nil ||
			!op.Authorization.ManifestExpiresAt.UTC().Equal(resp.Manifest.ExpiresAt.UTC()) ||
			op.Authorization.PayloadDigest == "" {
			t.Fatalf("%s wire authorization = %+v", platform, op.Authorization)
		}
		if err := vulnagent.ValidatePatchAuthorization(*op, c.agentID, now); err != nil {
			t.Fatalf("%s wire authorization rejected by agent: %v (%+v)", platform, err, op)
		}
		if strings.Contains(string(rawClaim), `"command"`) || strings.Contains(string(rawClaim), `"script"`) {
			t.Fatalf("%s task wire contains a command/script field: %s", platform, rawClaim)
		}
		c.rec, c.raw = claim, rawClaim
		claims[platform] = c
	}
	// Exact approved targets reached each endpoint task payload.
	if op := claims["debian"].rec.Task.Patch; op.PackageName != "curl" || op.TargetVersion != "8.5.0-2" ||
		op.UpdateID != "curl" || op.PackageArchitecture != "amd64" || op.Manager != "apt" || op.Kind != patchwire.KindPackageUpgrade {
		t.Fatalf("apt wire = %+v", op)
	}
	if op := claims["rhel"].rec.Task.Patch; op.PackageName != "curl" || op.TargetVersion != "8.0-1.el9" ||
		op.UpdateID != "curl" || op.PackageArchitecture != "x86_64" || op.Manager != "dnf" || op.Kind != patchwire.KindPackageUpgrade {
		t.Fatalf("dnf wire = %+v", op)
	}
	if op := claims["windows"].rec.Task.Patch; op.UpdateID != "11111111-2222-3333-4444-555555555555" ||
		op.RevisionNumber != 1 || op.KB != "KB5068865" || op.TargetBuild != "10.0.22631.6199" ||
		op.Manager != "windows_update" || op.Kind != patchwire.KindWindowsCumulative {
		t.Fatalf("windows wire = %+v", op)
	}
	// Agent rejects tampered payload, wrong endpoint and expired manifest.
	winOp := *claims["windows"].rec.Task.Patch
	tampered := winOp
	tampered.TargetBuild = "10.0.22631.9999"
	if err := vulnagent.ValidatePatchAuthorization(tampered, winID, now); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("tampered wire accepted: %v", err)
	}
	if err := vulnagent.ValidatePatchAuthorization(winOp, aptID, now); err == nil || !strings.Contains(err.Error(), "different endpoint") {
		t.Fatalf("wrong endpoint accepted: %v", err)
	}
	expiredAuth := *winOp.Authorization
	expired := now.Add(-time.Second)
	expiredAuth.ManifestExpiresAt = &expired
	expiredOp := winOp
	expiredOp.Authorization = &expiredAuth
	if err := vulnagent.ValidatePatchAuthorization(expiredOp, winID, now); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired manifest accepted: %v", err)
	}
	// Duplicate claim/task delivery fails closed and repeated confirm is idempotent.
	dupClaim, _ := deploymentClaimTask(t, srv, winToken)
	if dupClaim.Task.ID != "" || dupClaim.Task.Patch != nil {
		t.Fatalf("duplicate claim returned %+v", dupClaim)
	}
	if n := deploymentDBCount(t, srv, "agent_tasks"); n != 3 {
		t.Fatalf("tasks = %d", n)
	}
	repeatRec, repeatRaw := deploymentConfirmRequest(t, srv, admin, resp.Manifest, nil)
	if repeatRec.StatusCode != http.StatusOK {
		t.Fatalf("repeat confirm = %d: %s", repeatRec.StatusCode, repeatRaw)
	}
	var repeat DeploymentConfirmResponse
	_ = json.Unmarshal(repeatRaw, &repeat)
	if !repeat.Idempotent || repeat.CampaignID != confirmed.CampaignID || len(repeat.OperationIDs) != 3 {
		t.Fatalf("repeat confirm = %+v", repeat)
	}
	if n := deploymentDBCount(t, srv, "patch_operations"); n != 3 {
		t.Fatalf("repeat confirm created operations: %d", n)
	}
	if n := deploymentDBCount(t, srv, "agent_tasks"); n != 3 {
		t.Fatalf("repeat confirm created tasks: %d", n)
	}
}

func TestDeploymentPreviewDirectLegacyRoutesCannotBypassManifestGateAndFindingFlowStillWorks(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	if _, err := srv.auth.AddUser("victor", "viewer-password-123", auth.RoleViewer); err != nil {
		t.Fatal(err)
	}
	viewer := signIn(t, srv.Handler(), "victor", "viewer-password-123")
	rec := request(t, srv.Handler(), "POST", "/api/patch/campaigns",
		`{"name":"viewer-bypass","operation_ids":["POP-x"],"window_start":"2026-11-14T13:00:00Z","window_end":"2026-11-14T14:00:00Z","max_concurrency":1}`,
		map[string]string{"Origin": "http://example.com", "Cookie": viewer.Name + "=" + viewer.Value})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer legacy campaign = %d: %s", rec.Code, rec.Body.String())
	}
	// A manifest-bound operation cannot be approved through the old approve or
	// campaign endpoints; only preview confirmation may advance it.
	host := "legacy-bypass-host"
	agentID := deploymentEnroll(t, srv, host, "Ubuntu 24.04")
	deploymentCheckin(t, srv, agentID, "debian", "apt", true, true)
	now := clk.Now().UTC()
	manifestBoundPlan, _ := json.Marshal(map[string]any{
		"action_id": "ACT-MANIFEST-BYPASS", "asset": host, "product": "openssl",
		"target_version": "3.0.13-1ubuntu3.9", "package_name": "openssl", "package_architecture": "amd64",
		"kind": "debian_package", "platform": "debian", "manager": "apt", "status": "verified", "readiness": "ready",
		"deployment_manifest_id": "PVW-FAKE", "deployment_manifest_digest": "sha256:" + strings.Repeat("a", 64),
		"deployment_manifest_expires_at": now.Add(30 * time.Minute).Format(time.RFC3339),
	})
	op, err := srv.patchops.RequestOperation(context.Background(), patchops.OperationRequest{
		ActionID: "ACT-MANIFEST-BYPASS", ActionKey: "bypass", ActionLabel: "Bypass attempt",
		Asset: host, AgentID: agentID, Platform: "debian", Kind: patchwire.KindPackageUpgrade, Manager: "apt",
		PackageName: "openssl", InstalledVersion: "1.0", TargetVersion: "3.0.13-1ubuntu3.9",
		PlanJSON: string(manifestBoundPlan), RequestedBy: "admin",
	})
	if err != nil {
		t.Fatalf("insert manifest-bound op: %v", err)
	}
	windowBody := map[string]any{
		"window_start":  now.Add(time.Minute).Format(time.RFC3339),
		"window_end":    now.Add(30 * time.Minute).Format(time.RFC3339),
		"reboot_policy": "manual",
	}
	rawWindow, _ := json.Marshal(windowBody)
	approveRec := request(t, srv.Handler(), "POST", "/api/patch/operations/"+op.ID+"/approve", string(rawWindow),
		map[string]string{"Origin": "http://example.com", "Cookie": admin.Name + "=" + admin.Value})
	if approveRec.Code != http.StatusConflict || !strings.Contains(approveRec.Body.String(), "manifest") {
		t.Fatalf("legacy approve manifest-bound = %d: %s", approveRec.Code, approveRec.Body.String())
	}
	campaignBody, _ := json.Marshal(map[string]any{
		"name": "bypass", "operation_ids": []string{op.ID},
		"window_start": windowBody["window_start"], "window_end": windowBody["window_end"],
		"max_concurrency": 1, "canary_count": 0, "reboot_policy": "manual",
	})
	campaignRec := request(t, srv.Handler(), "POST", "/api/patch/campaigns", string(campaignBody),
		map[string]string{"Origin": "http://example.com", "Cookie": admin.Name + "=" + admin.Value})
	if campaignRec.Code != http.StatusConflict || !strings.Contains(campaignRec.Body.String(), "manifest") {
		t.Fatalf("legacy campaign manifest-bound = %d: %s", campaignRec.Code, campaignRec.Body.String())
	}

	// Existing finding-derived legacy flow remains supported through the same
	// capability/opt-in/window gates.
	legacySrv := managedPatchServer(t, true)
	_, token := enrollAgent(t, legacySrv, "legacy-finding-host")
	markManaged(t, legacySrv, token)
	base := time.Now().UTC().Add(-time.Hour)
	postFixReport(t, legacySrv, token, fixReport("SCAN-LEGACY-FINDING", "legacy-finding-host", base, []model.Finding{
		packageFinding("legacy-finding-host", "openssl", "3.0.11-1ubuntu3.1", "3.0.13-1ubuntu3.9", "CVE-2026-3100", "high"),
	}, map[string]model.ScopeCompleteness{"packages": {Complete: true}}))
	var planResp struct {
		Items []struct {
			ActionID string `json:"action_id"`
		} `json:"items"`
	}
	dashGet(t, legacySrv.Handler(), "/api/fix-verify/plan", &planResp)
	if len(planResp.Items) != 1 {
		t.Fatalf("legacy fix plan = %+v", planResp)
	}
	requestRec := request(t, legacySrv.Handler(), "POST", "/api/fix-verify/actions/"+planResp.Items[0].ActionID+"/operations", `{}`, dash())
	if requestRec.Code != http.StatusCreated {
		t.Fatalf("legacy request operation = %d: %s", requestRec.Code, requestRec.Body.String())
	}
	var requested struct {
		Operation patchops.Operation `json:"operation"`
	}
	_ = json.Unmarshal(requestRec.Body.Bytes(), &requested)
	if requested.Operation.ID == "" || requested.Operation.State != patchops.StateAwaitingApproval {
		t.Fatalf("legacy requested op = %+v", requested)
	}
	start := time.Now().UTC().Add(time.Minute).Format(time.RFC3339)
	end := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	approveLegacy := request(t, legacySrv.Handler(), "POST", "/api/patch/operations/"+requested.Operation.ID+"/approve",
		fmt.Sprintf(`{"window_start":%q,"window_end":%q,"reboot_policy":"manual"}`, start, end), dash())
	if approveLegacy.Code != http.StatusOK {
		t.Fatalf("legacy approve = %d: %s", approveLegacy.Code, approveLegacy.Body.String())
	}
	var approved struct {
		Operation patchops.Operation `json:"operation"`
	}
	_ = json.Unmarshal(approveLegacy.Body.Bytes(), &approved)
	if approved.Operation.State != patchops.StateApproved && approved.Operation.State != patchops.StateQueued {
		t.Fatalf("legacy approved state = %s", approved.Operation.State)
	}
}
