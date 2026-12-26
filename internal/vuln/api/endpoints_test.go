package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
)

type endpointFixture struct {
	t   *testing.T
	srv *Server
	clk *clock
	now time.Time
	ids map[string]string
}

func endpointTestHTTP(t *testing.T, h http.Handler, method, path, body string, cookie *http.Cookie, out any) *httptest.ResponseRecorder {
	t.Helper()
	headers := map[string]string{"Origin": "http://example.com"}
	if cookie != nil {
		headers["Cookie"] = cookie.Name + "=" + cookie.Value
	}
	rec := request(t, h, method, path, body, headers)
	if out != nil && rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("%s %s: response is not JSON: %v\n%s", method, path, err, rec.Body.String())
		}
	}
	return rec
}

func endpointTestReport(host, id, agentID string, at time.Time, complete *bool, osName string, windowsPending *bool, findings int, critical, high int) (model.RunRecord, []byte) {
	rep := model.Report{
		SchemaVersion: "1", ReportID: id,
		Metadata: model.ScanMetadata{
			ToolVersion: "test-1.0", Mode: "local", Host: host, Complete: complete,
			StartedAt: at.Add(-2 * time.Minute), FinishedAt: &at,
		},
		Inventory: model.Inventory{
			Asset:       model.Asset{Hostname: host, OS: osName, Arch: "amd64"},
			CollectedAt: at,
		},
		Findings: []model.Finding{},
		Summary: model.Summary{Total: findings, Actionable: findings, KEVCount: 0, BySeverity: map[string]int{
			"critical": critical, "high": high,
		}},
	}
	if windowsPending != nil {
		reasons := []string{}
		if *windowsPending {
			reasons = append(reasons, "CBS reboot pending")
		}
		rep.Inventory.Windows = &model.WindowsState{
			Product: "Windows 11 Pro", Build: "10.0.22631.5000", Architecture: "AMD64",
			PendingReboot: *windowsPending, PendingReasons: reasons,
		}
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		panic(err)
	}
	rec := model.RunRecord{
		ID: id, Host: host, AgentID: agentID, StartedAt: rep.Metadata.StartedAt, FinishedAt: at,
		Complete: complete, Mode: "local", ToolVersion: "test-1.0",
		FindingCount: findings, Actionable: findings, KEVCount: 0, FindingIDs: []string{},
	}
	return rec, raw
}

func (f *endpointFixture) enroll(host, osName string) fleet.Agent {
	f.t.Helper()
	a, _, err := f.srv.fleet.Enroll(context.Background(), host, osName, "0.5.1", "")
	if err != nil {
		f.t.Fatalf("enroll %s: %v", host, err)
	}
	return a
}

func (f *endpointFixture) checkinManaged(ag fleet.Agent, platform, manager string) {
	f.t.Helper()
	cap := managedTestCapability(platform, manager)
	if err := f.srv.fleet.Checkin(context.Background(), ag.ID, fleet.Checkin{
		State: fleet.StateIdle, OS: ag.OS, Version: ag.Version,
		ManagedPatching: true, PatchCapability: &cap, Capabilities: []string{"update-refresh"},
	}); err != nil {
		f.t.Fatalf("checkin %s: %v", ag.ID, err)
	}
}

func (f *endpointFixture) saveRun(host, id, agentID string, at time.Time, complete *bool, osName string, windowsPending *bool, findings, critical, high int) {
	f.t.Helper()
	rec, raw := endpointTestReport(host, id, agentID, at, complete, osName, windowsPending, findings, critical, high)
	if err := f.srv.store.SaveRun(context.Background(), rec, raw); err != nil {
		f.t.Fatalf("save run %s: %v", id, err)
	}
}

func (f *endpointFixture) applyUpdate(host, agentID, reportID string, at time.Time, status string, candidates ...model.UpdateCandidate) {
	f.t.Helper()
	snap := model.UpdateSnapshot{
		Provider: "apt", Platform: "debian", Source: "apt", SourceKind: "native",
		Status: status, Freshness: "fresh", CollectedAt: at,
		Product: "Ubuntu 24.04 LTS", Build: "24.04", Architecture: "amd64",
		Candidates: candidates,
	}
	if status == model.UpdateSourceStale {
		snap.Freshness = "stale"
	}
	if status == model.UpdateSourcePartial {
		snap.Freshness = "partial"
	}
	rep := model.Report{
		SchemaVersion: "1", ReportID: reportID,
		Metadata: model.ScanMetadata{
			ToolVersion: "test-1.0", Mode: "update_refresh", Host: host,
			StartedAt: at.Add(-time.Minute), FinishedAt: &at,
		},
		Inventory:          model.Inventory{Asset: model.Asset{Hostname: host, OS: "Ubuntu", OSVersion: "24.04", Arch: "amd64"}, CollectedAt: at},
		UpdateObservations: []model.UpdateSnapshot{snap},
	}
	rec := model.RunRecord{ID: reportID, Host: host, AgentID: agentID, FinishedAt: at, StartedAt: at.Add(-time.Minute), Mode: "update_refresh", ToolVersion: "test-1.0"}
	if err := f.srv.updates.ApplyReport(context.Background(), rep, rec); err != nil {
		f.t.Fatalf("apply update report %s: %v", reportID, err)
	}
}

func endpointTestCandidate(id, version string) model.UpdateCandidate {
	return model.UpdateCandidate{
		UpdateID: id, Revision: version, PackageName: id, Architecture: "amd64",
		TargetVersion: version, OfferedVersion: version, InstalledVersion: "1.0",
		Title: "Upgrade " + id, Vendor: "Ubuntu", Classifications: []string{"Security Updates"},
		Severity: "high", Source: "apt", State: model.UpdateStateOffered, Applicability: "eligible",
	}
}

func newEndpointFixture(t *testing.T) *endpointFixture {
	t.Helper()
	clk := newClock()
	srv, _ := newAuthedServer(t, clk, func(o *Options) {
		o.Token = "dash-token"
	})
	f := &endpointFixture{t: t, srv: srv, clk: clk, now: clk.Now(), ids: map[string]string{}}
	ctx := context.Background()
	base := f.now
	complete := true
	// 1) Ready active endpoint with two offered native updates and prompt-11 capability.
	ready := f.enroll("ready-host", "Ubuntu 24.04")
	f.checkinManaged(ready, "debian", "apt")
	f.saveRun("ready-host", "SCAN-READY", ready.ID, base.Add(-time.Hour), &complete, "Ubuntu", nil, 2, 0, 2)
	f.applyUpdate("ready-host", ready.ID, "UPD-READY-1", base.Add(-30*time.Minute), model.UpdateSourceFreshComplete,
		endpointTestCandidate("openssl", "3.0.13-1ubuntu3.9"), endpointTestCandidate("curl", "8.5.0-2"))
	f.ids["ready"] = ready.ID
	// 2) Blocked active endpoint with fresh update evidence but no prompt-11 capability.
	blocked := f.enroll("blocked-host", "Ubuntu 24.04")
	if err := srv.fleet.Checkin(ctx, blocked.ID, fleet.Checkin{State: fleet.StateIdle, OS: blocked.OS, ManagedPatching: true}); err != nil {
		t.Fatal(err)
	}
	f.saveRun("blocked-host", "SCAN-BLOCKED", blocked.ID, base.Add(-2*time.Hour), &complete, "Ubuntu", nil, 1, 0, 1)
	f.applyUpdate("blocked-host", blocked.ID, "UPD-BLOCKED-1", base.Add(-30*time.Minute), model.UpdateSourceFreshComplete,
		endpointTestCandidate("zlib1g", "1.3-2"))
	if _, err := srv.store.DB().ExecContext(ctx, `UPDATE agents SET last_seen = ? WHERE id = ?`, base.Add(-10*time.Minute).Format(time.RFC3339), blocked.ID); err != nil {
		t.Fatal(err)
	}
	f.ids["blocked"] = blocked.ID
	// 3) Capability-ready endpoint whose update source is stale; retained candidate is not eligible.
	stale := f.enroll("stale-host", "Ubuntu 24.04")
	f.checkinManaged(stale, "debian", "apt")
	f.saveRun("stale-host", "SCAN-STALE", stale.ID, base.Add(-10*24*time.Hour), &complete, "Ubuntu", nil, 0, 0, 0)
	f.applyUpdate("stale-host", stale.ID, "UPD-STALE-1", base.Add(-30*time.Minute), model.UpdateSourceStale,
		endpointTestCandidate("libssl3", "3.0.13-1ubuntu3.9"))
	f.ids["stale"] = stale.ID
	// 4) Capability-ready endpoint with no update observation yet: unknown, not compliant.
	unknown := f.enroll("unknown-host", "Ubuntu 24.04")
	f.checkinManaged(unknown, "debian", "apt")
	f.ids["unknown"] = unknown.ID
	// 4b) Incomplete collection is distinct from clean and non-compliant states.
	incompleteAg := f.enroll("incomplete-host", "Ubuntu 24.04")
	f.checkinManaged(incompleteAg, "debian", "apt")
	incompleteFalse := false
	f.saveRun("incomplete-host", "SCAN-INCOMPLETE", incompleteAg.ID, base.Add(-time.Hour), &incompleteFalse, "Ubuntu", nil, 0, 0, 0)
	f.ids["incomplete"] = incompleteAg.ID
	// 4c) Legacy report with no completeness verdict is unknown, never complete.
	legacy := f.enroll("legacy-host", "Ubuntu 24.04")
	f.checkinManaged(legacy, "debian", "apt")
	f.saveRun("legacy-host", "SCAN-LEGACY", legacy.ID, base.Add(-time.Hour), nil, "Ubuntu", nil, 0, 0, 0)
	f.ids["legacy"] = legacy.ID
	// 5) Revoked enrolled endpoint with assessment history.
	revoked := f.enroll("revoked-host", "Ubuntu 24.04")
	f.checkinManaged(revoked, "debian", "apt")
	f.saveRun("revoked-host", "SCAN-REVOKED", revoked.ID, base.Add(-3*time.Hour), &complete, "Ubuntu", nil, 0, 0, 0)
	if err := srv.fleet.Revoke(ctx, revoked.ID); err != nil {
		t.Fatal(err)
	}
	f.ids["revoked"] = revoked.ID
	// 6) Duplicate hostname: revoked old identity and active new identity stay separate.
	dupOld := f.enroll("dup-host", "Ubuntu 24.04")
	f.checkinManaged(dupOld, "debian", "apt")
	f.saveRun("dup-host", "SCAN-DUP-OLD", dupOld.ID, base.Add(-4*time.Hour), &complete, "Ubuntu", nil, 0, 0, 0)
	if err := srv.fleet.Revoke(ctx, dupOld.ID); err != nil {
		t.Fatal(err)
	}
	dupNew := f.enroll("dup-host", "Ubuntu 24.04")
	f.checkinManaged(dupNew, "debian", "apt")
	f.saveRun("dup-host", "SCAN-DUP-NEW", dupNew.ID, base.Add(-time.Hour), &complete, "Ubuntu", nil, 0, 0, 0)
	f.applyUpdate("dup-host", dupNew.ID, "UPD-DUP-NEW", base.Add(-30*time.Minute), model.UpdateSourceFreshComplete,
		endpointTestCandidate("bash", "5.2-2"))
	f.ids["dupOld"], f.ids["dupNew"] = dupOld.ID, dupNew.ID
	// 7) Renamed agent: identity stays the enrolled agent ID; observed hostname is distinct.
	renamed := f.enroll("old-name", "Ubuntu 24.04")
	if err := srv.fleet.NoteHostnameMismatch(ctx, renamed.ID, "new-name"); err != nil {
		t.Fatal(err)
	}
	f.ids["renamed"] = renamed.ID
	// 8) Deleted/decommissioned agent receipt remains as an orphaned identity.
	orphan := f.enroll("gone-host", "Ubuntu 24.04")
	f.saveRun("gone-host", "SCAN-GONE", orphan.ID, base.Add(-5*time.Hour), &complete, "Ubuntu", nil, 0, 0, 0)
	if err := srv.fleet.Revoke(ctx, orphan.ID); err != nil {
		t.Fatal(err)
	}
	if err := srv.fleet.Delete(ctx, orphan.ID); err != nil {
		t.Fatal(err)
	}
	f.ids["orphan"] = orphan.ID
	// 9) Scan-only assets (no agent credential), one active and one removed/decommissioned.
	f.saveRun("scan-host", "SCAN-ONLY-1", "", base.Add(-time.Hour), &complete, "Debian", nil, 1, 0, 1)
	f.saveRun("removed-scan", "SCAN-ONLY-REMOVED", "", base.Add(-2*time.Hour), &complete, "Debian", nil, 0, 0, 0)
	if err := srv.fleet.MarkAssetRemoved(ctx, "removed-scan"); err != nil {
		t.Fatal(err)
	}
	// 10) Malformed stored agent identity is preserved as an explicit conflict row.
	badRec, badRaw := endpointTestReport("bad-host", "SCAN-BAD-ID", "bad/id with spaces", base.Add(-time.Hour), &complete, "Linux", nil, 0, 0, 0)
	if err := srv.store.SaveRun(ctx, badRec, badRaw); err != nil {
		t.Fatal(err)
	}
	// 11) Windows endpoint with pending reboot and fresh update evidence.
	win := f.enroll("win-host", "Windows 11 Pro")
	f.checkinManaged(win, "windows", "windows_update")
	pending := true
	f.saveRun("win-host", "SCAN-WIN", win.ID, base.Add(-time.Hour), &complete, "Windows", &pending, 1, 1, 0)
	winRep := model.Report{
		SchemaVersion: "1", ReportID: "UPD-WIN-1",
		Metadata:  model.ScanMetadata{ToolVersion: "test-1.0", Mode: "update_refresh", Host: "win-host", StartedAt: base.Add(-31 * time.Minute), FinishedAt: ptrTime(base.Add(-30 * time.Minute))},
		Inventory: model.Inventory{Asset: model.Asset{Hostname: "win-host", OS: "Windows", OSVersion: "11"}, CollectedAt: base},
		UpdateObservations: []model.UpdateSnapshot{{
			Provider: "windows_update", Platform: "windows", Source: "wuauserv", SourceKind: "native",
			Status: model.UpdateSourceFreshComplete, Freshness: "fresh", CollectedAt: base.Add(-30 * time.Minute),
			Product: "Windows 11 Pro", Build: "10.0.22631.5000", Architecture: "AMD64",
			Candidates: []model.UpdateCandidate{{
				UpdateID: "11111111-2222-3333-4444-555555555555", Revision: "1", PackageName: "KB5068865",
				Architecture: "x64", KB: "KB5068865", KBs: []string{"KB5068865"},
				TargetVersion: "10.0.22631.6199", TargetBuild: "10.0.22631.6199", OfferedVersion: "10.0.22631.6199",
				InstalledVersion: "10.0.22631.5000", Title: "Cumulative Update", Vendor: "Microsoft",
				Classifications: []string{"Security Updates"}, Severity: "high", Source: "wuauserv",
				State: model.UpdateStateOffered, Applicability: "eligible",
			}},
		}},
	}
	if err := srv.updates.ApplyReport(ctx, winRep, model.RunRecord{ID: "UPD-WIN-1", Host: "win-host", AgentID: win.ID, FinishedAt: base.Add(-30 * time.Minute), Mode: "update_refresh"}); err != nil {
		t.Fatal(err)
	}
	f.ids["win"] = win.ID
	// 12) 300 bulk enrolled+assessed records for pagination and aggregate counts.
	for i := 0; i < 300; i++ {
		host := fmt.Sprintf("bulk-%03d", i)
		osName := "Ubuntu 24.04"
		if i%3 == 0 {
			osName = "Rocky Linux 9.4"
		} else if i%3 == 1 {
			osName = "Windows 11 Pro"
		}
		a := f.enroll(host, osName)
		f.saveRun(host, fmt.Sprintf("SCAN-BULK-%03d", i), a.ID, base.Add(-time.Hour), &complete, osName, nil, 0, 0, 0)
		if i == 0 {
			f.ids["bulk0"] = a.ID
		}
	}
	// Ensure test clock and online ready endpoint are current.
	if _, err := srv.store.DB().ExecContext(ctx, `UPDATE agents SET last_seen = ? WHERE id IN (?, ?, ?)`,
		base.Format(time.RFC3339), ready.ID, win.ID, dupNew.ID); err != nil {
		t.Fatal(err)
	}
	return f
}

func ptrTime(t time.Time) *time.Time { return &t }

func endpointGet(t *testing.T, srv *Server, path string, out any) *httptest.ResponseRecorder {
	t.Helper()
	return dashGet(t, srv.Handler(), path, out)
}

func TestCanonicalEndpointsReconcileIdentityFilteringAndPagination(t *testing.T) {
	f := newEndpointFixture(t)
	srv := f.srv
	// Full filtered totals must be independent of page size (no count error).
	var page1 struct {
		Items  []EndpointRecord    `json:"items"`
		Total  int                 `json:"total"`
		Pages  int                 `json:"pages"`
		Counts EndpointFacetCounts `json:"counts"`
	}
	rec := endpointGet(t, srv, "/api/endpoints?q=bulk-&page_size=200&page=1", &page1)
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk endpoints page 1 = %d: %s", rec.Code, rec.Body.String())
	}
	if page1.Total != 300 || len(page1.Items) != 200 || page1.Pages != 2 || page1.Counts.Total != 300 {
		t.Fatalf("bulk page totals = total %d items %d pages %d counts %+v", page1.Total, len(page1.Items), page1.Pages, page1.Counts)
	}
	seen := map[string]bool{}
	for _, it := range page1.Items {
		if seen[it.ID] {
			t.Fatalf("duplicate endpoint id in page: %s", it.ID)
		}
		seen[it.ID] = true
	}
	var page2 struct {
		Items []EndpointRecord `json:"items"`
		Total int              `json:"total"`
	}
	endpointGet(t, srv, "/api/endpoints?q=bulk-&page_size=200&page=2", &page2)
	if page2.Total != 300 || len(page2.Items) != 100 {
		t.Fatalf("bulk page 2 = total %d items %d", page2.Total, len(page2.Items))
	}
	for _, it := range page2.Items {
		if seen[it.ID] {
			t.Fatalf("overlapping pagination ids: %s", it.ID)
		}
		seen[it.ID] = true
	}
	// Repeat first page: stable ordering and identical IDs.
	var page1Repeat struct {
		Items []EndpointRecord `json:"items"`
		Total int              `json:"total"`
	}
	endpointGet(t, srv, "/api/endpoints?q=bulk-&page_size=200&page=1", &page1Repeat)
	if len(page1Repeat.Items) != len(page1.Items) {
		t.Fatalf("repeat page length differs")
	}
	for i := range page1.Items {
		if page1.Items[i].ID != page1Repeat.Items[i].ID || page1.Items[i].Host != page1Repeat.Items[i].Host {
			t.Fatalf("unstable ordering at %d: %s vs %s", i, page1.Items[i].ID, page1Repeat.Items[i].ID)
		}
	}
	// Enrolled-only / assessment / update readiness cases are distinct.
	var ready EndpointDetailResponse
	endpointGet(t, srv, "/api/endpoints/"+f.ids["ready"], &ready)
	if ready.ID != f.ids["ready"] || ready.PatchStatus != endpointPatchEligible || !ready.PatchEligible || !ready.PatchReady ||
		ready.Updates.Counts.Eligible != 2 || ready.Updates.Counts.Offered != 2 || ready.Updates.Counts.Total != 2 ||
		ready.Compliance != endpointComplianceNonCompliant || !ready.Online || ready.Connectivity != "online" ||
		ready.Links.Updates == "" || ready.Links.Enrollment == "" || len(ready.History) != 1 || ready.Endpoint.ID != ready.ID ||
		ready.Group != "unassigned" || len(ready.Capabilities) != 1 || ready.Capabilities[0] != "update-refresh" {
		t.Fatalf("ready endpoint = %+v", ready)
	}
	// Additive Prompt 21 filters/counts: failure=true matches identity/assessment/
	// update-evidence failure states and reports an exact filtered total.
	var failurePage struct {
		Items  []EndpointRecord    `json:"items"`
		Total  int                 `json:"total"`
		Counts EndpointFacetCounts `json:"counts"`
	}
	endpointGet(t, srv, "/api/endpoints?failure=true&page_size=200", &failurePage)
	if failurePage.Total == 0 || failurePage.Total != failurePage.Counts.Failure || len(failurePage.Items) != failurePage.Total {
		t.Fatalf("failure filter = total %d counts %+v items %d", failurePage.Total, failurePage.Counts, len(failurePage.Items))
	}
	for i := range failurePage.Items {
		if !endpointRecordFailure(&failurePage.Items[i]) {
			t.Fatalf("failure filter returned non-failure endpoint: %+v", failurePage.Items[i])
		}
	}
	// Endpoint update observations include shared catalog identity fields and
	// effective disposition for the endpoint missing-updates table.
	var endpointUpdates struct {
		Items []struct {
			UpdateID      string   `json:"update_id"`
			PackageName   string   `json:"package_name"`
			TargetVersion string   `json:"target_version"`
			Title         string   `json:"title"`
			Severity      string   `json:"severity"`
			CVEs          []string `json:"cves"`
		} `json:"items"`
	}
	endpointGet(t, srv, "/api/updates/endpoints/"+f.ids["ready"], &endpointUpdates)
	if len(endpointUpdates.Items) != 2 {
		t.Fatalf("endpoint updates enriched = %+v", endpointUpdates.Items)
	}
	for _, it := range endpointUpdates.Items {
		if it.UpdateID == "" || it.PackageName == "" || it.TargetVersion == "" || it.Title == "" || it.Severity == "" {
			t.Fatalf("endpoint update observation missing catalog fields: %+v", it)
		}
	}
	var blocked EndpointDetailResponse
	endpointGet(t, srv, "/api/endpoints/"+f.ids["blocked"], &blocked)
	if blocked.PatchStatus != endpointPatchBlocked || blocked.PatchEligible || blocked.PatchReady ||
		blocked.PatchEligibilityReason != patchwire.BlockedReasonOldProtocol || blocked.Connectivity != "offline" ||
		blocked.Updates.Counts.Eligible != 1 {
		t.Fatalf("blocked endpoint = %+v", blocked)
	}
	var stale EndpointDetailResponse
	endpointGet(t, srv, "/api/endpoints/"+f.ids["stale"], &stale)
	if stale.PatchStatus != endpointPatchStale || stale.PatchEligibilityReason != "update_source_stale" ||
		!stale.Updates.Stale || stale.Updates.Counts.Eligible != 0 || stale.Updates.Counts.Offered != 1 ||
		stale.Compliance != endpointComplianceUnknown || stale.AssessmentStatus != "stale" || !stale.Stale ||
		stale.AssessmentFreshness != "stale" || stale.Freshness != "stale" || stale.StaleReason == "" {
		t.Fatalf("stale endpoint = %+v", stale)
	}
	var incomplete EndpointDetailResponse
	endpointGet(t, srv, "/api/endpoints/"+f.ids["incomplete"], &incomplete)
	if incomplete.AssessmentStatus != "incomplete" || incomplete.CollectionStatus != "incomplete" ||
		incomplete.AssessmentComplete == nil || *incomplete.AssessmentComplete || incomplete.Compliance != endpointComplianceUnknown ||
		incomplete.AssessmentFreshness != "fresh" || incomplete.Freshness != "unknown" {
		t.Fatalf("incomplete endpoint = %+v", incomplete)
	}
	var legacy EndpointDetailResponse
	endpointGet(t, srv, "/api/endpoints/"+f.ids["legacy"], &legacy)
	if legacy.AssessmentStatus != "unknown" || legacy.CollectionStatus != "unknown" || legacy.AssessmentComplete != nil ||
		legacy.Compliance != endpointComplianceUnknown || legacy.AssessmentFreshness != "unknown" {
		t.Fatalf("legacy completeness endpoint = %+v", legacy)
	}
	var unknown EndpointDetailResponse
	endpointGet(t, srv, "/api/endpoints/"+f.ids["unknown"], &unknown)
	if unknown.AssessmentStatus != "unassessed" || unknown.CollectionStatus != "unknown" || unknown.PatchStatus != endpointPatchUnknown ||
		unknown.PatchEligibilityReason != "no_fresh_update_evidence" || unknown.Compliance != endpointComplianceUnknown ||
		unknown.Updates.Reported || unknown.Updates.Status != model.UpdateSourceUnknown {
		t.Fatalf("unknown endpoint = %+v", unknown)
	}
	var revoked EndpointDetailResponse
	endpointGet(t, srv, "/api/endpoints/"+f.ids["revoked"], &revoked)
	if revoked.Lifecycle != endpointLifecycleRevoked || revoked.Connectivity != "offline" ||
		revoked.PatchStatus != endpointPatchDecommissioned || revoked.PatchEligibilityReason != "endpoint_revoked" ||
		revoked.PatchEligible || revoked.ReportCount != 1 {
		t.Fatalf("revoked endpoint = %+v", revoked)
	}
	var orphan EndpointDetailResponse
	endpointGet(t, srv, "/api/endpoints/"+f.ids["orphan"], &orphan)
	if orphan.Type != endpointTypeOrphanedAgent || orphan.Lifecycle != endpointLifecycleDecommissioned ||
		orphan.LifecycleReason != "agent_record_missing" || orphan.ReportCount != 1 || len(orphan.History) != 1 {
		t.Fatalf("orphan endpoint = %+v", orphan)
	}
	var renamed EndpointDetailResponse
	endpointGet(t, srv, "/api/endpoints/"+f.ids["renamed"], &renamed)
	if renamed.Host != "old-name" || renamed.ReportedHostname != "new-name" || !renamed.HostnameMismatch ||
		renamed.HostnameStatus != "mismatch" || renamed.Type != endpointTypeAgent {
		t.Fatalf("renamed endpoint = %+v", renamed)
	}
	// Duplicate hostname has two canonical records, never a false merge.
	var dupOld, dupNew EndpointDetailResponse
	endpointGet(t, srv, "/api/endpoints/"+f.ids["dupOld"], &dupOld)
	endpointGet(t, srv, "/api/endpoints/"+f.ids["dupNew"], &dupNew)
	if dupOld.ID == dupNew.ID || dupOld.Lifecycle != endpointLifecycleRevoked || dupNew.Lifecycle != endpointLifecycleActive ||
		!dupOld.HostnameCollision || !dupNew.HostnameCollision || len(dupNew.HostnameCollisionWith) == 0 ||
		dupNew.Links.Assessment != "" || dupOld.Links.Assessment != "" {
		t.Fatalf("duplicate host records: old=%+v new=%+v", dupOld, dupNew)
	}
	// A revoked historical endpoint keeps the hostname collision visible and
	// the legacy host route ambiguous, but must not block deployment to the
	// new active agent selected by its unique agent ID.
	if !dupOld.HostnameCollisionActive || dupNew.HostnameCollisionActive {
		t.Fatalf("active collision flags: old=%v new=%v", dupOld.HostnameCollisionActive, dupNew.HostnameCollisionActive)
	}
	rec = endpointGet(t, srv, "/api/endpoints/dup-host", &map[string]any{})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "ambiguous_endpoint_host") {
		t.Fatalf("ambiguous host detail = %d: %s", rec.Code, rec.Body.String())
	}
	// Unambiguous legacy host route still maps to the canonical record.
	var readyByHost EndpointDetailResponse
	rec = endpointGet(t, srv, "/api/endpoints/ready-host", &readyByHost)
	if rec.Code != http.StatusOK || readyByHost.ID != f.ids["ready"] {
		t.Fatalf("unambiguous host alias = %d %+v", rec.Code, readyByHost)
	}
	// Scan-only, removed scan-only, invalid identity, windows reboot pending.
	var all struct {
		Items []EndpointRecord `json:"items"`
		Total int              `json:"total"`
	}
	endpointGet(t, srv, "/api/endpoints?page_size=200&q=scan-host", &all)
	var scanRec *EndpointRecord
	for i := range all.Items {
		if all.Items[i].Host == "scan-host" {
			scanRec = &all.Items[i]
		}
	}
	if scanRec == nil || scanRec.Type != endpointTypeScanOnly || scanRec.IdentityBasis != "host_only" ||
		scanRec.Lifecycle != endpointLifecycleScanOnly || scanRec.PatchStatus != endpointPatchNoAgent ||
		scanRec.Compliance != endpointComplianceUnknown || scanRec.Online || scanRec.Connectivity != "unknown" {
		t.Fatalf("scan-only record = %+v", scanRec)
	}
	var removed struct {
		Items []EndpointRecord `json:"items"`
	}
	endpointGet(t, srv, "/api/endpoints?q=removed-scan&page_size=20", &removed)
	foundRemoved := false
	for _, r := range removed.Items {
		if r.Host == "removed-scan" {
			foundRemoved = true
			if r.Lifecycle != endpointLifecycleDecommissioned || r.LifecycleReason != "removed_asset" {
				t.Fatalf("removed scan record = %+v", r)
			}
		}
	}
	if !foundRemoved {
		t.Fatal("removed scan-only history was discarded from canonical endpoints")
	}
	var conflict struct {
		Items []EndpointRecord `json:"items"`
	}
	endpointGet(t, srv, "/api/endpoints?q=bad-host&page_size=20", &conflict)
	foundConflict := false
	for _, r := range conflict.Items {
		if r.IdentityConflict {
			foundConflict = true
			if r.IdentityConflictReason != "invalid_agent_id" || r.ReportCount != 1 || !strings.HasPrefix(r.ID, "CONFLICT-") {
				t.Fatalf("invalid identity record = %+v", r)
			}
		}
	}
	if !foundConflict {
		t.Fatal("invalid stored agent identity was silently dropped")
	}
	// Invalid detail identifier is rejected explicitly; unknown valid id is 404.
	rec = endpointGet(t, srv, "/api/endpoints/"+url.PathEscape("bad/id"), nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_endpoint_identifier") {
		t.Fatalf("invalid identifier detail = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointGet(t, srv, "/api/endpoints/AGT-DOESNOTEXIST", nil)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown endpoint detail = %d: %s", rec.Code, rec.Body.String())
	}
	var winDetail EndpointDetailResponse
	endpointGet(t, srv, "/api/endpoints/"+f.ids["win"], &winDetail)
	if winDetail.OSFamily != "windows" || !winDetail.RebootPending || !winDetail.RebootPendingKnown ||
		len(winDetail.RebootPendingReasons) == 0 || winDetail.PatchStatus != endpointPatchEligible ||
		winDetail.Updates.Counts.Eligible != 1 {
		t.Fatalf("windows endpoint = %+v", winDetail)
	}
	// Filters: connectivity, lifecycle, os family, last seen, status union.
	var online struct {
		Total int `json:"total"`
	}
	endpointGet(t, srv, "/api/endpoints?connectivity=online&q=ready-host", &online)
	if online.Total != 1 {
		t.Fatalf("online filter total=%d", online.Total)
	}
	var offline struct {
		Total int              `json:"total"`
		Items []EndpointRecord `json:"items"`
	}
	endpointGet(t, srv, "/api/endpoints?connectivity=offline&q=blocked-host", &offline)
	if offline.Total != 1 || offline.Items[0].ID != f.ids["blocked"] {
		t.Fatalf("offline filter = %+v", offline)
	}
	var revokedFilter struct {
		Total int `json:"total"`
	}
	endpointGet(t, srv, "/api/endpoints?lifecycle=revoked&q=host&page_size=200", &revokedFilter)
	if revokedFilter.Total < 2 {
		t.Fatalf("revoked lifecycle filter total=%d", revokedFilter.Total)
	}
	var osFilter struct {
		Total int              `json:"total"`
		Items []EndpointRecord `json:"items"`
	}
	endpointGet(t, srv, "/api/endpoints?os_family=windows&q=bulk-&page_size=200", &osFilter)
	if osFilter.Total != 100 {
		t.Fatalf("windows bulk count=%d want 100", osFilter.Total)
	}
	var cutoff struct {
		Total int `json:"total"`
	}
	cutoffAt := url.QueryEscape(f.now.Add(-5 * time.Minute).Format(time.RFC3339))
	endpointGet(t, srv, "/api/endpoints?q=blocked-host&last_seen_before="+cutoffAt, &cutoff)
	if cutoff.Total != 1 {
		t.Fatalf("last_seen_before filter total=%d", cutoff.Total)
	}
	var statusBlocked struct {
		Items []EndpointRecord `json:"items"`
	}
	endpointGet(t, srv, "/api/endpoints?status=blocked&q=blocked-host", &statusBlocked)
	if len(statusBlocked.Items) != 1 || statusBlocked.Items[0].ID != f.ids["blocked"] {
		t.Fatalf("status=blocked filter = %+v", statusBlocked.Items)
	}
	var staleFilter struct {
		Items []EndpointRecord `json:"items"`
	}
	endpointGet(t, srv, "/api/endpoints?q=stale-host&assessment_status=stale", &staleFilter)
	if len(staleFilter.Items) != 1 || staleFilter.Items[0].ID != f.ids["stale"] {
		t.Fatalf("assessment_status=stale filter = %+v", staleFilter.Items)
	}
	var unknownFilter struct {
		Items []EndpointRecord `json:"items"`
	}
	endpointGet(t, srv, "/api/endpoints?q=legacy-host&assessment_status=unknown", &unknownFilter)
	if len(unknownFilter.Items) != 1 || unknownFilter.Items[0].ID != f.ids["legacy"] {
		t.Fatalf("assessment_status=unknown filter = %+v", unknownFilter.Items)
	}
	rec = endpointGet(t, srv, "/api/endpoints?group=GRP-NOPE", nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown_group_id") {
		t.Fatalf("unknown group filter = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointGet(t, srv, "/api/endpoints?page_size=999", nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_pagination") {
		t.Fatalf("invalid page size = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointGet(t, srv, "/api/endpoints?sort=nonsense", nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_filter") {
		t.Fatalf("invalid sort = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointGet(t, srv, "/api/endpoints?ids="+url.QueryEscape(f.ids["ready"])+","+url.QueryEscape(f.ids["ready"]), nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "duplicate_endpoint_id") {
		t.Fatalf("duplicate ids filter = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointGet(t, srv, "/api/endpoints?ids="+url.QueryEscape("bad/id"), nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_endpoint_id") {
		t.Fatalf("invalid ids filter = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointGet(t, srv, "/api/endpoints?ids=AGT-DOESNOTEXIST", nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown_endpoint_id") {
		t.Fatalf("unknown ids filter = %d: %s", rec.Code, rec.Body.String())
	}
	// Explicit selection token: unique IDs, snapshot version, no execution authority.
	var explicit struct {
		Items     []EndpointRecord  `json:"items"`
		Total     int               `json:"total"`
		Selection EndpointSelection `json:"selection"`
	}
	endpointGet(t, srv, "/api/endpoints?ids="+url.QueryEscape(f.ids["ready"])+","+url.QueryEscape(f.ids["stale"]), &explicit)
	if explicit.Total != 2 || len(explicit.Items) != 2 || explicit.Selection.Mode != endpointSelectionModeExplicitIDs ||
		explicit.Selection.MatchingCount != 2 || explicit.Selection.QueryToken == "" ||
		explicit.Selection.ExecutionAuthorization || !explicit.Selection.ReviewOnly ||
		len(explicit.Selection.EndpointIDs) != 2 {
		t.Fatalf("explicit selection = total %d sel %+v", explicit.Total, explicit.Selection)
	}
}

func TestEndpointSelectionDriftAndViewerRole(t *testing.T) {
	f := newEndpointFixture(t)
	srv := f.srv
	var explicit struct {
		Selection       EndpointSelection `json:"selection"`
		SnapshotVersion string            `json:"snapshot_version"`
	}
	endpointGet(t, srv, "/api/endpoints?ids="+url.QueryEscape(f.ids["ready"])+","+url.QueryEscape(f.ids["stale"]), &explicit)
	body := fmt.Sprintf(`{"query_token":%q}`, explicit.Selection.QueryToken)
	var resolved endpointSelectionResolution
	rec := endpointHTTP(t, srv, "POST", "/api/endpoints/selection", body, &resolved)
	if rec.Code != http.StatusOK || resolved.Drifted || resolved.MatchedCount != 2 ||
		resolved.CurrentSnapshotVersion != explicit.SnapshotVersion || resolved.ExecutionAuthorization ||
		len(resolved.DriftReasons) != 0 {
		t.Fatalf("resolved current selection = %d %+v", rec.Code, resolved)
	}
	// Change one selected endpoint's update state (new snapshot): old token drifts.
	at := f.now.Add(-10 * time.Minute)
	f.applyUpdate("ready-host", f.ids["ready"], "UPD-READY-PARTIAL", at, model.UpdateSourcePartial)
	var drifted endpointSelectionResolution
	rec = endpointHTTP(t, srv, "POST", "/api/endpoints/selection", body, &drifted)
	if rec.Code != http.StatusOK || !drifted.Drifted || drifted.CurrentSnapshotVersion == explicit.SnapshotVersion ||
		!containsString(drifted.DriftReasons, "snapshot_changed") || containsString(drifted.DriftReasons, "count_changed") {
		t.Fatalf("drift after status change = %d %+v", rec.Code, drifted)
	}
	var changedReady EndpointDetailResponse
	endpointGet(t, srv, "/api/endpoints/"+f.ids["ready"], &changedReady)
	if changedReady.PatchStatus != endpointPatchStale || changedReady.Updates.Counts.Eligible != 0 {
		t.Fatalf("changed ready endpoint = %+v", changedReady)
	}
	// Missing explicit identity resolves as drift rather than silently shrinking.
	rec = endpointHTTP(t, srv, "POST", "/api/endpoints/selection",
		fmt.Sprintf(`{"ids":[%q,"AGT-MISSING"]}`, f.ids["ready"]), &resolved)
	if rec.Code != http.StatusOK || !resolved.Drifted || len(resolved.MissingEndpointIDs) != 1 ||
		resolved.MissingEndpointIDs[0] != "AGT-MISSING" || !containsString(resolved.DriftReasons, "missing_endpoint_ids") {
		t.Fatalf("missing explicit id drift = %d %+v", rec.Code, resolved)
	}
	// Count drift with matching criteria snapshotless expectation.
	rec = endpointHTTP(t, srv, "POST", "/api/endpoints/selection", `{"criteria":{"q":"bulk-"},"expected_count":999}`, &resolved)
	if rec.Code != http.StatusOK || !resolved.Drifted || !containsString(resolved.DriftReasons, "count_changed") || resolved.MatchedCount != 300 {
		t.Fatalf("count drift = %d %+v", rec.Code, resolved)
	}
	// Invalid/conflicting selection requests are explicit client errors.
	rec = endpointHTTP(t, srv, "POST", "/api/endpoints/selection", `{"query_token":"not-base64-json"}`, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_selection_token") {
		t.Fatalf("invalid token = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointHTTP(t, srv, "POST", "/api/endpoints/selection",
		fmt.Sprintf(`{"query_token":%q,"ids":[%q]}`, explicit.Selection.QueryToken, f.ids["ready"]), nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_selection_request") {
		t.Fatalf("conflicting selection request = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointHTTP(t, srv, "POST", "/api/endpoints/selection", `{"ids":["bad/id"]}`, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_endpoint_id") {
		t.Fatalf("invalid selection id = %d: %s", rec.Code, rec.Body.String())
	}
	// Viewer role: read and selection review allowed; writes remain forbidden.
	h := srv.Handler()
	if _, err := srv.auth.AddUser("victor", "another-long-password", "viewer"); err != nil {
		t.Fatal(err)
	}
	viewer := signIn(t, h, "victor", "another-long-password")
	rec = endpointTestHTTP(t, h, "GET", "/api/endpoints?q=ready-host", "", viewer, &map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer list = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointTestHTTP(t, h, "GET", "/api/endpoints/"+f.ids["ready"], "", viewer, &map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer detail = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointTestHTTP(t, h, "POST", "/api/endpoints/selection", `{}`, viewer, &map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer selection resolve = %d: %s", rec.Code, rec.Body.String())
	}
	if code := withCookie(t, h, "POST", "/api/agents/"+f.ids["ready"]+"/revoke", "", viewer); code != http.StatusForbidden {
		t.Fatalf("viewer revoke = %d, want 403", code)
	}
	// Legacy /api/assets and /api/agents remain intact.
	dashGet(t, h, "/api/assets", &map[string]any{})
	var assets struct {
		Items []struct {
			Host string `json:"host"`
		} `json:"items"`
	}
	dashGet(t, h, "/api/assets", &assets)
	if len(assets.Items) == 0 {
		t.Fatal("legacy /api/assets returned no assessed assets")
	}
	var agents struct {
		Fleet struct {
			Enrolled []map[string]any `json:"enrolled"`
		} `json:"fleet"`
	}
	dashGet(t, h, "/api/agents", &agents)
	if len(agents.Fleet.Enrolled) == 0 {
		t.Fatal("legacy /api/agents returned no enrolled agents")
	}
}

func endpointHTTP(t *testing.T, srv *Server, method, path, body string, out any) *httptest.ResponseRecorder {
	t.Helper()
	rec := request(t, srv.Handler(), method, path, body, dash())
	if out != nil && rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), out); err != nil {
			t.Fatalf("%s %s: response is not JSON: %v\n%s", method, path, err, rec.Body.String())
		}
	}
	return rec
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func TestEndpointSnapshotVersionIgnoresHeartbeatLastSeenOnly(t *testing.T) {
	now := time.Now().UTC()
	rec := EndpointRecord{ID: "AGT-1", Host: "win11", Lifecycle: "active", Connectivity: "online", Online: true}
	seen := now
	rec.LastSeen = &seen
	first := endpointSnapshotVersion([]EndpointRecord{rec})
	later := now.Add(25 * time.Second)
	rec.LastSeen = &later
	onlineSame := endpointSnapshotVersion([]EndpointRecord{rec})
	if first != onlineSame {
		t.Fatal("heartbeat last_seen alone invalidated endpoint snapshot")
	}
	rec.Online = false
	rec.Connectivity = "offline"
	if endpointSnapshotVersion([]EndpointRecord{rec}) == first {
		t.Fatal("connectivity change did not invalidate endpoint snapshot")
	}
}
