package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchmetrics"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/updates"
)

func dashCandidate(id, version, severity string, classifications, cves []string, title string) model.UpdateCandidate {
	if classifications == nil {
		classifications = []string{"Security Updates"}
	}
	return model.UpdateCandidate{
		UpdateID: id, Revision: version, PackageName: id, Architecture: "amd64",
		TargetVersion: version, OfferedVersion: version, InstalledVersion: "1.0",
		Title: title, Vendor: "Ubuntu", Classifications: classifications, Severity: severity,
		CVEs: cves, Source: "dash-main", State: model.UpdateStateOffered, Applicability: "eligible",
	}
}

func dashApplyUpdates(t *testing.T, srv *Server, host, agentID, reportID, status string, at time.Time, candidates ...model.UpdateCandidate) {
	t.Helper()
	freshness := "fresh"
	if status == model.UpdateSourceStale {
		freshness = "stale"
	}
	snap := model.UpdateSnapshot{
		Provider: "apt", Platform: "debian", Source: "dash-main", SourceKind: "native",
		Status: status, Freshness: freshness, CollectedAt: at,
		Product: "Ubuntu 24.04 LTS", Build: "24.04", Architecture: "amd64", Candidates: candidates,
	}
	rep := model.Report{
		SchemaVersion: "1", ReportID: reportID,
		Metadata:           model.ScanMetadata{Host: host, StartedAt: at.Add(-time.Minute), FinishedAt: &at, Mode: "update_refresh", ToolVersion: "test"},
		Inventory:          model.Inventory{Asset: model.Asset{Hostname: host, OS: "Ubuntu", OSVersion: "24.04", Arch: "amd64"}, CollectedAt: at},
		UpdateObservations: []model.UpdateSnapshot{snap},
	}
	if err := srv.updates.ApplyReport(context.Background(), rep, model.RunRecord{
		ID: reportID, Host: host, AgentID: agentID, StartedAt: at.Add(-time.Minute), FinishedAt: at,
		Mode: "update_refresh", ToolVersion: "test",
	}); err != nil {
		t.Fatalf("apply update %s: %v", reportID, err)
	}
}

func TestPatchDashboard300EndpointsSharedMetricsDrilldownsAndHistory(t *testing.T) {
	clk := newClock()
	srv, _ := newAuthedServer(t, clk, func(o *Options) { o.EnableManagedPatchExecution = true })
	srv.fleet.SetClock(clk.Now)
	srv.updates.SetClock(clk.Now)
	srv.patchops.SetClock(clk.Now)
	ctx := context.Background()
	now := clk.Now()
	admin := signIn(t, srv.Handler(), "admin", testPassword)

	// 290 active enrolled agents + 4 revoked agents + 6 scan-only assets = 300
	// canonical endpoints.
	agentIDs := make(map[int]string, 290)
	for i := 0; i < 290; i++ {
		host := fmt.Sprintf("dash-ep-%03d", i)
		osName := "Ubuntu 24.04"
		if i == 0 {
			osName = "Windows 11 Pro"
		}
		ag, _, err := srv.fleet.Enroll(ctx, host, osName, "0.5.1", "")
		if err != nil {
			t.Fatal(err)
		}
		agentIDs[i] = ag.ID
	}
	for i := 0; i < 4; i++ {
		host := fmt.Sprintf("dash-rev-%d", i)
		ag, _, err := srv.fleet.Enroll(ctx, host, "Ubuntu 24.04", "0.5.1", "")
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.fleet.Revoke(ctx, ag.ID); err != nil {
			t.Fatal(err)
		}
	}
	complete := true
	for i := 0; i < 6; i++ {
		host := fmt.Sprintf("dash-scan-%d", i)
		rec, raw := endpointTestReport(host, fmt.Sprintf("SCAN-DASH-SCAN-%d", i), "", now.Add(-time.Hour), &complete, "Ubuntu", nil, 0, 0, 0)
		if err := srv.store.SaveRun(ctx, rec, raw); err != nil {
			t.Fatal(err)
		}
		dashApplyUpdates(t, srv, host, "", fmt.Sprintf("UPD-DASH-SCAN-%d", i), model.UpdateSourceFreshComplete, now.Add(-30*time.Minute))
	}
	// Required security catalog identities: one critical update with two CVEs,
	// one high KEV update without a deadline, one high CVE-only update with an
	// overdue deadline, plus non-required low/medium updates.
	critical := dashCandidate("dash-critical", "1.0-1", "critical", []string{"Security Updates"},
		[]string{"CVE-2026-7001", "CVE-2026-7002"}, "Critical kernel security update")
	highKev := dashCandidate("dash-high-kev", "2.0-1", "high", []string{"Security Updates"},
		[]string{"CVE-2026-7003"}, "High KEV update")
	highOverdue := dashCandidate("dash-high-overdue", "3.0-1", "high", []string{"Updates"},
		[]string{"CVE-2026-7004"}, "High overdue update")
	low := dashCandidate("dash-low", "4.0-1", "low", []string{"Security Updates"}, nil, "Low security update")
	medium := dashCandidate("dash-medium", "5.0-1", "medium", []string{"Security Updates"}, nil, "Medium security update")
	staleLow := dashCandidate("dash-stale-low", "6.0-1", "low", []string{"Security Updates"}, nil, "Stale low update")
	at := now.Add(-time.Hour)
	for i := 0; i < 276; i++ {
		host := fmt.Sprintf("dash-ep-%03d", i)
		id := agentIDs[i]
		var cands []model.UpdateCandidate
		if i < 24 {
			cands = append(cands, critical)
			if i < 2 {
				cands = append(cands, highKev)
			}
			if i == 2 || i == 3 {
				cands = append(cands, highOverdue)
			}
			if i == 4 {
				cands = append(cands, low)
			}
			if i == 5 {
				cands = append(cands, medium)
			}
		}
		// 24..275 are fresh complete with zero required updates (compliant).
		dashApplyUpdates(t, srv, host, id, fmt.Sprintf("UPD-DASH-%03d", i), model.UpdateSourceFreshComplete, at, cands...)
	}
	for i := 276; i < 280; i++ {
		host := fmt.Sprintf("dash-ep-%03d", i)
		dashApplyUpdates(t, srv, host, agentIDs[i], fmt.Sprintf("UPD-DASH-%03d", i), model.UpdateSourceStale, at, staleLow)
	}
	// 280..289 stay enrolled-only with no update evidence (unknown/not assessed).

	// Reboot pending on endpoint 0, incomplete assessment on endpoint 276.
	pending := true
	rec0, raw0 := endpointTestReport("dash-ep-000", "SCAN-DASH-000", agentIDs[0], now.Add(-time.Hour), &complete, "Windows", &pending, 0, 0, 0)
	if err := srv.store.SaveRun(ctx, rec0, raw0); err != nil {
		t.Fatal(err)
	}
	incomplete := false
	rec276, raw276 := endpointTestReport("dash-ep-276", "SCAN-DASH-276", agentIDs[276], now.Add(-time.Hour), &incomplete, "Ubuntu", nil, 0, 0, 0)
	if err := srv.store.SaveRun(ctx, rec276, raw276); err != nil {
		t.Fatal(err)
	}
	// KeV + remediation deadlines/exceptions.
	if _, err := srv.store.DB().Exec(`INSERT INTO kev (cve, fetched_at) VALUES (?,?)`, "CVE-2026-7001", now.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.DB().Exec(`INSERT INTO kev (cve, fetched_at) VALUES (?,?)`, "CVE-2026-7003", now.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	due := now.Add(-24 * time.Hour).UTC().Format(time.RFC3339)
	insertRem := func(id, asset, cve, state string) {
		t.Helper()
		if _, err := srv.store.DB().Exec(`INSERT INTO remediation_items
			(id, asset, finding_key, vulnerability_id, product, installed_version, ecosystem, severity, state,
			 priority, due_at, fixed_version, remediation, report_id, first_seen, last_seen, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			id, asset, "FIX-"+id, cve, "dash", "1.0", "Ubuntu:24.04", "high", state, "high", due,
			"2.0", "upgrade", "SCAN-DASH", now.Add(-48*time.Hour).Format(time.RFC3339), now.Format(time.RFC3339), now.Format(time.RFC3339)); err != nil {
			t.Fatal(err)
		}
	}
	insertRem("REM-DASH-0", "dash-ep-000", "CVE-2026-7001", "in_progress")
	insertRem("REM-DASH-2", "dash-ep-002", "CVE-2026-7004", "in_progress")
	// Accepted CVE risk exception on endpoint 4 must not remove required updates.
	insertRem("REM-DASH-EXC", "dash-ep-004", "CVE-2026-7001", "risk_accepted")

	// Dispositions: approved/hold/decline endpoint scopes plus pending default;
	// held/declined/pending all stay required and non-compliant.
	catalogByUpdate := map[string]string{}
	for _, q := range []string{"dash-critical", "dash-high-kev", "dash-high-overdue"} {
		res, err := srv.updates.ListCatalog(ctx, updates.CatalogFilter{Query: q})
		if err != nil || len(res.Items) != 1 {
			t.Fatalf("catalog %s = %+v err=%v", q, res.Items, err)
		}
		catalogByUpdate[q] = res.Items[0].ID
	}
	for i, tc := range []struct {
		ep            int
		state, reason string
	}{
		{1, "approved", "approved for maintenance"},
		{2, "held", "held for vendor advisory"},
		{3, "declined", "declined pending review"},
	} {
		if _, err := srv.updates.SetDisposition(ctx, updates.DispositionInput{
			CatalogID: catalogByUpdate["dash-critical"], ScopeType: "endpoint", ScopeValue: agentIDs[tc.ep],
			State: tc.state, Reason: tc.reason, Actor: "admin", PolicyRevision: "policy-v1:test",
		}); err != nil {
			t.Fatalf("disposition %d: %v", i, err)
		}
	}
	// Patch operations: missed windows on endpoint 0 and 280, failed operation on 281.
	createOp := func(action, host, agentID, state string) {
		t.Helper()
		op, err := srv.patchops.RequestOperation(ctx, patchops.OperationRequest{
			ActionID: action, Asset: host, AgentID: agentID, Platform: "debian",
			Kind: patchwire.KindPackageUpgrade, Manager: "apt", PackageName: "dash-critical",
			TargetVersion: "1.0-1", RequestedBy: "admin",
		})
		if err != nil {
			t.Fatalf("request op %s: %v", action, err)
		}
		if _, err := srv.store.DB().Exec(`UPDATE patch_operations SET state = ?, updated_at = ? WHERE id = ?`,
			state, now.Add(-time.Minute).Format(time.RFC3339), op.ID); err != nil {
			t.Fatal(err)
		}
	}
	createOp("ACT-DASH-0", "dash-ep-000", agentIDs[0], patchops.StateMissedWindow)
	createOp("ACT-DASH-280", "dash-ep-280", agentIDs[280], patchops.StateMissedWindow)
	createOp("ACT-DASH-281", "dash-ep-281", agentIDs[281], patchops.StateFailed)

	// Real stored historical snapshots before today's dashboard read.
	mkHist := func(pct float64, compliant int) patchmetrics.Snapshot {
		v := pct
		return patchmetrics.Snapshot{Compliance: patchmetrics.ComplianceMetrics{Percent: &v, CompliantEndpoints: compliant, Denominator: 276, TotalEndpoints: 300}}
	}
	if err := patchmetrics.RecordSnapshot(ctx, srv.store.DB(), patchmetrics.ScopeAll, patchmetrics.PolicyKey, now.AddDate(0, 0, -2), mkHist(80, 220)); err != nil {
		t.Fatal(err)
	}
	if err := patchmetrics.RecordSnapshot(ctx, srv.store.DB(), patchmetrics.ScopeAll, patchmetrics.PolicyKey, now.AddDate(0, 0, -1), mkHist(85, 234)); err != nil {
		t.Fatal(err)
	}

	var dash patchDashboardResponse
	rec := endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/dashboard", "", admin, &dash)
	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard = %d: %s", rec.Code, rec.Body.String())
	}
	if dash.Compliance.Denominator != 276 || dash.Compliance.CompliantEndpoints != 252 || dash.Compliance.NonCompliantEndpoints != 24 ||
		dash.Compliance.Percent == nil || *dash.Compliance.Percent != 91.3 || dash.EndpointsNeedingUpdates != 24 {
		t.Fatalf("compliance = %+v needs=%d", dash.Compliance, dash.EndpointsNeedingUpdates)
	}
	// The report export shares the complete dashboard population, including
	// unassessed and stale records. It must never derive compliance from the
	// first page of endpoint data.
	var exported struct {
		Items patchmetrics.ComplianceMetrics `json:"items"`
	}
	export := endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports/export?kind=coverage&format=json", "", admin, &exported)
	if export.Code != http.StatusOK || exported.Items.Denominator != dash.Compliance.Denominator || exported.Items.Coverage != dash.Compliance.Coverage || exported.Items.RequiredUpdatePairs != dash.Compliance.RequiredUpdatePairs {
		t.Fatalf("report coverage differs from dashboard: %d %+v", export.Code, exported.Items)
	}
	cov := dash.Compliance.Coverage
	if cov.TotalEndpoints != 300 || cov.ActiveEnrolledEndpoints != 290 || cov.EligibleDenominator != 276 ||
		cov.NotAssessed != 10 || cov.StaleOrPartial != 4 || cov.UnreachableOrUnsupported != 0 ||
		cov.UnknownEvidence != 0 || cov.ExcludedEndpoints != 10 ||
		dash.Compliance.CoveragePercent == nil || *dash.Compliance.CoveragePercent != 92 ||
		dash.Compliance.ActiveCoveragePercent == nil || *dash.Compliance.ActiveCoveragePercent != 95.17 {
		t.Fatalf("coverage = %+v coverage_pct=%v active_pct=%v", cov, dash.Compliance.CoveragePercent, dash.Compliance.ActiveCoveragePercent)
	}
	if dash.Compliance.RequiredUpdatesCount != 3 || dash.Compliance.RequiredUpdatePairs != 28 ||
		dash.Compliance.PendingApprovalRequired != 25 || dash.Compliance.PendingApprovalEndpoints != 24 ||
		dash.Compliance.RequiredByDisposition["pending"] != 25 || dash.Compliance.RequiredByDisposition["approved"] != 1 ||
		dash.Compliance.RequiredByDisposition["held"] != 1 || dash.Compliance.RequiredByDisposition["declined"] != 1 {
		t.Fatalf("required disposition metrics = %+v", dash.Compliance)
	}
	if dash.UrgentUpdates != 3 || dash.UrgentUnknownDeadlineUpdates != 1 || dash.UrgentAffectedEndpoints != 24 {
		t.Fatalf("urgent summary = updates %d unknown %d endpoints %d", dash.UrgentUpdates, dash.UrgentUnknownDeadlineUpdates, dash.UrgentAffectedEndpoints)
	}
	urgentByID := map[string]patchmetrics.UrgentUpdate{}
	for _, u := range dash.UrgentDetails {
		urgentByID[u.UpdateID] = u
	}
	if u := urgentByID["dash-critical"]; u.DeadlineStatus != "overdue" || !u.KEV || len(u.CVEs) != 2 || u.AffectedEndpoints != 24 {
		t.Fatalf("critical urgent = %+v", u)
	}
	if u := urgentByID["dash-high-kev"]; u.DeadlineStatus != "unknown" || !u.KEV || u.Overdue {
		t.Fatalf("high KEV urgent = %+v", u)
	}
	if u := urgentByID["dash-high-overdue"]; u.DeadlineStatus != "overdue" || !u.Overdue {
		t.Fatalf("overdue urgent = %+v", u)
	}
	att := dash.NeedsAttention
	if att.UniqueEndpoints != 15 || att.ByReason["stale_inventory"] != 14 || att.ByReason["failure"] != 2 ||
		att.ByReason["pending_reboot"] != 1 || att.ByReason["missed_window"] != 2 ||
		att.OverlappingEndpoints != 4 || att.TotalReasonAssignments != 19 {
		t.Fatalf("attention = %+v", att)
	}
	if len(dash.RecentDeployments) != 3 {
		t.Fatalf("recent deployments = %+v", dash.RecentDeployments)
	}
	if len(dash.Actions) == 0 || dash.Actions[0].Href != "/updates?urgent=true" || dash.Actions[0].Count != 3 {
		t.Fatalf("actions = %+v", dash.Actions)
	}
	if !dash.Trend.HistoryAvailable || len(dash.Trend.Points) != 3 ||
		*dash.Trend.Points[0].CompliancePercent != 80 || *dash.Trend.Points[1].CompliancePercent != 85 ||
		*dash.Trend.Points[2].CompliancePercent != 91.3 {
		t.Fatalf("trend = %+v", dash.Trend)
	}
	// Every KPI drill-down resolves to the exact same list count.
	checkDrill := func(path string, want int) {
		t.Helper()
		req := request(t, srv.Handler(), "GET", path, "", map[string]string{
			"Cookie": admin.Name + "=" + admin.Value, "Origin": "http://example.com",
		})
		if req.Code != http.StatusOK {
			t.Fatalf("drilldown %s = %d: %s", path, req.Code, req.Body.String())
		}
		var page struct {
			Total int `json:"total"`
		}
		if err := json.Unmarshal(req.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		if page.Total != want {
			t.Fatalf("drilldown %s total=%d want %d", path, page.Total, want)
		}
	}
	checkDrill("/api/endpoints?compliance=non_compliant&page_size=200", 24)
	checkDrill("/api/endpoints?needs_updates=true&page_size=200", 24)
	checkDrill("/api/endpoints?needs_attention=true&page_size=200", 15)
	checkDrill("/api/updates?urgent=true&page_size=100", 3)
	// Unknown group scope fails closed; persistent group scope is covered in
	// TestEndpointGroupsPreviewFreezeDriftArchiveAndScopedViews.
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/dashboard?group=GRP-NOPE", "", admin, nil)
	if rec.Code != http.StatusBadRequest || !containsText(rec.Body.String(), "unknown_group_id") {
		t.Fatalf("unknown group scope = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/dashboard?scope=all", "", admin, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("all scope = %d", rec.Code)
	}
}

func TestPatchDashboardNoHistoryAndEmptyScopeAreUnknownNotZero(t *testing.T) {
	clk := newClock()
	srv, _ := newAuthedServer(t, clk, func(o *Options) { o.EnableManagedPatchExecution = true })
	srv.updates.SetClock(clk.Now)
	admin := signIn(t, srv.Handler(), "admin", testPassword)
	var dash patchDashboardResponse
	rec := endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/dashboard", "", admin, &dash)
	if rec.Code != http.StatusOK {
		t.Fatalf("empty dashboard = %d: %s", rec.Code, rec.Body.String())
	}
	if dash.Compliance.Percent != nil || dash.Compliance.Denominator != 0 || dash.Compliance.CoveragePercent != nil ||
		!dash.OnboardingRequired || dash.EndpointsNeedingUpdates != 0 || dash.UrgentUpdates != 0 ||
		len(dash.Actions) != 1 || dash.Actions[0].ID != "onboarding" {
		t.Fatalf("empty dashboard = %+v", dash)
	}
	if dash.Trend.HistoryAvailable || len(dash.Trend.Points) != 1 || dash.Trend.Points[0].CompliancePercent != nil {
		t.Fatalf("no-history trend = %+v", dash.Trend)
	}
	// One real historical snapshot plus today's snapshot gives an available
	// two-point trend; no fabricated intermediate points.
	old := 42.0
	if err := patchmetrics.RecordSnapshot(context.Background(), srv.store.DB(), patchmetrics.ScopeAll, patchmetrics.PolicyKey,
		clk.Now().AddDate(0, 0, -1), patchmetrics.Snapshot{Compliance: patchmetrics.ComplianceMetrics{Percent: &old, CompliantEndpoints: 1, Denominator: 2, TotalEndpoints: 2}}); err != nil {
		t.Fatal(err)
	}
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/dashboard", "", admin, &dash)
	if rec.Code != http.StatusOK || !dash.Trend.HistoryAvailable || len(dash.Trend.Points) != 2 ||
		*dash.Trend.Points[0].CompliancePercent != 42 || dash.Trend.Points[1].CompliancePercent != nil {
		t.Fatalf("historical trend = %d %+v", rec.Code, dash.Trend)
	}
}
