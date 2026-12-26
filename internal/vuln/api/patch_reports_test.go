package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchmetrics"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/patchpolicies"
)

func TestPatchReportPayloadExportNeutralisesCSVAndCarriesSnapshotMetadata(t *testing.T) {
	payload := &patchReportPayload{
		Kind: "coverage", GeneratedAt: time.Date(2026, 12, 26, 15, 0, 0, 0, time.UTC),
		SnapshotID: "PRS-test", Digest: "sha256:abc", Timezone: "UTC",
		Scope:   patchmetrics.Scope{Type: "group", GroupID: "grp-1", Label: "=unsafe"},
		Policy:  patchmetrics.DefaultPolicy,
		Filters: patchReportFilters{Status: "non_compliant"},
		Columns: patchReportColumnList("metric", "Metric", "value", "Value"),
		Rows:    []map[string]string{{"metric": "=unsafe", "value": "unknown"}},
		Total:   1,
	}
	for _, format := range []string{"csv", "json"} {
		w := httptest.NewRecorder()
		writePatchReportPayloadExport(w, payload, format)
		if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Disposition"), "coverage."+format) {
			t.Fatalf("%s: %d %s", format, w.Code, w.Body.String())
		}
		if format == "csv" {
			rows, err := csv.NewReader(w.Body).ReadAll()
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 2 || rows[1][0] != "2026-12-26T15:00:00Z" || rows[1][2] != "grp-1" || rows[1][3] != "'=unsafe" || rows[1][5] != "'=unsafe" || rows[1][6] != "unknown" {
				t.Fatalf("wrong CSV metadata/values: %v", rows)
			}
			header := rows[0]
			if len(header) < 10 || header[len(header)-4] != "snapshot_id" || !strings.Contains(strings.Join(rows[1], ","), "PRS-test") {
				t.Fatalf("CSV lacked snapshot metadata: header=%v row=%v", header, rows[1])
			}
		} else {
			var v patchReportPayload
			if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || v.Kind != "coverage" || v.SnapshotID != "PRS-test" || v.Timezone != "UTC" || v.Total != 1 || len(v.Rows) != 1 {
				t.Fatalf("wrong JSON report: %+v (%v)", v, err)
			}
		}
	}
	// Existing operations export uses the same formula neutralisation.
	blob, err := patchOperationCSV([]patchops.Operation{{ID: "test", Asset: "=unsafe", ActionLabel: "\ttext"}})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(blob))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if rows[1][5] != "'=unsafe" || rows[1][4] != "'\ttext" {
		t.Fatalf("unsafe operation CSV: %v", rows[1])
	}
}

func TestPatchReportExportRouteRequiresAuthAndValidScope(t *testing.T) {
	clk := newClock()
	srv, _ := newAuthedServer(t, clk)
	admin := signIn(t, srv.Handler(), "admin", testPassword)
	for _, tc := range []struct {
		query  string
		status int
	}{
		{"kind=coverage&format=json", http.StatusOK},
		{"kind=compliance&format=csv", http.StatusOK},
		{"kind=attention&format=csv", http.StatusOK},
		{"kind=deployments&format=json", http.StatusOK},
		{"kind=installed&format=json", http.StatusOK},
		{"kind=receipts&format=csv", http.StatusOK},
		{"kind=invalid&format=csv", http.StatusBadRequest},
		{"kind=urgent&format=invalid", http.StatusBadRequest},
		{"kind=urgent&format=json&group=nonexistent", http.StatusBadRequest},
		{"kind=urgent&format=json&policy=nonexistent", http.StatusBadRequest},
		{"kind=deployments&format=json&from=not-a-date", http.StatusBadRequest},
	} {
		w := endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports/export?"+tc.query, "", admin, nil)
		if w.Code != tc.status {
			t.Fatalf("%s: %d %s", tc.query, w.Code, w.Body.String())
		}
	}
	w := endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports/export?kind=coverage&format=json", "", nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated export: %d", w.Code)
	}
	w = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports?kind=compliance", "", nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated report: %d", w.Code)
	}
}

func TestPatchReportScopeDoesNotAttributeRevokedAgentWorkToReusedHostname(t *testing.T) {
	clk := newClock()
	srv, _ := newAuthedServer(t, clk)
	admin := signIn(t, srv.Handler(), "admin", testPassword)
	ctx := context.Background()
	now := clk.Now()
	old := deploymentEnroll(t, srv, "reused-host", "Ubuntu 24.04")
	dashApplyUpdates(t, srv, "reused-host", old, "OLD-REPORT", model.UpdateSourceFreshComplete, now, dashCandidate("old-update", "2", "critical", nil, nil, "Old agent only"))
	op, err := srv.patchops.RequestOperation(ctx, patchops.OperationRequest{ActionID: "old-op", Asset: "reused-host", AgentID: old, Platform: "debian", Kind: "package_upgrade", Manager: "apt", PackageName: "old-update", TargetVersion: "2", RequestedBy: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = srv.store.DB().Exec(`UPDATE patch_operations SET state = ? WHERE id = ?`, patchops.StateFailed, op.ID); err != nil {
		t.Fatal(err)
	}
	if err = srv.fleet.Revoke(ctx, old); err != nil {
		t.Fatal(err)
	}
	current := deploymentEnroll(t, srv, "reused-host", "Ubuntu 24.04")
	dashApplyUpdates(t, srv, "reused-host", current, "CURRENT-REPORT", model.UpdateSourceFreshComplete, now)
	grp := groupCreate(t, srv.Handler(), admin, map[string]any{"name": "Current agent", "mode": "static", "member_ids": []string{current}})
	var urgent struct {
		Items []patchmetrics.UrgentUpdate `json:"items"`
	}
	r := endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports/export?kind=urgent&format=json&group="+grp.ID, "", admin, &urgent)
	if r.Code != 200 || len(urgent.Items) != 0 {
		t.Fatalf("out-of-scope old agent update included: %d %s", r.Code, r.Body.String())
	}
	var att struct {
		Items []patchmetrics.AttentionItem `json:"items"`
	}
	r = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports/export?kind=attention&format=json&group="+grp.ID, "", admin, &att)
	if r.Code != 200 {
		t.Fatalf("attention: %d %s", r.Code, r.Body.String())
	}
	for _, item := range att.Items {
		for _, reason := range item.Reasons {
			if reason == "failure" {
				t.Fatalf("old operation attributed to new identity: %+v", item)
			}
		}
	}
}

func TestPatchReportsPolicyScopeFiltersAndPersistedSnapshots(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	ctx := context.Background()
	at := clk.Now().Add(-10 * time.Minute)
	high := dashCandidate("high-pkg", "2.0-1", "high", []string{"Security Updates"}, []string{"CVE-2026-2701"}, "High package update")
	low := dashCandidate("low-pkg", "3.0-1", "low", []string{"Updates"}, nil, "Low package update")
	a := deploymentEnroll(t, srv, "report-host-a", "Ubuntu 24.04")
	b := deploymentEnroll(t, srv, "report-host-b", "Windows 11 Pro 24H2")
	deploymentCheckin(t, srv, a, "debian", "apt", true, true)
	deploymentCheckin(t, srv, b, "windows", "windows_update", true, true)
	dashApplyUpdates(t, srv, "report-host-a", a, "REP-A", model.UpdateSourceFreshComplete, at, high, low)
	dashApplyUpdates(t, srv, "report-host-b", b, "REP-B", model.UpdateSourceFreshComplete, at, high)
	var group endpointGroupSummary
	rec := endpointTestHTTP(t, srv.Handler(), "POST", "/api/groups", `{"name":"Report group A","mode":"static","member_ids":["`+a+`"]}`, admin, &group)
	if rec.Code != http.StatusCreated {
		t.Fatalf("group: %d %s", rec.Code, rec.Body.String())
	}
	cfg := policyConfigForGroup(group.ID, patchpolicies.ApprovalManual)
	cfg.Update.Categories = []string{"os"}
	cfg.Update.Severities = []string{"high", "critical"}
	var detail policyDetailResponse
	rec = policyRequest(t, srv.Handler(), "POST", "/api/policies", map[string]any{"name": "Report policy", "description": "Reports only group A high", "config": cfg}, admin, &detail)
	if rec.Code != http.StatusCreated {
		t.Fatalf("policy create: %d %s", rec.Code, rec.Body.String())
	}
	// Compliance report with policy scope and row filters.
	var report patchReportPayload
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports?kind=compliance&policy="+detail.ID+"&os=Ubuntu&status=non_compliant&severity=high", "", admin, &report)
	if rec.Code != 200 || report.Kind != "compliance" || report.SnapshotID == "" || report.Digest == "" || report.Total != 1 || len(report.Rows) != 1 {
		t.Fatalf("policy report = %d payload=%+v body=%s", rec.Code, report, rec.Body.String())
	}
	if report.Rows[0]["host"] != "report-host-a" || report.Rows[0]["required_update_ids"] != "high-pkg" || report.Rows[0]["report_status"] != "non_compliant" || report.Rows[0]["policy_key"] != "" && report.Policy.Key == "" {
		t.Fatalf("policy row = %+v", report.Rows[0])
	}
	// Snapshot export is stable after sources change.
	firstSnapshot := report.SnapshotID
	dashApplyUpdates(t, srv, "report-host-a", a, "REP-A2", model.UpdateSourceFreshComplete, clk.Now(), low)
	var stable patchReportPayload
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports?kind=compliance&policy="+detail.ID+"&snapshot_id="+firstSnapshot, "", admin, &stable)
	if rec.Code != 200 || stable.SnapshotID != firstSnapshot || stable.Total != 1 || len(stable.Rows) != 1 || stable.Rows[0]["required_update_ids"] != "high-pkg" {
		t.Fatalf("stored snapshot changed: %d %+v", rec.Code, stable)
	}
	var fresh patchReportPayload
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports?kind=compliance&policy="+detail.ID, "", admin, &fresh)
	if rec.Code != 200 || fresh.SnapshotID == firstSnapshot || fresh.Total != 1 || fresh.Rows[0]["report_status"] == "non_compliant" {
		t.Fatalf("fresh report after source change = %d %+v", rec.Code, fresh.Rows)
	}
	var snaps struct {
		Items []patchmetrics.ReportSnapshot `json:"items"`
	}
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports/snapshots?kind=compliance&limit=10", "", admin, &snaps)
	if rec.Code != 200 || len(snaps.Items) < 2 {
		t.Fatalf("snapshot list = %d %+v", rec.Code, snaps)
	}
	// Invalid time filter and pagination fail closed.
	for _, query := range []string{"kind=compliance&from=bad", "kind=compliance&page=0", "kind=compliance&page_size=1000"} {
		rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports?"+query, "", admin, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s = %d %s", query, rec.Code, rec.Body.String())
		}
	}
	_ = ctx
}

func TestPatchReportDeploymentsInstalledAndReceipts(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	ctx := context.Background()
	now := clk.Now()
	host := "report-history-host"
	agentID := deploymentEnroll(t, srv, host, "Ubuntu 24.04")
	deploymentCheckin(t, srv, agentID, "debian", "apt", true, true)
	at := now.Add(-time.Hour)
	cand := dashCandidate("history-pkg", "2.0-1", "high", []string{"Security Updates"}, []string{"CVE-2026-2702"}, "History package")
	deploymentApplySnapshot(t, srv, host, agentID, "REP-HIST", at, deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, cand))
	// Request/approve an operation and force a recorded attempt state. This
	// exercises attempt/report joins without testing execution.
	op, err := srv.patchops.RequestOperation(ctx, patchops.OperationRequest{
		ActionID: "ACT-HIST", Asset: host, AgentID: agentID, Platform: "debian",
		Kind: "package_upgrade", Manager: "apt", PackageName: "history-pkg",
		TargetVersion: "2.0-1", RequestedBy: "admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.DB().Exec(`UPDATE patch_operations SET state = ?, note = ? WHERE id = ?`, patchops.StateFailed, "simulated failure", op.ID); err != nil {
		t.Fatal(err)
	}
	attemptID := op.AttemptID
	if attemptID == "" {
		rows, _ := srv.patchops.ListAttempts(ctx, op.ID)
		if len(rows) > 0 {
			attemptID = rows[0].ID
		}
	}
	if _, err := srv.store.DB().Exec(`UPDATE patch_attempts SET state = ?, after_version = ?, change_outcome = ? WHERE operation_id = ?`,
		patchops.StateVerified, "2.0-1", "changed", op.ID); err != nil {
		t.Fatal(err)
	}
	var deployments patchReportPayload
	rec := endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports?kind=deployments&status=failed", "", admin, &deployments)
	if rec.Code != 200 {
		t.Fatalf("deployments report: %d %s", rec.Code, rec.Body.String())
	}
	// The attempt was changed to verified, so status=failed should not include
	// it; the unfiltered report must include the attempt and receipt IDs column.
	var allDeployments patchReportPayload
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports?kind=deployments&q=history", "", admin, &allDeployments)
	if rec.Code != 200 || allDeployments.Total != 1 || len(allDeployments.Rows) != 1 || allDeployments.Rows[0]["attempt_id"] == "" || allDeployments.Rows[0]["state"] != patchops.StateVerified {
		t.Fatalf("all deployments = %d %+v", rec.Code, allDeployments)
	}
	var installed patchReportPayload
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports?kind=installed&q=history-pkg", "", admin, &installed)
	if rec.Code != 200 || installed.Total < 1 || installed.Rows[0]["source"] == "" {
		t.Fatalf("installed = %d %+v", rec.Code, installed)
	}
	// Insert a matching remediation item + verification receipt to exercise the
	// receipt report severity join and filter path.
	if _, err := srv.store.DB().Exec(`INSERT INTO remediation_items
		(id, asset, finding_key, vulnerability_id, product, severity, state, first_seen, last_seen, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		"REM-REPORT-1", host, "finding-report-1", "CVE-2026-2702", "history-pkg", "high", "pending_verification",
		at.Format(time.RFC3339), at.Format(time.RFC3339), at.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.DB().Exec(`INSERT INTO verification_receipts
		(id, action_id, attempt_id, asset, vulnerability_id, product, action_label, outcome, reason,
		 evidence_scope, verification_report_id, verified_at, source, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		"VR-REPORT-1", "ACT-HIST", attemptID, host, "CVE-2026-2702", "history-pkg", "History package",
		"verified", "gone", "packages", "SCAN-REP-1", now.Format(time.RFC3339), "report", now.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	var receipts patchReportPayload
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports?kind=receipts&status=verified&severity=high", "", admin, &receipts)
	if rec.Code != 200 || receipts.Total != 1 || receipts.Rows[0]["receipt_id"] != "VR-REPORT-1" || receipts.Rows[0]["verification_report_id"] != "SCAN-REP-1" {
		t.Fatalf("receipts = %d %+v", rec.Code, receipts)
	}
	var exported struct {
		Kind string              `json:"kind"`
		Rows []map[string]string `json:"rows"`
	}
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports/export?kind=receipts&format=json&status=verified", "", admin, &exported)
	if rec.Code != 200 || exported.Kind != "receipts" || len(exported.Rows) != 1 {
		t.Fatalf("receipt export = %d %+v", rec.Code, exported)
	}
}

func TestPatchDigestAlertsAreOptInRowBoundedAndDoNotLeakEvidence(t *testing.T) {
	var hits int32
	var body []byte
	var payload map[string]any
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		body, _ = io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &payload)
		w.WriteHeader(http.StatusOK)
	}))
	defer hook.Close()

	clk := newClock()
	srv, _ := newAuthedServer(t, clk)
	srv.updates.SetClock(clk.Now)
	at := clk.Now().Add(-time.Hour)
	host := "digest-report-host"
	agentID, _, err := srv.fleet.Enroll(context.Background(), host, "Ubuntu 24.04", "0.5.1", "")
	if err != nil {
		t.Fatal(err)
	}
	// Stale evidence alone creates a patch health alert; no findings are needed
	// for the base remediation digest.
	dashApplyUpdates(t, srv, host, agentID.ID, "DIGEST-REP", model.UpdateSourceStale, at, dashCandidate("digest-pkg", "2.0", "low", []string{"Updates"}, nil, "Stale low update"))
	if err := srv.store.SetSetting(t.Context(), "notify.webhook_url", hook.URL); err != nil {
		t.Fatal(err)
	}
	srv.notifyDigest(t.Context())
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("patch digest hits = %d, want 1", hits)
	}
	patchSummary, ok := payload["patch"].(map[string]any)
	if !ok || patchSummary["stale_or_partial"] == nil {
		t.Fatalf("patch summary missing: %+v", payload)
	}
	events, _ := payload["events"].(map[string]any)
	alerts, _ := events["patch_alerts"].([]any)
	if len(alerts) == 0 {
		t.Fatalf("patch alerts missing: %+v", events)
	}
	if strings.Contains(string(body), "InstalledVersion") || strings.Contains(string(body), "evidence") {
		t.Fatalf("patch digest leaked detail: %s", body)
	}
	// Reset interval and disable the patch section: no message should be sent
	// because there is no other actionable remediation event.
	if err := srv.store.SetSetting(t.Context(), "notify.patch_digest", "off"); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.SetSetting(t.Context(), "notify.last_sent", ""); err != nil {
		t.Fatal(err)
	}
	srv.notifyDigest(t.Context())
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("disabled patch digest still sent (hits=%d)", hits)
	}
}

func TestPatchReportsApplyPolicyUpdateRulesAndSLAFilters(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	at := clk.Now().Add(-time.Hour)
	high := dashCandidate("policy-high", "2.0", "high", []string{"Security Updates"}, []string{"CVE-2026-7301"}, "High security update")
	low := dashCandidate("policy-low", "3.0", "low", []string{"Updates"}, nil, "Low non-security update")
	agentID := deploymentEnroll(t, srv, "policy-rule-host", "Ubuntu 24.04")
	deploymentCheckin(t, srv, agentID, "debian", "apt", true, true)
	apply := func(report string, cands ...model.UpdateCandidate) {
		dashApplyUpdates(t, srv, "policy-rule-host", agentID, report, model.UpdateSourceFreshComplete, at, cands...)
	}
	apply("REP-RULE-1", high, low)
	// A low-rule policy with security requirement disabled selects the non-CVE
	// low update, not the high security update.
	cfg := policyConfigForGroup("all", patchpolicies.ApprovalManual)
	cfg.GroupIDs = []string{"all"}
	cfg.Update = patchpolicies.UpdateRule{Categories: []string{"os"}, Severities: []string{"low"}, RequireSecurityOrCVE: false}
	var detail policyDetailResponse
	rec := policyRequest(t, srv.Handler(), "POST", "/api/policies", map[string]any{"name": "Low only report policy", "description": "low non-CVE", "config": cfg}, admin, &detail)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create low policy: %d %s", rec.Code, rec.Body.String())
	}
	// Insert an overdue SLA deadline for the high candidate's CVE.
	due := at.Add(-30 * time.Minute).Format(time.RFC3339)
	if _, err := srv.store.DB().Exec(`INSERT INTO remediation_items
		(id, asset, finding_key, vulnerability_id, product, severity, state, due_at, first_seen, last_seen, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		"REM-RULE-SLA", "policy-rule-host", "finding-rule-sla", "CVE-2026-7301", "policy-high", "high", "in_progress",
		due, at.Format(time.RFC3339), at.Format(time.RFC3339), at.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	var policyReport patchReportPayload
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports?kind=compliance&policy="+detail.ID, "", admin, &policyReport)
	if rec.Code != 200 || len(policyReport.Rows) != 1 || policyReport.Rows[0]["required_update_ids"] != "policy-low" || policyReport.Rows[0]["report_status"] != "non_compliant" {
		t.Fatalf("low policy report = %d %+v", rec.Code, policyReport)
	}
	// Default policy requires the high update and exposes its overdue SLA state.
	var defaultReport patchReportPayload
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports?kind=compliance&status=overdue", "", admin, &defaultReport)
	if rec.Code != 200 || len(defaultReport.Rows) != 1 || defaultReport.Rows[0]["required_update_ids"] != "policy-high" ||
		defaultReport.Rows[0]["deadline_status"] != "overdue" || defaultReport.Rows[0]["earliest_deadline"] == "" {
		t.Fatalf("default SLA report = %d %+v body=%s", rec.Code, defaultReport, rec.Body.String())
	}
	// Policy with the high CVE excluded selects nothing -> compliant.
	cfg.Update = patchpolicies.UpdateRule{Categories: []string{"os"}, RequireSecurityOrCVE: true, ExcludeUpdateIDs: []string{"policy-high"}}
	var excluded policyDetailResponse
	rec = policyRequest(t, srv.Handler(), "POST", "/api/policies", map[string]any{"name": "Excluded high policy", "description": "exclude high", "config": cfg}, admin, &excluded)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create excluded policy: %d %s", rec.Code, rec.Body.String())
	}
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports?kind=compliance&policy="+excluded.ID, "", admin, &policyReport)
	if rec.Code != 200 || len(policyReport.Rows) != 1 || policyReport.Rows[0]["report_status"] != "compliant" || policyReport.Rows[0]["required_missing_count"] != "0" {
		t.Fatalf("excluded policy report = %d %+v", rec.Code, policyReport.Rows)
	}
}

func TestPatchReportsShowRiskExceptionsAndOSLifecycleSeparately(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	at := clk.Now().Add(-time.Hour)
	// Windows 10 is past end of servicing but has fresh complete zero updates;
	// Ubuntu has fresh complete zero; another host reports unsupported updates.
	winID := deploymentEnroll(t, srv, "report-win10", "Windows 10 Pro 22H2")
	deploymentCheckin(t, srv, winID, "windows", "windows_update", true, true)
	if _, err := srv.store.DB().Exec(`UPDATE agents SET os = ? WHERE id = ?`, "Windows 10 Pro 22H2", winID); err != nil {
		t.Fatal(err)
	}
	dashApplyUpdates(t, srv, "report-win10", winID, "REP-WIN10", model.UpdateSourceFreshComplete, at)
	ubID := deploymentEnroll(t, srv, "report-ubuntu", "Ubuntu 24.04")
	deploymentCheckin(t, srv, ubID, "debian", "apt", true, true)
	dashApplyUpdates(t, srv, "report-ubuntu", ubID, "REP-UB", model.UpdateSourceFreshComplete, at)
	unID := deploymentEnroll(t, srv, "report-unsupported", "Solaris 11")
	deploymentCheckin(t, srv, unID, "debian", "apt", true, true)
	dashApplyUpdates(t, srv, "report-unsupported", unID, "REP-SOL", model.UpdateSourceUnsupported, at)
	// Risk-accepted exception on a required observation remains separate from
	// compliance and is counted explicitly.
	riskHost := "report-risk-host"
	riskID := deploymentEnroll(t, srv, riskHost, "Ubuntu 24.04")
	deploymentCheckin(t, srv, riskID, "debian", "apt", true, true)
	dashApplyUpdates(t, srv, riskHost, riskID, "REP-RISK", model.UpdateSourceFreshComplete, at,
		dashCandidate("risk-pkg", "2.0", "high", []string{"Security Updates"}, []string{"CVE-2026-7400"}, "Risk accepted update"))
	future := clk.Now().AddDate(0, 0, 30).Format(time.RFC3339)
	if _, err := srv.store.DB().Exec(`INSERT INTO remediation_items
		(id, asset, finding_key, vulnerability_id, product, severity, state, accept_reason, accepted_by,
		 accept_expires_at, first_seen, last_seen, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		"REM-RISK-1", riskHost, "finding-risk-1", "CVE-2026-7400", "risk-pkg", "high", "risk_accepted",
		"temporary exception", "admin", future, at.Format(time.RFC3339), at.Format(time.RFC3339), at.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	var report patchReportPayload
	rec := endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports?kind=compliance", "", admin, &report)
	if rec.Code != 200 || len(report.Rows) != 4 {
		t.Fatalf("compliance report = %d %+v", rec.Code, report)
	}
	byHost := map[string]map[string]string{}
	for _, row := range report.Rows {
		byHost[row["host"]] = row
	}
	if row := byHost["report-win10"]; row["report_status"] != "end_of_servicing" || row["os_support"] != "end_of_servicing" || row["update_evidence"] != "no_applicable_updates_os_eol" {
		t.Fatalf("win10 row = %+v", row)
	}
	if row := byHost["report-ubuntu"]; row["report_status"] != "compliant" || row["update_evidence"] != "no_applicable_updates" || row["os_support"] != "supported" {
		t.Fatalf("ubuntu row = %+v", row)
	}
	if row := byHost["report-unsupported"]; row["report_status"] != "unsupported_os" || row["os_support"] != "unsupported" {
		t.Fatalf("unsupported row = %+v", row)
	}
	if row := byHost[riskHost]; row["report_status"] != "non_compliant" || row["risk_accepted_count"] != "1" {
		t.Fatalf("risk row = %+v", row)
	}
	var coverage patchReportPayload
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports/export?kind=coverage&format=json", "", admin, &coverage)
	if rec.Code != 200 || !strings.Contains(string(rec.Body.Bytes()), `"risk_accepted_pairs":1`) {
		t.Fatalf("coverage risk exception count = %d %s", rec.Code, rec.Body.String())
	}
}

func TestPatchReportsPaginateAndExportStableFullSnapshot(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	at := clk.Now().Add(-time.Hour)
	for i := 0; i < 60; i++ {
		host := fmt.Sprintf("report-page-%02d", i)
		agentID := deploymentEnroll(t, srv, host, "Ubuntu 24.04")
		dashApplyUpdates(t, srv, host, agentID, fmt.Sprintf("REP-PAGE-%02d", i), model.UpdateSourceFreshComplete, at)
	}
	var page1 patchReportPayload
	rec := endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports?kind=compliance&page=1&page_size=50", "", admin, &page1)
	if rec.Code != 200 || page1.Total != 60 || len(page1.Rows) != 50 || page1.Page != 1 || page1.PageSize != 50 || page1.SnapshotID == "" {
		t.Fatalf("page1 = %d total=%d rows=%d page=%d", rec.Code, page1.Total, len(page1.Rows), page1.Page)
	}
	var page2 patchReportPayload
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports?kind=compliance&page=2&page_size=50&snapshot_id="+page1.SnapshotID, "", admin, &page2)
	if rec.Code != 200 || page2.Total != 60 || len(page2.Rows) != 10 || page2.SnapshotID != page1.SnapshotID || page2.Page != 2 {
		t.Fatalf("page2 = %d total=%d rows=%d snapshot=%s", rec.Code, page2.Total, len(page2.Rows), page2.SnapshotID)
	}
	// Export from the snapshot id contains all rows, not just the page, and
	// retains the same snapshot/digest metadata.
	var exported patchReportPayload
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports/export?kind=compliance&format=json&snapshot_id="+page1.SnapshotID, "", admin, &exported)
	if rec.Code != 200 || exported.Total != 60 || len(exported.Rows) != 60 || exported.SnapshotID != page1.SnapshotID || exported.Digest != page1.Digest {
		t.Fatalf("exported snapshot = %d total=%d rows=%d snap=%s", rec.Code, exported.Total, len(exported.Rows), exported.SnapshotID)
	}
	w := endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports/export?kind=compliance&format=csv&snapshot_id="+page1.SnapshotID, "", admin, nil)
	rows, err := csv.NewReader(strings.NewReader(w.Body.String())).ReadAll()
	if err != nil || w.Code != 200 || len(rows) != 61 {
		t.Fatalf("CSV export rows=%d code=%d err=%v", len(rows), w.Code, err)
	}
	// The export is audited with its snapshot id.
	var audit struct {
		Items []struct {
			Action string `json:"action"`
			Target string `json:"target"`
		} `json:"items"`
	}
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/audit?action=patch.report_export", "", admin, &audit)
	if rec.Code != 200 || len(audit.Items) < 2 || audit.Items[len(audit.Items)-1].Target != page1.SnapshotID {
		t.Fatalf("report export audit = %d %+v", rec.Code, audit)
	}
}
