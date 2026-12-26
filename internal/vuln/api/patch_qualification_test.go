package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"sort"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
)

// TestPatchQualification300EndpointSimulation exercises the patch workflow over
// an isolated 300-endpoint/300-action fleet: multiple updates per host,
// mixed freshness/offline/unknown evidence, 300 paginated operations, a paused
// campaign, a lost result needing reconciliation, missed windows, pending
// reboots and the oldest failure. It also measures list/filter/report latency
// and fails if p95 exceeds the documented 2s reference-fleet target.
func TestPatchQualification300EndpointSimulation(t *testing.T) {
	srv := newBulkCampaignServer(t)
	now := srv.opts.Now().UTC()
	fx := seedBulkCampaignFixture(t, srv, 300, 1)
	if len(fx.AgentIDs) != 300 || len(fx.ActionIDs) != 300 {
		t.Fatalf("fixture endpoints=%d actions=%d", len(fx.AgentIDs), len(fx.ActionIDs))
	}
	// Multiple update observations per host with varied source states.
	critical := dashCandidate("qual-critical", "2.0", "critical", []string{"Security Updates"}, []string{"CVE-2026-9001"}, "Qualification critical update")
	high := dashCandidate("qual-high", "3.0", "high", []string{"Security Updates"}, []string{"CVE-2026-9002"}, "Qualification high update")
	low := dashCandidate("qual-low", "4.0", "low", []string{"Updates"}, nil, "Qualification low update")
	at := now.Add(-time.Hour)
	for i := 0; i < 300; i++ {
		host := fx.Hosts[i]
		if i < 10 {
			continue // unassessed/unknown evidence hosts
		}
		status := model.UpdateSourceFreshComplete
		switch {
		case i < 20:
			status = model.UpdateSourceStale
		case i < 25:
			status = model.UpdateSourceUnsupported
		case i < 35:
			status = model.UpdateSourcePartial
		}
		cands := []model.UpdateCandidate{critical, high, low}
		if i%7 == 0 {
			cands = []model.UpdateCandidate{critical, high}
		}
		if status == model.UpdateSourceUnsupported {
			cands = nil
		}
		dashApplyUpdates(t, srv, host, fx.AgentIDs[i], fmt.Sprintf("QUAL-UPD-%03d", i), status, at, cands...)
	}
	// Offline endpoints have aged last_seen; keep a few active for scheduling.
	if _, err := srv.store.DB().Exec(`UPDATE agents SET last_seen = ? WHERE id IN (
		SELECT id FROM agents WHERE id LIKE 'AGT-BULK-%' ORDER BY id LIMIT 10)`, now.Add(-72*time.Hour).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	// Create 300 operations through the real campaign path.
	start := now.Add(-time.Minute).Format(time.RFC3339)
	end := now.Add(2 * time.Hour).Format(time.RFC3339)
	rec := postFromActions(t, srv, map[string]any{
		"action_ids": fx.ActionIDs, "name": "qualification 300 lifecycle",
		"window_start": start, "window_end": end, "max_concurrency": 4, "canary_count": 1,
		"reboot_policy": "manual", "stop_on_failure": true,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("campaign creation = %d: %s", rec.Code, rec.Body.String())
	}
	var campaignOut struct {
		Created  int `json:"created"`
		Campaign struct {
			ID    string `json:"id"`
			Items []struct {
				OperationID string `json:"operation_id"`
			} `json:"items"`
		} `json:"campaign"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &campaignOut); err != nil || campaignOut.Created != 300 || len(campaignOut.Campaign.Items) != 300 {
		t.Fatalf("campaign result created=%d items=%d err=%v", campaignOut.Created, len(campaignOut.Campaign.Items), err)
	}
	ops := make([]string, 0, 300)
	for _, it := range campaignOut.Campaign.Items {
		ops = append(ops, it.OperationID)
	}
	// Mix lifecycle states across the 300 operations and preserve one oldest failure.
	stateAssignments := []struct {
		state string
		count int
	}{
		{patchops.StateVerified, 200}, {patchops.StateFailed, 30}, {patchops.StateMissedWindow, 15},
		{patchops.StateRebootRequired, 20}, {patchops.StateVerificationPending, 10},
		{patchops.StateNeedsReconciliation, 15}, {patchops.StateStillPresent, 10},
	}
	idx := 0
	oldestID := ""
	oldestTime := now.Add(-30 * time.Hour).Format(time.RFC3339)
	for _, sa := range stateAssignments {
		for j := 0; j < sa.count; j++ {
			id := ops[idx]
			updated := now.Add(-time.Duration(idx) * time.Second).Format(time.RFC3339)
			if sa.state == patchops.StateFailed && oldestID == "" {
				oldestID = id
				updated = oldestTime
			}
			if _, err := srv.store.DB().Exec(`UPDATE patch_operations SET state = ?, updated_at = ?, note = ? WHERE id = ?`,
				sa.state, updated, "qualification "+sa.state, id); err != nil {
				t.Fatal(err)
			}
			if _, err := srv.store.DB().Exec(`UPDATE patch_attempts SET state = ?, updated_at = ? WHERE operation_id = ?`,
				sa.state, updated, id); err != nil {
				t.Fatal(err)
			}
			idx++
		}
	}
	// Pause the campaign to represent a paused deployment/ring while retaining in-flight work.
	if _, err := srv.store.DB().Exec(`UPDATE patch_campaigns SET state = ?, note = ? WHERE id = ?`,
		patchops.CampaignPaused, "qualification paused before next batch", campaignOut.Campaign.ID); err != nil {
		t.Fatal(err)
	}

	// Read all 300 operations through pages and verify exact totals/no duplicates.
	seen := map[string]bool{}
	cursor := ""
	pages := 0
	for {
		path := "/api/patch/operations?limit=50"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		req := request(t, srv.Handler(), "GET", path, "", dash())
		if req.Code != http.StatusOK {
			t.Fatalf("operations page %d = %d: %s", pages, req.Code, req.Body.String())
		}
		var page struct {
			Items []struct {
				ID    string `json:"id"`
				State string `json:"state"`
			} `json:"items"`
			Total       int            `json:"total"`
			NextCursor  string         `json:"next_cursor"`
			StateCounts map[string]int `json:"state_counts"`
		}
		if err := json.Unmarshal(req.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		if page.Total != 300 || len(page.Items) > 50 {
			t.Fatalf("page %d total=%d items=%d", pages, page.Total, len(page.Items))
		}
		for _, it := range page.Items {
			if seen[it.ID] {
				t.Fatalf("duplicate operation %s across pages", it.ID)
			}
			seen[it.ID] = true
		}
		pages++
		cursor = page.NextCursor
		if cursor == "" {
			break
		}
		if pages > 12 {
			t.Fatal("operation pagination did not terminate")
		}
	}
	if len(seen) != 300 || pages < 6 {
		t.Fatalf("pagination seen=%d pages=%d", len(seen), pages)
	}
	// Oldest failure remains retrievable via the failed filter (outside first page).
	failed := request(t, srv.Handler(), "GET", "/api/patch/operations?status=failed&limit=200", "", dash())
	if failed.Code != http.StatusOK {
		t.Fatalf("failed filter = %d: %s", failed.Code, failed.Body.String())
	}
	var failedPage struct {
		Items []struct {
			ID    string `json:"id"`
			State string `json:"state"`
			Note  string `json:"note"`
		} `json:"items"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal(failed.Body.Bytes(), &failedPage); err != nil || failedPage.Total != 30 || len(failedPage.Items) != 30 {
		t.Fatalf("failed filter = %d total=%d err=%v", failed.Code, failedPage.Total, err)
	}
	foundOldest := false
	for _, it := range failedPage.Items {
		if it.ID == oldestID && it.State == patchops.StateFailed {
			foundOldest = true
		}
	}
	if !foundOldest {
		t.Fatalf("oldest failure %s not retrievable from failed filter", oldestID)
	}
	// Reports and dashboard reconcile the 300-endpoint scope and filters.
	var dashboard patchDashboardResponse
	rec = request(t, srv.Handler(), "GET", "/api/patch/dashboard", "", dash())
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &dashboard) != nil || dashboard.Compliance.TotalEndpoints != 300 {
		t.Fatalf("dashboard = %d total=%d", rec.Code, dashboard.Compliance.TotalEndpoints)
	}
	var report patchReportPayload
	rec = request(t, srv.Handler(), "GET", "/api/patch/reports?kind=compliance&page_size=50", "", dash())
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &report) != nil || report.Total != 300 || len(report.Rows) != 50 {
		t.Fatalf("compliance report = %d total=%d rows=%d", rec.Code, report.Total, len(report.Rows))
	}
	var attention patchReportPayload
	rec = request(t, srv.Handler(), "GET", "/api/patch/reports?kind=attention&page_size=50", "", dash())
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &attention) != nil || attention.Total == 0 {
		t.Fatalf("attention report = %d total=%d", rec.Code, attention.Total)
	}
	// Measure p95 latency for list/filter/report reads (target <2s at 300 fleet).
	paths := []string{
		"/api/patch/operations?limit=50",
		"/api/patch/operations?status=failed&limit=50",
		"/api/patch/campaigns?limit=50",
		"/api/endpoints?page_size=50&needs_attention=true",
		"/api/patch/reports?kind=compliance&page_size=50",
	}
	results := map[string][]time.Duration{}
	for _, path := range paths {
		for i := 0; i < 12; i++ {
			started := time.Now()
			r := request(t, srv.Handler(), "GET", path, "", dash())
			elapsed := time.Since(started)
			if r.Code != http.StatusOK {
				t.Fatalf("latency probe %s = %d: %s", path, r.Code, r.Body.String())
			}
			results[path] = append(results[path], elapsed)
		}
	}
	summary := map[string]any{
		"endpoints": 300, "operations": 300, "update_candidates_per_host": 3,
		"pages": pages, "attention_rows": attention.Total, "dashboard_total": dashboard.Compliance.TotalEndpoints,
		"cpu": runtime.NumCPU(), "goroutines": runtime.NumGoroutine(),
	}
	for path, samples := range results {
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		p50 := samples[len(samples)/2]
		p95 := samples[(len(samples)*95)/100]
		if p95 > 2*time.Second {
			t.Fatalf("p95 for %s = %s exceeds 2s target (samples=%v)", path, p95, samples)
		}
		summary[path] = map[string]string{"p50": p50.String(), "p95": p95.String(), "max": samples[len(samples)-1].String()}
	}
	if info, err := os.Stat(srv.opts.CachePath); err == nil {
		summary["db_bytes"] = info.Size()
	}
	encoded, _ := json.Marshal(summary)
	t.Logf("QUALIFICATION_SIMULATION %s", encoded)
	_ = httptest.NewRecorder // retain httptest linkage used by shared test helpers
}

func TestPatchQualificationBackupRestorePreservesEvidenceAndLegacyRoutes(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	ctx := context.Background()
	now := clk.Now()
	host := "qual-backup-host"
	agentID := deploymentEnroll(t, srv, host, "Ubuntu 24.04")
	deploymentCheckin(t, srv, agentID, "debian", "apt", true, true)
	complete := true
	rec, raw := endpointTestReport(host, "SCAN-QUAL-BACKUP", agentID, now.Add(-time.Hour), &complete, "Ubuntu", nil, 0, 0, 0)
	if err := srv.store.SaveRun(ctx, rec, raw); err != nil {
		t.Fatal(err)
	}
	at := now.Add(-time.Hour)
	dashApplyUpdates(t, srv, host, agentID, "REP-QUAL-BACKUP", model.UpdateSourceFreshComplete, at,
		dashCandidate("backup-pkg", "2.0", "high", []string{"Security Updates"}, []string{"CVE-2026-9500"}, "Backup package"))
	op, err := srv.patchops.RequestOperation(ctx, patchops.OperationRequest{
		ActionID: "ACT-QUAL-BACKUP", Asset: host, AgentID: agentID, Platform: "debian",
		Kind: "package_upgrade", Manager: "apt", PackageName: "backup-pkg", TargetVersion: "2.0", RequestedBy: "admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.DB().Exec(`UPDATE patch_operations SET state = ?, note = ? WHERE id = ?`, patchops.StateFailed, "backup failure evidence", op.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.DB().Exec(`UPDATE patch_attempts SET state = ? WHERE operation_id = ?`, patchops.StateFailed, op.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.store.DB().Exec(`INSERT INTO verification_receipts
		(id, action_id, attempt_id, asset, vulnerability_id, product, action_label, outcome, reason,
		 evidence_scope, verification_report_id, verified_at, source, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		"VR-QUAL-BACKUP", "ACT-QUAL-BACKUP", op.AttemptID, host, "CVE-2026-9500", "backup-pkg", "Backup package",
		"still_present", "still installed", "packages", "SCAN-QUAL-BACKUP", now.Format(time.RFC3339), "report", now.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.SetSetting(ctx, "runbook.template", "legacy-runbook-template"); err != nil {
		t.Fatal(err)
	}
	backupPath := t.TempDir() + "/qualification-backup.db"
	if err := srv.store.BackupTo(ctx, backupPath); err != nil {
		t.Fatalf("backup: %v", err)
	}
	info, err := os.Stat(backupPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode = %v err=%v, want 0600", info.Mode().Perm(), err)
	}
	// Open the backup with a fresh server: additive migrations run and prior
	// evidence, settings and legacy routes remain readable.
	restored, err := New(Options{CachePath: backupPath, ToolVersion: "qualification", DisableBackgroundJobs: true, Token: "dash-token"})
	if err != nil {
		t.Fatalf("open restored backup: %v", err)
	}
	defer restored.Close()
	_ = admin
	get := func(path string, out any) *httptest.ResponseRecorder {
		r := request(t, restored.Handler(), "GET", path, "", dash())
		if out != nil && r.Code == http.StatusOK {
			if err := json.Unmarshal(r.Body.Bytes(), out); err != nil {
				t.Fatalf("decode %s: %v", path, err)
			}
		}
		return r
	}
	for _, path := range []string{
		"/api/reports", "/api/reports/SCAN-QUAL-BACKUP", "/api/assets", "/api/assets/" + host,
		"/api/fleet", "/api/agents", "/api/patch/operations", "/api/fix-verify/receipts?asset=" + host,
		"/api/patch/reports?kind=receipts&status=still_present",
	} {
		r := get(path, nil)
		if r.Code != http.StatusOK {
			t.Fatalf("restored legacy route %s = %d: %s", path, r.Code, r.Body.String())
		}
	}
	var receipts patchReportPayload
	if r := get("/api/patch/reports?kind=receipts&status=still_present", &receipts); r.Code != http.StatusOK || receipts.Total != 1 || receipts.Rows[0]["receipt_id"] != "VR-QUAL-BACKUP" {
		t.Fatalf("restored receipt report = %d %+v", r.Code, receipts)
	}
	var ops patchReportPayload
	if r := get("/api/patch/reports?kind=deployments&status=failed", &ops); r.Code != http.StatusOK || ops.Total != 1 || ops.Rows[0]["operation_id"] != op.ID {
		t.Fatalf("restored deployment report = %d %+v", r.Code, ops)
	}
	var settings struct {
		Operations map[string]string `json:"operations"`
	}
	if r := get("/api/settings", &settings); r.Code != http.StatusOK || settings.Operations["runbook.template"] != "legacy-runbook-template" {
		t.Fatalf("restored integration/config setting = %d %+v", r.Code, settings.Operations)
	}
}
