// Command fixture builds the deterministic database the Playwright suite
// runs against. It exists because the suite must not depend on whatever
// happens to be in the developer's live cache: a fixture asset or finding
// disappearing from a real cache silently breaks unrelated specs.
//
// Build:
//
//	go run ./web/e2e/fixture -o /tmp/e2e-fixture.db
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/cpe"
	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/nvd"
	"github.com/bgdnvk/clanker/internal/vuln/patchmetrics"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/patchpolicies"
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
	"github.com/bgdnvk/clanker/internal/vuln/trends"
	"github.com/bgdnvk/clanker/internal/vuln/updates"
)

func main() {
	out := flag.String("o", "", "output database path (required)")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "-o is required")
		os.Exit(2)
	}
	if err := build(*out); err != nil {
		fmt.Fprintln(os.Stderr, "fixture:", err)
		os.Exit(1)
	}
	fmt.Println("fixture written to", *out)
}

func build(path string) error {
	os.Remove(path)
	store, err := intel.OpenStore(path)
	if err != nil {
		return err
	}
	defer store.Close()
	ctx := context.Background()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

	// Intelligence state: fresh feeds so the overview renders real numbers.
	if err := store.SaveKEV(ctx, []intel.KEVEntry{
		{CVEID: "CVE-2026-0001", DateAdded: "2026-11-01", Name: "fixture", URL: "https://example.com/kev"},
	}); err != nil {
		return err
	}
	if err := store.SaveEPSS(ctx, []intel.EPSSEntry{
		{CVE: "CVE-2026-0001", Score: 0.6, Percentile: 0.9},
		{CVE: "CVE-2026-0002", Score: 0.2, Percentile: 0.6},
	}, 10); err != nil {
		return err
	}
	if err := store.RecordSyncAt(ctx, "KEV", 1, "fixture", now); err != nil {
		return err
	}
	if err := store.RecordSyncAt(ctx, "EPSS", 2, "fixture", now); err != nil {
		return err
	}
	// A non-matching sentinel advisory keeps the fixture's offline local scan
	// valid without changing any package verdict.
	if err := store.SaveAdvisories(ctx, []intel.Advisory{{
		ID: "FIXTURE-OSV-1", Source: "OSV", Summary: "Fixture sentinel advisory",
		FetchedAt: now,
	}}); err != nil {
		return err
	}
	if err := nvd.EnsureSchema(store.DB()); err != nil {
		return err
	}
	ns := nvd.NewStore(store.DB())
	chromeCVE := nvd.Record{
		ID: "CVE-2026-0002", Status: "Analyzed",
		Description: "Fixture: out of bounds access in Chrome.",
		Metrics:     []nvd.CVSSMetric{{Version: "3.1", Score: 9.1, Severity: "critical", Type: "Primary"}},
		Configs: []cpe.Node{{Operator: "OR", Matches: []cpe.Match{{
			Criteria: "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", Vulnerable: true,
			Range: cpe.Range{EndExcluding: "120.0.6099.224"}, MatchCriteriaID: "mc-1",
		}}}},
	}
	if _, _, err := ns.SaveCVEs(ctx, []nvd.Record{chromeCVE}, now); err != nil {
		return err
	}
	seq, _ := ns.RecordSyncStart(ctx, "cves", "full", time.Time{}, time.Time{}, now)
	_ = ns.RecordSyncFinish(ctx, seq, "ok", 1, 1, 0, 0, "", now)
	seq2, _ := ns.RecordSyncStart(ctx, "cpes", "full", time.Time{}, time.Time{}, now)
	_ = ns.RecordSyncFinish(ctx, seq2, "ok", 1, 1, 0, 0, "", now)

	// A vulnerable Ubuntu asset named "openclaw" (the route specs visit it).
	ubuntuInv := model.Inventory{
		Asset: model.Asset{Hostname: "openclaw", OS: "Ubuntu", OSVersion: "24.04", Arch: "amd64", DistroID: "ubuntu"},
		Packages: []model.Package{
			{Name: "openssl", Version: "3.0.11-0ubuntu3.1", Ecosystem: "Ubuntu:24.04:LTS", Source: model.OriginDpkg, Manager: "dpkg"},
		},
	}
	crit := ubuntuFinding("openclaw", "CVE-2026-0001", "openssl", "3.0.11-0ubuntu3.1", "critical", 9.8, true)
	high := ubuntuFinding("openclaw", "CVE-2026-0002", "openssl", "3.0.11-0ubuntu3.1", "high", 7.5, false)
	high2 := ubuntuFinding("openclaw", "CVE-2026-0005", "openssl", "3.0.11-0ubuntu3.1", "high", 7.2, false)
	med := ubuntuFinding("openclaw", "CVE-2023-48795", "openssl", "3.0.11-0ubuntu3.1", "medium", 5.9, false)
	low := ubuntuFinding("openclaw", "CVE-2026-0006", "openssl", "3.0.11-0ubuntu3.1", "low", 3.1, false)
	info := ubuntuFinding("openclaw", "CVE-2026-0007", "openssl", "3.0.11-0ubuntu3.1", "none", 0.1, false)
	historySpecs := []struct {
		id       string
		at       time.Time
		findings []model.Finding
		reopened int
	}{
		{"SCAN-ubuntu-h1", now.AddDate(0, 0, -8), []model.Finding{crit, high, high2, med}, 0},
		{"SCAN-ubuntu-h2", now.AddDate(0, 0, -6), []model.Finding{crit, high, med}, 0},
		{"SCAN-ubuntu-h3", now.AddDate(0, 0, -4), []model.Finding{crit, high, high2, med}, 1},
		{"SCAN-ubuntu-h4", now.AddDate(0, 0, -2), []model.Finding{crit, high, high2, low, med, info}, 0},
	}
	var ubuntuHistory []model.Report
	for _, h := range historySpecs {
		ubuntuHistory = append(ubuntuHistory, report("openclaw", h.id, ubuntuInv, h.findings, h.at))
	}
	snap := model.Finding{
		FindingID: "FIX-CVE-2026-7788", Asset: "openclaw", Product: "thunderbird",
		InstalledVersion: "2:1snap1-0ubuntu3", AdvisoryID: "UBUNTU-CVE-2026-7788",
		Ecosystem: "Ubuntu:24.04:LTS", VulnerabilityID: "CVE-2026-7788", Source: "Ubuntu",
		Affected: model.ApplicabilityNeedsInvestigation, ValidationStatus: model.ValidationVersion,
		Confidence: model.ConfidenceMedium, Severity: "high",
		CVSS:        &model.CVSS{Score: 7.0, Source: "Ubuntu"},
		Remediation: "Use the snap-packaged Thunderbird; the transitional deb is not a real build.",
		Explanation: "fixture: snap transition package cannot be matched by deb version ranges.",
		Evidence: []model.Evidence{
			{Kind: "installed_version", Detail: "thunderbird 2:1snap1-0ubuntu3 installed", Source: "dpkg"},
			{Kind: "advisory", Detail: "fixture advisory", URL: "https://nvd.nist.gov/vuln/detail/CVE-2026-7788", Source: "NVD"},
		},
		RiskScore: 30.0,
	}
	ubuntu := report("openclaw", "SCAN-ubuntu-report", ubuntuInv, []model.Finding{crit, high, med, snap}, now)
	ubuntuHistory = append(ubuntuHistory, ubuntu)
	// A clean Windows asset with application coverage and Windows scan diagnostics.
	windows := report("guard-desktop", "SCAN-windows-report", model.Inventory{
		Asset:   model.Asset{Hostname: "guard-desktop", OS: "Windows", OSVersion: "11", Arch: "x64"},
		Windows: &model.WindowsState{Product: "Windows 11 Pro", DisplayVersion: "23H2", Build: "10.0.22631.6199", WUAStatus: "ok"},
		Packages: []model.Package{
			{Name: "Google Chrome (64-bit)", Version: "120.0.6099.224", Ecosystem: "Windows", Source: model.OriginManifest, Manager: "windows-registry", Vendor: "Google LLC"},
		},
	}, nil, now)
	windows.WindowsDiagnostics = &model.WindowsDiagnostics{
		AssessedAt: now, Product: "Windows 11 Pro", Edition: "Professional", DisplayVersion: "23H2",
		Architecture: "amd64", SupportStatus: "end_of_servicing", BuildNumber: "22631", UBR: 6199,
		FullBuild: "10.0.22631.6199", BuildValid: true, InstalledUpdateCount: 4, MissingUpdateCount: 0,
		WUAStatus: "ok", AdvisoryFreshness: "fresh", AdvisoryDocuments: 24, AdvisoryOldest: "2025-Jan",
		AdvisoryNewest: "2026-Dec", FixedBuildFixes: 900, CVEsEvaluated: 5, CVEsExcluded: 5,
		ConfirmedVulnerable: 0, BuildFindings: 0, WUAFindings: 0, BuildConfidence: "high",
		Warnings: []string{"Windows Update Agent reported missing update evidence that installed build 10.0.22631.6199 already supersedes (1 CVE/KB claim(s)); those claims were excluded"},
		Excluded: []model.WindowsCVEExclusion{{
			CVE: "CVE-2025-59505", Status: "superseded", Method: "windows_update",
			Reason:     "Windows Update Agent reports KB5068865 missing, but installed build 10.0.22631.6199 already includes its fix (fixed build 10.0.22631.6199)",
			FixedBuild: "10.0.22631.6199", KB: "KB5068865", Document: "2025-Nov",
		}},
	}

	// A larger host gives the findings page enough rows to exercise the
	// 100-row cap and its "Showing 100 of N" disclosure deterministically.
	capFindings := make([]model.Finding, 0, 101)
	for i := 1; i <= 101; i++ {
		capFindings = append(capFindings, ubuntuFinding("cap-host", fmt.Sprintf("CVE-2027-%04d", i),
			"openssl", "3.0.11-0ubuntu3.1", "low", 2.1, false))
	}
	capReport := report("cap-host", "SCAN-cap-report",
		model.Inventory{
			Asset:    model.Asset{Hostname: "cap-host", OS: "Ubuntu", OSVersion: "24.04", Arch: "amd64", DistroID: "ubuntu"},
			Packages: []model.Package{{Name: "openssl", Version: "3.0.11-0ubuntu3.1", Ecosystem: "Ubuntu:24.04:LTS", Source: model.OriginDpkg, Manager: "dpkg"}},
		}, capFindings, now)

	allReports := append(append([]model.Report{}, ubuntuHistory...), windows)
	allReports = append(allReports, capReport)
	for _, rep := range allReports {
		payload, err := json.Marshal(rep)
		if err != nil {
			return err
		}
		finished := now
		if rep.Metadata.FinishedAt != nil {
			finished = *rep.Metadata.FinishedAt
		}
		rec := model.RunRecord{
			ID: rep.ReportID, Host: rep.Metadata.Host,
			StartedAt: finished.Add(-time.Minute), FinishedAt: finished,
			Complete:     rep.Metadata.Complete,
			FindingIDs:   reportFindingIDs(rep.Findings),
			FindingCount: rep.Summary.Total, Actionable: rep.Summary.Actionable,
			KEVCount: rep.Summary.KEVCount,
		}
		if err := store.SaveRun(ctx, rec, payload); err != nil {
			return err
		}
	}
	// Seed immutable trend snapshots. The fixture sets reopened explicitly to
	// exercise the reopen lifecycle; real servers capture it from reconciliation.
	trendStore, err := trends.New(store.DB())
	if err != nil {
		return err
	}
	for _, rep := range allReports {
		in, ok := trends.FromReport(rep, trends.BuildOptions{Source: trends.SourceScan})
		if !ok {
			return fmt.Errorf("fixture report %s is not complete", rep.ReportID)
		}
		reopened := 0
		for _, h := range historySpecs {
			if h.id == rep.ReportID {
				reopened = h.reopened
			}
		}
		in.Reopened = &reopened
		if _, err := trendStore.Record(ctx, in); err != nil {
			return fmt.Errorf("fixture trend %s: %w", rep.ReportID, err)
		}
	}
	if err := seedFixtureUpdates(ctx, store, now); err != nil {
		return fmt.Errorf("fixture updates: %w", err)
	}
	if err := seedFixtureEndpoints(ctx, store, now); err != nil {
		return fmt.Errorf("fixture endpoints: %w", err)
	}
	if err := seedFixtureMetricHistory(ctx, store); err != nil {
		return fmt.Errorf("fixture metric history: %w", err)
	}
	if err := seedFixtureDeployments(ctx, store); err != nil {
		return fmt.Errorf("fixture deployments: %w", err)
	}
	if err := seedFixturePolicies(ctx, store); err != nil {
		return fmt.Errorf("fixture policies: %w", err)
	}
	return nil
}

// seedFixtureMetricHistory stores two real historical compliance snapshots so
// the dashboard trend has stored rows to render; today's snapshot is recorded
// by the real dashboard request handler.
func seedFixtureMetricHistory(ctx context.Context, store *intel.Store) error {
	if err := patchmetrics.EnsureSchema(store.DB()); err != nil {
		return err
	}
	now := time.Now().UTC()
	for i, pct := range []float64{71.4, 76.2} {
		v := pct
		snap := patchmetrics.Snapshot{Compliance: patchmetrics.ComplianceMetrics{
			Percent: &v, CompliantEndpoints: 140 + i*10, NonCompliantEndpoints: 60, Denominator: 200, TotalEndpoints: 300,
		}}
		if err := patchmetrics.RecordSnapshot(ctx, store.DB(), patchmetrics.ScopeAll, patchmetrics.PolicyKey, now.AddDate(0, 0, -(i+2)), snap); err != nil {
			return err
		}
	}
	return nil
}

// fixtureUpdateCandidate builds one deterministic offered-update candidate.
func fixtureUpdateCandidate(updateID, version, severity string, restart bool, cves []string, classifications []string) model.UpdateCandidate {
	if len(classifications) == 0 {
		classifications = []string{"Security Updates"}
	}
	return model.UpdateCandidate{
		UpdateID: updateID, Revision: version, PackageName: updateID, Architecture: "amd64",
		TargetVersion: version, OfferedVersion: version, InstalledVersion: "1.0",
		Title: "Update " + updateID + " to " + version, Vendor: "Ubuntu",
		Classifications: classifications, Severity: severity, CVEs: cves, Source: "ubuntu-main",
		State: model.UpdateStateOffered, Applicability: "eligible", ExpectedRestart: restart,
	}
}

// seedFixtureDeployments seeds realistic deployment history across all 300
// fixture endpoints: 29 archived campaigns (including an older failure on a
// later history page), an active canary rollout with mixed states, a paused
// deployment with an in-flight installer, a scheduled future deployment and one
// immutable verification receipt. Timestamps are relative to real server time
// so Active/Scheduled/History views work in Playwright.
func seedFixtureDeployments(ctx context.Context, store *intel.Store) error {
	if _, err := patchops.New(store.DB()); err != nil {
		return err
	}
	now := time.Now().UTC()
	db := store.DB()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	insertCampaign := func(id, name, state, note string, created, start, end time.Time, scheduled *time.Time, maxConc, canary int) error {
		_, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO patch_campaigns
			(id, name, state, created_by, created_at, updated_at, window_start, window_end, scheduled_for,
			 max_concurrency, canary_count, reboot_policy, stop_on_failure, note)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			id, name, state, "admin", created.UTC().Format(time.RFC3339), created.UTC().Format(time.RFC3339),
			start.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339), func() any {
				if scheduled == nil {
					return nil
				}
				return scheduled.UTC().Format(time.RFC3339)
			}(), maxConc, canary, "manual", 1, note)
		return err
	}
	insertOp := func(campaignID, opID, attemptID, actionID, actionLabel, asset, agentID, state, note string, created, start, end time.Time, restart bool, before, after string) error {
		result := ""
		changeOutcome := "uncertain"
		if state == "verified" || state == "applied" || state == "verification_pending" || state == "reboot_required" {
			changeOutcome = "changed"
			result = fmt.Sprintf(`{"status":"done","healthy":true,"before_version":%q,"after_version":%q,"note":"fixture simulated install"}`, before, after)
		} else if state == "failed" {
			result = fmt.Sprintf(`{"status":"failed","healthy":false,"note":%q}`, note)
		}
		createdS := created.UTC().Format(time.RFC3339)
		startS := start.UTC().Format(time.RFC3339)
		endS := end.UTC().Format(time.RFC3339)
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO patch_operations
			(id, attempt_id, attempt_no, action_id, action_key, action_label, asset, agent_id, platform, kind, manager,
			 package_name, installed_version, target_version, restart_required, allow_reboot, state, requested_by,
			 requested_at, approved_by, approved_at, window_start, window_end, reboot_policy, campaign_id, task_id,
			 attempts, note, plan_json, item_ids_json, result_json, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			opID, attemptID, 1, actionID, "fixture-"+actionID, actionLabel, asset, agentID, "debian",
			"package_upgrade", "apt", "fixture-pkg", "1.0", "2.0-1", boolFixtureInt(restart), 0, state,
			"admin", createdS, "admin", createdS, startS, endS, "manual", campaignID, "",
			map[bool]int{true: 1, false: 0}[state == "running" || state == "verified" || state == "failed" || state == "reboot_required" || state == "verification_pending" || state == "applied"],
			note, "{}", "[]", result, createdS, createdS); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO patch_attempts
			(id, operation_id, attempt_no, action_id, action_key, action_label, asset, agent_id, platform, kind, manager,
			 package_name, installed_version, target_version, restart_required, allow_reboot, plan_json, approved_by,
			 approved_at, window_start, window_end, reboot_policy, state, task_attempt, result_json, before_version,
			 after_version, already_applied, restart_pending, change_outcome, note, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			attemptID, opID, 1, actionID, "fixture-"+actionID, actionLabel, asset, agentID, "debian",
			"package_upgrade", "apt", "fixture-pkg", "1.0", "2.0-1", boolFixtureInt(restart), 0, "{}", "admin",
			createdS, startS, endS, "manual", state, func() int {
				if state == "running" || state == "verified" || state == "failed" || state == "reboot_required" || state == "verification_pending" || state == "applied" {
					return 1
				}
				return 0
			}(), result, before, after, 0, boolFixtureInt(state == "reboot_required"), changeOutcome, note, createdS, createdS); err != nil {
			return err
		}
		return nil
	}
	fixtureEndpoint := func(index int) (host, agentID string) {
		return fmt.Sprintf("fixture-endpoint-%03d", index), fmt.Sprintf("AGT-FIXTURE%04d", index)
	}
	// 29 archived campaigns × 10 endpoints covers endpoint indexes 5..294.
	for i := 0; i < 29; i++ {
		campIdx := i + 1
		campID := fmt.Sprintf("CAMP-FIXTURE-ARCHIVE-%02d", campIdx)
		created := now.Add(-time.Duration(40-i*1) * 24 * time.Hour)
		start := created.Add(2 * time.Hour)
		end := start.Add(90 * time.Minute)
		name := fmt.Sprintf("Fixture archived rollout %02d", campIdx)
		note := "fixture completed maintenance window"
		state := "completed"
		if campIdx == 1 {
			name = "Fixture older failed rollout"
			note = "batch 2 failed health check; earlier verified devices retained"
			state = "stopped"
		} else if campIdx%5 == 0 {
			state = "canceled"
			note = "fixture canceled before remaining batches"
		} else if campIdx%3 == 0 {
			state = "completed"
		} else {
			state = "stopped"
			note = "fixture stopped after a failed batch; remaining work canceled"
		}
		if err := insertCampaign(campID, name, state, note, created, start, end, nil, 4, 1); err != nil {
			return err
		}
		for j := 0; j < 10; j++ {
			epIdx := 5 + i*10 + j
			host, agent := fixtureEndpoint(epIdx)
			opID := fmt.Sprintf("POP-FIXTURE-ARCH-%02d-%02d", campIdx, j)
			attemptID := fmt.Sprintf("PAT-FIXTURE-ARCH-%02d-%02d", campIdx, j)
			actionID := fmt.Sprintf("ACT-FIXTURE-ARCH-%02d-%02d", campIdx, j)
			opState := "verified"
			restart := j%4 == 0
			note := "verified by post-install assessment"
			switch j {
			case 0:
				opState = "failed"
				note = "fixture installer failed dependency check"
			case 1:
				opState = "reboot_required"
				note = "installed; waiting for endpoint restart"
			case 2:
				opState = "missed_window"
				note = "maintenance window ended before start"
			case 3:
				opState = "verification_pending"
				note = "installed; waiting for verification assessment"
			}
			if campIdx == 1 && j == 0 {
				note = "fixture older failure: installer failed signature check"
			}
			if err := insertOp(campID, opID, attemptID, actionID, "Upgrade fixture-pkg on "+host, host, agent,
				opState, note, created, start, end, restart, "1.0", "2.0-1"); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO patch_campaign_items (campaign_id, operation_id, batch, position) VALUES (?,?,?,?)`,
				campID, opID, 1, j); err != nil {
				return err
			}
		}
	}
	// Active canary rollout over endpoints 0..4 with running, failed, verified,
	// reboot-required and verification-pending states.
	activeCreated := now.Add(-2 * time.Hour)
	activeStart := now.Add(-30 * time.Minute)
	activeEnd := now.Add(2 * time.Hour)
	if err := insertCampaign("CAMP-FIXTURE-ACTIVE", "Fixture active canary rollout", "deploying",
		"canary batch running; later batches wait for verification", activeCreated, activeStart, activeEnd, nil, 2, 1); err != nil {
		return err
	}
	activeStates := []struct{ state, note string }{
		{"running", "native installer running on endpoint"},
		{"failed", "fixture installer failed health check"},
		{"verified", "verified by post-install assessment"},
		{"reboot_required", "installed; waiting for reboot"},
		{"verification_pending", "installed; verification scan queued"},
	}
	for j, st := range activeStates {
		host, agent := fixtureEndpoint(j)
		opID := fmt.Sprintf("POP-FIXTURE-ACTIVE-%d", j)
		attemptID := fmt.Sprintf("PAT-FIXTURE-ACTIVE-%d", j)
		actionID := fmt.Sprintf("ACT-FIXTURE-ACTIVE-%d", j)
		if err := insertOp("CAMP-FIXTURE-ACTIVE", opID, attemptID, actionID, "Upgrade fixture-pkg on "+host, host, agent,
			st.state, st.note, activeCreated, activeStart, activeEnd, j%2 == 0, "1.0", "2.0-1"); err != nil {
			return err
		}
		batch := 2
		if j == 0 {
			batch = 1
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO patch_campaign_items (campaign_id, operation_id, batch, position) VALUES (?,?,?,?)`,
			"CAMP-FIXTURE-ACTIVE", opID, batch, j); err != nil {
			return err
		}
	}
	// One immutable verification receipt linked to the active verified operation.
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO verification_receipts
		(id, action_id, attempt_id, asset, vulnerability_id, product, action_label, outcome, reason, evidence_scope,
		 verification_report_id, verified_at, source, actor, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		"VR-FIXTURE-ACTIVE-2", "ACT-FIXTURE-ACTIVE-2", "PAT-FIXTURE-ACTIVE-2", "fixture-endpoint-002",
		"CVE-2026-9101", "fixture-pkg", "Upgrade fixture-pkg on fixture-endpoint-002", "verified",
		"Fixture assessment SCAN-FIXTURE-EP-002 is complete and no longer reports this finding.",
		"packages", "SCAN-FIXTURE-EP-002", activeCreated.Add(15*time.Minute).Format(time.RFC3339),
		"report", "fixture", activeCreated.Add(15*time.Minute).Format(time.RFC3339)); err != nil {
		return err
	}
	// Paused campaign with one in-flight installer, so UI must say "paused · 1 ... running" not stopped.
	pausedCreated := now.Add(-time.Hour)
	if err := insertCampaign("CAMP-FIXTURE-PAUSED", "Fixture paused rollout", "paused",
		"paused by admin; 1 running installer allowed to finish", pausedCreated, now.Add(-20*time.Minute), now.Add(90*time.Minute), nil, 2, 1); err != nil {
		return err
	}
	for j, st := range []struct{ state, note string }{
		{"running", "native installer running; pause lets it finish safely"},
		{"approved", "returned to approved while paused; resumes creates a fresh claimable task"},
	} {
		host, agent := fixtureEndpoint(20 + j)
		opID := fmt.Sprintf("POP-FIXTURE-PAUSED-%d", j)
		attemptID := fmt.Sprintf("PAT-FIXTURE-PAUSED-%d", j)
		actionID := fmt.Sprintf("ACT-FIXTURE-PAUSED-%d", j)
		if err := insertOp("CAMP-FIXTURE-PAUSED", opID, attemptID, actionID, "Upgrade fixture-pkg on "+host, host, agent,
			st.state, st.note, pausedCreated, now.Add(-20*time.Minute), now.Add(90*time.Minute), false, "1.0", "2.0-1"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO patch_campaign_items (campaign_id, operation_id, batch, position) VALUES (?,?,?,?)`,
			"CAMP-FIXTURE-PAUSED", opID, 1, j); err != nil {
			return err
		}
	}
	// Scheduled future deployment over endpoints 295..299.
	schedCreated := now.Add(-10 * time.Minute)
	schedStart := now.Add(2 * time.Hour)
	schedEnd := now.Add(3 * time.Hour)
	if err := insertCampaign("CAMP-FIXTURE-SCHEDULED", "Fixture scheduled rollout", "approved",
		"scheduled for the next maintenance window", schedCreated, schedStart, schedEnd, &schedStart, 2, 1); err != nil {
		return err
	}
	for j := 0; j < 5; j++ {
		host, agent := fixtureEndpoint(295 + j)
		opID := fmt.Sprintf("POP-FIXTURE-SCHED-%d", j)
		attemptID := fmt.Sprintf("PAT-FIXTURE-SCHED-%d", j)
		actionID := fmt.Sprintf("ACT-FIXTURE-SCHED-%d", j)
		if err := insertOp("CAMP-FIXTURE-SCHEDULED", opID, attemptID, actionID, "Upgrade fixture-pkg on "+host, host, agent,
			"approved", "approved; waiting for the maintenance window", schedCreated, schedStart, schedEnd, false, "1.0", "2.0-1"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO patch_campaign_items (campaign_id, operation_id, batch, position) VALUES (?,?,?,?)`,
			"CAMP-FIXTURE-SCHEDULED", opID, 1, j); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func fixtureApplyUpdate(store *updates.Store, host, reportID, source, status string, at time.Time, candidates ...model.UpdateCandidate) error {
	return fixtureApplyUpdateWithAgent(store, host, "", reportID, source, status, at, candidates...)
}

func fixtureApplyUpdateWithAgent(store *updates.Store, host, agentID, reportID, source, status string, at time.Time, candidates ...model.UpdateCandidate) error {
	freshness := "fresh"
	switch status {
	case model.UpdateSourceStale:
		freshness = "stale"
	case model.UpdateSourcePartial:
		freshness = "partial"
	case model.UpdateSourceUnknown:
		freshness = "unknown"
	}
	snap := model.UpdateSnapshot{
		Provider: "apt", Platform: "debian", Source: source, SourceKind: "native",
		Status: status, Freshness: freshness, CollectedAt: at,
		Product: "Ubuntu 24.04 LTS", Build: "24.04", Architecture: "amd64", Candidates: candidates,
	}
	rep := model.Report{
		SchemaVersion: "1", ReportID: reportID,
		Metadata: model.ScanMetadata{
			ToolVersion: "fixture", StartedAt: at.Add(-time.Minute), FinishedAt: &at,
			Mode: "update_refresh", Host: host,
		},
		UpdateObservations: []model.UpdateSnapshot{snap},
	}
	rec := model.RunRecord{
		ID: reportID, Host: host, AgentID: agentID, StartedAt: at.Add(-time.Minute), FinishedAt: at,
		Mode: "update_refresh", ToolVersion: "fixture",
	}
	return store.ApplyReport(context.Background(), rep, rec)
}

func seedFixtureUpdates(ctx context.Context, store *intel.Store, now time.Time) error {
	updateStore, err := updates.New(store.DB())
	if err != nil {
		return err
	}
	if _, err := remediate.New(store.DB()); err != nil {
		return err
	}
	at := now.Add(-2 * time.Hour)
	// One critical KEV update affecting 300 endpoints, with two mapped CVEs grouped
	// under the stable update identity.
	openssl := fixtureUpdateCandidate("openssl", "1:3.0.13-1ubuntu3.9", "critical", true,
		[]string{"CVE-2026-0001", "CVE-2026-0002"}, []string{"Security Updates"})
	for i := 0; i < 300; i++ {
		host := fmt.Sprintf("fixture-bulk-%03d", i)
		if err := fixtureApplyUpdate(updateStore, host, fmt.Sprintf("FIX-UPD-BULK-%03d", i), "ubuntu-main",
			model.UpdateSourceFreshComplete, at, openssl); err != nil {
			return err
		}
	}
	// CVE-less non-security update with one stale endpoint observation.
	curl := fixtureUpdateCandidate("curl", "8.5.0-2ubuntu10.6", "unknown", false, nil, []string{"Updates"})
	if err := fixtureApplyUpdate(updateStore, "openclaw", "FIX-UPD-CURL-OPENCLAW", "ubuntu-updates",
		model.UpdateSourceFreshComplete, at, curl); err != nil {
		return err
	}
	if err := fixtureApplyUpdate(updateStore, "guard-desktop", "FIX-UPD-CURL-DESKTOP", "ubuntu-updates",
		model.UpdateSourceFreshComplete, at, curl); err != nil {
		return err
	}
	if err := fixtureApplyUpdate(updateStore, "fixture-bulk-001", "FIX-UPD-CURL-STALE", "ubuntu-updates",
		model.UpdateSourceStale, at, curl); err != nil {
		return err
	}
	// High update with an overdue open remediation deadline for CVE-2026-0003.
	bash := fixtureUpdateCandidate("bash", "5.2-2ubuntu1.1", "high", false,
		[]string{"CVE-2026-0003"}, []string{"Security Updates"})
	for i, host := range []string{"openclaw", "guard-desktop"} {
		if err := fixtureApplyUpdate(updateStore, host, fmt.Sprintf("FIX-UPD-BASH-%d", i), "ubuntu-main",
			model.UpdateSourceFreshComplete, at, bash); err != nil {
			return err
		}
	}
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO remediation_items
		(id, asset, finding_key, vulnerability_id, product, installed_version, ecosystem, severity, state,
		 priority, due_at, fixed_version, remediation, report_id, first_seen, last_seen, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		"REM-FIXTURE-BASH", "openclaw", "FIX-CVE-2026-0003", "CVE-2026-0003", "bash", "5.2-1",
		"Ubuntu:24.04:LTS", "high", "in_progress", "high", now.Add(-24*time.Hour).UTC().Format(time.RFC3339),
		"5.2-2ubuntu1.1", "Upgrade bash to 5.2-2ubuntu1.1", "FIX-UPD-BASH-0",
		now.Add(-48*time.Hour).UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	// Unknown-evidence update: an observation with source status unknown remains
	// visible and is never shown as eligible.
	unknown := fixtureUpdateCandidate("unknown-evidence-pkg", "4.0-1", "unknown", false, nil,
		[]string{"Updates"})
	if err := fixtureApplyUpdate(updateStore, "guard-desktop", "FIX-UPD-UNKNOWN-EVIDENCE", "fixture-unknown",
		model.UpdateSourceUnknown, at, unknown); err != nil {
		return err
	}
	// 26 additional security updates so the default 25-row page has a second page
	// for select-all-matching across pages tests.
	extras := make([]model.UpdateCandidate, 0, 26)
	for i := 0; i < 26; i++ {
		sev := []string{"high", "medium", "low"}[i%3]
		extras = append(extras, fixtureUpdateCandidate(
			fmt.Sprintf("fixture-pkg-%02d", i), fmt.Sprintf("1.0.%d-1", i), sev, i%4 == 0,
			[]string{fmt.Sprintf("CVE-2026-1%03d", i)}, []string{"Security Updates"}))
	}
	if err := fixtureApplyUpdate(updateStore, "openclaw", "FIX-UPD-EXTRAS", "fixture-extra",
		model.UpdateSourceFreshComplete, at, extras...); err != nil {
		return err
	}
	return nil
}

// seedFixtureEndpoints creates 300 deterministic enrolled endpoints (plus
// duplicate-name and renamed examples) covering newly enrolled/unassessed,
// assessed/offline, failed/incomplete, revoked and capable-but-blocked states.
func seedFixtureEndpoints(ctx context.Context, store *intel.Store, now time.Time) error {
	if _, err := fleet.New(store.DB()); err != nil {
		return err
	}
	updateStore, err := updates.New(store.DB())
	if err != nil {
		return err
	}
	insertAgent := func(id, host, osName, state string, lastSeen time.Time, revoked bool, managed bool, mismatch string, capabilities string) error {
		_, err := store.DB().ExecContext(ctx, `INSERT OR REPLACE INTO agents
			(id, host, os, version, token_hash, state, phase, percent, message, findings, last_report_id,
			 enrolled_at, last_seen, revoked, managed_patching, hostname_mismatch, patch_capability_json, capabilities_json)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			id, host, osName, "0.5.1", "fixture-hash-"+id, state, "", 0,
			"fixture endpoint", 0, "", now.Add(-30*24*time.Hour).UTC().Format(time.RFC3339),
			lastSeen.UTC().Format(time.RFC3339), boolFixtureInt(revoked), boolFixtureInt(managed), mismatch, "", capabilities)
		return err
	}
	saveRun := func(host, agentID, reportID string, at time.Time, complete bool, osName string, findings int) error {
		inv := model.Inventory{
			Asset: model.Asset{Hostname: host, OS: osName, OSVersion: "fixture", Arch: "amd64"},
			Packages: []model.Package{{
				Name: "openssl", Version: "3.0.11-1", Ecosystem: "Ubuntu:24.04", Source: model.OriginDpkg, Manager: "dpkg",
			}},
		}
		rep := report(host, reportID, inv, nil, at)
		if !complete {
			c := false
			rep.Metadata.Complete = &c
			rep.Metadata.IncompleteReasons = []string{"fixture: one evidence collector failed to run"}
			rep.Metadata.Errors = []string{"fixture simulated collector failure"}
		}
		payload, err := json.Marshal(rep)
		if err != nil {
			return err
		}
		rec := model.RunRecord{
			ID: reportID, Host: host, AgentID: agentID,
			StartedAt: at.Add(-time.Minute), FinishedAt: at, Complete: rep.Metadata.Complete,
			IncompleteReasons: rep.Metadata.IncompleteReasons, FindingIDs: []string{},
			FindingCount: findings, Actionable: findings, Mode: "local", ToolVersion: "fixture",
		}
		return store.SaveRun(ctx, rec, payload)
	}
	for i := 0; i < 300; i++ {
		id := fmt.Sprintf("AGT-FIXTURE%04d", i)
		host := fmt.Sprintf("fixture-endpoint-%03d", i)
		osName := "Ubuntu 24.04"
		if i%3 == 0 {
			osName = "Rocky Linux 9.4"
		} else if i%3 == 1 {
			osName = "Windows 11 Pro"
		}
		lastSeen := now.Add(-time.Duration(1+i%40) * time.Hour)
		revoked := i >= 13 && i < 18
		failed := i >= 3 && i < 13
		unassessed := i%10 == 5 && !failed && !revoked
		managed := i < 3
		capabilities := "[]"
		if i < 3 {
			capabilities = `["update-refresh"]`
		}
		state := "idle"
		if revoked {
			state = "error"
		}
		if err := insertAgent(id, host, osName, state, lastSeen, revoked, managed, "", capabilities); err != nil {
			return err
		}
		if revoked {
			if _, err := store.DB().ExecContext(ctx, `UPDATE agents SET message = 'revoked by operator' WHERE id = ?`, id); err != nil {
				return err
			}
		}
		if unassessed {
			continue
		}
		complete := !failed
		runAt := now.Add(-time.Duration(2+i%24) * time.Hour)
		if failed {
			// Keep simulated incomplete assessments recent so the endpoint is
			// classified as an incomplete/failed assessment rather than stale.
			runAt = time.Now().UTC().Add(-2 * time.Hour)
		}
		if err := saveRun(host, id, fmt.Sprintf("SCAN-FIXTURE-EP-%03d", i), runAt, complete, osName, 0); err != nil {
			return err
		}
	}
	// Capable active endpoint with real update observations for missing-updates/detail tests.
	updAt := now.Add(-3 * time.Hour)
	agentUpdate := fixtureUpdateCandidate("fixture-agent-pkg", "2.0-1", "high", false,
		[]string{"CVE-2026-9101"}, []string{"Security Updates"})
	if err := fixtureApplyUpdateWithAgent(updateStore, "fixture-endpoint-000", "AGT-FIXTURE0000",
		"FIX-UPD-EP-000", "ubuntu-main", model.UpdateSourceFreshComplete, updAt, agentUpdate); err != nil {
		return err
	}
	if err := fixtureApplyUpdateWithAgent(updateStore, "fixture-endpoint-001", "AGT-FIXTURE0001",
		"FIX-UPD-EP-001", "ubuntu-main", model.UpdateSourceStale, updAt, agentUpdate); err != nil {
		return err
	}
	// Renamed/mismatched agent and a duplicate display-name pair (revoked + active).
	if err := insertAgent("AGT-FIXTURERENAMED", "fixture-renamed", "Ubuntu 24.04", "error",
		now.Add(-5*time.Hour), false, false, "fixture-renamed-new", "[]"); err != nil {
		return err
	}
	if err := insertAgent("AGT-FIXTUREDUPOLD", "fixture-dup-host", "Ubuntu 24.04", "error",
		now.Add(-8*time.Hour), true, false, "", "[]"); err != nil {
		return err
	}
	if err := saveRun("fixture-dup-host", "AGT-FIXTUREDUPOLD", "SCAN-FIXTURE-DUP-OLD", now.Add(-8*time.Hour), true, "Ubuntu 24.04", 0); err != nil {
		return err
	}
	if err := insertAgent("AGT-FIXTUREDUPNEW", "fixture-dup-host", "Ubuntu 24.04", "idle",
		now.Add(-2*time.Hour), false, false, "", "[]"); err != nil {
		return err
	}
	if err := saveRun("fixture-dup-host", "AGT-FIXTUREDUPNEW", "SCAN-FIXTURE-DUP-NEW", now.Add(-2*time.Hour), true, "Ubuntu 24.04", 0); err != nil {
		return err
	}
	return nil
}

func boolFixtureInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

var fixtureFeedAt = time.Date(2026, 11, 15, 0, 0, 0, 0, time.UTC)

func boolPtr(v bool) *bool { return &v }

func report(host, id string, inv model.Inventory, findings []model.Finding, now time.Time) model.Report {
	if findings == nil {
		findings = []model.Finding{}
	}
	summary := model.Summary{
		Total:      len(findings),
		BySeverity: map[string]int{},
		ByAffected: map[string]int{},
		Actionable: 0,
	}
	for _, f := range findings {
		summary.BySeverity[f.Severity]++
		summary.ByAffected[string(f.Affected)]++
		if f.Affected != model.ApplicabilityNotAffected {
			summary.Actionable++
		}
		if f.CISAKEV {
			summary.KEVCount++
		}
	}
	return model.Report{
		SchemaVersion: "1.0",
		ReportID:      id,
		Metadata: model.ScanMetadata{
			ToolVersion: "fixture", StartedAt: now.Add(-time.Minute), FinishedAt: &now,
			Mode: "local", Host: host, Complete: boolPtr(true),
			FeedFreshness: []model.FeedState{{Source: "KEV", LastSync: &fixtureFeedAt, Records: 1}},
			Coverage: model.Coverage{
				PackagesInspected: len(inv.Packages),
				PackagesMatched:   len(findings),
				Sources:           []string{"OSV (fixture)"},
				Notes:             []string{"fixture assessment"},
			},
		},
		Inventory: inv,
		Findings:  findings,
		Summary:   summary,
	}
}

func ubuntuFinding(asset, cve, product, version, sev string, score float64, kev bool) model.Finding {
	f := model.Finding{
		FindingID: "FIX-" + cve, Asset: asset, Product: product, InstalledVersion: version,
		AdvisoryID: "UBUNTU-" + cve,
		Ecosystem:  "Ubuntu:24.04:LTS", VulnerabilityID: cve, Source: "Ubuntu",
		Affected: model.ApplicabilityConfirmed, ValidationStatus: model.ValidationVersion,
		Confidence: model.ConfidenceHigh, Severity: sev,
		CVSS:         &model.CVSS{Score: score, Source: "Ubuntu"},
		FixedVersion: "3.0.13-0ubuntu3.9",
		Remediation:  "Upgrade " + product + " to 3.0.13-0ubuntu3.9 or later.",
		Explanation:  "fixture: vendor enumeration lists the installed build as affected.",
		Evidence: []model.Evidence{
			{Kind: "installed_version", Detail: product + " " + version + " installed"},
			{Kind: "vendor_binary_enumerated", Detail: "Ubuntu binary " + product + " is listed at affected version " + version},
			{Kind: "advisory", Detail: "fixture advisory", URL: "https://nvd.nist.gov/vuln/detail/" + cve, Source: "NVD"},
		},
		RiskScore: 41.7,
	}
	if kev {
		f.CISAKEV = true
		f.KEV = &model.KEVInfo{CVEID: cve, DateAdded: "2026-11-01"}
	}
	return f
}

func reportFindingIDs(findings []model.Finding) []string {
	out := make([]string, 0, len(findings))
	for _, f := range findings {
		out = append(out, f.FindingID)
	}
	return out
}

// seedFixturePolicies seeds one enabled manual policy with a linked historical
// occurrence/campaign and one draft template policy for UI inspection.
func seedFixturePolicies(ctx context.Context, store *intel.Store) error {
	st, err := patchpolicies.New(store.DB())
	if err != nil {
		return err
	}
	now := time.Now().UTC().Add(-time.Hour)
	tpls := patchpolicies.Templates()
	tplByKey := map[string]patchpolicies.Template{}
	for _, t := range tpls {
		tplByKey[t.Key] = t
	}
	weekly := tplByKey["weekly-workstations"]
	if _, err := st.Create(ctx, patchpolicies.PolicyInput{
		Name: "Weekly Workstations", Description: "Seeded approved weekly manual-review policy",
		TemplateKey: weekly.Key, Config: weekly.Config, Actor: "admin",
	}, now.Add(-48*time.Hour)); err != nil {
		return err
	}
	policies, err := st.List(ctx, true)
	if err != nil {
		return err
	}
	var weeklyPolicy patchpolicies.Policy
	for _, p := range policies {
		if p.Name == "Weekly Workstations" {
			weeklyPolicy = p
			break
		}
	}
	if weeklyPolicy.ID == "" {
		return fmt.Errorf("seeded weekly policy missing")
	}
	if _, err := st.Approve(ctx, weeklyPolicy.ID, "admin", nil, now.Add(-47*time.Hour)); err != nil {
		return err
	}
	occAt := now.Add(-24 * time.Hour).Truncate(time.Hour)
	windowStart, windowEnd := patchpolicies.OccurrenceWindow(weeklyPolicy.Config, occAt)
	opRows, err := store.DB().QueryContext(ctx, `SELECT id FROM patch_operations WHERE campaign_id=? ORDER BY id LIMIT 4`, "CAMP-FIXTURE-ACTIVE")
	if err != nil {
		return err
	}
	var opIDs []string
	for opRows.Next() {
		var id string
		if err := opRows.Scan(&id); err == nil {
			opIDs = append(opIDs, id)
		}
	}
	_ = opRows.Close()
	occ := patchpolicies.Occurrence{
		PolicyID: weeklyPolicy.ID, PolicyName: weeklyPolicy.Name, PolicyRevision: 1, ApprovedRevision: 1,
		OccurrenceAt: occAt, Attempt: 0, State: patchpolicies.OccurrenceQueued, Reason: "auto_approved",
		WindowStart: windowStart, WindowEnd: windowEnd,
		ManifestID:     "PVW-FIXTURE-POLICY-01",
		ManifestDigest: "sha256:9f2a0c847ce0844df1e1b45c4b1fae137ec5c59e13b7b2bb8e6aefef92f54c5e",
		CampaignID:     "CAMP-FIXTURE-ACTIVE", OperationIDs: opIDs,
		SelectedUpdateIDs: []string{"UPD-FIXTURE-OPENSSL"}, SelectedEndpointIDs: []string{"AGT-FIXTURE0000", "AGT-FIXTURE0001"},
		ExclusionsByReason: map[string]int{"endpoint_offline": 1},
	}
	if _, _, err := st.CreateOccurrence(ctx, occ, now.Add(-23*time.Hour)); err != nil {
		return err
	}
	// Seed a staged rollout ring run with a held pilot stage for Deployments UI.
	staged := tplByKey["staged-rollout"].Config
	staged.ApprovalMode = patchpolicies.ApprovalAuto
	staged.Rings = []patchpolicies.RingStage{
		{Name: "Pilot", GroupIDs: []string{"all"}, WaitAfterMinutes: 0, MinVerified: 2, MinSuccessRate: 1},
		{Name: "Early", GroupIDs: []string{"all"}, WaitAfterMinutes: 30, MinVerified: 2, MinSuccessRate: 1},
		{Name: "Broad", GroupIDs: []string{"all"}, WaitAfterMinutes: 60, MinVerified: 2, MinSuccessRate: 1},
	}
	if _, err := st.Create(ctx, patchpolicies.PolicyInput{
		Name: "Staged Rollout Rings", Description: "Seeded staged rollout run with held pilot verification",
		TemplateKey: "staged-rollout", Config: staged, Actor: "admin",
	}, now.Add(-40*time.Hour)); err != nil {
		return err
	}
	policies, _ = st.List(ctx, true)
	var ringPolicy patchpolicies.Policy
	for _, p := range policies {
		if p.Name == "Staged Rollout Rings" {
			ringPolicy = p
		}
	}
	if ringPolicy.ID == "" {
		return fmt.Errorf("seeded ring policy missing")
	}
	if _, err := st.Approve(ctx, ringPolicy.ID, "admin", nil, now.Add(-39*time.Hour)); err != nil {
		return err
	}
	ringOccAt := now.Add(-2 * time.Hour).Truncate(time.Hour)
	rStart, rEnd := patchpolicies.OccurrenceWindow(ringPolicy.Config, ringOccAt)
	ringStates := make([]patchpolicies.RingUpdateStageState, 3)
	for i := range ringStates {
		ringStates[i] = patchpolicies.RingUpdateStageState{Stage: i, Status: "pending"}
	}
	ringStates[0] = patchpolicies.RingUpdateStageState{
		Stage: 0, Status: "held", CampaignID: "CAMP-FIXTURE-ACTIVE", OpenedAt: &ringOccAt,
		HoldReasons: []string{"insufficient_verified", "success_rate_below_minimum", "unknown_present"},
		NextAction:  "hold: insufficient_verified, success_rate_below_minimum, unknown_present",
		Counts:      patchpolicies.RingCounts{Verified: 1, Unknown: 1, Denominator: 2},
	}
	half := 0.5
	ringStates[0].SuccessRate = &half
	ringUpdates := map[string]*patchpolicies.RingUpdateState{
		"UPD-FIXTURE-RING|2.0-1": {
			Key: "UPD-FIXTURE-RING|2.0-1", CatalogID: "UPD-FIXTURE-RING", Revision: "2.0-1", UpdateID: "fixture-ring-pkg",
			CurrentStage: 0, States: ringStates,
		},
	}
	ringState := &patchpolicies.RolloutRingState{
		FrozenAt: ringOccAt.Add(time.Minute), ManifestID: "PVW-FIXTURE-RING-01",
		ManifestDigest: "sha256:5a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef",
		Rings:          staged.Rings,
		Assignments:    map[string]int{"agt-fixture0000": 0, "agt-fixture0001": 0, "agt-fixture0002": 1, "agt-fixture0003": 2},
		Updates:        ringUpdates, AssignmentsByStage: []int{2, 1, 1},
	}
	ringOcc := patchpolicies.Occurrence{
		PolicyID: ringPolicy.ID, PolicyName: ringPolicy.Name, PolicyRevision: 1, ApprovedRevision: 1,
		OccurrenceAt: ringOccAt, Attempt: 0, State: patchpolicies.OccurrenceRingRunning, Reason: "ring_active",
		WindowStart: rStart, WindowEnd: rEnd, ManifestID: "PVW-FIXTURE-RING-01",
		ManifestDigest:      "sha256:5a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef",
		SelectedUpdateIDs:   []string{"UPD-FIXTURE-RING"},
		SelectedEndpointIDs: []string{"AGT-FIXTURE0000", "AGT-FIXTURE0001", "AGT-FIXTURE0002", "AGT-FIXTURE0003"},
		RingState:           ringState,
	}
	if _, _, err := st.CreateOccurrence(ctx, ringOcc, ringOccAt.Add(time.Minute)); err != nil {
		return err
	}
	if pst, perr := patchops.New(store.DB()); perr == nil {
		manifestJSON := fmt.Sprintf(`{"version":1,"id":"%s","digest":"%s","created_at":%q,"expires_at":%q,"requester":"admin","requester_role":"admin","scope":{},"schedule":{},"selected_updates":[],"selected_endpoints":[],"targets":[],"exclusions":[],"canaries":{},"batches":[],"summary":{},"notice":"fixture read-only manifest"}`,
			ringOcc.ManifestID, ringOcc.ManifestDigest, ringOccAt.UTC().Format(time.RFC3339), rEnd.UTC().Format(time.RFC3339))
		if err := pst.SaveDeploymentPreview(ctx, patchops.DeploymentPreviewRecord{
			ID: ringOcc.ManifestID, Digest: ringOcc.ManifestDigest, ManifestJSON: manifestJSON, RequestJSON: "{}",
			Requester: "admin", RequesterRole: "admin", CreatedAt: ringOccAt, ExpiresAt: rEnd,
			State: patchops.PreviewStateReady, UpdatedAt: ringOccAt,
		}); err != nil {
			return err
		}
	}
	draft := tplByKey["critical-security"]
	if _, err := st.Create(ctx, patchpolicies.PolicyInput{
		Name: "Critical Security Draft", Description: "Seeded draft template; nothing dispatches until approved",
		TemplateKey: draft.Key, Config: draft.Config, Actor: "admin",
	}, now.Add(-2*time.Hour)); err != nil {
		return err
	}
	return nil
}
