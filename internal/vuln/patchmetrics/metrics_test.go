package patchmetrics

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func TestSharedPatchMetricsPolicyComplianceUrgentAttentionAndUnknowns(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	// Policy predicate sanity.
	if !RequiredCandidate("critical", []string{"Security Updates"}, nil) ||
		!RequiredCandidate("high", nil, []string{"CVE-2026-1"}) {
		t.Fatal("required critical/high security candidate rejected")
	}
	if RequiredCandidate("medium", []string{"Security Updates"}, nil) ||
		RequiredCandidate("high", []string{"Updates"}, nil) ||
		RequiredCandidate("low", nil, []string{"CVE-2026-1"}) {
		t.Fatal("non-required candidate accepted as required")
	}
	ep := func(id, host, lifecycle string, assessment, updStatus string, reported, reboot bool, missed, failed bool) EndpointInput {
		return EndpointInput{
			ID: id, Host: host, AgentID: "AGT-" + id, Type: "agent", Lifecycle: lifecycle,
			AssessmentStatus: assessment, UpdatesReported: reported, UpdatesStatus: updStatus,
			RebootPendingKnown: reboot, RebootPending: reboot, WindowMissed: missed, PatchFailed: failed,
		}
	}
	scan := EndpointInput{ID: "AST-scan", Host: "scan", Type: "scan_only", Lifecycle: "scan_only", AssessmentStatus: "assessed", UpdatesReported: true, UpdatesStatus: "fresh_complete"}
	revoked := ep("revoked", "revoked-host", "revoked", "assessed", "fresh_complete", true, false, false, false)
	endpoints := []EndpointInput{
		ep("ep1", "h1", "active", "assessed", "fresh_complete", true, false, false, false),  // compliant
		ep("ep2", "h2", "active", "assessed", "fresh_complete", true, false, false, false),  // noncompliant (pending)
		ep("ep3", "h3", "active", "assessed", "fresh_complete", true, false, false, false),  // noncompliant (held)
		ep("ep4", "h4", "active", "stale", "stale", true, false, false, false),              // stale coverage + attention
		ep("ep5", "h5", "active", "unassessed", "", false, false, false, false),             // not assessed + attention
		ep("ep6", "h6", "active", "incomplete", "fresh_complete", true, true, false, false), // compliant fresh, failure+stale+pending_reboot
		scan, revoked,
	}
	overdue := now.Add(-24 * time.Hour)
	observations := []ObservationInput{
		{EndpointID: "ep2", Host: "h2", CatalogID: "U1", UpdateID: "openssl", PackageName: "openssl", Title: "openssl critical", Severity: "critical", Classifications: []string{"Security Updates"}, CVEs: []string{"CVE-1", "CVE-2"}, State: "offered", SourceStatus: "fresh_complete", KEV: true, Deadline: &overdue, EffectiveDisposition: "pending", ObservedAt: now},
		{EndpointID: "ep3", Host: "h3", CatalogID: "U1", UpdateID: "openssl", PackageName: "openssl", Title: "openssl critical", Severity: "critical", Classifications: []string{"Security Updates"}, CVEs: []string{"CVE-1", "CVE-2"}, State: "offered", SourceStatus: "fresh_complete", KEV: true, Deadline: &overdue, EffectiveDisposition: "held", ObservedAt: now},
		{EndpointID: "ep1", Host: "h1", CatalogID: "U2", UpdateID: "low", PackageName: "low", Severity: "low", Classifications: []string{"Security Updates"}, State: "offered", SourceStatus: "fresh_complete", ObservedAt: now},
		{EndpointID: "ep3", Host: "h3", CatalogID: "U3", UpdateID: "kev-unknown", PackageName: "kev-unknown", Severity: "high", Classifications: []string{"Security Updates"}, CVEs: []string{"CVE-3"}, State: "offered", SourceStatus: "fresh_complete", KEV: true, EffectiveDisposition: "declined", ObservedAt: now},
		{EndpointID: "ep4", Host: "h4", CatalogID: "U4", UpdateID: "overdue", PackageName: "overdue", Severity: "high", Classifications: []string{"Updates"}, CVEs: []string{"CVE-4"}, State: "offered", SourceStatus: "stale", Deadline: &overdue, EffectiveDisposition: "pending", ObservedAt: now},
	}
	s := Compute(now, endpoints, observations, []RecentDeployment{{Asset: "h1", Action: "openssl", State: "verified", UpdatedAt: now}})
	if s.Compliance.Denominator != 4 || s.Compliance.CompliantEndpoints != 2 || s.Compliance.NonCompliantEndpoints != 2 ||
		s.Compliance.Percent == nil || *s.Compliance.Percent != 50 {
		t.Fatalf("compliance = %+v", s.Compliance)
	}
	if s.Compliance.Coverage.TotalEndpoints != 8 || s.Compliance.Coverage.ActiveEnrolledEndpoints != 6 ||
		s.Compliance.Coverage.EligibleDenominator != 4 || s.Compliance.Coverage.StaleOrPartial != 1 ||
		s.Compliance.Coverage.NotAssessed != 1 || s.Compliance.Coverage.ExcludedEndpoints != 2 ||
		s.Compliance.Coverage.UnknownEvidence != 0 {
		t.Fatalf("coverage = %+v", s.Compliance.Coverage)
	}
	if s.Compliance.RequiredUpdatesCount != 2 || s.Compliance.RequiredUpdatePairs != 3 ||
		s.Compliance.PendingApprovalRequired != 1 || s.Compliance.RequiredByDisposition["held"] != 1 ||
		s.Compliance.RequiredByDisposition["declined"] != 1 || s.EndpointsNeedingUpdates != 2 {
		t.Fatalf("required metrics = %+v needs=%d", s.Compliance, s.EndpointsNeedingUpdates)
	}
	// Urgent updates: U1 critical/KEV/overdue, U3 KEV unknown deadline, U4 high overdue
	// from a stale observation; U2 low is not urgent.
	if s.UrgentUpdates != 3 || s.UrgentUnknownDeadlineUpdates != 1 || len(s.UrgentDetails) != 3 {
		t.Fatalf("urgent updates = %d unknown=%d details=%+v", s.UrgentUpdates, s.UrgentUnknownDeadlineUpdates, s.UrgentDetails)
	}
	byID := map[string]UrgentUpdate{}
	for _, u := range s.UrgentDetails {
		byID[u.CatalogID] = u
	}
	if byID["U1"].DeadlineStatus != "overdue" || !byID["U1"].Overdue || len(byID["U1"].Reasons) != 3 || len(byID["U1"].CVEs) != 2 || byID["U1"].AffectedEndpoints != 2 {
		t.Fatalf("U1 = %+v", byID["U1"])
	}
	if byID["U3"].DeadlineStatus != "unknown" || byID["U3"].Overdue {
		t.Fatalf("U3 = %+v", byID["U3"])
	}
	if byID["U4"].DeadlineStatus != "overdue" || byID["U4"].Severity != "high" {
		t.Fatalf("U4 = %+v", byID["U4"])
	}
	// Attention overlap: ep4 (stale), ep5 (unassessed), ep6 (failure+stale_inventory+pending_reboot).
	if s.NeedsAttention.UniqueEndpoints != 3 || s.NeedsAttention.ByReason["stale_inventory"] != 3 ||
		s.NeedsAttention.ByReason["failure"] != 1 || s.NeedsAttention.ByReason["pending_reboot"] != 1 ||
		s.NeedsAttention.OverlappingEndpoints != 1 || s.NeedsAttention.TotalReasonAssignments != 5 {
		t.Fatalf("attention = %+v", s.NeedsAttention)
	}
	if len(s.Actions) == 0 || s.Actions[0].Href != "/updates?urgent=true" {
		t.Fatalf("actions = %+v", s.Actions)
	}
	for _, a := range s.Actions {
		if a.Href == "/updates?urgent=true" && (a.Count != s.UrgentUpdates || a.AffectedEndpoints != s.UrgentAffectedEndpoints) {
			t.Fatalf("urgent action mismatch: %+v", a)
		}
	}

	// Empty scope: percent nil, onboarding action, never a fabricated green zero.
	empty := Compute(now, nil, nil, nil)
	if empty.Compliance.Percent != nil || empty.Compliance.CoveragePercent != nil || !empty.OnboardingRequired ||
		empty.EndpointsNeedingUpdates != 0 || empty.Compliance.Denominator != 0 || len(empty.Actions) != 1 || empty.Actions[0].ID != "onboarding" {
		t.Fatalf("empty metrics = %+v", empty)
	}
}

func TestSnapshotStoreHistoryOnlyFromStoredRows(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := EnsureSchema(db); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	trend, err := QueryTrend(context.Background(), db, ScopeAll, PolicyKey, now, 30)
	if err != nil || trend.HistoryAvailable || len(trend.Points) != 0 {
		t.Fatalf("empty trend = %+v err=%v", trend, err)
	}
	mk := func(percent float64, compliant, denom int) Snapshot {
		p := percent
		return Snapshot{Compliance: ComplianceMetrics{Percent: &p, CompliantEndpoints: compliant, Denominator: denom, TotalEndpoints: 10}}
	}
	if err := RecordSnapshot(context.Background(), db, ScopeAll, PolicyKey, now.AddDate(0, 0, -2), mk(50, 5, 10)); err != nil {
		t.Fatal(err)
	}
	if err := RecordSnapshot(context.Background(), db, ScopeAll, PolicyKey, now.AddDate(0, 0, -1), mk(60, 6, 10)); err != nil {
		t.Fatal(err)
	}
	// Same-day upsert must not create duplicate history points.
	if err := RecordSnapshot(context.Background(), db, ScopeAll, PolicyKey, now.AddDate(0, 0, -1), mk(70, 7, 10)); err != nil {
		t.Fatal(err)
	}
	if err := RecordSnapshot(context.Background(), db, ScopeAll, PolicyKey, now.AddDate(0, 0, -60), mk(10, 1, 10)); err != nil {
		t.Fatal(err)
	}
	trend, err = QueryTrend(context.Background(), db, ScopeAll, PolicyKey, now, 30)
	if err != nil || !trend.HistoryAvailable || len(trend.Points) != 2 {
		t.Fatalf("trend = %+v err=%v", trend, err)
	}
	if trend.Points[0].CompliancePercent == nil || *trend.Points[0].CompliancePercent != 50 ||
		trend.Points[1].CompliancePercent == nil || *trend.Points[1].CompliancePercent != 70 {
		t.Fatalf("trend points = %+v", trend.Points)
	}
	// One stored day in a separate scope is insufficient history, not a trend.
	if err := RecordSnapshot(context.Background(), db, "single", PolicyKey, now, mk(80, 8, 10)); err != nil {
		t.Fatal(err)
	}
	one, err := QueryTrend(context.Background(), db, "single", PolicyKey, now, 30)
	if err != nil || one.HistoryAvailable || len(one.Points) != 1 {
		t.Fatalf("one-day trend = %+v err=%v", one, err)
	}
}

func TestPolicySelectionRiskExceptionsAndOSLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	ep := EndpointInput{ID: "ep1", Host: "h1", AgentID: "AGT-1", Type: "agent", Lifecycle: "active",
		AssessmentStatus: "assessed", UpdatesReported: true, UpdatesStatus: "fresh_complete",
		OS: "Windows 10 Pro 22H2", OSSupport: OSSupportStatus("Windows 10 Pro 22H2", "", now)}
	high := ObservationInput{EndpointID: "ep1", Host: "h1", CatalogID: "C1", UpdateID: "high-pkg",
		Provider: "apt", Platform: "debian", Category: "os", Severity: "high",
		Classifications: []string{"Security Updates"}, CVEs: []string{"CVE-2026-1"},
		State: "offered", SourceStatus: "fresh_complete", ObservedAt: now, EffectiveDisposition: "pending"}
	low := ObservationInput{EndpointID: "ep1", Host: "h1", CatalogID: "C2", UpdateID: "low-pkg",
		Provider: "apt", Platform: "debian", Category: "os", Severity: "low",
		State: "offered", SourceStatus: "fresh_complete", ObservedAt: now, EffectiveDisposition: "pending"}
	// Default policy selects only the high security update.
	s := Compute(now, []EndpointInput{ep}, []ObservationInput{high, low}, nil)
	if s.Compliance.RequiredUpdatePairs != 1 || s.Compliance.RequiredBySeverity["high"] != 1 {
		t.Fatalf("default required = %+v", s.Compliance)
	}
	// A low-only policy selects the low non-CVE update instead.
	lowPolicy := Policy{Key: "low-policy", Source: "patch_policy:POL-1@1", RequiredSeverities: []string{"low"}, Categories: []string{"os"}}
	s = ComputeWithPolicy(now, lowPolicy, []EndpointInput{ep}, []ObservationInput{high, low}, nil)
	if s.Compliance.RequiredUpdatePairs != 1 || s.Compliance.RequiredBySeverity["low"] != 1 || s.Policy.Key != "low-policy" {
		t.Fatalf("low policy required = %+v policy=%+v", s.Compliance, s.Policy)
	}
	// Application category filtering excludes OS updates and includes app ones.
	app := ObservationInput{EndpointID: "ep1", Host: "h1", CatalogID: "C3", UpdateID: "microsoft-edge",
		Provider: "windows_app", Platform: "windows", Category: "app", Severity: "critical",
		Classifications: []string{"Security Updates"}, State: "offered", SourceStatus: "fresh_complete",
		ObservedAt: now, EffectiveDisposition: "pending"}
	appPolicy := Policy{Key: "app-policy", Source: "patch_policy:POL-2@1", RequiredSeverities: []string{"critical", "high"}, RequireSecurityOrCVE: true, Categories: []string{"app"}}
	s = ComputeWithPolicy(now, appPolicy, []EndpointInput{ep}, []ObservationInput{high, app}, nil)
	if s.Compliance.RequiredUpdatePairs != 1 || len(s.UrgentDetails) != 1 || s.UrgentDetails[0].Provider != "windows_app" {
		t.Fatalf("app policy = %+v urgent=%+v", s.Compliance, s.UrgentDetails)
	}
	// Risk acceptance is counted separately and never removes missing updates.
	accepted := high
	accepted.RiskAccepted = true
	s = Compute(now, []EndpointInput{ep}, []ObservationInput{accepted}, nil)
	if s.Compliance.NonCompliantEndpoints != 1 || s.Compliance.RiskAcceptedPairs != 1 || s.Compliance.RiskAcceptedEndpoints != 1 {
		t.Fatalf("risk accepted compliance = %+v", s.Compliance)
	}
	// End-of-servicing OS lifecycle context is separate from fresh-complete zero.
	if ep.OSSupport != "end_of_servicing" {
		t.Fatalf("Windows 10 lifecycle = %q", ep.OSSupport)
	}
	if got := OSSupportStatus("Ubuntu", "24.04", now); got != "supported" {
		t.Fatalf("Ubuntu 24.04 lifecycle = %q", got)
	}
	if got := OSSupportStatus("Ubuntu", "20.04", now); got != "end_of_servicing" {
		t.Fatalf("Ubuntu 20.04 lifecycle = %q", got)
	}
	if got := OSSupportStatus("UnknownOS", "1", now); got != "unknown" {
		t.Fatalf("unknown OS lifecycle = %q", got)
	}
}

func TestReportSnapshotRetentionAndExactPayload(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "reports.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := EnsureSchema(db); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		if err := SaveReportSnapshot(context.Background(), db, ReportSnapshot{
			ID: fmt.Sprintf("PRS-%d", i), Kind: "compliance", ScopeKey: "all", PolicyKey: PolicyKey,
			FilterKey: "{}", GeneratedAt: now.Add(-time.Duration(i) * 24 * time.Hour),
			RowCount: i, Digest: "sha256:x", Payload: []byte(fmt.Sprintf(`{"rows":[%d]}`, i)),
		}); err != nil {
			t.Fatal(err)
		}
	}
	got, err := GetReportSnapshot(context.Background(), db, "PRS-1")
	if err != nil || string(got.Payload) != `{"rows":[1]}` || got.RowCount != 1 || !got.GeneratedAt.Equal(now.Add(-24*time.Hour)) {
		t.Fatalf("snapshot = %+v err=%v", got, err)
	}
	// Cutoff removes old rows, then keep cap trims newest extras.
	if _, err := PruneReportSnapshots(context.Background(), db, now.Add(-3*24*time.Hour), 2); err != nil {
		t.Fatal(err)
	}
	items, err := ListReportSnapshots(context.Background(), db, "", 10)
	if err != nil || len(items) != 2 || items[0].ID != "PRS-0" || items[1].ID != "PRS-1" {
		t.Fatalf("retained = %+v err=%v", items, err)
	}
}
