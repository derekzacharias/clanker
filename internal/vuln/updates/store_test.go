package updates

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "updates.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	st, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	// A second migration run must be idempotent.
	if _, err := New(db); err != nil {
		t.Fatalf("second New: %v", err)
	}
	return st
}

func reportWith(host, id string, at time.Time, snaps ...model.UpdateSnapshot) model.Report {
	complete := true
	finished := at
	return model.Report{
		SchemaVersion: "1", ReportID: id,
		Metadata:           model.ScanMetadata{ToolVersion: "test", Mode: "local", Host: host, Complete: &complete, StartedAt: at.Add(-time.Minute), FinishedAt: &finished},
		Inventory:          model.Inventory{Asset: model.Asset{Hostname: host, OS: "Ubuntu", OSVersion: "24.04"}},
		UpdateObservations: snaps,
	}
}

func recFor(host, agentID, reportID string, at time.Time, seq int64) model.RunRecord {
	return model.RunRecord{ID: reportID, Host: host, AgentID: agentID, FinishedAt: at, Sequence: seq}
}

func aptFresh(at time.Time, candidates ...model.UpdateCandidate) model.UpdateSnapshot {
	return model.UpdateSnapshot{Provider: "apt", Platform: "debian", Source: "ubuntu-main", Status: model.UpdateSourceFreshComplete, CollectedAt: at, Candidates: candidates}
}

func sampleCandidate(updateID, version string) model.UpdateCandidate {
	return model.UpdateCandidate{
		UpdateID: updateID, Revision: "1", PackageName: updateID, Architecture: "amd64",
		TargetVersion: version, OfferedVersion: version, InstalledVersion: "1.0", Title: "Upgrade " + updateID,
		Vendor: "Ubuntu", Classifications: []string{"security"}, Severity: "high", Source: "ubuntu-main",
		State: model.UpdateStateOffered,
	}
}

func TestOldAgentAbsentObservationIsUnknownAndFreshZeroIsDistinct(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	// Old agent report has no UpdateObservations block.
	if err := st.ApplyReport(ctx, reportWith("old01", "SCAN-OLD", at), recFor("old01", "AGT-OLD", "SCAN-OLD", at, 1)); err != nil {
		t.Fatal(err)
	}
	old, found, err := st.EndpointUpdates(ctx, "old01", EndpointFilter{})
	if err != nil || !found {
		t.Fatalf("old endpoint found=%v err=%v", found, err)
	}
	if old.Status != model.UpdateSourceUnknown || len(old.Items) != 0 || len(old.Sources) != 1 || old.Sources[0].Status != model.UpdateSourceUnknown {
		t.Fatalf("old agent endpoint = %+v", old)
	}
	if old.Total != 0 || len(old.StateCounts) != 0 {
		t.Fatalf("old agent must be unknown, not clean: %+v", old)
	}

	// Fresh complete zero is authoritative clean, distinguishable from unknown.
	fresh := reportWith("clean01", "SCAN-CLEAN", at, aptFresh(at))
	if err := st.ApplyReport(ctx, fresh, recFor("clean01", "AGT-CLEAN", "SCAN-CLEAN", at, 1)); err != nil {
		t.Fatal(err)
	}
	clean, found, err := st.EndpointUpdates(ctx, "clean01", EndpointFilter{})
	if err != nil || !found {
		t.Fatalf("clean endpoint found=%v err=%v", found, err)
	}
	if clean.Status != model.UpdateSourceFreshComplete || !clean.Sources[0].FreshComplete || len(clean.Items) != 0 || clean.Total != 0 {
		t.Fatalf("fresh zero endpoint = %+v", clean)
	}

	// Partial/unreachable with no candidates is not clean either; a prior
	// offered candidate is retained and marked non-deployable.
	cand := sampleCandidate("openssl", "1:3.0.13-1ubuntu3.9")
	if err := st.ApplyReport(ctx, reportWith("p01", "SCAN-P1", at, aptFresh(at, cand)), recFor("p01", "AGT-P1", "SCAN-P1", at, 1)); err != nil {
		t.Fatal(err)
	}
	partialAt := at.Add(time.Minute)
	partial := model.UpdateSnapshot{Provider: "apt", Platform: "debian", Source: "ubuntu-main", Status: model.UpdateSourcePartial, Reason: "refresh interrupted", CollectedAt: partialAt}
	if err := st.ApplyReport(ctx, reportWith("p01", "SCAN-P2", partialAt, partial), recFor("p01", "AGT-P1", "SCAN-P2", partialAt, 2)); err != nil {
		t.Fatal(err)
	}
	ep, found, err := st.EndpointUpdates(ctx, "p01", EndpointFilter{})
	if err != nil || !found {
		t.Fatal(err)
	}
	if ep.Status != model.UpdateSourcePartial || len(ep.Items) != 1 || ep.Items[0].SourceStatus != model.UpdateSourcePartial || ep.Items[0].EligibleForDeployment {
		t.Fatalf("partial endpoint = %+v", ep)
	}
	unreachableAt := partialAt.Add(time.Minute)
	if err := st.ApplyReport(ctx, reportWith("p01", "SCAN-P3", unreachableAt,
		model.UpdateSnapshot{Provider: "apt", Platform: "debian", Source: "ubuntu-main", Status: model.UpdateSourceUnreachable, Reason: "no route", CollectedAt: unreachableAt}),
		recFor("p01", "AGT-P1", "SCAN-P3", unreachableAt, 3)); err != nil {
		t.Fatal(err)
	}
	ep, _, err = st.EndpointUpdates(ctx, "p01", EndpointFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if ep.Status != model.UpdateSourceUnreachable || len(ep.Items) != 1 || ep.Items[0].SourceStatus != model.UpdateSourceUnreachable || ep.Items[0].EligibleForDeployment {
		t.Fatalf("unreachable endpoint = %+v", ep)
	}
	// Failed refresh must not erase prior missing candidates.
	if len(ep.Items) != 1 || ep.Items[0].OfferedVersion != "1:3.0.13-1ubuntu3.9" {
		t.Fatalf("prior candidate was erased on failed refresh: %+v", ep.Items)
	}
}

func TestDelayedSnapshotCannotReplaceNewerAndReplayIsIdempotent(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	t1 := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	newer := aptFresh(t2, sampleCandidate("openssl", "2.0"))
	if err := st.ApplyReport(ctx, reportWith("h1", "SCAN-NEW", t2, newer), recFor("h1", "AGT-H1", "SCAN-NEW", t2, 5)); err != nil {
		t.Fatal(err)
	}
	// Replaying the same report is idempotent.
	if err := st.ApplyReport(ctx, reportWith("h1", "SCAN-NEW", t2, newer), recFor("h1", "AGT-H1", "SCAN-NEW", t2, 5)); err != nil {
		t.Fatal(err)
	}
	// Delayed older snapshot must not replace the newer one.
	older := aptFresh(t1, sampleCandidate("openssl", "1.0"))
	if err := st.ApplyReport(ctx, reportWith("h1", "SCAN-OLD", t1, older), recFor("h1", "AGT-H1", "SCAN-OLD", t1, 2)); err != nil {
		t.Fatal(err)
	}
	page, err := st.ListCatalog(ctx, CatalogFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Items) != 1 || page.Items[0].TargetVersion != "2.0" {
		t.Fatalf("delayed snapshot replaced newer: %+v", page)
	}
	// Same timestamp but lower sequence is not authoritative either.
	lowerSeq := aptFresh(t2, sampleCandidate("openssl", "1.5"))
	if err := st.ApplyReport(ctx, reportWith("h1", "SCAN-LOWSEQ", t2, lowerSeq), recFor("h1", "AGT-H1", "SCAN-LOWSEQ", t2, 4)); err != nil {
		t.Fatal(err)
	}
	page, err = st.ListCatalog(ctx, CatalogFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || page.Items[0].TargetVersion != "2.0" {
		t.Fatalf("lower sequence snapshot replaced newer: %+v", page)
	}
	// History exists for both applied snapshots but replay did not duplicate.
	var history int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM update_endpoint_source_history`).Scan(&history); err != nil {
		t.Fatal(err)
	}
	if history != 1 {
		t.Fatalf("source history rows = %d, want 1 after replay/ignored delayed", history)
	}
	var obsHistory int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM update_observation_history`).Scan(&obsHistory); err != nil {
		t.Fatal(err)
	}
	if obsHistory != 1 {
		t.Fatalf("observation history rows = %d, want 1", obsHistory)
	}
}

func TestOneUpdateOn300EndpointsAndIdentityDedup(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 300; i++ {
		cand := model.UpdateCandidate{
			UpdateID: "openssl", Revision: "1", PackageName: "openssl", Architecture: "amd64",
			TargetVersion: "1:3.0.13-1ubuntu3.9", OfferedVersion: "1:3.0.13-1ubuntu3.9", InstalledVersion: "1:3.0.11-1ubuntu3.1",
			Title: "Upgrade openssl", Vendor: "Ubuntu", Classifications: []string{"security"}, Severity: "high",
			State: model.UpdateStateOffered,
		}
		if i == 0 {
			cand.CVEs = []string{"CVE-2026-0001", "CVE-2026-0002"}
		}
		host := fmt.Sprintf("host-%03d", i)
		// Vendor-specific platform strings are preserved for identity separation.
		snap := aptFresh(at, cand)
		if err := st.ApplyReport(ctx, reportWith(host, fmt.Sprintf("SCAN-%03d", i), at, snap), recFor(host, fmt.Sprintf("AGT-%03d", i), fmt.Sprintf("SCAN-%03d", i), at, 1)); err != nil {
			t.Fatal(err)
		}
	}
	page, err := st.ListCatalog(ctx, CatalogFilter{Query: "openssl", PageSize: 10})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || len(page.Items) != 1 {
		t.Fatalf("300 endpoints collapsed wrong: total=%d items=%d", page.Total, len(page.Items))
	}
	item := page.Items[0]
	if item.EndpointCount != 300 || item.FreshEndpointCount != 300 || item.DeployableEndpointCount != 300 || !item.Deployable {
		t.Fatalf("catalog endpoint counts = %+v", item)
	}
	if len(item.Endpoints) != 300 || len(item.CVEs) != 2 {
		t.Fatalf("endpoints/cves = %d/%v", len(item.Endpoints), item.CVEs)
	}
	if page.Counts.Updates != 1 || page.Counts.Endpoints != 300 || page.Counts.Observations != 300 {
		t.Fatalf("aggregate counts = %+v", page.Counts)
	}

	// Legitimate no-CVE update appears as its own catalog item.
	noCVE := sampleCandidate("curl", "8.5.0-2ubuntu10.6")
	noCVE.Severity = ""
	noCVE.Title = "Upgrade openssl" // same title as openssl must not merge
	curlAt := at.Add(time.Minute)
	if err := st.ApplyReport(ctx, reportWith("host-000", "SCAN-CURL", curlAt, aptFresh(curlAt, noCVE)), recFor("host-000", "AGT-000", "SCAN-CURL", curlAt, 2)); err != nil {
		t.Fatal(err)
	}
	all, err := st.ListCatalog(ctx, CatalogFilter{PageSize: 50})
	if err != nil {
		t.Fatal(err)
	}
	if all.Total != 2 {
		t.Fatalf("no-CVE update missing or merged: total=%d items=%+v", all.Total, all.Items)
	}
	foundNoCVE := false
	for _, it := range all.Items {
		if it.PackageName == "curl" {
			foundNoCVE = true
			if len(it.CVEs) != 0 || it.Severity != "unknown" || it.EndpointCount != 1 {
				t.Fatalf("no-CVE update item = %+v", it)
			}
		}
	}
	if !foundNoCVE {
		t.Fatalf("curl update not listed: %+v", all.Items)
	}

	// Same title with a different revision or platform stays separate.
	win1 := model.UpdateSnapshot{Provider: "windows_update", Platform: "windows", Source: "wua", Status: model.UpdateSourceFreshComplete, CollectedAt: at, Candidates: []model.UpdateCandidate{{
		UpdateID: "11111111-2222-3333-4444-555555555555", RevisionNumber: 1, KB: "KB5068861", TargetBuild: "10.0.22631.6000",
		Title: "Cumulative Update", Severity: "high",
	}}}
	win2 := model.UpdateSnapshot{Provider: "windows_update", Platform: "windows", Source: "wua", Status: model.UpdateSourceFreshComplete, CollectedAt: at, Candidates: []model.UpdateCandidate{{
		UpdateID: "11111111-2222-3333-4444-555555555555", RevisionNumber: 2, KB: "KB5068861", TargetBuild: "10.0.22631.6100",
		Title: "Cumulative Update", Severity: "high",
	}}}
	rpm := aptFresh(at, model.UpdateCandidate{
		UpdateID: "openssl", Revision: "1:3.0.7-28.el9", PackageName: "openssl", Architecture: "x86_64",
		TargetVersion: "1:3.0.7-28.el9", Title: "Cumulative Update", Severity: "high", State: model.UpdateStateOffered,
	})
	rpm.Provider, rpm.Platform, rpm.Source = "dnf", "rhel", "rocky-baseos"
	for i, snap := range []model.UpdateSnapshot{win1, win2, rpm} {
		host := fmt.Sprintf("ident-%d", i)
		rep := reportWith(host, fmt.Sprintf("SCAN-IDENT-%d", i), at, snap)
		rep.Inventory.Asset = model.Asset{Hostname: host, OS: "Other", OSVersion: "1"}
		if err := st.ApplyReport(ctx, rep, recFor(host, fmt.Sprintf("AGT-IDENT-%d", i), fmt.Sprintf("SCAN-IDENT-%d", i), at, 1)); err != nil {
			t.Fatal(err)
		}
	}
	same, err := st.ListCatalog(ctx, CatalogFilter{Query: "Cumulative Update", PageSize: 20})
	if err != nil {
		t.Fatal(err)
	}
	if same.Total != 3 {
		t.Fatalf("same title different revision/platform merged: total=%d items=%+v", same.Total, same.Items)
	}
}

func TestFiltersPaginationAndCurrentCandidateEligibility(t *testing.T) {
	st := newTestStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	c1 := sampleCandidate("pkg-a", "2.0")
	c1.Vendor, c1.Severity, c1.Classifications = "VendorA", "critical", []string{"Security Updates"}
	c2 := sampleCandidate("pkg-b", "2.0")
	c2.Vendor, c2.Severity, c2.Classifications = "VendorB", "low", []string{"Feature Updates"}
	c3 := sampleCandidate("pkg-c", "2.0")
	c3.Vendor, c3.Severity, c3.Classifications = "VendorA", "high", []string{"Security Updates"}
	rep := reportWith("f1", "SCAN-F1", at, aptFresh(at, c1, c2, c3))
	if err := st.ApplyReport(ctx, rep, recFor("f1", "AGT-F1", "SCAN-F1", at, 1)); err != nil {
		t.Fatal(err)
	}
	// Page through with page_size 2; total stays accurate.
	p1, err := st.ListCatalog(ctx, CatalogFilter{Page: 1, PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := st.ListCatalog(ctx, CatalogFilter{Page: 2, PageSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if p1.Total != 3 || len(p1.Items) != 2 || p1.Pages != 2 || p2.Total != 3 || len(p2.Items) != 1 || p2.Pages != 2 {
		t.Fatalf("pagination p1=%+v p2=%+v", p1, p2)
	}
	if seen := map[string]bool{p1.Items[0].ID: true, p1.Items[1].ID: true, p2.Items[0].ID: true}; len(seen) != 3 {
		t.Fatalf("duplicate/missing across pages: %+v", seen)
	}
	for _, tc := range []struct {
		name string
		f    CatalogFilter
		want int
	}{
		{"vendor", CatalogFilter{Vendor: "VendorA"}, 2},
		{"severity", CatalogFilter{Severity: "critical"}, 1},
		{"classification", CatalogFilter{Classification: "Feature Updates"}, 1},
		{"source", CatalogFilter{Source: "ubuntu-main"}, 3},
		{"os", CatalogFilter{OS: "debian"}, 3},
		{"query", CatalogFilter{Query: "pkg-c"}, 1},
	} {
		page, err := st.ListCatalog(ctx, tc.f)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if page.Total != tc.want {
			t.Fatalf("%s total = %d, want %d", tc.name, page.Total, tc.want)
		}
	}
	if p1.Counts.BySeverity["critical"] != 1 || p1.Counts.BySeverity["low"] != 1 || p1.Counts.BySeverity["high"] != 1 {
		t.Fatalf("severity counts = %+v", p1.Counts.BySeverity)
	}

	// Current candidate is eligible for fresh offered; stale/partial/unknown
	// and hidden/superseded are rejected.
	item, obs := p1.Items[0], p1.Items[0].Observations[0]
	ref, err := st.CandidateOperationRequest(ctx, item.ID, "f1")
	if err != nil {
		t.Fatalf("fresh candidate should be eligible: %v", err)
	}
	if err := ref.Validate(); err != nil || !obs.EligibleForDeployment {
		t.Fatalf("candidate ref/obs invalid: %v %+v", err, obs)
	}
	staleAt := at.Add(time.Minute)
	if err := st.ApplyReport(ctx, reportWith("f1", "SCAN-F2", staleAt, model.UpdateSnapshot{
		Provider: "apt", Platform: "debian", Source: "ubuntu-main", Status: model.UpdateSourceStale, Reason: "metadata old", CollectedAt: staleAt,
	}), recFor("f1", "AGT-F1", "SCAN-F2", staleAt, 2)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CandidateOperationRequest(ctx, item.ID, "f1"); !errors.Is(err, ErrNotEligible) {
		t.Fatalf("stale candidate should be rejected, got %v", err)
	}
	stalePage, _, err := st.EndpointUpdates(ctx, "f1", EndpointFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if stalePage.Status != model.UpdateSourceStale {
		t.Fatalf("endpoint status after stale = %s", stalePage.Status)
	}
	for _, o := range stalePage.Items {
		if o.EligibleForDeployment || o.SourceStatus != model.UpdateSourceStale {
			t.Fatalf("stale observation still deployable: %+v", o)
		}
	}
	// A fresh complete zero snapshot clears prior offered candidates, leaving
	// clean fresh_complete with no items.
	cleanAt := staleAt.Add(time.Minute)
	if err := st.ApplyReport(ctx, reportWith("f1", "SCAN-F3", cleanAt, aptFresh(cleanAt)), recFor("f1", "AGT-F1", "SCAN-F3", cleanAt, 3)); err != nil {
		t.Fatal(err)
	}
	cleanPage, _, err := st.EndpointUpdates(ctx, "f1", EndpointFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if cleanPage.Status != model.UpdateSourceFreshComplete || cleanPage.Total != 0 || len(cleanPage.Items) != 0 {
		t.Fatalf("fresh complete zero did not clear/clean: %+v", cleanPage)
	}
	if _, _, err := st.CurrentCandidate(ctx, item.ID, "f1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cleared candidate still resolved: %v", err)
	}
}

func TestValidateSnapshotsAndHiddenStateDistinguishable(t *testing.T) {
	if err := ValidateReportSnapshots([]model.UpdateSnapshot{{Provider: "apt", Platform: "debian", Source: "x", Status: "bogus"}}); err == nil {
		t.Fatal("invalid status accepted")
	}
	if err := ValidateReportSnapshots([]model.UpdateSnapshot{{Provider: "bad provider", Platform: "debian", Status: "fresh_complete"}}); err == nil {
		t.Fatal("invalid provider accepted")
	}
	if err := ValidateReportSnapshots([]model.UpdateSnapshot{{Provider: "apt", Platform: "debian", Status: "fresh_complete", Candidates: []model.UpdateCandidate{{Title: "no native id"}}}}); err == nil {
		t.Fatal("candidate without native identity accepted")
	}
	if err := ValidateReportSnapshots([]model.UpdateSnapshot{{Provider: "apt", Platform: "debian", Status: "fresh_complete", Candidates: []model.UpdateCandidate{{UpdateID: "p", KB: "bad"}}}}); err == nil {
		t.Fatal("invalid KB accepted")
	}
	if err := ValidateReportSnapshots([]model.UpdateSnapshot{{Provider: "apt", Platform: "debian", Source: "ubuntu-main", Status: "fresh_complete", Candidates: []model.UpdateCandidate{{UpdateID: "openssl", PackageName: "openssl", TargetVersion: "2.0"}}}}); err != nil {
		t.Fatalf("valid snapshot rejected: %v", err)
	}

	st := newTestStore(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	hidden := sampleCandidate("hidden-pkg", "2.0")
	hidden.State = model.UpdateStateHidden
	superseded := sampleCandidate("super-pkg", "2.0")
	superseded.State = model.UpdateStateSuperseded
	superseded.SupersededBy = []string{"KB5069999"}
	excluded := sampleCandidate("excluded-pkg", "2.0")
	excluded.State = model.UpdateStateExcluded
	rep := reportWith("states", "SCAN-STATES", at, aptFresh(at, hidden, superseded, excluded))
	if err := st.ApplyReport(ctx, rep, recFor("states", "AGT-STATES", "SCAN-STATES", at, 1)); err != nil {
		t.Fatal(err)
	}
	// Default missing list is offered-only (empty), but evidence states remain
	// visible/countable and non-deployable.
	missing, _, err := st.EndpointUpdates(ctx, "states", EndpointFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if missing.Total != 0 || missing.StateCounts["hidden"] != 1 || missing.StateCounts["superseded"] != 1 || missing.StateCounts["excluded"] != 1 {
		t.Fatalf("default missing list misreported states: %+v", missing)
	}
	all, _, err := st.EndpointUpdates(ctx, "states", EndpointFilter{State: "all"})
	if err != nil {
		t.Fatal(err)
	}
	if all.Total != 3 {
		t.Fatalf("state=all total = %d", all.Total)
	}
	for _, obs := range all.Items {
		if obs.EligibleForDeployment || obs.BlockedReason == "" {
			t.Fatalf("non-offered state deployable: %+v", obs)
		}
	}
	hiddenPage, _, err := st.EndpointUpdates(ctx, "states", EndpointFilter{State: "hidden"})
	if err != nil {
		t.Fatal(err)
	}
	if hiddenPage.Total != 1 || len(hiddenPage.Items) != 1 || hiddenPage.Items[0].State != "hidden" {
		t.Fatalf("hidden filter = %+v", hiddenPage)
	}
}
