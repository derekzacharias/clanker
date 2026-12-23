package intel

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

func TestReadPoolReadsWhileWriterTransactionIsOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "intel.db")
	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if err := st.RecordSyncAt(ctx, "KEV", 1, "seed", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if st.ReadDB() == st.DB() {
		t.Fatal("expected a separate read pool for a file-backed database")
	}
	tx, err := st.DB().BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE sync_state SET records = 99 WHERE source = 'KEV'`); err != nil {
		t.Fatal(err)
	}
	// The writer transaction is still open. A read on the WAL read pool must
	// complete immediately against the last committed snapshot instead of
	// waiting for the single writer connection.
	readCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	var records int
	if err := st.ReadDB().QueryRowContext(readCtx, `SELECT records FROM sync_state WHERE source = 'KEV'`).Scan(&records); err != nil {
		t.Fatalf("read during open writer tx failed (single-connection behavior?): %v", err)
	}
	if records != 1 {
		t.Fatalf("read saw uncommitted value %d, want committed snapshot 1", records)
	}
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("read waited %s for the writer transaction", elapsed)
	}
	// The read pool is query-only and cannot mutate the database accidentally.
	if _, err := st.ReadDB().ExecContext(ctx, `DELETE FROM sync_state WHERE source = 'KEV'`); err == nil {
		t.Fatal("read pool accepted a write")
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := st.ReadDB().QueryRowContext(ctx, `SELECT records FROM sync_state WHERE source = 'KEV'`).Scan(&records); err != nil || records != 1 {
		t.Fatalf("after rollback records=%d err=%v, want 1", records, err)
	}
}

func TestBatchAdvisoryAndEnrichmentLookupsMatchSingles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "intel.db")
	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	const packages = 450
	advisories := make([]Advisory, 0, packages)
	queries := make([]AdvisoryQuery, 0, packages)
	for i := 0; i < packages; i++ {
		name := fmt.Sprintf("batch-pkg-%04d", i)
		eco := "PyPI"
		if i%2 == 1 {
			eco = "Debian:12"
		}
		queries = append(queries, AdvisoryQuery{Ecosystem: eco, Name: name})
		advisories = append(advisories, Advisory{
			ID: fmt.Sprintf("GHSA-batch-%04d", i), Source: "GitHub", FetchedAt: now,
			Affected: []Affected{{Ecosystem: eco, Name: name, Versions: []string{"1.0.0"}}},
		})
	}
	if err := st.SaveAdvisories(ctx, advisories); err != nil {
		t.Fatal(err)
	}
	kev := make([]KEVEntry, 0, packages)
	epss := make([]EPSSEntry, 0, packages)
	cves := make([]string, 0, packages)
	for i := 0; i < packages; i++ {
		cve := fmt.Sprintf("CVE-2026-%05d", i)
		cves = append(cves, cve)
		kev = append(kev, KEVEntry{CVEID: cve, DateAdded: "2026-01-01", Vendor: "v", Product: "p", Name: "n"})
		epss = append(epss, EPSSEntry{CVE: cve, Score: 0.4, Percentile: 0.5, Model: "v", ScoreDate: "2026-12-23"})
	}
	if err := st.SaveKEV(ctx, kev); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveEPSS(ctx, epss, 200); err != nil {
		t.Fatal(err)
	}

	batched, err := st.AdvisoriesForPackages(ctx, queries)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range queries {
		single, err := st.AdvisoriesFor(ctx, q.Ecosystem, q.Name)
		if err != nil {
			t.Fatal(err)
		}
		got := batched[AdvisoryCacheKey(q.Ecosystem, q.Name)]
		if len(got) != len(single) || len(got) != 1 || got[0].ID != single[0].ID {
			t.Fatalf("batch lookup mismatch for %+v: batch=%v single=%v", q, got, single)
		}
	}
	ids := make([]string, 0, packages)
	for i := 0; i < packages; i++ {
		ids = append(ids, advisories[i].ID)
	}
	byIDs, err := st.AdvisoriesByIDs(ctx, ids)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < packages; i++ {
		if got, ok := byIDs[ids[i]]; !ok || got.ID != ids[i] {
			t.Fatalf("batch advisory id lookup missing %s", ids[i])
		}
	}
	kevMany, err := st.KEVForMany(ctx, cves)
	if err != nil {
		t.Fatal(err)
	}
	epssMany, err := st.EPSSForMany(ctx, cves)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < packages; i++ {
		singleKEV, ok, err := st.KEVFor(ctx, cves[i])
		if err != nil || !ok || kevMany[cves[i]].CVEID != singleKEV.CVEID {
			t.Fatalf("KEV batch mismatch for %s: %v %v", cves[i], ok, err)
		}
		singleEPSS, ok, err := st.EPSSFor(ctx, cves[i])
		if err != nil || !ok || epssMany[cves[i]].Score != singleEPSS.Score {
			t.Fatalf("EPSS batch mismatch for %s: %v %v", cves[i], ok, err)
		}
	}
}

func TestPerformanceIndexesExist(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "intel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for _, name := range []string{
		"idx_runs_host_finished", "idx_runs_finished",
		"idx_rm_findings_active_risk", "idx_rm_findings_active_severity_risk",
		"idx_advisory_packages_pkg",
	} {
		var count int
		if err := st.DB().QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?`, name).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Errorf("expected index %s to exist", name)
		}
	}
}
