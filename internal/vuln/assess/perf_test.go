package assess

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/intel"
	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func seedAssessmentPerfStore(b *testing.B, packages, advisoriesPer int) *intel.Store {
	b.Helper()
	store, err := intel.OpenStore(b.TempDir() + "/intel.db")
	if err != nil {
		b.Fatalf("open store: %v", err)
	}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	advisories := make([]intel.Advisory, 0, packages*advisoriesPer)
	kev := make([]intel.KEVEntry, 0, packages)
	epss := make([]intel.EPSSEntry, 0, packages)
	for i := 0; i < packages; i++ {
		name := fmt.Sprintf("pkg-%04d", i)
		for j := 0; j < advisoriesPer; j++ {
			cve := fmt.Sprintf("CVE-2026-%05d", i*advisoriesPer+j)
			advisories = append(advisories, intel.Advisory{
				ID:        fmt.Sprintf("GHSA-perf-%04d-%d", i, j),
				Source:    "GitHub",
				Aliases:   []string{cve},
				Modified:  now,
				FetchedAt: now,
				Affected: []intel.Affected{{
					Ecosystem: "PyPI", Name: name,
					Ranges: []intel.Range{{Type: "ECOSYSTEM", Events: []intel.Event{{Introduced: "0"}, {Fixed: "2.0.0"}}}},
				}},
				Severities: []intel.SeverityEntry{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}},
			})
		}
		cve := fmt.Sprintf("CVE-2026-%05d", i*advisoriesPer)
		kev = append(kev, intel.KEVEntry{CVEID: cve, DateAdded: "2026-01-01", Vendor: "v", Product: "p", Name: "n"})
		epss = append(epss, intel.EPSSEntry{CVE: cve, Score: 0.7, Percentile: 0.9, Model: "v2025", ScoreDate: "2026-12-23"})
	}
	ctx := context.Background()
	if err := store.SaveAdvisories(ctx, advisories); err != nil {
		b.Fatalf("save advisories: %v", err)
	}
	if err := store.SaveKEV(ctx, kev); err != nil {
		b.Fatalf("save kev: %v", err)
	}
	if err := store.SaveEPSS(ctx, epss, 1000); err != nil {
		b.Fatalf("save epss: %v", err)
	}
	return store
}

func BenchmarkAssessOfflineCachedInventory(b *testing.B) {
	const packages = 1000
	store := seedAssessmentPerfStore(b, packages, 2)
	defer store.Close()
	inv := model.Inventory{Asset: model.Asset{Hostname: "perf-host"}}
	for i := 0; i < packages; i++ {
		inv.Packages = append(inv.Packages, model.Package{
			Name: fmt.Sprintf("pkg-%04d", i), Version: "1.0.0", Ecosystem: "PyPI", Source: model.OriginPip,
		})
	}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	engine := &Engine{Store: store, Now: func() time.Time { return now }}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := engine.Assess(context.Background(), inv)
		if err != nil {
			b.Fatal(err)
		}
		if len(res.Findings) != packages*2 {
			b.Fatalf("findings = %d, want %d", len(res.Findings), packages*2)
		}
	}
}

func BenchmarkAssessEnrichOnly(b *testing.B) {
	const findingsCount = 500
	store := seedAssessmentPerfStore(b, findingsCount, 1)
	defer store.Close()
	findings := make([]model.Finding, 0, findingsCount)
	for i := 0; i < findingsCount; i++ {
		findings = append(findings, model.Finding{
			Affected: model.ApplicabilityConfirmed, Severity: model.SeverityHigh,
			VulnerabilityID: fmt.Sprintf("CVE-2026-%05d", i),
			Aliases:         []string{fmt.Sprintf("CVE-2026-%05d", i)},
		})
	}
	engine := &Engine{Store: store}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := engine.EnrichOnly(context.Background(), findings)
		if len(out) != findingsCount || !out[0].CISAKEV || out[0].EPSS == nil {
			b.Fatalf("enrichment missing: %+v", out[0])
		}
	}
}
