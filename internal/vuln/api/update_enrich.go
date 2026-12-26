package api

import (
	"context"
	"sort"
	"strings"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/msrc"
	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

// enrichWindowsUpdateObservations fills optional Windows update evidence
// (product/build/architecture applicability context and CVE linkage) only from
// validated MSRC advisory data. Unmapped, ambiguous or non-security updates
// keep empty CVEs and unknown severity; no CVE is invented from title matching.
func (s *Server) enrichWindowsUpdateObservations(ctx context.Context, rep *model.Report) {
	if s == nil || s.updates == nil || rep == nil || len(rep.UpdateObservations) == 0 {
		return
	}
	reportProduct, reportBuild, reportArch := "", "", ""
	if ws := rep.Inventory.Windows; ws != nil {
		reportProduct = firstNonEmptyString(ws.Product, "")
		reportBuild = ws.EffectiveBuild()
		reportArch = ws.Architecture
	}
	if rep.WindowsDiagnostics != nil {
		if reportProduct == "" {
			reportProduct = rep.WindowsDiagnostics.Product
		}
		if reportBuild == "" {
			reportBuild = rep.WindowsDiagnostics.FullBuild
		}
		if reportArch == "" {
			reportArch = rep.WindowsDiagnostics.Architecture
		}
	}
	now := s.opts.Now().UTC()
	for i := range rep.UpdateObservations {
		snap := &rep.UpdateObservations[i]
		if strings.EqualFold(snap.Provider, winapps.ProviderWindowsApp) || strings.EqualFold(snap.Source, winapps.EdgeSource) {
			winapps.ValidateAndEnrichEdgeSnapshot(snap, winapps.Default(), now)
			s.enrichWindowsAppCVEs(ctx, snap)
			continue
		}
		if strings.EqualFold(snap.Provider, "apt") || strings.EqualFold(snap.Provider, "dnf") {
			s.enrichLinuxUpdateCVEs(ctx, snap)
			continue
		}
		if !strings.EqualFold(snap.Provider, "windows_update") && !strings.EqualFold(snap.Platform, "windows") {
			continue
		}
		if snap.Product == "" {
			snap.Product = reportProduct
		}
		if snap.Build == "" {
			snap.Build = reportBuild
		}
		if snap.Architecture == "" {
			snap.Architecture = reportArch
		}
		if s.store == nil || snap.Product == "" {
			continue
		}
		release := ""
		if parsed, err := model.ParseWindowsBuild(snap.Build); err == nil {
			release = msrc.ReleaseFromBuild(parsed.Build)
		}
		match, _ := msrc.WindowsProductMatch(snap.Product, release, snap.Architecture)
		for j := range snap.Candidates {
			cand := &snap.Candidates[j]
			if len(cand.CVEs) > 0 || len(cand.KBs) == 0 && cand.KB == "" {
				continue
			}
			kbs := append([]string(nil), cand.KBs...)
			if len(kbs) == 0 && cand.KB != "" {
				kbs = append(kbs, cand.KB)
			}
			cveSet := map[string]bool{}
			bestSeverity := ""
			rank := map[string]int{"": 0, "unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
			for _, kb := range kbs {
				rows, err := msrc.KBsForProduct(ctx, s.store.DB(), kb, match)
				if err != nil {
					// Missing advisory data must not invent a mapping or fail the
					// update observation; preserve no-CVE/unknown severity.
					break
				}
				for _, row := range rows {
					if strings.TrimSpace(row.CVE) == "" {
						continue
					}
					cveSet[strings.ToUpper(strings.TrimSpace(row.CVE))] = true
					sev := strings.ToLower(strings.TrimSpace(row.Severity))
					if rank[sev] > rank[bestSeverity] {
						bestSeverity = sev
					}
				}
			}
			var cves []string
			for cve := range cveSet {
				cves = append(cves, cve)
			}
			sort.Strings(cves)
			cand.CVEs = cves
			if len(cves) > 0 && (cand.Severity == "" || strings.EqualFold(cand.Severity, "unknown")) && bestSeverity != "" {
				cand.Severity = bestSeverity
			}
		}
	}
}

// enrichLinuxUpdateCVEs links CVEs already validated by the assessment store for
// the exact package/target-version pair. It never guesses from titles or partial
// version matches; unknown/no-CVE candidates stay unknown.
func (s *Server) enrichLinuxUpdateCVEs(ctx context.Context, snap *model.UpdateSnapshot) {
	if s.store == nil {
		return
	}
	rank := map[string]int{"": 0, "unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	for i := range snap.Candidates {
		cand := &snap.Candidates[i]
		if len(cand.CVEs) > 0 || strings.TrimSpace(cand.PackageName) == "" || strings.TrimSpace(cand.TargetVersion) == "" {
			continue
		}
		rows, err := s.store.DB().QueryContext(ctx, `SELECT DISTINCT vulnerability_id, severity
			FROM remediation_items WHERE lower(product) = lower(?) AND lower(fixed_version) = lower(?)
			AND vulnerability_id LIKE 'CVE-%'`, cand.PackageName, cand.TargetVersion)
		if err != nil {
			return
		}
		cveSet := map[string]bool{}
		best := ""
		for rows.Next() {
			var cve, sev string
			if err := rows.Scan(&cve, &sev); err != nil {
				continue
			}
			cve = strings.ToUpper(strings.TrimSpace(cve))
			if cve != "" {
				cveSet[cve] = true
			}
			sev = strings.ToLower(strings.TrimSpace(sev))
			if rank[sev] > rank[best] {
				best = sev
			}
		}
		_ = rows.Close()
		if len(cveSet) == 0 {
			continue
		}
		var cves []string
		for cve := range cveSet {
			cves = append(cves, cve)
		}
		sort.Strings(cves)
		cand.CVEs = cves
		if (cand.Severity == "" || strings.EqualFold(cand.Severity, "unknown")) && best != "" {
			cand.Severity = best
		}
	}
}

// enrichWindowsAppCVEs optionally links CVEs already validated by assessment
// findings for the exact Microsoft Edge product and target version. Vendor
// release CVEs from the curated catalog remain authoritative; missing local
// assessment data never removes them or invents a mapping.
func (s *Server) enrichWindowsAppCVEs(ctx context.Context, snap *model.UpdateSnapshot) {
	if s == nil || s.store == nil || snap == nil {
		return
	}
	rank := map[string]int{"": 0, "unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
	for i := range snap.Candidates {
		cand := &snap.Candidates[i]
		if !strings.EqualFold(cand.Product, winapps.EdgeDisplayName) || strings.TrimSpace(cand.TargetVersion) == "" {
			continue
		}
		rows, err := s.store.DB().QueryContext(ctx, `SELECT DISTINCT vulnerability_id, severity
			FROM remediation_items WHERE lower(product) = lower(?) AND lower(fixed_version) = lower(?)
			AND vulnerability_id LIKE 'CVE-%'`, winapps.EdgeDisplayName, cand.TargetVersion)
		if err != nil {
			continue
		}
		seen := map[string]bool{}
		best := cand.Severity
		for _, cve := range cand.CVEs {
			seen[strings.ToUpper(strings.TrimSpace(cve))] = true
		}
		for rows.Next() {
			var cve, sev string
			if err := rows.Scan(&cve, &sev); err != nil {
				continue
			}
			cve = strings.ToUpper(strings.TrimSpace(cve))
			if cve != "" {
				seen[cve] = true
			}
			sev = strings.ToLower(strings.TrimSpace(sev))
			if rank[sev] > rank[best] {
				best = sev
			}
		}
		_ = rows.Close()
		var list []string
		for cve := range seen {
			list = append(list, cve)
		}
		sort.Strings(list)
		cand.CVEs = list
		if best != "" {
			cand.Severity = best
		}
	}
}
