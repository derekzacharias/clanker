package api

import (
	"context"
	"sort"
	"strings"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/msrc"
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
	for i := range rep.UpdateObservations {
		snap := &rep.UpdateObservations[i]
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
