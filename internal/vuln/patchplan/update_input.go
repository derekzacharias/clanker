package patchplan

import (
	"strings"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

// UpdateCandidateInput is the planner-facing projection of a concrete current
// available-update candidate. It deliberately requires no open CVE finding:
// authoritative native offered-update evidence is enough to plan an
// update-centric operation. Preview/start enforcement remains in Prompt 23.
type UpdateCandidateInput struct {
	Asset            string
	Provider         string
	Platform         string
	UpdateID         string
	Revision         string
	PackageName      string
	Architecture     string
	KB               string
	TargetVersion    string
	TargetBuild      string
	Product          string
	Title            string
	Vendor           string
	Severity         string
	Source           string
	InstalledVersion string
	OfferedVersion   string
	Classifications  []string
	CVEs             []string
	Supersedes       []string
	ExpectedRestart  bool
}

// InputFromUpdateCandidate converts a normalized offered update candidate into
// patchplan Input without inventing CVE findings. The plan still goes through
// the same deterministic readiness, allowlist and adapter checks as any other
// plan.
func InputFromUpdateCandidate(c UpdateCandidateInput) Input {
	platform := strings.ToLower(strings.TrimSpace(c.Platform))
	ecosystem := platform
	osName := platform
	isCuratedApp := strings.EqualFold(strings.TrimSpace(c.Provider), winapps.ProviderWindowsApp) ||
		strings.EqualFold(strings.TrimSpace(c.Source), winapps.EdgeSource)
	category := "os_package"
	evidenceScope := "packages"
	product := firstNonEmpty(c.Product, c.PackageName, c.Title, c.UpdateID)
	fixed := strings.TrimSpace(c.TargetVersion)
	appID, appChannel, appArch := "", "", strings.TrimSpace(c.Architecture)
	if isCuratedApp {
		ecosystem, osName = "Windows", "windows"
		category = "windows_app"
		product = firstNonEmpty(c.Product, c.PackageName, winapps.EdgeDisplayName)
		fixed = strings.TrimSpace(c.TargetVersion)
		evidenceScope = string(model.EvidenceScopePackages)
		if parsedID, parsedChannel, parsedArch, err := winapps.ParseUpdateID(c.UpdateID); err == nil {
			appID, appChannel = parsedID, parsedChannel
			if parsedArch != "" {
				appArch = parsedArch
			}
		}
	} else {
		switch {
		case strings.Contains(platform, "debian"), strings.Contains(platform, "ubuntu"):
			ecosystem, osName = "Debian", "debian"
		case strings.Contains(platform, "rhel"), strings.Contains(platform, "rocky"), strings.Contains(platform, "fedora"), strings.Contains(platform, "alma"), strings.Contains(platform, "centos"):
			ecosystem, osName = "RHEL", "rhel"
		case strings.Contains(platform, "windows"):
			ecosystem, osName = "Windows", "windows"
		}
		if strings.EqualFold(osName, "windows") {
			fixed = strings.TrimSpace(c.KB)
			if fixed == "" {
				fixed = strings.TrimSpace(c.TargetBuild)
			}
			evidenceScope = string(model.EvidenceScopeWindowsUpdates)
		}
	}
	in := Input{
		ActionKey:           ActionKey(c.Asset, category, product, ecosystem, fixed != "", string(model.ApplicabilityValidated)),
		Asset:               strings.TrimSpace(c.Asset),
		OS:                  osName,
		Product:             product,
		InstalledVersion:    strings.TrimSpace(c.InstalledVersion),
		FixedVersion:        fixed,
		Ecosystem:           ecosystem,
		Category:            category,
		Provider:            strings.TrimSpace(c.Provider),
		Source:              firstNonEmpty(c.Source, c.Provider),
		UpdateID:            strings.TrimSpace(c.UpdateID),
		UpdateRevision:      strings.TrimSpace(c.Revision),
		EvidenceScope:       evidenceScope,
		RequiredBuild:       strings.TrimSpace(c.TargetBuild),
		PackageRef:          strings.TrimSpace(c.PackageName),
		PackageArchitecture: appArch,
		ApplicationID:       appID,
		ApplicationChannel:  appChannel,
		Applicability:       string(model.ApplicabilityValidated),
		Confidence:          "high",
		Supersedes:          append([]string(nil), c.Supersedes...),
	}
	if c.ExpectedRestart {
		in.Remediation = "Install the approved update; restart required."
	}
	if strings.TrimSpace(c.Vendor) != "" {
		in.Evidence = append(in.Evidence, Evidence{Kind: "update_catalog", Source: c.Vendor,
			Detail: "offered " + firstNonEmpty(c.KB, c.UpdateID, c.PackageName) + " " + c.OfferedVersion})
	} else {
		in.Evidence = append(in.Evidence, Evidence{Kind: "update_catalog", Source: firstNonEmpty(c.Provider, "native_update_source"),
			Detail: "offered " + firstNonEmpty(c.KB, c.UpdateID, c.PackageName) + " " + c.OfferedVersion})
	}
	cves := uniqueSortedStrings(c.CVEs)
	if len(cves) == 0 {
		// No-CVE update: patchplan synthesizes one update finding from Input.
		return in
	}
	for i, cve := range cves {
		f := FindingInput{
			ID: "UPD-" + c.UpdateID + "-" + cve, VulnerabilityID: cve, Severity: c.Severity,
			InstalledVersion: in.InstalledVersion, FixedVersion: fixed, RequiredBuild: in.RequiredBuild,
			Applicability: in.Applicability, Confidence: "high", PackageRef: in.PackageRef,
			Ecosystem: in.Ecosystem, Product: in.Product, EvidenceScope: in.EvidenceScope,
		}
		if i == 0 {
			f.Supersedes = append([]string(nil), c.Supersedes...)
		}
		in.Findings = append(in.Findings, f)
	}
	return in
}

func uniqueSortedStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
