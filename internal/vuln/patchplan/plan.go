// Package patchplan builds deterministic, reviewable remediation plans from
// assessment evidence.
//
// A plan only proposes an action when the evidence supports it: an actionable
// applicability verdict, an exact installed component, and a fixed version or
// update published by the vendor. A newer version merely existing is never
// enough. The package never executes anything; commands are manual guidance
// generated from validated tokens and are always paired with preflight,
// dry-run (where the platform supports one), verification, and recovery notes.
package patchplan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/version"
	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

// Status is the trust level of a proposed corrective action.
type Status string

const (
	StatusVerified           Status = "verified"
	StatusReview             Status = "requires_review"
	StatusNoFix              Status = "no_fix"
	StatusUnsupported        Status = "unsupported"
	StatusNeedsInvestigation Status = "needs_investigation"
)

// Readiness buckets a plan into the two Fix Plan lanes.
type Readiness string

const (
	ReadinessReady              Readiness = "ready"
	ReadinessNeedsInvestigation Readiness = "needs_investigation"
)

// Readiness reports whether this plan is an actionable update or requires
// investigation before a change should be attempted.
func (s Status) Readiness() Readiness {
	switch s {
	case StatusVerified, StatusReview:
		return ReadinessReady
	default:
		return ReadinessNeedsInvestigation
	}
}

// Label is the short human phrase shown in the dashboard.
func (s Status) Label() string {
	switch s {
	case StatusVerified:
		return "Ready to apply"
	case StatusReview:
		return "Review before applying"
	case StatusNoFix:
		return "No fixed version published"
	case StatusUnsupported:
		return "Manual remediation"
	default:
		return "Needs investigation"
	}
}

// Command is one copy-paste block, never executed by Clanker Guard.
type Command struct {
	Lang  string   `json:"lang"`
	Lines []string `json:"lines"`
}

// Step is one numbered action in a plan.
type Step struct {
	Title      string    `json:"title"`
	Detail     string    `json:"detail,omitempty"`
	Commands   []Command `json:"commands,omitempty"`
	Disruptive bool      `json:"disruptive,omitempty"`
}

// Evidence is one supporting observation.
type Evidence struct {
	Kind   string `json:"kind"`
	Source string `json:"source,omitempty"`
	Detail string `json:"detail,omitempty"`
	URL    string `json:"url,omitempty"`
}

// Reference is an advisory or vendor link.
type Reference struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// Access describes how a person reaches the host. References only, no secrets.
type Access struct {
	SSHUser   string `json:"ssh_user,omitempty"`
	SSHHost   string `json:"ssh_host,omitempty"`
	SSHJump   string `json:"ssh_jump,omitempty"`
	SSHPort   int    `json:"ssh_port,omitempty"`
	Runbook   string `json:"runbook_url,omitempty"`
	Mechanism string `json:"mechanism,omitempty"`
}

// Impact is the exact expected effect of one corrective action.
type Impact struct {
	Findings   int      `json:"findings"`
	Confirmed  int      `json:"confirmed"`
	Uncertain  int      `json:"uncertain"`
	Critical   int      `json:"critical"`
	High       int      `json:"high"`
	Medium     int      `json:"medium"`
	Low        int      `json:"low"`
	Unknown    int      `json:"unknown"`
	KEV        int      `json:"kev"`
	CVEs       []string `json:"cves"`
	Superseded []string `json:"superseded_updates,omitempty"`
}

// RestartRequirement describes what a change needs to take effect.
type RestartRequirement struct {
	Required     bool     `json:"required"`
	Services     []string `json:"services,omitempty"`
	Reason       string   `json:"reason,omitempty"`
	CheckPending bool     `json:"check_pending_reboot,omitempty"`
}

// FindingInput is the minimal evidence for one finding that shares a corrective
// action.
type FindingInput struct {
	ID               string   `json:"id,omitempty"`
	VulnerabilityID  string   `json:"vulnerability_id"`
	Severity         string   `json:"severity"`
	InstalledVersion string   `json:"installed_version"`
	FixedVersion     string   `json:"fixed_version"`
	Applicability    string   `json:"applicability"`
	Confidence       string   `json:"confidence"`
	RequiredBuild    string   `json:"required_build,omitempty"`
	PackageRef       string   `json:"package_ref,omitempty"`
	Ecosystem        string   `json:"ecosystem,omitempty"`
	Product          string   `json:"product,omitempty"`
	EvidenceScope    string   `json:"evidence_scope,omitempty"`
	KEV              bool     `json:"kev,omitempty"`
	Supersedes       []string `json:"supersedes,omitempty"`
}

// Input is everything the planning engine examines. It is deliberately plain
// data so every platform rule can be tested without a server or an endpoint.
type Input struct {
	ActionKey           string
	Asset               string
	OS                  string
	OSVersion           string
	Arch                string
	Product             string
	InstalledVersion    string
	FixedVersion        string
	Ecosystem           string
	Category            string
	Provider            string
	Source              string
	UpdateID            string
	UpdateRevision      string
	EvidenceScope       string
	RequiredBuild       string
	PackageRef          string
	PackageArchitecture string
	ApplicationID       string
	ApplicationChannel  string
	Remediation         string
	EvidenceText        string
	Applicability       string
	Confidence          string
	Supersedes          []string
	Findings            []FindingInput
	Evidence            []Evidence
	Access              Access
}

// Plan is the deterministic, human-reviewable work order for one compatible
// corrective action on one asset.
type Plan struct {
	ActionID       string `json:"action_id"`
	ActionKey      string `json:"-"`
	Asset          string `json:"asset"`
	Product        string `json:"product"`
	Installed      string `json:"installed_version"`
	Target         string `json:"target_version,omitempty"`
	TargetBuild    string `json:"target_build,omitempty"`
	KB             string `json:"kb,omitempty"`
	UpdateID       string `json:"update_id,omitempty"`
	UpdateRevision string `json:"update_revision,omitempty"`
	Source         string `json:"source,omitempty"`
	// DeploymentManifest* bind a frozen deployment preview manifest and its
	// expiry into the plan carried by authorized patch operations. Legacy
	// finding-derived plans leave these empty.
	DeploymentManifestID        string             `json:"deployment_manifest_id,omitempty"`
	DeploymentManifestDigest    string             `json:"deployment_manifest_digest,omitempty"`
	DeploymentManifestExpiresAt string             `json:"deployment_manifest_expires_at,omitempty"`
	PackageName                 string             `json:"package_name,omitempty"`
	PackageArchitecture         string             `json:"package_architecture,omitempty"`
	ApplicationID               string             `json:"application_id,omitempty"`
	ApplicationChannel          string             `json:"application_channel,omitempty"`
	Kind                        string             `json:"kind"`
	Platform                    string             `json:"platform"`
	Manager                     string             `json:"manager,omitempty"`
	Status                      Status             `json:"status"`
	Readiness                   Readiness          `json:"readiness"`
	StatusLabel                 string             `json:"status_label"`
	Confidence                  string             `json:"confidence"`
	Reason                      string             `json:"reason,omitempty"`
	Title                       string             `json:"title"`
	Summary                     string             `json:"summary"`
	Impact                      Impact             `json:"impact"`
	Restart                     RestartRequirement `json:"restart"`
	Operational                 []string           `json:"operational_considerations"`
	Prerequisites               []string           `json:"prerequisites"`
	Warnings                    []string           `json:"warnings"`
	Guidance                    []Step             `json:"guidance"`
	Preflight                   []Command          `json:"preflight"`
	DryRun                      []Command          `json:"dry_run"`
	Verify                      []Command          `json:"verify"`
	Rollback                    []Command          `json:"rollback"`
	RecoveryNote                string             `json:"recovery_note,omitempty"`
	Disruptive                  bool               `json:"disruptive"`
	Evidence                    []Evidence         `json:"evidence"`
	References                  []Reference        `json:"references"`
	FindingIDs                  []string           `json:"finding_ids"`
}

// Certainty reports whether an applicability value is strong enough to support a
// confirmed remediation recommendation.
func Certainty(applicability string) bool {
	switch strings.ToLower(strings.TrimSpace(applicability)) {
	case string(model.ApplicabilityConfirmed), string(model.ApplicabilityValidated):
		return true
	default:
		return false
	}
}

func certaintyBucket(applicability string) string {
	if Certainty(applicability) {
		return "confirmed"
	}
	return "investigate"
}

// ActionKey is the stable identity of one compatible corrective action on one
// asset. It deliberately ignores the installed fixed-version string for most
// products so an upgrade to the newest vendor-supported version is one action,
// while separating fixable evidence from findings that need investigation.
func ActionKey(asset, category, product, ecosystem string, hasFix bool, applicability string) string {
	fix := "nofix"
	if hasFix {
		fix = "fix"
	}
	return strings.ToLower(strings.TrimSpace(asset)) + "\x1f" +
		strings.ToLower(strings.TrimSpace(category)) + "\x1f" +
		strings.ToLower(strings.TrimSpace(product)) + "\x1f" +
		strings.ToLower(strings.TrimSpace(ecosystem)) + "\x1f" +
		fix + "\x1f" + certaintyBucket(applicability)
}

// ActionID is the opaque, URL-safe identifier for an action key.
func ActionID(actionKey string) string {
	sum := sha256.Sum256([]byte(actionKey))
	return "ACT-" + hex.EncodeToString(sum[:8])
}

var (
	packageToken    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+@/-]*$`)
	versionToken    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+@~:/-]*$`)
	windowsPkgToken = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+@/\-()&,#:]*$`)
	kbToken         = regexp.MustCompile(`^KB[0-9]{6,}$`)
	safeUserToken   = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]*$`)
	safeHostToken   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.:_-]*$`)
	kernelPackage   = regexp.MustCompile(`(?i)^(linux-image|linux-server|linux-generic|linux-headers|linux-firmware|kernel|kernel-core|kernel-default|linux-kernel)`)
	servicePackage  = regexp.MustCompile(`(?i)^(openssl|libssl|openssh|systemd|glibc|libc6|nginx|apache2|httpd|postgresql|mariadb|mysql|docker|containerd|sudo|polkit)`)
)

// Platform/action kinds. These are stable API values.
const (
	KindDebian             = "debian_package"
	KindRPM                = "rpm_package"
	KindAPK                = "alpine_package"
	KindZypper             = "suse_package"
	KindBrew               = "brew_package"
	KindWindowsCumulative  = "windows_cumulative_update"
	KindWindowsApplication = "windows_application"
	KindApplication        = "application_dependency"
	KindContainer          = "container_image"
	KindUnsupported        = "unsupported"
)

func safePackage(kind, s string) bool {
	if kind == KindWindowsApplication {
		return windowsPkgToken.MatchString(strings.TrimSpace(s))
	}
	return packageToken.MatchString(strings.TrimSpace(s))
}

func safeVersion(s string) bool {
	return versionToken.MatchString(strings.TrimSpace(s))
}

func classify(in Input) (kind, platform, manager string) {
	eco := strings.ToLower(strings.TrimSpace(in.Ecosystem))
	osName := strings.ToLower(strings.TrimSpace(in.OS + " " + in.OSVersion))
	category := strings.ToLower(strings.TrimSpace(in.Category))
	switch {
	case category == "container_image" || strings.Contains(eco, "container") || strings.Contains(eco, "image") ||
		strings.Contains(eco, "docker") || strings.HasPrefix(strings.ToLower(strings.TrimSpace(in.Asset)), "image:"):
		return KindContainer, "container", "image"
	case category == "cloud_config" || category == "infrastructure" ||
		eco == "network" || eco == "network-service" || category == "network":
		return KindUnsupported, "unsupported", ""
	}
	switch {
	case strings.Contains(eco, "pypi"), strings.Contains(eco, "pip"), strings.Contains(eco, "python"):
		return KindApplication, "application", "pip"
	case strings.Contains(eco, "npm"), strings.Contains(eco, "node"), strings.Contains(eco, "yarn"):
		return KindApplication, "application", "npm"
	case strings.Contains(eco, "rubygems"), strings.Contains(eco, "gem"):
		return KindApplication, "application", "gem"
	case strings.Contains(eco, "cargo"), strings.Contains(eco, "crates"):
		return KindApplication, "application", "cargo"
	case eco == "go" || strings.Contains(eco, "go module"), strings.Contains(eco, "gomod"):
		return KindApplication, "application", "go"
	case strings.Contains(eco, "maven"), strings.Contains(eco, "gradle"):
		return KindApplication, "application", "maven"
	case strings.Contains(eco, "nuget"), strings.Contains(eco, "dotnet"):
		return KindApplication, "application", "nuget"
	}
	if strings.EqualFold(strings.TrimSpace(in.Provider), winapps.ProviderWindowsApp) ||
		strings.EqualFold(strings.TrimSpace(in.Source), winapps.EdgeSource) {
		return KindWindowsApplication, "windows", winapps.EdgeManager
	}
	if category == "desktop_application" || strings.Contains(eco, "winget") {
		return KindWindowsApplication, "windows", "winget"
	}
	if strings.Contains(eco, "windows") || strings.Contains(osName, "windows") {
		if strings.EqualFold(strings.TrimSpace(in.Source), "NVD") {
			return KindWindowsApplication, "windows", "winget"
		}
		return KindWindowsCumulative, "windows", "windows_update"
	}
	switch {
	case strings.Contains(eco, "ubuntu"), strings.Contains(eco, "debian"), strings.Contains(eco, "raspbian"),
		strings.Contains(osName, "ubuntu"), strings.Contains(osName, "debian"):
		return KindDebian, "debian", "apt"
	case strings.Contains(eco, "rhel"), strings.Contains(eco, "red hat"), strings.Contains(eco, "rocky"),
		strings.Contains(eco, "alma"), strings.Contains(eco, "centos"), strings.Contains(eco, "fedora"),
		strings.Contains(eco, "oracle linux"), strings.Contains(eco, "amazon"),
		strings.Contains(osName, "rocky"), strings.Contains(osName, "rhel"), strings.Contains(osName, "centos"):
		return KindRPM, "rhel", "dnf"
	case strings.Contains(eco, "alpine"), strings.Contains(osName, "alpine"):
		return KindAPK, "alpine", "apk"
	case strings.Contains(eco, "suse"), strings.Contains(eco, "opensuse"), strings.Contains(osName, "suse"):
		return KindZypper, "suse", "zypper"
	case strings.Contains(eco, "brew"), strings.Contains(eco, "homebrew"), strings.Contains(osName, "macos"), strings.Contains(osName, "darwin"):
		return KindBrew, "macos", "brew"
	}
	return KindUnsupported, "unknown", ""
}

func highestVersion(ecosystem string, versions []string) string {
	best := ""
	for _, raw := range versions {
		v := strings.TrimSpace(raw)
		if v == "" || !safeVersion(v) {
			continue
		}
		if best == "" {
			best = v
			continue
		}
		cmp, err := version.Compare(ecosystem, v, best)
		if err == nil && cmp > 0 {
			best = v
		} else if err != nil && v > best {
			best = v
		}
	}
	return best
}

func numericBuild(s string) []int {
	var out []int
	for _, part := range strings.Split(strings.TrimSpace(s), ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}

func buildAtLeast(installed, required string) bool {
	a, b := numericBuild(installed), numericBuild(required)
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			return x > y
		}
	}
	return true
}

func isKB(s string) bool { return kbToken.MatchString(strings.TrimSpace(s)) }

// chooseWindowsKB picks the update that supersedes the others in this action.
// Supersedence evidence wins; when it is absent, the highest KB number is used
// only as a tie-breaker among KB identifiers already present on findings.
func chooseWindowsKB(in Input) (kb, requiredBuild string, superseded []string) {
	kbs := map[string]bool{}
	buildFor := map[string]string{}
	replacedBy := map[string]string{}
	for _, f := range in.Findings {
		fkb := strings.TrimSpace(f.FixedVersion)
		if isKB(fkb) {
			kbs[fkb] = true
			if strings.TrimSpace(f.RequiredBuild) != "" {
				buildFor[fkb] = strings.TrimSpace(f.RequiredBuild)
			}
		}
		for _, s := range f.Supersedes {
			s = strings.TrimSpace(s)
			if isKB(s) && isKB(fkb) && !strings.EqualFold(s, fkb) {
				replacedBy[s] = fkb
			}
		}
	}
	if isKB(in.FixedVersion) {
		kbs[strings.TrimSpace(in.FixedVersion)] = true
		if strings.TrimSpace(in.RequiredBuild) != "" {
			buildFor[strings.TrimSpace(in.FixedVersion)] = strings.TrimSpace(in.RequiredBuild)
		}
	}
	if len(kbs) == 0 {
		return "", "", nil
	}
	var candidates []string
	for c := range kbs {
		if _, replaced := replacedBy[c]; !replaced {
			candidates = append(candidates, c)
		}
	}
	if len(candidates) == 0 {
		return "", "", nil
	}
	// More than one KB with no supersedence evidence between them is not a
	// confirmed single corrective action. Refuse to guess a supersedence order.
	if len(candidates) != 1 {
		return "", "", nil
	}
	chosen := candidates[0]
	for replaced, by := range replacedBy {
		if by == chosen {
			superseded = append(superseded, replaced)
		}
	}
	sort.Strings(superseded)
	build := buildFor[chosen]
	if build == "" {
		for _, raw := range buildFor {
			b := numericBuild(raw)
			if len(b) == 0 {
				continue
			}
			cur := numericBuild(build)
			if len(b) > len(cur) {
				build = raw
				continue
			}
			if len(b) < len(cur) {
				continue
			}
			for i := range b {
				if b[i] > cur[i] {
					build = raw
					break
				}
				if b[i] < cur[i] {
					break
				}
			}
		}
	}
	if build == "" {
		build = strings.TrimSpace(in.RequiredBuild)
	}
	return chosen, build, superseded
}

func collectFixed(in Input) []string {
	var out []string
	if strings.TrimSpace(in.FixedVersion) != "" {
		out = append(out, in.FixedVersion)
	}
	for _, f := range in.Findings {
		if strings.EqualFold(strings.TrimSpace(f.Applicability), string(model.ApplicabilityNotAffected)) {
			continue
		}
		if strings.TrimSpace(f.FixedVersion) != "" {
			out = append(out, f.FixedVersion)
		}
	}
	return out
}

func packageNameFor(in Input) string {
	if p := strings.TrimSpace(in.PackageRef); p != "" && !strings.Contains(p, "@") && safePackage(KindRPM, p) {
		return p
	}
	return strings.TrimSpace(in.Product)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// Build produces the full plan for one compatible action. It never returns a
// confirmed status for uncertain applicability, an unparsable version, or a
// target that is not demonstrably past the installed version.
func Build(in Input) Plan { return buildPlan(in, true) }

// Summarize computes the same status, readiness, reason and impact as Build
// without generating guidance strings or command blocks. It exists for the
// server-side Fix Plan index, which must classify thousands of actions without
// formatting thousands of command sets.
func Summarize(in Input) Plan { return buildPlan(in, false) }

func buildPlan(in Input, stage bool) Plan {
	kind, platform, manager := classify(in)
	plan := Plan{
		ActionKey: in.ActionKey, Asset: strings.TrimSpace(in.Asset),
		Product: strings.TrimSpace(in.Product), Installed: strings.TrimSpace(in.InstalledVersion),
		Kind: kind, Platform: platform, Manager: manager,
		Impact:        Impact{CVEs: []string{}},
		Operational:   []string{},
		Prerequisites: []string{},
		Warnings:      []string{},
		Guidance:      []Step{},
		Preflight:     []Command{},
		DryRun:        []Command{},
		Verify:        []Command{},
		Rollback:      []Command{},
		Evidence:      []Evidence{},
		References:    []Reference{},
		FindingIDs:    []string{},
	}
	if in.ActionKey != "" {
		plan.ActionID = ActionID(in.ActionKey)
	}
	seenCVE, seenFinding := map[string]bool{}, map[string]bool{}
	addFinding := func(f FindingInput) {
		if strings.EqualFold(strings.TrimSpace(f.Applicability), string(model.ApplicabilityNotAffected)) {
			return
		}
		if f.ID != "" && !seenFinding[f.ID] {
			seenFinding[f.ID] = true
			plan.FindingIDs = append(plan.FindingIDs, f.ID)
		}
		plan.Impact.Findings++
		if Certainty(f.Applicability) {
			plan.Impact.Confirmed++
		} else {
			plan.Impact.Uncertain++
		}
		switch strings.ToLower(strings.TrimSpace(f.Severity)) {
		case "critical":
			plan.Impact.Critical++
		case "high":
			plan.Impact.High++
		case "medium":
			plan.Impact.Medium++
		case "low":
			plan.Impact.Low++
		default:
			plan.Impact.Unknown++
		}
		if f.KEV {
			plan.Impact.KEV++
		}
		cve := strings.TrimSpace(f.VulnerabilityID)
		if cve != "" && !seenCVE[cve] {
			seenCVE[cve] = true
			plan.Impact.CVEs = append(plan.Impact.CVEs, cve)
		}
	}
	if len(in.Findings) > 0 {
		for _, f := range in.Findings {
			addFinding(f)
		}
	} else {
		addFinding(FindingInput{
			VulnerabilityID: "", Severity: "", InstalledVersion: in.InstalledVersion,
			FixedVersion: in.FixedVersion, Applicability: in.Applicability,
			Confidence: in.Confidence, RequiredBuild: in.RequiredBuild,
			PackageRef: in.PackageRef, Ecosystem: in.Ecosystem, Product: in.Product,
			EvidenceScope: in.EvidenceScope,
		})
	}
	sort.Strings(plan.Impact.CVEs)
	if plan.Impact.Findings == 0 {
		plan.Status = StatusNeedsInvestigation
		plan.Reason = "No actionable finding evidence is attached to this action."
		return settlePlan(plan, in)
	}
	plan.Evidence = append(plan.Evidence, in.Evidence...)
	if len(plan.Evidence) == 0 && strings.TrimSpace(in.EvidenceText) != "" {
		plan.Evidence = append(plan.Evidence, Evidence{Kind: "assessment", Detail: in.EvidenceText})
	}
	refSeen := map[string]bool{}
	for _, e := range plan.Evidence {
		if e.URL != "" && !refSeen[e.URL] {
			refSeen[e.URL] = true
			plan.References = append(plan.References, Reference{Label: firstNonEmpty(e.Source, e.Kind, "Advisory"), URL: e.URL})
		}
	}

	overallCertain := false
	if len(in.Findings) > 0 {
		overallCertain = plan.Impact.Uncertain == 0 && plan.Impact.Confirmed > 0
	} else {
		overallCertain = Certainty(in.Applicability)
	}
	if !overallCertain {
		plan.Status = StatusNeedsInvestigation
		plan.Reason = "The assessment evidence does not confirm this build is affected; verify applicability before changing the system."
		if strings.TrimSpace(in.Applicability) != "" && !Certainty(in.Applicability) {
			plan.Reason = fmt.Sprintf("Applicability is %s, not confirmed or validated; verify the finding before changing the system.", in.Applicability)
		}
		plan.Preflight = inspectionCommands(kind, packageNameFor(in), in)
		plan.Warnings = append(plan.Warnings, "No update command is generated for unconfirmed evidence.")
		plan.Restart.Reason = "No change is recommended until the evidence is confirmed."
		return settlePlan(plan, in)
	}

	plan.Confidence = "high"
	if strings.TrimSpace(in.Confidence) != "" {
		plan.Confidence = strings.ToLower(strings.TrimSpace(in.Confidence))
	}
	var target, kb, requiredBuild string
	var superseded []string
	switch kind {
	case KindUnsupported:
		plan.Status = StatusUnsupported
		plan.Reason = "This product type has no validated patch command path in Clanker Guard; use the vendor's supported procedure and verify with a rescan."
		plan.Preflight = inspectionCommands(kind, packageNameFor(in), in)
		plan.Confidence = "none"
		return settlePlan(plan, in)
	case KindWindowsCumulative:
		kb, requiredBuild, superseded = chooseWindowsKB(in)
		if kb == "" {
			plan.Status = StatusNoFix
			plan.Reason = "No applicable Microsoft update identifier (KB) could be resolved from the advisory evidence; no update is recommended."
			plan.Confidence = "none"
			return settlePlan(plan, in)
		}
		target = kb
		plan.Target, plan.KB, plan.TargetBuild = target, kb, requiredBuild
		plan.Impact.Superseded = superseded
	case KindWindowsApplication:
		if plan.Manager == winapps.EdgeManager {
			target = strings.TrimSpace(in.FixedVersion)
			rel, ok := winapps.Default().FindRelease(in.ApplicationID, in.ApplicationChannel, in.PackageArchitecture, target)
			if !ok || !strings.EqualFold(in.ApplicationID, winapps.AppMicrosoftEdge) ||
				strings.TrimSpace(in.UpdateID) != winapps.UpdateID(winapps.AppMicrosoftEdge, rel.Channel, rel.Architecture) {
				plan.Status = StatusUnsupported
				plan.Reason = "This Microsoft Edge release identity is not in the curated trusted catalog; no managed application update is available."
				plan.Confidence = "none"
				plan.Preflight = inspectionCommands(kind, packageNameFor(in), in)
				return settlePlan(plan, in)
			}
			plan.PackageName = winapps.EdgeDisplayName
			plan.PackageArchitecture = rel.Architecture
			plan.ApplicationID = winapps.AppMicrosoftEdge
			plan.ApplicationChannel = rel.Channel
			plan.Source = winapps.EdgeSource
			plan.UpdateID = winapps.UpdateID(winapps.AppMicrosoftEdge, rel.Channel, rel.Architecture)
			plan.UpdateRevision = rel.Version
			plan.Confidence = "high"
			plan.Evidence = append(plan.Evidence, Evidence{
				Kind: "curated_vendor_catalog", Source: "Microsoft Edge Enterprise update API",
				Detail: "Microsoft Edge " + rel.Version + " " + rel.Channel + " " + rel.Architecture + " Enterprise MSI; SHA-256 " + rel.SHA256,
				URL:    rel.ReleaseNotesURL,
			})
			break
		}
		target = highestVersion("generic", collectFixed(in))
		plan.PackageName = packageNameFor(in)
		if target == "" {
			plan.Status = StatusNoFix
			plan.Reason = "The advisory evidence publishes no fixed version, so no update is recommended."
			plan.Confidence = "none"
			return settlePlan(plan, in)
		}
		if !safePackage(kind, plan.PackageName) {
			plan.Status = StatusNeedsInvestigation
			plan.Reason = "The recorded product name cannot safely be used with the Windows package manager; use the vendor's installer instead."
			plan.Confidence = "none"
			return settlePlan(plan, in)
		}
	default:
		plan.PackageName = packageNameFor(in)
		target = highestVersion(in.Ecosystem, collectFixed(in))
		if target == "" && safeVersion(in.FixedVersion) {
			target = strings.TrimSpace(in.FixedVersion)
		}
		if target == "" {
			plan.Status = StatusNoFix
			plan.Reason = "The advisory evidence publishes no fixed version or no fixed version that can safely be used in a command."
			plan.Confidence = "none"
			return settlePlan(plan, in)
		}
		if !safePackage(kind, plan.PackageName) {
			plan.Status = StatusNeedsInvestigation
			plan.Reason = "The recorded package name is missing or not a safe package identifier."
			plan.Confidence = "none"
			return settlePlan(plan, in)
		}
	}
	plan.Target = target
	if kind == KindWindowsCumulative && requiredBuild != "" && buildAtLeast(in.InstalledVersion, requiredBuild) {
		plan.Status = StatusNeedsInvestigation
		plan.Reason = fmt.Sprintf("The installed build %s already meets the published fixed build %s; verify the finding before applying %s.", in.InstalledVersion, requiredBuild, kb)
		plan.Confidence = "none"
		return settlePlan(plan, in)
	}
	if kind != KindWindowsCumulative && kind != KindContainer && in.InstalledVersion != "" {
		compareEco := in.Ecosystem
		if kind == KindWindowsApplication {
			compareEco = ""
		}
		cmp := 0
		var err error
		if kind == KindWindowsApplication && plan.Manager == winapps.EdgeManager {
			if !winapps.VersionRe.MatchString(strings.TrimSpace(in.InstalledVersion)) {
				err = fmt.Errorf("invalid installed Edge version")
			} else {
				cmp = winapps.CompareVersions(target, in.InstalledVersion)
			}
		} else {
			cmp, err = version.Compare(compareEco, target, in.InstalledVersion)
		}
		if err != nil || cmp <= 0 {
			plan.Status = StatusNeedsInvestigation
			plan.Reason = fmt.Sprintf("The published fixed version %s does not sort after the installed version %s for this ecosystem; verify the vendor advisory and repository before changing anything.", target, in.InstalledVersion)
			plan.Confidence = "none"
			return settlePlan(plan, in)
		}
	}

	if !stage {
		// Mirror stageCommands' status/readiness classification without building
		// guidance, commands or long warning strings.
		switch kind {
		case KindWindowsApplication:
			if plan.Manager == winapps.EdgeManager {
				plan.Status = StatusVerified
				if plan.Confidence == "" {
					plan.Confidence = "high"
				}
			} else {
				plan.Status = StatusReview
				if plan.Confidence == "" || plan.Confidence == "high" {
					plan.Confidence = "medium"
				}
			}
		case KindContainer, KindApplication:
			plan.Status = StatusReview
			if plan.Confidence == "" || plan.Confidence == "high" {
				plan.Confidence = "medium"
			}
		default:
			plan.Status = StatusVerified
			if plan.Confidence == "" {
				plan.Confidence = "high"
			}
		}
		return settlePlan(plan, in)
	}
	// Stage platform-specific guidance and operational facts.
	stageCommands(&plan, in, kind, target, kb, requiredBuild)

	// Common operational considerations.
	if plan.Restart.Required {
		plan.Disruptive = true
		plan.Prerequisites = appendUnique(plan.Prerequisites, "Schedule a maintenance window: this change requires a restart to take effect.")
	}
	if in.InstalledVersion != "" && in.Ecosystem != "" && kind != KindWindowsCumulative && kind != KindApplication && kind != KindContainer {
		if strings.Contains(strings.ToLower(in.Ecosystem), "ubuntu") || strings.Contains(strings.ToLower(in.Ecosystem), "debian") ||
			strings.Contains(strings.ToLower(in.Ecosystem), "rhel") || strings.Contains(strings.ToLower(in.Ecosystem), "rocky") {
			plan.Warnings = appendUnique(plan.Warnings, "Install only from the distribution's trusted vendor repositories; vendor backports may carry a lower upstream version with the security fix.")
		}
	}
	if target != "" && in.InstalledVersion != "" && majorOf(in.InstalledVersion) != "" && majorOf(in.InstalledVersion) != majorOf(target) && kind != KindWindowsCumulative {
		plan.Warnings = appendUnique(plan.Warnings, fmt.Sprintf("This crosses a major version (%s → %s). Review the vendor release notes before applying.", in.InstalledVersion, target))
	}
	if plan.Manager == "apt" || plan.Manager == "dnf" || plan.Manager == "apk" || plan.Manager == "zypper" {
		plan.Operational = appendUnique(plan.Operational, "The package manager may also upgrade dependencies; review the dry-run output before applying.")
	}
	if kind == KindContainer {
		plan.Operational = appendUnique(plan.Operational, "A running container is not patched in place; rebuild the image, redeploy, and verify the deployed image.")
	}
	if kind == KindWindowsCumulative {
		plan.Operational = appendUnique(plan.Operational, "Windows cumulative updates replace earlier rollups for the same release; install the newest applicable update for this build.")
		plan.Operational = appendUnique(plan.Operational, "Windows servicing is not transactional: take a VM snapshot or system restore point before applying.")
	}
	if kind == KindWindowsApplication {
		plan.Operational = appendUnique(plan.Operational, "Confirm the vendor installer or package identifier corresponds to the recorded product before running the upgrade.")
	}
	return settlePlan(plan, in)
}

func settlePlan(plan Plan, in Input) Plan {
	if plan.PackageArchitecture == "" {
		plan.PackageArchitecture = strings.TrimSpace(in.PackageArchitecture)
	}
	if plan.ApplicationID == "" {
		plan.ApplicationID = strings.TrimSpace(in.ApplicationID)
	}
	if plan.ApplicationChannel == "" {
		plan.ApplicationChannel = strings.TrimSpace(in.ApplicationChannel)
	}
	if plan.UpdateID == "" {
		plan.UpdateID = strings.TrimSpace(in.UpdateID)
	}
	if plan.UpdateRevision == "" {
		plan.UpdateRevision = strings.TrimSpace(in.UpdateRevision)
	}
	if plan.Source == "" {
		plan.Source = strings.TrimSpace(in.Source)
	}
	if plan.StatusLabel == "" {
		plan.StatusLabel = plan.Status.Label()
	}
	if plan.Readiness == "" {
		plan.Readiness = plan.Status.Readiness()
	}
	if plan.ActionID == "" && in.ActionKey != "" {
		plan.ActionID = ActionID(in.ActionKey)
	}
	if plan.Title == "" {
		work := firstNonEmpty(plan.Target, "Investigate")
		if plan.Status == StatusNeedsInvestigation || plan.Status == StatusNoFix || plan.Status == StatusUnsupported {
			plan.Title = fmt.Sprintf("Investigate %s on %s", firstNonEmpty(in.Product, "finding"), firstNonEmpty(in.Asset, "asset"))
		} else if plan.Status == StatusReview {
			plan.Title = fmt.Sprintf("Review %s %s on %s", in.Product, work, in.Asset)
		} else {
			plan.Title = fmt.Sprintf("Apply %s to %s on %s", work, firstNonEmpty(in.Product, "software"), in.Asset)
		}
	}
	if plan.Summary == "" {
		if plan.Status.Readiness() == ReadinessReady {
			plan.Summary = fmt.Sprintf("%s fixes %d finding(s) on %s.", firstNonEmpty(plan.Target, plan.Title), plan.Impact.Findings, firstNonEmpty(in.Asset, "asset"))
			if plan.Impact.KEV > 0 {
				plan.Summary += fmt.Sprintf(" Includes %d known-exploited finding(s).", plan.Impact.KEV)
			}
		} else {
			plan.Summary = firstNonEmpty(plan.Reason, "No confirmed remediation action is available.")
		}
	}
	if plan.Operational == nil {
		plan.Operational = []string{}
	}
	if plan.Prerequisites == nil {
		plan.Prerequisites = []string{}
	}
	if plan.Warnings == nil {
		plan.Warnings = []string{}
	}
	if plan.FindingIDs == nil {
		plan.FindingIDs = []string{}
	}
	if plan.Impact.CVEs == nil {
		plan.Impact.CVEs = []string{}
	}
	return plan
}

func appendUnique(list []string, value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return list
	}
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

func majorOf(v string) string {
	v = strings.TrimSpace(v)
	end := 0
	for end < len(v) && v[end] >= '0' && v[end] <= '9' {
		end++
	}
	if end == 0 {
		return ""
	}
	return v[:end]
}

func inspectionCommands(kind, pkg string, in Input) []Command {
	switch kind {
	case KindWindowsCumulative, KindWindowsApplication:
		lines := []string{
			"Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion' | Select-Object ProductName,DisplayVersion,CurrentBuild,UBR",
		}
		if safePackage(KindWindowsApplication, pkg) && pkg != "" {
			lines = append(lines, fmt.Sprintf("Get-Package -Name '%s' -ErrorAction SilentlyContinue | Select-Object Name,Version", pkg))
			lines = append(lines, fmt.Sprintf("winget list --name '%s'", pkg))
		}
		return []Command{{Lang: "powershell", Lines: lines}}
	case KindApplication:
		return []Command{}
	case KindUnsupported:
		return []Command{}
	default:
		lang := "bash"
		if pkg == "" || !safePackage(kind, pkg) {
			return []Command{{Lang: lang, Lines: []string{"# the recorded package name is not safe to place in a command"}}}
		}
		lines := []string{fmt.Sprintf("# read-only inspection for %s", pkg)}
		switch in.Ecosystem {
		case "":
			lines = append(lines, fmt.Sprintf("command -v %s || true", pkg))
		default:
			if strings.Contains(strings.ToLower(in.Ecosystem), "ubuntu") || strings.Contains(strings.ToLower(in.Ecosystem), "debian") {
				lines = append(lines, fmt.Sprintf("dpkg-query -W -f='${Version}\\n' %s", pkg))
				lines = append(lines, fmt.Sprintf("apt-cache policy %s", pkg))
			} else {
				lines = append(lines, fmt.Sprintf("rpm -q %s", pkg))
			}
		}
		return []Command{{Lang: lang, Lines: lines}}
	}
}
