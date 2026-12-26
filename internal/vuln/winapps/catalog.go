// Package winapps holds the narrow curated third-party Windows application
// update catalog and read-only detection helpers. It is metadata only: no
// vendor installer binaries are embedded or redistributed.
package winapps

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

const (
	ProviderWindowsApp = "windows_app"

	AppMicrosoftEdge = "microsoft-edge"
	EdgeDisplayName  = "Microsoft Edge"
	EdgePackageID    = "MicrosoftEdge"
	EdgeManager      = "edge_enterprise"
	EdgeSource       = "edge_enterprise"

	ChannelStable = "stable"
	ArchX64       = "x64"
	ScopeMachine  = "machine"

	// MaxReleaseAge bounds how old curated vendor release metadata may be
	// before the adapter refuses to call it current. Edge Stable releases
	// roughly every four weeks; sixty days leaves room for a delayed update
	// cycle while refusing stale version targets.
	MaxReleaseAge = 60 * 24 * time.Hour

	EdgeInstallerHost = "msedge.sf.dl.delivery.mp.microsoft.com"
)

var (
	VersionRe       = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$`)
	hashRe          = regexp.MustCompile(`^[0-9a-f]{64}$`)
	cveRe           = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	installerPathRe = regexp.MustCompile(`^/filestreamingservice/files/[0-9a-fA-F-]{36}/MicrosoftEdgeEnterpriseX64\.msi$`)
	updatePartRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
)

// Release is one exact vendor-published installer identity.
type Release struct {
	ReleaseID          int       `json:"release_id"`
	Version            string    `json:"version"`
	Channel            string    `json:"channel"`
	Architecture       string    `json:"architecture"`
	InstallerURL       string    `json:"installer_url"`
	SHA256             string    `json:"sha256"`
	SizeBytes          int64     `json:"size_bytes"`
	PublishedAt        time.Time `json:"published_at"`
	ExpiresAt          time.Time `json:"expires_at"`
	Severity           string    `json:"severity"`
	SeverityRaw        string    `json:"severity_raw"`
	CVEs               []string  `json:"cves"`
	SignerOrganization string    `json:"signer_organization"`
	SignerCommonNames  []string  `json:"signer_common_names"`
	ReleaseNotesURL    string    `json:"release_notes_url"`
}

// Catalog is the curated allowlist for one application/channel/architecture.
type Catalog struct {
	SchemaVersion   int       `json:"schema_version"`
	AppID           string    `json:"app_id"`
	DisplayName     string    `json:"display_name"`
	PackageID       string    `json:"package_id"`
	SourceURL       string    `json:"source_url"`
	ReleaseNotesURL string    `json:"release_notes_url"`
	RollbackURL     string    `json:"rollback_url"`
	Channel         string    `json:"channel"`
	Architecture    string    `json:"architecture"`
	InstallContext  string    `json:"install_context"`
	FetchedAt       time.Time `json:"fetched_at"`
	Releases        []Release `json:"releases"`
}

//go:embed edge_catalog.json
var edgeCatalogJSON []byte

var (
	defaultOnce sync.Once
	defaultCat  *Catalog
	defaultErr  error
)

// Default returns the embedded curated catalog.
func Default() *Catalog {
	defaultOnce.Do(func() {
		defaultCat, defaultErr = Load(edgeCatalogJSON)
	})
	if defaultErr != nil {
		panic("embedded curated Windows app catalog is invalid: " + defaultErr.Error())
	}
	return defaultCat
}

// Load parses and strictly validates a curated catalog document.
func Load(raw []byte) (*Catalog, error) {
	var doc Catalog
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse curated app catalog: %w", err)
	}
	if doc.SchemaVersion != 1 {
		return nil, fmt.Errorf("unsupported curated app catalog schema %d", doc.SchemaVersion)
	}
	if strings.TrimSpace(doc.AppID) == "" || strings.TrimSpace(doc.DisplayName) == "" ||
		strings.TrimSpace(doc.PackageID) == "" || strings.TrimSpace(doc.SourceURL) == "" {
		return nil, errors.New("curated app catalog is missing required identity metadata")
	}
	if strings.ToLower(doc.Channel) != ChannelStable || strings.ToLower(doc.Architecture) != ArchX64 ||
		strings.ToLower(doc.InstallContext) != ScopeMachine {
		return nil, errors.New("curated app catalog supports only stable x64 machine installs")
	}
	if len(doc.Releases) == 0 {
		return nil, errors.New("curated app catalog has no releases")
	}
	seen := map[string]bool{}
	for i := range doc.Releases {
		r := &doc.Releases[i]
		r.Version = strings.TrimSpace(r.Version)
		r.Channel = strings.ToLower(strings.TrimSpace(r.Channel))
		r.Architecture = strings.ToLower(strings.TrimSpace(r.Architecture))
		r.SHA256 = strings.ToLower(strings.TrimSpace(r.SHA256))
		r.Severity = NormalizeSeverity(r.Severity)
		if r.ReleaseID <= 0 || !VersionRe.MatchString(r.Version) {
			return nil, fmt.Errorf("release %d has an invalid version %q", i, r.Version)
		}
		if r.Channel != ChannelStable || r.Architecture != ArchX64 {
			return nil, fmt.Errorf("release %s has unsupported channel/architecture %s/%s", r.Version, r.Channel, r.Architecture)
		}
		if !hashRe.MatchString(r.SHA256) || r.SizeBytes <= 0 {
			return nil, fmt.Errorf("release %s has invalid checksum or size", r.Version)
		}
		if err := ValidateInstallerURL(r.InstallerURL, r.Architecture); err != nil {
			return nil, fmt.Errorf("release %s: %w", r.Version, err)
		}
		if r.PublishedAt.IsZero() {
			return nil, fmt.Errorf("release %s has no published timestamp", r.Version)
		}
		if len(r.SignerCommonNames) == 0 || strings.TrimSpace(r.SignerOrganization) == "" {
			return nil, fmt.Errorf("release %s has no expected Authenticode signer", r.Version)
		}
		if len(r.CVEs) == 0 {
			r.CVEs = []string{}
		}
		for _, cve := range r.CVEs {
			if !cveRe.MatchString(cve) {
				return nil, fmt.Errorf("release %s has invalid CVE %q", r.Version, cve)
			}
		}
		if seen[r.Version] {
			return nil, fmt.Errorf("duplicate release version %s", r.Version)
		}
		seen[r.Version] = true
	}
	sort.Slice(doc.Releases, func(i, j int) bool {
		return CompareVersions(doc.Releases[i].Version, doc.Releases[j].Version) > 0
	})
	return &doc, nil
}

// NormalizeSeverity maps vendor severity labels to Clanker's stable values.
func NormalizeSeverity(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return "critical"
	case "important", "high":
		return "high"
	case "moderate", "medium":
		return "medium"
	case "low":
		return "low"
	default:
		return "unknown"
	}
}

// ValidateInstallerURL accepts only the exact Microsoft Edge Enterprise MSI
// delivery host/path shape over HTTPS. A URL string alone is never considered
// trust: the checksum and Authenticode signer are verified before execution.
func ValidateInstallerURL(raw, architecture string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil {
		return errors.New("installer URL is malformed")
	}
	if u.Scheme != "https" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return errors.New("installer URL must be a clean HTTPS URL without credentials, query or fragment")
	}
	if !strings.EqualFold(u.Hostname(), EdgeInstallerHost) || (u.Port() != "" && u.Port() != "443") {
		return fmt.Errorf("installer URL host %q is not the trusted Microsoft Edge delivery host", u.Hostname())
	}
	if strings.ToLower(strings.TrimSpace(architecture)) != ArchX64 || !installerPathRe.MatchString(u.EscapedPath()) {
		return errors.New("installer URL path is not the approved Edge Enterprise x64 MSI artifact shape")
	}
	return nil
}

// UpdateID returns the stable typed update identity for an app/channel/arch.
func UpdateID(appID, channel, architecture string) string {
	return strings.ToLower(strings.TrimSpace(appID)) + ":" + strings.ToLower(strings.TrimSpace(channel)) + ":" + strings.ToLower(strings.TrimSpace(architecture))
}

// ParseUpdateID splits and validates a typed update identity.
func ParseUpdateID(raw string) (appID, channel, architecture string, err error) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) != 3 {
		return "", "", "", errors.New("application update identity must be app:channel:architecture")
	}
	for _, part := range parts {
		if !updatePartRe.MatchString(part) {
			return "", "", "", errors.New("application update identity contains an invalid component")
		}
	}
	return parts[0], parts[1], parts[2], nil
}

// CompareVersions compares four-part numeric dotted versions.
func CompareVersions(a, b string) int {
	pa, oka := parseNumericVersion(a)
	pb, okb := parseNumericVersion(b)
	if !oka || !okb {
		return strings.Compare(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	for i := 0; i < 4; i++ {
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	return 0
}

func parseNumericVersion(raw string) ([4]int64, bool) {
	var out [4]int64
	parts := strings.Split(strings.TrimSpace(raw), ".")
	if len(parts) != 4 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.ParseInt(p, 10, 64)
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// FindRelease returns the exact allowlisted release for identity and version.
func (c *Catalog) FindRelease(appID, channel, architecture, version string) (Release, bool) {
	if c == nil {
		return Release{}, false
	}
	if !strings.EqualFold(strings.TrimSpace(appID), c.AppID) ||
		!strings.EqualFold(strings.TrimSpace(channel), c.Channel) ||
		!strings.EqualFold(strings.TrimSpace(architecture), c.Architecture) {
		return Release{}, false
	}
	version = strings.TrimSpace(version)
	for _, r := range c.Releases {
		if r.Version == version {
			return r, true
		}
	}
	return Release{}, false
}

// LatestRelease returns the highest numeric supported release in the catalog.
func (c *Catalog) LatestRelease() (Release, bool) {
	if c == nil || len(c.Releases) == 0 {
		return Release{}, false
	}
	best := c.Releases[0]
	for _, r := range c.Releases[1:] {
		if CompareVersions(r.Version, best.Version) > 0 {
			best = r
		}
	}
	return best, true
}

// IsStale reports whether release metadata is outside the supported freshness window.
func IsStale(r Release, now time.Time) bool {
	if r.PublishedAt.IsZero() {
		return true
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	if now.Before(r.PublishedAt.Add(-24 * time.Hour)) {
		return true
	}
	if now.Sub(r.PublishedAt.UTC()) > MaxReleaseAge {
		return true
	}
	if !r.ExpiresAt.IsZero() && !now.Before(r.ExpiresAt.UTC()) {
		return true
	}
	return false
}

// SignerAllowed checks a parsed Authenticode subject's CN/O attributes against
// the catalog's expected Microsoft signer identity.
func SignerAllowed(subject, wantOrganization string, wantCommonNames []string) bool {
	attrs := parseDistinguishedName(subject)
	cn := strings.TrimSpace(attrs["CN"])
	org := strings.TrimSpace(attrs["O"])
	if !strings.EqualFold(org, strings.TrimSpace(wantOrganization)) {
		return false
	}
	for _, allowed := range wantCommonNames {
		if strings.EqualFold(cn, strings.TrimSpace(allowed)) {
			return true
		}
	}
	return false
}

func parseDistinguishedName(subject string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(subject, ",") {
		part = strings.TrimSpace(part)
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		key = strings.ToUpper(strings.TrimSpace(key))
		value = strings.Trim(strings.TrimSpace(value), `"`)
		if key == "CN" || key == "O" {
			if _, exists := out[key]; !exists {
				out[key] = value
			}
		}
	}
	return out
}

// InstalledEdge is the read-only detection result for one Windows host.
type InstalledEdge struct {
	Found             bool   `json:"found"`
	Version           string `json:"version"`
	Channel           string `json:"channel"`
	Architecture      string `json:"architecture"`
	Scope             string `json:"scope"`
	Publisher         string `json:"publisher"`
	Path              string `json:"path"`
	Running           bool   `json:"running"`
	BinarySignatureOK bool   `json:"binary_signature_ok"`
}

// EdgeDetectionScript is the fixed read-only PowerShell probe used by both
// update refresh and the adapter preflight. It never downloads, installs,
// modifies policies or stops processes.
const EdgeDetectionScript = `$ErrorActionPreference='SilentlyContinue'
try { $enc=New-Object System.Text.UTF8Encoding($false); [Console]::OutputEncoding=$enc; $OutputEncoding=$enc } catch { }
function Edge-Probe([string]$path,[string]$channel,[string]$scope){
  if(-not (Test-Path -LiteralPath $path)){ return $null }
  $f=Get-Item -LiteralPath $path
  $vi=$f.VersionInfo
  $sigStatus=''; try { $sig=Get-AuthenticodeSignature -FilePath $path; $sigStatus=[string]$sig.Status } catch { }
  return [pscustomobject]@{
    found=$true; version=[string]$vi.ProductVersion; channel=$channel; scope=$scope;
    publisher=[string]$vi.CompanyName; path=$path; arch='x64';
    binary_signature_ok=($sigStatus -eq 'Valid' -and $vi.CompanyName -match 'Microsoft Corporation')
  }
}
$stable=$null
foreach($p in @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe","${env:ProgramFiles}\Microsoft\Edge\Application\msedge.exe")){
  $r=Edge-Probe $p 'stable' 'machine'; if($r){ $stable=$r; break }
}
if(-not $stable){
  foreach($p in @("$env:LOCALAPPDATA\Microsoft\Edge\Application\msedge.exe")){
    $r=Edge-Probe $p 'stable' 'user'; if($r){ $stable=$r; break }
  }
}
if(-not $stable){
  foreach($c in @('beta','dev','canary')){
    $name='Microsoft Edge '+(Get-Culture).TextInfo.ToTitleCase($c)
    foreach($p in @("${env:ProgramFiles(x86)}\$name\Application\msedge.exe","${env:ProgramFiles}\$name\Application\msedge.exe")){
      $r=Edge-Probe $p $c 'machine'; if($r){ $stable=$r; break }
    }
    if($stable){ break }
  }
}
$running=@(Get-CimInstance Win32_Process -Filter "Name='msedge.exe'" -ErrorAction SilentlyContinue).Count -gt 0
$osArch=([string]$env:PROCESSOR_ARCHITECTURE).ToUpperInvariant()
[pscustomobject]@{
  found=[bool]($stable -ne $null); version=if($stable){$stable.version}else{''};
  channel=if($stable){$stable.channel}else{''}; scope=if($stable){$stable.scope}else{''};
  arch=if($stable){$stable.arch}else{''}; publisher=if($stable){$stable.publisher}else{''};
  path=if($stable){$stable.path}else{''}; running=$running;
  binary_signature_ok=[bool]($stable -and $stable.binary_signature_ok); os_arch=$osArch
} | ConvertTo-Json -Compress`

// ParseEdgeDetection parses the fixed probe output into a validated observation.
func ParseEdgeDetection(raw []byte) (InstalledEdge, string, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(string(raw), "\ufeff"))
	if trimmed == "" {
		return InstalledEdge{}, "", errors.New("empty Edge detection output")
	}
	var doc struct {
		Found             bool   `json:"found"`
		Version           string `json:"version"`
		Channel           string `json:"channel"`
		Scope             string `json:"scope"`
		Arch              string `json:"arch"`
		Publisher         string `json:"publisher"`
		Path              string `json:"path"`
		Running           bool   `json:"running"`
		BinarySignatureOK bool   `json:"binary_signature_ok"`
		OSArch            string `json:"os_arch"`
	}
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return InstalledEdge{}, "", fmt.Errorf("parse Edge detection output: %w", err)
	}
	arch := strings.ToLower(strings.TrimSpace(doc.Arch))
	if strings.EqualFold(strings.TrimSpace(doc.OSArch), "ARM64") {
		arch = "arm64"
	}
	inst := InstalledEdge{
		Found: doc.Found, Version: strings.TrimSpace(doc.Version),
		Channel:      strings.ToLower(strings.TrimSpace(doc.Channel)),
		Architecture: arch, Scope: strings.ToLower(strings.TrimSpace(doc.Scope)),
		Publisher: strings.TrimSpace(doc.Publisher), Path: strings.TrimSpace(doc.Path),
		Running: doc.Running, BinarySignatureOK: doc.BinarySignatureOK,
	}
	if inst.Found && !VersionRe.MatchString(inst.Version) {
		return inst, doc.OSArch, errors.New("installed Microsoft Edge version is not a valid four-part version")
	}
	return inst, doc.OSArch, nil
}

// InstalledEdgeFromPackages finds the installed Microsoft Edge Stable package
// in Windows application inventory (used by full scans and verification).
func InstalledEdgeFromPackages(pkgs []model.Package) (InstalledEdge, bool) {
	for _, p := range pkgs {
		if !strings.EqualFold(strings.TrimSpace(p.Ecosystem), model.EcosystemWindows) {
			continue
		}
		name := strings.TrimSpace(p.Name)
		lower := strings.ToLower(name)
		if lower != "microsoft edge" && lower != "microsoft edge stable" {
			continue
		}
		if !VersionRe.MatchString(strings.TrimSpace(p.Version)) {
			continue
		}
		return InstalledEdge{
			Found: true, Version: strings.TrimSpace(p.Version), Channel: ChannelStable,
			Architecture: strings.ToLower(strings.TrimSpace(p.Arch)), Scope: strings.ToLower(strings.TrimSpace(p.Scope)),
			Publisher: strings.TrimSpace(p.Publisher), Path: strings.TrimSpace(p.Location),
		}, true
	}
	return InstalledEdge{}, false
}

// SatisfiesTarget reports whether an observed installed package proves the
// exact target version (or a newer Edge build after an overlapping native update).
func SatisfiesTarget(version, target string) bool {
	if !VersionRe.MatchString(strings.TrimSpace(version)) || !VersionRe.MatchString(strings.TrimSpace(target)) {
		return false
	}
	return CompareVersions(version, target) >= 0
}

// EdgeUpdateSnapshot converts a read-only Edge detection result into the
// normalized update observation protocol block. Unsupported scope/channel/arch
// and missing/broken detections are explicit, never fake zero/clean evidence.
func EdgeUpdateSnapshot(inst InstalledEdge, osArch string, cat *Catalog, now time.Time) model.UpdateSnapshot {
	snap := model.UpdateSnapshot{
		Provider: ProviderWindowsApp, Platform: "windows", Source: EdgeSource,
		SourceKind: "curated_vendor_catalog", Product: EdgeDisplayName,
		CollectedAt: now.UTC(), Architecture: ArchX64,
	}
	if inst.Found && VersionRe.MatchString(inst.Version) {
		snap.InstalledVersion = inst.Version
	}
	if cat == nil {
		snap.Status = model.UpdateSourceUnsupported
		snap.Reason = "curated Windows app catalog unavailable"
		return snap
	}
	release, ok := cat.LatestRelease()
	if !ok {
		snap.Status = model.UpdateSourceUnsupported
		snap.Reason = "curated Microsoft Edge release unavailable"
		return snap
	}
	published := release.PublishedAt.UTC()
	snap.MetadataTime = &published
	if strings.EqualFold(strings.TrimSpace(osArch), "ARM64") {
		snap.Status = model.UpdateSourceUnsupported
		snap.Reason = "Microsoft Edge curated adapter supports Windows x64 only; ARM64 is unsupported"
		return snap
	}
	if !inst.Found {
		// No detection script result vs no Edge install is distinguished by the caller.
		snap.Status = model.UpdateSourceUnsupported
		snap.Reason = "Microsoft Edge is not installed; no machine Enterprise MSI update target exists"
		return snap
	}
	if inst.Channel != ChannelStable {
		snap.Status = model.UpdateSourceUnsupported
		snap.Reason = "Microsoft Edge channel " + inst.Channel + " is unsupported; only stable x64 machine installs are supported"
		return snap
	}
	if inst.Scope != ScopeMachine {
		snap.Status = model.UpdateSourceUnsupported
		snap.Reason = "Microsoft Edge per-user install is unsupported; only machine Enterprise MSI installs are supported"
		return snap
	}
	if strings.ToLower(strings.TrimSpace(inst.Architecture)) != ArchX64 {
		snap.Status = model.UpdateSourceUnsupported
		snap.Reason = "Microsoft Edge architecture " + inst.Architecture + " is unsupported; only x64 is supported"
		return snap
	}
	if !strings.Contains(strings.ToLower(inst.Publisher), "microsoft") {
		snap.Status = model.UpdateSourceUnsupported
		snap.Reason = "Microsoft Edge publisher could not be verified as Microsoft Corporation"
		return snap
	}
	cmp := CompareVersions(inst.Version, release.Version)
	if cmp >= 0 {
		// Already current (or a newer native Edge update arrived): clean zero offered.
		snap.Status = model.UpdateSourceFreshComplete
		snap.Freshness = "fresh"
		return snap
	}
	cand := EdgeCandidate(inst.Version, release)
	// A stale vendor target is retained for visibility but marked stale so no
	// preview can deploy it until the curated catalog is refreshed.
	if IsStale(release, now) {
		snap.Status = model.UpdateSourceStale
		snap.Freshness = "stale"
		snap.Reason = "curated Microsoft Edge release metadata is stale; refresh the allowlisted release record"
		snap.Candidates = []model.UpdateCandidate{cand}
		return snap
	}
	snap.Status = model.UpdateSourceFreshComplete
	snap.Freshness = "fresh"
	snap.Candidates = []model.UpdateCandidate{cand}
	return snap
}

// EdgeCandidate builds the normalized offered update candidate from the
// curated catalog metadata (never from untrusted agent-supplied titles/URLs).
func EdgeCandidate(installed string, release Release) model.UpdateCandidate {
	updateID := UpdateID(AppMicrosoftEdge, release.Channel, release.Architecture)
	return model.UpdateCandidate{
		UpdateID: updateID, Revision: release.Version,
		PackageName: EdgePackageID, Architecture: release.Architecture,
		Product: EdgeDisplayName, Vendor: "Microsoft Corporation",
		TargetVersion: release.Version, OfferedVersion: release.Version,
		InstalledVersion: installed, Title: "Microsoft Edge " + release.Version + " (" + edgeChannelTitle(release.Channel) + " " + release.Architecture + " Enterprise MSI)",
		Classifications: []string{"Application Update", "Security Update"},
		Severity:        NormalizeSeverity(release.Severity), CVEs: append([]string(nil), release.CVEs...),
		ReleaseDate: release.PublishedAt.UTC().Format(time.RFC3339),
		Source:      EdgeSource, State: model.UpdateStateOffered,
		ExpectedRestart: false, Applicability: "applicable",
	}
}

// ValidateAndEnrichEdgeSnapshot revalidates an agent-supplied app snapshot
// server-side against the curated catalog. Unknown app identities, versions,
// unsupported scope/channel/arch, or stale releases fail closed; no URL from
// the agent is ever trusted or even represented in the update protocol.
func ValidateAndEnrichEdgeSnapshot(snap *model.UpdateSnapshot, cat *Catalog, now time.Time) {
	if snap == nil {
		return
	}
	if cat == nil {
		snap.Status = model.UpdateSourceUnsupported
		snap.Reason = "curated Windows app catalog unavailable"
		snap.Candidates = nil
		return
	}
	if snap.Provider != ProviderWindowsApp && snap.Source != EdgeSource {
		snap.Status = model.UpdateSourceUnsupported
		snap.Reason = "unsupported application update provider"
		snap.Candidates = nil
		return
	}
	snap.Provider = ProviderWindowsApp
	snap.Platform = "windows"
	snap.Source = EdgeSource
	snap.Product = EdgeDisplayName
	if snap.InstalledVersion != "" && !VersionRe.MatchString(strings.TrimSpace(snap.InstalledVersion)) {
		snap.Status = model.UpdateSourceUnsupported
		snap.Reason = "invalid installed Microsoft Edge version"
		snap.Candidates = nil
		return
	}
	snap.InstalledVersion = strings.TrimSpace(snap.InstalledVersion)
	// Non-fresh snapshots (not installed, wrong channel/arch/scope, detection
	// failure) carry a reason and zero candidates; preserve explicitly.
	if snap.Status != model.UpdateSourceFreshComplete && snap.Status != model.UpdateSourceStale {
		snap.Candidates = nil
		return
	}
	if len(snap.Candidates) == 0 {
		if snap.Status == model.UpdateSourceFreshComplete {
			snap.Freshness = "fresh"
		}
		return
	}
	validated := make([]model.UpdateCandidate, 0, len(snap.Candidates))
	status := model.UpdateSourceFreshComplete
	reason := ""
	for _, raw := range snap.Candidates {
		appID, channel, arch, err := ParseUpdateID(raw.UpdateID)
		if err != nil || appID != AppMicrosoftEdge || channel != ChannelStable || arch != ArchX64 {
			status, reason, validated = model.UpdateSourceUnsupported, "app_release_not_allowlisted", nil
			break
		}
		release, ok := cat.FindRelease(appID, channel, arch, raw.TargetVersion)
		if !ok {
			status, reason, validated = model.UpdateSourceUnsupported, "app_release_not_allowlisted", nil
			break
		}
		installed := strings.TrimSpace(raw.InstalledVersion)
		if !VersionRe.MatchString(installed) {
			status, reason, validated = model.UpdateSourceUnsupported, "invalid_installed_version", nil
			break
		}
		if CompareVersions(installed, release.Version) >= 0 {
			// Agent claimed an offered update that is already current/newer.
			continue
		}
		if snap.InstalledVersion == "" {
			snap.InstalledVersion = installed
		}
		cand := EdgeCandidate(installed, release)
		if IsStale(release, now) {
			status = model.UpdateSourceStale
			reason = "curated Microsoft Edge release metadata is stale"
		}
		validated = append(validated, cand)
	}
	if len(validated) == 0 && status == model.UpdateSourceFreshComplete {
		snap.Freshness = "fresh"
		snap.Reason = ""
		snap.Candidates = nil
		return
	}
	snap.Candidates = validated
	snap.Status = status
	if status == model.UpdateSourceStale {
		snap.Freshness = "stale"
		snap.Reason = reason
	} else if status == model.UpdateSourceFreshComplete {
		snap.Freshness = "fresh"
		snap.Reason = ""
	} else {
		snap.Reason = reason
	}
}

func edgeChannelTitle(channel string) string {
	if strings.EqualFold(strings.TrimSpace(channel), ChannelStable) {
		return "Stable"
	}
	return strings.TrimSpace(channel)
}
