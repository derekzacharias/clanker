package inventory

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/version"
)

const DefaultDNFMetadataMaxAge = 7 * 24 * time.Hour

// DNFUpdateCollector performs bounded read-only Rocky/RHEL DNF offered-update
// discovery using native rpm installed identity, cached dnf check-update
// semantics and optional updateinfo/module metadata. It never adds repos,
// disables GPG checks, refreshes metadata implicitly, changes module streams
// or installs/removes packages.
type DNFUpdateCollector struct {
	Exec           func(ctx context.Context, name string, args ...string) ([]byte, error)
	OSRelease      string
	OSReleasePath  string
	CacheDir       string
	ConfigFiles    []string
	ModuleDir      string
	Now            func() time.Time
	MaxMetadataAge time.Duration
}

func (c *DNFUpdateCollector) Name() string { return "dnf_updates" }

func dnfExec(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed read-only rpm/dnf query commands with validated arguments; no shell
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C", "LANGUAGE=C", "LC_ALL=C")
	out, err := cmd.CombinedOutput()
	return out, err
}

func (c *DNFUpdateCollector) exec(ctx context.Context, name string, args ...string) ([]byte, error) {
	fn := c.Exec
	if fn == nil {
		fn = dnfExec
	}
	return fn(ctx, name, args...)
}

type rpmInstalled struct {
	Name, Arch, EVR, Vendor string
}

type dnfCandidate struct {
	Package string
	Arch    string
	Offered string
	Repo    string
}

type dnfAdvisory struct {
	Advisory     string
	Severity     string
	Type         string
	PackageToken string
	CVEs         []string
}

var (
	dnfCheckLineRe = regexp.MustCompile(`^(\S+?)\.(x86_64|aarch64|noarch|i686|ppc64le|s390x|arm64)\s+(\S+)\s+(\S+)`)
	dnfAdvisoryRe  = regexp.MustCompile(`^((?:RHSA|RHBA|RHEA|CESA|ALSA|ELSA|MFSA)-\S+)\s+(\S+)\s+(\S+)`)
	dnfRPMFields   = 6
)

func normalizeRPMEVR(epoch, ver, rel string) string {
	epoch = strings.TrimSpace(epoch)
	ver = strings.TrimSpace(ver)
	rel = strings.TrimSpace(rel)
	if epoch == "" || epoch == "0" || strings.EqualFold(epoch, "(none)") {
		return ver + "-" + rel
	}
	return epoch + ":" + ver + "-" + rel
}

func parseRPMInstalledQ(text string) (map[string][]rpmInstalled, int) {
	out := map[string][]rpmInstalled{}
	malformed := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < dnfRPMFields {
			// Allow whitespace-separated fixture rows as well.
			fields = strings.Fields(line)
		}
		if len(fields) < 5 {
			malformed++
			continue
		}
		name, epoch, ver, rel, arch := fields[0], fields[1], fields[2], fields[3], fields[4]
		vendor := ""
		if len(fields) >= 6 {
			vendor = fields[5]
		}
		if name == "" || arch == "" || ver == "" || rel == "" {
			malformed++
			continue
		}
		key := strings.ToLower(name + "|" + arch)
		out[key] = append(out[key], rpmInstalled{Name: name, Arch: arch, EVR: normalizeRPMEVR(epoch, ver, rel), Vendor: vendor})
	}
	return out, malformed
}

func bestInstalledVersion(list []rpmInstalled) (rpmInstalled, bool) {
	if len(list) == 0 {
		return rpmInstalled{}, false
	}
	best := list[0]
	for _, item := range list[1:] {
		if cmp, err := version.Compare("Rocky Linux", item.EVR, best.EVR); err == nil && cmp > 0 {
			best = item
		}
	}
	return best, true
}

func parseDNFCheckUpdate(text string) ([]dnfCandidate, int) {
	var out []dnfCandidate
	malformed := 0
	skipSections := false
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "obsoleting packages") || strings.HasPrefix(lower, "last metadata expiration") ||
			strings.HasPrefix(lower, "updating subscription") || strings.HasPrefix(lower, "metadata cache") ||
			strings.HasPrefix(lower, "loading") || strings.HasPrefix(lower, "waiting for") || strings.HasPrefix(lower, "warning:") || strings.HasPrefix(lower, "security:") || strings.HasPrefix(lower, "bugfix:") || strings.HasPrefix(lower, "enhancement:") {
			skipSections = strings.HasPrefix(lower, "obsoleting packages")
			continue
		}
		if skipSections {
			// Obsoleting package sections may indent; only parse non-indented normal rows.
			if strings.HasPrefix(raw, " ") || strings.HasPrefix(raw, "\t") {
				continue
			}
			skipSections = false
		}
		m := dnfCheckLineRe.FindStringSubmatch(line)
		if m == nil {
			malformed++
			continue
		}
		out = append(out, dnfCandidate{Package: m[1], Arch: m[2], Offered: m[3], Repo: m[4]})
	}
	return out, malformed
}

func parseDNFAdvisories(text string) []dnfAdvisory {
	var out []dnfAdvisory
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(strings.ToLower(line), "last metadata") || strings.HasPrefix(strings.ToLower(line), "updating subscription") {
			continue
		}
		m := dnfAdvisoryRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		adv := dnfAdvisory{Advisory: m[1], Severity: m[2], Type: m[2], PackageToken: m[3]}
		for _, cve := range regexp.MustCompile(`CVE-[0-9]{4}-[0-9]{4,}`).FindAllString(strings.ToUpper(line), -1) {
			adv.CVEs = append(adv.CVEs, cve)
		}
		out = append(out, adv)
	}
	return out
}

func dnfCacheNewest(dir string) time.Time {
	var newest time.Time
	if _, err := os.ReadDir(dir); err != nil {
		return newest
	}
	count := 0
	var walk func(path string, depth int)
	walk = func(path string, depth int) {
		if depth > 3 || count > 20000 {
			return
		}
		subs, err := os.ReadDir(path)
		if err != nil {
			return
		}
		for _, entry := range subs {
			count++
			full := filepath.Join(path, entry.Name())
			if entry.IsDir() {
				walk(full, depth+1)
				continue
			}
			if info, err := entry.Info(); err == nil && info.ModTime().After(newest) {
				newest = info.ModTime()
			}
		}
	}
	walk(dir, 0)
	return newest
}

func dnfPackageMatchesPattern(pkg, pattern string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return false
	}
	if pattern == pkg {
		return true
	}
	if ok, err := filepath.Match(strings.ToLower(pattern), strings.ToLower(pkg)); err == nil && ok {
		return true
	}
	return false
}

func dnfExcludedByConfig(pkg string, files []string) (bool, string) {
	for _, path := range files {
		blob, err := os.ReadFile(path) // #nosec G304 -- fixed package-manager configuration or explicit test path
		if err != nil {
			continue
		}
		isVersionLock := strings.Contains(strings.ToLower(filepath.Base(path)), "versionlock")
		for _, raw := range strings.Split(string(blob), "\n") {
			line := strings.TrimSpace(raw)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if isVersionLock {
				token := strings.Fields(line)[0]
				if dnfPackageMatchesPattern(pkg, token) || strings.HasPrefix(token, pkg+"-") {
					return true, "versionlock"
				}
				continue
			}
			lower := strings.ToLower(line)
			for _, prefix := range []string{"exclude=", "excludepkgs="} {
				if strings.HasPrefix(lower, prefix) {
					value := strings.TrimSpace(line[len(prefix):])
					for _, tok := range strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' }) {
						if dnfPackageMatchesPattern(pkg, tok) {
							return true, "exclude"
						}
					}
				}
			}
		}
	}
	return false, ""
}

// dnfModuleState records disable/held module status from module files/listing.
type dnfModuleState struct {
	stream string
	state  string
}

func dnfReadModuleFiles(dir string) map[string]dnfModuleState {
	out := map[string]dnfModuleState{}
	if strings.TrimSpace(dir) == "" {
		return out
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".module") {
			continue
		}
		blob, err := os.ReadFile(filepath.Join(dir, entry.Name())) // #nosec G304 -- fixed module config dir
		if err != nil {
			continue
		}
		module := strings.TrimSuffix(entry.Name(), ".module")
		var stream, state string
		for _, raw := range strings.Split(string(blob), "\n") {
			line := strings.TrimSpace(raw)
			if strings.HasPrefix(line, "stream=") {
				stream = strings.TrimSpace(strings.TrimPrefix(line, "stream="))
			}
			if strings.HasPrefix(line, "state=") {
				state = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(line, "state=")))
			}
		}
		out[strings.ToLower(module)] = dnfModuleState{stream: stream, state: state}
	}
	return out
}

func parseDNFModuleList(text string) map[string]dnfModuleState {
	out := map[string]dnfModuleState{}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(strings.ToLower(line), "name ") || strings.HasPrefix(strings.ToLower(line), "rhel") || strings.HasPrefix(strings.ToLower(line), "rocky") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.ToLower(fields[0])
		stream := fields[1]
		state := "enabled"
		for _, f := range fields {
			lower := strings.ToLower(f)
			if strings.Contains(lower, "[d]") || strings.Contains(lower, "disabled") {
				state = "disabled"
			}
		}
		out[name] = dnfModuleState{stream: streamsClean(stream), state: state}
	}
	return out
}

func streamsClean(stream string) string {
	return strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(stream, "[e]"), "[d]"))
}

func dnfErrorClass(out []byte, err error) string {
	text := strings.ToLower(string(out) + " " + errorString(err))
	switch {
	case strings.Contains(text, "not registered"), strings.Contains(text, "subscription"), strings.Contains(text, "entitlement"):
		return "subscription"
	case strings.Contains(text, "gpg"), strings.Contains(text, "signature"), strings.Contains(text, "repomd.xml"):
		return "signature"
	case strings.Contains(text, "could not get lock"), strings.Contains(text, "waiting for process"), strings.Contains(text, "is locked"), strings.Contains(text, "another process"):
		return "lock"
	case strings.Contains(text, "no such command"), strings.Contains(text, "unknown command"), strings.Contains(text, "unrecognized"):
		return "variant"
	case strings.Contains(text, "no enabled repositories"), strings.Contains(text, "cache-only enabled but no cache"), strings.Contains(text, "failed to download metadata"), strings.Contains(text, "cannot prepare internal mirrorlist"), strings.Contains(text, "could not resolve"):
		return "source"
	default:
		return "error"
	}
}

func dnfExit100(err error) bool {
	if err == nil {
		return false
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 100 {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "exit status 100")
}

func dnfSeverity(raw string) string {
	l := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(l, "critical"):
		return "critical"
	case strings.Contains(l, "important"), strings.Contains(l, "high"):
		return "high"
	case strings.Contains(l, "moderate"), strings.Contains(l, "medium"):
		return "medium"
	case strings.Contains(l, "low"):
		return "low"
	default:
		return "unknown"
	}
}

func dnfSecurityAdvisory(adv dnfAdvisory) bool {
	l := strings.ToLower(adv.Type + " " + adv.Severity)
	return strings.Contains(l, "security") || strings.Contains(l, "sec.") || strings.Contains(l, "rhsa") ||
		strings.Contains(l, "critical") || strings.Contains(l, "important") || strings.Contains(l, "moderate") || strings.Contains(l, "low")
}

func (c *DNFUpdateCollector) readOSRelease() (map[string]string, error) {
	if strings.TrimSpace(c.OSRelease) != "" {
		return ParseOSReleaseFields(strings.NewReader(c.OSRelease))
	}
	path := strings.TrimSpace(c.OSReleasePath)
	if path == "" {
		path = "/etc/os-release"
	}
	f, err := os.Open(path) // #nosec G304 -- fixed OS release path or explicit test path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseOSReleaseFields(f)
}

// CollectUpdateSnapshots discovers DNF offered updates for Rocky/RHEL-family
// hosts using cached metadata only. It never refreshes or mutates repositories.
func (c *DNFUpdateCollector) CollectUpdateSnapshots(ctx context.Context) ([]model.UpdateSnapshot, error) {
	nowFn := c.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	maxAge := c.MaxMetadataAge
	if maxAge <= 0 {
		maxAge = DefaultDNFMetadataMaxAge
	}
	fields, err := c.readOSRelease()
	if err != nil {
		return []model.UpdateSnapshot{{
			Provider: "dnf", Platform: "rhel", Source: "dnf", SourceKind: "native",
			Status: model.UpdateSourceUnsupported, Reason: "cannot read OS release: " + err.Error(), CollectedAt: now,
		}}, err
	}
	id := strings.ToLower(strings.TrimSpace(fields["ID"]))
	vendor := ""
	switch id {
	case "rocky":
		vendor = "Rocky Linux"
	case "rhel":
		vendor = "Red Hat"
	case "almalinux", "ol":
		vendor = firstNonEmpty(fields["PRETTY_NAME"], id)
	case "centos":
		vendor = "CentOS"
	case "fedora":
		return []model.UpdateSnapshot{{
			Provider: "dnf", Platform: "rhel", Source: "dnf", SourceKind: "native",
			Status: model.UpdateSourceUnsupported, Reason: "unsupported DNF variant/distribution: Fedora is outside Rocky/RHEL 9 discovery scope",
			Product: firstNonEmpty(fields["PRETTY_NAME"], id), CollectedAt: now,
		}}, nil
	default:
		return []model.UpdateSnapshot{{
			Provider: "dnf", Platform: "rhel", Source: "dnf", SourceKind: "native",
			Status: model.UpdateSourceUnsupported, Reason: "unsupported distribution for DNF discovery: " + firstNonEmpty(fields["PRETTY_NAME"], fields["ID"], "unknown"),
			Product: firstNonEmpty(fields["PRETTY_NAME"], fields["ID"]), CollectedAt: now,
		}}, nil
	}
	product := firstNonEmpty(fields["PRETTY_NAME"], vendor)
	build := firstNonEmpty(fields["VERSION_ID"])
	cacheDir := strings.TrimSpace(c.CacheDir)
	if cacheDir == "" {
		cacheDir = "/var/cache/dnf"
	}
	metaTime := dnfCacheNewest(cacheDir)
	if metaTime.IsZero() {
		return []model.UpdateSnapshot{{
			Provider: "dnf", Platform: "rhel", Source: "dnf", SourceKind: "native",
			Status:  model.UpdateSourceUnreachable,
			Reason:  "no DNF metadata cache found; perform an explicit trusted metadata refresh before discovery",
			Product: product, Build: build, Architecture: runtimeArch(), CollectedAt: now,
		}}, nil
	}
	status := model.UpdateSourceFreshComplete
	var reasons []string
	if now.Sub(metaTime) > maxAge {
		status = model.UpdateSourceStale
		reasons = append(reasons, "DNF metadata cache is stale (age "+now.Sub(metaTime).Round(time.Second).String()+")")
	}
	rpmOut, rpmErr := c.exec(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{EPOCHNUM}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{VENDOR}\n")
	if rpmErr != nil {
		if ctx.Err() != nil {
			return []model.UpdateSnapshot{{
				Provider: "dnf", Platform: "rhel", Source: "dnf", SourceKind: "native",
				Status: model.UpdateSourceUnreachable, Reason: "RPM inventory timed out/canceled: " + ctx.Err().Error(),
				Product: product, Build: build, Architecture: runtimeArch(), CollectedAt: now,
			}}, ctx.Err()
		}
		return []model.UpdateSnapshot{{
			Provider: "dnf", Platform: "rhel", Source: "dnf", SourceKind: "native",
			Status: model.UpdateSourceUnreachable, Reason: "RPM inventory unavailable: " + compactErr(rpmOut, rpmErr),
			Product: product, Build: build, Architecture: runtimeArch(), CollectedAt: now,
		}}, rpmErr
	}
	installed, rpmMalformed := parseRPMInstalledQ(string(rpmOut))
	if rpmMalformed > 0 {
		status = model.UpdateSourcePartial
		reasons = append(reasons, "malformed rpm inventory lines: "+itoa(rpmMalformed))
	}
	checkOut, checkErr := c.exec(ctx, "dnf", "-C", "--color=never", "--quiet", "check-update")
	if ctx.Err() != nil {
		return []model.UpdateSnapshot{{
			Provider: "dnf", Platform: "rhel", Source: "dnf", SourceKind: "native",
			Status: model.UpdateSourceUnreachable, Reason: "DNF update discovery timed out/canceled: " + ctx.Err().Error(),
			Product: product, Build: build, Architecture: runtimeArch(), CollectedAt: now,
		}}, ctx.Err()
	}
	checkCode100 := dnfExit100(checkErr)
	if checkErr != nil && !checkCode100 {
		cls := dnfErrorClass(checkOut, checkErr)
		if cls == "subscription" {
			return []model.UpdateSnapshot{{
				Provider: "dnf", Platform: "rhel", Source: "dnf", SourceKind: "native",
				Status: model.UpdateSourceUnsupported, Reason: "subscription/entitlement unavailable: " + compactErr(checkOut, checkErr),
				Product: product, Build: build, Architecture: runtimeArch(), CollectedAt: now,
			}}, checkErr
		}
		if cls == "variant" {
			return []model.UpdateSnapshot{{
				Provider: "dnf", Platform: "rhel", Source: "dnf", SourceKind: "native",
				Status: model.UpdateSourceUnsupported, Reason: "unsupported DNF variant: " + compactErr(checkOut, checkErr),
				Product: product, Build: build, Architecture: runtimeArch(), CollectedAt: now,
			}}, checkErr
		}
		// Partial output plus error is partial; no usable output is unavailable.
		parsed, _ := parseDNFCheckUpdate(string(checkOut))
		if len(parsed) > 0 {
			status = model.UpdateSourcePartial
			reasons = append(reasons, "dnf check-update partial output: "+compactErr(checkOut, checkErr))
		} else {
			reason := "DNF source unavailable: " + compactErr(checkOut, checkErr)
			switch cls {
			case "lock":
				reason = "DNF lock held during discovery: " + compactErr(checkOut, checkErr)
			case "signature":
				reason = "DNF repository signature/trust verification failed: " + compactErr(checkOut, checkErr)
			case "source":
				reason = "DNF repository/source unavailable: " + compactErr(checkOut, checkErr)
			}
			return []model.UpdateSnapshot{{
				Provider: "dnf", Platform: "rhel", Source: "dnf", SourceKind: "native",
				Status: model.UpdateSourceUnreachable, Reason: reason,
				Product: product, Build: build, Architecture: runtimeArch(), CollectedAt: now,
			}}, checkErr
		}
	}
	rawCandidates, malformed := parseDNFCheckUpdate(string(checkOut))
	if malformed > 0 {
		if status == model.UpdateSourceFreshComplete {
			status = model.UpdateSourcePartial
		}
		reasons = append(reasons, "malformed dnf check-update lines: "+itoa(malformed))
	}
	if checkCode100 && len(rawCandidates) == 0 && malformed == 0 {
		// Exit 100 is documented to mean updates are available; empty/invalid
		// output cannot be treated as clean.
		status = model.UpdateSourcePartial
		reasons = append(reasons, "dnf check-update exited 100 without parseable updates")
	}
	if status == model.UpdateSourceFreshComplete && malformed > 0 && len(rawCandidates) == 0 {
		status = model.UpdateSourceUnsupported
		reasons = append(reasons, "unrecognized DNF check-update output variant")
	}
	configFiles := c.ConfigFiles
	if configFiles == nil {
		configFiles = []string{"/etc/dnf/dnf.conf", "/etc/yum.conf", "/etc/dnf/plugins/versionlock.list"}
	}
	moduleDir := strings.TrimSpace(c.ModuleDir)
	if moduleDir == "" {
		moduleDir = "/etc/dnf/modules.d"
	}
	modules := dnfReadModuleFiles(moduleDir)
	if len(modules) > 0 {
		if modOut, modErr := c.exec(ctx, "dnf", "-C", "--color=never", "--quiet", "module", "list", "--installed"); modErr == nil || len(modOut) > 0 {
			for k, v := range parseDNFModuleList(string(modOut)) {
				modules[k] = v
			}
		}
	}
	// Select the highest EVR candidate per package+architecture; multiple repo
	// candidates resolve deterministically (highest Debian-like RPM EVR, then
	// security repository preference, then source name).
	chosen := map[string]dnfCandidate{}
	for _, cand := range rawCandidates {
		key := strings.ToLower(cand.Package + "|" + cand.Arch)
		prev, ok := chosen[key]
		if !ok {
			chosen[key] = cand
			continue
		}
		cmp, verr := version.Compare("Rocky Linux", cand.Offered, prev.Offered)
		if verr == nil && cmp > 0 {
			chosen[key] = cand
		} else if verr == nil && cmp == 0 {
			candSec := strings.Contains(strings.ToLower(cand.Repo), "security")
			prevSec := strings.Contains(strings.ToLower(prev.Repo), "security")
			if (candSec && !prevSec) || (candSec == prevSec && cand.Repo < prev.Repo) {
				chosen[key] = cand
			}
		}
	}
	sorted := make([]dnfCandidate, 0, len(chosen))
	for _, cand := range chosen {
		sorted = append(sorted, cand)
	}
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Package != sorted[j].Package {
			return sorted[i].Package < sorted[j].Package
		}
		return sorted[i].Arch < sorted[j].Arch
	})
	// Optional updateinfo/vendor advisory correlation. Failures are non-fatal:
	// severity remains unknown and no CVE is invented.
	var advisories []dnfAdvisory
	if len(sorted) > 0 {
		if advOut, advErr := c.exec(ctx, "dnf", "-C", "--color=never", "--quiet", "updateinfo", "list", "--updates"); advErr == nil || len(advOut) > 0 {
			advisories = parseDNFAdvisories(string(advOut))
		}
	}
	candidates := make([]model.UpdateCandidate, 0, len(sorted))
	for _, cand := range sorted {
		instList, ok := installed[strings.ToLower(cand.Package+"|"+cand.Arch)]
		if !ok || len(instList) == 0 {
			// Only updates for installed package identities are offered.
			continue
		}
		inst, _ := bestInstalledVersion(instList)
		cmp, verr := version.Compare("Rocky Linux", cand.Offered, inst.EVR)
		if verr != nil || cmp <= 0 {
			// Equal/older installed identity (already current) or malformed EVR.
			continue
		}
		state := model.UpdateStateOffered
		applicability := "eligible"
		if excluded, why := dnfExcludedByConfig(cand.Package, configFiles); excluded {
			state = model.UpdateStateExcluded
			applicability = why
		}
		if mod, isMod := dnfPackageMatchesModule(modules, cand.Package); isMod {
			if mod.state == "disabled" {
				state = model.UpdateStateExcluded
				applicability = "module_disabled:" + mod.stream
			} else if applicability == "eligible" {
				applicability = "modular:" + strings.TrimPrefix(mod.stream, "")
			}
		}
		classes := []string{"Updates"}
		severity := "unknown"
		var cves []string
		for _, adv := range advisories {
			if !dnfAdvisoryMatchesPackage(adv, cand.Package, cand.Offered, cand.Arch) {
				continue
			}
			if dnfSecurityAdvisory(adv) {
				classes = []string{"Security Updates"}
				sev := dnfSeverity(adv.Severity)
				if sev != "unknown" {
					if severity == "unknown" || severityRank(sev) > severityRank(severity) {
						severity = sev
					}
				}
			}
			cves = append(cves, adv.CVEs...)
		}
		vendorName := vendor
		if inst.Vendor != "" {
			vendorName = inst.Vendor
		}
		candidates = append(candidates, model.UpdateCandidate{
			UpdateID: cand.Package, Revision: cand.Offered, PackageName: cand.Package, Architecture: cand.Arch,
			TargetVersion: cand.Offered, OfferedVersion: cand.Offered, InstalledVersion: inst.EVR,
			Title:  "Update " + cand.Package + " (" + cand.Arch + ") from " + inst.EVR + " to " + cand.Offered,
			Vendor: vendorName, Classifications: classes, Severity: severity,
			Source: cand.Repo, State: state, Applicability: applicability, CVEs: uniqueStrings(cves),
		})
	}
	reason := strings.Join(reasons, "; ")
	freshness := map[string]string{
		model.UpdateSourceFreshComplete: "fresh", model.UpdateSourceStale: "stale", model.UpdateSourcePartial: "partial", model.UpdateSourceUnsupported: "unsupported", model.UpdateSourceUnreachable: "unavailable",
	}[status]
	return []model.UpdateSnapshot{{
		Provider: "dnf", Platform: "rhel", Source: "dnf", SourceKind: "native",
		Status: status, Reason: reason, Freshness: freshness,
		Product: product, Build: build, Architecture: runtimeArch(),
		CollectedAt: now, MetadataTime: &metaTime, Candidates: candidates,
	}}, nil
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.ToUpper(strings.TrimSpace(raw))
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func dnfPackageMatchesModule(modules map[string]dnfModuleState, pkg string) (dnfModuleState, bool) {
	pkg = strings.ToLower(pkg)
	if mod, ok := modules[pkg]; ok {
		return mod, true
	}
	bestName := ""
	var best dnfModuleState
	for name, mod := range modules {
		if strings.HasPrefix(pkg, name+"-") && len(name) > len(bestName) {
			bestName, best = name, mod
		}
	}
	return best, bestName != ""
}

func dnfAdvisoryMatchesPackage(adv dnfAdvisory, pkg, evr, arch string) bool {
	tok := strings.ToLower(strings.TrimSpace(adv.PackageToken))
	if tok == "" {
		return false
	}
	base := strings.ToLower(pkg) + "-" + strings.ToLower(evr)
	if strings.HasPrefix(tok, base) {
		return true
	}
	if strings.HasSuffix(tok, "."+strings.ToLower(arch)) && strings.HasPrefix(tok, base) {
		return true
	}
	// Some outputs omit the epoch in the package token; compare without epoch.
	if i := strings.IndexByte(evr, ':'); i >= 0 {
		noEpoch := strings.ToLower(pkg) + "-" + strings.ToLower(evr[i+1:])
		if strings.HasPrefix(tok, noEpoch) {
			return true
		}
	}
	// Advisory package token may be .arch without EVR in older fixtures; only
	// match exact package name plus arch to avoid ambiguous package linking.
	if tok == strings.ToLower(pkg) || tok == strings.ToLower(pkg)+"."+strings.ToLower(arch) {
		return true
	}
	return false
}
