package inventory

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/version"
)

const DefaultAPTMetadataMaxAge = 7 * 24 * time.Hour

// APTUpdateCollector performs bounded read-only APT offered-update discovery
// from installed dpkg identity and native apt list/policy data. It never runs
// apt-get update/install/upgrade and never changes repositories, pins or holds.
type APTUpdateCollector struct {
	Exec           func(ctx context.Context, name string, args ...string) ([]byte, error)
	OSRelease      string
	OSReleasePath  string
	ListsDir       string
	Now            func() time.Time
	MaxMetadataAge time.Duration
}

func (c *APTUpdateCollector) Name() string { return "apt_updates" }

func aptExec(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed read-only apt/dpkg query commands with validated arguments; no shell
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C", "LANGUAGE=C", "DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none")
	return cmd.CombinedOutput()
}

func (c *APTUpdateCollector) exec(ctx context.Context, name string, args ...string) ([]byte, error) {
	fn := c.Exec
	if fn == nil {
		fn = aptExec
	}
	return fn(ctx, name, args...)
}

type aptUpgradable struct {
	Package   string
	Base      string
	Arch      string
	Installed string
	Offered   string
	Repo      string
}

type aptPolicyVersion struct {
	Version  string
	Priority int
	Origins  []string
}

type aptPolicy struct {
	Package   string
	Installed string
	Candidate string
	Versions  []aptPolicyVersion
	Phased    bool
}

var (
	aptListLineRe    = regexp.MustCompile(`^(\S+)/(\S+)\s+(\S+)\s+(\S+)(?:\s+\[upgradable from:\s*(.+?)\])?`)
	aptVersionLineRe = regexp.MustCompile(`^\s+(?:\*\*\*\s+)?(\S+)\s+(-?[0-9]+)\s*$`)
)

func parseAPTListUpgradable(text string) ([]aptUpgradable, int) {
	var out []aptUpgradable
	malformed := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "Listing") || strings.HasPrefix(line, "WARNING") {
			continue
		}
		m := aptListLineRe.FindStringSubmatch(line)
		if m == nil {
			if strings.Contains(line, "/") || strings.Contains(line, "[upgradable") {
				malformed++
			}
			continue
		}
		pkgField, repo, offered, arch, installed := m[1], m[2], m[3], m[4], strings.TrimSpace(m[5])
		base, pkgArch := pkgField, ""
		if i := strings.LastIndexByte(base, ':'); i > 0 {
			base, pkgArch = base[:i], base[i+1:]
		}
		if pkgArch != "" && (arch == "" || arch == "all") {
			arch = pkgArch
		}
		if base == "" || arch == "" {
			malformed++
			continue
		}
		out = append(out, aptUpgradable{Package: pkgField, Base: base, Arch: arch, Installed: installed, Offered: offered, Repo: repo})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Base != out[j].Base {
			return out[i].Base < out[j].Base
		}
		return out[i].Arch < out[j].Arch
	})
	return out, malformed
}

func parseAPTCachePolicy(text string) map[string]aptPolicy {
	out := map[string]aptPolicy{}
	var cur *aptPolicy
	curVersion := -1
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			curVersion = -1
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if indent == 0 && strings.HasSuffix(trimmed, ":") {
			if cur != nil {
				out[cur.Package] = *cur
			}
			name := strings.TrimSuffix(trimmed, ":")
			cur = &aptPolicy{Package: name}
			curVersion = -1
			continue
		}
		if cur == nil {
			continue
		}
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "installed:") {
			cur.Installed = strings.TrimSpace(trimmed[len("installed:"):])
			continue
		}
		if strings.HasPrefix(lower, "candidate:") {
			cur.Candidate = strings.TrimSpace(trimmed[len("candidate:"):])
			continue
		}
		if strings.Contains(lower, "phased") {
			cur.Phased = true
			continue
		}
		if strings.HasPrefix(trimmed, "Version table:") {
			continue
		}
		if m := aptVersionLineRe.FindStringSubmatch(line); m != nil {
			v := strings.TrimSpace(m[1])
			if v == "" || v == "***" {
				continue
			}
			var pri int
			for _, ch := range m[2] {
				if ch == '-' {
					pri = -1
					break
				}
				pri = pri*10 + int(ch-'0')
			}
			if strings.Contains(line, "***") {
				pri = 0
			}
			cur.Versions = append(cur.Versions, aptPolicyVersion{Version: v, Priority: pri})
			curVersion = len(cur.Versions) - 1
			continue
		}
		if curVersion >= 0 && curVersion < len(cur.Versions) && indent >= 4 {
			// Origin line: "500 http://archive... noble-updates/main amd64 Packages".
			cur.Versions[curVersion].Origins = append(cur.Versions[curVersion].Origins, trimmed)
		}
	}
	if cur != nil {
		out[cur.Package] = *cur
	}
	return out
}

func lookupPolicy(policies map[string]aptPolicy, pkg, base, arch string) (aptPolicy, bool) {
	for _, key := range []string{pkg, base + ":" + arch, base} {
		if p, ok := policies[key]; ok {
			return p, true
		}
	}
	return aptPolicy{}, false
}

func aptSecurityOrigin(values ...string) bool {
	for _, v := range values {
		l := strings.ToLower(v)
		if strings.Contains(l, "security") {
			return true
		}
	}
	return false
}

func aptPolicyOrigin(p aptPolicy, offered, fallback string) (string, bool) {
	for _, v := range p.Versions {
		if !strings.EqualFold(strings.TrimSpace(v.Version), strings.TrimSpace(offered)) {
			continue
		}
		if len(v.Origins) > 0 {
			return cleanAPTSource(v.Origins[0], fallback), v.Priority > 0 || v.Priority == 0
		}
	}
	return fallback, true
}

func cleanAPTSource(line, fallback string) string {
	fields := strings.Fields(line)
	// apt policy origin lines look like:
	// 500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
	for _, f := range fields {
		l := strings.ToLower(f)
		if strings.Contains(l, "/") && !strings.HasPrefix(l, "http://") && !strings.HasPrefix(l, "https://") && !strings.HasPrefix(l, "file:") {
			if len(f) > 120 {
				return f[:120]
			}
			return f
		}
	}
	for _, f := range fields {
		l := strings.ToLower(f)
		if strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") {
			if len(f) > 200 {
				return f[:200]
			}
			return f
		}
	}
	fallback = strings.TrimSpace(fallback)
	if fallback == "" {
		return "apt"
	}
	if len(fallback) > 120 {
		return fallback[:120]
	}
	return fallback
}

func newestMetadataTime(dir string) time.Time {
	var newest time.Time
	entries, err := os.ReadDir(dir)
	if err != nil {
		return time.Time{}
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	if newest.IsZero() {
		// Some layouts use nested partial/list files; check one level only.
		if subs, err := os.ReadDir(dir); err == nil {
			for _, sub := range subs {
				if !sub.IsDir() {
					continue
				}
				nested, _ := os.ReadDir(filepath.Join(dir, sub.Name()))
				for _, entry := range nested {
					if entry.IsDir() {
						continue
					}
					if info, err := entry.Info(); err == nil && info.ModTime().After(newest) {
						newest = info.ModTime()
					}
				}
			}
		}
	}
	return newest
}

func (c *APTUpdateCollector) readOSRelease() (map[string]string, error) {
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

// CollectUpdateSnapshots returns the APT offered-update snapshot. It is
// read-only, uses one batch apt list command plus bounded apt-cache-policy
// batches (no per-package subprocess spawning), and never invokes apt-get
// update/install or mutates trusted sources.
func (c *APTUpdateCollector) CollectUpdateSnapshots(ctx context.Context) ([]model.UpdateSnapshot, error) {
	nowFn := c.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	maxAge := c.MaxMetadataAge
	if maxAge <= 0 {
		maxAge = DefaultAPTMetadataMaxAge
	}
	fields, err := c.readOSRelease()
	if err != nil {
		return []model.UpdateSnapshot{{
			Provider: "apt", Platform: "debian", Source: "apt", SourceKind: "native",
			Status: model.UpdateSourceUnsupported, Reason: "cannot read OS release: " + err.Error(),
			CollectedAt: now,
		}}, err
	}
	id := strings.ToLower(strings.TrimSpace(fields["ID"]))
	vendor := ""
	switch id {
	case "ubuntu":
		vendor = "Ubuntu"
	case "debian":
		vendor = "Debian"
	default:
		return []model.UpdateSnapshot{{
			Provider: "apt", Platform: "debian", Source: "apt", SourceKind: "native",
			Status:  model.UpdateSourceUnsupported,
			Reason:  "unsupported distribution for APT discovery: " + firstNonEmpty(fields["PRETTY_NAME"], fields["ID"], "unknown"),
			Product: firstNonEmpty(fields["PRETTY_NAME"], fields["ID"]), CollectedAt: now,
		}}, nil
	}
	product := firstNonEmpty(fields["PRETTY_NAME"], vendor)
	build := firstNonEmpty(fields["VERSION_ID"])
	listsDir := strings.TrimSpace(c.ListsDir)
	if listsDir == "" {
		listsDir = "/var/lib/apt/lists"
	}
	metaTime := newestMetadataTime(listsDir)
	if metaTime.IsZero() {
		snaps := []model.UpdateSnapshot{{
			Provider: "apt", Platform: "debian", Source: "apt", SourceKind: "native",
			Status:  model.UpdateSourceUnreachable,
			Reason:  "no APT metadata cache found; perform an explicit trusted metadata refresh before discovery",
			Product: product, Build: build, Architecture: runtimeArch(), CollectedAt: now,
		}}
		return snaps, nil
	}
	status := model.UpdateSourceFreshComplete
	reasons := []string{}
	if now.Sub(metaTime) > maxAge {
		status = model.UpdateSourceStale
		reasons = append(reasons, "APT metadata cache is stale (age "+now.Sub(metaTime).Round(time.Second).String()+")")
	}
	holdsOut, holdErr := c.exec(ctx, "apt-mark", "showhold")
	held := map[string]bool{}
	if holdErr != nil && lockLikeError(holdsOut, holdErr) {
		return []model.UpdateSnapshot{{
			Provider: "apt", Platform: "debian", Source: "apt", SourceKind: "native",
			Status: model.UpdateSourceUnreachable, Reason: "APT lock held during discovery: " + compactErr(holdsOut, holdErr),
			Product: product, Build: build, Architecture: runtimeArch(), CollectedAt: now,
		}}, holdErr
	}
	if holdErr == nil {
		for _, line := range strings.Split(string(holdsOut), "\n") {
			if p := strings.TrimSpace(line); p != "" {
				held[p] = true
				if base := strings.SplitN(p, ":", 2)[0]; base != "" {
					held[base] = true
				}
			}
		}
	}
	listOut, listErr := c.exec(ctx, "apt", "list", "--upgradable")
	if listErr != nil {
		if ctx.Err() != nil {
			return []model.UpdateSnapshot{{
				Provider: "apt", Platform: "debian", Source: "apt", SourceKind: "native",
				Status: model.UpdateSourceUnreachable, Reason: "APT update listing timed out/canceled: " + ctx.Err().Error(),
				Product: product, Build: build, Architecture: runtimeArch(), CollectedAt: now,
			}}, ctx.Err()
		}
		if lockLikeError(listOut, listErr) {
			return []model.UpdateSnapshot{{
				Provider: "apt", Platform: "debian", Source: "apt", SourceKind: "native",
				Status: model.UpdateSourceUnreachable, Reason: "APT lock held during discovery: " + compactErr(listOut, listErr),
				Product: product, Build: build, Architecture: runtimeArch(), CollectedAt: now,
			}}, listErr
		}
		// Partial output plus error is partial; no usable output is unavailable.
		upgradable, malformed := parseAPTListUpgradable(string(listOut))
		if len(upgradable) > 0 {
			status = model.UpdateSourcePartial
			reasons = append(reasons, "apt list returned partial output: "+compactErr(listOut, listErr))
		} else {
			return []model.UpdateSnapshot{{
				Provider: "apt", Platform: "debian", Source: "apt", SourceKind: "native",
				Status: model.UpdateSourceUnreachable, Reason: "APT source unavailable: " + compactErr(listOut, listErr),
				Product: product, Build: build, Architecture: runtimeArch(), CollectedAt: now,
			}}, listErr
		}
		_ = malformed
	}
	upgradable, malformed := parseAPTListUpgradable(string(listOut))
	if malformed > 0 {
		if status == model.UpdateSourceFreshComplete {
			status = model.UpdateSourcePartial
		}
		reasons = append(reasons, "malformed apt list lines: "+itoa(malformed))
	}
	// Batch policy queries only for packages that can be offered (upgradable or
	// held); bounded chunks keep argv/output bounded without per-package calls.
	names := make([]string, 0, len(upgradable)+len(held))
	seenName := map[string]bool{}
	for _, u := range upgradable {
		if !seenName[u.Package] {
			seenName[u.Package] = true
			names = append(names, u.Package)
		}
	}
	var heldOnly []string
	for h := range held {
		if !seenName[h] && !strings.Contains(h, ":") {
			heldOnly = append(heldOnly, h)
		}
	}
	sort.Strings(heldOnly)
	names = append(names, heldOnly...)
	policies := map[string]aptPolicy{}
	for start := 0; start < len(names); start += 200 {
		end := start + 200
		if end > len(names) {
			end = len(names)
		}
		if end-start > 500 {
			end = start + 500
		}
		args := append([]string{"policy"}, names[start:end]...)
		polOut, polErr := c.exec(ctx, "apt-cache", args...)
		if ctx.Err() != nil {
			return []model.UpdateSnapshot{{
				Provider: "apt", Platform: "debian", Source: "apt", SourceKind: "native",
				Status: model.UpdateSourceUnreachable, Reason: "APT policy query timed out/canceled: " + ctx.Err().Error(),
				Product: product, Build: build, Architecture: runtimeArch(), CollectedAt: now,
			}}, ctx.Err()
		}
		if polErr != nil && lockLikeError(polOut, polErr) {
			return []model.UpdateSnapshot{{
				Provider: "apt", Platform: "debian", Source: "apt", SourceKind: "native",
				Status: model.UpdateSourceUnreachable, Reason: "APT lock held during policy query: " + compactErr(polOut, polErr),
				Product: product, Build: build, Architecture: runtimeArch(), CollectedAt: now,
			}}, polErr
		}
		if polErr != nil {
			if status == model.UpdateSourceFreshComplete {
				status = model.UpdateSourcePartial
			}
			reasons = append(reasons, "apt-cache policy partial/failed: "+compactErr(polOut, polErr))
		}
		for k, p := range parseAPTCachePolicy(string(polOut)) {
			policies[k] = p
		}
	}
	// Build normalized candidates with native Debian version semantics.
	heldNames := map[string]bool{}
	for k := range held {
		heldNames[k] = true
	}
	candidates := make([]model.UpdateCandidate, 0, len(upgradable))
	seenCand := map[string]bool{}
	addCandidate := func(u aptUpgradable, pol aptPolicy, hasPol bool) {
		installed := strings.TrimSpace(u.Installed)
		offered := strings.TrimSpace(u.Offered)
		repo := strings.TrimSpace(u.Repo)
		origin := repo
		eligibility := "eligible"
		state := model.UpdateStateOffered
		if hasPol {
			if strings.EqualFold(strings.TrimSpace(pol.Installed), "(none)") || strings.TrimSpace(pol.Installed) == "" {
				if installed == "" {
					return
				}
			} else {
				installed = strings.TrimSpace(pol.Installed)
			}
			cand := strings.TrimSpace(pol.Candidate)
			if cand != "" && !strings.EqualFold(cand, "(none)") {
				if offered != "" && cand != offered {
					state = model.UpdateStateExcluded
					eligibility = "candidate_mismatch"
					if status == model.UpdateSourceFreshComplete {
						status = model.UpdateSourcePartial
					}
					reasons = append(reasons, "apt list/policy candidate mismatch for "+u.Base+":"+u.Arch)
				}
				offered = cand
			} else if offered == "" {
				return
			} else {
				state = model.UpdateStateExcluded
				eligibility = "pinned_or_excluded"
			}
			if o, ok := aptPolicyOrigin(pol, offered, repo); ok && o != "" {
				origin = o
			}
			if pol.Phased {
				state = model.UpdateStateExcluded
				eligibility = "phased"
			}
		}
		if strings.EqualFold(strings.TrimSpace(pol.Candidate), "(none)") && offered == "" {
			return
		}
		if heldNames[u.Base] || heldNames[u.Package] || heldNames[u.Base+":"+u.Arch] {
			state = model.UpdateStateExcluded
			eligibility = "held"
		}
		if installed == "" || offered == "" {
			return
		}
		cmp, verr := version.Compare("Debian", offered, installed)
		if verr != nil || cmp <= 0 {
			// Installed equal/newer than offered: not an update. Debian epoch and
			// revision semantics are handled by version.Compare, never string order.
			return
		}
		// Debian packages with a policy candidate lower than installed are also
		// ignored by the native comparison above.
		classes := []string{"Updates"}
		if aptSecurityOrigin(origin, repo, u.Repo) {
			classes = []string{"Security Updates"}
		}
		title := "Upgrade " + u.Base + " (" + u.Arch + ") from " + installed + " to " + offered
		key := u.Base + "|" + u.Arch + "|" + offered
		if seenCand[key] {
			return
		}
		seenCand[key] = true
		candidates = append(candidates, model.UpdateCandidate{
			UpdateID: u.Base, Revision: offered, PackageName: u.Base, Architecture: u.Arch,
			TargetVersion: offered, OfferedVersion: offered, InstalledVersion: installed,
			Title: title, Vendor: vendor, Classifications: classes, Severity: "unknown",
			Source: origin, State: state, Applicability: eligibility,
			ExpectedRestart: false,
		})
	}
	for _, u := range upgradable {
		pol, ok := lookupPolicy(policies, u.Package, u.Base, u.Arch)
		addCandidate(u, pol, ok)
	}
	// Held packages absent from apt list may still have a policy candidate; they
	// are preserved as excluded (non-deployable) evidence if a newer version exists.
	for _, name := range heldOnly {
		pol, ok := lookupPolicy(policies, name, name, "")
		if !ok {
			continue
		}
		cand := strings.TrimSpace(pol.Candidate)
		if cand == "" || strings.EqualFold(cand, "(none)") {
			continue
		}
		addCandidate(aptUpgradable{Base: name, Arch: "all", Installed: pol.Installed, Offered: cand, Repo: "apt-policy"}, pol, true)
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].PackageName != candidates[j].PackageName {
			return candidates[i].PackageName < candidates[j].PackageName
		}
		if candidates[i].Architecture != candidates[j].Architecture {
			return candidates[i].Architecture < candidates[j].Architecture
		}
		return candidates[i].TargetVersion < candidates[j].TargetVersion
	})
	reason := strings.Join(reasons, "; ")
	snapshot := model.UpdateSnapshot{
		Provider: "apt", Platform: "debian", Source: "apt", SourceKind: "native",
		Status: status, Reason: reason, Freshness: map[string]string{
			model.UpdateSourceFreshComplete: "fresh", model.UpdateSourceStale: "stale", model.UpdateSourcePartial: "partial", model.UpdateSourceUnreachable: "unavailable",
		}[status],
		Product: product, Build: build, Architecture: runtimeArch(),
		CollectedAt: now, MetadataTime: &metaTime, Candidates: candidates,
	}
	return []model.UpdateSnapshot{snapshot}, nil
}

func runtimeArch() string {
	// runtime.GOARCH is the scanner architecture; update candidates retain their
	// own per-package architecture from apt list/policy.
	return runtime.GOARCH
}

func lockLikeError(out []byte, err error) bool {
	text := strings.ToLower(string(out) + " " + errorString(err))
	return strings.Contains(text, "could not get lock") || strings.Contains(text, "unable to acquire") ||
		strings.Contains(text, "is another process using it") || strings.Contains(text, "lock-frontend")
}

func compactErr(out []byte, err error) string {
	text := strings.TrimSpace(string(out))
	if text == "" {
		text = strings.TrimSpace(errorString(err))
	}
	if i := strings.IndexByte(text, '\n'); i >= 0 {
		text = text[:i]
	}
	if len(text) > 200 {
		text = text[:200]
	}
	return text
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
