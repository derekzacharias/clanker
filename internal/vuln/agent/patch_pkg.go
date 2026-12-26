package agent

import (
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
)

const minPatchDiskFreeBytes uint64 = 256 << 20

var (
	aptLineRe     = regexp.MustCompile(`^(Inst|Remv|Purg|Conf)\s+(\S+)(?:\s+\[([^\]]*)\])?(?:\s+\(([^)]*)\))?`)
	dnfVerbRe     = regexp.MustCompile(`(?i)^(installing|install|upgrading|upgrade|downgrading|downgrade|removing|remove|erasing|erase|reinstalling|reinstall|obsoleting|replaced)\s+(.+)$`)
	dnfPkgRe      = regexp.MustCompile(`(?i)^([A-Za-z0-9._+@-]+)\.(x86_64|aarch64|noarch|i686|ppc64le|s390x|arm64|amd64)\s+(\S+)`)
	dnfSpacePkgRe = regexp.MustCompile(`(?i)^([A-Za-z0-9._+@-]+)\s+(x86_64|aarch64|noarch|i686|ppc64le|s390x|arm64|amd64)\s+(\S+)`)
)

type aptSimulation struct {
	target       *aptSimulationLine
	changes      []string
	otherChanges []string
}

type aptSimulationLine struct {
	verb    string
	pkg     string
	arch    string
	oldVers string
	newVers string
}

func splitDebianPkgArch(pkg string) (base, arch string) {
	if i := strings.LastIndexByte(pkg, ':'); i > 0 {
		return pkg[:i], pkg[i+1:]
	}
	return pkg, ""
}

func parseAptSimulation(output, targetPkg, targetVers string) (aptSimulation, error) {
	baseTarget, targetArch := splitDebianPkgArch(targetPkg)
	res := aptSimulation{}
	var targetLines []aptSimulationLine
	for _, raw := range strings.Split(output, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		m := aptLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		verb, pkg, oldVers, paren := m[1], m[2], strings.TrimSpace(m[3]), strings.TrimSpace(m[4])
		base, arch := splitDebianPkgArch(pkg)
		newVers := ""
		if paren != "" {
			// apt prints "<version> <repo> [<arch>]" inside parentheses.
			fields := strings.Fields(paren)
			if len(fields) > 0 {
				newVers = fields[0]
			}
			if arch == "" {
				if open := strings.LastIndex(paren, "["); open >= 0 && strings.HasSuffix(paren, "]") {
					arch = strings.TrimSpace(paren[open+1 : len(paren)-1])
				}
			}
		}
		entry := aptSimulationLine{verb: verb, pkg: base, arch: arch, oldVers: oldVers, newVers: newVers}
		if strings.EqualFold(base, baseTarget) {
			if verb == "Inst" {
				targetLines = append(targetLines, entry)
			}
			// Conf lines describe the target's post-install configuration and
			// are part of the approved target change.
			continue
		}
		switch verb {
		case "Remv", "Purg":
			res.changes = append(res.changes, fmt.Sprintf("%s %s", verb, pkg))
		case "Inst", "Conf":
			desc := fmt.Sprintf("%s %s", verb, pkg)
			if oldVers != "" && newVers != "" {
				desc += " " + oldVers + " -> " + newVers
			} else if newVers != "" {
				desc += " " + newVers
			}
			res.changes = append(res.changes, desc)
			res.otherChanges = append(res.otherChanges, pkg)
		}
	}
	if len(targetLines) == 0 {
		return res, fmt.Errorf("configured vendor repositories do not offer %s=%s", targetPkg, targetVers)
	}
	if len(targetLines) > 1 {
		return res, fmt.Errorf("apt simulation returned multiple entries for %s; refusing an ambiguous transaction", targetPkg)
	}
	line := targetLines[0]
	res.target = &line
	if line.verb != "Inst" {
		return res, fmt.Errorf("apt simulation did not schedule an install of %s (got %s)", targetPkg, line.verb)
	}
	if targetArch != "" && line.arch != "" && !strings.EqualFold(targetArch, line.arch) {
		return res, fmt.Errorf("apt simulation selected architecture %s for %s, expected %s", line.arch, baseTarget, targetArch)
	}
	if line.newVers != targetVers {
		return res, fmt.Errorf("apt simulation selected version %q for %s, expected exact approved target %q", line.newVers, baseTarget, targetVers)
	}
	return res, nil
}

func rejectUnsafeAptChanges(sim aptSimulation) error {
	removed := false
	for _, c := range sim.changes {
		if strings.HasPrefix(c, "Remv ") || strings.HasPrefix(c, "Purg ") {
			removed = true
		}
	}
	if removed {
		return fmt.Errorf("apt dry run would remove packages; refusing an unattended change")
	}
	if len(sim.changes) > 0 {
		return fmt.Errorf("apt dry run changes packages outside the approved scope: %s", strings.Join(sim.changes, ", "))
	}
	return nil
}

type dnfSimulation struct {
	targetSeen bool
	changes    []string
}

func parseDNFSimulation(output, stderr, pkg, target string, rollback bool) (dnfSimulation, error) {
	combined := output + "\n" + stderr
	lower := strings.ToLower(combined)
	if strings.Contains(lower, "no match for argument") || strings.Contains(lower, "no packages marked for upgrade") ||
		strings.Contains(lower, "nothing to do") || strings.Contains(lower, "all matches were filtered out") {
		return dnfSimulation{}, fmt.Errorf("configured vendor repositories do not offer %s-%s", pkg, target)
	}
	if strings.Contains(lower, "excluded") || strings.Contains(lower, "versionlock") || strings.Contains(lower, "version lock") || strings.Contains(lower, "held") {
		return dnfSimulation{}, fmt.Errorf("package %s is held, excluded or version-locked; refusing the transaction", pkg)
	}
	if strings.Contains(lower, "gpg") || strings.Contains(lower, "signature") || strings.Contains(lower, "not signed") ||
		strings.Contains(lower, "public key") {
		return dnfSimulation{}, fmt.Errorf("dnf repository signature or trust verification failed; refusing the transaction")
	}
	if strings.Contains(lower, "could not resolve") || strings.Contains(lower, "failed to download metadata") ||
		strings.Contains(lower, "cannot prepare internal mirrorlist") || strings.Contains(lower, "error:") {
		return dnfSimulation{}, fmt.Errorf("dnf dry run failed: %s", firstNonEmptyLine(stderr, output))
	}
	identity := pkg + "-" + target
	identityWithArch := identity
	res := dnfSimulation{}
	for _, raw := range strings.Split(combined, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.Contains(strings.ToLower(line), "remov") || strings.Contains(strings.ToLower(line), "erase") {
			return res, fmt.Errorf("dnf dry run would remove packages; refusing an unattended change (%s)", line)
		}
		if !rollback && strings.Contains(strings.ToLower(line), "downgrad") {
			return res, fmt.Errorf("dnf dry run would downgrade packages outside approved scope (%s)", line)
		}
		if m := dnfPkgRe.FindStringSubmatch(line); m != nil {
			pkgName, arch, vers := m[1], m[2], m[3]
			if strings.EqualFold(pkgName, pkg) && strings.HasPrefix(vers, target) {
				res.targetSeen = true
				continue
			}
			res.changes = append(res.changes, fmt.Sprintf("%s.%s %s", pkgName, arch, vers))
			continue
		}
		// DNF transaction tables print package, architecture and version as
		// space-separated columns (e.g. "gzip x86_64 1.12-2.el9_8 baseos 156 k").
		if m := dnfSpacePkgRe.FindStringSubmatch(line); m != nil {
			pkgName, arch, vers := m[1], m[2], m[3]
			if strings.EqualFold(pkgName, pkg) && strings.HasPrefix(vers, target) {
				res.targetSeen = true
				continue
			}
			// Ignore header/other lines that happen to look like package rows
			// unless they carry a version-like token; real changes are caught.
			res.changes = append(res.changes, fmt.Sprintf("%s.%s %s", pkgName, arch, vers))
			continue
		}
		if m := dnfVerbRe.FindStringSubmatch(line); m != nil {
			verb, rest := strings.ToLower(m[1]), strings.TrimSpace(m[2])
			spec := strings.Fields(rest)[0]
			if spec == "" || (len(spec) <= 2 && spec[0] >= '0' && spec[0] <= '9') {
				continue
			}
			if strings.Contains(spec, identity) || spec == identity || strings.Contains(spec, identityWithArch) {
				if verb == "upgrade" || verb == "upgrading" || verb == "install" || verb == "installing" ||
					(rollback && (verb == "downgrade" || verb == "downgrading")) {
					res.targetSeen = true
					continue
				}
			}
			if strings.EqualFold(spec, "package") || strings.EqualFold(spec, "packages") {
				continue
			}
			res.changes = append(res.changes, verb+" "+spec)
		}
	}
	if !res.targetSeen {
		if !strings.Contains(combined, identity) {
			return res, fmt.Errorf("configured vendor repositories do not offer %s", identity)
		}
		return res, fmt.Errorf("dnf dry run did not schedule an upgrade of %s", identity)
	}
	if len(res.changes) > 0 {
		return res, fmt.Errorf("dnf dry run changes packages outside the approved scope: %s", strings.Join(res.changes, ", "))
	}
	return res, nil
}

func firstNonEmptyLine(values ...string) string {
	for _, v := range values {
		for _, line := range strings.Split(v, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				return line
			}
		}
	}
	return "unknown package-manager error"
}

func looksUnhealthyStatus(status string) bool {
	lower := strings.ToLower(strings.TrimSpace(status))
	if lower == "" || strings.Contains(lower, "install ok installed") {
		return false
	}
	for _, marker := range []string{"half-", "unpacked", "config-files", "not-installed", "triggers", "reinstreq", "broken"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func truncateText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

func recordCommandResult(res *patchwire.Result, phase string, cmd Command, out, errb string, err error) {
	command := cmd.Name
	if len(cmd.Args) > 0 {
		command += " " + strings.Join(cmd.Args, " ")
	}
	item := patchwire.CommandResult{
		Phase: phase, Command: command, OK: err == nil,
		Output: truncateText(strings.TrimSpace(out+"\n"+errb), 800),
	}
	if err != nil {
		item.Error = truncateText(err.Error(), 300)
	}
	res.Commands = append(res.Commands, item)
}

func parseAptCandidate(out string) string {
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if len(line) >= len("Candidate:") && strings.EqualFold(line[:len("Candidate:")], "Candidate:") {
			return strings.TrimSpace(line[len("Candidate:"):])
		}
	}
	return ""
}

func rpmConfigExcludes(pkg string) (bool, string) {
	base := pkg
	if i := strings.IndexAny(base, "-."); i > 0 {
		// Keep the full name; RPM package names commonly contain hyphens, so
		// compare exact tokens instead of truncating.
		base = pkg
	}
	for _, path := range []string{"/etc/dnf/dnf.conf", "/etc/yum.conf", "/etc/dnf/plugins/versionlock.list"} {
		blob, err := os.ReadFile(path) // #nosec G304 -- fixed native package-manager configuration paths
		if err != nil {
			continue
		}
		for _, raw := range strings.Split(string(blob), "\n") {
			line := strings.TrimSpace(raw)
			if strings.HasPrefix(line, "#") || line == "" {
				continue
			}
			lower := strings.ToLower(line)
			if strings.HasPrefix(lower, "exclude=") {
				for _, token := range strings.Fields(strings.TrimSpace(line[len("exclude="):])) {
					if token == base || strings.HasPrefix(token, base+"-") || strings.HasPrefix(base, token+"-") {
						return true, path + " exclude"
					}
				}
			}
			if strings.Contains(path, "versionlock") && (line == base || strings.HasPrefix(line, base+"-") || strings.Contains(line, base+"-")) {
				return true, path + " versionlock"
			}
		}
	}
	return false, ""
}
