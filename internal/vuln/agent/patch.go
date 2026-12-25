package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/version"
)

// Command is one fixed adapter invocation. No shell is involved; arguments are
// passed to an allow-listed executable and may only contain validated identities.
type Command struct {
	Name string
	Args []string
	Env  []string
}

// CommandRunner executes one fixed command. Tests substitute a fake.
type CommandRunner func(ctx context.Context, cmd Command) (stdout, stderr string, err error)

func execRunner(ctx context.Context, cmd Command) (string, string, error) {
	c := exec.CommandContext(ctx, cmd.Name, cmd.Args...) // #nosec G204 -- fixed platform adapters pass allow-listed executables (apt-get, dnf, rpm, dpkg-query, id, powershell.exe, wusa.exe) and regex-validated package/version/KB identities; no shell interpolation
	if len(cmd.Env) > 0 {
		c.Env = append(os.Environ(), cmd.Env...)
	}
	var out, errb strings.Builder
	c.Stdout = &out
	c.Stderr = &errb
	err := c.Run()
	return out.String(), errb.String(), err
}

var (
	pkgNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+@/-]*$`)
	verRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+@~:/-]*$`)
	kbRe      = regexp.MustCompile(`^KB[0-9]{6,}$`)
)

func validPackage(s string) bool { return pkgNameRe.MatchString(strings.TrimSpace(s)) }
func validVersion(s string) bool { return verRe.MatchString(strings.TrimSpace(s)) }

// PatchOptions controls one adapter invocation. The runner seam exists so each
// platform adapter can be tested independently without changing a host.
type PatchOptions struct {
	Runner CommandRunner
	// Now injects the clock for authorization checks and testability.
	Now func() time.Time
	// ExpectedAgentID binds the agent to the authorization endpoint when known.
	ExpectedAgentID string
	// Capability is the freshly observed endpoint capability. When provided,
	// RunPatchOperation requires it to be ready and compatible immediately
	// before any installer runs.
	Capability *patchwire.PatchCapability
	// CapabilityProbe is evaluated immediately before install and takes
	// precedence over Capability when set.
	CapabilityProbe func(ctx context.Context, op patchwire.Operation) patchwire.PatchCapability
}

// HostBootID returns the current boot session marker when the OS exposes one.
func HostBootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// ValidatePatchAuthorization enforces the attempt-scoped, start-inclusive and
// end-exclusive UTC maintenance bounds. Missing, malformed, mismatched or
// expired authorization fails closed before any installer or reboot runs.
func ValidatePatchAuthorization(op patchwire.Operation, expectedAgentID string, now time.Time) error {
	if strings.TrimSpace(op.ID) == "" || strings.TrimSpace(op.AttemptID) == "" {
		return errors.New("operation and attempt identity are required")
	}
	auth := op.Authorization
	if auth == nil {
		return errors.New("missing attempt authorization")
	}
	if auth.Status != patchwire.AuthorizationStatusAuthorized {
		return fmt.Errorf("authorization status %q is not authorized", auth.Status)
	}
	if auth.AttemptID != op.AttemptID || auth.OperationID != op.ID {
		return errors.New("authorization is not bound to this operation attempt")
	}
	if strings.TrimSpace(auth.AgentID) == "" || strings.TrimSpace(auth.Asset) == "" ||
		strings.TrimSpace(op.AgentID) == "" || strings.TrimSpace(op.Asset) == "" ||
		!strings.EqualFold(auth.AgentID, op.AgentID) || !strings.EqualFold(auth.Asset, op.Asset) {
		return errors.New("authorization is not bound to this endpoint and asset")
	}
	if expectedAgentID != "" && !strings.EqualFold(strings.TrimSpace(expectedAgentID), auth.AgentID) {
		return errors.New("authorization belongs to a different endpoint")
	}
	if auth.WindowStart.IsZero() || auth.WindowEnd.IsZero() || !auth.WindowEnd.After(auth.WindowStart) {
		return errors.New("authorization maintenance bounds are missing or malformed")
	}
	now = now.UTC()
	start, end := auth.WindowStart.UTC(), auth.WindowEnd.UTC()
	if now.Before(start) {
		return fmt.Errorf("authorization window has not started (opens %s)", start.Format(time.RFC3339))
	}
	if !now.Before(end) {
		return fmt.Errorf("authorization window ended at %s", end.Format(time.RFC3339))
	}
	return nil
}

// PatchResultWindowOverrun reports whether an installer that started inside
// its authorization completed at or after the end bound.
func PatchResultWindowOverrun(op patchwire.Operation, completedAt time.Time) bool {
	if op.Authorization == nil || op.Authorization.WindowEnd.IsZero() {
		return false
	}
	if completedAt.IsZero() {
		return false
	}
	return !completedAt.UTC().Before(op.Authorization.WindowEnd.UTC())
}

// CanAutoReboot requires a successful install, explicit reboot authorization
// and valid window bounds at the moment the restart would be issued.
func CanAutoReboot(op patchwire.Operation, res patchwire.Result, expectedAgentID string, now time.Time) bool {
	if res.Status != "done" || !res.RestartPending || !op.AllowReboot || res.WindowOverrun {
		return false
	}
	return ValidatePatchAuthorization(op, expectedAgentID, now) == nil
}

// RunPatchOperation executes one structured, authorized operation using fixed
// platform commands. It never builds a command from a shell string, never
// accepts a URL or arbitrary argument, and checks the installed state before
// acting so a retry after a lost acknowledgement is idempotent.
func RunPatchOperation(ctx context.Context, op patchwire.Operation, opts PatchOptions) patchwire.Result {
	runner := opts.Runner
	if runner == nil {
		runner = execRunner
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	started := nowFn().UTC()
	res := patchwire.Result{OperationID: op.ID, AttemptID: op.AttemptID, Status: "failed", StartedAt: started, CompletedAt: started, BootID: HostBootID()}
	fail := func(note string) patchwire.Result {
		res.Note = note
		res.Healthy = false
		return res
	}
	if strings.TrimSpace(op.ID) == "" {
		return fail("operation id is required")
	}
	if err := ValidatePatchAuthorization(op, opts.ExpectedAgentID, started); err != nil {
		return fail("patch authorization rejected: " + err.Error())
	}
	capability := opts.Capability
	if opts.CapabilityProbe != nil {
		fresh := opts.CapabilityProbe(ctx, op)
		capability = &fresh
	}
	if capability != nil {
		if err := PreflightPatchOperation(op, capability); err != nil {
			return fail("patch capability rejected: " + err.Error())
		}
	}
	switch op.Manager {
	case "apt":
		res = runDebian(ctx, runner, op, res)
	case "dnf":
		res = runRPM(ctx, runner, op, res)
	case "windows_update", "wusa":
		res = runWindows(ctx, runner, op, res)
	default:
		return fail(fmt.Sprintf("unsupported managed patch manager %q", op.Manager))
	}
	res.CompletedAt = nowFn().UTC()
	if PatchResultWindowOverrun(op, res.CompletedAt) {
		res.WindowOverrun = true
	}
	return res
}

func appendOutput(res *patchwire.Result, parts ...string) {
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if res.Output != "" {
			res.Output += "\n"
		}
		res.Output += p
	}
	if len(res.Output) > 8000 {
		res.Output = res.Output[:8000]
	}
}

func runDebian(ctx context.Context, run CommandRunner, op patchwire.Operation, res patchwire.Result) patchwire.Result {
	fail := func(note string) patchwire.Result {
		res.Status, res.Healthy, res.Note = "failed", false, note
		return res
	}
	pkg := strings.TrimSpace(op.PackageName)
	target := strings.TrimSpace(op.TargetVersion)
	if op.Rollback {
		target = strings.TrimSpace(op.PreviousVersion)
	}
	if !validPackage(pkg) {
		return fail("package name is missing or not a safe package identifier")
	}
	if !validVersion(target) {
		return fail("target version is missing or not a safe version")
	}
	// Before any change: require root and read the installed version.
	if out, _, err := run(ctx, Command{Name: "id", Args: []string{"-u"}}); err != nil || strings.TrimSpace(out) != "0" {
		return fail("managed patching requires the root service account (id -u did not return 0)")
	}
	query := func() (string, error) {
		out, _, err := run(ctx, Command{Name: "dpkg-query", Args: []string{"-W", "-f=${Version}", pkg}})
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(out), nil
	}
	before, err := query()
	if err != nil {
		return fail("cannot determine installed version of " + pkg + ": " + err.Error())
	}
	res.BeforeVersion = before
	// Idempotency: a retry after a lost acknowledgement sees the target already
	// present and reports success rather than running package management again.
	if before == target || (!op.Rollback && versionAtLeastDebian(before, target)) || (op.Rollback && before == target) {
		res.AfterVersion, res.Status, res.Healthy, res.AlreadyApplied = before, "done", true, true
		res.Note = "target version is already installed"
		return res
	}
	if op.Rollback && before != "" {
		if cmp, cerr := version.Compare("Debian", before, target); cerr == nil && cmp <= 0 {
			return fail("rollback target is not older than the installed version")
		}
	}
	// Dry run first: a transaction that would remove packages is refused.
	args := []string{"-s", "install", pkg + "=" + target}
	if !op.Rollback {
		args = []string{"-s", "install", "--only-upgrade", pkg + "=" + target}
	}
	sim, serr, err := run(ctx, Command{Name: "apt-get", Args: args, Env: []string{"DEBIAN_FRONTEND=noninteractive"}})
	appendOutput(&res, sim, serr)
	if err != nil {
		return fail("apt dry run refused the transaction: " + err.Error())
	}
	if strings.Contains(sim, "Remv ") {
		return fail("apt dry run would remove packages; refusing an unattended change")
	}
	if !strings.Contains(sim, target) {
		return fail("configured vendor repositories do not offer " + pkg + "=" + target)
	}
	applyArgs := []string{"-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "install", pkg + "=" + target}
	if !op.Rollback {
		applyArgs = append([]string{"-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "install", "--only-upgrade"}, pkg+"="+target)
	}
	out, errb, aerr := run(ctx, Command{Name: "apt-get", Args: applyArgs, Env: []string{"DEBIAN_FRONTEND=noninteractive"}})
	appendOutput(&res, out, errb)
	if aerr != nil {
		return fail("apt install failed: " + aerr.Error())
	}
	after, verr := query()
	if verr != nil {
		return fail("cannot verify installed version after apt install: " + verr.Error())
	}
	res.AfterVersion = after
	if after != target && !(!op.Rollback && versionAtLeastDebian(after, target)) {
		return fail(fmt.Sprintf("installed version %s does not match target %s after applying", after, target))
	}
	res.Status, res.Healthy = "done", true
	if op.Rollback {
		res.RollbackAttempted, res.RollbackSucceeded = true, true
		res.Note = "rollback installed and verified"
	} else if op.RestartRequired {
		res.RestartPending = true
		res.Note = "update installed; restart required to finish"
	} else {
		res.Note = "update installed and verified"
	}
	return res
}

func versionAtLeastDebian(installed, target string) bool {
	if installed == target {
		return true
	}
	cmp, err := version.Compare("Debian", installed, target)
	return err == nil && cmp > 0
}

func runRPM(ctx context.Context, run CommandRunner, op patchwire.Operation, res patchwire.Result) patchwire.Result {
	fail := func(note string) patchwire.Result {
		res.Status, res.Healthy, res.Note = "failed", false, note
		return res
	}
	pkg := strings.TrimSpace(op.PackageName)
	target := strings.TrimSpace(op.TargetVersion)
	if op.Rollback {
		target = strings.TrimSpace(op.PreviousVersion)
	}
	if !validPackage(pkg) {
		return fail("package name is missing or not a safe package identifier")
	}
	if !validVersion(target) {
		return fail("target version is missing or not a safe version")
	}
	if out, _, err := run(ctx, Command{Name: "id", Args: []string{"-u"}}); err != nil || strings.TrimSpace(out) != "0" {
		return fail("managed patching requires the root service account (id -u did not return 0)")
	}
	query := func() (string, error) {
		out, _, err := run(ctx, Command{Name: "rpm", Args: []string{"-q", "--qf", "%{EVR}", pkg}})
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(out), nil
	}
	before, err := query()
	if err != nil {
		return fail("cannot determine installed version of " + pkg + ": " + err.Error())
	}
	res.BeforeVersion = before
	if before == target || (!op.Rollback && versionAtLeastRPM(before, target)) {
		res.AfterVersion, res.Status, res.Healthy, res.AlreadyApplied = before, "done", true, true
		res.Note = "target version is already installed"
		return res
	}
	if op.Rollback && before != "" {
		if cmp, cerr := version.Compare("Rocky Linux", before, target); cerr == nil && cmp <= 0 {
			return fail("rollback target is not older than the installed version")
		}
	}
	dryArgs := []string{"-y", "--assumeno", "upgrade", pkg + "-" + target}
	if op.Rollback {
		dryArgs = []string{"-y", "--assumeno", "downgrade", pkg + "-" + target}
	}
	sim, serr, serrExit := run(ctx, Command{Name: "dnf", Args: dryArgs})
	appendOutput(&res, sim, serr)
	// dnf --assumeno exits non-zero when it aborts the planned transaction. A
	// successful simulation must mention the target and no error.
	lowerSim := strings.ToLower(sim + "\n" + serr)
	if !strings.Contains(sim, target) || strings.Contains(lowerSim, "no match for argument") || strings.Contains(lowerSim, "error:") {
		if serrExit != nil {
			return fail("dnf dry run refused the transaction: " + serrExit.Error())
		}
		return fail("configured vendor repositories do not offer " + pkg + "-" + target)
	}
	applyArgs := []string{"-y", "upgrade", "--refresh", pkg + "-" + target}
	if op.Rollback {
		applyArgs = []string{"-y", "downgrade", pkg + "-" + target}
	}
	out, errb, aerr := run(ctx, Command{Name: "dnf", Args: applyArgs})
	appendOutput(&res, out, errb)
	if aerr != nil {
		return fail("dnf transaction failed: " + aerr.Error())
	}
	after, verr := query()
	if verr != nil {
		return fail("cannot verify installed version after dnf transaction: " + verr.Error())
	}
	res.AfterVersion = after
	if after != target && !(!op.Rollback && versionAtLeastRPM(after, target)) {
		return fail(fmt.Sprintf("installed version %s does not match target %s after applying", after, target))
	}
	res.Status, res.Healthy = "done", true
	if op.Rollback {
		res.RollbackAttempted, res.RollbackSucceeded = true, true
		res.Note = "rollback installed and verified"
	} else if op.RestartRequired {
		res.RestartPending = true
		res.Note = "update installed; restart required to finish"
	} else {
		res.Note = "update installed and verified"
	}
	return res
}

func versionAtLeastRPM(installed, target string) bool {
	if installed == target {
		return true
	}
	cmp, err := version.Compare("Rocky Linux", installed, target)
	return err == nil && cmp > 0
}

const psVersionScript = `$p = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'; $v = (Get-CimInstance Win32_OperatingSystem).Version; Write-Output ($v + '.' + $p.UBR)`
const psKBInstalledTemplate = `if (Get-HotFix -Id '%s' -ErrorAction SilentlyContinue) { 'true' } else { 'false' }`
const psPendingRebootScript = `if ((Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') -or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired')) { 'true' } else { 'false' }`
const psInstallKBTemplate = `$kb = '%s'; $kbNum = $kb -replace '^KB',''; $s = New-Object -ComObject Microsoft.Update.Session; $searcher = $s.CreateUpdateSearcher(); $r = $searcher.Search("IsInstalled=0 and Type='Software'"); $u = $null; foreach ($x in $r.Updates) { if ($x.KBArticleIDs -contains $kbNum) { $u = $x; break } }; if (-not $u) { Write-Error "KB $kb is not offered by Windows Update"; exit 3 }; if (-not $u.EulaAccepted) { $u.AcceptEula() }; $d = New-Object -ComObject Microsoft.Update.Downloader; $d.Updates = New-Object -ComObject Microsoft.Update.UpdateColl; $d.Updates.Add($u) | Out-Null; $dr = $d.Download(); if ($dr.ResultCode -ne 2) { Write-Error "download failed with result $($dr.ResultCode)"; exit 4 }; $i = New-Object -ComObject Microsoft.Update.Installer; $i.Updates = New-Object -ComObject Microsoft.Update.UpdateColl; $i.Updates.Add($u) | Out-Null; $i.RebootRequiredBehavior = 0; $ir = $i.Install(); if ($ir.ResultCode -ne 2 -and $ir.ResultCode -ne 3) { Write-Error "install failed with result $($ir.ResultCode)"; exit 5 }; Write-Output 'installed'`

func runWindows(ctx context.Context, run CommandRunner, op patchwire.Operation, res patchwire.Result) patchwire.Result {
	fail := func(note string) patchwire.Result {
		res.Status, res.Healthy, res.Note = "failed", false, note
		return res
	}
	kb := strings.ToUpper(strings.TrimSpace(op.KB))
	if !kbRe.MatchString(kb) {
		return fail("Microsoft update identifier (KB) is missing or invalid")
	}
	ps := func(script string) (string, string, error) {
		return run(ctx, Command{Name: "powershell.exe", Args: []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script}})
	}
	buildOut, buildErr, err := ps(psVersionScript)
	appendOutput(&res, buildOut, buildErr)
	if err != nil {
		return fail("cannot read Windows build: " + err.Error())
	}
	res.BeforeBuild = strings.TrimSpace(buildOut)
	kbOut, errb, kerr := ps(fmt.Sprintf(psKBInstalledTemplate, kb))
	appendOutput(&res, kbOut, errb)
	if kerr != nil {
		return fail("cannot check whether " + kb + " is installed: " + kerr.Error())
	}
	kbPresent := strings.EqualFold(strings.TrimSpace(kbOut), "true")
	if op.Rollback {
		if !kbPresent && (op.TargetBuild == "" || compareBuilds(res.BeforeBuild, op.TargetBuild) <= 0) {
			res.AfterBuild, res.Status, res.Healthy, res.AlreadyApplied = res.BeforeBuild, "done", true, true
			res.Note = kb + " is not installed; rollback already satisfied"
			return res
		}
		out, errOut, uerr := run(ctx, Command{Name: "wusa.exe", Args: []string{"/uninstall", "/kb:" + strings.TrimPrefix(kb, "KB"), "/quiet", "/norestart"}})
		appendOutput(&res, out, errOut)
		if uerr != nil {
			return fail("wusa uninstall failed: " + uerr.Error())
		}
		afterOut, _, aerr := ps(psVersionScript)
		if aerr == nil {
			res.AfterBuild = strings.TrimSpace(afterOut)
		}
		stillOut, _, serr := ps(fmt.Sprintf(psKBInstalledTemplate, kb))
		if serr != nil {
			return fail("cannot verify Windows update removal: " + serr.Error())
		}
		if strings.EqualFold(strings.TrimSpace(stillOut), "true") {
			return fail(kb + " is still reported installed after rollback")
		}
		res.Status, res.Healthy = "done", true
		res.RollbackAttempted, res.RollbackSucceeded = true, true
		res.Note = kb + " removed; restart may be required"
		if op.RestartRequired || pendingReboot(ctx, ps) {
			res.RestartPending = true
		}
		return res
	}
	// Idempotency: the update is already present.
	if kbPresent || (op.TargetBuild != "" && compareBuilds(res.BeforeBuild, op.TargetBuild) >= 0) {
		res.AfterBuild, res.Status, res.Healthy, res.AlreadyApplied = res.BeforeBuild, "done", true, true
		res.Note = kb + " or its fixed build is already present"
		return res
	}
	// Fixed Windows Update Agent script for this validated KB. No arbitrary
	// script or URL is accepted; Microsoft Update is the trusted source.
	out, errOut, ierr := ps(fmt.Sprintf(psInstallKBTemplate, kb))
	appendOutput(&res, out, errOut)
	if ierr != nil {
		return fail("Windows Update Agent install failed: " + ierr.Error())
	}
	afterOut, _, berr := ps(psVersionScript)
	if berr != nil {
		return fail("cannot verify Windows build after install: " + berr.Error())
	}
	res.AfterBuild = strings.TrimSpace(afterOut)
	kbOut2, _, kerr2 := ps(fmt.Sprintf(psKBInstalledTemplate, kb))
	if kerr2 != nil {
		return fail("cannot verify Windows update after install: " + kerr2.Error())
	}
	installed := strings.EqualFold(strings.TrimSpace(kbOut2), "true") ||
		(op.TargetBuild != "" && compareBuilds(res.AfterBuild, op.TargetBuild) >= 0)
	if !installed {
		return fail(fmt.Sprintf("Windows build %s does not satisfy %s or fixed build %s after applying", res.AfterBuild, kb, op.TargetBuild))
	}
	res.Status, res.Healthy = "done", true
	res.RestartPending = pendingReboot(ctx, ps) || op.RestartRequired
	if res.RestartPending {
		res.Note = "update installed; restart required to finish"
	} else {
		res.Note = "update installed and verified"
	}
	return res
}

func pendingReboot(ctx context.Context, ps func(string) (string, string, error)) bool {
	out, _, err := ps(psPendingRebootScript)
	return err == nil && strings.EqualFold(strings.TrimSpace(out), "true")
}

func compareBuilds(a, b string) int {
	parse := func(s string) []int {
		parts := strings.Split(strings.TrimSpace(s), ".")
		out := make([]int, len(parts))
		for i, p := range parts {
			n := 0
			for _, r := range p {
				if r < '0' || r > '9' {
					break
				}
				n = n*10 + int(r-'0')
			}
			out[i] = n
		}
		return out
	}
	x, y := parse(a), parse(b)
	for len(x) < len(y) {
		x = append(x, 0)
	}
	for len(y) < len(x) {
		y = append(y, 0)
	}
	for i := range x {
		if x[i] < y[i] {
			return -1
		}
		if x[i] > y[i] {
			return 1
		}
	}
	return 0
}

// ErrManagedPatchingNotEnabled is returned by the task runner when an endpoint
// receives a patch task without explicit participation.
var ErrManagedPatchingNotEnabled = errors.New("this endpoint has not enabled managed patching")
