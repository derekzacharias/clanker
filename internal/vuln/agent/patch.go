package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/version"
	"github.com/bgdnvk/clanker/internal/vuln/winapps"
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
	configureCommand(c)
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
	pkgNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+@/-]*(:[a-z0-9-]+)?$`)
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
	// CommandTimeout bounds each fixed native package-manager command. Zero
	// uses the default 30 minutes for mutating commands (10 minutes for
	// preflight/dry-run commands).
	CommandTimeout time.Duration
	// PendingRestart reports whether the OS already requires a restart before
	// another package change (injectable for tests).
	PendingRestart func() (bool, string)
	// DiskFree reports free bytes for a package-manager cache path (injectable).
	DiskFree func(path string) (uint64, error)
	// CheckLocks reports an active package-manager lock (injectable).
	CheckLocks func(manager string) error
	// AppInstallerDir overrides the protected installer cache directory for the
	// curated application adapter (tests use a temp directory).
	AppInstallerDir string
	// AppDownload overrides the signed-vendor installer download for tests.
	// Production uses the fixed catalog URL with TLS, no redirects, exact size
	// and SHA-256 verification.
	AppDownload func(ctx context.Context, release winapps.Release, destPath string) (size int64, sha256Hex string, err error)
}

// HostBootID returns the current boot session marker when the OS exposes one.
func HostBootID() string {
	return platformBootID()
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
	if auth.ManifestID != "" {
		if strings.TrimSpace(auth.ManifestDigest) == "" || strings.TrimSpace(auth.PayloadDigest) == "" ||
			auth.ManifestExpiresAt == nil || auth.ManifestExpiresAt.IsZero() {
			return errors.New("deployment manifest authorization is missing digest or expiry")
		}
		if !now.Before(auth.ManifestExpiresAt.UTC()) {
			return fmt.Errorf("deployment manifest expired at %s", auth.ManifestExpiresAt.UTC().Format(time.RFC3339))
		}
	}
	if auth.PayloadDigest != "" {
		if got := patchwire.ComputePayloadDigest(op); got != auth.PayloadDigest {
			return errors.New("operation payload digest does not match authorization (tampered or wrong-target payload)")
		}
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
	revalidate := func() error {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("operation canceled before installer: %w", err)
		}
		now := nowFn().UTC()
		if err := ValidatePatchAuthorization(op, opts.ExpectedAgentID, now); err != nil {
			return fmt.Errorf("patch authorization rejected before installer: %w", err)
		}
		// Recompute capability eligibility immediately before a mutating
		// package-manager command as well as at install start.
		capCheck := opts.Capability
		if opts.CapabilityProbe != nil {
			fresh := opts.CapabilityProbe(ctx, op)
			capCheck = &fresh
		}
		if capCheck != nil {
			if err := PreflightPatchOperation(op, capCheck); err != nil {
				return fmt.Errorf("patch capability rejected before installer: %w", err)
			}
		}
		return nil
	}
	switch op.Manager {
	case "apt":
		res = runDebian(ctx, runner, op, res, opts, revalidate)
	case "dnf":
		res = runRPM(ctx, runner, op, res, opts, revalidate)
	case "windows_update", "wusa":
		res = runWindows(ctx, runner, op, res)
	case winapps.EdgeManager:
		res = runEdgeApplication(ctx, runner, op, res, opts, revalidate)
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

func runDebian(ctx context.Context, run CommandRunner, op patchwire.Operation, res patchwire.Result, opts PatchOptions, revalidate func() error) patchwire.Result {
	fail := func(stage, note string) patchwire.Result {
		res.Status, res.Healthy, res.Stage, res.Note = "failed", false, stage, note
		if res.ChangeState == "" {
			res.ChangeState = "failed"
		}
		return res
	}
	pkgInput := strings.TrimSpace(op.PackageName)
	target := strings.TrimSpace(op.TargetVersion)
	if op.Rollback {
		target = strings.TrimSpace(op.PreviousVersion)
	}
	if !validPackage(pkgInput) {
		return fail("eligibility", "package name is missing or not a safe package identifier")
	}
	basePkg, pkgArch := splitDebianPkgArch(pkgInput)
	if opArch := strings.TrimSpace(op.PackageArchitecture); opArch != "" {
		if pkgArch != "" && !strings.EqualFold(pkgArch, opArch) {
			return fail("eligibility", "package architecture suffix and package_architecture disagree")
		}
		pkgArch = opArch
	}
	if pkgArch != "" && !regexp.MustCompile(`^[a-z0-9-]+$`).MatchString(pkgArch) {
		return fail("eligibility", "package architecture is not a safe identifier")
	}
	pkgArg := basePkg
	if pkgArch != "" {
		pkgArg = basePkg + ":" + pkgArch
	}
	if !validVersion(target) {
		return fail("eligibility", "target version is missing or not a safe version")
	}
	runPhase := func(phase string, cmd Command) (string, string, error) {
		timeout := opts.CommandTimeout
		if timeout <= 0 {
			if phase == "install" {
				timeout = 30 * time.Minute
			} else {
				timeout = 10 * time.Minute
			}
		}
		cmdCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		out, errb, err := run(cmdCtx, cmd)
		if err == nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil && cmdCtx.Err() == context.DeadlineExceeded {
			err = fmt.Errorf("timed out after %s: %w", timeout, err)
		}
		appendOutput(&res, out, errb)
		recordCommandResult(&res, phase, cmd, out, errb, err)
		return out, errb, err
	}
	if out, _, err := runPhase("preflight-root", Command{Name: "id", Args: []string{"-u"}}); err != nil || strings.TrimSpace(out) != "0" {
		return fail("preflight", "managed patching requires the root service account (id -u did not return 0)")
	}
	if err := ctx.Err(); err != nil {
		return fail("preflight", "operation canceled before package preflight: "+err.Error())
	}
	pendingFn := opts.PendingRestart
	if pendingFn == nil {
		pendingFn = defaultPendingRestart
	}
	if prior, reason := pendingFn(); prior {
		res.PriorPendingReboot = true
		return fail("preflight", "system requires a restart before installing packages ("+reason+")")
	}
	lockFn := opts.CheckLocks
	if lockFn == nil {
		lockFn = defaultCheckPackageLocks
	}
	if err := lockFn("apt"); err != nil {
		return fail("preflight", "package-manager lock or preflight failed: "+err.Error())
	}
	diskFn := opts.DiskFree
	if diskFn == nil {
		diskFn = defaultDiskFree
	}
	free, derr := diskFn("/var/cache/apt/archives")
	if derr != nil {
		return fail("preflight", "cannot determine free disk space: "+derr.Error())
	}
	if free < minPatchDiskFreeBytes {
		return fail("preflight", fmt.Sprintf("insufficient free disk space for packages: %d bytes available, need at least %d", free, minPatchDiskFreeBytes))
	}
	if heldOut, _, heldErr := runPhase("preflight-held", Command{Name: "apt-mark", Args: []string{"showhold"}}); heldErr == nil {
		for _, raw := range strings.Split(heldOut, "\n") {
			if strings.EqualFold(strings.TrimSpace(raw), basePkg) {
				return fail("preflight", "package "+basePkg+" is held by apt-mark; refusing change")
			}
		}
	} else if ctx.Err() != nil {
		return fail("preflight", "operation canceled while checking package holds: "+ctx.Err().Error())
	}
	queryVersion := func(phase string) (string, error) {
		out, _, err := runPhase(phase, Command{Name: "dpkg-query", Args: []string{"-W", "-f=${Version}", pkgArg}})
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(out), nil
	}
	before, err := queryVersion("query-before")
	if err != nil {
		return fail("preflight", "cannot determine installed version of "+pkgArg+": "+err.Error())
	}
	res.BeforeVersion = before
	if pkgArch != "" {
		archOut, _, aerr := runPhase("preflight-arch", Command{Name: "dpkg-query", Args: []string{"-W", "-f=${Architecture}", basePkg}})
		if aerr != nil {
			return fail("preflight", "cannot determine installed architecture of "+basePkg+": "+aerr.Error())
		}
		if actual := strings.TrimSpace(archOut); actual != "" && !strings.EqualFold(actual, pkgArch) {
			return fail("preflight", fmt.Sprintf("installed package architecture %s does not match approved %s", actual, pkgArch))
		}
	}
	// Idempotency: a retry after a lost acknowledgement sees the target already
	// present and reports success rather than running package management again.
	if before == target || (!op.Rollback && versionAtLeastDebian(before, target)) || (op.Rollback && before == target) {
		res.AfterVersion, res.Status, res.Healthy, res.AlreadyApplied = before, "done", true, true
		res.ChangeState, res.Changed, res.Note = "noop", false, "target version is already installed"
		return res
	}
	if op.Rollback && before != "" {
		if cmp, cerr := version.Compare("Debian", before, target); cerr == nil && cmp <= 0 {
			return fail("eligibility", "rollback target is not older than the installed version")
		}
	}
	if candidateOut, _, cErr := runPhase("preflight-candidate", Command{Name: "apt-cache", Args: []string{"policy", pkgArg}}); cErr == nil && strings.TrimSpace(candidateOut) != "" {
		candidate := parseAptCandidate(candidateOut)
		if candidate != "" && (strings.EqualFold(candidate, "(none)") || !strings.EqualFold(candidate, target)) {
			return fail("preflight", fmt.Sprintf("configured vendor repositories do not offer exact candidate %s for %s (candidate=%s)", target, pkgArg, candidate))
		}
	}
	// Dry run first: check exact candidate, signatures, removals, downgrades and
	// changes outside the approved package scope before any mutating command.
	simArgs := []string{"-s", "install"}
	if !op.Rollback {
		simArgs = append(simArgs, "--only-upgrade")
	}
	simArgs = append(simArgs, pkgArg+"="+target)
	sim, serr, simErr := runPhase("simulate", Command{Name: "apt-get", Args: simArgs, Env: []string{"DEBIAN_FRONTEND=noninteractive"}})
	if simErr != nil {
		if ctx.Err() != nil {
			return fail("simulate", "operation canceled during apt dry run: "+ctx.Err().Error())
		}
		return fail("simulate", "apt dry run refused the transaction: "+simErr.Error())
	}
	lowerSim := strings.ToLower(sim + "\n" + serr)
	if strings.Contains(lowerSim, "no_pubkey") || strings.Contains(lowerSim, "not signed") ||
		strings.Contains(lowerSim, "unauthenticated") || strings.Contains(lowerSim, "gpg error") {
		return fail("simulate", "apt repository signature or trust verification failed; refusing the transaction")
	}
	if strings.Contains(lowerSim, "unable to locate") || strings.Contains(lowerSim, "couldn't find") ||
		strings.Contains(lowerSim, "not found") || strings.Contains(lowerSim, "has no installation candidate") {
		return fail("simulate", "configured vendor repositories do not offer "+pkgArg+"="+target)
	}
	parsedSim, parseErr := parseAptSimulation(sim, pkgArg, target)
	if parseErr != nil {
		return fail("simulate", parseErr.Error())
	}
	res.DependencyChanges = append([]string(nil), parsedSim.changes...)
	if err := rejectUnsafeAptChanges(parsedSim); err != nil {
		return fail("simulate", err.Error())
	}
	// Recompute authorization/context immediately before the mutating install.
	if err := revalidate(); err != nil {
		return fail("authorization", err.Error())
	}
	applyArgs := []string{"-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "install"}
	if !op.Rollback {
		applyArgs = append(applyArgs, "--only-upgrade")
	}
	applyArgs = append(applyArgs, pkgArg+"="+target)
	_, _, aerr := runPhase("install", Command{Name: "apt-get", Args: applyArgs, Env: []string{"DEBIAN_FRONTEND=noninteractive"}})
	after, verr := queryVersion("query-after")
	if verr == nil {
		res.AfterVersion = after
		res.Changed = after != before
	}
	if aerr != nil {
		if verr == nil && after != before {
			res.ChangeState = "partial"
			return fail("install", fmt.Sprintf("apt install partially changed %s from %s to %s: %v", basePkg, before, after, aerr))
		}
		if verr != nil {
			res.ChangeState = "uncertain"
		} else {
			res.ChangeState = "failed"
		}
		return fail("install", "apt install failed: "+aerr.Error())
	}
	if verr != nil {
		res.ChangeState = "uncertain"
		return fail("verify", "cannot verify installed version after apt install: "+verr.Error())
	}
	if after != target && !(!op.Rollback && versionAtLeastDebian(after, target)) {
		if after == before {
			res.ChangeState = "failed"
			return fail("verify", fmt.Sprintf("apt reported success but installed version %s did not change to target %s", after, target))
		}
		res.ChangeState = "partial"
		return fail("verify", fmt.Sprintf("installed version %s does not match target %s after applying", after, target))
	}
	statusOut, _, statusErr := runPhase("health-status", Command{Name: "dpkg-query", Args: []string{"-W", "-f=${Status}", pkgArg}})
	if statusErr != nil {
		res.ChangeState = "installed_unhealthy"
		return fail("verify", "package version changed but health status could not be read: "+statusErr.Error())
	}
	if looksUnhealthyStatus(statusOut) {
		res.ChangeState = "installed_unhealthy"
		return fail("verify", "package status is not healthy after install: "+strings.TrimSpace(statusOut))
	}
	auditOut, _, auditErr := runPhase("health-audit", Command{Name: "dpkg", Args: []string{"--audit"}})
	if auditErr != nil {
		res.ChangeState = "installed_unhealthy"
		return fail("verify", "dpkg audit failed after install: "+auditErr.Error())
	}
	if audit := strings.TrimSpace(auditOut); audit != "" {
		res.ChangeState = "installed_unhealthy"
		return fail("verify", "dpkg audit reports unhealthy package state: "+truncateText(audit, 240))
	}
	res.Changed = after != before
	res.ChangeState = "installed"
	res.Status, res.Healthy = "done", true
	postPending, pendingReason := pendingFn()
	if postPending || op.RestartRequired {
		res.RebootRequired, res.RestartPending = true, true
		if postPending && pendingReason != "" {
			res.Note = "update installed; system reports restart required (" + pendingReason + ")"
		} else {
			res.Note = "update installed; restart required to finish"
		}
	} else {
		res.Note = "update installed and verified"
	}
	if op.Rollback {
		res.RollbackAttempted, res.RollbackSucceeded = true, true
		if res.RestartPending {
			res.Note = "rollback installed; restart required to finish"
		} else {
			res.Note = "rollback installed and verified"
		}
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

func runRPM(ctx context.Context, run CommandRunner, op patchwire.Operation, res patchwire.Result, opts PatchOptions, revalidate func() error) patchwire.Result {
	fail := func(stage, note string) patchwire.Result {
		res.Status, res.Healthy, res.Stage, res.Note = "failed", false, stage, note
		if res.ChangeState == "" {
			res.ChangeState = "failed"
		}
		return res
	}
	pkg := strings.TrimSpace(op.PackageName)
	target := strings.TrimSpace(op.TargetVersion)
	if op.Rollback {
		target = strings.TrimSpace(op.PreviousVersion)
	}
	if !validPackage(pkg) || strings.Contains(pkg, ":") {
		return fail("eligibility", "package name is missing or not a safe RPM package identifier")
	}
	arch := strings.TrimSpace(op.PackageArchitecture)
	if arch != "" && !regexp.MustCompile(`^[A-Za-z0-9_]+$`).MatchString(arch) {
		return fail("eligibility", "package architecture is not a safe identifier")
	}
	if !validVersion(target) {
		return fail("eligibility", "target version is missing or not a safe version")
	}
	runPhase := func(phase string, cmd Command) (string, string, error) {
		timeout := opts.CommandTimeout
		if timeout <= 0 {
			if phase == "install" {
				timeout = 30 * time.Minute
			} else {
				timeout = 10 * time.Minute
			}
		}
		cmdCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		out, errb, err := run(cmdCtx, cmd)
		if err == nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil && cmdCtx.Err() == context.DeadlineExceeded {
			err = fmt.Errorf("timed out after %s: %w", timeout, err)
		}
		appendOutput(&res, out, errb)
		recordCommandResult(&res, phase, cmd, out, errb, err)
		return out, errb, err
	}
	if out, _, err := runPhase("preflight-root", Command{Name: "id", Args: []string{"-u"}}); err != nil || strings.TrimSpace(out) != "0" {
		return fail("preflight", "managed patching requires the root service account (id -u did not return 0)")
	}
	if err := ctx.Err(); err != nil {
		return fail("preflight", "operation canceled before package preflight: "+err.Error())
	}
	pendingFn := opts.PendingRestart
	if pendingFn == nil {
		pendingFn = defaultPendingRestart
	}
	if prior, reason := pendingFn(); prior {
		res.PriorPendingReboot = true
		return fail("preflight", "system requires a restart before installing packages ("+reason+")")
	}
	lockFn := opts.CheckLocks
	if lockFn == nil {
		lockFn = defaultCheckPackageLocks
	}
	if err := lockFn("dnf"); err != nil {
		return fail("preflight", "package-manager lock or preflight failed: "+err.Error())
	}
	diskFn := opts.DiskFree
	if diskFn == nil {
		diskFn = defaultDiskFree
	}
	free, derr := diskFn("/var/cache/dnf")
	if derr != nil {
		return fail("preflight", "cannot determine free disk space: "+derr.Error())
	}
	if free < minPatchDiskFreeBytes {
		return fail("preflight", fmt.Sprintf("insufficient free disk space for packages: %d bytes available, need at least %d", free, minPatchDiskFreeBytes))
	}
	if excluded, reason := rpmConfigExcludes(pkg); excluded {
		return fail("preflight", "package "+pkg+" is excluded or version-locked ("+reason+"); refusing change")
	}
	queryVersion := func(phase string) (string, error) {
		out, _, err := runPhase(phase, Command{Name: "rpm", Args: []string{"-q", "--qf", "%{EVR}", pkg}})
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(out), nil
	}
	before, err := queryVersion("query-before")
	if err != nil {
		return fail("preflight", "cannot determine installed version of "+pkg+": "+err.Error())
	}
	res.BeforeVersion = before
	if arch != "" {
		archOut, _, aerr := runPhase("preflight-arch", Command{Name: "rpm", Args: []string{"-q", "--qf", "%{ARCH}", pkg}})
		if aerr != nil {
			return fail("preflight", "cannot determine installed architecture of "+pkg+": "+aerr.Error())
		}
		if actual := strings.TrimSpace(archOut); actual != "" && !strings.EqualFold(actual, arch) {
			return fail("preflight", fmt.Sprintf("installed package architecture %s does not match approved %s", actual, arch))
		}
	}
	if before == target || (!op.Rollback && versionAtLeastRPM(before, target)) || (op.Rollback && before == target) {
		res.AfterVersion, res.Status, res.Healthy, res.AlreadyApplied = before, "done", true, true
		res.ChangeState, res.Changed, res.Note = "noop", false, "target version is already installed"
		return res
	}
	if op.Rollback && before != "" {
		if cmp, cerr := version.Compare("Rocky Linux", before, target); cerr == nil && cmp <= 0 {
			return fail("eligibility", "rollback target is not older than the installed version")
		}
	}
	spec := pkg + "-" + target
	if arch != "" {
		spec += "." + arch
	}
	dryArgs := []string{"-y", "--assumeno", "upgrade", spec}
	if op.Rollback {
		dryArgs = []string{"-y", "--assumeno", "downgrade", spec}
	}
	sim, serr, serrExit := runPhase("simulate", Command{Name: "dnf", Args: dryArgs})
	if ctx.Err() != nil {
		return fail("simulate", "operation canceled during dnf dry run: "+ctx.Err().Error())
	}
	if _, parseErr := parseDNFSimulation(sim, serr, pkg, target, op.Rollback); parseErr != nil {
		msg := parseErr.Error()
		if serrExit != nil && !strings.Contains(msg, "remove packages") && !strings.Contains(msg, "outside the approved scope") &&
			!strings.Contains(msg, "held") && !strings.Contains(msg, "signature") && !strings.Contains(msg, "do not offer") {
			msg += ": " + serrExit.Error()
		}
		return fail("simulate", msg)
	}
	// Recompute authorization/context immediately before the mutating install.
	if err := revalidate(); err != nil {
		return fail("authorization", err.Error())
	}
	applyArgs := []string{"-y", "upgrade", "--refresh", spec}
	if op.Rollback {
		applyArgs = []string{"-y", "downgrade", spec}
	}
	_, _, aerr := runPhase("install", Command{Name: "dnf", Args: applyArgs})
	after, verr := queryVersion("query-after")
	if verr == nil {
		res.AfterVersion = after
		res.Changed = after != before
	}
	if aerr != nil {
		if verr == nil && after != before {
			res.ChangeState = "partial"
			return fail("install", fmt.Sprintf("dnf transaction partially changed %s from %s to %s: %v", pkg, before, after, aerr))
		}
		if verr != nil {
			res.ChangeState = "uncertain"
		} else {
			res.ChangeState = "failed"
		}
		return fail("install", "dnf transaction failed: "+aerr.Error())
	}
	if verr != nil {
		res.ChangeState = "uncertain"
		return fail("verify", "cannot verify installed version after dnf transaction: "+verr.Error())
	}
	if after != target && !(!op.Rollback && versionAtLeastRPM(after, target)) {
		if after == before {
			res.ChangeState = "failed"
			return fail("verify", fmt.Sprintf("dnf reported success but installed version %s did not change to target %s", after, target))
		}
		res.ChangeState = "partial"
		return fail("verify", fmt.Sprintf("installed version %s does not match target %s after applying", after, target))
	}
	checkOut, checkErrOut, checkErr := runPhase("health-check", Command{Name: "dnf", Args: []string{"-q", "check"}})
	healthLower := strings.ToLower(checkOut + "\n" + checkErrOut)
	if checkErr != nil && !strings.Contains(healthLower, "complete!") {
		res.ChangeState = "installed_unhealthy"
		return fail("verify", "dnf health check failed after install: "+checkErr.Error())
	}
	if strings.Contains(healthLower, "problem") || strings.Contains(healthLower, "broken") || strings.Contains(healthLower, "error:") {
		res.ChangeState = "installed_unhealthy"
		return fail("verify", "dnf health check reports unhealthy package state: "+truncateText(strings.TrimSpace(checkOut+" "+checkErrOut), 240))
	}
	res.Changed = after != before
	res.ChangeState = "installed"
	res.Status, res.Healthy = "done", true
	postPending, pendingReason := pendingFn()
	if postPending || op.RestartRequired {
		res.RebootRequired, res.RestartPending = true, true
		if postPending && pendingReason != "" {
			res.Note = "update installed; system reports restart required (" + pendingReason + ")"
		} else {
			res.Note = "update installed; restart required to finish"
		}
	} else {
		res.Note = "update installed and verified"
	}
	if op.Rollback {
		res.RollbackAttempted, res.RollbackSucceeded = true, true
		if res.RestartPending {
			res.Note = "rollback installed; restart required to finish"
		} else {
			res.Note = "rollback installed and verified"
		}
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
const psKBInstalledScript = `$kb = [string]$env:CLANKER_GUARD_WUA_KB; if (Get-HotFix -Id $kb -ErrorAction SilentlyContinue) { 'true' } else { 'false' }`
const psPendingRebootScript = `if ((Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') -or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired')) { 'true' } else { 'false' }`

// psWUAScript is a fixed, allowlisted Windows Update Agent script. Operation
// identity and action are passed through environment variables and validated
// before invocation: no KB, UpdateID or other operation content is interpolated
// into the PowerShell source. It uses the documented WUA search/download/install
// interfaces, inspects DownloadResult/GetUpdateResult and IInstallationResult
// ResultCode/HResult, reads IUpdateInstaller.RebootRequired and
// IInstallationResult.RebootRequired, and never assigns the undocumented
// RebootRequiredBehavior property. It returns one compact JSON object.
const psWUAScript = `$ErrorActionPreference='Stop'
function HexHr($value) {
  try {
    $n = [int64]$value
    if ($n -lt 0) { $n += 4294967296 }
    return ('0x{0:X8}' -f $n)
  } catch { return [string]$value }
}
function Test-UpdateMatch($u, [string]$wantID, [int]$wantRev, [string]$kb) {
  $uid = [string]$u.Identity.UpdateID
  $rev = [int]$u.Identity.RevisionNumber
  if ($wantID) {
    if ($uid -ieq $wantID) { if ($wantRev -le 0 -or $rev -eq $wantRev) { return $true } }
    return $false
  }
  if (-not $kb) { return $false }
  foreach ($k in $u.KBArticleIDs) {
    if (('KB' + [string]$k) -ieq $kb) { return $true }
  }
  return $false
}
function Get-UpdateKBList($u) {
  $list = @()
  foreach ($k in $u.KBArticleIDs) { $list += ('KB' + [string]$k) }
  return $list
}
function Invoke-WuaOperation {
  param([string]$Action, [string]$KB, [string]$WantID, [int]$WantRev)
  $out = @{
    action=$Action; stage='preflight'; status='error'; message=''; update_id=''; revision=0;
    kbs=@(); candidate_count=0; hidden=$false; superseded=$false; already_installed=$false;
    uninstallable=$false; download_result=-1; download_hresult=''; update_download_result=-1;
    update_download_hresult=''; install_result=-1; install_hresult=''; reboot_required=$false;
    installed=$false
  }
  try {
    if ($Action -ne 'install' -and $Action -ne 'uninstall') {
      $out.status='invalid_action'; $out.message='unsupported WUA action'; return $out
    }
    if (-not $WantID -and -not $KB) {
      $out.status='invalid_identity'; $out.message='validated KB or exact UpdateID is required'; return $out
    }
    if ($KB -and ($KB -notmatch '^KB[0-9]{6,}$')) {
      $out.status='invalid_identity'; $out.message='invalid KB identifier'; return $out
    }
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    if ($Action -eq 'uninstall') { $criteria = "IsInstalled=1 and Type='Software'" }
    else { $criteria = "IsInstalled=0 and Type='Software'" }
    $result = $searcher.Search($criteria)
    $matches = @()
    foreach ($u in $result.Updates) {
      if (Test-UpdateMatch $u $WantID $WantRev $KB) {
        $matches += [pscustomobject]@{
          Update=$u; UID=[string]$u.Identity.UpdateID; Rev=[int]$u.Identity.RevisionNumber;
          KBs=@(Get-UpdateKBList $u); Hidden=[bool]$u.IsHidden; Superseded=[bool]$u.IsSuperseded;
          Uninstallable=[bool]$u.IsUninstallable
        }
      }
    }
    $out.candidate_count = $matches.Count
    if ($matches.Count -eq 0) {
      $installedResult = $searcher.Search("IsInstalled=1 and Type='Software'")
      $already = $false
      foreach ($u in $installedResult.Updates) {
        if (Test-UpdateMatch $u $WantID $WantRev $KB) { $already = $true; break }
      }
      $out.stage='eligibility'
      if ($already -and $Action -eq 'install') {
        $out.status='already_installed'; $out.already_installed=$true; $out.message='update is already installed'; return $out
      }
      if ($Action -eq 'uninstall') {
        $out.status='not_installed'; $out.message='update is not installed in Windows Update'; return $out
      }
      $out.status='not_offered'; $out.message='no offered update matches the approved identity'; return $out
    }
    if ($matches.Count -gt 1) {
      $out.stage='eligibility'; $out.status='ambiguous'; $out.message='multiple offered Windows Update entries match the approved identity; supply exact UpdateID and RevisionNumber'; return $out
    }
    $sel = $matches[0]
    $out.update_id=$sel.UID; $out.revision=$sel.Rev; $out.kbs=@($sel.KBs)
    $out.hidden=$sel.Hidden; $out.superseded=$sel.Superseded; $out.uninstallable=$sel.Uninstallable
    if ($Action -eq 'install') {
      $out.stage='eligibility'
      if ($sel.Hidden) { $out.status='hidden'; $out.message='matching update is hidden in Windows Update'; return $out }
      if ($sel.Superseded) { $out.status='superseded'; $out.message='matching update is superseded'; return $out }
      if ([bool]$sel.Update.IsInstalled) {
        $out.status='already_installed'; $out.already_installed=$true; $out.message='update is already installed'; return $out
      }
      if (-not [bool]$sel.Update.EulaAccepted) { $sel.Update.AcceptEula() }
      $downloader = $session.CreateUpdateDownloader()
      $downloadColl = New-Object -ComObject Microsoft.Update.UpdateColl
      [void]$downloadColl.Add($sel.Update)
      $downloader.Updates = $downloadColl
      $out.stage='download'
      try { $dr = $downloader.Download() } catch {
        $out.status='download_failed'; $out.message=$_.Exception.Message
        try { $out.download_hresult=HexHr $_.Exception.HResult } catch { }
        return $out
      }
      if ($dr) {
        $out.download_result=[int]$dr.ResultCode; $out.download_hresult=HexHr $dr.HResult
        try {
          $ur = $dr.GetUpdateResult(0)
          $out.update_download_result=[int]$ur.ResultCode
          $out.update_download_hresult=HexHr $ur.HResult
        } catch { }
      }
      if ($out.download_result -ne 2 -or $out.update_download_result -ne 2) {
        if ($out.download_result -eq 3 -or $out.update_download_result -eq 3) { $out.status='partial_download' }
        else { $out.status='download_failed' }
        if (-not $out.message) { $out.message=('download failed or incomplete (result=' + $out.download_result + ', update_result=' + $out.update_download_result + ')') }
        return $out
      }
      if (-not ($out.download_hresult -in @('', '0x00000000')) -or -not ($out.update_download_hresult -in @('', '0x00000000'))) {
        $out.status='download_error'; $out.message='downloader reported an error HRESULT'; return $out
      }
      $installer = $session.CreateUpdateInstaller()
      $installColl = New-Object -ComObject Microsoft.Update.UpdateColl
      [void]$installColl.Add($sel.Update)
      $installer.Updates = $installColl
      $out.stage='install'
      try { $ir = $installer.Install() } catch {
        $out.status='install_failed'; $out.message=$_.Exception.Message
        try { $out.install_hresult=HexHr $_.Exception.HResult } catch { }
        return $out
      }
      if ($ir) {
        $out.install_result=[int]$ir.ResultCode; $out.install_hresult=HexHr $ir.HResult
        $out.reboot_required=[bool]$ir.RebootRequired
        try { if ([bool]$installer.RebootRequired) { $out.reboot_required=$true } } catch { }
      }
      if ($out.install_result -ne 2) {
        switch ($out.install_result) {
          3 { $out.status='partial' }
          4 { $out.status='install_failed' }
          5 { $out.status='aborted' }
          default { $out.status='install_failed' }
        }
        if (-not $out.message) { $out.message=('Windows Update installer result code ' + $out.install_result) }
        return $out
      }
      if (-not ($out.install_hresult -in @('', '0x00000000'))) {
        $out.status='install_error'; $out.message='installer reported success with an error HRESULT'; return $out
      }
      $out.stage='installed'; $out.status='installed'; $out.message='update installed'
      try {
        $installedCheck = $searcher.Search("IsInstalled=1 and Type='Software'")
        foreach ($u in $installedCheck.Updates) {
          if (Test-UpdateMatch $u $WantID $WantRev $KB) { $out.installed=$true; break }
        }
      } catch { }
      return $out
    }
    $out.stage='eligibility'
    if (-not [bool]$sel.Update.IsInstalled) { $out.status='not_installed'; $out.message='update is not installed'; return $out }
    if (-not $sel.Uninstallable) {
      $out.status='not_uninstallable'; $out.message='Windows Update reports this update is not uninstallable; no WUSA fallback is promised'; return $out
    }
    $installer = $session.CreateUpdateInstaller()
    $installColl = New-Object -ComObject Microsoft.Update.UpdateColl
    [void]$installColl.Add($sel.Update)
    $installer.Updates = $installColl
    $out.stage='uninstall'
    try { $ir = $installer.Uninstall() } catch {
      $out.status='uninstall_failed'; $out.message=$_.Exception.Message
      try { $out.install_hresult=HexHr $_.Exception.HResult } catch { }
      return $out
    }
    if ($ir) {
      $out.install_result=[int]$ir.ResultCode; $out.install_hresult=HexHr $ir.HResult
      $out.reboot_required=[bool]$ir.RebootRequired
      try { if ([bool]$installer.RebootRequired) { $out.reboot_required=$true } } catch { }
    }
    if ($out.install_result -ne 2) {
      switch ($out.install_result) {
        3 { $out.status='partial' }
        4 { $out.status='uninstall_failed' }
        5 { $out.status='aborted' }
        default { $out.status='uninstall_failed' }
      }
      if (-not $out.message) { $out.message=('Windows Update uninstaller result code ' + $out.install_result) }
      return $out
    }
    if (-not ($out.install_hresult -in @('', '0x00000000'))) {
      $out.status='uninstall_error'; $out.message='uninstaller reported success with an error HRESULT'; return $out
    }
    $out.stage='uninstalled'; $out.status='uninstalled'; $out.message='update uninstalled'; return $out
  } catch {
    $out.status='error'; $out.message=$_.Exception.Message
    if ($out.stage -eq 'preflight') { $out.stage='wua' }
    try { $out.install_hresult=HexHr $_.Exception.HResult } catch { }
    return $out
  }
}
$action = [string]$env:CLANKER_GUARD_WUA_ACTION
$kb = [string]$env:CLANKER_GUARD_WUA_KB
$wantID = [string]$env:CLANKER_GUARD_WUA_UPDATE_ID
$revisionRaw = [string]$env:CLANKER_GUARD_WUA_REVISION
$wantRev = 0
if ($revisionRaw) { $wantRev = [int]$revisionRaw }
$result = Invoke-WuaOperation -Action $action -KB $kb -WantID $wantID -WantRev $wantRev
$result | ConvertTo-Json -Compress -Depth 6`

var windowsBuildRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?$`)
var windowsUpdateIDRe = regexp.MustCompile(`^\{?[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}?$`)

// flexibleStringList decodes PowerShell ConvertTo-Json output where a
// single-element array can collapse into a scalar string. WUA updates with one
// KB are common; rejecting that shape as unreadable would report a successful
// install as a protocol failure.
type flexibleStringList []string

func (f *flexibleStringList) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = nil
		return nil
	}
	if strings.HasPrefix(trimmed, "\"") {
		var one string
		if err := json.Unmarshal(data, &one); err != nil {
			return err
		}
		*f = flexibleStringList{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*f = flexibleStringList(many)
	return nil
}

type wuaOutcome struct {
	Action                string             `json:"action"`
	Stage                 string             `json:"stage"`
	Status                string             `json:"status"`
	Message               string             `json:"message"`
	UpdateID              string             `json:"update_id"`
	Revision              int                `json:"revision"`
	KBs                   flexibleStringList `json:"kbs"`
	CandidateCount        int                `json:"candidate_count"`
	Hidden                bool               `json:"hidden"`
	Superseded            bool               `json:"superseded"`
	AlreadyInstalled      bool               `json:"already_installed"`
	Uninstallable         bool               `json:"uninstallable"`
	DownloadResult        int                `json:"download_result"`
	DownloadHResult       string             `json:"download_hresult"`
	UpdateDownloadResult  int                `json:"update_download_result"`
	UpdateDownloadHResult string             `json:"update_download_hresult"`
	InstallResult         int                `json:"install_result"`
	InstallHResult        string             `json:"install_hresult"`
	RebootRequired        bool               `json:"reboot_required"`
	Installed             bool               `json:"installed"`
}

func windowsBuildLine(s string) string {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) < 3 {
		return ""
	}
	return parts[0] + "." + parts[1] + "." + parts[2]
}

func envArgs(pairs ...string) []string {
	out := make([]string, 0, len(pairs))
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, pairs[i]+"="+pairs[i+1])
	}
	return out
}

func runWindows(ctx context.Context, run CommandRunner, op patchwire.Operation, res patchwire.Result) patchwire.Result {
	fail := func(stage, note string) patchwire.Result {
		res.Status, res.Healthy, res.Stage, res.Note = "failed", false, stage, note
		return res
	}
	kb := strings.ToUpper(strings.TrimSpace(op.KB))
	updateID := strings.TrimSpace(op.UpdateID)
	if kb != "" && !kbRe.MatchString(kb) {
		return fail("eligibility", "Microsoft update identifier (KB) is missing or invalid")
	}
	if updateID != "" && !windowsUpdateIDRe.MatchString(updateID) {
		return fail("eligibility", "Windows Update identity is missing or invalid")
	}
	if updateID == "" && kb == "" {
		return fail("eligibility", "Microsoft update identifier (KB) or exact UpdateID is required")
	}
	if op.RevisionNumber < 0 {
		return fail("eligibility", "Windows Update revision number is invalid")
	}
	targetBuild := strings.TrimSpace(op.TargetBuild)
	if targetBuild != "" && !windowsBuildRe.MatchString(targetBuild) {
		return fail("eligibility", "target Windows build is missing or invalid")
	}
	ps := func(script string, env ...string) (string, string, error) {
		return run(ctx, Command{Name: "powershell.exe", Args: []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script}, Env: env})
	}
	buildOut, buildErr, err := ps(psVersionScript)
	appendOutput(&res, buildOut, buildErr)
	if err != nil {
		return fail("preflight", "cannot read Windows build: "+err.Error())
	}
	res.BeforeBuild = strings.TrimSpace(buildOut)
	if !windowsBuildRe.MatchString(res.BeforeBuild) {
		return fail("preflight", "cannot read a valid Windows build")
	}
	if targetBuild != "" {
		beforeLine, targetLine := windowsBuildLine(res.BeforeBuild), windowsBuildLine(targetBuild)
		if beforeLine == "" || targetLine == "" || beforeLine != targetLine {
			return fail("eligibility", fmt.Sprintf("target build %s belongs to a different Windows build line than installed build %s", targetBuild, res.BeforeBuild))
		}
	}
	kbPresent := false
	if kb != "" {
		kbOut, kbErr, kerr := ps(psKBInstalledScript, envArgs("CLANKER_GUARD_WUA_KB", kb)...)
		appendOutput(&res, kbOut, kbErr)
		if kerr != nil {
			return fail("preflight", "cannot check whether "+kb+" is installed: "+kerr.Error())
		}
		kbPresent = strings.EqualFold(strings.TrimSpace(kbOut), "true")
	}
	priorPending := pendingReboot(ctx, func(script string) (string, string, error) { return ps(script) })
	res.PriorPendingReboot = priorPending
	if op.Rollback {
		if kb != "" && !kbPresent && (targetBuild == "" || compareBuilds(res.BeforeBuild, targetBuild) <= 0) {
			res.AfterBuild, res.Status, res.Healthy, res.AlreadyApplied = res.BeforeBuild, "done", true, true
			res.Note = "KB or target build is not present; rollback already satisfied"
			return res
		}
	} else {
		if kbPresent || (targetBuild != "" && compareBuilds(res.BeforeBuild, targetBuild) >= 0) {
			res.AfterBuild, res.Status, res.Healthy, res.AlreadyApplied = res.BeforeBuild, "done", true, true
			res.Note = "update is already present"
			return res
		}
	}
	action := "install"
	if op.Rollback {
		action = "uninstall"
	}
	wuaOut, wuaErr, runErr := ps(psWUAScript,
		envArgs("CLANKER_GUARD_WUA_ACTION", action, "CLANKER_GUARD_WUA_KB", kb,
			"CLANKER_GUARD_WUA_UPDATE_ID", updateID, "CLANKER_GUARD_WUA_REVISION", fmt.Sprintf("%d", op.RevisionNumber))...)
	appendOutput(&res, wuaOut, wuaErr)
	var wua wuaOutcome
	trimmed := strings.TrimSpace(wuaOut)
	if trimmed == "" || json.Unmarshal([]byte(trimmed), &wua) != nil {
		if runErr != nil {
			return fail("wua", "Windows Update Agent invocation failed: "+runErr.Error())
		}
		return fail("wua", "Windows Update Agent returned unreadable output")
	}
	res.UpdateID = wua.UpdateID
	res.RevisionNumber = wua.Revision
	res.Stage = wua.Stage
	if updateID != "" && wua.UpdateID != "" && !strings.EqualFold(strings.TrimSpace(wua.UpdateID), updateID) {
		return fail("eligibility", fmt.Sprintf("Windows Update returned identity %s, expected approved %s", wua.UpdateID, updateID))
	}
	if op.RevisionNumber > 0 && wua.Revision > 0 && wua.Revision != op.RevisionNumber {
		return fail("eligibility", fmt.Sprintf("Windows Update returned revision %d for %s, expected approved revision %d", wua.Revision, updateID, op.RevisionNumber))
	}
	if updateID != "" && wua.UpdateID == "" {
		return fail("eligibility", "Windows Update result did not include the approved exact UpdateID")
	}
	res.RebootRequired = wua.RebootRequired
	res.DownloadResultCode = wua.DownloadResult
	res.DownloadHRESULT = wua.DownloadHResult
	res.InstallResultCode = wua.InstallResult
	res.InstallHRESULT = wua.InstallHResult
	if runErr != nil && wua.Status == "error" {
		return fail(wua.Stage, "Windows Update Agent error: "+wua.Message)
	}
	readAfter := func() (string, bool, bool, error) {
		afterOut, afterErr, aerr := ps(psVersionScript)
		appendOutput(&res, afterOut, afterErr)
		if aerr != nil {
			return "", false, false, aerr
		}
		afterBuild := strings.TrimSpace(afterOut)
		afterKB := false
		if kb != "" {
			kbOut, kbErr, kerr := ps(psKBInstalledScript, envArgs("CLANKER_GUARD_WUA_KB", kb)...)
			appendOutput(&res, kbOut, kbErr)
			if kerr != nil {
				return afterBuild, false, false, kerr
			}
			afterKB = strings.EqualFold(strings.TrimSpace(kbOut), "true")
		}
		pending := pendingReboot(ctx, func(script string) (string, string, error) { return ps(script) })
		return afterBuild, afterKB, pending, nil
	}
	switch wua.Status {
	case "already_installed":
		res.AfterBuild, res.Status, res.Healthy, res.AlreadyApplied = res.BeforeBuild, "done", true, true
		res.Note = "update is already installed in Windows Update"
		return res
	case "not_installed":
		if op.Rollback {
			res.AfterBuild, res.Status, res.Healthy, res.AlreadyApplied = res.BeforeBuild, "done", true, true
			res.Note = "update is not installed in Windows Update; rollback already satisfied"
			return res
		}
		return fail("eligibility", "Windows Update reports the update is not installed")
	case "not_offered":
		return fail("eligibility", "the approved update is not offered by the configured Windows Update source")
	case "hidden":
		return fail("eligibility", "the matching update is hidden in Windows Update")
	case "superseded":
		return fail("eligibility", "the matching update is superseded; select the currently offered update identity")
	case "ambiguous":
		return fail("eligibility", "multiple offered Windows Update entries match the approved identity; supply exact UpdateID and RevisionNumber")
	case "not_uninstallable":
		return fail("eligibility", "Windows Update reports this update is not uninstallable; no WUSA uninstall fallback is promised")
	case "invalid_identity", "invalid_action":
		return fail("eligibility", wua.Message)
	case "partial_download":
		return fail("download", fmt.Sprintf("Windows Update download partially succeeded (result=%d update_result=%d hresult=%s)", wua.DownloadResult, wua.UpdateDownloadResult, wua.DownloadHResult))
	case "download_failed", "download_error":
		return fail("download", fmt.Sprintf("Windows Update download failed (result=%d update_result=%d hresult=%s): %s", wua.DownloadResult, wua.UpdateDownloadResult, wua.DownloadHResult, wua.Message))
	case "partial":
		return fail("install", fmt.Sprintf("Windows Update reported partial success (result=%d hresult=%s): %s", wua.InstallResult, wua.InstallHResult, wua.Message))
	case "install_failed", "uninstall_failed":
		return fail("install", fmt.Sprintf("Windows Update operation failed (result=%d hresult=%s): %s", wua.InstallResult, wua.InstallHResult, wua.Message))
	case "aborted":
		return fail("install", fmt.Sprintf("Windows Update operation was aborted (result=%d hresult=%s)", wua.InstallResult, wua.InstallHResult))
	case "install_error", "uninstall_error":
		return fail("install", fmt.Sprintf("Windows Update returned an error HRESULT (%s): %s", wua.InstallHResult, wua.Message))
	case "error":
		return fail(wua.Stage, "Windows Update Agent error: "+wua.Message)
	case "installed":
		afterBuild, afterKB, pending, aerr := readAfter()
		if aerr != nil {
			return fail("verify", "cannot verify Windows state after install: "+aerr.Error())
		}
		res.AfterBuild = afterBuild
		rebootNeeded := wua.RebootRequired || pending
		res.RestartPending = rebootNeeded
		targetSatisfied := (targetBuild != "" && compareBuilds(afterBuild, targetBuild) >= 0) ||
			(kb != "" && afterKB) || (wua.Installed && (kb != "" || updateID != ""))
		if targetSatisfied {
			res.Status, res.Healthy = "done", true
			if rebootNeeded {
				res.Note = "update installed and observed; restart required to finish"
			} else if wua.Installed && !afterKB && (targetBuild == "" || compareBuilds(afterBuild, targetBuild) < 0) {
				res.Note = "update installed and observed in Windows Update (not listed in Get-HotFix)"
			} else {
				res.Note = "update installed and verified"
			}
			return res
		}
		if rebootNeeded {
			// A staged cumulative update may report success and a required restart
			// before the build/KB changes. Record staged success, not verification.
			res.Status, res.Healthy = "done", true
			res.Note = "update staged; restart required before the new build or KB can be observed"
			return res
		}
		return fail("verify", fmt.Sprintf("Windows Update reported success but installed build %s does not satisfy target %s and no restart is pending", afterBuild, targetBuild))
	case "uninstalled":
		afterBuild, afterKB, pending, aerr := readAfter()
		if aerr != nil {
			return fail("verify", "cannot verify Windows state after rollback: "+aerr.Error())
		}
		res.AfterBuild = afterBuild
		rebootNeeded := wua.RebootRequired || pending
		res.RestartPending = rebootNeeded
		res.RollbackAttempted = true
		removed := (kb != "" && !afterKB) || (targetBuild != "" && compareBuilds(afterBuild, res.BeforeBuild) < 0)
		if removed || rebootNeeded {
			res.Status, res.Healthy, res.RollbackSucceeded = "done", true, true
			if rebootNeeded && !removed {
				res.Note = "uninstall staged; restart required before removal is observed"
			} else if rebootNeeded {
				res.Note = "update removed; restart required to finish"
			} else {
				res.Note = "update removed and verified"
			}
			return res
		}
		return fail("verify", fmt.Sprintf("Windows Update reported successful removal but removal could not be observed for %s and no restart is pending", strings.TrimSpace(kb+" "+updateID)))
	default:
		return fail("wua", fmt.Sprintf("unexpected Windows Update Agent status %q", wua.Status))
	}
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
