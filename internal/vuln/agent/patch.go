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
          KBs=(Get-UpdateKBList $u); Hidden=[bool]$u.IsHidden; Superseded=[bool]$u.IsSuperseded;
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
    $out.update_id=$sel.UID; $out.revision=$sel.Rev; $out.kbs=$sel.KBs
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

type wuaOutcome struct {
	Action                string   `json:"action"`
	Stage                 string   `json:"stage"`
	Status                string   `json:"status"`
	Message               string   `json:"message"`
	UpdateID              string   `json:"update_id"`
	Revision              int      `json:"revision"`
	KBs                   []string `json:"kbs"`
	CandidateCount        int      `json:"candidate_count"`
	Hidden                bool     `json:"hidden"`
	Superseded            bool     `json:"superseded"`
	AlreadyInstalled      bool     `json:"already_installed"`
	Uninstallable         bool     `json:"uninstallable"`
	DownloadResult        int      `json:"download_result"`
	DownloadHResult       string   `json:"download_hresult"`
	UpdateDownloadResult  int      `json:"update_download_result"`
	UpdateDownloadHResult string   `json:"update_download_hresult"`
	InstallResult         int      `json:"install_result"`
	InstallHResult        string   `json:"install_hresult"`
	RebootRequired        bool     `json:"reboot_required"`
	Installed             bool     `json:"installed"`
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
		targetSatisfied := (targetBuild != "" && compareBuilds(afterBuild, targetBuild) >= 0) || (kb != "" && afterKB)
		if targetSatisfied {
			res.Status, res.Healthy = "done", true
			if rebootNeeded {
				res.Note = "update installed and observed; restart required to finish"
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
