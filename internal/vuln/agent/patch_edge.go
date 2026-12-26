package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

const (
	edgeSignatureScript = `$ErrorActionPreference='Stop'
try {
  $p=[string]$env:CLANKER_GUARD_APP_MSI
  $s=Get-AuthenticodeSignature -FilePath $p
  [pscustomobject]@{
    status=[string]$s.Status;
    subject=if($s.SignerCertificate){[string]$s.SignerCertificate.Subject}else{''};
    thumbprint=if($s.SignerCertificate){[string]$s.SignerCertificate.Thumbprint}else{''};
  } | ConvertTo-Json -Compress
} catch {
  [pscustomobject]@{status='error'; subject=''; thumbprint=''; error=$_.Exception.Message} | ConvertTo-Json -Compress
}`
	edgePrivilegeScript = `$p=[Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent(); if($p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){'true'}else{'false'}`
)

var edgeExitCodeRe = regexp.MustCompile(`(?i)exit status\s+(\d+)`)

// WindowsAppInstallerCacheDir is the protected machine cache used for the
// temporary verified application installer. Service install restricts it to
// SYSTEM and Administrators. Empty outside a Windows/ProgramData environment.
func WindowsAppInstallerCacheDir() string {
	base := strings.TrimSpace(os.Getenv("ProgramData"))
	if base == "" {
		if runtime.GOOS != "windows" {
			return ""
		}
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "clanker-guard", "installer-cache")
}

func edgeInstallerDir(opts PatchOptions) string {
	if dir := strings.TrimSpace(opts.AppInstallerDir); dir != "" {
		return dir
	}
	return WindowsAppInstallerCacheDir()
}

func edgePSRunner(opts PatchOptions) CommandRunner {
	if opts.Runner != nil {
		return opts.Runner
	}
	return execRunner
}

func edgeCommandContext(ctx context.Context, opts PatchOptions, fallback time.Duration) (context.Context, context.CancelFunc) {
	timeout := opts.CommandTimeout
	if timeout <= 0 {
		timeout = fallback
	}
	return context.WithTimeout(ctx, timeout)
}

func runEdgePowerShell(ctx context.Context, run CommandRunner, opts PatchOptions, script string, env ...string) (string, string, error) {
	cctx, cancel := edgeCommandContext(ctx, opts, 5*time.Minute)
	defer cancel()
	return run(cctx, Command{
		Name: "powershell.exe",
		Args: []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script},
		Env:  env,
	})
}

func detectEdge(ctx context.Context, run CommandRunner, opts PatchOptions) (winapps.InstalledEdge, string, error) {
	out, errb, err := runEdgePowerShell(ctx, run, opts, winapps.EdgeDetectionScript)
	if err != nil {
		msg := strings.TrimSpace(errb)
		if msg == "" {
			msg = err.Error()
		}
		return winapps.InstalledEdge{}, "", fmt.Errorf("installed Microsoft Edge detection failed: %s", truncateNote(msg, 180))
	}
	inst, osArch, perr := winapps.ParseEdgeDetection([]byte(out))
	if perr != nil {
		return winapps.InstalledEdge{}, osArch, perr
	}
	return inst, osArch, nil
}

func edgePrivilegeOK(ctx context.Context, run CommandRunner, opts PatchOptions) (bool, error) {
	out, errb, err := runEdgePowerShell(ctx, run, opts, edgePrivilegeScript)
	if err != nil {
		msg := strings.TrimSpace(errb)
		if msg == "" {
			msg = err.Error()
		}
		return false, errors.New(msg)
	}
	return strings.EqualFold(strings.TrimSpace(out), "true"), nil
}

type edgeSignatureResult struct {
	Status     string `json:"status"`
	Subject    string `json:"subject"`
	Thumbprint string `json:"thumbprint"`
	Error      string `json:"error"`
}

func verifyEdgeMSISignature(ctx context.Context, run CommandRunner, opts PatchOptions, path string, release winapps.Release) (edgeSignatureResult, error) {
	out, errb, err := runEdgePowerShell(ctx, run, opts, edgeSignatureScript, envArgs("CLANKER_GUARD_APP_MSI", path)...)
	if err != nil {
		msg := strings.TrimSpace(errb)
		if msg == "" {
			msg = err.Error()
		}
		return edgeSignatureResult{}, fmt.Errorf("Authenticode verification failed to run: %s", truncateNote(msg, 180))
	}
	trimmed := strings.TrimSpace(out)
	var sig edgeSignatureResult
	if trimmed == "" || json.Unmarshal([]byte(trimmed), &sig) != nil {
		return edgeSignatureResult{}, errors.New("Authenticode verification returned unreadable output")
	}
	if !strings.EqualFold(strings.TrimSpace(sig.Status), "Valid") {
		return sig, fmt.Errorf("installer Authenticode signature is not valid (status %s)", firstNonEmptyEdge(sig.Status, "unknown"))
	}
	if !winapps.SignerAllowed(sig.Subject, release.SignerOrganization, release.SignerCommonNames) {
		return sig, fmt.Errorf("installer Authenticode signer %q is not the expected Microsoft Corporation signer", sig.Subject)
	}
	return sig, nil
}

func edgeHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("installer download redirected; refusing an untrusted redirect")
		},
	}
}

// downloadEdgeInstaller downloads the exact allowlisted Microsoft Enterprise
// MSI with TLS verification, refuses redirects, caps bytes, checks Content-Length,
// SHA-256 and exact size, and writes to a new protected temp file.
func downloadEdgeInstaller(ctx context.Context, client *http.Client, release winapps.Release, destPath string) (int64, string, error) {
	if err := winapps.ValidateInstallerURL(release.InstallerURL, release.Architecture); err != nil {
		return 0, "", err
	}
	if client == nil {
		client = edgeHTTPClient(20 * time.Minute)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", release.InstallerURL, nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, "", fmt.Errorf("download returned HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength >= 0 && resp.ContentLength != release.SizeBytes {
		return 0, "", fmt.Errorf("download Content-Length %d does not match approved size %d", resp.ContentLength, release.SizeBytes)
	}
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- destPath is built from validated catalog version + random suffix inside the protected installer cache directory
	if err != nil {
		return 0, "", fmt.Errorf("create protected installer file: %w", err)
	}
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(destPath)
	}
	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(f, hasher), io.LimitReader(resp.Body, release.SizeBytes+1))
	if err != nil {
		cleanup()
		return 0, "", fmt.Errorf("download stream failed: %w", err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return 0, "", fmt.Errorf("close installer file: %w", err)
	}
	if written != release.SizeBytes {
		_ = os.Remove(destPath)
		return 0, "", fmt.Errorf("downloaded size %d does not match approved size %d", written, release.SizeBytes)
	}
	sum := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(sum, release.SHA256) {
		_ = os.Remove(destPath)
		return 0, "", errors.New("downloaded installer SHA-256 does not match the curated vendor metadata")
	}
	return written, sum, nil
}

func firstNonEmptyEdge(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func truncateNote(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

func randomEdgeHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func edgeMSIExitCode(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	if m := edgeExitCodeRe.FindStringSubmatch(err.Error()); len(m) == 2 {
		var n int
		if _, perr := fmt.Sscanf(m[1], "%d", &n); perr == nil {
			return n
		}
	}
	return -1
}

// runEdgeApplication executes the narrowly curated Microsoft Edge Stable x64
// Enterprise MSI adapter. It accepts only typed app/channel/architecture/version
// identity; URL, checksum, signer and silent arguments are resolved exclusively
// from the compiled curated catalog. No running process is ever terminated.
func runEdgeApplication(ctx context.Context, run CommandRunner, op patchwire.Operation, res patchwire.Result, opts PatchOptions, revalidate func() error) patchwire.Result {
	fail := func(stage, note string) patchwire.Result {
		res.Status, res.Healthy, res.Stage, res.Note = "failed", false, stage, note
		if res.ChangeState == "" {
			res.ChangeState = "failed"
		}
		return res
	}
	if op.Rollback || op.OriginalID != "" {
		return fail("eligibility", "automated rollback is not supported for the curated Microsoft Edge adapter; restore a VM snapshot or follow Microsoft's manual Enterprise MSI rollback procedure under change control")
	}
	appID := strings.TrimSpace(op.ApplicationID)
	channel := strings.ToLower(strings.TrimSpace(op.ApplicationChannel))
	arch := strings.ToLower(strings.TrimSpace(op.PackageArchitecture))
	version := strings.TrimSpace(op.TargetVersion)
	if !strings.EqualFold(op.Platform, "windows") {
		return fail("eligibility", "Microsoft Edge curated adapter supports Windows only")
	}
	if !strings.EqualFold(appID, winapps.AppMicrosoftEdge) {
		return fail("eligibility", "application identity is not the allowlisted Microsoft Edge application")
	}
	if channel != winapps.ChannelStable {
		return fail("eligibility", "Microsoft Edge channel is unsupported; only stable is allowlisted")
	}
	if arch != winapps.ArchX64 {
		return fail("eligibility", "Microsoft Edge architecture is unsupported; only x64 is allowlisted")
	}
	if !strings.EqualFold(strings.TrimSpace(op.PackageName), winapps.EdgeDisplayName) {
		return fail("eligibility", "package name is not the curated Microsoft Edge application")
	}
	if op.KB != "" || op.TargetBuild != "" {
		return fail("eligibility", "curated application operation must not carry Windows OS KB or build fields")
	}
	expectedUpdateID := winapps.UpdateID(winapps.AppMicrosoftEdge, winapps.ChannelStable, winapps.ArchX64)
	if strings.TrimSpace(op.UpdateID) != "" && !strings.EqualFold(strings.TrimSpace(op.UpdateID), expectedUpdateID) {
		return fail("eligibility", "application update identity does not match the allowlisted Microsoft Edge Stable x64 identity")
	}
	release, ok := winapps.Default().FindRelease(appID, channel, arch, version)
	if !ok {
		return fail("eligibility", "Microsoft Edge target release is not in the curated trusted catalog")
	}
	if err := winapps.ValidateInstallerURL(release.InstallerURL, release.Architecture); err != nil {
		return fail("eligibility", "curated installer URL failed validation: "+err.Error())
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	if winapps.IsStale(release, now()) {
		return fail("eligibility", "curated Microsoft Edge release metadata is stale; refresh the allowlisted catalog before installing")
	}
	if opts.Runner == nil && runtime.GOOS != "windows" {
		return fail("eligibility", "Microsoft Edge curated adapter only executes on Windows")
	}
	run = edgePSRunner(opts)
	if elevated, perr := edgePrivilegeOK(ctx, run, opts); perr != nil {
		return fail("preflight", "cannot verify administrator/SYSTEM privileges: "+perr.Error())
	} else if !elevated {
		return fail("preflight", "administrator/SYSTEM privileges are required for the machine-wide Microsoft Edge Enterprise MSI")
	}
	before, _, derr := detectEdge(ctx, run, opts)
	if derr != nil {
		return fail("preflight", derr.Error())
	}
	if !before.Found {
		return fail("eligibility", "Microsoft Edge is not installed on this endpoint")
	}
	if before.Channel != winapps.ChannelStable {
		return fail("eligibility", "installed Microsoft Edge channel "+before.Channel+" is unsupported; only stable x64 machine installs are supported")
	}
	if before.Scope != winapps.ScopeMachine {
		return fail("eligibility", "per-user Microsoft Edge installs are unsupported; only machine-wide Enterprise MSI installs are supported")
	}
	if before.Architecture != winapps.ArchX64 {
		return fail("eligibility", "installed Microsoft Edge architecture "+before.Architecture+" is unsupported; only x64 is supported")
	}
	if !strings.Contains(strings.ToLower(before.Publisher), "microsoft") {
		return fail("eligibility", "installed Microsoft Edge publisher could not be verified as Microsoft Corporation")
	}
	if !winapps.VersionRe.MatchString(before.Version) {
		return fail("preflight", "installed Microsoft Edge version could not be read")
	}
	if !before.BinarySignatureOK {
		return fail("preflight", "installed Microsoft Edge binary Authenticode signature is not valid")
	}
	if before.Running {
		return fail("preflight", "Microsoft Edge is running; close all Edge browser processes before applying the update (silent app termination is not authorized)")
	}
	res.BeforeVersion = before.Version
	res.UpdateID = expectedUpdateID
	cmp := winapps.CompareVersions(before.Version, release.Version)
	if cmp == 0 {
		res.AfterVersion = before.Version
		res.Status, res.Healthy, res.Stage, res.AlreadyApplied, res.Changed, res.ChangeState = "done", true, "already_current", true, false, "noop"
		res.Note = "Microsoft Edge is already at the approved version " + release.Version + "; no installer was run"
		return res
	}
	if cmp > 0 {
		return fail("eligibility", fmt.Sprintf("installed Microsoft Edge version %s is newer than the approved target %s; refresh the curated catalog rather than downgrading", before.Version, release.Version))
	}
	dir := edgeInstallerDir(opts)
	if dir == "" {
		return fail("preflight", "protected application installer cache directory is unavailable")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fail("preflight", "cannot create protected application installer cache: "+err.Error())
	}
	destPath := filepath.Join(dir, "MicrosoftEdgeEnterpriseX64-"+release.Version+"-"+randomEdgeHex(8)+".msi")
	// Dest path is built from validated catalog version and crypto random suffix
	// inside the protected cache directory; no caller-supplied path is used.
	defer func() { _ = os.Remove(destPath) }()
	downloadCtx, cancelDownload := context.WithTimeout(ctx, 20*time.Minute)
	defer cancelDownload()
	if opts.AppDownload != nil {
		size, sum, err := opts.AppDownload(downloadCtx, release, destPath)
		if err != nil {
			return fail("download", err.Error())
		}
		if size != release.SizeBytes || !strings.EqualFold(sum, release.SHA256) {
			return fail("download", "downloaded installer metadata does not match the curated vendor size/checksum")
		}
	} else if _, _, err := downloadEdgeInstaller(downloadCtx, edgeHTTPClient(20*time.Minute), release, destPath); err != nil {
		return fail("download", err.Error())
	}
	info, statErr := os.Lstat(destPath)
	if statErr != nil || !info.Mode().IsRegular() {
		return fail("download", "downloaded installer is not a regular file")
	}
	sig, sigErr := verifyEdgeMSISignature(ctx, run, opts, destPath, release)
	if sigErr != nil {
		return fail("verify", sigErr.Error())
	}
	_ = sig
	// Revalidate authorization window and live capability immediately before the
	// only mutating command.
	if revalidate != nil {
		if err := revalidate(); err != nil {
			return fail("authorization", err.Error())
		}
	}
	installCtx, cancelInstall := edgeCommandContext(ctx, opts, 30*time.Minute)
	defer cancelInstall()
	_, installErr, runErr := run(installCtx, Command{
		Name: "msiexec.exe",
		Args: []string{"/i", destPath, "/qn", "/norestart"},
	})
	exitCode := edgeMSIExitCode(runErr)
	success := runErr == nil || exitCode == 0 || exitCode == 3010 || exitCode == 1641
	if !success {
		res.InstallResultCode = exitCode
		msg := strings.TrimSpace(installErr)
		if msg == "" && runErr != nil {
			msg = runErr.Error()
		}
		res.ChangeState = "failed"
		res.Note = fmt.Sprintf("Microsoft Edge MSI installation failed (exit %d): %s", exitCode, truncateNote(msg, 240))
		res.Status, res.Healthy, res.Stage = "failed", false, "install"
		return res
	}
	res.InstallResultCode = exitCode
	after, _, aerr := detectEdge(ctx, run, opts)
	if aerr != nil {
		res.ChangeState = "uncertain"
		return fail("verify", "cannot verify Microsoft Edge after installation: "+aerr.Error())
	}
	res.AfterVersion = after.Version
	if !after.Found || after.Version != release.Version {
		res.ChangeState = "uncertain"
		return fail("verify", fmt.Sprintf("installed Microsoft Edge version %q does not match approved target %s", after.Version, release.Version))
	}
	if !after.BinarySignatureOK || !strings.Contains(strings.ToLower(after.Publisher), "microsoft") {
		res.ChangeState = "installed_unhealthy"
		res.Changed = !strings.EqualFold(before.Version, after.Version)
		return fail("health", "Microsoft Edge installed but its binary Authenticode signature or publisher health check failed")
	}
	if after.Channel != winapps.ChannelStable || after.Scope != winapps.ScopeMachine || after.Architecture != winapps.ArchX64 {
		res.ChangeState = "installed_unhealthy"
		res.Changed = !strings.EqualFold(before.Version, after.Version)
		return fail("health", "Microsoft Edge installed but its channel, scope or architecture changed unexpectedly")
	}
	res.Status, res.Healthy, res.Stage = "done", true, "installed"
	res.Changed = !strings.EqualFold(before.Version, after.Version)
	res.ChangeState = "installed"
	if exitCode == 3010 || exitCode == 1641 {
		res.RestartPending, res.RebootRequired = true, true
		res.Note = fmt.Sprintf("Microsoft Edge updated from %s to %s via signed Enterprise MSI; Windows reported restart required", before.Version, after.Version)
	} else {
		res.Note = fmt.Sprintf("Microsoft Edge updated from %s to %s via signed Enterprise MSI; close and reopen Edge to use the new version", before.Version, after.Version)
	}
	res.Commands = append(res.Commands, patchwire.CommandResult{
		Phase: "verify", Command: "msiexec.exe /i <verified-msi> /qn /norestart", OK: true,
		Output: fmt.Sprintf("before=%s after=%s signer=%s sha256=%s", before.Version, after.Version, sig.Subject, release.SHA256),
	})
	return res
}
