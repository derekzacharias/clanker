package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
)

// withTestAuthorization attaches a valid, in-window authorization binding for
// unit tests that exercise adapters rather than the authorization gate.
func withTestAuthorization(op patchwire.Operation) patchwire.Operation {
	if op.AttemptID == "" {
		op.AttemptID = "PAT-" + op.ID
	}
	if op.AgentID == "" {
		op.AgentID = "AGT-TEST"
	}
	if op.Asset == "" {
		op.Asset = "web01"
	}
	now := time.Now().UTC()
	op.Authorization = &patchwire.Authorization{
		AttemptID: op.AttemptID, OperationID: op.ID, AgentID: op.AgentID, Asset: op.Asset,
		Status:      patchwire.AuthorizationStatusAuthorized,
		WindowStart: now.Add(-time.Hour), WindowEnd: now.Add(time.Hour),
		RebootPolicy: "manual", AllowReboot: op.AllowReboot,
	}
	return op
}

type fakeRunner struct {
	calls []Command
	// handler returns stdout, stderr, err for a command; nil repeats the last output.
	handler func(cmd Command) (string, string, error)
}

func (f *fakeRunner) run(ctx context.Context, cmd Command) (string, string, error) {
	f.calls = append(f.calls, cmd)
	if f.handler != nil {
		return f.handler(cmd)
	}
	return "", "", nil
}

func (f *fakeRunner) names() []string {
	out := make([]string, len(f.calls))
	for i, c := range f.calls {
		out[i] = c.Name
	}
	return out
}

func TestDebianPatchIsDeterministicAndIdempotent(t *testing.T) {
	op := withTestAuthorization(patchwire.Operation{
		ID: "POP-1", AgentID: "AGT-1", Asset: "web01", Platform: "debian",
		Kind: patchwire.KindPackageUpgrade, Manager: "apt", PackageName: "openssl",
		InstalledVersion: "3.0.11-1ubuntu3.1", TargetVersion: "3.0.13-1ubuntu3.9",
	})
	installed := "3.0.11-1ubuntu3.1"
	f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
		switch cmd.Name {
		case "id":
			return "0\n", "", nil
		case "dpkg-query":
			return installed, "", nil
		case "apt-get":
			if len(cmd.Args) > 0 && cmd.Args[0] == "-s" {
				return "Inst openssl [3.0.11-1ubuntu3.1] (3.0.13-1ubuntu3.9 Ubuntu:24.04 [amd64])", "", nil
			}
			installed = "3.0.13-1ubuntu3.9"
			return "Setting up openssl (3.0.13-1ubuntu3.9)", "", nil
		}
		return "", "", nil
	}}
	res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
	if res.Status != "done" || !res.Healthy || res.AfterVersion != "3.0.13-1ubuntu3.9" {
		t.Fatalf("result = %+v\ncalls=%v", res, f.calls)
	}
	if len(f.calls) < 5 {
		t.Fatalf("expected preflight/dry-run/apply/verify commands, got %v", f.calls)
	}
	foundApply := false
	for _, c := range f.calls {
		for _, a := range c.Args {
			if c.Name == "dpkg-query" && strings.HasPrefix(a, "-f=") {
				continue // fixed read-only format string, passed as an argv, never through a shell
			}
			if strings.ContainsAny(a, ";|&$`\n") {
				t.Fatalf("command argument contains shell metacharacters: %+v", c)
			}
		}
		if c.Name == "apt-get" && strings.Contains(strings.Join(c.Args, " "), "install --only-upgrade openssl=3.0.13-1ubuntu3.9") {
			foundApply = true
		}
	}
	if !foundApply {
		t.Fatalf("apply command missing: %+v", f.calls)
	}
	// A retry after a lost acknowledgement sees the target already installed and
	// must not run package management again.
	f2 := &fakeRunner{handler: func(cmd Command) (string, string, error) {
		if cmd.Name == "id" {
			return "0\n", "", nil
		}
		if cmd.Name == "dpkg-query" {
			return "3.0.13-1ubuntu3.9", "", nil
		}
		if cmd.Name == "apt-mark" || cmd.Name == "apt-cache" {
			return "", "", nil
		}
		t.Fatalf("idempotent retry ran %+v", cmd)
		return "", "", nil
	}}
	res2 := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f2.run})
	if res2.Status != "done" || !res2.AlreadyApplied || !res2.Healthy {
		t.Fatalf("retry result = %+v", res2)
	}
}

func TestDebianRefusesTransactionThatRemovesPackages(t *testing.T) {
	op := withTestAuthorization(patchwire.Operation{
		ID: "POP-2", Manager: "apt", PackageName: "openssl", TargetVersion: "3.0.13",
	})
	f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
		switch cmd.Name {
		case "id":
			return "0\n", "", nil
		case "dpkg-query":
			return "3.0.11", "", nil
		case "apt-get":
			return "Remv libssl3 [3.0.11]\nInst openssl [3.0.11] (3.0.13 Ubuntu:24.04 [amd64])", "", nil
		}
		return "", "", nil
	}}
	res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
	if res.Status != "failed" || !strings.Contains(res.Note, "remove packages") {
		t.Fatalf("result = %+v", res)
	}
	for _, c := range f.calls {
		if c.Name == "apt-get" && (len(c.Args) == 0 || c.Args[0] != "-s") {
			t.Fatalf("apply ran despite unsafe dry run: %+v", c)
		}
	}
}

func TestRPMPatchDryRunApplyVerify(t *testing.T) {
	op := withTestAuthorization(patchwire.Operation{
		ID: "POP-3", Manager: "dnf", PackageName: "openssl",
		InstalledVersion: "3.0.7-24.el9", TargetVersion: "3.0.7-28.el9",
	})
	installed := "3.0.7-24.el9"
	f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
		switch cmd.Name {
		case "id":
			return "0", "", nil
		case "rpm":
			return installed, "", nil
		case "dnf":
			args := strings.Join(cmd.Args, " ")
			if strings.Contains(args, "--assumeno") {
				return "Transaction Summary\nUpgrade openssl-3.0.7-28.el9", "", errors.New("exit status 1")
			}
			installed = "3.0.7-28.el9"
			return "Complete!", "", nil
		}
		return "", "", nil
	}}
	res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
	if res.Status != "done" || !res.Healthy || res.AfterVersion != "3.0.7-28.el9" {
		t.Fatalf("result = %+v\ncalls=%v", res, f.calls)
	}
	if res.Note != "update installed and verified" {
		t.Fatalf("note = %q", res.Note)
	}
}

func TestWindowsPatchValidatesKBAndUsesFixedUpdateAgentScript(t *testing.T) {
	bad := withTestAuthorization(patchwire.Operation{ID: "POP-BAD", Manager: "windows_update", KB: "KB1; Remove-Item C:\\"})
	f := &fakeRunner{}
	res := RunPatchOperation(context.Background(), bad, PatchOptions{Runner: f.run})
	if res.Status != "failed" || len(f.calls) != 0 {
		t.Fatalf("unsafe KB was not rejected before execution: %+v calls=%v", res, f.calls)
	}
	op := withTestAuthorization(patchwire.Operation{
		ID: "POP-4", Manager: "windows_update", KB: "KB5068865",
		InstalledVersion: "10.0.22631.5000", TargetBuild: "10.0.22631.6199", RestartRequired: true,
	})
	installedKB, build := false, "10.0.22631.5000"
	f = &fakeRunner{handler: func(cmd Command) (string, string, error) {
		if cmd.Name != "powershell.exe" {
			return "", "", nil
		}
		script := cmd.Args[len(cmd.Args)-1]
		switch {
		case strings.Contains(script, "Win32_OperatingSystem"):
			return build + "\n", "", nil
		case strings.Contains(script, "Get-HotFix"):
			if installedKB {
				return "true\n", "", nil
			}
			return "false\n", "", nil
		case strings.Contains(script, "Microsoft.Update.Session"):
			installedKB = true
			build = "10.0.22631.6199"
			return `{"status":"installed","stage":"installed","message":"update installed","download_result":2,"update_download_result":2,"install_result":2,"install_hresult":"0x00000000","reboot_required":true}` + "\n", "", nil
		case strings.Contains(script, "RebootPending"):
			return "true\n", "", nil
		}
		return "", "", nil
	}}
	res = RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
	if res.Status != "done" || !res.Healthy || res.AfterBuild != "10.0.22631.6199" || !res.RestartPending {
		t.Fatalf("result = %+v", res)
	}
	foundInstall := false
	for _, c := range f.calls {
		if c.Name == "powershell.exe" {
			script := c.Args[len(c.Args)-1]
			if strings.Contains(script, "Microsoft.Update.Session") && strings.Contains(strings.Join(c.Env, "\n"), "CLANKER_GUARD_WUA_KB=KB5068865") {
				foundInstall = true
				if strings.Contains(script, "RebootRequiredBehavior") {
					t.Fatalf("unsupported IUpdateInstaller.RebootRequiredBehavior assignment leaked into script")
				}
			}
		}
	}
	if !foundInstall {
		t.Fatalf("fixed Windows Update script not invoked: %+v", f.calls)
	}
}

func TestRollbackAndUnsupportedManagers(t *testing.T) {
	op := withTestAuthorization(patchwire.Operation{ID: "POP-R", Manager: "apt", PackageName: "openssl", Rollback: true, TargetVersion: "3.0.11", PreviousVersion: "3.0.11"})
	installed := "3.0.13"
	f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
		switch cmd.Name {
		case "id":
			return "0", "", nil
		case "dpkg-query":
			return installed, "", nil
		case "apt-get":
			if strings.Contains(strings.Join(cmd.Args, " "), "install openssl=3.0.11") && len(cmd.Args) > 0 && cmd.Args[0] != "-s" {
				installed = "3.0.11"
				return "Setting up openssl (3.0.11)", "", nil
			}
			return "Inst openssl [3.0.13] (3.0.11 Ubuntu:24.04 [amd64])", "", nil
		}
		return "", "", nil
	}}
	res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
	if res.Status != "done" || !res.Healthy || res.AfterVersion != "3.0.11" || !res.RollbackAttempted || !res.RollbackSucceeded {
		t.Fatalf("rollback result = %+v", res)
	}
	unsupported := withTestAuthorization(patchwire.Operation{ID: "POP-X", Manager: "bash", PackageName: "x", TargetVersion: "1"})
	if r := RunPatchOperation(context.Background(), unsupported, PatchOptions{Runner: f.run}); r.Status != "failed" || !strings.Contains(r.Note, "unsupported") {
		t.Fatalf("unsupported manager = %+v", r)
	}
}

func TestWindowsRollbackRemovesKB(t *testing.T) {
	op := withTestAuthorization(patchwire.Operation{ID: "POP-WR", Manager: "windows_update", KB: "KB5068865", Rollback: true, OriginalID: "POP-ORIG"})
	installedKB := true
	f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
		if cmd.Name != "powershell.exe" {
			return "", "", nil
		}
		script := cmd.Args[len(cmd.Args)-1]
		switch {
		case strings.Contains(script, "Win32_OperatingSystem"):
			return "10.0.22631.6199\n", "", nil
		case strings.Contains(script, "Get-HotFix"):
			if installedKB {
				return "true\n", "", nil
			}
			return "false\n", "", nil
		case strings.Contains(script, "Microsoft.Update.Session"):
			if !strings.Contains(strings.Join(cmd.Env, "\n"), "CLANKER_GUARD_WUA_ACTION=uninstall") {
				t.Fatalf("uninstall action not passed: %v", cmd.Env)
			}
			installedKB = false
			return `{"status":"uninstalled","stage":"uninstalled","message":"update uninstalled","uninstallable":true,"install_result":2,"install_hresult":"0x00000000","reboot_required":false}` + "\n", "", nil
		case strings.Contains(script, "RebootPending"):
			return "false\n", "", nil
		}
		return "", "", nil
	}}
	res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
	if res.Status != "done" || !res.Healthy || !res.RollbackAttempted || !res.RollbackSucceeded {
		t.Fatalf("windows rollback = %+v", res)
	}
	for _, c := range f.calls {
		if c.Name == "wusa.exe" {
			t.Fatalf("rollback must not promise WUSA uninstall: %+v", f.calls)
		}
	}
}

func TestPatchResultCarriesAttemptID(t *testing.T) {
	op := withTestAuthorization(patchwire.Operation{
		ID: "POP-ATT", AttemptID: "PAT-ATT", AgentID: "AGT-1", Asset: "web01", Platform: "debian",
		Kind: patchwire.KindPackageUpgrade, Manager: "unsupported", PackageName: "openssl",
	})
	res := RunPatchOperation(context.Background(), op, PatchOptions{})
	if res.OperationID != "POP-ATT" || res.AttemptID != "PAT-ATT" {
		t.Fatalf("result identity = %+v, want operation POP-ATT attempt PAT-ATT", res)
	}
}

func TestPatchAuthorizationBoundaries(t *testing.T) {
	start := time.Date(2026, 12, 25, 12, 55, 0, 0, time.UTC)
	end := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	op := patchwire.Operation{
		ID: "POP-AUTH", AttemptID: "PAT-AUTH", AgentID: "AGT-1", Asset: "web01",
		Manager: "apt", PackageName: "openssl", TargetVersion: "2.0",
		Authorization: &patchwire.Authorization{
			AttemptID: "PAT-AUTH", OperationID: "POP-AUTH", AgentID: "AGT-1", Asset: "web01",
			Status: patchwire.AuthorizationStatusAuthorized, WindowStart: start, WindowEnd: end,
		},
	}
	if err := ValidatePatchAuthorization(op, "AGT-1", start.Add(-time.Second)); err == nil {
		t.Fatal("window before start accepted")
	}
	if err := ValidatePatchAuthorization(op, "AGT-1", start); err != nil {
		t.Fatalf("exact window start rejected: %v", err)
	}
	if err := ValidatePatchAuthorization(op, "AGT-1", end.Add(-time.Nanosecond)); err != nil {
		t.Fatalf("in-window authorization rejected: %v", err)
	}
	if err := ValidatePatchAuthorization(op, "AGT-1", end); err == nil {
		t.Fatal("exact window end accepted")
	}
	if err := ValidatePatchAuthorization(op, "AGT-OTHER", start.Add(time.Minute)); err == nil {
		t.Fatal("wrong endpoint accepted")
	}
	malformed := op
	badAuth := *op.Authorization
	badAuth.WindowEnd = badAuth.WindowStart
	malformed.Authorization = &badAuth
	if err := ValidatePatchAuthorization(malformed, "AGT-1", start); err == nil {
		t.Fatal("malformed window accepted")
	}
	tampered := op
	badBinding := *op.Authorization
	badBinding.AttemptID = "PAT-OTHER"
	tampered.Authorization = &badBinding
	if err := ValidatePatchAuthorization(tampered, "AGT-1", start.Add(time.Minute)); err == nil {
		t.Fatal("wrong attempt binding accepted")
	}
	revoked := op
	badStatus := *op.Authorization
	badStatus.Status = "revoked"
	revoked.Authorization = &badStatus
	if err := ValidatePatchAuthorization(revoked, "AGT-1", start.Add(time.Minute)); err == nil {
		t.Fatal("revoked authorization accepted")
	}
}

func TestPatchAuthorizationFailsClosedBeforeRunner(t *testing.T) {
	badCases := []patchwire.Operation{
		{ID: "POP-NOAUTH", AttemptID: "PAT-1", AgentID: "AGT-1", Asset: "web01", Manager: "apt", PackageName: "openssl", TargetVersion: "2.0"},
	}
	for _, op := range badCases {
		f := &fakeRunner{}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "failed" || !strings.Contains(res.Note, "authorization") || len(f.calls) != 0 {
			t.Fatalf("malformed authorization was not refused before execution: res=%+v calls=%v", res, f.calls)
		}
	}
	// A legacy window that has already ended must not run either.
	op := withTestAuthorization(patchwire.Operation{
		ID: "POP-EXP", Manager: "apt", PackageName: "openssl", InstalledVersion: "1.0", TargetVersion: "2.0",
	})
	op.Authorization.WindowStart = time.Now().UTC().Add(-2 * time.Hour)
	op.Authorization.WindowEnd = time.Now().UTC().Add(-time.Hour)
	f := &fakeRunner{}
	res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
	if res.Status != "failed" || len(f.calls) != 0 || !strings.Contains(res.Note, "authorization") {
		t.Fatalf("expired authorization ran: res=%+v calls=%v", res, f.calls)
	}
}

func TestPatchWindowOverrunAndRebootWithheld(t *testing.T) {
	start := time.Date(2026, 12, 25, 12, 55, 0, 0, time.UTC)
	end := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	base := patchwire.Operation{
		ID: "POP-OVR", AttemptID: "PAT-OVR", AgentID: "AGT-1", Asset: "web01", Platform: "debian",
		Kind: patchwire.KindPackageUpgrade, Manager: "apt", PackageName: "openssl",
		InstalledVersion: "3.0.11-1ubuntu3.1", TargetVersion: "3.0.13-1ubuntu3.9", RestartRequired: true, AllowReboot: true,
	}
	base.Authorization = &patchwire.Authorization{
		AttemptID: "PAT-OVR", OperationID: "POP-OVR", AgentID: "AGT-1", Asset: "web01",
		Status: patchwire.AuthorizationStatusAuthorized, WindowStart: start, WindowEnd: end,
		RebootPolicy: "automatic", AllowReboot: true,
	}
	installed := "3.0.11-1ubuntu3.1"
	currentTime := start.Add(time.Minute)
	f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
		switch cmd.Name {
		case "id":
			return "0\n", "", nil
		case "dpkg-query":
			return installed, "", nil
		case "apt-get":
			if len(cmd.Args) > 0 && cmd.Args[0] == "-s" {
				return "Inst openssl [3.0.11-1ubuntu3.1] (3.0.13-1ubuntu3.9 Ubuntu:24.04 [amd64])", "", nil
			}
			installed = "3.0.13-1ubuntu3.9"
			currentTime = end.Add(time.Minute)
			return "Setting up openssl", "", nil
		}
		return "", "", nil
	}}
	res := RunPatchOperation(context.Background(), base, PatchOptions{
		Runner: f.run,
		Now:    func() time.Time { return currentTime },
	})
	if res.Status != "done" || !res.Healthy {
		t.Fatalf("installer should complete safely after starting inside window: %+v", res)
	}
	if !res.WindowOverrun || !PatchResultWindowOverrun(base, res.CompletedAt) {
		t.Fatalf("overrun not recorded: %+v", res)
	}
	if CanAutoReboot(base, res, "AGT-1", end.Add(-time.Second)) {
		t.Fatal("overrun result authorized reboot")
	}
	if CanAutoReboot(base, res, "AGT-1", end) {
		t.Fatal("reboot authorized at exact end boundary")
	}
	inWindow := res
	inWindow.WindowOverrun = false
	if !CanAutoReboot(base, inWindow, "AGT-1", end.Add(-time.Second)) {
		t.Fatal("valid in-window result should allow reboot")
	}
	if CanAutoReboot(base, inWindow, "AGT-OTHER", end.Add(-time.Second)) {
		t.Fatal("wrong endpoint authorized reboot")
	}
}
