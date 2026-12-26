package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
)

type wuaFake struct {
	build        string
	kbPresent    bool
	pending      bool
	wuaJSON      string
	afterBuild   string
	afterKB      *bool
	afterPending *bool
	calls        []Command
	wuaCalls     []Command
}

func (f *wuaFake) envValue(cmd Command, key string) string {
	prefix := key + "="
	for _, item := range cmd.Env {
		if strings.HasPrefix(item, prefix) {
			return strings.TrimPrefix(item, prefix)
		}
	}
	return ""
}

func (f *wuaFake) run(_ context.Context, cmd Command) (string, string, error) {
	f.calls = append(f.calls, cmd)
	if cmd.Name != "powershell.exe" {
		return "", "", fmt.Errorf("unexpected command %s", cmd.Name)
	}
	script := cmd.Args[len(cmd.Args)-1]
	switch {
	case strings.Contains(script, "Win32_OperatingSystem"):
		return f.build + "\n", "", nil
	case strings.Contains(script, "Get-HotFix"):
		if f.kbPresent {
			return "true\n", "", nil
		}
		return "false\n", "", nil
	case strings.Contains(script, "RebootPending"):
		if f.pending {
			return "true\n", "", nil
		}
		return "false\n", "", nil
	case strings.Contains(script, "Microsoft.Update.Session"):
		f.wuaCalls = append(f.wuaCalls, cmd)
		if strings.Contains(script, "RebootRequiredBehavior") {
			return "", "", fmt.Errorf("script assigns unsupported RebootRequiredBehavior")
		}
		if f.wuaJSON == "" {
			return "", "", fmt.Errorf("missing fake WUA output")
		}
		if f.afterBuild != "" {
			f.build = f.afterBuild
		}
		if f.afterKB != nil {
			f.kbPresent = *f.afterKB
		}
		if f.afterPending != nil {
			f.pending = *f.afterPending
		}
		return f.wuaJSON + "\n", "", nil
	default:
		return "", "", fmt.Errorf("unexpected PowerShell script: %s", script[:min(120, len(script))])
	}
}

func boolPtr(v bool) *bool { return &v }

func TestWindowsOfferedExactUpdateUsesDocumentedWUAAndStructuredParameters(t *testing.T) {
	updateID := "11111111-2222-3333-4444-555555555555"
	op := withTestAuthorization(patchwire.Operation{
		ID: "POP-WIN-OK", Platform: "windows", Manager: "windows_update",
		KB: "KB5068865", TargetBuild: "10.0.22631.6199", UpdateID: updateID, RevisionNumber: 2,
	})
	f := &wuaFake{
		build: "10.0.22631.5000", kbPresent: false, pending: false,
		afterBuild: "10.0.22631.6199", afterKB: boolPtr(true), afterPending: boolPtr(false),
		wuaJSON: `{"status":"installed","stage":"installed","message":"update installed","update_id":"` + updateID + `","revision":2,"kbs":["KB5068865"],"download_result":2,"download_hresult":"0x00000000","update_download_result":2,"update_download_hresult":"0x00000000","install_result":2,"install_hresult":"0x00000000","reboot_required":false}`,
	}
	res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
	if res.Status != "done" || !res.Healthy || res.AfterBuild != "10.0.22631.6199" || res.AlreadyApplied || res.RestartPending {
		t.Fatalf("successful windows result = %+v", res)
	}
	if res.UpdateID != updateID || res.RevisionNumber != 2 || res.DownloadResultCode != 2 || res.InstallResultCode != 2 || res.InstallHRESULT != "0x00000000" {
		t.Fatalf("windows identity/result fields = %+v", res)
	}
	if len(f.wuaCalls) != 1 {
		t.Fatalf("WUA calls = %d, want 1", len(f.wuaCalls))
	}
	cmd := f.wuaCalls[0]
	if got := f.envValue(cmd, "CLANKER_GUARD_WUA_ACTION"); got != "install" {
		t.Fatalf("action env = %q", got)
	}
	if got := f.envValue(cmd, "CLANKER_GUARD_WUA_KB"); got != "KB5068865" {
		t.Fatalf("kb env = %q", got)
	}
	if got := f.envValue(cmd, "CLANKER_GUARD_WUA_UPDATE_ID"); got != updateID {
		t.Fatalf("update id env = %q", got)
	}
	if got := f.envValue(cmd, "CLANKER_GUARD_WUA_REVISION"); got != "2" {
		t.Fatalf("revision env = %q", got)
	}
	script := cmd.Args[len(cmd.Args)-1]
	for _, forbidden := range []string{updateID, "KB5068865", "RebootRequiredBehavior"} {
		if strings.Contains(script, forbidden) {
			t.Fatalf("script interpolates or uses forbidden content %q", forbidden)
		}
	}
	for _, documented := range []string{"GetUpdateResult", "ResultCode", "HResult", "RebootRequired", "Microsoft.Update.Session"} {
		if !strings.Contains(script, documented) {
			t.Fatalf("WUA script missing documented interface marker %q", documented)
		}
	}
	for _, c := range f.calls {
		if c.Name == "wusa.exe" {
			t.Fatalf("WUA install must not invoke wusa.exe: %+v", f.calls)
		}
	}
}

func TestWindowsRejectsAmbiguousMissingHiddenAndSupersededUpdates(t *testing.T) {
	cases := []struct {
		name        string
		wuaJSON     string
		wantContain string
	}{
		{"multiple matching KBs", `{"status":"ambiguous","stage":"eligibility","candidate_count":2,"message":"multiple offered entries"}`, "multiple"},
		{"not offered", `{"status":"not_offered","stage":"eligibility","message":"no offered update"}`, "not offered"},
		{"hidden", `{"status":"hidden","stage":"eligibility","hidden":true,"message":"hidden"}`, "hidden"},
		{"superseded", `{"status":"superseded","stage":"eligibility","superseded":true,"message":"superseded"}`, "superseded"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op := withTestAuthorization(patchwire.Operation{
				ID: "POP-WIN-REJECT", Platform: "windows", Manager: "windows_update", KB: "KB5068865", TargetBuild: "10.0.22631.6199",
			})
			f := &wuaFake{build: "10.0.22631.5000", wuaJSON: tc.wuaJSON}
			res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
			if res.Status != "failed" || res.Healthy {
				t.Fatalf("result = %+v", res)
			}
			if res.Stage != "eligibility" || !strings.Contains(strings.ToLower(res.Note), strings.ToLower(tc.wantContain)) {
				t.Fatalf("failure stage/note = %q / %q", res.Stage, res.Note)
			}
		})
	}
}

func TestWindowsAlreadyPresentAndWrongBuildAreConservative(t *testing.T) {
	t.Run("target build already installed", func(t *testing.T) {
		op := withTestAuthorization(patchwire.Operation{
			ID: "POP-WIN-NOOP", Platform: "windows", Manager: "windows_update", KB: "KB5068865", TargetBuild: "10.0.22631.6199",
		})
		f := &wuaFake{build: "10.0.22631.6199"}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "done" || !res.Healthy || !res.AlreadyApplied || res.AfterBuild != "10.0.22631.6199" {
			t.Fatalf("already-fixed result = %+v", res)
		}
		if len(f.wuaCalls) != 0 {
			t.Fatalf("already-fixed update still invoked WUA: %+v", f.wuaCalls)
		}
	})
	t.Run("KB already installed", func(t *testing.T) {
		op := withTestAuthorization(patchwire.Operation{
			ID: "POP-WIN-KB", Platform: "windows", Manager: "windows_update", KB: "KB5068865",
		})
		f := &wuaFake{build: "10.0.22631.5000", kbPresent: true}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "done" || !res.Healthy || !res.AlreadyApplied {
			t.Fatalf("already-installed KB result = %+v", res)
		}
		if len(f.wuaCalls) != 0 {
			t.Fatalf("already-installed KB invoked WUA: %+v", f.wuaCalls)
		}
	})
	t.Run("exact identity reported already installed", func(t *testing.T) {
		op := withTestAuthorization(patchwire.Operation{
			ID: "POP-WIN-EXACT", Platform: "windows", Manager: "windows_update",
			UpdateID: "11111111-2222-3333-4444-555555555555", RevisionNumber: 1,
		})
		f := &wuaFake{build: "10.0.22631.5000", wuaJSON: `{"status":"already_installed","stage":"eligibility","already_installed":true,"update_id":"11111111-2222-3333-4444-555555555555","revision":1,"message":"already installed"}`}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "done" || !res.Healthy || !res.AlreadyApplied {
			t.Fatalf("exact already-installed result = %+v", res)
		}
	})
	t.Run("wrong build line rejected", func(t *testing.T) {
		op := withTestAuthorization(patchwire.Operation{
			ID: "POP-WIN-WRONG", Platform: "windows", Manager: "windows_update", KB: "KB5068865", TargetBuild: "10.0.26100.6199",
		})
		f := &wuaFake{build: "10.0.22631.5000"}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "failed" || res.Stage != "eligibility" || !strings.Contains(res.Note, "different Windows build line") {
			t.Fatalf("wrong build result = %+v", res)
		}
		if len(f.wuaCalls) != 0 {
			t.Fatalf("wrong build invoked WUA: %+v", f.wuaCalls)
		}
	})
}

func TestWindowsRejectsUnsafeIdentitiesBeforeRunningAnything(t *testing.T) {
	cases := []patchwire.Operation{
		{ID: "POP-BAD-KB", Platform: "windows", Manager: "windows_update", KB: "KB123456; Remove-Item C:\\"},
		{ID: "POP-BAD-ID", Platform: "windows", Manager: "windows_update", UpdateID: "not-a-guid"},
		{ID: "POP-NO-ID", Platform: "windows", Manager: "windows_update"},
		{ID: "POP-BAD-BUILD", Platform: "windows", Manager: "windows_update", KB: "KB5068865", TargetBuild: "10.0.22631;whoami"},
	}
	for _, op := range cases {
		t.Run(op.ID, func(t *testing.T) {
			f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
				t.Fatalf("unsafe operation executed command %+v", cmd)
				return "", "", nil
			}}
			res := RunPatchOperation(context.Background(), withTestAuthorization(op), PatchOptions{Runner: f.run})
			if res.Status != "failed" || len(f.calls) != 0 {
				t.Fatalf("unsafe operation result = %+v calls=%v", res, f.calls)
			}
		})
	}
}

func TestWindowsDownloadAndPartialInstallFailuresAreExplicit(t *testing.T) {
	cases := []struct {
		name        string
		wuaJSON     string
		wantStage   string
		wantContain []string
	}{
		{
			"download failed",
			`{"status":"download_failed","stage":"download","download_result":4,"download_hresult":"0x8024402C","update_download_result":4,"update_download_hresult":"0x8024402C","message":"download failed"}`,
			"download", []string{"4", "0x8024402C", "download"},
		},
		{
			"partial download",
			`{"status":"partial_download","stage":"download","download_result":3,"download_hresult":"0x00000000","update_download_result":3,"update_download_hresult":"0x00000000","message":"partial download"}`,
			"download", []string{"partial", "3"},
		},
		{
			"partial install result",
			`{"status":"partial","stage":"install","install_result":3,"install_hresult":"0x80248007","message":"partial install"}`,
			"install", []string{"partial", "3", "0x80248007"},
		},
		{
			"failed install result",
			`{"status":"install_failed","stage":"install","install_result":4,"install_hresult":"0x8024200B","message":"install failed"}`,
			"install", []string{"4", "0x8024200B"},
		},
		{
			"install result with error HRESULT",
			`{"status":"install_error","stage":"install","install_result":2,"install_hresult":"0x80248007","message":"error hresult"}`,
			"install", []string{"0x80248007"},
		},
		{
			"aborted install",
			`{"status":"aborted","stage":"install","install_result":5,"install_hresult":"0x00000000","message":"aborted"}`,
			"install", []string{"aborted", "5"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op := withTestAuthorization(patchwire.Operation{
				ID: "POP-WIN-FAIL", Platform: "windows", Manager: "windows_update", KB: "KB5068865", TargetBuild: "10.0.22631.6199",
			})
			f := &wuaFake{build: "10.0.22631.5000", wuaJSON: tc.wuaJSON}
			res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
			if res.Status != "failed" || res.Healthy {
				t.Fatalf("failure result = %+v", res)
			}
			if res.Stage != tc.wantStage {
				t.Fatalf("stage = %q, want %q (result=%+v)", res.Stage, tc.wantStage, res)
			}
			for _, needle := range tc.wantContain {
				if !strings.Contains(strings.ToLower(res.Note), strings.ToLower(needle)) {
					t.Fatalf("note %q missing %q", res.Note, needle)
				}
			}
		})
	}
}

func TestWindowsStagedSuccessAwaitsRebootAndWithholdsExpiredRestart(t *testing.T) {
	op := withTestAuthorization(patchwire.Operation{
		ID: "POP-WIN-STAGED", Platform: "windows", Manager: "windows_update",
		KB: "KB5068865", TargetBuild: "10.0.22631.6199", AllowReboot: true,
	})
	op.Authorization.AllowReboot = true
	f := &wuaFake{
		build: "10.0.22631.5000", kbPresent: false, pending: true,
		afterBuild: "10.0.22631.5000", afterKB: boolPtr(false), afterPending: boolPtr(true),
		wuaJSON: `{"status":"installed","stage":"installed","message":"update installed","download_result":2,"download_hresult":"0x00000000","update_download_result":2,"update_download_hresult":"0x00000000","install_result":2,"install_hresult":"0x00000000","reboot_required":true}`,
	}
	res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
	if res.Status != "done" || !res.Healthy || !res.RestartPending || !res.RebootRequired || !res.PriorPendingReboot {
		t.Fatalf("staged result = %+v", res)
	}
	if res.AfterBuild != "10.0.22631.5000" || res.AlreadyApplied {
		t.Fatalf("staged update must not claim new build or no-op: %+v", res)
	}
	if !strings.Contains(strings.ToLower(res.Note), "staged") || !strings.Contains(strings.ToLower(res.Note), "restart") {
		t.Fatalf("staged note = %q", res.Note)
	}
	if !CanAutoReboot(op, res, "", time.Now().UTC()) {
		t.Fatal("valid authorized restart was withheld for staged Windows update")
	}
	expired := op.Authorization.WindowEnd.UTC().Add(time.Second)
	if CanAutoReboot(op, res, "", expired) {
		t.Fatal("expired authorization was allowed to restart")
	}
}

func TestWindowsRollbackUnsupportedAndStagedOutcomes(t *testing.T) {
	op := withTestAuthorization(patchwire.Operation{
		ID: "POP-WIN-RB", Platform: "windows", Manager: "windows_update",
		KB: "KB5068865", Rollback: true, OriginalID: "POP-ORIG",
	})
	t.Run("WUA reports not uninstallable", func(t *testing.T) {
		f := &wuaFake{
			build: "10.0.22631.6199", kbPresent: true,
			wuaJSON: `{"status":"not_uninstallable","stage":"eligibility","uninstallable":false,"message":"not uninstallable"}`,
		}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "failed" || res.Stage != "eligibility" || !strings.Contains(res.Note, "not uninstallable") {
			t.Fatalf("unsupported rollback result = %+v", res)
		}
		for _, c := range f.calls {
			if c.Name == "wusa.exe" {
				t.Fatalf("unsupported rollback invoked wusa.exe: %+v", f.calls)
			}
		}
		if len(f.wuaCalls) != 1 || f.envValue(f.wuaCalls[0], "CLANKER_GUARD_WUA_ACTION") != "uninstall" {
			t.Fatalf("rollback WUA call = %+v", f.wuaCalls)
		}
	})
	t.Run("uninstall staged pending restart", func(t *testing.T) {
		f := &wuaFake{
			build: "10.0.22631.6199", kbPresent: true, pending: false,
			afterBuild: "10.0.22631.6199", afterKB: boolPtr(true), afterPending: boolPtr(true),
			wuaJSON: `{"status":"uninstalled","stage":"uninstalled","message":"update uninstalled","uninstallable":true,"install_result":2,"install_hresult":"0x00000000","reboot_required":true}`,
		}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "done" || !res.Healthy || !res.RestartPending || !res.RollbackAttempted || !res.RollbackSucceeded {
			t.Fatalf("staged rollback result = %+v", res)
		}
		if !strings.Contains(strings.ToLower(res.Note), "staged") {
			t.Fatalf("staged rollback note = %q", res.Note)
		}
	})
}

func TestWindowsExactIdentityMismatchFailsInstallationPreflight(t *testing.T) {
	approvedID := "11111111-2222-3333-4444-555555555555"
	otherID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	cases := []struct {
		name string
		wua  string
		want string
	}{
		{"wrong update id", `{"status":"installed","stage":"installed","update_id":"` + otherID + `","revision":2,"download_result":2,"update_download_result":2,"install_result":2,"install_hresult":"0x00000000","reboot_required":false}`, "expected approved"},
		{"wrong revision", `{"status":"installed","stage":"installed","update_id":"` + approvedID + `","revision":1,"download_result":2,"update_download_result":2,"install_result":2,"install_hresult":"0x00000000","reboot_required":false}`, "expected approved revision"},
		{"missing identity in result", `{"status":"installed","stage":"installed","download_result":2,"update_download_result":2,"install_result":2,"install_hresult":"0x00000000","reboot_required":false}`, "did not include the approved exact UpdateID"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op := withTestAuthorization(patchwire.Operation{
				ID: "POP-WIN-IDMISMATCH", Platform: "windows", Manager: "windows_update",
				KB: "KB5068865", TargetBuild: "10.0.22631.6199", UpdateID: approvedID, RevisionNumber: 2,
			})
			f := &wuaFake{
				build:      "10.0.22631.5000",
				afterBuild: "10.0.22631.6199", afterKB: boolPtr(true), afterPending: boolPtr(false),
				wuaJSON: tc.wua,
			}
			res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
			if res.Status != "failed" || res.Stage != "eligibility" || res.Healthy {
				t.Fatalf("identity mismatch result = %+v", res)
			}
			if !strings.Contains(res.Note, tc.want) {
				t.Fatalf("note = %q, want %q", res.Note, tc.want)
			}
			// The install mutation was never allowed to verify/return done.
			for _, c := range f.calls {
				if c.Name != "powershell.exe" {
					t.Fatalf("identity mismatch invoked unexpected runner %+v", c)
				}
			}
		})
	}
}
