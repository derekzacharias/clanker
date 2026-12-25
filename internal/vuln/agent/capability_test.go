package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
)

func capabilityProbeOptions(platform, osRelease, identity string, elevated, managed bool) CapabilityProbeOptions {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	ok := patchwire.OKCheck(now)
	return CapabilityProbeOptions{
		Platform:            platform,
		OSRelease:           osRelease,
		ServiceIdentity:     identity,
		ManagedPatching:     managed,
		Now:                 func() time.Time { return now },
		Elevated:            func() bool { return elevated },
		AdapterCheck:        &ok,
		SourceReachability:  &ok,
		UpdateDataFreshness: &ok,
	}
}

func TestLinuxUserWatcherCannotPatch(t *testing.T) {
	cap := BuildPatchCapability(context.Background(), capabilityProbeOptions("linux", "ID=ubuntu\nID_LIKE=debian\n", patchwire.ServiceSystemdUser, false, true))
	if cap.Ready || cap.BlockedReason != patchwire.BlockedReasonMissingPrivilege {
		t.Fatalf("user watcher capability = %+v", cap)
	}
	if cap.Service.Ready() || cap.Privilege.Ready() {
		t.Fatalf("user watcher service/privilege checks unexpectedly ready: %+v", cap)
	}
	op := withTestAuthorization(patchwire.Operation{ID: "POP-USER", AgentID: "AGT-1", Asset: "web01", Platform: "debian", Manager: "apt", PackageName: "openssl", TargetVersion: "2.0"})
	if err := PreflightPatchOperation(op, &cap); err == nil || !strings.Contains(err.Error(), "privileged system service") {
		t.Fatalf("user watcher preflight = %v", err)
	}
	f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
		t.Fatalf("user watcher ran installer command %+v", cmd)
		return "", "", nil
	}}
	res := RunPatchOperation(context.Background(), op, PatchOptions{
		Runner: f.run,
		CapabilityProbe: func(context.Context, patchwire.Operation) patchwire.PatchCapability {
			return cap
		},
	})
	if res.Status != "failed" || len(f.calls) != 0 || !strings.Contains(res.Note, "capability") {
		t.Fatalf("user watcher result = %+v calls=%v", res, f.calls)
	}
}

func TestLinuxSystemManagedPathPreflightsAndApplies(t *testing.T) {
	cap := BuildPatchCapability(context.Background(), capabilityProbeOptions("linux", "ID=ubuntu\nID_LIKE=debian\n", patchwire.ServiceSystemdSystem, true, true))
	if !cap.Ready || cap.BlockedReason != "" || cap.Platform != "debian" || cap.Adapter != "apt" {
		t.Fatalf("system capability = %+v", cap)
	}
	op := withTestAuthorization(patchwire.Operation{
		ID: "POP-SYS", AgentID: "AGT-1", Asset: "web01", Platform: "debian", Manager: "apt",
		PackageName: "openssl", TargetVersion: "3.0.13",
	})
	installed := "3.0.11"
	f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
		switch cmd.Name {
		case "id":
			return "0\n", "", nil
		case "dpkg-query":
			return installed, "", nil
		case "apt-get":
			if strings.Contains(strings.Join(cmd.Args, " "), "--simulate") || (len(cmd.Args) > 0 && cmd.Args[0] == "-s") {
				return "Inst openssl (3.0.13 Ubuntu:24.04 [amd64])", "", nil
			}
			installed = "3.0.13"
			return "installed", "", nil
		}
		return "", "", nil
	}}
	res := RunPatchOperation(context.Background(), op, PatchOptions{
		Runner: f.run,
		CapabilityProbe: func(context.Context, patchwire.Operation) patchwire.PatchCapability {
			return cap
		},
	})
	if res.Status != "done" || !res.Healthy || res.AfterVersion != "3.0.13" {
		t.Fatalf("system patch result = %+v calls=%v", res, f.calls)
	}
}

func TestUnsupportedPlatformRemainsVisibleAndBlocked(t *testing.T) {
	cap := BuildPatchCapability(context.Background(), capabilityProbeOptions("linux", "ID=alpine\n", patchwire.ServiceSystemdSystem, true, true))
	if cap.Ready || cap.BlockedReason != patchwire.BlockedReasonUnsupportedOS {
		t.Fatalf("unsupported platform capability = %+v", cap)
	}
	if cap.AdapterCheck.Ready() || cap.AdapterCheck.Reason != patchwire.BlockedReasonUnsupportedOS {
		t.Fatalf("unsupported adapter check = %+v", cap.AdapterCheck)
	}
	if cap.ObservedAt.IsZero() || cap.SourceReachability.ObservedAt.IsZero() {
		t.Fatalf("capability timestamps missing: %+v", cap)
	}
	op := withTestAuthorization(patchwire.Operation{ID: "POP-UNSUP", Platform: "debian", Manager: "apt"})
	if err := PreflightPatchOperation(op, &cap); err == nil {
		t.Fatal("unsupported platform passed preflight")
	}
}

func TestWindowsLogonFallbackCannotAdvertiseManagedExecution(t *testing.T) {
	for _, identity := range []string{patchwire.ServiceWindowsLogonTask, patchwire.ServiceWindowsStartup, patchwire.ServiceForeground} {
		t.Run(identity, func(t *testing.T) {
			// Even an elevated interactive session is not a protected machine task.
			for _, elevated := range []bool{false, true} {
				cap := BuildPatchCapability(context.Background(), capabilityProbeOptions("windows", "", identity, elevated, true))
				if cap.Ready || cap.BlockedReason != patchwire.BlockedReasonMissingPrivilege {
					t.Fatalf("%s elevated=%v capability=%+v", identity, elevated, cap)
				}
				op := withTestAuthorization(patchwire.Operation{ID: "POP-WIN", Platform: "windows", Manager: "windows_update", KB: "KB5068865"})
				if err := PreflightPatchOperation(op, &cap); err == nil {
					t.Fatalf("%s elevated=%v passed preflight", identity, elevated)
				}
			}
		})
	}
}

func TestWindowsMachineTaskReportsCapabilityBeforePatching(t *testing.T) {
	cap := BuildPatchCapability(context.Background(), capabilityProbeOptions("windows", "", patchwire.ServiceWindowsSystemTask, true, true))
	if !cap.Ready || cap.BlockedReason != "" || cap.Platform != "windows" || cap.Adapter != "windows_update" {
		t.Fatalf("windows machine capability = %+v", cap)
	}
	op := withTestAuthorization(patchwire.Operation{
		ID: "POP-WINOK", AgentID: "AGT-WIN", Asset: "win01", Platform: "windows", Manager: "windows_update",
		KB: "KB5068865", TargetBuild: "10.0.22631.6199",
	})
	installedKB, build := false, "10.0.22631.5000"
	f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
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
			return `{"status":"installed","stage":"installed","message":"update installed","download_result":2,"update_download_result":2,"install_result":2,"install_hresult":"0x00000000","reboot_required":false}` + "\n", "", nil
		case strings.Contains(script, "RebootPending"):
			return "false\n", "", nil
		}
		return "", "", nil
	}}
	res := RunPatchOperation(context.Background(), op, PatchOptions{
		Runner: f.run,
		CapabilityProbe: func(context.Context, patchwire.Operation) patchwire.PatchCapability {
			return cap
		},
	})
	if res.Status != "done" || !res.Healthy || res.AfterBuild != "10.0.22631.6199" {
		t.Fatalf("windows machine patch result = %+v calls=%v", res, f.calls)
	}
}

func TestOptOutAndCapabilityErrorTypes(t *testing.T) {
	cap := BuildPatchCapability(context.Background(), capabilityProbeOptions("linux", "ID=ubuntu\n", patchwire.ServiceSystemdSystem, true, false))
	if cap.Ready || cap.BlockedReason != patchwire.BlockedReasonAgentOptOut {
		t.Fatalf("opt-out capability = %+v", cap)
	}
	if !strings.Contains(patchwire.CapabilityBlockedMessage(cap.BlockedReason, "web01"), "managed-patching enable") {
		t.Fatal("opt-out message missing opt-in instruction")
	}
	err := PreflightPatchOperation(patchwire.Operation{ID: "POP", Platform: "debian", Manager: "apt"}, &cap)
	var cerr *PatchCapabilityError
	if !errors.As(err, &cerr) || cerr.Reason != patchwire.BlockedReasonAgentOptOut {
		t.Fatalf("preflight error = %#v", err)
	}
}
