package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

type edgeFake struct {
	beforeVersion string
	afterVersion  string
	running       bool
	scope         string
	channel       string
	arch          string
	publisher     string
	beforeSigOK   bool
	notFound      bool
	afterSigOK    bool
	privileged    string
	sigStatus     string
	sigSubject    string
	msiErr        error
	msiCode       string
	detections    int
	msiCalls      []Command
	sigCalls      int
	privCalls     int
	allCalls      []Command
}

func edgeDetectionJSON(version string, inst winapps.InstalledEdge, sigOK bool) string {
	found := inst.Found
	channel := inst.Channel
	if channel == "" {
		channel = "stable"
	}
	scope := inst.Scope
	if scope == "" {
		scope = "machine"
	}
	arch := inst.Architecture
	if arch == "" {
		arch = "x64"
	}
	publisher := inst.Publisher
	if publisher == "" {
		publisher = "Microsoft Corporation"
	}
	return fmt.Sprintf(`{"found":%t,"version":%q,"channel":%q,"scope":%q,"arch":%q,"publisher":%q,"path":"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe","running":%t,"binary_signature_ok":%t,"os_arch":"AMD64"}`,
		found, version, channel, scope, arch, publisher, inst.Running, sigOK)
}

func (f *edgeFake) run(_ context.Context, cmd Command) (string, string, error) {
	f.allCalls = append(f.allCalls, cmd)
	switch cmd.Name {
	case "powershell.exe":
		script := cmd.Args[len(cmd.Args)-1]
		switch {
		case strings.Contains(script, "IsInRole"):
			f.privCalls++
			priv := f.privileged
			if priv == "" {
				priv = "true"
			}
			return priv, "", nil
		case strings.Contains(script, "CLANKER_GUARD_APP_MSI"):
			f.sigCalls++
			status := f.sigStatus
			if status == "" {
				status = "Valid"
			}
			subject := f.sigSubject
			if subject == "" {
				subject = "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
			}
			return fmt.Sprintf(`{"status":%q,"subject":%q,"thumbprint":"AA"}`, status, subject), "", nil
		case strings.Contains(script, "binary_signature_ok"):
			f.detections++
			inst := winapps.InstalledEdge{
				Found: true, Channel: f.channel, Scope: f.scope, Architecture: f.arch,
				Publisher: f.publisher, Running: f.running,
			}
			if inst.Channel == "" {
				inst.Channel = "stable"
			}
			if inst.Scope == "" {
				inst.Scope = "machine"
			}
			if inst.Architecture == "" {
				inst.Architecture = "x64"
			}
			if inst.Publisher == "" {
				inst.Publisher = "Microsoft Corporation"
			}
			if f.notFound {
				return `{"found":false,"version":"","channel":"","scope":"","arch":"","publisher":"","path":"","running":false,"binary_signature_ok":false,"os_arch":"AMD64"}`, "", nil
			}
			if f.detections == 1 {
				return edgeDetectionJSON(f.beforeVersion, inst, f.beforeSigOK), "", nil
			}
			sigOK := true
			if f.afterSigOK == false {
				sigOK = false
			}
			return edgeDetectionJSON(f.afterVersion, inst, sigOK), "", nil
		}
		return "", "", nil
	case "msiexec.exe":
		f.msiCalls = append(f.msiCalls, cmd)
		if f.msiErr != nil {
			return "", "", f.msiErr
		}
		if f.msiCode != "" {
			return "", "", errors.New("exit status " + f.msiCode)
		}
		return "", "", nil
	}
	return "", "", nil
}

func edgeOperation(now time.Time) patchwire.Operation {
	op := patchwire.Operation{
		ID: "POP-EDGE", AttemptID: "PAT-EDGE", AgentID: "AGT-EDGE", Asset: "win11",
		Platform: "windows", Kind: patchwire.KindApplicationUpgrade, Manager: winapps.EdgeManager,
		PackageName: winapps.EdgeDisplayName, InstalledVersion: "159.0.4402.55",
		TargetVersion: "159.0.4402.78", UpdateID: winapps.UpdateID(winapps.AppMicrosoftEdge, winapps.ChannelStable, winapps.ArchX64),
		ApplicationID: winapps.AppMicrosoftEdge, ApplicationChannel: winapps.ChannelStable,
		PackageArchitecture: winapps.ArchX64,
	}
	op.Authorization = &patchwire.Authorization{
		AttemptID: op.AttemptID, OperationID: op.ID, AgentID: op.AgentID, Asset: op.Asset,
		Status:      patchwire.AuthorizationStatusAuthorized,
		WindowStart: now.Add(-time.Hour), WindowEnd: now.Add(time.Hour),
		RebootPolicy: "manual", AllowReboot: false,
	}
	return op
}

func edgeFakeOptions(t *testing.T, f *edgeFake, downloads *int) PatchOptions {
	t.Helper()
	rel, ok := winapps.Default().FindRelease(winapps.AppMicrosoftEdge, winapps.ChannelStable, winapps.ArchX64, "159.0.4402.78")
	if !ok {
		t.Fatal("release missing")
	}
	return PatchOptions{
		Runner: f.run, Now: func() time.Time { return time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC) },
		AppInstallerDir: t.TempDir(),
		AppDownload: func(_ context.Context, _ winapps.Release, dest string) (int64, string, error) {
			if downloads != nil {
				*downloads++
			}
			if err := os.WriteFile(dest, []byte("fake-msi"), 0o600); err != nil {
				return 0, "", err
			}
			return rel.SizeBytes, rel.SHA256, nil
		},
	}
}

func TestEdgeCuratedAdapterUpgradesAndVerifiesVersion(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	f := &edgeFake{beforeVersion: "159.0.4402.55", afterVersion: "159.0.4402.78", beforeSigOK: true, afterSigOK: true}
	downloads := 0
	opts := edgeFakeOptions(t, f, &downloads)
	res := RunPatchOperation(context.Background(), edgeOperation(now), opts)
	if res.Status != "done" || !res.Healthy || res.BeforeVersion != "159.0.4402.55" || res.AfterVersion != "159.0.4402.78" || !res.Changed || res.RestartPending {
		t.Fatalf("edge upgrade result = %+v", res)
	}
	if downloads != 1 || len(f.msiCalls) != 1 || f.sigCalls != 1 || f.privCalls != 1 || f.detections != 2 {
		t.Fatalf("edge call counts downloads=%d msi=%d sig=%d priv=%d detect=%d", downloads, len(f.msiCalls), f.sigCalls, f.privCalls, f.detections)
	}
	args := strings.Join(f.msiCalls[0].Args, " ")
	if !strings.HasPrefix(args, "/i /") || !strings.HasSuffix(args, ".msi /qn /norestart") || strings.Contains(args, "ALLOWDOWNGRADE") || strings.Contains(args, "REBOOT=") {
		t.Fatalf("msiexec args not fixed/vetted: %s", args)
	}
	if entries, _ := os.ReadDir(opts.AppInstallerDir); len(entries) != 0 {
		t.Fatalf("temporary installer not removed: %v", entries)
	}
}

func TestEdgeCuratedAdapterAlreadyCurrentNoop(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	f := &edgeFake{beforeVersion: "159.0.4402.78", afterVersion: "159.0.4402.78", beforeSigOK: true}
	downloads := 0
	res := RunPatchOperation(context.Background(), edgeOperation(now), edgeFakeOptions(t, f, &downloads))
	if res.Status != "done" || !res.Healthy || !res.AlreadyApplied || res.ChangeState != "noop" || res.BeforeVersion != res.AfterVersion {
		t.Fatalf("already current result = %+v", res)
	}
	if downloads != 0 || len(f.msiCalls) != 0 || f.sigCalls != 0 {
		t.Fatalf("already current ran installer/download: downloads=%d msi=%v", downloads, f.msiCalls)
	}
}

func TestEdgeCuratedAdapterRefusesRunningAppWithoutTermination(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	f := &edgeFake{beforeVersion: "159.0.4402.55", afterVersion: "159.0.4402.78", beforeSigOK: true, running: true}
	downloads := 0
	res := RunPatchOperation(context.Background(), edgeOperation(now), edgeFakeOptions(t, f, &downloads))
	if res.Status != "failed" || res.Stage != "preflight" || !strings.Contains(res.Note, "running") || !strings.Contains(res.Note, "close") {
		t.Fatalf("running app result = %+v", res)
	}
	if downloads != 0 || len(f.msiCalls) != 0 || f.sigCalls != 0 {
		t.Fatalf("running app invoked download/installer: downloads=%d msi=%v", downloads, f.msiCalls)
	}
}

func TestEdgeCuratedAdapterRejectsUnsupportedEnvironmentAndInvalidIdentity(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		op   func(*patchwire.Operation)
		f    *edgeFake
		want string
	}{
		{"missing catalog target", func(op *patchwire.Operation) { op.TargetVersion = "159.0.4402.99" }, &edgeFake{beforeVersion: "159.0.4402.55", beforeSigOK: true}, "curated trusted catalog"},
		{"unsupported channel op", func(op *patchwire.Operation) { op.ApplicationChannel = "beta" }, &edgeFake{beforeVersion: "159.0.4402.55", beforeSigOK: true}, "channel is unsupported"},
		{"unsupported arch op", func(op *patchwire.Operation) { op.PackageArchitecture = "arm64" }, &edgeFake{beforeVersion: "159.0.4402.55", beforeSigOK: true}, "architecture is unsupported"},
		{"per-user install", func(op *patchwire.Operation) {}, &edgeFake{beforeVersion: "159.0.4402.55", beforeSigOK: true, scope: "user"}, "per-user"},
		{"beta channel installed", func(op *patchwire.Operation) {}, &edgeFake{beforeVersion: "159.0.4402.55", beforeSigOK: true, channel: "beta"}, "channel beta"},
		{"arm64 installed", func(op *patchwire.Operation) {}, &edgeFake{beforeVersion: "159.0.4402.55", beforeSigOK: true, arch: "arm64"}, "architecture arm64"},
		{"installed newer than target", func(op *patchwire.Operation) {}, &edgeFake{beforeVersion: "159.0.4402.90", beforeSigOK: true}, "newer than the approved target"},
		{"expired authorization", func(op *patchwire.Operation) {
			op.Authorization.WindowEnd = now.Add(-time.Minute)
		}, &edgeFake{beforeVersion: "159.0.4402.55", beforeSigOK: true}, "authorization"},
		{"not installed", func(op *patchwire.Operation) {}, &edgeFake{notFound: true, beforeSigOK: true}, "not installed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op := edgeOperation(now)
			tc.op(&op)
			downloads := 0
			res := RunPatchOperation(context.Background(), op, edgeFakeOptions(t, tc.f, &downloads))
			if res.Status != "failed" || !strings.Contains(strings.ToLower(res.Note), strings.ToLower(tc.want)) {
				t.Fatalf("result = %+v, want failure containing %q", res, tc.want)
			}
			if downloads != 0 || len(tc.f.msiCalls) != 0 {
				t.Fatalf("invalid operation invoked download/msi: downloads=%d msi=%v", downloads, tc.f.msiCalls)
			}
		})
	}
}

func TestEdgeCuratedAdapterRejectsTamperedDownloadUnsignedOrWrongSigner(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	t.Run("checksum mismatch", func(t *testing.T) {
		f := &edgeFake{beforeVersion: "159.0.4402.55", afterVersion: "159.0.4402.78", beforeSigOK: true}
		opts := edgeFakeOptions(t, f, nil)
		opts.AppDownload = func(_ context.Context, _ winapps.Release, dest string) (int64, string, error) {
			_ = os.WriteFile(dest, []byte("tampered"), 0o600)
			return 295714816, strings.Repeat("0", 64), nil
		}
		res := RunPatchOperation(context.Background(), edgeOperation(now), opts)
		if res.Status != "failed" || res.Stage != "download" || !strings.Contains(res.Note, "metadata does not match") {
			t.Fatalf("checksum mismatch result = %+v", res)
		}
		if len(f.msiCalls) != 0 || f.sigCalls != 0 {
			t.Fatalf("tampered download reached verification/install: sig=%d msi=%v", f.sigCalls, f.msiCalls)
		}
	})
	t.Run("unsigned", func(t *testing.T) {
		f := &edgeFake{beforeVersion: "159.0.4402.55", afterVersion: "159.0.4402.78", beforeSigOK: true, sigStatus: "HashMismatch", sigSubject: ""}
		res := RunPatchOperation(context.Background(), edgeOperation(now), edgeFakeOptions(t, f, nil))
		if res.Status != "failed" || res.Stage != "verify" || !strings.Contains(res.Note, "Authenticode") {
			t.Fatalf("unsigned result = %+v", res)
		}
		if len(f.msiCalls) != 0 {
			t.Fatalf("unsigned MSI reached msiexec: %v", f.msiCalls)
		}
	})
	t.Run("wrong signer", func(t *testing.T) {
		f := &edgeFake{beforeVersion: "159.0.4402.55", afterVersion: "159.0.4402.78", beforeSigOK: true, sigSubject: "CN=Contoso, O=Contoso"}
		res := RunPatchOperation(context.Background(), edgeOperation(now), edgeFakeOptions(t, f, nil))
		if res.Status != "failed" || res.Stage != "verify" || !strings.Contains(res.Note, "signer") {
			t.Fatalf("wrong signer result = %+v", res)
		}
		if len(f.msiCalls) != 0 {
			t.Fatalf("wrong signer reached msiexec: %v", f.msiCalls)
		}
	})
	t.Run("missing privilege", func(t *testing.T) {
		f := &edgeFake{beforeVersion: "159.0.4402.55", beforeSigOK: true, privileged: "false"}
		res := RunPatchOperation(context.Background(), edgeOperation(now), edgeFakeOptions(t, f, nil))
		if res.Status != "failed" || res.Stage != "preflight" || !strings.Contains(res.Note, "privileges") {
			t.Fatalf("missing privilege result = %+v", res)
		}
		if len(f.msiCalls) != 0 {
			t.Fatalf("unprivileged adapter reached msiexec: %v", f.msiCalls)
		}
	})
}

func TestEdgeCuratedAdapterFailedInstallAndPostInstallHealth(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	t.Run("msiexec failure", func(t *testing.T) {
		f := &edgeFake{beforeVersion: "159.0.4402.55", afterVersion: "159.0.4402.78", beforeSigOK: true, msiErr: errors.New("exit status 1603")}
		res := RunPatchOperation(context.Background(), edgeOperation(now), edgeFakeOptions(t, f, nil))
		if res.Status != "failed" || res.Stage != "install" || res.Healthy || res.ChangeState != "failed" || res.InstallResultCode != 1603 {
			t.Fatalf("failed install result = %+v", res)
		}
	})
	t.Run("post-install version not target", func(t *testing.T) {
		f := &edgeFake{beforeVersion: "159.0.4402.55", afterVersion: "159.0.4402.55", beforeSigOK: true}
		res := RunPatchOperation(context.Background(), edgeOperation(now), edgeFakeOptions(t, f, nil))
		if res.Status != "failed" || res.Stage != "verify" || res.Healthy || !strings.Contains(res.Note, "does not match approved target") {
			t.Fatalf("version mismatch result = %+v", res)
		}
	})
	t.Run("post-install signature health failure", func(t *testing.T) {
		f := &edgeFake{beforeVersion: "159.0.4402.55", afterVersion: "159.0.4402.78", beforeSigOK: true, afterSigOK: false}
		res := RunPatchOperation(context.Background(), edgeOperation(now), edgeFakeOptions(t, f, nil))
		if res.Status != "failed" || res.Stage != "health" || res.Healthy || res.ChangeState != "installed_unhealthy" {
			t.Fatalf("health failure result = %+v", res)
		}
	})
	t.Run("msiexec restart required", func(t *testing.T) {
		f := &edgeFake{beforeVersion: "159.0.4402.55", afterVersion: "159.0.4402.78", beforeSigOK: true, afterSigOK: true, msiCode: "3010"}
		res := RunPatchOperation(context.Background(), edgeOperation(now), edgeFakeOptions(t, f, nil))
		if res.Status != "done" || !res.Healthy || !res.RestartPending || !res.RebootRequired {
			t.Fatalf("restart result = %+v", res)
		}
	})
}

type edgeRoundTripper func(*http.Request) (*http.Response, error)

func (fn edgeRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestDownloadEdgeInstallerRefusesRedirectTamperAndSizeMismatch(t *testing.T) {
	rel, _ := winapps.Default().FindRelease(winapps.AppMicrosoftEdge, winapps.ChannelStable, winapps.ArchX64, "159.0.4402.78")
	rel.SizeBytes = 3
	rel.SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" // sha256("abc")
	t.Run("valid", func(t *testing.T) {
		client := edgeHTTPClient(time.Second)
		client.Transport = edgeRoundTripper(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, ContentLength: 3, Body: io.NopCloser(strings.NewReader("abc")), Header: make(http.Header)}, nil
		})
		dest := filepath.Join(t.TempDir(), "edge.msi")
		n, sum, err := downloadEdgeInstaller(context.Background(), client, rel, dest)
		if err != nil || n != 3 || sum != rel.SHA256 {
			t.Fatalf("valid download n=%d sum=%q err=%v", n, sum, err)
		}
	})
	t.Run("hash mismatch removes file", func(t *testing.T) {
		client := edgeHTTPClient(time.Second)
		client.Transport = edgeRoundTripper(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, ContentLength: 3, Body: io.NopCloser(strings.NewReader("abd")), Header: make(http.Header)}, nil
		})
		dest := filepath.Join(t.TempDir(), "edge.msi")
		if _, _, err := downloadEdgeInstaller(context.Background(), client, rel, dest); err == nil {
			t.Fatal("tampered hash accepted")
		}
		if _, err := os.Stat(dest); !os.IsNotExist(err) {
			t.Fatalf("tampered file remained: %v", err)
		}
	})
	t.Run("size mismatch", func(t *testing.T) {
		client := edgeHTTPClient(time.Second)
		client.Transport = edgeRoundTripper(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, ContentLength: 4, Body: io.NopCloser(strings.NewReader("abcd")), Header: make(http.Header)}, nil
		})
		if _, _, err := downloadEdgeInstaller(context.Background(), client, rel, filepath.Join(t.TempDir(), "edge.msi")); err == nil {
			t.Fatal("size mismatch accepted")
		}
	})
	t.Run("redirect refused", func(t *testing.T) {
		client := edgeHTTPClient(time.Second)
		client.Transport = edgeRoundTripper(func(*http.Request) (*http.Response, error) {
			h := make(http.Header)
			h.Set("Location", "https://evil.example/payload.msi")
			return &http.Response{StatusCode: 302, Body: io.NopCloser(strings.NewReader("")), Header: h}, nil
		})
		dest := filepath.Join(t.TempDir(), "edge.msi")
		_, _, err := downloadEdgeInstaller(context.Background(), client, rel, dest)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "redirect") {
			t.Fatalf("redirect result = %v", err)
		}
	})
	t.Run("untrusted URL refused before request", func(t *testing.T) {
		bad := rel
		bad.InstallerURL = "https://evil.example/filestreamingservice/files/ebc5f4e8-0890-4f7a-9c48-c2bc1da1507f/MicrosoftEdgeEnterpriseX64.msi"
		client := edgeHTTPClient(time.Second)
		client.Transport = edgeRoundTripper(func(*http.Request) (*http.Response, error) {
			t.Fatal("untrusted URL triggered an HTTP request")
			return nil, nil
		})
		if _, _, err := downloadEdgeInstaller(context.Background(), client, bad, filepath.Join(t.TempDir(), "edge.msi")); err == nil {
			t.Fatal("untrusted URL accepted")
		}
	})
	t.Run("http status failure", func(t *testing.T) {
		client := edgeHTTPClient(time.Second)
		client.Transport = edgeRoundTripper(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		})
		if _, _, err := downloadEdgeInstaller(context.Background(), client, rel, filepath.Join(t.TempDir(), "edge.msi")); err == nil {
			t.Fatal("HTTP 404 accepted")
		}
	})
}

func TestEdgeDefaultCapabilityAndPreflight(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	makeCap := func(identity string, elevated, managed bool, at time.Time) patchwire.PatchCapability {
		f := &fakeRunner{}
		ok := patchwire.OKCheck(at)
		opts := capabilityProbeOptions("windows", "", identity, elevated, managed)
		opts.Now = func() time.Time { return at }
		opts.Runner = f.run
		opts.AdapterCheck, opts.SourceReachability, opts.UpdateDataFreshness = &ok, &ok, &ok
		return BuildPatchCapability(context.Background(), opts)
	}
	cap := makeCap(patchwire.ServiceWindowsSystemTask, true, true, now)
	if len(cap.ApplicationAdapters) != 1 {
		t.Fatalf("application adapters = %+v", cap.ApplicationAdapters)
	}
	app := cap.ApplicationAdapters[0]
	if !app.Ready || app.AppID != winapps.AppMicrosoftEdge || app.Manager != winapps.EdgeManager || app.Channel != winapps.ChannelStable || app.Architecture != winapps.ArchX64 {
		t.Fatalf("edge application capability = %+v", app)
	}
	op := edgeOperation(now)
	if err := PreflightPatchOperation(op, &cap); err != nil {
		t.Fatalf("ready edge preflight rejected: %v", err)
	}
	beta := op
	beta.ApplicationChannel = "beta"
	if err := PreflightPatchOperation(beta, &cap); err == nil || !strings.Contains(err.Error(), "channel") {
		t.Fatalf("beta edge preflight = %v", err)
	}
	optOut := makeCap(patchwire.ServiceWindowsSystemTask, true, false, now)
	if optOut.ApplicationAdapters[0].Ready || optOut.ApplicationAdapters[0].BlockedReason != patchwire.BlockedReasonAgentOptOut {
		t.Fatalf("opt-out app capability = %+v", optOut.ApplicationAdapters[0])
	}
	user := makeCap(patchwire.ServiceWindowsLogonTask, true, true, now)
	if user.ApplicationAdapters[0].Ready || user.ApplicationAdapters[0].BlockedReason != patchwire.BlockedReasonMissingPrivilege {
		t.Fatalf("logon app capability = %+v", user.ApplicationAdapters[0])
	}
	stale := makeCap(patchwire.ServiceWindowsSystemTask, true, true, now.Add(90*24*time.Hour))
	if stale.ApplicationAdapters[0].Ready || stale.ApplicationAdapters[0].BlockedReason != patchwire.BlockedReasonStaleUpdateData {
		t.Fatalf("stale app capability = %+v", stale.ApplicationAdapters[0])
	}
	noApp := cap
	noApp.ApplicationAdapters = nil
	if err := PreflightPatchOperation(op, &noApp); err == nil || !strings.Contains(err.Error(), "manager") {
		t.Fatalf("missing app adapter preflight = %v", err)
	}
}
