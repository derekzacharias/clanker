package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
)

type linuxFake struct {
	installed     string
	arch          string
	aptSim        string
	aptCandidate  string
	dnfSim        string
	nextApt       string
	nextRpm       string
	applyErr      error
	applyMutate   bool
	health        string
	healthErr     error
	audit         string
	status        string
	now           *time.Time
	deadlineNow   *time.Time
	blockPhase    string
	extraCalls    []Command
	aptCalls      []Command
	dnfCalls      []Command
	queryAfterErr bool
}

func (f *linuxFake) run(ctx context.Context, cmd Command) (string, string, error) {
	f.extraCalls = append(f.extraCalls, cmd)
	args := strings.Join(cmd.Args, " ")
	switch cmd.Name {
	case "id":
		return "0\n", "", nil
	case "apt-mark":
		return "", "", nil
	case "apt-cache":
		if f.aptCandidate == "" {
			return "", "", nil
		}
		return "Candidate: " + f.aptCandidate + "\n", "", nil
	case "dpkg-query":
		if strings.Contains(args, "${Architecture}") {
			if f.arch == "" {
				return "amd64", "", nil
			}
			return f.arch, "", nil
		}
		if strings.Contains(args, "${Status}") {
			if f.status != "" {
				return f.status, "", nil
			}
			return "install ok installed", "", nil
		}
		if f.queryAfterErr && strings.Contains(cmd.Args[len(cmd.Args)-1], "openssl") {
			// First query is before; a caller can set installed to signal after.
		}
		return f.installed, "", nil
	case "dpkg":
		return f.audit, "", nil
	case "apt-get":
		f.aptCalls = append(f.aptCalls, cmd)
		if f.blockPhase == "simulate" && len(cmd.Args) > 0 && cmd.Args[0] == "-s" {
			<-ctx.Done()
			return "", "", ctx.Err()
		}
		if len(cmd.Args) > 0 && cmd.Args[0] == "-s" {
			if f.aptSim != "" {
				return f.aptSim, "", nil
			}
			return "Inst openssl [1.0] (2.0 Ubuntu:24.04 [amd64])", "", nil
		}
		if f.blockPhase == "install" {
			<-ctx.Done()
			return "", "", ctx.Err()
		}
		if f.applyErr != nil {
			if f.applyMutate {
				f.installed = "1.5"
			}
			return "E: apply failed", "", f.applyErr
		}
		if f.now != nil {
			*f.now = *f.deadlineNow
		}
		f.installed = "2.0"
		if f.nextApt != "" {
			f.installed = f.nextApt
		}
		if f.applyMutate {
			f.installed = "1.5"
		}
		return "Setting up openssl", "", nil
	case "rpm":
		if strings.Contains(args, "%{ARCH}") {
			return f.arch, "", nil
		}
		return f.installed, "", nil
	case "dnf":
		f.dnfCalls = append(f.dnfCalls, cmd)
		if strings.Contains(args, "--assumeno") {
			if f.blockPhase == "simulate" {
				<-ctx.Done()
				return "", "", ctx.Err()
			}
			if f.dnfSim != "" {
				return f.dnfSim, "", nil
			}
			return "Transaction Summary\nUpgrade openssl-2.0.el9", "", errors.New("exit status 1")
		}
		if strings.Contains(args, "check") {
			if f.healthErr != nil {
				return f.health, "check output", f.healthErr
			}
			if f.health != "" {
				return f.health, "", nil
			}
			return "Complete!", "", nil
		}
		if f.blockPhase == "install" {
			<-ctx.Done()
			return "", "", ctx.Err()
		}
		if f.applyErr != nil {
			if f.applyMutate {
				f.installed = "1.5.el9"
			}
			return "Error: transaction failed", "", f.applyErr
		}
		f.installed = "2.0.el9"
		if f.nextRpm != "" {
			f.installed = f.nextRpm
		}
		if f.applyMutate {
			f.installed = "1.5.el9"
		}
		return "Complete!", "", nil
	}
	return "", "", nil
}

func (f *linuxFake) hasMutatingApt() bool {
	for _, c := range f.aptCalls {
		if len(c.Args) == 0 || c.Args[0] != "-s" {
			return true
		}
	}
	return false
}

func (f *linuxFake) hasMutatingDNF() bool {
	for _, c := range f.dnfCalls {
		args := strings.Join(c.Args, " ")
		if strings.Contains(args, "--assumeno") || strings.Contains(args, " check") || strings.HasPrefix(args, "-q check") {
			continue
		}
		return true
	}
	return false
}

func TestAptExactOfferedEpochRevisionAndArchitecture(t *testing.T) {
	op := withTestAuthorization(patchwire.Operation{
		ID: "POP-APT-EPOCH", Manager: "apt", PackageName: "openssl:amd64",
		InstalledVersion: "1:2.4.0-1ubuntu1", TargetVersion: "1:2.4.1-1ubuntu1",
	})
	f := &linuxFake{
		installed: "1:2.4.0-1ubuntu1", arch: "amd64", nextApt: "1:2.4.1-1ubuntu1",
		aptSim: "Inst openssl:amd64 [1:2.4.0-1ubuntu1] (1:2.4.1-1ubuntu1 Ubuntu:24.04 [amd64])\nConf openssl:amd64 (1:2.4.1-1ubuntu1 Ubuntu:24.04 [amd64])",
	}
	res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
	if res.Status != "done" || !res.Healthy || res.AfterVersion != "1:2.4.1-1ubuntu1" || !res.Changed || res.ChangeState != "installed" {
		t.Fatalf("apt epoch/arch result = %+v", res)
	}
	if f.installed != "2.0" {
		// handler completed successfully on target; verify mutating command had exact spec
	}
	foundApply := false
	for _, c := range f.aptCalls {
		joined := strings.Join(c.Args, " ")
		if len(c.Args) > 0 && c.Args[0] != "-s" && strings.Contains(joined, "openssl:amd64=1:2.4.1-1ubuntu1") {
			foundApply = true
		}
	}
	if !foundApply {
		t.Fatalf("apt apply did not use exact epoch/revision+arch: %+v", f.aptCalls)
	}
	if len(res.Commands) == 0 || res.Commands[0].Phase == "" {
		t.Fatalf("per-command results missing: %+v", res.Commands)
	}
}

func TestAptAndRPMAlreadyCurrentAreNoOps(t *testing.T) {
	t.Run("apt", func(t *testing.T) {
		op := withTestAuthorization(patchwire.Operation{ID: "POP-APT-NOOP", Manager: "apt", PackageName: "openssl", TargetVersion: "2.0"})
		f := &linuxFake{installed: "2.0"}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "done" || !res.Healthy || !res.AlreadyApplied || res.Changed || res.ChangeState != "noop" {
			t.Fatalf("apt no-op = %+v", res)
		}
		if len(f.aptCalls) != 0 {
			t.Fatalf("apt no-op invoked apt-get: %+v", f.aptCalls)
		}
	})
	t.Run("rpm", func(t *testing.T) {
		op := withTestAuthorization(patchwire.Operation{ID: "POP-RPM-NOOP", Manager: "dnf", PackageName: "openssl", TargetVersion: "2.0.el9"})
		f := &linuxFake{installed: "2.0.el9"}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "done" || !res.Healthy || !res.AlreadyApplied || res.Changed || res.ChangeState != "noop" {
			t.Fatalf("rpm no-op = %+v", res)
		}
		if len(f.dnfCalls) != 0 {
			t.Fatalf("rpm no-op invoked dnf/rpm: %+v", f.dnfCalls)
		}
	})
}

func TestAptPreflightRejectsHeldPinnedUnavailableLockDiskPendingRestart(t *testing.T) {
	makeOp := func() patchwire.Operation {
		return withTestAuthorization(patchwire.Operation{ID: "POP-APT-PRE", Manager: "apt", PackageName: "openssl", TargetVersion: "2.0"})
	}
	cases := []struct {
		name   string
		mutate func(*linuxFake, *PatchOptions)
		want   string
	}{
		{"held", func(f *linuxFake, o *PatchOptions) {
			f.blockPhase = ""
		}, ""},
		{"lock", func(f *linuxFake, o *PatchOptions) {
			o.CheckLocks = func(string) error { return errors.New("lock held by apt") }
		}, "lock"},
		{"disk", func(f *linuxFake, o *PatchOptions) {
			o.DiskFree = func(string) (uint64, error) { return 1024, nil }
		}, "disk space"},
		{"pending restart", func(f *linuxFake, o *PatchOptions) {
			o.PendingRestart = func() (bool, string) { return true, "/var/run/reboot-required" }
		}, "restart"},
		{"root", func(f *linuxFake, o *PatchOptions) {
			_ = f
		}, ""},
	}
	for _, tc := range cases {
		if tc.want == "" {
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			f := &linuxFake{installed: "1.0"}
			opts := PatchOptions{Runner: f.run}
			tc.mutate(f, &opts)
			res := RunPatchOperation(context.Background(), makeOp(), opts)
			if res.Status != "failed" || res.Stage != "preflight" || !strings.Contains(strings.ToLower(res.Note), tc.want) {
				t.Fatalf("preflight result = %+v", res)
			}
			if f.hasMutatingApt() || len(f.aptCalls) != 0 {
				t.Fatalf("failed preflight invoked apt-get: %+v", f.aptCalls)
			}
		})
	}

	t.Run("apt-mark held output", func(t *testing.T) {
		op := makeOp()
		f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
			switch cmd.Name {
			case "id":
				return "0", "", nil
			case "apt-mark":
				return "openssl\n", "", nil
			}
			if cmd.Name == "apt-get" {
				t.Fatalf("held package invoked apt-get: %+v", cmd)
			}
			return "", "", nil
		}}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "failed" || !strings.Contains(res.Note, "held") {
			t.Fatalf("held package result = %+v", res)
		}
	})

	t.Run("apt pinned candidate none", func(t *testing.T) {
		op := makeOp()
		f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
			switch cmd.Name {
			case "id":
				return "0", "", nil
			case "dpkg-query":
				return "1.0", "", nil
			case "apt-cache":
				return "openssl:\n  Installed: 1.0\n  Candidate: (none)\n", "", nil
			}
			if cmd.Name == "apt-get" {
				t.Fatalf("pinned package invoked apt-get: %+v", cmd)
			}
			return "", "", nil
		}}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "failed" || !strings.Contains(res.Note, "do not offer") {
			t.Fatalf("pinned candidate result = %+v", res)
		}
	})

	t.Run("source unavailable", func(t *testing.T) {
		f := &linuxFake{installed: "1.0", aptSim: "E: Unable to locate package openssl\n"}
		res := RunPatchOperation(context.Background(), makeOp(), PatchOptions{Runner: f.run})
		if res.Status != "failed" || !strings.Contains(res.Note, "do not offer") || f.hasMutatingApt() {
			t.Fatalf("source unavailable result = %+v calls=%+v", res, f.aptCalls)
		}
	})
}

func TestAptRejectsDependencyRemovalAndUnexpectedDependency(t *testing.T) {
	cases := []struct {
		name string
		sim  string
		want string
	}{
		{"removal", "Remv libssl3 [3.0.11]\nInst openssl [1.0] (2.0 Ubuntu:24.04 [amd64])", "remove packages"},
		{"unexpected dependency", "Inst openssl [1.0] (2.0 Ubuntu:24.04 [amd64])\nInst libssl3 [3.0.11] (3.0.13 Ubuntu:24.04 [amd64])", "outside the approved scope"},
		{"downgrade", "Inst openssl [1.0] (2.0 Ubuntu:24.04 [amd64])\nInst libfoo [2.0] (1.0 Ubuntu:24.04 [amd64])", "outside the approved scope"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op := withTestAuthorization(patchwire.Operation{ID: "POP-APT-DEP", Manager: "apt", PackageName: "openssl", TargetVersion: "2.0"})
			f := &linuxFake{installed: "1.0", aptSim: tc.sim}
			res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
			if res.Status != "failed" || res.Stage != "simulate" || !strings.Contains(res.Note, tc.want) {
				t.Fatalf("apt dependency result = %+v", res)
			}
			if f.hasMutatingApt() {
				t.Fatalf("unsafe apt simulation still ran mutating command: %+v", f.aptCalls)
			}
		})
	}
}

func TestAptVersionMismatchFailurePartialAndUnhealthy(t *testing.T) {
	t.Run("simulation wrong exact version", func(t *testing.T) {
		op := withTestAuthorization(patchwire.Operation{ID: "POP-APT-MISMATCH", Manager: "apt", PackageName: "openssl", TargetVersion: "2.0"})
		f := &linuxFake{installed: "1.0", aptSim: "Inst openssl [1.0] (2.1 Ubuntu:24.04 [amd64])"}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "failed" || res.Stage != "simulate" || !strings.Contains(res.Note, "expected exact approved target") || f.hasMutatingApt() {
			t.Fatalf("mismatch result = %+v calls=%+v", res, f.aptCalls)
		}
	})
	t.Run("apply failure no change", func(t *testing.T) {
		op := withTestAuthorization(patchwire.Operation{ID: "POP-APT-FAIL", Manager: "apt", PackageName: "openssl", TargetVersion: "2.0"})
		f := &linuxFake{installed: "1.0", applyErr: errors.New("dpkg error")}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "failed" || res.ChangeState != "failed" || res.Changed || res.AfterVersion != "1.0" {
			t.Fatalf("apply failure result = %+v", res)
		}
	})
	t.Run("apply partial failure", func(t *testing.T) {
		op := withTestAuthorization(patchwire.Operation{ID: "POP-APT-PART", Manager: "apt", PackageName: "openssl", TargetVersion: "2.0"})
		f := &linuxFake{installed: "1.0", applyErr: errors.New("postinst failed"), applyMutate: true}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "failed" || res.ChangeState != "partial" || !res.Changed || res.AfterVersion != "1.5" || !strings.Contains(res.Note, "partially") {
			t.Fatalf("partial failure result = %+v", res)
		}
	})
	t.Run("post version mismatch", func(t *testing.T) {
		op := withTestAuthorization(patchwire.Operation{ID: "POP-APT-VERIFY", Manager: "apt", PackageName: "openssl", TargetVersion: "2.0"})
		f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
			switch cmd.Name {
			case "id":
				return "0", "", nil
			case "dpkg-query":
				if strings.Contains(strings.Join(cmd.Args, " "), "${Status}") {
					return "install ok installed", "", nil
				}
				if strings.Contains(strings.Join(cmd.Args, " "), "query") {
					return "1.0", "", nil
				}
				return "1.0", "", nil
			case "apt-get":
				if len(cmd.Args) > 0 && cmd.Args[0] == "-s" {
					return "Inst openssl [1.0] (2.0 Ubuntu:24.04 [amd64])", "", nil
				}
				return "Setting up openssl", "", nil
			}
			return "", "", nil
		}}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "failed" || res.Stage != "verify" || !strings.Contains(res.Note, "did not change") {
			t.Fatalf("post version mismatch result = %+v", res)
		}
	})
	t.Run("unhealthy package status", func(t *testing.T) {
		op := withTestAuthorization(patchwire.Operation{ID: "POP-APT-UNHEALTHY", Manager: "apt", PackageName: "openssl", TargetVersion: "2.0"})
		installed := "1.0"
		f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
			switch cmd.Name {
			case "id":
				return "0", "", nil
			case "dpkg-query":
				if strings.Contains(strings.Join(cmd.Args, " "), "${Status}") {
					return "install ok half-configured", "", nil
				}
				return installed, "", nil
			case "apt-get":
				if len(cmd.Args) > 0 && cmd.Args[0] == "-s" {
					return "Inst openssl [1.0] (2.0 Ubuntu:24.04 [amd64])", "", nil
				}
				installed = "2.0"
				return "Setting up openssl", "", nil
			}
			return "", "", nil
		}}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "failed" || res.Stage != "verify" || res.Healthy || !strings.Contains(res.Note, "not healthy") {
			t.Fatalf("unhealthy status result = %+v", res)
		}
	})
	t.Run("dpkg audit unhealthy", func(t *testing.T) {
		op := withTestAuthorization(patchwire.Operation{ID: "POP-APT-AUDIT", Manager: "apt", PackageName: "openssl", TargetVersion: "2.0"})
		installed := "1.0"
		f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
			switch cmd.Name {
			case "id":
				return "0", "", nil
			case "dpkg-query":
				if strings.Contains(strings.Join(cmd.Args, " "), "${Status}") {
					return "install ok installed", "", nil
				}
				return installed, "", nil
			case "apt-get":
				if len(cmd.Args) > 0 && cmd.Args[0] == "-s" {
					return "Inst openssl [1.0] (2.0 Ubuntu:24.04 [amd64])", "", nil
				}
				installed = "2.0"
				return "Setting up openssl", "", nil
			case "dpkg":
				return "The following packages are only half configured: openssl", "", nil
			}
			return "", "", nil
		}}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "failed" || res.ChangeState != "installed_unhealthy" || !strings.Contains(res.Note, "dpkg audit") {
			t.Fatalf("dpkg audit result = %+v", res)
		}
	})
	t.Run("timeout during simulate", func(t *testing.T) {
		op := withTestAuthorization(patchwire.Operation{ID: "POP-APT-TIMEOUT", Manager: "apt", PackageName: "openssl", TargetVersion: "2.0"})
		f := &linuxFake{installed: "1.0", blockPhase: "simulate"}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run, CommandTimeout: 20 * time.Millisecond})
		if res.Status != "failed" || res.Stage != "simulate" || !strings.Contains(strings.ToLower(res.Note), "timed out") || f.hasMutatingApt() {
			t.Fatalf("timeout result = %+v calls=%+v", res, f.aptCalls)
		}
	})
	t.Run("reboot required after success", func(t *testing.T) {
		op := withTestAuthorization(patchwire.Operation{ID: "POP-APT-REBOOT", Manager: "apt", PackageName: "openssl", TargetVersion: "2.0", RestartRequired: true})
		f := &linuxFake{installed: "1.0"}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "done" || !res.Healthy || !res.RestartPending || !res.RebootRequired || !strings.Contains(res.Note, "restart required") {
			t.Fatalf("reboot result = %+v", res)
		}
	})
}

func TestAptExpiredApprovalDuringPreflightBlocksMutation(t *testing.T) {
	start := time.Date(2026, 12, 25, 12, 55, 0, 0, time.UTC)
	end := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	op := withTestAuthorization(patchwire.Operation{
		ID: "POP-APT-EXP", Manager: "apt", PackageName: "openssl", TargetVersion: "2.0",
	})
	op.Authorization.WindowStart = start
	op.Authorization.WindowEnd = end
	now := start.Add(time.Minute)
	f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
		switch cmd.Name {
		case "id":
			return "0", "", nil
		case "dpkg-query":
			return "1.0", "", nil
		case "apt-get":
			if len(cmd.Args) > 0 && cmd.Args[0] == "-s" {
				// Dry run takes until after the authorization window closes.
				now = end.Add(time.Minute)
				return "Inst openssl [1.0] (2.0 Ubuntu:24.04 [amd64])", "", nil
			}
			t.Fatalf("expired approval invoked mutating apt-get: %+v", cmd)
		}
		return "", "", nil
	}}
	res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run, Now: func() time.Time { return now }})
	if res.Status != "failed" || res.Stage != "authorization" || !strings.Contains(res.Note, "authorization") {
		t.Fatalf("expired approval result = %+v", res)
	}
}

func TestRPMExactOfferedEpochArchitectureAndUnhealthy(t *testing.T) {
	op := withTestAuthorization(patchwire.Operation{
		ID: "POP-RPM-EPOCH", Manager: "dnf", PackageName: "openssl",
		TargetVersion: "1:3.0.7-28.el9", PackageArchitecture: "x86_64",
	})
	f := &linuxFake{
		installed: "1:3.0.7-24.el9", arch: "x86_64", nextRpm: "1:3.0.7-28.el9",
		dnfSim: "Transaction Summary\nUpgrade openssl-1:3.0.7-28.el9.x86_64\n",
	}
	res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
	if res.Status != "done" || !res.Healthy || res.AfterVersion != "1:3.0.7-28.el9" || !res.Changed || res.ChangeState != "installed" {
		t.Fatalf("rpm epoch/arch result = %+v", res)
	}
	foundApply := false
	for _, c := range f.dnfCalls {
		joined := strings.Join(c.Args, " ")
		if !strings.Contains(joined, "--assumeno") && strings.Contains(joined, "openssl-1:3.0.7-28.el9.x86_64") && !strings.Contains(joined, " check") {
			foundApply = true
		}
	}
	if !foundApply {
		t.Fatalf("rpm apply missing exact NEVRA: %+v", f.dnfCalls)
	}
}

func TestRPMDNFTableRowsAcceptExactCandidateAndRejectScope(t *testing.T) {
	base := func() patchwire.Operation {
		return withTestAuthorization(patchwire.Operation{
			ID: "POP-RPM-TABLE", Manager: "dnf", PackageName: "gzip",
			TargetVersion: "1.12-2.el9_8", PackageArchitecture: "x86_64",
		})
	}
	t.Run("space separated transaction row", func(t *testing.T) {
		f := &linuxFake{
			installed: "1.12-1.el9", arch: "x86_64", nextRpm: "1.12-2.el9_8",
			dnfSim: "Dependencies resolved.\nUpgrading:\n gzip        x86_64       1.12-2.el9_8       baseos       156 k\n\nTransaction Summary\nUpgrade  1 Package\n",
		}
		res := RunPatchOperation(context.Background(), base(), PatchOptions{Runner: f.run})
		if res.Status != "done" || !res.Healthy || res.AfterVersion != "1.12-2.el9_8" || !res.Changed {
			t.Fatalf("space-separated dnf simulation result = %+v", res)
		}
	})
	t.Run("space separated unexpected dependency", func(t *testing.T) {
		f := &linuxFake{
			installed: "1.12-1.el9", arch: "x86_64",
			dnfSim: "Upgrading:\n gzip        x86_64       1.12-2.el9_8       baseos       156 k\n libfoo      x86_64       2.0-1.el9          baseos       20 k\n",
		}
		res := RunPatchOperation(context.Background(), base(), PatchOptions{Runner: f.run})
		if res.Status != "failed" || res.Stage != "simulate" || !strings.Contains(res.Note, "outside the approved scope") {
			t.Fatalf("unexpected dependency result = %+v", res)
		}
		if f.hasMutatingDNF() {
			t.Fatalf("rejected space-separated simulation ran mutating dnf: %+v", f.dnfCalls)
		}
	})
	t.Run("space separated missing target", func(t *testing.T) {
		f := &linuxFake{
			installed: "1.12-1.el9", arch: "x86_64",
			dnfSim: "Upgrading:\n libfoo      x86_64       2.0-1.el9          baseos       20 k\n",
		}
		res := RunPatchOperation(context.Background(), base(), PatchOptions{Runner: f.run})
		if res.Status != "failed" || res.Stage != "simulate" || !strings.Contains(res.Note, "do not offer") {
			t.Fatalf("missing target result = %+v", res)
		}
	})
}

func TestRPMRejectsExcludedDependencyRemovalDowngradeAndErrors(t *testing.T) {
	cases := []struct {
		name string
		sim  string
		err  error
		want string
	}{
		{"excluded", "All matches were filtered out by exclude filtering for argument: openssl-2.0.el9", nil, "do not offer"},
		{"versionlock", "Package openssl is version locked", nil, "held"},
		{"removal", "Transaction Summary\nRemoving libssl3-3.0.11.el9\nUpgrade openssl-2.0.el9", nil, "remove packages"},
		{"unexpected dependency", "Transaction Summary\nUpgrade openssl-2.0.el9\nUpgrade libfoo-2.0.el9", nil, "outside the approved scope"},
		{"wrong version", "Transaction Summary\nUpgrade openssl-2.1.el9", nil, "do not offer"},
		{"signature error", "Error: GPG check FAILED", nil, "signature"},
		{"not offered", "No match for argument: openssl-2.0.el9", nil, "do not offer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			op := withTestAuthorization(patchwire.Operation{ID: "POP-RPM-REJECT", Manager: "dnf", PackageName: "openssl", TargetVersion: "2.0.el9"})
			f := &linuxFake{installed: "1.0.el9", dnfSim: tc.sim}
			res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
			if res.Status != "failed" || res.Stage != "simulate" || !strings.Contains(strings.ToLower(res.Note), strings.ToLower(tc.want)) {
				t.Fatalf("rpm simulation reject result = %+v", res)
			}
			if f.hasMutatingDNF() {
				t.Fatalf("unsafe rpm simulation ran mutating command: %+v", f.dnfCalls)
			}
		})
	}
}

func TestRPMApplyFailurePartialMismatchTimeoutAndHealth(t *testing.T) {
	base := func() patchwire.Operation {
		return withTestAuthorization(patchwire.Operation{ID: "POP-RPM-T", Manager: "dnf", PackageName: "openssl", TargetVersion: "2.0.el9"})
	}
	t.Run("apply failure no change", func(t *testing.T) {
		f := &linuxFake{installed: "1.0.el9", dnfSim: "Transaction Summary\nUpgrade openssl-2.0.el9", applyErr: errors.New("transaction failed")}
		res := RunPatchOperation(context.Background(), base(), PatchOptions{Runner: f.run})
		if res.Status != "failed" || res.ChangeState != "failed" || res.Changed {
			t.Fatalf("rpm apply failure = %+v", res)
		}
	})
	t.Run("apply partial change", func(t *testing.T) {
		f := &linuxFake{installed: "1.0.el9", dnfSim: "Transaction Summary\nUpgrade openssl-2.0.el9", applyErr: errors.New("scriptlet failed"), applyMutate: true}
		res := RunPatchOperation(context.Background(), base(), PatchOptions{Runner: f.run})
		if res.Status != "failed" || res.ChangeState != "partial" || !res.Changed || !strings.Contains(res.Note, "partially") {
			t.Fatalf("rpm partial failure = %+v", res)
		}
	})
	t.Run("post version mismatch", func(t *testing.T) {
		f := &linuxFake{installed: "1.0.el9", dnfSim: "Transaction Summary\nUpgrade openssl-2.0.el9"}
		// Override apply to leave version unchanged.
		orig := f.run
		runner := func(ctx context.Context, cmd Command) (string, string, error) {
			if cmd.Name == "dnf" && !strings.Contains(strings.Join(cmd.Args, " "), "--assumeno") && !strings.Contains(strings.Join(cmd.Args, " "), "check") {
				return "Complete!", "", nil
			}
			return orig(ctx, cmd)
		}
		res := RunPatchOperation(context.Background(), base(), PatchOptions{Runner: runner})
		if res.Status != "failed" || res.Stage != "verify" || !strings.Contains(res.Note, "did not change") {
			t.Fatalf("rpm mismatch = %+v", res)
		}
	})
	t.Run("timeout during install", func(t *testing.T) {
		f := &linuxFake{installed: "1.0.el9", dnfSim: "Transaction Summary\nUpgrade openssl-2.0.el9", blockPhase: "install"}
		res := RunPatchOperation(context.Background(), base(), PatchOptions{Runner: f.run, CommandTimeout: 20 * time.Millisecond})
		if res.Status != "failed" || !strings.Contains(strings.ToLower(res.Note), "timed out") {
			t.Fatalf("rpm timeout = %+v", res)
		}
	})
	t.Run("unhealthy check output", func(t *testing.T) {
		f := &linuxFake{installed: "1.0.el9", dnfSim: "Transaction Summary\nUpgrade openssl-2.0.el9", health: "Problem: package openssl requires libfoo"}
		res := RunPatchOperation(context.Background(), base(), PatchOptions{Runner: f.run})
		if res.Status != "failed" || res.ChangeState != "installed_unhealthy" || !strings.Contains(res.Note, "unhealthy") {
			t.Fatalf("rpm unhealthy = %+v", res)
		}
	})
	t.Run("unhealthy check error", func(t *testing.T) {
		f := &linuxFake{installed: "1.0.el9", dnfSim: "Transaction Summary\nUpgrade openssl-2.0.el9", health: "Error: broken", healthErr: errors.New("exit status 1")}
		res := RunPatchOperation(context.Background(), base(), PatchOptions{Runner: f.run})
		if res.Status != "failed" || res.ChangeState != "installed_unhealthy" {
			t.Fatalf("rpm unhealthy error = %+v", res)
		}
	})
	t.Run("reboot required", func(t *testing.T) {
		op := base()
		op.RestartRequired = true
		f := &linuxFake{installed: "1.0.el9", dnfSim: "Transaction Summary\nUpgrade openssl-2.0.el9"}
		res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run})
		if res.Status != "done" || !res.Healthy || !res.RestartPending || !res.RebootRequired {
			t.Fatalf("rpm reboot result = %+v", res)
		}
	})
}

func TestRPMExpiredApprovalAndPreflightChecksBlockMutation(t *testing.T) {
	start := time.Date(2026, 12, 25, 12, 55, 0, 0, time.UTC)
	end := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	op := withTestAuthorization(patchwire.Operation{
		ID: "POP-RPM-EXP", Manager: "dnf", PackageName: "openssl", TargetVersion: "2.0.el9",
	})
	op.Authorization.WindowStart = start
	op.Authorization.WindowEnd = end
	now := start.Add(time.Minute)
	f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
		switch cmd.Name {
		case "id":
			return "0", "", nil
		case "rpm":
			return "1.0.el9", "", nil
		case "dnf":
			joined := strings.Join(cmd.Args, " ")
			if strings.Contains(joined, "--assumeno") {
				now = end.Add(time.Minute)
				return "Transaction Summary\nUpgrade openssl-2.0.el9", "", errors.New("exit status 1")
			}
			t.Fatalf("expired approval invoked mutating dnf: %+v", cmd)
		}
		return "", "", nil
	}}
	res := RunPatchOperation(context.Background(), op, PatchOptions{Runner: f.run, Now: func() time.Time { return now }})
	if res.Status != "failed" || res.Stage != "authorization" || !strings.Contains(res.Note, "authorization") {
		t.Fatalf("rpm expired approval = %+v", res)
	}

	t.Run("lock", func(t *testing.T) {
		f := &linuxFake{installed: "1.0.el9"}
		res := RunPatchOperation(context.Background(), withTestAuthorization(patchwire.Operation{ID: "POP-RPM-LOCK", Manager: "dnf", PackageName: "openssl", TargetVersion: "2.0.el9"}), PatchOptions{
			Runner: f.run, CheckLocks: func(string) error { return errors.New("rpm lock held") },
		})
		if res.Status != "failed" || !strings.Contains(res.Note, "lock") || len(f.dnfCalls) != 0 {
			t.Fatalf("rpm lock result = %+v calls=%+v", res, f.dnfCalls)
		}
	})
	t.Run("disk", func(t *testing.T) {
		f := &linuxFake{installed: "1.0.el9"}
		res := RunPatchOperation(context.Background(), withTestAuthorization(patchwire.Operation{ID: "POP-RPM-DISK", Manager: "dnf", PackageName: "openssl", TargetVersion: "2.0.el9"}), PatchOptions{
			Runner: f.run, DiskFree: func(string) (uint64, error) { return 10, nil },
		})
		if res.Status != "failed" || !strings.Contains(res.Note, "disk space") || len(f.dnfCalls) != 0 {
			t.Fatalf("rpm disk result = %+v calls=%+v", res, f.dnfCalls)
		}
	})
	t.Run("pending restart", func(t *testing.T) {
		f := &linuxFake{installed: "1.0.el9"}
		res := RunPatchOperation(context.Background(), withTestAuthorization(patchwire.Operation{ID: "POP-RPM-PEND", Manager: "dnf", PackageName: "openssl", TargetVersion: "2.0.el9"}), PatchOptions{
			Runner: f.run, PendingRestart: func() (bool, string) { return true, "/var/run/reboot-required" },
		})
		if res.Status != "failed" || !strings.Contains(res.Note, "restart") || len(f.dnfCalls) != 0 {
			t.Fatalf("rpm pending result = %+v calls=%+v", res, f.dnfCalls)
		}
	})
}

func TestLinuxAdaptersRequireRootBeforeAnyPackageQuery(t *testing.T) {
	for _, op := range []patchwire.Operation{
		{ID: "POP-APT-ROOT", Manager: "apt", PackageName: "openssl", TargetVersion: "2.0"},
		{ID: "POP-RPM-ROOT", Manager: "dnf", PackageName: "openssl", TargetVersion: "2.0.el9"},
	} {
		t.Run(op.Manager, func(t *testing.T) {
			f := &fakeRunner{handler: func(cmd Command) (string, string, error) {
				if cmd.Name == "id" {
					return "1000\n", "", nil
				}
				t.Fatalf("non-root operation ran %+v", cmd)
				return "", "", nil
			}}
			res := RunPatchOperation(context.Background(), withTestAuthorization(op), PatchOptions{Runner: f.run})
			if res.Status != "failed" || res.Stage != "preflight" || !strings.Contains(res.Note, "root") {
				t.Fatalf("non-root result = %+v", res)
			}
		})
	}
}
