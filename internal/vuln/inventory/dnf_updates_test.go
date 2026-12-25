package inventory

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

type dnfFake struct {
	t       *testing.T
	calls   []string
	outputs map[string]fakeResult
}

type fakeResult struct {
	out string
	err error
}

func (f *dnfFake) exec(_ context.Context, name string, args ...string) ([]byte, error) {
	call := name + " " + strings.Join(args, " ")
	f.calls = append(f.calls, call)
	key := name + " " + strings.Join(args, " ")
	if r, ok := f.outputs[key]; ok {
		return []byte(r.out), r.err
	}
	// Match command by subcommand words ignoring harmless order/options.
	lower := strings.ToLower(call)
	switch {
	case strings.HasPrefix(lower, "rpm -qa"):
		if r, ok := f.outputs["rpm"]; ok {
			return []byte(r.out), r.err
		}
	case strings.Contains(lower, "check-update"):
		if r, ok := f.outputs["check-update"]; ok {
			return []byte(r.out), r.err
		}
	case strings.Contains(lower, "updateinfo"):
		if r, ok := f.outputs["updateinfo"]; ok {
			return []byte(r.out), r.err
		}
	case strings.Contains(lower, "module list"):
		if r, ok := f.outputs["module"]; ok {
			return []byte(r.out), r.err
		}
	}
	return nil, fmt.Errorf("unexpected discovery command in test: %s", call)
}

func newDNFCollector(t *testing.T, fake *dnfFake, osRelease string, now time.Time, metaAge time.Duration) *DNFUpdateCollector {
	t.Helper()
	cache := t.TempDir()
	meta := filepath.Join(cache, "repodata")
	if err := os.MkdirAll(meta, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(meta, "abc-primary.xml.gz")
	if err := os.WriteFile(path, []byte("metadata"), 0o600); err != nil {
		t.Fatal(err)
	}
	mt := now.Add(-metaAge)
	if err := os.Chtimes(path, mt, mt); err != nil {
		t.Fatal(err)
	}
	cfgDir := t.TempDir()
	cfg := filepath.Join(cfgDir, "dnf.conf")
	if err := os.WriteFile(cfg, []byte("[main]\nexclude=curl vim*\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(cfgDir, "versionlock.list")
	if err := os.WriteFile(lock, []byte("tzdata-0:2024a-1.el9.x86_64\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &DNFUpdateCollector{
		Exec: fake.exec, OSRelease: osRelease, CacheDir: cache,
		ConfigFiles: []string{cfg, lock}, ModuleDir: filepath.Join(cfgDir, "modules"),
		Now: func() time.Time { return now }, MaxMetadataAge: 7 * 24 * time.Hour,
	}
}

const rockyOSRelease = "NAME=\"Rocky Linux\"\nID=\"rocky\"\nVERSION_ID=\"9.4\"\nPRETTY_NAME=\"Rocky Linux 9.4 (Blue Onyx)\"\n"

func TestDNFUpdateDiscoveryNativeIdentityAdvisoriesExclusionsModulesAndReadOnly(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	fake := &dnfFake{t: t, outputs: map[string]fakeResult{
		"rpm": {out: strings.Join([]string{
			"openssl\t1\t3.0.7\t27.el9\tx86_64\tRocky Enterprise Software Foundation",
			"curl\t0\t7.76.1\t29.el9\tx86_64\tRocky Enterprise Software Foundation",
			"tzdata\t0\t2024a\t1.el9\tnoarch\tRocky Enterprise Software Foundation",
			"nodejs\t1\t18.18.2\t1.module+el9\tx86_64\tRocky Enterprise Software Foundation",
			"vim-minimal\t0\t8.2.2637\t20.el9\tx86_64\tRocky Enterprise Software Foundation",
			"bash\t0\t5.1.8\t9.el9\tx86_64\tRocky Enterprise Software Foundation",
			"kernel\t0\t5.14.0\t427.13.1.el9_4\tx86_64\tRocky Enterprise Software Foundation",
			"kernel\t0\t5.14.0\t427.16.1.el9_4\tx86_64\tRocky Enterprise Software Foundation",
		}, "\n")},
		"check-update": {out: strings.Join([]string{
			"",
			"openssl.x86_64    1:3.0.7-28.el9    baseos",
			"openssl.x86_64    1:3.0.7-29.el9    appstream",
			"curl.x86_64       7.76.1-30.el9    baseos",
			"tzdata.noarch     2024a-2.el9      baseos",
			"nodejs.x86_64     1:18.18.2-2.module+el9 appstream",
			"vim-minimal.x86_64 8.2.2637-22.el9 baseos",
			"bash.x86_64       5.1.8-9.el9       baseos",
			"kernel.x86_64     5.14.0-427.18.1.el9_4 baseos",
			"",
		}, "\n"), err: errors.New("exit status 100")},
		"updateinfo": {out: strings.Join([]string{
			"RHSA-2026:0101 Important/Sec. openssl-1:3.0.7-29.el9.x86_64",
			"RHBA-2026:0102 bugfix vim-minimal-8.2.2637-22.el9.x86_64",
			"RHSA-2026:0103 Critical/Sec. kernel-5.14.0-427.18.1.el9_4.x86_64 CVE-2026-7777",
		}, "\n")},
	}}
	c := newDNFCollector(t, fake, rockyOSRelease, now, time.Hour)
	modDir := c.ModuleDir
	if err := os.MkdirAll(modDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// nodejs module is disabled; module config alone marks its candidate excluded.
	if err := os.WriteFile(filepath.Join(modDir, "nodejs.module"), []byte("[nodejs]\nstream=18\nstate=disabled\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fake.outputs["module"] = fakeResult{out: "Name Stream Profiles Summary\nnodejs 18 [d] common JavaScript\n"}
	snaps, err := c.CollectUpdateSnapshots(t.Context())
	if err != nil {
		t.Fatalf("collect: %v", err)
	}
	if len(snaps) != 1 {
		t.Fatalf("snapshots=%d", len(snaps))
	}
	s := snaps[0]
	if s.Provider != "dnf" || s.Platform != "rhel" || s.Status != model.UpdateSourceFreshComplete ||
		s.Product != "Rocky Linux 9.4 (Blue Onyx)" || s.Build != "9.4" || s.Architecture == "" {
		t.Fatalf("snapshot header = %+v", s)
	}
	if s.MetadataTime == nil || !s.MetadataTime.Equal(now.Add(-time.Hour)) {
		t.Fatalf("metadata time = %+v", s.MetadataTime)
	}
	byPkg := map[string]model.UpdateCandidate{}
	for _, c := range s.Candidates {
		byPkg[c.PackageName] = c
	}
	if len(byPkg) != 6 {
		t.Fatalf("candidates=%+v", s.Candidates)
	}
	// Highest EVR wins among multiple repo candidates; security advisory picks
	// exact offered version and severity; no-CVE security remains visible.
	ossl := byPkg["openssl"]
	if ossl.TargetVersion != "1:3.0.7-29.el9" || ossl.InstalledVersion != "1:3.0.7-27.el9" ||
		ossl.Architecture != "x86_64" || ossl.Source != "appstream" ||
		len(ossl.Classifications) != 1 || ossl.Classifications[0] != "Security Updates" ||
		ossl.Severity != "high" || ossl.State != model.UpdateStateOffered || ossl.Applicability != "eligible" {
		t.Fatalf("openssl candidate = %+v", ossl)
	}
	// Non-security update with missing CVE remains visible and unknown severity.
	vim := byPkg["vim-minimal"]
	if vim.State != model.UpdateStateExcluded || vim.Applicability != "exclude" ||
		vim.Severity != "unknown" || len(vim.Classifications) != 1 || vim.Classifications[0] != "Updates" {
		t.Fatalf("vim candidate = %+v", vim)
	}
	if curl := byPkg["curl"]; curl.State != model.UpdateStateExcluded || curl.Applicability != "exclude" {
		t.Fatalf("curl candidate = %+v", curl)
	}
	if tz := byPkg["tzdata"]; tz.State != model.UpdateStateExcluded || tz.Applicability != "versionlock" {
		t.Fatalf("tzdata candidate = %+v", tz)
	}
	if node := byPkg["nodejs"]; node.State != model.UpdateStateExcluded || !strings.HasPrefix(node.Applicability, "module_disabled:18") {
		t.Fatalf("nodejs candidate = %+v", node)
	}
	kernel := byPkg["kernel"]
	if kernel.Severity != "critical" || len(kernel.CVEs) != 1 || kernel.CVEs[0] != "CVE-2026-7777" ||
		kernel.TargetVersion != "5.14.0-427.18.1.el9_4" {
		t.Fatalf("kernel candidate = %+v", kernel)
	}
	if _, exists := byPkg["bash"]; exists {
		t.Fatalf("already-current bash offered as update: %+v", byPkg["bash"])
	}
	// Only read-only queries were run: no install/upgrade/downgrade/check/refresh.
	for _, call := range fake.calls {
		lower := strings.ToLower(call)
		if strings.Contains(lower, " install") || strings.Contains(lower, " upgrade") || strings.Contains(lower, " downgrade") ||
			strings.Contains(lower, "remove") || strings.Contains(lower, "erase") || strings.Contains(lower, "enablerepo") ||
			strings.Contains(lower, "disablerepo") || strings.Contains(lower, "--refresh") || strings.Contains(lower, "makecache") {
			t.Fatalf("discovery ran mutating command: %s", call)
		}
		if strings.HasPrefix(lower, "dnf ") && !strings.Contains(lower, " -c") {
			t.Fatalf("dnf query did not enforce cache-only mode: %s", call)
		}
	}
	joined := strings.Join(fake.calls, "\n")
	if !strings.Contains(joined, "check-update") || !strings.Contains(joined, "rpm -qa") || !strings.Contains(joined, "updateinfo") {
		t.Fatalf("expected native read-only commands, got:\n%s", joined)
	}
}

func TestDNFUpdateDiscoveryOutcomes(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	baseRPM := "openssl\t1\t3.0.7\t27.el9\tx86_64\tRocky\n"
	cases := []struct {
		name       string
		metaAge    time.Duration
		checkOut   string
		checkErr   error
		rpmOut     string
		rpmErr     error
		wantStatus string
		wantReason string
		wantCands  int
	}{
		{name: "complete zero", checkOut: "", metaAge: time.Hour, rpmOut: baseRPM, wantStatus: model.UpdateSourceFreshComplete, wantCands: 0},
		{name: "already current", checkOut: "openssl.x86_64 1:3.0.7-27.el9 baseos\n", metaAge: time.Hour, rpmOut: baseRPM, wantStatus: model.UpdateSourceFreshComplete, wantCands: 0},
		{name: "stale", checkOut: "", metaAge: 8 * 24 * time.Hour, rpmOut: baseRPM, wantStatus: model.UpdateSourceStale, wantReason: "stale", wantCands: 0},
		{name: "lock", checkOut: "", checkErr: errors.New("exit status 1"), metaAge: time.Hour, rpmOut: baseRPM, wantStatus: model.UpdateSourceUnreachable, wantReason: "lock"},
		{name: "subscription", checkOut: "This system is not registered with an entitlement server", checkErr: errors.New("exit status 1"), metaAge: time.Hour, rpmOut: baseRPM, wantStatus: model.UpdateSourceUnsupported, wantReason: "subscription"},
		{name: "repo unavailable", checkOut: "Error: Failed to download metadata for repo 'baseos'", checkErr: errors.New("exit status 1"), metaAge: time.Hour, rpmOut: baseRPM, wantStatus: model.UpdateSourceUnreachable, wantReason: "source unavailable"},
		{name: "signature", checkOut: "repomd.xml signature could not be verified", checkErr: errors.New("exit status 1"), metaAge: time.Hour, rpmOut: baseRPM, wantStatus: model.UpdateSourceUnreachable, wantReason: "signature"},
		{name: "unsupported variant", checkOut: "No such command: check-update", checkErr: errors.New("exit status 1"), metaAge: time.Hour, rpmOut: baseRPM, wantStatus: model.UpdateSourceUnsupported, wantReason: "unsupported DNF variant"},
		{name: "malformed partial", checkOut: "openssl.x86_64 1:3.0.7-28.el9 baseos\nnot-a-valid-row\n", checkErr: errors.New("exit status 100"), metaAge: time.Hour, rpmOut: baseRPM, wantStatus: model.UpdateSourcePartial, wantReason: "malformed", wantCands: 1},
		{name: "exit100 empty", checkOut: "", checkErr: errors.New("exit status 100"), metaAge: time.Hour, rpmOut: baseRPM, wantStatus: model.UpdateSourcePartial, wantReason: "exited 100"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &dnfFake{t: t, outputs: map[string]fakeResult{
				"rpm":          {out: tc.rpmOut, err: tc.rpmErr},
				"check-update": {out: tc.checkOut, err: tc.checkErr},
			}}
			c := newDNFCollector(t, fake, rockyOSRelease, now, tc.metaAge)
			c.ConfigFiles = nil
			c.ConfigFiles = []string{}
			if tc.name == "lock" {
				fake.outputs["check-update"] = fakeResult{out: "Waiting for process with pid 123 to exit", err: errors.New("exit status 1")}
			}
			snaps, err := c.CollectUpdateSnapshots(t.Context())
			if err != nil && tc.name != "lock" && tc.name != "subscription" && tc.name != "repo unavailable" && tc.name != "signature" && tc.name != "unsupported variant" {
				t.Fatalf("collect returned unexpected error for outcome %s: %v", tc.name, err)
			}
			if len(snaps) != 1 {
				t.Fatalf("snapshots=%d", len(snaps))
			}
			s := snaps[0]
			if s.Status != tc.wantStatus {
				t.Fatalf("status=%s want %s reason=%q", s.Status, tc.wantStatus, s.Reason)
			}
			if tc.wantReason != "" && !strings.Contains(strings.ToLower(s.Reason), strings.ToLower(tc.wantReason)) {
				t.Fatalf("reason=%q want substring %q", s.Reason, tc.wantReason)
			}
			if len(s.Candidates) != tc.wantCands {
				t.Fatalf("candidates=%d want %d (%+v)", len(s.Candidates), tc.wantCands, s.Candidates)
			}
		})
	}
	// Missing metadata cache fails closed before any command.
	fake := &dnfFake{t: t}
	c := &DNFUpdateCollector{Exec: fake.exec, OSRelease: rockyOSRelease, CacheDir: filepath.Join(t.TempDir(), "missing"), Now: func() time.Time { return now }}
	snaps, err := c.CollectUpdateSnapshots(t.Context())
	if err != nil || len(snaps) != 1 || snaps[0].Status != model.UpdateSourceUnreachable || len(fake.calls) != 0 {
		t.Fatalf("missing metadata: snaps=%+v err=%v calls=%v", snaps, err, fake.calls)
	}
	// Unsupported distros return explicit unsupported without commands.
	for _, rel := range []string{"ID=fedora\nPRETTY_NAME=Fedora 41\n", "ID=alpine\nPRETTY_NAME=Alpine 3.20\n"} {
		fake := &dnfFake{t: t}
		c := &DNFUpdateCollector{Exec: fake.exec, OSRelease: rel, Now: func() time.Time { return now }}
		snaps, err := c.CollectUpdateSnapshots(t.Context())
		if err != nil || len(snaps) != 1 || snaps[0].Status != model.UpdateSourceUnsupported || len(fake.calls) != 0 {
			t.Fatalf("unsupported %q: snaps=%+v err=%v calls=%v", rel, snaps, err, fake.calls)
		}
	}
	// Context timeout/cancel is returned as unreachable + error.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	fake = &dnfFake{t: t, outputs: map[string]fakeResult{"check-update": {out: "", err: context.Canceled}}}
	c = newDNFCollector(t, fake, rockyOSRelease, now, time.Hour)
	snaps, err = c.CollectUpdateSnapshots(ctx)
	if !errors.Is(err, context.Canceled) || len(snaps) != 1 || snaps[0].Status != model.UpdateSourceUnreachable {
		t.Fatalf("canceled: snaps=%+v err=%v", snaps, err)
	}
}

func BenchmarkDNFUpdateDiscovery5000(b *testing.B) {
	var rpm strings.Builder
	var check strings.Builder
	rpm.WriteString("openssl\t1\t3.0.7\t27.el9\tx86_64\tRocky\n")
	for i := 0; i < 5000; i++ {
		name := fmt.Sprintf("pkg%05d", i)
		fmt.Fprintf(&rpm, "%s\t0\t1.0.%d\t1.el9\tx86_64\tRocky\n", name, i)
		fmt.Fprintf(&check, "%s.x86_64 1.0.%d-2.el9 baseos\n", name, i)
	}
	fixedRPM := rpm.String()
	fixedCheck := check.String()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	cache := b.TempDir()
	_ = os.MkdirAll(filepath.Join(cache, "repodata"), 0o700)
	metaPath := filepath.Join(cache, "repodata", "meta.xml")
	_ = os.WriteFile(metaPath, []byte("m"), 0o600)
	_ = os.Chtimes(metaPath, now.Add(-time.Hour), now.Add(-time.Hour))
	c := &DNFUpdateCollector{
		Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
			call := name + " " + strings.Join(args, " ")
			if strings.HasPrefix(call, "rpm ") {
				return []byte(fixedRPM), nil
			}
			if strings.Contains(call, "check-update") {
				return []byte(fixedCheck), errors.New("exit status 100")
			}
			return nil, fmt.Errorf("unexpected %s", call)
		},
		OSRelease: rockyOSRelease, CacheDir: cache, ConfigFiles: []string{}, ModuleDir: filepath.Join(b.TempDir(), "none"),
		Now: func() time.Time { return now }, MaxMetadataAge: 7 * 24 * time.Hour,
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		snaps, err := c.CollectUpdateSnapshots(context.Background())
		if err != nil || len(snaps) != 1 || len(snaps[0].Candidates) != 5000 {
			b.Fatalf("snaps=%d err=%v", len(snaps), err)
		}
	}
}
