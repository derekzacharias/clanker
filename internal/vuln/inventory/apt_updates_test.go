package inventory

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

const aptFixtureOS = "ID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n"

const aptFixtureList = `Listing...
openssl/noble-updates 1:3.0.13-1ubuntu3.9 amd64 [upgradable from: 1:3.0.11-1ubuntu3.1]
libssl3/noble-security 3.0.13-1ubuntu3.9 amd64 [upgradable from: 3.0.11-1ubuntu3.1]
libssl3/noble-security 3.0.13-1ubuntu3.9 i386 [upgradable from: 3.0.11-1ubuntu3.1]
heldpkg/noble-updates 2.0-1 amd64 [upgradable from: 1.0-1]
pinnedpkg/noble-updates 2.0-1 amd64 [upgradable from: 1.0-1]
phasedpkg/noble-updates 2.0-1 amd64 [upgradable from: 1.0-1]
newerpkg/noble-updates 1.0-1 amd64 [upgradable from: 2.0-1]
`

const aptFixturePolicy = `openssl:
  Installed: 1:3.0.11-1ubuntu3.1
  Candidate: 1:3.0.13-1ubuntu3.9
  Version table:
     1:3.0.13-1ubuntu3.9 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
     1:3.0.11-1ubuntu3.1 500
        500 http://archive.ubuntu.com/ubuntu noble/main amd64 Packages
libssl3:
  Installed: 3.0.11-1ubuntu3.1
  Candidate: 3.0.13-1ubuntu3.9
  Version table:
     3.0.13-1ubuntu3.9 500
        500 http://security.ubuntu.com/ubuntu noble-security/main amd64 Packages
heldpkg:
  Installed: 1.0-1
  Candidate: 2.0-1
  Version table:
     2.0-1 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
pinnedpkg:
  Installed: 1.0-1
  Candidate: (none)
  Version table:
     1.0-1 1000
       1000 /var/lib/dpkg/status
phasedpkg:
  Installed: 1.0-1
  Candidate: 2.0-1
  Phased-Update-Percentage: 20
  Version table:
     2.0-1 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
newerpkg:
  Installed: 2.0-1
  Candidate: 1.0-1
  Version table:
     1.0-1 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
`

func aptFixtureExec(t *testing.T, calls *[]string, list, holds, policy string, listErr error) func(context.Context, string, ...string) ([]byte, error) {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		*calls = append(*calls, name+" "+strings.Join(args, " "))
		switch name {
		case "apt-mark":
			return []byte(holds), nil
		case "apt":
			return []byte(list), listErr
		case "apt-cache":
			return []byte(policy), nil
		default:
			return nil, fmt.Errorf("mutating/unexpected command %s %v", name, args)
		}
	}
}

func freshListsDir(t *testing.T, age time.Duration) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "archive.ubuntu.com_ubuntu_dists_noble_InRelease")
	if err := os.WriteFile(path, []byte("meta"), 0o600); err != nil {
		t.Fatal(err)
	}
	mt := time.Now().UTC().Add(-age)
	if err := os.Chtimes(path, mt, mt); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAPTUpdateDiscoveryNativeIdentityStatesAndSources(t *testing.T) {
	var calls []string
	now := time.Now().UTC()
	collector := &APTUpdateCollector{
		OSRelease: aptFixtureOS, ListsDir: freshListsDir(t, time.Minute), Now: func() time.Time { return now },
		Exec: aptFixtureExec(t, &calls, aptFixtureList, "heldpkg\n", aptFixturePolicy, nil),
	}
	snaps, err := collector.CollectUpdateSnapshots(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snaps) != 1 {
		t.Fatalf("snapshots = %+v", snaps)
	}
	snap := snaps[0]
	if snap.Provider != "apt" || snap.Platform != "debian" || snap.Status != model.UpdateSourceFreshComplete || snap.SourceKind != "native" {
		t.Fatalf("snapshot = %+v", snap)
	}
	if snap.Product != "Ubuntu 24.04 LTS" || snap.Build != "24.04" || snap.MetadataTime == nil {
		t.Fatalf("snapshot identity/meta = %+v", snap)
	}
	byKey := map[string]model.UpdateCandidate{}
	for _, c := range snap.Candidates {
		byKey[c.PackageName+":"+c.Architecture] = c
	}
	// Debian epoch/revision target exact; newer installed package skipped.
	openssl, ok := byKey["openssl:amd64"]
	if !ok || openssl.TargetVersion != "1:3.0.13-1ubuntu3.9" || openssl.InstalledVersion != "1:3.0.11-1ubuntu3.1" || openssl.State != model.UpdateStateOffered || openssl.Applicability != "eligible" {
		t.Fatalf("openssl candidate = %+v", openssl)
	}
	if len(openssl.Classifications) != 1 || openssl.Classifications[0] != "Updates" || openssl.Severity != "unknown" || len(openssl.CVEs) != 0 {
		t.Fatalf("openssl classification/severity/cves = %+v", openssl)
	}
	// Multiarch candidates remain separate package+architecture updates.
	for _, arch := range []string{"amd64", "i386"} {
		c, ok := byKey["libssl3:"+arch]
		if !ok {
			t.Fatalf("libssl3:%s multiarch candidate missing", arch)
		}
		if c.State != model.UpdateStateOffered || len(c.Classifications) != 1 || c.Classifications[0] != "Security Updates" {
			t.Fatalf("libssl3:%s = %+v", arch, c)
		}
	}
	if _, ok := byKey["newerpkg:amd64"]; ok {
		t.Fatalf("installed-newer package was offered: %+v", byKey["newerpkg:amd64"])
	}
	held := byKey["heldpkg:amd64"]
	if held.State != model.UpdateStateExcluded || held.Applicability != "held" {
		t.Fatalf("held candidate = %+v", held)
	}
	pinned := byKey["pinnedpkg:amd64"]
	if pinned.State != model.UpdateStateExcluded || pinned.Applicability != "pinned_or_excluded" {
		t.Fatalf("pinned candidate = %+v", pinned)
	}
	phased := byKey["phasedpkg:amd64"]
	if phased.State != model.UpdateStateExcluded || phased.Applicability != "phased" {
		t.Fatalf("phased candidate = %+v", phased)
	}
	// Only fixed read-only apt query commands ran; no apt-get or mutating command.
	for _, call := range calls {
		if !strings.HasPrefix(call, "apt-mark showhold") && !strings.HasPrefix(call, "apt list --upgradable") && !strings.HasPrefix(call, "apt-cache policy") {
			t.Fatalf("unexpected/mutating command: %s", call)
		}
		for _, forbidden := range []string{"apt-get", "install", "update", "upgrade", "remove", "hold", "unhold"} {
			if strings.HasPrefix(call, "apt ") && strings.Contains(call, forbidden) && !strings.Contains(call, "--upgradable") {
				t.Fatalf("mutating apt command: %s", call)
			}
		}
	}
	if len(calls) != 3 { // apt-mark + apt list + one batched apt-cache policy
		t.Fatalf("calls = %v, want 3 batch commands", calls)
	}
}

func TestAPTUpdateDiscoveryStaleUnavailableUnsupportedLockMalformedAndZero(t *testing.T) {
	now := time.Now().UTC()
	t.Run("stale metadata keeps candidates and marks stale", func(t *testing.T) {
		var calls []string
		collector := &APTUpdateCollector{
			OSRelease: aptFixtureOS, ListsDir: freshListsDir(t, 30*24*time.Hour), Now: func() time.Time { return now },
			Exec: aptFixtureExec(t, &calls, aptFixtureList, "", aptFixturePolicy, nil),
		}
		snaps, err := collector.CollectUpdateSnapshots(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(snaps) != 1 || snaps[0].Status != model.UpdateSourceStale || snaps[0].Freshness != "stale" || !strings.Contains(snaps[0].Reason, "stale") {
			t.Fatalf("stale snapshot = %+v", snaps)
		}
		if len(snaps[0].Candidates) == 0 {
			t.Fatal("stale metadata erased offered candidates")
		}
	})
	t.Run("missing metadata unavailable without commands", func(t *testing.T) {
		var calls []string
		empty := t.TempDir()
		collector := &APTUpdateCollector{OSRelease: aptFixtureOS, ListsDir: empty, Now: func() time.Time { return now }, Exec: aptFixtureExec(t, &calls, "", "", "", nil)}
		snaps, err := collector.CollectUpdateSnapshots(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(snaps) != 1 || snaps[0].Status != model.UpdateSourceUnreachable || !strings.Contains(snaps[0].Reason, "metadata") || len(calls) != 0 {
			t.Fatalf("no metadata = %+v calls=%v", snaps, calls)
		}
	})
	t.Run("lock and unavailable source", func(t *testing.T) {
		for _, out := range []string{"E: Could not get lock /var/lib/dpkg/lock-frontend", "E: Failed to fetch http://archive.ubuntu.com"} {
			var calls []string
			collector := &APTUpdateCollector{
				OSRelease: aptFixtureOS, ListsDir: freshListsDir(t, time.Minute), Now: func() time.Time { return now },
				Exec: func(ctx context.Context, name string, args ...string) ([]byte, error) {
					calls = append(calls, name+" "+strings.Join(args, " "))
					if name == "apt-mark" {
						return nil, nil
					}
					if name == "apt" {
						return []byte(out), fmt.Errorf("exit status 100")
					}
					return nil, fmt.Errorf("unexpected %s", name)
				},
			}
			snaps, err := collector.CollectUpdateSnapshots(context.Background())
			if len(snaps) != 1 || snaps[0].Status != model.UpdateSourceUnreachable || len(snaps[0].Candidates) != 0 {
				t.Fatalf("source error %q = %+v err=%v", out, snaps, err)
			}
			if strings.Contains(out, "lock") && !strings.Contains(snaps[0].Reason, "lock") {
				t.Fatalf("lock reason missing: %+v", snaps[0])
			}
		}
	})
	t.Run("unsupported distro", func(t *testing.T) {
		var calls []string
		collector := &APTUpdateCollector{OSRelease: "ID=alpine\nPRETTY_NAME=\"Alpine\"\n", ListsDir: freshListsDir(t, time.Minute), Exec: aptFixtureExec(t, &calls, "", "", "", nil)}
		snaps, err := collector.CollectUpdateSnapshots(context.Background())
		if err != nil || len(snaps) != 1 || snaps[0].Status != model.UpdateSourceUnsupported || len(calls) != 0 {
			t.Fatalf("unsupported = %+v calls=%v err=%v", snaps, calls, err)
		}
	})
	t.Run("malformed partial output", func(t *testing.T) {
		var calls []string
		malformed := aptFixtureList + "this line is broken / [upgradable from: ?\n"
		collector := &APTUpdateCollector{
			OSRelease: aptFixtureOS, ListsDir: freshListsDir(t, time.Minute), Now: func() time.Time { return now },
			Exec: aptFixtureExec(t, &calls, malformed, "", aptFixturePolicy, nil),
		}
		snaps, err := collector.CollectUpdateSnapshots(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(snaps) != 1 || snaps[0].Status != model.UpdateSourcePartial || !strings.Contains(snaps[0].Reason, "malformed") || len(snaps[0].Candidates) == 0 {
			t.Fatalf("malformed snapshot = %+v", snaps)
		}
	})
	t.Run("complete zero", func(t *testing.T) {
		var calls []string
		collector := &APTUpdateCollector{
			OSRelease: aptFixtureOS, ListsDir: freshListsDir(t, time.Minute), Now: func() time.Time { return now },
			Exec: aptFixtureExec(t, &calls, "Listing...\n", "", "", nil),
		}
		snaps, err := collector.CollectUpdateSnapshots(context.Background())
		if err != nil || len(snaps) != 1 || snaps[0].Status != model.UpdateSourceFreshComplete || len(snaps[0].Candidates) != 0 {
			t.Fatalf("complete zero = %+v err=%v", snaps, err)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		collector := &APTUpdateCollector{
			OSRelease: aptFixtureOS, ListsDir: freshListsDir(t, time.Minute), Now: func() time.Time { return now },
			Exec: func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if name == "apt-mark" {
					return nil, nil
				}
				return nil, context.DeadlineExceeded
			},
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
		defer cancel()
		snaps, err := collector.CollectUpdateSnapshots(ctx)
		if err == nil || len(snaps) != 1 || snaps[0].Status != model.UpdateSourceUnreachable {
			t.Fatalf("timeout = %+v err=%v", snaps, err)
		}
	})
}

func TestAPTUpdateDiscoveryCandidateDriftMarksPartialAndNonDeployable(t *testing.T) {
	var calls []string
	// apt list reports 2.0-1, apt-cache policy candidate differs (2.1-1).
	list := "driftpkg/noble-updates 2.0-1 amd64 [upgradable from: 1.0-1]\n"
	policy := `driftpkg:
  Installed: 1.0-1
  Candidate: 2.1-1
  Version table:
     2.1-1 500
        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages
`
	collector := &APTUpdateCollector{
		OSRelease: aptFixtureOS, ListsDir: freshListsDir(t, time.Minute), Now: time.Now,
		Exec: aptFixtureExec(t, &calls, list, "", policy, nil),
	}
	snaps, err := collector.CollectUpdateSnapshots(context.Background())
	if err != nil || len(snaps) != 1 {
		t.Fatalf("drift = %+v err=%v", snaps, err)
	}
	if snaps[0].Status != model.UpdateSourcePartial || len(snaps[0].Candidates) != 1 {
		t.Fatalf("drift snapshot = %+v", snaps[0])
	}
	c := snaps[0].Candidates[0]
	if c.State != model.UpdateStateExcluded || c.Applicability != "candidate_mismatch" || c.TargetVersion != "2.1-1" {
		t.Fatalf("drift candidate = %+v", c)
	}
}

func BenchmarkAPTUpdateDiscovery5000(b *testing.B) {
	const n = 5000
	var list, policy strings.Builder
	list.WriteString("Listing...\n")
	policy.WriteString("")
	for i := 0; i < n; i++ {
		pkg := fmt.Sprintf("pkg-%05d", i)
		fmt.Fprintf(&list, "%s/noble-updates 2.0-%d amd64 [upgradable from: 1.0-%d]\n", pkg, i, i)
		fmt.Fprintf(&policy, "%s:\n  Installed: 1.0-%d\n  Candidate: 2.0-%d\n  Version table:\n     2.0-%d 500\n        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages\n", pkg, i, i, i)
	}
	policyText := policy.String()
	policyBlocks := map[string]string{}
	for _, block := range strings.Split(strings.TrimSpace(policyText), "\n\n") {
		_ = block
	}
	// Build per-package blocks once so the fake command mirrors apt-cache policy's
	// bounded requested-package output instead of returning all 5,000 blocks per chunk.
	policyBlocks = map[string]string{}
	for i := 0; i < n; i++ {
		pkg := fmt.Sprintf("pkg-%05d", i)
		policyBlocks[pkg] = fmt.Sprintf("%s:\n  Installed: 1.0-%d\n  Candidate: 2.0-%d\n  Version table:\n     2.0-%d 500\n        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages\n", pkg, i, i, i)
	}
	listText := list.String()
	listsDir := b.TempDir()
	metaPath := filepath.Join(listsDir, "InRelease")
	if err := os.WriteFile(metaPath, []byte("meta"), 0o600); err != nil {
		b.Fatal(err)
	}
	now := time.Now().UTC()
	collector := &APTUpdateCollector{
		OSRelease: aptFixtureOS, ListsDir: listsDir, Now: func() time.Time { return now },
		Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
			switch name {
			case "apt-mark":
				return nil, nil
			case "apt":
				return []byte(listText), nil
			case "apt-cache":
				var out strings.Builder
				for _, pkg := range args[1:] {
					if block, ok := policyBlocks[pkg]; ok {
						out.WriteString(block)
					}
				}
				return []byte(out.String()), nil
			}
			return nil, fmt.Errorf("unexpected %s", name)
		},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		snaps, err := collector.CollectUpdateSnapshots(context.Background())
		if err != nil || len(snaps) != 1 || len(snaps[0].Candidates) != n {
			b.Fatalf("snaps=%d err=%v", len(snaps), err)
		}
	}
}
