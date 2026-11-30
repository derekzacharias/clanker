package main

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/intel"
)

// TestShouldPullIntel pins the rescue behaviour: an enrolled endpoint with no
// local intelligence dataset must pull the verified snapshot even when the
// operator did not opt into periodic refreshes. Without it every scan matches
// against nothing and reports zero findings.
func TestShouldPullIntel(t *testing.T) {
	cases := []struct {
		name    string
		cfg     agent.Config
		present bool
		want    bool
	}{
		{name: "opt-in with cache", cfg: agent.Config{PullIntel: true}, present: true, want: true},
		{name: "opt-in without cache", cfg: agent.Config{PullIntel: true}, present: false, want: true},
		{name: "no opt-in with cache", cfg: agent.Config{PullIntel: false}, present: true, want: false},
		{name: "no opt-in without cache (rescue)", cfg: agent.Config{PullIntel: false}, present: false, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldPullIntel(tc.cfg, tc.present); got != tc.want {
				t.Fatalf("shouldPullIntel = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestIntelDatasetPresentDistinguishesDataFromFile pins the rescue fix: the
// cache file existing is not enough — a scan creates an empty cache database,
// and the watcher must keep rescue-pulling until real intelligence lands.
func TestIntelDatasetPresentDistinguishesDataFromFile(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "intel.db")

	// No file at all: missing.
	if present, err := intelDatasetPresentAt(cachePath); err != nil || present {
		t.Fatalf("no file: present=%v err=%v, want false", present, err)
	}
	// An empty cache database (what a first scan leaves behind): still missing.
	st, err := intel.OpenStore(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if present, err := intelDatasetPresentAt(cachePath); err != nil || present {
		t.Fatalf("empty cache file: present=%v err=%v, want false", present, err)
	}
	// Real intelligence: present.
	st2, err := intel.OpenStore(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st2.SaveKEV(context.Background(), []intel.KEVEntry{{CVEID: "CVE-2026-0001", DateAdded: "2026-11-01"}}); err != nil {
		t.Fatal(err)
	}
	st2.Close()
	if present, err := intelDatasetPresentAt(cachePath); err != nil || !present {
		t.Fatalf("seeded cache: present=%v err=%v, want true", present, err)
	}
}
