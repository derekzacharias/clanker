package main

import (
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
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
