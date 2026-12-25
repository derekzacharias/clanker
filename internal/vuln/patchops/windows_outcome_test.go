package patchops

import (
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
)

func TestWindowsStagedOutcomeIsPendingNotNoop(t *testing.T) {
	staged := &patchwire.Result{
		Status: "done", Healthy: true, RestartPending: true, RebootRequired: true,
		BeforeBuild: "10.0.22631.5000", AfterBuild: "10.0.22631.5000",
	}
	if got := observeChangeOutcome("windows_update", staged); got != "uncertain" {
		t.Fatalf("staged windows change outcome = %q, want uncertain", got)
	}
	noop := &patchwire.Result{Status: "done", Healthy: true, AlreadyApplied: true, BeforeBuild: "10.0.22631.5000", AfterBuild: "10.0.22631.5000"}
	if got := observeChangeOutcome("windows_update", noop); got != "noop" {
		t.Fatalf("already-installed windows change outcome = %q, want noop", got)
	}
	changed := &patchwire.Result{Status: "done", Healthy: true, BeforeBuild: "10.0.22631.5000", AfterBuild: "10.0.22631.6199"}
	if got := observeChangeOutcome("windows_update", changed); got != "changed" {
		t.Fatalf("changed windows outcome = %q, want changed", got)
	}
}
