package updates

import (
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func TestAggregateSourceStatusDoesNotLetOptionalAppUnsupportedPoisonFreshOSSource(t *testing.T) {
	sources := []model.UpdateSourceState{
		{Provider: "windows_update", Status: model.UpdateSourceFreshComplete},
		{Provider: "windows_app", Status: model.UpdateSourceUnsupported},
	}
	if got := aggregateSourceStatus(sources); got != model.UpdateSourceFreshComplete {
		t.Fatalf("aggregate = %q, want fresh_complete", got)
	}
	// An unsupported OS source still fails closed.
	if got := aggregateSourceStatus([]model.UpdateSourceState{
		{Provider: "apt", Status: model.UpdateSourceUnsupported},
		{Provider: "windows_app", Status: model.UpdateSourceFreshComplete},
	}); got != model.UpdateSourceUnsupported {
		t.Fatalf("unsupported OS aggregate = %q", got)
	}
	// Without a fresh OS source an unsupported optional app remains visible.
	if got := aggregateSourceStatus([]model.UpdateSourceState{{Provider: "windows_app", Status: model.UpdateSourceUnsupported}}); got != model.UpdateSourceUnsupported {
		t.Fatalf("only unsupported app aggregate = %q", got)
	}
}
