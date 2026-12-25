package api

import (
	"context"
	"strings"

	"github.com/bgdnvk/clanker/internal/vuln/fleet"
)

// fleetAgentIndex is a request-scoped snapshot of active fleet agents keyed by
// normalized host. It preserves the exact resolution order of agentForAsset:
// the first non-revoked agent in fleet.List order (most recently seen first)
// wins. It is never stored on the server or reused between requests, so agent
// revocation and managed-patching changes are revalidated by the store at
// queue, claim and campaign-creation boundaries.
type fleetAgentIndex struct {
	s      *Server
	ctx    context.Context
	loaded bool
	byHost map[string]fleet.Agent
}

func (s *Server) newFleetAgentIndex(ctx context.Context) *fleetAgentIndex {
	return &fleetAgentIndex{s: s, ctx: ctx, byHost: map[string]fleet.Agent{}}
}

func (idx *fleetAgentIndex) load() {
	if idx.loaded {
		return
	}
	idx.loaded = true
	if idx.s == nil || idx.s.fleet == nil {
		return
	}
	agents, err := idx.s.fleet.List(idx.ctx)
	if err != nil {
		// Match the historical agentForAsset behavior: a failed fleet read is
		// treated as no active endpoint rather than a partial index.
		return
	}
	idx.buildFromAgents(agents)
}

// buildFromAgents preserves the exact legacy host resolution: the first
// non-revoked agent in List order wins. Later entries for the same hostname are
// ignored rather than silently overwriting the resolved identity.
func (idx *fleetAgentIndex) buildFromAgents(agents []fleet.Agent) {
	for _, a := range agents {
		if a.Revoked {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(a.Host))
		if _, exists := idx.byHost[key]; !exists {
			idx.byHost[key] = a
		}
	}
}

func (idx *fleetAgentIndex) agentForAsset(asset string) (fleet.Agent, bool) {
	if idx == nil {
		return fleet.Agent{}, false
	}
	idx.load()
	ag, ok := idx.byHost[strings.ToLower(strings.TrimSpace(asset))]
	return ag, ok
}

// agentForAsset is the single-action wrapper. Bulk campaign creation uses one
// newFleetAgentIndex for the whole request instead of calling this per action.
func (s *Server) agentForAsset(ctx context.Context, asset string) (fleet.Agent, bool) {
	if s.fleet == nil {
		return fleet.Agent{}, false
	}
	return s.newFleetAgentIndex(ctx).agentForAsset(asset)
}
