package main

import (
	"context"
	"runtime"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
)

// watchPatchCapability performs the live, bounded capability probe advertised
// on check-ins and re-run immediately before a managed install.
func watchPatchCapability(ctx context.Context, cfg agent.Config, serviceIdentity string) patchwire.PatchCapability {
	return agent.BuildPatchCapability(ctx, agent.CapabilityProbeOptions{
		Platform:        runtime.GOOS,
		ServiceIdentity: serviceIdentity,
		ManagedPatching: cfg.ManagedPatching,
		Now:             time.Now,
	})
}
