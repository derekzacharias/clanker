package api

import (
	"strings"

	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

// agentPatchReadiness summarizes whether an enrolled endpoint currently
// advertises a compatible, privileged managed-patch capability. The reason is
// a stable machine-readable code (agent_opt_out, old_agent_protocol,
// missing_privilege, stale_source, ...).
func agentPatchReadiness(ag fleet.Agent) (bool, string) {
	if ag.PatchCapability == nil {
		if !ag.ManagedPatching {
			return false, patchwire.BlockedReasonAgentOptOut
		}
		return false, patchwire.BlockedReasonOldProtocol
	}
	if !ag.ManagedPatching {
		return false, patchwire.BlockedReasonAgentOptOut
	}
	cap := ag.PatchCapability
	if strings.TrimSpace(cap.Platform) == "" || strings.TrimSpace(cap.Adapter) == "" {
		ok, reason := patchwire.CapabilityEligibility(cap, "", "")
		return ok, reason
	}
	return patchwire.CapabilityEligibility(cap, cap.Platform, cap.Adapter)
}

// managedAgentEligibility gates operation/campaign creation on the exact target
// platform and native adapter of the requested operation, in addition to the
// endpoint's explicit opt-in and live capability document.
func managedAgentEligibility(ag fleet.Agent, platform, manager string) (bool, string) {
	return managedAgentEligibilityForApplication(ag, platform, manager, "", "", "")
}

// managedAgentEligibilityForApplication validates the full typed application
// identity (app/channel/architecture) for a curated adapter. Empty identity
// fields are accepted for generic readiness inspection only.
func managedAgentEligibilityForApplication(ag fleet.Agent, platform, manager, appID, channel, arch string) (bool, string) {
	if !ag.ManagedPatching {
		return false, "endpoint_not_opted_in"
	}
	if ag.PatchCapability == nil {
		return false, patchwire.BlockedReasonOldProtocol
	}
	var ok bool
	var reason string
	if strings.EqualFold(strings.TrimSpace(manager), winapps.EdgeManager) {
		ok, reason = patchwire.ApplicationCapabilityEligibility(ag.PatchCapability, platform, manager, appID, channel, arch)
	} else {
		ok, reason = patchwire.CapabilityEligibility(ag.PatchCapability, platform, manager)
	}
	if !ok {
		if strings.TrimSpace(reason) == "" {
			reason = patchwire.BlockedReasonUnknownStatus
		}
		return false, reason
	}
	return true, ""
}
