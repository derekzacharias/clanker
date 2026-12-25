package patchwire

import (
	"fmt"
	"strings"
	"time"
)

// CapabilityProtocolVersion is the patch capability contract version. Agents
// that omit the capability document or report an older protocol are treated as
// assessment-only and cannot receive managed patch work.
const CapabilityProtocolVersion = 1

// Machine-readable capability check statuses and blocked reasons. Reasons are
// stable codes safe to display and test; details stay in human documentation.
const (
	CheckStatusOK      = "ok"
	CheckStatusBlocked = "blocked"
	CheckStatusUnknown = "unknown"

	BlockedReasonAgentOptOut          = "agent_opt_out"
	BlockedReasonMissingPrivilege     = "missing_privilege"
	BlockedReasonUnsupportedOS        = "unsupported_os"
	BlockedReasonUnsupportedManager   = "unsupported_manager"
	BlockedReasonOldProtocol          = "old_agent_protocol"
	BlockedReasonStaleSource          = "stale_source"
	BlockedReasonSourceUnreachable    = "source_unreachable"
	BlockedReasonStaleUpdateData      = "stale_update_data"
	BlockedReasonPendingConflict      = "pending_conflict"
	BlockedReasonUnavailableUpdate    = "unavailable_update"
	BlockedReasonUnknownStatus        = "unknown_status"
	BlockedReasonServiceNotPrivileged = "service_not_privileged"
	BlockedReasonInteractiveService   = "interactive_service"
	BlockedReasonPatchDisabledServer  = "patch_disabled_server"

	ServiceSystemdSystem     = "systemd-system"
	ServiceSystemdUser       = "systemd-user"
	ServiceLaunchdUser       = "launchd-user"
	ServiceWindowsSystemTask = "windows-system-task"
	ServiceWindowsLogonTask  = "windows-logon-task"
	ServiceWindowsStartup    = "windows-startup"
	ServiceForeground        = "foreground"
	ServiceUnknown           = "unknown"
)

// CapabilityCheck is one independently observed readiness check with the time
// it was observed and a machine-readable reason when it is not ok.
type CapabilityCheck struct {
	OK         bool      `json:"ok"`
	Status     string    `json:"status"`
	Reason     string    `json:"reason,omitempty"`
	ObservedAt time.Time `json:"observed_at"`
}

func OKCheck(observed time.Time) CapabilityCheck {
	return CapabilityCheck{OK: true, Status: CheckStatusOK, ObservedAt: observed.UTC()}
}

func BlockedCheck(reason string, observed time.Time) CapabilityCheck {
	if strings.TrimSpace(reason) == "" {
		reason = BlockedReasonUnknownStatus
	}
	return CapabilityCheck{OK: false, Status: CheckStatusBlocked, Reason: reason, ObservedAt: observed.UTC()}
}

func UnknownCheck(reason string, observed time.Time) CapabilityCheck {
	if strings.TrimSpace(reason) == "" {
		reason = BlockedReasonUnknownStatus
	}
	return CapabilityCheck{OK: false, Status: CheckStatusUnknown, Reason: reason, ObservedAt: observed.UTC()}
}

func (c CapabilityCheck) Ready() bool {
	return c.OK && c.Status == CheckStatusOK && !c.ObservedAt.IsZero()
}

// PatchCapability is the endpoint's live assertion of service identity,
// effective privilege, supported native adapter and update source readiness.
// It is advertised with each check-in and probed again immediately before an
// install. It is never inferred from managed_patching opt-in or a heartbeat.
type PatchCapability struct {
	ProtocolVersion     int             `json:"protocol_version"`
	ServiceIdentity     string          `json:"service_identity"`
	Elevated            bool            `json:"elevated"`
	Platform            string          `json:"platform"`
	Adapter             string          `json:"adapter"`
	AdapterVersion      string          `json:"adapter_version"`
	Service             CapabilityCheck `json:"service"`
	Privilege           CapabilityCheck `json:"privilege"`
	AdapterCheck        CapabilityCheck `json:"adapter_check"`
	SourceReachability  CapabilityCheck `json:"source_reachability"`
	UpdateDataFreshness CapabilityCheck `json:"update_data_freshness"`
	Ready               bool            `json:"ready"`
	BlockedReason       string          `json:"blocked_reason,omitempty"`
	ObservedAt          time.Time       `json:"observed_at"`
}

// PrivilegedServiceIdentity reports identities that represent a protected
// machine-level service rather than a user session, foreground watcher or
// logon-only fallback.
func PrivilegedServiceIdentity(platform, identity string) bool {
	if strings.TrimSpace(identity) == "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "debian", "rhel", "linux":
		return identity == ServiceSystemdSystem
	case "windows":
		return identity == ServiceWindowsSystemTask
	default:
		return false
	}
}

// CapabilityEligibility validates an endpoint capability against the target
// platform and adapter of a patch operation. A nil capability (old agent) fails
// closed as old_agent_protocol. It returns a stable machine-readable reason.
func CapabilityEligibility(cap *PatchCapability, platform, manager string) (bool, string) {
	if cap == nil {
		return false, BlockedReasonOldProtocol
	}
	if cap.ProtocolVersion < CapabilityProtocolVersion {
		return false, BlockedReasonOldProtocol
	}
	if cap.ObservedAt.IsZero() {
		return false, BlockedReasonUnknownStatus
	}
	if !cap.Ready {
		if strings.TrimSpace(cap.BlockedReason) != "" {
			return false, cap.BlockedReason
		}
		return false, firstBlockedReason(cap)
	}
	if strings.TrimSpace(cap.BlockedReason) != "" {
		return false, cap.BlockedReason
	}
	supportedPlatform := map[string]bool{"debian": true, "rhel": true, "windows": true}
	if !supportedPlatform[strings.ToLower(strings.TrimSpace(cap.Platform))] ||
		!strings.EqualFold(strings.TrimSpace(cap.Platform), strings.TrimSpace(platform)) {
		return false, BlockedReasonUnsupportedOS
	}
	if strings.TrimSpace(manager) != "" && !strings.EqualFold(strings.TrimSpace(cap.Adapter), strings.TrimSpace(manager)) {
		return false, BlockedReasonUnsupportedManager
	}
	if strings.TrimSpace(cap.Adapter) == "" {
		return false, BlockedReasonUnsupportedManager
	}
	if !PrivilegedServiceIdentity(cap.Platform, cap.ServiceIdentity) {
		return false, BlockedReasonMissingPrivilege
	}
	if !cap.Elevated {
		return false, BlockedReasonMissingPrivilege
	}
	if reason := firstBlockedReason(cap); reason != "" {
		return false, reason
	}
	if !cap.Service.Ready() || !cap.Privilege.Ready() || !cap.AdapterCheck.Ready() ||
		!cap.SourceReachability.Ready() || !cap.UpdateDataFreshness.Ready() {
		return false, BlockedReasonUnknownStatus
	}
	return true, ""
}

func firstBlockedReason(cap *PatchCapability) string {
	checks := []struct {
		name  string
		check CapabilityCheck
	}{
		{"service", cap.Service},
		{"privilege", cap.Privilege},
		{"adapter", cap.AdapterCheck},
		{"source", cap.SourceReachability},
		{"freshness", cap.UpdateDataFreshness},
	}
	for _, item := range checks {
		if item.check.Ready() {
			continue
		}
		if strings.TrimSpace(item.check.Reason) != "" {
			return item.check.Reason
		}
		if item.check.Status == CheckStatusUnknown || item.check.ObservedAt.IsZero() {
			return BlockedReasonUnknownStatus
		}
		return BlockedReasonUnknownStatus
	}
	return ""
}

// CapabilityBlockedMessage renders a stable operator-facing explanation for a
// blocked reason without exposing host secrets or inventing success details.
func CapabilityBlockedMessage(reason, asset string) string {
	asset = strings.TrimSpace(asset)
	target := "this endpoint"
	if asset != "" {
		target = "endpoint " + asset
	}
	switch strings.TrimSpace(reason) {
	case BlockedReasonAgentOptOut:
		return target + " has not explicitly enabled managed patching; run `clanker-guard-agent managed-patching enable` on that endpoint and restart its watcher/service"
	case BlockedReasonMissingPrivilege, BlockedReasonServiceNotPrivileged:
		return target + " is not running the privileged system service required for managed patching; install it explicitly with `clanker-guard-agent service install --managed` as root/administrator"
	case BlockedReasonInteractiveService:
		return target + " is running from an interactive logon or Startup fallback that cannot guarantee elevated noninteractive patching"
	case BlockedReasonUnsupportedOS:
		return target + " reported an unsupported operating system for the requested managed update adapter"
	case BlockedReasonUnsupportedManager:
		return target + " does not support the requested native update manager"
	case BlockedReasonOldProtocol:
		return target + " does not advertise a compatible patch capability (old protocol); it remains assessment-only until upgraded"
	case BlockedReasonStaleSource, BlockedReasonSourceUnreachable:
		return target + " cannot reach a trusted native update source (" + reason + ")"
	case BlockedReasonStaleUpdateData, BlockedReasonUnavailableUpdate:
		return target + " has stale or unavailable update metadata (" + reason + ")"
	case BlockedReasonPendingConflict:
		return target + " has a pending patch conflict or restart that must be resolved first"
	case BlockedReasonPatchDisabledServer:
		return "managed patch execution is disabled on the server"
	default:
		return fmt.Sprintf("%s has unknown or incomplete managed patch capability (%s)", target, strings.TrimSpace(reason))
	}
}
