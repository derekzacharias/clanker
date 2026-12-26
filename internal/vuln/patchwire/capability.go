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

	BlockedReasonAgentOptOut           = "agent_opt_out"
	BlockedReasonMissingPrivilege      = "missing_privilege"
	BlockedReasonUnsupportedOS         = "unsupported_os"
	BlockedReasonUnsupportedManager    = "unsupported_manager"
	BlockedReasonOldProtocol           = "old_agent_protocol"
	BlockedReasonStaleSource           = "stale_source"
	BlockedReasonSourceUnreachable     = "source_unreachable"
	BlockedReasonStaleUpdateData       = "stale_update_data"
	BlockedReasonPendingConflict       = "pending_conflict"
	BlockedReasonUnavailableUpdate     = "unavailable_update"
	BlockedReasonUnknownStatus         = "unknown_status"
	BlockedReasonServiceNotPrivileged  = "service_not_privileged"
	BlockedReasonInteractiveService    = "interactive_service"
	BlockedReasonPatchDisabledServer   = "patch_disabled_server"
	BlockedReasonUnsupportedChannel    = "unsupported_channel"
	BlockedReasonUnsupportedArch       = "unsupported_architecture"
	BlockedReasonApplicationRunning    = "application_running"
	BlockedReasonApplicationMissing    = "application_not_installed"
	BlockedReasonReleaseNotAllowlisted = "app_release_not_allowlisted"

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
	// ApplicationAdapters advertise narrowly supported third-party application
	// adapters independently of the OS update adapter. Each entry is fail-closed:
	// absent/unready entries make that application unsupported for managed work.
	ApplicationAdapters []ApplicationAdapterCapability `json:"application_adapters,omitempty"`
	Ready               bool                           `json:"ready"`
	BlockedReason       string                         `json:"blocked_reason,omitempty"`
	ObservedAt          time.Time                      `json:"observed_at"`
}

// ApplicationAdapterCapability is the live readiness of one curated
// third-party application adapter (for example Microsoft Edge Stable x64).
type ApplicationAdapterCapability struct {
	AppID              string          `json:"app_id"`
	DisplayName        string          `json:"display_name,omitempty"`
	Manager            string          `json:"manager"`
	Channel            string          `json:"channel"`
	Architecture       string          `json:"architecture"`
	AdapterVersion     string          `json:"adapter_version,omitempty"`
	AdapterCheck       CapabilityCheck `json:"adapter_check"`
	SourceReachability CapabilityCheck `json:"source_reachability"`
	MetadataFreshness  CapabilityCheck `json:"metadata_freshness"`
	Ready              bool            `json:"ready"`
	BlockedReason      string          `json:"blocked_reason,omitempty"`
	ObservedAt         time.Time       `json:"observed_at"`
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
	if strings.EqualFold(strings.TrimSpace(manager), "edge_enterprise") {
		return ApplicationCapabilityEligibility(cap, platform, manager, "", "", "")
	}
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

// ApplicationCapabilityEligibility validates a curated application manager
// against the endpoint's live application adapter entry. It requires the same
// protected Windows service and privilege baseline as OS patching but does not
// require Windows Update data freshness for a vendor-catalogued app release.
func ApplicationCapabilityEligibility(cap *PatchCapability, platform, manager, appID, channel, arch string) (bool, string) {
	if cap == nil {
		return false, BlockedReasonOldProtocol
	}
	if cap.ProtocolVersion < CapabilityProtocolVersion {
		return false, BlockedReasonOldProtocol
	}
	if cap.ObservedAt.IsZero() {
		return false, BlockedReasonUnknownStatus
	}
	if !strings.EqualFold(strings.TrimSpace(platform), "windows") ||
		!strings.EqualFold(strings.TrimSpace(cap.Platform), strings.TrimSpace(platform)) {
		return false, BlockedReasonUnsupportedOS
	}
	if !PrivilegedServiceIdentity(cap.Platform, cap.ServiceIdentity) || !cap.Elevated {
		return false, BlockedReasonMissingPrivilege
	}
	if !cap.Service.Ready() {
		return false, checkReasonDefault(cap.Service, BlockedReasonMissingPrivilege)
	}
	if !cap.Privilege.Ready() {
		return false, checkReasonDefault(cap.Privilege, BlockedReasonMissingPrivilege)
	}
	if strings.TrimSpace(manager) == "" {
		return false, BlockedReasonUnsupportedManager
	}
	if len(cap.ApplicationAdapters) == 0 {
		return false, BlockedReasonUnsupportedManager
	}
	var match *ApplicationAdapterCapability
	var appMatched, channelMatched bool
	for i := range cap.ApplicationAdapters {
		entry := &cap.ApplicationAdapters[i]
		if !strings.EqualFold(strings.TrimSpace(entry.Manager), strings.TrimSpace(manager)) {
			continue
		}
		if appID != "" && !strings.EqualFold(strings.TrimSpace(entry.AppID), strings.TrimSpace(appID)) {
			continue
		}
		appMatched = true
		if channel == "" || strings.EqualFold(strings.TrimSpace(entry.Channel), strings.TrimSpace(channel)) {
			channelMatched = true
		} else {
			continue
		}
		if arch != "" && !strings.EqualFold(strings.TrimSpace(entry.Architecture), strings.TrimSpace(arch)) {
			continue
		}
		match = entry
		break
	}
	if match == nil {
		if appMatched && !channelMatched {
			return false, BlockedReasonUnsupportedChannel
		}
		if appMatched && arch != "" {
			return false, BlockedReasonUnsupportedArch
		}
		return false, BlockedReasonUnsupportedManager
	}
	if !strings.EqualFold(strings.TrimSpace(match.Manager), strings.TrimSpace(manager)) {
		return false, BlockedReasonUnsupportedManager
	}
	if appID != "" && !strings.EqualFold(strings.TrimSpace(match.AppID), strings.TrimSpace(appID)) {
		return false, BlockedReasonUnsupportedManager
	}
	if channel != "" && !strings.EqualFold(strings.TrimSpace(match.Channel), strings.TrimSpace(channel)) {
		return false, BlockedReasonUnsupportedChannel
	}
	if arch != "" && !strings.EqualFold(strings.TrimSpace(match.Architecture), strings.TrimSpace(arch)) {
		return false, BlockedReasonUnsupportedArch
	}
	if !match.Ready {
		if strings.TrimSpace(match.BlockedReason) != "" {
			return false, match.BlockedReason
		}
		return false, BlockedReasonUnknownStatus
	}
	if strings.TrimSpace(match.BlockedReason) != "" {
		return false, match.BlockedReason
	}
	if match.ObservedAt.IsZero() {
		return false, BlockedReasonUnknownStatus
	}
	if !match.AdapterCheck.Ready() {
		return false, checkReasonDefault(match.AdapterCheck, BlockedReasonUnsupportedManager)
	}
	if !match.SourceReachability.Ready() {
		return false, checkReasonDefault(match.SourceReachability, BlockedReasonSourceUnreachable)
	}
	if !match.MetadataFreshness.Ready() {
		return false, checkReasonDefault(match.MetadataFreshness, BlockedReasonStaleUpdateData)
	}
	return true, ""
}

func checkReasonDefault(c CapabilityCheck, fallback string) string {
	if strings.TrimSpace(c.Reason) != "" {
		return c.Reason
	}
	return fallback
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
	case BlockedReasonUnsupportedChannel:
		return target + " is running an unsupported application channel for the curated application adapter"
	case BlockedReasonUnsupportedArch:
		return target + " has an unsupported architecture for the curated application adapter"
	case BlockedReasonApplicationRunning:
		return target + " has the application running; close it before applying the approved application update (silent termination is not authorized)"
	case BlockedReasonApplicationMissing:
		return target + " does not have the supported application installed"
	case BlockedReasonReleaseNotAllowlisted:
		return target + " reported an application release that is not in the curated trusted catalog"
	default:
		return fmt.Sprintf("%s has unknown or incomplete managed patch capability (%s)", target, strings.TrimSpace(reason))
	}
}
