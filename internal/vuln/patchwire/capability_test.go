package patchwire

import (
	"testing"
	"time"
)

func readyTestCapability() *PatchCapability {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	return &PatchCapability{
		ProtocolVersion:     CapabilityProtocolVersion,
		ServiceIdentity:     ServiceSystemdSystem,
		Elevated:            true,
		Platform:            "debian",
		Adapter:             "apt",
		AdapterVersion:      "1",
		Service:             OKCheck(now),
		Privilege:           OKCheck(now),
		AdapterCheck:        OKCheck(now),
		SourceReachability:  OKCheck(now),
		UpdateDataFreshness: OKCheck(now),
		Ready:               true,
		ObservedAt:          now,
	}
}

func TestCapabilityEligibilityFailsClosedAndPreservesReasons(t *testing.T) {
	if ok, reason := CapabilityEligibility(nil, "debian", "apt"); ok || reason != BlockedReasonOldProtocol {
		t.Fatalf("nil capability = %v %q", ok, reason)
	}
	old := readyTestCapability()
	old.ProtocolVersion = 0
	if ok, reason := CapabilityEligibility(old, "debian", "apt"); ok || reason != BlockedReasonOldProtocol {
		t.Fatalf("old protocol = %v %q", ok, reason)
	}
	if ok, reason := CapabilityEligibility(readyTestCapability(), "debian", "apt"); !ok || reason != "" {
		t.Fatalf("ready capability rejected: %v %q", ok, reason)
	}
	cases := []struct {
		name     string
		mutate   func(*PatchCapability)
		platform string
		manager  string
		want     string
	}{
		{"missing privilege flag", func(c *PatchCapability) { c.Ready = false; c.BlockedReason = BlockedReasonMissingPrivilege }, "debian", "apt", BlockedReasonMissingPrivilege},
		{"platform mismatch", func(c *PatchCapability) {
			c.Platform = "windows"
			c.Adapter = "windows_update"
			c.ServiceIdentity = ServiceWindowsSystemTask
		}, "debian", "apt", BlockedReasonUnsupportedOS},
		{"manager mismatch", func(c *PatchCapability) { c.Adapter = "dnf" }, "debian", "apt", BlockedReasonUnsupportedManager},
		{"user service identity", func(c *PatchCapability) { c.ServiceIdentity = ServiceSystemdUser }, "debian", "apt", BlockedReasonMissingPrivilege},
		{"windows logon fallback", func(c *PatchCapability) {
			c.Platform, c.Adapter, c.ServiceIdentity = "windows", "windows_update", ServiceWindowsStartup
		}, "windows", "windows_update", BlockedReasonMissingPrivilege},
		{"not elevated", func(c *PatchCapability) { c.Elevated = false }, "debian", "apt", BlockedReasonMissingPrivilege},
		{"stale source", func(c *PatchCapability) { c.SourceReachability = BlockedCheck(BlockedReasonStaleSource, c.ObservedAt) }, "debian", "apt", BlockedReasonStaleSource},
		{"unreachable source", func(c *PatchCapability) {
			c.SourceReachability = BlockedCheck(BlockedReasonSourceUnreachable, c.ObservedAt)
		}, "debian", "apt", BlockedReasonSourceUnreachable},
		{"stale update data", func(c *PatchCapability) {
			c.UpdateDataFreshness = BlockedCheck(BlockedReasonStaleUpdateData, c.ObservedAt)
		}, "debian", "apt", BlockedReasonStaleUpdateData},
		{"unavailable update", func(c *PatchCapability) {
			c.UpdateDataFreshness = BlockedCheck(BlockedReasonUnavailableUpdate, c.ObservedAt)
		}, "debian", "apt", BlockedReasonUnavailableUpdate},
		{"pending conflict", func(c *PatchCapability) {
			c.UpdateDataFreshness = BlockedCheck(BlockedReasonPendingConflict, c.ObservedAt)
		}, "debian", "apt", BlockedReasonPendingConflict},
		{"unknown status", func(c *PatchCapability) { c.SourceReachability = UnknownCheck("", c.ObservedAt) }, "debian", "apt", BlockedReasonUnknownStatus},
		{"unsupported os", func(c *PatchCapability) { c.Platform = "darwin"; c.Adapter = "apt" }, "darwin", "apt", BlockedReasonUnsupportedOS},
		{"unsupported manager", func(c *PatchCapability) {
			c.Adapter = "choco"
			c.Ready = false
			c.BlockedReason = BlockedReasonUnsupportedManager
		}, "debian", "choco", BlockedReasonUnsupportedManager},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cap := readyTestCapability()
			tc.mutate(cap)
			ok, reason := CapabilityEligibility(cap, tc.platform, tc.manager)
			if ok || reason != tc.want {
				t.Fatalf("eligibility = %v %q, want false %q", ok, reason, tc.want)
			}
		})
	}
}

func TestCapabilityBlockedMessagesAreActionable(t *testing.T) {
	reasons := []string{
		BlockedReasonAgentOptOut, BlockedReasonMissingPrivilege, BlockedReasonUnsupportedOS,
		BlockedReasonUnsupportedManager, BlockedReasonOldProtocol, BlockedReasonStaleSource,
		BlockedReasonSourceUnreachable, BlockedReasonStaleUpdateData, BlockedReasonPendingConflict,
		BlockedReasonUnavailableUpdate, BlockedReasonUnknownStatus, BlockedReasonPatchDisabledServer,
	}
	for _, reason := range reasons {
		msg := CapabilityBlockedMessage(reason, "web01")
		if msg == "" || msg == " " {
			t.Fatalf("empty message for %s", reason)
		}
		if reason != BlockedReasonPatchDisabledServer && !contains(msg, "web01") {
			t.Fatalf("message for %s does not identify endpoint: %q", reason, msg)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestApplicationCapabilityEligibilityForCuratedEdge(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	base := &PatchCapability{
		ProtocolVersion: CapabilityProtocolVersion, ServiceIdentity: ServiceWindowsSystemTask, Elevated: true,
		Platform: "windows", Adapter: "windows_update", AdapterVersion: "1",
		Service: OKCheck(now), Privilege: OKCheck(now), AdapterCheck: OKCheck(now),
		SourceReachability: OKCheck(now), UpdateDataFreshness: OKCheck(now), Ready: false,
		BlockedReason: BlockedReasonStaleUpdateData, ObservedAt: now,
		ApplicationAdapters: []ApplicationAdapterCapability{{
			AppID: "microsoft-edge", Manager: "edge_enterprise", Channel: "stable", Architecture: "x64", AdapterVersion: "1",
			AdapterCheck: OKCheck(now), SourceReachability: OKCheck(now), MetadataFreshness: OKCheck(now),
			Ready: true, ObservedAt: now,
		}},
	}
	// App eligibility is independent of the OS WUA freshness checks.
	if ok, reason := ApplicationCapabilityEligibility(base, "windows", "edge_enterprise", "microsoft-edge", "stable", "x64"); !ok || reason != "" {
		t.Fatalf("ready edge capability rejected: %v %q", ok, reason)
	}
	if ok, reason := ApplicationCapabilityEligibility(base, "windows", "edge_enterprise", "microsoft-edge", "beta", "x64"); ok || reason != BlockedReasonUnsupportedChannel {
		t.Fatalf("beta channel = %v %q", ok, reason)
	}
	if ok, reason := ApplicationCapabilityEligibility(base, "windows", "edge_enterprise", "microsoft-edge", "stable", "arm64"); ok || reason != BlockedReasonUnsupportedArch {
		t.Fatalf("arm64 arch = %v %q", ok, reason)
	}
	if ok, reason := CapabilityEligibility(base, "windows", "edge_enterprise"); !ok || reason != "" {
		t.Fatalf("generic edge manager = %v %q", ok, reason)
	}
	blocked := base.ApplicationAdapters[0]
	blocked.Ready, blocked.BlockedReason = false, BlockedReasonApplicationRunning
	base.ApplicationAdapters = []ApplicationAdapterCapability{blocked}
	if ok, reason := ApplicationCapabilityEligibility(base, "windows", "edge_enterprise", "microsoft-edge", "stable", "x64"); ok || reason != BlockedReasonApplicationRunning {
		t.Fatalf("blocked app adapter = %v %q", ok, reason)
	}
	base.ApplicationAdapters = nil
	if ok, reason := ApplicationCapabilityEligibility(base, "windows", "edge_enterprise", "microsoft-edge", "stable", "x64"); ok || reason != BlockedReasonUnsupportedManager {
		t.Fatalf("missing app adapter = %v %q", ok, reason)
	}
	base.ServiceIdentity = ServiceWindowsLogonTask
	base.ApplicationAdapters = []ApplicationAdapterCapability{{
		AppID: "microsoft-edge", Manager: "edge_enterprise", Channel: "stable", Architecture: "x64",
		AdapterCheck: OKCheck(now), SourceReachability: OKCheck(now), MetadataFreshness: OKCheck(now), Ready: true, ObservedAt: now,
	}}
	if ok, reason := ApplicationCapabilityEligibility(base, "windows", "edge_enterprise", "microsoft-edge", "stable", "x64"); ok || reason != BlockedReasonMissingPrivilege {
		t.Fatalf("logon fallback = %v %q", ok, reason)
	}
	for _, reason := range []string{BlockedReasonUnsupportedChannel, BlockedReasonUnsupportedArch, BlockedReasonApplicationRunning, BlockedReasonApplicationMissing, BlockedReasonReleaseNotAllowlisted} {
		if msg := CapabilityBlockedMessage(reason, "win11"); msg == "" || !contains(msg, "win11") {
			t.Fatalf("missing actionable message for %s: %q", reason, msg)
		}
	}
}
