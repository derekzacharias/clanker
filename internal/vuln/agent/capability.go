package agent

import (
	"bufio"
	"context"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

const (
	// DefaultUpdateDataMaxAge is how old package-manager metadata may be before
	// managed patching reports stale update data instead of claiming readiness.
	DefaultUpdateDataMaxAge = 7 * 24 * time.Hour
	// DefaultSourceProbeTimeout bounds a source reachability dial during
	// capability preflight. It never downloads metadata or changes the host.
	DefaultSourceProbeTimeout = 2 * time.Second
)

// CapabilityProbeOptions are the inputs for a fresh endpoint capability probe.
// Production callers leave the probe functions nil to use fixed native checks;
// tests inject them for deterministic platform/service scenarios. The probe
// never runs package installation, updates repository configuration or trusts a
// server-supplied capability claim.
type CapabilityProbeOptions struct {
	Platform            string // runtime GOOS or operation platform (debian/rhel/windows)
	ServiceIdentity     string
	ManagedPatching     bool
	Manager             string // optional explicit adapter (apt/dnf/windows_update)
	AdapterVersion      string
	Now                 func() time.Time
	Elevated            func() bool
	OSReleasePath       string
	OSRelease           string
	Runner              CommandRunner
	ServiceCheck        *patchwire.CapabilityCheck
	PrivilegeCheck      *patchwire.CapabilityCheck
	AdapterCheck        *patchwire.CapabilityCheck
	SourceReachability  *patchwire.CapabilityCheck
	UpdateDataFreshness *patchwire.CapabilityCheck
	ProbeAdapter        func(context.Context, CapabilityProbeOptions) patchwire.CapabilityCheck
	ProbeSource         func(context.Context, CapabilityProbeOptions) patchwire.CapabilityCheck
	ProbeFreshness      func(context.Context, CapabilityProbeOptions) patchwire.CapabilityCheck
	// ApplicationAdapterProbe overrides the default curated app adapter probe
	// for deterministic tests. Production leaves it nil.
	ApplicationAdapterProbe func(context.Context, CapabilityProbeOptions, string) patchwire.ApplicationAdapterCapability
	// ApplicationAdapters overrides the computed app adapter list when non-nil.
	ApplicationAdapters []patchwire.ApplicationAdapterCapability
}

// BuildPatchCapability computes all capability checks separately with observed
// timestamps. A missing privilege, unsupported platform/adapter, stale or
// unreachable source, missing metadata, or opt-out makes Ready false with a
// stable machine-readable blocked reason.
func BuildPatchCapability(ctx context.Context, opts CapabilityProbeOptions) patchwire.PatchCapability {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()
	probe := opts
	if probe.Platform == "" {
		probe.Platform = runtime.GOOS
	}
	platform, manager, platformReason, managerReason := resolvePatchTarget(probe)
	probe.Platform, probe.Manager = platform, manager
	if strings.TrimSpace(probe.ServiceIdentity) == "" {
		probe.ServiceIdentity = detectServiceIdentity(probe.Platform)
	}
	elevated := false
	if opts.Elevated != nil {
		elevated = opts.Elevated()
	} else {
		elevated = defaultElevated()
	}
	cap := patchwire.PatchCapability{
		ProtocolVersion: patchwire.CapabilityProtocolVersion,
		ServiceIdentity: probe.ServiceIdentity,
		Elevated:        elevated,
		Platform:        platform,
		Adapter:         manager,
		AdapterVersion:  strings.TrimSpace(opts.AdapterVersion),
		ObservedAt:      now,
	}
	if cap.AdapterVersion == "" && manager != "" {
		cap.AdapterVersion = "1"
	}

	// Service identity check.
	serviceCheck := opts.ServiceCheck
	if serviceCheck == nil {
		if platformReason == "" && patchwire.PrivilegedServiceIdentity(platform, probe.ServiceIdentity) && elevated {
			c := patchwire.OKCheck(now)
			serviceCheck = &c
		} else {
			c := patchwire.BlockedCheck(patchwire.BlockedReasonMissingPrivilege, now)
			serviceCheck = &c
		}
	}
	cap.Service = normalizeCheck(*serviceCheck, now)

	// Effective privilege check.
	privCheck := opts.PrivilegeCheck
	if privCheck == nil {
		if elevated {
			c := patchwire.OKCheck(now)
			privCheck = &c
		} else {
			c := patchwire.BlockedCheck(patchwire.BlockedReasonMissingPrivilege, now)
			privCheck = &c
		}
	}
	cap.Privilege = normalizeCheck(*privCheck, now)

	// Adapter check.
	adapterCheck := opts.AdapterCheck
	if adapterCheck == nil {
		switch {
		case platformReason != "":
			c := patchwire.BlockedCheck(platformReason, now)
			adapterCheck = &c
		case managerReason != "":
			c := patchwire.BlockedCheck(managerReason, now)
			adapterCheck = &c
		case opts.ProbeAdapter != nil:
			c := opts.ProbeAdapter(ctx, probe)
			adapterCheck = &c
		default:
			c := defaultAdapterCheck(ctx, probe, platformReason, managerReason)
			adapterCheck = &c
		}
	}
	cap.AdapterCheck = normalizeCheck(*adapterCheck, now)

	// Source reachability check.
	sourceCheck := opts.SourceReachability
	if sourceCheck == nil {
		if platformReason != "" {
			c := patchwire.BlockedCheck(platformReason, now)
			sourceCheck = &c
		} else if managerReason != "" {
			c := patchwire.BlockedCheck(managerReason, now)
			sourceCheck = &c
		} else if opts.ProbeSource != nil {
			c := opts.ProbeSource(ctx, probe)
			sourceCheck = &c
		} else if !probe.ManagedPatching {
			// An opted-out scan-only endpoint does not need to probe update
			// sources; keep its checks explicit without introducing network I/O.
			c := patchwire.BlockedCheck(patchwire.BlockedReasonAgentOptOut, now)
			sourceCheck = &c
		} else {
			c := defaultSourceReachability(ctx, probe, platformReason, managerReason)
			sourceCheck = &c
		}
	}
	cap.SourceReachability = normalizeCheck(*sourceCheck, now)

	// Update metadata freshness check.
	freshCheck := opts.UpdateDataFreshness
	if freshCheck == nil {
		if platformReason != "" {
			c := patchwire.BlockedCheck(platformReason, now)
			freshCheck = &c
		} else if managerReason != "" {
			c := patchwire.BlockedCheck(managerReason, now)
			freshCheck = &c
		} else if opts.ProbeFreshness != nil {
			c := opts.ProbeFreshness(ctx, probe)
			freshCheck = &c
		} else if !probe.ManagedPatching {
			c := patchwire.BlockedCheck(patchwire.BlockedReasonAgentOptOut, now)
			freshCheck = &c
		} else {
			c := defaultUpdateDataFreshness(probe, platformReason, managerReason)
			freshCheck = &c
		}
	}
	cap.UpdateDataFreshness = normalizeCheck(*freshCheck, now)
	if platformReason != "" {
		blockedCheck := patchwire.BlockedCheck(platformReason, now)
		cap.Service = blockedCheck
		cap.AdapterCheck = blockedCheck
		cap.SourceReachability = blockedCheck
		cap.UpdateDataFreshness = blockedCheck
	}
	if managerReason != "" {
		blockedCheck := patchwire.BlockedCheck(managerReason, now)
		cap.AdapterCheck = blockedCheck
		cap.SourceReachability = blockedCheck
		cap.UpdateDataFreshness = blockedCheck
	}

	blocked := ""
	switch {
	case !probe.ManagedPatching:
		blocked = patchwire.BlockedReasonAgentOptOut
	case platformReason != "":
		blocked = platformReason
	case managerReason != "":
		blocked = managerReason
	case !patchwire.PrivilegedServiceIdentity(platform, probe.ServiceIdentity) || !elevated:
		blocked = patchwire.BlockedReasonMissingPrivilege
	default:
		if !cap.Service.Ready() {
			blocked = checkReason(cap.Service, patchwire.BlockedReasonMissingPrivilege)
		} else if !cap.Privilege.Ready() {
			blocked = checkReason(cap.Privilege, patchwire.BlockedReasonMissingPrivilege)
		} else if !cap.AdapterCheck.Ready() {
			blocked = checkReason(cap.AdapterCheck, patchwire.BlockedReasonUnsupportedManager)
		} else if !cap.SourceReachability.Ready() {
			blocked = checkReason(cap.SourceReachability, patchwire.BlockedReasonUnknownStatus)
		} else if !cap.UpdateDataFreshness.Ready() {
			blocked = checkReason(cap.UpdateDataFreshness, patchwire.BlockedReasonUnknownStatus)
		}
	}
	cap.BlockedReason = blocked
	cap.Ready = blocked == "" && cap.Service.Ready() && cap.Privilege.Ready() &&
		cap.AdapterCheck.Ready() && cap.SourceReachability.Ready() && cap.UpdateDataFreshness.Ready()
	if opts.ApplicationAdapters != nil {
		cap.ApplicationAdapters = append([]patchwire.ApplicationAdapterCapability(nil), opts.ApplicationAdapters...)
	} else if platform == "windows" {
		probeCap := cap
		if opts.ApplicationAdapterProbe != nil {
			cap.ApplicationAdapters = []patchwire.ApplicationAdapterCapability{
				opts.ApplicationAdapterProbe(ctx, probe, winapps.AppMicrosoftEdge),
			}
		} else {
			cap.ApplicationAdapters = []patchwire.ApplicationAdapterCapability{
				defaultEdgeApplicationAdapter(ctx, probe, probeCap, elevated, now),
			}
		}
	}
	return cap
}

// defaultEdgeApplicationAdapter computes the live readiness of the one
// curated third-party Windows app adapter. It reuses the protected service and
// privilege baseline, checks the fixed vendor download host, and refuses stale
// curated release metadata.
func defaultEdgeApplicationAdapter(ctx context.Context, opts CapabilityProbeOptions, cap patchwire.PatchCapability, elevated bool, now time.Time) patchwire.ApplicationAdapterCapability {
	entry := patchwire.ApplicationAdapterCapability{
		AppID: winapps.AppMicrosoftEdge, DisplayName: winapps.EdgeDisplayName,
		Manager: winapps.EdgeManager, Channel: winapps.ChannelStable, Architecture: winapps.ArchX64,
		AdapterVersion: "1", ObservedAt: now,
	}
	release, hasRelease := winapps.Default().LatestRelease()
	platformReason := ""
	if strings.TrimSpace(cap.Platform) != "windows" {
		platformReason = patchwire.BlockedReasonUnsupportedOS
	}
	// Adapter check: the fixed PowerShell + msiexec tools must exist on Windows.
	adapterCheck := patchwire.OKCheck(now)
	switch {
	case platformReason != "":
		adapterCheck = patchwire.BlockedCheck(platformReason, now)
	case opts.Runner != nil:
		adapterCheck = patchwire.OKCheck(now)
	case runtime.GOOS != "windows":
		adapterCheck = patchwire.BlockedCheck(patchwire.BlockedReasonUnsupportedOS, now)
	default:
		if _, err := exec.LookPath("powershell.exe"); err != nil {
			adapterCheck = patchwire.BlockedCheck(patchwire.BlockedReasonUnsupportedManager, now)
		} else if _, err := exec.LookPath("msiexec.exe"); err != nil {
			adapterCheck = patchwire.BlockedCheck(patchwire.BlockedReasonUnsupportedManager, now)
		}
	}
	entry.AdapterCheck = adapterCheck

	source := patchwire.OKCheck(now)
	switch {
	case platformReason != "":
		source = patchwire.BlockedCheck(platformReason, now)
	case !opts.ManagedPatching:
		source = patchwire.BlockedCheck(patchwire.BlockedReasonAgentOptOut, now)
	case opts.Runner != nil:
		source = patchwire.OKCheck(now)
	default:
		timeout := DefaultSourceProbeTimeout
		if deadline, ok := ctx.Deadline(); ok {
			if remaining := time.Until(deadline); remaining > 0 && remaining < timeout {
				timeout = remaining
			}
		}
		conn, err := net.DialTimeout("tcp", winapps.EdgeInstallerHost+":443", timeout)
		if err != nil {
			source = patchwire.BlockedCheck(patchwire.BlockedReasonSourceUnreachable, now)
		} else {
			_ = conn.Close()
		}
	}
	entry.SourceReachability = source

	fresh := patchwire.OKCheck(now)
	switch {
	case platformReason != "":
		fresh = patchwire.BlockedCheck(platformReason, now)
	case !opts.ManagedPatching:
		fresh = patchwire.BlockedCheck(patchwire.BlockedReasonAgentOptOut, now)
	case !hasRelease:
		fresh = patchwire.BlockedCheck(patchwire.BlockedReasonUnavailableUpdate, now)
	case winapps.IsStale(release, now):
		fresh = patchwire.BlockedCheck(patchwire.BlockedReasonStaleUpdateData, now)
	}
	entry.MetadataFreshness = fresh

	blocked := ""
	switch {
	case !opts.ManagedPatching:
		blocked = patchwire.BlockedReasonAgentOptOut
	case platformReason != "":
		blocked = platformReason
	case !patchwire.PrivilegedServiceIdentity("windows", opts.ServiceIdentity) || !elevated:
		blocked = patchwire.BlockedReasonMissingPrivilege
	case !cap.Service.Ready():
		blocked = checkReason(cap.Service, patchwire.BlockedReasonMissingPrivilege)
	case !cap.Privilege.Ready():
		blocked = checkReason(cap.Privilege, patchwire.BlockedReasonMissingPrivilege)
	case !entry.AdapterCheck.Ready():
		blocked = checkReason(entry.AdapterCheck, patchwire.BlockedReasonUnsupportedManager)
	case !entry.SourceReachability.Ready():
		blocked = checkReason(entry.SourceReachability, patchwire.BlockedReasonSourceUnreachable)
	case !entry.MetadataFreshness.Ready():
		blocked = checkReason(entry.MetadataFreshness, patchwire.BlockedReasonStaleUpdateData)
	}
	entry.BlockedReason = blocked
	entry.Ready = blocked == "" && entry.AdapterCheck.Ready() && entry.SourceReachability.Ready() && entry.MetadataFreshness.Ready()
	return entry
}

func normalizeCheck(c patchwire.CapabilityCheck, now time.Time) patchwire.CapabilityCheck {
	if c.ObservedAt.IsZero() {
		c.ObservedAt = now
	}
	if c.Status == "" {
		if c.OK {
			c.Status = patchwire.CheckStatusOK
		} else if c.Reason != "" {
			c.Status = patchwire.CheckStatusBlocked
		} else {
			c.Status = patchwire.CheckStatusUnknown
		}
	}
	if c.Status != patchwire.CheckStatusOK {
		c.OK = false
		if c.Reason == "" {
			c.Reason = patchwire.BlockedReasonUnknownStatus
		}
	} else {
		c.OK = true
		c.Reason = ""
	}
	return c
}

func checkReason(c patchwire.CapabilityCheck, fallback string) string {
	if strings.TrimSpace(c.Reason) != "" {
		return c.Reason
	}
	return fallback
}

// resolvePatchTarget maps OS/service options to the managed operation target
// platform and fixed adapter. It never infers support from a heartbeat.
func resolvePatchTarget(opts CapabilityProbeOptions) (platform, manager, platformReason, managerReason string) {
	rawPlatform := strings.ToLower(strings.TrimSpace(opts.Platform))
	rawManager := strings.ToLower(strings.TrimSpace(opts.Manager))
	switch rawPlatform {
	case "debian":
		return "debian", "apt", "", ""
	case "rhel":
		return "rhel", "dnf", "", ""
	case "windows":
		if rawManager != "" && rawManager != "windows_update" {
			return "windows", rawManager, "", patchwire.BlockedReasonUnsupportedManager
		}
		return "windows", "windows_update", "", ""
	}
	if rawManager != "" {
		switch rawManager {
		case "apt":
			if rawPlatform == "linux" || rawPlatform == runtime.GOOS || rawPlatform == "" {
				return "debian", "apt", "", ""
			}
		case "dnf":
			if rawPlatform == "linux" || rawPlatform == runtime.GOOS || rawPlatform == "" {
				return "rhel", "dnf", "", ""
			}
		case "windows_update":
			if rawPlatform == "windows" {
				return "windows", "windows_update", "", ""
			}
		default:
			return "", rawManager, "", patchwire.BlockedReasonUnsupportedManager
		}
		return "", rawManager, patchwire.BlockedReasonUnsupportedOS, ""
	}
	if rawPlatform == "" || rawPlatform == "linux" {
		id, like := readOSIdentity(opts)
		switch {
		case strings.Contains(id, "ubuntu") || strings.Contains(id, "debian") ||
			strings.Contains(like, "debian") || strings.Contains(like, "ubuntu"):
			return "debian", "apt", "", ""
		case strings.Contains(id, "rhel") || strings.Contains(id, "rocky") ||
			strings.Contains(id, "fedora") || strings.Contains(id, "centos") ||
			strings.Contains(id, "almalinux") || strings.Contains(id, "ol") ||
			strings.Contains(like, "rhel") || strings.Contains(like, "fedora") ||
			strings.Contains(like, "centos"):
			return "rhel", "dnf", "", ""
		default:
			return "linux", "", patchwire.BlockedReasonUnsupportedOS, ""
		}
	}
	return rawPlatform, "", patchwire.BlockedReasonUnsupportedOS, ""
}

func readOSIdentity(opts CapabilityProbeOptions) (id, like string) {
	raw := strings.TrimSpace(opts.OSRelease)
	if raw == "" {
		path := opts.OSReleasePath
		if path == "" {
			path = "/etc/os-release"
		}
		if blob, err := os.ReadFile(path); err == nil { // #nosec G304 -- fixed OS release path or test path
			raw = string(blob)
		}
	}
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch strings.TrimSpace(key) {
		case "ID":
			id = strings.ToLower(value)
		case "ID_LIKE":
			like = strings.ToLower(value)
		}
	}
	return id, like
}

func defaultAdapterCheck(ctx context.Context, opts CapabilityProbeOptions, platformReason, managerReason string) patchwire.CapabilityCheck {
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	if platformReason != "" {
		return patchwire.BlockedCheck(platformReason, now())
	}
	if managerReason != "" {
		return patchwire.BlockedCheck(managerReason, now())
	}
	if opts.Runner != nil {
		// Test seam: caller-provided runner scenarios supply their own adapter
		// check through ProbeAdapter/AdapterCheck when they need a specific result.
		return patchwire.OKCheck(now())
	}
	var binary string
	switch opts.Manager {
	case "apt":
		binary = "apt-get"
	case "dnf":
		binary = "dnf"
	case "windows_update":
		binary = "powershell.exe"
	default:
		return patchwire.BlockedCheck(patchwire.BlockedReasonUnsupportedManager, now())
	}
	if _, err := exec.LookPath(binary); err != nil {
		return patchwire.BlockedCheck(patchwire.BlockedReasonUnsupportedManager, now())
	}
	return patchwire.OKCheck(now())
}

func defaultSourceReachability(ctx context.Context, opts CapabilityProbeOptions, platformReason, managerReason string) patchwire.CapabilityCheck {
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	if platformReason != "" {
		return patchwire.BlockedCheck(platformReason, now())
	}
	if managerReason != "" {
		return patchwire.BlockedCheck(managerReason, now())
	}
	if opts.Runner != nil {
		return patchwire.OKCheck(now())
	}
	hosts := sourceHosts(opts.Manager)
	if len(hosts) == 0 {
		return patchwire.UnknownCheck(patchwire.BlockedReasonSourceUnreachable, now())
	}
	timeout := DefaultSourceProbeTimeout
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining > 0 && remaining < timeout {
			timeout = remaining
		}
	}
	for _, address := range hosts {
		conn, err := net.DialTimeout("tcp", address, timeout)
		if err == nil {
			_ = conn.Close()
			return patchwire.OKCheck(now())
		}
	}
	return patchwire.BlockedCheck(patchwire.BlockedReasonSourceUnreachable, now())
}

func sourceHosts(manager string) []string {
	var files []string
	switch manager {
	case "apt":
		files = []string{"/etc/apt/sources.list"}
		if matches, _ := filepath.Glob("/etc/apt/sources.list.d/*"); len(matches) > 0 {
			files = append(files, matches...)
		}
	case "dnf":
		if matches, _ := filepath.Glob("/etc/yum.repos.d/*.repo"); len(matches) > 0 {
			files = append(files, matches...)
		}
	case "windows_update":
		// Trusted native Windows Update endpoints (Microsoft Update). The
		// capability probe only tests TCP reachability; WUA itself still owns
		// update discovery and signature verification.
		return []string{"download.windowsupdate.com:443", "update.microsoft.com:443"}
	default:
		return nil
	}
	seen := map[string]bool{}
	var hosts []string
	for _, file := range files {
		blob, err := os.ReadFile(file) // #nosec G304 -- native repository configuration paths/fixed glob
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(blob), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#") || line == "" {
				continue
			}
			candidates := strings.Fields(line)
			for _, raw := range candidates {
				lower := strings.ToLower(raw)
				if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
					if idx := strings.Index(raw, "="); idx >= 0 {
						lower = strings.ToLower(strings.TrimSpace(raw[idx+1:]))
					} else {
						continue
					}
				}
				if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
					continue
				}
				u, err := url.Parse(lower)
				if err != nil || u.Hostname() == "" {
					continue
				}
				host := u.Hostname()
				if u.Port() == "" {
					host = net.JoinHostPort(host, map[bool]string{true: "443", false: "80"}[u.Scheme == "https"])
				} else {
					host = u.Host
				}
				if !seen[host] {
					seen[host] = true
					hosts = append(hosts, host)
				}
				break
			}
		}
	}
	return hosts
}

func defaultUpdateDataFreshness(opts CapabilityProbeOptions, platformReason, managerReason string) patchwire.CapabilityCheck {
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	if platformReason != "" {
		return patchwire.BlockedCheck(platformReason, now())
	}
	if managerReason != "" {
		return patchwire.BlockedCheck(managerReason, now())
	}
	if opts.Runner != nil {
		return patchwire.OKCheck(now())
	}
	var dirs []string
	switch opts.Manager {
	case "apt":
		dirs = []string{"/var/lib/apt/lists"}
	case "dnf":
		dirs = []string{"/var/cache/dnf"}
	case "windows_update":
		if runtime.GOOS != "windows" {
			return patchwire.UnknownCheck(patchwire.BlockedReasonUnavailableUpdate, now())
		}
		dirs = []string{filepath.Join(os.Getenv("SystemRoot"), "SoftwareDistribution", "DataStore")}
	default:
		return patchwire.BlockedCheck(patchwire.BlockedReasonUnsupportedManager, now())
	}
	var newest time.Time
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil || info.IsDir() {
				continue
			}
			if info.ModTime().After(newest) {
				newest = info.ModTime()
			}
		}
	}
	if newest.IsZero() {
		return patchwire.BlockedCheck(patchwire.BlockedReasonUnavailableUpdate, now())
	}
	if now().Sub(newest) > DefaultUpdateDataMaxAge {
		return patchwire.BlockedCheck(patchwire.BlockedReasonStaleUpdateData, now())
	}
	return patchwire.OKCheck(now())
}

func detectServiceIdentity(platform string) string {
	if env := strings.TrimSpace(os.Getenv("CLANKER_GUARD_SERVICE_IDENTITY")); env != "" {
		return env
	}
	if platform == "windows" {
		return patchwire.ServiceForeground
	}
	if platform == "debian" || platform == "rhel" || platform == "linux" {
		if runtime.GOOS == "linux" {
			if raw, err := os.ReadFile("/proc/self/cgroup"); err == nil { // #nosec G304 -- fixed kernel proc path
				text := string(raw)
				if strings.Contains(text, "system.slice") && defaultElevated() {
					return patchwire.ServiceSystemdSystem
				}
				if strings.Contains(text, "user@") || strings.Contains(text, "user.slice") {
					return patchwire.ServiceSystemdUser
				}
			}
		}
	}
	return patchwire.ServiceForeground
}

// PreflightPatchOperation checks a fresh endpoint capability and operation
// identity immediately before any installer command runs. It fails closed when
// the reported capability is absent, stale, incompatible with the operation's
// platform/manager, or not privileged.
func PreflightPatchOperation(op patchwire.Operation, cap *patchwire.PatchCapability) error {
	var ok bool
	var reason string
	if strings.EqualFold(strings.TrimSpace(op.Manager), winapps.EdgeManager) {
		ok, reason = patchwire.ApplicationCapabilityEligibility(cap, op.Platform, op.Manager, op.ApplicationID, op.ApplicationChannel, op.PackageArchitecture)
	} else {
		ok, reason = patchwire.CapabilityEligibility(cap, op.Platform, op.Manager)
	}
	if !ok {
		return &PatchCapabilityError{Reason: reason, Message: patchwire.CapabilityBlockedMessage(reason, op.Asset)}
	}
	return nil
}

// PatchCapabilityError is a machine-readable blocker returned by capability
// validation and preflight.
type PatchCapabilityError struct {
	Reason  string
	Message string
}

func (e *PatchCapabilityError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return e.Reason
}
