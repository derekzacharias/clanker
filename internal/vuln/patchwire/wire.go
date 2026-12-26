// Package patchwire defines the narrow structured payload exchanged between the
// server and an endpoint agent for explicitly authorized managed patch
// operations. It deliberately contains no commands, scripts, URLs or arbitrary
// parameters: only validated package/update identities.
package patchwire

import "time"

// Operation kinds.
const (
	KindPackageUpgrade     = "package_upgrade"
	KindWindowsCumulative  = "windows_cumulative_update"
	KindApplicationUpgrade = "application_upgrade"
	KindRollback           = "rollback"
)

// AuthorizationStatusAuthorized is the only authorization status an agent
// accepts for a managed patch operation.
const AuthorizationStatusAuthorized = "authorized"

// Authorization is the server-issued, attempt-scoped execution authority. It
// binds the attempt, operation and endpoint to start-inclusive/end-exclusive
// UTC maintenance bounds. Missing or malformed authorization fails closed.
type Authorization struct {
	AttemptID    string    `json:"attempt_id"`
	OperationID  string    `json:"operation_id"`
	AgentID      string    `json:"agent_id"`
	Asset        string    `json:"asset"`
	Status       string    `json:"status"`
	WindowStart  time.Time `json:"window_start"`
	WindowEnd    time.Time `json:"window_end"`
	RebootPolicy string    `json:"reboot_policy,omitempty"`
	AllowReboot  bool      `json:"allow_reboot"`
	// Deployment manifest binding: the immutable preview digest and expiry are
	// bound into the protected payload for update-centric deployments. Legacy
	// finding-derived operations leave these empty.
	ManifestID        string     `json:"manifest_id,omitempty"`
	ManifestDigest    string     `json:"manifest_digest,omitempty"`
	ManifestExpiresAt *time.Time `json:"manifest_expires_at,omitempty"`
	// PayloadDigest is the SHA-256 digest of the canonical operation and
	// authorization fields below. Agents verify it whenever present.
	PayloadDigest string `json:"payload_digest,omitempty"`
}

// Operation is one authorized, deterministic change for one endpoint.
// AttemptID identifies the immutable execution attempt; Operation.ID remains
// the stable operation identifier for API compatibility.
type Operation struct {
	ID               string         `json:"id"`
	AttemptID        string         `json:"attempt_id,omitempty"`
	Authorization    *Authorization `json:"authorization,omitempty"`
	AgentID          string         `json:"agent_id"`
	ActionID         string         `json:"action_id,omitempty"`
	Asset            string         `json:"asset"`
	Platform         string         `json:"platform"` // debian | rhel | windows
	Kind             string         `json:"kind"`
	Manager          string         `json:"manager"` // apt | dnf | windows_update | wusa
	PackageName      string         `json:"package_name,omitempty"`
	InstalledVersion string         `json:"installed_version,omitempty"`
	TargetVersion    string         `json:"target_version,omitempty"`
	TargetBuild      string         `json:"target_build,omitempty"`
	KB               string         `json:"kb,omitempty"`
	// UpdateID and RevisionNumber bind Windows Update execution to the exact
	// approved update identity when discovery supplied it. Older plans fall back
	// to a validated KB plus target build; ambiguity is rejected.
	UpdateID       string `json:"update_id,omitempty"`
	RevisionNumber int    `json:"revision_number,omitempty"`
	// PackageArchitecture optionally pins the native package architecture
	// (Debian pkg:arch or RPM NEVRA suffix). For curated applications this is
	// the supported installer architecture (x64).
	PackageArchitecture string `json:"package_architecture,omitempty"`
	// ApplicationID and ApplicationChannel are typed curated-application
	// identity fields. No URL, hash or installer argument travels over the wire;
	// the agent resolves the approved release from its embedded allowlist.
	ApplicationID      string `json:"application_id,omitempty"`
	ApplicationChannel string `json:"application_channel,omitempty"`
	PreviousVersion    string `json:"previous_version,omitempty"`
	RestartRequired    bool   `json:"restart_required,omitempty"`
	AllowReboot        bool   `json:"allow_reboot,omitempty"`
	Rollback           bool   `json:"rollback,omitempty"`
	OriginalID         string `json:"original_operation_id,omitempty"`
}

// Result is what the endpoint reports after attempting an operation.
type Result struct {
	OperationID        string          `json:"operation_id,omitempty"`
	AttemptID          string          `json:"attempt_id,omitempty"`
	TaskID             string          `json:"task_id,omitempty"`
	Attempt            int             `json:"attempt,omitempty"`
	Status             string          `json:"status"` // done | failed
	Stage              string          `json:"stage,omitempty"`
	StartedAt          time.Time       `json:"started_at,omitempty"`
	BootID             string          `json:"boot_id,omitempty"`
	Note               string          `json:"note,omitempty"`
	Healthy            bool            `json:"healthy"`
	BeforeVersion      string          `json:"before_version,omitempty"`
	AfterVersion       string          `json:"after_version,omitempty"`
	BeforeBuild        string          `json:"before_build,omitempty"`
	AfterBuild         string          `json:"after_build,omitempty"`
	RestartPending     bool            `json:"restart_pending,omitempty"`
	RebootRequired     bool            `json:"reboot_required,omitempty"`
	PriorPendingReboot bool            `json:"prior_pending_reboot,omitempty"`
	UpdateID           string          `json:"update_id,omitempty"`
	RevisionNumber     int             `json:"revision_number,omitempty"`
	DownloadResultCode int             `json:"download_result_code,omitempty"`
	DownloadHRESULT    string          `json:"download_hresult,omitempty"`
	InstallResultCode  int             `json:"install_result_code,omitempty"`
	InstallHRESULT     string          `json:"install_hresult,omitempty"`
	WindowOverrun      bool            `json:"window_overrun,omitempty"`
	AlreadyApplied     bool            `json:"already_applied,omitempty"`
	RollbackAttempted  bool            `json:"rollback_attempted,omitempty"`
	RollbackSucceeded  bool            `json:"rollback_succeeded,omitempty"`
	Output             string          `json:"output,omitempty"`
	Changed            bool            `json:"changed,omitempty"`
	ChangeState        string          `json:"change_state,omitempty"` // noop | installed | installed_unhealthy | partial | uncertain | failed
	DependencyChanges  []string        `json:"dependency_changes,omitempty"`
	Commands           []CommandResult `json:"commands,omitempty"`
	CompletedAt        time.Time       `json:"completed_at,omitempty"`
}

// CommandResult records one fixed native command outcome for audit and
// diagnosis. Arguments are structured allowlisted identities, never shell text.
type CommandResult struct {
	Phase   string `json:"phase"`
	Command string `json:"command"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Output  string `json:"output,omitempty"`
}
