package api

import (
	"time"
)

// Deployment preview contract. A preview is read-only: it freezes the exact
// selected updates, eligible endpoints, baselines, exclusions, canaries,
// batches and policy revision into an immutable manifest. Only the independent
// confirmation mutation translates that manifest into patchops work.

const (
	deploymentPreviewVersion    = 1
	deploymentPreviewDefaultTTL = 30 * time.Minute
	deploymentPreviewMinTTL     = time.Minute
	deploymentPreviewMaxTTL     = 24 * time.Hour
	deploymentPreviewNotice     = "Read-only deployment preview. Confirming requires an authorized administrator, an explicit matching maintenance window and an unexpired manifest; no tasks or operations are created by preview."
)

type DeploymentPreviewScope struct {
	UpdateMode              string                  `json:"update_mode"`
	UpdateIDs               []string                `json:"update_ids,omitempty"`
	UpdateFilter            *updateWorkbenchFilter  `json:"update_filter,omitempty"`
	UpdateExcludeIDs        []string                `json:"update_exclude_ids,omitempty"`
	EndpointMode            string                  `json:"endpoint_mode"`
	EndpointIDs             []string                `json:"endpoint_ids,omitempty"`
	EndpointFilter          *endpointFilterCriteria `json:"endpoint_filter,omitempty"`
	GroupIDs                []string                `json:"group_ids,omitempty"`
	ExcludeGroupIDs         []string                `json:"exclude_group_ids,omitempty"`
	GroupRefs               []DeploymentGroupRef    `json:"group_refs,omitempty"`
	ExcludeGroupRefs        []DeploymentGroupRef    `json:"exclude_group_refs,omitempty"`
	EndpointExcludeIDs      []string                `json:"endpoint_exclude_ids,omitempty"`
	SelectedUpdateIDs       []string                `json:"selected_update_ids"`
	SelectedEndpointIDs     []string                `json:"selected_endpoint_ids"`
	SelectionVersion        string                  `json:"selection_version"`
	UpdateSnapshotVersion   string                  `json:"update_snapshot_version"`
	EndpointSnapshotVersion string                  `json:"endpoint_snapshot_version"`
}

type DeploymentPreviewRequest struct {
	UpdateIDs               []string                `json:"update_ids,omitempty"`
	UpdateFilter            *updateWorkbenchFilter  `json:"update_filter,omitempty"`
	UpdateExcludeIDs        []string                `json:"update_exclude_ids,omitempty"`
	EndpointIDs             []string                `json:"endpoint_ids,omitempty"`
	EndpointFilter          *endpointFilterCriteria `json:"endpoint_filter,omitempty"`
	GroupIDs                []string                `json:"group_ids,omitempty"`
	ExcludeGroupIDs         []string                `json:"exclude_group_ids,omitempty"`
	EndpointExcludeIDs      []string                `json:"endpoint_exclude_ids,omitempty"`
	UpdateSnapshotVersion   string                  `json:"update_snapshot_version,omitempty"`
	EndpointSnapshotVersion string                  `json:"endpoint_snapshot_version,omitempty"`
	WindowStart             string                  `json:"window_start,omitempty"`
	WindowEnd               string                  `json:"window_end,omitempty"`
	ScheduledFor            string                  `json:"scheduled_for,omitempty"`
	RebootPolicy            string                  `json:"reboot_policy,omitempty"`
	MaxConcurrency          *int                    `json:"max_concurrency,omitempty"`
	CanaryCount             *int                    `json:"canary_count,omitempty"`
	StopOnFailure           *bool                   `json:"stop_on_failure,omitempty"`
	Name                    string                  `json:"name,omitempty"`
	ExpiresInMinutes        *int                    `json:"expires_in_minutes,omitempty"`
}

type DeploymentGroupRef struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Mode        string `json:"mode"`
	Revision    int    `json:"revision"`
	Builtin     bool   `json:"builtin,omitempty"`
	Archived    bool   `json:"archived,omitempty"`
	MemberCount int    `json:"member_count"`
}

type DeploymentSchedule struct {
	Name           string     `json:"name"`
	WindowStart    time.Time  `json:"window_start"`
	WindowEnd      time.Time  `json:"window_end"`
	ScheduledFor   *time.Time `json:"scheduled_for,omitempty"`
	RebootPolicy   string     `json:"reboot_policy"`
	MaxConcurrency int        `json:"max_concurrency"`
	CanaryCount    int        `json:"canary_count"`
	StopOnFailure  bool       `json:"stop_on_failure"`
	Timezone       string     `json:"timezone"`
}

type DeploymentUpdate struct {
	CatalogID          string   `json:"catalog_id"`
	IdentityKey        string   `json:"identity_key"`
	UpdateID           string   `json:"update_id"`
	Revision           string   `json:"revision,omitempty"`
	Provider           string   `json:"provider"`
	Platform           string   `json:"platform"`
	Source             string   `json:"source,omitempty"`
	Title              string   `json:"title,omitempty"`
	Vendor             string   `json:"vendor,omitempty"`
	Severity           string   `json:"severity"`
	PackageName        string   `json:"package_name,omitempty"`
	Architecture       string   `json:"architecture,omitempty"`
	KB                 string   `json:"kb,omitempty"`
	KBs                []string `json:"kbs,omitempty"`
	Product            string   `json:"product,omitempty"`
	Build              string   `json:"build,omitempty"`
	ApplicationID      string   `json:"application_id,omitempty"`
	ApplicationChannel string   `json:"application_channel,omitempty"`
	TargetVersion      string   `json:"target_version,omitempty"`
	TargetBuild        string   `json:"target_build,omitempty"`
	Classifications    []string `json:"classifications,omitempty"`
	CVEs               []string `json:"cves,omitempty"`
	Supersedes         []string `json:"supersedes,omitempty"`
	SupersededBy       []string `json:"superseded_by,omitempty"`
	ReleaseDate        string   `json:"release_date,omitempty"`
	Deployable         bool     `json:"deployable"`
	ExpectedRestart    bool     `json:"expected_restart,omitempty"`
}

type DeploymentEndpointUpdates struct {
	EndpointID string     `json:"endpoint_id,omitempty"`
	Host       string     `json:"host,omitempty"`
	Status     string     `json:"status"`
	Freshness  string     `json:"freshness,omitempty"`
	Reported   bool       `json:"reported"`
	Stale      bool       `json:"stale"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
}

type DeploymentEndpoint struct {
	ID                    string                    `json:"id"`
	Host                  string                    `json:"host"`
	AgentID               string                    `json:"agent_id,omitempty"`
	Type                  string                    `json:"type"`
	Lifecycle             string                    `json:"lifecycle"`
	Connectivity          string                    `json:"connectivity"`
	OS                    string                    `json:"os,omitempty"`
	OSVersion             string                    `json:"os_version,omitempty"`
	OSFamily              string                    `json:"os_family,omitempty"`
	Arch                  string                    `json:"arch,omitempty"`
	ManagedPatching       bool                      `json:"managed_patching"`
	Capabilities          []string                  `json:"capabilities,omitempty"`
	PatchStatus           string                    `json:"patch_status"`
	RebootPending         bool                      `json:"reboot_pending"`
	RebootPendingReasons  []string                  `json:"reboot_pending_reasons,omitempty"`
	CapabilityReady       bool                      `json:"capability_ready"`
	CapabilityReason      string                    `json:"capability_reason,omitempty"`
	PatchCapabilityDigest string                    `json:"patch_capability_digest"`
	Updates               DeploymentEndpointUpdates `json:"updates"`
}

type DeploymentDisposition struct {
	State         string     `json:"state"`
	RawState      string     `json:"raw_state,omitempty"`
	ScopeType     string     `json:"scope_type,omitempty"`
	ScopeValue    string     `json:"scope_value,omitempty"`
	Reason        string     `json:"reason,omitempty"`
	Actor         string     `json:"actor,omitempty"`
	Version       int        `json:"version,omitempty"`
	ReviewAt      *time.Time `json:"review_at,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	UpdatedAt     *time.Time `json:"updated_at,omitempty"`
	Expired       bool       `json:"expired,omitempty"`
	ExpiredReason string     `json:"expired_reason,omitempty"`
}

type DeploymentTarget struct {
	TargetKey           string                `json:"target_key"`
	CatalogID           string                `json:"catalog_id"`
	IdentityKey         string                `json:"identity_key"`
	EndpointID          string                `json:"endpoint_id"`
	AgentID             string                `json:"agent_id,omitempty"`
	Host                string                `json:"host"`
	UpdateID            string                `json:"update_id"`
	Revision            string                `json:"revision,omitempty"`
	Provider            string                `json:"provider"`
	Platform            string                `json:"platform"`
	Manager             string                `json:"manager"`
	Kind                string                `json:"kind"`
	PackageName         string                `json:"package_name,omitempty"`
	Product             string                `json:"product,omitempty"`
	ApplicationID       string                `json:"application_id,omitempty"`
	ApplicationChannel  string                `json:"application_channel,omitempty"`
	PackageArchitecture string                `json:"package_architecture,omitempty"`
	KB                  string                `json:"kb,omitempty"`
	KBs                 []string              `json:"kbs,omitempty"`
	InstalledVersion    string                `json:"installed_version"`
	OfferedVersion      string                `json:"offered_version,omitempty"`
	TargetVersion       string                `json:"target_version,omitempty"`
	TargetBuild         string                `json:"target_build,omitempty"`
	Title               string                `json:"title,omitempty"`
	Vendor              string                `json:"vendor,omitempty"`
	Severity            string                `json:"severity"`
	Source              string                `json:"source,omitempty"`
	Classifications     []string              `json:"classifications,omitempty"`
	CVEs                []string              `json:"cves,omitempty"`
	SourceStatus        string                `json:"source_status"`
	ObservedAt          time.Time             `json:"observed_at"`
	SnapshotObservedAt  time.Time             `json:"snapshot_observed_at"`
	Disposition         DeploymentDisposition `json:"disposition"`
	RestartRequired     bool                  `json:"restart_required"`
	RebootPending       bool                  `json:"reboot_pending"`
	RestartImpact       string                `json:"restart_impact"`
	ActionID            string                `json:"action_id"`
	ActionKey           string                `json:"action_key,omitempty"`
	PlanStatus          string                `json:"plan_status"`
	PlanReadiness       string                `json:"plan_readiness"`
	PlanReason          string                `json:"plan_reason,omitempty"`
	PlanSummary         string                `json:"plan_summary,omitempty"`
	Warnings            []string              `json:"warnings,omitempty"`
	DependencyWarnings  []string              `json:"dependency_warnings,omitempty"`
	RemovalWarnings     []string              `json:"removal_warnings,omitempty"`
	Batch               int                   `json:"batch"`
	Canary              bool                  `json:"canary"`
}

type DeploymentExclusion struct {
	Scope            string `json:"scope"`
	UpdateID         string `json:"update_id,omitempty"`
	CatalogID        string `json:"catalog_id,omitempty"`
	IdentityKey      string `json:"identity_key,omitempty"`
	EndpointID       string `json:"endpoint_id,omitempty"`
	Host             string `json:"host,omitempty"`
	Reason           string `json:"reason"`
	Detail           string `json:"detail,omitempty"`
	SourceStatus     string `json:"source_status,omitempty"`
	State            string `json:"state,omitempty"`
	DispositionState string `json:"disposition_state,omitempty"`
	Lifecycle        string `json:"lifecycle,omitempty"`
}

type DeploymentCanaries struct {
	Requested   int      `json:"requested"`
	Resolved    int      `json:"resolved"`
	Shortfall   string   `json:"shortfall,omitempty"`
	EndpointIDs []string `json:"endpoint_ids"`
	Hosts       []string `json:"hosts"`
}

type DeploymentBatch struct {
	Batch       int      `json:"batch"`
	Canary      bool     `json:"canary"`
	EndpointIDs []string `json:"endpoint_ids"`
	Hosts       []string `json:"hosts"`
	TargetKeys  []string `json:"target_keys"`
}

type DeploymentPreviewSummary struct {
	SelectedEndpoints      int            `json:"selected_endpoints"`
	SelectedUpdates        int            `json:"selected_updates"`
	EligibleEndpoints      int            `json:"eligible_endpoints"`
	ExcludedEndpoints      int            `json:"excluded_endpoints"`
	EligibleUpdates        int            `json:"eligible_updates"`
	IneligibleUpdates      int            `json:"ineligible_updates"`
	EligibleTargets        int            `json:"eligible_targets"`
	ExcludedTargets        int            `json:"excluded_targets"`
	EndpointExclusions     int            `json:"endpoint_exclusions"`
	TargetExclusions       int            `json:"target_exclusions"`
	RestartRequiredTargets int            `json:"restart_required_targets"`
	CVELinkedTargets       int            `json:"cve_linked_targets"`
	NoCVETargets           int            `json:"no_cve_targets"`
	WarnedTargets          int            `json:"warned_targets"`
	ExclusionsByReason     map[string]int `json:"exclusions_by_reason"`
}

type DeploymentPreviewManifest struct {
	Version           int                      `json:"version"`
	ID                string                   `json:"id"`
	Digest            string                   `json:"digest,omitempty"`
	CreatedAt         time.Time                `json:"created_at"`
	ExpiresAt         time.Time                `json:"expires_at"`
	Requester         string                   `json:"requester"`
	RequesterRole     string                   `json:"requester_role"`
	PolicyRevision    string                   `json:"policy_revision"`
	Scope             DeploymentPreviewScope   `json:"scope"`
	Schedule          DeploymentSchedule       `json:"schedule"`
	SelectedUpdates   []DeploymentUpdate       `json:"selected_updates"`
	SelectedEndpoints []DeploymentEndpoint     `json:"selected_endpoints"`
	Targets           []DeploymentTarget       `json:"targets"`
	Exclusions        []DeploymentExclusion    `json:"exclusions"`
	Canaries          DeploymentCanaries       `json:"canaries"`
	Batches           []DeploymentBatch        `json:"batches"`
	Summary           DeploymentPreviewSummary `json:"summary"`
	Warnings          []string                 `json:"warnings,omitempty"`
	Notice            string                   `json:"notice"`
}

type DeploymentPreviewResponse struct {
	PreviewID      string                    `json:"preview_id"`
	Manifest       DeploymentPreviewManifest `json:"manifest"`
	ManifestDigest string                    `json:"manifest_digest"`
	Preview        DeploymentPreviewManifest `json:"preview"`
	ManifestJSON   string                    `json:"manifest_json"`
	State          string                    `json:"state,omitempty"`
	ExpiresAt      time.Time                 `json:"expires_at"`
	Expired        bool                      `json:"expired"`
	Confirmable    bool                      `json:"confirmable"`
	Blockers       []string                  `json:"blockers"`
	BlockerReasons map[string]string         `json:"blocker_reasons,omitempty"`
	Notice         string                    `json:"notice"`
	DeploymentID   string                    `json:"deployment_id,omitempty"`
	CampaignID     string                    `json:"campaign_id,omitempty"`
	OperationIDs   []string                  `json:"operation_ids,omitempty"`
	ConfirmedAt    *time.Time                `json:"confirmed_at,omitempty"`
	ConfirmedBy    string                    `json:"confirmed_by,omitempty"`
}

type DeploymentConfirmRequest struct {
	PreviewID      string  `json:"preview_id,omitempty"`
	ManifestDigest string  `json:"manifest_digest"`
	WindowStart    string  `json:"window_start"`
	WindowEnd      string  `json:"window_end"`
	ScheduledFor   *string `json:"scheduled_for,omitempty"`
	RebootPolicy   string  `json:"reboot_policy,omitempty"`
}

type DeploymentConflictResponse struct {
	Error                string                 `json:"error"`
	Code                 string                 `json:"code"`
	PreviewID            string                 `json:"preview_id,omitempty"`
	ManifestDigest       string                 `json:"manifest_digest,omitempty"`
	Reason               string                 `json:"reason,omitempty"`
	ExpiresAt            *time.Time             `json:"expires_at,omitempty"`
	RequiresFreshPreview bool                   `json:"requires_fresh_preview,omitempty"`
	Diff                 *DeploymentPreviewDiff `json:"diff,omitempty"`
	ExistingDeploymentID string                 `json:"existing_deployment_id,omitempty"`
	ExistingCampaignID   string                 `json:"existing_campaign_id,omitempty"`
}

type DeploymentTargetFieldChange struct {
	Field  string `json:"field"`
	Before any    `json:"before"`
	After  any    `json:"after"`
}

type DeploymentTargetChange struct {
	TargetKey  string                        `json:"target_key"`
	EndpointID string                        `json:"endpoint_id"`
	CatalogID  string                        `json:"catalog_id"`
	UpdateID   string                        `json:"update_id"`
	Fields     []DeploymentTargetFieldChange `json:"fields"`
}

type DeploymentTargetDelta struct {
	TargetKey  string `json:"target_key"`
	EndpointID string `json:"endpoint_id"`
	CatalogID  string `json:"catalog_id"`
	UpdateID   string `json:"update_id"`
	Host       string `json:"host,omitempty"`
	ActionID   string `json:"action_id,omitempty"`
}

type DeploymentPreviewDiff struct {
	Changed                  bool                     `json:"changed"`
	RequiresFreshPreview     bool                     `json:"requires_fresh_preview"`
	Changes                  []string                 `json:"changes"`
	ScopeChanged             bool                     `json:"scope_changed"`
	RequesterChanged         bool                     `json:"requester_changed"`
	PolicyRevisionChanged    bool                     `json:"policy_revision_changed"`
	ScheduleChanged          bool                     `json:"schedule_changed"`
	SnapshotChanged          bool                     `json:"snapshot_changed"`
	RequesterBefore          string                   `json:"requester_before,omitempty"`
	RequesterAfter           string                   `json:"requester_after,omitempty"`
	PolicyRevisionBefore     string                   `json:"policy_revision_before,omitempty"`
	PolicyRevisionAfter      string                   `json:"policy_revision_after,omitempty"`
	EndpointSnapshotBefore   string                   `json:"endpoint_snapshot_before,omitempty"`
	EndpointSnapshotAfter    string                   `json:"endpoint_snapshot_after,omitempty"`
	UpdateSnapshotBefore     string                   `json:"update_snapshot_before,omitempty"`
	UpdateSnapshotAfter      string                   `json:"update_snapshot_after,omitempty"`
	SelectedEndpointsAdded   []string                 `json:"selected_endpoints_added,omitempty"`
	SelectedEndpointsRemoved []string                 `json:"selected_endpoints_removed,omitempty"`
	SelectedUpdatesAdded     []string                 `json:"selected_updates_added,omitempty"`
	SelectedUpdatesRemoved   []string                 `json:"selected_updates_removed,omitempty"`
	TargetsAdded             []DeploymentTargetDelta  `json:"targets_added,omitempty"`
	TargetsRemoved           []DeploymentTargetDelta  `json:"targets_removed,omitempty"`
	TargetsChanged           []DeploymentTargetChange `json:"targets_changed,omitempty"`
	ExclusionsAdded          []DeploymentExclusion    `json:"exclusions_added,omitempty"`
	ExclusionsRemoved        []DeploymentExclusion    `json:"exclusions_removed,omitempty"`
	ScheduleBefore           *DeploymentSchedule      `json:"schedule_before,omitempty"`
	ScheduleAfter            *DeploymentSchedule      `json:"schedule_after,omitempty"`
	CanariesBefore           *DeploymentCanaries      `json:"canaries_before,omitempty"`
	CanariesAfter            *DeploymentCanaries      `json:"canaries_after,omitempty"`
	GroupRefsChanged         bool                     `json:"group_refs_changed,omitempty"`
	GroupRefsBefore          []DeploymentGroupRef     `json:"group_refs_before,omitempty"`
	GroupRefsAfter           []DeploymentGroupRef     `json:"group_refs_after,omitempty"`
	ExcludeGroupRefsBefore   []DeploymentGroupRef     `json:"exclude_group_refs_before,omitempty"`
	ExcludeGroupRefsAfter    []DeploymentGroupRef     `json:"exclude_group_refs_after,omitempty"`
}

type DeploymentConfirmResponse struct {
	PreviewID       string     `json:"preview_id"`
	ManifestDigest  string     `json:"manifest_digest"`
	DeploymentID    string     `json:"deployment_id"`
	CampaignID      string     `json:"campaign_id"`
	CampaignState   string     `json:"campaign_state"`
	OperationIDs    []string   `json:"operation_ids"`
	Confirmed       bool       `json:"confirmed"`
	Idempotent      bool       `json:"idempotent"`
	ConfirmedBy     string     `json:"confirmed_by"`
	ConfirmedAt     time.Time  `json:"confirmed_at"`
	WindowStart     time.Time  `json:"window_start"`
	WindowEnd       time.Time  `json:"window_end"`
	ScheduledFor    *time.Time `json:"scheduled_for,omitempty"`
	RebootPolicy    string     `json:"reboot_policy"`
	CanaryCount     int        `json:"canary_count"`
	CanaryShortfall string     `json:"canary_shortfall,omitempty"`
	Notice          string     `json:"notice"`
}
