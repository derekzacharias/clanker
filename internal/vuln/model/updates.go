package model

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

// Update collection/source statuses. A fresh complete zero-candidate snapshot
// is authoritative clean; partial/stale/unsupported/unreachable/unknown never
// imply clean and never erase prior missing candidates.
const (
	UpdateSourceFreshComplete = "fresh_complete"
	UpdateSourcePartial       = "partial"
	UpdateSourceStale         = "stale"
	UpdateSourceUnsupported   = "unsupported"
	UpdateSourceUnreachable   = "unreachable"
	UpdateSourceUnknown       = "unknown"
)

// Update observation states.
const (
	UpdateStateOffered      = "offered"
	UpdateStateInstalled    = "installed"
	UpdateStateHidden       = "hidden"
	UpdateStateExcluded     = "excluded"
	UpdateStateSuperseded   = "superseded"
	UpdateStateSupersededBy = "superseded_by"
	UpdateStateUnknown      = "unknown"
)

// UpdateSnapshot is the typed available-update protocol block carried by an
// agent report (or produced by a refresh/assessment task). Absence of any
// snapshot on an old-agent report is treated as unknown, never as clean.
type UpdateSnapshot struct {
	Provider     string `json:"provider,omitempty"`    // apt | dnf | windows_update
	Platform     string `json:"platform,omitempty"`    // debian | rhel | windows
	Source       string `json:"source,omitempty"`      // native source identifier (repo/wsus/wua/offline_catalog)
	Status       string `json:"status"`                // fresh_complete|partial|stale|unsupported|unreachable|unknown
	SourceKind   string `json:"source_kind,omitempty"` // live_wua|offline_catalog|unavailable|native
	Reason       string `json:"reason,omitempty"`
	Freshness    string `json:"freshness,omitempty"`
	Product      string `json:"product,omitempty"`
	Build        string `json:"build,omitempty"`
	Architecture string `json:"architecture,omitempty"`
	// InstalledVersion carries the read-only native installed version for
	// curated application sources (for example Microsoft Edge) even when no
	// update is offered. It is observation evidence, not an offered candidate.
	InstalledVersion string            `json:"installed_version,omitempty"`
	CollectedAt      time.Time         `json:"collected_at"`
	MetadataTime     *time.Time        `json:"metadata_time,omitempty"`
	Candidates       []UpdateCandidate `json:"candidates,omitempty"`
}

// UpdateCandidate is one normalized offered/observed update from a native
// source. Identity is provider/platform/update_id/revision plus the native
// package/architecture/KB/target identity; title and CVE list are never identity.
type UpdateCandidate struct {
	UpdateID         string     `json:"update_id"`
	Revision         string     `json:"revision,omitempty"`
	RevisionNumber   int        `json:"revision_number,omitempty"`
	PackageName      string     `json:"package_name,omitempty"`
	Architecture     string     `json:"architecture,omitempty"`
	KB               string     `json:"kb,omitempty"`
	KBs              []string   `json:"kbs,omitempty"`
	Product          string     `json:"product,omitempty"`
	Build            string     `json:"build,omitempty"`
	TargetVersion    string     `json:"target_version,omitempty"`
	TargetBuild      string     `json:"target_build,omitempty"`
	Title            string     `json:"title,omitempty"`
	Vendor           string     `json:"vendor,omitempty"`
	Classifications  []string   `json:"classifications,omitempty"`
	Severity         string     `json:"severity,omitempty"` // critical|high|medium|low|unknown
	ReleaseDate      string     `json:"release_date,omitempty"`
	Source           string     `json:"source,omitempty"`
	MetadataTime     *time.Time `json:"metadata_time,omitempty"`
	Supersedes       []string   `json:"supersedes,omitempty"`
	SupersededBy     []string   `json:"superseded_by,omitempty"`
	CVEs             []string   `json:"cves,omitempty"`
	State            string     `json:"state,omitempty"` // offered (default) | installed | hidden | excluded | superseded | superseded_by | unknown
	Applicability    string     `json:"applicability,omitempty"`
	InstalledVersion string     `json:"installed_version,omitempty"`
	OfferedVersion   string     `json:"offered_version,omitempty"`
	ExpectedRestart  bool       `json:"expected_restart,omitempty"`
}

// UpdateObservation is a catalog/endpoint read model row exposed by the API.
type UpdateObservation struct {
	CatalogID             string    `json:"catalog_id"`
	Provider              string    `json:"provider"`
	Platform              string    `json:"platform"`
	Source                string    `json:"source"`
	EndpointID            string    `json:"endpoint_id"`
	Host                  string    `json:"host"`
	AgentID               string    `json:"agent_id,omitempty"`
	EndpointOS            string    `json:"endpoint_os,omitempty"`
	SourceStatus          string    `json:"source_status"`
	Freshness             string    `json:"freshness,omitempty"`
	State                 string    `json:"state"`
	InstalledVersion      string    `json:"installed_version,omitempty"`
	OfferedVersion        string    `json:"offered_version,omitempty"`
	Applicability         string    `json:"applicability,omitempty"`
	ExpectedRestart       bool      `json:"expected_restart,omitempty"`
	ObservedAt            time.Time `json:"observed_at"`
	ReportID              string    `json:"report_id,omitempty"`
	TaskID                string    `json:"task_id,omitempty"`
	TaskAttempt           int       `json:"task_attempt,omitempty"`
	Sequence              int64     `json:"sequence,omitempty"`
	BootID                string    `json:"boot_id,omitempty"`
	SupersededBy          []string  `json:"superseded_by,omitempty"`
	CVEs                  []string  `json:"cves,omitempty"`
	EligibleForDeployment bool      `json:"eligible_for_deployment"`
	BlockedReason         string    `json:"blocked_reason,omitempty"`
	AdapterSupported      bool      `json:"adapter_supported,omitempty"`
	AdapterBlockedReason  string    `json:"adapter_blocked_reason,omitempty"`
	// Effective disposition for this endpoint (pending when no decision applies
	// or when the matching decision is expired/review-due).
	DispositionState         string `json:"disposition_state,omitempty"`
	DispositionRawState      string `json:"disposition_raw_state,omitempty"`
	DispositionScopeType     string `json:"disposition_scope_type,omitempty"`
	DispositionScopeValue    string `json:"disposition_scope_value,omitempty"`
	DispositionReason        string `json:"disposition_reason,omitempty"`
	DispositionExpired       bool   `json:"disposition_expired,omitempty"`
	DispositionExpiredReason string `json:"disposition_expired_reason,omitempty"`
	// Additive catalog identity/title fields enriched by the endpoint update
	// API for shared catalog tables. Empty on older/raw observation records.
	UpdateID            string `json:"update_id,omitempty"`
	PackageName         string `json:"package_name,omitempty"`
	Architecture        string `json:"architecture,omitempty"`
	KB                  string `json:"kb,omitempty"`
	TargetVersion       string `json:"target_version,omitempty"`
	Title               string `json:"title,omitempty"`
	Vendor              string `json:"vendor,omitempty"`
	Severity            string `json:"severity,omitempty"`
	CanonicalEndpointID string `json:"canonical_endpoint_id,omitempty"`
}

// UpdateSourceState is the latest per-endpoint/provider/source collection
// status. It is readable independently of candidate rows so fresh-complete
// zero is distinguishable from partial/unreachable/unknown.
type UpdateSourceState struct {
	EndpointID     string     `json:"endpoint_id"`
	Host           string     `json:"host"`
	AgentID        string     `json:"agent_id,omitempty"`
	EndpointOS     string     `json:"endpoint_os,omitempty"`
	Freshness      string     `json:"freshness,omitempty"`
	Provider       string     `json:"provider"`
	Platform       string     `json:"platform"`
	Source         string     `json:"source"`
	Status         string     `json:"status"`
	Reason         string     `json:"reason,omitempty"`
	Fresh          bool       `json:"fresh"`
	FreshComplete  bool       `json:"fresh_complete"`
	ObservedAt     time.Time  `json:"observed_at"`
	MetadataTime   *time.Time `json:"metadata_time,omitempty"`
	ReportID       string     `json:"report_id,omitempty"`
	TaskID         string     `json:"task_id,omitempty"`
	TaskAttempt    int        `json:"task_attempt,omitempty"`
	Sequence       int64      `json:"sequence,omitempty"`
	BootID         string     `json:"boot_id,omitempty"`
	CandidateCount int        `json:"candidate_count"`
}

// UpdateCatalogItem is one deduplicated update across endpoints.
type UpdateCatalogItem struct {
	ID                      string              `json:"id"`
	IdentityKey             string              `json:"identity_key"`
	Provider                string              `json:"provider"`
	Platform                string              `json:"platform"`
	UpdateID                string              `json:"update_id"`
	Revision                string              `json:"revision,omitempty"`
	PackageName             string              `json:"package_name,omitempty"`
	Architecture            string              `json:"architecture,omitempty"`
	KB                      string              `json:"kb,omitempty"`
	KBs                     []string            `json:"kbs,omitempty"`
	Product                 string              `json:"product,omitempty"`
	Build                   string              `json:"build,omitempty"`
	TargetVersion           string              `json:"target_version,omitempty"`
	TargetBuild             string              `json:"target_build,omitempty"`
	Title                   string              `json:"title,omitempty"`
	Vendor                  string              `json:"vendor,omitempty"`
	Classifications         []string            `json:"classifications,omitempty"`
	Severity                string              `json:"severity"`
	ReleaseDate             string              `json:"release_date,omitempty"`
	Source                  string              `json:"source,omitempty"`
	MetadataTime            *time.Time          `json:"metadata_time,omitempty"`
	Supersedes              []string            `json:"supersedes,omitempty"`
	SupersededBy            []string            `json:"superseded_by,omitempty"`
	CVEs                    []string            `json:"cves,omitempty"`
	FirstSeen               time.Time           `json:"first_seen"`
	LastSeen                time.Time           `json:"last_seen"`
	EndpointCount           int                 `json:"endpoint_count"`
	FreshEndpointCount      int                 `json:"fresh_endpoint_count"`
	DeployableEndpointCount int                 `json:"deployable_endpoint_count"`
	StateCounts             map[string]int      `json:"state_counts"`
	SourceStatusCounts      map[string]int      `json:"source_status_counts"`
	Endpoints               []string            `json:"endpoints,omitempty"`
	OperatingSystems        []string            `json:"operating_systems,omitempty"`
	Deployable              bool                `json:"deployable"`
	Observations            []UpdateObservation `json:"observations,omitempty"`
	// Risk/workbench fields derived server-side from validated data. KEV comes
	// from the synced KEV catalog, Deadline from open remediation due dates for
	// matching CVEs/endpoints, ExpectedRestart from observed candidates, and
	// Disposition from the persisted update disposition records. Absent data is
	// omitted/false, never fabricated.
	Kev             bool                     `json:"kev,omitempty"`
	KevCVEs         []string                 `json:"kev_cves,omitempty"`
	Deadline        *time.Time               `json:"deadline,omitempty"`
	Overdue         bool                     `json:"overdue,omitempty"`
	ExpectedRestart bool                     `json:"expected_restart,omitempty"`
	Kind            string                   `json:"kind,omitempty"`
	Disposition     UpdateDispositionSummary `json:"disposition"`
}

// UpdateDispositionSummary is the effective disposition shown for an update.
// State is the effective state (pending when no record exists or when a
// recorded decision is expired/review-due). RawState retains the stored state
// so an expired approval remains distinguishable. Mixed marks endpoint-scoped
// records that do not resolve to one state across affected endpoints.
type UpdateDispositionSummary struct {
	State          string     `json:"state"`
	RawState       string     `json:"raw_state,omitempty"`
	ScopeType      string     `json:"scope_type,omitempty"`
	ScopeValue     string     `json:"scope_value,omitempty"`
	Reason         string     `json:"reason,omitempty"`
	Actor          string     `json:"actor,omitempty"`
	PolicyRevision string     `json:"policy_revision,omitempty"`
	ReviewAt       *time.Time `json:"review_at,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
	Version        int        `json:"version,omitempty"`
	Explicit       bool       `json:"explicit"`
	Expired        bool       `json:"expired,omitempty"`
	ExpiredReason  string     `json:"expired_reason,omitempty"`
	Mixed          bool       `json:"mixed,omitempty"`
	EndpointScoped int        `json:"endpoint_scoped,omitempty"`
}

// NormalizeUpdateRevision returns the effective revision text from either the
// string revision or numeric revision_number fields.
func (c UpdateCandidate) NormalizeUpdateRevision() string {
	if v := strings.TrimSpace(c.Revision); v != "" {
		return v
	}
	if c.RevisionNumber != 0 {
		return strconvItoa(c.RevisionNumber)
	}
	return ""
}

// UpdateIdentityKey computes a deterministic dedupe key for a native update
// candidate. Title, CVEs and endpoint are deliberately excluded; provider,
// platform, exact native update identifier/revision and package/arch/KB/target
// identity are included so same title with a different revision or platform
// stays separate.
func UpdateIdentityKey(provider, platform, updateID, revision, packageName, architecture, kb, targetVersion, targetBuild string) string {
	parts := []string{
		strings.ToLower(strings.TrimSpace(provider)),
		strings.ToLower(strings.TrimSpace(platform)),
		strings.ToLower(strings.TrimSpace(updateID)),
		strings.ToLower(strings.TrimSpace(revision)),
		strings.ToLower(strings.TrimSpace(packageName)),
		strings.ToLower(strings.TrimSpace(architecture)),
		strings.ToUpper(strings.TrimSpace(kb)),
		strings.TrimSpace(targetVersion),
		strings.TrimSpace(targetBuild),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
