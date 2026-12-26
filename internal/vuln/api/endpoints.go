package api

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchmetrics"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/updates"
)

// Canonical endpoint read model. Endpoint identity is anchored to the enrolled
// agent ID when one exists; reports bound to an agent credential carry that ID
// in their ingestion receipt. Scan-only reports have no agent identity and are
// kept as separate host-only records; a hostname is never used to merge an
// agent identity with a scan-only asset or another agent sharing the name.

const (
	endpointTypeAgent         = "agent"
	endpointTypeScanOnly      = "scan_only"
	endpointTypeOrphanedAgent = "orphaned_agent"
	endpointTypeUpdateOnly    = "update_only"
	endpointTypeConflict      = "conflict"

	endpointLifecycleActive         = "active"
	endpointLifecycleRevoked        = "revoked"
	endpointLifecycleScanOnly       = "scan_only"
	endpointLifecycleDecommissioned = "decommissioned"

	endpointPatchEligible       = "eligible"
	endpointPatchNoUpdates      = "no_updates"
	endpointPatchBlocked        = "blocked"
	endpointPatchStale          = "stale"
	endpointPatchUnavailable    = "unavailable"
	endpointPatchUnknown        = "unknown"
	endpointPatchDecommissioned = "decommissioned"
	endpointPatchNoAgent        = "no_agent"

	endpointComplianceCompliant    = "compliant"
	endpointComplianceNonCompliant = "non_compliant"
	endpointComplianceUnknown      = "unknown"

	endpointSelectionModeAllMatching = "all_matching"
	endpointSelectionModeExplicitIDs = "explicit_ids"
)

type EndpointLinks struct {
	Self       string `json:"self"`
	Updates    string `json:"updates,omitempty"`
	Report     string `json:"report,omitempty"`
	Enrollment string `json:"enrollment,omitempty"`
	Assessment string `json:"assessment,omitempty"`
}

type EndpointRecord struct {
	ID         string `json:"id"`
	EndpointID string `json:"endpoint_id"`
	Type       string `json:"type"`
	// Identity describes how the record was anchored and whether a hostname
	// collision or malformed source identity is present.
	IdentityBasis              string                        `json:"identity_basis"`
	IdentityConflict           bool                          `json:"identity_conflict,omitempty"`
	IdentityConflictReason     string                        `json:"identity_conflict_reason,omitempty"`
	AgentID                    string                        `json:"agent_id,omitempty"`
	AgentVersion               string                        `json:"agent_version,omitempty"`
	AgentState                 string                        `json:"agent_state,omitempty"`
	Capabilities               []string                      `json:"capabilities,omitempty"`
	Tags                       []string                      `json:"tags,omitempty"`
	EnrolledAt                 *time.Time                    `json:"enrolled_at,omitempty"`
	Group                      string                        `json:"group"`
	Groups                     []EndpointGroupRef            `json:"groups,omitempty"`
	ManagedPatching            bool                          `json:"managed_patching"`
	Host                       string                        `json:"host"`
	EnrolledHostname           string                        `json:"enrolled_hostname,omitempty"`
	ReportedHostname           string                        `json:"reported_hostname,omitempty"`
	HostnameMismatch           bool                          `json:"hostname_mismatch,omitempty"`
	HostnameCollision          bool                          `json:"hostname_collision,omitempty"`
	HostnameCollisionActive    bool                          `json:"hostname_collision_active,omitempty"`
	HostnameCollisionWith      []string                      `json:"hostname_collision_with,omitempty"`
	HostnameStatus             string                        `json:"hostname_status"`
	Lifecycle                  string                        `json:"lifecycle"`
	LifecycleReason            string                        `json:"lifecycle_reason,omitempty"`
	Connectivity               string                        `json:"connectivity"`
	ConnectivityReason         string                        `json:"connectivity_reason,omitempty"`
	Online                     bool                          `json:"online"`
	LastSeen                   *time.Time                    `json:"last_seen,omitempty"`
	LastAssessmentAt           *time.Time                    `json:"last_assessment_at,omitempty"`
	LastReportID               string                        `json:"latest_report_id,omitempty"`
	ReportCount                int                           `json:"report_count"`
	OS                         string                        `json:"os,omitempty"`
	OSVersion                  string                        `json:"os_version,omitempty"`
	DistroID                   string                        `json:"distro_id,omitempty"`
	OSFamily                   string                        `json:"os_family"`
	Arch                       string                        `json:"arch,omitempty"`
	IsContainer                bool                          `json:"is_container,omitempty"`
	AssessmentStatus           string                        `json:"assessment_status"`
	CollectionStatus           string                        `json:"collection_status"`
	AssessmentFreshness        string                        `json:"assessment_freshness"`
	AssessmentComplete         *bool                         `json:"assessment_complete,omitempty"`
	Stale                      bool                          `json:"stale"`
	StaleReason                string                        `json:"stale_reason,omitempty"`
	ToolVersion                string                        `json:"tool_version,omitempty"`
	ScanMode                   string                        `json:"scan_mode,omitempty"`
	Findings                   int                           `json:"findings"`
	Actionable                 int                           `json:"actionable"`
	Critical                   int                           `json:"critical"`
	High                       int                           `json:"high"`
	KEV                        int                           `json:"kev"`
	Updates                    updates.EndpointUpdateSummary `json:"updates"`
	PatchStatus                string                        `json:"patch_status"`
	PatchEligible              bool                          `json:"patch_eligible"`
	PatchReady                 bool                          `json:"patch_ready"`
	PatchEligibilityReason     string                        `json:"patch_eligibility_reason,omitempty"`
	PatchCapability            *patchwire.PatchCapability    `json:"patch_capability,omitempty"`
	RebootPending              bool                          `json:"reboot_pending"`
	RebootPendingKnown         bool                          `json:"reboot_pending_known"`
	RebootPendingReasons       []string                      `json:"reboot_pending_reasons,omitempty"`
	Compliance                 string                        `json:"compliance"`
	Freshness                  string                        `json:"freshness"`
	NeedsUpdates               bool                          `json:"needs_updates"`
	NeedsAttention             bool                          `json:"needs_attention"`
	AttentionReasons           []string                      `json:"attention_reasons,omitempty"`
	LegacyHostRouteUnambiguous bool                          `json:"legacy_host_route_unambiguous"`
	Links                      EndpointLinks                 `json:"links"`
}

type EndpointFacetCounts struct {
	Total            int            `json:"total"`
	Lifecycle        map[string]int `json:"lifecycle"`
	Connectivity     map[string]int `json:"connectivity"`
	PatchStatus      map[string]int `json:"patch_status"`
	AssessmentStatus map[string]int `json:"assessment_status"`
	OSFamily         map[string]int `json:"os_family"`
	Freshness        map[string]int `json:"freshness"`
	Types            map[string]int `json:"types"`
	Failure          int            `json:"failure"`
	NeedsUpdates     int            `json:"needs_updates"`
	NeedsAttention   int            `json:"needs_attention"`
	Compliance       map[string]int `json:"compliance"`
}

type endpointFilterCriteria struct {
	Q                    string   `json:"q,omitempty"`
	OS                   string   `json:"os,omitempty"`
	OSFamily             string   `json:"os_family,omitempty"`
	Connectivity         string   `json:"connectivity,omitempty"`
	Lifecycle            string   `json:"lifecycle,omitempty"`
	PatchStatus          string   `json:"patch_status,omitempty"`
	AssessmentStatus     string   `json:"assessment_status,omitempty"`
	Freshness            string   `json:"freshness,omitempty"`
	Status               string   `json:"status,omitempty"`
	Group                string   `json:"group,omitempty"`
	Groups               []string `json:"groups,omitempty"`
	ExcludeGroups        []string `json:"exclude_groups,omitempty"`
	Sort                 string   `json:"sort,omitempty"`
	Managed              *bool    `json:"managed,omitempty"`
	HasUpdates           *bool    `json:"has_updates,omitempty"`
	RebootPending        *bool    `json:"reboot_pending,omitempty"`
	Failure              *bool    `json:"failure,omitempty"`
	NeedsUpdates         *bool    `json:"needs_updates,omitempty"`
	NeedsAttention       *bool    `json:"needs_attention,omitempty"`
	Compliance           string   `json:"compliance,omitempty"`
	LastSeenAfter        string   `json:"last_seen_after,omitempty"`
	LastSeenBefore       string   `json:"last_seen_before,omitempty"`
	LastAssessmentAfter  string   `json:"last_assessment_after,omitempty"`
	LastAssessmentBefore string   `json:"last_assessment_before,omitempty"`
	IDs                  []string `json:"ids,omitempty"`
}

type endpointSelectionToken struct {
	Version         int                    `json:"v"`
	Mode            string                 `json:"mode"`
	Criteria        endpointFilterCriteria `json:"criteria"`
	SnapshotVersion string                 `json:"snapshot_version"`
	MatchingCount   int                    `json:"matching_count"`
	EndpointIDs     []string               `json:"endpoint_ids,omitempty"`
}

type EndpointSelection struct {
	Mode                   string                 `json:"mode"`
	Criteria               endpointFilterCriteria `json:"criteria"`
	SnapshotVersion        string                 `json:"snapshot_version"`
	MatchingCount          int                    `json:"matching_count"`
	EndpointIDs            []string               `json:"endpoint_ids,omitempty"`
	QueryToken             string                 `json:"query_token,omitempty"`
	ReviewOnly             bool                   `json:"review_only"`
	ExecutionAuthorization bool                   `json:"execution_authorization"`
	Notice                 string                 `json:"notice"`
}

type EndpointListResponse struct {
	Items           []EndpointRecord       `json:"items"`
	Total           int                    `json:"total"`
	Page            int                    `json:"page"`
	PageSize        int                    `json:"page_size"`
	Pages           int                    `json:"pages"`
	Counts          EndpointFacetCounts    `json:"counts"`
	SnapshotVersion string                 `json:"snapshot_version"`
	Selection       EndpointSelection      `json:"selection"`
	Criteria        endpointFilterCriteria `json:"criteria"`
	GeneratedAt     string                 `json:"generated_at"`
}

type endpointHistoryEntry struct {
	ReportID    string    `json:"report_id"`
	Host        string    `json:"host"`
	FinishedAt  time.Time `json:"finished_at"`
	Mode        string    `json:"mode,omitempty"`
	ToolVersion string    `json:"tool_version,omitempty"`
	Findings    int       `json:"findings"`
	Actionable  int       `json:"actionable"`
	KEVCount    int       `json:"kev_count"`
}

type EndpointDetailResponse struct {
	EndpointRecord
	Endpoint EndpointRecord         `json:"endpoint"`
	History  []endpointHistoryEntry `json:"history"`
}

type endpointSelectionRequest struct {
	QueryToken      string                  `json:"query_token,omitempty"`
	SnapshotVersion string                  `json:"snapshot_version,omitempty"`
	ExpectedCount   *int                    `json:"expected_count,omitempty"`
	IDs             []string                `json:"ids,omitempty"`
	Criteria        *endpointFilterCriteria `json:"criteria,omitempty"`
}

type endpointSelectionResolution struct {
	Selection                EndpointSelection `json:"selection"`
	RequestedSnapshotVersion string            `json:"requested_snapshot_version,omitempty"`
	CurrentSnapshotVersion   string            `json:"current_snapshot_version"`
	Drifted                  bool              `json:"drifted"`
	DriftReasons             []string          `json:"drift_reasons,omitempty"`
	MatchedCount             int               `json:"matched_count"`
	MatchedEndpointIDs       []string          `json:"matched_endpoint_ids"`
	MissingEndpointIDs       []string          `json:"missing_endpoint_ids,omitempty"`
	ReviewOnly               bool              `json:"review_only"`
	ExecutionAuthorization   bool              `json:"execution_authorization"`
}

type endpointRunRow struct {
	Key           string
	AgentID       string
	Host          string
	ReportID      string
	FinishedAt    time.Time
	ToolVersion   string
	Mode          string
	Complete      sql.NullInt64
	Incomplete    []string
	Errors        []string
	Evidence      map[string]model.ScopeCompleteness
	Findings      int
	Actionable    int
	Critical      int
	High          int
	KEV           int
	OS            string
	OSVersion     string
	DistroID      string
	Arch          string
	IsContainer   bool
	RebootPending bool
	RebootKnown   bool
	RebootReasons []string
	ReportedHost  string
	ReportCount   int
}

type endpointRunIndex struct {
	Latest map[string]endpointRunRow
	Counts map[string]int
}

func endpointFirstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func endpointValidID(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 128 {
		return false
	}
	for i, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			continue
		}
		if i > 0 && (r == '.' || r == '_' || r == ':' || r == '-') {
			continue
		}
		return false
	}
	return true
}

func endpointHostValid(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 255 {
		return false
	}
	for _, r := range raw {
		if r == '/' || r == '\\' || r == '?' || r == '#' || r < 0x20 {
			return false
		}
	}
	return true
}

func endpointShortHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:8])
}

func endpointStringSlice(raw sql.NullString) []string {
	if !raw.Valid || strings.TrimSpace(raw.String) == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw.String), &out); err != nil {
		return nil
	}
	return out
}

func (s *Server) loadEndpointRunIndex(ctx context.Context) (endpointRunIndex, error) {
	out := endpointRunIndex{Latest: map[string]endpointRunRow{}, Counts: map[string]int{}}
	if s.store == nil || s.store.ReadDB() == nil {
		return out, nil
	}
	// One bounded query for the latest assessment per canonical identity key.
	// The key mirrors the update domain endpoint identity: agent reports are
	// partitioned by credential AgentID, scan-only reports by host.
	rows, err := s.store.ReadDB().QueryContext(ctx, `WITH keyed AS (
		SELECT id, host,
			COALESCE(json_extract(record,'$.agent_id'),'') AS agent_id,
			CASE WHEN COALESCE(json_extract(record,'$.agent_id'),'') <> ''
				THEN 'agent:' || lower(CAST(json_extract(record,'$.agent_id') AS TEXT))
				ELSE 'host:' || lower(host) END AS endpoint_key,
			finished_at,
			COALESCE(json_extract(record,'$.tool_version'),'') AS tool_version,
			COALESCE(json_extract(record,'$.mode'),'') AS mode,
			json_extract(record,'$.complete') AS complete,
			COALESCE(json_extract(record,'$.incomplete_reasons'),'[]') AS incomplete_reasons,
			COALESCE(json_extract(record,'$.finding_count'),0) AS findings,
			COALESCE(json_extract(record,'$.actionable'),0) AS actionable,
			COALESCE(json_extract(record,'$.kev_count'),0) AS kev,
			COALESCE(json_extract(report,'$.inventory.asset.os'),'') AS os,
			COALESCE(json_extract(report,'$.inventory.asset.os_version'),'') AS os_version,
			COALESCE(json_extract(report,'$.inventory.asset.distro_id'),'') AS distro_id,
			COALESCE(json_extract(report,'$.inventory.asset.arch'),'') AS arch,
			COALESCE(json_extract(report,'$.inventory.asset.is_container'),0) AS is_container,
			json_extract(report,'$.inventory.windows') IS NOT NULL AS windows_present,
			COALESCE(json_extract(report,'$.inventory.windows.pending_reboot'),0) AS reboot_pending,
			COALESCE(json_extract(report,'$.inventory.windows.pending_reboot_reasons'),'[]') AS reboot_reasons,
			COALESCE(json_extract(report,'$.metadata.host'),'') AS reported_host,
			COALESCE(json_extract(report,'$.metadata.errors'),'[]') AS errors,
			json_extract(report,'$.metadata.evidence_completeness') AS evidence_completeness,
			COALESCE(json_extract(report,'$.summary.by_severity'),'{}') AS by_severity,
			ROW_NUMBER() OVER (PARTITION BY CASE WHEN COALESCE(json_extract(record,'$.agent_id'),'') <> ''
				THEN 'agent:' || lower(CAST(json_extract(record,'$.agent_id') AS TEXT))
				ELSE 'host:' || lower(host) END ORDER BY finished_at DESC, id DESC) AS rn
		FROM runs
		WHERE COALESCE(json_extract(record,'$.mode'),'') <> 'update_refresh'
	)
	SELECT endpoint_key, id, host, agent_id, finished_at, tool_version, mode, complete,
		incomplete_reasons, findings, actionable, kev, os, os_version, distro_id, arch,
		is_container, windows_present, reboot_pending, reboot_reasons, reported_host,
		errors, evidence_completeness, by_severity
	FROM keyed WHERE rn = 1`)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var r endpointRunRow
		var finished, incJSON, errJSON, rebJSON string
		var evJSON, sevJSON sql.NullString
		var complete sql.NullInt64
		var isContainer, windowsPresent, rebootPending int64
		if err := rows.Scan(&r.Key, &r.ReportID, &r.Host, &r.AgentID, &finished, &r.ToolVersion, &r.Mode,
			&complete, &incJSON, &r.Findings, &r.Actionable, &r.KEV, &r.OS, &r.OSVersion, &r.DistroID,
			&r.Arch, &isContainer, &windowsPresent, &rebootPending, &rebJSON, &r.ReportedHost,
			&errJSON, &evJSON, &sevJSON); err != nil {
			rows.Close()
			return out, err
		}
		if t, perr := time.Parse(time.RFC3339, finished); perr == nil {
			r.FinishedAt = t.UTC()
		}
		r.Complete = complete
		r.IsContainer = isContainer != 0
		r.RebootKnown = windowsPresent != 0
		r.RebootPending = rebootPending != 0
		var incList, errList []string
		_ = json.Unmarshal([]byte(incJSON), &incList)
		_ = json.Unmarshal([]byte(errJSON), &errList)
		_ = json.Unmarshal([]byte(rebJSON), &r.RebootReasons)
		r.Incomplete, r.Errors = incList, errList
		if evJSON.Valid && strings.TrimSpace(evJSON.String) != "" && evJSON.String != "null" {
			_ = json.Unmarshal([]byte(evJSON.String), &r.Evidence)
		}
		var sev map[string]int
		if sevJSON.Valid {
			_ = json.Unmarshal([]byte(sevJSON.String), &sev)
		}
		r.Critical, r.High = sev["critical"], sev["high"]
		out.Latest[r.Key] = r
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	rows.Close()
	countRows, err := s.store.ReadDB().QueryContext(ctx, `SELECT CASE WHEN COALESCE(json_extract(record,'$.agent_id'),'') <> ''
			THEN 'agent:' || lower(CAST(json_extract(record,'$.agent_id') AS TEXT))
			ELSE 'host:' || lower(host) END AS endpoint_key, COUNT(*)
		FROM runs WHERE COALESCE(json_extract(record,'$.mode'),'') <> 'update_refresh'
		GROUP BY endpoint_key`)
	if err != nil {
		return out, err
	}
	for countRows.Next() {
		var key string
		var n int
		if err := countRows.Scan(&key, &n); err != nil {
			countRows.Close()
			return out, err
		}
		out.Counts[key] = n
	}
	if err := countRows.Err(); err != nil {
		countRows.Close()
		return out, err
	}
	countRows.Close()
	for key, r := range out.Latest {
		r.ReportCount = out.Counts[key]
		out.Latest[key] = r
	}
	return out, nil
}

func endpointOSFamily(osName, osVersion, distroID, providerPlatform string) string {
	lower := strings.ToLower(strings.Join([]string{osName, osVersion, distroID, providerPlatform}, " "))
	switch {
	case strings.Contains(lower, "windows"):
		return "windows"
	case strings.Contains(lower, "ubuntu") || strings.Contains(lower, "debian"):
		return "debian"
	case strings.Contains(lower, "rhel") || strings.Contains(lower, "red hat") || strings.Contains(lower, "rocky") ||
		strings.Contains(lower, "alma") || strings.Contains(lower, "centos") || strings.Contains(lower, "oracle") || strings.Contains(lower, "fedora"):
		return "rhel"
	case strings.Contains(lower, "macos") || strings.Contains(lower, "darwin"):
		return "macos"
	default:
		return "other"
	}
}

func endpointCollectionStatus(r *endpointRunRow) (status string, complete *bool) {
	if r == nil {
		return "unknown", nil
	}
	if r.Complete.Valid {
		v := r.Complete.Int64 != 0
		complete = &v
	}
	if complete == nil {
		return "unknown", nil
	}
	if !*complete || len(r.Incomplete) > 0 || len(r.Errors) > 0 {
		return "incomplete", complete
	}
	for _, scope := range model.OrderedScopes() {
		if sc, ok := r.Evidence[string(scope)]; ok && !sc.Complete {
			return "incomplete", complete
		}
	}
	return "complete", complete
}

func endpointUpdateSummaryFallback(endpointID string) updates.EndpointUpdateSummary {
	return updates.EndpointUpdateSummary{
		EndpointID: endpointID, Status: model.UpdateSourceUnknown, Freshness: "unknown",
		Reported: false, Stale: true, Reason: "no_update_observation",
		Counts: updates.EndpointUpdateCounts{States: map[string]int{}, SourceStatuses: map[string]int{}},
	}
}

func endpointComputePatch(rec *EndpointRecord, ag *fleet.Agent) {
	rec.PatchCapability = nil
	rec.PatchReady = false
	rec.PatchEligible = false
	rec.PatchEligibilityReason = ""
	rec.ManagedPatching = ag != nil && ag.ManagedPatching
	if ag != nil {
		rec.PatchCapability = ag.PatchCapability
	}
	switch {
	case ag == nil && rec.Type == endpointTypeConflict:
		rec.PatchStatus = endpointPatchDecommissioned
		rec.PatchEligibilityReason = endpointFirstNonEmpty(rec.LifecycleReason, "invalid_identity")
	case ag == nil && (rec.Type == endpointTypeScanOnly || rec.Type == endpointTypeUpdateOnly):
		rec.PatchStatus = endpointPatchNoAgent
		rec.PatchEligibilityReason = "no_enrolled_agent"
	case ag == nil:
		rec.PatchStatus = endpointPatchDecommissioned
		rec.PatchEligibilityReason = endpointFirstNonEmpty(rec.LifecycleReason, "agent_record_missing")
	case ag.Revoked:
		rec.PatchStatus = endpointPatchDecommissioned
		rec.PatchEligibilityReason = "endpoint_revoked"
	default:
		ready, reason := agentPatchReadiness(*ag)
		if !ready {
			rec.PatchStatus = endpointPatchBlocked
			rec.PatchEligibilityReason = endpointFirstNonEmpty(reason, patchwire.BlockedReasonUnknownStatus)
			break
		}
		rec.PatchReady = true
		upd := rec.Updates
		if !upd.Reported {
			rec.PatchStatus = endpointPatchUnknown
			rec.PatchEligibilityReason = "no_fresh_update_evidence"
			break
		}
		switch upd.Status {
		case model.UpdateSourceFreshComplete:
			if upd.Counts.Eligible > 0 {
				rec.PatchStatus = endpointPatchEligible
				rec.PatchEligible = true
				rec.PatchEligibilityReason = ""
			} else {
				rec.PatchStatus = endpointPatchNoUpdates
				rec.PatchEligibilityReason = "no_eligible_updates"
			}
		case model.UpdateSourceStale, model.UpdateSourcePartial:
			rec.PatchStatus = endpointPatchStale
			rec.PatchEligibilityReason = "update_source_" + upd.Status
		case model.UpdateSourceUnreachable, model.UpdateSourceUnsupported:
			rec.PatchStatus = endpointPatchUnavailable
			rec.PatchEligibilityReason = "update_source_" + upd.Status
		default:
			rec.PatchStatus = endpointPatchUnknown
			rec.PatchEligibilityReason = "update_source_" + endpointFirstNonEmpty(upd.Status, model.UpdateSourceUnknown)
		}
	}
	switch {
	case rec.Lifecycle == endpointLifecycleActive && rec.Type == endpointTypeAgent && rec.AgentID != "" &&
		rec.Updates.Reported && rec.Updates.Status == model.UpdateSourceFreshComplete:
		if rec.Updates.Counts.RequiredMissing > 0 {
			rec.Compliance = endpointComplianceNonCompliant
		} else {
			rec.Compliance = endpointComplianceCompliant
		}
	default:
		rec.Compliance = endpointComplianceUnknown
	}
}

func endpointConnectivity(ag *fleet.Agent, now time.Time, watching bool) (status, reason string, online bool) {
	if ag == nil {
		return "unknown", "not_enrolled", false
	}
	if ag.Revoked {
		return "offline", "endpoint_revoked", false
	}
	if watching || ag.Online(now) {
		return "online", "", true
	}
	return "offline", "no_recent_activity", false
}

func endpointFreshnessLabel(assessmentStatus, updatesFreshness string) string {
	if assessmentStatus == "stale" || updatesFreshness == "stale" || updatesFreshness == "partial" ||
		updatesFreshness == "unavailable" || updatesFreshness == "unsupported" {
		return "stale"
	}
	if assessmentStatus == "unassessed" || assessmentStatus == "unknown" || updatesFreshness == "unknown" {
		return "unknown"
	}
	return "fresh"
}

func (s *Server) canonicalEndpointRecords(ctx context.Context) ([]EndpointRecord, error) {
	if err := s.ensureReadModel(ctx); err != nil {
		return nil, err
	}
	var agents []fleet.Agent
	if s.fleet != nil {
		list, err := s.fleet.List(ctx)
		if err != nil {
			return nil, err
		}
		agents = list
	}
	removed := map[string]bool{}
	if s.fleet != nil {
		if rh, err := s.fleet.RemovedHosts(ctx); err == nil {
			removed = rh
		}
	}
	runs, err := s.loadEndpointRunIndex(ctx)
	if err != nil {
		return nil, err
	}
	updatesByEndpoint := map[string]updates.EndpointUpdateSummary{}
	if s.updates != nil {
		updatesByEndpoint, err = s.updates.EndpointSummaries(ctx)
		if err != nil {
			return nil, err
		}
	}
	failedOps := map[string]bool{}
	missedOps := map[string]bool{}
	if s.patchops != nil {
		if atts, aerr := s.patchops.AttentionAssets(ctx); aerr == nil {
			for _, att := range atts {
				for _, key := range []string{strings.ToLower(att.Asset), strings.ToLower(att.AgentID)} {
					if key == "" {
						continue
					}
					switch att.State {
					case patchops.StateFailed:
						failedOps[key] = true
					case patchops.StateMissedWindow:
						missedOps[key] = true
					}
				}
			}
		}
	}
	now := s.opts.Now()
	agentByID := map[string]fleet.Agent{}
	for _, a := range agents {
		agentByID[a.ID] = a
	}
	usedRuns := map[string]bool{}
	usedUpdates := map[string]bool{}
	records := make([]EndpointRecord, 0, len(agents)+len(runs.Latest)+len(updatesByEndpoint))
	seenIDs := map[string]bool{}
	uniqueID := func(want string) string {
		want = strings.TrimSpace(want)
		if want == "" || !endpointValidID(want) {
			want = "CONFLICT-" + endpointShortHash(want+"|"+strconv.FormatInt(time.Now().UnixNano(), 10))
		}
		if !seenIDs[want] {
			seenIDs[want] = true
			return want
		}
		base := want
		for i := 2; ; i++ {
			cand := base + "-" + strconv.Itoa(i)
			if endpointValidID(cand) && !seenIDs[cand] {
				seenIDs[cand] = true
				return cand
			}
		}
	}
	buildFromRun := func(rec *EndpointRecord, key string) {
		r, ok := runs.Latest[key]
		if !ok {
			return
		}
		usedRuns[key] = true
		rec.LastAssessmentAt = &r.FinishedAt
		rec.LastReportID = r.ReportID
		rec.ReportCount = r.ReportCount
		rec.ToolVersion = r.ToolVersion
		rec.ScanMode = r.Mode
		rec.Findings, rec.Actionable, rec.Critical, rec.High, rec.KEV = r.Findings, r.Actionable, r.Critical, r.High, r.KEV
		if rec.OS == "" {
			rec.OS = r.OS
		}
		if rec.OSVersion == "" {
			rec.OSVersion = r.OSVersion
		}
		if rec.DistroID == "" {
			rec.DistroID = r.DistroID
		}
		if rec.Arch == "" {
			rec.Arch = r.Arch
		}
		rec.IsContainer = r.IsContainer
		collection, complete := endpointCollectionStatus(&r)
		rec.CollectionStatus = collection
		rec.AssessmentComplete = complete
		stale := !r.FinishedAt.IsZero() && now.Sub(r.FinishedAt) > staleAfterDays*24*time.Hour
		switch {
		case stale:
			rec.AssessmentStatus = "stale"
			rec.AssessmentFreshness = "stale"
			rec.Stale = true
			rec.StaleReason = fmt.Sprintf("latest assessment is older than %d days", staleAfterDays)
		case collection == "complete":
			rec.AssessmentStatus = "assessed"
			rec.AssessmentFreshness = "fresh"
		case collection == "incomplete":
			rec.AssessmentStatus = "incomplete"
			rec.AssessmentFreshness = "fresh"
		default:
			rec.AssessmentStatus = "unknown"
			rec.AssessmentFreshness = "unknown"
		}
		rec.RebootPendingKnown = r.RebootKnown
		rec.RebootPending = r.RebootPending
		rec.RebootPendingReasons = append([]string(nil), r.RebootReasons...)
		if rec.ReportedHostname == "" && r.ReportedHost != "" {
			rec.ReportedHostname = r.ReportedHost
		}
	}
	buildFromUpdate := func(rec *EndpointRecord, key string) {
		if sum, ok := updatesByEndpoint[key]; ok && sum.Reported {
			rec.Updates = sum
			usedUpdates[key] = true
		} else {
			rec.Updates = endpointUpdateSummaryFallback(key)
		}
		if rec.OS == "" {
			rec.OS = rec.Updates.EndpointOS
		}
		if rec.OSFamily == "" || rec.OSFamily == "other" {
			platform := ""
			if len(rec.Updates.Sources) > 0 {
				platform = rec.Updates.Sources[0].Platform
			}
			rec.OSFamily = endpointOSFamily(rec.OS, rec.OSVersion, rec.DistroID, platform)
		}
	}
	// Enrolled agents (including revoked ones) first: stable agent IDs.
	for _, a := range agents {
		key := "agent:" + strings.ToLower(a.ID)
		rec := EndpointRecord{
			ID: a.ID, EndpointID: a.ID, Type: endpointTypeAgent, IdentityBasis: "enrolled_agent_id",
			AgentID: a.ID, AgentVersion: a.Version, AgentState: a.State,
			Capabilities: append([]string(nil), a.Capabilities...), Group: "unassigned",
			Host: a.Host, EnrolledHostname: a.Host,
			Lifecycle: endpointLifecycleActive, Connectivity: "offline", OS: a.OS,
			PatchStatus: endpointPatchUnknown, Compliance: endpointComplianceUnknown,
			HostnameStatus: "unique", LegacyHostRouteUnambiguous: true,
		}
		enrolled := a.EnrolledAt.UTC()
		if !enrolled.IsZero() {
			rec.EnrolledAt = &enrolled
		}
		if a.LastSeen != nil {
			t := a.LastSeen.UTC()
			rec.LastSeen = &t
		}
		if a.HostnameMismatch != "" && !strings.EqualFold(a.HostnameMismatch, a.Host) {
			rec.ReportedHostname = a.HostnameMismatch
			rec.HostnameMismatch = true
			rec.HostnameStatus = "mismatch"
		}
		if a.Revoked {
			rec.Lifecycle = endpointLifecycleRevoked
			rec.LifecycleReason = "endpoint_revoked"
		}
		watching := s.presence != nil && s.presence.online(a.ID)
		rec.Connectivity, rec.ConnectivityReason, rec.Online = endpointConnectivity(&a, now, watching)
		buildFromRun(&rec, key)
		buildFromUpdate(&rec, key)
		if rec.AssessmentStatus == "" {
			rec.AssessmentStatus = "unassessed"
			rec.AssessmentFreshness = "unknown"
			rec.CollectionStatus = "unknown"
		}
		// Latest report metadata hostname may differ from enrolled host only in
		// legacy data; preserve it distinctly without changing identity.
		if rec.ReportedHostname != "" && !strings.EqualFold(rec.ReportedHostname, rec.Host) {
			rec.HostnameMismatch = true
			if rec.HostnameStatus == "unique" {
				rec.HostnameStatus = "mismatch"
			}
		}
		rec.OSFamily = endpointOSFamily(rec.OS, rec.OSVersion, rec.DistroID, "")
		if rec.OSFamily == "other" && len(rec.Updates.Sources) > 0 {
			rec.OSFamily = endpointOSFamily(rec.OS, rec.OSVersion, rec.DistroID, rec.Updates.Sources[0].Platform)
		}
		rec.Freshness = endpointFreshnessLabel(rec.AssessmentStatus, rec.Updates.Freshness)
		rec.LegacyHostRouteUnambiguous = true
		agentCopy := a
		endpointComputePatch(&rec, &agentCopy)
		records = append(records, rec)
	}
	// Runs without an enrolled agent: orphaned agent receipts and scan-only
	// host records stay separate from any agent row sharing the hostname.
	keys := make([]string, 0, len(runs.Latest))
	for k := range runs.Latest {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if usedRuns[key] {
			continue
		}
		r := runs.Latest[key]
		if strings.HasPrefix(key, "agent:") {
			agentID := strings.TrimSpace(r.AgentID)
			if agentID == "" {
				agentID = strings.TrimPrefix(key, "agent:")
			}
			id := agentID
			conflict := false
			conflictReason := ""
			if !endpointValidID(id) {
				conflict = true
				conflictReason = "invalid_agent_id"
				id = uniqueID("CONFLICT-" + endpointShortHash(key))
			} else {
				id = uniqueID(id)
			}
			host := endpointFirstNonEmpty(r.ReportedHost, r.Host)
			rec := EndpointRecord{
				ID: id, EndpointID: id, Type: endpointTypeOrphanedAgent, IdentityBasis: "agent_report_receipt",
				IdentityConflict: conflict, IdentityConflictReason: conflictReason,
				AgentID: agentID, Host: host, HostnameStatus: "unique",
				Lifecycle: endpointLifecycleDecommissioned, LifecycleReason: "agent_record_missing",
				Connectivity: "offline", ConnectivityReason: "decommissioned",
				PatchStatus: endpointPatchDecommissioned, Compliance: endpointComplianceUnknown,
			}
			if conflict {
				rec.Type = endpointTypeConflict
				rec.Lifecycle = endpointLifecycleDecommissioned
				rec.LifecycleReason = "invalid_agent_id"
				rec.IdentityConflict = true
			}
			buildFromRun(&rec, key)
			buildFromUpdate(&rec, key)
			rec.OSFamily = endpointOSFamily(rec.OS, rec.OSVersion, rec.DistroID, "")
			rec.Freshness = endpointFreshnessLabel(rec.AssessmentStatus, rec.Updates.Freshness)
			endpointComputePatch(&rec, nil)
			records = append(records, rec)
			continue
		}
		host := endpointFirstNonEmpty(r.Host, r.ReportedHost)
		hostKey := strings.ToLower(host)
		if !endpointHostValid(host) {
			rec := EndpointRecord{
				ID: uniqueID("CONFLICT-" + endpointShortHash(key)), EndpointID: "",
				Type: endpointTypeConflict, IdentityBasis: "invalid_scan_identity",
				IdentityConflict: true, IdentityConflictReason: "invalid_host",
				Lifecycle: endpointLifecycleDecommissioned, LifecycleReason: "invalid_host",
				Connectivity: "unknown", ConnectivityReason: "invalid_identity",
				HostnameStatus: "invalid",
			}
			rec.EndpointID = rec.ID
			buildFromRun(&rec, key)
			buildFromUpdate(&rec, key)
			rec.OSFamily = endpointOSFamily(rec.OS, rec.OSVersion, rec.DistroID, "")
			rec.Freshness = endpointFreshnessLabel(rec.AssessmentStatus, rec.Updates.Freshness)
			endpointComputePatch(&rec, nil)
			records = append(records, rec)
			continue
		}
		id := uniqueID("AST-" + endpointShortHash(hostKey))
		rec := EndpointRecord{
			ID: id, EndpointID: id, Type: endpointTypeScanOnly, IdentityBasis: "host_only",
			Host: host, HostnameStatus: "unique",
			Lifecycle: endpointLifecycleScanOnly, LifecycleReason: "no_enrolled_agent",
			Connectivity: "unknown", ConnectivityReason: "not_enrolled",
			PatchStatus: endpointPatchNoAgent, Compliance: endpointComplianceUnknown,
		}
		if removed[hostKey] {
			rec.Lifecycle = endpointLifecycleDecommissioned
			rec.LifecycleReason = "removed_asset"
		}
		buildFromRun(&rec, key)
		buildFromUpdate(&rec, key)
		if rec.AssessmentStatus == "" {
			rec.AssessmentStatus = "unassessed"
			rec.AssessmentFreshness = "unknown"
			rec.CollectionStatus = "unknown"
		}
		rec.OSFamily = endpointOSFamily(rec.OS, rec.OSVersion, rec.DistroID, "")
		rec.Freshness = endpointFreshnessLabel(rec.AssessmentStatus, rec.Updates.Freshness)
		endpointComputePatch(&rec, nil)
		records = append(records, rec)
	}
	// Update-only endpoints (evidence exists without an assessment or agent row)
	// remain visible rather than being dropped; their state is explicit.
	updateKeys := make([]string, 0, len(updatesByEndpoint))
	for k := range updatesByEndpoint {
		updateKeys = append(updateKeys, k)
	}
	sort.Strings(updateKeys)
	for _, key := range updateKeys {
		if usedUpdates[key] {
			continue
		}
		sum := updatesByEndpoint[key]
		if !sum.Reported {
			continue
		}
		host := endpointFirstNonEmpty(sum.Host, "")
		idBase := ""
		recType := endpointTypeUpdateOnly
		lifecycle := endpointLifecycleScanOnly
		lifecycleReason := "update_observation_only"
		if strings.HasPrefix(key, "agent:") {
			agentID := sum.AgentID
			if agentID == "" {
				agentID = strings.TrimPrefix(key, "agent:")
			}
			lifecycle = endpointLifecycleDecommissioned
			lifecycleReason = "agent_record_missing"
			idBase = agentID
		} else if host != "" {
			idBase = "AST-" + endpointShortHash(strings.ToLower(host))
		}
		if idBase == "" || !endpointValidID(idBase) {
			idBase = "UPDATE-" + endpointShortHash(key)
		}
		id := uniqueID(idBase)
		rec := EndpointRecord{
			ID: id, EndpointID: id, Type: recType, IdentityBasis: "update_endpoint_id",
			AgentID: sum.AgentID, Host: host, HostnameStatus: "unique",
			Lifecycle: lifecycle, LifecycleReason: lifecycleReason,
			Connectivity: "unknown", ConnectivityReason: "no_enrollment",
			AssessmentStatus: "unassessed", AssessmentFreshness: "unknown", CollectionStatus: "unknown",
		}
		buildFromUpdate(&rec, key)
		usedUpdates[key] = true
		rec.OSFamily = endpointOSFamily(rec.OS, rec.OSVersion, rec.DistroID, "")
		rec.Freshness = endpointFreshnessLabel(rec.AssessmentStatus, rec.Updates.Freshness)
		endpointComputePatch(&rec, nil)
		records = append(records, rec)
	}
	// Hostname collisions are reported on every participant, never merged.
	hostGroups := map[string][]string{}
	lifecycleByID := map[string]string{}
	for _, rec := range records {
		lifecycleByID[rec.ID] = rec.Lifecycle
		h := strings.ToLower(strings.TrimSpace(rec.Host))
		if h == "" {
			continue
		}
		hostGroups[h] = append(hostGroups[h], rec.ID)
	}
	for i := range records {
		if records[i].Group == "" {
			records[i].Group = "unassigned"
		}
		rec := &records[i]
		rec.NeedsUpdates = rec.Lifecycle == endpointLifecycleActive && rec.Type == endpointTypeAgent && rec.AgentID != "" &&
			rec.Updates.Reported && rec.Updates.Status == model.UpdateSourceFreshComplete && rec.Updates.Counts.RequiredMissing > 0
		hostKey := strings.ToLower(strings.TrimSpace(rec.Host))
		agentKey := strings.ToLower(strings.TrimSpace(rec.AgentID))
		input := patchmetrics.EndpointInput{
			ID: rec.ID, Host: rec.Host, AgentID: rec.AgentID, Type: rec.Type, Lifecycle: rec.Lifecycle,
			AssessmentStatus: rec.AssessmentStatus, UpdatesReported: rec.Updates.Reported,
			UpdatesStatus: rec.Updates.Status, RebootPendingKnown: rec.RebootPendingKnown,
			RebootPending: rec.RebootPending, IdentityConflict: rec.IdentityConflict,
			WindowMissed: missedOps[hostKey] || (agentKey != "" && missedOps[agentKey]),
			PatchFailed:  failedOps[hostKey] || (agentKey != "" && failedOps[agentKey]),
		}
		rec.AttentionReasons = patchmetrics.EndpointAttentionReasons(input)
		rec.NeedsAttention = len(rec.AttentionReasons) > 0
		h := strings.ToLower(strings.TrimSpace(records[i].Host))
		group := hostGroups[h]
		if len(group) > 1 {
			records[i].HostnameCollision = true
			for _, id := range group {
				if id != records[i].ID {
					records[i].HostnameCollisionWith = append(records[i].HostnameCollisionWith, id)
					if lifecycleByID[id] == endpointLifecycleActive {
						records[i].HostnameCollisionActive = true
					}
				}
			}
			sort.Strings(records[i].HostnameCollisionWith)
			if records[i].HostnameStatus == "mismatch" {
				records[i].HostnameStatus = "mismatch_and_shared"
			} else {
				records[i].HostnameStatus = "shared"
			}
		}
		if len(records[i].HostnameCollisionWith) > 0 {
			records[i].LegacyHostRouteUnambiguous = false
		}
		if records[i].EnrolledHostname == "" && records[i].Type == endpointTypeAgent {
			records[i].EnrolledHostname = records[i].Host
		}
	}
	// Final links (read-only deep links). Legacy asset links are emitted only
	// when the host route maps unambiguously.
	for i := range records {
		rec := &records[i]
		escapedID := url.PathEscape(rec.ID)
		rec.Links = EndpointLinks{
			Self:    "/api/endpoints/" + escapedID,
			Updates: "/api/updates/endpoints/" + url.PathEscape(endpointFirstNonEmpty(rec.AgentID, rec.Host, rec.ID)),
		}
		if rec.AgentID != "" && rec.Type == endpointTypeAgent {
			rec.Links.Enrollment = "/fleet?agent=" + url.QueryEscape(rec.AgentID)
		}
		if rec.LastReportID != "" {
			rec.Links.Report = "/api/reports/" + url.PathEscape(rec.LastReportID)
		}
		if rec.LegacyHostRouteUnambiguous && rec.Host != "" {
			rec.Links.Assessment = "/assets/" + url.PathEscape(rec.Host)
		}
	}
	if s.remediate != nil {
		if ownerships, oerr := s.remediate.ListOwnership(ctx, false); oerr == nil {
			byHost := map[string][]string{}
			for _, own := range ownerships {
				host := strings.ToLower(strings.TrimSpace(own.Asset))
				if host == "" {
					continue
				}
				tags := append([]string{}, ownershipTags(own)...)
				if team := strings.TrimSpace(own.Team); team != "" {
					tags = append(tags, "team:"+team)
				}
				sort.Strings(tags)
				byHost[host] = tags
			}
			for i := range records {
				if tags := byHost[strings.ToLower(strings.TrimSpace(records[i].Host))]; len(tags) > 0 {
					records[i].Tags = append([]string(nil), tags...)
				}
			}
		}
	}
	sort.SliceStable(records, func(i, j int) bool { return records[i].ID < records[j].ID })
	s.attachEndpointGroups(ctx, records)
	return records, nil
}

type endpointQueryError struct {
	code    string
	message string
}

func (e *endpointQueryError) Error() string { return e.message }

func endpointBoolQuery(q url.Values, key string) (*bool, error) {
	raw := strings.TrimSpace(q.Get(key))
	if raw == "" {
		return nil, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return nil, &endpointQueryError{code: "invalid_filter", message: key + " must be true or false"}
	}
	return &v, nil
}

func endpointDuration(raw string) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, nil
	}
	if strings.HasSuffix(raw, "d") {
		n, err := strconv.ParseFloat(strings.TrimSuffix(raw, "d"), 64)
		if err != nil || n <= 0 {
			return 0, errors.New("invalid day duration")
		}
		return time.Duration(n * float64(24*time.Hour)), nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		return 0, errors.New("invalid duration")
	}
	return d, nil
}

func parseEndpointQuery(r *http.Request, now time.Time) (endpointFilterCriteria, int, int, error) {
	q := r.URL.Query()
	page, size := 1, 50
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return endpointFilterCriteria{}, 0, 0, &endpointQueryError{code: "invalid_pagination", message: "page must be a positive integer"}
		}
		page = n
	}
	if raw := strings.TrimSpace(q.Get("page_size")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			return endpointFilterCriteria{}, 0, 0, &endpointQueryError{code: "invalid_pagination", message: "page_size must be between 1 and 200"}
		}
		size = n
	}
	c := endpointFilterCriteria{
		Q: q.Get("q"), OS: q.Get("os"), OSFamily: q.Get("os_family"), Connectivity: q.Get("connectivity"),
		Lifecycle: q.Get("lifecycle"), PatchStatus: q.Get("patch_status"), AssessmentStatus: q.Get("assessment_status"),
		Freshness: q.Get("freshness"), Status: q.Get("status"), Group: q.Get("group"), Sort: q.Get("sort"),
		LastSeenAfter: q.Get("last_seen_after"), LastSeenBefore: q.Get("last_seen_before"),
		LastAssessmentAfter: q.Get("last_assessment_after"), LastAssessmentBefore: q.Get("last_assessment_before"),
	}
	for _, raw := range q["groups"] {
		for _, part := range strings.Split(raw, ",") {
			if strings.TrimSpace(part) != "" {
				c.Groups = append(c.Groups, strings.TrimSpace(part))
			}
		}
	}
	for _, raw := range q["exclude_groups"] {
		for _, part := range strings.Split(raw, ",") {
			if strings.TrimSpace(part) != "" {
				c.ExcludeGroups = append(c.ExcludeGroups, strings.TrimSpace(part))
			}
		}
	}
	var err error
	if c.Managed, err = endpointBoolQuery(q, "managed"); err != nil {
		return c, 0, 0, err
	}
	if c.HasUpdates, err = endpointBoolQuery(q, "has_updates"); err != nil {
		return c, 0, 0, err
	}
	if c.RebootPending, err = endpointBoolQuery(q, "reboot_pending"); err != nil {
		return c, 0, 0, err
	}
	if c.Failure, err = endpointBoolQuery(q, "failure"); err != nil {
		return c, 0, 0, err
	}
	if c.NeedsUpdates, err = endpointBoolQuery(q, "needs_updates"); err != nil {
		return c, 0, 0, err
	}
	if c.NeedsAttention, err = endpointBoolQuery(q, "needs_attention"); err != nil {
		return c, 0, 0, err
	}
	c.Compliance = q.Get("compliance")
	if raw := strings.TrimSpace(q.Get("last_seen_within")); raw != "" {
		d, derr := endpointDuration(raw)
		if derr != nil {
			return c, 0, 0, &endpointQueryError{code: "invalid_filter", message: "last_seen_within must be a positive duration such as 24h or 7d"}
		}
		if strings.TrimSpace(c.LastSeenAfter) != "" {
			return c, 0, 0, &endpointQueryError{code: "invalid_filter", message: "last_seen_within cannot be combined with last_seen_after"}
		}
		c.LastSeenAfter = now.Add(-d).UTC().Format(time.RFC3339)
	}
	for _, raw := range q["ids"] {
		for _, part := range strings.Split(raw, ",") {
			if strings.TrimSpace(part) != "" {
				c.IDs = append(c.IDs, strings.TrimSpace(part))
			}
		}
	}
	if err := c.normalizeAndValidate(now); err != nil {
		return c, 0, 0, err
	}
	return c, page, size, nil
}

var endpointAllowedLifecycles = map[string]bool{
	endpointLifecycleActive: true, endpointLifecycleRevoked: true, endpointLifecycleScanOnly: true, endpointLifecycleDecommissioned: true,
}
var endpointAllowedPatchStatuses = map[string]bool{
	endpointPatchEligible: true, endpointPatchNoUpdates: true, endpointPatchBlocked: true, endpointPatchStale: true,
	endpointPatchUnavailable: true, endpointPatchUnknown: true, endpointPatchDecommissioned: true, endpointPatchNoAgent: true,
}
var endpointAllowedAssessmentStatuses = map[string]bool{
	"assessed": true, "unassessed": true, "stale": true, "incomplete": true, "unknown": true,
}
var endpointAllowedConnectivity = map[string]bool{"online": true, "offline": true, "unknown": true}
var endpointAllowedFreshness = map[string]bool{"fresh": true, "stale": true, "partial": true, "unsupported": true, "unavailable": true, "unknown": true}
var endpointAllowedOSFamilies = map[string]bool{"windows": true, "debian": true, "rhel": true, "macos": true, "other": true}
var endpointAllowedSort = map[string]bool{
	"host": true, "last_seen": true, "last_assessment": true, "id": true, "updates": true,
	"patch_status": true, "lifecycle": true, "os": true,
}
var endpointAllowedStatusValues = func() map[string]bool {
	out := map[string]bool{}
	for _, set := range []map[string]bool{
		endpointAllowedLifecycles, endpointAllowedPatchStatuses, endpointAllowedAssessmentStatuses,
		endpointAllowedConnectivity, endpointAllowedFreshness,
	} {
		for k := range set {
			out[k] = true
		}
	}
	for _, s := range []string{
		model.UpdateSourceFreshComplete, model.UpdateSourcePartial, model.UpdateSourceStale,
		model.UpdateSourceUnsupported, model.UpdateSourceUnreachable, model.UpdateSourceUnknown,
	} {
		out[s] = true
	}
	return out
}()

func (c *endpointFilterCriteria) normalizeAndValidate(now time.Time) error {
	c.Q = strings.TrimSpace(c.Q)
	c.OS = strings.TrimSpace(c.OS)
	c.OSFamily = strings.ToLower(strings.TrimSpace(c.OSFamily))
	c.Connectivity = strings.ToLower(strings.TrimSpace(c.Connectivity))
	c.Lifecycle = strings.ToLower(strings.TrimSpace(c.Lifecycle))
	c.PatchStatus = strings.ToLower(strings.TrimSpace(c.PatchStatus))
	c.AssessmentStatus = strings.ToLower(strings.TrimSpace(c.AssessmentStatus))
	c.Freshness = strings.ToLower(strings.TrimSpace(c.Freshness))
	c.Status = strings.ToLower(strings.TrimSpace(c.Status))
	c.Compliance = strings.ToLower(strings.TrimSpace(c.Compliance))
	c.Group = strings.ToLower(strings.TrimSpace(c.Group))
	c.Sort = strings.ToLower(strings.TrimSpace(c.Sort))
	if c.Group == "" {
		c.Group = "all"
	}
	c.Groups = normalizeGroupIDs(c.Groups)
	c.ExcludeGroups = normalizeGroupIDs(c.ExcludeGroups)
	if c.Sort == "" {
		c.Sort = "host"
	}
	sortKey := strings.TrimPrefix(c.Sort, "-")
	if !endpointAllowedSort[sortKey] {
		return &endpointQueryError{code: "invalid_filter", message: "unsupported sort order " + c.Sort}
	}
	if c.Lifecycle != "" && !endpointAllowedLifecycles[c.Lifecycle] {
		return &endpointQueryError{code: "invalid_filter", message: "unsupported lifecycle filter " + c.Lifecycle}
	}
	if c.PatchStatus != "" && !endpointAllowedPatchStatuses[c.PatchStatus] {
		return &endpointQueryError{code: "invalid_filter", message: "unsupported patch_status filter " + c.PatchStatus}
	}
	if c.AssessmentStatus != "" && !endpointAllowedAssessmentStatuses[c.AssessmentStatus] {
		return &endpointQueryError{code: "invalid_filter", message: "unsupported assessment_status filter " + c.AssessmentStatus}
	}
	if c.Connectivity != "" && !endpointAllowedConnectivity[c.Connectivity] {
		return &endpointQueryError{code: "invalid_filter", message: "unsupported connectivity filter " + c.Connectivity}
	}
	if c.Freshness != "" && !endpointAllowedFreshness[c.Freshness] {
		return &endpointQueryError{code: "invalid_filter", message: "unsupported freshness filter " + c.Freshness}
	}
	if c.OSFamily != "" && !endpointAllowedOSFamilies[c.OSFamily] {
		return &endpointQueryError{code: "invalid_filter", message: "unsupported os_family filter " + c.OSFamily}
	}
	if c.Status != "" && !endpointAllowedStatusValues[c.Status] {
		return &endpointQueryError{code: "invalid_filter", message: "unsupported status filter " + c.Status}
	}
	if c.Compliance != "" && c.Compliance != "compliant" && c.Compliance != "non_compliant" && c.Compliance != "unknown" {
		return &endpointQueryError{code: "invalid_filter", message: "unsupported compliance filter " + c.Compliance}
	}
	for _, raw := range []*string{&c.LastSeenAfter, &c.LastSeenBefore, &c.LastAssessmentAfter, &c.LastAssessmentBefore} {
		*raw = strings.TrimSpace(*raw)
		if *raw == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, *raw)
		if err != nil {
			return &endpointQueryError{code: "invalid_filter", message: "invalid timestamp " + *raw + " (expected RFC3339)"}
		}
		*raw = t.UTC().Format(time.RFC3339)
	}
	if len(c.IDs) > 0 {
		seen := map[string]bool{}
		norm := make([]string, 0, len(c.IDs))
		for _, raw := range c.IDs {
			id := strings.TrimSpace(raw)
			if !endpointValidID(id) {
				return &endpointQueryError{code: "invalid_endpoint_id", message: "endpoint id is not a valid canonical identifier"}
			}
			if seen[id] {
				return &endpointQueryError{code: "duplicate_endpoint_id", message: "explicit endpoint id set contains a duplicate id"}
			}
			seen[id] = true
			norm = append(norm, id)
		}
		sort.Strings(norm)
		c.IDs = norm
	}
	_ = now
	return nil
}

type endpointFilterMatcher struct {
	f            endpointFilterCriteria
	ids          map[string]bool
	qTokens      []string
	seenAfter    *time.Time
	seenBefore   *time.Time
	assessAfter  *time.Time
	assessBefore *time.Time
	search       map[string]string
}

func newEndpointFilterMatcher(c endpointFilterCriteria) endpointFilterMatcher {
	m := endpointFilterMatcher{f: c, ids: map[string]bool{}, search: map[string]string{}}
	for _, id := range c.IDs {
		m.ids[id] = true
	}
	for _, tok := range strings.Fields(strings.ToLower(c.Q)) {
		m.qTokens = append(m.qTokens, tok)
	}
	parse := func(raw string) *time.Time {
		if raw == "" {
			return nil
		}
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			return &t
		}
		return nil
	}
	m.seenAfter, m.seenBefore = parse(c.LastSeenAfter), parse(c.LastSeenBefore)
	m.assessAfter, m.assessBefore = parse(c.LastAssessmentAfter), parse(c.LastAssessmentBefore)
	return m
}

func (m *endpointFilterMatcher) recordSearch(r *EndpointRecord) string {
	if s, ok := m.search[r.ID]; ok {
		return s
	}
	parts := []string{
		r.ID, r.EndpointID, r.Type, r.AgentID, r.Host, r.EnrolledHostname, r.ReportedHostname,
		r.Lifecycle, r.LifecycleReason, r.Connectivity, r.PatchStatus, r.PatchEligibilityReason,
		r.AssessmentStatus, r.CollectionStatus, r.OS, r.OSVersion, r.DistroID, r.OSFamily,
		r.Arch, r.LastReportID, r.Updates.Status, r.Updates.Freshness, r.Updates.Reason,
	}
	for _, src := range r.Updates.Sources {
		parts = append(parts, src.Provider, src.Platform, src.Source, src.Status, src.Reason)
	}
	s := strings.ToLower(strings.Join(parts, " "))
	m.search[r.ID] = s
	return s
}

func endpointTimeInRange(t *time.Time, after, before *time.Time) bool {
	if after == nil && before == nil {
		return true
	}
	if t == nil || t.IsZero() {
		return false
	}
	if after != nil && t.Before(*after) {
		return false
	}
	if before != nil && t.After(*before) {
		return false
	}
	return true
}

func endpointRecordFailure(r *EndpointRecord) bool {
	if r == nil {
		return false
	}
	if r.IdentityConflict {
		return true
	}
	switch r.AssessmentStatus {
	case "incomplete", "stale", "unknown":
		return true
	}
	switch r.Updates.Status {
	case model.UpdateSourcePartial, model.UpdateSourceStale, model.UpdateSourceUnsupported, model.UpdateSourceUnreachable:
		return true
	}
	return false
}

func (m *endpointFilterMatcher) matches(r *EndpointRecord) bool {
	c := m.f
	if len(m.ids) > 0 && !m.ids[r.ID] {
		return false
	}
	if c.OS != "" && !strings.Contains(strings.ToLower(strings.Join([]string{r.OS, r.OSVersion, r.DistroID}, " ")), strings.ToLower(c.OS)) {
		return false
	}
	if c.OSFamily != "" && r.OSFamily != c.OSFamily {
		return false
	}
	if c.Connectivity != "" && r.Connectivity != c.Connectivity {
		return false
	}
	if c.Lifecycle != "" && r.Lifecycle != c.Lifecycle {
		return false
	}
	if c.PatchStatus != "" && r.PatchStatus != c.PatchStatus {
		return false
	}
	if c.AssessmentStatus != "" && r.AssessmentStatus != c.AssessmentStatus {
		return false
	}
	if c.Freshness != "" && r.Freshness != c.Freshness && r.Updates.Freshness != c.Freshness {
		return false
	}
	if c.Status != "" {
		ok := r.Lifecycle == c.Status || r.PatchStatus == c.Status || r.AssessmentStatus == c.Status ||
			r.Connectivity == c.Status || strings.ToLower(r.Updates.Status) == c.Status || r.Freshness == c.Status ||
			r.Updates.Freshness == c.Status
		if !ok {
			return false
		}
	}
	if c.Managed != nil && r.ManagedPatching != *c.Managed {
		return false
	}
	if c.HasUpdates != nil {
		has := r.Updates.Counts.Offered > 0
		if has != *c.HasUpdates {
			return false
		}
	}
	if c.RebootPending != nil && r.RebootPending != *c.RebootPending {
		return false
	}
	if c.Failure != nil && endpointRecordFailure(r) != *c.Failure {
		return false
	}
	if c.NeedsUpdates != nil && r.NeedsUpdates != *c.NeedsUpdates {
		return false
	}
	if c.NeedsAttention != nil && r.NeedsAttention != *c.NeedsAttention {
		return false
	}
	if c.Compliance != "" && r.Compliance != c.Compliance {
		return false
	}
	if !endpointTimeInRange(r.LastSeen, m.seenAfter, m.seenBefore) {
		return false
	}
	if !endpointTimeInRange(r.LastAssessmentAt, m.assessAfter, m.assessBefore) {
		return false
	}
	if len(m.qTokens) > 0 {
		blob := m.recordSearch(r)
		for _, tok := range m.qTokens {
			if !strings.Contains(blob, tok) {
				return false
			}
		}
	}
	return true
}

func sortEndpointRecords(items []EndpointRecord, sortSpec string) {
	desc := strings.HasPrefix(strings.TrimSpace(sortSpec), "-")
	key := strings.TrimPrefix(strings.TrimSpace(sortSpec), "-")
	if key == "" {
		key = "host"
	}
	lessTime := func(a, b *time.Time) int {
		var at, bt time.Time
		if a != nil {
			at = *a
		}
		if b != nil {
			bt = *b
		}
		if at.Before(bt) {
			return -1
		}
		if at.After(bt) {
			return 1
		}
		return 0
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := &items[i], &items[j]
		cmp := 0
		switch key {
		case "host":
			cmp = strings.Compare(strings.ToLower(a.Host), strings.ToLower(b.Host))
		case "last_seen":
			cmp = lessTime(a.LastSeen, b.LastSeen)
		case "last_assessment":
			cmp = lessTime(a.LastAssessmentAt, b.LastAssessmentAt)
		case "id":
			cmp = strings.Compare(a.ID, b.ID)
		case "updates":
			cmp = a.Updates.Counts.Eligible - b.Updates.Counts.Eligible
		case "patch_status":
			cmp = strings.Compare(a.PatchStatus, b.PatchStatus)
		case "lifecycle":
			cmp = strings.Compare(a.Lifecycle, b.Lifecycle)
		case "os":
			cmp = strings.Compare(strings.ToLower(a.OS), strings.ToLower(b.OS))
		}
		if cmp == 0 {
			return a.ID < b.ID
		}
		if desc {
			return cmp > 0
		}
		return cmp < 0
	})
}

func endpointFacetCounts(items []EndpointRecord) EndpointFacetCounts {
	c := EndpointFacetCounts{
		Total: len(items), Lifecycle: map[string]int{}, Connectivity: map[string]int{},
		PatchStatus: map[string]int{}, AssessmentStatus: map[string]int{}, OSFamily: map[string]int{},
		Freshness: map[string]int{}, Types: map[string]int{}, Compliance: map[string]int{},
	}
	for _, r := range items {
		c.Lifecycle[r.Lifecycle]++
		c.Connectivity[r.Connectivity]++
		c.PatchStatus[r.PatchStatus]++
		c.AssessmentStatus[r.AssessmentStatus]++
		c.OSFamily[r.OSFamily]++
		c.Freshness[r.Freshness]++
		c.Types[r.Type]++
		c.Compliance[r.Compliance]++
		if endpointRecordFailure(&r) {
			c.Failure++
		}
		if r.NeedsUpdates {
			c.NeedsUpdates++
		}
		if r.NeedsAttention {
			c.NeedsAttention++
		}
	}
	return c
}

func endpointSnapshotVersion(items []EndpointRecord) string {
	ordered := make([]EndpointRecord, len(items))
	for i := range items {
		rec := items[i]
		// Heartbeat presence fields change every claim/poll cycle while the
		// endpoint and its patch state are unchanged. They must not invalidate a
		// frozen selection/deployment preview; connectivity, lifecycle,
		// capability, assessment and update state remain part of the snapshot.
		rec.LastSeen = nil
		rec.Online = false
		ordered[i] = rec
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ID < ordered[j].ID })
	raw, err := json.Marshal(ordered)
	if err != nil {
		raw = []byte("[]")
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

const endpointSelectionNotice = "Review-only selection snapshot; this token carries filtered criteria and a snapshot version for later review and is not permission to execute. Revalidate server-side before any action."

func endpointSelectionTokenEncode(tok endpointSelectionToken) (string, error) {
	raw, err := json.Marshal(tok)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func endpointSelectionTokenDecode(raw string) (endpointSelectionToken, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 64*1024 {
		return endpointSelectionToken{}, &endpointQueryError{code: "invalid_selection_token", message: "selection query token is empty or too large"}
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return endpointSelectionToken{}, &endpointQueryError{code: "invalid_selection_token", message: "selection query token is not valid base64url JSON"}
	}
	var tok endpointSelectionToken
	if err := json.Unmarshal(decoded, &tok); err != nil {
		return endpointSelectionToken{}, &endpointQueryError{code: "invalid_selection_token", message: "selection query token is not valid JSON"}
	}
	if tok.Version != 1 {
		return endpointSelectionToken{}, &endpointQueryError{code: "invalid_selection_token", message: "unsupported selection query token version"}
	}
	if tok.Mode != endpointSelectionModeAllMatching && tok.Mode != endpointSelectionModeExplicitIDs {
		return endpointSelectionToken{}, &endpointQueryError{code: "invalid_selection_token", message: "unsupported selection query token mode"}
	}
	if tok.Mode == endpointSelectionModeExplicitIDs {
		if len(tok.Criteria.IDs) == 0 {
			return endpointSelectionToken{}, &endpointQueryError{code: "invalid_selection_token", message: "explicit selection token requires endpoint ids"}
		}
	} else if len(tok.Criteria.IDs) > 0 || len(tok.EndpointIDs) > 0 {
		return endpointSelectionToken{}, &endpointQueryError{code: "invalid_selection_token", message: "all_matching selection token cannot carry endpoint ids"}
	}
	if err := tok.Criteria.normalizeAndValidate(time.Now().UTC()); err != nil {
		return endpointSelectionToken{}, &endpointQueryError{code: "invalid_selection_token", message: "selection token criteria are invalid: " + err.Error()}
	}
	seen := map[string]bool{}
	for _, id := range tok.EndpointIDs {
		if !endpointValidID(id) {
			return endpointSelectionToken{}, &endpointQueryError{code: "invalid_selection_token", message: "selection token contains an invalid endpoint id"}
		}
		if seen[id] {
			return endpointSelectionToken{}, &endpointQueryError{code: "invalid_selection_token", message: "selection token contains duplicate endpoint ids"}
		}
		seen[id] = true
	}
	if tok.MatchingCount < 0 {
		return endpointSelectionToken{}, &endpointQueryError{code: "invalid_selection_token", message: "selection token matching_count is invalid"}
	}
	return tok, nil
}

func buildEndpointSelection(mode string, criteria endpointFilterCriteria, snapshot string, matchedIDs []string, count int) (EndpointSelection, error) {
	ids := append([]string(nil), matchedIDs...)
	sort.Strings(ids)
	var tokenIDs []string
	if mode == endpointSelectionModeExplicitIDs {
		tokenIDs = append([]string(nil), ids...)
	}
	criteriaCopy := criteria
	if mode == endpointSelectionModeExplicitIDs {
		criteriaCopy.IDs = append([]string(nil), ids...)
	} else {
		criteriaCopy.IDs = nil
	}
	tok := endpointSelectionToken{
		Version: 1, Mode: mode, Criteria: criteriaCopy, SnapshotVersion: snapshot,
		MatchingCount: count, EndpointIDs: tokenIDs,
	}
	raw, err := endpointSelectionTokenEncode(tok)
	if err != nil {
		return EndpointSelection{}, err
	}
	sel := EndpointSelection{
		Mode: mode, Criteria: criteriaCopy, SnapshotVersion: snapshot, MatchingCount: count,
		QueryToken: raw, ReviewOnly: true, ExecutionAuthorization: false, Notice: endpointSelectionNotice,
	}
	if mode == endpointSelectionModeExplicitIDs {
		sel.EndpointIDs = append([]string(nil), ids...)
	}
	return sel, nil
}

func (s *Server) handleEndpointsList(w http.ResponseWriter, r *http.Request) {
	now := s.opts.Now()
	criteria, page, size, err := parseEndpointQuery(r, now)
	if err != nil {
		eq := &endpointQueryError{}
		if errors.As(err, &eq) {
			writeError(w, http.StatusBadRequest, eq.code, eq.message)
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_filter", err.Error())
		return
	}
	records, err := s.canonicalEndpointRecords(r.Context())
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	records, err = s.filterEndpointRecordsByGroups(r.Context(), records, criteria, false)
	if err != nil {
		var eq *endpointQueryError
		if errors.As(err, &eq) {
			writeError(w, http.StatusBadRequest, eq.code, eq.message)
			return
		}
		s.writeDatasetError(w, err)
		return
	}
	matcher := newEndpointFilterMatcher(criteria)
	if len(criteria.IDs) > 0 {
		allIDs := map[string]bool{}
		for i := range records {
			allIDs[records[i].ID] = true
		}
		var unknown []string
		for _, id := range criteria.IDs {
			if !allIDs[id] {
				unknown = append(unknown, id)
			}
		}
		if len(unknown) > 0 {
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":       "some endpoint ids do not match a canonical endpoint record",
				"code":        "unknown_endpoint_id",
				"unknown_ids": unknown,
				"invalid_ids": []string{},
			})
			return
		}
	}
	matched := make([]EndpointRecord, 0, len(records))
	for i := range records {
		if matcher.matches(&records[i]) {
			matched = append(matched, records[i])
		}
	}
	sortEndpointRecords(matched, criteria.Sort)
	counts := endpointFacetCounts(matched)
	snapshot := endpointSnapshotVersion(matched)
	mode := endpointSelectionModeAllMatching
	var matchedIDs []string
	if len(criteria.IDs) > 0 {
		mode = endpointSelectionModeExplicitIDs
		matchedIDs = make([]string, 0, len(matched))
		for i := range matched {
			matchedIDs = append(matchedIDs, matched[i].ID)
		}
	}
	if mode == endpointSelectionModeExplicitIDs && len(matchedIDs) == 0 {
		matchedIDs = []string{}
	}
	selection, err := buildEndpointSelection(mode, criteria, snapshot, matchedIDs, len(matched))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "endpoint_selection_error", err.Error())
		return
	}
	total := len(matched)
	pages := (total + size - 1) / size
	if pages == 0 {
		pages = 1
	}
	if page > pages {
		page = pages
	}
	start := (page - 1) * size
	end := start + size
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}
	pageItems := append([]EndpointRecord{}, matched[start:end]...)
	if pageItems == nil {
		pageItems = []EndpointRecord{}
	}
	writeJSON(w, http.StatusOK, EndpointListResponse{
		Items: pageItems, Total: total, Page: page, PageSize: size, Pages: pages,
		Counts: counts, SnapshotVersion: snapshot, Selection: selection, Criteria: criteria,
		GeneratedAt: now.UTC().Format(time.RFC3339),
	})
}

func (s *Server) endpointHistory(ctx context.Context, rec EndpointRecord) ([]endpointHistoryEntry, error) {
	if s.store == nil || s.store.ReadDB() == nil {
		return []endpointHistoryEntry{}, nil
	}
	var rows *sql.Rows
	var err error
	base := `SELECT id, host, finished_at, COALESCE(json_extract(record,'$.mode'),''),
		COALESCE(json_extract(record,'$.tool_version'),''), COALESCE(json_extract(record,'$.finding_count'),0),
		COALESCE(json_extract(record,'$.actionable'),0), COALESCE(json_extract(record,'$.kev_count'),0)
		FROM runs WHERE COALESCE(json_extract(record,'$.mode'),'') <> 'update_refresh'`
	if rec.AgentID != "" && (rec.Type == endpointTypeAgent || rec.Type == endpointTypeOrphanedAgent ||
		rec.Type == endpointTypeConflict || rec.Type == endpointTypeUpdateOnly) {
		rows, err = s.store.ReadDB().QueryContext(ctx, base+` AND
			COALESCE(json_extract(record,'$.agent_id'),'') <> '' AND
			lower(CAST(json_extract(record,'$.agent_id') AS TEXT)) = lower(?)
			ORDER BY finished_at DESC, id DESC LIMIT 100`, rec.AgentID)
	} else {
		rows, err = s.store.ReadDB().QueryContext(ctx, base+` AND
			COALESCE(json_extract(record,'$.agent_id'),'') = '' AND lower(host) = lower(?)
			ORDER BY finished_at DESC, id DESC LIMIT 100`, rec.Host)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []endpointHistoryEntry{}
	for rows.Next() {
		var e endpointHistoryEntry
		var finished string
		if err := rows.Scan(&e.ReportID, &e.Host, &finished, &e.Mode, &e.ToolVersion, &e.Findings, &e.Actionable, &e.KEVCount); err != nil {
			return nil, err
		}
		if t, perr := time.Parse(time.RFC3339, finished); perr == nil {
			e.FinishedAt = t.UTC()
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Server) handleEndpointDetail(w http.ResponseWriter, r *http.Request) {
	identifier := strings.TrimSpace(r.PathValue("id"))
	if identifier == "" {
		writeError(w, http.StatusBadRequest, "invalid_endpoint_identifier", "endpoint id is required")
		return
	}
	if !endpointValidID(identifier) {
		writeError(w, http.StatusBadRequest, "invalid_endpoint_identifier", "endpoint id or hostname is not a valid identifier")
		return
	}
	records, err := s.canonicalEndpointRecords(r.Context())
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	byID := map[string]EndpointRecord{}
	for _, rec := range records {
		byID[rec.ID] = rec
	}
	rec, ok := byID[identifier]
	if !ok {
		// Legacy host route mapping only when exactly one canonical record owns
		// the hostname. Duplicate names return a conflict instead of guessing.
		var matches []EndpointRecord
		for _, candidate := range records {
			if strings.EqualFold(candidate.Host, identifier) {
				matches = append(matches, candidate)
			}
		}
		switch len(matches) {
		case 0:
			writeError(w, http.StatusNotFound, "endpoint_not_found", "no canonical endpoint matches that id or unambiguous hostname")
			return
		case 1:
			rec = matches[0]
		default:
			ids := make([]string, 0, len(matches))
			for _, m := range matches {
				ids = append(ids, m.ID)
			}
			sort.Strings(ids)
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":         "hostname maps to multiple endpoints; use a canonical endpoint id",
				"code":          "ambiguous_endpoint_host",
				"candidate_ids": ids,
			})
			return
		}
	}
	history, err := s.endpointHistory(r.Context(), rec)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "endpoint_history_error", err.Error())
		return
	}
	if history == nil {
		history = []endpointHistoryEntry{}
	}
	writeJSON(w, http.StatusOK, EndpointDetailResponse{EndpointRecord: rec, Endpoint: rec, History: history})
}

func (s *Server) handleEndpointSelectionResolve(w http.ResponseWriter, r *http.Request) {
	var req endpointSelectionRequest
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_selection_request", "selection request body is too large or unreadable")
		return
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_selection_request", "request body must be JSON")
		return
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_selection_request", "request body is not valid JSON")
		return
	}
	now := s.opts.Now()
	var criteria endpointFilterCriteria
	mode := endpointSelectionModeAllMatching
	expectedSnapshot := strings.TrimSpace(req.SnapshotVersion)
	var expectedCount *int
	var tokenIDs []string
	if strings.TrimSpace(req.QueryToken) != "" {
		if req.Criteria != nil || len(req.IDs) > 0 {
			writeError(w, http.StatusBadRequest, "invalid_selection_request", "query_token cannot be combined with criteria or ids")
			return
		}
		tok, terr := endpointSelectionTokenDecode(req.QueryToken)
		if terr != nil {
			eq := &endpointQueryError{}
			if errors.As(terr, &eq) {
				writeError(w, http.StatusBadRequest, eq.code, eq.message)
				return
			}
			writeError(w, http.StatusBadRequest, "invalid_selection_token", terr.Error())
			return
		}
		if expectedSnapshot != "" && tok.SnapshotVersion != "" && expectedSnapshot != tok.SnapshotVersion {
			writeError(w, http.StatusBadRequest, "invalid_selection_request", "snapshot_version conflicts with query_token")
			return
		}
		if expectedSnapshot == "" {
			expectedSnapshot = tok.SnapshotVersion
		}
		count := tok.MatchingCount
		expectedCount = &count
		mode = tok.Mode
		criteria = tok.Criteria
		tokenIDs = append([]string(nil), tok.EndpointIDs...)
	} else {
		if req.Criteria != nil {
			criteria = *req.Criteria
		}
		if len(req.IDs) > 0 {
			criteria.IDs = append([]string(nil), req.IDs...)
		}
		if err := criteria.normalizeAndValidate(now); err != nil {
			eq := &endpointQueryError{}
			if errors.As(err, &eq) {
				writeError(w, http.StatusBadRequest, eq.code, eq.message)
				return
			}
			writeError(w, http.StatusBadRequest, "invalid_filter", err.Error())
			return
		}
		if len(criteria.IDs) > 0 {
			mode = endpointSelectionModeExplicitIDs
		}
		expectedCount = req.ExpectedCount
	}
	if mode == endpointSelectionModeExplicitIDs && len(criteria.IDs) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_selection_request", "explicit selection requires at least one endpoint id")
		return
	}
	records, err := s.canonicalEndpointRecords(r.Context())
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	if len(criteria.Groups) > 0 || len(criteria.ExcludeGroups) > 0 || (criteria.Group != "" && criteria.Group != "all") {
		resolved, gerr := s.resolveEndpointGroups(r.Context(), records, func() []string {
			inc, _ := endpointFilterGroupIDs(criteria)
			return inc
		}(), criteria.ExcludeGroups, false, true)
		if gerr != nil {
			var eq *endpointQueryError
			if errors.As(gerr, &eq) {
				writeError(w, http.StatusBadRequest, eq.code, eq.message)
				return
			}
			s.writeDatasetError(w, gerr)
			return
		}
		allowed := make([]EndpointRecord, 0, len(records))
		for i := range records {
			if resolved.AllowedIDs[strings.ToLower(records[i].ID)] {
				allowed = append(allowed, records[i])
			}
		}
		records = allowed
	}
	matcher := newEndpointFilterMatcher(criteria)
	recordByID := map[string]EndpointRecord{}
	for i := range records {
		recordByID[records[i].ID] = records[i]
	}
	matched := make([]EndpointRecord, 0)
	missingSet := map[string]bool{}
	if mode == endpointSelectionModeExplicitIDs {
		for _, id := range criteria.IDs {
			rec, found := recordByID[id]
			if !found {
				missingSet[id] = true
				continue
			}
			// Other filters still apply to explicit ids; an endpoint that no
			// longer matches is a drift, not silently included or labelled absent.
			criteriaWithoutIDs := criteria
			criteriaWithoutIDs.IDs = nil
			withoutIDs := newEndpointFilterMatcher(criteriaWithoutIDs)
			if withoutIDs.matches(&rec) {
				matched = append(matched, rec)
			}
		}
		for _, id := range tokenIDs {
			if _, found := recordByID[id]; !found {
				missingSet[id] = true
			}
		}
	} else {
		for i := range records {
			if matcher.matches(&records[i]) {
				matched = append(matched, records[i])
			}
		}
	}
	matchedIDs := make([]string, 0, len(matched))
	for i := range matched {
		matchedIDs = append(matchedIDs, matched[i].ID)
	}
	sort.Strings(matchedIDs)
	sortEndpointRecords(matched, "id")
	currentSnapshot := endpointSnapshotVersion(matched)
	var driftReasons []string
	addReason := func(reason string) {
		for _, existing := range driftReasons {
			if existing == reason {
				return
			}
		}
		driftReasons = append(driftReasons, reason)
	}
	if expectedSnapshot != "" && expectedSnapshot != currentSnapshot {
		addReason("snapshot_changed")
	}
	if expectedCount != nil && *expectedCount != len(matched) {
		addReason("count_changed")
	}
	if req.ExpectedCount != nil && *req.ExpectedCount != len(matched) {
		addReason("count_changed")
	}
	if mode == endpointSelectionModeExplicitIDs && len(missingSet) > 0 {
		addReason("missing_endpoint_ids")
	}
	missingIDs := make([]string, 0, len(missingSet))
	for id := range missingSet {
		missingIDs = append(missingIDs, id)
	}
	sort.Strings(missingIDs)
	// Current review token is minted against the current snapshot; explicit
	// mode narrows to existing matched ids, missing ids stay in the drift report.
	modeForFresh := mode
	currentCriteria := criteria
	if mode == endpointSelectionModeExplicitIDs {
		currentCriteria.IDs = append([]string(nil), matchedIDs...)
		if len(currentCriteria.IDs) == 0 {
			currentCriteria.IDs = append([]string(nil), criteria.IDs...)
		}
	}
	selection, serr := buildEndpointSelection(modeForFresh, currentCriteria, currentSnapshot, matchedIDs, len(matched))
	if serr != nil {
		writeError(w, http.StatusInternalServerError, "endpoint_selection_error", serr.Error())
		return
	}
	writeJSON(w, http.StatusOK, endpointSelectionResolution{
		Selection: selection, RequestedSnapshotVersion: expectedSnapshot,
		CurrentSnapshotVersion: currentSnapshot, Drifted: len(driftReasons) > 0,
		DriftReasons: driftReasons, MatchedCount: len(matched), MatchedEndpointIDs: matchedIDs,
		MissingEndpointIDs: missingIDs, ReviewOnly: true, ExecutionAuthorization: false,
	})
}
