// Package patchmetrics owns the shared, documented patch-management metric
// definitions used by the patch dashboard and (later) shared reports.
//
// Definitions (policy default-required-security-v1):
//   - Required security update: an offered update candidate with severity
//     critical or high AND either a "Security Updates" classification or at
//     least one CVE identifier. Non-security/CVE-less/unknown-severity updates
//     remain visible but are not required by this default policy.
//   - Compliance universe: active enrolled endpoints with fresh_complete update
//     evidence. The denominator includes compliant and non-compliant endpoints;
//     stale/partial/unreachable/unknown/not-assessed endpoints and scan-only,
//     revoked or decommissioned records are shown separately and never silently
//     removed from the coverage picture.
//   - Compliant endpoint: a fresh eligible endpoint with zero required missing
//     updates. Compliance = compliant endpoints / fresh eligible denominator.
//     Pending-approval, approved, held and declined update dispositions all
//     keep a required update as missing until independent verification proves
//     installation; accepted CVE risk exceptions are separate and never change
//     this compliance numerator or denominator.
//   - Endpoints needing updates: distinct fresh eligible endpoints with at
//     least one required applicable missing candidate.
//   - Urgent updates: distinct update identities with at least one affected
//     system where the update is critical, listed in CISA KEV, or has an
//     overdue open remediation deadline for a matching CVE/host. Missing
//     deadlines are reported as unknown, never as on time or overdue.
//   - Needs attention: distinct active/scan-only endpoints (excluding revoked
//     and decommissioned records) with failure, pending reboot, missed patch
//     window, or stale/unavailable inventory evidence. Reasons overlap and are
//     counted per reason plus unique endpoint count and overlap count.
package patchmetrics

import (
	"sort"
	"strings"
	"time"
)

const (
	PolicyKey = "default-required-security-v1"
	ScopeAll  = "all"
)

// Policy is the update-selection rule used by shared patch metrics and
// reports. The default policy is critical/high security-or-CVE work; a named
// patch policy can supply a narrower or broader rule while keeping the same
// endpoint/compliance definitions.
type Policy struct {
	Key                  string   `json:"key"`
	Description          string   `json:"description"`
	Source               string   `json:"source,omitempty"` // default or patch_policy:<id>@revision
	RequiredSeverities   []string `json:"required_severities"`
	RequireSecurityOrCVE bool     `json:"require_security_or_cve"`
	RequireKnownCVE      bool     `json:"require_known_cve,omitempty"`
	KEVOnly              bool     `json:"kev_only,omitempty"`
	Categories           []string `json:"categories,omitempty"`
	Providers            []string `json:"providers,omitempty"`
	Platforms            []string `json:"platforms,omitempty"`
	Vendors              []string `json:"vendors,omitempty"`
	Classifications      []string `json:"classifications,omitempty"`
	ExcludeUpdateIDs     []string `json:"exclude_update_ids,omitempty"`
	ExcludePackages      []string `json:"exclude_packages,omitempty"`
}

var DefaultPolicy = Policy{
	Key: PolicyKey,
	Description: "Required security updates are offered candidates with critical or high severity and either a Security Updates classification or a CVE identifier. " +
		"Pending, approved, held and declined update dispositions all count as missing until verified installed; accepted CVE risk exceptions do not remove required updates. " +
		"Compliance = fresh eligible endpoints with zero required missing updates / all fresh eligible endpoints.",
	Source:               "default",
	RequiredSeverities:   []string{"critical", "high"},
	RequireSecurityOrCVE: true,
}

type Scope struct {
	Type                 string `json:"type"`
	GroupID              string `json:"group_id,omitempty"`
	Label                string `json:"label"`
	GroupFilterSupported bool   `json:"group_filter_supported"`
	Note                 string `json:"note"`
}

func DefaultScope() Scope {
	return Scope{
		Type: ScopeAll, Label: "All endpoints", GroupFilterSupported: true,
		Note: "All canonical endpoints by default; select a persistent or built-in endpoint group to scope metrics to its current members.",
	}
}

type EndpointInput struct {
	ID                 string
	Host               string
	AgentID            string
	Type               string
	Lifecycle          string
	OS                 string
	OSVersion          string
	AssessmentStatus   string
	UpdatesReported    bool
	UpdatesStatus      string
	RebootPendingKnown bool
	RebootPending      bool
	IdentityConflict   bool
	WindowMissed       bool
	PatchFailed        bool
	OSSupport          string // supported | end_of_servicing | unsupported | unknown
	LastSeen           *time.Time
}

type ObservationInput struct {
	EndpointID           string
	Host                 string
	EndpointOS           string
	Provider             string
	Platform             string
	Category             string
	CatalogID            string
	UpdateID             string
	Revision             string
	PackageName          string
	KB                   string
	Vendor               string
	TargetVersion        string
	InstalledVersion     string
	Title                string
	Severity             string
	Classifications      []string
	CVEs                 []string
	State                string
	SourceStatus         string
	Freshness            string
	KEV                  bool
	RiskAccepted         bool
	Deadline             *time.Time
	ObservedAt           time.Time
	EffectiveDisposition string
}

type RecentDeployment struct {
	Asset       string     `json:"asset"`
	Action      string     `json:"action"`
	Target      string     `json:"target,omitempty"`
	State       string     `json:"state"`
	RequestedAt time.Time  `json:"requested_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	ResultNote  string     `json:"result_note,omitempty"`
	WindowEnd   *time.Time `json:"window_end,omitempty"`
}

type EndpointCoverage struct {
	TotalEndpoints           int `json:"total_endpoints"`
	ActiveEnrolledEndpoints  int `json:"active_enrolled_endpoints"`
	EligibleDenominator      int `json:"eligible_denominator"`
	NotAssessed              int `json:"not_assessed"`
	StaleOrPartial           int `json:"stale_or_partial"`
	UnreachableOrUnsupported int `json:"unreachable_or_unsupported"`
	UnknownEvidence          int `json:"unknown_evidence"`
	ExcludedEndpoints        int `json:"excluded_endpoints"`
}

type ComplianceMetrics struct {
	Percent                  *float64         `json:"percent"`
	CompliantEndpoints       int              `json:"compliant_endpoints"`
	NonCompliantEndpoints    int              `json:"non_compliant_endpoints"`
	Denominator              int              `json:"denominator"`
	TotalEndpoints           int              `json:"total_endpoints"`
	CoveragePercent          *float64         `json:"coverage_percent"`
	ActiveCoveragePercent    *float64         `json:"active_coverage_percent"`
	Coverage                 EndpointCoverage `json:"coverage"`
	RequiredUpdatesCount     int              `json:"required_updates_count"`
	RequiredUpdatePairs      int              `json:"required_update_pairs"`
	RequiredByDisposition    map[string]int   `json:"required_by_disposition"`
	RequiredBySeverity       map[string]int   `json:"required_by_severity,omitempty"`
	PendingApprovalRequired  int              `json:"pending_approval_required"`
	PendingApprovalEndpoints int              `json:"pending_approval_endpoints"`
	RiskAcceptedPairs        int              `json:"risk_accepted_pairs,omitempty"`
	RiskAcceptedEndpoints    int              `json:"risk_accepted_endpoints,omitempty"`
}

type UrgentUpdate struct {
	CatalogID             string     `json:"catalog_id"`
	UpdateID              string     `json:"update_id,omitempty"`
	Revision              string     `json:"revision,omitempty"`
	PackageName           string     `json:"package_name,omitempty"`
	KB                    string     `json:"kb,omitempty"`
	Vendor                string     `json:"vendor,omitempty"`
	Provider              string     `json:"provider,omitempty"`
	Platform              string     `json:"platform,omitempty"`
	TargetVersion         string     `json:"target_version,omitempty"`
	Title                 string     `json:"title,omitempty"`
	Severity              string     `json:"severity,omitempty"`
	CVEs                  []string   `json:"cves,omitempty"`
	KEV                   bool       `json:"kev"`
	AffectedEndpoints     int        `json:"affected_endpoints"`
	AffectedEndpointIDs   []string   `json:"affected_endpoint_ids,omitempty"`
	OperatingSystems      []string   `json:"operating_systems,omitempty"`
	Reasons               []string   `json:"reasons"`
	DeadlineStatus        string     `json:"deadline_status"`
	EarliestDeadline      *time.Time `json:"earliest_deadline,omitempty"`
	Overdue               bool       `json:"overdue"`
	ObservedAt            *time.Time `json:"observed_at,omitempty"`
	Freshness             string     `json:"freshness,omitempty"`
	RiskAcceptedEndpoints int        `json:"risk_accepted_endpoints,omitempty"`
	SourceStatuses        []string   `json:"source_statuses,omitempty"`
}

type AttentionItem struct {
	EndpointID       string     `json:"endpoint_id"`
	Host             string     `json:"host"`
	OS               string     `json:"os,omitempty"`
	OSVersion        string     `json:"os_version,omitempty"`
	OSSupport        string     `json:"os_support,omitempty"`
	Lifecycle        string     `json:"lifecycle,omitempty"`
	UpdatesStatus    string     `json:"updates_status,omitempty"`
	AssessmentStatus string     `json:"assessment_status,omitempty"`
	Reasons          []string   `json:"reasons"`
	ObservedAt       *time.Time `json:"observed_at,omitempty"`
	LastSeen         *time.Time `json:"last_seen,omitempty"`
}

type AttentionSummary struct {
	UniqueEndpoints        int             `json:"unique_endpoints"`
	ByReason               map[string]int  `json:"by_reason"`
	OverlappingEndpoints   int             `json:"overlapping_endpoints"`
	TotalReasonAssignments int             `json:"total_reason_assignments"`
	Items                  []AttentionItem `json:"items"`
}

type Action struct {
	Priority          int    `json:"priority"`
	ID                string `json:"id"`
	Title             string `json:"title"`
	Reason            string `json:"reason"`
	AffectedEndpoints int    `json:"affected_endpoints"`
	Count             int    `json:"count"`
	Href              string `json:"href"`
}

type FreshnessSummary struct {
	FreshEndpoints       int        `json:"fresh_endpoints"`
	StaleOrPartial       int        `json:"stale_or_partial"`
	Unreachable          int        `json:"unreachable_or_unsupported"`
	UnknownOrNotAssessed int        `json:"unknown_or_not_assessed"`
	ExcludedEndpoints    int        `json:"excluded_endpoints"`
	LatestUpdateObserved *time.Time `json:"latest_update_observed,omitempty"`
}

type Snapshot struct {
	GeneratedAt                  time.Time          `json:"generated_at"`
	Scope                        Scope              `json:"scope"`
	Policy                       Policy             `json:"policy"`
	Compliance                   ComplianceMetrics  `json:"compliance"`
	EndpointsNeedingUpdates      int                `json:"endpoints_needing_updates"`
	UrgentUpdates                int                `json:"urgent_updates"`
	UrgentUnknownDeadlineUpdates int                `json:"urgent_unknown_deadline_updates"`
	UrgentAffectedEndpoints      int                `json:"urgent_affected_endpoints"`
	UrgentDetails                []UrgentUpdate     `json:"urgent_details"`
	NeedsAttention               AttentionSummary   `json:"needs_attention"`
	RequiredUpdatesCount         int                `json:"required_updates_count"`
	PendingApprovalRequired      int                `json:"pending_approval_required"`
	PendingApprovalEndpoints     int                `json:"pending_approval_endpoints"`
	Freshness                    FreshnessSummary   `json:"freshness"`
	RecentDeployments            []RecentDeployment `json:"recent_deployments"`
	Actions                      []Action           `json:"actions"`
	OnboardingRequired           bool               `json:"onboarding_required"`
}

func RequiredCandidate(severity string, classifications, cves []string) bool {
	return RequiredCandidateForPolicy(DefaultPolicy, ObservationInput{Severity: severity, Classifications: classifications, CVEs: cves})
}

// MatchesCandidate reports whether one observed offered candidate falls inside
// the policy's required update scope. Endpoint eligibility and source
// freshness are checked separately by Compute called with this policy.
func RequiredCandidateForPolicy(policy Policy, obs ObservationInput) bool {
	return normalizePolicy(policy).matchesCandidate(obs)
}

func (p Policy) IsDefault() bool {
	return p.Key == PolicyKey && (p.Source == "" || p.Source == "default") &&
		len(p.Categories) == 0 && len(p.Providers) == 0 && len(p.Platforms) == 0 &&
		len(p.Vendors) == 0 && len(p.Classifications) == 0 && len(p.ExcludeUpdateIDs) == 0 &&
		len(p.ExcludePackages) == 0 && !p.RequireKnownCVE && !p.KEVOnly
}

func containsFold(list []string, want string) bool {
	want = strings.ToLower(strings.TrimSpace(want))
	if want == "" {
		return false
	}
	for _, raw := range list {
		if strings.ToLower(strings.TrimSpace(raw)) == want {
			return true
		}
	}
	return false
}

func containsSubstringFold(list []string, want string) bool {
	want = strings.ToLower(strings.TrimSpace(want))
	if want == "" {
		return false
	}
	for _, raw := range list {
		if strings.Contains(strings.ToLower(strings.TrimSpace(raw)), want) {
			return true
		}
	}
	return false
}

func ObservationCategory(provider string) string {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "windows_app", "edge_enterprise", "winapps", "application", "winget":
		return "app"
	default:
		return "os"
	}
}

func normalizePolicy(p Policy) Policy {
	p.Key = strings.TrimSpace(p.Key)
	if p.Key == "" {
		p.Key = PolicyKey
	}
	if strings.TrimSpace(p.Source) == "" && p.Key == PolicyKey {
		p.Source = "default"
	}
	p.RequiredSeverities = append([]string(nil), p.RequiredSeverities...)
	p.Categories = append([]string(nil), p.Categories...)
	p.Providers = append([]string(nil), p.Providers...)
	p.Platforms = append([]string(nil), p.Platforms...)
	p.Vendors = append([]string(nil), p.Vendors...)
	p.Classifications = append([]string(nil), p.Classifications...)
	p.ExcludeUpdateIDs = append([]string(nil), p.ExcludeUpdateIDs...)
	p.ExcludePackages = append([]string(nil), p.ExcludePackages...)
	return p
}

func (p Policy) matchesCandidate(obs ObservationInput) bool {
	sev := strings.ToLower(strings.TrimSpace(obs.Severity))
	if len(p.RequiredSeverities) > 0 && !containsFold(p.RequiredSeverities, sev) {
		return false
	}
	if p.RequireSecurityOrCVE {
		hasSecurity := containsSubstringFold(obs.Classifications, "security")
		hasCVE := false
		for _, cve := range obs.CVEs {
			if strings.TrimSpace(cve) != "" {
				hasCVE = true
				break
			}
		}
		if !hasSecurity && !hasCVE {
			return false
		}
	}
	if p.RequireKnownCVE {
		hasCVE := false
		for _, cve := range obs.CVEs {
			if strings.TrimSpace(cve) != "" {
				hasCVE = true
				break
			}
		}
		if !hasCVE {
			return false
		}
	}
	if p.KEVOnly && !obs.KEV {
		return false
	}
	category := strings.ToLower(strings.TrimSpace(obs.Category))
	if category == "" {
		category = ObservationCategory(obs.Provider)
	}
	if len(p.Categories) > 0 && !containsFold(p.Categories, category) {
		return false
	}
	if len(p.Providers) > 0 && !containsFold(p.Providers, obs.Provider) {
		return false
	}
	if len(p.Platforms) > 0 && !containsFold(p.Platforms, obs.Platform) {
		return false
	}
	if len(p.Vendors) > 0 && !containsSubstringFold(p.Vendors, obs.Vendor) {
		return false
	}
	if len(p.Classifications) > 0 && !containsSubstringFold(p.Classifications, strings.Join(obs.Classifications, " ")) {
		return false
	}
	for _, ex := range p.ExcludeUpdateIDs {
		if strings.EqualFold(strings.TrimSpace(ex), strings.TrimSpace(obs.UpdateID)) {
			return false
		}
	}
	for _, ex := range p.ExcludePackages {
		if strings.EqualFold(strings.TrimSpace(ex), strings.TrimSpace(obs.PackageName)) {
			return false
		}
	}
	return true
}

func Percent(num, den int) *float64 {
	if den <= 0 {
		return nil
	}
	v := (float64(num) / float64(den)) * 100
	// Two decimal places is enough for a metric; callers never display more.
	v = float64(int64(v*100+0.5)) / 100
	return &v
}

// EndpointAttentionReasons returns the overlapping attention reasons for one
// endpoint. Revoked, decommissioned and identity-conflicted records are
// excluded from the attention population; scan-only assets can still need
// attention.
func EndpointAttentionReasons(ep EndpointInput) []string {
	if ep.IdentityConflict || ep.Lifecycle == "revoked" || ep.Lifecycle == "decommissioned" {
		return nil
	}
	var reasons []string
	failure := ep.PatchFailed || ep.AssessmentStatus == "incomplete" || ep.AssessmentStatus == "unknown" ||
		(ep.UpdatesReported && (ep.UpdatesStatus == "unreachable" || ep.UpdatesStatus == "unsupported"))
	if failure {
		reasons = append(reasons, "failure")
	}
	if ep.RebootPendingKnown && ep.RebootPending {
		reasons = append(reasons, "pending_reboot")
	}
	if ep.WindowMissed {
		reasons = append(reasons, "missed_window")
	}
	stale := !ep.UpdatesReported || ep.UpdatesStatus == "" || ep.UpdatesStatus == "unknown" ||
		ep.UpdatesStatus == "stale" || ep.UpdatesStatus == "partial" ||
		ep.UpdatesStatus == "unreachable" || ep.UpdatesStatus == "unsupported"
	switch ep.AssessmentStatus {
	case "stale", "unknown", "incomplete":
		stale = true
	}
	if stale {
		reasons = append(reasons, "stale_inventory")
	}
	return reasons
}

// EndpointCoverageStatus classifies one canonical endpoint for the coverage
// denominator. It is shared by the dashboard metrics and report rows so both
// use the same mutually-exclusive population definitions.
func EndpointCoverageStatus(ep EndpointInput) string {
	activeEnrolled := ep.Lifecycle == "active" && ep.AgentID != "" && ep.Type == "agent" && !ep.IdentityConflict
	if !activeEnrolled {
		return "excluded"
	}
	if ep.UpdatesReported && ep.UpdatesStatus == "fresh_complete" {
		return "eligible"
	}
	switch {
	case ep.UpdatesReported && (ep.UpdatesStatus == "stale" || ep.UpdatesStatus == "partial"):
		return "stale_or_partial"
	case ep.UpdatesReported && (ep.UpdatesStatus == "unreachable" || ep.UpdatesStatus == "unsupported"):
		return "unreachable_or_unsupported"
	case ep.AssessmentStatus == "unassessed" && !ep.UpdatesReported:
		return "not_assessed"
	default:
		return "unknown_evidence"
	}
}

// Compute calculates the shared patch metrics from canonical endpoints,
// detailed update observations and recent deployments using the default
// critical/high security policy.
func Compute(now time.Time, endpoints []EndpointInput, observations []ObservationInput, recent []RecentDeployment) Snapshot {
	return ComputeWithPolicy(now, DefaultPolicy, endpoints, observations, recent)
}

// ComputeWithPolicy calculates the shared patch metrics using an explicit
// update-selection policy. The endpoint identity, coverage, attention and
// deployment definitions stay identical across policies.
func ComputeWithPolicy(now time.Time, inputPolicy Policy, endpoints []EndpointInput, observations []ObservationInput, recent []RecentDeployment) Snapshot {
	now = now.UTC()
	policy := normalizePolicy(inputPolicy)
	s := Snapshot{
		GeneratedAt: now, Scope: DefaultScope(), Policy: policy,
		UrgentDetails: []UrgentUpdate{}, RecentDeployments: append([]RecentDeployment{}, recent...),
		NeedsAttention: AttentionSummary{ByReason: map[string]int{}, Items: []AttentionItem{}},
	}
	s.Compliance.RequiredByDisposition = map[string]int{}
	s.Compliance.RequiredBySeverity = map[string]int{}
	epByID := map[string]EndpointInput{}
	for _, ep := range endpoints {
		epByID[ep.ID] = ep
	}
	eligible := map[string]bool{}
	nonCompliant := map[string]bool{}
	coverage := EndpointCoverage{TotalEndpoints: len(endpoints)}
	var latestObserved *time.Time
	// Coverage classification is mutually exclusive for active enrolled endpoints.
	for _, ep := range endpoints {
		status := EndpointCoverageStatus(ep)
		if status == "excluded" {
			coverage.ExcludedEndpoints++
			continue
		}
		coverage.ActiveEnrolledEndpoints++
		switch status {
		case "eligible":
			coverage.EligibleDenominator++
			eligible[ep.ID] = true
		case "stale_or_partial":
			coverage.StaleOrPartial++
		case "unreachable_or_unsupported":
			coverage.UnreachableOrUnsupported++
		case "not_assessed":
			coverage.NotAssessed++
		default:
			coverage.UnknownEvidence++
		}
	}
	// Required observations, deduped by endpoint + catalog identity per policy.
	requiredPairs := map[string]map[string]ObservationInput{}
	urgentGroups := map[string]*UrgentUpdate{}
	urgentEndpoints := map[string]bool{}
	deadlineByCatalog := map[string]map[string]time.Time{}
	kevByCatalog := map[string]bool{}
	cvesByCatalog := map[string]map[string]bool{}
	affectedByCatalog := map[string]map[string]bool{}
	affectedOSByCatalog := map[string]map[string]bool{}
	riskByCatalog := map[string]map[string]bool{}
	statusByCatalog := map[string]map[string]bool{}
	freshnessByCatalog := map[string]map[string]bool{}
	observedByCatalog := map[string]time.Time{}
	observedByEndpoint := map[string]time.Time{}
	customPolicy := !policy.IsDefault()
	for _, obs := range observations {
		if !obs.ObservedAt.IsZero() {
			t := obs.ObservedAt.UTC()
			if latestObserved == nil || t.After(*latestObserved) {
				tcopy := t
				latestObserved = &tcopy
			}
			if obs.EndpointID != "" {
				if prev, ok := observedByEndpoint[obs.EndpointID]; !ok || t.After(prev) {
					observedByEndpoint[obs.EndpointID] = t
				}
			}
		}
		if obs.State == "offered" && eligible[obs.EndpointID] && obs.SourceStatus == "fresh_complete" &&
			policy.matchesCandidate(obs) {
			if requiredPairs[obs.EndpointID] == nil {
				requiredPairs[obs.EndpointID] = map[string]ObservationInput{}
			}
			requiredPairs[obs.EndpointID][obs.CatalogID] = obs
		}
		if obs.State != "offered" || obs.CatalogID == "" {
			continue
		}
		if customPolicy && !policy.matchesCandidate(obs) {
			continue
		}
		// Urgent groups use offered observations from canonical endpoints
		// (active, scan-only or unknown records) because an affected system
		// remains affected even when its evidence freshness is stale.
		if obs.EndpointID != "" {
			if _, ok := epByID[obs.EndpointID]; !ok && obs.Host == "" {
				continue
			}
		}
		u := urgentGroups[obs.CatalogID]
		if u == nil {
			u = &UrgentUpdate{
				CatalogID: obs.CatalogID, UpdateID: obs.UpdateID, Revision: obs.Revision,
				PackageName: obs.PackageName, KB: obs.KB, Vendor: obs.Vendor,
				Provider: obs.Provider, Platform: obs.Platform,
				TargetVersion: obs.TargetVersion, Title: obs.Title, Severity: obs.Severity,
				CVEs: append([]string(nil), obs.CVEs...),
			}
			urgentGroups[obs.CatalogID] = u
		}
		if obs.Title != "" && u.Title == "" {
			u.Title = obs.Title
		}
		if obs.Severity != "" {
			u.Severity = obs.Severity
		}
		if obs.Revision != "" && u.Revision == "" {
			u.Revision = obs.Revision
		}
		if obs.Vendor != "" && u.Vendor == "" {
			u.Vendor = obs.Vendor
		}
		if obs.Provider != "" && u.Provider == "" {
			u.Provider = obs.Provider
		}
		if obs.Platform != "" && u.Platform == "" {
			u.Platform = obs.Platform
		}
		if obs.KB != "" && u.KB == "" {
			u.KB = obs.KB
		}
		if obs.KEV {
			u.KEV = true
			kevByCatalog[obs.CatalogID] = true
		}
		for _, cve := range obs.CVEs {
			if cve == "" {
				continue
			}
			if cvesByCatalog[obs.CatalogID] == nil {
				cvesByCatalog[obs.CatalogID] = map[string]bool{}
			}
			cvesByCatalog[obs.CatalogID][cve] = true
		}
		key := obs.EndpointID
		if key == "" {
			key = strings.ToLower(obs.Host)
		}
		if key != "" {
			if affectedByCatalog[obs.CatalogID] == nil {
				affectedByCatalog[obs.CatalogID] = map[string]bool{}
			}
			affectedByCatalog[obs.CatalogID][key] = true
			if obs.RiskAccepted {
				if riskByCatalog[obs.CatalogID] == nil {
					riskByCatalog[obs.CatalogID] = map[string]bool{}
				}
				riskByCatalog[obs.CatalogID][key] = true
			}
			osLabel := strings.TrimSpace(obs.EndpointOS)
			if osLabel == "" {
				if rec, ok := epByID[obs.EndpointID]; ok {
					osLabel = strings.TrimSpace(rec.OS + " " + rec.OSVersion)
				}
			}
			if osLabel != "" {
				if affectedOSByCatalog[obs.CatalogID] == nil {
					affectedOSByCatalog[obs.CatalogID] = map[string]bool{}
				}
				affectedOSByCatalog[obs.CatalogID][osLabel] = true
			}
		}
		if obs.ObservedAt.IsZero() == false {
			t := obs.ObservedAt.UTC()
			if prev, ok := observedByCatalog[obs.CatalogID]; !ok || t.After(prev) {
				observedByCatalog[obs.CatalogID] = t
			}
		}
		if obs.SourceStatus != "" {
			if statusByCatalog[obs.CatalogID] == nil {
				statusByCatalog[obs.CatalogID] = map[string]bool{}
			}
			statusByCatalog[obs.CatalogID][obs.SourceStatus] = true
		}
		if obs.Freshness != "" {
			if freshnessByCatalog[obs.CatalogID] == nil {
				freshnessByCatalog[obs.CatalogID] = map[string]bool{}
			}
			freshnessByCatalog[obs.CatalogID][obs.Freshness] = true
		}
		if obs.Deadline != nil {
			dl := obs.Deadline.UTC()
			if u.EarliestDeadline == nil || dl.Before(*u.EarliestDeadline) {
				u.EarliestDeadline = &dl
			}
			if deadlineByCatalog[obs.CatalogID] == nil {
				deadlineByCatalog[obs.CatalogID] = map[string]time.Time{}
			}
			deadlineByCatalog[obs.CatalogID][obs.EndpointID] = dl
		}
	}
	// Finalize compliance per eligible endpoint.
	requiredCatalogSet := map[string]bool{}
	pendingEndpoints := map[string]bool{}
	riskAcceptedEndpoints := map[string]bool{}
	for epID := range eligible {
		pairs := requiredPairs[epID]
		if len(pairs) == 0 {
			continue
		}
		nonCompliant[epID] = true
		for catalogID, obs := range pairs {
			requiredCatalogSet[catalogID] = true
			disp := strings.ToLower(strings.TrimSpace(obs.EffectiveDisposition))
			if disp == "" {
				disp = "pending"
			}
			s.Compliance.RequiredByDisposition[disp]++
			s.Compliance.RequiredUpdatePairs++
			sev := strings.ToLower(strings.TrimSpace(obs.Severity))
			if sev == "" {
				sev = "unknown"
			}
			s.Compliance.RequiredBySeverity[sev]++
			if obs.RiskAccepted {
				s.Compliance.RiskAcceptedPairs++
				riskAcceptedEndpoints[epID] = true
			}
			if disp == "pending" {
				s.Compliance.PendingApprovalRequired++
				pendingEndpoints[epID] = true
			}
		}
	}
	s.Compliance.RiskAcceptedEndpoints = len(riskAcceptedEndpoints)
	s.Compliance.RequiredUpdatesCount = len(requiredCatalogSet)
	s.Compliance.PendingApprovalEndpoints = len(pendingEndpoints)
	s.Compliance.Denominator = len(eligible)
	s.Compliance.NonCompliantEndpoints = len(nonCompliant)
	s.Compliance.CompliantEndpoints = len(eligible) - len(nonCompliant)
	s.Compliance.TotalEndpoints = len(endpoints)
	s.Compliance.Percent = Percent(s.Compliance.CompliantEndpoints, s.Compliance.Denominator)
	s.Compliance.Coverage = coverage
	s.Compliance.CoveragePercent = Percent(coverage.EligibleDenominator, coverage.TotalEndpoints)
	s.Compliance.ActiveCoveragePercent = Percent(coverage.EligibleDenominator, coverage.ActiveEnrolledEndpoints)
	s.EndpointsNeedingUpdates = len(nonCompliant)
	s.RequiredUpdatesCount = len(requiredCatalogSet)
	s.PendingApprovalRequired = s.Compliance.PendingApprovalRequired
	s.PendingApprovalEndpoints = s.Compliance.PendingApprovalEndpoints

	// Urgent updates: critical, KEV or overdue affected system; report unknown
	// deadlines explicitly instead of guessing.
	overdueCatalog := map[string]bool{}
	for catalogID, u := range urgentGroups {
		reasons := []string{}
		critical := strings.EqualFold(strings.TrimSpace(u.Severity), "critical")
		if critical {
			reasons = append(reasons, "critical")
		}
		if u.KEV {
			reasons = append(reasons, "kev")
		}
		anyOverdue := false
		for _, dl := range deadlineByCatalog[catalogID] {
			if now.After(dl) {
				anyOverdue = true
				break
			}
		}
		if anyOverdue {
			reasons = append(reasons, "overdue")
			overdueCatalog[catalogID] = true
		}
		if len(reasons) == 0 {
			continue
		}
		u.Reasons = reasons
		u.Overdue = anyOverdue
		switch {
		case anyOverdue:
			u.DeadlineStatus = "overdue"
		case len(deadlineByCatalog[catalogID]) > 0:
			u.DeadlineStatus = "on_track"
		default:
			u.DeadlineStatus = "unknown"
		}
		u.AffectedEndpoints = countAffectedEndpoints(observations, catalogID)
		if customPolicy {
			// For a policy-scoped report count only endpoints whose offered
			// observation satisfies that policy.
			u.AffectedEndpoints = len(affectedByCatalog[catalogID])
			// Restrict CVEs to matching candidates too.
			cvesPolicy := map[string]bool{}
			for _, obs := range observations {
				if obs.CatalogID != catalogID || obs.State != "offered" || !policy.matchesCandidate(obs) {
					continue
				}
				for _, cve := range obs.CVEs {
					if cve != "" {
						cvesPolicy[cve] = true
					}
				}
			}
			cvesByCatalog[catalogID] = cvesPolicy
		}
		if u.AffectedEndpoints == 0 {
			u.AffectedEndpoints = 1
		}
		for id := range affectedByCatalog[catalogID] {
			u.AffectedEndpointIDs = append(u.AffectedEndpointIDs, id)
		}
		sort.Strings(u.AffectedEndpointIDs)
		for osLabel := range affectedOSByCatalog[catalogID] {
			u.OperatingSystems = append(u.OperatingSystems, osLabel)
		}
		sort.Strings(u.OperatingSystems)
		for status := range statusByCatalog[catalogID] {
			u.SourceStatuses = append(u.SourceStatuses, status)
		}
		sort.Strings(u.SourceStatuses)
		u.RiskAcceptedEndpoints = len(riskByCatalog[catalogID])
		if t, ok := observedByCatalog[catalogID]; ok && !t.IsZero() {
			tt := t.UTC()
			u.ObservedAt = &tt
		}
		if set := freshnessByCatalog[catalogID]; len(set) == 1 {
			for f := range set {
				u.Freshness = f
			}
		} else if len(set) > 1 {
			u.Freshness = "mixed"
		}
		urgentEndpoints[strings.ToLower(u.CatalogID)] = true
		var cves []string
		for cve := range cvesByCatalog[catalogID] {
			cves = append(cves, cve)
		}
		sort.Strings(cves)
		if len(cves) > 0 {
			u.CVEs = cves
		}
		s.UrgentDetails = append(s.UrgentDetails, *u)
	}
	_ = kevByCatalog
	sort.SliceStable(s.UrgentDetails, func(i, j int) bool {
		a, b := s.UrgentDetails[i], s.UrgentDetails[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		ac := strings.EqualFold(a.Severity, "critical")
		bc := strings.EqualFold(b.Severity, "critical")
		if ac != bc {
			return ac
		}
		if a.Overdue != b.Overdue {
			return a.Overdue
		}
		if a.AffectedEndpoints != b.AffectedEndpoints {
			return a.AffectedEndpoints > b.AffectedEndpoints
		}
		if a.Title != b.Title {
			return a.Title < b.Title
		}
		return a.CatalogID < b.CatalogID
	})
	s.UrgentUpdates = len(s.UrgentDetails)
	for _, u := range s.UrgentDetails {
		if u.DeadlineStatus == "unknown" {
			s.UrgentUnknownDeadlineUpdates++
		}
	}
	// Affected endpoint union for urgent updates.
	urgentEndpointSet := map[string]bool{}
	for _, obs := range observations {
		if obs.State != "offered" {
			continue
		}
		if _, urgent := urgentGroups[obs.CatalogID]; !urgent {
			continue
		}
		found := false
		for _, u := range s.UrgentDetails {
			if u.CatalogID == obs.CatalogID {
				found = true
				break
			}
		}
		if found {
			key := obs.EndpointID
			if key == "" {
				key = strings.ToLower(obs.Host)
			}
			if key != "" {
				urgentEndpointSet[key] = true
			}
		}
	}
	s.UrgentAffectedEndpoints = len(urgentEndpointSet)

	// Needs-attention unique endpoint count with overlap explanation.
	attentionSet := map[string]bool{}
	for _, ep := range endpoints {
		reasons := EndpointAttentionReasons(ep)
		if len(reasons) == 0 {
			continue
		}
		key := ep.ID
		if key == "" {
			key = ep.Host
		}
		if attentionSet[key] {
			continue
		}
		attentionSet[key] = true
		s.NeedsAttention.UniqueEndpoints++
		s.NeedsAttention.TotalReasonAssignments += len(reasons)
		if len(reasons) > 1 {
			s.NeedsAttention.OverlappingEndpoints++
		}
		for _, r := range reasons {
			s.NeedsAttention.ByReason[r]++
		}
		item := AttentionItem{
			EndpointID: ep.ID, Host: ep.Host, OS: ep.OS, OSVersion: ep.OSVersion,
			OSSupport: ep.OSSupport, Lifecycle: ep.Lifecycle, UpdatesStatus: ep.UpdatesStatus,
			AssessmentStatus: ep.AssessmentStatus, Reasons: reasons, LastSeen: ep.LastSeen,
		}
		if t, ok := observedByEndpoint[ep.ID]; ok && !t.IsZero() {
			tt := t.UTC()
			item.ObservedAt = &tt
		} else if ep.LastSeen != nil && !ep.LastSeen.IsZero() {
			t := ep.LastSeen.UTC()
			item.ObservedAt = &t
		}
		s.NeedsAttention.Items = append(s.NeedsAttention.Items, item)
	}
	sort.SliceStable(s.NeedsAttention.Items, func(i, j int) bool {
		a, b := s.NeedsAttention.Items[i], s.NeedsAttention.Items[j]
		if len(a.Reasons) != len(b.Reasons) {
			return len(a.Reasons) > len(b.Reasons)
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.EndpointID < b.EndpointID
	})
	// Freshness summary mirrors coverage with a latest observation timestamp.
	s.Freshness = FreshnessSummary{
		FreshEndpoints: coverage.EligibleDenominator, StaleOrPartial: coverage.StaleOrPartial,
		Unreachable:          coverage.UnreachableOrUnsupported,
		UnknownOrNotAssessed: coverage.NotAssessed + coverage.UnknownEvidence,
		ExcludedEndpoints:    coverage.ExcludedEndpoints,
	}
	for i := range s.UrgentDetails {
		_ = i
	}
	s.Freshness.LatestUpdateObserved = latestObserved
	// Prioritized actions are derived from the computed metrics.
	s.OnboardingRequired = s.Compliance.TotalEndpoints == 0 || (s.Compliance.Denominator == 0 && coverage.ActiveEnrolledEndpoints == 0)
	s.Actions = buildActions(&s)
	return s
}

func countAffectedEndpoints(observations []ObservationInput, catalogID string) int {
	seen := map[string]bool{}
	for _, obs := range observations {
		if obs.CatalogID != catalogID || obs.State != "offered" {
			continue
		}
		key := obs.EndpointID
		if key == "" {
			key = strings.ToLower(obs.Host)
		}
		if key != "" {
			seen[key] = true
		}
	}
	return len(seen)
}

func buildActions(s *Snapshot) []Action {
	actions := []Action{}
	if s.OnboardingRequired {
		actions = append(actions, Action{
			Priority: 0, ID: "onboarding", Title: "Add or assess an endpoint",
			Reason: "No active endpoint has fresh complete update evidence yet, so patch compliance is not assessed. Enroll an endpoint or complete a read-only update refresh.",
			Href:   "/endpoints?add=1", Count: 0, AffectedEndpoints: 0,
		})
	}
	if s.UrgentUpdates > 0 {
		actions = append(actions, Action{
			Priority: 1, ID: "urgent_updates",
			Title:  "Review " + pluralizeCount(s.UrgentUpdates, "urgent update"),
			Reason: "Critical, known-exploited or overdue updates affect " + pluralizeCount(s.UrgentAffectedEndpoints, "endpoint") + "; " + pluralizeCount(s.UrgentUnknownDeadlineUpdates, "urgent update") + " have no recorded deadline.",
			Href:   "/updates?urgent=true", Count: s.UrgentUpdates, AffectedEndpoints: s.UrgentAffectedEndpoints,
		})
	}
	if s.PendingApprovalRequired > 0 {
		actions = append(actions, Action{
			Priority: 2, ID: "pending_approvals",
			Title:  "Review " + pluralizeCount(s.PendingApprovalRequired, "required update") + " waiting for approval",
			Reason: "Pending approval still counts as missing; review the required updates on " + pluralizeCount(s.PendingApprovalEndpoints, "endpoint") + ".",
			Href:   "/updates?disposition=pending", Count: s.PendingApprovalRequired, AffectedEndpoints: s.PendingApprovalEndpoints,
		})
	}
	if s.EndpointsNeedingUpdates > 0 {
		actions = append(actions, Action{
			Priority: 2, ID: "endpoints_needing_updates",
			Title:  "Update " + pluralizeCount(s.EndpointsNeedingUpdates, "endpoint") + " with required updates",
			Reason: "Fresh complete evidence shows at least one required critical or high security update missing on these endpoints.",
			Href:   "/endpoints?needs_updates=true", Count: s.EndpointsNeedingUpdates, AffectedEndpoints: s.EndpointsNeedingUpdates,
		})
	}
	if s.NeedsAttention.UniqueEndpoints > 0 {
		order := []string{"failure", "pending_reboot", "missed_window", "stale_inventory"}
		var parts []string
		for _, reason := range order {
			if n := s.NeedsAttention.ByReason[reason]; n > 0 {
				parts = append(parts, reasonLabel(reason)+": "+itoa(n))
			}
		}
		actions = append(actions, Action{
			Priority: 3, ID: "needs_attention",
			Title:  "Investigate " + pluralizeCount(s.NeedsAttention.UniqueEndpoints, "endpoint") + " needing attention",
			Reason: strings.Join(parts, " · ") + " (" + itoa(s.NeedsAttention.OverlappingEndpoints) + " with overlapping reasons).",
			Href:   "/endpoints?needs_attention=true", Count: s.NeedsAttention.UniqueEndpoints, AffectedEndpoints: s.NeedsAttention.UniqueEndpoints,
		})
	}
	return actions
}

func reasonLabel(reason string) string {
	switch reason {
	case "failure":
		return "failure"
	case "pending_reboot":
		return "pending reboot"
	case "missed_window":
		return "missed window"
	case "stale_inventory":
		return "stale inventory"
	default:
		return strings.ReplaceAll(reason, "_", " ")
	}
}

func pluralizeCount(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return itoa(n) + " " + one + "s"
}

func itoa(n int) string {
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
