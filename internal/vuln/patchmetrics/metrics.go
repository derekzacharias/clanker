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

type Policy struct {
	Key                  string   `json:"key"`
	Description          string   `json:"description"`
	RequiredSeverities   []string `json:"required_severities"`
	RequireSecurityOrCVE bool     `json:"require_security_or_cve"`
}

var DefaultPolicy = Policy{
	Key: PolicyKey,
	Description: "Required security updates are offered candidates with critical or high severity and either a Security Updates classification or a CVE identifier. " +
		"Pending, approved, held and declined update dispositions all count as missing until verified installed; accepted CVE risk exceptions do not remove required updates. " +
		"Compliance = fresh eligible endpoints with zero required missing updates / all fresh eligible endpoints.",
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
	AssessmentStatus   string
	UpdatesReported    bool
	UpdatesStatus      string
	RebootPendingKnown bool
	RebootPending      bool
	IdentityConflict   bool
	WindowMissed       bool
	PatchFailed        bool
}

type ObservationInput struct {
	EndpointID           string
	Host                 string
	CatalogID            string
	UpdateID             string
	PackageName          string
	TargetVersion        string
	Title                string
	Severity             string
	Classifications      []string
	CVEs                 []string
	State                string
	SourceStatus         string
	KEV                  bool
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
	PendingApprovalRequired  int              `json:"pending_approval_required"`
	PendingApprovalEndpoints int              `json:"pending_approval_endpoints"`
}

type UrgentUpdate struct {
	CatalogID         string     `json:"catalog_id"`
	UpdateID          string     `json:"update_id,omitempty"`
	PackageName       string     `json:"package_name,omitempty"`
	TargetVersion     string     `json:"target_version,omitempty"`
	Title             string     `json:"title,omitempty"`
	Severity          string     `json:"severity,omitempty"`
	CVEs              []string   `json:"cves,omitempty"`
	KEV               bool       `json:"kev"`
	AffectedEndpoints int        `json:"affected_endpoints"`
	Reasons           []string   `json:"reasons"`
	DeadlineStatus    string     `json:"deadline_status"`
	EarliestDeadline  *time.Time `json:"earliest_deadline,omitempty"`
	Overdue           bool       `json:"overdue"`
}

type AttentionItem struct {
	EndpointID string   `json:"endpoint_id"`
	Host       string   `json:"host"`
	Reasons    []string `json:"reasons"`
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
	sev := strings.ToLower(strings.TrimSpace(severity))
	if sev != "critical" && sev != "high" {
		return false
	}
	for _, c := range classifications {
		if strings.Contains(strings.ToLower(c), "security") {
			return true
		}
	}
	for _, cve := range cves {
		if strings.TrimSpace(cve) != "" {
			return true
		}
	}
	return false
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

// Compute calculates the shared patch metrics from canonical endpoints,
// detailed update observations and recent deployments.
func Compute(now time.Time, endpoints []EndpointInput, observations []ObservationInput, recent []RecentDeployment) Snapshot {
	now = now.UTC()
	policy := DefaultPolicy
	policy.RequiredSeverities = append([]string(nil), DefaultPolicy.RequiredSeverities...)
	s := Snapshot{
		GeneratedAt: now, Scope: DefaultScope(), Policy: policy,
		UrgentDetails: []UrgentUpdate{}, RecentDeployments: append([]RecentDeployment{}, recent...),
		NeedsAttention: AttentionSummary{ByReason: map[string]int{}, Items: []AttentionItem{}},
	}
	s.Compliance.RequiredByDisposition = map[string]int{}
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
		activeEnrolled := ep.Lifecycle == "active" && ep.AgentID != "" && ep.Type == "agent" && !ep.IdentityConflict
		if !activeEnrolled {
			coverage.ExcludedEndpoints++
			continue
		}
		coverage.ActiveEnrolledEndpoints++
		if ep.UpdatesReported && ep.UpdatesStatus == "fresh_complete" {
			coverage.EligibleDenominator++
			eligible[ep.ID] = true
			continue
		}
		switch {
		case ep.UpdatesReported && (ep.UpdatesStatus == "stale" || ep.UpdatesStatus == "partial"):
			coverage.StaleOrPartial++
		case ep.UpdatesReported && (ep.UpdatesStatus == "unreachable" || ep.UpdatesStatus == "unsupported"):
			coverage.UnreachableOrUnsupported++
		case ep.AssessmentStatus == "unassessed" && !ep.UpdatesReported:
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
	for _, obs := range observations {
		if !obs.ObservedAt.IsZero() && (latestObserved == nil || obs.ObservedAt.After(*latestObserved)) {
			t := obs.ObservedAt.UTC()
			latestObserved = &t
		}
		if obs.State == "offered" && eligible[obs.EndpointID] && obs.SourceStatus == "fresh_complete" &&
			RequiredCandidate(obs.Severity, obs.Classifications, obs.CVEs) {
			if requiredPairs[obs.EndpointID] == nil {
				requiredPairs[obs.EndpointID] = map[string]ObservationInput{}
			}
			requiredPairs[obs.EndpointID][obs.CatalogID] = obs
		}
		if obs.State != "offered" || obs.CatalogID == "" {
			continue
		}
		// Urgent groups use all offered observations from canonical endpoints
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
				CatalogID: obs.CatalogID, UpdateID: obs.UpdateID, PackageName: obs.PackageName,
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
			if disp == "pending" {
				s.Compliance.PendingApprovalRequired++
				pendingEndpoints[epID] = true
			}
		}
	}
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
		if u.AffectedEndpoints == 0 {
			u.AffectedEndpoints = 1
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
		s.NeedsAttention.Items = append(s.NeedsAttention.Items, AttentionItem{EndpointID: ep.ID, Host: ep.Host, Reasons: reasons})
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
