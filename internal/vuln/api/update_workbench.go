package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/updates"
	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

type updateWorkbenchFilter struct {
	Query          string `json:"q,omitempty"`
	OS             string `json:"os,omitempty"`
	Platform       string `json:"platform,omitempty"`
	Vendor         string `json:"vendor,omitempty"`
	Classification string `json:"classification,omitempty"`
	Severity       string `json:"severity,omitempty"`
	Source         string `json:"source,omitempty"`
	Group          string `json:"group,omitempty"`
	State          string `json:"state,omitempty"`
	SourceStatus   string `json:"source_status,omitempty"`
	Disposition    string `json:"disposition,omitempty"`
	Kind           string `json:"kind,omitempty"`
	Sort           string `json:"sort,omitempty"`
	Order          string `json:"order,omitempty"`
	Kev            *bool  `json:"kev,omitempty"`
	CriticalOrKEV  *bool  `json:"critical_kev,omitempty"`
	Overdue        *bool  `json:"overdue,omitempty"`
	RebootRequired *bool  `json:"reboot_required,omitempty"`
	HasCVEs        *bool  `json:"has_cves,omitempty"`
	Urgent         *bool  `json:"urgent,omitempty"`
}

type updateWorkbenchCounts struct {
	Updates          int            `json:"updates"`
	Endpoints        int            `json:"endpoints"`
	Observations     int            `json:"observations"`
	CVEs             int            `json:"cves"`
	Kev              int            `json:"kev"`
	Critical         int            `json:"critical"`
	Overdue          int            `json:"overdue"`
	RebootRequired   int            `json:"reboot_required"`
	WithCVEs         int            `json:"with_cves"`
	NonSecurity      int            `json:"non_security"`
	PendingApproval  int            `json:"pending_approval"`
	Approved         int            `json:"approved"`
	Held             int            `json:"held"`
	Declined         int            `json:"declined"`
	Mixed            int            `json:"mixed"`
	CriticalOrKEV    int            `json:"critical_or_kev"`
	Urgent           int            `json:"urgent"`
	BySeverity       map[string]int `json:"by_severity"`
	ByState          map[string]int `json:"by_state"`
	BySourceStatus   map[string]int `json:"by_source_status"`
	ByDisposition    map[string]int `json:"by_disposition"`
	ByPlatform       map[string]int `json:"by_platform"`
	ByVendor         map[string]int `json:"by_vendor"`
	ByClassification map[string]int `json:"by_classification"`
	ByKind           map[string]int `json:"by_kind"`
}

type updateWorkbenchListResponse struct {
	Items       []model.UpdateCatalogItem `json:"items"`
	Total       int                       `json:"total"`
	Page        int                       `json:"page"`
	PageSize    int                       `json:"page_size"`
	Pages       int                       `json:"pages"`
	Counts      updateWorkbenchCounts     `json:"counts"`
	Filters     updateWorkbenchFilter     `json:"filters"`
	GroupScope  *EndpointGroupRef         `json:"group_scope,omitempty"`
	Generated   string                    `json:"generated"`
	GeneratedAt string                    `json:"generated_at"`
}

type updateDispositionScopeReq struct {
	Type  string `json:"type"`
	Value string `json:"value,omitempty"`
}

type updateDispositionRequest struct {
	State           string                    `json:"state"`
	Scope           updateDispositionScopeReq `json:"scope"`
	Reason          string                    `json:"reason,omitempty"`
	ReviewAt        string                    `json:"review_at,omitempty"`
	ExpiresAt       string                    `json:"expires_at,omitempty"`
	ExpectedVersion *int                      `json:"expected_version,omitempty"`
}

type updateDispositionResponse struct {
	Disposition                updates.Disposition `json:"disposition"`
	Created                    bool                `json:"created"`
	Unchanged                  bool                `json:"unchanged"`
	TasksCreated               int                 `json:"tasks_created"`
	ApprovalIsNotAuthorization bool                `json:"approval_is_not_deployment_authorization"`
}

type updateDispositionsListResponse struct {
	UpdateID      string                         `json:"update_id"`
	IdentityKey   string                         `json:"identity_key"`
	RevisionBound string                         `json:"revision_bound"`
	Disposition   model.UpdateDispositionSummary `json:"disposition"`
	Items         []updates.Disposition          `json:"items"`
}

type updateDispositionBulkRequest struct {
	Mode       string                    `json:"mode,omitempty"`
	UpdateIDs  []string                  `json:"update_ids,omitempty"`
	ExcludeIDs []string                  `json:"exclude_ids,omitempty"`
	Criteria   *updateWorkbenchFilter    `json:"criteria,omitempty"`
	State      string                    `json:"state"`
	Scope      updateDispositionScopeReq `json:"scope"`
	Reason     string                    `json:"reason,omitempty"`
	ReviewAt   string                    `json:"review_at,omitempty"`
	ExpiresAt  string                    `json:"expires_at,omitempty"`
}

type updateDispositionBulkItemResult struct {
	UpdateID    string              `json:"update_id"`
	Disposition updates.Disposition `json:"disposition,omitempty"`
	Created     bool                `json:"created"`
	Unchanged   bool                `json:"unchanged"`
	Error       string              `json:"error,omitempty"`
}

type updateDispositionBulkValidationError struct {
	UpdateID string `json:"update_id"`
	Code     string `json:"code"`
	Message  string `json:"message"`
}

type updateDispositionBulkResponse struct {
	Total        int                               `json:"total"`
	Created      int                               `json:"created"`
	Updated      int                               `json:"updated"`
	Unchanged    int                               `json:"unchanged"`
	Results      []updateDispositionBulkItemResult `json:"results"`
	TasksCreated int                               `json:"tasks_created"`
}

func updatePolicyRevisionFromValues(patchPolicyJSON []byte, slaPolicy any) string {
	payload, _ := json.Marshal(map[string]any{
		"patch_policy": json.RawMessage(patchPolicyJSON),
		"sla_policy":   slaPolicy,
	})
	sum := sha256.Sum256(payload)
	return "policy-v1:" + hex.EncodeToString(sum[:8])
}

func (s *Server) updatePolicyRevision(ctx context.Context) string {
	patchRaw, _ := json.Marshal(s.loadPatchPolicy(ctx))
	sla := s.currentPolicy(nil)
	return updatePolicyRevisionFromValues(patchRaw, sla)
}

func updateBoolQuery(q map[string][]string, key string) (*bool, error) {
	values := q[key]
	if len(values) == 0 {
		return nil, nil
	}
	raw := strings.TrimSpace(values[0])
	if raw == "" {
		return nil, nil
	}
	v, err := strconv.ParseBool(raw)
	if err != nil {
		return nil, &endpointQueryError{code: "invalid_filter", message: key + " must be true or false"}
	}
	return &v, nil
}

func parseUpdateWorkbenchFilterFromURL(r *http.Request) (updateWorkbenchFilter, error) {
	q := r.URL.Query()
	f := updateWorkbenchFilter{
		Query: q.Get("q"), OS: q.Get("os"), Platform: q.Get("platform"), Vendor: q.Get("vendor"),
		Classification: q.Get("classification"), Severity: q.Get("severity"), Source: q.Get("source"),
		Group: q.Get("group"), State: q.Get("state"), SourceStatus: q.Get("source_status"),
		Disposition: q.Get("disposition"), Kind: q.Get("kind"), Sort: q.Get("sort"), Order: q.Get("order"),
	}
	var err error
	vals := map[string][]string(q)
	if f.Kev, err = updateBoolQuery(vals, "kev"); err != nil {
		return f, err
	}
	if f.CriticalOrKEV, err = updateBoolQuery(vals, "critical_kev"); err != nil {
		return f, err
	}
	if f.CriticalOrKEV == nil {
		if raw := strings.TrimSpace(q.Get("risk")); raw == "critical_kev" || raw == "critical" {
			t := true
			f.CriticalOrKEV = &t
		}
	}
	if f.Overdue, err = updateBoolQuery(vals, "overdue"); err != nil {
		return f, err
	}
	if f.RebootRequired, err = updateBoolQuery(vals, "reboot_required"); err != nil {
		return f, err
	}
	if f.HasCVEs, err = updateBoolQuery(vals, "has_cves"); err != nil {
		return f, err
	}
	if f.Urgent, err = updateBoolQuery(vals, "urgent"); err != nil {
		return f, err
	}
	return normalizeUpdateWorkbenchFilter(f)
}

func normalizeUpdateWorkbenchFilter(f updateWorkbenchFilter) (updateWorkbenchFilter, error) {
	trim := func(v *string) { *v = strings.TrimSpace(*v) }
	for _, p := range []*string{&f.Query, &f.OS, &f.Platform, &f.Vendor, &f.Classification, &f.Severity,
		&f.Source, &f.Group, &f.State, &f.SourceStatus, &f.Disposition, &f.Kind, &f.Sort, &f.Order} {
		trim(p)
	}
	f.Platform = strings.ToLower(f.Platform)
	f.State = strings.ToLower(f.State)
	f.SourceStatus = strings.ToLower(f.SourceStatus)
	f.Disposition = strings.ToLower(f.Disposition)
	f.Kind = strings.ToLower(f.Kind)
	f.Sort = strings.ToLower(f.Sort)
	f.Order = strings.ToLower(f.Order)
	if f.Sort == "" {
		f.Sort = "risk"
	}
	if f.Order == "" {
		switch f.Sort {
		case "title", "update_id":
			f.Order = "asc"
		default:
			f.Order = "desc"
		}
	}
	if f.Order != "asc" && f.Order != "desc" {
		return f, &endpointQueryError{code: "invalid_filter", message: "order must be asc or desc"}
	}
	switch f.Sort {
	case "risk", "severity", "endpoints", "published", "title", "updated", "update_id":
	default:
		return f, &endpointQueryError{code: "invalid_filter", message: "unsupported update sort " + f.Sort}
	}
	if f.Disposition != "" {
		switch f.Disposition {
		case updates.DispositionPending, "pending_approval", updates.DispositionApproved, updates.DispositionHeld,
			updates.DispositionDeclined, updates.DispositionMixed, "any", "all":
		default:
			return f, &endpointQueryError{code: "invalid_filter", message: "unsupported disposition filter " + f.Disposition}
		}
		if f.Disposition == "pending_approval" {
			f.Disposition = updates.DispositionPending
		}
		if f.Disposition == "all" {
			f.Disposition = "any"
		}
	}
	if f.Kind != "" && f.Kind != "os" && f.Kind != "app" && f.Kind != "unknown" && f.Kind != "any" {
		return f, &endpointQueryError{code: "invalid_filter", message: "kind must be os, app, unknown or any"}
	}
	if f.State != "" && f.State != "all" && f.State != "offered" && f.State != "installed" && f.State != "hidden" &&
		f.State != "excluded" && f.State != "superseded" && f.State != "unknown" {
		return f, &endpointQueryError{code: "invalid_filter", message: "unsupported state filter " + f.State}
	}
	if f.SourceStatus != "" && f.SourceStatus != "fresh_complete" && f.SourceStatus != "partial" &&
		f.SourceStatus != "stale" && f.SourceStatus != "unsupported" && f.SourceStatus != "unreachable" && f.SourceStatus != "unknown" {
		return f, &endpointQueryError{code: "invalid_filter", message: "unsupported source_status filter " + f.SourceStatus}
	}
	return f, nil
}

func (f updateWorkbenchFilter) baseCatalogFilter() updates.CatalogFilter {
	return updates.CatalogFilter{
		Query: f.Query, OS: f.OS, Platform: f.Platform, Vendor: f.Vendor,
		Classification: f.Classification, Severity: f.Severity, Source: f.Source,
		Group: f.Group, State: f.State, SourceStatus: f.SourceStatus,
	}
}

func (s *Server) allUpdateCatalogItems(ctx context.Context, base updates.CatalogFilter) ([]model.UpdateCatalogItem, error) {
	out := []model.UpdateCatalogItem{}
	for page := 1; page <= 1000; page++ {
		base.Page = page
		base.PageSize = 100
		res, err := s.updates.ListCatalog(ctx, base)
		if err != nil {
			return nil, err
		}
		out = append(out, res.Items...)
		if page >= res.Pages || len(res.Items) == 0 {
			break
		}
	}
	return out, nil
}

func updateKind(item *model.UpdateCatalogItem) string {
	provider := strings.ToLower(strings.TrimSpace(item.Provider))
	switch provider {
	case "apt", "dnf", "windows_update", "wsu", "wua", "yum":
		return "os"
	case "winget", "chocolatey", "homebrew", "appstore", "application", "msi", "app", "windows_app":
		return "app"
	}
	for _, c := range item.Classifications {
		lower := strings.ToLower(c)
		if strings.Contains(lower, "application") || strings.Contains(lower, "app update") || lower == "apps" {
			return "app"
		}
	}
	if strings.TrimSpace(item.KB) != "" || strings.EqualFold(item.Platform, "windows") ||
		strings.EqualFold(item.Platform, "debian") || strings.EqualFold(item.Platform, "rhel") {
		return "os"
	}
	return "unknown"
}

type applicationAgentIndex struct {
	byID   map[string]*fleet.Agent
	byHost map[string]*fleet.Agent
}

func (s *Server) loadApplicationAgentIndex(ctx context.Context) applicationAgentIndex {
	idx := applicationAgentIndex{byID: map[string]*fleet.Agent{}, byHost: map[string]*fleet.Agent{}}
	if s == nil || s.fleet == nil {
		return idx
	}
	agents, err := s.fleet.List(ctx)
	if err != nil {
		return idx
	}
	for i := range agents {
		ag := agents[i]
		if ag.ID != "" {
			idx.byID[strings.ToLower(ag.ID)] = &ag
		}
		if ag.Host != "" {
			// Prefer an active agent when duplicate hostnames exist.
			key := strings.ToLower(ag.Host)
			if prev, ok := idx.byHost[key]; !ok || (prev.Revoked && !ag.Revoked) {
				idx.byHost[key] = &ag
			}
		}
	}
	return idx
}

func (idx applicationAgentIndex) find(obs *model.UpdateObservation) *fleet.Agent {
	if obs == nil {
		return nil
	}
	if id := strings.ToLower(strings.TrimSpace(obs.AgentID)); id != "" {
		if ag, ok := idx.byID[id]; ok {
			return ag
		}
	}
	if host := strings.ToLower(strings.TrimSpace(obs.Host)); host != "" {
		return idx.byHost[host]
	}
	return nil
}

// applyApplicationAdapterEligibility annotates curated Windows application
// observations with the live adapter support decision so Updates, Endpoint
// detail and deployment preview all show supported vs unknown/blocked clearly.
func (s *Server) applyApplicationAdapterEligibility(provider, updateID string, obs *model.UpdateObservation, idx applicationAgentIndex) {
	if obs == nil || (!strings.EqualFold(provider, winapps.ProviderWindowsApp) &&
		!strings.EqualFold(obs.Provider, winapps.ProviderWindowsApp)) {
		return
	}
	if updateID == "" {
		updateID = obs.UpdateID
	}
	appID, channel, arch, err := winapps.ParseUpdateID(updateID)
	if err != nil || appID != winapps.AppMicrosoftEdge || channel != winapps.ChannelStable || arch != winapps.ArchX64 {
		obs.AdapterSupported = false
		obs.AdapterBlockedReason = "app_release_not_allowlisted"
		obs.EligibleForDeployment = false
		obs.BlockedReason = obs.AdapterBlockedReason
		return
	}
	ag := idx.find(obs)
	if ag == nil {
		obs.AdapterSupported = false
		obs.AdapterBlockedReason = "agent_required"
		obs.EligibleForDeployment = false
		if obs.BlockedReason == "" {
			obs.BlockedReason = "agent_required"
		}
		return
	}
	if ag.Revoked {
		obs.AdapterSupported = false
		obs.AdapterBlockedReason = "endpoint_revoked"
		obs.EligibleForDeployment = false
		obs.BlockedReason = "endpoint_revoked"
		return
	}
	ready, reason := managedAgentEligibilityForApplication(*ag, "windows", winapps.EdgeManager, appID, channel, arch)
	if !ready {
		if reason == "" {
			reason = "unknown_status"
		}
		obs.AdapterSupported = false
		obs.AdapterBlockedReason = reason
		obs.EligibleForDeployment = false
		obs.BlockedReason = reason
		return
	}
	obs.AdapterSupported = true
	obs.AdapterBlockedReason = ""
}

func (s *Server) enrichUpdateCatalogItems(ctx context.Context, items []model.UpdateCatalogItem) error {
	if len(items) == 0 {
		return nil
	}
	now := s.opts.Now()
	dispositions := map[string][]updates.Disposition{}
	if s.updates != nil {
		if all, err := s.updates.AllDispositions(ctx); err == nil {
			dispositions = all
		}
	}
	kevSet := map[string]bool{}
	if s.store != nil && s.store.ReadDB() != nil {
		if rows, err := s.store.ReadDB().QueryContext(ctx, `SELECT upper(cve) FROM kev`); err == nil {
			for rows.Next() {
				var cve string
				if rows.Scan(&cve) == nil && cve != "" {
					kevSet[cve] = true
				}
			}
			_ = rows.Close()
		}
	}
	// Open remediation deadlines keyed by vulnerability and host. The earliest
	// actual deadline among affected endpoints is exposed; no policy deadline
	// is invented if no remediation item exists.
	deadlineByCVEHost := map[string]time.Time{}
	if s.store != nil && s.store.ReadDB() != nil {
		if rows, err := s.store.ReadDB().QueryContext(ctx, `SELECT upper(vulnerability_id), lower(asset), due_at
			FROM remediation_items WHERE due_at IS NOT NULL AND trim(due_at) <> ''`); err == nil {
			for rows.Next() {
				var cve, asset, due string
				if rows.Scan(&cve, &asset, &due) != nil {
					continue
				}
				t, perr := time.Parse(time.RFC3339, strings.TrimSpace(due))
				if perr != nil || strings.TrimSpace(cve) == "" || strings.TrimSpace(asset) == "" {
					continue
				}
				t = t.UTC()
				key := cve + "|" + asset
				if prev, ok := deadlineByCVEHost[key]; !ok || t.Before(prev) {
					deadlineByCVEHost[key] = t
				}
			}
			_ = rows.Close()
		}
	}
	agentIndex := s.loadApplicationAgentIndex(ctx)
	for i := range items {
		item := &items[i]
		item.Disposition = updates.SummarizeDispositions(dispositions[item.IdentityKey], item.EndpointCount)
		if item.Disposition.State == "" {
			item.Disposition.State = updates.DispositionPending
		}
		item.Kind = updateKind(item)
		var kevCVEs []string
		cveSet := map[string]bool{}
		for _, raw := range item.CVEs {
			cve := strings.ToUpper(strings.TrimSpace(raw))
			if cve == "" || cveSet[cve] {
				continue
			}
			cveSet[cve] = true
			if kevSet[cve] {
				kevCVEs = append(kevCVEs, cve)
			}
		}
		sort.Strings(kevCVEs)
		item.KevCVEs = kevCVEs
		item.Kev = len(kevCVEs) > 0
		hosts := map[string]bool{}
		for _, h := range item.Endpoints {
			if h != "" {
				hosts[strings.ToLower(h)] = true
			}
		}
		for j := range item.Observations {
			obs := &item.Observations[j]
			if obs.Host != "" {
				hosts[strings.ToLower(obs.Host)] = true
			}
			if obs.ExpectedRestart {
				item.ExpectedRestart = true
			}
			s.applyApplicationAdapterEligibility(item.Provider, item.UpdateID, obs, agentIndex)
		}
		if strings.EqualFold(item.Provider, winapps.ProviderWindowsApp) {
			deployable := 0
			for _, obs := range item.Observations {
				if obs.EligibleForDeployment {
					deployable++
				}
			}
			item.DeployableEndpointCount = deployable
			item.Deployable = deployable > 0
		}
		var earliest *time.Time
		for cve := range cveSet {
			for host := range hosts {
				if t, ok := deadlineByCVEHost[cve+"|"+host]; ok {
					if earliest == nil || t.Before(*earliest) {
						u := t
						earliest = &u
					}
				}
			}
		}
		item.Deadline = earliest
		item.Overdue = earliest != nil && now.After(*earliest)
	}
	return nil
}

func updateHasSecurityClassification(item *model.UpdateCatalogItem) bool {
	for _, c := range item.Classifications {
		if strings.Contains(strings.ToLower(c), "security") {
			return true
		}
	}
	return false
}

func updateItemMatchesFilter(item *model.UpdateCatalogItem, f updateWorkbenchFilter) bool {
	if f.Kev != nil && item.Kev != *f.Kev {
		return false
	}
	if f.CriticalOrKEV != nil {
		match := strings.EqualFold(item.Severity, "critical") || item.Kev
		if match != *f.CriticalOrKEV {
			return false
		}
	}
	if f.Overdue != nil && item.Overdue != *f.Overdue {
		return false
	}
	if f.RebootRequired != nil && item.ExpectedRestart != *f.RebootRequired {
		return false
	}
	if f.HasCVEs != nil && (len(item.CVEs) > 0) != *f.HasCVEs {
		return false
	}
	if f.Urgent != nil {
		urgent := item.Kev || strings.EqualFold(item.Severity, "critical") || item.Overdue
		if urgent != *f.Urgent {
			return false
		}
	}
	if f.Disposition != "" && f.Disposition != "any" {
		if item.Disposition.State != f.Disposition {
			return false
		}
	}
	if f.Kind != "" && f.Kind != "any" && item.Kind != f.Kind {
		return false
	}
	if strings.TrimSpace(f.Query) != "" {
		blobParts := []string{item.Title, item.UpdateID, item.PackageName, item.KB, strings.Join(item.KBs, " "),
			item.Product, item.Build, item.TargetVersion, item.TargetBuild, item.Vendor, item.Source,
			strings.Join(item.Classifications, " "), strings.Join(item.CVEs, " "), item.Kind, item.Disposition.State}
		for _, h := range item.Endpoints {
			blobParts = append(blobParts, h)
		}
		for _, obs := range item.Observations {
			blobParts = append(blobParts, obs.Host, obs.AgentID, obs.EndpointOS)
		}
		blob := strings.ToLower(strings.Join(blobParts, " "))
		for _, tok := range strings.Fields(strings.ToLower(f.Query)) {
			if !strings.Contains(blob, tok) {
				return false
			}
		}
	}
	return true
}

func updatePublishedTime(item *model.UpdateCatalogItem) time.Time {
	if raw := strings.TrimSpace(item.ReleaseDate); raw != "" {
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			return t.UTC()
		}
		if t, err := time.Parse("2006-01-02", raw); err == nil {
			return t.UTC()
		}
	}
	if !item.FirstSeen.IsZero() {
		return item.FirstSeen.UTC()
	}
	return item.LastSeen.UTC()
}

func updateTruncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

func updateSeverityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func sortUpdateWorkbenchItems(items []model.UpdateCatalogItem, sortKey, order string) {
	desc := order == "desc"
	cmpInt := func(a, b int) int {
		if a < b {
			return -1
		}
		if a > b {
			return 1
		}
		return 0
	}
	cmpTime := func(a, b time.Time) int {
		if a.Before(b) {
			return -1
		}
		if a.After(b) {
			return 1
		}
		return 0
	}
	sort.SliceStable(items, func(i, j int) bool {
		a, b := &items[i], &items[j]
		cmp := 0
		switch sortKey {
		case "risk":
			if a.Kev != b.Kev {
				cmp = -1
				if a.Kev {
					cmp = 1
				}
			} else if r := cmpInt(updateSeverityRank(a.Severity), updateSeverityRank(b.Severity)); r != 0 {
				cmp = r
			} else if a.Overdue != b.Overdue {
				cmp = -1
				if a.Overdue {
					cmp = 1
				}
			} else if r := cmpInt(a.EndpointCount, b.EndpointCount); r != 0 {
				cmp = r
			} else {
				cmp = cmpTime(updatePublishedTime(a), updatePublishedTime(b))
			}
		case "severity":
			cmp = cmpInt(updateSeverityRank(a.Severity), updateSeverityRank(b.Severity))
			if cmp == 0 {
				cmp = cmpInt(a.EndpointCount, b.EndpointCount)
			}
		case "endpoints":
			cmp = cmpInt(a.EndpointCount, b.EndpointCount)
			if cmp == 0 {
				cmp = cmpInt(updateSeverityRank(a.Severity), updateSeverityRank(b.Severity))
			}
		case "published":
			cmp = cmpTime(updatePublishedTime(a), updatePublishedTime(b))
		case "title":
			cmp = strings.Compare(strings.ToLower(a.Title), strings.ToLower(b.Title))
		case "updated":
			cmp = cmpTime(a.LastSeen, b.LastSeen)
		case "update_id":
			cmp = strings.Compare(strings.ToLower(a.UpdateID), strings.ToLower(b.UpdateID))
		}
		if cmp == 0 {
			return strings.Compare(a.ID, b.ID) < 0
		}
		if desc {
			return cmp > 0
		}
		return cmp < 0
	})
}

func workbenchCounts(items []model.UpdateCatalogItem) updateWorkbenchCounts {
	c := updateWorkbenchCounts{
		Updates: len(items), BySeverity: map[string]int{}, ByState: map[string]int{},
		BySourceStatus: map[string]int{}, ByDisposition: map[string]int{}, ByPlatform: map[string]int{},
		ByVendor: map[string]int{}, ByClassification: map[string]int{}, ByKind: map[string]int{},
	}
	endpoints := map[string]bool{}
	cves := map[string]bool{}
	for i := range items {
		item := &items[i]
		sev := strings.ToLower(strings.TrimSpace(item.Severity))
		if sev == "" {
			sev = "unknown"
		}
		c.BySeverity[sev]++
		if sev == "critical" {
			c.Critical++
		}
		if item.Kev {
			c.Kev++
		}
		urgent := item.Kev || strings.EqualFold(item.Severity, "critical") || item.Overdue
		if strings.EqualFold(item.Severity, "critical") || item.Kev {
			c.CriticalOrKEV++
		}
		if urgent {
			c.Urgent++
		}
		if item.Overdue {
			c.Overdue++
		}
		if item.ExpectedRestart {
			c.RebootRequired++
		}
		if len(item.CVEs) > 0 {
			c.WithCVEs++
		} else {
			c.NonSecurity++
		}
		if len(item.CVEs) > 0 && !updateHasSecurityClassification(item) {
			// CVE-bearing non-security update remains visible; count under non_security too.
			c.NonSecurity++
		}
		for _, raw := range item.CVEs {
			if v := strings.ToUpper(strings.TrimSpace(raw)); v != "" {
				cves[v] = true
			}
		}
		for _, h := range item.Endpoints {
			if v := strings.ToLower(strings.TrimSpace(h)); v != "" {
				endpoints[v] = true
			}
		}
		for _, obs := range item.Observations {
			if obs.Host != "" {
				endpoints[strings.ToLower(obs.Host)] = true
			}
			st := strings.ToLower(strings.TrimSpace(obs.State))
			if st == "" {
				st = "unknown"
			}
			c.ByState[st]++
			ss := strings.ToLower(strings.TrimSpace(obs.SourceStatus))
			if ss == "" {
				ss = "unknown"
			}
			c.BySourceStatus[ss]++
			c.Observations++
		}
		if item.Platform != "" {
			c.ByPlatform[strings.ToLower(item.Platform)]++
		}
		if item.Vendor != "" {
			c.ByVendor[item.Vendor]++
		}
		for _, cl := range item.Classifications {
			if strings.TrimSpace(cl) != "" {
				c.ByClassification[cl]++
			}
		}
		disp := item.Disposition.State
		if disp == "" {
			disp = updates.DispositionPending
		}
		c.ByDisposition[disp]++
		switch disp {
		case updates.DispositionPending:
			c.PendingApproval++
		case updates.DispositionApproved:
			c.Approved++
		case updates.DispositionHeld:
			c.Held++
		case updates.DispositionDeclined:
			c.Declined++
		case updates.DispositionMixed:
			c.Mixed++
		}
		if item.Kind != "" {
			c.ByKind[item.Kind]++
		}
	}
	c.Endpoints = len(endpoints)
	c.CVEs = len(cves)
	return c
}

func (s *Server) handleUpdatesWorkbenchList(w http.ResponseWriter, r *http.Request) {
	if s.updates == nil {
		writeError(w, http.StatusServiceUnavailable, "updates_unavailable", "update domain store is unavailable")
		return
	}
	page, size, err := parseUpdatePagination(r, 20, 100)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}
	filter, ferr := parseUpdateWorkbenchFilterFromURL(r)
	if ferr != nil {
		eq := &endpointQueryError{}
		if errors.As(ferr, &eq) {
			writeError(w, http.StatusBadRequest, eq.code, eq.message)
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_filter", ferr.Error())
		return
	}
	base, groupRef, gerr := s.updateCatalogFilterForGroup(r.Context(), nil, filter.baseCatalogFilter(), s.opts.Now())
	if gerr != nil {
		var eq *endpointQueryError
		if errors.As(gerr, &eq) {
			writeError(w, http.StatusBadRequest, eq.code, eq.message)
			return
		}
		writeError(w, http.StatusInternalServerError, "updates_error", gerr.Error())
		return
	}
	items, err := s.allUpdateCatalogItems(r.Context(), base)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "updates_error", err.Error())
		return
	}
	if err := s.enrichUpdateCatalogItems(r.Context(), items); err != nil {
		writeError(w, http.StatusInternalServerError, "updates_error", err.Error())
		return
	}
	filtered := make([]model.UpdateCatalogItem, 0, len(items))
	for i := range items {
		if updateItemMatchesFilter(&items[i], filter) {
			filtered = append(filtered, items[i])
		}
	}
	sortUpdateWorkbenchItems(filtered, filter.Sort, filter.Order)
	counts := workbenchCounts(filtered)
	total := len(filtered)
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
	pageItems := append([]model.UpdateCatalogItem{}, filtered[start:end]...)
	if pageItems == nil {
		pageItems = []model.UpdateCatalogItem{}
	}
	nowS := s.opts.Now().UTC().Format(time.RFC3339)
	writeJSON(w, http.StatusOK, updateWorkbenchListResponse{
		Items: pageItems, Total: total, Page: page, PageSize: size, Pages: pages,
		Counts: counts, Filters: filter, GroupScope: groupRef, Generated: nowS, GeneratedAt: nowS,
	})
}

// enrichUpdateDetailData enriches one detail item with KEV/deadline/workbench
// fields, disposition records, per-endpoint effective disposition and source
// freshness rows. It never changes the update or creates execution work.
func (s *Server) enrichUpdateDetailData(ctx context.Context, item *model.UpdateCatalogItem) ([]updates.Disposition, []model.UpdateSourceState, error) {
	if s == nil || s.updates == nil || item == nil {
		return nil, nil, nil
	}
	list := []model.UpdateCatalogItem{*item}
	if err := s.enrichUpdateCatalogItems(ctx, list); err != nil {
		return nil, nil, err
	}
	*item = list[0]
	records, err := s.updates.ListDispositionsForUpdate(ctx, item.ID)
	if err != nil && !errors.Is(err, updates.ErrNotFound) {
		return nil, nil, err
	}
	endpointByID := map[string]EndpointRecord{}
	needEndpoints := false
	for _, rec := range records {
		if rec.ScopeType == "endpoint" {
			needEndpoints = true
			break
		}
	}
	allEndpoints := []EndpointRecord{}
	if needEndpoints || len(item.Observations) > 0 {
		if endpoints, eerr := s.canonicalEndpointRecords(ctx); eerr == nil {
			allEndpoints = endpoints
			for _, rec := range endpoints {
				endpointByID[rec.ID] = rec
			}
		}
	}
	matchesEndpoint := func(d updates.Disposition, obs model.UpdateObservation) bool {
		if d.ScopeType != "endpoint" || d.ScopeValue == "" {
			return false
		}
		if strings.EqualFold(d.ScopeValue, obs.AgentID) || strings.EqualFold(d.ScopeValue, obs.EndpointID) ||
			strings.EqualFold(d.ScopeValue, obs.Host) {
			return true
		}
		rec, ok := endpointByID[d.ScopeValue]
		if !ok {
			return false
		}
		if rec.AgentID != "" && obs.AgentID != "" && strings.EqualFold(rec.AgentID, obs.AgentID) {
			return true
		}
		if rec.AgentID == "" && obs.AgentID == "" && strings.EqualFold(rec.Host, obs.Host) {
			return true
		}
		return false
	}
	// Resolve per-endpoint effective disposition for each observation.
	for i := range item.Observations {
		obs := &item.Observations[i]
		// Resolve a canonical endpoint ID when possible so update detail can link
		// to the Endpoints workspace missing-updates tab without exposing raw IDs
		// in the default UI.
		matchedCanonical := 0
		for _, rec := range allEndpoints {
			match := false
			if rec.AgentID != "" && obs.AgentID != "" && strings.EqualFold(rec.AgentID, obs.AgentID) {
				match = true
			} else if rec.AgentID == "" && obs.AgentID == "" && (rec.Type == endpointTypeScanOnly || rec.Type == endpointTypeUpdateOnly) &&
				strings.EqualFold(rec.Host, obs.Host) {
				match = true
			}
			if match {
				obs.CanonicalEndpointID = rec.ID
				matchedCanonical++
			}
		}
		if matchedCanonical > 1 {
			// Ambiguous host-only match: do not pick one canonical device.
			obs.CanonicalEndpointID = ""
		}
		state, rawState, scopeType, scopeValue, expired, expiredReason := updates.EffectiveForEndpoint(records, item.Platform, func(d updates.Disposition) bool {
			return matchesEndpoint(d, *obs)
		})
		obs.DispositionState, obs.DispositionRawState = state, rawState
		obs.DispositionScopeType, obs.DispositionScopeValue = scopeType, scopeValue
		obs.DispositionExpired, obs.DispositionExpiredReason = expired, expiredReason
		for _, d := range records {
			if matchesEndpoint(d, *obs) && d.ScopeType == "endpoint" {
				obs.DispositionReason = d.Reason
				break
			}
		}
	}
	// Gather update source records for the endpoints present on this update.
	sources := []model.UpdateSourceState{}
	if len(item.Observations) > 0 {
		if summaries, serr := s.updates.EndpointSummaries(ctx); serr == nil {
			seen := map[string]bool{}
			endpointIDs := map[string]bool{}
			for _, obs := range item.Observations {
				endpointIDs[obs.EndpointID] = true
			}
			for endpointID := range endpointIDs {
				if sum, ok := summaries[endpointID]; ok {
					for _, src := range sum.Sources {
						key := src.EndpointID + "|" + src.Provider + "|" + src.Source
						if seen[key] {
							continue
						}
						seen[key] = true
						sources = append(sources, src)
					}
				}
			}
		}
	}
	sort.Slice(sources, func(i, j int) bool {
		if sources[i].Host != sources[j].Host {
			return sources[i].Host < sources[j].Host
		}
		if sources[i].Provider != sources[j].Provider {
			return sources[i].Provider < sources[j].Provider
		}
		return sources[i].Source < sources[j].Source
	})
	return records, sources, nil
}

func parseDispositionOptionalTime(raw, field string) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return nil, fmt.Errorf("invalid_disposition_time:%s must be an RFC3339 timestamp", field)
	}
	u := t.UTC()
	return &u, nil
}

func parseDispositionTimes(req updateDispositionRequest) (*time.Time, *time.Time, error) {
	review, err := parseDispositionOptionalTime(req.ReviewAt, "review_at")
	if err != nil {
		return nil, nil, err
	}
	expires, err := parseDispositionOptionalTime(req.ExpiresAt, "expires_at")
	if err != nil {
		return nil, nil, err
	}
	if review != nil && expires != nil && expires.Before(*review) {
		return nil, nil, errors.New("invalid_disposition_time:expires_at must not be before review_at")
	}
	return review, expires, nil
}

// validateUpdateDispositionScope checks authorized scope input against the
// catalog item and current canonical endpoints. Group scope is explicitly
// deferred to Prompt 26; endpoint scope must identify an affected endpoint.
func (s *Server) validateUpdateDispositionScope(ctx context.Context, item *model.UpdateCatalogItem, scope updateDispositionScopeReq, endpoints []EndpointRecord) (string, string, *endpointQueryError) {
	scopeType := strings.ToLower(strings.TrimSpace(scope.Type))
	scopeValue := strings.TrimSpace(scope.Value)
	switch scopeType {
	case "global":
		if scopeValue != "" {
			return "", "", &endpointQueryError{code: "invalid_scope", message: "global scope must not include a value"}
		}
		return scopeType, "", nil
	case "platform":
		scopeValue = strings.ToLower(scopeValue)
		if scopeValue == "" {
			return "", "", &endpointQueryError{code: "invalid_scope", message: "platform scope requires a platform value"}
		}
		if !strings.EqualFold(scopeValue, item.Platform) {
			return "", "", &endpointQueryError{code: "scope_mismatch", message: fmt.Sprintf("platform scope %q does not match update platform %q", scopeValue, item.Platform)}
		}
		return scopeType, scopeValue, nil
	case "endpoint":
		if scopeValue == "" || !endpointValidID(scopeValue) {
			return "", "", &endpointQueryError{code: "invalid_scope", message: "endpoint scope requires a canonical endpoint id"}
		}
		var target *EndpointRecord
		for i := range endpoints {
			if endpoints[i].ID == scopeValue {
				target = &endpoints[i]
				break
			}
		}
		if target == nil {
			return "", "", &endpointQueryError{code: "endpoint_not_found", message: "endpoint scope does not match a canonical endpoint"}
		}
		affected := false
		for _, obs := range item.Observations {
			if updateObservationMatchesEndpoint(obs, *target) {
				affected = true
				break
			}
		}
		if !affected {
			return "", "", &endpointQueryError{code: "endpoint_not_affected", message: "endpoint scope does not have an observation for this update"}
		}
		return scopeType, scopeValue, nil
	case "group":
		return "", "", &endpointQueryError{code: "group_scope_unavailable", message: "group-scoped update dispositions arrive with persistent groups (Prompt 26); use global, platform or endpoint scope"}
	default:
		return "", "", &endpointQueryError{code: "invalid_scope", message: "scope type must be global, platform or endpoint"}
	}
}

func updateObservationMatchesEndpoint(obs model.UpdateObservation, rec EndpointRecord) bool {
	if rec.AgentID != "" && obs.AgentID != "" && strings.EqualFold(rec.AgentID, obs.AgentID) {
		return true
	}
	if rec.Type == endpointTypeScanOnly && rec.AgentID == "" && obs.AgentID == "" && strings.EqualFold(rec.Host, obs.Host) {
		return true
	}
	if rec.Type == endpointTypeUpdateOnly && rec.Host != "" && strings.EqualFold(rec.Host, obs.Host) && obs.AgentID == "" {
		return true
	}
	return false
}

func updateDispositionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, updates.ErrNotFound):
		writeError(w, http.StatusNotFound, "update_not_found", "no update catalog item with that identifier")
	case errors.Is(err, updates.ErrDispositionConflict):
		writeError(w, http.StatusConflict, "disposition_conflict", err.Error())
	case errors.Is(err, updates.ErrDispositionReasonRequired):
		writeError(w, http.StatusBadRequest, "reason_required", err.Error())
	case errors.Is(err, updates.ErrDispositionScopeUnsupported):
		writeError(w, http.StatusBadRequest, "group_scope_unavailable", err.Error())
	case errors.Is(err, updates.ErrDispositionScopeMismatch):
		writeError(w, http.StatusBadRequest, "scope_mismatch", err.Error())
	case errors.Is(err, updates.ErrDispositionInvalid):
		writeError(w, http.StatusBadRequest, "invalid_disposition", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "disposition_error", err.Error())
	}
}

func (s *Server) handleUpdateDispositionSet(w http.ResponseWriter, r *http.Request) {
	if s.updates == nil {
		writeError(w, http.StatusServiceUnavailable, "updates_unavailable", "update domain store is unavailable")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is too large or unreadable")
		return
	}
	var req updateDispositionRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	item, err := s.updates.GetCatalog(r.Context(), r.PathValue("id"))
	if err != nil {
		updateDispositionError(w, err)
		return
	}
	endpoints := []EndpointRecord{}
	if strings.EqualFold(strings.TrimSpace(req.Scope.Type), "endpoint") {
		endpoints, err = s.canonicalEndpointRecords(r.Context())
		if err != nil {
			s.writeDatasetError(w, err)
			return
		}
	}
	scopeType, scopeValue, verr := s.validateUpdateDispositionScope(r.Context(), &item, req.Scope, endpoints)
	if verr != nil {
		writeError(w, http.StatusBadRequest, verr.code, verr.message)
		return
	}
	reviewAt, expiresAt, terr := parseDispositionTimes(req)
	if terr != nil {
		writeError(w, http.StatusBadRequest, "invalid_disposition_time", strings.TrimPrefix(terr.Error(), "invalid_disposition_time:"))
		return
	}
	mutation, err := s.updates.SetDisposition(r.Context(), updates.DispositionInput{
		CatalogID: item.ID, ScopeType: scopeType, ScopeValue: scopeValue, State: req.State,
		Reason: req.Reason, Actor: s.actorName(r), PolicyRevision: s.updatePolicyRevision(r.Context()),
		ReviewAt: reviewAt, ExpiresAt: expiresAt, ExpectedVersion: req.ExpectedVersion,
	})
	if err != nil {
		updateDispositionError(w, err)
		return
	}
	if !mutation.Unchanged {
		detail := fmt.Sprintf("state=%s scope=%s", mutation.Disposition.EffectiveState, scopeType)
		if scopeValue != "" {
			detail += ":" + scopeValue
		}
		detail += fmt.Sprintf(" raw_state=%s version=%d policy_revision=%s",
			mutation.Disposition.State, mutation.Disposition.Version, mutation.Disposition.PolicyRevision)
		if req.Reason != "" {
			detail += " reason=" + updateTruncate(strings.TrimSpace(req.Reason), 160)
		}
		s.audit(r, "update.disposition", item.ID, detail)
	}
	writeJSON(w, http.StatusOK, updateDispositionResponse{
		Disposition: mutation.Disposition, Created: mutation.Created, Unchanged: mutation.Unchanged,
		TasksCreated: 0, ApprovalIsNotAuthorization: true,
	})
}

func (s *Server) handleUpdateDispositionsGet(w http.ResponseWriter, r *http.Request) {
	if s.updates == nil {
		writeError(w, http.StatusServiceUnavailable, "updates_unavailable", "update domain store is unavailable")
		return
	}
	item, err := s.updates.GetCatalog(r.Context(), r.PathValue("id"))
	if err != nil {
		updateDispositionError(w, err)
		return
	}
	records, err := s.updates.ListDispositionsForUpdate(r.Context(), item.ID)
	if err != nil {
		updateDispositionError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, updateDispositionsListResponse{
		UpdateID: item.ID, IdentityKey: item.IdentityKey, RevisionBound: "catalog_identity_key",
		Disposition: updates.SummarizeDispositions(records, item.EndpointCount), Items: records,
	})
}

func updateDispositionBulkTargets(s *Server, ctx context.Context, req updateDispositionBulkRequest) ([]model.UpdateCatalogItem, string, error) {
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		if len(req.UpdateIDs) > 0 {
			mode = "explicit_ids"
		} else if req.Criteria != nil {
			mode = "all_matching"
		} else {
			return nil, "", &endpointQueryError{code: "empty_selection", message: "select updates or provide matching criteria"}
		}
	}
	if mode != "explicit_ids" && mode != "all_matching" {
		return nil, "", &endpointQueryError{code: "invalid_selection_mode", message: "mode must be explicit_ids or all_matching"}
	}
	if len(req.UpdateIDs) > 10000 {
		return nil, "", &endpointQueryError{code: "invalid_selection", message: "too many explicit update ids (limit 10000)"}
	}
	seen := map[string]bool{}
	ids := make([]string, 0, len(req.UpdateIDs))
	for _, raw := range req.UpdateIDs {
		id := strings.TrimSpace(raw)
		if id == "" || !endpointValidID(id) {
			return nil, "", &endpointQueryError{code: "invalid_update_id", message: "explicit update id is empty or malformed"}
		}
		if seen[id] {
			return nil, "", &endpointQueryError{code: "duplicate_update_id", message: "explicit update id set contains a duplicate"}
		}
		seen[id] = true
		ids = append(ids, id)
	}
	excludeSeen := map[string]bool{}
	for _, raw := range req.ExcludeIDs {
		id := strings.TrimSpace(raw)
		if id == "" || !endpointValidID(id) {
			return nil, "", &endpointQueryError{code: "invalid_update_id", message: "excluded update id is empty or malformed"}
		}
		if excludeSeen[id] {
			return nil, "", &endpointQueryError{code: "duplicate_update_id", message: "excluded update id set contains a duplicate"}
		}
		excludeSeen[id] = true
	}
	if mode == "explicit_ids" {
		if len(ids) == 0 {
			return nil, "", &endpointQueryError{code: "empty_selection", message: "select at least one update"}
		}
		if len(excludeSeen) > 0 {
			return nil, "", &endpointQueryError{code: "invalid_selection", message: "exclusions apply only to all_matching selections; remove them from explicit ids"}
		}
		items := make([]model.UpdateCatalogItem, 0, len(ids))
		var unknown []string
		for _, id := range ids {
			item, err := s.updates.GetCatalog(ctx, id)
			if errors.Is(err, updates.ErrNotFound) {
				unknown = append(unknown, id)
				continue
			}
			if err != nil {
				return nil, "", err
			}
			enriched := []model.UpdateCatalogItem{item}
			if err := s.enrichUpdateCatalogItems(ctx, enriched); err != nil {
				return nil, "", err
			}
			items = append(items, enriched[0])
		}
		if len(unknown) > 0 {
			return nil, "", &bulkUnknownError{ids: unknown}
		}
		sort.SliceStable(items, func(i, j int) bool { return items[i].ID < items[j].ID })
		return items, mode, nil
	}
	// all_matching: resolve criteria with the same server-side workbench filters.
	filter := updateWorkbenchFilter{}
	if req.Criteria != nil {
		filter = *req.Criteria
	}
	normalized, ferr := normalizeUpdateWorkbenchFilter(filter)
	if ferr != nil {
		return nil, "", ferr
	}
	base, _, gerr := s.updateCatalogFilterForGroup(ctx, nil, normalized.baseCatalogFilter(), s.opts.Now())
	if gerr != nil {
		return nil, "", gerr
	}
	items, err := s.allUpdateCatalogItems(ctx, base)
	if err != nil {
		return nil, "", err
	}
	if err := s.enrichUpdateCatalogItems(ctx, items); err != nil {
		return nil, "", err
	}
	matched := make([]model.UpdateCatalogItem, 0, len(items))
	for i := range items {
		if updateItemMatchesFilter(&items[i], normalized) && !excludeSeen[items[i].ID] {
			matched = append(matched, items[i])
		}
	}
	if len(matched) == 0 {
		return nil, "", &endpointQueryError{code: "empty_selection", message: "no updates match this selection after exclusions"}
	}
	if len(matched) > 10000 {
		return nil, "", &endpointQueryError{code: "invalid_selection", message: "selection exceeds 10000 updates; narrow the filters"}
	}
	sort.SliceStable(matched, func(i, j int) bool { return matched[i].ID < matched[j].ID })
	return matched, mode, nil
}

type bulkUnknownError struct{ ids []string }

func (e *bulkUnknownError) Error() string {
	return "some explicit update ids do not match a catalog item: " + strings.Join(e.ids, ", ")
}

func (s *Server) handleUpdateDispositionBulk(w http.ResponseWriter, r *http.Request) {
	if s.updates == nil {
		writeError(w, http.StatusServiceUnavailable, "updates_unavailable", "update domain store is unavailable")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is too large or unreadable")
		return
	}
	var req updateDispositionBulkRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	items, _, terr := updateDispositionBulkTargets(s, r.Context(), req)
	if terr != nil {
		var unk *bulkUnknownError
		if errors.As(terr, &unk) {
			writeJSON(w, http.StatusNotFound, map[string]any{
				"error": "some explicit update ids do not match a catalog item",
				"code":  "update_not_found", "unknown_ids": unk.ids,
			})
			return
		}
		eq := &endpointQueryError{}
		if errors.As(terr, &eq) {
			writeError(w, http.StatusBadRequest, eq.code, eq.message)
			return
		}
		writeError(w, http.StatusInternalServerError, "disposition_error", terr.Error())
		return
	}
	reviewAt, expiresAt, perr := parseDispositionTimes(updateDispositionRequest{ReviewAt: req.ReviewAt, ExpiresAt: req.ExpiresAt})
	if perr != nil {
		writeError(w, http.StatusBadRequest, "invalid_disposition_time", strings.TrimPrefix(perr.Error(), "invalid_disposition_time:"))
		return
	}
	// Prevalidate scope and input for every target before mutating so a bulk
	// action does not silently apply to only part of the selection.
	var validationErrors []updateDispositionBulkValidationError
	endpoints := []EndpointRecord{}
	if strings.EqualFold(strings.TrimSpace(req.Scope.Type), "endpoint") {
		endpoints, err = s.canonicalEndpointRecords(r.Context())
		if err != nil {
			s.writeDatasetError(w, err)
			return
		}
	}
	type validated struct {
		item  model.UpdateCatalogItem
		scope string
		value string
	}
	plan := make([]validated, 0, len(items))
	for i := range items {
		scopeType, scopeValue, verr := s.validateUpdateDispositionScope(r.Context(), &items[i], req.Scope, endpoints)
		if verr != nil {
			validationErrors = append(validationErrors, updateDispositionBulkValidationError{
				UpdateID: items[i].ID, Code: verr.code, Message: verr.message,
			})
			continue
		}
		plan = append(plan, validated{item: items[i], scope: scopeType, value: scopeValue})
	}
	if len(validationErrors) > 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "bulk disposition validation failed; no updates were changed",
			"code":  "bulk_validation_failed", "errors": validationErrors,
		})
		return
	}
	policyRevision := s.updatePolicyRevision(r.Context())
	actor := s.actorName(r)
	results := make([]updateDispositionBulkItemResult, 0, len(plan))
	created, updatedCount, unchanged := 0, 0, 0
	for _, p := range plan {
		mutation, serr := s.updates.SetDisposition(r.Context(), updates.DispositionInput{
			CatalogID: p.item.ID, ScopeType: p.scope, ScopeValue: p.value, State: req.State,
			Reason: req.Reason, Actor: actor, PolicyRevision: policyRevision,
			ReviewAt: reviewAt, ExpiresAt: expiresAt,
		})
		if serr != nil {
			results = append(results, updateDispositionBulkItemResult{UpdateID: p.item.ID, Error: serr.Error()})
			writeJSON(w, http.StatusInternalServerError, map[string]any{
				"error": "bulk disposition stopped after a storage error",
				"code":  "disposition_error", "results": results,
				"created": created, "updated": updatedCount, "unchanged": unchanged,
			})
			return
		}
		result := updateDispositionBulkItemResult{UpdateID: p.item.ID, Disposition: mutation.Disposition, Created: mutation.Created, Unchanged: mutation.Unchanged}
		results = append(results, result)
		switch {
		case mutation.Created:
			created++
		case mutation.Unchanged:
			unchanged++
		default:
			updatedCount++
		}
		if !mutation.Unchanged {
			detail := fmt.Sprintf("state=%s scope=%s", mutation.Disposition.EffectiveState, p.scope)
			if p.value != "" {
				detail += ":" + p.value
			}
			detail += fmt.Sprintf(" raw_state=%s version=%d policy_revision=%s bulk=true",
				mutation.Disposition.State, mutation.Disposition.Version, mutation.Disposition.PolicyRevision)
			if req.Reason != "" {
				detail += " reason=" + updateTruncate(strings.TrimSpace(req.Reason), 160)
			}
			s.audit(r, "update.disposition", p.item.ID, detail)
		}
	}
	writeJSON(w, http.StatusOK, updateDispositionBulkResponse{
		Total: len(plan), Created: created, Updated: updatedCount, Unchanged: unchanged,
		Results: results, TasksCreated: 0,
	})
}

// ensure the workbench list handler satisfies the old route method name.
var _ = context.Background

// enrichEndpointUpdateObservations adds shared catalog identity/title fields and
// effective per-endpoint disposition to one endpoint's update observations so
// endpoint detail tables do not need one request per observation.
func (s *Server) enrichEndpointUpdateObservations(ctx context.Context, result *updates.EndpointUpdatesResult) error {
	if s == nil || s.updates == nil || result == nil || len(result.Items) == 0 {
		return nil
	}
	dispositions, _ := s.updates.AllDispositions(ctx)
	items := map[string]model.UpdateCatalogItem{}
	agentIndex := s.loadApplicationAgentIndex(ctx)
	for i := range result.Items {
		obs := &result.Items[i]
		item, ok := items[obs.CatalogID]
		if !ok {
			loaded, err := s.updates.GetCatalog(ctx, obs.CatalogID)
			if err != nil {
				if errors.Is(err, updates.ErrNotFound) {
					continue
				}
				return err
			}
			items[obs.CatalogID] = loaded
			item = loaded
		}
		obs.UpdateID, obs.PackageName, obs.Architecture = item.UpdateID, item.PackageName, item.Architecture
		obs.KB, obs.TargetVersion, obs.Title = item.KB, item.TargetVersion, item.Title
		obs.Vendor, obs.Severity = item.Vendor, item.Severity
		if len(obs.CVEs) == 0 {
			obs.CVEs = append([]string(nil), item.CVEs...)
		}
		records := dispositions[item.IdentityKey]
		state, rawState, scopeType, scopeValue, expired, expiredReason := updates.EffectiveForEndpoint(records, item.Platform, func(d updates.Disposition) bool {
			if d.ScopeType != "endpoint" {
				return false
			}
			return strings.EqualFold(d.ScopeValue, obs.AgentID) || strings.EqualFold(d.ScopeValue, obs.EndpointID) || strings.EqualFold(d.ScopeValue, obs.Host)
		})
		obs.DispositionState, obs.DispositionRawState = state, rawState
		obs.DispositionScopeType, obs.DispositionScopeValue = scopeType, scopeValue
		obs.DispositionExpired, obs.DispositionExpiredReason = expired, expiredReason
		s.applyApplicationAdapterEligibility(item.Provider, item.UpdateID, obs, agentIndex)
	}
	return nil
}
