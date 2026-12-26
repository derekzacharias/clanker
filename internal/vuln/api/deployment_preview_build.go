package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchplan"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/updates"
	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

type deploymentPreviewError struct {
	status  int
	code    string
	message string
	extra   map[string]any
}

func (e *deploymentPreviewError) Error() string { return e.message }

func deploymentErr(status int, code, message string, extra ...map[string]any) *deploymentPreviewError {
	var merged map[string]any
	if len(extra) > 0 && len(extra[0]) > 0 {
		merged = extra[0]
	}
	return &deploymentPreviewError{status: status, code: code, message: message, extra: merged}
}

func writeDeploymentPreviewError(w http.ResponseWriter, err error) bool {
	var pe *deploymentPreviewError
	if !errors.As(err, &pe) {
		return false
	}
	if len(pe.extra) > 0 {
		payload := map[string]any{"error": pe.message, "code": pe.code}
		for k, v := range pe.extra {
			payload[k] = v
		}
		writeJSON(w, pe.status, payload)
		return true
	}
	writeError(w, pe.status, pe.code, pe.message)
	return true
}

func deploymentPreviewID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "PVW-" + strings.ToUpper(hex.EncodeToString(b[:])), nil
}

func deploymentSortedUnique(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func deploymentSortedUniqueFold(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		key := strings.ToLower(v)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		li, lj := strings.ToLower(out[i]), strings.ToLower(out[j])
		if li == lj {
			return out[i] < out[j]
		}
		return li < lj
	})
	return out
}

func deploymentNormalizeSelection(req DeploymentPreviewRequest, now time.Time) (DeploymentPreviewRequest, error) {
	var out DeploymentPreviewRequest
	out.UpdateSnapshotVersion = strings.TrimSpace(req.UpdateSnapshotVersion)
	out.EndpointSnapshotVersion = strings.TrimSpace(req.EndpointSnapshotVersion)
	if len(req.UpdateIDs) > 0 && req.UpdateFilter != nil {
		return out, deploymentErr(http.StatusBadRequest, "invalid_selection", "provide update_ids or update_filter, not both")
	}
	if len(req.UpdateIDs) == 0 && req.UpdateFilter == nil {
		return out, deploymentErr(http.StatusBadRequest, "update_selection_required", "provide update_ids or update_filter to select updates")
	}
	if len(req.EndpointIDs) > 0 && req.EndpointFilter != nil {
		return out, deploymentErr(http.StatusBadRequest, "invalid_selection", "provide endpoint_ids or endpoint_filter, not both")
	}
	if len(req.GroupIDs) > 0 && (len(req.EndpointIDs) > 0 || req.EndpointFilter != nil) {
		return out, deploymentErr(http.StatusBadRequest, "invalid_selection", "provide group_ids, endpoint_ids or endpoint_filter, not more than one inclusion source")
	}
	if len(req.EndpointIDs) == 0 && req.EndpointFilter == nil && len(req.GroupIDs) == 0 {
		return out, deploymentErr(http.StatusBadRequest, "endpoint_selection_required", "provide group_ids, endpoint_ids or endpoint_filter to select endpoints")
	}
	const maxSelectionIDs = 10000
	if req.UpdateFilter != nil {
		f := *req.UpdateFilter
		nf, err := normalizeUpdateWorkbenchFilter(f)
		if err != nil {
			return out, deploymentErr(http.StatusBadRequest, "invalid_update_filter", err.Error())
		}
		out.UpdateFilter = &nf
	} else {
		if len(req.UpdateIDs) > maxSelectionIDs {
			return out, deploymentErr(http.StatusBadRequest, "too_many_updates", fmt.Sprintf("at most %d update ids may be selected", maxSelectionIDs))
		}
		seen := map[string]bool{}
		ids := make([]string, 0, len(req.UpdateIDs))
		for _, raw := range req.UpdateIDs {
			id := strings.TrimSpace(raw)
			if id == "" || len(id) > 256 {
				return out, deploymentErr(http.StatusBadRequest, "invalid_update_id", "update id is empty or too long")
			}
			if seen[id] {
				return out, deploymentErr(http.StatusBadRequest, "duplicate_update_id", "update_ids contains a duplicate id")
			}
			seen[id] = true
			ids = append(ids, id)
		}
		sort.Strings(ids)
		out.UpdateIDs = ids
	}
	if req.EndpointFilter != nil {
		c := *req.EndpointFilter
		if len(c.IDs) > 0 {
			return out, deploymentErr(http.StatusBadRequest, "invalid_selection", "endpoint_filter must not include ids; use endpoint_ids for explicit endpoints")
		}
		if err := c.normalizeAndValidate(now); err != nil {
			return out, deploymentErr(http.StatusBadRequest, "invalid_endpoint_filter", err.Error())
		}
		out.EndpointFilter = &c
	} else {
		if len(req.EndpointIDs) > maxSelectionIDs {
			return out, deploymentErr(http.StatusBadRequest, "too_many_endpoints", fmt.Sprintf("at most %d endpoint ids may be selected", maxSelectionIDs))
		}
		seen := map[string]bool{}
		ids := make([]string, 0, len(req.EndpointIDs))
		for _, raw := range req.EndpointIDs {
			id := strings.TrimSpace(raw)
			if !endpointValidID(id) {
				return out, deploymentErr(http.StatusBadRequest, "invalid_endpoint_id", "endpoint id is not a valid canonical identifier")
			}
			if seen[id] {
				return out, deploymentErr(http.StatusBadRequest, "duplicate_endpoint_id", "endpoint_ids contains a duplicate id")
			}
			seen[id] = true
			ids = append(ids, id)
		}
		sort.Strings(ids)
		out.EndpointIDs = ids
	}
	if len(req.GroupIDs) > 0 {
		if len(req.GroupIDs) > 100 {
			return out, deploymentErr(http.StatusBadRequest, "too_many_groups", "at most 100 endpoint groups may be selected")
		}
		out.GroupIDs = deploymentSortedUniqueFold(req.GroupIDs)
	}
	if len(req.ExcludeGroupIDs) > 100 {
		return out, deploymentErr(http.StatusBadRequest, "too_many_groups", "at most 100 endpoint groups may be excluded")
	}
	out.ExcludeGroupIDs = deploymentSortedUniqueFold(req.ExcludeGroupIDs)
	var err error
	for _, raw := range req.UpdateExcludeIDs {
		id := strings.TrimSpace(raw)
		if id == "" || len(id) > 256 {
			return out, deploymentErr(http.StatusBadRequest, "invalid_update_id", "update exclude id is empty or too long")
		}
		out.UpdateExcludeIDs = append(out.UpdateExcludeIDs, id)
	}
	out.UpdateExcludeIDs = deploymentSortedUnique(out.UpdateExcludeIDs)
	for _, raw := range req.EndpointExcludeIDs {
		id := strings.TrimSpace(raw)
		if !endpointValidID(id) {
			return out, deploymentErr(http.StatusBadRequest, "invalid_endpoint_id", "endpoint exclude id is not a valid canonical identifier")
		}
		out.EndpointExcludeIDs = append(out.EndpointExcludeIDs, id)
	}
	out.EndpointExcludeIDs = deploymentSortedUnique(out.EndpointExcludeIDs)
	out.WindowStart = strings.TrimSpace(req.WindowStart)
	out.WindowEnd = strings.TrimSpace(req.WindowEnd)
	out.ScheduledFor = strings.TrimSpace(req.ScheduledFor)
	out.RebootPolicy = strings.ToLower(strings.TrimSpace(req.RebootPolicy))
	out.Name = strings.TrimSpace(req.Name)
	if len(out.Name) > 160 {
		out.Name = out.Name[:160]
	}
	out.MaxConcurrency = req.MaxConcurrency
	out.CanaryCount = req.CanaryCount
	out.StopOnFailure = req.StopOnFailure
	out.ExpiresInMinutes = req.ExpiresInMinutes
	if err != nil {
		return out, err
	}
	return out, nil
}

func resolveDeploymentSchedule(req DeploymentPreviewRequest, policy patchPolicy, now time.Time) (DeploymentSchedule, error) {
	now = now.UTC()
	sched := DeploymentSchedule{Timezone: "UTC"}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Update deployment"
	}
	sched.Name = name
	if (strings.TrimSpace(req.WindowStart) == "") != (strings.TrimSpace(req.WindowEnd) == "") {
		return sched, deploymentErr(http.StatusBadRequest, "invalid_schedule", "window_start and window_end must be provided together")
	}
	if strings.TrimSpace(req.WindowStart) == "" {
		base := now.Truncate(time.Minute)
		if policy.WindowStartUTC != "" {
			t, err := time.Parse("15:04", policy.WindowStartUTC)
			if err == nil {
				start := time.Date(now.Year(), now.Month(), now.Day(), t.Hour(), t.Minute(), 0, 0, time.UTC)
				if !start.Add(time.Duration(policy.WindowMinutes) * time.Minute).After(now) {
					start = start.Add(24 * time.Hour)
				}
				base = start
			}
		}
		sched.WindowStart = base
		sched.WindowEnd = base.Add(time.Duration(policy.WindowMinutes) * time.Minute)
	} else {
		start, err := time.Parse(time.RFC3339, strings.TrimSpace(req.WindowStart))
		if err != nil {
			return sched, deploymentErr(http.StatusBadRequest, "invalid_schedule", "window_start must be RFC3339")
		}
		end, err := time.Parse(time.RFC3339, strings.TrimSpace(req.WindowEnd))
		if err != nil || !end.After(start) {
			return sched, deploymentErr(http.StatusBadRequest, "invalid_schedule", "window_end must be RFC3339 and after window_start")
		}
		start, end = start.UTC(), end.UTC()
		if !end.After(now) {
			return sched, deploymentErr(http.StatusBadRequest, "schedule_expired", "maintenance window has already ended")
		}
		sched.WindowStart, sched.WindowEnd = start, end
	}
	if raw := strings.TrimSpace(req.ScheduledFor); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return sched, deploymentErr(http.StatusBadRequest, "invalid_schedule", "scheduled_for must be RFC3339")
		}
		t = t.UTC()
		if !t.Before(sched.WindowEnd) {
			return sched, deploymentErr(http.StatusBadRequest, "invalid_schedule", "scheduled_for must be before window_end")
		}
		sched.ScheduledFor = &t
	}
	reboot := strings.ToLower(strings.TrimSpace(req.RebootPolicy))
	if reboot == "" {
		reboot = strings.ToLower(strings.TrimSpace(policy.RebootPolicy))
	}
	if reboot == "" {
		reboot = "manual"
	}
	switch reboot {
	case "manual", "defer", "automatic":
	default:
		return sched, deploymentErr(http.StatusBadRequest, "invalid_schedule", "reboot_policy must be manual, defer or automatic")
	}
	sched.RebootPolicy = reboot
	maxConcurrency := policy.MaxConcurrency
	if req.MaxConcurrency != nil {
		if *req.MaxConcurrency < 1 || *req.MaxConcurrency > 100 {
			return sched, deploymentErr(http.StatusBadRequest, "invalid_schedule", "max_concurrency must be between 1 and 100")
		}
		maxConcurrency = *req.MaxConcurrency
	}
	if maxConcurrency < 1 || maxConcurrency > 100 {
		return sched, deploymentErr(http.StatusBadRequest, "invalid_schedule", "max_concurrency must be between 1 and 100")
	}
	sched.MaxConcurrency = maxConcurrency
	canary := policy.CanaryCount
	if req.CanaryCount != nil {
		if *req.CanaryCount < 0 || *req.CanaryCount > 100 {
			return sched, deploymentErr(http.StatusBadRequest, "invalid_schedule", "canary_count must be between 0 and 100")
		}
		canary = *req.CanaryCount
	}
	if canary < 0 || canary > 100 {
		return sched, deploymentErr(http.StatusBadRequest, "invalid_schedule", "canary_count must be between 0 and 100")
	}
	sched.CanaryCount = canary
	sched.StopOnFailure = true
	if req.StopOnFailure != nil {
		sched.StopOnFailure = *req.StopOnFailure
	}
	return sched, nil
}

func deploymentUpdateFromItem(item model.UpdateCatalogItem) DeploymentUpdate {
	cves := deploymentSortedUniqueFold(item.CVEs)
	appID, appChannel := "", ""
	if strings.EqualFold(item.Provider, winapps.ProviderWindowsApp) || strings.EqualFold(item.Source, winapps.EdgeSource) {
		if parsedID, parsedChannel, _, err := winapps.ParseUpdateID(item.UpdateID); err == nil {
			appID, appChannel = parsedID, parsedChannel
		}
	}
	return DeploymentUpdate{
		CatalogID: item.ID, IdentityKey: item.IdentityKey, UpdateID: item.UpdateID,
		Revision: strings.TrimSpace(item.Revision), Provider: item.Provider, Platform: item.Platform,
		Source: item.Source, Title: item.Title, Vendor: item.Vendor, Severity: item.Severity,
		PackageName: item.PackageName, Architecture: item.Architecture, KB: item.KB,
		KBs: deploymentSortedUniqueFold(item.KBs), Product: item.Product, Build: item.Build,
		ApplicationID: appID, ApplicationChannel: appChannel,
		TargetVersion: item.TargetVersion, TargetBuild: item.TargetBuild,
		Classifications: deploymentSortedUniqueFold(item.Classifications), CVEs: cves,
		Supersedes:   deploymentSortedUniqueFold(item.Supersedes),
		SupersededBy: deploymentSortedUniqueFold(item.SupersededBy),
		ReleaseDate:  item.ReleaseDate, Deployable: item.Deployable,
		ExpectedRestart: item.ExpectedRestart,
	}
}

func deploymentUpdatesSnapshotVersion(items []DeploymentUpdate) string {
	ordered := append([]DeploymentUpdate(nil), items...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].CatalogID < ordered[j].CatalogID })
	raw, err := json.Marshal(ordered)
	if err != nil {
		raw = []byte("[]")
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (s *Server) resolveDeploymentUpdates(ctx context.Context, req DeploymentPreviewRequest) ([]model.UpdateCatalogItem, error) {
	if s.updates == nil {
		return nil, deploymentErr(http.StatusServiceUnavailable, "updates_unavailable", "update domain store is unavailable")
	}
	excluded := map[string]bool{}
	for _, id := range req.UpdateExcludeIDs {
		excluded[id] = true
	}
	byID := map[string]model.UpdateCatalogItem{}
	if req.UpdateFilter != nil {
		base, _, gerr := s.updateCatalogFilterForGroup(ctx, nil, req.UpdateFilter.baseCatalogFilter(), s.opts.Now())
		if gerr != nil {
			var eq *endpointQueryError
			if errors.As(gerr, &eq) {
				return nil, deploymentErr(http.StatusBadRequest, eq.code, eq.message)
			}
			return nil, gerr
		}
		all, err := s.allUpdateCatalogItems(ctx, base)
		if err != nil {
			return nil, err
		}
		if err := s.enrichUpdateCatalogItems(ctx, all); err != nil {
			return nil, err
		}
		for i := range all {
			item := all[i]
			if excluded[item.ID] || excluded[item.IdentityKey] || excluded[item.UpdateID] {
				continue
			}
			if !updateItemMatchesFilter(&item, *req.UpdateFilter) {
				continue
			}
			byID[item.ID] = item
		}
	} else {
		items := make([]model.UpdateCatalogItem, 0, len(req.UpdateIDs))
		for _, id := range req.UpdateIDs {
			if excluded[id] {
				continue
			}
			item, err := s.updates.GetCatalog(ctx, id)
			if errors.Is(err, updates.ErrNotFound) {
				return nil, deploymentErr(http.StatusBadRequest, "unknown_update_id",
					"one or more update_ids do not match the update catalog", map[string]any{"unknown_ids": []string{id}})
			}
			if err != nil {
				return nil, err
			}
			if excluded[item.ID] || excluded[item.IdentityKey] || excluded[item.UpdateID] {
				continue
			}
			items = append(items, item)
		}
		if err := s.enrichUpdateCatalogItems(ctx, items); err != nil {
			return nil, err
		}
		for _, item := range items {
			byID[item.ID] = item
		}
	}
	out := make([]model.UpdateCatalogItem, 0, len(byID))
	for _, item := range byID {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

type deploymentEndpointSelection struct {
	Records          []EndpointRecord
	GroupRefs        []DeploymentGroupRef
	ExcludeGroupRefs []DeploymentGroupRef
}

func deploymentGroupRefFromRef(ref EndpointGroupRef) DeploymentGroupRef {
	return DeploymentGroupRef{ID: ref.ID, Name: ref.Name, Mode: ref.Mode, Revision: ref.Revision, Builtin: ref.Builtin, Archived: ref.Archived, MemberCount: ref.MemberCount}
}

func deploymentGroupRefsFromResolution(res endpointGroupResolution) ([]DeploymentGroupRef, []DeploymentGroupRef) {
	inc := make([]DeploymentGroupRef, 0, len(res.IncludeRefs))
	for _, r := range res.IncludeRefs {
		inc = append(inc, deploymentGroupRefFromRef(r))
	}
	exc := make([]DeploymentGroupRef, 0, len(res.ExcludeRefs))
	for _, r := range res.ExcludeRefs {
		exc = append(exc, deploymentGroupRefFromRef(r))
	}
	sort.SliceStable(inc, func(i, j int) bool { return strings.ToLower(inc[i].ID) < strings.ToLower(inc[j].ID) })
	sort.SliceStable(exc, func(i, j int) bool { return strings.ToLower(exc[i].ID) < strings.ToLower(exc[j].ID) })
	return inc, exc
}

func deploymentResolveGroupError(err error) error {
	var eq *endpointQueryError
	if errors.As(err, &eq) {
		return deploymentErr(http.StatusBadRequest, eq.code, eq.message)
	}
	return err
}

func (s *Server) resolveDeploymentEndpointSelection(ctx context.Context, req DeploymentPreviewRequest, now time.Time, allowArchived bool) (deploymentEndpointSelection, error) {
	records, err := s.canonicalEndpointRecords(ctx)
	if err != nil {
		return deploymentEndpointSelection{}, err
	}
	byID := map[string]EndpointRecord{}
	for i := range records {
		byID[records[i].ID] = records[i]
	}
	excluded := map[string]bool{}
	for _, id := range req.EndpointExcludeIDs {
		excluded[id] = true
	}
	// Top-level exclude_group_ids always remove endpoints from the final
	// selected set, after inclusion has been resolved.
	topExcludeRes, err := s.resolveEndpointGroups(ctx, records, nil, req.ExcludeGroupIDs, allowArchived, true)
	if err != nil {
		return deploymentEndpointSelection{}, deploymentResolveGroupError(err)
	}
	for id := range topExcludeRes.ExcludedIDs {
		excluded[strings.ToLower(id)] = true
	}
	topExcludeRefs := []DeploymentGroupRef{}
	for _, r := range topExcludeRes.ExcludeRefs {
		topExcludeRefs = append(topExcludeRefs, deploymentGroupRefFromRef(r))
	}
	out := deploymentEndpointSelection{GroupRefs: []DeploymentGroupRef{}, ExcludeGroupRefs: topExcludeRefs}
	selected := make([]EndpointRecord, 0)
	addRecord := func(rec EndpointRecord) {
		if len(excluded) > 0 {
			if excluded[rec.ID] || excluded[strings.ToLower(rec.ID)] {
				return
			}
		}
		selected = append(selected, rec)
	}
	if len(req.GroupIDs) > 0 {
		res, gerr := s.resolveEndpointGroups(ctx, records, req.GroupIDs, nil, allowArchived, true)
		if gerr != nil {
			return deploymentEndpointSelection{}, deploymentResolveGroupError(gerr)
		}
		inc, _ := deploymentGroupRefsFromResolution(res)
		out.GroupRefs = inc
		sorted := append([]EndpointRecord(nil), records...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
		for i := range sorted {
			if res.AllowedIDs[strings.ToLower(sorted[i].ID)] {
				addRecord(sorted[i])
			}
		}
	} else if req.EndpointFilter != nil {
		c := *req.EndpointFilter
		includeIDs, excludeIDs := endpointFilterGroupIDs(c)
		var allowed map[string]bool
		if len(includeIDs) > 0 {
			res, gerr := s.resolveEndpointGroups(ctx, records, includeIDs, nil, allowArchived, true)
			if gerr != nil {
				return deploymentEndpointSelection{}, deploymentResolveGroupError(gerr)
			}
			inc, _ := deploymentGroupRefsFromResolution(res)
			out.GroupRefs = inc
			allowed = res.AllowedIDs
		}
		if len(excludeIDs) > 0 {
			res, gerr := s.resolveEndpointGroups(ctx, records, nil, excludeIDs, allowArchived, true)
			if gerr != nil {
				return deploymentEndpointSelection{}, deploymentResolveGroupError(gerr)
			}
			for _, r := range res.ExcludeRefs {
				topExcludeRefs = append(topExcludeRefs, deploymentGroupRefFromRef(r))
			}
			for id := range res.ExcludedIDs {
				excluded[strings.ToLower(id)] = true
			}
		}
		for id := range topExcludeRes.ExcludedIDs {
			excluded[strings.ToLower(id)] = true
		}
		out.ExcludeGroupRefs = topExcludeRefs
		matcher := newEndpointFilterMatcher(c)
		sorted := append([]EndpointRecord(nil), records...)
		sortEndpointRecords(sorted, "host")
		for i := range sorted {
			if allowed != nil && !allowed[strings.ToLower(sorted[i].ID)] {
				continue
			}
			if !matcher.matches(&sorted[i]) {
				continue
			}
			addRecord(sorted[i])
		}
	} else {
		unknown := []string{}
		for _, id := range req.EndpointIDs {
			if excluded[id] || excluded[strings.ToLower(id)] {
				continue
			}
			rec, ok := byID[id]
			if !ok {
				unknown = append(unknown, id)
				continue
			}
			selected = append(selected, rec)
		}
		if len(unknown) > 0 {
			return deploymentEndpointSelection{}, deploymentErr(http.StatusBadRequest, "unknown_endpoint_id",
				"one or more endpoint_ids do not match a canonical endpoint record",
				map[string]any{"unknown_ids": unknown, "invalid_ids": []string{}})
		}
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].ID < selected[j].ID })
	// Deduplicate while preserving deterministic order (explicit IDs are unique,
	// group unions are inherently deduplicated by ID).
	dedup := make([]EndpointRecord, 0, len(selected))
	seen := map[string]bool{}
	for _, rec := range selected {
		if seen[rec.ID] {
			continue
		}
		seen[rec.ID] = true
		dedup = append(dedup, rec)
	}
	out.Records = dedup
	if out.GroupRefs == nil {
		out.GroupRefs = []DeploymentGroupRef{}
	}
	if out.ExcludeGroupRefs == nil {
		out.ExcludeGroupRefs = []DeploymentGroupRef{}
	}
	sort.SliceStable(out.GroupRefs, func(i, j int) bool {
		return strings.ToLower(out.GroupRefs[i].ID) < strings.ToLower(out.GroupRefs[j].ID)
	})
	sort.SliceStable(out.ExcludeGroupRefs, func(i, j int) bool {
		return strings.ToLower(out.ExcludeGroupRefs[i].ID) < strings.ToLower(out.ExcludeGroupRefs[j].ID)
	})
	return out, nil
}

func (s *Server) resolveDeploymentEndpoints(ctx context.Context, req DeploymentPreviewRequest, now time.Time) ([]EndpointRecord, error) {
	sel, err := s.resolveDeploymentEndpointSelection(ctx, req, now, false)
	if err != nil {
		return nil, err
	}
	return sel.Records, nil
}

func deploymentCapabilityDigest(cap *patchwire.PatchCapability) string {
	if cap == nil {
		return "none"
	}
	raw, err := json.Marshal(cap)
	if err != nil {
		raw = []byte("{}")
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func deploymentEndpointFromRecord(rec EndpointRecord, ag *fleet.Agent, now time.Time) DeploymentEndpoint {
	ep := DeploymentEndpoint{
		ID: rec.ID, Host: rec.Host, AgentID: rec.AgentID, Type: rec.Type,
		Lifecycle: rec.Lifecycle, Connectivity: rec.Connectivity,
		OS: rec.OS, OSVersion: rec.OSVersion, OSFamily: rec.OSFamily, Arch: rec.Arch,
		ManagedPatching: rec.ManagedPatching, Capabilities: deploymentSortedUniqueFold(rec.Capabilities),
		PatchStatus: rec.PatchStatus, RebootPending: rec.RebootPending,
		RebootPendingReasons:  deploymentSortedUniqueFold(rec.RebootPendingReasons),
		PatchCapabilityDigest: "none",
		Updates: DeploymentEndpointUpdates{
			EndpointID: rec.Updates.EndpointID, Host: rec.Updates.Host,
			Status: rec.Updates.Status, Freshness: rec.Updates.Freshness,
			Reported: rec.Updates.Reported, Stale: rec.Updates.Stale,
			ObservedAt: rec.Updates.ObservedAt,
		},
	}
	if ag != nil {
		ready, reason := agentPatchReadiness(*ag)
		ep.CapabilityReady, ep.CapabilityReason = ready, reason
		ep.PatchCapabilityDigest = deploymentCapabilityDigest(ag.PatchCapability)
	} else {
		ep.CapabilityReady = false
		ep.CapabilityReason = "agent_record_missing"
	}
	return ep
}

func deploymentDispositionForEndpoint(records []updates.Disposition, platform string, rec EndpointRecord, now time.Time) DeploymentDisposition {
	var ep, plat, glob *updates.Disposition
	for i := range records {
		d := &records[i]
		switch d.ScopeType {
		case "endpoint":
			if strings.EqualFold(d.ScopeValue, rec.AgentID) || strings.EqualFold(d.ScopeValue, rec.ID) ||
				strings.EqualFold(d.ScopeValue, rec.Host) {
				if ep == nil || d.UpdatedAt.After(ep.UpdatedAt) {
					ep = d
				}
			}
		case "platform":
			if strings.EqualFold(d.ScopeValue, platform) && (plat == nil || d.UpdatedAt.After(plat.UpdatedAt)) {
				plat = d
			}
		case "global":
			if glob == nil || d.UpdatedAt.After(glob.UpdatedAt) {
				glob = d
			}
		}
	}
	chosen := glob
	if plat != nil {
		chosen = plat
	}
	if ep != nil {
		chosen = ep
	}
	if chosen == nil {
		return DeploymentDisposition{State: updates.DispositionPending}
	}
	state := strings.ToLower(strings.TrimSpace(chosen.State))
	if state == "" {
		state = updates.DispositionPending
	}
	expired := false
	expiredReason := ""
	if chosen.ExpiresAt != nil && !chosen.ExpiresAt.IsZero() && !now.Before(chosen.ExpiresAt.UTC()) {
		expired = true
		expiredReason = "expired"
		state = updates.DispositionPending
	} else if chosen.ReviewAt != nil && !chosen.ReviewAt.IsZero() && !now.Before(chosen.ReviewAt.UTC()) {
		expired = true
		expiredReason = "review_due"
		state = updates.DispositionPending
	}
	return DeploymentDisposition{
		State: state, RawState: chosen.State, ScopeType: chosen.ScopeType, ScopeValue: chosen.ScopeValue,
		Reason: chosen.Reason, Actor: chosen.Actor, Version: chosen.Version,
		ReviewAt: chosen.ReviewAt, ExpiresAt: chosen.ExpiresAt, UpdatedAt: &chosen.UpdatedAt,
		Expired: expired, ExpiredReason: expiredReason,
	}
}

func deploymentEndpointBlock(rec EndpointRecord, ag *fleet.Agent, hasAgent bool) (reason, detail string) {
	if rec.Lifecycle != endpointLifecycleActive {
		return "endpoint_" + rec.Lifecycle, "endpoint lifecycle is " + rec.Lifecycle + endpointDetailSuffix(rec.LifecycleReason)
	}
	if rec.IdentityConflict {
		return "endpoint_identity_conflict", endpointFirstNonEmpty(rec.IdentityConflictReason, "canonical endpoint identity is conflicted")
	}
	if rec.HostnameCollision && rec.HostnameCollisionActive {
		return "endpoint_identity_conflict", "hostname collides with another active canonical endpoint; resolve identity before deployment"
	}
	if rec.Type != endpointTypeAgent || strings.TrimSpace(rec.AgentID) == "" {
		return "no_enrolled_agent", "deployment preview requires an active enrolled agent endpoint"
	}
	if hasAgent && ag == nil {
		return "agent_record_missing", "enrolled agent record is missing or unavailable"
	}
	if ag != nil && ag.Revoked {
		return "endpoint_revoked", "endpoint agent is revoked"
	}
	if !rec.ManagedPatching {
		return "endpoint_not_opted_in", "endpoint has not explicitly enabled managed patching"
	}
	if rec.Connectivity != "online" {
		return "endpoint_offline", "endpoint connectivity is " + rec.Connectivity + endpointDetailSuffix(rec.ConnectivityReason)
	}
	if strings.TrimSpace(rec.Host) == "" {
		return "endpoint_identity_conflict", "canonical endpoint has no host identity"
	}
	return "", ""
}

func endpointDetailSuffix(reason string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return ""
	}
	return " (" + reason + ")"
}

func deploymentPlanWarnings(plan patchplan.Plan) (all, dependency, removal []string) {
	all = deploymentSortedUniqueFold(plan.Warnings)
	for _, w := range all {
		low := strings.ToLower(w)
		if strings.Contains(low, "remove") || strings.Contains(low, "removal") || strings.Contains(low, "purge") || strings.Contains(low, "uninstall") {
			removal = append(removal, w)
		}
		if strings.Contains(low, "depend") || strings.Contains(low, "downgrade") || strings.Contains(low, "conflict") ||
			strings.Contains(low, "replace") || strings.Contains(low, "remove") || strings.Contains(low, "removal") ||
			strings.Contains(low, "purge") || strings.Contains(low, "uninstall") {
			dependency = append(dependency, w)
		}
	}
	return deploymentSortedUniqueFold(all), deploymentSortedUniqueFold(dependency), deploymentSortedUniqueFold(removal)
}

func deploymentUpdateSourceVersionExpected(req DeploymentPreviewRequest, selectedEndpoints []EndpointRecord, selectedUpdates []DeploymentUpdate) (string, string) {
	return deploymentUpdatesSnapshotVersion(selectedUpdates), endpointSnapshotVersion(selectedEndpoints)
}

type deploymentBuildMeta struct {
	ID                  string
	CreatedAt           time.Time
	ExpiresAt           time.Time
	Requester           string
	RequesterRole       string
	Schedule            DeploymentSchedule
	AllowArchivedGroups bool
}

func deploymentSelectionVersion(scope DeploymentPreviewScope) string {
	copyScope := scope
	copyScope.SelectionVersion = ""
	copyScope.UpdateSnapshotVersion = ""
	copyScope.EndpointSnapshotVersion = ""
	raw, err := json.Marshal(copyScope)
	if err != nil {
		raw = []byte("{}")
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func deploymentManifestDigest(m DeploymentPreviewManifest) string {
	copyManifest := m
	copyManifest.Digest = ""
	raw, err := json.Marshal(copyManifest)
	if err != nil {
		raw = []byte("{}")
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (s *Server) buildDeploymentManifest(ctx context.Context, req DeploymentPreviewRequest, meta deploymentBuildMeta) (DeploymentPreviewManifest, error) {
	now := s.opts.Now().UTC()
	selectedItems, err := s.resolveDeploymentUpdates(ctx, req)
	if err != nil {
		return DeploymentPreviewManifest{}, err
	}
	endpointSelection, err := s.resolveDeploymentEndpointSelection(ctx, req, now, meta.AllowArchivedGroups)
	if err != nil {
		return DeploymentPreviewManifest{}, err
	}
	selectedRecords := endpointSelection.Records
	selectedUpdates := make([]DeploymentUpdate, 0, len(selectedItems))
	itemByID := map[string]model.UpdateCatalogItem{}
	for _, item := range selectedItems {
		itemByID[item.ID] = item
		selectedUpdates = append(selectedUpdates, deploymentUpdateFromItem(item))
	}
	sort.Slice(selectedUpdates, func(i, j int) bool { return selectedUpdates[i].CatalogID < selectedUpdates[j].CatalogID })
	updateSnapshot := deploymentUpdatesSnapshotVersion(selectedUpdates)
	endpointSnapshot := endpointSnapshotVersion(selectedRecords)

	agentsByID := map[string]*fleet.Agent{}
	if s.fleet != nil {
		if agents, lerr := s.fleet.List(ctx); lerr == nil {
			for i := range agents {
				a := agents[i]
				agentsByID[a.ID] = &a
			}
		}
	}
	observations, err := s.updates.AllObservations(ctx)
	if err != nil {
		return DeploymentPreviewManifest{}, err
	}
	findObservation := func(catalogID string, rec EndpointRecord) (updates.DetailedObservation, bool) {
		for _, obs := range observations {
			if obs.CatalogID != catalogID {
				continue
			}
			if rec.AgentID != "" {
				if strings.EqualFold(obs.AgentID, rec.AgentID) ||
					strings.EqualFold(obs.EndpointID, "agent:"+rec.AgentID) {
					return obs, true
				}
				continue
			}
			if rec.Type == endpointTypeScanOnly && obs.AgentID == "" &&
				strings.EqualFold(obs.EndpointID, "host:"+rec.Host) {
				return obs, true
			}
		}
		return updates.DetailedObservation{}, false
	}
	allDispositions, _ := s.updates.AllDispositions(ctx)

	selectedEndpoints := make([]DeploymentEndpoint, 0, len(selectedRecords))
	endpointBlocked := map[string]DeploymentExclusion{}
	for _, rec := range selectedRecords {
		ag := agentsByID[rec.AgentID]
		selectedEndpoints = append(selectedEndpoints, deploymentEndpointFromRecord(rec, ag, now))
		reason, detail := deploymentEndpointBlock(rec, ag, s.fleet != nil)
		if reason != "" {
			endpointBlocked[rec.ID] = DeploymentExclusion{
				Scope: "endpoint", EndpointID: rec.ID, Host: rec.Host, Reason: reason, Detail: detail,
				Lifecycle: rec.Lifecycle,
			}
		}
	}

	targets := make([]DeploymentTarget, 0)
	exclusions := make([]DeploymentExclusion, 0)
	for _, rec := range selectedRecords {
		if blocked, ok := endpointBlocked[rec.ID]; ok {
			exclusions = append(exclusions, blocked)
			continue
		}
		ag := agentsByID[rec.AgentID]
		for _, item := range selectedItems {
			obs, ok := findObservation(item.ID, rec)
			if !ok {
				reason := "not_offered"
				detail := "update is not offered on this endpoint in the selected snapshot"
				if !rec.Updates.Reported {
					reason = "updates_unknown"
					detail = "endpoint has not reported update evidence yet"
				} else if rec.Updates.Status != model.UpdateSourceFreshComplete {
					reason = "source_" + rec.Updates.Status
					detail = endpointFirstNonEmpty(rec.Updates.Reason, "endpoint update source status is "+rec.Updates.Status)
				}
				exclusions = append(exclusions, DeploymentExclusion{
					Scope: "target", UpdateID: item.UpdateID, CatalogID: item.ID, IdentityKey: item.IdentityKey,
					EndpointID: rec.ID, Host: rec.Host, Reason: reason, Detail: detail,
					SourceStatus: rec.Updates.Status, State: model.UpdateStateUnknown,
				})
				continue
			}
			obsState := strings.ToLower(strings.TrimSpace(obs.State))
			if obsState == "" {
				obsState = model.UpdateStateUnknown
			}
			if obsState != model.UpdateStateOffered {
				exclusions = append(exclusions, DeploymentExclusion{
					Scope: "target", UpdateID: item.UpdateID, CatalogID: item.ID, IdentityKey: item.IdentityKey,
					EndpointID: rec.ID, Host: rec.Host, Reason: "update_" + obsState,
					Detail:       "update observation state is " + obsState,
					SourceStatus: obs.SourceStatus, State: obsState,
				})
				continue
			}
			if obs.SourceStatus != model.UpdateSourceFreshComplete {
				exclusions = append(exclusions, DeploymentExclusion{
					Scope: "target", UpdateID: item.UpdateID, CatalogID: item.ID, IdentityKey: item.IdentityKey,
					EndpointID: rec.ID, Host: rec.Host, Reason: "source_" + obs.SourceStatus,
					Detail:       "update source freshness is " + obs.SourceStatus + "; source metadata is not fresh_complete",
					SourceStatus: obs.SourceStatus, State: obsState,
				})
				continue
			}
			disp := deploymentDispositionForEndpoint(allDispositions[item.IdentityKey], item.Platform, rec, now)
			if disp.State == updates.DispositionHeld || disp.State == updates.DispositionDeclined {
				exclusions = append(exclusions, DeploymentExclusion{
					Scope: "target", UpdateID: item.UpdateID, CatalogID: item.ID, IdentityKey: item.IdentityKey,
					EndpointID: rec.ID, Host: rec.Host, Reason: "disposition_" + disp.State,
					Detail:       endpointFirstNonEmpty(disp.Reason, "update disposition is "+disp.State),
					SourceStatus: obs.SourceStatus, State: obsState, DispositionState: disp.State,
				})
				continue
			}
			installed := strings.TrimSpace(obs.InstalledVersion)
			candidate := patchplan.UpdateCandidateInput{
				Asset: rec.Host, Provider: item.Provider, Platform: item.Platform,
				UpdateID: item.UpdateID, Revision: item.Revision, PackageName: item.PackageName,
				Architecture: item.Architecture, KB: item.KB, TargetVersion: item.TargetVersion,
				TargetBuild: item.TargetBuild, Product: item.Product, Title: item.Title, Vendor: item.Vendor,
				Severity: item.Severity, Source: item.Source, InstalledVersion: installed,
				OfferedVersion:  endpointFirstNonEmpty(obs.OfferedVersion, item.TargetVersion),
				Classifications: item.Classifications, CVEs: obs.CVEs,
				Supersedes:      item.Supersedes,
				ExpectedRestart: obs.ExpectedRestart || item.ExpectedRestart,
			}
			plan := patchplan.Build(patchplan.InputFromUpdateCandidate(candidate))
			platform, kind, manager, planReason, targetOK := managedPlanTarget(plan)
			if !targetOK {
				reason := "plan_not_ready"
				if plan.Kind == patchplan.KindUnsupported || strings.Contains(strings.ToLower(planReason), "initially supports") {
					reason = "unsupported_target"
				}
				exclusions = append(exclusions, DeploymentExclusion{
					Scope: "target", UpdateID: item.UpdateID, CatalogID: item.ID, IdentityKey: item.IdentityKey,
					EndpointID: rec.ID, Host: rec.Host, Reason: reason, Detail: planReason,
					SourceStatus: obs.SourceStatus, State: obsState, DispositionState: disp.State,
				})
				continue
			}
			if plan.Manager == winapps.EdgeManager {
				if rel, ok := winapps.Default().FindRelease(plan.ApplicationID, plan.ApplicationChannel, plan.PackageArchitecture, plan.Target); !ok {
					exclusions = append(exclusions, DeploymentExclusion{
						Scope: "target", UpdateID: item.UpdateID, CatalogID: item.ID, IdentityKey: item.IdentityKey,
						EndpointID: rec.ID, Host: rec.Host, Reason: "unsupported_target",
						Detail:       "Microsoft Edge release is not in the curated trusted catalog",
						SourceStatus: obs.SourceStatus, State: obsState, DispositionState: disp.State,
					})
					continue
				} else if winapps.IsStale(rel, now) {
					exclusions = append(exclusions, DeploymentExclusion{
						Scope: "target", UpdateID: item.UpdateID, CatalogID: item.ID, IdentityKey: item.IdentityKey,
						EndpointID: rec.ID, Host: rec.Host, Reason: "stale_update_data",
						Detail:       "curated Microsoft Edge release metadata is stale; refresh the allowlisted release record",
						SourceStatus: obs.SourceStatus, State: obsState, DispositionState: disp.State,
					})
					continue
				}
			}
			if ag == nil {
				exclusions = append(exclusions, DeploymentExclusion{
					Scope: "target", UpdateID: item.UpdateID, CatalogID: item.ID, IdentityKey: item.IdentityKey,
					EndpointID: rec.ID, Host: rec.Host, Reason: "agent_record_missing",
					Detail: "enrolled agent record is missing", SourceStatus: obs.SourceStatus, State: obsState,
					DispositionState: disp.State,
				})
				continue
			}
			if ready, capReason := managedAgentEligibilityForApplication(*ag, platform, manager, plan.ApplicationID, plan.ApplicationChannel, plan.PackageArchitecture); !ready {
				if strings.TrimSpace(capReason) == "" {
					capReason = patchwire.BlockedReasonUnknownStatus
				}
				exclusions = append(exclusions, DeploymentExclusion{
					Scope: "target", UpdateID: item.UpdateID, CatalogID: item.ID, IdentityKey: item.IdentityKey,
					EndpointID: rec.ID, Host: rec.Host, Reason: capReason,
					Detail:       patchwire.CapabilityBlockedMessage(capReason, rec.Host),
					SourceStatus: obs.SourceStatus, State: obsState, DispositionState: disp.State,
				})
				continue
			}
			warnings, depWarnings, removalWarnings := deploymentPlanWarnings(plan)
			restart := plan.Restart.Required
			restartImpact := "no_restart_required"
			if restart {
				restartImpact = "restart_required"
			}
			target := DeploymentTarget{
				TargetKey: rec.ID + "|" + item.ID, CatalogID: item.ID, IdentityKey: item.IdentityKey,
				EndpointID: rec.ID, AgentID: rec.AgentID, Host: rec.Host,
				UpdateID: endpointFirstNonEmpty(plan.UpdateID, item.UpdateID), Revision: endpointFirstNonEmpty(plan.UpdateRevision, item.Revision),
				Provider: item.Provider, Platform: platform, Manager: manager, Kind: kind,
				PackageName:         endpointFirstNonEmpty(plan.PackageName, item.PackageName),
				Product:             endpointFirstNonEmpty(plan.Product, item.Product),
				ApplicationID:       plan.ApplicationID,
				ApplicationChannel:  plan.ApplicationChannel,
				PackageArchitecture: endpointFirstNonEmpty(plan.PackageArchitecture, item.Architecture),
				KB:                  endpointFirstNonEmpty(plan.KB, item.KB), KBs: deploymentSortedUniqueFold(item.KBs),
				InstalledVersion: installed, OfferedVersion: candidate.OfferedVersion,
				TargetVersion: plan.Target, TargetBuild: plan.TargetBuild,
				Title: item.Title, Vendor: item.Vendor, Severity: item.Severity, Source: item.Source,
				Classifications: deploymentSortedUniqueFold(item.Classifications),
				CVEs:            deploymentSortedUniqueFold(obs.CVEs),
				SourceStatus:    obs.SourceStatus, ObservedAt: obs.ObservedAt.UTC(),
				SnapshotObservedAt: obs.ObservedAt.UTC(), Disposition: disp,
				RestartRequired: restart, RebootPending: rec.RebootPending, RestartImpact: restartImpact,
				ActionID: plan.ActionID, ActionKey: plan.ActionKey,
				PlanStatus: string(plan.Status), PlanReadiness: string(plan.Readiness),
				PlanReason: plan.Reason, PlanSummary: plan.Summary,
				Warnings: warnings, DependencyWarnings: depWarnings, RemovalWarnings: removalWarnings,
			}
			if target.KB == "" && len(target.KBs) > 0 {
				target.KB = target.KBs[0]
			}
			targets = append(targets, target)
		}
	}
	sort.Slice(targets, func(i, j int) bool {
		ei, ej := strings.ToLower(targets[i].EndpointID), strings.ToLower(targets[j].EndpointID)
		if ei != ej {
			return ei < ej
		}
		if targets[i].EndpointID != targets[j].EndpointID {
			return targets[i].EndpointID < targets[j].EndpointID
		}
		if targets[i].CatalogID != targets[j].CatalogID {
			return targets[i].CatalogID < targets[j].CatalogID
		}
		return targets[i].TargetKey < targets[j].TargetKey
	})
	// Remove duplicate ActionID targets deterministically (same corrective
	// action on the same endpoint) so confirmed operations are unique.
	seenActions := map[string]bool{}
	dedupedTargets := make([]DeploymentTarget, 0, len(targets))
	for _, t := range targets {
		key := strings.ToLower(t.Host) + "|" + t.ActionID
		if seenActions[key] {
			exclusions = append(exclusions, DeploymentExclusion{
				Scope: "target", UpdateID: t.UpdateID, CatalogID: t.CatalogID, IdentityKey: t.IdentityKey,
				EndpointID: t.EndpointID, Host: t.Host, Reason: "duplicate_action_target",
				Detail:       "another selected update resolves to the same corrective action on this endpoint",
				SourceStatus: t.SourceStatus, State: model.UpdateStateOffered, DispositionState: t.Disposition.State,
			})
			continue
		}
		seenActions[key] = true
		dedupedTargets = append(dedupedTargets, t)
	}
	targets = dedupedTargets
	sort.Slice(exclusions, func(i, j int) bool {
		a, b := exclusions[i], exclusions[j]
		keys := func(x DeploymentExclusion) []string {
			return []string{x.Scope, x.EndpointID, x.CatalogID, x.UpdateID, x.Host, x.Reason, x.Detail}
		}
		ka, kb := keys(a), keys(b)
		for n := range ka {
			if ka[n] != kb[n] {
				return ka[n] < kb[n]
			}
		}
		return false
	})

	// Canaries and batches follow the existing campaign grouping exactly:
	// endpoint groups ordered deterministically; batch 1 holds canary endpoints,
	// then each batch holds at most max_concurrency endpoints.
	groupOrder := make([]string, 0)
	groupByLower := map[string][]int{}
	hostByLower := map[string]string{}
	for i := range targets {
		key := strings.ToLower(targets[i].EndpointID)
		if _, ok := groupByLower[key]; !ok {
			groupOrder = append(groupOrder, key)
		}
		groupByLower[key] = append(groupByLower[key], i)
		hostByLower[key] = targets[i].Host
	}
	sort.Strings(groupOrder)
	resolvedCanary := meta.Schedule.CanaryCount
	if resolvedCanary > len(groupOrder) {
		resolvedCanary = len(groupOrder)
	}
	canaryShortfall := ""
	if meta.Schedule.CanaryCount > len(groupOrder) && meta.Schedule.CanaryCount > 0 {
		canaryShortfall = fmt.Sprintf("requested %d canaries but only %d distinct eligible endpoint(s) qualify; canary_count resolved to %d",
			meta.Schedule.CanaryCount, len(groupOrder), resolvedCanary)
	}
	canaries := DeploymentCanaries{
		Requested: meta.Schedule.CanaryCount, Resolved: resolvedCanary, Shortfall: canaryShortfall,
		EndpointIDs: []string{}, Hosts: []string{},
	}
	for i := 0; i < resolvedCanary; i++ {
		canaries.EndpointIDs = append(canaries.EndpointIDs, groupOrder[i])
		canaries.Hosts = append(canaries.Hosts, hostByLower[groupOrder[i]])
	}
	batches := make([]DeploymentBatch, 0)
	batchNo := 1
	groupIdx := 0
	addBatch := func(keys []string, canary bool) {
		b := DeploymentBatch{Batch: batchNo, Canary: canary, EndpointIDs: []string{}, Hosts: []string{}, TargetKeys: []string{}}
		for _, key := range keys {
			b.EndpointIDs = append(b.EndpointIDs, key)
			b.Hosts = append(b.Hosts, hostByLower[key])
			for _, idx := range groupByLower[key] {
				targets[idx].Batch = batchNo
				targets[idx].Canary = canary
				b.TargetKeys = append(b.TargetKeys, targets[idx].TargetKey)
			}
		}
		batches = append(batches, b)
		batchNo++
	}
	if resolvedCanary > 0 {
		keys := append([]string(nil), groupOrder[:resolvedCanary]...)
		addBatch(keys, true)
		groupIdx = resolvedCanary
	}
	for groupIdx < len(groupOrder) {
		end := groupIdx + meta.Schedule.MaxConcurrency
		if end > len(groupOrder) {
			end = len(groupOrder)
		}
		keys := append([]string(nil), groupOrder[groupIdx:end]...)
		addBatch(keys, false)
		groupIdx = end
	}

	scope := DeploymentPreviewScope{
		UpdateIDs: append([]string(nil), req.UpdateIDs...), UpdateFilter: req.UpdateFilter,
		UpdateExcludeIDs: append([]string(nil), req.UpdateExcludeIDs...),
		EndpointIDs:      append([]string(nil), req.EndpointIDs...), EndpointFilter: req.EndpointFilter,
		GroupIDs: append([]string(nil), req.GroupIDs...), ExcludeGroupIDs: append([]string(nil), req.ExcludeGroupIDs...),
		GroupRefs:             append([]DeploymentGroupRef(nil), endpointSelection.GroupRefs...),
		ExcludeGroupRefs:      append([]DeploymentGroupRef(nil), endpointSelection.ExcludeGroupRefs...),
		EndpointExcludeIDs:    append([]string(nil), req.EndpointExcludeIDs...),
		UpdateSnapshotVersion: updateSnapshot, EndpointSnapshotVersion: endpointSnapshot,
		SelectedUpdateIDs: []string{}, SelectedEndpointIDs: []string{},
	}
	if len(req.UpdateIDs) > 0 {
		scope.UpdateMode = endpointSelectionModeExplicitIDs
	} else {
		scope.UpdateMode = "filtered"
	}
	if len(req.GroupIDs) > 0 {
		scope.EndpointMode = "groups"
	} else if len(req.EndpointIDs) > 0 {
		scope.EndpointMode = endpointSelectionModeExplicitIDs
	} else {
		scope.EndpointMode = "filtered"
	}
	for _, u := range selectedUpdates {
		scope.SelectedUpdateIDs = append(scope.SelectedUpdateIDs, u.CatalogID)
	}
	for _, ep := range selectedEndpoints {
		scope.SelectedEndpointIDs = append(scope.SelectedEndpointIDs, ep.ID)
	}
	sort.Strings(scope.SelectedUpdateIDs)
	sort.Strings(scope.SelectedEndpointIDs)
	scope.SelectionVersion = deploymentSelectionVersion(scope)

	summary := DeploymentPreviewSummary{
		SelectedEndpoints: len(selectedEndpoints), SelectedUpdates: len(selectedUpdates),
		ExclusionsByReason: map[string]int{},
	}
	eligibleEndpointSet := map[string]bool{}
	eligibleUpdateSet := map[string]bool{}
	for _, t := range targets {
		eligibleEndpointSet[t.EndpointID] = true
		eligibleUpdateSet[t.CatalogID] = true
		if t.RestartRequired {
			summary.RestartRequiredTargets++
		}
		if len(t.CVEs) > 0 {
			summary.CVELinkedTargets++
		} else {
			summary.NoCVETargets++
		}
		if len(t.Warnings) > 0 || len(t.DependencyWarnings) > 0 || len(t.RemovalWarnings) > 0 {
			summary.WarnedTargets++
		}
	}
	summary.EligibleTargets = len(targets)
	summary.EligibleEndpoints = len(eligibleEndpointSet)
	summary.ExcludedEndpoints = summary.SelectedEndpoints - summary.EligibleEndpoints
	summary.EligibleUpdates = len(eligibleUpdateSet)
	summary.IneligibleUpdates = summary.SelectedUpdates - summary.EligibleUpdates
	for _, ex := range exclusions {
		if ex.Scope == "endpoint" {
			summary.EndpointExclusions++
		} else {
			summary.TargetExclusions++
			summary.ExcludedTargets++
		}
		summary.ExclusionsByReason[ex.Reason]++
	}
	manifest := DeploymentPreviewManifest{
		Version: deploymentPreviewVersion, ID: meta.ID, CreatedAt: meta.CreatedAt.UTC(), ExpiresAt: meta.ExpiresAt.UTC(),
		Requester: meta.Requester, RequesterRole: meta.RequesterRole,
		PolicyRevision: s.updatePolicyRevision(ctx), Scope: scope, Schedule: meta.Schedule,
		SelectedUpdates: selectedUpdates, SelectedEndpoints: selectedEndpoints,
		Targets: targets, Exclusions: exclusions, Canaries: canaries, Batches: batches,
		Summary: summary,
		Warnings: []string{
			"Native dependency and removal preflight runs immediately before installation; any package removal, downgrade outside rollback or out-of-scope dependency change is rejected by the adapter.",
		},
		Notice: deploymentPreviewNotice,
	}
	manifest.Digest = deploymentManifestDigest(manifest)
	return manifest, nil
}
