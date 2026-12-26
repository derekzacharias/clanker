package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/groups"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/updates"
)

const (
	groupSourceBuiltin    = "builtin"
	groupSourcePersistent = "persistent"
)

type EndpointGroupRef struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Mode        string     `json:"mode"`
	Revision    int        `json:"revision"`
	Builtin     bool       `json:"builtin,omitempty"`
	Archived    bool       `json:"archived,omitempty"`
	MemberCount int        `json:"member_count"`
	EvaluatedAt *time.Time `json:"evaluated_at,omitempty"`
}

type endpointGroupSummary struct {
	ID              string        `json:"id"`
	Scope           string        `json:"scope"`
	Name            string        `json:"name"`
	Description     string        `json:"description"`
	Mode            string        `json:"mode"`
	Filter          groups.Filter `json:"filter"`
	MemberIDs       []string      `json:"member_ids"`
	ExcludeIDs      []string      `json:"exclude_ids"`
	Revision        int           `json:"revision"`
	Builtin         bool          `json:"builtin"`
	Archived        bool          `json:"archived"`
	CreatedBy       string        `json:"created_by,omitempty"`
	UpdatedBy       string        `json:"updated_by,omitempty"`
	CreatedAt       *time.Time    `json:"created_at,omitempty"`
	UpdatedAt       *time.Time    `json:"updated_at,omitempty"`
	ArchivedAt      *time.Time    `json:"archived_at,omitempty"`
	ArchivedBy      string        `json:"archived_by,omitempty"`
	LastEvaluatedAt *time.Time    `json:"last_evaluated_at,omitempty"`
	EvaluatedAt     time.Time     `json:"evaluated_at"`
	MemberCount     int           `json:"member_count"`
	ExcludedCount   int           `json:"excluded_count"`
	UnresolvedCount int           `json:"unresolved_count"`
}

type endpointGroupMemberView struct {
	ID               string   `json:"id"`
	Host             string   `json:"host"`
	AgentID          string   `json:"agent_id,omitempty"`
	Type             string   `json:"type"`
	OSFamily         string   `json:"os_family"`
	DistroID         string   `json:"distro_id,omitempty"`
	Arch             string   `json:"arch"`
	OSDisplay        string   `json:"os,omitempty"`
	Lifecycle        string   `json:"lifecycle"`
	Connectivity     string   `json:"connectivity"`
	AssessmentStatus string   `json:"assessment_status"`
	Freshness        string   `json:"freshness"`
	PatchStatus      string   `json:"patch_status"`
	Compliance       string   `json:"compliance"`
	Capabilities     []string `json:"capabilities,omitempty"`
	Tags             []string `json:"tags,omitempty"`
	Managed          bool     `json:"managed_patching"`
	HasUpdates       bool     `json:"has_updates"`
	RebootPending    bool     `json:"reboot_pending"`
	Failure          bool     `json:"failure"`
	NeedsUpdates     bool     `json:"needs_updates"`
	NeedsAttention   bool     `json:"needs_attention"`
}

type endpointGroupListResponse struct {
	Items       []endpointGroupSummary `json:"items"`
	Total       int                    `json:"total"`
	GeneratedAt string                 `json:"generated_at"`
}

type endpointGroupDetailResponse struct {
	endpointGroupSummary
	Revisions []groups.Revision `json:"revisions,omitempty"`
}

type endpointGroupMembersResponse struct {
	Group         endpointGroupSummary      `json:"group"`
	Revision      int                       `json:"revision"`
	Mode          string                    `json:"mode"`
	EvaluatedAt   time.Time                 `json:"evaluated_at"`
	Total         int                       `json:"total"`
	Page          int                       `json:"page"`
	PageSize      int                       `json:"page_size"`
	Pages         int                       `json:"pages"`
	Members       []endpointGroupMemberView `json:"members"`
	Exclusions    []groups.Exclusion        `json:"exclusions"`
	UnresolvedIDs []string                  `json:"unresolved_ids"`
}

type endpointGroupPreviewRequest struct {
	Name             string        `json:"name"`
	Description      string        `json:"description"`
	Scope            string        `json:"scope"`
	Mode             string        `json:"mode"`
	Filter           groups.Filter `json:"filter"`
	MemberIDs        []string      `json:"member_ids"`
	ExcludeIDs       []string      `json:"exclude_ids"`
	Page             int           `json:"page"`
	PageSize         int           `json:"page_size"`
	ExpectedRevision *int          `json:"expected_revision,omitempty"`
}

type endpointGroupPreviewResponse struct {
	Valid         bool                      `json:"valid"`
	Mode          string                    `json:"mode"`
	EvaluatedAt   time.Time                 `json:"evaluated_at"`
	Total         int                       `json:"total"`
	ExcludedCount int                       `json:"excluded_count"`
	UnresolvedIDs []string                  `json:"unresolved_ids"`
	Page          int                       `json:"page"`
	PageSize      int                       `json:"page_size"`
	Pages         int                       `json:"pages"`
	Members       []endpointGroupMemberView `json:"members"`
	Exclusions    []groups.Exclusion        `json:"exclusions"`
	Warnings      []string                  `json:"warnings"`
}

func groupMemberView(m groups.Member) endpointGroupMemberView {
	return endpointGroupMemberView{
		ID: m.ID, Host: m.Host, AgentID: m.AgentID, Type: m.Type, OSFamily: m.OSFamily,
		DistroID: m.DistroID, Arch: m.Arch, OSDisplay: m.OSDisplay, Lifecycle: m.Lifecycle,
		Connectivity: m.Connectivity, AssessmentStatus: m.AssessmentStatus, Freshness: m.Freshness,
		PatchStatus: m.PatchStatus, Compliance: m.Compliance, Capabilities: append([]string(nil), m.Capabilities...),
		Tags:    append([]string(nil), m.Tags...),
		Managed: m.Managed, HasUpdates: m.HasUpdates, RebootPending: m.RebootPending, Failure: m.Failure,
		NeedsUpdates: m.NeedsUpdates, NeedsAttention: m.NeedsAttention,
	}
}

func endpointToGroupMember(rec *EndpointRecord) groups.Member {
	osDisplay := strings.TrimSpace(strings.Join([]string{rec.OS, rec.OSVersion}, " "))
	return groups.Member{
		ID: rec.ID, Host: rec.Host, AgentID: rec.AgentID, Type: rec.Type,
		OSFamily: rec.OSFamily, DistroID: rec.DistroID, Arch: rec.Arch, OSDisplay: osDisplay,
		Lifecycle: rec.Lifecycle, Connectivity: rec.Connectivity,
		AssessmentStatus: rec.AssessmentStatus, Freshness: rec.Freshness,
		PatchStatus: rec.PatchStatus, Compliance: rec.Compliance,
		Capabilities: append([]string(nil), rec.Capabilities...),
		Tags:         append([]string(nil), rec.Tags...),
		Managed:      rec.ManagedPatching, HasUpdates: rec.Updates.Counts.Offered > 0, RebootPending: rec.RebootPending,
		Failure: endpointRecordFailure(rec), NeedsUpdates: rec.NeedsUpdates, NeedsAttention: rec.NeedsAttention,
	}
}

// evaluateGroup evaluates current rules for active groups, but archived groups
// prefer their frozen member ID snapshot so later fleet changes do not expand
// historical membership. Current exclusions/unresolved IDs remain visible.
func evaluateGroup(g groups.Group, members []groups.Member) groups.MemberResult {
	orig := groups.Evaluate(g, members)
	if !g.Archived() || len(g.ArchivedMemberIDs) == 0 {
		return orig
	}
	byID := map[string]groups.Member{}
	for _, m := range members {
		byID[strings.ToLower(m.ID)] = m
	}
	seen := map[string]bool{}
	frozen := make([]groups.Member, 0, len(g.ArchivedMemberIDs))
	unresolved := append([]string(nil), orig.UnresolvedIDs...)
	seenUnresolved := map[string]bool{}
	for _, id := range unresolved {
		seenUnresolved[strings.ToLower(id)] = true
	}
	for _, id := range g.ArchivedMemberIDs {
		key := strings.ToLower(strings.TrimSpace(id))
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		if m, ok := byID[key]; ok {
			frozen = append(frozen, m)
			continue
		}
		if !seenUnresolved[key] {
			seenUnresolved[key] = true
			unresolved = append(unresolved, id)
		}
	}
	sort.SliceStable(frozen, func(i, j int) bool { return strings.ToLower(frozen[i].ID) < strings.ToLower(frozen[j].ID) })
	sort.Strings(unresolved)
	return groups.MemberResult{
		Members: frozen, Total: len(frozen), Exclusions: orig.Exclusions, UnresolvedIDs: unresolved,
	}
}

func groupMembersFromRecords(records []EndpointRecord) []groups.Member {
	out := make([]groups.Member, 0, len(records))
	for i := range records {
		out = append(out, endpointToGroupMember(&records[i]))
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].ID) < strings.ToLower(out[j].ID) })
	return out
}

func groupIsBuiltin(id string) bool { return groups.IsBuiltinID(id) }

func normalizeGroupIDs(raw []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func builtinGroup(id string) (groups.Group, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, g := range groups.BuiltinGroups() {
		if g.ID == id {
			return g, true
		}
	}
	return groups.Group{}, false
}

func (s *Server) resolveGroup(ctx context.Context, id string) (groups.Group, error) {
	id = strings.TrimSpace(id)
	if b, ok := builtinGroup(id); ok {
		return b, nil
	}
	if s.groups == nil {
		return groups.Group{}, fmt.Errorf("endpoint group store is unavailable")
	}
	return s.groups.Get(ctx, id)
}

func groupRefFromEval(g groups.Group, res groups.MemberResult, now time.Time, builtin bool) EndpointGroupRef {
	t := now.UTC()
	ref := EndpointGroupRef{
		ID: g.ID, Name: g.Name, Mode: g.Mode, Revision: g.Revision, Builtin: builtin,
		Archived: g.Archived(), MemberCount: res.Total, EvaluatedAt: &t,
	}
	return ref
}

func groupSummaryFromEval(g groups.Group, res groups.MemberResult, now time.Time, builtin bool) endpointGroupSummary {
	out := endpointGroupSummary{
		ID: g.ID, Scope: g.Scope, Name: g.Name, Description: g.Description, Mode: g.Mode,
		Filter: g.Filter, MemberIDs: append([]string(nil), g.MemberIDs...), ExcludeIDs: append([]string(nil), g.ExcludeIDs...),
		Revision: g.Revision, Builtin: builtin, Archived: g.Archived(), CreatedBy: g.CreatedBy,
		UpdatedBy: g.UpdatedBy, ArchivedBy: g.ArchivedBy, ArchivedAt: g.ArchivedAt,
		LastEvaluatedAt: g.LastEvaluatedAt, EvaluatedAt: now.UTC(), MemberCount: res.Total,
		ExcludedCount: len(res.Exclusions), UnresolvedCount: len(res.UnresolvedIDs),
	}
	if !builtin {
		c, u := g.CreatedAt, g.UpdatedAt
		out.CreatedAt, out.UpdatedAt = &c, &u
	}
	if out.Filter.IsEmpty() {
		out.Filter = groups.Filter{}
	}
	if out.MemberIDs == nil {
		out.MemberIDs = []string{}
	}
	if out.ExcludeIDs == nil {
		out.ExcludeIDs = []string{}
	}
	return out
}

type endpointGroupResolution struct {
	AllowedIDs    map[string]bool
	ExcludedIDs   map[string]bool
	IncludeRefs   []EndpointGroupRef
	ExcludeRefs   []EndpointGroupRef
	IncludeGroups []groups.Group
}

// resolveEndpointGroups evaluates include/exclude group IDs against canonical
// records. Include groups form a union deduplicated by immutable endpoint ID;
// exclude groups are then removed from that union. Unknown or archived groups
// fail closed when used for targeting; archived groups are still readable for
// history when allowArchived is true (members endpoint), but never for new
// targeting.
func (s *Server) resolveEndpointGroups(ctx context.Context, records []EndpointRecord, includeIDs, excludeIDs []string, allowArchived bool, touch bool) (endpointGroupResolution, error) {
	members := groupMembersFromRecords(records)
	now := s.opts.Now().UTC()
	out := endpointGroupResolution{AllowedIDs: map[string]bool{}, ExcludedIDs: map[string]bool{}, IncludeRefs: []EndpointGroupRef{}, ExcludeRefs: []EndpointGroupRef{}}
	seenInclude := map[string]bool{}
	for _, raw := range includeIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		key := strings.ToLower(id)
		if seenInclude[key] {
			continue
		}
		seenInclude[key] = true
		g, err := s.resolveGroup(ctx, id)
		if errors.Is(err, groups.ErrNotFound) {
			return out, &endpointQueryError{code: "unknown_group_id", message: "endpoint group not found: " + id}
		}
		if err != nil {
			return out, err
		}
		if g.Archived() && !allowArchived {
			return out, &endpointQueryError{code: "group_archived", message: "endpoint group is archived and cannot be used for new targeting: " + g.Name}
		}
		builtin := groupIsBuiltin(g.ID)
		res := evaluateGroup(g, members)
		if touch && !builtin && !g.Archived() && s.groups != nil {
			_ = s.groups.TouchEvaluation(ctx, g.ID, now)
		}
		out.IncludeRefs = append(out.IncludeRefs, groupRefFromEval(g, res, now, builtin))
		out.IncludeGroups = append(out.IncludeGroups, g)
		for _, id := range groups.MembershipIDs(res) {
			out.AllowedIDs[id] = true
		}
	}
	removed := map[string]bool{}
	for _, raw := range excludeIDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		key := strings.ToLower(id)
		if seenExcludeGroup(key, out.ExcludeRefs) {
			continue
		}
		g, err := s.resolveGroup(ctx, id)
		if errors.Is(err, groups.ErrNotFound) {
			return out, &endpointQueryError{code: "unknown_group_id", message: "endpoint group not found: " + id}
		}
		if err != nil {
			return out, err
		}
		if g.Archived() && !allowArchived {
			return out, &endpointQueryError{code: "group_archived", message: "endpoint group is archived and cannot be used for targeting exclusions: " + g.Name}
		}
		builtin := groupIsBuiltin(g.ID)
		res := evaluateGroup(g, members)
		if touch && !builtin && !g.Archived() && s.groups != nil {
			_ = s.groups.TouchEvaluation(ctx, g.ID, now)
		}
		out.ExcludeRefs = append(out.ExcludeRefs, groupRefFromEval(g, res, now, builtin))
		for _, id := range groups.MembershipIDs(res) {
			removed[id] = true
			out.ExcludedIDs[id] = true
		}
	}
	if len(out.IncludeRefs) > 0 {
		for id := range removed {
			delete(out.AllowedIDs, id)
		}
	} else if len(out.ExcludeRefs) > 0 {
		// Exclusions only are not a selection basis; callers that want
		// "everything except group X" use include all + exclude group X.
		out.AllowedIDs = map[string]bool{}
	}
	return out, nil
}

func seenExcludeGroup(key string, refs []EndpointGroupRef) bool {
	for _, r := range refs {
		if strings.EqualFold(r.ID, key) {
			return true
		}
	}
	return false
}

func endpointFilterGroupIDs(c endpointFilterCriteria) (include, exclude []string) {
	if c.Group != "" && !strings.EqualFold(c.Group, "all") {
		include = append(include, c.Group)
	}
	include = append(include, c.Groups...)
	exclude = append(exclude, c.ExcludeGroups...)
	return include, exclude
}

func (s *Server) filterEndpointRecordsByGroups(ctx context.Context, records []EndpointRecord, c endpointFilterCriteria, allowArchived bool) ([]EndpointRecord, error) {
	include, exclude := endpointFilterGroupIDs(c)
	if len(include) == 0 && len(exclude) == 0 {
		return records, nil
	}
	res, err := s.resolveEndpointGroups(ctx, records, include, exclude, allowArchived, true)
	if err != nil {
		return nil, err
	}
	out := make([]EndpointRecord, 0, len(records))
	for i := range records {
		if res.AllowedIDs[strings.ToLower(records[i].ID)] {
			out = append(out, records[i])
		}
	}
	return out, nil
}

// attachEndpointGroups annotates canonical records with their non-archived
// persistent groups. Built-in groups are intentionally not copied into every
// record because "All endpoints" would obscure unassigned. Legacy Group field
// carries the first persistent group name (or unassigned).
func (s *Server) attachEndpointGroups(ctx context.Context, records []EndpointRecord) {
	if s.groups == nil || len(records) == 0 {
		return
	}
	list, err := s.groups.List(ctx, true)
	if err != nil || len(list) == 0 {
		return
	}
	members := groupMembersFromRecords(records)
	byID := map[string]*EndpointRecord{}
	for i := range records {
		byID[records[i].ID] = &records[i]
	}
	now := s.opts.Now().UTC()
	for _, g := range list {
		res := evaluateGroup(g, members)
		ref := groupRefFromEval(g, res, now, false)
		for _, m := range res.Members {
			if rec := byID[m.ID]; rec != nil {
				rec.Groups = append(rec.Groups, ref)
			}
		}
	}
	for i := range records {
		sort.SliceStable(records[i].Groups, func(a, b int) bool {
			aa, bb := records[i].Groups[a], records[i].Groups[b]
			if aa.Archived != bb.Archived {
				return !aa.Archived
			}
			return strings.ToLower(aa.Name) < strings.ToLower(bb.Name)
		})
		records[i].Group = "unassigned"
		for _, ref := range records[i].Groups {
			if !ref.Archived {
				records[i].Group = ref.Name
				break
			}
		}
	}
}

func (s *Server) groupEvaluations(ctx context.Context, records []EndpointRecord, includeArchived bool) ([]endpointGroupSummary, []groups.MemberResult, error) {
	members := groupMembersFromRecords(records)
	now := s.opts.Now().UTC()
	out := []endpointGroupSummary{}
	results := []groups.MemberResult{}
	builtins := groups.BuiltinGroups()
	for i := range builtins {
		g := builtins[i]
		res := evaluateGroup(g, members)
		out = append(out, groupSummaryFromEval(g, res, now, true))
		results = append(results, res)
	}
	if s.groups == nil {
		return out, results, nil
	}
	list, err := s.groups.List(ctx, includeArchived)
	if err != nil {
		return nil, nil, err
	}
	for _, g := range list {
		res := evaluateGroup(g, members)
		if !g.Archived() {
			_ = s.groups.TouchEvaluation(ctx, g.ID, now)
			g.LastEvaluatedAt = &now
		}
		out = append(out, groupSummaryFromEval(g, res, now, false))
		results = append(results, res)
	}
	return out, results, nil
}

func decodeGroupInput(w http.ResponseWriter, r *http.Request, maxBytes int64) (endpointGroupPreviewRequest, []byte, error) {
	var req endpointGroupPreviewRequest
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		return req, nil, fmt.Errorf("request body is too large or unreadable")
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return req, nil, fmt.Errorf("request body must be JSON")
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, nil, fmt.Errorf("invalid group request: %v", err)
	}
	return req, body, nil
}

func writeGroupStoreError(w http.ResponseWriter, err error, currentRevision *int) {
	switch {
	case errors.Is(err, groups.ErrNotFound):
		writeError(w, http.StatusNotFound, "group_not_found", "endpoint group not found")
	case errors.Is(err, groups.ErrArchived):
		writeError(w, http.StatusConflict, "group_archived", "archived endpoint groups are immutable; create a new group instead")
	case errors.Is(err, groups.ErrRevisionConflict):
		payload := map[string]any{
			"error": "endpoint group was modified by another request; reload and review changes",
			"code":  "group_revision_conflict",
		}
		if currentRevision != nil {
			payload["current_revision"] = *currentRevision
		}
		writeJSON(w, http.StatusConflict, payload)
	case errors.Is(err, groups.ErrNameExists):
		writeError(w, http.StatusConflict, "group_name_conflict", err.Error())
	case errors.Is(err, groups.ErrInvalidName), errors.Is(err, groups.ErrInvalidScope), errors.Is(err, groups.ErrInvalidMode),
		errors.Is(err, groups.ErrInvalidFilter), errors.Is(err, groups.ErrEmptyFilter), errors.Is(err, groups.ErrInvalidRule):
		writeError(w, http.StatusBadRequest, "invalid_group", err.Error())
	default:
		var eq *endpointQueryError
		if errors.As(err, &eq) {
			writeError(w, http.StatusBadRequest, eq.code, eq.message)
			return
		}
		writeError(w, http.StatusInternalServerError, "group_error", err.Error())
	}
}

func validateGroupEndpointIDs(records []EndpointRecord, ids []string) []string {
	if len(ids) == 0 {
		return nil
	}
	known := map[string]bool{}
	for i := range records {
		known[conditionsFold(records[i].ID)] = true
	}
	var unknown []string
	seen := map[string]bool{}
	for _, id := range ids {
		key := conditionsFold(strings.TrimSpace(id))
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		if !known[key] {
			unknown = append(unknown, strings.TrimSpace(id))
		}
	}
	sort.Strings(unknown)
	return unknown
}

func conditionsFold(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func validateGroupInputIDs(w http.ResponseWriter, records []EndpointRecord, memberIDs, excludeIDs []string) bool {
	unknown := append(validateGroupEndpointIDs(records, memberIDs), validateGroupEndpointIDs(records, excludeIDs)...)
	if len(unknown) == 0 {
		return true
	}
	sort.Strings(unknown)
	writeJSON(w, http.StatusBadRequest, map[string]any{
		"error":       "group member or exclusion ids do not match canonical endpoint records",
		"code":        "unknown_endpoint_ids",
		"invalid_ids": unknown,
	})
	return false
}

func groupInputFromPreview(req endpointGroupPreviewRequest, actor string) groups.GroupInput {
	return groups.GroupInput{
		Name: req.Name, Description: req.Description, Scope: req.Scope, Mode: req.Mode,
		Filter: req.Filter, MemberIDs: req.MemberIDs, ExcludeIDs: req.ExcludeIDs, Actor: actor,
	}
}

func (s *Server) handleGroupsList(w http.ResponseWriter, r *http.Request) {
	includeArchived := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("include_archived")), "true") ||
		strings.TrimSpace(r.URL.Query().Get("include_archived")) == "1"
	records, err := s.canonicalEndpointRecords(r.Context())
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	items, _, err := s.groupEvaluations(r.Context(), records, includeArchived)
	if err != nil {
		writeGroupStoreError(w, err, nil)
		return
	}
	writeJSON(w, http.StatusOK, endpointGroupListResponse{Items: items, Total: len(items), GeneratedAt: s.opts.Now().UTC().Format(time.RFC3339)})
}

func (s *Server) findGroupSummary(ctx context.Context, records []EndpointRecord, id string, includeArchived bool) (endpointGroupSummary, groups.Group, groups.MemberResult, error) {
	members := groupMembersFromRecords(records)
	now := s.opts.Now().UTC()
	if b, ok := builtinGroup(id); ok {
		res := evaluateGroup(b, members)
		return groupSummaryFromEval(b, res, now, true), b, res, nil
	}
	if s.groups == nil {
		return endpointGroupSummary{}, groups.Group{}, groups.MemberResult{}, groups.ErrNotFound
	}
	g, err := s.groups.Get(ctx, id)
	if err != nil {
		return endpointGroupSummary{}, groups.Group{}, groups.MemberResult{}, err
	}
	if g.Archived() && !includeArchived {
		return endpointGroupSummary{}, groups.Group{}, groups.MemberResult{}, groups.ErrNotFound
	}
	res := evaluateGroup(g, members)
	if !g.Archived() {
		_ = s.groups.TouchEvaluation(ctx, g.ID, now)
		g.LastEvaluatedAt = &now
	}
	return groupSummaryFromEval(g, res, now, false), g, res, nil
}

func (s *Server) handleGroupDetail(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid_group_id", "group id is required")
		return
	}
	records, err := s.canonicalEndpointRecords(r.Context())
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	summary, g, _, err := s.findGroupSummary(r.Context(), records, id, true)
	if err != nil {
		writeGroupStoreError(w, err, nil)
		return
	}
	out := endpointGroupDetailResponse{endpointGroupSummary: summary}
	if !groupIsBuiltin(g.ID) && s.groups != nil {
		revs, rerr := s.groups.Revisions(r.Context(), g.ID)
		if rerr != nil {
			writeGroupStoreError(w, rerr, nil)
			return
		}
		out.Revisions = revs
	}
	writeJSON(w, http.StatusOK, out)
}

func parseGroupPage(r *http.Request) (int, int, error) {
	page, size := 1, 50
	q := r.URL.Query()
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return 0, 0, fmt.Errorf("page must be a positive integer")
		}
		page = n
	}
	if raw := strings.TrimSpace(q.Get("page_size")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 200 {
			return 0, 0, fmt.Errorf("page_size must be between 1 and 200")
		}
		size = n
	}
	return page, size, nil
}

func paginateGroupMembers(res groups.MemberResult, page, size int, includeExclusions bool) ([]endpointGroupMemberView, []groups.Exclusion, int, int, int) {
	total := len(res.Members)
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
	views := make([]endpointGroupMemberView, 0, end-start)
	for _, m := range res.Members[start:end] {
		views = append(views, groupMemberView(m))
	}
	exclusions := res.Exclusions
	if !includeExclusions {
		exclusions = nil
	}
	if exclusions == nil {
		exclusions = []groups.Exclusion{}
	}
	return views, exclusions, page, pages, total
}

func (s *Server) handleGroupMembers(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid_group_id", "group id is required")
		return
	}
	page, size, err := parseGroupPage(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}
	records, err := s.canonicalEndpointRecords(r.Context())
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	summary, _, res, err := s.findGroupSummary(r.Context(), records, id, true)
	if err != nil {
		writeGroupStoreError(w, err, nil)
		return
	}
	views, exclusions, page, pages, total := paginateGroupMembers(res, page, size, true)
	if res.UnresolvedIDs == nil {
		res.UnresolvedIDs = []string{}
	}
	if res.Exclusions == nil {
		res.Exclusions = []groups.Exclusion{}
	}
	writeJSON(w, http.StatusOK, endpointGroupMembersResponse{
		Group: summary, Revision: summary.Revision, Mode: summary.Mode, EvaluatedAt: summary.EvaluatedAt,
		Total: total, Page: page, PageSize: size, Pages: pages, Members: views,
		Exclusions: exclusions, UnresolvedIDs: res.UnresolvedIDs,
	})
}

func (s *Server) handleGroupPreview(w http.ResponseWriter, r *http.Request) {
	req, _, err := decodeGroupInput(w, r, 128<<10)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_group", err.Error())
		return
	}
	if req.Page == 0 {
		req.Page = 1
	}
	if req.PageSize == 0 {
		req.PageSize = 50
	}
	if req.Page < 1 || req.PageSize < 1 || req.PageSize > 200 {
		writeError(w, http.StatusBadRequest, "invalid_pagination", "page must be at least 1 and page_size between 1 and 200")
		return
	}
	records, err := s.canonicalEndpointRecords(r.Context())
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	if !validateGroupInputIDs(w, records, req.MemberIDs, req.ExcludeIDs) {
		return
	}
	// Validate through the same normalization path the store uses by creating
	// an in-memory group; no persistent side effects occur. An unnamed draft is
	// valid for previewing rules before the operator chooses a name.
	if strings.TrimSpace(req.Name) == "" {
		req.Name = "Preview group"
	}
	clean, err := groups.NormalizeInput(groupInputFromPreview(req, ""))
	if err != nil {
		writeGroupStoreError(w, err, nil)
		return
	}
	g := groups.Group{Mode: clean.Mode, Filter: clean.Filter, MemberIDs: clean.MemberIDs, ExcludeIDs: clean.ExcludeIDs}
	res := evaluateGroup(g, groupMembersFromRecords(records))
	views, exclusions, page, pages, total := paginateGroupMembers(res, req.Page, req.PageSize, true)
	if res.UnresolvedIDs == nil {
		res.UnresolvedIDs = []string{}
	}
	if exclusions == nil {
		exclusions = []groups.Exclusion{}
	}
	warnings := []string{}
	if total == 0 {
		warnings = append(warnings, "This rule currently matches no endpoints.")
	}
	if len(res.UnresolvedIDs) > 0 {
		warnings = append(warnings, fmt.Sprintf("%d endpoint IDs do not match a canonical endpoint record.", len(res.UnresolvedIDs)))
	}
	writeJSON(w, http.StatusOK, endpointGroupPreviewResponse{
		Valid: true, Mode: clean.Mode, EvaluatedAt: s.opts.Now().UTC(), Total: total,
		ExcludedCount: len(res.Exclusions), UnresolvedIDs: res.UnresolvedIDs, Page: page,
		PageSize: req.PageSize, Pages: pages, Members: views, Exclusions: exclusions, Warnings: warnings,
	})
}

func groupRevisionPtr(r *http.Request) (*int, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("expected_revision"))
	if raw == "" {
		return nil, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return nil, fmt.Errorf("expected_revision must be a positive integer")
	}
	return &n, nil
}

func (s *Server) handleGroupCreate(w http.ResponseWriter, r *http.Request) {
	req, _, err := decodeGroupInput(w, r, 256<<10)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_group", err.Error())
		return
	}
	records, err := s.canonicalEndpointRecords(r.Context())
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	if !validateGroupInputIDs(w, records, req.MemberIDs, req.ExcludeIDs) {
		return
	}
	in := groupInputFromPreview(req, s.actorName(r))
	g, err := s.groups.Create(r.Context(), in, s.opts.Now())
	if err != nil {
		writeGroupStoreError(w, err, nil)
		return
	}
	summary, _, _, err := s.findGroupSummary(r.Context(), records, g.ID, true)
	if err != nil {
		writeGroupStoreError(w, err, nil)
		return
	}
	s.audit(r, "patch.group_create", summary.ID, fmt.Sprintf("name=%q mode=%s members=%d excluded=%d", summary.Name, summary.Mode, summary.MemberCount, summary.ExcludedCount))
	writeJSON(w, http.StatusCreated, summary)
}

func (s *Server) handleGroupUpdate(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || groupIsBuiltin(id) {
		writeError(w, http.StatusBadRequest, "invalid_group_id", "built-in endpoint groups cannot be modified")
		return
	}
	req, _, err := decodeGroupInput(w, r, 256<<10)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_group", err.Error())
		return
	}
	if req.Name == "" && req.Mode == "" {
		writeError(w, http.StatusBadRequest, "invalid_group", "update requires group name and mode")
		return
	}
	if req.ExpectedRevision == nil {
		if rev, rerr := groupRevisionPtr(r); rerr == nil {
			req.ExpectedRevision = rev
		}
	}
	records, err := s.canonicalEndpointRecords(r.Context())
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	if !validateGroupInputIDs(w, records, req.MemberIDs, req.ExcludeIDs) {
		return
	}
	in := groupInputFromPreview(req, s.actorName(r))
	in.ExpectedRevision = req.ExpectedRevision
	g, err := s.groups.Update(r.Context(), id, in, s.opts.Now())
	if err != nil {
		var current *int
		if errors.Is(err, groups.ErrRevisionConflict) {
			if cur, gerr := s.groups.Get(r.Context(), id); gerr == nil {
				rev := cur.Revision
				current = &rev
			}
		}
		writeGroupStoreError(w, err, current)
		return
	}
	summary, _, _, err := s.findGroupSummary(r.Context(), records, g.ID, true)
	if err != nil {
		writeGroupStoreError(w, err, nil)
		return
	}
	s.audit(r, "patch.group_update", summary.ID, fmt.Sprintf("revision=%d name=%q mode=%s members=%d excluded=%d", summary.Revision, summary.Name, summary.Mode, summary.MemberCount, summary.ExcludedCount))
	writeJSON(w, http.StatusOK, summary)
}

func (s *Server) handleGroupArchive(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" || groupIsBuiltin(id) {
		writeError(w, http.StatusBadRequest, "invalid_group_id", "built-in endpoint groups cannot be archived")
		return
	}
	var body struct {
		ExpectedRevision *int `json:"expected_revision,omitempty"`
	}
	raw, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if len(strings.TrimSpace(string(raw))) > 0 {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_group", "invalid archive request")
			return
		}
	}
	if body.ExpectedRevision == nil {
		if rev, rerr := groupRevisionPtr(r); rerr == nil {
			body.ExpectedRevision = rev
		}
	}
	beforeRecords, rerr := s.canonicalEndpointRecords(r.Context())
	if rerr != nil {
		s.writeDatasetError(w, rerr)
		return
	}
	var frozenIDs []string
	if currentGroup, gerr := s.groups.Get(r.Context(), id); gerr == nil && !currentGroup.Archived() {
		res := groups.Evaluate(currentGroup, groupMembersFromRecords(beforeRecords))
		frozenIDs = groups.MembershipIDs(res)
	}
	g, err := s.groups.ArchiveWithMembers(r.Context(), id, s.actorName(r), body.ExpectedRevision, s.opts.Now(), frozenIDs)
	if err != nil {
		var current *int
		if errors.Is(err, groups.ErrRevisionConflict) {
			if cur, gerr := s.groups.Get(r.Context(), id); gerr == nil {
				rev := cur.Revision
				current = &rev
			}
		}
		writeGroupStoreError(w, err, current)
		return
	}
	records, err := s.canonicalEndpointRecords(r.Context())
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	summary, _, _, err := s.findGroupSummary(r.Context(), records, g.ID, true)
	if err != nil {
		writeGroupStoreError(w, err, nil)
		return
	}
	s.audit(r, "patch.group_archive", summary.ID, fmt.Sprintf("revision=%d name=%q", summary.Revision, summary.Name))
	writeJSON(w, http.StatusOK, summary)
}

// observationEndpointIDs maps canonical member records onto the endpoint_id
// keys used by update observations. Agent-backed records use agent:<id>;
// host-only records use host:<host>. This keeps group-scoped update counts
// exact instead of joining by a possibly colliding hostname.
func observationEndpointIDs(records []EndpointRecord, allowed map[string]bool) []string {
	seen := map[string]bool{}
	out := []string{}
	add := func(key string) {
		key = strings.ToLower(strings.TrimSpace(key))
		if key != "" && !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	for i := range records {
		rec := &records[i]
		if len(allowed) > 0 && !allowed[strings.ToLower(rec.ID)] {
			continue
		}
		if rec.AgentID != "" && rec.Type != endpointTypeScanOnly {
			add("agent:" + rec.AgentID)
			continue
		}
		if rec.Host != "" {
			add("host:" + rec.Host)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Server) findEndpointGroupByRef(ctx context.Context, spec string) (groups.Group, bool, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return groups.Group{}, false, nil
	}
	if b, ok := builtinGroup(spec); ok {
		return b, true, nil
	}
	if s.groups != nil {
		g, err := s.groups.Get(ctx, spec)
		if err == nil {
			return g, true, nil
		}
		if !errors.Is(err, groups.ErrNotFound) {
			return groups.Group{}, false, err
		}
		list, lerr := s.groups.List(ctx, true)
		if lerr != nil {
			return groups.Group{}, false, lerr
		}
		for _, candidate := range list {
			if strings.EqualFold(candidate.Name, spec) {
				return candidate, true, nil
			}
		}
	}
	if strings.HasPrefix(strings.ToLower(spec), "grp-") {
		return groups.Group{}, false, &endpointQueryError{code: "unknown_group_id", message: "endpoint group not found: " + spec}
	}
	return groups.Group{}, false, nil
}

// updateCatalogFilterForGroup resolves the workbench group selector. Persistent
// and built-in endpoint groups filter by exact canonical membership. A value
// that matches no group falls back to the legacy ownership-team filter for
// backwards compatibility, except explicit GRP-* IDs which fail closed.
func (s *Server) updateCatalogFilterForGroup(ctx context.Context, records []EndpointRecord, base updates.CatalogFilter, now time.Time) (updates.CatalogFilter, *EndpointGroupRef, error) {
	spec := strings.TrimSpace(base.Group)
	if spec == "" || strings.EqualFold(spec, "all") {
		base.Group = ""
		return base, nil, nil
	}
	g, matched, err := s.findEndpointGroupByRef(ctx, spec)
	if err != nil {
		return base, nil, err
	}
	if !matched {
		return base, nil, nil
	}
	if g.Archived() {
		return base, nil, &endpointQueryError{code: "group_archived", message: "endpoint group is archived and cannot be used for filtering: " + g.Name}
	}
	if records == nil {
		records, err = s.canonicalEndpointRecords(ctx)
		if err != nil {
			return base, nil, err
		}
	}
	members := groupMembersFromRecords(records)
	res := evaluateGroup(g, members)
	builtin := groupIsBuiltin(g.ID)
	if !builtin && s.groups != nil {
		_ = s.groups.TouchEvaluation(ctx, g.ID, now)
	}
	allowed := map[string]bool{}
	for _, m := range res.Members {
		allowed[strings.ToLower(m.ID)] = true
	}
	ids := []string{}
	if len(allowed) > 0 {
		ids = observationEndpointIDs(records, allowed)
	}
	base.Group = ""
	base.EndpointIDs = ids
	base.MatchNone = len(ids) == 0
	ref := groupRefFromEval(g, res, now, builtin)
	return base, &ref, nil
}

// applyPatchGroupScope resolves a group selector for deployment tracking list
// and export filters. Campaigns are included when any of their frozen
// operations belongs to a current member of the selected group.
func (s *Server) applyPatchGroupScope(ctx context.Context, spec string, opF *patchops.OperationListFilter, campF *patchops.CampaignListFilter) error {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.EqualFold(spec, "all") {
		return nil
	}
	g, matched, err := s.findEndpointGroupByRef(ctx, spec)
	if err != nil {
		return err
	}
	if !matched {
		return &endpointQueryError{code: "unknown_group_id", message: "endpoint group not found: " + spec}
	}
	if g.Archived() {
		return &endpointQueryError{code: "group_archived", message: "archived endpoint groups cannot be used for deployment tracking filters: " + g.Name}
	}
	records, err := s.canonicalEndpointRecords(ctx)
	if err != nil {
		return err
	}
	res := evaluateGroup(g, groupMembersFromRecords(records))
	if !groupIsBuiltin(g.ID) && s.groups != nil {
		_ = s.groups.TouchEvaluation(ctx, g.ID, s.opts.Now())
	}
	assets, agents := map[string]bool{}, map[string]bool{}
	for _, m := range res.Members {
		for _, v := range []string{m.Host, m.ID} {
			if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
				assets[v] = true
			}
		}
		for _, v := range []string{m.AgentID, m.ID} {
			if v = strings.ToLower(strings.TrimSpace(v)); v != "" {
				agents[v] = true
			}
		}
	}
	assetList := make([]string, 0, len(assets))
	for k := range assets {
		assetList = append(assetList, k)
	}
	agentList := make([]string, 0, len(agents))
	for k := range agents {
		agentList = append(agentList, k)
	}
	sort.Strings(assetList)
	sort.Strings(agentList)
	none := len(assetList) == 0 && len(agentList) == 0
	if opF != nil {
		opF.EndpointAssets, opF.EndpointAgents, opF.GroupMatchNone = assetList, agentList, none
	}
	if campF != nil {
		campF.EndpointAssets, campF.EndpointAgents, campF.GroupMatchNone = assetList, agentList, none
	}
	return nil
}
