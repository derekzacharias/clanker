package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/auth"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/patchpolicies"
	"github.com/bgdnvk/clanker/internal/vuln/updates"
)

const policyNotice = "Recurring policies are versioned drafts until an administrator approves the exact revision. Manual policies create reviewable read-only deployment manifests; automatic approval remains gated on server-verified lab platform scope and never overrides held/declined decisions, capability, opt-in, windows or blackouts."

type policySummary struct {
	patchpolicies.Policy
	Expired             bool                              `json:"expired"`
	NextRun             *time.Time                        `json:"next_run,omitempty"`
	NextRunLocal        string                            `json:"next_run_local,omitempty"`
	NextRunUTC          string                            `json:"next_run_utc,omitempty"`
	NextRunActive       bool                              `json:"next_run_active"`
	NextDispatchableAt  *time.Time                        `json:"next_dispatchable_at,omitempty"`
	AutoApprovalReady   bool                              `json:"auto_approval_ready"`
	AutoApprovalMissing []string                          `json:"auto_approval_missing_targets,omitempty"`
	AutoApprovalBlocker string                            `json:"auto_approval_blocker,omitempty"`
	LastRun             *patchpolicies.Occurrence         `json:"last_run,omitempty"`
	PlannedOccurrences  []patchpolicies.OccurrencePreview `json:"planned_occurrences,omitempty"`
}

type policyListResponse struct {
	Items                        []policySummary          `json:"items"`
	Total                        int                      `json:"total"`
	Templates                    []patchpolicies.Template `json:"templates"`
	VerifiedPlatforms            []string                 `json:"verified_platforms"`
	AutoApprovalVerificationNote string                   `json:"auto_approval_verification_note"`
	Notice                       string                   `json:"notice"`
	GeneratedAt                  string                   `json:"generated_at"`
}

type policyDetailResponse struct {
	policySummary
	Revisions   []patchpolicies.Revision   `json:"revisions"`
	Occurrences []patchpolicies.Occurrence `json:"occurrences"`
}

type policyPreviewRequest struct {
	TemplateKey string               `json:"template_key,omitempty"`
	Config      patchpolicies.Config `json:"config"`
	After       string               `json:"after,omitempty"`
	Count       int                  `json:"count,omitempty"`
}

type policyPreviewResponse struct {
	Config           patchpolicies.Config              `json:"config"`
	After            time.Time                         `json:"after"`
	Occurrences      []patchpolicies.OccurrencePreview `json:"occurrences"`
	NextDispatchable *time.Time                        `json:"next_dispatchable_at,omitempty"`
	DSTHandling      string                            `json:"dst_handling"`
	BlackoutPolicy   string                            `json:"blackout_policy"`
	Timezone         string                            `json:"timezone"`
	DurationPolicy   string                            `json:"duration_policy"`
	Notifications    []string                          `json:"notifications"`
	Notice           string                            `json:"notice"`
}

func decodePolicyBody(w http.ResponseWriter, r *http.Request, out any, maxBytes int64) bool {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is too large or unreadable")
		return false
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body must be JSON")
		return false
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON: "+err.Error())
		return false
	}
	return true
}

func writePolicyError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, patchpolicies.ErrNotFound):
		writeError(w, http.StatusNotFound, "policy_not_found", "patch policy not found")
	case errors.Is(err, patchpolicies.ErrNameExists):
		writeError(w, http.StatusConflict, "policy_name_conflict", err.Error())
	case errors.Is(err, patchpolicies.ErrRevisionConflict):
		writeError(w, http.StatusConflict, "policy_revision_conflict", "patch policy was modified by another request; reload and review changes")
	case errors.Is(err, patchpolicies.ErrInvalidState):
		writeError(w, http.StatusConflict, "invalid_policy_state", err.Error())
	case errors.Is(err, patchpolicies.ErrArchived):
		writeError(w, http.StatusConflict, "policy_archived", "archived patch policies are immutable; create a new policy from a template")
	case errors.Is(err, patchpolicies.ErrExpired):
		writeError(w, http.StatusConflict, "policy_expired", "patch policy approval or policy expiry has passed; edit and approve a fresh revision")
	case errors.Is(err, patchpolicies.ErrAutoUnverified):
		writeError(w, http.StatusConflict, "auto_approval_unverified", err.Error())
	case errors.Is(err, patchpolicies.ErrInvalidPolicy):
		writeError(w, http.StatusBadRequest, "invalid_policy", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "policy_error", err.Error())
	}
}

func policyTemplateByKey(key string) (patchpolicies.Template, bool) {
	for _, tpl := range patchpolicies.Templates() {
		if tpl.Key == key {
			return tpl, true
		}
	}
	return patchpolicies.Template{}, false
}

func policyConfigZeroish(cfg patchpolicies.Config) bool {
	return cfg.Recurrence.Frequency == "" && len(cfg.GroupIDs) == 0 && len(cfg.SupportedTargets) == 0 &&
		cfg.MaintenanceWindowMinutes == 0 && cfg.Recurrence.TimeOfDay == "" && cfg.Recurrence.Timezone == ""
}

func (s *Server) policyVerifiedPlatforms() []string {
	out := make([]string, 0, len(s.opts.PatchVerifiedPlatforms))
	seen := map[string]bool{}
	for _, raw := range s.opts.PatchVerifiedPlatforms {
		v := strings.ToLower(strings.TrimSpace(raw))
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func (s *Server) policyMissingVerifiedTargets(cfg patchpolicies.Config) []string {
	verified := map[string]bool{}
	for _, v := range s.policyVerifiedPlatforms() {
		verified[v] = true
	}
	missing := []string{}
	for _, target := range cfg.SupportedTargets {
		if !verified[strings.ToLower(strings.TrimSpace(target))] {
			missing = append(missing, target)
		}
	}
	sort.Strings(missing)
	return missing
}

func (s *Server) policyAutoGate(cfg patchpolicies.Config) (bool, []string, string) {
	if cfg.ApprovalMode != patchpolicies.ApprovalAuto {
		return true, nil, ""
	}
	missing := s.policyMissingVerifiedTargets(cfg)
	if len(missing) > 0 {
		return false, missing, "automatic approval requires completed authorized lab validation for every supported target (" +
			strings.Join(missing, ", ") + "); real OS proof remains unresolved, so keep this policy in draft or manual approval mode"
	}
	return true, nil, ""
}

func (s *Server) policySummary(ctx context.Context, p patchpolicies.Policy, now time.Time) policySummary {
	now = now.UTC()
	loc, _ := time.LoadLocation(p.Config.Recurrence.Timezone)
	view := policySummary{Policy: p, Expired: p.Expired(now)}
	autoReady, missing, blocker := s.policyAutoGate(p.Config)
	view.AutoApprovalReady = autoReady
	view.AutoApprovalMissing = missing
	view.AutoApprovalBlocker = blocker
	if next, err := patchpolicies.NextOccurrenceAfter(p.Config, now); err == nil {
		view.NextRun = &next
		view.NextRunUTC = next.UTC().Format(time.RFC3339)
		if loc != nil {
			view.NextRunLocal = next.In(loc).Format(time.RFC3339)
		}
	}
	if nextDispatch, err := patchpolicies.NextDispatchableOccurrence(p.Config, now); err == nil && nextDispatch != nil {
		view.NextDispatchableAt = nextDispatch
	}
	view.NextRunActive = p.State == patchpolicies.StateEnabled && !view.Expired
	if previews, err := patchpolicies.PreviewOccurrences(p.Config, now, 3); err == nil {
		view.PlannedOccurrences = previews
	}
	if occs, err := s.patchPolicies.ListOccurrences(ctx, p.ID, 1); err == nil && len(occs) > 0 {
		last := occs[0]
		view.LastRun = &last
	}
	return view
}

func (s *Server) policyDetail(ctx context.Context, p patchpolicies.Policy, now time.Time) (policyDetailResponse, error) {
	summary := s.policySummary(ctx, p, now)
	revs, err := s.patchPolicies.Revisions(ctx, p.ID)
	if err != nil {
		return policyDetailResponse{}, err
	}
	occs, err := s.patchPolicies.ListOccurrences(ctx, p.ID, 100)
	if err != nil {
		return policyDetailResponse{}, err
	}
	return policyDetailResponse{policySummary: summary, Revisions: revs, Occurrences: occs}, nil
}

func (s *Server) handlePoliciesList(w http.ResponseWriter, r *http.Request) {
	if s.patchPolicies == nil {
		writeError(w, http.StatusServiceUnavailable, "policies_unavailable", "patch policy store is unavailable")
		return
	}
	now := s.opts.Now().UTC()
	policies, err := s.patchPolicies.List(r.Context(), false)
	if err != nil {
		writePolicyError(w, err)
		return
	}
	items := make([]policySummary, 0, len(policies))
	for _, p := range policies {
		items = append(items, s.policySummary(r.Context(), p, now))
	}
	verified := s.policyVerifiedPlatforms()
	note := "No server-verified lab platforms are configured; automatic policy approval stays gated until real OS validation evidence is recorded."
	if len(verified) > 0 {
		note = "Server-verified lab targets: " + strings.Join(verified, ", ") + ". Auto approval only accepts policies constrained to those exact targets."
	}
	writeJSON(w, http.StatusOK, policyListResponse{
		Items: items, Total: len(items), Templates: patchpolicies.Templates(), VerifiedPlatforms: verified,
		AutoApprovalVerificationNote: note, Notice: policyNotice, GeneratedAt: now.Format(time.RFC3339),
	})
}

func (s *Server) handlePolicyTemplates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"templates": patchpolicies.Templates(), "verified_platforms": s.policyVerifiedPlatforms(),
		"auto_approval_verification_note": "Automatic policy activation requires server-verified lab target evidence; drafts and manual review remain available.",
	})
}

func (s *Server) handlePolicyPreview(w http.ResponseWriter, r *http.Request) {
	var req policyPreviewRequest
	if !decodePolicyBody(w, r, &req, 256<<10) {
		return
	}
	if req.TemplateKey != "" && policyConfigZeroish(req.Config) {
		tpl, ok := policyTemplateByKey(req.TemplateKey)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_policy", "unknown template_key")
			return
		}
		req.Config = tpl.Config
	}
	cfg, err := patchpolicies.ValidateConfig(req.Config)
	if err != nil {
		writePolicyError(w, err)
		return
	}
	now := s.opts.Now().UTC()
	after := now
	if strings.TrimSpace(req.After) != "" {
		t, perr := time.Parse(time.RFC3339, strings.TrimSpace(req.After))
		if perr != nil {
			writeError(w, http.StatusBadRequest, "invalid_policy", "after must be RFC3339")
			return
		}
		after = t.UTC()
	}
	count := req.Count
	if count <= 0 || count > 20 {
		count = 3
	}
	previews, err := patchpolicies.PreviewOccurrences(cfg, after, count)
	if err != nil {
		writePolicyError(w, err)
		return
	}
	var nextDispatch *time.Time
	if d, derr := patchpolicies.NextDispatchableOccurrence(cfg, after); derr == nil {
		nextDispatch = d
	}
	writeJSON(w, http.StatusOK, policyPreviewResponse{
		Config: cfg, After: after, Occurrences: previews, NextDispatchable: nextDispatch,
		DSTHandling:    "Ambiguous fall-back local times use the earlier occurrence; nonexistent spring-forward local times advance to the first valid local minute at or after the nominal time.",
		BlackoutPolicy: "Occurrences overlapping any configured blackout range are recorded as skipped and never dispatch.",
		Timezone:       cfg.Recurrence.Timezone,
		DurationPolicy: "Maintenance duration is elapsed minutes from the UTC occurrence start; local end time can shift across DST transitions.",
		Notifications:  cfg.Notifications,
		Notice:         "Read-only calendar preview. No occurrences, previews, tasks or deployments are created.",
	})
}

func (s *Server) normalizePolicyInput(req patchpolicies.PolicyInput) patchpolicies.PolicyInput {
	if req.TemplateKey != "" && policyConfigZeroish(req.Config) {
		if tpl, ok := policyTemplateByKey(req.TemplateKey); ok {
			req.Config = tpl.Config
		}
	}
	return req
}

func (s *Server) handlePolicyCreate(w http.ResponseWriter, r *http.Request) {
	if s.patchPolicies == nil {
		writeError(w, http.StatusServiceUnavailable, "policies_unavailable", "patch policy store is unavailable")
		return
	}
	var req patchpolicies.PolicyInput
	if !decodePolicyBody(w, r, &req, 256<<10) {
		return
	}
	req = s.normalizePolicyInput(req)
	req.Actor = s.actorName(r)
	p, err := s.patchPolicies.Create(r.Context(), req, s.opts.Now())
	if err != nil {
		writePolicyError(w, err)
		return
	}
	s.audit(r, "patch.policy_create", p.ID, fmt.Sprintf("name=%q template=%s mode=%s revision=%d state=%s", p.Name, p.TemplateKey, p.Config.ApprovalMode, p.Revision, p.State))
	detail, derr := s.policyDetail(r.Context(), p, s.opts.Now())
	if derr != nil {
		writePolicyError(w, derr)
		return
	}
	writeJSON(w, http.StatusCreated, detail)
}

func (s *Server) handlePolicyDetail(w http.ResponseWriter, r *http.Request) {
	if s.patchPolicies == nil {
		writeError(w, http.StatusServiceUnavailable, "policies_unavailable", "patch policy store is unavailable")
		return
	}
	p, err := s.patchPolicies.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		writePolicyError(w, err)
		return
	}
	detail, err := s.policyDetail(r.Context(), p, s.opts.Now())
	if err != nil {
		writePolicyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handlePolicyUpdate(w http.ResponseWriter, r *http.Request) {
	if s.patchPolicies == nil {
		writeError(w, http.StatusServiceUnavailable, "policies_unavailable", "patch policy store is unavailable")
		return
	}
	var req patchpolicies.PolicyInput
	if !decodePolicyBody(w, r, &req, 256<<10) {
		return
	}
	req = s.normalizePolicyInput(req)
	req.Actor = s.actorName(r)
	p, err := s.patchPolicies.Update(r.Context(), r.PathValue("id"), req, s.opts.Now())
	if err != nil {
		writePolicyError(w, err)
		return
	}
	s.audit(r, "patch.policy_update", p.ID, fmt.Sprintf("revision=%d state=%s mode=%s name=%q", p.Revision, p.State, p.Config.ApprovalMode, p.Name))
	detail, derr := s.policyDetail(r.Context(), p, s.opts.Now())
	if derr != nil {
		writePolicyError(w, derr)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func decodeExpectedRevisionBody(w http.ResponseWriter, r *http.Request) (*int, bool) {
	var body struct {
		ExpectedRevision *int `json:"expected_revision,omitempty"`
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is too large or unreadable")
		return nil, false
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, true
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid JSON: "+err.Error())
		return nil, false
	}
	return body.ExpectedRevision, true
}

func (s *Server) handlePolicyApprove(w http.ResponseWriter, r *http.Request) {
	if s.patchPolicies == nil {
		writeError(w, http.StatusServiceUnavailable, "policies_unavailable", "patch policy store is unavailable")
		return
	}
	expected, ok := decodeExpectedRevisionBody(w, r)
	if !ok {
		return
	}
	p, err := s.patchPolicies.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		writePolicyError(w, err)
		return
	}
	now := s.opts.Now().UTC()
	if p.State != patchpolicies.StateDraft {
		writePolicyError(w, patchpolicies.ErrInvalidState)
		return
	}
	if expected != nil && *expected != p.Revision {
		writePolicyError(w, patchpolicies.ErrRevisionConflict)
		return
	}
	if p.Expired(now) {
		writePolicyError(w, patchpolicies.ErrExpired)
		return
	}
	if len(p.Config.Rings) > 0 && p.Config.ApprovalMode != patchpolicies.ApprovalAuto {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "staged rollout rings require automatic approval mode within server-verified lab scope; keep the policy as a draft or configure explicit ring policy approval", "code": "ring_requires_auto", "policy_id": p.ID, "approved": false,
		})
		return
	}
	autoReady, missing, blocker := s.policyAutoGate(p.Config)
	if !autoReady {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": blocker, "code": "auto_approval_unverified", "policy_id": p.ID,
			"missing_verified_targets": missing, "approved": false,
			"blocker_reasons": map[string]string{"auto_approval_unverified": blocker},
			"notice":          "Draft policies and manual-approval policies remain available; unattended automatic approval stays gated until real OS proof is recorded.",
		})
		return
	}
	updated, err := s.patchPolicies.Approve(r.Context(), p.ID, s.actorName(r), expected, now)
	if err != nil {
		writePolicyError(w, err)
		return
	}
	s.audit(r, "patch.policy_approve", updated.ID, fmt.Sprintf("revision=%d mode=%s targets=%s", updated.Revision, updated.Config.ApprovalMode, strings.Join(updated.Config.SupportedTargets, ",")))
	detail, derr := s.policyDetail(r.Context(), updated, now)
	if derr != nil {
		writePolicyError(w, derr)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handlePolicyPause(w http.ResponseWriter, r *http.Request) {
	if s.patchPolicies == nil {
		writeError(w, http.StatusServiceUnavailable, "policies_unavailable", "patch policy store is unavailable")
		return
	}
	p, err := s.patchPolicies.Pause(r.Context(), r.PathValue("id"), s.actorName(r), s.opts.Now())
	if err != nil {
		writePolicyError(w, err)
		return
	}
	s.audit(r, "patch.policy_pause", p.ID, "future occurrences stop; in-flight deployments are not interrupted")
	detail, derr := s.policyDetail(r.Context(), p, s.opts.Now())
	if derr != nil {
		writePolicyError(w, derr)
		return
	}
	resp := map[string]any{
		"policy":           detail,
		"in_flight_notice": "Future policy occurrences stop dispatching immediately. Already queued or running deployments and approved previews keep their existing authorization and in-flight installers finish safely.",
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePolicyResume(w http.ResponseWriter, r *http.Request) {
	if s.patchPolicies == nil {
		writeError(w, http.StatusServiceUnavailable, "policies_unavailable", "patch policy store is unavailable")
		return
	}
	p, err := s.patchPolicies.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		writePolicyError(w, err)
		return
	}
	now := s.opts.Now().UTC()
	if p.State != patchpolicies.StatePaused {
		writePolicyError(w, patchpolicies.ErrInvalidState)
		return
	}
	if p.ApprovedRevision != p.Revision {
		writePolicyError(w, patchpolicies.ErrInvalidState)
		return
	}
	if p.Expired(now) {
		writePolicyError(w, patchpolicies.ErrExpired)
		return
	}
	if autoReady, missing, blocker := s.policyAutoGate(p.Config); !autoReady {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": blocker, "code": "auto_approval_unverified", "policy_id": p.ID,
			"missing_verified_targets": missing, "approved": false,
			"blocker_reasons": map[string]string{"auto_approval_unverified": blocker},
		})
		return
	}
	updated, err := s.patchPolicies.Resume(r.Context(), p.ID, s.actorName(r), now)
	if err != nil {
		writePolicyError(w, err)
		return
	}
	s.audit(r, "patch.policy_resume", updated.ID, fmt.Sprintf("revision=%d future occurrences resume", updated.Revision))
	detail, derr := s.policyDetail(r.Context(), updated, now)
	if derr != nil {
		writePolicyError(w, derr)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handlePolicyArchive(w http.ResponseWriter, r *http.Request) {
	if s.patchPolicies == nil {
		writeError(w, http.StatusServiceUnavailable, "policies_unavailable", "patch policy store is unavailable")
		return
	}
	p, err := s.patchPolicies.Archive(r.Context(), r.PathValue("id"), s.actorName(r), s.opts.Now())
	if err != nil {
		writePolicyError(w, err)
		return
	}
	s.audit(r, "patch.policy_archive", p.ID, "archived; history retained and future dispatch stopped")
	detail, derr := s.policyDetail(r.Context(), p, s.opts.Now())
	if derr != nil {
		writePolicyError(w, derr)
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handlePolicyOccurrences(w http.ResponseWriter, r *http.Request) {
	if s.patchPolicies == nil {
		writeError(w, http.StatusServiceUnavailable, "policies_unavailable", "patch policy store is unavailable")
		return
	}
	p, err := s.patchPolicies.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		writePolicyError(w, err)
		return
	}
	occs, err := s.patchPolicies.ListOccurrences(r.Context(), p.ID, 100)
	if err != nil {
		writePolicyError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy_id": p.ID, "items": occs, "total": len(occs)})
}

func policyTargetForItem(item *model.UpdateCatalogItem) string {
	if item == nil {
		return ""
	}
	provider := strings.ToLower(strings.TrimSpace(item.Provider))
	switch provider {
	case "apt":
		return "debian:apt"
	case "dnf", "yum":
		return "rhel:dnf"
	case "windows_update", "wsu", "wua":
		return "windows:windows_update"
	}
	return ""
}

func stringInFold(list []string, want string) bool {
	want = strings.TrimSpace(want)
	for _, v := range list {
		if strings.EqualFold(strings.TrimSpace(v), want) {
			return true
		}
	}
	return false
}

func policyUpdateMatches(item *model.UpdateCatalogItem, cfg patchpolicies.Config, now time.Time) bool {
	if item == nil {
		return false
	}
	target := policyTargetForItem(item)
	if target == "" || !stringInFold(cfg.SupportedTargets, target) {
		return false
	}
	if len(cfg.Update.Categories) > 0 {
		kind := item.Kind
		if kind == "" {
			kind = updateKind(item)
		}
		if !stringInFold(cfg.Update.Categories, kind) {
			return false
		}
	}
	if len(cfg.Update.Providers) > 0 && !stringInFold(cfg.Update.Providers, item.Provider) {
		return false
	}
	if len(cfg.Update.Platforms) > 0 && !stringInFold(cfg.Update.Platforms, item.Platform) {
		return false
	}
	if len(cfg.Update.Vendors) > 0 && !stringInFold(cfg.Update.Vendors, item.Vendor) {
		return false
	}
	if len(cfg.Update.Severities) > 0 && !stringInFold(cfg.Update.Severities, item.Severity) {
		return false
	}
	if len(cfg.Update.Classifications) > 0 {
		matched := false
		for _, cls := range item.Classifications {
			if stringInFold(cfg.Update.Classifications, cls) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if cfg.Update.KEVOnly && !item.Kev {
		return false
	}
	if cfg.Update.RequireKnownCVE && len(item.CVEs) == 0 {
		return false
	}
	if cfg.Update.RequireSecurityOrCVE && !updateHasSecurityClassification(item) && len(item.CVEs) == 0 {
		return false
	}
	if cfg.ReleaseDelayHours > 0 {
		published := updatePublishedTime(item)
		if published.IsZero() || now.Before(published.Add(time.Duration(cfg.ReleaseDelayHours)*time.Hour)) {
			return false
		}
	}
	if len(cfg.Update.ExcludeUpdateIDs) > 0 {
		if stringInFold(cfg.Update.ExcludeUpdateIDs, item.ID) || stringInFold(cfg.Update.ExcludeUpdateIDs, item.IdentityKey) || stringInFold(cfg.Update.ExcludeUpdateIDs, item.UpdateID) {
			return false
		}
	}
	if len(cfg.Update.ExcludePackages) > 0 && stringInFold(cfg.Update.ExcludePackages, item.PackageName) {
		return false
	}
	return true
}

func (s *Server) policyCandidateUpdates(ctx context.Context, cfg patchpolicies.Config, now time.Time) ([]model.UpdateCatalogItem, []string, error) {
	if s.updates == nil {
		return nil, nil, fmt.Errorf("update domain store unavailable")
	}
	all, err := s.allUpdateCatalogItems(ctx, updates.CatalogFilter{State: model.UpdateStateOffered})
	if err != nil {
		return nil, nil, err
	}
	if err := s.enrichUpdateCatalogItems(ctx, all); err != nil {
		return nil, nil, err
	}
	allowed := map[string]bool{}
	for _, d := range cfg.AllowedDispositions {
		allowed[strings.ToLower(d)] = true
	}
	matched := make([]model.UpdateCatalogItem, 0)
	dispositionBlockers := []string{}
	seenBlockers := map[string]bool{}
	for i := range all {
		item := &all[i]
		if !policyUpdateMatches(item, cfg, now) {
			continue
		}
		matched = append(matched, *item)
		state := strings.ToLower(strings.TrimSpace(item.Disposition.State))
		if state == "" {
			state = updates.DispositionPending
		}
		if !allowed[state] {
			b := "disposition_not_allowed:" + state
			if !seenBlockers[b] {
				seenBlockers[b] = true
				dispositionBlockers = append(dispositionBlockers, b)
			}
		}
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].ID < matched[j].ID })
	sort.Strings(dispositionBlockers)
	return matched, dispositionBlockers, nil
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func (s *Server) policyAudit(ctx context.Context, actor, action, target, detail string) {
	if s.store == nil {
		return
	}
	s.store.AppendAudit(ctx, auditEntry(actor, action, target, detail, ""))
}

func occurrenceExclusionsMap(ex []DeploymentExclusion) map[string]int {
	out := map[string]int{}
	for _, ex := range ex {
		out[ex.Reason]++
	}
	return out
}

func (s *Server) finishPolicyOccurrence(ctx context.Context, occ patchpolicies.Occurrence, state, reason string, blockers []string, now time.Time, action, detail string) error {
	occ.State = state
	occ.Reason = reason
	occ.Blockers = dedupeStrings(blockers)
	if err := s.patchPolicies.UpdateOccurrence(ctx, occ, now); err != nil {
		return err
	}
	s.policyAudit(ctx, "system:patch-policy", action, occ.ID, fmt.Sprintf("policy=%s occurrence=%s attempt=%d state=%s reason=%s blockers=%s %s",
		occ.PolicyID, occ.OccurrenceAt.UTC().Format(time.RFC3339), occ.Attempt, state, reason, strings.Join(occ.Blockers, ","), detail))
	return nil
}

func (s *Server) queuePolicyManifest(ctx context.Context, p patchpolicies.Policy, manifest DeploymentPreviewManifest, rec patchops.DeploymentPreviewRecord, now time.Time) (string, []string, error) {
	actor := strings.TrimSpace(p.ApprovedBy)
	if actor == "" {
		return "", nil, fmt.Errorf("policy has no approving actor")
	}
	confirmDigest := deploymentConfirmationDigest(manifest.ID, rec.Digest, manifest.Schedule)
	reserved, already, berr := s.patchops.BeginPreviewConfirmation(ctx, manifest.ID, confirmDigest, actor, now)
	if errors.Is(berr, patchops.ErrPreviewStale) {
		if old, recovered, rerr := s.patchops.RecoverStalePreviewConfirmation(ctx, manifest.ID, now, 0); rerr == nil && recovered {
			s.cleanupDeploymentOperations(old.OperationIDs, "policy_preview_recovery")
			reserved, already, berr = s.patchops.BeginPreviewConfirmation(ctx, manifest.ID, confirmDigest, actor, now)
		}
	}
	if berr != nil {
		return "", nil, berr
	}
	if already {
		return reserved.CampaignID, append([]string(nil), reserved.OperationIDs...), nil
	}
	opIDs := make([]string, 0, len(manifest.Targets))
	reset := func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, id := range opIDs {
			_, _ = s.patchops.CancelOperation(cleanCtx, id, actor)
		}
		_ = s.patchops.ResetPreviewConfirmation(cleanCtx, manifest.ID, confirmDigest, now)
	}
	for _, target := range manifest.Targets {
		req, oerr := deploymentOperationRequest(manifest, target, actor)
		if oerr != nil {
			reset()
			return "", nil, oerr
		}
		op, oerr := s.patchops.RequestOperation(ctx, req)
		if oerr != nil {
			reset()
			return "", nil, oerr
		}
		opIDs = append(opIDs, op.ID)
		if rerr := s.patchops.RecordPreviewConfirmationOperations(ctx, manifest.ID, confirmDigest, opIDs, now); rerr != nil {
			reset()
			return "", nil, rerr
		}
	}
	scheduled := ""
	if manifest.Schedule.ScheduledFor != nil && !manifest.Schedule.ScheduledFor.IsZero() {
		scheduled = manifest.Schedule.ScheduledFor.UTC().Format(time.RFC3339)
	}
	campaign, cerr := s.patchops.CreateCampaign(ctx, patchops.CampaignRequest{
		Name: manifest.Schedule.Name, OperationIDs: opIDs,
		WindowStart:  manifest.Schedule.WindowStart.UTC().Format(time.RFC3339),
		WindowEnd:    manifest.Schedule.WindowEnd.UTC().Format(time.RFC3339),
		ScheduledFor: scheduled, MaxConcurrency: manifest.Schedule.MaxConcurrency,
		CanaryCount: manifest.Canaries.Resolved, RebootPolicy: manifest.Schedule.RebootPolicy,
		StopOnFailure: manifest.Schedule.StopOnFailure, CreatedBy: actor, AllowManifestBound: true,
	})
	if cerr != nil {
		reset()
		return "", nil, cerr
	}
	if err := s.patchops.CompletePreviewConfirmation(ctx, manifest.ID, confirmDigest, campaign.ID, opIDs, now); err != nil {
		// Retry once with a bounded background context.
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err2 := s.patchops.CompletePreviewConfirmation(cleanCtx, manifest.ID, confirmDigest, campaign.ID, opIDs, now)
		cancel()
		if err2 != nil {
			return campaign.ID, opIDs, err2
		}
	}
	return campaign.ID, opIDs, nil
}

func policyRequestForOccurrence(p patchpolicies.Policy, selectedIDs []string, occAt, windowStart, windowEnd time.Time) DeploymentPreviewRequest {
	name := p.Name + " · " + occAt.UTC().Format("2006-01-02 15:04 UTC")
	groups := append([]string(nil), p.Config.GroupIDs...)
	if len(p.Config.Rings) > 0 {
		seen := map[string]bool{}
		groups = nil
		for _, ring := range p.Config.Rings {
			for _, g := range ring.GroupIDs {
				if !seen[g] {
					seen[g] = true
					groups = append(groups, g)
				}
			}
		}
		sort.Strings(groups)
	}
	return DeploymentPreviewRequest{
		UpdateIDs: selectedIDs, GroupIDs: groups,
		ExcludeGroupIDs: append([]string(nil), p.Config.ExcludeGroupIDs...),
		WindowStart:     windowStart.UTC().Format(time.RFC3339), WindowEnd: windowEnd.UTC().Format(time.RFC3339),
		ScheduledFor: occAt.UTC().Format(time.RFC3339), RebootPolicy: p.Config.RebootPolicy,
		MaxConcurrency: &p.Config.MaxConcurrency, CanaryCount: &p.Config.CanaryCount,
		StopOnFailure: &p.Config.StopOnFailure, Name: name,
	}
}

func (s *Server) executePolicyOccurrence(ctx context.Context, p patchpolicies.Policy, occAt time.Time, attempt int, now time.Time, retryUntil *time.Time) error {
	now = now.UTC()
	occAt = occAt.UTC()
	windowStart, windowEnd := patchpolicies.OccurrenceWindow(p.Config, occAt)
	occ := patchpolicies.Occurrence{
		PolicyID: p.ID, PolicyName: p.Name, PolicyRevision: p.Revision, ApprovedRevision: p.ApprovedRevision,
		OccurrenceAt: occAt, Attempt: attempt, State: patchpolicies.OccurrenceEvaluating,
		WindowStart: windowStart, WindowEnd: windowEnd, RetryUntil: retryUntil,
	}
	created, isNew, err := s.patchPolicies.CreateOccurrence(ctx, occ, now)
	if err != nil {
		return err
	}
	if !isNew {
		return nil
	}
	occ = created
	if attempt > 0 && retryUntil != nil {
		occ.RetryUntil = retryUntil
	}
	finish := func(state, reason string, blockers []string, action, detail string) error {
		return s.finishPolicyOccurrence(ctx, occ, state, reason, blockers, now, action, detail)
	}

	// Policy authorization/expiry is rechecked at occurrence time.
	if p.State != patchpolicies.StateEnabled || p.ApprovedRevision != p.Revision || p.ApprovedAt == nil {
		return finish(patchpolicies.OccurrenceBlocked, "policy_not_approved", []string{"policy_not_approved"}, "patch.policy_occurrence_blocked", "policy is not enabled at its approved revision")
	}
	if p.Expired(now) {
		return finish(patchpolicies.OccurrenceSkipped, "policy_expired", []string{"policy_expired"}, "patch.policy_occurrence_skipped", "policy expiry passed before the occurrence")
	}

	// Late supply/missed-window cutoff.
	if attempt == 0 {
		if !now.Before(windowEnd) {
			return finish(patchpolicies.OccurrenceMissed, "window_ended", []string{"window_ended"}, "patch.policy_occurrence_missed", "maintenance window already ended")
		}
		deadline := occAt.Add(time.Duration(p.Config.MissedWindowCutoffMinutes) * time.Minute)
		if now.After(deadline) {
			return finish(patchpolicies.OccurrenceMissed, "missed_window_cutoff", []string{"missed_window_cutoff"}, "patch.policy_occurrence_missed", fmt.Sprintf("scheduler observed occurrence after cutoff %s", deadline.UTC().Format(time.RFC3339)))
		}
	} else {
		if !now.Before(windowEnd) {
			return finish(patchpolicies.OccurrenceMissed, "window_ended", []string{"window_ended"}, "patch.policy_occurrence_missed", "retry maintenance window ended")
		}
		if retryUntil != nil && now.After(*retryUntil) {
			return finish(patchpolicies.OccurrenceMissed, "offline_retry_expired", []string{"offline_retry_expired"}, "patch.policy_occurrence_missed", "offline retry authorization bound passed")
		}
	}

	if reasons := patchpolicies.BlackoutReasons(p.Config, windowStart, windowEnd); len(reasons) > 0 {
		blockers := make([]string, 0, len(reasons))
		for _, r := range reasons {
			blockers = append(blockers, "blackout:"+r)
		}
		return finish(patchpolicies.OccurrenceSkipped, "blackout", blockers, "patch.policy_occurrence_skipped", "window overlaps blackout "+strings.Join(reasons, ","))
	}

	autoReady, missing, autoBlocker := s.policyAutoGate(p.Config)
	if p.Config.ApprovalMode == patchpolicies.ApprovalAuto && !autoReady {
		blockers := append([]string{"auto_approval_unverified"}, missing...)
		return finish(patchpolicies.OccurrenceBlocked, "auto_approval_unverified", blockers, "patch.policy_occurrence_blocked", autoBlocker)
	}

	selected, dispositionBlockers, err := s.policyCandidateUpdates(ctx, p.Config, now)
	if err != nil {
		return finish(patchpolicies.OccurrenceBlocked, "update_catalog_error", []string{"update_catalog_error"}, "patch.policy_occurrence_blocked", err.Error())
	}
	if len(selected) == 0 {
		return finish(patchpolicies.OccurrenceBlocked, "no_matching_updates", []string{"no_matching_updates"}, "patch.policy_occurrence_blocked", "no offered updates matched the approved policy rules")
	}
	selectedIDs := make([]string, 0, len(selected))
	for _, item := range selected {
		selectedIDs = append(selectedIDs, item.ID)
	}
	sort.Strings(selectedIDs)

	request := policyRequestForOccurrence(p, selectedIDs, occAt, windowStart, windowEnd)
	previewID, idErr := deploymentPreviewID()
	if idErr != nil {
		return finish(patchpolicies.OccurrenceBlocked, "preview_error", []string{"preview_error"}, "patch.policy_occurrence_blocked", idErr.Error())
	}
	actor := strings.TrimSpace(p.ApprovedBy)
	if actor == "" {
		return finish(patchpolicies.OccurrenceBlocked, "missing_approver", []string{"missing_approver"}, "patch.policy_occurrence_blocked", "policy has no approving actor")
	}
	schedule := DeploymentSchedule{
		Name: request.Name, WindowStart: windowStart.UTC(), WindowEnd: windowEnd.UTC(), ScheduledFor: &occAt,
		RebootPolicy: p.Config.RebootPolicy, MaxConcurrency: p.Config.MaxConcurrency,
		CanaryCount: p.Config.CanaryCount, StopOnFailure: p.Config.StopOnFailure, Timezone: "UTC",
	}
	meta := deploymentBuildMeta{
		ID: previewID, CreatedAt: now, ExpiresAt: windowEnd.UTC(), Requester: actor,
		RequesterRole: string(auth.RoleAdmin), Schedule: schedule,
	}
	manifest, berr := s.buildDeploymentManifest(ctx, request, meta)
	if berr != nil {
		var pe *deploymentPreviewError
		if errors.As(berr, &pe) {
			return finish(patchpolicies.OccurrenceBlocked, pe.code, []string{pe.code, pe.message}, "patch.policy_occurrence_blocked", pe.message)
		}
		return finish(patchpolicies.OccurrenceBlocked, "preview_build_error", []string{"preview_build_error"}, "patch.policy_occurrence_blocked", berr.Error())
	}
	occ.ManifestID = manifest.ID
	occ.ManifestDigest = manifest.Digest
	occ.SelectedUpdateIDs = append([]string(nil), manifest.Scope.SelectedUpdateIDs...)
	occ.SelectedEndpointIDs = append([]string(nil), manifest.Scope.SelectedEndpointIDs...)
	occ.ExclusionsByReason = occurrenceExclusionsMap(manifest.Exclusions)

	// Conflicting schedules on overlapping endpoints hold instead of double-dispatching.
	if conflict, cerr := s.patchPolicies.ConflictingOccurrence(ctx, p.ID, windowStart, windowEnd, manifest.Scope.SelectedEndpointIDs); cerr != nil {
		return finish(patchpolicies.OccurrenceBlocked, "schedule_conflict_check_failed", []string{"schedule_conflict_check_failed"}, "patch.policy_occurrence_blocked", cerr.Error())
	} else if conflict != nil {
		label := conflict.PolicyName
		if label == "" {
			label = conflict.PolicyID
		}
		blocker := fmt.Sprintf("schedule_conflict:%s:%s", conflict.PolicyID, conflict.OccurrenceAt.UTC().Format(time.RFC3339))
		return finish(patchpolicies.OccurrenceHeld, "schedule_conflict", []string{blocker}, "patch.policy_occurrence_held", "overlaps active policy occurrence "+label)
	}

	enabled, disabledReason := s.managedPatchEnabled()
	previewRec := &patchops.DeploymentPreviewRecord{
		ID: manifest.ID, Digest: manifest.Digest, ManifestJSON: "", RequestJSON: "",
		Requester: actor, RequesterRole: string(auth.RoleAdmin), CreatedAt: now, ExpiresAt: windowEnd.UTC(),
		State: patchops.PreviewStateReady, UpdatedAt: now,
	}
	previewBlockers, _, _ := deploymentPreviewBlockers(manifest, previewRec, now, enabled, disabledReason)
	blockers := append([]string{}, dispositionBlockers...)
	blockers = append(blockers, previewBlockers...)
	heldEndpointExclusion := false
	for _, ex := range manifest.Exclusions {
		if ex.Scope != "target" {
			continue
		}
		if strings.HasPrefix(ex.Reason, "disposition_held") || strings.HasPrefix(ex.Reason, "disposition_declined") || ex.Reason == "disposition_mixed" {
			heldEndpointExclusion = true
		}
	}
	if heldEndpointExclusion {
		blockers = append(blockers, "held_or_declined_update_excluded")
	}
	offlineEndpointIDs := []string{}
	for _, ex := range manifest.Exclusions {
		if ex.Scope == "endpoint" && ex.Reason == "endpoint_offline" && ex.EndpointID != "" {
			offlineEndpointIDs = append(offlineEndpointIDs, ex.EndpointID)
		}
	}
	sort.Strings(offlineEndpointIDs)

	// Staged rollout rings freeze endpoint/update assignment and open only the
	// first ring; later stages are promoted by the rollout evaluator.
	if len(p.Config.Rings) > 0 {
		if p.Config.ApprovalMode != patchpolicies.ApprovalAuto {
			return finish(patchpolicies.OccurrenceBlocked, "ring_requires_auto_policy", []string{"ring_requires_auto_policy"}, "patch.policy_occurrence_blocked", "staged rings require automatic policy approval within verified scope")
		}
		hard := []string{}
		for _, b := range blockers {
			if b == "no_eligible_targets" && len(offlineEndpointIDs) > 0 {
				continue
			}
			hard = append(hard, b)
		}
		if len(hard) > 0 {
			return finish(patchpolicies.OccurrenceBlocked, hard[0], hard, "patch.policy_occurrence_blocked", "automatic ring policy constrained by blockers")
		}
		ringState, ringBlockers, rerr := s.buildRolloutRingState(ctx, p, manifest, now)
		if rerr != nil {
			return finish(patchpolicies.OccurrenceBlocked, "ring_assignment_error", []string{"ring_assignment_error", rerr.Error()}, "patch.policy_occurrence_blocked", rerr.Error())
		}
		if len(ringBlockers) > 0 {
			return finish(patchpolicies.OccurrenceBlocked, ringBlockers[0], ringBlockers, "patch.policy_occurrence_blocked", "rollout ring configuration/capacity validation failed")
		}
		manifestJSON, merr := json.Marshal(manifest)
		reqJSON, rerr2 := json.Marshal(request)
		if merr != nil || rerr2 != nil {
			return finish(patchpolicies.OccurrenceBlocked, "preview_error", []string{"preview_error"}, "patch.policy_occurrence_blocked", "could not encode preview manifest")
		}
		previewRec.ManifestJSON = string(manifestJSON)
		previewRec.RequestJSON = string(reqJSON)
		if serr := s.patchops.SaveDeploymentPreview(ctx, *previewRec); serr != nil {
			return finish(patchpolicies.OccurrenceBlocked, "preview_store_error", []string{"preview_store_error"}, "patch.policy_occurrence_blocked", serr.Error())
		}
		occ.PreviewID = manifest.ID
		occ.RingState = ringState
		return finish(patchpolicies.OccurrenceRingRunning, "ring_run_started", nil, "patch.policy_occurrence_ring_started",
			fmt.Sprintf("manifest=%s digest=%s rings=%d updates=%d", manifest.ID, manifest.Digest, len(p.Config.Rings), len(ringState.Updates)))
	}

	// Manual approval mode creates a reviewable frozen preview only; nothing queues.
	if p.Config.ApprovalMode == patchpolicies.ApprovalManual {
		manifestJSON, merr := json.Marshal(manifest)
		reqJSON, rerr := json.Marshal(request)
		if merr != nil || rerr != nil {
			return finish(patchpolicies.OccurrenceBlocked, "preview_error", []string{"preview_error"}, "patch.policy_occurrence_blocked", "could not encode preview manifest")
		}
		previewRec.ManifestJSON = string(manifestJSON)
		previewRec.RequestJSON = string(reqJSON)
		if serr := s.patchops.SaveDeploymentPreview(ctx, *previewRec); serr != nil {
			return finish(patchpolicies.OccurrenceBlocked, "preview_store_error", []string{"preview_store_error"}, "patch.policy_occurrence_blocked", serr.Error())
		}
		occ.PreviewID = manifest.ID
		reason := "manual_review"
		if len(blockers) > 0 {
			reason = "manual_review_with_blockers"
		}
		return finish(patchpolicies.OccurrenceReview, reason, blockers, "patch.policy_occurrence_review",
			fmt.Sprintf("preview=%s digest=%s targets=%d blockers=%d", manifest.ID, manifest.Digest, len(manifest.Targets), len(blockers)))
	}

	// Automatic mode: offline retry within explicitly authorized bounds waits rather than queueing a partial manifest.
	hardBlockers := []string{}
	for _, b := range blockers {
		if b == "no_eligible_targets" && len(offlineEndpointIDs) > 0 && p.Config.OfflineRetryMinutes > 0 && p.Config.OfflineRetryAttempts > 0 {
			continue
		}
		hardBlockers = append(hardBlockers, b)
	}
	if len(hardBlockers) > 0 {
		return finish(patchpolicies.OccurrenceBlocked, hardBlockers[0], hardBlockers, "patch.policy_occurrence_blocked", "automatic policy constrained by blockers")
	}
	if len(blockers) > 0 && len(offlineEndpointIDs) == 0 {
		return finish(patchpolicies.OccurrenceBlocked, blockers[0], blockers, "patch.policy_occurrence_blocked", "automatic policy constrained by blockers")
	}
	if len(offlineEndpointIDs) > 0 {
		if p.Config.OfflineRetryMinutes <= 0 || p.Config.OfflineRetryAttempts <= 0 {
			return finish(patchpolicies.OccurrenceBlocked, "offline_retry_not_authorized", append(blockers, "endpoint_offline"), "patch.policy_occurrence_blocked", "offline endpoints excluded and retry is not authorized by the policy")
		}
		retryBound := occAt.Add(time.Duration(p.Config.OfflineRetryMinutes) * time.Minute)
		if retryBound.After(windowEnd) {
			retryBound = windowEnd
		}
		if attempt >= p.Config.OfflineRetryAttempts {
			return finish(patchpolicies.OccurrenceMissed, "offline_retry_exhausted", []string{"offline_retry_exhausted"}, "patch.policy_occurrence_missed", "offline retry attempts exhausted")
		}
		if !now.Before(retryBound) {
			return finish(patchpolicies.OccurrenceMissed, "offline_retry_expired", append(blockers, "offline_retry_expired"), "patch.policy_occurrence_missed", "offline retry bound passed before endpoints reconnected")
		}
		occ.RetryUntil = &retryBound
		occ.RetryEndpointIDs = offlineEndpointIDs
		return finish(patchpolicies.OccurrenceWaitingRetry, "offline_endpoint", append(blockers, "endpoint_offline"), "patch.policy_occurrence_waiting_retry",
			fmt.Sprintf("waiting for %d offline endpoints until %s", len(offlineEndpointIDs), retryBound.UTC().Format(time.RFC3339)))
	}
	if len(blockers) > 0 {
		return finish(patchpolicies.OccurrenceBlocked, blockers[0], blockers, "patch.policy_occurrence_blocked", "automatic policy constrained by blockers")
	}

	// Auto approval queues the exact frozen manifest through the existing authorized queue.
	manifestJSON, merr := json.Marshal(manifest)
	reqJSON, rerr := json.Marshal(request)
	if merr != nil || rerr != nil {
		return finish(patchpolicies.OccurrenceBlocked, "preview_error", []string{"preview_error"}, "patch.policy_occurrence_blocked", "could not encode preview manifest")
	}
	previewRec.ManifestJSON = string(manifestJSON)
	previewRec.RequestJSON = string(reqJSON)
	if serr := s.patchops.SaveDeploymentPreview(ctx, *previewRec); serr != nil {
		return finish(patchpolicies.OccurrenceBlocked, "preview_store_error", []string{"preview_store_error"}, "patch.policy_occurrence_blocked", serr.Error())
	}
	occ.PreviewID = manifest.ID
	campaignID, opIDs, qerr := s.queuePolicyManifest(ctx, p, manifest, *previewRec, now)
	if qerr != nil {
		code := "policy_queue_error"
		if errors.Is(qerr, patchops.ErrOperationExists) {
			code = "operation_exists"
		}
		return finish(patchpolicies.OccurrenceBlocked, code, []string{code, qerr.Error()}, "patch.policy_occurrence_blocked", qerr.Error())
	}
	occ.CampaignID = campaignID
	occ.OperationIDs = opIDs
	// Re-read occurrence after potential fields? currently occ still has fields from created; preserve.
	if err := s.finishPolicyOccurrence(ctx, occ, patchpolicies.OccurrenceQueued, "auto_approved", nil, now, "patch.policy_occurrence_queued",
		fmt.Sprintf("revision=%d approved_revision=%d manifest=%s digest=%s campaign=%s operations=%d targets=%d window=%s..%s", p.Revision, p.ApprovedRevision, manifest.ID, manifest.Digest, campaignID, len(opIDs), len(manifest.Targets), windowStart.UTC().Format(time.RFC3339), windowEnd.UTC().Format(time.RFC3339))); err != nil {
		return err
	}
	s.runPatchQueue(ctx)
	return nil
}

// evaluatePatchPolicies processes due policy occurrences and bounded offline
// retries using the server's persisted last_evaluated_at watermark. Occurrence
// identity is unique by (policy, occurrence_at, attempt), so repeated ticks and
// restarts cannot duplicate a dispatch.
func (s *Server) evaluatePatchPolicies(ctx context.Context, now time.Time) error {
	if s.patchPolicies == nil {
		return nil
	}
	now = now.UTC()
	policies, err := s.patchPolicies.List(ctx, false)
	if err != nil {
		return err
	}
	var firstErr error
	recordErr := func(e error) {
		if e != nil && firstErr == nil {
			firstErr = e
		}
	}
	for _, p := range policies {
		if p.State != patchpolicies.StateEnabled {
			continue
		}
		// Retry waiting occurrences first so a reconnected endpoint can queue
		// inside the same occurrence window.
		waiting, werr := s.patchPolicies.ListOccurrencesByState(ctx, patchpolicies.OccurrenceWaitingRetry, 200)
		if werr != nil {
			recordErr(werr)
		} else {
			for _, occ := range waiting {
				if occ.PolicyID != p.ID {
					continue
				}
				if p.Expired(now) {
					_ = s.finishPolicyOccurrence(ctx, occ, patchpolicies.OccurrenceMissed, "policy_expired", append(occ.Blockers, "policy_expired"), now, "patch.policy_occurrence_missed", "policy expired while waiting for offline endpoint")
					continue
				}
				if occ.RetryUntil == nil || !now.Before(*occ.RetryUntil) || !now.Before(occ.WindowEnd) {
					_ = s.finishPolicyOccurrence(ctx, occ, patchpolicies.OccurrenceMissed, "offline_retry_expired", append(occ.Blockers, "offline_retry_expired"), now, "patch.policy_occurrence_missed", "offline retry authorization bound expired")
					continue
				}
				if occ.Attempt >= p.Config.OfflineRetryAttempts {
					_ = s.finishPolicyOccurrence(ctx, occ, patchpolicies.OccurrenceMissed, "offline_retry_exhausted", append(occ.Blockers, "offline_retry_exhausted"), now, "patch.policy_occurrence_missed", "offline retry attempts exhausted")
					continue
				}
				nextAttempt := occ.Attempt + 1
				if existing, gerr := s.patchPolicies.GetOccurrenceAt(ctx, p.ID, occ.OccurrenceAt, nextAttempt); gerr == nil {
					occ.State = patchpolicies.OccurrenceRetryScheduled
					occ.Reason = fmt.Sprintf("retry_attempt_%d", nextAttempt)
					_ = s.patchPolicies.UpdateOccurrence(ctx, occ, now)
					_ = existing
					continue
				}
				// Only retry when every previously offline endpoint is now online and active.
				records, rerr := s.canonicalEndpointRecords(ctx)
				if rerr != nil {
					recordErr(rerr)
					continue
				}
				byID := map[string]EndpointRecord{}
				for i := range records {
					byID[records[i].ID] = records[i]
				}
				allOnline := len(occ.RetryEndpointIDs) > 0
				for _, id := range occ.RetryEndpointIDs {
					rec, ok := byID[id]
					if !ok || rec.Lifecycle != endpointLifecycleActive || rec.Type != endpointTypeAgent || rec.Connectivity != "online" {
						allOnline = false
						break
					}
				}
				if !allOnline {
					continue
				}
				retryUntil := *occ.RetryUntil
				if eerr := s.executePolicyOccurrence(ctx, p, occ.OccurrenceAt, nextAttempt, now, &retryUntil); eerr != nil {
					recordErr(eerr)
					continue
				}
				occ.State = patchpolicies.OccurrenceRetryScheduled
				occ.Reason = fmt.Sprintf("retry_attempt_%d", nextAttempt)
				occ.UpdatedAt = now
				if uerr := s.patchPolicies.UpdateOccurrence(ctx, occ, now); uerr != nil {
					recordErr(uerr)
				}
				s.policyAudit(ctx, "system:patch-policy", "patch.policy_occurrence_retry", occ.ID,
					fmt.Sprintf("policy=%s occurrence=%s attempt=%d after offline endpoints reconnected", p.ID, occ.OccurrenceAt.UTC().Format(time.RFC3339), nextAttempt))
			}
		}

		since := p.ApprovedAt
		if p.LastEvaluatedAt != nil {
			since = p.LastEvaluatedAt
		}
		if since == nil || since.IsZero() {
			since = &now
			_ = s.patchPolicies.SetLastEvaluated(ctx, p.ID, now)
			continue
		}
		due, oerr := patchpolicies.OccurrencesBetween(p.Config, *since, now)
		if oerr != nil {
			recordErr(oerr)
			continue
		}
		for _, occAt := range due {
			if _, gerr := s.patchPolicies.GetOccurrenceAt(ctx, p.ID, occAt, 0); gerr == nil {
				continue
			}
			if eerr := s.executePolicyOccurrence(ctx, p, occAt, 0, now, nil); eerr != nil {
				recordErr(eerr)
			}
		}
		if serr := s.patchPolicies.SetLastEvaluated(ctx, p.ID, now); serr != nil {
			recordErr(serr)
		}
	}
	if rerr := s.evaluateRolloutRings(ctx, now); rerr != nil {
		recordErr(rerr)
	}
	return firstErr
}
