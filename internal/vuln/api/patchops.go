package api

import (
	"context"
	"encoding/csv"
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
	"github.com/bgdnvk/clanker/internal/vuln/improve"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/patchplan"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
	"github.com/bgdnvk/clanker/internal/vuln/report"
	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

// Managed endpoint patch orchestration.
//
// Managed execution is disabled by default. Even when enabled, an operation can
// run only after: the action is a deterministic ready plan on a supported
// platform, the endpoint explicitly opted in (managed_patching), an authenticated
// administrator approved a maintenance window and reboot policy, the window is
// open, and the campaign concurrency/health gates allow it. The agent receives
// only validated package/update identities — never arbitrary commands.

func (s *Server) managedPatchEnabled() (bool, string) {
	if s.patchops == nil {
		return false, "managed patch operations store is unavailable"
	}
	if !s.opts.EnableManagedPatchExecution {
		return false, "managed endpoint patch execution is disabled by default; enable it explicitly on the server"
	}
	return true, ""
}

func patchError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, patchops.ErrNotFound), errors.Is(err, patchops.ErrCampaignNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, patchops.ErrOperationExists):
		writeError(w, http.StatusConflict, "operation_exists", err.Error())
	case errors.Is(err, patchops.ErrOperationNotApproved), errors.Is(err, patchops.ErrNotCancelable),
		errors.Is(err, patchops.ErrNotRetryable), errors.Is(err, patchops.ErrNotRollbackable):
		writeError(w, http.StatusConflict, "invalid_patch_state", err.Error())
	case errors.Is(err, patchops.ErrManifestConfirmationRequired):
		writeError(w, http.StatusConflict, "manifest_confirmation_required", err.Error())
	case errors.Is(err, patchops.ErrCampaignNotPausable), errors.Is(err, patchops.ErrCampaignNotResumable),
		errors.Is(err, patchops.ErrCampaignNotCancelable):
		writeError(w, http.StatusConflict, "invalid_campaign_state", err.Error())
	case errors.Is(err, patchops.ErrCampaignWindowExpired):
		writeError(w, http.StatusConflict, "campaign_window_expired", err.Error())
	case errors.Is(err, patchops.ErrInvalidApproval):
		writeError(w, http.StatusBadRequest, "invalid_patch_request", err.Error())
	case errors.Is(err, patchops.ErrCannotCancelRunning):
		writeError(w, http.StatusConflict, "cannot_cancel_running", err.Error())
	case errors.Is(err, patchops.ErrTaskStale):
		writeError(w, http.StatusConflict, "stale_task", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "patch_error", err.Error())
	}
}

func (s *Server) runPatchQueue(ctx context.Context) {
	if s.patchops == nil {
		return
	}
	queued, err := s.patchops.QueueDue(ctx, s.opts.Now(), s.opts.PatchMaxConcurrency)
	if err != nil {
		s.log.Warn("managed patch queue tick failed", "err", err)
		return
	}
	for _, q := range queued {
		s.presence.notify(q.AgentID, q.Task)
		s.log.Info("managed patch task queued", "operation", q.OperationID, "agent", q.AgentID, "task", q.Task.ID)
	}
}

func (s *Server) startPatchScheduler() {
	if s.opts.DisableBackgroundJobs || s.patchops == nil {
		return
	}
	s.startSupervisedLoop(s.bgCtx, "patch_scheduler", 10*time.Second, true, func(ctx context.Context) error {
		// Sync action verification state before deciding whether a campaign batch
		// may advance or must stop.
		if _, err := s.patchops.SyncActionStates(ctx); err != nil {
			s.log.Warn("sync managed operation verification state", "err", err)
		}
		s.runPatchQueue(ctx)
		return nil
	})
}

// patchPolicy stores the saved defaults for automated patch campaigns. The
// policy only pre-fills scheduling choices; every campaign still requires an
// authenticated administrator approval and a maintenance window.
type patchPolicy struct {
	WindowStartUTC string `json:"window_start_utc"`
	WindowMinutes  int    `json:"window_minutes"`
	MaxConcurrency int    `json:"max_concurrency"`
	CanaryCount    int    `json:"canary_count"`
	RebootPolicy   string `json:"reboot_policy"`
}

const patchPolicySettingKey = "patch.policy"

func defaultPatchPolicy() patchPolicy {
	return patchPolicy{WindowMinutes: 60, MaxConcurrency: 1, CanaryCount: 1, RebootPolicy: "manual"}
}

func normalizePatchPolicy(in patchPolicy) (patchPolicy, error) {
	out := in
	out.WindowStartUTC = strings.TrimSpace(out.WindowStartUTC)
	if out.WindowStartUTC != "" {
		t, err := time.Parse("15:04", out.WindowStartUTC)
		if err != nil {
			return out, errors.New("window_start_utc must be HH:MM in 24-hour UTC or empty")
		}
		out.WindowStartUTC = t.Format("15:04")
	}
	if out.WindowMinutes < 5 || out.WindowMinutes > 1440 {
		return out, errors.New("window_minutes must be between 5 and 1440")
	}
	if out.MaxConcurrency < 1 || out.MaxConcurrency > 100 {
		return out, errors.New("max_concurrency must be between 1 and 100")
	}
	if out.CanaryCount < 0 || out.CanaryCount > 100 {
		return out, errors.New("canary_count must be between 0 and 100")
	}
	out.RebootPolicy = strings.ToLower(strings.TrimSpace(out.RebootPolicy))
	if out.RebootPolicy == "" {
		out.RebootPolicy = "manual"
	}
	switch out.RebootPolicy {
	case "manual", "defer", "automatic":
	default:
		return out, errors.New("reboot_policy must be manual, defer or automatic")
	}
	return out, nil
}

func (s *Server) loadPatchPolicy(ctx context.Context) patchPolicy {
	fallback := defaultPatchPolicy()
	raw, ok, err := s.store.Setting(ctx, patchPolicySettingKey)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return fallback
	}
	var parsed patchPolicy
	if json.Unmarshal([]byte(raw), &parsed) != nil {
		return fallback
	}
	if normalized, nerr := normalizePatchPolicy(parsed); nerr == nil {
		return normalized
	}
	return fallback
}

func (s *Server) handlePatchPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]any{"policy": s.loadPatchPolicy(r.Context())})
		return
	}
	var body patchPolicy
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	policy, err := normalizePatchPolicy(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_patch_policy", err.Error())
		return
	}
	encoded, _ := json.Marshal(policy)
	if err := s.store.SetSetting(r.Context(), patchPolicySettingKey, string(encoded)); err != nil {
		writeError(w, http.StatusInternalServerError, "patch_policy_error", err.Error())
		return
	}
	s.audit(r, "patch.policy_update", "", fmt.Sprintf("window=%dm start=%s concurrency=%d canary=%d reboot=%s",
		policy.WindowMinutes, policy.WindowStartUTC, policy.MaxConcurrency, policy.CanaryCount, policy.RebootPolicy))
	writeJSON(w, http.StatusOK, map[string]any{"policy": policy})
}

// managedActionError carries the HTTP status and stable code for a Fix Plan
// action that cannot be converted into a managed endpoint operation.
type managedActionError struct {
	status int
	code   string
	msg    string
}

func (e *managedActionError) Error() string { return e.msg }

func writeManagedActionError(w http.ResponseWriter, err error) bool {
	var ae *managedActionError
	if errors.As(err, &ae) {
		writeError(w, ae.status, ae.code, ae.msg)
		return true
	}
	return false
}

// managedPlanTarget checks whether a deterministic plan maps onto one of the
// fixed managed endpoint adapters. It never accepts arbitrary commands, URLs or
// scripts: only validated package/version or Windows KB identities.
func managedPlanTarget(plan patchplan.Plan) (platform, kind, manager, reason string, ok bool) {
	if plan.Readiness != patchplan.ReadinessReady || (plan.Status != patchplan.StatusVerified && plan.Status != patchplan.StatusReview) {
		reason = "managed execution requires a ready, deterministic plan"
		if strings.TrimSpace(plan.Reason) != "" {
			reason += ": " + plan.Reason
		}
		return "", "", "", reason, false
	}
	switch plan.Kind {
	case patchplan.KindDebian:
		platform, kind, manager = "debian", patchwire.KindPackageUpgrade, "apt"
	case patchplan.KindRPM:
		platform, kind, manager = "rhel", patchwire.KindPackageUpgrade, "dnf"
	case patchplan.KindWindowsCumulative:
		platform, kind, manager = "windows", patchwire.KindWindowsCumulative, "windows_update"
	case patchplan.KindWindowsApplication:
		if plan.Manager != winapps.EdgeManager {
			return "", "", "", "managed execution supports Debian/Ubuntu, Rocky/RHEL, Windows cumulative updates and the curated Microsoft Edge Stable x64 adapter; general WinGet/desktop application execution is unsupported", false
		}
		rel, ok := winapps.Default().FindRelease(plan.ApplicationID, plan.ApplicationChannel, plan.PackageArchitecture, plan.Target)
		if !ok || !strings.EqualFold(plan.ApplicationID, winapps.AppMicrosoftEdge) ||
			plan.PackageName != winapps.EdgeDisplayName ||
			plan.UpdateID != winapps.UpdateID(winapps.AppMicrosoftEdge, rel.Channel, rel.Architecture) {
			return "", "", "", "the Microsoft Edge application target is not an exact release in the curated trusted catalog", false
		}
		platform, kind, manager = "windows", patchwire.KindApplicationUpgrade, winapps.EdgeManager
	default:
		return "", "", "", "managed execution initially supports Debian/Ubuntu, Rocky/RHEL, Windows cumulative updates and curated Microsoft Edge Stable x64; use the manual guidance for this action", false
	}
	if kind == patchwire.KindWindowsCumulative && strings.TrimSpace(plan.KB) == "" {
		return "", "", "", "the Windows action has no validated KB identifier", false
	}
	if kind == patchwire.KindPackageUpgrade && (strings.TrimSpace(plan.PackageName) == "" || strings.TrimSpace(plan.Target) == "") {
		return "", "", "", "the action has no validated package name and target version", false
	}
	if kind == patchwire.KindApplicationUpgrade {
		if strings.TrimSpace(plan.ApplicationID) == "" || strings.TrimSpace(plan.ApplicationChannel) == "" ||
			strings.TrimSpace(plan.PackageArchitecture) == "" || strings.TrimSpace(plan.Target) == "" {
			return "", "", "", "the curated application action is missing its exact typed identity", false
		}
	}
	return platform, kind, manager, "", true
}

func managedPlanSupported(plan patchplan.Plan) bool {
	_, _, _, _, ok := managedPlanTarget(plan)
	return ok
}

// managedBuildContext shares the immutable request-scoped fleet snapshot,
// analyst overlay and batched remediation action items across every action in
// one managed request. Nothing in it is cached between requests.
type managedBuildContext struct {
	agents        *fleetAgentIndex
	states        map[string]improve.State
	itemsByAction map[string][]remediate.Item
	itemsLoaded   bool
}

func (s *Server) newManagedBuildContext(ctx context.Context, actionIDs []string) (*managedBuildContext, error) {
	bc := &managedBuildContext{agents: s.newFleetAgentIndex(ctx), states: s.analystStates(ctx)}
	if len(actionIDs) > 0 {
		items, err := s.remediate.ItemsForActionIDs(ctx, actionIDs, false)
		if err != nil {
			return nil, err
		}
		bc.itemsByAction = items
		bc.itemsLoaded = true
	}
	return bc, nil
}

func (s *Server) buildManagedOperationRequest(ctx context.Context, actionID, actor string) (patchops.OperationRequest, error) {
	bc, err := s.newManagedBuildContext(ctx, nil)
	if err != nil {
		return patchops.OperationRequest{}, &managedActionError{http.StatusInternalServerError, "patch_request_error", err.Error()}
	}
	return s.buildManagedOperationRequestWith(ctx, actionID, actor, bc)
}

func (s *Server) buildManagedOperationRequestWith(ctx context.Context, actionID, actor string, bc *managedBuildContext) (patchops.OperationRequest, error) {
	actionID = strings.TrimSpace(actionID)
	if actionID == "" {
		return patchops.OperationRequest{}, &managedActionError{http.StatusBadRequest, "invalid_request", "action_id is required"}
	}
	var items []remediate.Item
	if bc != nil && bc.itemsLoaded {
		items = bc.itemsByAction[actionID]
	} else {
		var err error
		items, err = s.remediate.ItemsForActionID(ctx, actionID, false)
		if err != nil {
			return patchops.OperationRequest{}, &managedActionError{http.StatusInternalServerError, "patch_request_error", err.Error()}
		}
	}
	if len(items) == 0 {
		return patchops.OperationRequest{}, &managedActionError{http.StatusNotFound, "not_found", "no open findings match this corrective action"}
	}
	var states map[string]improve.State
	if bc != nil {
		states = bc.states
	} else {
		states = s.analystStates(ctx)
	}
	actionable := make([]remediate.Item, 0, len(items))
	itemIDs := make([]string, 0, len(items))
	asset := ""
	actionKey := items[0].ActionKey
	for _, it := range items {
		effective := effectiveApplicabilityForItem(it, states)
		if strings.EqualFold(effective, "not_affected") {
			continue
		}
		if asset == "" {
			asset = it.Asset
		} else if !strings.EqualFold(asset, it.Asset) {
			return patchops.OperationRequest{}, &managedActionError{http.StatusConflict, "action_cross_asset", "this action spans more than one asset"}
		}
		if it.ActionKey != "" && actionKey != "" && it.ActionKey != actionKey {
			return patchops.OperationRequest{}, &managedActionError{http.StatusConflict, "action_mismatch", "the findings do not share one corrective action"}
		}
		actionable = append(actionable, it)
		itemIDs = append(itemIDs, it.ID)
	}
	if len(actionable) == 0 {
		return patchops.OperationRequest{}, &managedActionError{http.StatusConflict, "no_actionable_findings", "no actionable findings remain for this action"}
	}
	plan := patchplan.Build(s.fixPlanInputFromItemsWithStates(actionable, states))
	platform, kind, manager, reason, ok := managedPlanTarget(plan)
	if !ok {
		code := "managed_unsupported"
		if plan.Readiness != patchplan.ReadinessReady || (plan.Status != patchplan.StatusVerified && plan.Status != patchplan.StatusReview) {
			code = "action_not_ready"
		}
		status := http.StatusConflict
		if code == "action_not_ready" {
			status = http.StatusConflict
		}
		return patchops.OperationRequest{}, &managedActionError{status, code, reason}
	}
	var ag fleet.Agent
	found := false
	if bc != nil && bc.agents != nil {
		ag, found = bc.agents.agentForAsset(plan.Asset)
	} else {
		ag, found = s.agentForAsset(ctx, plan.Asset)
	}
	if !found {
		return patchops.OperationRequest{}, &managedActionError{http.StatusConflict, "agent_required", "no active endpoint agent is enrolled for " + plan.Asset}
	}
	if ok, reason := managedAgentEligibilityForApplication(ag, platform, manager, plan.ApplicationID, plan.ApplicationChannel, plan.PackageArchitecture); !ok {
		status := http.StatusConflict
		message := patchwire.CapabilityBlockedMessage(reason, plan.Asset)
		if reason == "endpoint_not_opted_in" {
			message = "endpoint " + plan.Asset + " has not explicitly enabled managed patching; run `clanker-guard-agent managed-patching enable` on that endpoint and restart its watcher/service"
		}
		return patchops.OperationRequest{}, &managedActionError{status, reason, message}
	}
	return patchops.OperationRequest{
		ActionID: actionID, ActionKey: actionKey, ActionLabel: plan.Title, Asset: plan.Asset,
		AgentID: ag.ID, Platform: platform, Kind: kind, Manager: manager,
		PackageName: plan.PackageName, InstalledVersion: plan.Installed,
		TargetVersion: plan.Target, TargetBuild: plan.TargetBuild, KB: plan.KB,
		RestartRequired: plan.Restart.Required, PlanJSON: remediate.EncodePlanJSON(plan),
		ItemIDs: itemIDs, RequestedBy: actor,
	}, nil
}

func (s *Server) handlePatchStatus(w http.ResponseWriter, r *http.Request) {
	enabled, reason := s.managedPatchEnabled()
	participating := 0
	optedIn := 0
	blocked := map[string]int{}
	if s.fleet != nil {
		if agents, err := s.fleet.List(r.Context()); err == nil {
			for _, a := range agents {
				if a.Revoked {
					continue
				}
				if a.ManagedPatching {
					optedIn++
				}
				if ready, blockReason := agentPatchReadiness(a); ready {
					participating++
				} else if blockReason == "" {
					blocked[patchwire.BlockedReasonUnknownStatus]++
				} else {
					blocked[blockReason]++
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": enabled, "reason": reason,
		"max_concurrency":         s.opts.PatchMaxConcurrency,
		"participating_endpoints": participating,
		"opted_in_endpoints":      optedIn,
		"blocked_endpoints":       blocked,
		"policy":                  s.loadPatchPolicy(r.Context()),
		"supported_kinds": []string{
			patchwire.KindPackageUpgrade + " (Debian/Ubuntu apt, Rocky/RHEL dnf)",
			patchwire.KindWindowsCumulative,
			patchwire.KindApplicationUpgrade + " (curated Microsoft Edge Stable x64 Enterprise MSI)",
			patchwire.KindRollback,
		},
	})
}

// handleFixVerifyRequestOperation creates a pending approval request for one
// ready Fix Plan action. It does not execute anything until an administrator
// approves a maintenance window.
func (s *Server) handleFixVerifyRequestOperation(w http.ResponseWriter, r *http.Request) {
	if enabled, reason := s.managedPatchEnabled(); !enabled {
		writeError(w, http.StatusConflict, "managed_execution_disabled", reason)
		return
	}
	actionID := strings.TrimSpace(r.PathValue("id"))
	req, err := s.buildManagedOperationRequest(r.Context(), actionID, s.actorName(r))
	if err != nil {
		if !writeManagedActionError(w, err) {
			writeError(w, http.StatusInternalServerError, "patch_request_error", err.Error())
		}
		return
	}
	op, err := s.patchops.RequestOperation(r.Context(), req)
	if err != nil {
		patchError(w, err)
		return
	}
	s.audit(r, "patch.request", op.ID, fmt.Sprintf("asset=%s action=%s findings=%d", op.Asset, op.ActionLabel, len(req.ItemIDs)))
	writeJSON(w, http.StatusCreated, map[string]any{"operation": op})
}

func (s *Server) handlePatchApprove(w http.ResponseWriter, r *http.Request) {
	if enabled, reason := s.managedPatchEnabled(); !enabled {
		writeError(w, http.StatusConflict, "managed_execution_disabled", reason)
		return
	}
	var body struct {
		WindowStart  string `json:"window_start"`
		WindowEnd    string `json:"window_end"`
		ScheduledFor string `json:"scheduled_for"`
		RebootPolicy string `json:"reboot_policy"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	op, err := s.patchops.ApproveOperation(r.Context(), r.PathValue("id"), patchops.Approval{
		WindowStart: body.WindowStart, WindowEnd: body.WindowEnd,
		ScheduledFor: body.ScheduledFor, RebootPolicy: body.RebootPolicy,
		Actor: s.actorName(r),
	})
	if err != nil {
		patchError(w, err)
		return
	}
	s.audit(r, "patch.approve", op.ID, fmt.Sprintf("asset=%s window=%s..%s reboot=%s", op.Asset,
		body.WindowStart, body.WindowEnd, op.RebootPolicy))
	s.runPatchQueue(r.Context())
	updated, gerr := s.patchops.GetOperation(r.Context(), op.ID)
	if gerr == nil {
		op = updated
	}
	writeJSON(w, http.StatusOK, map[string]any{"operation": op})
}

func (s *Server) handlePatchCreateCampaign(w http.ResponseWriter, r *http.Request) {
	if enabled, reason := s.managedPatchEnabled(); !enabled {
		writeError(w, http.StatusConflict, "managed_execution_disabled", reason)
		return
	}
	var body struct {
		Name           string   `json:"name"`
		OperationIDs   []string `json:"operation_ids"`
		WindowStart    string   `json:"window_start"`
		WindowEnd      string   `json:"window_end"`
		ScheduledFor   string   `json:"scheduled_for"`
		MaxConcurrency int      `json:"max_concurrency"`
		CanaryCount    int      `json:"canary_count"`
		RebootPolicy   string   `json:"reboot_policy"`
		StopOnFailure  *bool    `json:"stop_on_failure"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	stop := true
	if body.StopOnFailure != nil {
		stop = *body.StopOnFailure
	}
	c, err := s.patchops.CreateCampaign(r.Context(), patchops.CampaignRequest{
		Name: body.Name, OperationIDs: body.OperationIDs, WindowStart: body.WindowStart,
		WindowEnd: body.WindowEnd, ScheduledFor: body.ScheduledFor,
		MaxConcurrency: body.MaxConcurrency, CanaryCount: body.CanaryCount,
		RebootPolicy: body.RebootPolicy, StopOnFailure: stop, CreatedBy: s.actorName(r),
	})
	if err != nil {
		patchError(w, err)
		return
	}
	s.audit(r, "patch.campaign_create", c.ID, fmt.Sprintf("operations=%d canary=%d concurrency=%d",
		len(c.Items), c.CanaryCount, c.MaxConcurrency))
	s.runPatchQueue(r.Context())
	updated, gerr := s.patchops.GetCampaign(r.Context(), c.ID)
	if gerr == nil {
		c = updated
	}
	writeJSON(w, http.StatusCreated, map[string]any{"campaign": c})
}

// handlePatchCampaignFromActions is the automation-first campaign entry point.
// An administrator selects ready Fix Plan actions (or all matching ready
// actions in the current scope) and approves one maintenance window; the server
// creates request records and immediately approves them into a campaign. Every
// action still passes the full safety gate: deterministic ready plan, supported
// fixed adapter, active opted-in endpoint agent and validated update identity.
// For scope-based selection, ineligible actions are skipped and reported rather
// than failing the whole campaign; explicit action selection fails closed.
func (s *Server) handlePatchCampaignFromActions(w http.ResponseWriter, r *http.Request) {
	if enabled, reason := s.managedPatchEnabled(); !enabled {
		writeError(w, http.StatusConflict, "managed_execution_disabled", reason)
		return
	}
	var body struct {
		ActionIDs []string `json:"action_ids"`
		Scope     *struct {
			Asset     string `json:"asset"`
			Severity  string `json:"severity"`
			Query     string `json:"q"`
			Readiness string `json:"readiness"`
		} `json:"scope"`
		Name           string `json:"name"`
		WindowStart    string `json:"window_start"`
		WindowEnd      string `json:"window_end"`
		ScheduledFor   string `json:"scheduled_for"`
		MaxConcurrency int    `json:"max_concurrency"`
		CanaryCount    *int   `json:"canary_count"`
		RebootPolicy   string `json:"reboot_policy"`
		StopOnFailure  *bool  `json:"stop_on_failure"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	const maxBulkActions = 10000
	explicit := len(body.ActionIDs) > 0
	ids := make([]string, 0)
	seen := map[string]bool{}
	if explicit {
		for _, raw := range body.ActionIDs {
			id := strings.TrimSpace(raw)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			writeError(w, http.StatusBadRequest, "invalid_request", "at least one action_id is required")
			return
		}
		if len(ids) > maxBulkActions {
			writeError(w, http.StatusBadRequest, "too_many_actions", fmt.Sprintf("a single campaign may include at most %d actions", maxBulkActions))
			return
		}
	} else {
		if body.Scope == nil {
			writeError(w, http.StatusBadRequest, "invalid_request", "provide action_ids or a scope for ready actions")
			return
		}
		if readiness := strings.TrimSpace(body.Scope.Readiness); readiness != "" && readiness != string(patchplan.ReadinessReady) {
			writeError(w, http.StatusBadRequest, "invalid_scope", "automated campaigns only select ready actions")
			return
		}
		entries, err := s.buildFixPlanGroups(r.Context(), strings.TrimSpace(body.Scope.Asset), strings.TrimSpace(body.Scope.Severity), strings.TrimSpace(body.Scope.Query))
		if err != nil {
			s.writeDatasetError(w, err)
			return
		}
		for _, e := range entries {
			if e.plan.Readiness != patchplan.ReadinessReady || e.plan.ActionID == "" || seen[e.plan.ActionID] {
				continue
			}
			seen[e.plan.ActionID] = true
			ids = append(ids, e.plan.ActionID)
		}
		if len(ids) == 0 {
			writeError(w, http.StatusConflict, "no_manageable_actions", "no ready fix actions match this selection")
			return
		}
		if len(ids) > maxBulkActions {
			writeError(w, http.StatusBadRequest, "too_many_actions", fmt.Sprintf("a single campaign may include at most %d actions; narrow the scope", maxBulkActions))
			return
		}
	}
	policy := s.loadPatchPolicy(r.Context())
	actor := s.actorName(r)
	buildCtx, err := s.newManagedBuildContext(r.Context(), ids)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "patch_request_error", err.Error())
		return
	}
	reqs := make([]patchops.OperationRequest, 0, len(ids))
	skipped := map[string]int{}
	for _, id := range ids {
		req, err := s.buildManagedOperationRequestWith(r.Context(), id, actor, buildCtx)
		if err != nil {
			var ae *managedActionError
			if explicit || !errors.As(err, &ae) {
				if !writeManagedActionError(w, err) {
					writeError(w, http.StatusInternalServerError, "patch_request_error", err.Error())
				}
				return
			}
			skipped[ae.code]++
			continue
		}
		reqs = append(reqs, req)
	}
	if len(reqs) == 0 {
		detail := "no selected ready actions can be patched automatically"
		if len(skipped) > 0 {
			parts := make([]string, 0, len(skipped))
			for code, n := range skipped {
				parts = append(parts, fmt.Sprintf("%s=%d", code, n))
			}
			// Stable ordering keeps responses and tests deterministic.
			sort.Strings(parts)
			detail += ": " + strings.Join(parts, ", ")
		}
		writeError(w, http.StatusConflict, "no_manageable_actions", detail)
		return
	}
	ops := make([]patchops.Operation, 0, len(reqs))
	cleanup := func() {
		// A canceled or timed-out request context must not prevent rollback of
		// operations already created by this request.
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, created := range ops {
			_, _ = s.patchops.CancelOperation(cleanCtx, created.ID, actor)
		}
	}
	for _, req := range reqs {
		op, err := s.patchops.RequestOperation(r.Context(), req)
		if err != nil {
			if !explicit && errors.Is(err, patchops.ErrOperationExists) {
				skipped["already_active"]++
				continue
			}
			cleanup()
			patchError(w, err)
			return
		}
		ops = append(ops, op)
	}
	if len(ops) == 0 {
		writeError(w, http.StatusConflict, "no_manageable_actions", "every selected action already has an active managed operation")
		return
	}
	opIDs := make([]string, 0, len(ops))
	for _, op := range ops {
		opIDs = append(opIDs, op.ID)
	}
	maxConcurrency := body.MaxConcurrency
	if maxConcurrency <= 0 {
		maxConcurrency = policy.MaxConcurrency
	}
	canary := policy.CanaryCount
	if body.CanaryCount != nil {
		canary = *body.CanaryCount
	}
	distinctEndpoints := map[string]bool{}
	for _, req := range reqs {
		key := strings.ToLower(strings.TrimSpace(req.AgentID))
		if key == "" {
			key = "asset:" + strings.ToLower(strings.TrimSpace(req.Asset))
		}
		distinctEndpoints[key] = true
	}
	canaryShortfall := ""
	if canary > len(distinctEndpoints) {
		if explicit {
			cleanup()
			writeError(w, http.StatusBadRequest, "canary_shortfall",
				fmt.Sprintf("canary_count %d exceeds %d distinct eligible endpoint(s); select more endpoints or lower the canary count", canary, len(distinctEndpoints)))
			return
		}
		canaryShortfall = fmt.Sprintf("requested %d canaries but only %d distinct eligible endpoints qualify; canary_count reduced to %d", canary, len(distinctEndpoints), len(distinctEndpoints))
		canary = len(distinctEndpoints)
	}
	reboot := strings.ToLower(strings.TrimSpace(body.RebootPolicy))
	if reboot == "" {
		reboot = policy.RebootPolicy
	}
	stop := true
	if body.StopOnFailure != nil {
		stop = *body.StopOnFailure
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = "Automated patch campaign"
	}
	c, err := s.patchops.CreateCampaign(r.Context(), patchops.CampaignRequest{
		Name: name, OperationIDs: opIDs,
		WindowStart: body.WindowStart, WindowEnd: body.WindowEnd, ScheduledFor: body.ScheduledFor,
		MaxConcurrency: maxConcurrency, CanaryCount: canary,
		RebootPolicy: reboot, StopOnFailure: stop, CreatedBy: actor,
	})
	if err != nil {
		cleanup()
		patchError(w, err)
		return
	}
	s.audit(r, "patch.campaign_create", c.ID, fmt.Sprintf("operations=%d canary=%d concurrency=%d source=%s",
		len(c.Items), c.CanaryCount, c.MaxConcurrency, map[bool]string{true: "selected", false: "scope"}[explicit]))
	s.runPatchQueue(r.Context())
	updated, gerr := s.patchops.GetCampaign(r.Context(), c.ID)
	if gerr == nil {
		c = updated
	}
	resp := map[string]any{"campaign": c, "created": len(ops)}
	if len(skipped) > 0 {
		resp["skipped"] = skipped
	}
	if canaryShortfall != "" {
		resp["canary_shortfall"] = canaryShortfall
	}
	writeJSON(w, http.StatusCreated, resp)
}

func parsePatchPageQuery(r *http.Request, op bool) (patchops.OperationListFilter, patchops.CampaignListFilter, error) {
	q := r.URL.Query()
	limit := 0
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return patchops.OperationListFilter{}, patchops.CampaignListFilter{}, patchops.ErrInvalidLimit
		}
		limit = n
	}
	if op {
		endpoint := strings.TrimSpace(q.Get("agent_id"))
		if endpoint == "" {
			endpoint = strings.TrimSpace(q.Get("endpoint"))
		}
		return patchops.OperationListFilter{
			CampaignID: strings.TrimSpace(q.Get("campaign_id")),
			Asset:      strings.TrimSpace(q.Get("asset")),
			AgentID:    endpoint,
			Status:     strings.TrimSpace(q.Get("status")),
			Query:      strings.TrimSpace(q.Get("q")),
			Cursor:     strings.TrimSpace(q.Get("cursor")),
			Limit:      limit,
		}, patchops.CampaignListFilter{}, nil
	}
	return patchops.OperationListFilter{}, patchops.CampaignListFilter{
		State:  strings.TrimSpace(q.Get("state")),
		Scope:  strings.TrimSpace(q.Get("scope")),
		Query:  strings.TrimSpace(q.Get("q")),
		Cursor: strings.TrimSpace(q.Get("cursor")),
		Limit:  limit,
	}, nil
}

func writePatchPageError(w http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, patchops.ErrInvalidLimit):
		writeError(w, http.StatusBadRequest, "invalid_limit", err.Error())
		return true
	case errors.Is(err, patchops.ErrInvalidCursor):
		writeError(w, http.StatusBadRequest, "invalid_cursor", err.Error())
		return true
	case errors.Is(err, patchops.ErrInvalidCampaignScope):
		writeError(w, http.StatusBadRequest, "invalid_scope", err.Error())
		return true
	}
	return false
}

func (s *Server) handlePatchListOperations(w http.ResponseWriter, r *http.Request) {
	f, _, err := parsePatchPageQuery(r, true)
	if err != nil {
		writePatchPageError(w, err)
		return
	}
	if gerr := s.applyPatchGroupScope(r.Context(), r.URL.Query().Get("group"), &f, nil); gerr != nil {
		var eq *endpointQueryError
		if errors.As(gerr, &eq) {
			writeError(w, http.StatusBadRequest, eq.code, eq.message)
		} else {
			writeError(w, http.StatusInternalServerError, "group_error", gerr.Error())
		}
		return
	}
	page, err := s.patchops.ListOperationsPage(r.Context(), f)
	if err != nil {
		if !writePatchPageError(w, err) {
			patchError(w, err)
		}
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func patchOperationCSV(ops []patchops.Operation) ([]byte, error) {
	var b strings.Builder
	w := csv.NewWriter(&b)
	header := []string{"id", "attempt_id", "attempt_no", "action_id", "action_label", "asset", "agent_id", "platform", "kind", "manager", "package_name", "installed_version", "target_version", "target_build", "kb", "state", "change_outcome", "approved_by", "approved_at", "window_start", "window_end", "campaign_id", "task_id", "scan_task_id", "requested_at", "updated_at"}
	if err := w.Write(header); err != nil {
		return nil, err
	}
	fmtTime := func(t *time.Time) string {
		if t == nil || t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	for _, op := range ops {
		changeOutcome := ""
		if op.AttemptID != "" {
			// Change outcome is exposed on the attempt; lookups for export are
			// avoided by leaving it blank when not projected on the operation.
			if op.Result != nil {
				changeOutcome = observeExportChange(op)
			}
		}
		row := []string{op.ID, op.AttemptID, strconv.Itoa(op.AttemptNo), op.ActionID, op.ActionLabel, op.Asset, op.AgentID, op.Platform, op.Kind, op.Manager, op.PackageName, op.InstalledVersion, op.TargetVersion, op.TargetBuild, op.KB, op.State, changeOutcome, op.ApprovedBy, fmtTime(op.ApprovedAt), fmtTime(op.WindowStart), fmtTime(op.WindowEnd), op.CampaignID, op.TaskID, op.ScanTaskID, op.RequestedAt.UTC().Format(time.RFC3339), op.UpdatedAt.UTC().Format(time.RFC3339)}
		if err := w.Write(report.NeutraliseCSVCells(row)); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return []byte(b.String()), w.Error()
}

func observeExportChange(op patchops.Operation) string {
	if op.Result == nil {
		return ""
	}
	if op.Result.AlreadyApplied {
		return "noop"
	}
	if op.Result.Status != "done" || !op.Result.Healthy {
		return "uncertain"
	}
	before, after := op.Result.BeforeVersion, op.Result.AfterVersion
	if op.Manager == "windows_update" || op.Manager == "wusa" {
		before, after = op.Result.BeforeBuild, op.Result.AfterBuild
	}
	if strings.TrimSpace(before) == "" || strings.TrimSpace(after) == "" {
		return "uncertain"
	}
	if strings.EqualFold(strings.TrimSpace(before), strings.TrimSpace(after)) {
		return "noop"
	}
	return "changed"
}

func (s *Server) handlePatchOperationsExport(w http.ResponseWriter, r *http.Request) {
	f, _, err := parsePatchPageQuery(r, true)
	if err != nil {
		writePatchPageError(w, err)
		return
	}
	if gerr := s.applyPatchGroupScope(r.Context(), r.URL.Query().Get("group"), &f, nil); gerr != nil {
		var eq *endpointQueryError
		if errors.As(gerr, &eq) {
			writeError(w, http.StatusBadRequest, eq.code, eq.message)
		} else {
			writeError(w, http.StatusInternalServerError, "group_error", gerr.Error())
		}
		return
	}
	f.Cursor = ""
	ops, err := s.patchops.AllOperationsForExport(r.Context(), f)
	if err != nil {
		if errors.Is(err, patchops.ErrExportTooLarge) {
			writeError(w, http.StatusBadRequest, "export_too_large", err.Error())
			return
		}
		if !writePatchPageError(w, err) {
			patchError(w, err)
		}
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "csv"
	}
	switch format {
	case "csv":
		blob, cerr := patchOperationCSV(ops)
		if cerr != nil {
			patchError(w, cerr)
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="clanker-guard-patch-operations.csv"`)
		_, _ = w.Write(blob)
	case "json":
		w.Header().Set("Content-Disposition", `attachment; filename="clanker-guard-patch-operations.json"`)
		writeJSON(w, http.StatusOK, map[string]any{"items": ops, "total": len(ops)})
	default:
		writeError(w, http.StatusBadRequest, "invalid_format", "format must be csv or json")
	}
}

// handlePatchListAttempts returns the immutable attempt history of an operation.
func (s *Server) handlePatchListAttempts(w http.ResponseWriter, r *http.Request) {
	attempts, err := s.patchops.ListAttempts(r.Context(), r.PathValue("id"))
	if err != nil {
		patchError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": attempts, "total": len(attempts)})
}

func (s *Server) handlePatchGetOperation(w http.ResponseWriter, r *http.Request) {
	op, err := s.patchops.GetOperation(r.Context(), r.PathValue("id"))
	if err != nil {
		patchError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"operation": op})
}

func (s *Server) handlePatchListCampaigns(w http.ResponseWriter, r *http.Request) {
	_, f, err := parsePatchPageQuery(r, false)
	if err != nil {
		writePatchPageError(w, err)
		return
	}
	if gerr := s.applyPatchGroupScope(r.Context(), r.URL.Query().Get("group"), nil, &f); gerr != nil {
		var eq *endpointQueryError
		if errors.As(gerr, &eq) {
			writeError(w, http.StatusBadRequest, eq.code, eq.message)
		} else {
			writeError(w, http.StatusInternalServerError, "group_error", gerr.Error())
		}
		return
	}
	page, err := s.patchops.ListCampaignsPage(r.Context(), f)
	if err != nil {
		if !writePatchPageError(w, err) {
			patchError(w, err)
		}
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (s *Server) handlePatchGetCampaign(w http.ResponseWriter, r *http.Request) {
	c, err := s.patchops.GetCampaign(r.Context(), r.PathValue("id"))
	if err != nil {
		patchError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"campaign": c})
}

func (s *Server) handlePatchCampaignPause(w http.ResponseWriter, r *http.Request) {
	if s.patchops == nil {
		writeError(w, http.StatusServiceUnavailable, "patch_store_unavailable", "managed patch store is unavailable")
		return
	}
	c, err := s.patchops.PauseCampaign(r.Context(), r.PathValue("id"), s.actorName(r))
	if err != nil {
		patchError(w, err)
		return
	}
	s.audit(r, "patch.campaign_pause", c.ID, fmt.Sprintf("state=%s running=%d note=%s", c.State, c.RunningOperations, c.Note))
	writeJSON(w, http.StatusOK, map[string]any{"campaign": c})
}

func (s *Server) handlePatchCampaignResume(w http.ResponseWriter, r *http.Request) {
	if enabled, reason := s.managedPatchEnabled(); !enabled {
		writeError(w, http.StatusConflict, "managed_execution_disabled", reason)
		return
	}
	c, err := s.patchops.ResumeCampaign(r.Context(), r.PathValue("id"), s.actorName(r))
	if err != nil {
		patchError(w, err)
		return
	}
	s.audit(r, "patch.campaign_resume", c.ID, fmt.Sprintf("state=%s window_end=%s", c.State, c.WindowEnd.UTC().Format(time.RFC3339)))
	s.runPatchQueue(r.Context())
	if updated, gerr := s.patchops.GetCampaign(r.Context(), c.ID); gerr == nil {
		c = updated
	}
	writeJSON(w, http.StatusOK, map[string]any{"campaign": c})
}

func (s *Server) handlePatchCampaignCancel(w http.ResponseWriter, r *http.Request) {
	if s.patchops == nil {
		writeError(w, http.StatusServiceUnavailable, "patch_store_unavailable", "managed patch store is unavailable")
		return
	}
	c, err := s.patchops.CancelCampaign(r.Context(), r.PathValue("id"), s.actorName(r))
	if err != nil {
		patchError(w, err)
		return
	}
	s.audit(r, "patch.campaign_cancel", c.ID, fmt.Sprintf("state=%s running=%d note=%s", c.State, c.RunningOperations, c.Note))
	writeJSON(w, http.StatusOK, map[string]any{"campaign": c})
}

func (s *Server) handlePatchCancel(w http.ResponseWriter, r *http.Request) {
	op, err := s.patchops.CancelOperation(r.Context(), r.PathValue("id"), s.actorName(r))
	if err != nil {
		patchError(w, err)
		return
	}
	s.audit(r, "patch.cancel", op.ID, "asset="+op.Asset)
	s.runPatchQueue(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"operation": op})
}

func (s *Server) handlePatchRetry(w http.ResponseWriter, r *http.Request) {
	if enabled, reason := s.managedPatchEnabled(); !enabled {
		writeError(w, http.StatusConflict, "managed_execution_disabled", reason)
		return
	}
	var body struct {
		WindowStart  string `json:"window_start"`
		WindowEnd    string `json:"window_end"`
		ScheduledFor string `json:"scheduled_for"`
		RebootPolicy string `json:"reboot_policy"`
		Reason       string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	op, err := s.patchops.RetryOperation(r.Context(), r.PathValue("id"), patchops.Approval{
		WindowStart: body.WindowStart, WindowEnd: body.WindowEnd,
		ScheduledFor: body.ScheduledFor, RebootPolicy: body.RebootPolicy,
		Reason: strings.TrimSpace(body.Reason), Actor: s.actorName(r),
	})
	if err != nil {
		patchError(w, err)
		return
	}
	winStart, winEnd := "", ""
	if op.WindowStart != nil {
		winStart = op.WindowStart.UTC().Format(time.RFC3339)
	}
	if op.WindowEnd != nil {
		winEnd = op.WindowEnd.UTC().Format(time.RFC3339)
	}
	s.audit(r, "patch.retry", op.ID, fmt.Sprintf("asset=%s attempt=%s window=%s..%s actor=%s reason=%s", op.Asset, op.AttemptID, winStart, winEnd, s.actorName(r), strings.TrimSpace(body.Reason)))
	s.runPatchQueue(r.Context())
	if updated, err := s.patchops.GetOperation(r.Context(), op.ID); err == nil {
		op = updated
	}
	writeJSON(w, http.StatusOK, map[string]any{"operation": op})
}

func (s *Server) handlePatchRollback(w http.ResponseWriter, r *http.Request) {
	if enabled, reason := s.managedPatchEnabled(); !enabled {
		writeError(w, http.StatusConflict, "managed_execution_disabled", reason)
		return
	}
	var body struct {
		WindowStart  string `json:"window_start"`
		WindowEnd    string `json:"window_end"`
		ScheduledFor string `json:"scheduled_for"`
		RebootPolicy string `json:"reboot_policy"`
		Reason       string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	var approval *patchops.Approval
	if strings.TrimSpace(body.WindowStart) != "" || strings.TrimSpace(body.WindowEnd) != "" ||
		strings.TrimSpace(body.ScheduledFor) != "" || strings.TrimSpace(body.RebootPolicy) != "" ||
		strings.TrimSpace(body.Reason) != "" {
		approval = &patchops.Approval{
			WindowStart: body.WindowStart, WindowEnd: body.WindowEnd,
			ScheduledFor: body.ScheduledFor, RebootPolicy: body.RebootPolicy,
			Reason: strings.TrimSpace(body.Reason), Actor: s.actorName(r),
		}
	}
	op, err := s.patchops.RollbackOperationWithApproval(r.Context(), r.PathValue("id"), s.actorName(r), approval)
	if err != nil {
		patchError(w, err)
		return
	}
	target := op.TargetVersion
	if target == "" {
		target = op.TargetBuild
	}
	if target == "" {
		target = op.KB
	}
	rollbackReason := ""
	if approval != nil {
		rollbackReason = strings.TrimSpace(approval.Reason)
	}
	s.audit(r, "patch.rollback_request", op.ID, fmt.Sprintf("original=%s asset=%s target=%s attempt=%s actor=%s reason=%s",
		op.OriginalOperationID, op.Asset, target, op.AttemptID, s.actorName(r), rollbackReason))
	s.runPatchQueue(r.Context())
	if updated, err := s.patchops.GetOperation(r.Context(), op.ID); err == nil {
		op = updated
	}
	writeJSON(w, http.StatusCreated, map[string]any{"operation": op})
}

// handleAgentPatchResult receives the structured outcome of a managed patch
// task, commits the task/operation state atomically, and on success opens the
// verification expectation and queues the post-install assessment.
func (s *Server) handleAgentPatchResult(w http.ResponseWriter, r *http.Request) {
	ag, ok := s.agentFromRequest(w, r)
	if !ok {
		return
	}
	var body struct {
		TaskID  string           `json:"task_id"`
		Attempt int              `json:"attempt"`
		Result  patchwire.Result `json:"result"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	if strings.TrimSpace(body.TaskID) == "" || body.Attempt <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_request", "task_id and attempt are required")
		return
	}
	if s.patchops == nil {
		writeError(w, http.StatusServiceUnavailable, "patch_unavailable", "managed patch store is unavailable")
		return
	}
	op, duplicate, err := s.patchops.CompleteOperation(r.Context(), ag.ID, body.TaskID, body.Attempt, body.Result)
	if err != nil {
		patchError(w, err)
		return
	}
	if duplicate {
		// Lost-acknowledgement recovery: if the first delivery committed the
		// operation as applied but crashed before opening verification, finish
		// that idempotent step now. A duplicate for an already pending/verified
		// operation does nothing.
		if op.Kind != patchwire.KindRollback && body.Result.Status == "done" && body.Result.Healthy {
			switch op.State {
			case patchops.StateApplied:
				s.finishManagedVerification(r.Context(), op)
				s.runPatchQueue(r.Context())
				if updated, gerr := s.patchops.GetOperation(r.Context(), op.ID); gerr == nil {
					op = updated
				}
			case patchops.StateRebootRequired:
				s.finishManagedRebootVerification(r.Context(), op)
				s.runPatchQueue(r.Context())
				if updated, gerr := s.patchops.GetOperation(r.Context(), op.ID); gerr == nil {
					op = updated
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"operation_id": op.ID, "state": op.State, "duplicate": true})
		return
	}
	s.auditAs(r, "agent:"+ag.Host, "patch.result", op.ID,
		fmt.Sprintf("status=%s healthy=%t state=%s asset=%s", body.Result.Status, body.Result.Healthy, op.State, op.Asset))
	s.log.Info("managed patch result recorded", "operation", op.ID, "agent", ag.ID,
		"status", body.Result.Status, "healthy", body.Result.Healthy, "state", op.State)
	if body.Result.Status == "done" && body.Result.Healthy {
		if op.Kind == patchwire.KindRollback {
			// Queue an independent verification scan after the reversal unless a
			// reboot is required first (post-boot checkin binds that scan).
			if op.State != patchops.StateRebootRequired {
				if task, _, qerr := s.fleet.QueueScan(r.Context(), op.AgentID); qerr == nil {
					_ = s.patchops.MarkVerificationPending(r.Context(), op.ID, task.ID)
					s.presence.notify(op.AgentID, task)
				} else {
					s.log.Warn("queue verification scan after rollback failed", "operation", op.ID, "err", qerr)
				}
			}
		} else if op.State == patchops.StateRebootRequired {
			s.finishManagedRebootVerification(r.Context(), op)
		} else {
			s.finishManagedVerification(r.Context(), op)
		}
	}
	s.runPatchQueue(r.Context())
	s.scheduleUpdateRefreshForAgent(r.Context(), ag.ID, "install")
	updated, gerr := s.patchops.GetOperation(r.Context(), op.ID)
	if gerr == nil {
		op = updated
	}
	writeJSON(w, http.StatusOK, map[string]any{"operation_id": op.ID, "state": op.State})
}

// handleAgentBoot notices a changed boot marker on reconnect for attempts that
// required a reboot and binds a fresh post-boot verification scan.
func operationHasManifestPlan(planJSON string) bool {
	raw := strings.TrimSpace(planJSON)
	if raw == "" || raw == "{}" {
		return false
	}
	var meta struct {
		ID     string `json:"deployment_manifest_id"`
		Digest string `json:"deployment_manifest_digest"`
	}
	if json.Unmarshal([]byte(raw), &meta) != nil {
		return false
	}
	return strings.TrimSpace(meta.ID) != "" || strings.TrimSpace(meta.Digest) != ""
}

func (s *Server) handleAgentBoot(ctx context.Context, agentID, bootID string) {
	if s.patchops == nil || s.remediate == nil || s.fleet == nil {
		return
	}
	ops, err := s.patchops.OperationsAwaitingReboot(ctx, agentID, bootID)
	if err != nil {
		s.log.Warn("list reboot-required operations", "agent", agentID, "err", err)
		return
	}
	for _, op := range ops {
		task, _, qerr := s.fleet.QueueScan(ctx, agentID)
		if qerr != nil {
			s.log.Warn("queue post-boot verification scan", "operation", op.ID, "err", qerr)
			continue
		}
		if berr := s.remediate.BindVerificationTask(ctx, op.AttemptID, task.ID); berr != nil &&
			!(operationHasManifestPlan(op.PlanJSON) && errors.Is(berr, remediate.ErrNotFound)) &&
			!(op.Kind == patchwire.KindRollback && errors.Is(berr, remediate.ErrNotFound)) {
			s.log.Warn("bind post-boot verification task", "operation", op.ID, "err", berr)
			continue
		}
		if merr := s.patchops.MarkVerificationPending(ctx, op.ID, task.ID); merr != nil {
			s.log.Warn("mark post-boot verification pending", "operation", op.ID, "err", merr)
			continue
		}
		s.presence.notify(agentID, task)
		s.log.Info("post-boot verification queued", "operation", op.ID, "attempt", op.AttemptID, "task", task.ID, "boot_id", bootID)
	}
	if len(ops) > 0 {
		s.scheduleUpdateRefreshForAgent(ctx, agentID, "boot")
	}
}

// finishManagedRebootVerification records the applied remediation action for a
// restart-required attempt so pre-boot evidence cannot verify it; post-boot
// checkin binds a fresh scan and only changed-boot evidence may settle it.
func (s *Server) finishManagedRebootVerification(ctx context.Context, op patchops.Operation) {
	if op.ActionID == "" || len(op.ItemIDs) == 0 {
		if operationHasManifestPlan(op.PlanJSON) {
			// No remediation action exists for an update-centric target; keep the
			// reboot_required state visible until post-boot evidence/assessment.
			return
		}
		_ = s.patchops.MarkVerificationLinkFailed(ctx, op.ID, "operation has no remediation action items")
		return
	}
	if op.AttemptID != "" {
		if att, err := s.patchops.GetAttempt(ctx, op.AttemptID); err == nil && att.LegacyAmbiguous {
			_ = s.patchops.MarkVerificationLinkFailed(ctx, op.ID, "legacy ambiguous attempt association requires reconciliation")
			return
		}
	}
	req := remediate.ActionApply{
		ActionID: op.ActionID, AttemptID: op.AttemptID, ActionKey: op.ActionKey, Asset: op.Asset,
		Product: "", Kind: op.Kind, TargetVersion: op.TargetVersion, TargetBuild: op.TargetBuild,
		KB: op.KB, PackageName: op.PackageName, ActionLabel: op.ActionLabel,
		PlanJSON: op.PlanJSON, RestartRequired: op.RestartRequired,
		Notes: "managed execution: " + op.Note, Actor: "managed-execution", ItemIDs: op.ItemIDs,
		BootRequired: true,
	}
	if plan, err := parsePlanJSON(op.PlanJSON); err == nil {
		req.Product = plan.Product
	}
	if op.Result != nil {
		req.BootMarker = op.Result.BootID
		if !op.Result.StartedAt.IsZero() {
			started := op.Result.StartedAt
			req.InstallerStartedAt = &started
		}
		if !op.Result.CompletedAt.IsZero() {
			finished := op.Result.CompletedAt
			req.InstallerFinishedAt = &finished
		}
	}
	if _, _, err := s.remediate.ApplyAction(ctx, req); err != nil {
		_ = s.patchops.MarkVerificationLinkFailed(ctx, op.ID, "could not open post-boot verification: "+err.Error())
		s.log.Warn("managed patch applied but post-boot verification linkage failed", "operation", op.ID, "err", err)
		return
	}
	if _, err := s.patchops.SyncActionStates(ctx); err != nil {
		s.log.Warn("sync reboot-required operation state", "operation", op.ID, "err", err)
	}
}

// finishManagedVerification records the externally visible remediation action
// as applied (never resolved) and queues the post-install assessment.
func (s *Server) finishManagedVerification(ctx context.Context, op patchops.Operation) {
	if op.ActionID == "" || len(op.ItemIDs) == 0 {
		if !operationHasManifestPlan(op.PlanJSON) {
			_ = s.patchops.MarkVerificationLinkFailed(ctx, op.ID, "operation has no remediation action items")
			return
		}
		// Update-centric manifest operations have no CVE finding/action row; still
		// queue their independent verification assessment and keep the operation
		// in verification_pending rather than falsely failing it.
		task, _, err := s.fleet.QueueScan(ctx, op.AgentID)
		if err != nil {
			_ = s.patchops.MarkVerificationLinkFailed(ctx, op.ID, "could not queue verification scan: "+err.Error())
			return
		}
		if err := s.patchops.MarkVerificationPending(ctx, op.ID, task.ID); err != nil {
			s.log.Warn("mark update-centric verification pending", "operation", op.ID, "err", err)
			return
		}
		s.presence.notify(op.AgentID, task)
		return
	}
	if op.AttemptID != "" {
		if att, err := s.patchops.GetAttempt(ctx, op.AttemptID); err == nil && att.LegacyAmbiguous {
			_ = s.patchops.MarkVerificationLinkFailed(ctx, op.ID, "legacy ambiguous attempt association requires reconciliation")
			return
		}
	}
	task, _, err := s.fleet.QueueScan(ctx, op.AgentID)
	if err != nil {
		_ = s.patchops.MarkVerificationLinkFailed(ctx, op.ID, "could not queue verification scan: "+err.Error())
		return
	}
	req := remediate.ActionApply{
		ActionID: op.ActionID, AttemptID: op.AttemptID, ActionKey: op.ActionKey, Asset: op.Asset,
		Product: "", Kind: op.Kind, TargetVersion: op.TargetVersion, TargetBuild: op.TargetBuild,
		KB: op.KB, PackageName: op.PackageName, ActionLabel: op.ActionLabel,
		PlanJSON: op.PlanJSON, RestartRequired: op.RestartRequired,
		Notes: "managed execution: " + op.Note, Actor: "managed-execution", ItemIDs: op.ItemIDs,
		VerificationTaskID: task.ID,
	}
	if plan, err := parsePlanJSON(op.PlanJSON); err == nil {
		req.Product = plan.Product
	}
	if op.Result != nil {
		if !op.Result.StartedAt.IsZero() {
			started := op.Result.StartedAt
			req.InstallerStartedAt = &started
		}
		if !op.Result.CompletedAt.IsZero() {
			finished := op.Result.CompletedAt
			req.InstallerFinishedAt = &finished
		}
	}
	if _, _, err := s.remediate.ApplyAction(ctx, req); err != nil {
		_, _ = s.fleet.CancelTaskID(ctx, op.AgentID, task.ID)
		_ = s.patchops.MarkVerificationLinkFailed(ctx, op.ID, err.Error())
		s.log.Warn("managed patch applied but verification linkage failed", "operation", op.ID, "err", err)
		return
	}
	if err := s.patchops.MarkVerificationPending(ctx, op.ID, task.ID); err != nil {
		s.log.Warn("mark managed operation verification pending", "operation", op.ID, "err", err)
	}
	s.presence.notify(op.AgentID, task)
	if _, err := s.patchops.SyncActionStates(ctx); err != nil {
		s.log.Warn("sync managed operation state", "operation", op.ID, "err", err)
	}
}

// verifyManifestOperationsFromReport settles update-centric manifest-bound
// operations when the independent post-change assessment task proves the target
// is installed (and, where a restart is required, proves a changed boot).
func (s *Server) verifyManifestOperationsFromReport(ctx context.Context, rep model.Report) {
	if s.patchops == nil || s.remediate == nil {
		return
	}
	taskID := strings.TrimSpace(rep.Metadata.TaskID)
	if taskID == "" || rep.Metadata.TaskAttempt <= 0 {
		return
	}
	ops, err := s.patchops.ManifestOperationsPendingVerification(ctx, taskID)
	if err != nil {
		return
	}
	host := strings.TrimSpace(rep.Metadata.Host)
	if len(ops) == 0 && host != "" {
		// A fresh complete post-change assessment may arrive after a lost or
		// superseded verification task; it can still settle the pending
		// operation when it was collected after the installer completed.
		if fallback, ferr := s.patchops.ManifestOperationsPendingVerificationForAsset(ctx, host); ferr == nil {
			reportStart := time.Time{}
			if rep.Metadata.StartedAt != (time.Time{}) {
				reportStart = rep.Metadata.StartedAt.UTC()
			} else if rep.Metadata.FinishedAt != nil {
				reportStart = rep.Metadata.FinishedAt.UTC()
			}
			for _, op := range fallback {
				if op.Result == nil || op.Result.CompletedAt.IsZero() || reportStart.IsZero() || reportStart.Before(op.Result.CompletedAt.Add(-5*time.Second)) {
					continue
				}
				ops = append(ops, op)
			}
		}
	}
	for _, op := range ops {
		if host == "" || !strings.EqualFold(host, op.Asset) {
			continue
		}
		// Only the exact verification task or a report collected after installer
		// completion may settle the operation.
		if op.ScanTaskID != taskID && (op.Result == nil || op.Result.CompletedAt.IsZero() ||
			rep.Metadata.StartedAt.IsZero() || rep.Metadata.StartedAt.Before(op.Result.CompletedAt.Add(-5*time.Second))) {
			continue
		}
		bootID := strings.TrimSpace(rep.Metadata.BootID)
		if op.RestartRequired || op.State == patchops.StateRebootRequired {
			beforeBoot := ""
			if op.Result != nil {
				beforeBoot = strings.TrimSpace(op.Result.BootID)
			}
			if beforeBoot == "" {
				if att, aerr := s.patchops.GetAttempt(ctx, op.AttemptID); aerr == nil {
					beforeBoot = strings.TrimSpace(att.BootMarker)
				}
			}
			if bootID == "" || beforeBoot == "" || strings.EqualFold(bootID, beforeBoot) {
				continue
			}
		}
		verified, scope, reason := manifestTargetVerifiedInReport(op, rep)
		if !verified {
			continue
		}
		now := s.opts.Now().UTC()
		finished := now
		if rep.Metadata.FinishedAt != nil && !rep.Metadata.FinishedAt.IsZero() {
			finished = rep.Metadata.FinishedAt.UTC()
		}
		receipt := remediate.VerificationReceipt{
			ActionID: op.ActionID, AttemptID: op.AttemptID,
			VerificationTaskID: taskID, VerificationTaskAttempt: rep.Metadata.TaskAttempt,
			VerificationSequence: rep.Metadata.Sequence, BootID: bootID,
			Asset: op.Asset, Product: endpointFirstNonEmpty(op.PackageName, op.KB, op.ActionLabel),
			ActionLabel: op.ActionLabel, Outcome: remediate.OutcomeVerified, Reason: reason,
			EvidenceScope: scope, VerificationReportID: rep.ReportID,
			VerificationReportEnded: finished.Format(time.RFC3339), VerifiedAt: now,
			Source: "report", Actor: "managed-verification",
		}
		if err := s.remediate.RecordManifestReceipt(ctx, receipt); err != nil {
			s.log.Warn("record manifest verification receipt", "operation", op.ID, "err", err)
			continue
		}
		if err := s.patchops.MarkManifestVerified(ctx, op.ID, rep.ReportID); err != nil {
			s.log.Warn("mark manifest operation verified", "operation", op.ID, "err", err)
			continue
		}
		s.log.Info("manifest operation verified", "operation", op.ID, "report", rep.ReportID)
	}
}

func manifestTargetVerifiedInReport(op patchops.Operation, rep model.Report) (bool, string, string) {
	switch op.Manager {
	case "apt", "dnf":
		target := strings.TrimSpace(op.TargetVersion)
		if target == "" {
			return false, "", ""
		}
		for _, pkg := range rep.Inventory.Packages {
			if !strings.EqualFold(strings.TrimSpace(pkg.Name), strings.TrimSpace(op.PackageName)) {
				continue
			}
			if strings.TrimSpace(pkg.Version) == target {
				return true, "packages", fmt.Sprintf("Independent post-change assessment %s reports %s installed at %s.", rep.ReportID, op.PackageName, target)
			}
		}
	case winapps.EdgeManager:
		target := strings.TrimSpace(op.TargetVersion)
		if installed, ok := winapps.InstalledEdgeFromPackages(rep.Inventory.Packages); ok &&
			strings.EqualFold(strings.TrimSpace(installed.Version), target) {
			return true, string(model.EvidenceScopeApplications), fmt.Sprintf("Independent post-change assessment %s reports Microsoft Edge installed at %s.", rep.ReportID, installed.Version)
		}
		for _, snap := range rep.UpdateObservations {
			if !strings.EqualFold(snap.Provider, winapps.ProviderWindowsApp) || !strings.EqualFold(snap.Source, winapps.EdgeSource) {
				continue
			}
			if snap.Status != model.UpdateSourceFreshComplete || len(snap.Candidates) != 0 {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(snap.InstalledVersion), target) {
				return true, string(model.EvidenceScopeApplications), fmt.Sprintf("Independent post-change assessment %s reports Microsoft Edge installed at %s.", rep.ReportID, snap.InstalledVersion)
			}
		}
		return false, "", ""
	case "windows_update", "wusa":
		if rep.Inventory.Windows == nil {
			return false, "", ""
		}
		targetBuild := strings.TrimSpace(op.TargetBuild)
		win := rep.Inventory.Windows
		buildMatches := targetBuild != "" && (strings.EqualFold(strings.TrimSpace(win.Build), targetBuild) ||
			strings.EqualFold(strings.TrimSpace(win.Build), strings.TrimPrefix(targetBuild, "10.0.")) ||
			strings.EqualFold(strings.TrimSpace(win.Build), "10.0."+targetBuild))
		kbInstalled := false
		if op.KB != "" {
			for _, kb := range win.InstalledUpdates {
				if strings.EqualFold(strings.TrimSpace(kb), strings.TrimSpace(op.KB)) {
					kbInstalled = true
					break
				}
			}
		}
		if buildMatches || (op.KB != "" && kbInstalled) {
			return true, "windows_build", fmt.Sprintf("Independent post-change assessment %s reports Windows build %s and KB state for %s.", rep.ReportID, win.Build, op.KB)
		}
		if op.KB != "" && windowsHistoryShowsInstall(win, op.KB, op) {
			return true, "windows_update_history", fmt.Sprintf("Independent post-change assessment %s reports a successful Windows Update install for %s.", rep.ReportID, op.KB)
		}
	}
	return false, "", ""
}

// windowsHistoryShowsInstall verifies a KB whose latest successful Windows
// Update history event is an install that occurred around this operation.
// Definition updates (for example Defender KB2267602) are not listed by
// Get-HotFix and do not change the OS build, so WUA history plus WUA's own
// installed-update search are the authoritative native evidence.
func windowsHistoryShowsInstall(win *model.WindowsState, kb string, op patchops.Operation) bool {
	if win == nil || len(win.UpdateHistory) == 0 {
		return false
	}
	kb = strings.ToUpper(strings.TrimSpace(kb))
	type historyEvent struct {
		date time.Time
		op   string
	}
	var events []historyEvent
	for _, h := range win.UpdateHistory {
		operation := strings.ToLower(strings.TrimSpace(h.Operation))
		result := strings.ToLower(strings.TrimSpace(h.Result))
		if (operation != "install" && operation != "uninstall") ||
			(result != "succeeded" && result != "succeeded_with_errors") {
			continue
		}
		matched := false
		for _, entryKB := range h.KBs {
			if strings.EqualFold(strings.TrimSpace(entryKB), kb) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(h.Date))
		if err != nil {
			continue
		}
		events = append(events, historyEvent{date: at.UTC(), op: operation})
	}
	if len(events) == 0 {
		return false
	}
	sort.SliceStable(events, func(i, j int) bool { return events[i].date.Before(events[j].date) })
	latest := events[len(events)-1]
	if latest.op != "install" {
		return false
	}
	if op.Result != nil && !op.Result.CompletedAt.IsZero() {
		cutoff := op.Result.CompletedAt.UTC().Add(-10 * time.Minute)
		if latest.date.Before(cutoff) {
			return false
		}
	}
	return true
}

// verifyRollbacksFromReport settles rollback operations whose dedicated
// post-reversal verification scan produced a complete, target-matching report.
// The original operation and attempt are never modified.
func (s *Server) verifyRollbacksFromReport(ctx context.Context, rep model.Report) {
	if s.patchops == nil || s.remediate == nil {
		return
	}
	taskID := strings.TrimSpace(rep.Metadata.TaskID)
	if taskID == "" {
		return
	}
	ops, err := s.patchops.RollbacksPendingVerification(ctx, taskID)
	if err != nil || len(ops) == 0 {
		return
	}
	for _, op := range ops {
		att, aerr := s.patchops.GetAttempt(ctx, op.AttemptID)
		if aerr != nil {
			continue
		}
		if att.BootRequired {
			bootID := strings.TrimSpace(rep.Metadata.BootID)
			if bootID == "" || strings.TrimSpace(att.BootMarker) == "" || strings.EqualFold(bootID, att.BootMarker) {
				continue
			}
		}
		scope, ok := rollbackReportScope(op, rep)
		if !ok || !rollbackInventoryMatches(op, rep) {
			continue
		}
		if err := s.remediate.RecordRollbackReceipt(ctx, op.ID, op.AttemptID, op.Asset, op.TargetVersion, op.KB, op.ActionLabel,
			rep.ReportID, rep.Metadata.TaskID, rep.Metadata.TaskAttempt, rep.Metadata.Sequence, rep.Metadata.BootID, scope); err != nil {
			s.log.Warn("record rollback verification receipt", "operation", op.ID, "err", err)
			continue
		}
		if err := s.patchops.MarkRollbackVerified(ctx, op.ID, rep.ReportID); err != nil {
			s.log.Warn("mark rollback verified", "operation", op.ID, "err", err)
			continue
		}
		s.log.Info("rollback verified", "operation", op.ID, "original", op.OriginalOperationID, "report", rep.ReportID)
	}
}

func rollbackReportScope(op patchops.Operation, rep model.Report) (string, bool) {
	if rep.Metadata.TaskAttempt <= 0 {
		return "", false
	}
	var scopes []model.EvidenceScope
	switch op.Manager {
	case "apt", "dnf":
		scopes = []model.EvidenceScope{model.EvidenceScopePackages}
	case "windows_update", "wusa":
		scopes = []model.EvidenceScope{model.EvidenceScopeWindowsBuild, model.EvidenceScopeWindowsUpdates, model.EvidenceScopePackages}
	default:
		return "", false
	}
	for _, scope := range scopes {
		if ok, _ := rep.Metadata.ScopeVerdict(scope); ok {
			return string(scope), true
		}
	}
	return "", false
}

func rollbackInventoryMatches(op patchops.Operation, rep model.Report) bool {
	if op.Manager == "apt" || op.Manager == "dnf" {
		if len(rep.Inventory.Packages) == 0 {
			return true
		}
		for _, pkg := range rep.Inventory.Packages {
			if strings.EqualFold(strings.TrimSpace(pkg.Name), strings.TrimSpace(op.PackageName)) {
				return strings.EqualFold(strings.TrimSpace(pkg.Version), strings.TrimSpace(op.TargetVersion))
			}
		}
		return false
	}
	if w := rep.Inventory.Windows; w != nil {
		if op.TargetBuild != "" && strings.EqualFold(strings.TrimSpace(w.Build), strings.TrimSpace(op.TargetBuild)) {
			return true
		}
		kb := strings.ToUpper(strings.TrimSpace(op.KB))
		for _, u := range w.InstalledUpdates {
			if strings.ToUpper(strings.TrimSpace(u)) == kb {
				return false
			}
		}
		for _, u := range w.InstalledUpdateDetails {
			if strings.ToUpper(strings.TrimSpace(u.KB)) == kb {
				return false
			}
		}
		return true
	}
	return true
}

func parsePlanJSON(raw string) (patchplan.Plan, error) {
	var p patchplan.Plan
	err := json.Unmarshal([]byte(raw), &p)
	return p, err
}
