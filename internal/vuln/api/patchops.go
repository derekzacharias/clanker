package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/patchplan"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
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

func (s *Server) handlePatchStatus(w http.ResponseWriter, r *http.Request) {
	enabled, reason := s.managedPatchEnabled()
	participating := 0
	if s.fleet != nil {
		if agents, err := s.fleet.List(r.Context()); err == nil {
			for _, a := range agents {
				if !a.Revoked && a.ManagedPatching {
					participating++
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": enabled, "reason": reason,
		"max_concurrency":         s.opts.PatchMaxConcurrency,
		"participating_endpoints": participating,
		"supported_kinds": []string{
			patchwire.KindPackageUpgrade + " (Debian/Ubuntu apt, Rocky/RHEL dnf)",
			patchwire.KindWindowsCumulative,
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
	items, err := s.remediate.ItemsForActionID(r.Context(), actionID, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "patch_request_error", err.Error())
		return
	}
	if len(items) == 0 {
		writeError(w, http.StatusNotFound, "not_found", "no open findings match this corrective action")
		return
	}
	states := s.analystStates(r.Context())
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
			writeError(w, http.StatusConflict, "action_cross_asset", "this action spans more than one asset")
			return
		}
		if it.ActionKey != "" && actionKey != "" && it.ActionKey != actionKey {
			writeError(w, http.StatusConflict, "action_mismatch", "the findings do not share one corrective action")
			return
		}
		actionable = append(actionable, it)
		itemIDs = append(itemIDs, it.ID)
	}
	if len(actionable) == 0 {
		writeError(w, http.StatusConflict, "no_actionable_findings", "no actionable findings remain for this action")
		return
	}
	in := s.fixPlanInputFromItems(actionable)
	plan := patchplan.Build(in)
	if plan.Readiness != patchplan.ReadinessReady || (plan.Status != patchplan.StatusVerified && plan.Status != patchplan.StatusReview) {
		writeError(w, http.StatusConflict, "action_not_ready", "managed execution requires a ready, deterministic plan: "+plan.Reason)
		return
	}
	var platform, kind, manager string
	switch plan.Kind {
	case patchplan.KindDebian:
		platform, kind, manager = "debian", patchwire.KindPackageUpgrade, "apt"
	case patchplan.KindRPM:
		platform, kind, manager = "rhel", patchwire.KindPackageUpgrade, "dnf"
	case patchplan.KindWindowsCumulative:
		platform, kind, manager = "windows", patchwire.KindWindowsCumulative, "windows_update"
	default:
		writeError(w, http.StatusConflict, "managed_unsupported",
			"managed execution initially supports Debian/Ubuntu, Rocky/RHEL and Windows cumulative updates; use the manual guidance for this action")
		return
	}
	if kind == patchwire.KindWindowsCumulative && strings.TrimSpace(plan.KB) == "" {
		writeError(w, http.StatusConflict, "managed_unsupported", "the Windows action has no validated KB identifier")
		return
	}
	if kind == patchwire.KindPackageUpgrade && (strings.TrimSpace(plan.PackageName) == "" || strings.TrimSpace(plan.Target) == "") {
		writeError(w, http.StatusConflict, "managed_unsupported", "the action has no validated package name and target version")
		return
	}
	ag, ok := s.agentForAsset(r.Context(), plan.Asset)
	if !ok {
		writeError(w, http.StatusConflict, "agent_required", "no active endpoint agent is enrolled for "+plan.Asset)
		return
	}
	if !ag.ManagedPatching {
		writeError(w, http.StatusConflict, "endpoint_not_opted_in",
			"endpoint "+plan.Asset+" has not explicitly enabled managed patching; run `clanker-guard-agent managed-patching enable` on that endpoint and restart its watcher/service")
		return
	}
	op, err := s.patchops.RequestOperation(r.Context(), patchops.OperationRequest{
		ActionID: actionID, ActionKey: actionKey, ActionLabel: plan.Title, Asset: plan.Asset,
		AgentID: ag.ID, Platform: platform, Kind: kind, Manager: manager,
		PackageName: plan.PackageName, InstalledVersion: plan.Installed,
		TargetVersion: plan.Target, TargetBuild: plan.TargetBuild, KB: plan.KB,
		RestartRequired: plan.Restart.Required, PlanJSON: remediate.EncodePlanJSON(plan),
		ItemIDs: itemIDs, RequestedBy: s.actorName(r),
	})
	if err != nil {
		patchError(w, err)
		return
	}
	s.audit(r, "patch.request", op.ID, fmt.Sprintf("asset=%s action=%s findings=%d", op.Asset, op.ActionLabel, len(itemIDs)))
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

func (s *Server) handlePatchListOperations(w http.ResponseWriter, r *http.Request) {
	ops, err := s.patchops.ListOperations(r.Context(), strings.TrimSpace(r.URL.Query().Get("asset")), 200)
	if err != nil {
		patchError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": ops, "total": len(ops)})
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
	cs, err := s.patchops.ListCampaigns(r.Context(), 100)
	if err != nil {
		patchError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": cs, "total": len(cs)})
}

func (s *Server) handlePatchGetCampaign(w http.ResponseWriter, r *http.Request) {
	c, err := s.patchops.GetCampaign(r.Context(), r.PathValue("id"))
	if err != nil {
		patchError(w, err)
		return
	}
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
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	op, err := s.patchops.RetryOperation(r.Context(), r.PathValue("id"), patchops.Approval{
		WindowStart: body.WindowStart, WindowEnd: body.WindowEnd,
		ScheduledFor: body.ScheduledFor, RebootPolicy: body.RebootPolicy,
		Actor: s.actorName(r),
	})
	if err != nil {
		patchError(w, err)
		return
	}
	s.audit(r, "patch.retry", op.ID, "asset="+op.Asset)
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
	op, err := s.patchops.RollbackOperation(r.Context(), r.PathValue("id"), s.actorName(r))
	if err != nil {
		patchError(w, err)
		return
	}
	s.audit(r, "patch.rollback_request", op.ID, "original="+op.OriginalOperationID+" asset="+op.Asset)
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
		if op.State == patchops.StateApplied && op.Kind != patchwire.KindRollback &&
			body.Result.Status == "done" && body.Result.Healthy {
			s.finishManagedVerification(r.Context(), op)
			s.runPatchQueue(r.Context())
			if updated, gerr := s.patchops.GetOperation(r.Context(), op.ID); gerr == nil {
				op = updated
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
			// Automatic verification scan after rollback; no new remediation action
			// is opened, so the earlier pending action can re-evaluate honestly.
			if task, _, qerr := s.fleet.QueueScan(r.Context(), op.AgentID); qerr == nil {
				_ = s.patchops.MarkVerificationPending(r.Context(), op.ID, task.ID)
				s.presence.notify(op.AgentID, task)
			} else {
				s.log.Warn("queue verification scan after rollback failed", "operation", op.ID, "err", qerr)
			}
		} else {
			s.finishManagedVerification(r.Context(), op)
		}
	}
	s.runPatchQueue(r.Context())
	updated, gerr := s.patchops.GetOperation(r.Context(), op.ID)
	if gerr == nil {
		op = updated
	}
	writeJSON(w, http.StatusOK, map[string]any{"operation_id": op.ID, "state": op.State})
}

// finishManagedVerification records the externally visible remediation action
// as applied (never resolved) and queues the post-install assessment.
func (s *Server) finishManagedVerification(ctx context.Context, op patchops.Operation) {
	if op.ActionID == "" || len(op.ItemIDs) == 0 {
		_ = s.patchops.MarkVerificationLinkFailed(ctx, op.ID, "operation has no remediation action items")
		return
	}
	req := remediate.ActionApply{
		ActionID: op.ActionID, ActionKey: op.ActionKey, Asset: op.Asset,
		Product: "", Kind: op.Kind, TargetVersion: op.TargetVersion, TargetBuild: op.TargetBuild,
		KB: op.KB, PackageName: op.PackageName, ActionLabel: op.ActionLabel,
		PlanJSON: op.PlanJSON, RestartRequired: op.RestartRequired,
		Notes: "managed execution: " + op.Note, Actor: "managed-execution", ItemIDs: op.ItemIDs,
	}
	if plan, err := parsePlanJSON(op.PlanJSON); err == nil {
		req.Product = plan.Product
	}
	if _, _, err := s.remediate.ApplyAction(ctx, req); err != nil {
		_ = s.patchops.MarkVerificationLinkFailed(ctx, op.ID, err.Error())
		s.log.Warn("managed patch applied but verification linkage failed", "operation", op.ID, "err", err)
		return
	}
	task, _, err := s.fleet.QueueScan(ctx, op.AgentID)
	if err != nil {
		_ = s.patchops.MarkVerificationLinkFailed(ctx, op.ID, "could not queue verification scan: "+err.Error())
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

func parsePlanJSON(raw string) (patchplan.Plan, error) {
	var p patchplan.Plan
	err := json.Unmarshal([]byte(raw), &p)
	return p, err
}
