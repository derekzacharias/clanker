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
	"sync"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/improve"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchplan"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
	"github.com/bgdnvk/clanker/internal/vuln/version"
)

// Fix & Verify: scan → prioritize → review fix → apply → verify → proof.
//
// A Fix Plan row is one compatible corrective action on one asset. Recording an
// action as applied only opens a verification expectation; findings are resolved
// solely by a later qualifying assessment, and every outcome (verified, still
// present, inconclusive) gets an immutable receipt.

type fixPlanEntry struct {
	key   string
	input patchplan.Input
	plan  patchplan.Plan
}

type fixPlanRow struct {
	patchplan.Plan
	AgentID                 string                     `json:"agent_id,omitempty"`
	AgentOnline             bool                       `json:"agent_online"`
	CanRescan               bool                       `json:"can_rescan"`
	ManagedSupported        bool                       `json:"managed_supported"`
	AgentManagedPatching    bool                       `json:"agent_managed_patching"`
	AgentPatchReady         bool                       `json:"agent_patch_ready"`
	AgentPatchBlockedReason string                     `json:"agent_patch_blocked_reason,omitempty"`
	AgentPatchCapability    *patchwire.PatchCapability `json:"agent_patch_capability,omitempty"`
}

type fixPlanCache struct {
	mu      sync.Mutex
	version string
	entries []*fixPlanEntry
}

func (s *Server) fixPlanCacheVersion(ctx context.Context) string {
	var rev int64
	_ = s.store.ReadDB().QueryRowContext(ctx, `SELECT v FROM fix_plan_meta WHERE k = 'version'`).Scan(&rev)
	hash, _ := s.readModelMeta(ctx, "analyst_overlay_hash")
	return fmt.Sprintf("%d:%s", rev, hash)
}

func severityRankFix(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

// buildFixPlanGroups streams open work rows, folds them into compatible
// corrective actions and computes compact deterministic summaries. Full plans
// (commands, evidence, references) are built only for the page actually being
// returned, keeping the 10,000-endpoint/100,000-finding path bounded.
func (s *Server) buildFixPlanGroups(ctx context.Context, asset, severity, query string) ([]*fixPlanEntry, error) {
	if err := s.ensureReadModel(ctx); err != nil {
		return nil, err
	}
	version := s.fixPlanCacheVersion(ctx)
	s.fixPlanCache.mu.Lock()
	if s.fixPlanCache.version == version && s.fixPlanCache.entries != nil {
		entries := s.fixPlanCache.entries
		s.fixPlanCache.mu.Unlock()
		asset, severity, query = strings.TrimSpace(asset), strings.TrimSpace(severity), strings.TrimSpace(query)
		if asset == "" && severity == "" && query == "" {
			return entries, nil
		}
		return filterFixPlanEntries(entries, asset, severity, query), nil
	}
	entries, err := s.buildFixPlanGroupsUncached(ctx)
	if err != nil {
		s.fixPlanCache.mu.Unlock()
		return nil, err
	}
	s.fixPlanCache.version = version
	s.fixPlanCache.entries = entries
	s.fixPlanCache.mu.Unlock()
	asset, severity, query = strings.TrimSpace(asset), strings.TrimSpace(severity), strings.TrimSpace(query)
	if asset == "" && severity == "" && query == "" {
		return entries, nil
	}
	return filterFixPlanEntries(entries, asset, severity, query), nil
}

// filterFixPlanEntries recomputes filtered action summaries from the cached
// unfiltered groups, mirroring the SQL item-level filters used on first load.
func filterFixPlanEntries(entries []*fixPlanEntry, asset, severity, query string) []*fixPlanEntry {
	sevLower := strings.ToLower(severity)
	qLower := strings.ToLower(query)
	out := make([]*fixPlanEntry, 0)
	for _, entry := range entries {
		if asset != "" && !strings.EqualFold(entry.input.Asset, asset) {
			continue
		}
		if sevLower == "" && qLower == "" {
			out = append(out, entry)
			continue
		}
		filtered := make([]patchplan.FindingInput, 0, len(entry.input.Findings))
		for _, f := range entry.input.Findings {
			if sevLower != "" && strings.ToLower(f.Severity) != sevLower {
				continue
			}
			if qLower != "" {
				hay := strings.ToLower(strings.Join([]string{entry.input.Asset, entry.input.Product, f.VulnerabilityID, f.FixedVersion, f.Ecosystem}, " "))
				if !strings.Contains(hay, qLower) {
					continue
				}
			}
			filtered = append(filtered, f)
		}
		if len(filtered) == 0 {
			continue
		}
		clone := *entry
		clone.input = entry.input
		clone.input.Findings = filtered
		clone.plan = patchplan.Summarize(clone.input)
		out = append(out, &clone)
	}
	sortFixPlans(out)
	return out
}

func (s *Server) buildFixPlanGroupsUncached(ctx context.Context) ([]*fixPlanEntry, error) {
	states := s.analystStates(ctx)
	groups := map[string]*fixPlanEntry{}
	order := []string{}
	err := s.remediate.StreamFixPlanItems(ctx, "", "", "", func(item remediate.PlanItem) error {
		effective := item.Applicability
		if st, ok := states[item.FindingKey]; ok && strings.TrimSpace(st.Applicability) != "" {
			effective = st.Applicability
		}
		effective = model.EffectiveApplicability(item.Applicability, effective)
		if model.IsNotAffectedApplicability(effective) {
			return nil
		}
		key := item.ActionKey
		if key == "" {
			key = patchplan.ActionKey(item.Asset, item.Category, item.Product, item.Ecosystem,
				strings.TrimSpace(item.FixedVersion) != "", effective)
		}
		entry, ok := groups[key]
		if !ok {
			entry = &fixPlanEntry{key: key}
			entry.input.Asset = item.Asset
			entry.input.Product = item.Product
			entry.input.InstalledVersion = item.InstalledVersion
			entry.input.Ecosystem = item.Ecosystem
			entry.input.Category = item.Category
			entry.input.Source = item.Source
			entry.input.EvidenceScope = item.EvidenceScope
			entry.input.RequiredBuild = item.RequiredBuild
			entry.input.PackageRef = item.PackageRef
			entry.input.Applicability = effective
			entry.input.Confidence = item.Confidence
			entry.input.ActionKey = key
			groups[key] = entry
			order = append(order, key)
		}
		// Keep the newest installed version for version-order checks.
		if item.InstalledVersion != "" && entry.input.InstalledVersion != "" {
			if cmp, verr := version.Compare(item.Ecosystem, item.InstalledVersion, entry.input.InstalledVersion); verr == nil && cmp > 0 {
				entry.input.InstalledVersion = item.InstalledVersion
			}
		} else if entry.input.InstalledVersion == "" {
			entry.input.InstalledVersion = item.InstalledVersion
		}
		if entry.input.RequiredBuild == "" {
			entry.input.RequiredBuild = item.RequiredBuild
		}
		if entry.input.PackageRef == "" {
			entry.input.PackageRef = item.PackageRef
		}
		entry.input.Findings = append(entry.input.Findings, patchplan.FindingInput{
			ID: item.ID, VulnerabilityID: item.VulnerabilityID, Severity: item.Severity,
			InstalledVersion: item.InstalledVersion, FixedVersion: item.FixedVersion,
			Applicability: effective, Confidence: item.Confidence,
			RequiredBuild: item.RequiredBuild, PackageRef: item.PackageRef,
			Ecosystem: item.Ecosystem, Product: item.Product,
			EvidenceScope: item.EvidenceScope, KEV: item.KEV,
			Supersedes: append([]string(nil), item.Supersedes...),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]*fixPlanEntry, 0, len(groups))
	for _, key := range order {
		entry := groups[key]
		entry.plan = patchplan.Summarize(entry.input)
		out = append(out, entry)
	}
	sortFixPlans(out)
	return out, nil
}

func sortFixPlans(entries []*fixPlanEntry) {
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i].plan, entries[j].plan
		if a.Impact.KEV != b.Impact.KEV {
			return a.Impact.KEV > b.Impact.KEV
		}
		ra, rb := severityRankFix(planWorstSeverity(a)), severityRankFix(planWorstSeverity(b))
		if ra != rb {
			return ra > rb
		}
		if a.Impact.Findings != b.Impact.Findings {
			return a.Impact.Findings > b.Impact.Findings
		}
		if a.Asset != b.Asset {
			return a.Asset < b.Asset
		}
		return a.Product < b.Product
	})
}

// Impact.Severity is a small helper used for deterministic ordering.
func planWorstSeverity(plan patchplan.Plan) string {
	switch {
	case plan.Impact.Critical > 0:
		return "critical"
	case plan.Impact.High > 0:
		return "high"
	case plan.Impact.Medium > 0:
		return "medium"
	case plan.Impact.Low > 0:
		return "low"
	}
	return "unknown"
}

func ownershipAccess(own remediate.Ownership) patchplan.Access {
	return patchplan.Access{
		SSHUser: own.SSHUser, SSHHost: own.SSHHost, SSHJump: own.SSHJump,
		SSHPort: own.SSHPort, Runbook: own.RunbookURL, Mechanism: own.Mechanism,
	}
}

// handleFixVerifyPlan serves the paginated Fix Plan.
func (s *Server) handleFixVerifyPlan(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	assetFilter := strings.TrimSpace(q.Get("asset"))
	severityFilter := strings.TrimSpace(q.Get("severity"))
	queryFilter := strings.TrimSpace(q.Get("q"))
	entries, err := s.buildFixPlanGroups(r.Context(), assetFilter, severityFilter, queryFilter)
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	readiness := strings.TrimSpace(q.Get("readiness"))
	if readiness == "" {
		readiness = strings.TrimSpace(q.Get("card"))
	}
	if readiness != "" {
		keep := entries[:0]
		for _, e := range entries {
			if string(e.plan.Readiness) == readiness {
				keep = append(keep, e)
			}
		}
		entries = keep
	}
	page := 1
	if n, err := strconv.Atoi(q.Get("page")); err == nil && n > 0 {
		page = n
	}
	pageSize := 25
	if n, err := strconv.Atoi(q.Get("page_size")); err == nil && n > 0 && n <= 100 {
		pageSize = n
	}
	total := len(entries)
	pages := (total + pageSize - 1) / pageSize
	if pages == 0 {
		pages = 1
	}
	if page > pages {
		page = pages
	}
	start := (page - 1) * pageSize
	end := start + pageSize
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}
	// Active agents by host for direct rescans.
	agentByHost := map[string]fleet.Agent{}
	if s.fleet != nil {
		if agents, aerr := s.fleet.List(r.Context()); aerr == nil {
			for _, a := range agents {
				if !a.Revoked {
					agentByHost[strings.ToLower(a.Host)] = a
				}
			}
		}
	}
	now := s.opts.Now()
	states := s.analystStates(r.Context())
	rows := make([]fixPlanRow, 0, end-start)
	for _, entry := range entries[start:end] {
		items, ierr := s.remediate.ItemsForActionID(r.Context(), entry.plan.ActionID, false)
		if ierr != nil {
			s.writeDatasetError(w, ierr)
			return
		}
		filtered := make([]remediate.Item, 0, len(items))
		qLower := strings.ToLower(queryFilter)
		sevLower := strings.ToLower(severityFilter)
		for _, it := range items {
			effective := effectiveApplicabilityForItem(it, states)
			if model.IsNotAffectedApplicability(effective) {
				continue
			}
			if sevLower != "" && strings.ToLower(it.Severity) != sevLower {
				continue
			}
			if assetFilter != "" && !strings.EqualFold(it.Asset, assetFilter) {
				continue
			}
			if qLower != "" {
				hay := strings.ToLower(strings.Join([]string{it.Asset, it.Product, it.VulnerabilityID, it.FixedVersion, it.Ecosystem}, " "))
				if !strings.Contains(hay, qLower) {
					continue
				}
			}
			filtered = append(filtered, it)
		}
		if len(filtered) == 0 {
			continue
		}
		in := s.fixPlanInputFromItems(filtered)
		in.ActionKey = entry.input.ActionKey
		if own, oerr := s.remediate.Ownership(entry.input.Asset); oerr == nil {
			in.Access = ownershipAccess(own)
		}
		plan := patchplan.Build(in)
		row := fixPlanRow{Plan: plan}
		row.ManagedSupported = managedPlanSupported(plan)
		if ag, ok := agentByHost[strings.ToLower(entry.input.Asset)]; ok {
			row.AgentID = ag.ID
			row.AgentOnline = ag.Online(now)
			row.CanRescan = true
			ready, reason := agentPatchReadiness(ag)
			row.AgentManagedPatching = ready
			row.AgentPatchReady = ready
			row.AgentPatchBlockedReason = reason
			row.AgentPatchCapability = ag.PatchCapability
		}
		rows = append(rows, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": rows, "total": total, "page": page, "page_size": pageSize,
		"pages": pages, "generated": now.Format(time.RFC3339),
	})
}

// handleFixVerifySummary serves the five interactive summary cards and counts.
func (s *Server) handleFixVerifySummary(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	entries, err := s.buildFixPlanGroups(ctx, "", "", "")
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	now := s.opts.Now()
	totals, err := s.remediate.FixVerifyTotals(ctx, now, 30)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "fix_verify_summary_error", err.Error())
		return
	}
	readyFindings, readyActions := 0, 0
	needsFindings, needsActions := 0, 0
	for _, e := range entries {
		switch e.plan.Readiness {
		case patchplan.ReadinessReady:
			readyFindings += e.plan.Impact.Findings
			readyActions++
		default:
			needsFindings += e.plan.Impact.Findings
			needsActions++
		}
	}
	cards := []map[string]any{
		{"id": "ready", "label": "Ready to patch", "count": readyFindings, "actions": readyActions,
			"hint": fmt.Sprintf("%d finding(s) across %d fix action(s)", readyFindings, readyActions)},
		{"id": "investigation", "label": "Needs investigation", "count": needsFindings, "actions": needsActions,
			"hint": fmt.Sprintf("%d finding(s) need more evidence", needsFindings)},
		{"id": "waiting", "label": "Waiting for verification", "count": totals.WaitingForVerification, "actions": totals.ActionsWaiting,
			"hint": fmt.Sprintf("%d action(s) awaiting a qualifying rescan", totals.ActionsWaiting)},
		{"id": "verified", "label": "Verified recently", "count": totals.VerifiedRecently, "actions": 0,
			"hint": fmt.Sprintf("findings verified in the last %d days", totals.VerifiedWindowDays)},
		{"id": "accepted", "label": "Accepted risk", "count": totals.AcceptedRisk, "actions": 0,
			"hint": "active, time-boxed exceptions"},
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"cards": cards, "totals": totals, "generated": now.Format(time.RFC3339),
		"automation": map[string]any{
			"enabled": s.opts.EnableManagedPatchExecution,
			"reason": func() string {
				if s.opts.EnableManagedPatchExecution {
					return "managed endpoint patch execution is enabled; each operation still requires explicit endpoint opt-in and administrator approval"
				}
				return "managed endpoint patch execution is disabled by default; apply updates manually and record them here to verify"
			}(),
		},
	})
}

func (s *Server) fixPlanInputFromItems(items []remediate.Item) patchplan.Input {
	return s.fixPlanInputFromItemsWithStates(items, s.analystStates(context.Background()))
}

func (s *Server) fixPlanInputFromItemsWithStates(items []remediate.Item, states map[string]improve.State) patchplan.Input {
	in := patchplan.Input{}
	for i, item := range items {
		if i == 0 {
			in.Asset = item.Asset
			in.Product = item.Product
			in.InstalledVersion = item.InstalledVersion
			in.Ecosystem = item.Ecosystem
			in.Category = item.Category
			in.Source = item.Source
			in.EvidenceScope = item.EvidenceScope
			in.RequiredBuild = item.RequiredBuild
			in.PackageRef = item.PackageRef
			in.Remediation = item.Remediation
			in.EvidenceText = item.Evidence
			in.Applicability = item.Applicability
			in.Confidence = item.Confidence
			in.ActionKey = item.ActionKey
			if in.ActionKey == "" {
				in.ActionKey = patchplan.ActionKey(item.Asset, item.Category, item.Product, item.Ecosystem,
					strings.TrimSpace(item.FixedVersion) != "", item.Applicability)
			}
		}
		effective := item.Applicability
		if st, ok := states[item.FindingKey]; ok && strings.TrimSpace(st.Applicability) != "" {
			effective = st.Applicability
		}
		effective = model.EffectiveApplicability(item.Applicability, effective)
		in.Findings = append(in.Findings, patchplan.FindingInput{
			ID: item.ID, VulnerabilityID: item.VulnerabilityID, Severity: item.Severity,
			InstalledVersion: item.InstalledVersion, FixedVersion: item.FixedVersion,
			Applicability: effective, Confidence: item.Confidence,
			RequiredBuild: item.RequiredBuild, PackageRef: item.PackageRef,
			Ecosystem: item.Ecosystem, Product: item.Product, EvidenceScope: item.EvidenceScope,
			KEV: item.KEV, Supersedes: append([]string(nil), item.Supersedes...),
		})
		for _, ev := range item.EvidenceDetails {
			in.Evidence = append(in.Evidence, patchplan.Evidence{
				Kind: ev.Kind, Source: ev.Source, Detail: ev.Detail, URL: ev.URL,
			})
		}
	}
	return in
}

// handleFixVerifyActionDetail returns one action's plan and individually
// traceable findings. Applied actions return their stored plan snapshot and
// verification outcomes; open actions return the current plan.
func (s *Server) handleFixVerifyActionDetail(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	ctx := r.Context()
	if stored, err := s.remediate.GetAction(ctx, id); err == nil {
		items, ierr := s.remediate.ActionItems(ctx, id)
		if ierr != nil {
			writeError(w, http.StatusInternalServerError, "fix_verify_detail_error", ierr.Error())
			return
		}
		var plan any
		if strings.TrimSpace(stored.PlanJSON) != "" {
			var parsed map[string]any
			if json.Unmarshal([]byte(stored.PlanJSON), &parsed) == nil {
				plan = parsed
			}
		}
		if plan == nil {
			planItems := make([]remediate.Item, 0, len(items))
			for _, it := range items {
				planItems = append(planItems, it.Item)
			}
			in := s.fixPlanInputFromItems(planItems)
			in.ActionKey = stored.ActionKey
			if own, oerr := s.remediate.Ownership(stored.Asset); oerr == nil {
				in.Access = ownershipAccess(own)
			}
			plan = patchplan.Build(in)
		}
		ag, hasAgent := s.agentForAsset(ctx, stored.Asset)
		ready, patchReason := false, ""
		if hasAgent {
			ready, patchReason = agentPatchReadiness(ag)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"action": stored, "plan": plan, "items": items,
			"agent_id": ag.ID, "can_rescan": hasAgent && !ag.Revoked,
			"agent_online":               hasAgent && ag.Online(s.opts.Now()),
			"agent_managed_patching":     ready,
			"agent_patch_ready":          ready,
			"agent_patch_blocked_reason": patchReason,
			"agent_patch_capability":     ag.PatchCapability,
		})
		return
	} else if !errors.Is(err, remediate.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "fix_verify_detail_error", err.Error())
		return
	}
	items, err := s.remediate.ItemsForActionID(ctx, id, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "fix_verify_detail_error", err.Error())
		return
	}
	if len(items) == 0 {
		writeError(w, http.StatusNotFound, "not_found", "no corrective action with that identifier")
		return
	}
	in := s.fixPlanInputFromItems(items)
	if own, oerr := s.remediate.Ownership(in.Asset); oerr == nil {
		in.Access = ownershipAccess(own)
	}
	plan := patchplan.Build(in)
	actionItems := make([]map[string]any, 0, len(items))
	for _, it := range items {
		actionItems = append(actionItems, map[string]any{
			"item": it, "outcome": "open", "reason": "",
		})
	}
	ag, hasAgent := s.agentForAsset(ctx, in.Asset)
	ready, patchReason := false, ""
	if hasAgent {
		ready, patchReason = agentPatchReadiness(ag)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"action": nil, "plan": plan, "items": actionItems,
		"agent_id": ag.ID, "can_rescan": hasAgent && !ag.Revoked,
		"agent_online":               hasAgent && ag.Online(s.opts.Now()),
		"agent_managed_patching":     ready,
		"agent_patch_ready":          ready,
		"agent_patch_blocked_reason": patchReason,
		"agent_patch_capability":     ag.PatchCapability,
	})
}

// handleFixVerifyActionApply records an externally applied corrective action
// and opens a verification expectation for every targeted finding. It cannot
// mark a finding resolved.
func (s *Server) handleFixVerifyActionApply(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Note string `json:"note"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	items, err := s.remediate.ItemsForActionID(r.Context(), id, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "fix_verify_apply_error", err.Error())
		return
	}
	if len(items) == 0 {
		writeError(w, http.StatusNotFound, "not_found", "no open findings match this corrective action; it may already be applied or resolved")
		return
	}
	states := s.analystStates(r.Context())
	actionable := make([]remediate.Item, 0, len(items))
	ids := make([]string, 0, len(items))
	asset := ""
	actionKey := items[0].ActionKey
	for _, it := range items {
		effective := it.Applicability
		if st, ok := states[it.FindingKey]; ok && strings.TrimSpace(st.Applicability) != "" {
			effective = st.Applicability
		}
		effective = model.EffectiveApplicability(it.Applicability, effective)
		if model.IsNotAffectedApplicability(effective) {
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
		ids = append(ids, it.ID)
	}
	if len(actionable) == 0 {
		writeError(w, http.StatusConflict, "no_actionable_findings", "all findings behind this action are currently not affected; nothing to apply")
		return
	}
	in := s.fixPlanInputFromItems(actionable)
	plan := patchplan.Build(in)
	note := strings.TrimSpace(body.Note)
	if len([]rune(note)) > 500 {
		note = string([]rune(note)[:500])
	}
	req := remediate.ActionApply{
		ActionID: id, ActionKey: actionKey, Asset: plan.Asset, Product: plan.Product,
		Kind: plan.Kind, TargetVersion: plan.Target, TargetBuild: plan.TargetBuild, KB: plan.KB,
		PackageName: plan.PackageName, ActionLabel: plan.Title,
		PlanJSON: remediate.EncodePlanJSON(plan), RestartRequired: plan.Restart.Required,
		Notes: note, Actor: s.actorName(r), ItemIDs: ids,
	}
	action, _, err := s.remediate.ApplyAction(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusConflict, "apply_refused", err.Error())
		return
	}
	s.audit(r, "fixverify.apply", action.ID,
		fmt.Sprintf("asset=%s action=%q findings=%d", action.Asset, action.ActionLabel, len(ids)))
	s.log.Info("fix action recorded as applied; awaiting verification", "action", action.ID,
		"asset", action.Asset, "findings", len(ids), "remote", s.clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"action": action, "plan": plan})
}

// handleFixVerifyRescan queues the same read-only assessment for an asset's
// enrolled agent. It is the direct "prove it" action from a Fix Plan row.
func (s *Server) handleFixVerifyRescan(w http.ResponseWriter, r *http.Request) {
	asset := strings.TrimSpace(r.PathValue("asset"))
	if asset == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "asset is required")
		return
	}
	ag, ok := s.agentForAsset(r.Context(), asset)
	if !ok {
		writeError(w, http.StatusConflict, "agent_required",
			"no active endpoint agent is enrolled for "+asset+"; install the agent from Fleet or run a local/SBOM scan from Scans")
		return
	}
	task, created, err := s.fleet.QueueScan(r.Context(), ag.ID)
	if err != nil {
		switch {
		case errors.Is(err, fleet.ErrRevoked):
			writeError(w, http.StatusConflict, "agent_revoked", "the endpoint agent is revoked; enroll it again from Fleet")
		case errors.Is(err, fleet.ErrNotFound):
			writeError(w, http.StatusNotFound, "agent_not_found", "no active endpoint agent exists for "+asset)
		default:
			writeError(w, http.StatusInternalServerError, "rescan_error", err.Error())
		}
		return
	}
	if s.remediate != nil {
		_, _ = s.remediate.BindPendingManualVerificationTask(r.Context(), asset, task.ID)
	}
	s.audit(r, "fixverify.rescan", asset, fmt.Sprintf("agent=%s task=%s created=%t", ag.ID, task.ID, created))
	writeJSON(w, http.StatusOK, map[string]any{"asset": asset, "agent_id": ag.ID, "task": task, "created": created})
}

// handleFixVerifyVerification serves the Verification tab: pending work, active
// applied actions, receipts, counts and the proof summary.
func (s *Server) handleFixVerifyVerification(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	actions, err := s.remediate.ListActions(ctx, strings.TrimSpace(r.URL.Query().Get("asset")), 200)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "verification_error", err.Error())
		return
	}
	policy := s.currentPolicy(r)
	pending, err := s.remediate.List(ctx, remediate.Filter{State: string(remediate.StatePendingVerification), Limit: 500}, policy)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "verification_error", err.Error())
		return
	}
	applied, _ := s.remediate.List(ctx, remediate.Filter{State: string(remediate.StateApplied), Limit: 500}, policy)
	pending = append(pending, applied...)
	receipts, err := s.remediate.ListReceipts(ctx, remediate.ReceiptFilter{Limit: 200})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "verification_error", err.Error())
		return
	}
	now := s.opts.Now()
	totals, err := s.remediate.FixVerifyTotals(ctx, now, 30)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "verification_error", err.Error())
		return
	}
	proof, err := s.remediate.Proof(ctx, now.AddDate(0, 0, -30))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "verification_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"actions": actions, "pending_items": pending, "receipts": receipts,
		"totals": totals, "proof": proof, "generated": now.Format(time.RFC3339),
	})
}

func (s *Server) handleFixVerifyProof(w http.ResponseWriter, r *http.Request) {
	days := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("days")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= 365 {
			days = n
		}
	}
	now := s.opts.Now()
	proof, err := s.remediate.Proof(r.Context(), now.AddDate(0, 0, -days))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "proof_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, proof)
}

func (s *Server) handleFixVerifyReceipts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := remediate.ReceiptFilter{
		Outcome: strings.TrimSpace(q.Get("outcome")),
		Asset:   strings.TrimSpace(q.Get("asset")),
		Action:  strings.TrimSpace(q.Get("action")),
		Item:    strings.TrimSpace(q.Get("item")),
	}
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			filter.Limit = n
		}
	}
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			filter.Offset = n
		}
	}
	if raw := strings.TrimSpace(q.Get("days")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 3650 {
			since := s.opts.Now().UTC().AddDate(0, 0, -n)
			filter.Since = &since
		}
	}
	items, err := s.remediate.ListReceipts(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "receipts_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

func (s *Server) handleFixVerifyReceipt(w http.ResponseWriter, r *http.Request) {
	receipt, err := s.remediate.GetReceipt(r.Context(), strings.TrimSpace(r.PathValue("id")))
	if err != nil {
		if errors.Is(err, remediate.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "no verification receipt with that identifier")
			return
		}
		writeError(w, http.StatusInternalServerError, "receipt_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"receipt": receipt})
}

// handleFixVerifyExceptions lists active exceptions: risk acceptances and
// false positives. Accepted risks keep their review date and are never silently
// folded into resolution.
func (s *Server) handleFixVerifyExceptions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	policy := s.currentPolicy(r)
	accepted, err := s.remediate.List(ctx, remediate.Filter{State: string(remediate.StateRiskAccepted)}, policy)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "exceptions_error", err.Error())
		return
	}
	fp, err := s.remediate.List(ctx, remediate.Filter{State: string(remediate.StateFalsePositive)}, policy)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "exceptions_error", err.Error())
		return
	}
	now := s.opts.Now()
	type row struct {
		remediate.Item
		Overdue        bool `json:"overdue"`
		AcceptExpired  bool `json:"accept_expired"`
		AcceptEndsSoon bool `json:"accept_ends_soon"`
	}
	rows := make([]row, 0, len(accepted))
	for _, it := range accepted {
		rows = append(rows, row{Item: it, Overdue: it.Overdue(now), AcceptExpired: it.AcceptanceExpired(now),
			AcceptEndsSoon: it.AcceptanceEndsSoon(now, 14*24*time.Hour)})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].AcceptExpiresAt == nil {
			return false
		}
		if rows[j].AcceptExpiresAt == nil {
			return true
		}
		return rows[i].AcceptExpiresAt.Before(*rows[j].AcceptExpiresAt)
	})
	fpRows := make([]row, 0, len(fp))
	for _, it := range fp {
		fpRows = append(fpRows, row{Item: it, Overdue: it.Overdue(now)})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": rows, "false_positives": fpRows, "total": len(rows) + len(fpRows),
		"accepted_risk": len(rows), "false_positive": len(fpRows), "generated": now.Format(time.RFC3339),
	})
}

// effectiveApplicabilityForItem is exported to tests within the api package.
func effectiveApplicabilityForItem(item remediate.Item, states map[string]improve.State) string {
	effective := item.Applicability
	if st, ok := states[item.FindingKey]; ok && strings.TrimSpace(st.Applicability) != "" {
		effective = st.Applicability
	}
	return model.EffectiveApplicability(item.Applicability, effective)
}
