package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/patchpolicies"
)

func ringUpdateKey(catalogID, revision string) string {
	return catalogID + "|" + strings.TrimSpace(revision)
}

func boolOrTrue(v *bool) bool { return v == nil || *v }

// buildRolloutRingState validates first-ring capacity, assigns every frozen
// selected endpoint to the earliest matching ring (overlapping groups never
// duplicate an endpoint), and freezes per-update/ring progress state.
func (s *Server) buildRolloutRingState(ctx context.Context, p patchpolicies.Policy, manifest DeploymentPreviewManifest, now time.Time) (*patchpolicies.RolloutRingState, []string, error) {
	records, err := s.canonicalEndpointRecords(ctx)
	if err != nil {
		return nil, nil, err
	}
	ringCfg := append([]patchpolicies.RingStage(nil), p.Config.Rings...)
	assignments := map[string]int{}
	byStage := make([]int, len(ringCfg))
	blockers := []string{}
	for idx, ring := range ringCfg {
		res, gerr := s.resolveEndpointGroups(ctx, records, ring.GroupIDs, nil, false, true)
		if gerr != nil {
			var qe *endpointQueryError
			if errors.As(gerr, &qe) {
				blockers = append(blockers, qe.code)
			} else {
				return nil, nil, gerr
			}
			continue
		}
		if len(res.AllowedIDs) == 0 {
			blockers = append(blockers, "empty_ring:"+ring.Name)
			continue
		}
		// Iterate canonical record IDs deterministically; earlier ring wins.
		ordered := make([]string, 0, len(records))
		for i := range records {
			ordered = append(ordered, records[i].ID)
		}
		sort.Strings(ordered)
		for _, endpointID := range ordered {
			key := strings.ToLower(endpointID)
			if !res.AllowedIDs[key] {
				continue
			}
			if _, exists := assignments[key]; exists {
				continue
			}
			assignments[key] = idx
			byStage[idx]++
		}
	}
	if len(blockers) > 0 {
		return nil, dedupeStrings(blockers), nil
	}
	if byStage[0] == 0 {
		return nil, []string{"empty_ring:" + ringCfg[0].Name}, nil
	}
	// Capacity: the pilot ring must contain at least the required minimum
	// verified observations of assigned endpoints for the frozen updates.
	updates := map[string]*patchpolicies.RingUpdateState{}
	for _, su := range manifest.SelectedUpdates {
		key := ringUpdateKey(su.CatalogID, su.Revision)
		if byStage[0] < ringCfg[0].MinVerified {
			blockers = append(blockers, "pilot_capacity_insufficient:"+ringCfg[0].Name)
			break
		}
		states := make([]patchpolicies.RingUpdateStageState, len(ringCfg))
		for i := range states {
			states[i] = patchpolicies.RingUpdateStageState{Stage: i, Status: "pending"}
		}
		updates[key] = &patchpolicies.RingUpdateState{
			Key: key, CatalogID: su.CatalogID, Revision: su.Revision, UpdateID: su.UpdateID,
			CurrentStage: 0, States: states,
		}
	}
	if len(blockers) > 0 {
		return nil, dedupeStrings(blockers), nil
	}
	return &patchpolicies.RolloutRingState{
		FrozenAt: now.UTC(), ManifestID: manifest.ID, ManifestDigest: manifest.Digest,
		Rings: ringCfg, Assignments: assignments, Updates: updates, AssignmentsByStage: byStage,
	}, nil, nil
}

func rolloutTargetsFor(manifest DeploymentPreviewManifest, update *patchpolicies.RingUpdateState, stage int, assignments map[string]int) []DeploymentTarget {
	out := []DeploymentTarget{}
	for _, t := range manifest.Targets {
		if t.CatalogID != update.CatalogID || strings.TrimSpace(t.Revision) != strings.TrimSpace(update.Revision) {
			continue
		}
		if assignments[strings.ToLower(t.EndpointID)] == stage {
			out = append(out, t)
		}
	}
	return out
}

func (s *Server) openRingCampaign(ctx context.Context, p patchpolicies.Policy, manifest DeploymentPreviewManifest, ring patchpolicies.RingStage, update *patchpolicies.RingUpdateState, targets []DeploymentTarget, stage int, now time.Time) (string, []string, error) {
	actor := strings.TrimSpace(p.ApprovedBy)
	if actor == "" {
		return "", nil, fmt.Errorf("policy has no approving actor")
	}
	opIDs := make([]string, 0, len(targets))
	cleanup := func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for _, id := range opIDs {
			_, _ = s.patchops.CancelOperation(cleanCtx, id, actor)
		}
	}
	for _, target := range targets {
		req, oerr := deploymentOperationRequest(manifest, target, actor)
		if oerr != nil {
			cleanup()
			return "", nil, oerr
		}
		op, oerr := s.patchops.RequestOperation(ctx, req)
		if oerr != nil {
			cleanup()
			return "", nil, oerr
		}
		opIDs = append(opIDs, op.ID)
	}
	scheduled := ""
	if manifest.Schedule.ScheduledFor != nil && !manifest.Schedule.ScheduledFor.IsZero() {
		scheduled = manifest.Schedule.ScheduledFor.UTC().Format(time.RFC3339)
	}
	name := fmt.Sprintf("%s · %s · %s", manifest.Schedule.Name, ring.Name, update.UpdateID)
	if len(name) > 200 {
		name = name[:200]
	}
	campaign, cerr := s.patchops.CreateCampaign(ctx, patchops.CampaignRequest{
		Name: name, OperationIDs: opIDs,
		WindowStart:  manifest.Schedule.WindowStart.UTC().Format(time.RFC3339),
		WindowEnd:    manifest.Schedule.WindowEnd.UTC().Format(time.RFC3339),
		ScheduledFor: scheduled, MaxConcurrency: manifest.Schedule.MaxConcurrency,
		CanaryCount: manifest.Canaries.Resolved, RebootPolicy: manifest.Schedule.RebootPolicy,
		StopOnFailure: manifest.Schedule.StopOnFailure, CreatedBy: actor, AllowManifestBound: true,
	})
	if cerr != nil {
		cleanup()
		return "", nil, cerr
	}
	return campaign.ID, opIDs, nil
}

func classifyRolloutOperation(op patchops.Operation, counts *patchpolicies.RingCounts) {
	if op.Result == nil {
		counts.Unknown++
		return
	}
	switch op.State {
	case patchops.StateVerified:
		if op.Result.Healthy {
			counts.Verified++
		} else {
			counts.Failed++
		}
	case patchops.StateFailed, patchops.StateStillPresent:
		counts.Failed++
	case patchops.StateRebootRequired:
		counts.PendingReboot++
	case patchops.StateApplied:
		if op.Result.AlreadyApplied {
			counts.Noop++
		} else if !op.Result.Healthy {
			counts.Failed++
		} else if op.Result.Status == "done" && op.Result.AfterVersion != "" {
			counts.Inconclusive++
		} else {
			counts.Inconclusive++
		}
	case patchops.StateInconclusive, patchops.StateNeedsReconciliation, patchops.StateVerificationPending:
		counts.Inconclusive++
	default:
		counts.Unknown++
	}
}

func (s *Server) ringStageEvidence(ctx context.Context, manifest DeploymentPreviewManifest, ringState *patchpolicies.RolloutRingState, update *patchpolicies.RingUpdateState, state *patchpolicies.RingUpdateStageState) (patchpolicies.RingCounts, *float64, []string, string) {
	stage := state.Stage
	counts := patchpolicies.RingCounts{}
	assigned := map[string]bool{}
	for endpointID, idx := range ringState.Assignments {
		if idx == stage {
			assigned[strings.ToLower(endpointID)] = true
		}
	}
	targets := rolloutTargetsFor(manifest, update, stage, ringState.Assignments)
	counts.Unknown += 0 // explicit target accounting below
	// Endpoint-level exclusions for assigned endpoints: offline is separate,
	// other exclusions remain unknown and count in the denominator.
	seenEndpointExcl := map[string]bool{}
	for _, ex := range manifest.Exclusions {
		if ex.Scope != "endpoint" {
			continue
		}
		key := strings.ToLower(ex.EndpointID)
		if !assigned[key] || seenEndpointExcl[key] {
			continue
		}
		seenEndpointExcl[key] = true
		if ex.Reason == "endpoint_offline" {
			counts.Offline++
		} else {
			counts.Unknown++
		}
	}
	// Update-specific target exclusions (stale source, held disposition, not
	// offered, capability...) are never silently excluded from the denominator.
	for _, ex := range manifest.Exclusions {
		if ex.Scope != "target" || ex.CatalogID != update.CatalogID || strings.TrimSpace(ex.UpdateID) != strings.TrimSpace(update.UpdateID) {
			continue
		}
		if !assigned[strings.ToLower(ex.EndpointID)] {
			continue
		}
		counts.Unknown++
	}
	for _, id := range state.OperationIDs {
		op, err := s.patchops.GetOperation(ctx, id)
		if err != nil {
			counts.Unknown++
			continue
		}
		classifyRolloutOperation(op, &counts)
	}
	counts.Denominator = len(targets) + counts.Offline + (counts.Failed + counts.PendingReboot + counts.Noop + counts.Inconclusive + counts.Unknown - (counts.Verified))
	// Recompute conservatively: total observed/non-verified slots = all
	// manifest target slots + excluded assigned slots; unknown already includes
	// endpoint/target exclusions and pending ops.
	excludedSlots := 0
	for _, ex := range manifest.Exclusions {
		if ex.Scope == "endpoint" && assigned[strings.ToLower(ex.EndpointID)] {
			excludedSlots++
		} else if ex.Scope == "target" && ex.CatalogID == update.CatalogID && assigned[strings.ToLower(ex.EndpointID)] {
			excludedSlots++
		}
	}
	counts.Denominator = len(targets) + excludedSlots
	if counts.Denominator < counts.Verified+counts.Failed+counts.PendingReboot+counts.Noop+counts.Inconclusive+counts.Offline+counts.Unknown {
		// Pending operations belong to targets already counted; only use the
		// larger of frozen slots or observed operations so rates never exceed 1.
		//
		// counts.Unknown includes target exclusions + pending ops + endpoint
		// exclusions, so compute denominator directly from slots above.
		counts.Denominator = counts.Verified + counts.Failed + counts.PendingReboot + counts.Noop + counts.Inconclusive + counts.Offline + counts.Unknown
	}
	var rate *float64
	if counts.Denominator > 0 {
		v := float64(counts.Verified) / float64(counts.Denominator)
		rate = &v
	}
	ring := ringState.Rings[stage]
	blockers := []string{}
	if counts.Denominator == 0 {
		blockers = append(blockers, "no_frozen_targets")
	}
	if counts.Verified < ring.MinVerified {
		blockers = append(blockers, "insufficient_verified")
	}
	if rate == nil || *rate < ring.MinSuccessRate {
		blockers = append(blockers, "success_rate_below_minimum")
	}
	if boolOrTrue(ring.RequireNoFailures) && counts.Failed > 0 {
		blockers = append(blockers, "failure_present")
	}
	if boolOrTrue(ring.RequireNoUnknown) {
		if counts.Offline > 0 {
			blockers = append(blockers, "offline_present")
		}
		if counts.PendingReboot > 0 {
			blockers = append(blockers, "pending_reboot_present")
		}
		if counts.Noop > 0 {
			blockers = append(blockers, "noop_present")
		}
		if counts.Inconclusive > 0 {
			blockers = append(blockers, "inconclusive_present")
		}
		if counts.Unknown > 0 {
			blockers = append(blockers, "unknown_present")
		}
	}
	next := "awaiting independent verification"
	if len(blockers) > 0 {
		next = "hold: " + strings.Join(blockers, ", ")
	}
	return counts, rate, dedupeStrings(blockers), next
}

func (s *Server) rolloutPolicyHold(p patchpolicies.Policy, occ patchpolicies.Occurrence, now time.Time) []string {
	holds := []string{}
	if p.State != patchpolicies.StateEnabled || p.ApprovedRevision != occ.PolicyRevision || p.ApprovedAt == nil {
		holds = append(holds, "policy_not_approved")
	}
	if p.Expired(now) {
		holds = append(holds, "policy_expired")
	}
	if p.Config.ApprovalMode != patchpolicies.ApprovalAuto {
		holds = append(holds, "ring_requires_auto_policy")
	}
	if autoReady, _, _ := s.policyAutoGate(p.Config); !autoReady {
		holds = append(holds, "auto_approval_unverified")
	}
	if enabled, _ := s.managedPatchEnabled(); !enabled {
		holds = append(holds, "managed_execution_disabled")
	}
	return dedupeStrings(holds)
}

func (s *Server) evaluateRolloutOccurrence(ctx context.Context, p patchpolicies.Policy, occ *patchpolicies.Occurrence, manifest DeploymentPreviewManifest, now time.Time) (bool, error) {
	now = now.UTC()
	rs := occ.RingState
	if rs == nil {
		return false, nil
	}
	if rs.ManifestID != occ.ManifestID || rs.ManifestDigest != occ.ManifestDigest || manifest.Digest != occ.ManifestDigest || manifest.ID != occ.ManifestID {
		for _, upd := range rs.Updates {
			if upd.Completed || upd.CurrentStage >= len(upd.States) {
				continue
			}
			st := &upd.States[upd.CurrentStage]
			st.Status = "held"
			st.HoldReasons = []string{"manifest_integrity_mismatch"}
			st.NextAction = "manifest integrity mismatch; create a fresh policy occurrence"
		}
		occ.State = patchpolicies.OccurrenceRingHeld
		occ.Reason = "manifest_integrity_mismatch"
		return true, s.patchPolicies.UpdateOccurrence(ctx, *occ, now)
	}
	policyHolds := s.rolloutPolicyHold(p, *occ, now)
	changed := false
	opened := false
	if rs.Paused {
		if occ.State != patchpolicies.OccurrenceRingHeld || occ.Reason != "paused_by_operator" {
			occ.State = patchpolicies.OccurrenceRingHeld
			occ.Reason = "paused_by_operator"
			changed = true
		}
		// Existing operations continue; no new stage opens while paused.
		if changed {
			return true, s.patchPolicies.UpdateOccurrence(ctx, *occ, now)
		}
		return false, nil
	}
	keys := make([]string, 0, len(rs.Updates))
	for k := range rs.Updates {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		upd := rs.Updates[key]
		if upd.Completed {
			continue
		}
		if upd.CurrentStage < 0 || upd.CurrentStage >= len(rs.Rings) || upd.CurrentStage >= len(upd.States) {
			continue
		}
		st := &upd.States[upd.CurrentStage]
		if upd.Paused {
			if st.Status != "paused" || len(st.HoldReasons) == 0 || st.HoldReasons[0] != "paused_by_operator" {
				st.Status = "paused"
				st.HoldReasons = []string{"paused_by_operator"}
				if upd.PauseReason != "" {
					st.NextAction = "paused: " + upd.PauseReason
				} else {
					st.NextAction = "paused by operator; review and resume required"
				}
				changed = true
			}
			continue
		}
		if len(policyHolds) > 0 {
			if strings.Join(st.HoldReasons, ",") != strings.Join(policyHolds, ",") || st.Status == "pending" {
				st.Status = "held"
				st.HoldReasons = append([]string(nil), policyHolds...)
				st.NextAction = "fresh authorization required: " + strings.Join(policyHolds, ", ")
				changed = true
			}
			continue
		}
		// A changed update revision requires a fresh occurrence/pilot.
		if s.updates != nil {
			item, cerr := s.updates.GetCatalog(ctx, upd.CatalogID)
			if cerr != nil || strings.TrimSpace(item.Revision) != strings.TrimSpace(upd.Revision) {
				hold := "update_revision_changed_new_pilot_required"
				if strings.Join(st.HoldReasons, ",") != hold {
					st.Status = "held"
					st.HoldReasons = []string{hold}
					st.NextAction = "update revision changed; create a new policy occurrence pilot"
					changed = true
				}
				continue
			}
		}
		ring := rs.Rings[upd.CurrentStage]
		if st.Status == "pending" || (st.Status == "held" && st.CampaignID == "") || st.Status == "promoted" {
			if st.Status == "promoted" {
				continue
			}
			if upd.CurrentStage > 0 && st.WaitUntil != nil && now.Before(*st.WaitUntil) {
				hold := []string{"wait_period"}
				if strings.Join(st.HoldReasons, ",") != "wait_period" {
					st.Status = "held"
					st.HoldReasons = hold
					st.NextAction = "wait until " + st.WaitUntil.UTC().Format(time.RFC3339)
					changed = true
				}
				continue
			}
			if !now.Before(occ.WindowEnd) {
				if strings.Join(st.HoldReasons, ",") != "window_ended" {
					st.Status = "held"
					st.HoldReasons = []string{"window_ended"}
					st.NextAction = "authorized maintenance window ended; next occurrence requires fresh review"
					changed = true
				}
				continue
			}
			if reasons := patchpolicies.BlackoutReasons(p.Config, now, now.Add(time.Minute)); len(reasons) > 0 {
				hold := []string{}
				for _, r := range reasons {
					hold = append(hold, "blackout:"+r)
				}
				if strings.Join(st.HoldReasons, ",") != strings.Join(hold, ",") {
					st.Status = "held"
					st.HoldReasons = hold
					st.NextAction = "blackout active; no stage starts during blackout"
					changed = true
				}
				continue
			}
			targets := rolloutTargetsFor(manifest, upd, upd.CurrentStage, rs.Assignments)
			if len(targets) == 0 {
				reason := "no_frozen_targets"
				for _, ex := range manifest.Exclusions {
					if ex.Scope == "endpoint" && ex.Reason == "endpoint_offline" && rs.Assignments[strings.ToLower(ex.EndpointID)] == upd.CurrentStage {
						reason = "endpoint_offline"
						break
					}
				}
				if strings.Join(st.HoldReasons, ",") != reason {
					st.Status = "held"
					st.HoldReasons = []string{reason}
					st.NextAction = "hold: " + reason
					changed = true
				}
				continue
			}
			campaignID, opIDs, err := s.openRingCampaign(ctx, p, manifest, ring, upd, targets, st.Stage, now)
			if err != nil {
				st.Status = "held"
				st.HoldReasons = []string{"stage_open_error:" + err.Error()}
				st.NextAction = "could not open stage; check blockers and authorization"
				changed = true
				continue
			}
			st.Status = "running"
			st.CampaignID = campaignID
			st.OperationIDs = opIDs
			st.OpenedAt = &now
			st.WaitUntil = nil
			st.HoldReasons = nil
			st.NextAction = "awaiting independent verification"
			changed = true
			opened = true
			s.policyAudit(ctx, "system:patch-policy", "patch.rollout_stage_open", occ.ID,
				fmt.Sprintf("policy=%s update=%s ring=%s stage=%d campaign=%s operations=%d targets=%d", p.ID, upd.Key, ring.Name, st.Stage, campaignID, len(opIDs), len(targets)))
		}
		if st.Status == "running" || st.Status == "held" {
			if st.CampaignID == "" {
				continue
			}
			counts, rate, blockers, next := s.ringStageEvidence(ctx, manifest, rs, upd, st)
			beforeHold := strings.Join(st.HoldReasons, ",")
			beforeStatus := st.Status
			st.Counts = counts
			st.SuccessRate = rate
			if len(blockers) > 0 {
				st.Status = "held"
				st.HoldReasons = blockers
				st.NextAction = next
				if st.Status != beforeStatus || strings.Join(st.HoldReasons, ",") != beforeHold {
					changed = true
				}
				continue
			}
			// Promote exactly once per update/ring after all criteria pass.
			st.Status = "promoted"
			st.PromotedAt = &now
			st.HoldReasons = nil
			st.WaitUntil = nil
			st.Counts = counts
			st.SuccessRate = rate
			changed = true
			if upd.CurrentStage+1 >= len(rs.Rings) {
				upd.Completed = true
				st.NextAction = "completed all rings"
			} else {
				nextIdx := upd.CurrentStage + 1
				nextStage := &upd.States[nextIdx]
				waitUntil := now.Add(time.Duration(rs.Rings[nextIdx].WaitAfterMinutes) * time.Minute)
				nextStage.WaitUntil = &waitUntil
				if rs.Rings[nextIdx].WaitAfterMinutes > 0 {
					st.NextAction = fmt.Sprintf("promoted to %s after wait until %s", rs.Rings[nextIdx].Name, waitUntil.UTC().Format(time.RFC3339))
				} else {
					st.NextAction = "promoted to " + rs.Rings[nextIdx].Name
				}
				upd.CurrentStage = nextIdx
			}
			s.policyAudit(ctx, "system:patch-policy", "patch.rollout_promote", occ.ID,
				fmt.Sprintf("policy=%s update=%s ring=%s stage=%d verified=%d denominator=%d", p.ID, upd.Key, ring.Name, st.Stage, counts.Verified, counts.Denominator))
		}
	}
	allComplete := len(rs.Updates) > 0
	anyPaused := false
	for _, upd := range rs.Updates {
		if !upd.Completed {
			allComplete = false
		}
		if upd.Paused {
			anyPaused = true
		}
	}
	newState := patchpolicies.OccurrenceRingRunning
	newReason := "ring_active"
	if allComplete {
		newState = patchpolicies.OccurrenceRingCompleted
		newReason = "all_rings_verified"
	} else if anyPaused || len(policyHolds) > 0 {
		newState = patchpolicies.OccurrenceRingHeld
		if anyPaused {
			newReason = "update_paused_by_operator"
		} else {
			newReason = strings.Join(policyHolds, ",")
		}
	}
	if occ.State != newState || occ.Reason != newReason {
		occ.State = newState
		occ.Reason = newReason
		changed = true
	}
	if changed {
		if err := s.patchPolicies.UpdateOccurrence(ctx, *occ, now); err != nil {
			return opened, err
		}
	}
	return opened, nil
}

func (s *Server) evaluateRolloutRings(ctx context.Context, now time.Time) error {
	if s.patchPolicies == nil || s.patchops == nil {
		return nil
	}
	now = now.UTC()
	occs, err := s.patchPolicies.ListRingOccurrences(ctx, 200)
	if err != nil {
		return err
	}
	var firstErr error
	openedAny := false
	for i := range occs {
		occ := occs[i]
		p, perr := s.patchPolicies.Get(ctx, occ.PolicyID)
		if perr != nil {
			if firstErr == nil {
				firstErr = perr
			}
			continue
		}
		rec, rerr := s.patchops.GetDeploymentPreview(ctx, occ.ManifestID)
		if rerr != nil {
			nowUTC := now
			if occ.RingState != nil {
				occ.RingState.Paused = true
				occ.RingState.PauseReason = "manifest_record_missing"
				occ.RingState.PausedAt = &nowUTC
				occ.State = patchpolicies.OccurrenceRingHeld
				occ.Reason = "manifest_record_missing"
				_ = s.patchPolicies.UpdateOccurrence(ctx, occ, now)
			}
			continue
		}
		var manifest DeploymentPreviewManifest
		if jerr := json.Unmarshal([]byte(rec.ManifestJSON), &manifest); jerr != nil {
			if firstErr == nil {
				firstErr = jerr
			}
			continue
		}
		opened, eerr := s.evaluateRolloutOccurrence(ctx, p, &occ, manifest, now)
		if eerr != nil && firstErr == nil {
			firstErr = eerr
		}
		if opened {
			openedAny = true
		}
	}
	if openedAny {
		s.runPatchQueue(ctx)
	}
	return firstErr
}

type rolloutStageView struct {
	Stage             int                      `json:"stage"`
	Name              string                   `json:"name"`
	GroupIDs          []string                 `json:"group_ids"`
	AssignedEndpoints int                      `json:"assigned_endpoints"`
	UpdateCount       int                      `json:"update_count"`
	Status            string                   `json:"status"`
	CampaignIDs       []string                 `json:"campaign_ids,omitempty"`
	Criteria          patchpolicies.RingStage  `json:"criteria"`
	WaitUntil         *time.Time               `json:"wait_until,omitempty"`
	HoldReasons       []string                 `json:"hold_reasons,omitempty"`
	NextAction        string                   `json:"next_action"`
	Counts            patchpolicies.RingCounts `json:"counts"`
	SuccessRate       *float64                 `json:"success_rate,omitempty"`
}

type rolloutView struct {
	ID                string                           `json:"id"`
	PolicyID          string                           `json:"policy_id"`
	PolicyName        string                           `json:"policy_name"`
	PolicyRevision    int                              `json:"policy_revision"`
	ApprovedRevision  int                              `json:"approved_revision"`
	State             string                           `json:"state"`
	Reason            string                           `json:"reason,omitempty"`
	OccurrenceAt      time.Time                        `json:"occurrence_at"`
	WindowStart       time.Time                        `json:"window_start"`
	WindowEnd         time.Time                        `json:"window_end"`
	ManifestID        string                           `json:"manifest_id"`
	ManifestDigest    string                           `json:"manifest_digest"`
	FrozenAt          time.Time                        `json:"frozen_at"`
	Paused            bool                             `json:"paused"`
	PauseReason       string                           `json:"pause_reason,omitempty"`
	PausedBy          string                           `json:"paused_by,omitempty"`
	PausedAt          *time.Time                       `json:"paused_at,omitempty"`
	Stages            []rolloutStageView               `json:"stages"`
	Updates           []*patchpolicies.RingUpdateState `json:"updates"`
	NextAction        string                           `json:"next_action"`
	SelectedEndpoints int                              `json:"selected_endpoints"`
	SelectedUpdates   int                              `json:"selected_updates"`
}

func occurrenceStageAssigned(stage int, rs *patchpolicies.RolloutRingState) int {
	if stage < len(rs.AssignmentsByStage) {
		return rs.AssignmentsByStage[stage]
	}
	count := 0
	for _, idx := range rs.Assignments {
		if idx == stage {
			count++
		}
	}
	return count
}

func buildRolloutView(occ patchpolicies.Occurrence) rolloutView {
	rs := occ.RingState
	v := rolloutView{
		ID: occ.ID, PolicyID: occ.PolicyID, PolicyName: occ.PolicyName, PolicyRevision: occ.PolicyRevision,
		ApprovedRevision: occ.ApprovedRevision, State: occ.State, Reason: occ.Reason,
		OccurrenceAt: occ.OccurrenceAt, WindowStart: occ.WindowStart, WindowEnd: occ.WindowEnd,
		ManifestID: occ.ManifestID, ManifestDigest: occ.ManifestDigest,
		SelectedEndpoints: len(occ.SelectedEndpointIDs), SelectedUpdates: len(occ.SelectedUpdateIDs),
		Stages: []rolloutStageView{}, Updates: []*patchpolicies.RingUpdateState{},
	}
	if rs == nil {
		v.NextAction = "No frozen ring state"
		return v
	}
	v.FrozenAt = rs.FrozenAt
	v.Paused = rs.Paused
	v.PauseReason = rs.PauseReason
	v.PausedBy = rs.PausedBy
	v.PausedAt = rs.PausedAt
	keys := make([]string, 0, len(rs.Updates))
	for k := range rs.Updates {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v.Updates = append(v.Updates, rs.Updates[k])
	}
	for i, ring := range rs.Rings {
		sv := rolloutStageView{
			Stage: i, Name: ring.Name, GroupIDs: append([]string(nil), ring.GroupIDs...),
			AssignedEndpoints: occurrenceStageAssigned(i, rs), Criteria: ring,
			Status: "pending", NextAction: "waiting for prior ring promotion",
		}
		statuses := map[string]int{}
		holds := map[string]bool{}
		campaigns := map[string]bool{}
		var earliestWait *time.Time
		firstNext := ""
		for _, upd := range rs.Updates {
			sv.UpdateCount++
			if i >= len(upd.States) {
				continue
			}
			st := upd.States[i]
			statuses[st.Status]++
			sv.Counts.Verified += st.Counts.Verified
			sv.Counts.Failed += st.Counts.Failed
			sv.Counts.PendingReboot += st.Counts.PendingReboot
			sv.Counts.Noop += st.Counts.Noop
			sv.Counts.Inconclusive += st.Counts.Inconclusive
			sv.Counts.Offline += st.Counts.Offline
			sv.Counts.Unknown += st.Counts.Unknown
			sv.Counts.Denominator += st.Counts.Denominator
			for _, h := range st.HoldReasons {
				holds[h] = true
			}
			if st.CampaignID != "" {
				campaigns[st.CampaignID] = true
			}
			if st.WaitUntil != nil && (earliestWait == nil || st.WaitUntil.Before(*earliestWait)) {
				w := *st.WaitUntil
				earliestWait = &w
			}
			if firstNext == "" && st.NextAction != "" {
				firstNext = st.NextAction
			}
		}
		sv.WaitUntil = earliestWait
		sv.NextAction = firstNext
		if sv.Counts.Denominator > 0 {
			rate := float64(sv.Counts.Verified) / float64(sv.Counts.Denominator)
			sv.SuccessRate = &rate
		}
		for c := range campaigns {
			sv.CampaignIDs = append(sv.CampaignIDs, c)
		}
		sort.Strings(sv.CampaignIDs)
		for h := range holds {
			sv.HoldReasons = append(sv.HoldReasons, h)
		}
		sort.Strings(sv.HoldReasons)
		switch {
		case statuses["paused"] > 0:
			sv.Status = "paused"
		case statuses["held"] > 0:
			sv.Status = "held"
		case statuses["running"] > 0:
			sv.Status = "running"
		case statuses["promoted"] > 0 && statuses["pending"] == 0 && statuses["promoted"] == sv.UpdateCount:
			sv.Status = "promoted"
		case statuses["promoted"] > 0:
			sv.Status = "partially_promoted"
		default:
			sv.Status = "pending"
		}
		v.Stages = append(v.Stages, sv)
	}
	switch {
	case occ.State == patchpolicies.OccurrenceRingCompleted:
		v.NextAction = "all rings promoted and verified"
	case rs.Paused:
		v.NextAction = "paused by operator; review and resume required"
	default:
		for _, st := range v.Stages {
			if st.Status == "held" {
				v.NextAction = st.NextAction
				break
			}
			if st.Status == "pending" {
				if st.WaitUntil != nil {
					v.NextAction = "wait until " + st.WaitUntil.UTC().Format(time.RFC3339)
				} else {
					v.NextAction = "awaiting prior ring verification"
				}
				break
			}
			if st.Status == "running" {
				v.NextAction = "awaiting independent verification"
				break
			}
		}
		if v.NextAction == "" {
			v.NextAction = "awaiting scheduler evaluation"
		}
	}
	return v
}

func (s *Server) handleListRollouts(w http.ResponseWriter, r *http.Request) {
	if s.patchPolicies == nil || s.patchops == nil {
		writeError(w, http.StatusServiceUnavailable, "rollouts_unavailable", "rollout ring state is unavailable")
		return
	}
	occs, err := s.patchPolicies.ListRingOccurrences(r.Context(), 200)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "rollout_error", err.Error())
		return
	}
	items := make([]rolloutView, 0, len(occs))
	for _, occ := range occs {
		items = append(items, buildRolloutView(occ))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items), "generated_at": s.opts.Now().UTC().Format(time.RFC3339)})
}

func (s *Server) handleGetRollout(w http.ResponseWriter, r *http.Request) {
	if s.patchPolicies == nil {
		writeError(w, http.StatusServiceUnavailable, "rollouts_unavailable", "rollout ring state is unavailable")
		return
	}
	occ, err := s.patchPolicies.GetOccurrence(r.Context(), r.PathValue("id"))
	if err != nil || occ.RingState == nil {
		writeError(w, http.StatusNotFound, "rollout_not_found", "no rollout ring run with that identifier")
		return
	}
	writeJSON(w, http.StatusOK, buildRolloutView(occ))
}

func (s *Server) saveRolloutState(ctx context.Context, occ patchpolicies.Occurrence, now time.Time) error {
	return s.patchPolicies.UpdateOccurrence(ctx, occ, now)
}

func (s *Server) handlePauseRollout(w http.ResponseWriter, r *http.Request) {
	occ, err := s.patchPolicies.GetOccurrence(r.Context(), r.PathValue("id"))
	if err != nil || occ.RingState == nil {
		writeError(w, http.StatusNotFound, "rollout_not_found", "no rollout ring run with that identifier")
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	now := s.opts.Now().UTC()
	reason := strings.TrimSpace(body.Reason)
	if reason == "" {
		reason = "paused by operator"
	}
	occ.RingState.Paused = true
	occ.RingState.PauseReason = reason
	occ.RingState.PausedBy = s.actorName(r)
	occ.RingState.PausedAt = &now
	occ.State = patchpolicies.OccurrenceRingHeld
	occ.Reason = "paused_by_operator"
	if err := s.saveRolloutState(r.Context(), occ, now); err != nil {
		writeError(w, http.StatusInternalServerError, "rollout_error", err.Error())
		return
	}
	s.audit(r, "patch.rollout_pause", occ.ID, "future ring stages stop; in-flight installers continue: "+reason)
	writeJSON(w, http.StatusOK, buildRolloutView(occ))
}

func (s *Server) rolloutResumeAuthorized(ctx context.Context, p patchpolicies.Policy, occ patchpolicies.Occurrence, now time.Time) (int, string, string) {
	if p.State != patchpolicies.StateEnabled || p.ApprovedRevision != occ.PolicyRevision || p.ApprovedAt == nil {
		return http.StatusConflict, "fresh_authorization_required", "policy is not enabled at this ring run's approved revision; approve the current revision or create a fresh occurrence"
	}
	if p.Expired(now) {
		return http.StatusConflict, "policy_expired", "policy expired; edit and approve a fresh revision before resuming"
	}
	if p.Config.ApprovalMode != patchpolicies.ApprovalAuto {
		return http.StatusConflict, "fresh_authorization_required", "staged ring runs require automatic approval policy authorization"
	}
	return 0, "", ""
}

func (s *Server) handleResumeRollout(w http.ResponseWriter, r *http.Request) {
	occ, err := s.patchPolicies.GetOccurrence(r.Context(), r.PathValue("id"))
	if err != nil || occ.RingState == nil {
		writeError(w, http.StatusNotFound, "rollout_not_found", "no rollout ring run with that identifier")
		return
	}
	var body struct {
		Reason string `json:"reason"`
	}
	if !decodePolicyBody(w, r, &body, 16<<10) {
		return
	}
	if strings.TrimSpace(body.Reason) == "" {
		writeError(w, http.StatusBadRequest, "reason_required", "explicit reason is required to resume a paused rollout ring run")
		return
	}
	now := s.opts.Now().UTC()
	p, perr := s.patchPolicies.Get(r.Context(), occ.PolicyID)
	if perr != nil {
		writeError(w, http.StatusConflict, "fresh_authorization_required", "policy record is unavailable for fresh authorization")
		return
	}
	if status, code, msg := s.rolloutResumeAuthorized(r.Context(), p, occ, now); status != 0 {
		writeError(w, status, code, msg)
		return
	}
	occ.RingState.Paused = false
	occ.RingState.PauseReason = ""
	occ.RingState.ResumedBy = s.actorName(r)
	occ.RingState.ResumedAt = &now
	if err := s.saveRolloutState(r.Context(), occ, now); err != nil {
		writeError(w, http.StatusInternalServerError, "rollout_error", err.Error())
		return
	}
	s.audit(r, "patch.rollout_resume", occ.ID, "fresh administrator authorization; future stages may open: "+strings.TrimSpace(body.Reason))
	_ = s.evaluateRolloutRings(r.Context(), now)
	if updated, gerr := s.patchPolicies.GetOccurrence(r.Context(), occ.ID); gerr == nil {
		occ = updated
	}
	writeJSON(w, http.StatusOK, buildRolloutView(occ))
}

func (s *Server) handlePauseRolloutUpdate(w http.ResponseWriter, r *http.Request) {
	s.rolloutUpdateAction(w, r, true)
}

func (s *Server) handleResumeRolloutUpdate(w http.ResponseWriter, r *http.Request) {
	s.rolloutUpdateAction(w, r, false)
}

func (s *Server) rolloutUpdateAction(w http.ResponseWriter, r *http.Request, pause bool) {
	occ, err := s.patchPolicies.GetOccurrence(r.Context(), r.PathValue("id"))
	if err != nil || occ.RingState == nil {
		writeError(w, http.StatusNotFound, "rollout_not_found", "no rollout ring run with that identifier")
		return
	}
	var body struct {
		Revision string `json:"revision"`
		Reason   string `json:"reason"`
	}
	if !decodePolicyBody(w, r, &body, 16<<10) {
		return
	}
	if !pause && strings.TrimSpace(body.Reason) == "" {
		writeError(w, http.StatusBadRequest, "reason_required", "explicit reason is required to resume a paused update")
		return
	}
	catalogID := strings.TrimSpace(r.PathValue("catalogID"))
	revision := strings.TrimSpace(body.Revision)
	var target *patchpolicies.RingUpdateState
	keys := make([]string, 0, len(occ.RingState.Updates))
	for k := range occ.RingState.Updates {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		upd := occ.RingState.Updates[k]
		if upd.CatalogID != catalogID {
			continue
		}
		if revision != "" && strings.TrimSpace(upd.Revision) != revision {
			continue
		}
		target = upd
		break
	}
	if target == nil {
		writeError(w, http.StatusNotFound, "rollout_update_not_found", "no update identity/revision in this rollout ring run")
		return
	}
	now := s.opts.Now().UTC()
	actor := s.actorName(r)
	if pause {
		reason := strings.TrimSpace(body.Reason)
		if reason == "" {
			reason = "update paused by operator"
		}
		target.Paused = true
		target.PauseReason = reason
		target.PausedBy = actor
		target.PausedAt = &now
		if target.CurrentStage < len(target.States) {
			target.States[target.CurrentStage].Status = "paused"
			target.States[target.CurrentStage].HoldReasons = []string{"paused_by_operator"}
		}
		occ.State = patchpolicies.OccurrenceRingHeld
		occ.Reason = "update_paused_by_operator"
		if err := s.saveRolloutState(r.Context(), occ, now); err != nil {
			writeError(w, http.StatusInternalServerError, "rollout_error", err.Error())
			return
		}
		s.audit(r, "patch.rollout_update_pause", occ.ID, fmt.Sprintf("update=%s revision=%s paused in this and future stages: %s", target.UpdateID, target.Revision, reason))
	} else {
		p, perr := s.patchPolicies.Get(r.Context(), occ.PolicyID)
		if perr != nil {
			writeError(w, http.StatusConflict, "fresh_authorization_required", "policy record unavailable for fresh authorization")
			return
		}
		if status, code, msg := s.rolloutResumeAuthorized(r.Context(), p, occ, now); status != 0 {
			writeError(w, status, code, msg)
			return
		}
		target.Paused = false
		target.PauseReason = ""
		target.ResumedBy = actor
		target.ResumedAt = &now
		if target.CurrentStage < len(target.States) {
			st := &target.States[target.CurrentStage]
			if st.Status == "paused" {
				st.Status = "running"
				if st.CampaignID == "" {
					st.Status = "pending"
				}
				st.HoldReasons = nil
			}
		}
		if err := s.saveRolloutState(r.Context(), occ, now); err != nil {
			writeError(w, http.StatusInternalServerError, "rollout_error", err.Error())
			return
		}
		s.audit(r, "patch.rollout_update_resume", occ.ID, fmt.Sprintf("update=%s revision=%s fresh admin review: %s", target.UpdateID, target.Revision, strings.TrimSpace(body.Reason)))
		_ = s.evaluateRolloutRings(r.Context(), now)
	}
	if updated, gerr := s.patchPolicies.GetOccurrence(r.Context(), occ.ID); gerr == nil {
		occ = updated
	}
	writeJSON(w, http.StatusOK, buildRolloutView(occ))
}
