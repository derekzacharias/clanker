package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/auth"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/patchplan"
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
)

func (s *Server) actorRole(r *http.Request) string {
	method, sess := s.authenticate(r)
	switch method {
	case authViaCookie:
		if s.auth != nil {
			if u, err := s.auth.PublicUserFor(sess.Username); err == nil {
				return string(u.Role)
			}
		}
		return string(sess.Role)
	case authViaToken:
		return string(auth.RoleAdmin)
	default:
		if !s.authRequired() {
			return string(auth.RoleAdmin)
		}
		return ""
	}
}

func (s *Server) deploymentRequesterState(requester string) (role string, active bool) {
	requester = strings.TrimSpace(requester)
	if requester == tokenPrincipalName {
		if !s.authRequired() || s.opts.Token != "" {
			return string(auth.RoleAdmin), true
		}
		return "", false
	}
	if s.auth != nil {
		u, err := s.auth.PublicUserFor(requester)
		if err != nil || u.Disabled {
			return "", false
		}
		return string(u.Role), true
	}
	if !s.authRequired() {
		return string(auth.RoleAdmin), true
	}
	return "", false
}

func deploymentPreviewBlockers(manifest DeploymentPreviewManifest, rec *patchops.DeploymentPreviewRecord, now time.Time, enabled bool, reason string) ([]string, map[string]string, bool) {
	blockers := []string{}
	reasons := map[string]string{}
	if !enabled {
		blockers = append(blockers, "managed_execution_disabled")
		reasons["managed_execution_disabled"] = reason
	}
	if len(manifest.Targets) == 0 {
		blockers = append(blockers, "no_eligible_targets")
		reasons["no_eligible_targets"] = "no frozen eligible targets remain in this preview; adjust the selection and create a fresh preview"
	}
	if !now.Before(manifest.ExpiresAt) {
		blockers = append(blockers, "preview_expired")
		reasons["preview_expired"] = "preview expired at " + manifest.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if manifest.Schedule.WindowEnd.After(manifest.ExpiresAt) {
		blockers = append(blockers, "maintenance_window_outlives_preview")
		reasons["maintenance_window_outlives_preview"] = "maintenance window ends after the preview manifest expiry; create a preview with a later expires_in_minutes"
	}
	if rec != nil {
		switch rec.State {
		case patchops.PreviewStateConfirmed:
			blockers = append(blockers, "preview_already_confirmed")
			reasons["preview_already_confirmed"] = "preview was already confirmed; repeated identical confirmation returns the existing deployment"
		case patchops.PreviewStateConfirming:
			blockers = append(blockers, "preview_confirmation_in_progress")
			reasons["preview_confirmation_in_progress"] = "another confirmation attempt is in progress"
		}
	}
	return blockers, reasons, len(blockers) == 0
}

func (s *Server) deploymentPreviewResponse(manifest DeploymentPreviewManifest, manifestJSON string, rec *patchops.DeploymentPreviewRecord, now time.Time) DeploymentPreviewResponse {
	enabled, reason := s.managedPatchEnabled()
	blockers, reasons, confirmable := deploymentPreviewBlockers(manifest, rec, now, enabled, reason)
	resp := DeploymentPreviewResponse{
		PreviewID: manifest.ID, Manifest: manifest, ManifestDigest: manifest.Digest, Preview: manifest,
		ManifestJSON: manifestJSON, ExpiresAt: manifest.ExpiresAt,
		Expired: !now.Before(manifest.ExpiresAt), Confirmable: confirmable,
		Blockers: blockers, BlockerReasons: reasons, Notice: deploymentPreviewNotice,
	}
	if rec != nil {
		resp.State = rec.State
		if rec.State == patchops.PreviewStateConfirmed || rec.State == patchops.PreviewStateConfirming {
			resp.DeploymentID = rec.CampaignID
			resp.CampaignID = rec.CampaignID
			resp.OperationIDs = append([]string(nil), rec.OperationIDs...)
			resp.ConfirmedAt = rec.ConfirmedAt
			resp.ConfirmedBy = rec.ConfirmActor
		}
	}
	return resp
}

func (s *Server) handleDeploymentPreviewCreate(w http.ResponseWriter, r *http.Request) {
	if s.updates == nil {
		writeError(w, http.StatusServiceUnavailable, "updates_unavailable", "update domain store is unavailable")
		return
	}
	if s.patchops == nil {
		writeError(w, http.StatusServiceUnavailable, "patch_store_unavailable", "managed patch store is unavailable")
		return
	}
	var body DeploymentPreviewRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&body); err != nil {
		if errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_request", "request body is required")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return
	}
	now := s.opts.Now().UTC()
	normalized, err := deploymentNormalizeSelection(body, now)
	if err != nil {
		if !writeDeploymentPreviewError(w, err) {
			writeError(w, http.StatusBadRequest, "invalid_selection", err.Error())
		}
		return
	}
	ttl := deploymentPreviewDefaultTTL
	if normalized.ExpiresInMinutes != nil {
		mins := *normalized.ExpiresInMinutes
		if mins < 1 || time.Duration(mins)*time.Minute > deploymentPreviewMaxTTL {
			writeError(w, http.StatusBadRequest, "invalid_expiry", "expires_in_minutes must be between 1 and 1440")
			return
		}
		ttl = time.Duration(mins) * time.Minute
	}
	policy := s.loadPatchPolicy(r.Context())
	schedule, err := resolveDeploymentSchedule(normalized, policy, now)
	if err != nil {
		if !writeDeploymentPreviewError(w, err) {
			writeError(w, http.StatusBadRequest, "invalid_schedule", err.Error())
		}
		return
	}
	id, err := deploymentPreviewID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "preview_error", err.Error())
		return
	}
	actor := s.actorName(r)
	role := s.actorRole(r)
	if role == "" {
		role = string(auth.RoleViewer)
	}
	expires := now.Add(ttl)
	if normalized.ExpiresInMinutes == nil && expires.Before(schedule.WindowEnd) {
		// A default preview remains valid through its proposed maintenance
		// window so confirmed execution is not invalidated mid-window.
		expires = schedule.WindowEnd.UTC()
	}
	meta := deploymentBuildMeta{ID: id, CreatedAt: now, ExpiresAt: expires, Requester: actor, RequesterRole: role, Schedule: schedule}
	manifest, err := s.buildDeploymentManifest(r.Context(), normalized, meta)
	if err != nil {
		if !writeDeploymentPreviewError(w, err) {
			writeError(w, http.StatusInternalServerError, "preview_error", err.Error())
		}
		return
	}
	if normalized.UpdateSnapshotVersion != "" && normalized.UpdateSnapshotVersion != manifest.Scope.UpdateSnapshotVersion {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "update snapshot changed; refresh the updates list before previewing",
			"code":  "snapshot_drift", "snapshot": "updates",
			"expected_snapshot_version": normalized.UpdateSnapshotVersion,
			"current_snapshot_version":  manifest.Scope.UpdateSnapshotVersion,
		})
		return
	}
	if normalized.EndpointSnapshotVersion != "" && normalized.EndpointSnapshotVersion != manifest.Scope.EndpointSnapshotVersion {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "endpoint snapshot changed; refresh the endpoint list before previewing",
			"code":  "snapshot_drift", "snapshot": "endpoints",
			"expected_snapshot_version": normalized.EndpointSnapshotVersion,
			"current_snapshot_version":  manifest.Scope.EndpointSnapshotVersion,
		})
		return
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "preview_error", err.Error())
		return
	}
	reqJSON, err := json.Marshal(normalized)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "preview_error", err.Error())
		return
	}
	rec := patchops.DeploymentPreviewRecord{
		ID: manifest.ID, Digest: manifest.Digest, ManifestJSON: string(manifestJSON), RequestJSON: string(reqJSON),
		Requester: actor, RequesterRole: role, CreatedAt: now, ExpiresAt: expires, State: patchops.PreviewStateReady,
		UpdatedAt: now,
	}
	if err := s.patchops.SaveDeploymentPreview(r.Context(), rec); err != nil {
		writeError(w, http.StatusInternalServerError, "preview_store_error", err.Error())
		return
	}
	s.audit(r, "patch.deployment_preview_create", manifest.ID, fmt.Sprintf("updates=%d endpoints=%d targets=%d exclusions=%d policy=%s expires=%s",
		manifest.Summary.SelectedUpdates, manifest.Summary.SelectedEndpoints, len(manifest.Targets), len(manifest.Exclusions),
		manifest.PolicyRevision, manifest.ExpiresAt.Format(time.RFC3339)))
	resp := s.deploymentPreviewResponse(manifest, string(manifestJSON), &rec, now)
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleDeploymentPreviewGet(w http.ResponseWriter, r *http.Request) {
	if s.patchops == nil {
		writeError(w, http.StatusServiceUnavailable, "patch_store_unavailable", "managed patch store is unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	rec, err := s.patchops.GetDeploymentPreview(r.Context(), id)
	if errors.Is(err, patchops.ErrPreviewNotFound) {
		writeError(w, http.StatusNotFound, "preview_not_found", "no deployment preview with that identifier")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "preview_error", err.Error())
		return
	}
	var manifest DeploymentPreviewManifest
	if err := json.Unmarshal([]byte(rec.ManifestJSON), &manifest); err != nil {
		writeError(w, http.StatusInternalServerError, "preview_integrity_failed", "stored preview manifest is not valid JSON")
		return
	}
	if manifest.Digest != rec.Digest || deploymentManifestDigest(manifest) != rec.Digest {
		writeError(w, http.StatusConflict, "preview_integrity_failed", "stored preview manifest digest does not match its immutable digest")
		return
	}
	resp := s.deploymentPreviewResponse(manifest, rec.ManifestJSON, &rec, s.opts.Now().UTC())
	writeJSON(w, http.StatusOK, resp)
}

func deploymentGetConfirmation(w http.ResponseWriter, r *http.Request) (string, DeploymentConfirmRequest, bool) {
	var body DeploymentConfirmRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	if err := dec.Decode(&body); err != nil {
		if errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_request", "request body is required")
			return "", body, false
		}
		writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
		return "", body, false
	}
	pathID := strings.TrimSpace(r.PathValue("id"))
	bodyID := strings.TrimSpace(body.PreviewID)
	if pathID != "" && bodyID != "" && !strings.EqualFold(pathID, bodyID) {
		writeError(w, http.StatusBadRequest, "preview_id_mismatch", "preview_id in the body does not match the URL preview id")
		return "", body, false
	}
	id := pathID
	if id == "" {
		id = bodyID
	}
	if id == "" {
		writeError(w, http.StatusBadRequest, "preview_id_required", "preview_id is required")
		return "", body, false
	}
	body.PreviewID = id
	return id, body, true
}

func (s *Server) handleDeploymentConfirmByID(w http.ResponseWriter, r *http.Request) {
	id, body, ok := deploymentGetConfirmation(w, r)
	if !ok {
		return
	}
	s.confirmDeploymentPreview(w, r, id, body)
}

func (s *Server) handleDeploymentConfirmBody(w http.ResponseWriter, r *http.Request) {
	id, body, ok := deploymentGetConfirmation(w, r)
	if !ok {
		return
	}
	s.confirmDeploymentPreview(w, r, id, body)
}

func deploymentConfirmationDigest(previewID, manifestDigest string, sched DeploymentSchedule) string {
	scheduled := ""
	if sched.ScheduledFor != nil && !sched.ScheduledFor.IsZero() {
		scheduled = sched.ScheduledFor.UTC().Format(time.RFC3339)
	}
	raw, _ := json.Marshal(map[string]string{
		"v": "1", "preview_id": previewID, "manifest_digest": manifestDigest,
		"window_start":  sched.WindowStart.UTC().Format(time.RFC3339),
		"window_end":    sched.WindowEnd.UTC().Format(time.RFC3339),
		"scheduled_for": scheduled, "reboot_policy": sched.RebootPolicy, "name": sched.Name,
	})
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func deploymentWriteConflict(w http.ResponseWriter, status int, payload DeploymentConflictResponse) {
	if payload.Error == "" {
		payload.Error = payload.Code
	}
	writeJSON(w, status, payload)
}

func deploymentScheduleChangeDiff(before DeploymentSchedule, after DeploymentSchedule, change string) *DeploymentPreviewDiff {
	b := before
	a := after
	return &DeploymentPreviewDiff{
		Changed: true, RequiresFreshPreview: true, ScheduleChanged: true,
		ScheduleBefore: &b, ScheduleAfter: &a,
		Changes: []string{change},
	}
}

func deploymentPreviewDiff(stored, current DeploymentPreviewManifest, currentRequesterRole string, requesterActive bool) *DeploymentPreviewDiff {
	diff := &DeploymentPreviewDiff{Changed: false, RequiresFreshPreview: false, Changes: []string{}}
	if !requesterActive || stored.RequesterRole != currentRequesterRole {
		diff.RequesterChanged = true
		diff.RequesterBefore = stored.RequesterRole
		diff.RequesterAfter = currentRequesterRole
		if !requesterActive {
			diff.RequesterAfter = "inactive"
			diff.Changes = append(diff.Changes, fmt.Sprintf("preview requester %s is no longer active or eligible", stored.Requester))
		} else {
			diff.Changes = append(diff.Changes, fmt.Sprintf("preview requester role changed from %s to %s", stored.RequesterRole, currentRequesterRole))
		}
	}
	if stored.PolicyRevision != current.PolicyRevision {
		diff.PolicyRevisionChanged = true
		diff.PolicyRevisionBefore, diff.PolicyRevisionAfter = stored.PolicyRevision, current.PolicyRevision
		diff.Changes = append(diff.Changes, fmt.Sprintf("policy revision changed from %s to %s", stored.PolicyRevision, current.PolicyRevision))
	}
	if stored.Scope.EndpointSnapshotVersion != current.Scope.EndpointSnapshotVersion ||
		stored.Scope.UpdateSnapshotVersion != current.Scope.UpdateSnapshotVersion {
		diff.SnapshotChanged = true
		diff.EndpointSnapshotBefore, diff.EndpointSnapshotAfter = stored.Scope.EndpointSnapshotVersion, current.Scope.EndpointSnapshotVersion
		diff.UpdateSnapshotBefore, diff.UpdateSnapshotAfter = stored.Scope.UpdateSnapshotVersion, current.Scope.UpdateSnapshotVersion
		if stored.Scope.EndpointSnapshotVersion != current.Scope.EndpointSnapshotVersion {
			diff.Changes = append(diff.Changes, "endpoint snapshot changed")
		}
		if stored.Scope.UpdateSnapshotVersion != current.Scope.UpdateSnapshotVersion {
			diff.Changes = append(diff.Changes, "update snapshot changed")
		}
	}
	beforeEndpoints := append([]string(nil), stored.Scope.SelectedEndpointIDs...)
	afterEndpoints := append([]string(nil), current.Scope.SelectedEndpointIDs...)
	epAdded, epRemoved := deploymentStringSetDelta(beforeEndpoints, afterEndpoints)
	if len(epAdded) > 0 || len(epRemoved) > 0 {
		diff.ScopeChanged = true
		diff.SelectedEndpointsAdded, diff.SelectedEndpointsRemoved = epAdded, epRemoved
		diff.Changes = append(diff.Changes, fmt.Sprintf("selected endpoints changed: %d added, %d removed", len(epAdded), len(epRemoved)))
	}
	beforeUpdates := append([]string(nil), stored.Scope.SelectedUpdateIDs...)
	afterUpdates := append([]string(nil), current.Scope.SelectedUpdateIDs...)
	uAdded, uRemoved := deploymentStringSetDelta(beforeUpdates, afterUpdates)
	if len(uAdded) > 0 || len(uRemoved) > 0 {
		diff.ScopeChanged = true
		diff.SelectedUpdatesAdded, diff.SelectedUpdatesRemoved = uAdded, uRemoved
		diff.Changes = append(diff.Changes, fmt.Sprintf("selected updates changed: %d added, %d removed", len(uAdded), len(uRemoved)))
	}
	// Targets: added, removed and field-level changed.
	beforeTargets := map[string]DeploymentTarget{}
	for _, t := range stored.Targets {
		beforeTargets[t.TargetKey] = t
	}
	afterTargets := map[string]DeploymentTarget{}
	for _, t := range current.Targets {
		afterTargets[t.TargetKey] = t
	}
	addedKeys := []string{}
	for key := range afterTargets {
		if _, ok := beforeTargets[key]; !ok {
			addedKeys = append(addedKeys, key)
		}
	}
	removedKeys := []string{}
	for key := range beforeTargets {
		if _, ok := afterTargets[key]; !ok {
			removedKeys = append(removedKeys, key)
		}
	}
	sort.Strings(addedKeys)
	sort.Strings(removedKeys)
	for _, key := range addedKeys {
		t := afterTargets[key]
		diff.TargetsAdded = append(diff.TargetsAdded, DeploymentTargetDelta{TargetKey: key, EndpointID: t.EndpointID, CatalogID: t.CatalogID, UpdateID: t.UpdateID, Host: t.Host, ActionID: t.ActionID})
	}
	for _, key := range removedKeys {
		t := beforeTargets[key]
		diff.TargetsRemoved = append(diff.TargetsRemoved, DeploymentTargetDelta{TargetKey: key, EndpointID: t.EndpointID, CatalogID: t.CatalogID, UpdateID: t.UpdateID, Host: t.Host, ActionID: t.ActionID})
	}
	if len(addedKeys) > 0 || len(removedKeys) > 0 {
		diff.ScopeChanged = true
		diff.Changes = append(diff.Changes, fmt.Sprintf("eligible targets changed: %d added, %d removed", len(addedKeys), len(removedKeys)))
	}
	commonKeys := make([]string, 0)
	for key := range beforeTargets {
		if _, ok := afterTargets[key]; ok {
			commonKeys = append(commonKeys, key)
		}
	}
	sort.Strings(commonKeys)
	for _, key := range commonKeys {
		a, b := beforeTargets[key], afterTargets[key]
		fields := deploymentTargetFieldChanges(a, b)
		if len(fields) == 0 {
			continue
		}
		diff.TargetsChanged = append(diff.TargetsChanged, DeploymentTargetChange{
			TargetKey: key, EndpointID: b.EndpointID, CatalogID: b.CatalogID, UpdateID: b.UpdateID, Fields: fields,
		})
		names := make([]string, 0, len(fields))
		for _, f := range fields {
			names = append(names, f.Field)
		}
		diff.Changes = append(diff.Changes, fmt.Sprintf("target %s changed: %s", key, strings.Join(names, ", ")))
	}
	// Exclusions: compare full canonical JSON.
	beforeEx := map[string]DeploymentExclusion{}
	for _, ex := range stored.Exclusions {
		raw, _ := json.Marshal(ex)
		beforeEx[string(raw)] = ex
	}
	afterEx := map[string]DeploymentExclusion{}
	for _, ex := range current.Exclusions {
		raw, _ := json.Marshal(ex)
		afterEx[string(raw)] = ex
	}
	exAddedKeys, exRemovedKeys := []string{}, []string{}
	for key := range afterEx {
		if _, ok := beforeEx[key]; !ok {
			exAddedKeys = append(exAddedKeys, key)
		}
	}
	for key := range beforeEx {
		if _, ok := afterEx[key]; !ok {
			exRemovedKeys = append(exRemovedKeys, key)
		}
	}
	sort.Strings(exAddedKeys)
	sort.Strings(exRemovedKeys)
	for _, key := range exAddedKeys {
		diff.ExclusionsAdded = append(diff.ExclusionsAdded, afterEx[key])
	}
	for _, key := range exRemovedKeys {
		diff.ExclusionsRemoved = append(diff.ExclusionsRemoved, beforeEx[key])
	}
	if len(exAddedKeys) > 0 || len(exRemovedKeys) > 0 {
		diff.Changes = append(diff.Changes, fmt.Sprintf("exclusions changed: %d added, %d removed", len(exAddedKeys), len(exRemovedKeys)))
	}
	beforeGroupJSON, _ := json.Marshal([]any{stored.Scope.GroupRefs, stored.Scope.ExcludeGroupRefs})
	afterGroupJSON, _ := json.Marshal([]any{current.Scope.GroupRefs, current.Scope.ExcludeGroupRefs})
	if string(beforeGroupJSON) != string(afterGroupJSON) {
		diff.GroupRefsChanged = true
		diff.GroupRefsBefore = append([]DeploymentGroupRef(nil), stored.Scope.GroupRefs...)
		diff.GroupRefsAfter = append([]DeploymentGroupRef(nil), current.Scope.GroupRefs...)
		diff.ExcludeGroupRefsBefore = append([]DeploymentGroupRef(nil), stored.Scope.ExcludeGroupRefs...)
		diff.ExcludeGroupRefsAfter = append([]DeploymentGroupRef(nil), current.Scope.ExcludeGroupRefs...)
		diff.Changes = append(diff.Changes, "endpoint group selection rules, revision, or archive state changed")
	}
	if !deploymentCanariesEqual(stored.Canaries, current.Canaries) {
		b, a := stored.Canaries, current.Canaries
		diff.CanariesBefore, diff.CanariesAfter = &b, &a
		diff.Changes = append(diff.Changes, "canary list or shortfall changed")
	}
	if !deploymentBatchesEqual(stored.Batches, current.Batches) {
		diff.Changes = append(diff.Changes, "batch plan changed")
	}
	if len(diff.Changes) > 0 || diff.RequesterChanged || diff.PolicyRevisionChanged || diff.SnapshotChanged ||
		diff.ScopeChanged || len(diff.TargetsAdded) > 0 || len(diff.TargetsRemoved) > 0 ||
		len(diff.TargetsChanged) > 0 || len(diff.ExclusionsAdded) > 0 || len(diff.ExclusionsRemoved) > 0 ||
		diff.CanariesBefore != nil || diff.GroupRefsChanged {
		diff.Changed = true
		diff.RequiresFreshPreview = true
	}
	return diff
}

func deploymentStringSetDelta(before, after []string) (added, removed []string) {
	bm := map[string]bool{}
	for _, v := range before {
		bm[v] = true
	}
	am := map[string]bool{}
	for _, v := range after {
		am[v] = true
	}
	for v := range am {
		if !bm[v] {
			added = append(added, v)
		}
	}
	for v := range bm {
		if !am[v] {
			removed = append(removed, v)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

func deploymentTargetFieldChanges(a, b DeploymentTarget) []DeploymentTargetFieldChange {
	rawA, _ := json.Marshal(a)
	rawB, _ := json.Marshal(b)
	var mapA, mapB map[string]any
	_ = json.Unmarshal(rawA, &mapA)
	_ = json.Unmarshal(rawB, &mapB)
	fields := make([]string, 0, len(mapA)+len(mapB))
	seen := map[string]bool{}
	for k := range mapA {
		if k == "target_key" || seen[k] {
			continue
		}
		seen[k] = true
		fields = append(fields, k)
	}
	for k := range mapB {
		if k == "target_key" || seen[k] {
			continue
		}
		seen[k] = true
		fields = append(fields, k)
	}
	sort.Strings(fields)
	out := []DeploymentTargetFieldChange{}
	for _, field := range fields {
		va, vb := mapA[field], mapB[field]
		ja, _ := json.Marshal(va)
		jb, _ := json.Marshal(vb)
		if string(ja) != string(jb) {
			out = append(out, DeploymentTargetFieldChange{Field: field, Before: va, After: vb})
		}
	}
	return out
}

func deploymentCanariesEqual(a, b DeploymentCanaries) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

func deploymentBatchesEqual(a, b []DeploymentBatch) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

func (s *Server) deploymentConfirmResponse(rec patchops.DeploymentPreviewRecord, manifest DeploymentPreviewManifest, idempotent bool) DeploymentConfirmResponse {
	campaignState := ""
	if s.patchops != nil && rec.CampaignID != "" {
		if c, err := s.patchops.GetCampaign(context.Background(), rec.CampaignID); err == nil {
			campaignState = c.State
		}
	}
	confirmedAt := manifest.CreatedAt
	if rec.ConfirmedAt != nil {
		confirmedAt = *rec.ConfirmedAt
	}
	by := rec.ConfirmActor
	if by == "" {
		by = rec.Requester
	}
	notice := "Deployment confirmed from the immutable preview manifest and translated into the existing patchops operation/campaign queue."
	if idempotent {
		notice = "Repeated identical confirmation returned the existing deployment; no duplicate operations or tasks were created."
	}
	return DeploymentConfirmResponse{
		PreviewID: manifest.ID, ManifestDigest: rec.Digest, DeploymentID: rec.CampaignID,
		CampaignID: rec.CampaignID, CampaignState: campaignState,
		OperationIDs: append([]string(nil), rec.OperationIDs...), Confirmed: true, Idempotent: idempotent,
		ConfirmedBy: by, ConfirmedAt: confirmedAt.UTC(),
		WindowStart: manifest.Schedule.WindowStart.UTC(), WindowEnd: manifest.Schedule.WindowEnd.UTC(),
		ScheduledFor: manifest.Schedule.ScheduledFor, RebootPolicy: manifest.Schedule.RebootPolicy,
		CanaryCount: manifest.Canaries.Resolved, CanaryShortfall: manifest.Canaries.Shortfall, Notice: notice,
	}
}

func deploymentOperationRequest(manifest DeploymentPreviewManifest, target DeploymentTarget, actor string) (patchops.OperationRequest, error) {
	candidate := patchplan.UpdateCandidateInput{
		Asset: target.Host, Provider: target.Provider, Platform: target.Platform,
		UpdateID: target.UpdateID, Revision: target.Revision, PackageName: target.PackageName,
		Architecture: target.PackageArchitecture, KB: target.KB, TargetVersion: target.TargetVersion,
		TargetBuild: target.TargetBuild, Product: target.Product, Title: target.Title, Vendor: target.Vendor,
		Severity: target.Severity, Source: target.Source, InstalledVersion: target.InstalledVersion,
		OfferedVersion: target.OfferedVersion, Classifications: target.Classifications, CVEs: target.CVEs,
		ExpectedRestart: target.RestartRequired,
	}
	plan := patchplan.Build(patchplan.InputFromUpdateCandidate(candidate))
	platform, kind, manager, reason, ok := managedPlanTarget(plan)
	if !ok {
		return patchops.OperationRequest{}, fmt.Errorf("frozen target %s is no longer a supported managed plan: %s", target.TargetKey, reason)
	}
	if platform != target.Platform || kind != target.Kind || manager != target.Manager || plan.ActionID != target.ActionID ||
		strings.TrimSpace(plan.Target) != strings.TrimSpace(target.TargetVersion) ||
		strings.TrimSpace(plan.TargetBuild) != strings.TrimSpace(target.TargetBuild) ||
		strings.TrimSpace(plan.KB) != strings.TrimSpace(target.KB) ||
		strings.TrimSpace(plan.ApplicationID) != strings.TrimSpace(target.ApplicationID) ||
		strings.TrimSpace(plan.ApplicationChannel) != strings.TrimSpace(target.ApplicationChannel) {
		return patchops.OperationRequest{}, fmt.Errorf("frozen target %s does not reproduce its immutable plan", target.TargetKey)
	}
	plan.DeploymentManifestID = manifest.ID
	plan.DeploymentManifestDigest = manifest.Digest
	plan.DeploymentManifestExpiresAt = manifest.ExpiresAt.UTC().Format(time.RFC3339)
	return patchops.OperationRequest{
		ActionID: target.ActionID, ActionKey: plan.ActionKey, ActionLabel: plan.Title,
		Asset: target.Host, AgentID: target.AgentID, Platform: target.Platform, Kind: target.Kind, Manager: target.Manager,
		PackageName: target.PackageName, InstalledVersion: target.InstalledVersion,
		TargetVersion: target.TargetVersion, TargetBuild: target.TargetBuild, KB: target.KB,
		RestartRequired: target.RestartRequired, PlanJSON: remediate.EncodePlanJSON(plan),
		ItemIDs: []string{}, RequestedBy: actor,
	}, nil
}

func (s *Server) cleanupDeploymentOperations(opIDs []string, actor string) {
	if len(opIDs) == 0 || s.patchops == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, id := range opIDs {
		_, _ = s.patchops.CancelOperation(ctx, id, actor)
	}
}

func (s *Server) confirmDeploymentPreview(w http.ResponseWriter, r *http.Request, id string, body DeploymentConfirmRequest) {
	role := s.actorRole(r)
	if role == "" || !auth.Role(role).Allows(auth.PermAdmin) {
		writeError(w, http.StatusForbidden, "approver_role_required", "deployment confirmation requires an authorized administrator role")
		return
	}
	enabled, disabledReason := s.managedPatchEnabled()
	if !enabled {
		writeError(w, http.StatusConflict, "managed_execution_disabled", disabledReason)
		return
	}
	if s.patchops == nil {
		writeError(w, http.StatusServiceUnavailable, "patch_store_unavailable", "managed patch store is unavailable")
		return
	}
	rec, err := s.patchops.GetDeploymentPreview(r.Context(), id)
	if errors.Is(err, patchops.ErrPreviewNotFound) {
		writeError(w, http.StatusNotFound, "preview_not_found", "no deployment preview with that identifier")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "preview_error", err.Error())
		return
	}
	var manifest DeploymentPreviewManifest
	if err := json.Unmarshal([]byte(rec.ManifestJSON), &manifest); err != nil {
		writeError(w, http.StatusConflict, "manifest_integrity_failed", "stored preview manifest is not valid JSON")
		return
	}
	if manifest.Digest != rec.Digest || deploymentManifestDigest(manifest) != rec.Digest {
		writeError(w, http.StatusConflict, "manifest_integrity_failed", "stored preview manifest digest does not match its immutable digest")
		return
	}
	providedDigest := strings.TrimSpace(body.ManifestDigest)
	if providedDigest == "" {
		writeError(w, http.StatusBadRequest, "manifest_reference_required", "manifest_digest from the preview response is required to confirm a deployment")
		return
	}
	if len(providedDigest) != len(rec.Digest) || subtle.ConstantTimeCompare([]byte(providedDigest), []byte(rec.Digest)) != 1 {
		deploymentWriteConflict(w, http.StatusConflict, DeploymentConflictResponse{
			Error: "manifest digest does not match the stored preview manifest; create a fresh preview",
			Code:  "manifest_digest_mismatch", PreviewID: manifest.ID, ManifestDigest: rec.Digest,
			Reason: "tampered_or_wrong_manifest", RequiresFreshPreview: true,
		})
		return
	}
	now := s.opts.Now().UTC()
	// Explicit attempt-specific maintenance window is required. It may not alter
	// the frozen schedule; a differing window requires a fresh preview.
	if strings.TrimSpace(body.WindowStart) == "" || strings.TrimSpace(body.WindowEnd) == "" {
		writeError(w, http.StatusBadRequest, "maintenance_window_required", "confirmation requires explicit window_start and window_end matching the preview manifest")
		return
	}
	start, serr := time.Parse(time.RFC3339, strings.TrimSpace(body.WindowStart))
	if serr != nil {
		writeError(w, http.StatusBadRequest, "invalid_schedule", "window_start must be RFC3339")
		return
	}
	end, eerr := time.Parse(time.RFC3339, strings.TrimSpace(body.WindowEnd))
	if eerr != nil || !end.After(start) {
		writeError(w, http.StatusBadRequest, "invalid_schedule", "window_end must be RFC3339 and after window_start")
		return
	}
	start, end = start.UTC(), end.UTC()
	requestedSched := manifest.Schedule
	scheduleChanged := false
	if !start.Equal(manifest.Schedule.WindowStart.UTC()) || !end.Equal(manifest.Schedule.WindowEnd.UTC()) {
		requestedSched.WindowStart, requestedSched.WindowEnd = start, end
		scheduleChanged = true
	}
	if body.ScheduledFor != nil {
		raw := strings.TrimSpace(*body.ScheduledFor)
		var scheduled *time.Time
		if raw != "" {
			t, perr := time.Parse(time.RFC3339, raw)
			if perr != nil {
				writeError(w, http.StatusBadRequest, "invalid_schedule", "scheduled_for must be RFC3339")
				return
			}
			u := t.UTC()
			scheduled = &u
		}
		same := (scheduled == nil && manifest.Schedule.ScheduledFor == nil) ||
			(scheduled != nil && manifest.Schedule.ScheduledFor != nil && scheduled.Equal(*manifest.Schedule.ScheduledFor))
		if !same {
			requestedSched.ScheduledFor = scheduled
			scheduleChanged = true
		}
	}
	if raw := strings.ToLower(strings.TrimSpace(body.RebootPolicy)); raw != "" {
		switch raw {
		case "manual", "defer", "automatic":
		default:
			writeError(w, http.StatusBadRequest, "invalid_schedule", "reboot_policy must be manual, defer or automatic")
			return
		}
		if raw != manifest.Schedule.RebootPolicy {
			requestedSched.RebootPolicy = raw
			scheduleChanged = true
		}
	}
	if scheduleChanged {
		diff := deploymentScheduleChangeDiff(manifest.Schedule, requestedSched,
			fmt.Sprintf("confirmation schedule does not match the frozen preview schedule (window %s..%s, reboot %s)",
				manifest.Schedule.WindowStart.Format(time.RFC3339), manifest.Schedule.WindowEnd.Format(time.RFC3339), manifest.Schedule.RebootPolicy))
		deploymentWriteConflict(w, http.StatusConflict, DeploymentConflictResponse{
			Error: "confirmation schedule differs from the immutable preview; create a fresh preview",
			Code:  "preview_stale", PreviewID: manifest.ID, ManifestDigest: rec.Digest,
			Reason: "schedule_changed", RequiresFreshPreview: true, Diff: diff,
		})
		return
	}
	if rec.State == patchops.PreviewStateConfirmed {
		confDigest := deploymentConfirmationDigest(manifest.ID, rec.Digest, manifest.Schedule)
		if rec.ConfirmationDigest != confDigest {
			deploymentWriteConflict(w, http.StatusConflict, DeploymentConflictResponse{
				Error: "preview was already confirmed with different confirmation parameters",
				Code:  "preview_already_confirmed", PreviewID: manifest.ID, ManifestDigest: rec.Digest,
				Reason: "confirmation_parameters_changed", ExistingDeploymentID: rec.CampaignID, ExistingCampaignID: rec.CampaignID,
			})
			return
		}
		writeJSON(w, http.StatusOK, s.deploymentConfirmResponse(rec, manifest, true))
		return
	}
	if !now.Before(manifest.ExpiresAt) {
		exp := manifest.ExpiresAt
		deploymentWriteConflict(w, http.StatusConflict, DeploymentConflictResponse{
			Error: "deployment preview has expired; create a fresh preview", Code: "preview_expired",
			PreviewID: manifest.ID, ManifestDigest: rec.Digest, Reason: "preview_expired", ExpiresAt: &exp,
			RequiresFreshPreview: true,
		})
		return
	}
	if manifest.Schedule.WindowEnd.After(manifest.ExpiresAt) {
		exp := manifest.ExpiresAt
		deploymentWriteConflict(w, http.StatusConflict, DeploymentConflictResponse{
			Error: "maintenance window outlives the expiring preview manifest; create a fresh preview with a later expiry",
			Code:  "window_exceeds_manifest_expiry", PreviewID: manifest.ID, ManifestDigest: rec.Digest,
			Reason: "maintenance_window_outlives_preview", ExpiresAt: &exp, RequiresFreshPreview: true,
		})
		return
	}
	if !now.Before(manifest.Schedule.WindowEnd) {
		exp := manifest.Schedule.WindowEnd
		deploymentWriteConflict(w, http.StatusConflict, DeploymentConflictResponse{
			Error: "approved maintenance window has already ended; create a fresh preview", Code: "schedule_expired",
			PreviewID: manifest.ID, ManifestDigest: rec.Digest, Reason: "window_end_elapsed", ExpiresAt: &exp,
			RequiresFreshPreview: true,
		})
		return
	}
	if rec.State == patchops.PreviewStateConfirming {
		oldRec, recovered, rerr := s.patchops.RecoverStalePreviewConfirmation(r.Context(), manifest.ID, now, patchops.PreviewConfirmationLease)
		if rerr != nil {
			writeError(w, http.StatusInternalServerError, "preview_recovery_error", rerr.Error())
			return
		}
		if !recovered {
			writeError(w, http.StatusConflict, "preview_confirmation_in_progress", "another confirmation attempt is in progress; retry after its lease expires")
			return
		}
		s.cleanupDeploymentOperations(oldRec.OperationIDs, "preview_recovery")
		rec.State = patchops.PreviewStateReady
		rec.ConfirmationDigest = ""
		rec.OperationIDs = []string{}
	}
	// Requester role/freshness revalidation is part of the manifest diff.
	currentRole, requesterActive := s.deploymentRequesterState(manifest.Requester)
	if !requesterActive || currentRole != manifest.RequesterRole {
		diff := &DeploymentPreviewDiff{
			Changed: true, RequiresFreshPreview: true, RequesterChanged: true,
			RequesterBefore: manifest.RequesterRole, RequesterAfter: currentRole,
			Changes: []string{fmt.Sprintf("preview requester %s changed role or is no longer active", manifest.Requester)},
		}
		if !requesterActive {
			diff.RequesterAfter = "inactive"
		}
		deploymentWriteConflict(w, http.StatusConflict, DeploymentConflictResponse{
			Error: "preview requester role or account changed; create a fresh preview", Code: "preview_stale",
			PreviewID: manifest.ID, ManifestDigest: rec.Digest, Reason: "requester_changed",
			RequiresFreshPreview: true, Diff: diff,
		})
		return
	}
	var storedReq DeploymentPreviewRequest
	if err := json.Unmarshal([]byte(rec.RequestJSON), &storedReq); err != nil {
		writeError(w, http.StatusConflict, "manifest_integrity_failed", "stored preview request is not valid JSON")
		return
	}
	meta := deploymentBuildMeta{
		ID: manifest.ID, CreatedAt: manifest.CreatedAt, ExpiresAt: manifest.ExpiresAt,
		Requester: manifest.Requester, RequesterRole: manifest.RequesterRole, Schedule: manifest.Schedule,
		AllowArchivedGroups: true,
	}
	current, rerr := s.buildDeploymentManifest(r.Context(), storedReq, meta)
	if rerr != nil {
		current = manifest
		diff := &DeploymentPreviewDiff{
			Changed: true, RequiresFreshPreview: true,
			Changes: []string{"revalidation failed: " + rerr.Error()},
		}
		deploymentWriteConflict(w, http.StatusConflict, DeploymentConflictResponse{
			Error: "deployment preview no longer matches current state; create a fresh preview", Code: "preview_stale",
			PreviewID: manifest.ID, ManifestDigest: rec.Digest, Reason: "revalidation_error",
			RequiresFreshPreview: true, Diff: diff,
		})
		return
	}
	diff := deploymentPreviewDiff(manifest, current, currentRole, requesterActive)
	if !diff.Changed && current.Digest != rec.Digest {
		diff.Changed = true
		diff.RequiresFreshPreview = true
		diff.SnapshotChanged = true
		diff.Changes = append(diff.Changes, "immutable manifest digest changed after revalidation")
	}
	if diff.Changed {
		deploymentWriteConflict(w, http.StatusConflict, DeploymentConflictResponse{
			Error: "deployment preview no longer matches current candidate, membership, disposition or policy state; create a fresh preview",
			Code:  "preview_stale", PreviewID: manifest.ID, ManifestDigest: rec.Digest,
			Reason: "preview_changed", RequiresFreshPreview: true, Diff: diff,
		})
		return
	}
	if len(manifest.Targets) == 0 {
		deploymentWriteConflict(w, http.StatusConflict, DeploymentConflictResponse{
			Error: "preview has no frozen eligible targets; create a fresh preview with an eligible selection",
			Code:  "no_eligible_targets", PreviewID: manifest.ID, ManifestDigest: rec.Digest,
			Reason: "no_eligible_targets", RequiresFreshPreview: true,
		})
		return
	}
	confirmDigest := deploymentConfirmationDigest(manifest.ID, rec.Digest, manifest.Schedule)
	actor := s.actorName(r)
	reserved, already, berr := s.patchops.BeginPreviewConfirmation(r.Context(), manifest.ID, confirmDigest, actor, now)
	switch {
	case errors.Is(berr, patchops.ErrPreviewInProgress):
		writeError(w, http.StatusConflict, "preview_confirmation_in_progress", "another confirmation attempt is in progress; retry shortly")
		return
	case errors.Is(berr, patchops.ErrPreviewConflict):
		if existing, gerr := s.patchops.GetDeploymentPreview(r.Context(), manifest.ID); gerr == nil && existing.State == patchops.PreviewStateConfirmed {
			deploymentWriteConflict(w, http.StatusConflict, DeploymentConflictResponse{
				Error: "preview was already confirmed with different confirmation parameters",
				Code:  "preview_already_confirmed", PreviewID: manifest.ID, ManifestDigest: rec.Digest,
				Reason: "confirmation_parameters_changed", ExistingDeploymentID: existing.CampaignID,
				ExistingCampaignID: existing.CampaignID,
			})
			return
		}
		writeError(w, http.StatusConflict, "preview_conflict", "preview could not be reserved for confirmation")
		return
	case errors.Is(berr, patchops.ErrPreviewStale):
		// Another attempt left a stale lease; recover it and retry once.
		if old, recovered, rerr := s.patchops.RecoverStalePreviewConfirmation(r.Context(), manifest.ID, now, 0); rerr == nil && recovered {
			s.cleanupDeploymentOperations(old.OperationIDs, "preview_recovery")
			reserved, already, berr = s.patchops.BeginPreviewConfirmation(r.Context(), manifest.ID, confirmDigest, actor, now)
		}
	}
	if berr != nil {
		if !writeDeploymentPreviewError(w, berr) {
			writeError(w, http.StatusInternalServerError, "preview_error", berr.Error())
		}
		return
	}
	if already {
		writeJSON(w, http.StatusOK, s.deploymentConfirmResponse(reserved, manifest, true))
		return
	}
	_ = reserved
	opIDs := make([]string, 0, len(manifest.Targets))
	failAndReset := func(status int, code, message string) {
		s.cleanupDeploymentOperations(opIDs, actor)
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.patchops.ResetPreviewConfirmation(cleanCtx, manifest.ID, confirmDigest, now)
		writeError(w, status, code, message)
	}
	for _, target := range manifest.Targets {
		req, oerr := deploymentOperationRequest(manifest, target, actor)
		if oerr != nil {
			failAndReset(http.StatusConflict, "plan_mismatch", oerr.Error())
			return
		}
		op, oerr := s.patchops.RequestOperation(r.Context(), req)
		if oerr != nil {
			if errors.Is(oerr, patchops.ErrOperationExists) {
				failAndReset(http.StatusConflict, "operation_exists",
					fmt.Sprintf("an active managed operation already exists for frozen target %s (%s)", target.TargetKey, target.Host))
				return
			}
			failAndReset(http.StatusInternalServerError, "preview_confirm_error", oerr.Error())
			return
		}
		opIDs = append(opIDs, op.ID)
		if rerr := s.patchops.RecordPreviewConfirmationOperations(r.Context(), manifest.ID, confirmDigest, opIDs, now); rerr != nil {
			failAndReset(http.StatusInternalServerError, "preview_confirm_error", rerr.Error())
			return
		}
	}
	scheduled := ""
	if manifest.Schedule.ScheduledFor != nil && !manifest.Schedule.ScheduledFor.IsZero() {
		scheduled = manifest.Schedule.ScheduledFor.UTC().Format(time.RFC3339)
	}
	campaign, cerr := s.patchops.CreateCampaign(r.Context(), patchops.CampaignRequest{
		Name: manifest.Schedule.Name, OperationIDs: opIDs,
		WindowStart:  manifest.Schedule.WindowStart.UTC().Format(time.RFC3339),
		WindowEnd:    manifest.Schedule.WindowEnd.UTC().Format(time.RFC3339),
		ScheduledFor: scheduled, MaxConcurrency: manifest.Schedule.MaxConcurrency,
		CanaryCount: manifest.Canaries.Resolved, RebootPolicy: manifest.Schedule.RebootPolicy,
		StopOnFailure: manifest.Schedule.StopOnFailure, CreatedBy: actor, AllowManifestBound: true,
	})
	if cerr != nil {
		s.cleanupDeploymentOperations(opIDs, actor)
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.patchops.ResetPreviewConfirmation(cleanCtx, manifest.ID, confirmDigest, now)
		cancel()
		if errors.Is(cerr, patchops.ErrInvalidApproval) || errors.Is(cerr, patchops.ErrManifestConfirmationRequired) {
			writeError(w, http.StatusConflict, "invalid_patch_approval", cerr.Error())
			return
		}
		patchError(w, cerr)
		return
	}
	if err := s.patchops.CompletePreviewConfirmation(r.Context(), manifest.ID, confirmDigest, campaign.ID, opIDs, now); err != nil {
		// Recoverable lifecycle: retry with a bounded background context once;
		// if still unavailable the preview remains confirming and a later retry
		// after the lease cleans up recorded operations.
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err2 := s.patchops.CompletePreviewConfirmation(cleanCtx, manifest.ID, confirmDigest, campaign.ID, opIDs, now)
		cancel()
		if err2 != nil {
			writeError(w, http.StatusInternalServerError, "preview_confirm_error", err2.Error())
			return
		}
	}
	s.audit(r, "patch.deployment_preview_confirm", campaign.ID, fmt.Sprintf("preview=%s operations=%d canary=%d concurrency=%d window=%s..%s",
		manifest.ID, len(opIDs), manifest.Canaries.Resolved, manifest.Schedule.MaxConcurrency,
		manifest.Schedule.WindowStart.Format(time.RFC3339), manifest.Schedule.WindowEnd.Format(time.RFC3339)))
	s.runPatchQueue(r.Context())
	updatedRec, gerr := s.patchops.GetDeploymentPreview(r.Context(), manifest.ID)
	if gerr != nil {
		updatedRec = patchops.DeploymentPreviewRecord{
			ID: manifest.ID, Digest: rec.Digest, CampaignID: campaign.ID, OperationIDs: opIDs,
			ConfirmActor: actor, ConfirmedAt: &now,
		}
	}
	resp := s.deploymentConfirmResponse(updatedRec, manifest, false)
	if resp.ConfirmedAt.IsZero() {
		resp.ConfirmedAt = now
	}
	if resp.ConfirmedBy == "" {
		resp.ConfirmedBy = actor
	}
	writeJSON(w, http.StatusCreated, resp)
}
