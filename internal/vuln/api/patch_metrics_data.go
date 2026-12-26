package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/groups"
	"github.com/bgdnvk/clanker/internal/vuln/patchmetrics"
	"github.com/bgdnvk/clanker/internal/vuln/patchpolicies"
	"github.com/bgdnvk/clanker/internal/vuln/updates"
)

type patchRequestError struct {
	Status  int
	Code    string
	Message string
}

func (e *patchRequestError) Error() string { return e.Message }

func patchBadRequest(code, message string) error {
	return &patchRequestError{Status: http.StatusBadRequest, Code: code, Message: message}
}

type patchRiskException struct {
	Reason     string
	AcceptedBy string
	ExpiresAt  *time.Time
}

// patchSnapshotData is the one shared dataset behind the dashboard and every
// patch report so they cannot drift in identity, scope, freshness or policy
// definitions.
type patchSnapshotData struct {
	Now             time.Time
	Records         []EndpointRecord // scoped records
	IdentityRecords []EndpointRecord // full canonical set for identity resolution
	Observations    []updates.DetailedObservation
	ObsInputs       []patchmetrics.ObservationInput
	EpInputs        []patchmetrics.EndpointInput
	RecByID         map[string]EndpointRecord
	Dispositions    map[string][]updates.Disposition
	Deadlines       map[string]time.Time
	RiskAccepted    map[string]patchRiskException
	FailedOps       map[string]bool
	MissedOps       map[string]bool
	Scope           patchmetrics.Scope
	ScopeKey        string
	Policy          patchmetrics.Policy
	PolicyRecord    *patchpolicies.Policy
	SelectedGroup   *groups.Group
	Scoped          bool
	Snapshot        patchmetrics.Snapshot
}

func buildPatchRiskExceptions(ctx context.Context, db *sql.DB, now time.Time) map[string]patchRiskException {
	out := map[string]patchRiskException{}
	if db == nil {
		return out
	}
	rows, err := db.QueryContext(ctx, `SELECT upper(vulnerability_id), lower(asset), accept_reason,
		accepted_by, accept_expires_at FROM remediation_items
		WHERE lower(state) = 'risk_accepted'`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var cve, asset, reason, by string
		var expires sql.NullString
		if rows.Scan(&cve, &asset, &reason, &by, &expires) != nil {
			continue
		}
		cve = strings.ToUpper(strings.TrimSpace(cve))
		asset = strings.ToLower(strings.TrimSpace(asset))
		if cve == "" || asset == "" {
			continue
		}
		rec := patchRiskException{Reason: reason, AcceptedBy: by}
		if expires.Valid && strings.TrimSpace(expires.String) != "" {
			if t, perr := time.Parse(time.RFC3339, strings.TrimSpace(expires.String)); perr == nil {
				utc := t.UTC()
				rec.ExpiresAt = &utc
				if !utc.After(now) {
					continue // expired exception is not active evidence
				}
			}
		}
		out[cve+"|"+asset] = rec
	}
	return out
}

func patchPolicyFromConfig(p patchpolicies.Policy) patchmetrics.Policy {
	cfg := p.Config
	rule := cfg.Update
	out := patchmetrics.Policy{
		Key:                  fmt.Sprintf("patch-policy:%s:r%d", p.ID, p.Revision),
		Description:          "Required updates use patch policy " + p.Name + " (revision " + fmt.Sprint(p.Revision) + "). " + p.Description,
		Source:               fmt.Sprintf("patch_policy:%s@%d", p.ID, p.Revision),
		RequiredSeverities:   append([]string(nil), rule.Severities...),
		RequireSecurityOrCVE: rule.RequireSecurityOrCVE,
		RequireKnownCVE:      rule.RequireKnownCVE,
		KEVOnly:              rule.KEVOnly,
		Categories:           append([]string(nil), rule.Categories...),
		Providers:            append([]string(nil), rule.Providers...),
		Platforms:            append([]string(nil), rule.Platforms...),
		Vendors:              append([]string(nil), rule.Vendors...),
		Classifications:      append([]string(nil), rule.Classifications...),
		ExcludeUpdateIDs:     append([]string(nil), rule.ExcludeUpdateIDs...),
		ExcludePackages:      append([]string(nil), rule.ExcludePackages...),
	}
	return out
}

func (s *Server) resolvePatchReportPolicy(ctx context.Context, ref string) (*patchpolicies.Policy, patchmetrics.Policy, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" || ref == patchmetrics.PolicyKey {
		return nil, patchmetrics.DefaultPolicy, nil
	}
	if s.patchPolicies == nil {
		return nil, patchmetrics.Policy{}, patchBadRequest("unknown_policy", "patch policy store is unavailable")
	}
	all, err := s.patchPolicies.List(ctx, true)
	if err != nil {
		return nil, patchmetrics.Policy{}, err
	}
	var matched []patchpolicies.Policy
	for _, p := range all {
		if strings.EqualFold(strings.TrimSpace(p.ID), ref) || strings.EqualFold(strings.TrimSpace(p.Name), ref) {
			matched = append(matched, p)
		}
	}
	if len(matched) == 0 {
		return nil, patchmetrics.Policy{}, patchBadRequest("unknown_policy", "patch policy not found: "+ref)
	}
	if len(matched) > 1 {
		return nil, patchmetrics.Policy{}, patchBadRequest("ambiguous_policy", "patch policy reference matches more than one policy: "+ref)
	}
	p := matched[0]
	return &p, patchPolicyFromConfig(p), nil
}

func (s *Server) patchGroupAllowed(ctx context.Context, records []EndpointRecord, spec string) (map[string]bool, *groups.Group, *patchRequestError, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" || strings.EqualFold(spec, "all") {
		return nil, nil, nil, nil
	}
	g, matched, err := s.findEndpointGroupByRef(ctx, spec)
	if err != nil {
		return nil, nil, nil, err
	}
	if !matched {
		return nil, nil, &patchRequestError{Status: http.StatusBadRequest, Code: "unknown_group_id", Message: "endpoint group not found: " + spec}, nil
	}
	if g.Archived() {
		return nil, nil, &patchRequestError{Status: http.StatusBadRequest, Code: "group_archived", Message: "archived endpoint groups cannot be used for report scope"}, nil
	}
	res := evaluateGroup(g, groupMembersFromRecords(records))
	allowed := map[string]bool{}
	for _, m := range res.Members {
		allowed[strings.ToLower(m.ID)] = true
	}
	if !groupIsBuiltin(g.ID) && s.groups != nil {
		_ = s.groups.TouchEvaluation(ctx, g.ID, s.opts.Now())
	}
	return allowed, &g, nil, nil
}

func intersectAllowed(a, b map[string]bool) map[string]bool {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	out := map[string]bool{}
	for id := range a {
		if b[id] {
			out[id] = true
		}
	}
	return out
}

func (s *Server) loadPatchSnapshotData(ctx context.Context, groupSpec, policyRef string) (*patchSnapshotData, error) {
	if s.updates == nil {
		return nil, &patchRequestError{Status: http.StatusServiceUnavailable, Code: "updates_unavailable", Message: "update domain store is unavailable"}
	}
	records, err := s.canonicalEndpointRecords(ctx)
	if err != nil {
		return nil, err
	}
	identityRecords := records
	now := s.opts.Now().UTC()
	scope := patchmetrics.DefaultScope()
	scopeKey := scope.Type
	var selectedGroup *groups.Group
	allowed := map[string]bool(nil)

	groupAllowed, g, gerr, rawErr := s.patchGroupAllowed(ctx, records, groupSpec)
	if rawErr != nil {
		return nil, rawErr
	}
	if gerr != nil {
		return nil, gerr
	}
	if groupAllowed != nil {
		allowed = groupAllowed
		selectedGroup = g
		scope.Type = "group"
		scope.GroupID = g.ID
		scope.Label = g.Name
		scope.Note = "Metrics are scoped to the current members of endpoint group " + g.Name + " (revision " + fmt.Sprint(g.Revision) + "). Dynamic membership is evaluated at request time."
		scopeKey = "group:" + strings.ToLower(g.ID)
	}

	policyRecord, policy, perr := s.resolvePatchReportPolicy(ctx, policyRef)
	if perr != nil {
		return nil, perr
	}
	if policyRecord != nil {
		policyGroups := append([]string(nil), policyRecord.Config.GroupIDs...)
		for _, ring := range policyRecord.Config.Rings {
			policyGroups = append(policyGroups, ring.GroupIDs...)
		}
		if len(policyGroups) > 0 {
			union := map[string]bool{}
			for _, ref := range policyGroups {
				groupMap, _, gerr, rawErr := s.patchGroupAllowed(ctx, records, ref)
				if rawErr != nil {
					return nil, rawErr
				}
				if gerr != nil {
					return nil, gerr
				}
				if groupMap == nil {
					// "all" group means every canonical record.
					for i := range records {
						union[strings.ToLower(records[i].ID)] = true
					}
				} else {
					for id := range groupMap {
						union[id] = true
					}
				}
			}
			allowed = intersectAllowed(allowed, union)
		}
		if len(policyRecord.Config.ExcludeGroupIDs) > 0 {
			excluded := map[string]bool{}
			for _, ref := range policyRecord.Config.ExcludeGroupIDs {
				groupMap, _, gerr, rawErr := s.patchGroupAllowed(ctx, records, ref)
				if rawErr != nil {
					return nil, rawErr
				}
				if gerr != nil {
					return nil, gerr
				}
				if groupMap == nil {
					continue
				}
				for id := range groupMap {
					excluded[id] = true
				}
			}
			if allowed == nil {
				allowed = map[string]bool{}
				for i := range records {
					allowed[strings.ToLower(records[i].ID)] = true
				}
			}
			for id := range excluded {
				delete(allowed, id)
			}
		}
		if selectedGroup == nil && (len(policyGroups) > 0 || len(policyRecord.Config.ExcludeGroupIDs) > 0) {
			scope.Type = "policy"
			scope.Label = "Policy scope: " + policyRecord.Name
			scope.GroupID = ""
			scope.Note = "Metrics are scoped to the endpoint groups selected by patch policy " + policyRecord.Name + " (revision " + fmt.Sprint(policyRecord.Revision) + "), excluding its excluded groups."
			scopeKey = "policy:" + strings.ToLower(policyRecord.ID)
		}
	}

	scopedRecords := records
	if allowed != nil {
		scopedRecords = make([]EndpointRecord, 0, len(records))
		for i := range records {
			if allowed[strings.ToLower(records[i].ID)] {
				scopedRecords = append(scopedRecords, records[i])
			}
		}
	}

	observations, err := s.updates.AllObservations(ctx)
	if err != nil {
		return nil, fmt.Errorf("could not load update observations: %w", err)
	}
	dispositions, err := s.updates.AllDispositions(ctx)
	if err != nil {
		return nil, fmt.Errorf("could not load update dispositions: %w", err)
	}
	kevSet := buildPatchKeVSet(ctx, s.store.ReadDB())
	deadlines := buildPatchObservationDeadlines(ctx, s.store.ReadDB())
	riskAccepted := buildPatchRiskExceptions(ctx, s.store.ReadDB(), now)
	failedOps, missedOps := buildPatchOperationMaps(ctx, s.patchops)

	byAgent := map[string]EndpointRecord{}
	byID := map[string]EndpointRecord{}
	byHost := map[string][]EndpointRecord{}
	for _, rec := range identityRecords {
		byID[rec.ID] = rec
		if rec.AgentID != "" {
			byAgent[strings.ToLower(rec.AgentID)] = rec
		}
		if rec.Host != "" {
			h := strings.ToLower(rec.Host)
			byHost[h] = append(byHost[h], rec)
		}
	}
	scopedID := map[string]EndpointRecord{}
	for i := range scopedRecords {
		scopedID[scopedRecords[i].ID] = scopedRecords[i]
	}

	epInputs := make([]patchmetrics.EndpointInput, 0, len(scopedRecords))
	for i := range scopedRecords {
		rec := &scopedRecords[i]
		identity := patchMetricIdentity(rec.AgentID, rec.Host)
		osSupport := patchmetrics.OSSupportStatus(rec.OS, rec.OSVersion, now)
		if rec.Updates.Reported && rec.Updates.Status == "unsupported" {
			osSupport = "unsupported"
		}
		if strings.EqualFold(strings.TrimSpace(rec.PatchStatus), "blocked") && strings.Contains(strings.ToLower(rec.PatchEligibilityReason), "unsupported_os") {
			osSupport = "unsupported"
		}
		ep := patchmetrics.EndpointInput{
			ID: rec.ID, Host: rec.Host, AgentID: rec.AgentID, Type: rec.Type, Lifecycle: rec.Lifecycle,
			OS: rec.OS, OSVersion: rec.OSVersion, AssessmentStatus: rec.AssessmentStatus,
			UpdatesReported: rec.Updates.Reported, UpdatesStatus: rec.Updates.Status,
			RebootPendingKnown: rec.RebootPendingKnown, RebootPending: rec.RebootPending,
			IdentityConflict: rec.IdentityConflict, WindowMissed: missedOps[identity],
			PatchFailed: failedOps[identity], OSSupport: osSupport, LastSeen: rec.LastSeen,
		}
		epInputs = append(epInputs, ep)
	}

	obsInputs := make([]patchmetrics.ObservationInput, 0, len(observations))
	for _, obs := range observations {
		recID := ""
		var rec *EndpointRecord
		if obs.AgentID != "" {
			if found, ok := byAgent[strings.ToLower(obs.AgentID)]; ok {
				rec = &found
				recID = found.ID
			}
		}
		if recID == "" && strings.HasPrefix(obs.EndpointID, "agent:") {
			if found, ok := byAgent[strings.TrimPrefix(obs.EndpointID, "agent:")]; ok {
				rec = &found
				recID = found.ID
			}
		}
		hostLower := strings.ToLower(strings.TrimSpace(obs.Host))
		if recID == "" && obs.AgentID == "" && !strings.HasPrefix(obs.EndpointID, "agent:") && hostLower != "" {
			if matches := byHost[hostLower]; len(matches) == 1 {
				found := matches[0]
				rec = &found
				recID = found.ID
			}
		}
		if recID == "" {
			if obs.EndpointID != "" {
				recID = "obs:" + obs.EndpointID
			} else if hostLower != "" {
				recID = "host:" + hostLower
			}
		}
		host := obs.Host
		osLabel := ""
		if rec != nil {
			if rec.Host != "" {
				host = rec.Host
			}
			osLabel = strings.TrimSpace(rec.OS + " " + rec.OSVersion)
		}
		hostForDeadline := hostLower
		if obs.Host != "" {
			hostForDeadline = strings.ToLower(strings.TrimSpace(obs.Host))
		}
		kev := false
		var deadline *time.Time
		riskAcceptedObs := false
		for _, raw := range obs.CVEs {
			cve := strings.ToUpper(strings.TrimSpace(raw))
			if cve == "" {
				continue
			}
			if kevSet[cve] {
				kev = true
			}
			if t, ok := deadlines[cve+"|"+hostForDeadline]; ok {
				if deadline == nil || t.Before(*deadline) {
					u := t
					deadline = &u
				}
			}
			if _, ok := riskAccepted[cve+"|"+hostForDeadline]; ok {
				riskAcceptedObs = true
			}
		}
		recordsDisps := dispositions[obs.IdentityKey]
		state, _, _, _, _, _ := updates.EffectiveForEndpoint(recordsDisps, obs.Platform, func(d updates.Disposition) bool {
			if d.ScopeType != "endpoint" || d.ScopeValue == "" {
				return false
			}
			if recID != "" && strings.EqualFold(d.ScopeValue, recID) {
				return true
			}
			if strings.EqualFold(d.ScopeValue, obs.AgentID) || strings.EqualFold(d.ScopeValue, obs.EndpointID) ||
				strings.EqualFold(d.ScopeValue, obs.Host) {
				return true
			}
			if rec != nil {
				if rec.AgentID != "" && strings.EqualFold(d.ScopeValue, rec.AgentID) && (obs.AgentID == "" || strings.EqualFold(rec.AgentID, obs.AgentID)) {
					return true
				}
				if rec.AgentID == "" && rec.Type == endpointTypeScanOnly &&
					strings.EqualFold(rec.Host, obs.Host) && obs.AgentID == "" {
					return true
				}
			}
			return false
		})
		if allowed != nil {
			if recID == "" || !allowed[strings.ToLower(recID)] {
				continue
			}
		}
		obsInputs = append(obsInputs, patchmetrics.ObservationInput{
			EndpointID: recID, Host: host, EndpointOS: osLabel,
			Provider: obs.Provider, Platform: obs.Platform,
			Category:  patchmetrics.ObservationCategory(obs.Provider),
			CatalogID: obs.CatalogID, UpdateID: obs.UpdateID, Revision: obs.Revision,
			PackageName: obs.PackageName, KB: obs.KB, Vendor: obs.Vendor,
			TargetVersion: obs.TargetVersion, InstalledVersion: obs.InstalledVersion,
			Title: obs.Title, Severity: obs.Severity,
			Classifications: obs.Classifications, CVEs: obs.CVEs, State: obs.State,
			SourceStatus: obs.SourceStatus, Freshness: obs.Freshness, KEV: kev,
			RiskAccepted: riskAcceptedObs, Deadline: deadline, ObservedAt: obs.ObservedAt,
			EffectiveDisposition: state,
		})
	}

	recent := []patchmetrics.RecentDeployment{}
	if s.patchops != nil {
		limit := 10
		if allowed != nil {
			limit = 500
		}
		if ops, oerr := s.patchops.ListOperations(ctx, "", limit); oerr == nil {
			memberKeys := map[string]bool{}
			for i := range scopedRecords {
				rec := &scopedRecords[i]
				if key := patchMetricIdentity(rec.AgentID, rec.Host); key != "" {
					memberKeys[key] = true
				}
			}
			for _, op := range ops {
				if allowed != nil {
					if !memberKeys[patchMetricIdentity(op.AgentID, op.Asset)] {
						continue
					}
					if len(recent) >= 10 {
						break
					}
				}
				action := op.ActionLabel
				if action == "" {
					action = op.PackageName
				}
				if action == "" {
					action = strings.ReplaceAll(op.Kind, "_", " ")
				}
				target := op.TargetVersion
				if op.KB != "" {
					target = op.KB
				}
				if target == "" {
					target = op.TargetBuild
				}
				note := op.Note
				if op.Result != nil && op.Result.Note != "" {
					note = op.Result.Note
				}
				recent = append(recent, patchmetrics.RecentDeployment{
					Asset: op.Asset, Action: action, Target: target, State: op.State,
					RequestedAt: op.RequestedAt.UTC(), UpdatedAt: op.UpdatedAt.UTC(),
					ResultNote: note, WindowEnd: op.WindowEnd,
				})
			}
		}
	}
	sort.SliceStable(recent, func(i, j int) bool { return recent[i].UpdatedAt.After(recent[j].UpdatedAt) })
	snapshot := patchmetrics.ComputeWithPolicy(now, policy, epInputs, obsInputs, recent)
	snapshot.Scope = scope
	return &patchSnapshotData{
		Now: now, Records: scopedRecords, IdentityRecords: identityRecords,
		Observations: observations, ObsInputs: obsInputs, EpInputs: epInputs,
		RecByID: scopedID, Dispositions: dispositions, Deadlines: deadlines,
		RiskAccepted: riskAccepted, FailedOps: failedOps, MissedOps: missedOps,
		Scope: scope, ScopeKey: scopeKey, Policy: policy, PolicyRecord: policyRecord,
		SelectedGroup: selectedGroup, Scoped: allowed != nil, Snapshot: snapshot,
	}, nil
}

func writePatchRequestError(w http.ResponseWriter, err error) bool {
	var pe *patchRequestError
	if errors.As(err, &pe) {
		writeError(w, pe.Status, pe.Code, pe.Message)
		return true
	}
	var eq *endpointQueryError
	if errors.As(err, &eq) {
		writeError(w, http.StatusBadRequest, eq.code, eq.message)
		return true
	}
	return false
}
