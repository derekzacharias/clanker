package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/groups"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchmetrics"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/updates"
)

type patchDashboardResponse struct {
	patchmetrics.Snapshot
	Trend patchmetrics.Trend `json:"trend"`
}

func buildPatchObservationDeadlines(ctx context.Context, db *sql.DB) map[string]time.Time {
	out := map[string]time.Time{}
	if db == nil {
		return out
	}
	rows, err := db.QueryContext(ctx, `SELECT upper(vulnerability_id), lower(asset), due_at
		FROM remediation_items
		WHERE due_at IS NOT NULL AND trim(due_at) <> ''
		  AND lower(state) NOT IN ('resolved', 'false_positive', 'risk_accepted', 'closed')`)
	if err != nil {
		return out
	}
	defer rows.Close()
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
		key := strings.ToUpper(strings.TrimSpace(cve)) + "|" + strings.ToLower(strings.TrimSpace(asset))
		if prev, ok := out[key]; !ok || t.Before(prev) {
			out[key] = t
		}
	}
	return out
}

func buildPatchKeVSet(ctx context.Context, db *sql.DB) map[string]bool {
	out := map[string]bool{}
	if db == nil {
		return out
	}
	rows, err := db.QueryContext(ctx, `SELECT upper(cve) FROM kev`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var cve string
		if rows.Scan(&cve) == nil && strings.TrimSpace(cve) != "" {
			out[strings.ToUpper(strings.TrimSpace(cve))] = true
		}
	}
	return out
}

func buildPatchOperationMaps(ctx context.Context, store *patchops.Store) (failed, missed map[string]bool) {
	failed, missed = map[string]bool{}, map[string]bool{}
	if store == nil {
		return failed, missed
	}
	atts, err := store.AttentionAssets(ctx)
	if err != nil {
		return failed, missed
	}
	for _, att := range atts {
		key := patchMetricIdentity(att.AgentID, att.Asset)
		if key == "" {
			continue
		}
		switch att.State {
		case patchops.StateFailed:
			failed[key] = true
		case patchops.StateMissedWindow:
			missed[key] = true
		}
	}

	return failed, missed
}

// Explicit agent identity takes precedence over a reused hostname. Legacy
// host-only work is not silently attributed to another enrolled agent.
func patchMetricIdentity(agentID, host string) string {
	if a := strings.ToLower(strings.TrimSpace(agentID)); a != "" {
		return "agent:" + a
	}
	if h := strings.ToLower(strings.TrimSpace(host)); h != "" {
		return "host:" + h
	}
	return ""
}

func (s *Server) handlePatchDashboard(w http.ResponseWriter, r *http.Request) {
	if s.updates == nil {
		writeError(w, http.StatusServiceUnavailable, "updates_unavailable", "update domain store is unavailable")
		return
	}
	q := r.URL.Query()
	isReport := r.URL.Path == "/api/patch/reports/export"
	if isReport && !validatePatchReportExport(w, q.Get("kind"), q.Get("format")) {
		return
	}
	groupSpec := strings.TrimSpace(q.Get("group"))
	if strings.EqualFold(groupSpec, "all") {
		groupSpec = ""
	}
	if scope := strings.ToLower(strings.TrimSpace(q.Get("scope"))); scope != "" && scope != patchmetrics.ScopeAll && !(groupSpec != "" && scope == "group") {
		writeError(w, http.StatusBadRequest, "invalid_scope", "the patch dashboard supports the all-endpoint scope or a single endpoint group")
		return
	}
	ctx := r.Context()
	records, err := s.canonicalEndpointRecords(ctx)
	if err != nil {
		s.writeDatasetError(w, err)
		return
	}
	identityRecords := records // resolve explicit agent identity before filtering scope
	scope := patchmetrics.DefaultScope()
	scopeKey := scope.Type
	allowed := map[string]bool{}
	var selectedGroup *groups.Group
	if groupSpec != "" {
		g, matched, gerr := s.findEndpointGroupByRef(ctx, groupSpec)
		if gerr != nil {
			writeError(w, http.StatusBadRequest, "unknown_group_id", gerr.Error())
			return
		}
		if !matched {
			writeError(w, http.StatusBadRequest, "unknown_group_id", "endpoint group not found: "+groupSpec)
			return
		}
		if g.Archived() {
			writeError(w, http.StatusBadRequest, "group_archived", "archived endpoint groups cannot be used for dashboard targeting")
			return
		}
		res := evaluateGroup(g, groupMembersFromRecords(records))
		for _, m := range res.Members {
			allowed[strings.ToLower(m.ID)] = true
		}
		if !groupIsBuiltin(g.ID) && s.groups != nil {
			_ = s.groups.TouchEvaluation(ctx, g.ID, s.opts.Now())
		}
		selectedGroup = &g
		scope.Type = "group"
		scope.GroupID = g.ID
		scope.Label = g.Name
		scope.Note = "Metrics are scoped to the current members of endpoint group " + g.Name + " (revision " + fmt.Sprint(g.Revision) + "). Dynamic membership is evaluated at request time."
		scopeKey = "group:" + strings.ToLower(g.ID)
		filteredRecords := make([]EndpointRecord, 0, len(records))
		for i := range records {
			if allowed[strings.ToLower(records[i].ID)] {
				filteredRecords = append(filteredRecords, records[i])
			}
		}
		records = filteredRecords
	}
	observations, err := s.updates.AllObservations(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "patch_dashboard_error", "could not load update observations: "+err.Error())
		return
	}
	dispositions, err := s.updates.AllDispositions(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "patch_dashboard_error", "could not load update dispositions: "+err.Error())
		return
	}
	kevSet := buildPatchKeVSet(ctx, s.store.ReadDB())
	deadlines := buildPatchObservationDeadlines(ctx, s.store.ReadDB())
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
	now := s.opts.Now().UTC()
	epInputs := make([]patchmetrics.EndpointInput, 0, len(records))
	for i := range records {
		rec := &records[i]
		identity := patchMetricIdentity(rec.AgentID, rec.Host)
		epInputs = append(epInputs, patchmetrics.EndpointInput{
			ID: rec.ID, Host: rec.Host, AgentID: rec.AgentID, Type: rec.Type, Lifecycle: rec.Lifecycle,
			AssessmentStatus: rec.AssessmentStatus, UpdatesReported: rec.Updates.Reported,
			UpdatesStatus: rec.Updates.Status, RebootPendingKnown: rec.RebootPendingKnown,
			RebootPending: rec.RebootPending, IdentityConflict: rec.IdentityConflict,
			WindowMissed: missedOps[identity],
			PatchFailed:  failedOps[identity],
		})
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
		if rec != nil && rec.Host != "" {
			host = rec.Host
		}
		hostForDeadline := strings.ToLower(strings.TrimSpace(host))
		if obs.Host != "" {
			hostForDeadline = strings.ToLower(strings.TrimSpace(obs.Host))
		}
		kev := false
		var deadline *time.Time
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
		}
		recordsDisps := dispositions[obs.IdentityKey]
		state, _, _, _, _, _ := updates.EffectiveForEndpoint(recordsDisps, obs.Platform, func(d updates.Disposition) bool {
			if d.ScopeType != "endpoint" {
				return false
			}
			if d.ScopeValue == "" {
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
		if selectedGroup != nil && (recID == "" || !allowed[strings.ToLower(recID)]) {
			continue
		}
		obsInputs = append(obsInputs, patchmetrics.ObservationInput{
			EndpointID: recID, Host: host, CatalogID: obs.CatalogID, UpdateID: obs.UpdateID,
			PackageName: obs.PackageName, TargetVersion: obs.TargetVersion, Title: obs.Title,
			Severity: obs.Severity, Classifications: obs.Classifications, CVEs: obs.CVEs,
			State: obs.State, SourceStatus: obs.SourceStatus, KEV: kev, Deadline: deadline,
			ObservedAt: obs.ObservedAt, EffectiveDisposition: state,
		})
	}
	recent := []patchmetrics.RecentDeployment{}
	if s.patchops != nil {
		limit := 10
		if selectedGroup != nil {
			limit = 500
		}
		if ops, oerr := s.patchops.ListOperations(ctx, "", limit); oerr == nil {
			memberKeys := map[string]bool{}
			for i := range records {
				rec := &records[i]
				if key := patchMetricIdentity(rec.AgentID, rec.Host); key != "" {
					memberKeys[key] = true
				}
			}
			for _, op := range ops {
				if selectedGroup != nil {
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
	snapshot := patchmetrics.Compute(now, epInputs, obsInputs, recent)
	snapshot.Scope = scope
	if isReport {
		writePatchReportExport(w, snapshot, q.Get("kind"), q.Get("format"))
		return
	}
	if err := patchmetrics.RecordSnapshot(ctx, s.store.DB(), scopeKey, snapshot.Policy.Key, now, snapshot); err != nil {
		s.log.Warn("record patch metric snapshot failed", "err", err)
	}
	trend, terr := patchmetrics.QueryTrend(ctx, s.store.ReadDB(), scopeKey, snapshot.Policy.Key, now, 30)
	if terr != nil {
		s.log.Warn("query patch metric trend failed", "err", terr)
		trend = patchmetrics.Trend{Days: 30, ScopeType: scope.Type, PolicyKey: snapshot.Policy.Key, Points: []patchmetrics.TrendPoint{}}
	}
	trend.ScopeType = scope.Type
	writeJSON(w, http.StatusOK, patchDashboardResponse{Snapshot: snapshot, Trend: trend})
}

// Ensure the shared observation model remains referenced for the dedicated
// dashboard helpers.
var _ = model.UpdateSourceFreshComplete
