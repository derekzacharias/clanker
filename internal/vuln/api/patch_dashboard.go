package api

import (
	"context"
	"database/sql"
	"net/http"
	"sort"
	"strings"
	"time"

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
		for _, key := range []string{strings.ToLower(att.Asset), strings.ToLower(att.AgentID)} {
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
	}
	return failed, missed
}

func (s *Server) handlePatchDashboard(w http.ResponseWriter, r *http.Request) {
	if s.updates == nil {
		writeError(w, http.StatusServiceUnavailable, "updates_unavailable", "update domain store is unavailable")
		return
	}
	q := r.URL.Query()
	if group := strings.TrimSpace(q.Get("group")); group != "" && !strings.EqualFold(group, "all") {
		writeError(w, http.StatusBadRequest, "invalid_scope", "group-scoped patch metrics are not available until persistent endpoint groups (Prompt 26); use group=all")
		return
	}
	if scope := strings.ToLower(strings.TrimSpace(q.Get("scope"))); scope != "" && scope != patchmetrics.ScopeAll {
		writeError(w, http.StatusBadRequest, "invalid_scope", "the patch dashboard currently supports the documented all-endpoint scope only")
		return
	}
	ctx := r.Context()
	records, err := s.canonicalEndpointRecords(ctx)
	if err != nil {
		s.writeDatasetError(w, err)
		return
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
	for _, rec := range records {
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
		hostKey := strings.ToLower(strings.TrimSpace(rec.Host))
		agentKey := strings.ToLower(strings.TrimSpace(rec.AgentID))
		epInputs = append(epInputs, patchmetrics.EndpointInput{
			ID: rec.ID, Host: rec.Host, AgentID: rec.AgentID, Type: rec.Type, Lifecycle: rec.Lifecycle,
			AssessmentStatus: rec.AssessmentStatus, UpdatesReported: rec.Updates.Reported,
			UpdatesStatus: rec.Updates.Status, RebootPendingKnown: rec.RebootPendingKnown,
			RebootPending: rec.RebootPending, IdentityConflict: rec.IdentityConflict,
			WindowMissed: missedOps[hostKey] || (agentKey != "" && missedOps[agentKey]),
			PatchFailed:  failedOps[hostKey] || (agentKey != "" && failedOps[agentKey]),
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
		if recID == "" && hostLower != "" {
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
		if ops, oerr := s.patchops.ListOperations(ctx, "", 10); oerr == nil {
			for _, op := range ops {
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
	scope := patchmetrics.DefaultScope()
	if err := patchmetrics.RecordSnapshot(ctx, s.store.DB(), scope.Type, snapshot.Policy.Key, now, snapshot); err != nil {
		s.log.Warn("record patch metric snapshot failed", "err", err)
	}
	trend, terr := patchmetrics.QueryTrend(ctx, s.store.ReadDB(), scope.Type, snapshot.Policy.Key, now, 30)
	if terr != nil {
		s.log.Warn("query patch metric trend failed", "err", terr)
		trend = patchmetrics.Trend{Days: 30, ScopeType: scope.Type, PolicyKey: snapshot.Policy.Key, Points: []patchmetrics.TrendPoint{}}
	}
	writeJSON(w, http.StatusOK, patchDashboardResponse{Snapshot: snapshot, Trend: trend})
}

// Ensure the shared observation model remains referenced for the dedicated
// dashboard helpers.
var _ = model.UpdateSourceFreshComplete
