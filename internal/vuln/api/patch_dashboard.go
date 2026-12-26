package api

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchmetrics"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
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
	groupSpec := strings.TrimSpace(q.Get("group"))
	if strings.EqualFold(groupSpec, "all") {
		groupSpec = ""
	}
	if scope := strings.ToLower(strings.TrimSpace(q.Get("scope"))); scope != "" && scope != patchmetrics.ScopeAll && !(groupSpec != "" && scope == "group") {
		writeError(w, http.StatusBadRequest, "invalid_scope", "the patch dashboard supports the all-endpoint scope or a single endpoint group")
		return
	}
	ctx := r.Context()
	data, err := s.loadPatchSnapshotData(ctx, groupSpec, "")
	if err != nil {
		if writePatchRequestError(w, err) {
			return
		}
		s.log.Warn("patch dashboard failed", "err", err)
		writeError(w, http.StatusInternalServerError, "patch_dashboard_error", err.Error())
		return
	}
	snapshot := data.Snapshot
	if err := patchmetrics.RecordSnapshot(ctx, s.store.DB(), data.ScopeKey, snapshot.Policy.Key, data.Now, snapshot); err != nil {
		s.log.Warn("record patch metric snapshot failed", "err", err)
	}
	trend, terr := patchmetrics.QueryTrend(ctx, s.store.ReadDB(), data.ScopeKey, snapshot.Policy.Key, data.Now, 30)
	if terr != nil {
		s.log.Warn("query patch metric trend failed", "err", terr)
		trend = patchmetrics.Trend{Days: 30, ScopeType: snapshot.Scope.Type, PolicyKey: snapshot.Policy.Key, Points: []patchmetrics.TrendPoint{}}
	}
	trend.ScopeType = snapshot.Scope.Type
	writeJSON(w, http.StatusOK, patchDashboardResponse{Snapshot: snapshot, Trend: trend})
}
