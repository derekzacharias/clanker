package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/updates"
)

func parseUpdatePagination(r *http.Request, defSize, maxSize int) (int, int, error) {
	page := 1
	size := defSize
	q := r.URL.Query()
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return 0, 0, errors.New("page must be a positive integer")
		}
		page = n
	}
	if raw := strings.TrimSpace(q.Get("page_size")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > maxSize {
			return 0, 0, errors.New("page_size is out of range")
		}
		size = n
	}
	return page, size, nil
}

func (s *Server) handleUpdatesList(w http.ResponseWriter, r *http.Request) {
	if s.updates == nil {
		writeError(w, http.StatusServiceUnavailable, "updates_unavailable", "update domain store is unavailable")
		return
	}
	page, size, err := parseUpdatePagination(r, 20, 100)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}
	q := r.URL.Query()
	result, err := s.updates.ListCatalog(r.Context(), updates.CatalogFilter{
		Query: strings.TrimSpace(q.Get("q")), OS: strings.TrimSpace(q.Get("os")),
		Platform: strings.TrimSpace(q.Get("platform")), Vendor: strings.TrimSpace(q.Get("vendor")),
		Classification: strings.TrimSpace(q.Get("classification")), Severity: strings.TrimSpace(q.Get("severity")),
		Source: strings.TrimSpace(q.Get("source")), Group: strings.TrimSpace(q.Get("group")),
		State: strings.TrimSpace(q.Get("state")), SourceStatus: strings.TrimSpace(q.Get("source_status")),
		Page: page, PageSize: size,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "updates_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

type updateDetailResponse struct {
	model.UpdateCatalogItem
	Item model.UpdateCatalogItem `json:"item"`
}

func (s *Server) handleUpdateDetail(w http.ResponseWriter, r *http.Request) {
	if s.updates == nil {
		writeError(w, http.StatusServiceUnavailable, "updates_unavailable", "update domain store is unavailable")
		return
	}
	item, err := s.updates.GetCatalog(r.Context(), r.PathValue("id"))
	if errors.Is(err, updates.ErrNotFound) {
		writeError(w, http.StatusNotFound, "update_not_found", "no update catalog item with that identifier")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "updates_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, updateDetailResponse{UpdateCatalogItem: item, Item: item})
}

func (s *Server) handleEndpointUpdates(w http.ResponseWriter, r *http.Request) {
	if s.updates == nil {
		writeError(w, http.StatusServiceUnavailable, "updates_unavailable", "update domain store is unavailable")
		return
	}
	asset := strings.TrimSpace(r.PathValue("asset"))
	if asset == "" {
		asset = strings.TrimSpace(r.PathValue("host"))
	}
	page, size, err := parseUpdatePagination(r, 50, 500)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_pagination", err.Error())
		return
	}
	q := r.URL.Query()
	result, found, err := s.updates.EndpointUpdates(r.Context(), asset, updates.EndpointFilter{
		State: strings.TrimSpace(q.Get("state")), SourceStatus: strings.TrimSpace(q.Get("source_status")),
		Source: strings.TrimSpace(q.Get("source")), Provider: strings.TrimSpace(q.Get("provider")),
		Severity: strings.TrimSpace(q.Get("severity")), Query: strings.TrimSpace(q.Get("q")),
		Page: page, PageSize: size,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "updates_error", err.Error())
		return
	}
	if !found {
		// An enrolled agent with no report yet (or an unknown included in an
		// assessment report) is explicitly unknown, never silently clean.
		var agent *fleet.Agent
		if s.fleet != nil {
			if ag, gerr := s.fleet.Get(r.Context(), asset); gerr == nil && !ag.Revoked {
				agent = &ag
			} else if agents, lerr := s.fleet.List(r.Context()); lerr == nil {
				for i := range agents {
					if !agents[i].Revoked && (strings.EqualFold(agents[i].Host, asset) || strings.EqualFold(agents[i].ID, asset)) {
						agent = &agents[i]
						break
					}
				}
			}
		}
		if agent == nil {
			writeError(w, http.StatusNotFound, "endpoint_updates_not_found", "no update observations or agent exist for this endpoint")
			return
		}
		observed := agent.EnrolledAt
		if agent.LastSeen != nil && !agent.LastSeen.IsZero() {
			observed = *agent.LastSeen
		}
		endpointID := "agent:" + strings.ToLower(agent.ID)
		provider, platform := "agent", "unknown"
		if strings.Contains(strings.ToLower(agent.OS), "windows") {
			provider, platform = "windows_update", "windows"
		}
		result = updates.EndpointUpdatesResult{
			EndpointID: endpointID, Host: strings.ToLower(agent.Host), AgentID: agent.ID, EndpointOS: agent.OS,
			Status: model.UpdateSourceUnknown,
			Sources: []model.UpdateSourceState{{
				EndpointID: endpointID, Host: strings.ToLower(agent.Host), AgentID: agent.ID,
				Provider: provider, Platform: platform, Source: "agent-report",
				Status: model.UpdateSourceUnknown, Reason: "no update observation reported yet",
				ObservedAt: observed,
			}},
			Items: []model.UpdateObservation{}, Page: page, PageSize: size, Pages: 1,
			StateCounts: map[string]int{}, SourceStatusCounts: map[string]int{},
			Counts:    updates.UpdateCounts{BySeverity: map[string]int{}, ByState: map[string]int{}, BySourceStatus: map[string]int{}},
			Generated: s.opts.Now().UTC().Format(time.RFC3339),
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleAgentUpdateRefresh(w http.ResponseWriter, r *http.Request) {
	if s.fleet == nil {
		writeError(w, http.StatusServiceUnavailable, "fleet_unavailable", "fleet registry is unavailable")
		return
	}
	agentID := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Force bool `json:"force"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
			return
		}
	}
	task, created, err := s.fleet.QueueUpdateRefresh(r.Context(), agentID, body.Force)
	if err != nil {
		var cooldown *fleet.UpdateRefreshCooldownError
		switch {
		case errors.Is(err, fleet.ErrNotFound):
			writeError(w, http.StatusNotFound, "agent_not_found", "no such agent")
		case errors.Is(err, fleet.ErrRevoked):
			writeError(w, http.StatusConflict, "agent_revoked", "this endpoint is revoked; it cannot refresh updates")
		case errors.Is(err, fleet.ErrUpdateRefreshUnsupported):
			writeError(w, http.StatusConflict, "update_refresh_unsupported", "this endpoint does not advertise update-refresh capability; old agents remain assessment-only/unknown")
		case errors.As(err, &cooldown):
			writeJSON(w, http.StatusTooManyRequests, map[string]any{
				"error": cooldown.Error(), "code": "update_refresh_cooldown",
				"next_allowed_at": cooldown.Next.UTC().Format(time.RFC3339),
			})
		default:
			writeError(w, http.StatusInternalServerError, "update_refresh_error", err.Error())
		}
		return
	}
	if created && s.presence != nil {
		s.presence.notify(task.AgentID, task)
	}
	s.audit(r, "updates.refresh_request", task.AgentID, "task="+task.ID+" created="+strconv.FormatBool(created))
	status := http.StatusOK
	if created {
		status = http.StatusAccepted
	}
	writeJSON(w, status, map[string]any{"task": task, "created": created})
}

func (s *Server) handleUpdatesRefresh(w http.ResponseWriter, r *http.Request) {
	if s.fleet == nil {
		writeError(w, http.StatusServiceUnavailable, "fleet_unavailable", "fleet registry is unavailable")
		return
	}
	var body struct {
		AgentIDs []string `json:"agent_ids"`
		Asset    string   `json:"asset"`
		Group    string   `json:"group"`
		Force    bool     `json:"force"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
			writeError(w, http.StatusBadRequest, "invalid_request", "request body is not valid JSON")
			return
		}
	}
	agents, err := s.fleet.List(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "fleet_error", err.Error())
		return
	}
	byID := map[string]fleet.Agent{}
	for _, ag := range agents {
		byID[ag.ID] = ag
	}
	var targets []fleet.Agent
	seen := map[string]bool{}
	add := func(ag fleet.Agent) {
		if ag.ID == "" || ag.Revoked || seen[ag.ID] {
			return
		}
		seen[ag.ID] = true
		targets = append(targets, ag)
	}
	if len(body.AgentIDs) > 0 {
		for _, raw := range body.AgentIDs {
			if ag, ok := byID[strings.TrimSpace(raw)]; ok {
				add(ag)
			}
		}
	} else if strings.TrimSpace(body.Asset) != "" || strings.TrimSpace(body.Group) != "" {
		for _, ag := range agents {
			if ag.Revoked {
				continue
			}
			if v := strings.TrimSpace(body.Asset); v != "" && !strings.EqualFold(ag.Host, v) && !strings.EqualFold(ag.ID, v) {
				continue
			}
			if v := strings.TrimSpace(body.Group); v != "" {
				if s.remediate == nil {
					continue
				}
				own, oerr := s.remediate.Ownership(ag.Host)
				if oerr != nil || !strings.EqualFold(strings.TrimSpace(own.Team), v) {
					continue
				}
			}
			add(ag)
		}
	} else {
		for _, ag := range agents {
			add(ag)
		}
	}
	tasks := make([]fleet.Task, 0)
	created, existing := 0, 0
	skipped := map[string]int{}
	for _, ag := range targets {
		if !fleet.AgentHasCapability(ag, fleet.CapabilityUpdateRefresh) {
			skipped["update_refresh_unsupported"]++
			continue
		}
		task, wasCreated, qerr := s.fleet.QueueUpdateRefresh(r.Context(), ag.ID, body.Force)
		if qerr != nil {
			var cooldown *fleet.UpdateRefreshCooldownError
			switch {
			case errors.As(qerr, &cooldown):
				skipped["update_refresh_cooldown"]++
			case errors.Is(qerr, fleet.ErrUpdateRefreshUnsupported):
				skipped["update_refresh_unsupported"]++
			case errors.Is(qerr, fleet.ErrRevoked):
				skipped["agent_revoked"]++
			default:
				skipped["error"]++
			}
			continue
		}
		if wasCreated {
			created++
			if s.presence != nil {
				s.presence.notify(task.AgentID, task)
			}
		} else {
			existing++
		}
		tasks = append(tasks, task)
	}
	s.audit(r, "updates.refresh_request", strings.TrimSpace(body.Asset), "created="+strconv.Itoa(created)+" requested="+strconv.Itoa(len(targets)))
	writeJSON(w, http.StatusOK, map[string]any{
		"requested": len(targets), "created": created, "existing": existing,
		"tasks": tasks, "skipped": skipped,
	})
}

// scheduleUpdateRefreshForAgent queues a read-only refresh when the endpoint
// advertises update-refresh; failures/cooldown are logged but never block the
// triggering operation. It never creates an install task.
func (s *Server) scheduleUpdateRefreshForAgent(ctx context.Context, agentID, trigger string) {
	if s.fleet == nil || s.updates == nil {
		return
	}
	ag, err := s.fleet.Get(ctx, agentID)
	if err != nil || ag.Revoked || !fleet.AgentHasCapability(ag, fleet.CapabilityUpdateRefresh) {
		return
	}
	task, created, qerr := s.fleet.QueueUpdateRefresh(ctx, agentID, false)
	if qerr != nil {
		if !errors.Is(qerr, fleet.ErrUpdateRefreshCooldown) && !errors.Is(qerr, fleet.ErrUpdateRefreshUnsupported) && !errors.Is(qerr, fleet.ErrRevoked) {
			s.log.Warn("schedule update refresh failed", "agent", agentID, "trigger", trigger, "err", qerr)
		}
		return
	}
	if created {
		if s.presence != nil {
			s.presence.notify(agentID, task)
		}
		s.log.Info("read-only update refresh queued", "agent", agentID, "task", task.ID, "trigger", trigger)
	}
}

func (s *Server) startUpdateRefreshScheduler() {
	if s.fleet == nil || s.updates == nil || s.opts.DisableBackgroundJobs {
		return
	}
	s.startSupervisedLoop(s.bgCtx, "update_refresh", 15*time.Minute, false, func(ctx context.Context) error {
		_, err := s.fleet.ScheduleUpdateRefreshes(ctx, false)
		return err
	})
}
