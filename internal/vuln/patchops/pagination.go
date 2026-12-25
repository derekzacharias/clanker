package patchops

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

var (
	ErrInvalidCursor  = errors.New("invalid pagination cursor")
	ErrInvalidLimit   = errors.New("invalid page limit")
	ErrExportTooLarge = errors.New("export exceeds 100000 matching operations; narrow the filters")
)

// activeOperationStates are the explicit nonterminal states counted as active
// work. Terminal failure/cancel/verified/still-present/rolled-back/missed-window
// states are deliberately excluded.
var activeOperationStates = map[string]bool{
	StateAwaitingApproval:    true,
	StateApproved:            true,
	StateQueued:              true,
	StateRunning:             true,
	StateApplied:             true,
	StateRebootRequired:      true,
	StateVerificationPending: true,
	StatePartiallyVerified:   true,
	StateInconclusive:        true,
	StateNeedsReconciliation: true,
}

type OperationListFilter struct {
	CampaignID string
	Asset      string
	AgentID    string
	Status     string
	Query      string
	Cursor     string
	Limit      int
}

type OperationListPage struct {
	Items       []Operation    `json:"items"`
	Total       int            `json:"total"`
	StateCounts map[string]int `json:"state_counts"`
	Active      int            `json:"active"`
	Endpoints   int            `json:"endpoints"`
	NextCursor  string         `json:"next_cursor,omitempty"`
	Limit       int            `json:"limit"`
}

func encodePageCursor(created time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(created.UTC().Format(time.RFC3339) + "|" + id))
}

func decodePageCursor(cursor string) (string, string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(cursor))
	if err != nil {
		return "", "", ErrInvalidCursor
	}
	parts := strings.SplitN(string(raw), "|", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return "", "", ErrInvalidCursor
	}
	if _, err := time.Parse(time.RFC3339, parts[0]); err != nil {
		return "", "", ErrInvalidCursor
	}
	return parts[0], parts[1], nil
}

func operationWhere(f OperationListFilter) (string, []any, error) {
	var clauses []string
	var args []any
	if v := strings.TrimSpace(f.CampaignID); v != "" {
		clauses = append(clauses, "campaign_id = ?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Asset); v != "" {
		clauses = append(clauses, "asset = ? COLLATE NOCASE")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.AgentID); v != "" {
		clauses = append(clauses, "agent_id = ? COLLATE NOCASE")
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Status); v != "" {
		var states []string
		if strings.EqualFold(v, "active") {
			for state := range activeOperationStates {
				states = append(states, state)
			}
			sort.Strings(states)
		} else {
			for _, raw := range strings.Split(v, ",") {
				if s := strings.TrimSpace(raw); s != "" {
					states = append(states, s)
				}
			}
		}
		if len(states) > 0 {
			ph := make([]string, len(states))
			for i, s := range states {
				ph[i] = "?"
				args = append(args, s)
			}
			clauses = append(clauses, "state IN ("+strings.Join(ph, ",")+")")
		}
	}
	query := strings.ToLower(strings.TrimSpace(f.Query))
	for _, tok := range strings.Fields(query) {
		tok = strings.Trim(tok, ".,;:!?()[]{}\"'")
		if tok == "" {
			continue
		}
		pat := "%" + tok + "%"
		clauses = append(clauses, `(lower(asset) LIKE ? OR lower(action_label) LIKE ? OR lower(action_id) LIKE ? OR lower(id) LIKE ? OR lower(coalesce(kb,'')) LIKE ? OR lower(package_name) LIKE ? OR lower(target_version) LIKE ?)`)
		args = append(args, pat, pat, pat, pat, pat, pat, pat)
	}
	if len(clauses) == 0 {
		return "1=1", nil, nil
	}
	return strings.Join(clauses, " AND "), args, nil
}

func normalizePageLimit(limit, def, max int) (int, error) {
	if limit == 0 {
		return def, nil
	}
	if limit < 1 || limit > max {
		return 0, fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalidLimit, max)
	}
	return limit, nil
}

// ListOperationsPage returns a stable, cursor-paginated slice ordered by
// immutable (created_at DESC, id DESC), with full filtered totals, state counts
// and distinct logical endpoint count computed independently of the page cursor.
func (s *Store) ListOperationsPage(ctx context.Context, f OperationListFilter) (OperationListPage, error) {
	limit, err := normalizePageLimit(f.Limit, 200, 500)
	if err != nil {
		return OperationListPage{}, err
	}
	where, args, err := operationWhere(f)
	if err != nil {
		return OperationListPage{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := OperationListPage{Items: []Operation{}, StateCounts: map[string]int{}, Limit: limit}

	rows, err := s.db.QueryContext(ctx, `SELECT state, COUNT(*) FROM patch_operations WHERE `+where+` GROUP BY state`, args...)
	if err != nil {
		return OperationListPage{}, err
	}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			rows.Close()
			return OperationListPage{}, err
		}
		out.StateCounts[st] = n
		out.Total += n
		if activeOperationStates[st] {
			out.Active += n
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return OperationListPage{}, err
	}
	rows.Close()
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT CASE WHEN agent_id <> '' THEN lower(agent_id) ELSE 'asset:' || lower(asset) END)
		FROM patch_operations WHERE `+where, args...).Scan(&out.Endpoints); err != nil {
		return OperationListPage{}, err
	}

	pageWhere := where
	pageArgs := append([]any(nil), args...)
	if strings.TrimSpace(f.Cursor) != "" {
		created, id, cerr := decodePageCursor(f.Cursor)
		if cerr != nil {
			return OperationListPage{}, cerr
		}
		pageWhere += ` AND (created_at < ? OR (created_at = ? AND id < ?))`
		pageArgs = append(pageArgs, created, created, id)
	}
	pageArgs = append(pageArgs, limit+1)
	qRows, err := s.db.QueryContext(ctx, `SELECT `+opColumns+` FROM patch_operations WHERE `+pageWhere+`
		ORDER BY created_at DESC, id DESC LIMIT ?`, pageArgs...)
	if err != nil {
		return OperationListPage{}, err
	}
	defer qRows.Close()
	var items []Operation
	for qRows.Next() {
		op, serr := scanOperation(qRows)
		if serr != nil {
			return OperationListPage{}, serr
		}
		items = append(items, op)
	}
	if err := qRows.Err(); err != nil {
		return OperationListPage{}, err
	}
	if len(items) > limit {
		items = items[:limit]
		last := items[len(items)-1]
		out.NextCursor = encodePageCursor(last.CreatedAt, last.ID)
	}
	if items != nil {
		out.Items = items
	}
	return out, nil
}

type CampaignListFilter struct {
	State  string
	Query  string
	Cursor string
	Limit  int
}

type CampaignListPage struct {
	Items       []Campaign     `json:"items"`
	Total       int            `json:"total"`
	StateCounts map[string]int `json:"state_counts"`
	NextCursor  string         `json:"next_cursor,omitempty"`
	Limit       int            `json:"limit"`
}

func campaignWhere(f CampaignListFilter) (string, []any) {
	var clauses []string
	var args []any
	if v := strings.TrimSpace(f.State); v != "" {
		clauses = append(clauses, "state = ?")
		args = append(args, v)
	}
	// Query matching is intentionally lower-cased substring search; campaign
	// names/notes are human-entered free text.
	for _, tok := range strings.Fields(strings.ToLower(strings.TrimSpace(f.Query))) {
		pat := "%" + tok + "%"
		clauses = append(clauses, `(lower(name) LIKE ? OR lower(id) LIKE ? OR lower(created_by) LIKE ? OR lower(coalesce(note,'')) LIKE ?)`)
		args = append(args, pat, pat, pat, pat)
	}
	if len(clauses) == 0 {
		return "1=1", nil
	}
	return strings.Join(clauses, " AND "), args
}

// ListCampaignsPage returns stable cursor-paginated campaigns with full filtered
// totals/state counts and server-calculated canary summaries.
func (s *Store) ListCampaignsPage(ctx context.Context, f CampaignListFilter) (CampaignListPage, error) {
	limit, err := normalizePageLimit(f.Limit, 100, 200)
	if err != nil {
		return CampaignListPage{}, err
	}
	where, args := campaignWhere(f)
	s.mu.Lock()
	defer s.mu.Unlock()
	out := CampaignListPage{Items: []Campaign{}, StateCounts: map[string]int{}, Limit: limit}
	rows, err := s.db.QueryContext(ctx, `SELECT state, COUNT(*) FROM patch_campaigns WHERE `+where+` GROUP BY state`, args...)
	if err != nil {
		return CampaignListPage{}, err
	}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			rows.Close()
			return CampaignListPage{}, err
		}
		out.StateCounts[st] = n
		out.Total += n
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return CampaignListPage{}, err
	}
	rows.Close()
	pageWhere := where
	pageArgs := append([]any(nil), args...)
	if strings.TrimSpace(f.Cursor) != "" {
		created, id, cerr := decodePageCursor(f.Cursor)
		if cerr != nil {
			return CampaignListPage{}, cerr
		}
		pageWhere += ` AND (created_at < ? OR (created_at = ? AND id < ?))`
		pageArgs = append(pageArgs, created, created, id)
	}
	pageArgs = append(pageArgs, limit+1)
	cRows, err := s.db.QueryContext(ctx, `SELECT `+campaignColumns+` FROM patch_campaigns WHERE `+pageWhere+`
		ORDER BY created_at DESC, id DESC LIMIT ?`, pageArgs...)
	if err != nil {
		return CampaignListPage{}, err
	}
	var raw []Campaign
	for cRows.Next() {
		c, serr := scanCampaign(cRows)
		if serr != nil {
			cRows.Close()
			return CampaignListPage{}, serr
		}
		raw = append(raw, c)
	}
	if err := cRows.Err(); err != nil {
		cRows.Close()
		return CampaignListPage{}, err
	}
	cRows.Close()
	if len(raw) > limit {
		raw = raw[:limit]
		last := raw[len(raw)-1]
		out.NextCursor = encodePageCursor(last.CreatedAt, last.ID)
	}
	for i := range raw {
		full, gerr := s.getCampaignSummary(ctx, raw[i].ID)
		if gerr == nil {
			raw[i] = full
		}
	}
	out.Items = raw
	return out, nil
}

func (s *Store) getCampaignSummary(ctx context.Context, id string) (Campaign, error) {
	c, err := scanCampaign(s.db.QueryRowContext(ctx, `SELECT `+campaignColumns+` FROM patch_campaigns WHERE id = ?`, strings.TrimSpace(id)))
	if err != nil {
		return Campaign{}, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT i.operation_id, i.batch, i.position, o.asset, o.agent_id, o.restart_required
		FROM patch_campaign_items i JOIN patch_operations o ON o.id = i.operation_id
		WHERE i.campaign_id = ? ORDER BY i.batch, i.position`, c.ID)
	if err != nil {
		return Campaign{}, err
	}
	defer rows.Close()
	seenCanary := map[string]bool{}
	seenTotal := map[string]bool{}
	for rows.Next() {
		var it CampaignItem
		var asset, agentID string
		var restart int
		if err := rows.Scan(&it.OperationID, &it.Batch, &it.Position, &asset, &agentID, &restart); err != nil {
			return Campaign{}, err
		}
		c.Items = append(c.Items, it)
		identity := strings.ToLower(strings.TrimSpace(agentID))
		if identity == "" {
			identity = "asset:" + strings.ToLower(strings.TrimSpace(asset))
		}
		if !seenTotal[identity] {
			seenTotal[identity] = true
			c.TotalEndpoints++
		}
		if it.Batch == 1 {
			if !seenCanary[identity] {
				seenCanary[identity] = true
				name := strings.TrimSpace(asset)
				if name == "" {
					name = identity
				}
				c.CanaryEndpoints = append(c.CanaryEndpoints, name)
				c.CanaryEndpointIDs = append(c.CanaryEndpointIDs, identity)
			}
			c.CanaryActions++
			if restart != 0 {
				c.CanaryRebootImpact++
			}
		}
	}
	return c, rows.Err()
}

// AllOperationsForExport returns every filtered operation (bounded to 100k)
// ordered identically to the paged API without applying the page cursor.
func (s *Store) AllOperationsForExport(ctx context.Context, f OperationListFilter) ([]Operation, error) {
	where, args, err := operationWhere(f)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+opColumns+` FROM patch_operations WHERE `+where+`
		ORDER BY created_at DESC, id DESC LIMIT 100001`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Operation{}
	for rows.Next() {
		op, serr := scanOperation(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, op)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) > 100000 {
		return nil, ErrExportTooLarge
	}
	return out, nil
}
