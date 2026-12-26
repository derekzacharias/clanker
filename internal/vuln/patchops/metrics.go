package patchops

import (
	"context"
	"strings"
)

// OperationAttention is one host/agent affected by a failed or missed-window
// managed patch operation. It feeds the shared dashboard "needs attention"
// overlap reasons without changing any operation state.
type OperationAttention struct {
	Asset   string
	AgentID string
	State   string
}

// AttentionAssets returns distinct assets/agents with failed or missed_window
// managed operations.
func (s *Store) AttentionAssets(ctx context.Context) ([]OperationAttention, error) {
	if s == nil || s.db == nil {
		return []OperationAttention{}, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT lower(asset), lower(agent_id), state
		FROM patch_operations WHERE state IN ('failed', 'missed_window')
		ORDER BY state, lower(asset), lower(agent_id)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OperationAttention{}
	for rows.Next() {
		var a OperationAttention
		if err := rows.Scan(&a.Asset, &a.AgentID, &a.State); err != nil {
			return nil, err
		}
		a.Asset = strings.TrimSpace(a.Asset)
		a.AgentID = strings.TrimSpace(a.AgentID)
		out = append(out, a)
	}
	return out, rows.Err()
}
