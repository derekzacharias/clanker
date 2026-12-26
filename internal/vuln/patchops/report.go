package patchops

import (
	"context"
	"strings"
)

// ReportAttempt is an immutable attempt plus the owning operation/campaign
// context used by patch reporting. The attempt fields are the same frozen
// identity used by the operator UI; the operation state and campaign are
// display context and never rewrite the attempt.
type ReportAttempt struct {
	Attempt
	CampaignID     string `json:"campaign_id,omitempty"`
	CampaignName   string `json:"campaign_name,omitempty"`
	OperationState string `json:"operation_state,omitempty"`
}

// ReportAttempts lists all immutable attempts newest first, bounded to limit
// (default and hard cap 100000) for complete report snapshots.
func (s *Store) ReportAttempts(ctx context.Context, limit int) ([]ReportAttempt, error) {
	if s == nil || s.db == nil {
		return []ReportAttempt{}, nil
	}
	if limit <= 0 || limit > 100000 {
		limit = 100000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+attemptColumns+` FROM patch_attempts
		ORDER BY created_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	attempts := []Attempt{}
	for rows.Next() {
		a, err := scanAttempt(rows)
		if err != nil {
			return nil, err
		}
		attempts = append(attempts, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	opRows, err := s.db.QueryContext(ctx, `SELECT id, campaign_id, state FROM patch_operations`)
	if err != nil {
		return nil, err
	}
	type opMeta struct{ campaign, state string }
	ops := map[string]opMeta{}
	for opRows.Next() {
		var id, campaign, state string
		if err := opRows.Scan(&id, &campaign, &state); err != nil {
			opRows.Close()
			return nil, err
		}
		ops[strings.TrimSpace(id)] = opMeta{campaign: strings.TrimSpace(campaign), state: strings.TrimSpace(state)}
	}
	if err := opRows.Err(); err != nil {
		opRows.Close()
		return nil, err
	}
	opRows.Close()
	campaignNames := map[string]string{}
	cRows, err := s.db.QueryContext(ctx, `SELECT id, name FROM patch_campaigns`)
	if err != nil {
		return nil, err
	}
	for cRows.Next() {
		var id, name string
		if err := cRows.Scan(&id, &name); err != nil {
			cRows.Close()
			return nil, err
		}
		campaignNames[strings.TrimSpace(id)] = name
	}
	if err := cRows.Err(); err != nil {
		cRows.Close()
		return nil, err
	}
	cRows.Close()
	out := make([]ReportAttempt, 0, len(attempts))
	for _, a := range attempts {
		meta := ops[strings.TrimSpace(a.OperationID)]
		out = append(out, ReportAttempt{
			Attempt: a, CampaignID: meta.campaign, CampaignName: campaignNames[meta.campaign],
			OperationState: meta.state,
		})
	}
	return out, nil
}
