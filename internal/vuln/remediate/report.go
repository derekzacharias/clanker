package remediate

import (
	"context"
	"strings"
)

// AllReceipts returns immutable verification receipts newest first, bounded to
// limit (default and hard cap 100000) for complete report snapshots. It reuses
// the same immutable receipt rows and ordering as ListReceipts.
func (s *Store) AllReceipts(ctx context.Context, limit int) ([]VerificationReceipt, error) {
	if s == nil || s.db == nil {
		return []VerificationReceipt{}, nil
	}
	if limit <= 0 || limit > 100000 {
		limit = 100000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, action_id, attempt_id, verification_task_id,
		verification_task_attempt, verification_sequence, boot_id, item_id, asset, vulnerability_id,
		product, action_label, outcome, reason, evidence_scope, reporting_report_id, baseline_report_id,
		verification_report_id, verification_report_finished, finding_first_seen, finding_last_seen,
		verified_at, source, actor, created_at FROM verification_receipts
		ORDER BY verified_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VerificationReceipt{}
	for rows.Next() {
		r, err := scanReceipt(rows)
		if err != nil {
			return nil, err
		}
		if r.ActionLabel == "" {
			r.ActionLabel = ""
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CountReceipts returns the number of matching receipts for report totals
// without relying on a paged listing limit.
func (s *Store) CountReceipts(ctx context.Context, f ReceiptFilter) (int, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	q := `SELECT COUNT(*) FROM verification_receipts WHERE 1=1`
	args := []any{}
	if f.Outcome != "" {
		q += ` AND outcome = ?`
		args = append(args, f.Outcome)
	}
	if f.Asset != "" {
		q += ` AND lower(asset) = lower(?)`
		args = append(args, strings.TrimSpace(f.Asset))
	}
	if f.Action != "" {
		q += ` AND action_id = ?`
		args = append(args, f.Action)
	}
	if f.Attempt != "" {
		q += ` AND attempt_id = ?`
		args = append(args, f.Attempt)
	}
	if f.Item != "" {
		q += ` AND item_id = ?`
		args = append(args, f.Item)
	}
	if f.Since != nil {
		q += ` AND verified_at >= ?`
		args = append(args, f.Since.UTC().Format("2006-01-02T15:04:05Z07:00"))
	}
	var n int
	err := s.db.QueryRowContext(ctx, q, args...).Scan(&n)
	return n, err
}
