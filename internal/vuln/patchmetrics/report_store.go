package patchmetrics

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

const reportSnapshotSchema = `
CREATE TABLE IF NOT EXISTS patch_report_snapshots (
  id            TEXT PRIMARY KEY,
  kind          TEXT NOT NULL,
  scope_key     TEXT NOT NULL,
  policy_key    TEXT NOT NULL,
  filter_key    TEXT NOT NULL,
  generated_at  TEXT NOT NULL,
  created_by    TEXT NOT NULL DEFAULT '',
  row_count     INTEGER NOT NULL DEFAULT 0,
  digest        TEXT NOT NULL,
  payload_json  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_patch_report_snapshots_time ON patch_report_snapshots(generated_at DESC);
CREATE INDEX IF NOT EXISTS idx_patch_report_snapshots_kind ON patch_report_snapshots(kind, generated_at DESC);
`

// ReportSnapshot returns one immutable persisted report snapshot. Payload is the
// complete canonical report (filters, columns, rows and summary) captured at
// GeneratedAt, so a later export cannot drift when source data changes.
type ReportSnapshot struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"`
	ScopeKey    string    `json:"scope_key"`
	PolicyKey   string    `json:"policy_key"`
	FilterKey   string    `json:"filter_key"`
	GeneratedAt time.Time `json:"generated_at"`
	CreatedBy   string    `json:"created_by,omitempty"`
	RowCount    int       `json:"row_count"`
	Digest      string    `json:"digest"`
	Payload     []byte    `json:"-"`
}

func ensureReportSnapshotSchema(db *sql.DB) error {
	if _, err := db.Exec(reportSnapshotSchema); err != nil {
		return fmt.Errorf("initialise patch report snapshots: %w", err)
	}
	return nil
}

func SaveReportSnapshot(ctx context.Context, db *sql.DB, snap ReportSnapshot) error {
	if db == nil {
		return fmt.Errorf("patchmetrics: nil database")
	}
	snap.ID = strings.TrimSpace(snap.ID)
	if snap.ID == "" || strings.TrimSpace(snap.Kind) == "" || len(snap.Payload) == 0 {
		return fmt.Errorf("patchmetrics: report snapshot needs id, kind and payload")
	}
	if snap.GeneratedAt.IsZero() {
		snap.GeneratedAt = time.Now().UTC()
	}
	_, err := db.ExecContext(ctx, `INSERT INTO patch_report_snapshots
		(id, kind, scope_key, policy_key, filter_key, generated_at, created_by, row_count, digest, payload_json)
		VALUES (?,?,?,?,?,?,?,?,?,?)`,
		snap.ID, snap.Kind, snap.ScopeKey, snap.PolicyKey, snap.FilterKey,
		snap.GeneratedAt.UTC().Format(time.RFC3339), snap.CreatedBy, snap.RowCount,
		snap.Digest, string(snap.Payload))
	if err != nil {
		return fmt.Errorf("save patch report snapshot: %w", err)
	}
	return nil
}

func GetReportSnapshot(ctx context.Context, db *sql.DB, id string) (ReportSnapshot, error) {
	if db == nil {
		return ReportSnapshot{}, fmt.Errorf("patchmetrics: nil database")
	}
	var out ReportSnapshot
	var generated, payload string
	err := db.QueryRowContext(ctx, `SELECT id, kind, scope_key, policy_key, filter_key, generated_at,
		created_by, row_count, digest, payload_json FROM patch_report_snapshots WHERE id = ?`, strings.TrimSpace(id)).
		Scan(&out.ID, &out.Kind, &out.ScopeKey, &out.PolicyKey, &out.FilterKey, &generated, &out.CreatedBy,
			&out.RowCount, &out.Digest, &payload)
	if err != nil {
		return ReportSnapshot{}, err
	}
	out.GeneratedAt, _ = time.Parse(time.RFC3339, generated)
	out.Payload = []byte(payload)
	return out, nil
}

// ListReportSnapshots returns recent persisted report metadata (no payload)
// newest first, optionally filtered by kind.
func ListReportSnapshots(ctx context.Context, db *sql.DB, kind string, limit int) ([]ReportSnapshot, error) {
	if db == nil {
		return nil, fmt.Errorf("patchmetrics: nil database")
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	q := `SELECT id, kind, scope_key, policy_key, filter_key, generated_at, created_by, row_count, digest
		FROM patch_report_snapshots WHERE 1=1`
	args := []any{}
	if strings.TrimSpace(kind) != "" {
		q += ` AND kind = ?`
		args = append(args, strings.TrimSpace(kind))
	}
	q += ` ORDER BY generated_at DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ReportSnapshot{}
	for rows.Next() {
		var item ReportSnapshot
		var generated string
		if err := rows.Scan(&item.ID, &item.Kind, &item.ScopeKey, &item.PolicyKey, &item.FilterKey,
			&generated, &item.CreatedBy, &item.RowCount, &item.Digest); err != nil {
			return nil, err
		}
		item.GeneratedAt, _ = time.Parse(time.RFC3339, generated)
		out = append(out, item)
	}
	return out, rows.Err()
}

// PruneReportSnapshots removes snapshots older than cutoff and enforces a hard
// retention cap of keep newest rows (keep <= 0 keeps all within cutoff).
func PruneReportSnapshots(ctx context.Context, db *sql.DB, cutoff time.Time, keep int) (int64, error) {
	if db == nil {
		return 0, fmt.Errorf("patchmetrics: nil database")
	}
	var total int64
	if !cutoff.IsZero() {
		res, err := db.ExecContext(ctx, `DELETE FROM patch_report_snapshots WHERE generated_at < ?`,
			cutoff.UTC().Format(time.RFC3339))
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	if keep > 0 {
		res, err := db.ExecContext(ctx, `DELETE FROM patch_report_snapshots WHERE id IN (
			SELECT id FROM patch_report_snapshots ORDER BY generated_at DESC, id DESC LIMIT -1 OFFSET ?)`, keep)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}
