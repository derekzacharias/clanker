package patchmetrics

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const snapshotSchema = `
CREATE TABLE IF NOT EXISTS patch_metric_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scope_type TEXT NOT NULL,
  policy_key TEXT NOT NULL,
  snapshot_date TEXT NOT NULL,
  captured_at TEXT NOT NULL,
  compliance_percent REAL,
  compliant_endpoints INTEGER NOT NULL DEFAULT 0,
  non_compliant_endpoints INTEGER NOT NULL DEFAULT 0,
  denominator INTEGER NOT NULL DEFAULT 0,
  total_endpoints INTEGER NOT NULL DEFAULT 0,
  endpoints_needing_updates INTEGER NOT NULL DEFAULT 0,
  urgent_updates INTEGER NOT NULL DEFAULT 0,
  needs_attention INTEGER NOT NULL DEFAULT 0,
  required_updates INTEGER NOT NULL DEFAULT 0,
  UNIQUE(scope_type, policy_key, snapshot_date)
);
CREATE INDEX IF NOT EXISTS idx_patch_metric_snapshots_date ON patch_metric_snapshots(scope_type, policy_key, snapshot_date);
`

type TrendPoint struct {
	Date                  string    `json:"date"`
	CapturedAt            time.Time `json:"captured_at"`
	CompliancePercent     *float64  `json:"compliance_percent"`
	CompliantEndpoints    int       `json:"compliant_endpoints"`
	NonCompliantEndpoints int       `json:"non_compliant_endpoints"`
	Denominator           int       `json:"denominator"`
	TotalEndpoints        int       `json:"total_endpoints"`
	EndpointsNeeding      int       `json:"endpoints_needing_updates"`
	UrgentUpdates         int       `json:"urgent_updates"`
	NeedsAttention        int       `json:"needs_attention"`
	RequiredUpdates       int       `json:"required_updates"`
}

type Trend struct {
	Days             int          `json:"days"`
	ScopeType        string       `json:"scope_type"`
	PolicyKey        string       `json:"policy_key"`
	HistoryAvailable bool         `json:"history_available"`
	Points           []TrendPoint `json:"points"`
}

func EnsureSchema(db *sql.DB) error {
	if db == nil {
		return fmt.Errorf("patchmetrics: nil database")
	}
	if _, err := db.Exec(snapshotSchema); err != nil {
		return fmt.Errorf("initialise patch metric snapshots: %w", err)
	}
	if err := ensureReportSnapshotSchema(db); err != nil {
		return err
	}
	return nil
}

// RecordSnapshot upserts the real snapshot for the UTC day. Repeated dashboard
// reads on the same day update that day's point rather than fabricating
// multiple intraday history entries.
func RecordSnapshot(ctx context.Context, db *sql.DB, scopeType, policyKey string, captured time.Time, snap Snapshot) error {
	if db == nil {
		return fmt.Errorf("patchmetrics: nil database")
	}
	captured = captured.UTC()
	date := captured.Format("2006-01-02")
	var percent any
	if snap.Compliance.Percent != nil {
		percent = *snap.Compliance.Percent
	}
	_, err := db.ExecContext(ctx, `INSERT INTO patch_metric_snapshots
		(scope_type, policy_key, snapshot_date, captured_at, compliance_percent, compliant_endpoints,
		 non_compliant_endpoints, denominator, total_endpoints, endpoints_needing_updates, urgent_updates,
		 needs_attention, required_updates)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(scope_type, policy_key, snapshot_date) DO UPDATE SET
		  captured_at = excluded.captured_at,
		  compliance_percent = excluded.compliance_percent,
		  compliant_endpoints = excluded.compliant_endpoints,
		  non_compliant_endpoints = excluded.non_compliant_endpoints,
		  denominator = excluded.denominator,
		  total_endpoints = excluded.total_endpoints,
		  endpoints_needing_updates = excluded.endpoints_needing_updates,
		  urgent_updates = excluded.urgent_updates,
		  needs_attention = excluded.needs_attention,
		  required_updates = excluded.required_updates`,
		scopeType, policyKey, date, captured.Format(time.RFC3339), percent,
		snap.Compliance.CompliantEndpoints, snap.Compliance.NonCompliantEndpoints,
		snap.Compliance.Denominator, snap.Compliance.TotalEndpoints,
		snap.EndpointsNeedingUpdates, snap.UrgentUpdates, snap.NeedsAttention.UniqueEndpoints,
		snap.Compliance.RequiredUpdatesCount)
	return err
}

// QueryTrend returns stored daily snapshots for the trailing window. A trend is
// only "available" when at least two stored days exist; one point is shown
// honestly as insufficient history rather than drawn as a trend.
func QueryTrend(ctx context.Context, db *sql.DB, scopeType, policyKey string, now time.Time, days int) (Trend, error) {
	if db == nil {
		return Trend{}, fmt.Errorf("patchmetrics: nil database")
	}
	if days <= 0 {
		days = 30
	}
	now = now.UTC()
	cutoff := now.AddDate(0, 0, -(days - 1)).Format("2006-01-02")
	out := Trend{Days: days, ScopeType: scopeType, PolicyKey: policyKey, Points: []TrendPoint{}}
	rows, err := db.QueryContext(ctx, `SELECT snapshot_date, captured_at, compliance_percent,
		compliant_endpoints, non_compliant_endpoints, denominator, total_endpoints,
		endpoints_needing_updates, urgent_updates, needs_attention, required_updates
		FROM patch_metric_snapshots
		WHERE scope_type = ? AND policy_key = ? AND snapshot_date >= ?
		ORDER BY snapshot_date ASC`, scopeType, policyKey, cutoff)
	if err != nil {
		return Trend{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var p TrendPoint
		var captured, date string
		var percent sql.NullFloat64
		if err := rows.Scan(&date, &captured, &percent, &p.CompliantEndpoints, &p.NonCompliantEndpoints,
			&p.Denominator, &p.TotalEndpoints, &p.EndpointsNeeding, &p.UrgentUpdates, &p.NeedsAttention,
			&p.RequiredUpdates); err != nil {
			return Trend{}, err
		}
		p.Date = date
		if t, perr := time.Parse(time.RFC3339, captured); perr == nil {
			p.CapturedAt = t.UTC()
		}
		if percent.Valid {
			v := percent.Float64
			p.CompliancePercent = &v
		}
		out.Points = append(out.Points, p)
	}
	if err := rows.Err(); err != nil {
		return Trend{}, err
	}
	out.HistoryAvailable = len(out.Points) >= 2
	return out, nil
}
