package patchops

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/bgdnvk/clanker/internal/vuln/remediate"
)

const legacyPatchSchema = `
CREATE TABLE patch_operations (
  id TEXT PRIMARY KEY,
  action_id TEXT NOT NULL DEFAULT '',
  action_key TEXT NOT NULL DEFAULT '',
  action_label TEXT NOT NULL DEFAULT '',
  asset TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  platform TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT '',
  manager TEXT NOT NULL DEFAULT '',
  package_name TEXT NOT NULL DEFAULT '',
  installed_version TEXT NOT NULL DEFAULT '',
  target_version TEXT NOT NULL DEFAULT '',
  target_build TEXT NOT NULL DEFAULT '',
  kb TEXT NOT NULL DEFAULT '',
  previous_version TEXT NOT NULL DEFAULT '',
  restart_required INTEGER NOT NULL DEFAULT 0,
  allow_reboot INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL,
  requested_by TEXT NOT NULL DEFAULT '',
  requested_at TEXT NOT NULL,
  approved_by TEXT NOT NULL DEFAULT '',
  approved_at TEXT,
  window_start TEXT,
  window_end TEXT,
  scheduled_for TEXT,
  reboot_policy TEXT NOT NULL DEFAULT 'manual',
  campaign_id TEXT NOT NULL DEFAULT '',
  task_id TEXT NOT NULL DEFAULT '',
  scan_task_id TEXT NOT NULL DEFAULT '',
  attempts INTEGER NOT NULL DEFAULT 0,
  note TEXT NOT NULL DEFAULT '',
  plan_json TEXT NOT NULL DEFAULT '{}',
  item_ids_json TEXT NOT NULL DEFAULT '[]',
  result_json TEXT NOT NULL DEFAULT '',
  original_operation_id TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE remediation_actions (
  id TEXT PRIMARY KEY,
  action_key TEXT NOT NULL DEFAULT '',
  asset TEXT NOT NULL,
  product TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL DEFAULT '',
  target_version TEXT NOT NULL DEFAULT '',
  target_build TEXT NOT NULL DEFAULT '',
  kb TEXT NOT NULL DEFAULT '',
  package_name TEXT NOT NULL DEFAULT '',
  action_label TEXT NOT NULL DEFAULT '',
  plan_json TEXT NOT NULL DEFAULT '{}',
  restart_required INTEGER NOT NULL DEFAULT 0,
  state TEXT NOT NULL DEFAULT 'awaiting_verification',
  baseline_report_id TEXT NOT NULL DEFAULT '',
  applied_by TEXT NOT NULL DEFAULT '',
  applied_at TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE verification_action_items (
  action_id TEXT NOT NULL,
  item_id TEXT NOT NULL,
  vulnerability_id TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL DEFAULT 'pending',
  reason TEXT NOT NULL DEFAULT '',
  baseline_report_id TEXT NOT NULL DEFAULT '',
  outcome_report_id TEXT NOT NULL DEFAULT '',
  outcome_at TEXT,
  PRIMARY KEY (action_id, item_id)
);
CREATE TABLE verification_receipts (
  id TEXT PRIMARY KEY,
  action_id TEXT NOT NULL DEFAULT '',
  item_id TEXT NOT NULL DEFAULT '',
  asset TEXT NOT NULL,
  vulnerability_id TEXT NOT NULL DEFAULT '',
  product TEXT NOT NULL DEFAULT '',
  action_label TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  evidence_scope TEXT NOT NULL DEFAULT '',
  reporting_report_id TEXT NOT NULL DEFAULT '',
  baseline_report_id TEXT NOT NULL DEFAULT '',
  verification_report_id TEXT NOT NULL DEFAULT '',
  verification_report_finished TEXT NOT NULL DEFAULT '',
  finding_first_seen TEXT NOT NULL DEFAULT '',
  finding_last_seen TEXT NOT NULL DEFAULT '',
  verified_at TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'report',
  actor TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
`

func legacyMigrationDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "legacy.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(legacyPatchSchema); err != nil {
		t.Fatal(err)
	}
	now := "2026-12-20T12:00:00Z"
	// Two legacy operations share ACT-A (ambiguous attribution); POP-3 is unique.
	stmts := []struct {
		q    string
		args []any
	}{
		{`INSERT INTO patch_operations (id, action_id, action_key, action_label, asset, agent_id, platform, kind, manager,
			package_name, installed_version, target_version, state, requested_by, requested_at, approved_by, approved_at,
			window_start, window_end, task_id, result_json, plan_json, item_ids_json, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			[]any{"POP-1", "ACT-A", "key-a", "openssl 2.0", "web01", "AGT-1", "debian", "package_upgrade", "apt",
				"openssl", "1.0", "2.0", "verified", "admin", now, "admin", now, now, "2026-12-20T13:00:00Z",
				"TASK-1", `{"operation_id":"POP-1","status":"done","healthy":true,"after_version":"2.0","completed_at":"2026-12-20T12:10:00Z"}`, "{}", "[]", now, now}},
		{`INSERT INTO patch_operations (id, action_id, action_key, action_label, asset, agent_id, platform, kind, manager,
			package_name, installed_version, target_version, state, requested_by, requested_at, approved_by, approved_at,
			window_start, window_end, task_id, result_json, plan_json, item_ids_json, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			[]any{"POP-2", "ACT-A", "key-a", "openssl 3.0", "web01", "AGT-1", "debian", "package_upgrade", "apt",
				"openssl", "1.0", "3.0", "applied", "admin", now, "admin", now, now, "2026-12-20T14:00:00Z",
				"TASK-2", `{"operation_id":"POP-2","status":"done","healthy":true,"after_version":"3.0"}`, "{}", "[]", now, now}},
		{`INSERT INTO patch_operations (id, action_id, action_key, action_label, asset, agent_id, platform, kind, manager,
			package_name, installed_version, target_version, state, requested_by, requested_at, approved_by, approved_at,
			window_start, window_end, task_id, result_json, plan_json, item_ids_json, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			[]any{"POP-3", "ACT-B", "key-b", "curl 2.0", "web02", "AGT-2", "debian", "package_upgrade", "apt",
				"curl", "1.0", "2.0", "verified", "admin", now, "admin", now, now, "2026-12-20T15:00:00Z",
				"TASK-3", `{"operation_id":"POP-3","status":"done","healthy":true,"before_version":"1.0","after_version":"2.0"}`, "{}", "[]", now, now}},
		{`INSERT INTO remediation_actions (id, action_key, asset, product, kind, target_version, package_name, action_label, state, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)`, []any{"ACT-A", "key-a", "web01", "openssl", "debian_package", "2.0", "openssl", "openssl", "verified", now, now}},
		{`INSERT INTO remediation_actions (id, action_key, asset, product, kind, target_version, package_name, action_label, state, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?)`, []any{"ACT-B", "key-b", "web02", "curl", "debian_package", "2.0", "curl", "curl", "awaiting_verification", now, now}},
		{`INSERT INTO verification_action_items (action_id, item_id, vulnerability_id, outcome, reason, baseline_report_id, outcome_report_id, outcome_at)
			VALUES (?,?,?,?,?,?,?,?)`, []any{"ACT-A", "REM-A", "CVE-2026-7001", "verified", "legacy", "SCAN-A", "SCAN-B", now}},
		{`INSERT INTO verification_action_items (action_id, item_id, vulnerability_id, outcome, reason, baseline_report_id, outcome_report_id, outcome_at)
			VALUES (?,?,?,?,?,?,?,?)`, []any{"ACT-B", "REM-B", "CVE-2026-7002", "pending", "", "SCAN-C", "", nil}},
		{`INSERT INTO verification_receipts (id, action_id, item_id, asset, vulnerability_id, product, action_label, outcome, reason,
			evidence_scope, reporting_report_id, baseline_report_id, verification_report_id, verification_report_finished,
			finding_first_seen, finding_last_seen, verified_at, source, actor, created_at)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			[]any{"VR-LEGACY-A", "ACT-A", "REM-A", "web01", "CVE-2026-7001", "openssl", "openssl", "verified", "legacy",
				"packages", "SCAN-A", "SCAN-A", "SCAN-B", now, now, now, now, "report", "", now}},
	}
	for _, st := range stmts {
		if _, err := db.Exec(st.q, st.args...); err != nil {
			t.Fatalf("seed legacy DB: %v", err)
		}
	}
	return db
}

func TestLegacyAttemptMigrationAndIdempotency(t *testing.T) {
	ctx := context.Background()
	db := legacyMigrationDB(t)
	// API initialization order: remediation first (adds its additive columns),
	// patchops second (creates attempts and backfills unambiguous links).
	rem, err := remediate.New(db)
	if err != nil {
		t.Fatalf("remediate.New: %v", err)
	}
	patch, err := New(db)
	if err != nil {
		t.Fatalf("patchops.New: %v", err)
	}
	ops, err := patch.ListOperations(ctx, "", 10)
	if err != nil || len(ops) != 3 {
		t.Fatalf("operations = %+v err=%v", ops, err)
	}
	byID := map[string]Operation{}
	for _, op := range ops {
		byID[op.ID] = op
		if op.AttemptID == "" || !strings.HasPrefix(op.AttemptID, "PAT-LEGACY-") {
			t.Fatalf("operation %s missing deterministic legacy attempt: %+v", op.ID, op)
		}
	}
	op1, op3 := byID["POP-1"], byID["POP-3"]
	if op1.AttemptID == op3.AttemptID {
		t.Fatalf("distinct legacy operations share attempt id %s", op1.AttemptID)
	}
	att1, err := patch.GetAttempt(ctx, op1.AttemptID)
	if err != nil {
		t.Fatal(err)
	}
	if !att1.Legacy || !att1.LegacyAmbiguous || att1.TargetVersion != "2.0" || att1.InstalledVersion != "1.0" || att1.ActionID != "ACT-A" {
		t.Fatalf("ambiguous legacy attempt = %+v", att1)
	}
	att3, err := patch.GetAttempt(ctx, op3.AttemptID)
	if err != nil {
		t.Fatal(err)
	}
	if !att3.Legacy || att3.LegacyAmbiguous || att3.TargetVersion != "2.0" || att3.AgentID != "AGT-2" {
		t.Fatalf("unique legacy attempt = %+v", att3)
	}
	if len(att3.ItemIDs) != 0 && att3.ItemIDs == nil {
		t.Fatalf("unexpected nil item ids")
	}

	actionA, err := rem.GetAction(ctx, "ACT-A")
	if err != nil {
		t.Fatal(err)
	}
	if !actionA.LegacyAmbiguous || actionA.AttemptID != "" {
		t.Fatalf("ambiguous legacy action = %+v", actionA)
	}
	actionB, err := rem.GetAction(ctx, "ACT-B")
	if err != nil {
		t.Fatal(err)
	}
	if actionB.LegacyAmbiguous || actionB.AttemptID != op3.AttemptID {
		t.Fatalf("unique legacy action = %+v want attempt %s", actionB, op3.AttemptID)
	}
	var itemAttempt string
	if err := db.QueryRow(`SELECT attempt_id FROM verification_action_items WHERE action_id='ACT-B' AND item_id='REM-B'`).Scan(&itemAttempt); err != nil {
		t.Fatal(err)
	}
	if itemAttempt != op3.AttemptID {
		t.Fatalf("action item attempt_id = %q want %q", itemAttempt, op3.AttemptID)
	}
	receiptA, err := rem.GetReceipt(ctx, "VR-LEGACY-A")
	if err != nil {
		t.Fatal(err)
	}
	if receiptA.AttemptID != "" {
		t.Fatalf("ambiguous legacy receipt was assigned attempt %q", receiptA.AttemptID)
	}

	// Ambiguous legacy associations must not grant rollback or verification.
	if _, err := patch.RollbackOperation(ctx, "POP-1", "admin"); !errors.Is(err, ErrNotRollbackable) {
		t.Fatalf("ambiguous legacy rollback error = %v, want ErrNotRollbackable", err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for _, row := range []struct{ id, asset, vuln string }{
		{"REM-A", "web01", "CVE-2026-7001"},
		{"REM-B", "web02", "CVE-2026-7002"},
	} {
		if _, err := db.Exec(`INSERT INTO remediation_items
			(id, asset, finding_key, vulnerability_id, product, state, first_seen, last_seen, updated_at, verification_action_id, report_id, evidence_scope)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
			row.id, row.asset, "fk-"+row.id, row.vuln, "pkg", "pending_verification", now, now, now,
			map[string]string{"REM-A": "ACT-A", "REM-B": "ACT-B"}[row.id], "SCAN-C", "packages"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := rem.MarkVerifiedWithReceipt(ctx, "REM-A", "SCAN-VERIFY-A", "manual", "dana"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "ambiguous") {
		t.Fatalf("ambiguous legacy verification error = %v", err)
	}
	itA, _ := rem.Get("REM-A")
	if itA.State != "pending_verification" {
		t.Fatalf("ambiguous item state changed to %s", itA.State)
	}
	if _, err := rem.MarkVerifiedWithReceipt(ctx, "REM-B", "SCAN-VERIFY-B", "manual", "dana"); err != nil {
		t.Fatalf("unambiguous verification failed: %v", err)
	}
	receipts, err := rem.ListReceipts(ctx, remediate.ReceiptFilter{Item: "REM-B", Limit: 10})
	if err != nil || len(receipts) != 1 || receipts[0].AttemptID != op3.AttemptID {
		t.Fatalf("unambiguous receipt = %+v err=%v", receipts, err)
	}
	// Unique legacy attempt can be rolled back as a new attempt under the original.
	rb, err := patch.RollbackOperation(ctx, "POP-3", "admin")
	if err != nil {
		t.Fatalf("unique legacy rollback: %v", err)
	}
	rbAttempts, err := patch.ListAttempts(ctx, rb.ID)
	if err != nil || len(rbAttempts) != 1 || rbAttempts[0].OriginalAttemptID != op3.AttemptID {
		t.Fatalf("rollback attempt = %+v err=%v", rbAttempts, err)
	}

	// Re-running both stores' migrations is idempotent.
	if _, err := remediate.New(db); err != nil {
		t.Fatal(err)
	}
	if _, err := New(db); err != nil {
		t.Fatal(err)
	}
	ops2, _ := patch.ListOperations(ctx, "", 10)
	for _, op := range ops2 {
		if op.ID == "POP-1" || op.ID == "POP-2" || op.ID == "POP-3" {
			if op.AttemptID != byID[op.ID].AttemptID {
				t.Fatalf("migration replay changed attempt id for %s: %s -> %s", op.ID, byID[op.ID].AttemptID, op.AttemptID)
			}
		}
	}
	all1, _ := patch.ListAttempts(ctx, "POP-1")
	all2, _ := patch.ListAttempts(ctx, "POP-2")
	all3, _ := patch.ListAttempts(ctx, "POP-3")
	if len(all1) != 1 || len(all2) != 1 || len(all3) != 1 {
		t.Fatalf("migration replay duplicated attempts: %d/%d/%d", len(all1), len(all2), len(all3))
	}
	actionAAfter, _ := rem.GetAction(ctx, "ACT-A")
	actionBAfter, _ := rem.GetAction(ctx, "ACT-B")
	if !actionAAfter.LegacyAmbiguous || actionAAfter.AttemptID != "" || actionBAfter.AttemptID != op3.AttemptID || actionBAfter.LegacyAmbiguous {
		t.Fatalf("migration replay changed actions: A=%+v B=%+v", actionAAfter, actionBAfter)
	}
}
