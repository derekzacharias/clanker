package remediate

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

// Existing databases created before Fix & Verify have remediation_items without
// action metadata columns. Opening them must add columns/indexes/triggers without
// failing or losing rows.
func TestOpenMigratesLegacyRemediationItemsForFixVerify(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "intel.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	legacy := `CREATE TABLE remediation_items (
		id TEXT PRIMARY KEY, asset TEXT NOT NULL, finding_key TEXT NOT NULL,
		vulnerability_id TEXT NOT NULL DEFAULT '', product TEXT NOT NULL DEFAULT '',
		installed_version TEXT NOT NULL DEFAULT '', ecosystem TEXT NOT NULL DEFAULT '',
		severity TEXT NOT NULL DEFAULT '', category TEXT NOT NULL DEFAULT '',
		team TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '', state TEXT NOT NULL,
		priority TEXT NOT NULL DEFAULT '', due_at TEXT, fixed_version TEXT NOT NULL DEFAULT '',
		remediation TEXT NOT NULL DEFAULT '', evidence TEXT NOT NULL DEFAULT '',
		report_id TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '',
		first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, updated_at TEXT NOT NULL
	);
	INSERT INTO remediation_items (id, asset, finding_key, vulnerability_id, product, installed_version, ecosystem, severity, category, state, first_seen, last_seen, updated_at)
	VALUES ('REM-1', 'web01', 'fk1', 'CVE-2026-1', 'openssl', '3.0.1', 'Ubuntu:24.04', 'high', 'os_package', 'assigned', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');`
	if _, err := db.Exec(legacy); err != nil {
		t.Fatal(err)
	}
	db.Close()
	st, err := New(db2Open(t, path))
	if err != nil {
		t.Fatalf("New on legacy remediation table: %v", err)
	}
	item, err := st.Get("REM-1")
	if err != nil {
		t.Fatalf("legacy item lost: %v", err)
	}
	if item.ActionID == "" || item.ActionKey == "" {
		t.Fatalf("legacy item action identity not backfilled: %+v", item)
	}
	if err := st.insert(Item{ID: "REM-2", Asset: "web01", FindingKey: "fk2", State: StateAssigned,
		FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC(), UpdatedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("insert after migration (trigger/index check): %v", err)
	}
}
