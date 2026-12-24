package intel

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func TestPruneRunsRetainsReportsReferencedByVerificationReceipt(t *testing.T) {
	st, err := OpenStore(filepath.Join(t.TempDir(), "intel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	if _, err := st.DB().Exec(`CREATE TABLE verification_receipts (
		id TEXT PRIMARY KEY, verification_report_id TEXT NOT NULL DEFAULT '',
		baseline_report_id TEXT NOT NULL DEFAULT '', reporting_report_id TEXT NOT NULL DEFAULT '')`); err != nil {
		t.Fatal(err)
	}
	old := time.Now().UTC().AddDate(0, -2, 0)
	save := func(id, host string) {
		rec := model.RunRecord{ID: id, Host: host, StartedAt: old.Add(-time.Minute), FinishedAt: old}
		if err := st.SaveRun(ctx, rec, []byte(`{}`)); err != nil {
			t.Fatal(err)
		}
	}
	save("SCAN-VERIFIED", "verified-host")
	save("SCAN-PLAIN", "plain-host")
	if _, err := st.DB().Exec(`UPDATE report_derivations SET status = 'done'`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`INSERT INTO verification_receipts
		(id, verification_report_id, baseline_report_id, reporting_report_id)
		VALUES ('VR-1','SCAN-VERIFIED','SCAN-BASE','SCAN-REPORT')`); err != nil {
		t.Fatal(err)
	}
	removed, err := st.PruneRuns(ctx, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want only the unreferenced run", removed)
	}
	var kept int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM runs WHERE id = 'SCAN-VERIFIED'`).Scan(&kept); err != nil {
		t.Fatal(err)
	}
	if kept != 1 {
		t.Fatal("retention deleted a report referenced by a verification receipt")
	}
	var plain int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM runs WHERE id = 'SCAN-PLAIN'`).Scan(&plain); err != nil {
		t.Fatal(err)
	}
	if plain != 0 {
		t.Fatal("unreferenced run was not pruned")
	}
}
