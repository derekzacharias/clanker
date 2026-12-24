package remediate

import (
	"context"
	"database/sql"
	"math"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func completeReport(id, host string, finished time.Time, scopes map[string]model.ScopeCompleteness) model.Report {
	complete := true
	return model.Report{
		ReportID: id,
		Metadata: model.ScanMetadata{
			Host: host, Mode: "local", Complete: &complete,
			StartedAt: finished.Add(-time.Minute), FinishedAt: &finished,
			EvidenceCompleteness: scopes,
		},
	}
}

func verificationStore(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "intel.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	st, err := New(db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })
	return st, &now
}

func TestVerificationAcceptanceScenario77Verified2Still1Inconclusive(t *testing.T) {
	st, clock := verificationStore(t)
	ctx := context.Background()
	policy := DefaultPolicy()
	finished := *clock
	scopes := map[string]model.ScopeCompleteness{
		"packages":      {Complete: true},
		"windows_build": {Complete: false, Reasons: []string{"endpoint did not report build evidence"}},
	}
	rep := completeReport("SCAN-80", "web01", finished, scopes)
	for i := 0; i < 80; i++ {
		rep.Findings = append(rep.Findings, model.Finding{
			Asset: "web01", Ecosystem: "Ubuntu:24.04", Product: "openssl", InstalledVersion: "3.0.1",
			VulnerabilityID: "CVE-2026-" + pad3(i+1), Severity: "high",
			Affected: model.ApplicabilityConfirmed, Confidence: model.ConfidenceHigh,
			FixedVersion: "3.0.13", Remediation: "Upgrade openssl to 3.0.13",
		})
	}
	if _, _, _, _, err := st.ReconcileReport(ctx, rep, []string{"web01"}, policy); err != nil {
		t.Fatalf("reconcile S1: %v", err)
	}
	items, err := st.List(ctx, Filter{Asset: "web01"}, policy)
	if err != nil || len(items) != 80 {
		t.Fatalf("items = %d err=%v", len(items), err)
	}
	// Make one targeted finding depend on the windows_build evidence scope so an
	// incomplete scope yields an inconclusive outcome while packages verify.
	conclusiveExcludedID := items[79].ID
	if _, err := st.db.Exec(`UPDATE remediation_items SET evidence_scope = 'windows_build' WHERE id = ?`, conclusiveExcludedID); err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(items))
	for _, it := range items {
		ids = append(ids, it.ID)
	}
	actionKey := items[0].ActionKey
	actionID := items[0].ActionID
	if actionKey == "" || actionID == "" {
		t.Fatalf("items lack action identity: %+v", items[0])
	}
	*clock = clock.Add(time.Hour)
	action, _, err := st.ApplyAction(ctx, ActionApply{
		ActionID: actionID, ActionKey: actionKey, Asset: "web01", Product: "openssl",
		Kind: "debian_package", TargetVersion: "3.0.13", ActionLabel: "Apply 3.0.13 to openssl on web01",
		PlanJSON: `{"status":"verified"}`, Notes: "ran apt", Actor: "dana", ItemIDs: ids,
	})
	if err != nil {
		t.Fatalf("ApplyAction: %v", err)
	}
	if action.State != ActionAwaitingVerification || action.Counts.Pending != 80 {
		t.Fatalf("applied action = %+v", action)
	}
	items, _ = st.List(ctx, Filter{Asset: "web01"}, policy)
	for _, it := range items {
		if it.State != StatePendingVerification {
			t.Fatalf("item %s state = %s, want pending verification (never resolved by apply)", it.ID, it.State)
		}
	}

	// Next assessment: 2 findings still present (one at a changed version), 77
	// package findings absent, and the windows_build-scoped finding absent from an
	// incomplete scope.
	*clock = clock.Add(time.Hour)
	next := completeReport("SCAN-81", "web01", clock.Add(-30*time.Minute), scopes)
	// Finding 0 and 79 are still present; finding 79 changed installed version to
	// prove logical matching catches a still-vulnerable upgrade.
	for _, idx := range []int{0, 1} {
		f := model.Finding{
			Asset: "web01", Ecosystem: "Ubuntu:24.04", Product: "openssl", InstalledVersion: "3.0.1",
			VulnerabilityID: "CVE-2026-" + pad3(idx+1), Severity: "high",
			Affected: model.ApplicabilityConfirmed, Confidence: model.ConfidenceHigh,
			FixedVersion: "3.0.13", Remediation: "Upgrade openssl to 3.0.13",
		}
		if idx == 1 {
			f.InstalledVersion = "3.0.2"
		}
		next.Findings = append(next.Findings, f)
	}
	if _, _, _, _, err := st.ReconcileReport(ctx, next, []string{"web01"}, policy); err != nil {
		t.Fatalf("reconcile S2: %v", err)
	}
	action, err = st.GetAction(ctx, actionID)
	if err != nil {
		t.Fatal(err)
	}
	if action.State != ActionPartiallyVerified {
		t.Fatalf("action state = %s, want partially_verified (counts %+v)", action.State, action.Counts)
	}
	if action.Counts.Verified != 77 || action.Counts.StillPresent != 2 || action.Counts.Inconclusive != 1 || action.Counts.Pending != 0 {
		t.Fatalf("counts = %+v, want 77/2/1/0", action.Counts)
	}
	items, _ = st.List(ctx, Filter{Asset: "web01"}, policy)
	if len(items) != 80 {
		t.Fatalf("logical matching created duplicate work items: got %d", len(items))
	}
	states := map[string]int{}
	for _, it := range items {
		states[string(it.State)]++
	}
	if states[string(StateResolved)] != 77 || states[string(StateDetected)] != 2 || states[string(StatePendingVerification)] != 1 {
		t.Fatalf("states = %v, want 77 resolved / 2 detected / 1 pending_verification", states)
	}
	receipts, err := st.ListReceipts(ctx, ReceiptFilter{Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	byOutcome := map[string]int{}
	for _, r := range receipts {
		byOutcome[r.Outcome]++
	}
	if byOutcome[OutcomeVerified] != 77 || byOutcome[OutcomeStillPresent] != 2 || byOutcome[OutcomeInconclusive] != 1 {
		t.Fatalf("receipt outcomes = %v", byOutcome)
	}
	proof, err := st.Proof(ctx, clock.AddDate(0, 0, -30))
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(proof.VerificationRate-0.9625) > 1e-9 {
		t.Fatalf("verification rate = %v, want 0.9625", proof.VerificationRate)
	}
	if proof.VerifiedFindings != 77 || proof.StillPresentFindings != 2 || proof.InconclusiveFindings != 1 {
		t.Fatalf("proof = %+v", proof)
	}
	// Idempotency: reconciling the same report again does not duplicate receipts.
	if _, _, _, _, err := st.ReconcileReport(ctx, next, []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	receipts2, _ := st.ListReceipts(ctx, ReceiptFilter{Limit: 500})
	if len(receipts2) != len(receipts) {
		t.Fatalf("duplicate receipts after retry: %d -> %d", len(receipts), len(receipts2))
	}
}

func pad3(n int) string {
	if n < 10 {
		return "00" + string(rune('0'+n))
	}
	if n < 100 {
		return "0" + string(rune('0'+n/10)) + string(rune('0'+n%10))
	}
	return string(rune('0'+n/100)) + string(rune('0'+(n/10)%10)) + string(rune('0'+n%10))
}

func TestIncompleteEvidenceNeverResolvesAFinding(t *testing.T) {
	st, clock := verificationStore(t)
	ctx := context.Background()
	policy := DefaultPolicy()
	finished := *clock
	rep := completeReport("S1", "host1", finished, map[string]model.ScopeCompleteness{"packages": {Complete: true}})
	rep.Findings = []model.Finding{{
		Asset: "host1", Ecosystem: "Debian:12", Product: "curl", InstalledVersion: "1.0",
		VulnerabilityID: "CVE-1", Severity: "high", Affected: model.ApplicabilityConfirmed,
		FixedVersion: "2.0",
	}}
	if _, _, _, _, err := st.ReconcileReport(ctx, rep, []string{"host1"}, policy); err != nil {
		t.Fatal(err)
	}
	items, _ := st.List(ctx, Filter{Asset: "host1"}, policy)
	if _, _, err := st.ApplyAction(ctx, ActionApply{
		ActionID: items[0].ActionID, ActionKey: items[0].ActionKey, Asset: "host1", Product: "curl",
		Kind: "debian_package", TargetVersion: "2.0", Actor: "dana", PlanJSON: "{}", ItemIDs: []string{items[0].ID},
	}); err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(time.Hour)
	next := completeReport("S2", "host1", *clock, map[string]model.ScopeCompleteness{
		"packages": {Complete: false, Reasons: []string{"dpkg query timed out"}},
	})
	if _, _, _, _, err := st.ReconcileReport(ctx, next, []string{"host1"}, policy); err != nil {
		t.Fatal(err)
	}
	it, _ := st.Get(items[0].ID)
	if it.State != StatePendingVerification {
		t.Fatalf("incomplete assessment resolved item without proof: %s", it.State)
	}
	action, _ := st.GetAction(ctx, items[0].ActionID)
	if action.State != ActionInconclusive || action.Counts.Inconclusive != 1 {
		t.Fatalf("action = %+v", action)
	}
	receipts, _ := st.ListReceipts(ctx, ReceiptFilter{Outcome: OutcomeInconclusive})
	if len(receipts) != 1 {
		t.Fatalf("receipts = %+v", receipts)
	}
	// A later complete assessment resolves it.
	*clock = clock.Add(time.Hour)
	third := completeReport("S3", "host1", *clock, map[string]model.ScopeCompleteness{"packages": {Complete: true}})
	if _, _, _, _, err := st.ReconcileReport(ctx, third, []string{"host1"}, policy); err != nil {
		t.Fatal(err)
	}
	it, _ = st.Get(items[0].ID)
	if it.State != StateResolved || it.VerifiedReport != "S3" {
		t.Fatalf("item after complete report = %+v", it)
	}
	action, _ = st.GetAction(ctx, items[0].ActionID)
	if action.State != ActionVerified || action.Counts.Verified != 1 {
		t.Fatalf("action after complete report = %+v", action)
	}
}

func TestManualVerificationRecordsReceipt(t *testing.T) {
	st, clock := verificationStore(t)
	ctx := context.Background()
	policy := DefaultPolicy()
	rep := completeReport("S1", "host1", *clock, map[string]model.ScopeCompleteness{"packages": {Complete: true}})
	rep.Findings = []model.Finding{{
		Asset: "host1", Ecosystem: "Debian:12", Product: "curl", InstalledVersion: "1.0",
		VulnerabilityID: "CVE-1", Severity: "high", Affected: model.ApplicabilityConfirmed, FixedVersion: "2.0",
	}}
	if _, _, _, _, err := st.ReconcileReport(ctx, rep, []string{"host1"}, policy); err != nil {
		t.Fatal(err)
	}
	items, _ := st.List(ctx, Filter{Asset: "host1"}, policy)
	applied := StateInProgress
	if _, err := st.Update(ctx, items[0].ID, Patch{State: &applied}); err != nil {
		t.Fatal(err)
	}
	pending := StateApplied
	if _, err := st.Update(ctx, items[0].ID, Patch{State: &pending}); err != nil {
		t.Fatal(err)
	}
	item, err := st.MarkVerifiedWithReceipt(ctx, items[0].ID, "S2", "manual", "dana")
	if err != nil {
		t.Fatal(err)
	}
	if item.State != StateResolved || item.VerifiedReport != "S2" {
		t.Fatalf("item = %+v", item)
	}
	receipts, _ := st.ListReceipts(ctx, ReceiptFilter{Item: item.ID})
	if len(receipts) != 1 || receipts[0].Outcome != OutcomeVerified || receipts[0].Actor != "dana" {
		t.Fatalf("receipts = %+v", receipts)
	}
}
