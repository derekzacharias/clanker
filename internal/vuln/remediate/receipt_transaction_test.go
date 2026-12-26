package remediate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func seedPendingAction(t *testing.T, st *Store, clock *time.Time) (Item, VerificationAction) {
	t.Helper()
	ctx := context.Background()
	policy := DefaultPolicy()
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	rep := completeReport("SCAN-TX-1", "web01", *clock, scopes)
	rep.Findings = []model.Finding{{
		Asset: "web01", Ecosystem: "Ubuntu:24.04", Product: "openssl", InstalledVersion: "1.0",
		VulnerabilityID: "CVE-2026-8401", Severity: "high", Affected: model.ApplicabilityConfirmed,
		FixedVersion: "2.0",
	}}
	if _, _, _, _, err := st.ReconcileReport(ctx, rep, []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	items, _ := st.List(ctx, Filter{Asset: "web01"}, policy)
	if len(items) != 1 {
		t.Fatalf("items = %+v", items)
	}
	*clock = clock.Add(10 * time.Minute)
	action, _, err := st.ApplyAction(ctx, ActionApply{
		ActionID: items[0].ActionID, AttemptID: "PAT-TX-1", ActionKey: items[0].ActionKey,
		Asset: "web01", Product: "openssl", Kind: "debian_package", TargetVersion: "2.0",
		ActionLabel: "openssl 2.0", Actor: "dana", PlanJSON: "{}", ItemIDs: []string{items[0].ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	item, err := st.Get(items[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if item.State != StatePendingVerification || action.State != ActionAwaitingVerification {
		t.Fatalf("precondition item=%s action=%s", item.State, action.State)
	}
	return *item, action
}

func TestReviewReceiptWrite(t *testing.T) {
	ctx := context.Background()
	st, clock := verificationStore(t)
	item, action := seedPendingAction(t, st, clock)
	if _, err := st.db.Exec(`CREATE TRIGGER fail_receipt BEFORE INSERT ON verification_receipts
		BEGIN SELECT RAISE(ABORT, 'injected receipt failure'); END`); err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(10 * time.Minute)
	if _, err := st.MarkVerifiedWithReceipt(ctx, item.ID, "SCAN-TX-2", "manual", "dana"); err == nil || !strings.Contains(err.Error(), "injected receipt failure") {
		t.Fatalf("expected injected receipt error, got %v", err)
	}
	after, err := st.Get(item.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.State != StatePendingVerification || after.VerifiedReport != "" {
		t.Fatalf("receipt failure left item mutated: %+v", after)
	}
	act, err := st.GetAction(ctx, action.ID)
	if err != nil {
		t.Fatal(err)
	}
	if act.State != ActionAwaitingVerification || act.Counts.Pending != 1 || act.Counts.Verified != 0 {
		t.Fatalf("receipt failure changed action counts: %+v", act)
	}
	receipts, _ := st.ListReceipts(ctx, ReceiptFilter{Item: item.ID, Limit: 10})
	if len(receipts) != 0 {
		t.Fatalf("receipt exists after failed insert: %+v", receipts)
	}

	// Removing the injected failure lets the same request succeed exactly once.
	if _, err := st.db.Exec(`DROP TRIGGER fail_receipt`); err != nil {
		t.Fatal(err)
	}
	verified, err := st.MarkVerifiedWithReceipt(ctx, item.ID, "SCAN-TX-2", "manual", "dana")
	if err != nil {
		t.Fatal(err)
	}
	if verified.State != StateResolved || verified.VerifiedReport != "SCAN-TX-2" {
		t.Fatalf("verified item = %+v", verified)
	}
	act, _ = st.GetAction(ctx, action.ID)
	if act.State != ActionVerified || act.Counts.Verified != 1 || act.Counts.Pending != 0 {
		t.Fatalf("action after repair = %+v", act)
	}
	receipts, _ = st.ListReceipts(ctx, ReceiptFilter{Item: item.ID, Limit: 10})
	if len(receipts) != 1 || receipts[0].Outcome != OutcomeVerified || receipts[0].AttemptID != "PAT-TX-1" || receipts[0].VerificationReportID != "SCAN-TX-2" {
		t.Fatalf("receipts after repair = %+v", receipts)
	}
	// Replay must not add a second receipt or change counters.
	if _, err := st.MarkVerifiedWithReceipt(ctx, item.ID, "SCAN-TX-2", "manual", "dana"); err == nil {
		t.Fatal("replayed manual verification unexpectedly succeeded")
	}
	receipts2, _ := st.ListReceipts(ctx, ReceiptFilter{Item: item.ID, Limit: 10})
	if len(receipts2) != 1 {
		t.Fatalf("replay duplicated receipts: %+v", receipts2)
	}
	actAfter, _ := st.GetAction(ctx, action.ID)
	if actAfter.Counts != act.Counts {
		t.Fatalf("replay changed counters: %+v vs %+v", actAfter.Counts, act.Counts)
	}
}

func TestReceiptFailureAtActionUpdateRollsBackItem(t *testing.T) {
	ctx := context.Background()
	st, clock := verificationStore(t)
	item, action := seedPendingAction(t, st, clock)
	if _, err := st.db.Exec(`CREATE TRIGGER fail_action_update BEFORE UPDATE ON remediation_actions
		BEGIN SELECT RAISE(ABORT, 'injected action-state failure'); END`); err != nil {
		t.Fatal(err)
	}
	*clock = clock.Add(10 * time.Minute)
	if _, err := st.MarkVerifiedWithReceipt(ctx, item.ID, "SCAN-TX-3", "manual", "dana"); err == nil || !strings.Contains(err.Error(), "injected action-state failure") {
		t.Fatalf("expected injected action-state error, got %v", err)
	}
	after, _ := st.Get(item.ID)
	if after.State != StatePendingVerification {
		t.Fatalf("item mutated despite action-state failure: %s", after.State)
	}
	act, _ := st.GetAction(ctx, action.ID)
	if act.State != ActionAwaitingVerification || act.Counts.Pending != 1 || act.Counts.Verified != 0 {
		t.Fatalf("action mutated despite failure: %+v", act)
	}
	receipts, _ := st.ListReceipts(ctx, ReceiptFilter{Item: item.ID, Limit: 10})
	if len(receipts) != 0 {
		t.Fatalf("receipt written despite failure: %+v", receipts)
	}
	if _, err := st.db.Exec(`DROP TRIGGER fail_action_update`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.MarkVerifiedWithReceipt(ctx, item.ID, "SCAN-TX-3", "manual", "dana"); err != nil {
		t.Fatalf("retry after failure: %v", err)
	}
	receipts, _ = st.ListReceipts(ctx, ReceiptFilter{Item: item.ID, Limit: 10})
	if len(receipts) != 1 {
		t.Fatalf("retry receipts = %+v", receipts)
	}
}
