package remediate

import (
	"context"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func TestApplyActionCreatesAttemptScopedHistory(t *testing.T) {
	st, clock := verificationStore(t)
	ctx := context.Background()
	policy := DefaultPolicy()
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	finding := func(vuln, fixed string) model.Finding {
		return model.Finding{
			Asset: "web01", Ecosystem: "Ubuntu:24.04", Product: "openssl", InstalledVersion: "1.0",
			VulnerabilityID: vuln, Severity: "high", Affected: model.ApplicabilityConfirmed,
			FixedVersion: fixed,
		}
	}
	base := completeReport("SCAN-A1", "web01", *clock, scopes)
	base.Findings = []model.Finding{finding("CVE-2026-7101", "2.0")}
	if _, _, _, _, err := st.ReconcileReport(ctx, base, []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	items, _ := st.List(ctx, Filter{Asset: "web01"}, policy)
	if len(items) != 1 {
		t.Fatalf("items = %+v", items)
	}
	*clock = clock.Add(time.Hour)
	action1, _, err := st.ApplyAction(ctx, ActionApply{
		ActionID: items[0].ActionID, AttemptID: "PAT-ATT-1", ActionKey: items[0].ActionKey,
		Asset: "web01", Product: "openssl", Kind: "debian_package", TargetVersion: "2.0",
		ActionLabel: "openssl 2.0", Actor: "dana", PlanJSON: "{}", ItemIDs: []string{items[0].ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if action1.ID != items[0].ActionID || action1.AttemptID != "PAT-ATT-1" {
		t.Fatalf("first action = %+v", action1)
	}
	clean1 := completeReport("SCAN-A2", "web01", clock.Add(time.Minute), nil)
	if _, _, _, _, err := st.ReconcileReport(ctx, clean1, []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	action1, err = st.GetAction(ctx, action1.ID)
	if err != nil || action1.State != ActionVerified || action1.Counts.Verified != 1 {
		t.Fatalf("first action after verification = %+v err=%v", action1, err)
	}
	receipts1, _ := st.ListReceipts(ctx, ReceiptFilter{Action: action1.ID, Limit: 10})
	if len(receipts1) != 1 || receipts1[0].Outcome != OutcomeVerified || receipts1[0].AttemptID != "PAT-ATT-1" {
		t.Fatalf("first receipts = %+v", receipts1)
	}
	firstReceipt := receipts1[0]

	// A later report/fix for the same product/action key must create a distinct
	// action execution row under the new attempt and leave attempt 1 untouched.
	*clock = clock.Add(time.Hour)
	second := completeReport("SCAN-A3", "web01", *clock, scopes)
	second.Findings = []model.Finding{finding("CVE-2026-7102", "3.0")}
	if _, _, _, _, err := st.ReconcileReport(ctx, second, []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	items, _ = st.List(ctx, Filter{Asset: "web01"}, policy)
	var open Item
	for _, it := range items {
		if it.VulnerabilityID == "CVE-2026-7102" {
			open = it
		}
	}
	if open.ID == "" || (open.State != StateDetected && open.State != StateAssigned && open.State != StateInProgress && open.State != StatePendingVerification && open.State != StateApplied) {
		t.Fatalf("second item missing/open: %+v items=%+v", open, items)
	}
	if open.ActionID != action1.ID {
		t.Fatalf("expected same grouping action id %s, got %s", action1.ID, open.ActionID)
	}
	action2, _, err := st.ApplyAction(ctx, ActionApply{
		ActionID: open.ActionID, AttemptID: "PAT-ATT-2", ActionKey: open.ActionKey,
		Asset: "web01", Product: "openssl", Kind: "debian_package", TargetVersion: "3.0",
		ActionLabel: "openssl 3.0", Actor: "dana", PlanJSON: "{}", ItemIDs: []string{open.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if action2.ID == action1.ID || action2.AttemptID != "PAT-ATT-2" || action2.ActionKey != action1.ActionKey {
		t.Fatalf("second action = %+v first=%+v", action2, action1)
	}
	action1After, err := st.GetAction(ctx, action1.ID)
	if err != nil || action1After.State != ActionVerified || action1After.Counts.Verified != 1 || action1After.AttemptID != "PAT-ATT-1" {
		t.Fatalf("first action rewritten by second attempt: %+v err=%v", action1After, err)
	}
	receiptsAfter, _ := st.ListReceipts(ctx, ReceiptFilter{Action: action1.ID, Limit: 10})
	if len(receiptsAfter) != 1 || receiptsAfter[0].ID != firstReceipt.ID || receiptsAfter[0].AttemptID != "PAT-ATT-1" {
		t.Fatalf("first receipt rewritten: %+v", receiptsAfter)
	}

	*clock = clock.Add(time.Hour)
	clean2 := completeReport("SCAN-A4", "web01", clock.Add(time.Minute), nil)
	if _, _, _, _, err := st.ReconcileReport(ctx, clean2, []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	action2, err = st.GetAction(ctx, action2.ID)
	if err != nil || action2.State != ActionVerified || action2.Counts.Verified != 1 {
		t.Fatalf("second action after verification = %+v err=%v", action2, err)
	}
	allReceipts, _ := st.ListReceipts(ctx, ReceiptFilter{Asset: "web01", Outcome: OutcomeVerified, Limit: 10})
	byAttempt := map[string]VerificationReceipt{}
	for _, r := range allReceipts {
		byAttempt[r.AttemptID] = r
	}
	if len(allReceipts) != 2 || byAttempt["PAT-ATT-1"].ID != firstReceipt.ID || byAttempt["PAT-ATT-2"].ID == "" {
		t.Fatalf("attempt receipts = %+v", allReceipts)
	}
	// Replaying the same report must not duplicate receipts or change history.
	if _, _, _, _, err := st.ReconcileReport(ctx, clean2, []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	again, _ := st.ListReceipts(ctx, ReceiptFilter{Asset: "web01", Outcome: OutcomeVerified, Limit: 10})
	if len(again) != 2 {
		t.Fatalf("repeat report changed receipts: %+v", again)
	}
}
