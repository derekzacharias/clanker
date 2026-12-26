package remediate

import (
	"context"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func TestReviewLateEvidence(t *testing.T) {
	st, clock := verificationStore(t)
	ctx := context.Background()
	policy := DefaultPolicy()
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	baselineAt := *clock
	base := completeReport("SCAN-LATE-1", "web01", baselineAt, scopes)
	base.Findings = []model.Finding{{
		Asset: "web01", Ecosystem: "Ubuntu:24.04", Product: "openssl", InstalledVersion: "1.0",
		VulnerabilityID: "CVE-2026-8601", Severity: "high", Affected: model.ApplicabilityConfirmed,
		FixedVersion: "2.0",
	}}
	if _, _, _, _, err := st.ReconcileReport(ctx, base, []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	items, _ := st.List(ctx, Filter{Asset: "web01"}, policy)
	if len(items) != 1 {
		t.Fatalf("items = %+v", items)
	}
	// Fix recorded at 12:10.
	*clock = baselineAt.Add(10 * time.Minute)
	action, _, err := st.ApplyAction(ctx, ActionApply{
		ActionID: items[0].ActionID, ActionKey: items[0].ActionKey, Asset: "web01", Product: "openssl",
		Kind: "debian_package", TargetVersion: "2.0", Actor: "dana", PlanJSON: "{}",
		ItemIDs: []string{items[0].ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Delayed report collected at 12:05, delivered at 12:20 (after the fix record).
	*clock = baselineAt.Add(20 * time.Minute)
	pre := completeReport("SCAN-LATE-2", "web01", baselineAt.Add(5*time.Minute), scopes)
	if _, _, _, _, err := st.ReconcileReport(ctx, pre, []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	it, _ := st.Get(items[0].ID)
	if it.State != StatePendingVerification {
		t.Fatalf("pre-change scan resolved later fix: %s", it.State)
	}
	act, _ := st.GetAction(ctx, action.ID)
	if act.State != ActionAwaitingVerification || act.Counts.Pending != 1 || act.Counts.Verified != 0 {
		t.Fatalf("pre-change scan changed action: %+v", act)
	}
	receipts, _ := st.ListReceipts(ctx, ReceiptFilter{Item: items[0].ID, Limit: 10})
	if len(receipts) != 0 {
		t.Fatalf("pre-change scan produced receipt: %+v", receipts)
	}
	// A genuinely post-change complete report verifies exactly once.
	*clock = baselineAt.Add(50 * time.Minute)
	post := completeReport("SCAN-LATE-3", "web01", baselineAt.Add(50*time.Minute), scopes)
	if _, _, _, _, err := st.ReconcileReport(ctx, post, []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	it, _ = st.Get(items[0].ID)
	if it.State != StateResolved || it.VerifiedReport != "SCAN-LATE-3" {
		t.Fatalf("post-change scan did not verify: %+v", it)
	}
	act, _ = st.GetAction(ctx, action.ID)
	if act.State != ActionVerified || act.Counts.Verified != 1 || act.Counts.Pending != 0 {
		t.Fatalf("action after post-change scan = %+v", act)
	}
	receipts, _ = st.ListReceipts(ctx, ReceiptFilter{Item: items[0].ID, Limit: 10})
	if len(receipts) != 1 || receipts[0].Outcome != OutcomeVerified || receipts[0].VerificationReportID != "SCAN-LATE-3" {
		t.Fatalf("receipts = %+v", receipts)
	}
	// Replay must not duplicate receipts or counters.
	if _, _, _, _, err := st.ReconcileReport(ctx, post, []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	receipts, _ = st.ListReceipts(ctx, ReceiptFilter{Item: items[0].ID, Limit: 10})
	if len(receipts) != 1 {
		t.Fatalf("replay duplicated receipts: %+v", receipts)
	}
}

func TestDelayedStillPresentEvidenceDoesNotBlockLaterVerification(t *testing.T) {
	st, clock := verificationStore(t)
	ctx := context.Background()
	policy := DefaultPolicy()
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	start := *clock
	mk := func(id string, at time.Time, present bool) model.Report {
		rep := completeReport(id, "web01", at, scopes)
		if present {
			rep.Findings = []model.Finding{{
				Asset: "web01", Ecosystem: "Ubuntu:24.04", Product: "openssl", InstalledVersion: "1.0",
				VulnerabilityID: "CVE-2026-8602", Severity: "high", Affected: model.ApplicabilityConfirmed,
				FixedVersion: "2.0",
			}}
		}
		return rep
	}
	if _, _, _, _, err := st.ReconcileReport(ctx, mk("SCAN-D1", start, true), []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	items, _ := st.List(ctx, Filter{Asset: "web01"}, policy)
	*clock = start.Add(10 * time.Minute)
	action, _, err := st.ApplyAction(ctx, ActionApply{
		ActionID: items[0].ActionID, ActionKey: items[0].ActionKey, Asset: "web01", Product: "openssl",
		Kind: "debian_package", TargetVersion: "2.0", Actor: "dana", PlanJSON: "{}",
		ItemIDs: []string{items[0].ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	// Pre-change still-present report (collected before the fix) is ignored.
	*clock = start.Add(20 * time.Minute)
	if _, _, _, _, err := st.ReconcileReport(ctx, mk("SCAN-D2", start.Add(5*time.Minute), true), []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	it, _ := st.Get(items[0].ID)
	if it.State != StatePendingVerification {
		t.Fatalf("pre-change still-present report changed item state: %s", it.State)
	}
	act, _ := st.GetAction(ctx, action.ID)
	if act.State != ActionAwaitingVerification || act.Counts.StillPresent != 0 {
		t.Fatalf("pre-change still-present report changed action: %+v", act)
	}
	receipts, _ := st.ListReceipts(ctx, ReceiptFilter{Item: items[0].ID, Limit: 10})
	if len(receipts) != 0 {
		t.Fatalf("pre-change still-present report produced receipt: %+v", receipts)
	}
	// A post-change report still reporting the finding records still_present once.
	*clock = start.Add(40 * time.Minute)
	if _, _, _, _, err := st.ReconcileReport(ctx, mk("SCAN-D3", start.Add(40*time.Minute), true), []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	act, _ = st.GetAction(ctx, action.ID)
	if act.State != ActionStillPresent || act.Counts.StillPresent != 1 {
		t.Fatalf("post-change still-present action = %+v", act)
	}
	receipts, _ = st.ListReceipts(ctx, ReceiptFilter{Item: items[0].ID, Limit: 10})
	if len(receipts) != 1 || receipts[0].Outcome != OutcomeStillPresent {
		t.Fatalf("post-change still-present receipt = %+v", receipts)
	}
}

func TestManualRescanTaskProvenanceOverridesClockSkew(t *testing.T) {
	st, clock := verificationStore(t)
	ctx := context.Background()
	policy := DefaultPolicy()
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	start := *clock
	base := completeReport("SCAN-TS1", "web01", start, scopes)
	base.Findings = []model.Finding{{
		Asset: "web01", Ecosystem: "Ubuntu:24.04", Product: "openssl", InstalledVersion: "1.0",
		VulnerabilityID: "CVE-2026-8603", Severity: "high", Affected: model.ApplicabilityConfirmed,
		FixedVersion: "2.0",
	}}
	if _, _, _, _, err := st.ReconcileReport(ctx, base, []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	items, _ := st.List(ctx, Filter{Asset: "web01"}, policy)
	*clock = start.Add(30 * time.Minute)
	action, _, err := st.ApplyAction(ctx, ActionApply{
		ActionID: items[0].ActionID, ActionKey: items[0].ActionKey, Asset: "web01", Product: "openssl",
		Kind: "debian_package", TargetVersion: "2.0", Actor: "dana", PlanJSON: "{}",
		ItemIDs: []string{items[0].ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := st.BindPendingManualVerificationTask(ctx, "web01", "TASK-VERIFY-1"); err != nil || n != 1 {
		t.Fatalf("bind manual task = %d err=%v", n, err)
	}
	// Report timestamps are skewed before applied_at (host clock behind), but the
	// queued task ID/attempt proves it was collected for this fix request.
	skewed := completeReport("SCAN-TS2", "web01", start.Add(5*time.Minute), scopes)
	skewed.Metadata.TaskID = "TASK-VERIFY-1"
	skewed.Metadata.TaskAttempt = 1
	skewed.Metadata.Sequence = 3
	*clock = start.Add(40 * time.Minute)
	if _, _, _, _, err := st.ReconcileReport(ctx, skewed, []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	act, _ := st.GetAction(ctx, action.ID)
	if act.State != ActionVerified || act.Counts.Verified != 1 {
		t.Fatalf("task-bound skewed report not accepted: %+v", act)
	}
	receipts, _ := st.ListReceipts(ctx, ReceiptFilter{Item: items[0].ID, Limit: 10})
	if len(receipts) != 1 || receipts[0].VerificationTaskID != "TASK-VERIFY-1" || receipts[0].VerificationTaskAttempt != 1 || receipts[0].VerificationSequence != 3 {
		t.Fatalf("receipt provenance = %+v", receipts)
	}
	// A report for a different task cannot verify another attempt.
	other := completeReport("SCAN-TS3", "web01", start.Add(60*time.Minute), scopes)
	other.Metadata.TaskID = "TASK-OTHER"
	other.Metadata.TaskAttempt = 1
	if _, _, _, _, err := st.ReconcileReport(ctx, other, []string{"web01"}, policy); err != nil {
		t.Fatal(err)
	}
	receipts, _ = st.ListReceipts(ctx, ReceiptFilter{Item: items[0].ID, Limit: 10})
	if len(receipts) != 1 {
		t.Fatalf("wrong task produced receipt: %+v", receipts)
	}
}
