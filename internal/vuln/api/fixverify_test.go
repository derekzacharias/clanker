package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/report"
)

func postFixReport(t *testing.T, srv *Server, token string, rep model.Report) *http.Response {
	t.Helper()
	payload, err := report.MarshalJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	rec := request(t, srv.Handler(), "POST", "/api/agents/report", string(payload), agentHeaders(token))
	if rec.Code != http.StatusOK {
		t.Fatalf("report %s = %d: %s", rep.ReportID, rec.Code, rec.Body.String())
	}
	return rec.Result()
}

func fixReport(id, host string, finished time.Time, findings []model.Finding, scopes map[string]model.ScopeCompleteness) model.Report {
	complete := true
	return model.Report{
		SchemaVersion: "1", ReportID: id,
		Metadata: model.ScanMetadata{
			ToolVersion: "test", Mode: "local", Host: host, Complete: &complete,
			StartedAt: finished.Add(-time.Minute), FinishedAt: &finished,
			EvidenceCompleteness: scopes,
		},
		Findings: findings,
	}
}

func packageFinding(host, product, version, fixed, vuln, severity string) model.Finding {
	return model.Finding{
		Asset: host, Ecosystem: "Ubuntu:24.04", Product: product, InstalledVersion: version,
		VulnerabilityID: vuln, Severity: severity, Affected: model.ApplicabilityConfirmed,
		Confidence: model.ConfidenceHigh, FixedVersion: fixed, Remediation: "Upgrade " + product + " to " + fixed,
		Evidence: []model.Evidence{{Kind: "advisory", Source: "Ubuntu", Detail: "fixed in " + fixed,
			URL: "https://ubuntu.com/security/" + vuln}},
	}
}

func TestFixVerifyPlanGroupsCompatibleUpdatesAndCarriesEvidence(t *testing.T) {
	srv := fleetServer(t)
	_, token := enrollAgent(t, srv, "web01")
	base := time.Now().UTC().Add(-time.Hour)
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	rep := fixReport("SCAN-FV-1", "web01", base, []model.Finding{
		packageFinding("web01", "openssl", "3.0.11-1ubuntu3.1", "3.0.13-1ubuntu3.9", "CVE-2026-1001", "high"),
		packageFinding("web01", "openssl", "3.0.11-1ubuntu3.1", "3.0.13-1ubuntu3.9", "CVE-2026-1002", "critical"),
		packageFinding("web01", "bash", "5.2-1", "5.2-2", "CVE-2026-1003", "medium"),
	}, scopes)
	postFixReport(t, srv, token, rep)

	var plan struct {
		Items []struct {
			ActionID   string   `json:"action_id"`
			Asset      string   `json:"asset"`
			Product    string   `json:"product"`
			Target     string   `json:"target_version"`
			Status     string   `json:"status"`
			Readiness  string   `json:"readiness"`
			Manager    string   `json:"manager"`
			AgentID    string   `json:"agent_id"`
			CanRescan  bool     `json:"can_rescan"`
			FindingIDs []string `json:"finding_ids"`
			Impact     struct {
				Findings  int      `json:"findings"`
				Confirmed int      `json:"confirmed"`
				Critical  int      `json:"critical"`
				High      int      `json:"high"`
				CVEs      []string `json:"cves"`
			} `json:"impact"`
			Guidance    []map[string]any `json:"guidance"`
			Preflight   []map[string]any `json:"preflight"`
			DryRun      []map[string]any `json:"dry_run"`
			Evidence    []map[string]any `json:"evidence"`
			FindingIDs2 []string         `json:"-"`
		} `json:"items"`
		Total int `json:"total"`
	}
	rec := dashGet(t, srv.Handler(), "/api/fix-verify/plan", &plan)
	if rec.Code != 200 || plan.Total != 2 || len(plan.Items) != 2 {
		t.Fatalf("plan = %d total=%d items=%d", rec.Code, plan.Total, len(plan.Items))
	}
	var openssl map[string]any
	for _, it := range plan.Items {
		if it.Product == "openssl" {
			b, _ := json.Marshal(it)
			_ = json.Unmarshal(b, &openssl)
			if it.Target != "3.0.13-1ubuntu3.9" || it.Status != "verified" || it.Readiness != "ready" {
				t.Fatalf("openssl plan = %+v", it)
			}
			if it.Impact.Findings != 2 || it.Impact.Confirmed != 2 || it.Impact.Critical != 1 || it.Impact.High != 1 {
				t.Fatalf("openssl impact = %+v", it.Impact)
			}
			if len(it.FindingIDs) != 2 {
				t.Fatalf("openssl finding ids = %+v", it.FindingIDs)
			}
			if it.Manager != "apt" || len(it.Guidance) == 0 || len(it.Preflight) == 0 || len(it.DryRun) == 0 || len(it.Evidence) == 0 {
				t.Fatalf("openssl plan lacks guidance/evidence: %+v", it)
			}
			if !strings.HasPrefix(it.ActionID, "ACT-") {
				t.Fatalf("action id = %q", it.ActionID)
			}
			if it.AgentID == "" || !it.CanRescan {
				t.Fatalf("agent data missing from plan row: agent=%q rescan=%v", it.AgentID, it.CanRescan)
			}
		}
	}
	if openssl == nil {
		t.Fatal("openssl action not returned")
	}
	// Action detail returns individually traceable findings.
	var detail struct {
		Plan  map[string]any `json:"plan"`
		Items []struct {
			Item struct {
				ID              string `json:"id"`
				VulnerabilityID string `json:"vulnerability_id"`
			} `json:"item"`
			Outcome string `json:"outcome"`
		} `json:"items"`
		CanRescan bool `json:"can_rescan"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/actions/"+plan.Items[0].ActionID, &detail)
	// Find openssl action by trying each action detail (order is by KEV/severity).
	var foundDetail bool
	for _, it := range plan.Items {
		rec := dashGet(t, srv.Handler(), "/api/fix-verify/actions/"+it.ActionID, &detail)
		if rec.Code != 200 {
			t.Fatalf("action detail = %d: %s", rec.Code, rec.Body.String())
		}
		if len(detail.Items) == it.Impact.Findings {
			foundDetail = true
			if it.Product == "openssl" && len(detail.Items) != 2 {
				t.Fatalf("openssl detail items = %d", len(detail.Items))
			}
		}
	}
	if !foundDetail {
		t.Fatal("action detail did not return traceable findings")
	}

	var summary struct {
		Cards []struct {
			ID    string `json:"id"`
			Label string `json:"label"`
			Count int    `json:"count"`
		} `json:"cards"`
		Automation struct {
			Enabled bool `json:"enabled"`
		} `json:"automation"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/summary", &summary)
	if len(summary.Cards) != 5 {
		t.Fatalf("summary cards = %+v", summary.Cards)
	}
	for _, c := range summary.Cards {
		if c.ID == "ready" && c.Count != 3 {
			t.Fatalf("ready card = %+v, want 3 findings", c)
		}
	}
	if summary.Automation.Enabled {
		t.Fatal("managed execution must be disabled by default")
	}
}

func TestFixVerifyApplyRecordsExpectationThenAssessmentVerifies(t *testing.T) {
	srv := fleetServer(t)
	_, token := enrollAgent(t, srv, "web01")
	base := time.Now().UTC().Add(-2 * time.Hour)
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	rep := fixReport("SCAN-FV-2", "web01", base, []model.Finding{
		packageFinding("web01", "openssl", "3.0.11-1ubuntu3.1", "3.0.13-1ubuntu3.9", "CVE-2026-1001", "high"),
		packageFinding("web01", "openssl", "3.0.11-1ubuntu3.1", "3.0.13-1ubuntu3.9", "CVE-2026-1002", "high"),
	}, scopes)
	postFixReport(t, srv, token, rep)

	var plan struct {
		Items []struct {
			ActionID   string   `json:"action_id"`
			FindingIDs []string `json:"finding_ids"`
			Impact     struct {
				Findings int `json:"findings"`
			} `json:"impact"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/plan", &plan)
	if len(plan.Items) != 1 || plan.Items[0].Impact.Findings != 2 {
		t.Fatalf("plan = %+v", plan)
	}
	actionID := plan.Items[0].ActionID

	// Recording an externally applied fix opens verification and never resolves.
	apply := request(t, srv.Handler(), "POST", "/api/fix-verify/actions/"+actionID+"/apply",
		`{"note":"installed from vendor repository"}`, dash())
	if apply.Code != 200 {
		t.Fatalf("apply = %d: %s", apply.Code, apply.Body.String())
	}
	var applied struct {
		Action struct {
			ID     string                       `json:"id"`
			State  string                       `json:"state"`
			Counts struct{ Total, Pending int } `json:"counts"`
		} `json:"action"`
	}
	if err := json.Unmarshal(apply.Body.Bytes(), &applied); err != nil {
		t.Fatal(err)
	}
	if applied.Action.State != "awaiting_verification" || applied.Action.Counts.Pending != 2 {
		t.Fatalf("applied = %+v", applied.Action)
	}
	var pending struct {
		WaitingForVerification int `json:"waiting_for_verification"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/verification", &struct {
		Totals *struct {
			WaitingForVerification int `json:"waiting_for_verification"`
		} `json:"totals"`
	}{Totals: &pending})
	if pending.WaitingForVerification != 2 {
		t.Fatalf("waiting after apply = %d, want 2", pending.WaitingForVerification)
	}

	// Direct rescan queues one task and dedupes a second request.
	var rescan struct {
		TaskID  string `json:"-"`
		Created bool   `json:"created"`
		Task    struct {
			ID     string `json:"id"`
			Kind   string `json:"kind"`
			Status string `json:"status"`
		} `json:"task"`
	}
	first := request(t, srv.Handler(), "POST", "/api/fix-verify/assets/web01/rescan", `{}`, dash())
	if first.Code != 200 {
		t.Fatalf("rescan = %d: %s", first.Code, first.Body.String())
	}
	if err := json.Unmarshal(first.Body.Bytes(), &rescan); err != nil {
		t.Fatal(err)
	}
	if !rescan.Created || rescan.Task.Kind != "scan" || rescan.Task.Status != "queued" {
		t.Fatalf("rescan = %+v", rescan)
	}
	second := request(t, srv.Handler(), "POST", "/api/fix-verify/assets/web01/rescan", `{}`, dash())
	if second.Code != 200 {
		t.Fatalf("second rescan = %d", second.Code)
	}
	var rescan2 struct {
		Created bool `json:"created"`
		Task    struct {
			ID string `json:"id"`
		} `json:"task"`
	}
	_ = json.Unmarshal(second.Body.Bytes(), &rescan2)
	if rescan2.Created || rescan2.Task.ID != rescan.Task.ID {
		t.Fatalf("duplicate rescan created new work: %+v", rescan2)
	}

	// Next complete assessment, produced by the queued rescan task, no longer
	// reports the findings: auto-verified.
	later := time.Now().UTC().Add(-time.Hour)
	scanTask := claimAgentTask(t, srv, token)
	if scanTask.ID == "" || scanTask.Kind != "scan" {
		t.Fatalf("rescan task claim = %+v", scanTask)
	}
	uploadTaskReport(t, srv, token, scanTask.ID, scanTask.Attempt, fixReport("SCAN-FV-3", "web01", later, []model.Finding{
		packageFinding("web01", "curl", "8.0", "8.1", "CVE-2026-9999", "low"),
	}, scopes))

	var verification struct {
		Actions []struct {
			ID     string `json:"id"`
			State  string `json:"state"`
			Counts struct {
				Total, Pending, Verified, StillPresent, Inconclusive int
			} `json:"counts"`
		} `json:"actions"`
		Receipts []struct {
			ID                 string `json:"id"`
			Outcome            string `json:"outcome"`
			VerificationReport string `json:"verification_report_id"`
		} `json:"receipts"`
		Proof struct {
			VerificationRate float64 `json:"verification_rate"`
			VerifiedFindings int     `json:"verified_findings"`
		} `json:"proof"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/verification", &verification)
	if len(verification.Actions) != 1 || verification.Actions[0].State != "verified" || verification.Actions[0].Counts.Verified != 2 {
		t.Fatalf("action after rescan = %+v", verification.Actions)
	}
	if len(verification.Receipts) != 2 {
		t.Fatalf("receipts = %+v", verification.Receipts)
	}
	for _, r := range verification.Receipts {
		if r.Outcome != "verified" || r.VerificationReport != "SCAN-FV-3" {
			t.Fatalf("receipt = %+v", r)
		}
	}
	if verification.Proof.VerificationRate != 1 || verification.Proof.VerifiedFindings != 2 {
		t.Fatalf("proof = %+v", verification.Proof)
	}

	// Receipts are addressable and exportable as JSON.
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts/"+verification.Receipts[0].ID, &struct {
		Receipt map[string]any `json:"receipt"`
	}{})
	// Verified recently card now reports the two findings.
	var summary struct {
		Cards []struct {
			ID    string `json:"id"`
			Count int    `json:"count"`
		} `json:"cards"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/summary", &summary)
	for _, c := range summary.Cards {
		if c.ID == "verified" && c.Count != 2 {
			t.Fatalf("verified recently card = %+v, want 2", c)
		}
		if c.ID == "waiting" && c.Count != 0 {
			t.Fatalf("waiting card = %+v, want 0", c)
		}
	}
}

func TestEdgeFalsePositivesYieldNoPatchActionsOrReceipts(t *testing.T) {
	srv := fleetServer(t)
	_, token := enrollAgent(t, srv, "win01")
	base := time.Now().UTC().Add(-time.Hour)
	findings := make([]model.Finding, 0, 80)
	for i := 0; i < 80; i++ {
		cve := "CVE-2024-" + string([]byte{'0' + byte((i/100)%10), '0' + byte((i/10)%10), '0' + byte(i%10)})
		findings = append(findings, model.Finding{
			Asset: "win01", Ecosystem: "Windows", Source: "NVD", Product: "microsoft/edge",
			InstalledVersion: "44.18362.449.0", VulnerabilityID: cve, Severity: "high",
			Affected: model.ApplicabilityNotAffected, Confidence: model.ConfidenceHigh,
			FixedVersion: "159.0.4402.55",
		})
	}
	postFixReport(t, srv, token, fixReport("SCAN-EDGE-80", "win01", base, findings,
		map[string]model.ScopeCompleteness{"applications": {Complete: true}}))

	var plan struct {
		Items []any `json:"items"`
		Total int   `json:"total"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/plan", &plan)
	if plan.Total != 0 || len(plan.Items) != 0 {
		t.Fatalf("false-positive Edge findings produced patch actions: %+v", plan)
	}
	var summary struct {
		Cards []struct {
			ID    string `json:"id"`
			Count int    `json:"count"`
		} `json:"cards"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/summary", &summary)
	for _, c := range summary.Cards {
		if c.ID == "ready" && c.Count != 0 {
			t.Fatalf("ready card counted false positives: %+v", c)
		}
		if c.ID == "verified" && c.Count != 0 {
			t.Fatalf("verified card credited false positives: %+v", c)
		}
	}
	var receipts struct {
		Items []any `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/receipts", &receipts)
	if len(receipts.Items) != 0 {
		t.Fatalf("false positives received verification receipts: %+v", receipts.Items)
	}
}

func TestFixVerifyExceptionsAndBackwardCompatibility(t *testing.T) {
	srv := fleetServer(t)
	_, token := enrollAgent(t, srv, "web01")
	base := time.Now().UTC().Add(-time.Hour)
	scopes := map[string]model.ScopeCompleteness{"packages": {Complete: true}}
	postFixReport(t, srv, token, fixReport("SCAN-EX-1", "web01", base, []model.Finding{
		packageFinding("web01", "openssl", "3.0.11-1ubuntu3.1", "3.0.13-1ubuntu3.9", "CVE-2026-2001", "high"),
	}, scopes))
	var list struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/remediation?asset=web01", &list)
	if len(list.Items) != 1 {
		t.Fatalf("items = %+v", list.Items)
	}
	rec := request(t, srv.Handler(), "POST", "/api/remediation/"+list.Items[0].ID+"/accept",
		`{"reason":"vendor fix arrives next month with compensating control","days":30}`, dash())
	if rec.Code != 200 {
		t.Fatalf("accept = %d: %s", rec.Code, rec.Body.String())
	}
	var exc struct {
		Items []struct {
			ID              string `json:"id"`
			AcceptReason    string `json:"accept_reason"`
			AcceptExpiresAt string `json:"accept_expires_at"`
		} `json:"items"`
		AcceptedRisk int `json:"accepted_risk"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/exceptions", &exc)
	if len(exc.Items) != 1 || exc.Items[0].AcceptReason == "" || exc.AcceptedRisk != 1 {
		t.Fatalf("exceptions = %+v", exc)
	}
	var summary struct {
		Cards []struct {
			ID    string `json:"id"`
			Count int    `json:"count"`
		} `json:"cards"`
	}
	dashGet(t, srv.Handler(), "/api/fix-verify/summary", &summary)
	for _, c := range summary.Cards {
		if c.ID == "accepted" && c.Count != 1 {
			t.Fatalf("accepted card = %+v", c)
		}
	}
	// Legacy endpoints remain readable for old clients and bookmarks.
	for _, path := range []string{"/api/remediation", "/api/remediation/summary", "/api/remediation/groups", "/api/ownership"} {
		if rec := dashGet(t, srv.Handler(), path, nil); rec.Code != 200 {
			t.Fatalf("legacy %s = %d", path, rec.Code)
		}
	}
}

func TestFixVerifyRolesEnforceWriteOperations(t *testing.T) {
	clk := newClock()
	srv, _ := newAuthedServer(t, clk)
	h := srv.Handler()
	if _, err := srv.auth.AddUser("victor", "another-long-password", "viewer"); err != nil {
		t.Fatal(err)
	}
	viewer := signIn(t, h, "victor", "another-long-password")
	for _, tc := range []struct{ method, path, body string }{
		{"GET", "/api/fix-verify/summary", ""},
		{"GET", "/api/fix-verify/plan", ""},
		{"GET", "/api/fix-verify/verification", ""},
		{"GET", "/api/fix-verify/exceptions", ""},
	} {
		if code := withCookie(t, h, tc.method, tc.path, tc.body, viewer); code != http.StatusOK {
			t.Fatalf("viewer %s = %d, want 200", tc.path, code)
		}
	}
	for _, tc := range []struct{ method, path, body string }{
		{"POST", "/api/fix-verify/actions/ACT-x/apply", `{"note":"x"}`},
		{"POST", "/api/fix-verify/assets/web01/rescan", `{}`},
	} {
		if code := withCookie(t, h, tc.method, tc.path, tc.body, viewer); code != http.StatusForbidden {
			t.Fatalf("viewer %s %s = %d, want 403", tc.method, tc.path, code)
		}
	}
}
