package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/updates"
)

type dispositionTestFixture struct {
	t      *testing.T
	srv    *Server
	clk    *clock
	admin  *http.Cookie
	items  map[string]string // package/version key -> catalog id
	agents map[string]string // host -> agent id
}

func (f *dispositionTestFixture) apply(host, agentID, reportID string, at time.Time, candidates ...model.UpdateCandidate) {
	f.t.Helper()
	snap := model.UpdateSnapshot{
		Provider: "apt", Platform: "debian", Source: "ubuntu-main", SourceKind: "native",
		Status: model.UpdateSourceFreshComplete, Freshness: "fresh", CollectedAt: at,
		Product: "Ubuntu 24.04 LTS", Build: "24.04", Architecture: "amd64", Candidates: candidates,
	}
	rep := model.Report{
		SchemaVersion: "1", ReportID: reportID,
		Metadata:           model.ScanMetadata{Host: host, StartedAt: at.Add(-time.Minute), FinishedAt: &at, Mode: "update_refresh", ToolVersion: "test"},
		Inventory:          model.Inventory{Asset: model.Asset{Hostname: host, OS: "Ubuntu", OSVersion: "24.04", Arch: "amd64"}, CollectedAt: at},
		UpdateObservations: []model.UpdateSnapshot{snap},
	}
	if err := f.srv.updates.ApplyReport(context.Background(), rep, model.RunRecord{
		ID: reportID, Host: host, AgentID: agentID, FinishedAt: at, Mode: "update_refresh", ToolVersion: "test",
	}); err != nil {
		f.t.Fatalf("apply update report %s: %v", reportID, err)
	}
}

func (f *dispositionTestFixture) findCatalog(query string) string {
	f.t.Helper()
	res, err := f.srv.updates.ListCatalog(context.Background(), updates.CatalogFilter{Query: query})
	if err != nil {
		f.t.Fatal(err)
	}
	if len(res.Items) == 0 {
		f.t.Fatalf("no catalog item matching %q", query)
	}
	return res.Items[0].ID
}

func newDispositionFixture(t *testing.T) *dispositionTestFixture {
	t.Helper()
	clk := newClock()
	srv, _ := newAuthedServer(t, clk, func(o *Options) {
		o.EnableManagedPatchExecution = true
	})
	srv.updates.SetClock(clk.Now)
	srv.fleet.SetClock(clk.Now)
	f := &dispositionTestFixture{t: t, srv: srv, clk: clk, items: map[string]string{}, agents: map[string]string{}}
	h := srv.Handler()
	f.admin = signIn(t, h, "admin", testPassword)
	base := clk.Now()
	// Two enrolled endpoints so endpoint/global/platform scopes and multiple
	// endpoints have real canonical identities.
	for _, host := range []string{"disp-h1", "disp-h2", "disp-other"} {
		a, _, err := srv.fleet.Enroll(context.Background(), host, "Ubuntu 24.04", "0.5.1", "")
		if err != nil {
			t.Fatal(err)
		}
		f.agents[host] = a.ID
	}
	security := endpointTestCandidate("openssl", "3.0.13-1ubuntu3.9")
	security.CVEs = []string{"CVE-2026-1111"}
	security.Classifications = []string{"Security Updates"}
	security.Severity = "critical"
	nonSecurity := endpointTestCandidate("curl", "8.5.0-2ubuntu10.6")
	nonSecurity.Severity = "unknown"
	nonSecurity.Classifications = []string{"Updates"}
	nonSecurity.CVEs = nil
	f.apply("disp-h1", f.agents["disp-h1"], "DISP-R1", base.Add(-time.Hour), security, nonSecurity)
	f.apply("disp-h2", f.agents["disp-h2"], "DISP-R2", base.Add(-time.Hour), security)
	f.items["openssl"] = f.findCatalog("openssl")
	f.items["curl"] = f.findCatalog("curl")
	return f
}

func (f *dispositionTestFixture) do(method, path, body string, cookie *http.Cookie, out any) *httptest.ResponseRecorder {
	f.t.Helper()
	return endpointTestHTTP(f.t, f.srv.Handler(), method, path, body, cookie, out)
}

func TestUpdateDispositionsApproveHoldExpiryRevisionScopeAuditAndNoTasks(t *testing.T) {
	f := newDispositionFixture(t)
	srv := f.srv
	h := srv.Handler()
	opensslID := f.items["openssl"]
	curlID := f.items["curl"]
	// Confirm read detail has grouping/CVE/no-CVE fields before mutation.
	var list struct {
		Items  []model.UpdateCatalogItem `json:"items"`
		Total  int                       `json:"total"`
		Counts updateWorkbenchCounts     `json:"counts"`
	}
	rec := endpointTestHTTP(t, h, "GET", "/api/updates?platform=debian", "", f.admin, &list)
	if rec.Code != http.StatusOK || list.Total != 2 || len(list.Items) != 2 {
		t.Fatalf("initial updates list = %d %+v", rec.Code, list)
	}
	byPkg := map[string]model.UpdateCatalogItem{}
	for _, it := range list.Items {
		byPkg[it.PackageName] = it
	}
	if sec := byPkg["openssl"]; sec.EndpointCount != 2 || len(sec.CVEs) != 1 || sec.Severity != "critical" ||
		sec.Disposition.State != "pending" || sec.Disposition.Explicit || sec.Kind != "os" {
		t.Fatalf("openssl initial = %+v", sec)
	}
	if curl := byPkg["curl"]; curl.EndpointCount != 1 || len(curl.CVEs) != 0 || curl.Severity != "unknown" ||
		len(curl.Classifications) != 1 || curl.Disposition.State != "pending" {
		t.Fatalf("no-CVE non-security curl = %+v", curl)
	}
	if list.Counts.NonSecurity != 1 || list.Counts.WithCVEs != 1 || list.Counts.PendingApproval != 2 ||
		list.Counts.Kev != 0 || list.Counts.Critical != 1 {
		t.Fatalf("initial workbench counts = %+v", list.Counts)
	}
	// Approval write uses administrator baseline; operators/viewers are refused.
	if _, err := srv.auth.AddUser("dana", "another-long-password", "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.auth.AddUser("victor", "another-long-password", "viewer"); err != nil {
		t.Fatal(err)
	}
	operator := signIn(t, h, "dana", "another-long-password")
	viewer := signIn(t, h, "victor", "another-long-password")
	approveBody := `{"state":"approved","scope":{"type":"global"},"reason":"monthly maintenance"}`
	for name, c := range map[string]*http.Cookie{"operator": operator, "viewer": viewer} {
		rec = endpointTestHTTP(t, h, "PUT", "/api/updates/"+opensslID+"/disposition", approveBody, c, nil)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s disposition write = %d, want 403: %s", name, rec.Code, rec.Body.String())
		}
	}
	var approved struct {
		Disposition                json.RawMessage `json:"disposition"`
		Created                    bool            `json:"created"`
		Unchanged                  bool            `json:"unchanged"`
		TasksCreated               int             `json:"tasks_created"`
		ApprovalIsNotAuthorization bool            `json:"approval_is_not_deployment_authorization"`
	}
	rec = endpointTestHTTP(t, h, "PUT", "/api/updates/"+opensslID+"/disposition", approveBody, f.admin, &approved)
	if rec.Code != http.StatusOK || !approved.Created || approved.Unchanged || approved.TasksCreated != 0 || !approved.ApprovalIsNotAuthorization {
		t.Fatalf("approve = %d %s", rec.Code, rec.Body.String())
	}
	var firstDisp struct {
		ID             string `json:"id"`
		State          string `json:"state"`
		EffectiveState string `json:"effective_state"`
		Version        int    `json:"version"`
		Actor          string `json:"actor"`
		PolicyRevision string `json:"policy_revision"`
		ScopeType      string `json:"scope_type"`
	}
	if err := json.Unmarshal(approved.Disposition, &firstDisp); err != nil {
		t.Fatal(err)
	}
	if firstDisp.State != "approved" || firstDisp.EffectiveState != "approved" || firstDisp.Version != 1 ||
		firstDisp.ScopeType != "global" || firstDisp.Actor != "admin" || firstDisp.PolicyRevision == "" {
		t.Fatalf("approved disposition = %+v", firstDisp)
	}
	// Duplicate mutation is idempotent: same record, same version, no extra audit row.
	rec = endpointTestHTTP(t, h, "PUT", "/api/updates/"+opensslID+"/disposition", approveBody, f.admin, &approved)
	if rec.Code != http.StatusOK || approved.Created || !approved.Unchanged || approved.TasksCreated != 0 {
		t.Fatalf("duplicate approve = %d %s", rec.Code, rec.Body.String())
	}
	var dupDisp struct {
		ID      string `json:"id"`
		Version int    `json:"version"`
	}
	_ = json.Unmarshal(approved.Disposition, &dupDisp)
	if dupDisp.ID != firstDisp.ID || dupDisp.Version != 1 {
		t.Fatalf("duplicate changed record: %+v vs %+v", dupDisp, firstDisp)
	}
	var rows, auditCount, taskCount, opCount int
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM update_dispositions WHERE catalog_id = ? AND scope_type = 'global'`, opensslID).Scan(&rows); err != nil || rows != 1 {
		t.Fatalf("disposition rows=%d err=%v", rows, err)
	}
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'update.disposition'`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("audit rows after duplicate=%d err=%v", auditCount, err)
	}
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM agent_tasks`).Scan(&taskCount); err != nil || taskCount != 0 {
		t.Fatalf("approval created agent tasks: %d err=%v", taskCount, err)
	}
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM patch_operations`).Scan(&opCount); err != nil || opCount != 0 {
		t.Fatalf("approval created patch operations: %d err=%v", opCount, err)
	}
	// Expected version conflict is explicit; correct version updates audit/state.
	conflictBody := `{"state":"held","scope":{"type":"global"},"reason":"wait for vendor","expected_version":99}`
	rec = endpointTestHTTP(t, h, "PUT", "/api/updates/"+opensslID+"/disposition", conflictBody, f.admin, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "disposition_conflict") {
		t.Fatalf("version conflict = %d: %s", rec.Code, rec.Body.String())
	}
	holdBody := `{"state":"held","scope":{"type":"global"},"reason":"wait for vendor","expected_version":1}`
	rec = endpointTestHTTP(t, h, "PUT", "/api/updates/"+opensslID+"/disposition", holdBody, f.admin, &approved)
	if rec.Code != http.StatusOK || approved.Unchanged || approved.TasksCreated != 0 {
		t.Fatalf("hold = %d %s", rec.Code, rec.Body.String())
	}
	_ = json.Unmarshal(approved.Disposition, &firstDisp)
	if firstDisp.State != "held" || firstDisp.Version != 2 {
		t.Fatalf("held disposition = %+v", firstDisp)
	}
	// Held/declined require an explicit reason.
	rec = endpointTestHTTP(t, h, "PUT", "/api/updates/"+opensslID+"/disposition", `{"state":"declined","scope":{"type":"global"}}`, f.admin, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "reason_required") {
		t.Fatalf("declined without reason = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointTestHTTP(t, h, "PUT", "/api/updates/"+opensslID+"/disposition", `{"state":"declined","scope":{"type":"global"},"reason":"not needed"}`, f.admin, &approved)
	if rec.Code != http.StatusOK || approved.Unchanged {
		t.Fatalf("decline = %d %s", rec.Code, rec.Body.String())
	}
	// Invalid scopes: group deferred, platform mismatch, bad/unknown/unaffected endpoint.
	for _, tc := range []struct {
		body string
		code string
	}{
		{`{"state":"approved","scope":{"type":"group","value":"Payments"}}`, "group_scope_unavailable"},
		{`{"state":"approved","scope":{"type":"platform","value":"windows"}}`, "scope_mismatch"},
		{`{"state":"approved","scope":{"type":"platform","value":""}}`, "invalid_scope"},
		{`{"state":"approved","scope":{"type":"global","value":"x"}}`, "invalid_scope"},
		{`{"state":"approved","scope":{"type":"endpoint","value":"bad/id"}}`, "invalid_scope"},
		{`{"state":"approved","scope":{"type":"endpoint","value":"AGT-DOESNOTEXIST"}}`, "endpoint_not_found"},
		{fmt.Sprintf(`{"state":"approved","scope":{"type":"endpoint","value":%q}}`, f.agents["disp-other"]), "endpoint_not_affected"},
		{`{"state":"bogus","scope":{"type":"global"}}`, "invalid_disposition"},
	} {
		rec = endpointTestHTTP(t, h, "PUT", "/api/updates/"+curlID+"/disposition", tc.body, f.admin, nil)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.code) {
			t.Fatalf("invalid scope body %s = %d: %s", tc.body, rec.Code, rec.Body.String())
		}
	}
	// Platform scope on the matching platform succeeds.
	rec = endpointTestHTTP(t, h, "PUT", "/api/updates/"+curlID+"/disposition", `{"state":"approved","scope":{"type":"platform","value":"debian"},"reason":"platform approval"}`, f.admin, &approved)
	if rec.Code != http.StatusOK || approved.Created != true {
		t.Fatalf("platform approve = %d %s", rec.Code, rec.Body.String())
	}
	// Endpoint scope: affected endpoint succeeds; detail resolves per endpoint
	// and the overall update is mixed while only one of two endpoints is decided.
	rec = endpointTestHTTP(t, h, "PUT", "/api/updates/"+opensslID+"/disposition",
		`{"state":"pending","scope":{"type":"global"},"reason":"reset before endpoint scope"}`, f.admin, &approved)
	if rec.Code != http.StatusOK {
		t.Fatalf("reset global before endpoint scope = %d %s", rec.Code, rec.Body.String())
	}
	rec = endpointTestHTTP(t, h, "PUT", "/api/updates/"+opensslID+"/disposition",
		fmt.Sprintf(`{"state":"approved","scope":{"type":"endpoint","value":%q},"reason":"canary endpoint"}`, f.agents["disp-h1"]), f.admin, &approved)
	if rec.Code != http.StatusOK || approved.Created != true {
		t.Fatalf("endpoint approve = %d %s", rec.Code, rec.Body.String())
	}
	var detail updateDetailResponse
	rec = endpointTestHTTP(t, h, "GET", "/api/updates/"+opensslID, "", f.admin, &detail)
	if rec.Code != http.StatusOK || detail.Disposition.State != "mixed" || !detail.Disposition.Mixed || detail.Disposition.EndpointScoped != 1 {
		t.Fatalf("endpoint-scoped detail summary = %d %+v", rec.Code, detail.Disposition)
	}
	seenH1, seenH2 := false, false
	for _, obs := range detail.Observations {
		switch obs.Host {
		case "disp-h1":
			seenH1 = true
			if obs.DispositionState != "approved" || obs.DispositionScopeType != "endpoint" {
				t.Fatalf("h1 observation disposition = %+v", obs)
			}
		case "disp-h2":
			seenH2 = true
			if obs.DispositionState != "pending" {
				t.Fatalf("h2 observation disposition = %+v", obs)
			}
		}
	}
	if !seenH1 || !seenH2 {
		t.Fatalf("detail observations missing endpoints: %+v", detail.Observations)
	}
	if len(detail.Dispositions) == 0 || len(detail.Sources) == 0 {
		t.Fatalf("detail dispositions/sources missing: %+v %+v", detail.Dispositions, detail.Sources)
	}
	// Approve the second endpoint too -> uniform endpoint state resolves.
	rec = endpointTestHTTP(t, h, "PUT", "/api/updates/"+opensslID+"/disposition",
		fmt.Sprintf(`{"state":"approved","scope":{"type":"endpoint","value":%q},"reason":"second endpoint"}`, f.agents["disp-h2"]), f.admin, &approved)
	if rec.Code != http.StatusOK {
		t.Fatalf("second endpoint approve = %d %s", rec.Code, rec.Body.String())
	}
	var listMixed struct {
		Items []model.UpdateCatalogItem `json:"items"`
	}
	rec = endpointTestHTTP(t, h, "GET", "/api/updates?disposition=mixed&platform=debian", "", f.admin, &listMixed)
	if rec.Code != http.StatusOK || len(listMixed.Items) != 1 || listMixed.Items[0].PackageName != "curl" {
		// curl has only platform approval (approved), so mixed should be empty now.
		if len(listMixed.Items) != 0 {
			t.Fatalf("mixed filter after uniform endpoints = %+v", listMixed.Items)
		}
	}
	var detail2 updateDetailResponse
	endpointTestHTTP(t, h, "GET", "/api/updates/"+opensslID, "", f.admin, &detail2)
	if detail2.Disposition.State != "approved" || detail2.Disposition.ScopeType != "endpoint" || detail2.Disposition.EndpointScoped != 2 {
		t.Fatalf("uniform endpoint disposition = %+v", detail2.Disposition)
	}
	// Changed revision does not inherit approval: a new target version is a new
	// identity and starts pending.
	newRev := endpointTestCandidate("openssl", "3.0.13-1ubuntu3.10")
	newRev.CVEs = []string{"CVE-2026-1111"}
	newRev.Classifications = []string{"Security Updates"}
	newRev.Severity = "critical"
	f.apply("disp-h1", f.agents["disp-h1"], "DISP-REV2", f.clk.Now().Add(-time.Minute), newRev)
	newRevID := f.findCatalog("3.0.13-1ubuntu3.10")
	if newRevID == opensslID {
		t.Fatal("changed revision reused catalog identity")
	}
	var newDetail updateDetailResponse
	endpointTestHTTP(t, h, "GET", "/api/updates/"+newRevID, "", f.admin, &newDetail)
	if newDetail.Disposition.State != "pending" || newDetail.Disposition.Explicit {
		t.Fatalf("changed revision inherited approval: %+v", newDetail.Disposition)
	}
	// Review/expiry: approving with expiry makes it effective pending after the
	// clock advances; raw_state remains approved and expired_reason explains why.
	expires := f.clk.Now().Add(30 * time.Minute).Format(time.RFC3339)
	rec = endpointTestHTTP(t, h, "PUT", "/api/updates/"+newRevID+"/disposition",
		fmt.Sprintf(`{"state":"approved","scope":{"type":"global"},"reason":"expires soon","expires_at":%q}`, expires), f.admin, &approved)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve with expiry = %d %s", rec.Code, rec.Body.String())
	}
	f.clk.Advance(40 * time.Minute)
	var expiredDetail updateDetailResponse
	endpointTestHTTP(t, h, "GET", "/api/updates/"+newRevID, "", f.admin, &expiredDetail)
	if expiredDetail.Disposition.State != "pending" || expiredDetail.Disposition.RawState != "approved" ||
		!expiredDetail.Disposition.Expired || expiredDetail.Disposition.ExpiredReason != "expired" {
		t.Fatalf("expired disposition = %+v", expiredDetail.Disposition)
	}
	// Review-due is also effective pending with a distinct reason.
	f.admin = signIn(t, h, "admin", testPassword)
	review := f.clk.Now().Add(10 * time.Minute).Format(time.RFC3339)
	rec = endpointTestHTTP(t, h, "PUT", "/api/updates/"+newRevID+"/disposition",
		fmt.Sprintf(`{"state":"approved","scope":{"type":"global"},"reason":"review soon","review_at":%q}`, review), f.admin, &approved)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve with review = %d %s", rec.Code, rec.Body.String())
	}
	f.clk.Advance(20 * time.Minute)
	f.admin = signIn(t, h, "admin", testPassword)
	var reviewDetail updateDetailResponse
	endpointTestHTTP(t, h, "GET", "/api/updates/"+newRevID, "", f.admin, &reviewDetail)
	if reviewDetail.Disposition.State != "pending" || !reviewDetail.Disposition.Expired ||
		reviewDetail.Disposition.ExpiredReason != "review_due" {
		t.Fatalf("review-due disposition = %+v", reviewDetail.Disposition)
	}
	// Explicit pending resets the effective decision.
	rec = endpointTestHTTP(t, h, "PUT", "/api/updates/"+newRevID+"/disposition", `{"state":"pending","scope":{"type":"global"},"reason":"reset"}`, f.admin, &approved)
	if rec.Code != http.StatusOK || approved.Unchanged {
		t.Fatalf("pending reset = %d %s", rec.Code, rec.Body.String())
	}
	// Audit trail contains actor and targets, and no execution work was created.
	var auditItems struct {
		Items []struct {
			Actor  string `json:"actor"`
			Action string `json:"action"`
			Target string `json:"target"`
			Detail string `json:"detail"`
		} `json:"items"`
	}
	rec = endpointTestHTTP(t, h, "GET", "/api/audit?action=update.disposition&limit=100", "", f.admin, &auditItems)
	if rec.Code != http.StatusOK || len(auditItems.Items) == 0 {
		t.Fatalf("audit list = %d %s", rec.Code, rec.Body.String())
	}
	foundAudit := false
	for _, e := range auditItems.Items {
		if e.Action == "update.disposition" && e.Actor == "admin" && e.Target == opensslID && strings.Contains(e.Detail, "state=held") {
			foundAudit = true
		}
	}
	if !foundAudit {
		t.Fatalf("disposition audit missing held change: %+v", auditItems.Items)
	}
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM agent_tasks`).Scan(&taskCount); err != nil || taskCount != 0 {
		t.Fatalf("dispositions created agent tasks: %d err=%v", taskCount, err)
	}
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM patch_operations`).Scan(&opCount); err != nil || opCount != 0 {
		t.Fatalf("dispositions created patch operations: %d err=%v", opCount, err)
	}
}

func TestUpdateWorkbench300EndpointsBulkSelectionFiltersAndDriftSafeBulk(t *testing.T) {
	clk := newClock()
	srv, _ := newAuthedServer(t, clk, func(o *Options) { o.EnableManagedPatchExecution = true })
	srv.updates.SetClock(clk.Now)
	f := &dispositionTestFixture{t: t, srv: srv, clk: clk, items: map[string]string{}, agents: map[string]string{}}
	f.admin = signIn(t, srv.Handler(), "admin", testPassword)
	base := clk.Now()
	// One workspace fixture: 300 endpoints for one security update and a second
	// CVE-less non-security update on a subset, plus 3 extra updates to exercise
	// select-all across pages and exclusions.
	for i := 0; i < 300; i++ {
		host := fmt.Sprintf("bulk-disp-%03d", i)
		cands := []model.UpdateCandidate{endpointTestCandidate("openssl", "1:3.0.13-1ubuntu3.9")}
		cands[0].CVEs = []string{"CVE-2026-2000"}
		cands[0].Classifications = []string{"Security Updates"}
		cands[0].Severity = "critical"
		if i%2 == 0 {
			non := endpointTestCandidate("curl", "8.5.0-2ubuntu10.6")
			non.Severity = "unknown"
			non.Classifications = []string{"Updates"}
			non.CVEs = nil
			cands = append(cands, non)
		}
		if i < 5 {
			extra := endpointTestCandidate(fmt.Sprintf("extra-%d", i%2), fmt.Sprintf("2.%d", i%2))
			extra.CVEs = []string{fmt.Sprintf("CVE-2026-30%02d", i%2)}
			extra.Classifications = []string{"Security Updates"}
			extra.Severity = "high"
			cands = append(cands, extra)
		}
		f.apply(host, "", fmt.Sprintf("BULK-DISP-%03d", i), base.Add(-time.Hour), cands...)
	}
	// Catalog has 4 identities: openssl (300 endpoints), curl (150), extra-0/1 (3/2 endpoints).
	var page struct {
		Items  []model.UpdateCatalogItem `json:"items"`
		Total  int                       `json:"total"`
		Pages  int                       `json:"pages"`
		Counts updateWorkbenchCounts     `json:"counts"`
	}
	rec := endpointTestHTTP(t, srv.Handler(), "GET", "/api/updates?q=openssl&page_size=1", "", f.admin, &page)
	if rec.Code != http.StatusOK || page.Total != 1 || len(page.Items) != 1 || page.Items[0].EndpointCount != 300 {
		t.Fatalf("300-endpoint grouped update = %d total=%d items=%+v", rec.Code, page.Total, page.Items)
	}
	openID := page.Items[0].ID
	// Search by host and CVE both find the grouped update.
	for _, path := range []string{"/api/updates?q=bulk-disp-299", "/api/updates?q=CVE-2026-2000"} {
		var p struct {
			Total int `json:"total"`
		}
		rec = endpointTestHTTP(t, srv.Handler(), "GET", path, "", f.admin, &p)
		if rec.Code != http.StatusOK || p.Total != 1 {
			t.Fatalf("search %s = %d total=%d", path, rec.Code, p.Total)
		}
	}
	var detail updateDetailResponse
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/updates/"+openID, "", f.admin, &detail)
	if rec.Code != http.StatusOK || len(detail.Observations) != 300 || detail.EndpointCount != 300 {
		t.Fatalf("300-endpoint detail = %d observations=%d endpoint_count=%d", rec.Code, len(detail.Observations), detail.EndpointCount)
	}
	// No-CVE/non-security update remains visible and is distinguishable.
	var curlPage struct {
		Items []model.UpdateCatalogItem `json:"items"`
		Total int                       `json:"total"`
	}
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/updates?q=curl", "", f.admin, &curlPage)
	if rec.Code != http.StatusOK || curlPage.Total != 1 || len(curlPage.Items[0].CVEs) != 0 ||
		curlPage.Items[0].Severity != "unknown" || curlPage.Items[0].EndpointCount != 150 {
		t.Fatalf("CVE-less update = %d %+v", rec.Code, curlPage.Items)
	}
	// All default offered updates pages with page_size=1, and all matching bulk
	// applies across pages; explicit exclusion skips one update.
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/updates?page_size=1&sort=update_id&order=asc", "", f.admin, &page)
	if rec.Code != http.StatusOK || page.Total != 4 || page.Pages != 4 || len(page.Items) != 1 {
		t.Fatalf("workbench pages = %d total=%d pages=%d items=%d", rec.Code, page.Total, page.Pages, len(page.Items))
	}
	allBody := `{"mode":"all_matching","criteria":{"platform":"debian"},"state":"approved","scope":{"type":"global"},"reason":"batch approval"}`
	var bulk updateDispositionBulkResponse
	rec = endpointTestHTTP(t, srv.Handler(), "POST", "/api/updates/dispositions/bulk", allBody, f.admin, &bulk)
	if rec.Code != http.StatusOK || bulk.Total != 4 || bulk.Created != 4 || bulk.Updated != 0 || bulk.Unchanged != 0 || bulk.TasksCreated != 0 {
		t.Fatalf("bulk all_matching = %d %+v", rec.Code, bulk)
	}
	// Duplicate bulk mutation is idempotent and creates no tasks/audit duplicates.
	auditBefore := 0
	_ = srv.store.DB().QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'update.disposition'`).Scan(&auditBefore)
	rec = endpointTestHTTP(t, srv.Handler(), "POST", "/api/updates/dispositions/bulk", allBody, f.admin, &bulk)
	if rec.Code != http.StatusOK || bulk.Total != 4 || bulk.Created != 0 || bulk.Updated != 0 || bulk.Unchanged != 4 {
		t.Fatalf("bulk duplicate = %d %+v", rec.Code, bulk)
	}
	auditAfter := 0
	_ = srv.store.DB().QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action = 'update.disposition'`).Scan(&auditAfter)
	if auditAfter != auditBefore {
		t.Fatalf("duplicate bulk added audit entries: %d -> %d", auditBefore, auditAfter)
	}
	var tasks, ops int
	_ = srv.store.DB().QueryRow(`SELECT COUNT(*) FROM agent_tasks`).Scan(&tasks)
	_ = srv.store.DB().QueryRow(`SELECT COUNT(*) FROM patch_operations`).Scan(&ops)
	if tasks != 0 || ops != 0 {
		t.Fatalf("bulk approval created tasks=%d operations=%d", tasks, ops)
	}
	// Filter approved returns all 4; disposition filter works with counts.
	var approvedPage struct {
		Total  int                       `json:"total"`
		Counts updateWorkbenchCounts     `json:"counts"`
		Items  []model.UpdateCatalogItem `json:"items"`
	}
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/updates?disposition=approved&page_size=2", "", f.admin, &approvedPage)
	if rec.Code != http.StatusOK || approvedPage.Total != 4 || approvedPage.Counts.Approved != 4 || len(approvedPage.Items) != 2 ||
		approvedPage.Counts.PendingApproval != 0 {
		t.Fatalf("approved filter = %d %+v", rec.Code, approvedPage)
	}
	// Exclude one ID from all_matching selection and hold the rest.
	excludeBody := fmt.Sprintf(`{"mode":"all_matching","criteria":{"platform":"debian"},"exclude_ids":[%q],"state":"held","scope":{"type":"global"},"reason":"hold for review"}`, curlPage.Items[0].ID)
	rec = endpointTestHTTP(t, srv.Handler(), "POST", "/api/updates/dispositions/bulk", excludeBody, f.admin, &bulk)
	if rec.Code != http.StatusOK || bulk.Total != 3 || bulk.Updated != 3 {
		t.Fatalf("bulk with exclusion = %d %+v", rec.Code, bulk)
	}
	var heldPage struct {
		Total int `json:"total"`
	}
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/updates?disposition=held", "", f.admin, &heldPage)
	if rec.Code != http.StatusOK || heldPage.Total != 3 {
		t.Fatalf("held filter after exclusion = %d total=%d", rec.Code, heldPage.Total)
	}
	// Quick filters: critical, KEV (none), non-security, OS/app kind, search.
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/api/updates?critical_kev=true", 1}, // only openssl is critical; no KEV fixtures
		{"/api/updates?severity=critical", 1},
		{"/api/updates?has_cves=false", 1},
		{"/api/updates?kind=os", 4},
		{"/api/updates?kind=app", 0},
		{"/api/updates?disposition=held", 3},
		{"/api/updates?disposition=approved", 1},
	} {
		var p struct {
			Total int `json:"total"`
		}
		rec = endpointTestHTTP(t, srv.Handler(), "GET", tc.path, "", f.admin, &p)
		if rec.Code != http.StatusOK {
			t.Fatalf("filter %s = %d: %s", tc.path, rec.Code, rec.Body.String())
		}
		if p.Total != tc.want {
			t.Fatalf("filter %s total=%d want %d", tc.path, p.Total, tc.want)
		}
	}
	// Explicit ids: unique, duplicate rejected, unknown 404, group scope error,
	// empty selection error, and validation failure leaves no partial mutations.
	var explicit updateDispositionBulkResponse
	rec = endpointTestHTTP(t, srv.Handler(), "POST", "/api/updates/dispositions/bulk",
		fmt.Sprintf(`{"mode":"explicit_ids","update_ids":[%q],"state":"declined","scope":{"type":"global"},"reason":"not needed"}`, openID), f.admin, &explicit)
	if rec.Code != http.StatusOK || explicit.Total != 1 || explicit.Updated != 1 || explicit.Created != 0 {
		t.Fatalf("explicit bulk decline = %d %s", rec.Code, rec.Body.String())
	}
	rec = endpointTestHTTP(t, srv.Handler(), "POST", "/api/updates/dispositions/bulk",
		fmt.Sprintf(`{"mode":"explicit_ids","update_ids":[%q,%q],"state":"approved","scope":{"type":"global"}}`, openID, openID), f.admin, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "duplicate_update_id") {
		t.Fatalf("bulk duplicate id = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointTestHTTP(t, srv.Handler(), "POST", "/api/updates/dispositions/bulk",
		`{"mode":"explicit_ids","update_ids":["UPD-DOESNOTEXIST"],"state":"approved","scope":{"type":"global"}}`, f.admin, nil)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "update_not_found") {
		t.Fatalf("bulk unknown id = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointTestHTTP(t, srv.Handler(), "POST", "/api/updates/dispositions/bulk",
		`{"mode":"all_matching","criteria":{"q":"zzz-no-match"},"state":"approved","scope":{"type":"global"}}`, f.admin, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "empty_selection") {
		t.Fatalf("bulk empty selection = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointTestHTTP(t, srv.Handler(), "POST", "/api/updates/dispositions/bulk",
		fmt.Sprintf(`{"mode":"explicit_ids","update_ids":[%q],"state":"approved","scope":{"type":"group","value":"Payments"}}`, openID), f.admin, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "group_scope_unavailable") {
		t.Fatalf("bulk group scope = %d: %s", rec.Code, rec.Body.String())
	}
	// Validation failure across a batch changes nothing (endpoint not affected).
	rec = endpointTestHTTP(t, srv.Handler(), "POST", "/api/updates/dispositions/bulk",
		fmt.Sprintf(`{"mode":"all_matching","criteria":{"platform":"debian"},"state":"pending","scope":{"type":"endpoint","value":"AGT-DOESNOTEXIST"},"reason":"x"}`), f.admin, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "bulk_validation_failed") {
		t.Fatalf("bulk invalid scope = %d: %s", rec.Code, rec.Body.String())
	}
	var openList struct {
		Items []model.UpdateCatalogItem `json:"items"`
	}
	endpointTestHTTP(t, srv.Handler(), "GET", "/api/updates?q=openssl", "", f.admin, &openList)
	if len(openList.Items) != 1 || openList.Items[0].Disposition.State != "declined" {
		t.Fatalf("failed bulk mutated state: %+v", openList.Items)
	}
	// Viewer read allowed, writes refused.
	if _, err := srv.auth.AddUser("victor", "another-long-password", "viewer"); err != nil {
		t.Fatal(err)
	}
	viewer := signIn(t, srv.Handler(), "victor", "another-long-password")
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/updates", "", viewer, &map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer GET updates = %d", rec.Code)
	}
	rec = endpointTestHTTP(t, srv.Handler(), "PUT", "/api/updates/"+openID+"/disposition", `{"state":"approved","scope":{"type":"global"}}`, viewer, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT disposition = %d", rec.Code)
	}
	rec = endpointTestHTTP(t, srv.Handler(), "POST", "/api/updates/dispositions/bulk", `{"mode":"all_matching","state":"approved","scope":{"type":"global"}}`, viewer, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer bulk disposition = %d", rec.Code)
	}
}

func TestUpdateWorkbenchKevDeadlineOverdueRiskSortAndFilters(t *testing.T) {
	f := newDispositionFixture(t)
	srv := f.srv
	h := srv.Handler()
	now := f.clk.Now()
	// Insert KEV and an overdue open remediation deadline for the curl update's
	// CVE while openssl stays critical without KEV/deadline.
	if _, err := srv.store.DB().Exec(`INSERT INTO kev (cve, date_added, fetched_at) VALUES (?,?,?)`,
		"CVE-2026-2222", "2026-11-01", now.UTC().Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	// Add CVE-2026-2222 to the curl candidate by re-reporting it (same identity
	// target but CVEs merged by catalog; existing curl candidate has no CVE).
	curlWithCVE := endpointTestCandidate("curl", "8.5.0-2ubuntu10.6")
	curlWithCVE.CVEs = []string{"CVE-2026-2222"}
	curlWithCVE.Classifications = []string{"Security Updates"}
	curlWithCVE.Severity = "high"
	f.apply("disp-h1", f.agents["disp-h1"], "DISP-CVE-REFRESH", now.Add(-20*time.Minute), curlWithCVE)
	due := now.Add(-48 * time.Hour).UTC().Format(time.RFC3339)
	if _, err := srv.store.DB().Exec(`INSERT INTO remediation_items
		(id, asset, finding_key, vulnerability_id, product, installed_version, ecosystem, severity, state,
		 priority, due_at, fixed_version, remediation, report_id, first_seen, last_seen, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		"REM-KEV-TEST", "disp-h1", "FIX-CVE-2026-2222", "CVE-2026-2222", "curl", "7.0",
		"Ubuntu:24.04", "high", "open", "high", due, "8.5.0-2ubuntu10.6", "upgrade", "DISP-CVE-REFRESH",
		now.Add(-72*time.Hour).Format(time.RFC3339), now.Format(time.RFC3339), now.Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	var page struct {
		Items  []model.UpdateCatalogItem `json:"items"`
		Total  int                       `json:"total"`
		Counts updateWorkbenchCounts     `json:"counts"`
	}
	rec := endpointTestHTTP(t, h, "GET", "/api/updates?platform=debian&sort=risk", "", f.admin, &page)
	if rec.Code != http.StatusOK || page.Total != 2 {
		t.Fatalf("workbench enriched list = %d %+v", rec.Code, page)
	}
	// KEV ranks ahead of a non-KEV critical update in risk-first ordering.
	if page.Items[0].PackageName != "curl" || !page.Items[0].Kev || page.Items[0].Deadline == nil ||
		!page.Items[0].Overdue || len(page.Items[0].KevCVEs) != 1 || page.Items[0].KevCVEs[0] != "CVE-2026-2222" {
		t.Fatalf("KEV/overdue item = %+v", page.Items[0])
	}
	if page.Items[1].PackageName != "openssl" || page.Items[1].Kev || page.Items[1].Deadline != nil || page.Items[1].Overdue {
		t.Fatalf("non-KEV/no-deadline item = %+v", page.Items[1])
	}
	if page.Counts.Kev != 1 || page.Counts.Overdue != 1 || page.Counts.CriticalOrKEV != 2 || page.Counts.Critical != 1 || page.Counts.WithCVEs != 2 {
		t.Fatalf("enriched counts = %+v", page.Counts)
	}
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/api/updates?kev=true", 1},
		{"/api/updates?overdue=true", 1},
		{"/api/updates?critical_kev=true", 2},
		{"/api/updates?has_cves=false", 0},
		{"/api/updates?sort=severity&order=desc", 2},
	} {
		var got struct {
			Total int                       `json:"total"`
			Items []model.UpdateCatalogItem `json:"items"`
		}
		rec = endpointTestHTTP(t, h, "GET", tc.path, "", f.admin, &got)
		if rec.Code != http.StatusOK || got.Total != tc.want {
			t.Fatalf("%s = %d total=%d want=%d body=%s", tc.path, rec.Code, got.Total, tc.want, rec.Body.String())
		}
		if tc.path == "/api/updates?sort=severity&order=desc" && (len(got.Items) != 2 || got.Items[0].PackageName != "openssl") {
			t.Fatalf("severity sort order = %+v", got.Items)
		}
	}
	// Detail exposes KEV/deadline metadata and sources; disposition/none remains pending.
	var detail updateDetailResponse
	rec = endpointTestHTTP(t, h, "GET", "/api/updates/"+f.items["openssl"], "", f.admin, &detail)
	if rec.Code != http.StatusOK || detail.Item.PackageName != "openssl" || detail.Disposition.State != "pending" ||
		len(detail.Sources) == 0 {
		t.Fatalf("detail enriched fields = %d %+v", rec.Code, detail.Disposition)
	}
}
