package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func updateTestReport(id, host string, finished time.Time, snaps ...model.UpdateSnapshot) model.Report {
	rep := fixReport(id, host, finished, nil, map[string]model.ScopeCompleteness{"packages": {Complete: true}})
	rep.Inventory.Asset = model.Asset{Hostname: host, OS: "Ubuntu", OSVersion: "24.04"}
	rep.UpdateObservations = snaps
	return rep
}

func aptUpdateSnap(at time.Time, candidates ...model.UpdateCandidate) model.UpdateSnapshot {
	return model.UpdateSnapshot{
		Provider: "apt", Platform: "debian", Source: "ubuntu-main",
		Status: model.UpdateSourceFreshComplete, CollectedAt: at, Candidates: candidates,
	}
}

func updateCandidate(id, version, title string) model.UpdateCandidate {
	return model.UpdateCandidate{
		UpdateID: id, Revision: "1", PackageName: id, Architecture: "amd64",
		TargetVersion: version, OfferedVersion: version, InstalledVersion: "1.0",
		Title: title, Vendor: "Ubuntu", Classifications: []string{"Security Updates"},
		Severity: "high", State: model.UpdateStateOffered,
	}
}

func TestUpdatesReadAPIAmbigationGroupingAndEndpointIsolation(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, tok1 := enrollAgent(t, srv, "h1")
	_, tok2 := enrollAgent(t, srv, "h2")
	_, tok3 := enrollAgent(t, srv, "h3")
	at := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	shared := updateCandidate("openssl", "1:3.0.13-1ubuntu3.9", "Upgrade openssl")
	shared.CVEs = []string{"CVE-2026-0001", "CVE-2026-0002"}
	noCVE := updateCandidate("curl", "8.5.0-2ubuntu10.6", "Upgrade curl")
	noCVE.Severity = ""
	hidden := updateCandidate("hidden-pkg", "2.0", "Hidden update")
	hidden.State = model.UpdateStateHidden
	// Report with no update observations from an old agent must be unknown.
	if rec := postFixReport(t, srv, tok3, updateTestReport("SCAN-OLD-H3", "h3", at.Add(-time.Hour))); rec.StatusCode != http.StatusOK {
		t.Fatalf("old report = %d", rec.StatusCode)
	}
	for _, tc := range []struct{ host, tok, scan string }{{"h1", tok1, "SCAN-H1"}, {"h2", tok2, "SCAN-H2"}} {
		rep := updateTestReport(tc.scan, tc.host, at, aptUpdateSnap(at, shared, noCVE, hidden))
		if rec := postFixReport(t, srv, tc.tok, rep); rec.StatusCode != http.StatusOK {
			t.Fatalf("report %s = %d", tc.scan, rec.StatusCode)
		}
	}
	// Give h1 a group via ownership.
	if rec := request(t, srv.Handler(), "PUT", "/api/ownership/h1", `{"team":"Payments","owner":"pay-team"}`, dash()); rec.Code != http.StatusOK {
		t.Fatalf("ownership = %d: %s", rec.Code, rec.Body.String())
	}

	var page struct {
		Items []struct {
			ID            string         `json:"id"`
			UpdateID      string         `json:"update_id"`
			EndpointCount int            `json:"endpoint_count"`
			FreshEndpoint int            `json:"fresh_endpoint_count"`
			Deployable    bool           `json:"deployable"`
			CVEs          []string       `json:"cves"`
			Severity      string         `json:"severity"`
			Endpoints     []string       `json:"endpoints"`
			StateCounts   map[string]int `json:"state_counts"`
		} `json:"items"`
		Total    int `json:"total"`
		Page     int `json:"page"`
		PageSize int `json:"page_size"`
		Pages    int `json:"pages"`
		Counts   struct {
			Updates      int            `json:"updates"`
			Endpoints    int            `json:"endpoints"`
			Observations int            `json:"observations"`
			CVEs         int            `json:"cves"`
			BySeverity   map[string]int `json:"by_severity"`
			ByState      map[string]int `json:"by_state"`
		} `json:"counts"`
	}
	dashGet(t, srv.Handler(), "/api/updates", &page)
	if page.Total != 2 || len(page.Items) != 2 {
		t.Fatalf("default offered catalog total=%d items=%+v", page.Total, page.Items)
	}
	if page.Counts.Updates != 2 || page.Counts.Endpoints != 2 || page.Counts.Observations != 4 || page.Counts.CVEs != 2 {
		t.Fatalf("aggregate counts = %+v", page.Counts)
	}
	var openssl, curlItem *struct {
		ID            string         `json:"id"`
		UpdateID      string         `json:"update_id"`
		EndpointCount int            `json:"endpoint_count"`
		FreshEndpoint int            `json:"fresh_endpoint_count"`
		Deployable    bool           `json:"deployable"`
		CVEs          []string       `json:"cves"`
		Severity      string         `json:"severity"`
		Endpoints     []string       `json:"endpoints"`
		StateCounts   map[string]int `json:"state_counts"`
	}
	for i := range page.Items {
		switch page.Items[i].UpdateID {
		case "openssl":
			openssl = &page.Items[i]
		case "curl":
			curlItem = &page.Items[i]
		}
	}
	if openssl == nil || curlItem == nil {
		t.Fatalf("missing openssl/curl items: %+v", page.Items)
	}
	if openssl.EndpointCount != 2 || openssl.FreshEndpoint != 2 || !openssl.Deployable || len(openssl.CVEs) != 2 || len(openssl.Endpoints) != 2 {
		t.Fatalf("shared openssl item = %+v", openssl)
	}
	if curlItem.EndpointCount != 2 || curlItem.Severity != "unknown" || len(curlItem.CVEs) != 0 {
		t.Fatalf("no-CVE curl item = %+v", curlItem)
	}
	// Hidden update is not in the default missing list but is distinguishable.
	hiddenPage, _ := getJSONMap(t, srv.Handler(), "/api/updates?state=hidden")
	if intAttr(hiddenPage, "total") != 1 {
		t.Fatalf("hidden state total = %v", hiddenPage["total"])
	}
	// Filters and accurate totals.
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/api/updates?vendor=Ubuntu", 2},
		{"/api/updates?severity=high", 1},
		{"/api/updates?classification=Security%20Updates", 2},
		{"/api/updates?source=ubuntu-main", 2},
		{"/api/updates?os=Ubuntu", 2},
		{"/api/updates?group=Payments", 2},
		{"/api/updates?group=Other", 0},
		{"/api/updates?q=curl", 1},
		{"/api/updates?page=1&page_size=1", 2},
	} {
		m, _ := getJSONMap(t, srv.Handler(), tc.path)
		if intAttr(m, "total") != tc.want {
			t.Fatalf("%s total=%v want %d", tc.path, m["total"], tc.want)
		}
	}
	// Detail includes all observations across endpoints; hidden catalog detail
	// remains distinguishable via state=hidden.
	var detail updateDetailResponse
	dashGet(t, srv.Handler(), "/api/updates/"+openssl.ID, &detail)
	if detail.Item.UpdateID != "openssl" || len(detail.Observations) != 2 || detail.EndpointCount != 2 {
		t.Fatalf("update detail = %+v", detail)
	}
	hiddenItems, _ := hiddenPage["items"].([]any)
	if len(hiddenItems) != 1 {
		t.Fatalf("hidden items = %+v", hiddenPage["items"])
	}
	hiddenMap, _ := hiddenItems[0].(map[string]any)
	hiddenID, _ := hiddenMap["id"].(string)
	var hiddenDetail updateDetailResponse
	dashGet(t, srv.Handler(), "/api/updates/"+hiddenID, &hiddenDetail)
	if hiddenDetail.StateCounts["hidden"] != 2 || hiddenDetail.Deployable {
		t.Fatalf("hidden detail = %+v", hiddenDetail)
	}

	// Endpoint missing list: offered only by default, hidden visible with state=all;
	// old agent h3 is unknown, not clean; h3 never appears under h1.
	var ep struct {
		Host   string `json:"host"`
		Status string `json:"status"`
		Total  int    `json:"total"`
		Items  []struct {
			State                 string `json:"state"`
			Host                  string `json:"host"`
			EligibleForDeployment bool   `json:"eligible_for_deployment"`
		} `json:"items"`
		Sources []struct {
			Status        string `json:"status"`
			FreshComplete bool   `json:"fresh_complete"`
		} `json:"sources"`
		StateCounts map[string]int `json:"state_counts"`
	}
	dashGet(t, srv.Handler(), "/api/updates/endpoints/h1", &ep)
	if ep.Status != model.UpdateSourceFreshComplete || ep.Total != 2 || len(ep.Items) != 2 || ep.StateCounts["hidden"] != 1 || len(ep.Sources) != 1 || !ep.Sources[0].FreshComplete {
		t.Fatalf("h1 endpoint updates = %+v", ep)
	}
	for _, it := range ep.Items {
		if it.Host != "h1" || !it.EligibleForDeployment || it.State != "offered" {
			t.Fatalf("h1 missing item wrong/isolation leaked: %+v", it)
		}
	}
	allEp, _ := getJSONMap(t, srv.Handler(), "/api/updates/endpoints/h1?state=all")
	if intAttr(allEp, "total") != 3 {
		t.Fatalf("h1 state=all total=%v", allEp["total"])
	}
	var ep3 struct {
		Status string `json:"status"`
		Total  int    `json:"total"`
	}
	dashGet(t, srv.Handler(), "/api/updates/endpoints/h3", &ep3)
	if ep3.Status != model.UpdateSourceUnknown || ep3.Total != 0 {
		t.Fatalf("old endpoint h3 updates = %+v", ep3)
	}
	var alias map[string]any
	dashGet(t, srv.Handler(), "/api/assets/h1/updates", &alias)
	if intAttr(alias, "total") != 2 {
		t.Fatalf("assets updates alias total=%v", alias["total"])
	}

	// Invalid report snapshot rejected by typed validation (no derivation side effect).
	badRep := updateTestReport("SCAN-BAD", "h1", at.Add(time.Hour), model.UpdateSnapshot{Provider: "apt", Platform: "debian", Source: "ubuntu-main", Status: "bogus"})
	payload, _ := json.Marshal(badRep)
	rec := request(t, srv.Handler(), "POST", "/api/agents/report", string(payload), agentHeaders(tok1))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_update_observation") {
		t.Fatalf("invalid update snapshot = %d: %s", rec.Code, rec.Body.String())
	}
}

func getJSONMap(t *testing.T, h http.Handler, path string) (map[string]any, int) {
	t.Helper()
	rec := request(t, h, "GET", path, "", dash())
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out, rec.Code
}

func intAttr(m map[string]any, key string) int {
	if v, ok := m[key].(float64); ok {
		return int(v)
	}
	return 0
}

func TestUpdateRefreshIsReadOnlyCapabilityGatedAndBounded(t *testing.T) {
	srv := managedPatchServer(t, true)
	agentID, token := enrollAgent(t, srv, "refresh01")
	// Advertise update-refresh capability.
	checkin := `{"state":"idle","percent":100,"message":"watching","managed_patching":false,"capabilities":["update-refresh"]}`
	if rec := request(t, srv.Handler(), "POST", "/api/agents/checkin", checkin, agentHeaders(token)); rec.Code != http.StatusNoContent {
		t.Fatalf("checkin = %d: %s", rec.Code, rec.Body.String())
	}
	rec := request(t, srv.Handler(), "POST", "/api/agents/"+agentID+"/update-refresh", `{}`, dash())
	if rec.Code != http.StatusAccepted {
		t.Fatalf("refresh request = %d: %s", rec.Code, rec.Body.String())
	}
	var created struct {
		Task struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
		} `json:"task"`
		Created bool `json:"created"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if !created.Created || created.Task.Kind != "update_refresh" || created.Task.ID == "" {
		t.Fatalf("refresh task = %+v", created)
	}
	// One concurrent refresh: second request returns the same task, no duplicate.
	rec2 := request(t, srv.Handler(), "POST", "/api/agents/"+agentID+"/update-refresh", `{}`, dash())
	if rec2.Code != http.StatusOK {
		t.Fatalf("second refresh = %d: %s", rec2.Code, rec2.Body.String())
	}
	var dup struct {
		Task struct {
			ID string `json:"id"`
		} `json:"task"`
		Created bool `json:"created"`
	}
	_ = json.Unmarshal(rec2.Body.Bytes(), &dup)
	if dup.Created || dup.Task.ID != created.Task.ID {
		t.Fatalf("duplicate refresh task = %+v", dup)
	}
	// No install/patch task or operation was created by read-only refresh.
	var ops struct {
		Total int `json:"total"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations", &ops)
	if ops.Total != 0 {
		t.Fatalf("refresh created operations: %+v", ops)
	}
	task := claimAgentTask(t, srv, token)
	if task.ID != created.Task.ID || task.Kind != "update_refresh" || task.Patch != nil {
		t.Fatalf("claimed refresh task = %+v", task)
	}
	// Complete refresh task successfully; bounded cadence then blocks an
	// immediate second refresh, while force can bypass cadence but still keeps
	// one-concurrent semantics.
	// The endpoint reports the read-only refresh result through the normal
	// task-bound report receipt path (which completes the task and updates
	// cadence/backoff state).
	uploadTaskReport(t, srv, token, task.ID, task.Attempt, updateTestReport("SCAN-REFRESH-DONE", "refresh01", time.Now().UTC()))
	rec3 := request(t, srv.Handler(), "POST", "/api/agents/"+agentID+"/update-refresh", `{}`, dash())
	if rec3.Code != http.StatusTooManyRequests || !strings.Contains(rec3.Body.String(), "update_refresh_cooldown") {
		t.Fatalf("cooldown refresh = %d: %s", rec3.Code, rec3.Body.String())
	}
	recForce := request(t, srv.Handler(), "POST", "/api/agents/"+agentID+"/update-refresh", `{"force":true}`, dash())
	if recForce.Code != http.StatusAccepted {
		t.Fatalf("forced refresh = %d: %s", recForce.Code, recForce.Body.String())
	}

	// Enrollment/periodic hook schedules only for capable agents and still
	// creates no install/patch task.
	autoID, autoToken := enrollAgent(t, srv, "auto01")
	if rec := request(t, srv.Handler(), "POST", "/api/agents/checkin", `{"state":"idle","percent":100,"message":"watching","capabilities":["update-refresh"]}`, agentHeaders(autoToken)); rec.Code != http.StatusNoContent {
		t.Fatalf("auto agent checkin = %d", rec.Code)
	}
	srv.scheduleUpdateRefreshForAgent(t.Context(), autoID, "test_enrollment")
	var autoRefreshTasks int
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM agent_tasks WHERE agent_id = ? AND kind = 'update_refresh'`, autoID).Scan(&autoRefreshTasks); err != nil || autoRefreshTasks != 1 {
		t.Fatalf("auto refresh tasks = %d err=%v", autoRefreshTasks, err)
	}

	// Old agent without capability is rejected as assessment-only/unknown.
	oldID, oldToken := enrollAgent(t, srv, "oldrefresh")
	if rec := request(t, srv.Handler(), "POST", "/api/agents/checkin", `{"state":"idle","percent":100,"message":"watching"}`, agentHeaders(oldToken)); rec.Code != http.StatusNoContent {
		t.Fatalf("old checkin = %d", rec.Code)
	}
	recOld := request(t, srv.Handler(), "POST", "/api/agents/"+oldID+"/update-refresh", `{}`, dash())
	if recOld.Code != http.StatusConflict || !strings.Contains(recOld.Body.String(), "update_refresh_unsupported") {
		t.Fatalf("old agent refresh = %d: %s", recOld.Code, recOld.Body.String())
	}
	// Bulk scoped refresh includes capable agent and skips incapable one; no patch tasks.
	body := fmt.Sprintf(`{"asset":"%s"}`, agentID)
	recBulk := request(t, srv.Handler(), "POST", "/api/updates/refresh", body, dash())
	if recBulk.Code != http.StatusOK {
		t.Fatalf("bulk refresh = %d: %s", recBulk.Code, recBulk.Body.String())
	}
	var patchOps int
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM patch_operations`).Scan(&patchOps); err != nil || patchOps != 0 {
		t.Fatalf("patch operations after refresh = %d err=%v", patchOps, err)
	}
}

func TestUpdatesRoleIsolationAndAuth(t *testing.T) {
	srv, _ := newAuthedServer(t, newClock())
	h := srv.Handler()
	if _, err := srv.auth.AddUser("dana", "another-long-password", "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.auth.AddUser("victor", "another-long-password", "viewer"); err != nil {
		t.Fatal(err)
	}
	viewer := signIn(t, h, "victor", "another-long-password")
	operator := signIn(t, h, "dana", "another-long-password")
	if code := withCookie(t, h, "GET", "/api/updates", "", viewer); code != http.StatusOK {
		t.Fatalf("viewer GET updates = %d, want 200", code)
	}
	if code := withCookie(t, h, "POST", "/api/updates/refresh", `{}`, viewer); code != http.StatusForbidden {
		t.Fatalf("viewer POST refresh = %d, want 403", code)
	}
	if code := withCookie(t, h, "POST", "/api/updates/refresh", `{}`, operator); code != http.StatusOK {
		t.Fatalf("operator POST refresh = %d, want 200", code)
	}
	// Unauthenticated read rejected.
	rec := request(t, h, "GET", "/api/updates", "", nil)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated updates = %d, want 401", rec.Code)
	}
}

func TestUpdateRefreshQueuedAfterManagedInstall(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "install01")
	cap := managedTestCapability("debian", "apt")
	raw, _ := json.Marshal(map[string]any{
		"state": "idle", "percent": 100, "message": "watching",
		"managed_patching": true, "patch_capability": cap,
		"capabilities": []string{"update-refresh", "managed-patching"},
	})
	if rec := request(t, srv.Handler(), "POST", "/api/agents/checkin", string(raw), agentHeaders(token)); rec.Code != http.StatusNoContent {
		t.Fatalf("checkin = %d: %s", rec.Code, rec.Body.String())
	}
	base := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	postFixReport(t, srv, token, fixReport("SCAN-INSTALL01", "install01", base, []model.Finding{
		packageFinding("install01", "openssl", "1.0", "2.0", "CVE-2026-9901", "high"),
	}, map[string]model.ScopeCompleteness{"packages": {Complete: true}}))
	plan := attemptPlanItems(t, srv)
	if len(plan) != 1 {
		t.Fatalf("plan = %+v", plan)
	}
	rec := postFromActions(t, srv, map[string]any{
		"action_ids": []string{plan[0].ActionID}, "name": "install refresh hook",
		"window_start":    time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
		"window_end":      time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		"max_concurrency": 1, "canary_count": 1, "reboot_policy": "manual", "stop_on_failure": true,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("campaign = %d: %s", rec.Code, rec.Body.String())
	}
	task := claimAgentTask(t, srv, token)
	if task.ID == "" || task.Patch == nil {
		t.Fatalf("patch task = %+v", task)
	}
	code, body := attemptPostJSON(t, srv, "POST", "/api/agents/patch-result", token, map[string]any{
		"task_id": task.ID, "attempt": task.Attempt,
		"result": map[string]any{
			"operation_id": task.Patch.ID, "attempt_id": task.Patch.AttemptID,
			"status": "done", "healthy": true, "before_version": "1.0", "after_version": "2.0",
		},
	})
	if code != http.StatusOK {
		t.Fatalf("patch result = %d: %s", code, body)
	}
	var refreshTasks int
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM agent_tasks WHERE agent_id = (SELECT id FROM agents WHERE host = 'install01') AND kind = 'update_refresh'`).Scan(&refreshTasks); err != nil {
		t.Fatal(err)
	}
	if refreshTasks != 1 {
		t.Fatalf("update_refresh tasks after install = %d, want 1", refreshTasks)
	}
	var patchTasks int
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM agent_tasks WHERE kind = 'patch'`).Scan(&patchTasks); err != nil || patchTasks != 1 {
		t.Fatalf("patch tasks = %d err=%v", patchTasks, err)
	}
}
