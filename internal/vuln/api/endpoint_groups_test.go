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
	"github.com/bgdnvk/clanker/internal/vuln/remediate"
	"github.com/bgdnvk/clanker/internal/vuln/updates"
)

func groupAPI(t *testing.T, h http.Handler, method, path string, body any, cookie *http.Cookie, out any) *httptest.ResponseRecorder {
	t.Helper()
	payload := ""
	switch b := body.(type) {
	case nil:
	case string:
		payload = b
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatalf("marshal group body: %v", err)
		}
		payload = string(raw)
	}
	return endpointTestHTTP(t, h, method, path, payload, cookie, out)
}

func groupCreate(t *testing.T, h http.Handler, cookie *http.Cookie, body map[string]any) endpointGroupSummary {
	t.Helper()
	var out endpointGroupSummary
	rec := groupAPI(t, h, "POST", "/api/groups", body, cookie, &out)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create group = %d: %s", rec.Code, rec.Body.String())
	}
	return out
}

func endpointIDsFromList(t *testing.T, h http.Handler, cookie *http.Cookie, query string) (int, []string) {
	t.Helper()
	total := 0
	ids := []string{}
	for page := 1; page <= 20; page++ {
		var out EndpointListResponse
		sep := "&"
		if !strings.Contains(query, "=") && query == "" {
			sep = ""
		}
		path := fmt.Sprintf("/api/endpoints?%s%spage=%d&page_size=200", query, sep, page)
		rec := endpointTestHTTP(t, h, "GET", path, "", cookie, &out)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body.String())
		}
		total = out.Total
		for _, item := range out.Items {
			ids = append(ids, item.ID)
		}
		if page >= out.Pages {
			break
		}
	}
	return total, ids
}

func TestEndpointGroupsStaticDynamicMembershipLifecycleAndRoles(t *testing.T) {
	fx := newEndpointFixture(t)
	srv := fx.srv
	h := srv.Handler()
	admin := signIn(t, h, "admin", testPassword)
	if _, err := srv.auth.AddUser("dana", "another-long-password", "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.auth.AddUser("victor", "another-long-password", "viewer"); err != nil {
		t.Fatal(err)
	}
	operator := signIn(t, h, "dana", "another-long-password")
	viewer := signIn(t, h, "victor", "another-long-password")

	// Built-ins are always present as computed views and cannot be modified.
	var builtins endpointGroupListResponse
	if rec := groupAPI(t, h, "GET", "/api/groups", nil, admin, &builtins); rec.Code != http.StatusOK {
		t.Fatalf("list groups = %d: %s", rec.Code, rec.Body.String())
	}
	seenBuiltins := map[string]bool{}
	for _, g := range builtins.Items {
		if g.Builtin {
			seenBuiltins[g.ID] = true
		}
	}
	for _, id := range []string{"all", "new", "unassessed"} {
		if !seenBuiltins[id] {
			t.Fatalf("built-in group %s missing from list: %+v", id, builtins.Items)
		}
	}
	for _, path := range []string{"/api/endpoints?group=new", "/api/endpoints?group=unassessed", "/api/endpoints?group=all"} {
		total, _ := endpointIDsFromList(t, h, admin, strings.TrimPrefix(path, "/api/endpoints?"))
		if total <= 0 {
			t.Fatalf("%s returned zero endpoints in mixed fixture", path)
		}
	}
	if rec := groupAPI(t, h, "PUT", "/api/groups/all", map[string]any{"name": "X", "mode": "static"}, admin, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("builtin update = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := groupAPI(t, h, "POST", "/api/groups/all/archive", nil, admin, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("builtin archive = %d: %s", rec.Code, rec.Body.String())
	}

	// Static group: duplicate IDs collapse by immutable endpoint ID; exclusions
	// win deterministically and stay visible.
	staticGroup := groupCreate(t, h, admin, map[string]any{
		"name": "Static Ready", "description": "Pinned ready host", "mode": "static",
		"member_ids":  []string{fx.ids["ready"], fx.ids["ready"], fx.ids["blocked"]},
		"exclude_ids": []string{fx.ids["blocked"]},
	})
	if staticGroup.MemberCount != 1 || staticGroup.ExcludedCount != 1 || staticGroup.Revision != 1 || staticGroup.CreatedBy != "admin" {
		t.Fatalf("static group summary = %+v", staticGroup)
	}
	var members endpointGroupMembersResponse
	if rec := groupAPI(t, h, "GET", "/api/groups/"+staticGroup.ID+"/members?page=1&page_size=1", nil, admin, &members); rec.Code != http.StatusOK {
		t.Fatalf("members = %d: %s", rec.Code, rec.Body.String())
	}
	if members.Total != 1 || len(members.Members) != 1 || members.Members[0].ID != fx.ids["ready"] {
		t.Fatalf("static members = %+v", members)
	}
	if len(members.Exclusions) != 1 || members.Exclusions[0].ID != fx.ids["blocked"] || members.Exclusions[0].Reason != "excluded_by_group_rule" {
		t.Fatalf("static exclusions = %+v", members.Exclusions)
	}
	// Device rename does not break static membership.
	if err := srv.fleet.NoteHostnameMismatch(context.Background(), fx.ids["ready"], "ready-host-renamed"); err != nil {
		t.Fatal(err)
	}
	var afterRename endpointGroupMembersResponse
	groupAPI(t, h, "GET", "/api/groups/"+staticGroup.ID+"/members", nil, admin, &afterRename)
	if afterRename.Total != 1 || afterRename.Members[0].ID != fx.ids["ready"] {
		t.Fatalf("static membership changed after rename: %+v", afterRename)
	}
	totalStatic, idsStatic := endpointIDsFromList(t, h, admin, "group="+staticGroup.ID)
	if totalStatic != 1 || len(idsStatic) != 1 || idsStatic[0] != fx.ids["ready"] {
		t.Fatalf("endpoints group filter = %d %v", totalStatic, idsStatic)
	}
	var readyDetail EndpointDetailResponse
	endpointTestHTTP(t, h, "GET", "/api/endpoints/"+fx.ids["ready"], "", admin, &readyDetail)
	if readyDetail.Endpoint.Group != "Static Ready" || len(readyDetail.Endpoint.Groups) != 1 || readyDetail.Endpoint.Groups[0].ID != staticGroup.ID {
		t.Fatalf("endpoint group association = %+v", readyDetail.Endpoint.Groups)
	}

	// Dynamic group with metadata tags, capability and OS rules.
	if _, err := srv.remediate.SetOwnership(context.Background(), remediate.Ownership{
		Asset: "ready-host", Team: "platform", Environment: "prod", Criticality: "high", Status: "owned",
	}); err != nil {
		t.Fatal(err)
	}
	tagGroup := groupCreate(t, h, admin, map[string]any{
		"name": "Prod High", "mode": "dynamic",
		"filter": map[string]any{
			"os_family": []string{"debian"}, "managed": true,
			"capabilities": []string{"update-refresh"},
			"tags":         []string{"environment:production", "criticality:high", "team:platform"},
		},
	})
	if tagGroup.MemberCount != 1 || tagGroup.Mode != "dynamic" || tagGroup.UpdatedAt == nil {
		t.Fatalf("tag group = %+v", tagGroup)
	}
	var tagMembers endpointGroupMembersResponse
	groupAPI(t, h, "GET", "/api/groups/"+tagGroup.ID+"/members", nil, admin, &tagMembers)
	if tagMembers.Total != 1 || tagMembers.Members[0].ID != fx.ids["ready"] || len(tagMembers.Members[0].Tags) == 0 {
		t.Fatalf("tag members = %+v", tagMembers)
	}
	// Dynamic filtered count equals the endpoint list exact count across 300 devices.
	osRule := groupCreate(t, h, admin, map[string]any{
		"name": "Debian Managed", "mode": "dynamic",
		"filter": map[string]any{
			"os_family": []string{"debian"}, "managed": true,
			"capabilities": []string{"update-refresh"}, "assessment_status": []string{"assessed"},
		},
	})
	osListTotal, osListIDs := endpointIDsFromList(t, h, admin, "group="+osRule.ID+"&assessment_status=assessed")
	if osRule.MemberCount != osListTotal || osListTotal == 0 {
		t.Fatalf("dynamic count mismatch: group=%d endpointFilter=%d", osRule.MemberCount, osListTotal)
	}
	var osMembers endpointGroupMembersResponse
	groupAPI(t, h, "GET", "/api/groups/"+osRule.ID+"/members?page_size=200", nil, admin, &osMembers)
	if osMembers.Total != len(osListIDs) {
		t.Fatalf("member page total=%d ids=%d", osMembers.Total, len(osListIDs))
	}

	// Dynamic exclusion removes the endpoint but retains the visible reason.
	exclGroup := groupCreate(t, h, admin, map[string]any{
		"name": "Debian Managed Minus Ready", "mode": "dynamic",
		"filter": map[string]any{"os_family": []string{"debian"}, "managed": true,
			"capabilities": []string{"update-refresh"}, "assessment_status": []string{"assessed"}},
		"exclude_ids": []string{fx.ids["ready"]},
	})
	if exclGroup.MemberCount != osRule.MemberCount-1 || exclGroup.ExcludedCount != 1 {
		t.Fatalf("exclusion group = %+v expected base %d", exclGroup, osRule.MemberCount)
	}

	// Empty static group is a valid empty target; filter count is exact zero.
	empty := groupCreate(t, h, admin, map[string]any{"name": "Empty Static", "mode": "static"})
	if empty.MemberCount != 0 {
		t.Fatalf("empty group = %+v", empty)
	}
	if total, ids := endpointIDsFromList(t, h, admin, "group="+empty.ID); total != 0 || len(ids) != 0 {
		t.Fatalf("empty group endpoints = %d %v", total, ids)
	}
	var emptyMembers endpointGroupMembersResponse
	groupAPI(t, h, "GET", "/api/groups/"+empty.ID+"/members", nil, admin, &emptyMembers)
	if emptyMembers.Total != 0 || len(emptyMembers.Members) != 0 {
		t.Fatalf("empty members = %+v", emptyMembers)
	}

	// Multi-group include is a deduplicated union; exclude_groups removes members.
	groupA := groupCreate(t, h, admin, map[string]any{"name": "Union A", "mode": "static", "member_ids": []string{fx.ids["ready"], fx.ids["stale"]}})
	groupB := groupCreate(t, h, admin, map[string]any{"name": "Union B", "mode": "static", "member_ids": []string{fx.ids["stale"], fx.ids["legacy"]}})
	groupExcl := groupCreate(t, h, admin, map[string]any{"name": "Exclude Stale", "mode": "static", "member_ids": []string{fx.ids["stale"]}})
	unionTotal, unionIDs := endpointIDsFromList(t, h, admin, "groups="+groupA.ID+","+groupB.ID+"&page_size=200")
	if unionTotal != 3 || len(unionIDs) != 3 {
		t.Fatalf("union dedupe total=%d ids=%v", unionTotal, unionIDs)
	}
	filteredTotal, filteredIDs := endpointIDsFromList(t, h, admin, fmt.Sprintf("groups=%s,%s&exclude_groups=%s&page_size=200", groupA.ID, groupB.ID, groupExcl.ID))
	if filteredTotal != 2 || len(filteredIDs) != 2 {
		t.Fatalf("union exclude total=%d ids=%v", filteredTotal, filteredIDs)
	}
	for _, id := range filteredIDs {
		if id == fx.ids["stale"] {
			t.Fatalf("excluded group member remained in union: %v", filteredIDs)
		}
	}

	// Validation: unknown fields and invalid values fail closed; no silent match.
	badBodies := []string{
		`{"name":"Bad Dynamic","mode":"dynamic","filter":{"unknown_attribute":["x"]}}`,
		`{"name":"Bad Enum","mode":"dynamic","filter":{"patch_status":["bogus"]}}`,
		`{"name":"Empty Dynamic","mode":"dynamic","filter":{}}`,
		`{"name":"Mode Mix","mode":"dynamic","member_ids":["` + fx.ids["ready"] + `"],"filter":{"os_family":["debian"]}}`,
		`{"name":"Static Rule Mix","mode":"static","filter":{"os_family":["debian"]}}`,
		`{"name":"Bad Scope","scope":"team","mode":"static"}`,
		`{"name":"","mode":"static"}`,
		`{"name":"All Endpoints","mode":"static"}`,
		`{"name":"Bad ID","mode":"static","member_ids":["not-valid/id!"]}`,
	}
	for _, body := range badBodies {
		rec := groupAPI(t, h, "POST", "/api/groups", body, admin, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid group body %s = %d: %s", body, rec.Code, rec.Body.String())
		}
	}
	if rec := groupAPI(t, h, "POST", "/api/groups", map[string]any{"name": "static ready", "mode": "static"}, admin, nil); rec.Code != http.StatusConflict {
		t.Fatalf("duplicate name = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := groupAPI(t, h, "GET", "/api/endpoints?group=GRP-NOPE", nil, admin, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown_group_id") {
		t.Fatalf("unknown group filter = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := groupAPI(t, h, "POST", "/api/groups/preview", map[string]any{
		"name": "Preview", "mode": "dynamic", "filter": map[string]any{"connectivity": []string{"online"}},
	}, operator, nil); rec.Code != http.StatusOK {
		t.Fatalf("operator membership preview = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := groupAPI(t, h, "POST", "/api/groups/preview", `{"mode":"dynamic","filter":{"nope":true}}`, operator, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid preview = %d: %s", rec.Code, rec.Body.String())
	}

	// Revision conflict, update history and archived immutability.
	staleRev := 1
	var updated endpointGroupSummary
	if rec := groupAPI(t, h, "PUT", "/api/groups/"+staticGroup.ID, map[string]any{
		"name": "Static Ready v2", "description": "Updated", "mode": "static",
		"member_ids": []string{fx.ids["ready"]}, "expected_revision": staleRev,
	}, admin, &updated); rec.Code != http.StatusOK {
		t.Fatalf("update group = %d: %s", rec.Code, rec.Body.String())
	}
	if updated.Revision != 2 || updated.Name != "Static Ready v2" {
		t.Fatalf("updated group = %+v", updated)
	}
	var conflict map[string]any
	if rec := groupAPI(t, h, "PUT", "/api/groups/"+staticGroup.ID, map[string]any{
		"name": "Another", "mode": "static", "expected_revision": staleRev,
	}, admin, &conflict); rec.Code != http.StatusConflict || conflict["code"] != "group_revision_conflict" {
		t.Fatalf("revision conflict = %d: %s", rec.Code, rec.Body.String())
	}
	var detail endpointGroupDetailResponse
	if rec := groupAPI(t, h, "GET", "/api/groups/"+staticGroup.ID, nil, admin, &detail); rec.Code != http.StatusOK || len(detail.Revisions) != 2 {
		t.Fatalf("group detail revisions = %d: %+v", rec.Code, detail.Revisions)
	}

	// Exclusive role scope: reads and preview for authenticated readers; all mutations admin-only.
	for _, tc := range []struct {
		method, path string
		body         any
		cookie       *http.Cookie
		want         int
	}{
		{"POST", "/api/groups", map[string]any{"name": "Op Group", "mode": "static"}, operator, http.StatusForbidden},
		{"PUT", "/api/groups/" + staticGroup.ID, map[string]any{"name": "Op Edit", "mode": "static"}, operator, http.StatusForbidden},
		{"POST", "/api/groups/" + staticGroup.ID + "/archive", nil, operator, http.StatusForbidden},
		{"POST", "/api/groups", map[string]any{"name": "Viewer Group", "mode": "static"}, viewer, http.StatusForbidden},
		{"GET", "/api/groups", nil, viewer, http.StatusOK},
		{"GET", "/api/groups/" + staticGroup.ID + "/members", nil, viewer, http.StatusOK},
	} {
		rec := groupAPI(t, h, tc.method, tc.path, tc.body, tc.cookie, nil)
		if rec.Code != tc.want {
			t.Fatalf("%s %s as role = %d want %d: %s", tc.method, tc.path, rec.Code, tc.want, rec.Body.String())
		}
	}
	if rec := groupAPI(t, h, "GET", "/api/groups", nil, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated group list = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := groupAPI(t, h, "POST", "/api/groups", map[string]any{"name": "No Auth", "mode": "static"}, nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated group create = %d: %s", rec.Code, rec.Body.String())
	}

	// Archive retains readable history and revisions but forbids new targeting.
	var archived endpointGroupSummary
	if rec := groupAPI(t, h, "POST", "/api/groups/"+groupB.ID+"/archive", map[string]any{"expected_revision": 1}, admin, &archived); rec.Code != http.StatusOK || !archived.Archived || archived.Revision != 2 || archived.ArchivedAt == nil {
		t.Fatalf("archive group = %d: %+v", rec.Code, archived)
	}
	var archivedDetail endpointGroupDetailResponse
	if rec := groupAPI(t, h, "GET", "/api/groups/"+groupB.ID, nil, admin, &archivedDetail); rec.Code != http.StatusOK || !archivedDetail.Archived || len(archivedDetail.Revisions) != 2 || !archivedDetail.Revisions[0].Archived {
		t.Fatalf("archived detail = %d: %+v", rec.Code, archivedDetail)
	}
	var archivedMembers endpointGroupMembersResponse
	if rec := groupAPI(t, h, "GET", "/api/groups/"+groupB.ID+"/members", nil, admin, &archivedMembers); rec.Code != http.StatusOK || archivedMembers.Total != 2 {
		t.Fatalf("archived members = %d: %+v", rec.Code, archivedMembers)
	}
	var listed endpointGroupListResponse
	groupAPI(t, h, "GET", "/api/groups", nil, admin, &listed)
	for _, g := range listed.Items {
		if g.ID == groupB.ID {
			t.Fatalf("archived group appeared in default list: %+v", g)
		}
	}
	var listedAll endpointGroupListResponse
	groupAPI(t, h, "GET", "/api/groups?include_archived=true", nil, admin, &listedAll)
	foundArchived := false
	for _, g := range listedAll.Items {
		if g.ID == groupB.ID {
			foundArchived = true
		}
	}
	if !foundArchived {
		t.Fatal("archived group missing from include_archived list")
	}
	if rec := groupAPI(t, h, "GET", "/api/endpoints?group="+groupB.ID, nil, admin, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "group_archived") {
		t.Fatalf("archived filter = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := groupAPI(t, h, "PUT", "/api/groups/"+groupB.ID, map[string]any{"name": "Cannot Edit", "mode": "static"}, admin, nil); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "group_archived") {
		t.Fatalf("archived update = %d: %s", rec.Code, rec.Body.String())
	}
}

func TestEndpointGroupsPreviewFreezeDriftArchiveAndScopedViews(t *testing.T) {
	srv, clk, admin := newDeploymentPreviewServer(t)
	ctx := context.Background()
	now := clk.Now()
	at := now.Add(-15 * time.Minute)
	cand := dashCandidate("groupkg", "2.0-1", "high", []string{"Security Updates"}, []string{"CVE-2026-2600"}, "Group package update")
	var hostIDs []string
	for _, host := range []string{"grp-host-1", "grp-host-2"} {
		id := deploymentEnroll(t, srv, host, "Ubuntu 24.04")
		hostIDs = append(hostIDs, id)
		deploymentCheckin(t, srv, id, "debian", "apt", true, true)
		deploymentApplySnapshot(t, srv, host, id, "GRP-REP-"+host, at, deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, cand))
	}
	cat, err := srv.updates.ListCatalog(ctx, updatesCatalogFilterQuery("groupkg"))
	if err != nil || len(cat.Items) != 1 {
		t.Fatalf("catalog lookup = %+v err=%v", cat.Items, err)
	}
	catalogID := cat.Items[0].ID

	dyn := groupCreate(t, srv.Handler(), admin, map[string]any{
		"name": "All Managed Debian", "mode": "dynamic",
		"filter": map[string]any{"os_family": []string{"debian"}, "managed": true, "has_updates": true},
	})
	if dyn.MemberCount != 2 {
		t.Fatalf("dynamic group members = %+v", dyn)
	}

	// Preview over a group freezes evaluated membership and revision.
	req := DeploymentPreviewRequest{
		UpdateIDs: []string{catalogID}, GroupIDs: []string{dyn.ID},
		WindowStart: now.Add(time.Minute).Format(time.RFC3339),
		WindowEnd:   now.Add(45 * time.Minute).Format(time.RFC3339),
	}
	httpResp, preview, raw := deploymentPostPreview(t, srv, admin, req)
	if httpResp.StatusCode != http.StatusCreated {
		t.Fatalf("group preview = %d: %s", httpResp.StatusCode, raw)
	}
	if preview.Manifest.Scope.EndpointMode != "groups" || len(preview.Manifest.Scope.GroupRefs) != 1 ||
		preview.Manifest.Scope.GroupRefs[0].ID != dyn.ID || preview.Manifest.Scope.GroupRefs[0].Revision != 1 ||
		preview.Manifest.Scope.GroupRefs[0].MemberCount != 2 || preview.Manifest.Summary.SelectedEndpoints != 2 ||
		preview.Manifest.Summary.EligibleTargets != 2 || len(preview.Manifest.Targets) != 2 {
		t.Fatalf("group preview manifest = %+v", preview.Manifest)
	}
	if deploymentDBCount(t, srv, "patch_operations") != 0 || deploymentDBCount(t, srv, "patch_campaigns") != 0 {
		t.Fatal("preview created execution rows")
	}

	// Editing the group after preview makes confirmation stale with group/selection diff.
	var updated endpointGroupSummary
	rec := groupAPI(t, srv.Handler(), "PUT", "/api/groups/"+dyn.ID, map[string]any{
		"name": dyn.Name, "mode": "dynamic",
		"filter": map[string]any{"os_family": []string{"debian"}, "managed": true, "has_updates": true, "q": "grp-host-1"},
	}, admin, &updated)
	if rec.Code != http.StatusOK || updated.Revision != 2 || updated.MemberCount != 1 {
		t.Fatalf("update group = %d: %s", rec.Code, rec.Body.String())
	}
	confirmResp, confirmRaw := deploymentConfirmRequest(t, srv, admin, preview.Manifest, nil)
	if confirmResp.StatusCode != http.StatusConflict || !strings.Contains(string(confirmRaw), "preview_stale") {
		t.Fatalf("stale group confirm = %d: %s", confirmResp.StatusCode, confirmRaw)
	}
	var conflict DeploymentConflictResponse
	if err := json.Unmarshal(confirmRaw, &conflict); err != nil {
		t.Fatal(err)
	}
	if conflict.Diff == nil || !conflict.Diff.GroupRefsChanged || !conflict.Diff.RequiresFreshPreview || len(conflict.Diff.SelectedEndpointsRemoved) != 1 {
		t.Fatalf("stale group diff = %+v", conflict.Diff)
	}
	if deploymentDBCount(t, srv, "patch_operations") != 0 {
		t.Fatal("stale confirmation created operations")
	}

	// Fresh dynamic group with two members + edit revision with same membership
	// still requires re-review; new member joining is never silently added.
	freshReq := DeploymentPreviewRequest{
		UpdateIDs: []string{catalogID}, GroupIDs: []string{dyn.ID},
		WindowStart: now.Add(time.Minute).Format(time.RFC3339),
		WindowEnd:   now.Add(45 * time.Minute).Format(time.RFC3339),
	}
	httpResp, freshPreview, raw := deploymentPostPreview(t, srv, admin, freshReq)
	if httpResp.StatusCode != http.StatusCreated || freshPreview.Manifest.Summary.SelectedEndpoints != 1 {
		t.Fatalf("fresh preview = %d: %s", httpResp.StatusCode, raw)
	}
	// Rename-only edit increments revision; same endpoint membership, still stale.
	rec = groupAPI(t, srv.Handler(), "PUT", "/api/groups/"+dyn.ID, map[string]any{
		"name": "All Managed Debian Renamed", "mode": "dynamic",
		"filter": map[string]any{"os_family": []string{"debian"}, "managed": true, "has_updates": true, "q": "grp-host-1"},
	}, admin, &updated)
	if rec.Code != http.StatusOK || updated.Revision != 3 || updated.MemberCount != 1 {
		t.Fatalf("rename group = %d: %s", rec.Code, rec.Body.String())
	}
	confirmResp, confirmRaw = deploymentConfirmRequest(t, srv, admin, freshPreview.Manifest, nil)
	if confirmResp.StatusCode != http.StatusConflict || !strings.Contains(string(confirmRaw), "preview_stale") {
		t.Fatalf("rename-only stale confirm = %d: %s", confirmResp.StatusCode, confirmRaw)
	}
	var renameConflict DeploymentConflictResponse
	_ = json.Unmarshal(confirmRaw, &renameConflict)
	if renameConflict.Diff == nil || !renameConflict.Diff.GroupRefsChanged {
		t.Fatalf("revision-only change did not mark group diff: %+v", renameConflict.Diff)
	}

	// Build another group selecting both original hosts, preview, then add a new
	// member that matches the dynamic criteria: old preview must stale.
	both := groupCreate(t, srv.Handler(), admin, map[string]any{
		"name": "Both Initial Hosts", "mode": "static", "member_ids": hostIDs,
	})
	req2 := DeploymentPreviewRequest{
		UpdateIDs: []string{catalogID}, GroupIDs: []string{both.ID},
		WindowStart: now.Add(time.Minute).Format(time.RFC3339),
		WindowEnd:   now.Add(45 * time.Minute).Format(time.RFC3339),
	}
	httpResp, preview2, raw := deploymentPostPreview(t, srv, admin, req2)
	if httpResp.StatusCode != http.StatusCreated || preview2.Manifest.Summary.SelectedEndpoints != 2 {
		t.Fatalf("both preview = %d: %s", httpResp.StatusCode, raw)
	}
	// Per-run manifest remains frozen: add a new host matching dynamic group before confirm.
	newID := deploymentEnroll(t, srv, "grp-host-3", "Ubuntu 24.04")
	deploymentCheckin(t, srv, newID, "debian", "apt", true, true)
	deploymentApplySnapshot(t, srv, "grp-host-3", newID, "GRP-REP-grp-host-3", at, deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, cand))
	// Static preview membership is frozen in the manifest; it does not expand
	// when a new endpoint appears elsewhere in the fleet.
	if preview2.Manifest.Summary.SelectedEndpoints != 2 || len(preview2.Manifest.Targets) != 2 {
		t.Fatalf("static preview expanded after new endpoint: %+v", preview2.Manifest.Summary)
	}
	// dyn q=grp-host-1 doesn't match host3; recreate a broad dynamic group for membership drift.
	broad := groupCreate(t, srv.Handler(), admin, map[string]any{
		"name": "Broad Dynamic", "mode": "dynamic",
		"filter": map[string]any{"os_family": []string{"debian"}, "managed": true, "has_updates": true},
	})
	if broad.MemberCount != 3 {
		t.Fatalf("broad dynamic members = %+v", broad)
	}
	widePreviewReq := DeploymentPreviewRequest{
		UpdateIDs: []string{catalogID}, GroupIDs: []string{"all"},
		WindowStart: now.Add(time.Minute).Format(time.RFC3339),
		WindowEnd:   now.Add(45 * time.Minute).Format(time.RFC3339),
	}
	// Multi-group union deduplicates overlapping members; exclude_group_ids removes.
	httpResp, unionPreview, raw := deploymentPostPreview(t, srv, admin, DeploymentPreviewRequest{
		UpdateIDs: []string{catalogID}, GroupIDs: []string{both.ID, broad.ID},
		WindowStart: now.Add(time.Minute).Format(time.RFC3339),
		WindowEnd:   now.Add(45 * time.Minute).Format(time.RFC3339),
	})
	if httpResp.StatusCode != http.StatusCreated || unionPreview.Manifest.Summary.SelectedEndpoints != 3 ||
		len(unionPreview.Manifest.Scope.GroupRefs) != 2 || len(unionPreview.Manifest.Targets) != 3 {
		t.Fatalf("union preview = %d: %s", httpResp.StatusCode, raw)
	}
	excludeOnly := groupCreate(t, srv.Handler(), admin, map[string]any{
		"name": "Only Host 3", "mode": "static", "member_ids": []string{newID},
	})
	httpResp, exclPreview, raw := deploymentPostPreview(t, srv, admin, DeploymentPreviewRequest{
		UpdateIDs: []string{catalogID}, GroupIDs: []string{both.ID, broad.ID},
		ExcludeGroupIDs: []string{excludeOnly.ID},
		WindowStart:     now.Add(time.Minute).Format(time.RFC3339),
		WindowEnd:       now.Add(45 * time.Minute).Format(time.RFC3339),
	})
	if httpResp.StatusCode != http.StatusCreated || exclPreview.Manifest.Summary.SelectedEndpoints != 2 ||
		len(exclPreview.Manifest.Scope.ExcludeGroupRefs) != 1 || len(exclPreview.Manifest.Targets) != 2 {
		t.Fatalf("exclude group preview = %d: %s", httpResp.StatusCode, raw)
	}
	// Dynamic group revision change after preview with new endpoint in scope -> stale.
	httpResp, widePreview, raw := deploymentPostPreview(t, srv, admin, widePreviewReq)
	if httpResp.StatusCode != http.StatusCreated || widePreview.Manifest.Summary.SelectedEndpoints != 3 {
		t.Fatalf("all preview = %d: %s", httpResp.StatusCode, raw)
	}
	host4 := deploymentEnroll(t, srv, "grp-host-4", "Ubuntu 24.04")
	deploymentCheckin(t, srv, host4, "debian", "apt", true, true)
	deploymentApplySnapshot(t, srv, "grp-host-4", host4, "GRP-REP-grp-host-4", at, deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, cand))
	confirmResp, confirmRaw = deploymentConfirmRequest(t, srv, admin, widePreview.Manifest, nil)
	if confirmResp.StatusCode != http.StatusConflict || !strings.Contains(string(confirmRaw), "preview_stale") {
		t.Fatalf("new-member stale confirm = %d: %s", confirmResp.StatusCode, confirmRaw)
	}
	// New dynamic preview sees 4 members; confirm it, then archive the broad group.
	httpResp, freshWide, raw := deploymentPostPreview(t, srv, admin, DeploymentPreviewRequest{
		UpdateIDs: []string{catalogID}, GroupIDs: []string{broad.ID},
		WindowStart: now.Add(time.Minute).Format(time.RFC3339),
		WindowEnd:   now.Add(45 * time.Minute).Format(time.RFC3339),
	})
	if httpResp.StatusCode != http.StatusCreated || freshWide.Manifest.Summary.SelectedEndpoints != 4 {
		t.Fatalf("fresh broad preview = %d: %s", httpResp.StatusCode, raw)
	}
	confirmResp, confirmRaw = deploymentConfirmRequest(t, srv, admin, freshWide.Manifest, nil)
	if confirmResp.StatusCode != http.StatusCreated {
		t.Fatalf("broad confirm = %d: %s", confirmResp.StatusCode, confirmRaw)
	}
	var broadConfirm DeploymentConfirmResponse
	_ = json.Unmarshal(confirmRaw, &broadConfirm)
	if len(broadConfirm.OperationIDs) != 4 {
		t.Fatalf("broad confirm ops = %+v", broadConfirm)
	}
	var archivedBroad endpointGroupSummary
	rec = groupAPI(t, srv.Handler(), "POST", "/api/groups/"+broad.ID+"/archive", nil, admin, &archivedBroad)
	if rec.Code != http.StatusOK || !archivedBroad.Archived {
		t.Fatalf("archive broad = %d: %s", rec.Code, rec.Body.String())
	}
	// Frozen campaign/operations stay intact and readable after group archive;
	// adding another endpoint does not expand the running deployment.
	host5 := deploymentEnroll(t, srv, "grp-host-5", "Ubuntu 24.04")
	deploymentCheckin(t, srv, host5, "debian", "apt", true, true)
	deploymentApplySnapshot(t, srv, "grp-host-5", host5, "GRP-REP-grp-host-5", at, deploymentAptSnapshot(at, model.UpdateSourceFreshComplete, cand))
	var campaignResp struct {
		Campaign struct {
			ID              string `json:"id"`
			TotalOperations int    `json:"total_operations"`
		} `json:"campaign"`
	}
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/campaigns/"+broadConfirm.CampaignID, "", admin, &campaignResp)
	if rec.Code != http.StatusOK || campaignResp.Campaign.TotalOperations != 4 {
		t.Fatalf("campaign after archive = %d: %s", rec.Code, rec.Body.String())
	}
	var opsPage patchopsOperationPageForTests
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/operations?campaign_id="+broadConfirm.CampaignID+"&limit=100", "", admin, &opsPage)
	if rec.Code != http.StatusOK || opsPage.Total != 4 {
		t.Fatalf("operations after archive = %d: %s", rec.Code, rec.Body.String())
	}
	// Archived group remains readable with history on the detail endpoint.
	var archivedDetail endpointGroupDetailResponse
	rec = groupAPI(t, srv.Handler(), "GET", "/api/groups/"+broad.ID, nil, admin, &archivedDetail)
	if rec.Code != http.StatusOK || !archivedDetail.Archived || len(archivedDetail.Revisions) < 2 || archivedDetail.Revisions[0].Archived != true {
		t.Fatalf("archived broad detail = %d: %+v", rec.Code, archivedDetail)
	}
	if archivedDetail.MemberCount != 4 {
		t.Fatalf("archived broad frozen member count = %d want 4", archivedDetail.MemberCount)
	}
	var archivedBroadMembers endpointGroupMembersResponse
	rec = groupAPI(t, srv.Handler(), "GET", "/api/groups/"+broad.ID+"/members?page_size=200", nil, admin, &archivedBroadMembers)
	if rec.Code != http.StatusOK || archivedBroadMembers.Total != 4 {
		t.Fatalf("archived broad members = %d total=%d", rec.Code, archivedBroadMembers.Total)
	}
	for _, m := range archivedBroadMembers.Members {
		if m.ID == host5 {
			t.Fatalf("archived group silently gained endpoint %s after archive", host5)
		}
	}
	// Preview targeting an archived group fails closed.
	httpResp, _, raw = deploymentPostPreview(t, srv, admin, DeploymentPreviewRequest{
		UpdateIDs: []string{catalogID}, GroupIDs: []string{broad.ID},
		WindowStart: now.Add(time.Minute).Format(time.RFC3339),
		WindowEnd:   now.Add(45 * time.Minute).Format(time.RFC3339),
	})
	if httpResp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "group_archived") {
		t.Fatalf("archived preview target = %d: %s", httpResp.StatusCode, raw)
	}
	// Preview validation errors.
	for _, tc := range []struct {
		req  DeploymentPreviewRequest
		want string
	}{
		{DeploymentPreviewRequest{UpdateIDs: []string{catalogID}}, "endpoint_selection_required"},
		{DeploymentPreviewRequest{UpdateIDs: []string{catalogID}, GroupIDs: []string{both.ID}, EndpointIDs: hostIDs}, "invalid_selection"},
		{DeploymentPreviewRequest{UpdateIDs: []string{catalogID}, GroupIDs: []string{"GRP-NOPE"}}, "unknown_group_id"},
	} {
		rec := groupAPI(t, srv.Handler(), "POST", "/api/patch/deployments/preview", tc.req, admin, nil)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("invalid preview %+v = %d: %s", tc.req, rec.Code, rec.Body.String())
		}
	}

	// Dashboard scope: exact group endpoint total, trend namespace, unknown/archived fail.
	var dashResp patchDashboardResponse
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/dashboard?group="+dyn.ID, "", admin, &dashResp)
	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard group = %d: %s", rec.Code, rec.Body.String())
	}
	if dashResp.Scope.Type != "group" || dashResp.Scope.GroupID != dyn.ID || dashResp.Scope.Label != updated.Name ||
		!dashResp.Scope.GroupFilterSupported || dashResp.Compliance.TotalEndpoints != 1 {
		t.Fatalf("dashboard group scope = %+v compliance=%+v", dashResp.Scope, dashResp.Compliance)
	}
	var dashEmpty patchDashboardResponse
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/dashboard?group="+excludeOnly.ID+"&page_size=10", "", admin, nil)
	_ = rec
	// excludeOnly (host3) has one member; use a truly empty static group.
	emptyGroup := groupCreate(t, srv.Handler(), admin, map[string]any{"name": "Empty Dashboard", "mode": "static"})
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/dashboard?group="+emptyGroup.ID, "", admin, &dashEmpty)
	if rec.Code != http.StatusOK || dashEmpty.Scope.GroupID != emptyGroup.ID || dashEmpty.Compliance.TotalEndpoints != 0 {
		t.Fatalf("empty dashboard group = %d: %+v", rec.Code, dashEmpty)
	}
	for _, gid := range []string{"GRP-NOPE", broad.ID} {
		rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/dashboard?group="+gid, "", admin, nil)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("dashboard group %s = %d: %s", gid, rec.Code, rec.Body.String())
		}
	}
	if rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/dashboard?group=all", "", admin, &dashResp); rec.Code != http.StatusOK || dashResp.Scope.Type != "all" {
		t.Fatalf("dashboard all = %d: %+v", rec.Code, dashResp.Scope)
	}

	// Updates workspace group filter limits items and endpoint counts to current members.
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/updates?group="+broad.ID, "", admin, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "group_archived") {
		t.Fatalf("archived updates group filter = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/updates?group="+emptyGroup.ID, "", admin, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"total":0`) || !strings.Contains(rec.Body.String(), `"member_count":0`) {
		t.Fatalf("empty updates group filter = %d: %s", rec.Code, rec.Body.String())
	}
	// On the live group (before archive we'd have 4), use excludeOnly group (host3) for exact live filter.
	var updatesWire map[string]any
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/updates?group="+excludeOnly.ID, "", admin, &updatesWire)
	if rec.Code != http.StatusOK {
		t.Fatalf("updates group filter = %d: %s", rec.Code, rec.Body.String())
	}
	if got := int(updatesWire["total"].(float64)); got != 1 {
		t.Fatalf("updates group total = %d: %s", got, rec.Body.String())
	}
	// create a live group of the two initial hosts for exact 2-endpoint update count
	liveGroup := groupCreate(t, srv.Handler(), admin, map[string]any{"name": "Live Two", "mode": "static", "member_ids": hostIDs})
	updatesWire = nil
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/updates?group="+liveGroup.ID, "", admin, &updatesWire)
	if rec.Code != http.StatusOK {
		t.Fatalf("live updates group filter = %d: %s", rec.Code, rec.Body.String())
	}
	if got := int(updatesWire["total"].(float64)); got != 1 {
		t.Fatalf("live updates group total = %d", got)
	}
	for _, rawItem := range updatesWire["items"].([]any) {
		item := rawItem.(map[string]any)
		if len(item["observations"].([]any)) != 2 {
			t.Fatalf("group-filtered update observations = %d want 2", len(item["observations"].([]any)))
		}
	}
	// Deployment tracking: campaign filter includes campaigns with group members; operations filter exact.
	var campPage struct {
		Items []map[string]any `json:"items"`
		Total int              `json:"total"`
	}
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/campaigns?group="+liveGroup.ID, "", admin, &campPage)
	if rec.Code != http.StatusOK || campPage.Total < 1 {
		t.Fatalf("campaigns by group = %d: %s", rec.Code, rec.Body.String())
	}
	var emptyCampPage struct {
		Total int `json:"total"`
	}
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/campaigns?group="+emptyGroup.ID, "", admin, &emptyCampPage)
	if rec.Code != http.StatusOK || emptyCampPage.Total != 0 {
		t.Fatalf("campaigns empty group = %d: %s", rec.Code, rec.Body.String())
	}
	var opsForGroup patchopsOperationPageForTests
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/operations?group="+liveGroup.ID+"&limit=100", "", admin, &opsForGroup)
	if rec.Code != http.StatusOK || opsForGroup.Total != 2 {
		t.Fatalf("operations by group = %d: %s", rec.Code, rec.Body.String())
	}
	rec = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/campaigns?group=GRP-NOPE", "", admin, nil)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown_group_id") {
		t.Fatalf("campaigns unknown group = %d: %s", rec.Code, rec.Body.String())
	}
}

// The endpoint group tests only need the operation list page shape for a few
// assertions; this local alias keeps the dependency obvious.
type patchopsOperationPageForTests struct {
	Items []json.RawMessage `json:"items"`
	Total int               `json:"total"`
}

func updatesCatalogFilterQuery(q string) updates.CatalogFilter {
	return updates.CatalogFilter{Query: q}
}
