package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchops"
)

type paginationOperationResponse struct {
	Items       []attemptTestOperation `json:"items"`
	Total       int                    `json:"total"`
	StateCounts map[string]int         `json:"state_counts"`
	Active      int                    `json:"active"`
	Endpoints   int                    `json:"endpoints"`
	NextCursor  string                 `json:"next_cursor"`
	Limit       int                    `json:"limit"`
}

type paginationCampaignItem struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"`
}

type paginationCampaignResponse struct {
	Items       []paginationCampaignItem `json:"items"`
	Total       int                      `json:"total"`
	StateCounts map[string]int           `json:"state_counts"`
	NextCursor  string                   `json:"next_cursor"`
	Limit       int                      `json:"limit"`
}

func TestPatchOperationsPaginationFiltersAndExport(t *testing.T) {
	srv := managedPatchServer(t, true)
	ctx := context.Background()
	cur := time.Date(2026, 12, 25, 9, 0, 0, 0, time.UTC)
	srv.patchops.SetClock(func() time.Time { return cur })

	const totalA = 205
	const totalB = 95
	var allIDs []string
	byAsset := map[string][]string{}
	var canceled []string
	for i := 0; i < totalA+totalB; i++ {
		// Leave a batch of equal timestamps to exercise the id tie-breaker.
		if i < totalA+totalB-8 {
			cur = cur.Add(time.Second)
		}
		asset, agent := "bulk-a", "agent-a"
		n := i
		if i >= totalA {
			asset, agent = "bulk-b", "agent-b"
			n = i - totalA
		}
		op, err := srv.patchops.RequestOperation(ctx, patchops.OperationRequest{
			ActionID:      fmt.Sprintf("ACT-%s-%03d", asset, n),
			ActionLabel:   fmt.Sprintf("Install pkg-%03d on %s", n, asset),
			Asset:         asset,
			AgentID:       agent,
			Platform:      "linux",
			Kind:          "package",
			Manager:       "apt",
			PackageName:   fmt.Sprintf("pkg-%03d", n),
			TargetVersion: "2.0",
			RequestedBy:   "tester",
		})
		if err != nil {
			t.Fatal(err)
		}
		allIDs = append(allIDs, op.ID)
		byAsset[asset] = append(byAsset[asset], op.ID)
		if i < 4 {
			if _, err := srv.patchops.CancelOperation(ctx, op.ID, "tester"); err != nil {
				t.Fatal(err)
			}
			canceled = append(canceled, op.ID)
		}
	}

	getOps := func(query url.Values) paginationOperationResponse {
		t.Helper()
		rec := request(t, srv.Handler(), "GET", "/api/patch/operations?"+query.Encode(), "", dash())
		if rec.Code != http.StatusOK {
			t.Fatalf("GET operations = %d: %s", rec.Code, rec.Body.String())
		}
		var out paginationOperationResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	t.Run("default page caps rows but reports complete totals and next cursor", func(t *testing.T) {
		page := getOps(url.Values{})
		if page.Total != totalA+totalB || page.Limit != 200 {
			t.Fatalf("total=%d limit=%d, want %d/200", page.Total, page.Limit, totalA+totalB)
		}
		if len(page.Items) != 200 || page.NextCursor == "" {
			t.Fatalf("default page rows=%d next=%q", len(page.Items), page.NextCursor)
		}
		if page.StateCounts["awaiting_approval"] != totalA+totalB-4 || page.StateCounts["canceled"] != 4 {
			t.Fatalf("state counts = %v", page.StateCounts)
		}
		if page.Active != totalA+totalB-4 {
			t.Fatalf("active = %d, want %d (terminal canceled excluded)", page.Active, totalA+totalB-4)
		}
		if page.Endpoints != 2 {
			t.Fatalf("endpoints = %d, want 2", page.Endpoints)
		}
	})

	t.Run("cursor traversal is complete stable and duplicate free", func(t *testing.T) {
		seen := map[string]bool{}
		var order []attemptTestOperation
		cursor := ""
		pages := 0
		for {
			q := url.Values{"limit": {"50"}}
			if cursor != "" {
				q.Set("cursor", cursor)
			}
			page := getOps(q)
			pages++
			if page.Total != totalA+totalB {
				t.Fatalf("page %d total = %d", pages, page.Total)
			}
			for _, op := range page.Items {
				if seen[op.ID] {
					t.Fatalf("duplicate operation %s across pages", op.ID)
				}
				seen[op.ID] = true
				order = append(order, op)
			}
			if page.NextCursor == "" {
				break
			}
			cursor = page.NextCursor
			if pages > 10 {
				t.Fatal("pagination did not converge")
			}
		}
		if pages != 6 || len(seen) != totalA+totalB {
			t.Fatalf("pages=%d unique=%d, want 6/%d", pages, len(seen), totalA+totalB)
		}
		for i := 0; i < len(order); i++ {
			if !seen[allIDs[i]] {
				t.Fatalf("missing operation %s", allIDs[i])
			}
			if i == 0 {
				continue
			}
			prev, curOp := order[i-1], order[i]
			if prev.CreatedAt < curOp.CreatedAt || (prev.CreatedAt == curOp.CreatedAt && prev.ID < curOp.ID) {
				t.Fatalf("keyset order violated between %s (%s) and %s (%s)", prev.ID, prev.CreatedAt, curOp.ID, curOp.CreatedAt)
			}
		}
		// Newest timestamp group is first; oldest operation is last.
		if order[0].CreatedAt < order[1].CreatedAt || order[len(order)-1].ID != allIDs[0] {
			t.Fatalf("ordering endpoints = %s (%s) .. %s", order[0].ID, order[0].CreatedAt, order[len(order)-1].ID)
		}
	})

	t.Run("status asset endpoint query filters and counts are consistent", func(t *testing.T) {
		page := getOps(url.Values{"status": {"canceled"}, "limit": {"2"}})
		if page.Total != 4 || len(page.Items) != 2 || page.NextCursor == "" {
			t.Fatalf("canceled page: total=%d rows=%d next=%q", page.Total, len(page.Items), page.NextCursor)
		}
		if len(page.StateCounts) != 1 || page.StateCounts["canceled"] != 4 || page.Active != 0 {
			t.Fatalf("canceled counts = %v active=%d", page.StateCounts, page.Active)
		}
		second := getOps(url.Values{"status": {"canceled"}, "limit": {"2"}, "cursor": {page.NextCursor}})
		if second.Total != 4 || len(second.Items) != 2 || second.NextCursor != "" {
			t.Fatalf("canceled second page: %+v", second)
		}

		byAssetPage := getOps(url.Values{"asset": {"bulk-b"}, "status": {"awaiting_approval"}})
		if byAssetPage.Total != totalB || len(byAssetPage.Items) != totalB || byAssetPage.Endpoints != 1 {
			t.Fatalf("asset filter: total=%d rows=%d endpoints=%d", byAssetPage.Total, len(byAssetPage.Items), byAssetPage.Endpoints)
		}
		for _, op := range byAssetPage.Items {
			if op.State != "awaiting_approval" {
				t.Fatalf("status filter leaked %s", op.State)
			}
		}

		activePage := getOps(url.Values{"status": {"active"}})
		if activePage.Total != totalA+totalB-4 || activePage.Active != activePage.Total || activePage.StateCounts["canceled"] != 0 {
			t.Fatalf("active filter total=%d active=%d counts=%v", activePage.Total, activePage.Active, activePage.StateCounts)
		}
		for _, op := range activePage.Items {
			if op.State == "canceled" {
				t.Fatal("active filter included canceled operation")
			}
		}

		agentPage := getOps(url.Values{"agent_id": {"agent-a"}})
		if agentPage.Total != totalA || agentPage.Endpoints != 1 {
			t.Fatalf("agent filter: total=%d endpoints=%d", agentPage.Total, agentPage.Endpoints)
		}
		// Endpoint filter alias must return identical results.
		aliasPage := getOps(url.Values{"endpoint": {"agent-a"}})
		if aliasPage.Total != agentPage.Total {
			t.Fatalf("endpoint alias total=%d want %d", aliasPage.Total, agentPage.Total)
		}

		wantID := byAsset["bulk-b"][5]
		queryPage := getOps(url.Values{"q": {"pkg-005 bulk-b"}})
		if queryPage.Total == 0 {
			t.Fatal("query token search returned no rows")
		}
		found := false
		for _, op := range queryPage.Items {
			if op.ID == wantID {
				found = true
			}
		}
		if !found {
			t.Fatalf("query did not include %s: %+v", wantID, queryPage.Items)
		}
		idPage := getOps(url.Values{"q": {wantID}})
		if idPage.Total != 1 || len(idPage.Items) != 1 || idPage.Items[0].ID != wantID {
			t.Fatalf("id query = %+v", idPage)
		}

		empty := getOps(url.Values{"q": {"does-not-exist-anywhere"}})
		if empty.Total != 0 || len(empty.Items) != 0 || len(empty.StateCounts) != 0 || empty.Active != 0 || empty.Endpoints != 0 || empty.NextCursor != "" {
			t.Fatalf("empty filter = %+v", empty)
		}
	})

	t.Run("invalid pagination inputs are rejected", func(t *testing.T) {
		for _, query := range []string{"limit=0", "limit=-1", "limit=501", "limit=abc", "cursor=not-a-cursor"} {
			rec := request(t, srv.Handler(), "GET", "/api/patch/operations?"+query, "", dash())
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s = %d: %s", query, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("export returns all filtered rows across pages with consistent schema", func(t *testing.T) {
		rec := request(t, srv.Handler(), "GET", "/api/patch/operations/export?status=awaiting_approval&asset=bulk-b&limit=1&format=csv", "", dash())
		if rec.Code != http.StatusOK {
			t.Fatalf("export csv = %d: %s", rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
			t.Fatalf("content type = %q", ct)
		}
		if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
			t.Fatalf("content disposition = %q", cd)
		}
		rows, err := csv.NewReader(strings.NewReader(rec.Body.String())).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != totalB+1 {
			t.Fatalf("csv rows = %d, want %d (header + all filtered rows, not page limit)", len(rows), totalB+1)
		}
		for _, row := range rows[1:] {
			if row[0] == "" || row[25] == "" {
				t.Fatalf("csv row missing id/requested_at: %v", row)
			}
		}

		jsonRec := request(t, srv.Handler(), "GET", "/api/patch/operations/export?status=canceled&format=json&limit=1", "", dash())
		if jsonRec.Code != http.StatusOK {
			t.Fatalf("export json = %d: %s", jsonRec.Code, jsonRec.Body.String())
		}
		var payload struct {
			Items []attemptTestOperation `json:"items"`
			Total int                    `json:"total"`
		}
		if err := json.Unmarshal(jsonRec.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		if payload.Total != 4 || len(payload.Items) != 4 {
			t.Fatalf("json export total=%d rows=%d", payload.Total, len(payload.Items))
		}

		bad := request(t, srv.Handler(), "GET", "/api/patch/operations/export?format=xml", "", dash())
		if bad.Code != http.StatusBadRequest {
			t.Fatalf("bad export format = %d", bad.Code)
		}
		unauth := request(t, srv.Handler(), "GET", "/api/patch/operations/export", "", nil)
		if unauth.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated export = %d", unauth.Code)
		}
	})
}

func TestPatchCampaignsPaginationAndFiltering(t *testing.T) {
	srv := managedPatchServer(t, true)
	base := time.Date(2026, 12, 25, 11, 0, 0, 0, time.UTC)
	_, actions := canarySetup(t, srv, map[string][]string{
		"camp-host-0": {"openssl"}, "camp-host-1": {"openssl"}, "camp-host-2": {"openssl"},
	}, base)
	cur := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	srv.patchops.SetClock(func() time.Time { return cur })

	var names []string
	var states []string
	for i := 0; i < 3; i++ {
		cur = cur.Add(time.Second)
		asset := fmt.Sprintf("camp-host-%d", i)
		op := attemptRequestOperation(t, srv, actions[asset+"/openssl"])
		cur = cur.Add(time.Second)
		rec := request(t, srv.Handler(), "POST", "/api/patch/campaigns", fmt.Sprintf(`{
			"name":%q,"operation_ids":[%q],
			"window_start":%q,"window_end":%q,
			"max_concurrency":1,"canary_count":1,"reboot_policy":"manual","stop_on_failure":true
		}`, []string{"zulu-one-alpha", "zulu-two-beta", "zulu-three-gamma"}[i], op.ID, cur.Add(-time.Minute).Format(time.RFC3339), cur.Add(time.Hour).Format(time.RFC3339)), dash())
		if rec.Code != http.StatusCreated {
			t.Fatalf("create campaign %d = %d: %s", i, rec.Code, rec.Body.String())
		}
		var created struct {
			Campaign paginationCampaignItem `json:"campaign"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
			t.Fatal(err)
		}
		names = append(names, created.Campaign.Name)
		states = append(states, created.Campaign.State)
	}

	getCampaigns := func(query url.Values) paginationCampaignResponse {
		t.Helper()
		rec := request(t, srv.Handler(), "GET", "/api/patch/campaigns?"+query.Encode(), "", dash())
		if rec.Code != http.StatusOK {
			t.Fatalf("GET campaigns = %d: %s", rec.Code, rec.Body.String())
		}
		var out paginationCampaignResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	first := getCampaigns(url.Values{"limit": {"1"}, "state": {states[0]}})
	if first.Total != 3 || len(first.Items) != 1 || first.NextCursor == "" || first.StateCounts[states[0]] != 3 {
		t.Fatalf("first campaign page = %+v", first)
	}
	seen := map[string]bool{first.Items[0].Name: true}
	next := getCampaigns(url.Values{"limit": {"1"}, "cursor": {first.NextCursor}})
	if next.Total != 3 || len(next.Items) != 1 {
		t.Fatalf("second campaign page = %+v", next)
	}
	seen[next.Items[0].Name] = true
	third := getCampaigns(url.Values{"limit": {"1"}, "cursor": {next.NextCursor}})
	if third.Total != 3 || len(third.Items) != 1 || third.NextCursor != "" {
		t.Fatalf("third campaign page = %+v", third)
	}
	seen[third.Items[0].Name] = true
	if len(seen) != 3 || !seen[names[2]] {
		t.Fatalf("campaign pagination names = %v want %v", seen, names)
	}
	if first.Items[0].Name != names[2] {
		t.Fatalf("newest campaign = %s, want %s", first.Items[0].Name, names[2])
	}

	filtered := getCampaigns(url.Values{"q": {"zulu-two-beta"}})
	if filtered.Total != 1 || len(filtered.Items) != 1 || filtered.Items[0].Name != "zulu-two-beta" {
		t.Fatalf("campaign query = %+v", filtered)
	}
	empty := getCampaigns(url.Values{"state": {"completed"}})
	if empty.Total != 0 || len(empty.Items) != 0 || len(empty.StateCounts) != 0 {
		t.Fatalf("campaign empty state = %+v", empty)
	}
	bad := request(t, srv.Handler(), "GET", "/api/patch/campaigns?limit=999", "", dash())
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("bad campaign limit = %d", bad.Code)
	}
}
