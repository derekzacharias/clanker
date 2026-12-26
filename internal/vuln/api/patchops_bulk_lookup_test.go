package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/fleet"
	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchplan"
)

func newBulkCampaignServer(tb testing.TB) *Server {
	tb.Helper()
	srv, err := New(Options{
		DisableBackgroundJobs:       true,
		CachePath:                   filepath.Join(tb.TempDir(), "bulk.db"),
		ToolVersion:                 "bulk-test",
		Token:                       "dash-token",
		EnableManagedPatchExecution: true,
		PatchMaxConcurrency:         4,
	})
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { srv.Close() })
	return srv
}

func bulkFindingKey(host, product, vuln string) string {
	sum := sha256.Sum256([]byte(host + "|" + product + "|" + vuln))
	return hex.EncodeToString(sum[:8])
}

func postFromActions(t *testing.T, srv *Server, body map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	return request(t, srv.Handler(), "POST", "/api/patch/campaigns/from-actions", string(raw), dash())
}

func TestReviewBulkFleetLookup300OneListAndMixedEligibility(t *testing.T) {
	srv := newBulkCampaignServer(t)
	now := srv.opts.Now().UTC()
	nowS := now.Format(time.RFC3339)
	capabilityJSON, _ := json.Marshal(managedTestCapability("debian", "apt"))
	for i := 0; i < 300; i++ {
		host := fmt.Sprintf("mix-%05d", i)
		agentID := fmt.Sprintf("AGT-MIX-%05d", i)
		managed, revoked, lastSeen := 1, 0, now.Add(-time.Second)
		if i < 10 {
			// Offline but still opted-in/eligible for scheduling.
			lastSeen = now.Add(-48 * time.Hour)
		} else if i < 20 {
			managed = 0
		} else if i < 30 {
			revoked = 1
		}
		if i < 30 || i >= 40 {
			if _, err := srv.store.DB().Exec(`INSERT INTO agents
				(id, host, os, version, token_hash, state, phase, percent, message, findings,
				 last_report_id, enrolled_at, last_seen, revoked, managed_patching, hostname_mismatch, patch_capability_json)
				VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				agentID, host, "Ubuntu 24.04", "0.5.1", "mix-token-"+host, "idle", "watching", 100, "",
				0, "", nowS, lastSeen.Format(time.RFC3339), revoked, managed, "", string(capabilityJSON)); err != nil {
				t.Fatal(err)
			}
		}
		product := "openssl"
		key := patchplan.ActionKey(host, "os_package", product, "Ubuntu:24.04", true, "confirmed_applicability")
		actionID := patchplan.ActionID(key)
		vuln := fmt.Sprintf("CVE-2026-MIX-%05d", i)
		findingKey := bulkFindingKey(host, product, vuln)
		if _, err := srv.store.DB().Exec(`INSERT INTO remediation_items
			(id, asset, finding_key, vulnerability_id, product, installed_version, ecosystem, severity,
			 category, evidence_scope, applicability, confidence, required_build, package_ref, source,
			 kev, supersedes_json, evidence_json, team, owner, state, priority, due_at, fixed_version,
			 remediation, evidence, report_id, verified_report_id, accept_reason, accepted_by,
			 accept_expires_at, notes, first_seen, last_seen, updated_at, action_key, action_id,
			 applied_at, applied_by, applied_note, verification_action_id)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			"REM-"+findingKey+"-"+strconv.Itoa(i), host, findingKey, vuln, product, "1.0.0",
			"Ubuntu:24.04", "high", "os_package", "packages", "confirmed_applicability", "high",
			"", product, "Ubuntu", 0, "[]", "[]", "Infrastructure", "", "assigned", "P2", "",
			"2.0.0", "Upgrade "+product+" to 2.0.0", "high · fixed in 2.0.0", "SCAN-MIX", "", "",
			"", nil, "", nowS, nowS, nowS, key, actionID, nil, "", "", ""); err != nil {
			t.Fatal(err)
		}
	}

	// The request-scoped index must resolve every asset identically to the
	// historical first-active-agent scan (missing, offline, opted-out, revoked).
	full, err := srv.fleet.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	legacy := func(asset string) (fleet.Agent, bool) {
		for _, a := range full {
			if !a.Revoked && strings.EqualFold(a.Host, strings.TrimSpace(asset)) {
				return a, true
			}
		}
		return fleet.Agent{}, false
	}
	idx := srv.newFleetAgentIndex(context.Background())
	for i := 0; i < 300; i++ {
		host := fmt.Sprintf("mix-%05d", i)
		got, gotOK := idx.agentForAsset(host)
		want, wantOK := legacy(host)
		if gotOK != wantOK || (gotOK && got.ID != want.ID) {
			t.Fatalf("index resolve %s = (%+v,%v), legacy=(%+v,%v)", host, got.ID, gotOK, want.ID, wantOK)
		}
	}

	before := srv.fleet.ListCalls()
	start := now.Add(-time.Minute).Format(time.RFC3339)
	end := now.Add(time.Hour).Format(time.RFC3339)
	rec := postFromActions(t, srv, map[string]any{
		"scope": map[string]any{"readiness": "ready"}, "name": "bulk mixed",
		"window_start": start, "window_end": end, "max_concurrency": 4, "canary_count": 1,
		"reboot_policy": "manual", "stop_on_failure": true,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("scope campaign = %d: %s", rec.Code, rec.Body.String())
	}
	if calls := srv.fleet.ListCalls() - before; calls != 1 {
		t.Fatalf("fleet List calls during 300-action campaign = %d, want 1", calls)
	}
	var created struct {
		Created int            `json:"created"`
		Skipped map[string]int `json:"skipped"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.Created != 270 || created.Skipped["endpoint_not_opted_in"] != 10 || created.Skipped["agent_required"] != 20 {
		t.Fatalf("mixed campaign created=%d skipped=%v, want created=270 endpoint_not_opted_in=10 agent_required=20", created.Created, created.Skipped)
	}
}

func TestReviewBulkExplicitCampaign300CompleteAndNoDuplicateTasks(t *testing.T) {
	srv := newBulkCampaignServer(t)
	fx := seedBulkCampaignFixture(t, srv, 150, 2)
	if len(fx.ActionIDs) != 300 || len(fx.Hosts) != 150 {
		t.Fatalf("fixture actions=%d hosts=%d", len(fx.ActionIDs), len(fx.Hosts))
	}
	before := srv.fleet.ListCalls()
	start := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339)
	end := time.Now().UTC().Add(time.Hour).Format(time.RFC3339)
	rec := postFromActions(t, srv, map[string]any{
		"action_ids": fx.ActionIDs, "name": "explicit 300 actions",
		"window_start": start, "window_end": end, "max_concurrency": 4, "canary_count": 1,
		"reboot_policy": "manual", "stop_on_failure": true,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("campaign = %d: %s", rec.Code, rec.Body.String())
	}
	if calls := srv.fleet.ListCalls() - before; calls != 1 {
		t.Fatalf("fleet List calls for 300 selected actions = %d, want 1", calls)
	}
	var out struct {
		Created  int `json:"created"`
		Campaign struct {
			ID             string `json:"id"`
			TotalEndpoints int    `json:"total_endpoints"`
			CanaryCount    int    `json:"canary_count"`
			Items          []struct {
				OperationID string `json:"operation_id"`
				Batch       int    `json:"batch"`
			} `json:"items"`
		} `json:"campaign"`
		Skipped map[string]int `json:"skipped"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Created != 300 || len(out.Campaign.Items) != 300 || len(out.Skipped) != 0 {
		t.Fatalf("created=%d items=%d skipped=%v", out.Created, len(out.Campaign.Items), out.Skipped)
	}
	if out.Campaign.TotalEndpoints != 150 {
		t.Fatalf("campaign total endpoints = %d, want 150", out.Campaign.TotalEndpoints)
	}
	seenOps := map[string]bool{}
	for _, it := range out.Campaign.Items {
		if it.OperationID == "" || seenOps[it.OperationID] {
			t.Fatalf("duplicate/empty campaign operation %q", it.OperationID)
		}
		seenOps[it.OperationID] = true
	}
	opsWithTask, distinctTasks, patchTasks := campaignTaskStats(t, srv)
	if opsWithTask != distinctTasks || patchTasks != distinctTasks || distinctTasks == 0 {
		t.Fatalf("task bindings ops=%d distinct=%d patch_tasks=%d", opsWithTask, distinctTasks, patchTasks)
	}
	var list struct {
		Items []attemptTestOperation `json:"items"`
		Total int                    `json:"total"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations?limit=500", &list)
	if list.Total != 300 || len(list.Items) != 300 {
		t.Fatalf("operations total=%d rows=%d, want 300", list.Total, len(list.Items))
	}
	seen := map[string]bool{}
	for _, op := range list.Items {
		if seen[op.ID] {
			t.Fatalf("duplicate operation %s", op.ID)
		}
		seen[op.ID] = true
		if !seenOps[op.ID] {
			t.Fatalf("operation %s not in campaign", op.ID)
		}
	}
}

func TestBulkCampaignCanceledContextCreatesNothing(t *testing.T) {
	srv := newBulkCampaignServer(t)
	fx := seedBulkCampaignFixture(t, srv, 5, 1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	raw, _ := json.Marshal(map[string]any{
		"action_ids": fx.ActionIDs, "name": "cancelled",
		"window_start":    time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
		"window_end":      time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
		"max_concurrency": 1, "canary_count": 1, "reboot_policy": "manual", "stop_on_failure": true,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/patch/campaigns/from-actions", strings.NewReader(string(raw))).WithContext(ctx)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range dash() {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code == http.StatusCreated {
		t.Fatalf("canceled request unexpectedly created campaign: %s", rec.Body.String())
	}
	var list struct {
		Total int `json:"total"`
	}
	dashGet(t, srv.Handler(), "/api/patch/operations", &list)
	if list.Total != 0 {
		t.Fatalf("canceled request leaked %d operation(s)", list.Total)
	}
}

func TestBulkAgentIndexDoesNotOverwriteDuplicateHost(t *testing.T) {
	srv := &Server{}
	idx := srv.newFleetAgentIndex(context.Background())
	idx.loaded = true
	idx.buildFromAgents([]fleet.Agent{
		{ID: "AGT-new", Host: "Web01", ManagedPatching: true},
		{ID: "AGT-old", Host: "web01", ManagedPatching: false},
		{ID: "AGT-revoked", Host: "web02", Revoked: true, ManagedPatching: true},
	})
	if ag, ok := idx.agentForAsset("web01"); !ok || ag.ID != "AGT-new" {
		t.Fatalf("ambiguous host resolution = %+v ok=%v, want first non-revoked AGT-new", ag, ok)
	}
	if _, ok := idx.agentForAsset("web02"); ok {
		t.Fatal("revoked-only host should not resolve")
	}
	if _, ok := idx.agentForAsset("missing"); ok {
		t.Fatal("missing host should not resolve")
	}
}

func TestBulkCampaignClaimRevalidatesChangedEndpoint(t *testing.T) {
	for _, mode := range []string{"managed_disabled", "revoked"} {
		t.Run(mode, func(t *testing.T) {
			srv := managedPatchServer(t, true)
			agentID, token := enrollAgent(t, srv, "web01")
			markManaged(t, srv, token)
			base := time.Now().UTC().Add(-time.Hour)
			postFixReport(t, srv, token, fixReport("SCAN-BULK-CHG", "web01", base, []model.Finding{
				packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-7771", "high"),
			}, map[string]model.ScopeCompleteness{"packages": {Complete: true}}))
			plan := attemptPlanItems(t, srv)
			if len(plan) != 1 {
				t.Fatalf("plan = %+v", plan)
			}
			rec := postFromActions(t, srv, map[string]any{
				"action_ids": []string{plan[0].ActionID}, "name": "changed endpoint",
				"window_start":    time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
				"window_end":      time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
				"max_concurrency": 1, "canary_count": 1, "reboot_policy": "manual", "stop_on_failure": true,
			})
			if rec.Code != http.StatusCreated {
				t.Fatalf("campaign = %d: %s", rec.Code, rec.Body.String())
			}
			if mode == "managed_disabled" {
				rec := request(t, srv.Handler(), "POST", "/api/agents/checkin",
					`{"state":"idle","percent":100,"message":"watching","managed_patching":false}`, agentHeaders(token))
				if rec.Code != http.StatusNoContent {
					t.Fatalf("checkin disable = %d: %s", rec.Code, rec.Body.String())
				}
				task := claimAgentTask(t, srv, token)
				if task.ID != "" && task.Patch != nil {
					t.Fatalf("managed-disabled endpoint received patch task: %+v", task)
				}
			} else {
				rec := request(t, srv.Handler(), "POST", "/api/agents/"+agentID+"/revoke", "", dash())
				if rec.Code != http.StatusOK {
					t.Fatalf("revoke = %d: %s", rec.Code, rec.Body.String())
				}
				// Scheduler sweep must fail the now-ineligible queued task.
				if _, err := srv.patchops.QueueDue(context.Background(), srv.opts.Now(), 4); err != nil {
					t.Fatal(err)
				}
				rec = request(t, srv.Handler(), "POST", "/api/agents/tasks/claim?wait=0", "", agentHeaders(token))
				if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden && rec.Code != http.StatusNoContent {
					t.Fatalf("revoked endpoint claim = %d: %s", rec.Code, rec.Body.String())
				}
			}
			var out struct {
				Items []attemptTestOperation `json:"items"`
			}
			dashGet(t, srv.Handler(), "/api/patch/operations", &out)
			if len(out.Items) != 1 || out.Items[0].State != "failed" {
				t.Fatalf("operation after changed endpoint = %+v", out.Items)
			}
		})
	}
}

func TestBulkItemsForActionIDsMatchesSingles(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "web01")
	markManaged(t, srv, token)
	base := time.Now().UTC().Add(-time.Hour)
	postFixReport(t, srv, token, fixReport("SCAN-BULK-ITEMS", "web01", base, []model.Finding{
		packageFinding("web01", "openssl", "1.0", "2.0", "CVE-2026-8881", "high"),
		packageFinding("web01", "curl", "1.0", "2.0", "CVE-2026-8882", "high"),
	}, map[string]model.ScopeCompleteness{"packages": {Complete: true}}))
	plan := attemptPlanItems(t, srv)
	if len(plan) != 2 {
		t.Fatalf("plan = %+v", plan)
	}
	ids := []string{plan[0].ActionID, plan[1].ActionID}
	batched, err := srv.remediate.ItemsForActionIDs(context.Background(), ids, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		single, err := srv.remediate.ItemsForActionID(context.Background(), id, false)
		if err != nil {
			t.Fatal(err)
		}
		got := batched[id]
		if len(got) != len(single) {
			t.Fatalf("batched items for %s = %d, want %d", id, len(got), len(single))
		}
		for i := range single {
			if got[i].ID != single[i].ID {
				t.Fatalf("batched order mismatch for %s at %d: %s != %s", id, i, got[i].ID, single[i].ID)
			}
		}
	}
}
