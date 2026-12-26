package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchmetrics"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
)

func TestPatchReportExportsUseSnapshotAndNeutraliseCSV(t *testing.T) {
	now := time.Date(2026, 12, 26, 15, 0, 0, 0, time.UTC)
	s := patchmetrics.Snapshot{GeneratedAt: now, Scope: patchmetrics.Scope{Type: "group", GroupID: "grp-1", Label: "=unsafe"}, Policy: patchmetrics.DefaultPolicy,
		UrgentDetails:  []patchmetrics.UrgentUpdate{{CatalogID: "upd-1", Title: " \t=unsafe", AffectedEndpoints: 2, Reasons: []string{"critical"}, DeadlineStatus: "unknown"}},
		NeedsAttention: patchmetrics.AttentionSummary{Items: []patchmetrics.AttentionItem{{EndpointID: "agent-1", Host: "@unsafe", Reasons: []string{"pending_reboot", "stale_inventory"}}}}}
	for _, kind := range []string{"coverage", "urgent", "attention"} {
		for _, format := range []string{"csv", "json"} {
			w := httptest.NewRecorder()
			writePatchReportExport(w, s, kind, format)
			if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Disposition"), kind+"."+format) {
				t.Fatalf("%s/%s: %d %s", kind, format, w.Code, w.Body.String())
			}
			if format == "csv" {
				rows, err := csv.NewReader(w.Body).ReadAll()
				if err != nil {
					t.Fatal(err)
				}
				if len(rows) < 2 || rows[1][0] != now.Format(time.RFC3339) || rows[1][2] != "grp-1" || rows[1][3] != "'=unsafe" {
					t.Fatalf("wrong scoped metadata: %v", rows)
				}
				if kind == "urgent" && rows[1][7] != "' \t=unsafe" {
					t.Fatalf("unsanitized title: %v", rows[1])
				}
				if kind == "attention" && rows[1][6] != "'@unsafe" {
					t.Fatalf("unsanitized host: %v", rows[1])
				}
				if kind == "coverage" && rows[1][6] != "unknown" {
					t.Fatalf("empty denominator falsely green: %v", rows[1])
				}
			} else {
				var v struct {
					Kind  string             `json:"kind"`
					Scope patchmetrics.Scope `json:"scope"`
					Total int                `json:"total"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || v.Kind != kind || v.Scope.GroupID != "grp-1" || v.Total != len(patchReportRows(s, kind).Rows) {
					t.Fatalf("wrong JSON report: %+v (%v)", v, err)
				}
			}
		}
	}
	// Existing operations export uses the same formula neutralisation.
	blob, err := patchOperationCSV([]patchops.Operation{{ID: "test", Asset: "=unsafe", ActionLabel: "\ttext"}})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(blob))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if rows[1][5] != "'=unsafe" || rows[1][4] != "'\ttext" {
		t.Fatalf("unsafe operation CSV: %v", rows[1])
	}
}

func TestPatchReportExportRouteRequiresAuthAndValidScope(t *testing.T) {
	clk := newClock()
	srv, _ := newAuthedServer(t, clk)
	admin := signIn(t, srv.Handler(), "admin", testPassword)
	for _, tc := range []struct {
		query  string
		status int
	}{
		{"kind=coverage&format=json", http.StatusOK},
		{"kind=attention&format=csv", http.StatusOK},
		{"kind=invalid&format=csv", http.StatusBadRequest},
		{"kind=urgent&format=invalid", http.StatusBadRequest},
		{"kind=urgent&format=json&group=nonexistent", http.StatusBadRequest},
	} {
		w := endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports/export?"+tc.query, "", admin, nil)
		if w.Code != tc.status {
			t.Fatalf("%s: %d %s", tc.query, w.Code, w.Body.String())
		}
	}
	w := endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports/export?kind=coverage&format=json", "", nil, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated export: %d", w.Code)
	}
}

func TestPatchReportScopeDoesNotAttributeRevokedAgentWorkToReusedHostname(t *testing.T) {
	clk := newClock()
	srv, _ := newAuthedServer(t, clk)
	admin := signIn(t, srv.Handler(), "admin", testPassword)
	ctx := context.Background()
	now := clk.Now()
	old := deploymentEnroll(t, srv, "reused-host", "Ubuntu 24.04")
	dashApplyUpdates(t, srv, "reused-host", old, "OLD-REPORT", model.UpdateSourceFreshComplete, now, dashCandidate("old-update", "2", "critical", nil, nil, "Old agent only"))
	op, err := srv.patchops.RequestOperation(ctx, patchops.OperationRequest{ActionID: "old-op", Asset: "reused-host", AgentID: old, Platform: "debian", Kind: "package_upgrade", Manager: "apt", PackageName: "old-update", TargetVersion: "2", RequestedBy: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = srv.store.DB().Exec(`UPDATE patch_operations SET state = ? WHERE id = ?`, patchops.StateFailed, op.ID); err != nil {
		t.Fatal(err)
	}
	if err = srv.fleet.Revoke(ctx, old); err != nil {
		t.Fatal(err)
	}
	current := deploymentEnroll(t, srv, "reused-host", "Ubuntu 24.04")
	dashApplyUpdates(t, srv, "reused-host", current, "CURRENT-REPORT", model.UpdateSourceFreshComplete, now)
	grp := groupCreate(t, srv.Handler(), admin, map[string]any{"name": "Current agent", "mode": "static", "member_ids": []string{current}})
	var urgent struct {
		Items []patchmetrics.UrgentUpdate `json:"items"`
	}
	r := endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports/export?kind=urgent&format=json&group="+grp.ID, "", admin, &urgent)
	if r.Code != 200 || len(urgent.Items) != 0 {
		t.Fatalf("out-of-scope old agent update included: %d %s", r.Code, r.Body.String())
	}
	var att struct {
		Items []patchmetrics.AttentionItem `json:"items"`
	}
	r = endpointTestHTTP(t, srv.Handler(), "GET", "/api/patch/reports/export?kind=attention&format=json&group="+grp.ID, "", admin, &att)
	if r.Code != 200 {
		t.Fatalf("attention: %d %s", r.Code, r.Body.String())
	}
	for _, item := range att.Items {
		for _, reason := range item.Reasons {
			if reason == "failure" {
				t.Fatalf("old operation attributed to new identity: %+v", item)
			}
		}
	}
}
