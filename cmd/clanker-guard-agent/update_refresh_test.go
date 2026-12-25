package main

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/agent"
	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func TestUpdateRefreshTaskCollectsIndependentlyOfAssessment(t *testing.T) {
	ts, cfg, configPath := endpointHarness(t)
	original := collectUpdateSnapshots
	t.Cleanup(func() { collectUpdateSnapshots = original })
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	collectUpdateSnapshots = func(context.Context, agent.Config) ([]model.UpdateSnapshot, error) {
		return []model.UpdateSnapshot{{
			Provider: "windows_update", Platform: "windows", Source: "wsus:https://wsus.lab.local",
			SourceKind: "live_wua", Status: model.UpdateSourceFreshComplete, Freshness: "fresh",
			Product: "Windows 11 Pro", Build: "10.0.22631.5000", Architecture: "AMD64", CollectedAt: now,
			Candidates: []model.UpdateCandidate{{
				UpdateID: "11111111-2222-3333-4444-555555555555", RevisionNumber: 2,
				KB: "KB5068861", KBs: []string{"KB5068861", "KB5068862"},
				Product: "Windows 11 Pro", Build: "10.0.22631.5000", Architecture: "AMD64",
				Title: "Cumulative Update", Vendor: "Microsoft", Classifications: []string{"Security Updates"},
				Severity: "high", State: model.UpdateStateOffered, ExpectedRestart: true,
				InstalledVersion: "10.0.22631.5000", OfferedVersion: "11111111-2222-3333-4444-555555555555",
			}},
		}}, nil
	}
	// A real client checkin advertises update-refresh capability.
	if err := agent.New(ts.URL, cfg.Token).Checkin(context.Background(), agent.Status{State: "idle", Phase: "idle", Percent: 100, Message: "watching"}); err != nil {
		t.Fatalf("checkin advertise capability: %v", err)
	}
	code, body := dashDo(t, ts.URL, http.MethodPost, "/api/agents/"+cfg.AgentID+"/update-refresh", `{}`)
	if code != http.StatusAccepted {
		t.Fatalf("queue update refresh = %d: %s", code, body)
	}
	if exit := cmdWatch([]string{"--config", configPath, "--once", "--hold", "1s"}); exit != 0 {
		t.Fatalf("cmdWatch refresh exit = %d", exit)
	}
	status, reportID, _ := readTask(t, ts, cfg.AgentID)
	if status != "done" || reportID == "" {
		t.Fatalf("refresh task status=%q report=%q", status, reportID)
	}
	// The refresh result is visible in the update domain...
	host := cfg.Host
	if host == "" {
		host = testHostname()
	}
	code, body = dashDo(t, ts.URL, http.MethodGet, "/api/updates/endpoints/"+host, "")
	if code != http.StatusOK {
		t.Fatalf("endpoint updates = %d: %s", code, body)
	}
	var ep struct {
		Status string `json:"status"`
		Total  int    `json:"total"`
		Items  []struct {
			State                 string `json:"state"`
			EligibleForDeployment bool   `json:"eligible_for_deployment"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &ep); err != nil {
		t.Fatal(err)
	}
	if ep.Status != model.UpdateSourceFreshComplete || ep.Total != 1 || len(ep.Items) != 1 || ep.Items[0].State != "offered" || !ep.Items[0].EligibleForDeployment {
		t.Fatalf("refresh endpoint updates = %+v", ep)
	}
	// ...and never enters assessment report history / findings.
	code, body = dashDo(t, ts.URL, http.MethodGet, "/api/reports", "")
	if code != http.StatusOK {
		t.Fatalf("reports = %d: %s", code, body)
	}
	var reports struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if err := json.Unmarshal(body, &reports); err != nil {
		t.Fatal(err)
	}
	for _, r := range reports.Items {
		if r.ID == reportID {
			t.Fatalf("update_refresh report polluted assessment report history: %+v", reports.Items)
		}
	}
}
