package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func dnfSnapshot(at time.Time, status string, candidates ...model.UpdateCandidate) model.UpdateSnapshot {
	return model.UpdateSnapshot{
		Provider: "dnf", Platform: "rhel", Source: "dnf", SourceKind: "native",
		Status: status, Freshness: "fresh", Product: "Rocky Linux 9.4 (Blue Onyx)", Build: "9.4",
		Architecture: "x86_64", CollectedAt: at, Candidates: candidates,
	}
}

func TestDNFUpdateDiscoveryThroughRefreshReportCVEsExclusionsHistoryAndMismatch(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "rhel01")
	base := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	// Existing validated assessment evidence maps the exact RPM target to a CVE.
	postFixReport(t, srv, token, fixReport("SCAN-DNF-FIND", "rhel01", base.Add(-time.Hour), []model.Finding{
		packageFinding("rhel01", "openssl", "1:3.0.7-27.el9", "1:3.0.7-29.el9", "CVE-2026-8888", "high"),
	}, map[string]model.ScopeCompleteness{"packages": {Complete: true}}))

	at := base
	rep := updateTestReport("SCAN-DNF-REFRESH", "rhel01", at, dnfSnapshot(at, model.UpdateSourceFreshComplete,
		model.UpdateCandidate{
			UpdateID: "openssl", Revision: "1:3.0.7-29.el9", PackageName: "openssl", Architecture: "x86_64",
			TargetVersion: "1:3.0.7-29.el9", OfferedVersion: "1:3.0.7-29.el9", InstalledVersion: "1:3.0.7-27.el9",
			Title: "Update openssl (x86_64) from 1:3.0.7-27.el9 to 1:3.0.7-29.el9", Vendor: "Rocky Enterprise Software Foundation",
			Classifications: []string{"Security Updates"}, Severity: "high", Source: "appstream",
			State: model.UpdateStateOffered, Applicability: "eligible",
		},
		model.UpdateCandidate{
			UpdateID: "vim-minimal", Revision: "8.2.2637-22.el9", PackageName: "vim-minimal", Architecture: "x86_64",
			TargetVersion: "8.2.2637-22.el9", OfferedVersion: "8.2.2637-22.el9", InstalledVersion: "8.2.2637-20.el9",
			Title: "Update vim-minimal (x86_64)", Vendor: "Rocky Enterprise Software Foundation",
			Classifications: []string{"Updates"}, Severity: "unknown", Source: "baseos",
			State: model.UpdateStateExcluded, Applicability: "exclude",
		},
		model.UpdateCandidate{
			UpdateID: "curl", Revision: "7.76.1-30.el9", PackageName: "curl", Architecture: "x86_64",
			TargetVersion: "7.76.1-30.el9", OfferedVersion: "7.76.1-30.el9", InstalledVersion: "7.76.1-29.el9",
			Title: "Update curl (x86_64)", Vendor: "Rocky Enterprise Software Foundation",
			Classifications: []string{"Updates"}, Severity: "unknown", Source: "baseos",
			State: model.UpdateStateOffered, Applicability: "eligible",
		},
	))
	rep.Metadata.Mode = "update_refresh"
	rep.Inventory.Asset = model.Asset{Hostname: "rhel01", OS: "Rocky Linux", OSVersion: "9.4"}
	if resp := postFixReport(t, srv, token, rep); resp.StatusCode != http.StatusOK {
		t.Fatalf("dnf update refresh report = %d", resp.StatusCode)
	}
	var page struct {
		Items []model.UpdateCatalogItem `json:"items"`
		Total int                       `json:"total"`
	}
	// Default catalog is offered-only; excluded candidates stay explicit and
	// visible with state=all/excluded rather than silently disappearing.
	dashGet(t, srv.Handler(), "/api/updates?platform=rhel", &page)
	if page.Total != 2 {
		t.Fatalf("default dnf updates total=%d items=%+v", page.Total, page.Items)
	}
	var allPage struct {
		Items []model.UpdateCatalogItem `json:"items"`
		Total int                       `json:"total"`
	}
	dashGet(t, srv.Handler(), "/api/updates?platform=rhel&state=all", &allPage)
	if allPage.Total != 3 {
		t.Fatalf("all dnf updates total=%d items=%+v", allPage.Total, allPage.Items)
	}
	byPkg := map[string]model.UpdateCatalogItem{}
	for _, it := range allPage.Items {
		byPkg[it.PackageName] = it
	}
	openssl := byPkg["openssl"]
	if len(openssl.CVEs) != 1 || openssl.CVEs[0] != "CVE-2026-8888" || openssl.Severity != "high" ||
		openssl.Architecture != "x86_64" || openssl.TargetVersion != "1:3.0.7-29.el9" || !openssl.Deployable {
		t.Fatalf("openssl dnf update = %+v", openssl)
	}
	if vim := byPkg["vim-minimal"]; vim.Deployable || vim.Severity != "unknown" || len(vim.Observations) == 0 || vim.Observations[0].State != model.UpdateStateExcluded {
		t.Fatalf("excluded vim update = %+v", vim)
	}
	if curl := byPkg["curl"]; !curl.Deployable || len(curl.CVEs) != 0 || curl.Severity != "unknown" {
		t.Fatalf("no-CVE curl update = %+v", curl)
	}
	ref, err := srv.updates.CandidateOperationRequest(t.Context(), openssl.ID, "rhel01")
	if err != nil {
		t.Fatalf("dnf candidate ref: %v", err)
	}
	if ref.PackageName != "openssl" || ref.TargetVersion != "1:3.0.7-29.el9" || ref.Architecture != "x86_64" || ref.SourceStatus != model.UpdateSourceFreshComplete {
		t.Fatalf("dnf candidate ref = %+v", ref)
	}
	// Host-mismatched report is rejected by report host binding.
	wrong := updateTestReport("SCAN-DNF-WRONG", "other-rhel", at, dnfSnapshot(at, model.UpdateSourceFreshComplete,
		model.UpdateCandidate{UpdateID: "openssl", Revision: "1:3.0.7-29.el9", PackageName: "openssl", Architecture: "x86_64", TargetVersion: "1:3.0.7-29.el9"}))
	payload, _ := json.Marshal(wrong)
	rec := request(t, srv.Handler(), "POST", "/api/agents/report", string(payload), agentHeaders(token))
	if rec.Code != http.StatusConflict || !containsText(rec.Body.String(), "host_mismatch") {
		t.Fatalf("dnf host mismatch report = %d: %s", rec.Code, rec.Body.String())
	}
	// Newer stale/partial snapshot with no candidates must retain prior
	// candidates and prior snapshot history (backup prior evidence).
	partialAt := at.Add(10 * time.Minute)
	partial := updateTestReport("SCAN-DNF-PARTIAL", "rhel01", partialAt, dnfSnapshot(partialAt, model.UpdateSourcePartial))
	partial.Metadata.Mode = "update_refresh"
	partial.Inventory.Asset = model.Asset{Hostname: "rhel01", OS: "Rocky Linux", OSVersion: "9.4"}
	if resp := postFixReport(t, srv, token, partial); resp.StatusCode != http.StatusOK {
		t.Fatalf("dnf partial refresh report = %d", resp.StatusCode)
	}
	var ep struct {
		Status      string         `json:"status"`
		Total       int            `json:"total"`
		StateCounts map[string]int `json:"state_counts"`
		Items       []struct {
			Host   string `json:"host"`
			State  string `json:"state"`
			Status string `json:"source_status"`
		} `json:"items"`
		Sources []struct {
			Status string `json:"status"`
		} `json:"sources"`
	}
	// Partial endpoint view defaults to offered candidates; excluded retained
	// candidates remain visible with state=all and in state_counts.
	dashGet(t, srv.Handler(), "/api/updates/endpoints/rhel01", &ep)
	if ep.Status != model.UpdateSourcePartial || ep.Total != 2 || ep.StateCounts["excluded"] != 1 || ep.StateCounts["offered"] != 2 {
		t.Fatalf("dnf partial endpoint updates = %+v", ep)
	}
	for _, it := range ep.Items {
		if it.Host != "rhel01" || it.Status != model.UpdateSourcePartial || it.State != model.UpdateStateOffered {
			t.Fatalf("partial retained candidate wrong: %+v", it)
		}
	}
	var epAll struct {
		Status string `json:"status"`
		Total  int    `json:"total"`
		Items  []struct {
			Host   string `json:"host"`
			State  string `json:"state"`
			Status string `json:"source_status"`
		} `json:"items"`
	}
	dashGet(t, srv.Handler(), "/api/updates/endpoints/rhel01?state=all", &epAll)
	if epAll.Status != model.UpdateSourcePartial || epAll.Total != 3 {
		t.Fatalf("dnf partial endpoint all states = %+v", epAll)
	}
	var hist int
	if err := srv.store.DB().QueryRow(`SELECT COUNT(*) FROM update_endpoint_source_history WHERE lower(host) = 'rhel01' AND provider = 'dnf' AND source = 'dnf'`).Scan(&hist); err != nil {
		t.Fatal(err)
	}
	if hist < 2 {
		t.Fatalf("prior dnf snapshot history not retained: %d", hist)
	}
	// A partial/stale retained candidate is not a fresh offered target and
	// cannot be turned into an execution request until a fresh refresh.
	if _, err := srv.updates.CandidateOperationRequest(t.Context(), openssl.ID, "rhel01"); err == nil {
		t.Fatal("partial retained candidate remained eligible for execution")
	}
	// Old agent/assessment report with no update observations is explicit
	// unknown, never clean or silently omitted.
	_, oldTok := enrollAgent(t, srv, "rhel-old")
	postFixReport(t, srv, oldTok, fixReport("SCAN-RHEL-OLD", "rhel-old", at, nil, map[string]model.ScopeCompleteness{"packages": {Complete: true}}))
	var epOld struct {
		Status string `json:"status"`
		Total  int    `json:"total"`
	}
	dashGet(t, srv.Handler(), "/api/updates/endpoints/rhel-old", &epOld)
	if epOld.Status != model.UpdateSourceUnknown || epOld.Total != 0 {
		t.Fatalf("older agent endpoint = %+v", epOld)
	}
}

func TestDNFUpdatesAggregate300EndpointsThroughReadAPI(t *testing.T) {
	srv := managedPatchServer(t, true)
	at := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	snap := dnfSnapshot(at, model.UpdateSourceFreshComplete, model.UpdateCandidate{
		UpdateID: "openssl", Revision: "1:3.0.7-29.el9", PackageName: "openssl", Architecture: "x86_64",
		TargetVersion: "1:3.0.7-29.el9", OfferedVersion: "1:3.0.7-29.el9", InstalledVersion: "1:3.0.7-27.el9",
		Title: "Update openssl (x86_64)", Vendor: "Rocky Enterprise Software Foundation",
		Classifications: []string{"Security Updates"}, Severity: "high", Source: "baseos",
		State: model.UpdateStateOffered, Applicability: "eligible",
	})
	for i := 0; i < 300; i++ {
		host := fmt.Sprintf("bulk-dnf-%03d", i)
		rep := updateTestReport(fmt.Sprintf("BULK-DNF-%03d", i), host, at, snap)
		rep.Metadata.Mode = "update_refresh"
		rep.Inventory.Asset = model.Asset{Hostname: host, OS: "Rocky Linux", OSVersion: "9.4"}
		rec := model.RunRecord{ID: rep.ReportID, Host: host, FinishedAt: at}
		if err := srv.updates.ApplyReport(t.Context(), rep, rec); err != nil {
			t.Fatalf("apply bulk report %d: %v", i, err)
		}
	}
	var page struct {
		Items  []model.UpdateCatalogItem `json:"items"`
		Total  int                       `json:"total"`
		Counts struct {
			Updates   int `json:"updates"`
			Endpoints int `json:"endpoints"`
		} `json:"counts"`
	}
	dashGet(t, srv.Handler(), "/api/updates?platform=rhel&q=openssl", &page)
	if page.Total != 1 || page.Counts.Updates != 1 || page.Counts.Endpoints != 300 {
		t.Fatalf("300-endpoint aggregate = total %d counts %+v", page.Total, page.Counts)
	}
	if len(page.Items) != 1 || page.Items[0].EndpointCount != 300 || page.Items[0].PackageName != "openssl" {
		t.Fatalf("300-endpoint item = %+v", page.Items)
	}
}
