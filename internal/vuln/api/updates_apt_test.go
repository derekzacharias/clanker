package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func TestAPTUpdateDiscoveryThroughRefreshReportLinksCVEsAndRejectsHostMismatch(t *testing.T) {
	srv := managedPatchServer(t, true)
	_, token := enrollAgent(t, srv, "apt01")
	base := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	// Existing validated assessment evidence maps openssl 2.0 to CVE-2026-5555.
	postFixReport(t, srv, token, fixReport("SCAN-APT-FIND", "apt01", base.Add(-time.Hour), []model.Finding{
		packageFinding("apt01", "openssl", "1.0", "2.0", "CVE-2026-5555", "high"),
	}, map[string]model.ScopeCompleteness{"packages": {Complete: true}}))

	at := base
	rep := updateTestReport("SCAN-APT-REFRESH", "apt01", at, model.UpdateSnapshot{
		Provider: "apt", Platform: "debian", Source: "apt", SourceKind: "native",
		Status: model.UpdateSourceFreshComplete, Freshness: "fresh",
		Product: "Ubuntu 24.04 LTS", Build: "24.04", Architecture: "amd64", CollectedAt: at,
		Candidates: []model.UpdateCandidate{
			{UpdateID: "openssl", Revision: "2.0", PackageName: "openssl", Architecture: "amd64",
				TargetVersion: "2.0", OfferedVersion: "2.0", InstalledVersion: "1.0",
				Title: "Upgrade openssl (amd64) from 1.0 to 2.0", Vendor: "Ubuntu",
				Classifications: []string{"Security Updates"}, Severity: "unknown",
				Source: "noble-security/main", State: model.UpdateStateOffered, Applicability: "eligible"},
			{UpdateID: "curl", Revision: "8.5.0-2", PackageName: "curl", Architecture: "amd64",
				TargetVersion: "8.5.0-2", OfferedVersion: "8.5.0-2", InstalledVersion: "8.5.0-1",
				Title: "Upgrade curl (amd64) from 8.5.0-1 to 8.5.0-2", Vendor: "Ubuntu",
				Classifications: []string{"Updates"}, Severity: "unknown",
				Source: "noble-updates/main", State: model.UpdateStateOffered, Applicability: "eligible"},
		},
	})
	rep.Metadata.Mode = "update_refresh"
	rep.Inventory.Asset = model.Asset{Hostname: "apt01", OS: "Ubuntu", OSVersion: "24.04"}
	if rec := postFixReport(t, srv, token, rep); rec.StatusCode != http.StatusOK {
		t.Fatalf("apt update refresh report = %d", rec.StatusCode)
	}
	var page struct {
		Items []model.UpdateCatalogItem `json:"items"`
		Total int                       `json:"total"`
	}
	dashGet(t, srv.Handler(), "/api/updates?platform=debian", &page)
	if page.Total != 2 {
		t.Fatalf("apt updates total=%d items=%+v", page.Total, page.Items)
	}
	byPkg := map[string]model.UpdateCatalogItem{}
	for _, it := range page.Items {
		byPkg[it.PackageName] = it
	}
	openssl := byPkg["openssl"]
	if len(openssl.CVEs) != 1 || openssl.CVEs[0] != "CVE-2026-5555" || openssl.Severity != "high" ||
		openssl.TargetVersion != "2.0" || openssl.Architecture != "amd64" || !openssl.Deployable {
		t.Fatalf("openssl update = %+v", openssl)
	}
	curlItem := byPkg["curl"]
	if len(curlItem.CVEs) != 0 || curlItem.Severity != "unknown" || curlItem.Deployable != true {
		t.Fatalf("no-CVE curl update = %+v", curlItem)
	}
	// Candidate ref resolves exact package/target/arch and is current/eligible.
	ref, err := srv.updates.CandidateOperationRequest(t.Context(), openssl.ID, "apt01")
	if err != nil {
		t.Fatalf("candidate ref: %v", err)
	}
	if ref.PackageName != "openssl" || ref.TargetVersion != "2.0" || ref.Architecture != "amd64" || ref.SourceStatus != model.UpdateSourceFreshComplete {
		t.Fatalf("candidate ref = %+v", ref)
	}

	// Host-mismatched update report from the same credential is rejected by the
	// existing report host binding (identity protection reused).
	wrongHost := updateTestReport("SCAN-APT-WRONGHOST", "other-host", at, model.UpdateSnapshot{
		Provider: "apt", Platform: "debian", Source: "apt", Status: "fresh_complete", CollectedAt: at,
		Candidates: []model.UpdateCandidate{{UpdateID: "openssl", Revision: "2.0", PackageName: "openssl", Architecture: "amd64", TargetVersion: "2.0"}},
	})
	payload, _ := json.Marshal(wrongHost)
	rec := request(t, srv.Handler(), "POST", "/api/agents/report", string(payload), agentHeaders(token))
	if rec.Code != http.StatusConflict || !containsText(rec.Body.String(), "host_mismatch") {
		t.Fatalf("host mismatch report = %d: %s", rec.Code, rec.Body.String())
	}
	// Endpoint read API exposes only its own missing items and fresh source.
	var ep struct {
		Status string `json:"status"`
		Total  int    `json:"total"`
		Items  []struct {
			Host string `json:"host"`
		} `json:"items"`
		Sources []struct {
			Provider   string `json:"provider"`
			Source     string `json:"source"`
			Status     string `json:"status"`
			ObservedAt string `json:"observed_at"`
		} `json:"sources"`
	}
	dashGet(t, srv.Handler(), "/api/updates/endpoints/apt01", &ep)
	if ep.Status != model.UpdateSourceFreshComplete || ep.Total != 2 {
		t.Fatalf("apt endpoint updates = %+v", ep)
	}
	for _, it := range ep.Items {
		if it.Host != "apt01" {
			t.Fatalf("endpoint isolation leak: %+v", it)
		}
	}
}

func containsText(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
