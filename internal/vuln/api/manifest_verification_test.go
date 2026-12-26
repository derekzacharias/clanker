package api

import (
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
	"github.com/bgdnvk/clanker/internal/vuln/patchops"
	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
	"github.com/bgdnvk/clanker/internal/vuln/winapps"
)

func TestManifestTargetVerifiedInReportMatchesExactPackageAndWindowsIdentity(t *testing.T) {
	aptOp := patchops.Operation{Manager: "apt", PackageName: "gzip", TargetVersion: "1.13-1+deb13u1"}
	rep := model.Report{ReportID: "SCAN-1", Inventory: model.Inventory{Packages: []model.Package{
		{Name: "gzip", Version: "1.13-1+deb13u1"},
		{Name: "sudo", Version: "1.9.16p2-3"},
	}}}
	if ok, scope, _ := manifestTargetVerifiedInReport(aptOp, rep); !ok || scope != "packages" {
		t.Fatalf("exact apt target = ok=%v scope=%q", ok, scope)
	}
	wrong := aptOp
	wrong.TargetVersion = "1.13-1"
	if ok, _, _ := manifestTargetVerifiedInReport(wrong, rep); ok {
		t.Fatal("wrong apt target version was verified")
	}
	dnfOp := patchops.Operation{Manager: "dnf", PackageName: "gzip", TargetVersion: "1.12-2.el9_8"}
	repDNF := model.Report{ReportID: "SCAN-2", Inventory: model.Inventory{Packages: []model.Package{{Name: "gzip", Version: "1.12-2.el9_8"}}}}
	if ok, scope, _ := manifestTargetVerifiedInReport(dnfOp, repDNF); !ok || scope != "packages" {
		t.Fatalf("exact dnf target = ok=%v scope=%q", ok, scope)
	}
	winOp := patchops.Operation{Manager: "windows_update", KB: "KB5122876", TargetBuild: "10.0.17764.1000"}
	repWin := model.Report{ReportID: "SCAN-3", Inventory: model.Inventory{Windows: &model.WindowsState{Build: "10.0.17764.1000"}}}
	if ok, scope, _ := manifestTargetVerifiedInReport(winOp, repWin); !ok || scope != "windows_build" {
		t.Fatalf("windows target build = ok=%v scope=%q", ok, scope)
	}
	repKB := model.Report{ReportID: "SCAN-4", Inventory: model.Inventory{Windows: &model.WindowsState{Build: "10.0.17763.737", InstalledUpdates: []string{"KB5122876"}}}}
	if ok, scope, _ := manifestTargetVerifiedInReport(winOp, repKB); !ok || scope != "windows_build" {
		t.Fatalf("windows KB = ok=%v scope=%q", ok, scope)
	}
	repOld := model.Report{ReportID: "SCAN-5", Inventory: model.Inventory{Windows: &model.WindowsState{Build: "10.0.17764.999"}}}
	if ok, _, _ := manifestTargetVerifiedInReport(winOp, repOld); ok {
		t.Fatal("old build/absent KB was verified")
	}
	finished := time.Date(2026, 12, 26, 4, 33, 52, 0, time.UTC)
	defOp := patchops.Operation{Manager: "windows_update", KB: "KB2267602", Result: &patchwire.Result{CompletedAt: finished}}
	defWin := &model.WindowsState{
		Build: "10.0.22631.6199",
		UpdateHistory: []model.WindowsUpdateHistory{
			{Date: "2026-12-26T01:01:01Z", KBs: []string{"KB2267602"}, Operation: "install", Result: "succeeded"},
			{Date: "2026-12-26T04:33:41Z", KBs: []string{"KB2267602"}, Operation: "install", Result: "succeeded"},
		},
	}
	repDef := model.Report{ReportID: "SCAN-6", Inventory: model.Inventory{Windows: defWin}}
	if ok, scope, _ := manifestTargetVerifiedInReport(defOp, repDef); !ok || scope != "windows_update_history" {
		t.Fatalf("recent WUA definition history = ok=%v scope=%q", ok, scope)
	}
	oldWin := &model.WindowsState{
		Build: "10.0.22631.6199",
		UpdateHistory: []model.WindowsUpdateHistory{
			{Date: "2026-12-25T01:01:01Z", KBs: []string{"KB2267602"}, Operation: "install", Result: "succeeded"},
		},
	}
	repOldHistory := model.Report{ReportID: "SCAN-7", Inventory: model.Inventory{Windows: oldWin}}
	if ok, _, _ := manifestTargetVerifiedInReport(defOp, repOldHistory); ok {
		t.Fatal("stale pre-operation WUA history was accepted")
	}
	uninstallWin := &model.WindowsState{
		Build: "10.0.22631.6199",
		UpdateHistory: []model.WindowsUpdateHistory{
			{Date: "2026-12-26T04:33:41Z", KBs: []string{"KB2267602"}, Operation: "install", Result: "succeeded"},
			{Date: "2026-12-26T04:40:00Z", KBs: []string{"KB2267602"}, Operation: "uninstall", Result: "succeeded"},
		},
	}
	repUninstalled := model.Report{ReportID: "SCAN-8", Inventory: model.Inventory{Windows: uninstallWin}}
	if ok, _, _ := manifestTargetVerifiedInReport(defOp, repUninstalled); ok {
		t.Fatal("later uninstall history was accepted")
	}
}

func TestDeploymentEndpointBlockIgnoresRevokedHistoricalHostnameCollision(t *testing.T) {
	rec := EndpointRecord{
		Type: endpointTypeAgent, AgentID: "AGT-NEW", Host: "host01", Lifecycle: endpointLifecycleActive,
		Connectivity: "online", ManagedPatching: true,
		HostnameCollision: true, HostnameCollisionActive: false,
	}
	if reason, detail := deploymentEndpointBlock(rec, nil, false); reason != "" {
		t.Fatalf("revoked historical collision blocked active endpoint: %s %s", reason, detail)
	}
	rec.HostnameCollisionActive = true
	if reason, _ := deploymentEndpointBlock(rec, nil, false); reason != "endpoint_identity_conflict" {
		t.Fatalf("active collision reason = %q", reason)
	}
}

func TestManifestTargetVerificationForCuratedEdge(t *testing.T) {
	op := patchops.Operation{Manager: winapps.EdgeManager, TargetVersion: "159.0.4402.78"}
	// Independent inventory package path.
	repPkg := model.Report{ReportID: "SCAN-EDGE-1", Inventory: model.Inventory{Packages: []model.Package{{
		Name: "Microsoft Edge", Version: "159.0.4402.78", Publisher: "Microsoft Corporation",
		Ecosystem: model.EcosystemWindows, Arch: "x64", Scope: "machine",
	}}}}
	if ok, scope, reason := manifestTargetVerifiedInReport(op, repPkg); !ok || scope != "applications" || !strings.Contains(reason, "159.0.4402.78") {
		t.Fatalf("edge package verification = %v %q %q", ok, scope, reason)
	}
	// Read-only native detection snapshot path (current Edge has zero offered candidates).
	repSnap := model.Report{ReportID: "SCAN-EDGE-2", UpdateObservations: []model.UpdateSnapshot{{
		Provider: winapps.ProviderWindowsApp, Platform: "windows", Source: winapps.EdgeSource,
		Status: model.UpdateSourceFreshComplete, InstalledVersion: "159.0.4402.78",
	}}}
	if ok, scope, reason := manifestTargetVerifiedInReport(op, repSnap); !ok || scope != "applications" || !strings.Contains(reason, "159.0.4402.78") {
		t.Fatalf("edge snapshot verification = %v %q %q", ok, scope, reason)
	}
	repOld := model.Report{ReportID: "SCAN-EDGE-3", UpdateObservations: []model.UpdateSnapshot{{
		Provider: winapps.ProviderWindowsApp, Platform: "windows", Source: winapps.EdgeSource,
		Status: model.UpdateSourceFreshComplete, InstalledVersion: "159.0.4402.55",
	}}}
	if ok, _, _ := manifestTargetVerifiedInReport(op, repOld); ok {
		t.Fatal("wrong Edge installed version verified")
	}
}
