package patchplan

import "testing"

func TestUpdateCandidateInputPlansNoCVEUpdates(t *testing.T) {
	deb := InputFromUpdateCandidate(UpdateCandidateInput{
		Asset: "web01", Provider: "apt", Platform: "debian", UpdateID: "openssl", Revision: "1",
		PackageName: "openssl", Architecture: "amd64", TargetVersion: "1:3.0.13-1ubuntu3.9",
		OfferedVersion: "1:3.0.13-1ubuntu3.9", InstalledVersion: "1:3.0.11-1ubuntu3.1",
		Title: "Upgrade openssl", Vendor: "Ubuntu", Severity: "unknown", Source: "ubuntu-main",
	})
	plan := Build(deb)
	if plan.Kind != KindDebian || plan.Status != StatusVerified || plan.Readiness != ReadinessReady {
		t.Fatalf("no-CVE debian plan = %+v", plan)
	}
	if plan.PackageName != "openssl" || plan.Target != "1:3.0.13-1ubuntu3.9" || plan.Manager != "apt" || plan.PackageArchitecture != "amd64" {
		t.Fatalf("debian plan target = %+v", plan)
	}

	win := InputFromUpdateCandidate(UpdateCandidateInput{
		Asset: "win01", Provider: "windows_update", Platform: "windows",
		UpdateID: "11111111-2222-3333-4444-555555555555", Revision: "2", KB: "KB5068865",
		TargetBuild: "10.0.22631.6199", InstalledVersion: "10.0.22631.5000", Title: "Cumulative Update",
		Vendor: "Microsoft", Severity: "high", Source: "wua", OfferedVersion: "10.0.22631.6199",
	})
	wplan := Build(win)
	if wplan.Kind != KindWindowsCumulative || wplan.Status != StatusVerified || wplan.Readiness != ReadinessReady {
		t.Fatalf("no-CVE windows plan = %+v", wplan)
	}
	if wplan.KB != "KB5068865" || wplan.TargetBuild != "10.0.22631.6199" || wplan.Manager != "windows_update" {
		t.Fatalf("windows plan target = %+v", wplan)
	}

	// Multiple CVEs map to one update plan.
	withCVEs := InputFromUpdateCandidate(UpdateCandidateInput{
		Asset: "web01", Provider: "apt", Platform: "debian", UpdateID: "openssl", Revision: "1",
		PackageName: "openssl", TargetVersion: "2.0", InstalledVersion: "1.0",
		Severity: "high", CVEs: []string{"CVE-2026-0001", "CVE-2026-0002"}, Title: "openssl",
	})
	cplan := Build(withCVEs)
	if cplan.Status != StatusVerified || len(cplan.FindingIDs) != 2 || len(cplan.Impact.CVEs) != 2 {
		t.Fatalf("multi-CVE plan = %+v", cplan)
	}
}
