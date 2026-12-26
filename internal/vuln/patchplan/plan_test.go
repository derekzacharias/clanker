package patchplan

import (
	"strings"
	"testing"
)

func confirmedInput(ecosystem, product, installed, fixed string) Input {
	return Input{
		Asset: "web01", Product: product, InstalledVersion: installed, FixedVersion: fixed,
		Ecosystem: ecosystem, Category: "os_package", Applicability: "confirmed_applicability",
		Confidence: "high",
		Findings: []FindingInput{{
			ID: "REM-1", VulnerabilityID: "CVE-2026-1", Severity: "high",
			InstalledVersion: installed, FixedVersion: fixed,
			Applicability: "confirmed_applicability", Confidence: "high",
			Ecosystem: ecosystem, Product: product,
		}},
	}
}

func TestDebianPlanIsExactAndReversible(t *testing.T) {
	in := confirmedInput("Ubuntu:24.04:LTS", "openssl", "3.0.11-1ubuntu3.1", "3.0.13-1ubuntu3.9")
	plan := Build(in)
	if plan.Status != StatusVerified || plan.Readiness != ReadinessReady {
		t.Fatalf("plan = %s/%s: %s", plan.Status, plan.Readiness, plan.Reason)
	}
	if plan.Manager != "apt" || plan.PackageName != "openssl" || plan.Target != "3.0.13-1ubuntu3.9" {
		t.Fatalf("plan target = %+v", plan)
	}
	joined := joinCommands(plan)
	for _, want := range []string{
		"apt-get --simulate install --only-upgrade openssl=3.0.13-1ubuntu3.9",
		"apt-get install --only-upgrade openssl=3.0.13-1ubuntu3.9",
		"apt-get install openssl=3.0.11-1ubuntu3.1",
		"dpkg-query",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("plan missing %q:\n%s", want, joined)
		}
	}
	if len(plan.DryRun) == 0 || len(plan.Preflight) == 0 || len(plan.Rollback) == 0 {
		t.Fatalf("expected preflight, dry-run and rollback: %+v", plan)
	}
	if plan.Restart.Required || len(plan.Restart.Services) != 1 || plan.Restart.Services[0] != "openssl" {
		t.Fatalf("restart = %+v", plan.Restart)
	}
}

func TestRPMPlanUsesDryRunAndBackportWarning(t *testing.T) {
	in := confirmedInput("Rocky Linux:9", "openssl", "3.0.7-24.el9", "3.0.7-28.el9")
	plan := Build(in)
	if plan.Status != StatusVerified || plan.Manager != "dnf" {
		t.Fatalf("plan = %+v", plan)
	}
	joined := joinCommands(plan)
	for _, want := range []string{"dnf upgrade --assumeno openssl-3.0.7-28.el9", "dnf upgrade --refresh openssl-3.0.7-28.el9", "dnf downgrade openssl-3.0.7-24.el9"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q:\n%s", want, joined)
		}
	}
	if !hasString(plan.Warnings, "trusted vendor repositories") {
		t.Fatalf("missing backport warning: %v", plan.Warnings)
	}
}

func TestWindowsCumulativeUsesSupersedenceAndNeverDryRuns(t *testing.T) {
	in := Input{
		Asset: "win01", Product: "Windows 11 Pro", InstalledVersion: "10.0.22631.5000",
		Ecosystem: "Windows", Category: "os_package", Source: "Microsoft Security Update Guide",
		Applicability: "confirmed_applicability", Confidence: "high",
		Remediation: "Install KB5068865 from Windows Update. A restart is required for the update to take effect.",
		Findings: []FindingInput{
			{ID: "REM-1", VulnerabilityID: "CVE-1", Severity: "critical", InstalledVersion: "10.0.22631.5000",
				FixedVersion: "KB5044284", RequiredBuild: "10.0.22631.5800", Applicability: "confirmed_applicability"},
			{ID: "REM-2", VulnerabilityID: "CVE-2", Severity: "high", InstalledVersion: "10.0.22631.5000",
				FixedVersion: "KB5068865", RequiredBuild: "10.0.22631.6199", Applicability: "confirmed_applicability",
				Supersedes: []string{"KB5044284"}},
		},
	}
	plan := Build(in)
	if plan.Status != StatusVerified || plan.Kind != KindWindowsCumulative {
		t.Fatalf("plan = %+v", plan)
	}
	if plan.KB != "KB5068865" || plan.TargetBuild != "10.0.22631.6199" {
		t.Fatalf("target = %q / %q", plan.KB, plan.TargetBuild)
	}
	if len(plan.Impact.Superseded) != 1 || plan.Impact.Superseded[0] != "KB5044284" {
		t.Fatalf("superseded = %v", plan.Impact.Superseded)
	}
	if !plan.Restart.Required || !plan.Disruptive || !plan.Restart.CheckPending {
		t.Fatalf("restart = %+v disruptive=%v", plan.Restart, plan.Disruptive)
	}
	if len(plan.DryRun) != 0 {
		t.Fatalf("Windows cumulative updates must not claim a dry-run: %+v", plan.DryRun)
	}
	joined := joinCommands(plan)
	if !strings.Contains(joined, "KB5068865") || !strings.Contains(joined, "UsoClient") {
		t.Fatalf("missing Windows guidance:\n%s", joined)
	}
	if !strings.Contains(strings.ToLower(plan.RecoveryNote), "not transactional") {
		t.Fatalf("recovery note = %q", plan.RecoveryNote)
	}
}

func TestWindowsCumulativeRefusesAlreadyFixedBuild(t *testing.T) {
	in := Input{
		Asset: "win01", Product: "Windows 11 Pro", InstalledVersion: "10.0.22631.6199",
		Ecosystem: "Windows", Category: "os_package", Applicability: "confirmed_applicability",
		Findings: []FindingInput{{ID: "REM-1", VulnerabilityID: "CVE-1", Severity: "high",
			FixedVersion: "KB5068865", RequiredBuild: "10.0.22631.6199",
			Applicability: "confirmed_applicability"}},
	}
	plan := Build(in)
	if plan.Status != StatusNeedsInvestigation || plan.Readiness != ReadinessNeedsInvestigation {
		t.Fatalf("status = %s: %s", plan.Status, plan.Reason)
	}
	if len(plan.Guidance) != 0 {
		t.Fatalf("must not recommend an update for an already-fixed build: %+v", plan.Guidance)
	}
}

func TestUncertainApplicabilityNeverBecomesReady(t *testing.T) {
	for _, app := range []string{"probable", "potential", "needs_investigation", ""} {
		in := confirmedInput("Debian:12", "openssl", "1.0", "2.0")
		in.Applicability = app
		in.Findings[0].Applicability = app
		plan := Build(in)
		if plan.Status != StatusNeedsInvestigation || plan.Readiness != ReadinessNeedsInvestigation {
			t.Fatalf("applicability %q produced %s/%s", app, plan.Status, plan.Readiness)
		}
		if len(plan.Guidance) != 0 {
			t.Fatalf("uncertain applicability produced commands: %+v", plan.Guidance)
		}
	}
}

func TestNoFixAndVersionOrderingAreHonest(t *testing.T) {
	noFix := confirmedInput("Debian:12", "openssl", "1.0", "")
	noFix.Findings[0].FixedVersion = ""
	noFix.FixedVersion = ""
	if p := Build(noFix); p.Status != StatusNoFix || p.Readiness != ReadinessNeedsInvestigation {
		t.Fatalf("no fix plan = %+v", p)
	}
	down := confirmedInput("Debian:12", "openssl", "3.0.13-1", "3.0.11-1")
	if p := Build(down); p.Status != StatusNeedsInvestigation || len(p.Guidance) != 0 {
		t.Fatalf("downgrade plan must not recommend an update: %+v", p)
	}
}

func TestUnsafePackageTokensAreRefused(t *testing.T) {
	in := confirmedInput("Debian:12", "openssl;curl", "1.0", "2.0")
	plan := Build(in)
	if plan.Status != StatusNeedsInvestigation || len(plan.Guidance) != 0 {
		t.Fatalf("unsafe package generated guidance: %+v", plan)
	}
}

func TestDesktopApplicationAndContainerRequireReview(t *testing.T) {
	app := Input{
		Asset: "win01", Product: "Microsoft Edge", InstalledVersion: "120.0.1", FixedVersion: "120.0.2",
		Ecosystem: "Windows", Category: "desktop_application", Source: "NVD",
		Applicability: "confirmed_applicability", Confidence: "high",
		Findings: []FindingInput{{ID: "REM-1", VulnerabilityID: "CVE-1", Severity: "high",
			FixedVersion: "120.0.2", Applicability: "confirmed_applicability",
			Ecosystem: "Windows", Product: "Microsoft Edge"}},
	}
	p := Build(app)
	if p.Kind != KindWindowsApplication || p.Status != StatusReview || p.Readiness != ReadinessReady {
		t.Fatalf("app plan = %s/%s (%s)", p.Status, p.Readiness, p.Reason)
	}
	joined := joinCommands(p)
	if !strings.Contains(joined, "winget upgrade") || !strings.Contains(joined, "Microsoft Edge") {
		t.Fatalf("app commands missing: %s", joined)
	}
	container := confirmedInput("container:debian", "zlib", "1.2", "1.3")
	container.Category = "container_image"
	cp := Build(container)
	if cp.Kind != KindContainer || cp.Status != StatusReview || cp.Readiness != ReadinessReady {
		t.Fatalf("container plan = %+v", cp)
	}
	if !strings.Contains(joinCommands(cp), "Rebuild") && !strings.Contains(joinCommands(cp), "rebuild") {
		t.Fatalf("container plan lacks rebuild guidance: %+v", cp)
	}
}

func TestEdgeFalsePositivesProduceNoConfirmedPlan(t *testing.T) {
	in := Input{
		Asset: "win01", Product: "Microsoft Edge", InstalledVersion: "120.0.1",
		Ecosystem: "Windows", Category: "desktop_application", Source: "NVD",
		Findings: []FindingInput{},
	}
	for i := 0; i < 80; i++ {
		in.Findings = append(in.Findings, FindingInput{
			ID: "REM-" + string(rune('A'+i%26)), VulnerabilityID: "CVE-2024-" + string(rune('0'+i%10)),
			Severity: "high", FixedVersion: "120.0.2",
			Applicability: "not_affected", Ecosystem: "Windows", Product: "Microsoft Edge",
		})
	}
	plan := Build(in)
	if plan.Impact.Findings != 0 || plan.Impact.Confirmed != 0 || plan.Status == StatusVerified || plan.Readiness == ReadinessReady {
		t.Fatalf("false-positive findings produced a ready plan: %+v", plan)
	}
}

func joinCommands(p Plan) string {
	var b strings.Builder
	appendCmd := func(c Command) {
		b.WriteString(strings.Join(c.Lines, "\n"))
		b.WriteString("\n")
	}
	for _, c := range p.Preflight {
		appendCmd(c)
	}
	for _, c := range p.DryRun {
		appendCmd(c)
	}
	for _, st := range p.Guidance {
		for _, c := range st.Commands {
			appendCmd(c)
		}
	}
	for _, c := range p.Verify {
		appendCmd(c)
	}
	for _, c := range p.Rollback {
		appendCmd(c)
	}
	return b.String()
}

func hasString(list []string, want string) bool {
	for _, s := range list {
		if strings.Contains(s, want) {
			return true
		}
	}
	return false
}

func TestWindowsUnrelatedKBsAreNotPresentedAsSuperseding(t *testing.T) {
	in := Input{
		Asset: "win01", Product: "Windows 11 Pro", InstalledVersion: "10.0.22631.5000",
		Ecosystem: "Windows", Category: "os_package", Applicability: "confirmed_applicability",
		Findings: []FindingInput{
			{ID: "REM-1", VulnerabilityID: "CVE-1", Severity: "high", FixedVersion: "KB5044284",
				RequiredBuild: "10.0.22631.5800", Applicability: "confirmed_applicability"},
			{ID: "REM-2", VulnerabilityID: "CVE-2", Severity: "high", FixedVersion: "KB5068865",
				RequiredBuild: "10.0.22631.6199", Applicability: "confirmed_applicability"},
		},
	}
	plan := Build(in)
	if plan.Status != StatusNoFix || plan.Readiness != ReadinessNeedsInvestigation {
		t.Fatalf("ambiguous Windows KBs produced %s/%s: %+v", plan.Status, plan.Readiness, plan)
	}
	if len(plan.Guidance) != 0 {
		t.Fatalf("ambiguous Windows KBs produced guidance: %+v", plan.Guidance)
	}
}

func TestCuratedEdgeApplicationPlanIsVerifiedAndExact(t *testing.T) {
	in := InputFromUpdateCandidate(UpdateCandidateInput{
		Asset: "win11", Provider: "windows_app", Platform: "windows",
		UpdateID: "microsoft-edge:stable:x64", Revision: "159.0.4402.78",
		PackageName: "MicrosoftEdge", Product: "Microsoft Edge", Architecture: "x64",
		TargetVersion: "159.0.4402.78", InstalledVersion: "159.0.4402.55",
		Source: "edge_enterprise", Title: "Microsoft Edge 159.0.4402.78", Vendor: "Microsoft Corporation",
		Severity: "high", CVEs: []string{"CVE-2027-1080", "CVE-2027-1082"},
	})
	plan := Build(in)
	if plan.Kind != KindWindowsApplication || plan.Manager != "edge_enterprise" || plan.Platform != "windows" ||
		plan.Status != StatusVerified || plan.Readiness != ReadinessReady || plan.Target != "159.0.4402.78" ||
		plan.ApplicationID != "microsoft-edge" || plan.ApplicationChannel != "stable" || plan.PackageArchitecture != "x64" {
		t.Fatalf("curated Edge plan = %+v", plan)
	}
	if len(plan.Rollback) != 0 || plan.Restart.Required || plan.RecoveryNote == "" || len(plan.Warnings) == 0 || len(plan.Operational) == 0 {
		t.Fatalf("curated Edge rollback/restart/warnings missing: %+v", plan)
	}
	checkCommands := append(append([]Command{}, plan.Preflight...), plan.Verify...)
	for _, step := range plan.Guidance {
		checkCommands = append(checkCommands, step.Commands...)
	}
	for _, cmd := range checkCommands {
		joined := strings.Join(cmd.Lines, " ")
		if strings.Contains(strings.ToLower(joined), "download.microsoft.com/") || strings.Contains(strings.ToLower(joined), "invoke-webrequest") || strings.Contains(strings.ToLower(joined), "winget") {
			t.Fatalf("curated Edge plan contains arbitrary download/winget guidance: %+v", cmd)
		}
	}
	// Unknown/fabricated app target never becomes a verified managed plan.
	bad := InputFromUpdateCandidate(UpdateCandidateInput{
		Asset: "win11", Provider: "windows_app", Platform: "windows",
		UpdateID: "microsoft-edge:stable:x64", TargetVersion: "159.0.4402.99", InstalledVersion: "159.0.4402.55",
		PackageName: "MicrosoftEdge", Product: "Microsoft Edge", Architecture: "x64", Source: "edge_enterprise",
	})
	badPlan := Build(bad)
	if badPlan.Status == StatusVerified || badPlan.Readiness == ReadinessReady {
		t.Fatalf("unallowlisted Edge target planned as ready: %+v", badPlan)
	}
	// Already-current or newer installed version is not a downgrade plan.
	current := in
	current.InstalledVersion = "159.0.4402.78"
	currentPlan := Build(current)
	if currentPlan.Status == StatusVerified || currentPlan.Readiness == ReadinessReady {
		t.Fatalf("already-current Edge target planned: %+v", currentPlan)
	}
	// Generic WinGet desktop application guidance remains requires_review/winget.
	winget := Build(Input{
		Asset: "win11", OS: "windows", Product: "7-Zip", InstalledVersion: "23.0", FixedVersion: "24.0",
		Ecosystem: "Windows", Category: "desktop_application", Source: "NVD",
		Applicability: "confirmed_applicability", Confidence: "high",
	})
	if winget.Kind != KindWindowsApplication || winget.Manager != "winget" || winget.Status != StatusReview {
		t.Fatalf("generic winget plan changed: %+v", winget)
	}
}
