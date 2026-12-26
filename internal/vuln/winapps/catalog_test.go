package winapps

import (
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/model"
)

func TestEmbeddedEdgeCatalogIsExactAndNarrow(t *testing.T) {
	cat := Default()
	if cat.AppID != AppMicrosoftEdge || cat.DisplayName != EdgeDisplayName || cat.Channel != ChannelStable || cat.Architecture != ArchX64 {
		t.Fatalf("catalog identity = %+v", cat)
	}
	rel, ok := cat.FindRelease(AppMicrosoftEdge, ChannelStable, ArchX64, "159.0.4402.78")
	if !ok {
		t.Fatal("embedded catalog missing verified stable x64 release 159.0.4402.78")
	}
	if rel.SHA256 != "6790c7b0e428dae4900a1d140a5385f780217386eecf3afa1f5ae34a46adbd26" || rel.SizeBytes != 295714816 {
		t.Fatalf("catalog release metadata changed: %+v", rel)
	}
	if len(rel.CVEs) != 2 || rel.Severity != "high" {
		t.Fatalf("catalog CVE/severity metadata = %+v", rel)
	}
	if err := ValidateInstallerURL(rel.InstallerURL, ArchX64); err != nil {
		t.Fatalf("catalog installer URL failed validation: %v", err)
	}
	if _, ok := cat.FindRelease(AppMicrosoftEdge, "beta", ArchX64, rel.Version); ok {
		t.Fatal("catalog accepted an unsupported channel")
	}
}

func TestCatalogRejectsUntrustedMetadata(t *testing.T) {
	base := `{"schema_version":1,"app_id":"microsoft-edge","display_name":"Microsoft Edge","package_id":"MicrosoftEdge","source_url":"https://edgeupdates.microsoft.com/api/products?view=enterprise","channel":"stable","architecture":"x64","install_context":"machine","releases":[{"release_id":1,"version":"159.0.4402.78","channel":"stable","architecture":"x64","installer_url":"%s","sha256":"%s","size_bytes":100,"published_at":"2026-12-21T17:55:00Z","severity":"low","signer_organization":"Microsoft Corporation","signer_common_names":["Microsoft Corporation"]}]}`
	goodURL := "https://msedge.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/ebc5f4e8-0890-4f7a-9c48-c2bc1da1507f/MicrosoftEdgeEnterpriseX64.msi"
	goodHash := strings.Repeat("a", 64)
	raw := strings.Replace(base, "%s", goodURL, 1)
	raw = strings.Replace(raw, "%s", goodHash, 1)
	if _, err := Load([]byte(raw)); err != nil {
		t.Fatalf("valid fixture rejected: %v", err)
	}
	for name, bad := range map[string]string{
		"untrusted host": strings.Replace(raw, "msedge.sf.dl.delivery.mp.microsoft.com", "evil.example", 1),
		"http":           strings.Replace(raw, `"https://msedge`, `"http://msedge`, 1),
		"query":          strings.Replace(raw, ".msi", ".msi?x=1", 1),
		"bad hash":       strings.Replace(raw, goodHash, "zz", 1),
		"bad version":    strings.Replace(raw, "159.0.4402.78", "latest", 1),
		"beta channel":   strings.Replace(raw, `"channel":"stable","architecture"`, `"channel":"beta","architecture"`, 1),
	} {
		if _, err := Load([]byte(bad)); err == nil {
			t.Fatalf("%s metadata was accepted", name)
		}
	}
	for _, u := range []string{
		"http://msedge.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/ebc5f4e8-0890-4f7a-9c48-c2bc1da1507f/MicrosoftEdgeEnterpriseX64.msi",
		"https://evil.example/filestreamingservice/files/ebc5f4e8-0890-4f7a-9c48-c2bc1da1507f/MicrosoftEdgeEnterpriseX64.msi",
		"https://msedge.sf.dl.delivery.mp.microsoft.com/other/MicrosoftEdgeEnterpriseX64.msi",
		"https://user:pass@msedge.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/ebc5f4e8-0890-4f7a-9c48-c2bc1da1507f/MicrosoftEdgeEnterpriseX64.msi",
	} {
		if err := ValidateInstallerURL(u, ArchX64); err == nil {
			t.Fatalf("untrusted URL accepted: %s", u)
		}
	}
}

func TestEdgeVersionsIdentityAndSignerValidation(t *testing.T) {
	if CompareVersions("159.0.4402.55", "159.0.4402.78") >= 0 || CompareVersions("159.0.4402.78", "159.0.4402.78") != 0 {
		t.Fatal("numeric version comparison incorrect")
	}
	id := UpdateID(AppMicrosoftEdge, ChannelStable, ArchX64)
	app, channel, arch, err := ParseUpdateID(id)
	if err != nil || app != AppMicrosoftEdge || channel != ChannelStable || arch != ArchX64 {
		t.Fatalf("ParseUpdateID(%q) = %q %q %q %v", id, app, channel, arch, err)
	}
	if _, _, _, err := ParseUpdateID("microsoft-edge"); err == nil {
		t.Fatal("malformed update identity accepted")
	}
	subject := "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
	if !SignerAllowed(subject, "Microsoft Corporation", []string{"Microsoft Corporation", "Microsoft Windows"}) {
		t.Fatal("valid Microsoft signer rejected")
	}
	for _, bad := range []string{
		"CN=Contoso, O=Contoso",
		"CN=Microsoft Windows, O=Evil Corp",
		"CN=Microsoft Corporation",
		"",
	} {
		if SignerAllowed(bad, "Microsoft Corporation", []string{"Microsoft Corporation", "Microsoft Windows"}) {
			t.Fatalf("untrusted signer accepted: %q", bad)
		}
	}
}

func TestParseEdgeDetectionAndSnapshotStates(t *testing.T) {
	raw := []byte(`{"found":true,"version":"159.0.4402.55","channel":"stable","scope":"machine","arch":"x64","publisher":"Microsoft Corporation","path":"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe","running":false,"binary_signature_ok":true,"os_arch":"AMD64"}`)
	inst, osArch, err := ParseEdgeDetection(raw)
	if err != nil || !inst.Found || inst.Version != "159.0.4402.55" || osArch != "AMD64" || !inst.BinarySignatureOK {
		t.Fatalf("parsed detection = %+v os=%q err=%v", inst, osArch, err)
	}
	now := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)
	snap := EdgeUpdateSnapshot(inst, osArch, Default(), now)
	if snap.Provider != ProviderWindowsApp || snap.Platform != "windows" || snap.Source != EdgeSource ||
		snap.Status != model.UpdateSourceFreshComplete || len(snap.Candidates) != 1 {
		t.Fatalf("outdated Edge snapshot = %+v", snap)
	}
	c := snap.Candidates[0]
	if c.UpdateID != UpdateID(AppMicrosoftEdge, ChannelStable, ArchX64) || c.TargetVersion != "159.0.4402.78" ||
		c.InstalledVersion != "159.0.4402.55" || c.PackageName != EdgePackageID || c.Product != EdgeDisplayName ||
		len(c.CVEs) != 2 || c.Severity != "high" || c.ExpectedRestart {
		t.Fatalf("offered Edge candidate = %+v", c)
	}

	current := inst
	current.Version = "159.0.4402.78"
	currentSnap := EdgeUpdateSnapshot(current, osArch, Default(), now)
	if currentSnap.Status != model.UpdateSourceFreshComplete || len(currentSnap.Candidates) != 0 || currentSnap.InstalledVersion != "159.0.4402.78" {
		t.Fatalf("current Edge snapshot = %+v", currentSnap)
	}
	user := inst
	user.Scope = "user"
	if s := EdgeUpdateSnapshot(user, osArch, Default(), now); s.Status != model.UpdateSourceUnsupported || !strings.Contains(s.Reason, "per-user") {
		t.Fatalf("per-user snapshot = %+v", s)
	}
	beta := inst
	beta.Channel = "beta"
	if s := EdgeUpdateSnapshot(beta, osArch, Default(), now); s.Status != model.UpdateSourceUnsupported || !strings.Contains(s.Reason, "channel beta") {
		t.Fatalf("beta snapshot = %+v", s)
	}
	if s := EdgeUpdateSnapshot(inst, "ARM64", Default(), now); s.Status != model.UpdateSourceUnsupported || !strings.Contains(s.Reason, "ARM64") {
		t.Fatalf("ARM64 snapshot = %+v", s)
	}
	if s := EdgeUpdateSnapshot(InstalledEdge{}, osArch, Default(), now); s.Status != model.UpdateSourceUnsupported || !strings.Contains(s.Reason, "not installed") {
		t.Fatalf("missing Edge snapshot = %+v", s)
	}
	staleSnap := EdgeUpdateSnapshot(inst, osArch, Default(), now.Add(90*24*time.Hour))
	if staleSnap.Status != model.UpdateSourceStale || len(staleSnap.Candidates) != 1 || !IsStale(mustRelease(t), now.Add(90*24*time.Hour)) {
		t.Fatalf("stale snapshot = %+v", staleSnap)
	}
}

func mustRelease(t *testing.T) Release {
	t.Helper()
	rel, ok := Default().FindRelease(AppMicrosoftEdge, ChannelStable, ArchX64, "159.0.4402.78")
	if !ok {
		t.Fatal("release missing")
	}
	return rel
}

func TestValidateAndEnrichEdgeSnapshotFailsClosed(t *testing.T) {
	now := time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)
	rel := mustRelease(t)
	valid := model.UpdateSnapshot{
		Provider: ProviderWindowsApp, Platform: "windows", Source: EdgeSource, Status: model.UpdateSourceFreshComplete,
		Candidates: []model.UpdateCandidate{{
			UpdateID: UpdateID(AppMicrosoftEdge, ChannelStable, ArchX64), Revision: rel.Version,
			PackageName: EdgePackageID, Architecture: ArchX64, TargetVersion: rel.Version,
			InstalledVersion: "159.0.4402.55", State: model.UpdateStateOffered,
		}},
	}
	ValidateAndEnrichEdgeSnapshot(&valid, Default(), now)
	if valid.Status != model.UpdateSourceFreshComplete || len(valid.Candidates) != 1 || valid.Candidates[0].Title == "" || len(valid.Candidates[0].CVEs) != 2 {
		t.Fatalf("valid snapshot not enriched: %+v", valid)
	}
	forged := model.UpdateSnapshot{
		Provider: ProviderWindowsApp, Platform: "windows", Source: EdgeSource, Status: model.UpdateSourceFreshComplete,
		Candidates: []model.UpdateCandidate{{
			UpdateID:      UpdateID(AppMicrosoftEdge, ChannelStable, ArchX64),
			TargetVersion: "999.0.0.0", InstalledVersion: "159.0.4402.55", State: model.UpdateStateOffered,
		}},
	}
	ValidateAndEnrichEdgeSnapshot(&forged, Default(), now)
	if forged.Status != model.UpdateSourceUnsupported || len(forged.Candidates) != 0 || !strings.Contains(forged.Reason, "not_allowlisted") {
		t.Fatalf("forged target not rejected: %+v", forged)
	}
	already := model.UpdateSnapshot{
		Provider: ProviderWindowsApp, Platform: "windows", Source: EdgeSource, Status: model.UpdateSourceFreshComplete,
		Candidates: []model.UpdateCandidate{{
			UpdateID:      UpdateID(AppMicrosoftEdge, ChannelStable, ArchX64),
			TargetVersion: rel.Version, InstalledVersion: rel.Version, State: model.UpdateStateOffered,
		}},
	}
	ValidateAndEnrichEdgeSnapshot(&already, Default(), now)
	if already.Status != model.UpdateSourceFreshComplete || len(already.Candidates) != 0 {
		t.Fatalf("already-current claimed offer not cleared: %+v", already)
	}
	stale := valid
	ValidateAndEnrichEdgeSnapshot(&stale, Default(), now.Add(90*24*time.Hour))
	if stale.Status != model.UpdateSourceStale {
		t.Fatalf("stale server validation = %+v", stale)
	}
}
