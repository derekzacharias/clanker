package patchops

import (
	"testing"

	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
)

func TestWireCarriesUpdateIdentityAndPackageArchitecture(t *testing.T) {
	op := Operation{
		ID: "PAT-1", AgentID: "AGT-1", Asset: "rhel01", Platform: "rhel", Kind: patchwire.KindPackageUpgrade,
		Manager: "dnf", PackageName: "openssl", InstalledVersion: "1:3.0.7-27.el9",
		TargetVersion: "1:3.0.7-29.el9",
		PlanJSON:      `{"update_id":"openssl","update_revision":"1:3.0.7-29.el9","package_architecture":"x86_64"}`,
	}
	w := op.Wire()
	if w.UpdateID != "openssl" || w.RevisionNumber != 0 || w.PackageArchitecture != "x86_64" ||
		w.PackageName != "openssl" || w.TargetVersion != "1:3.0.7-29.el9" {
		t.Fatalf("wire update identity = %+v", w)
	}
	// Windows numeric revision propagates as well.
	win := Operation{
		ID: "PAT-2", AgentID: "AGT-2", Asset: "win01", Platform: "windows", Kind: patchwire.KindWindowsCumulative,
		Manager: "windows_update", KB: "KB5068865", TargetBuild: "10.0.22631.6199",
		PlanJSON: `{"update_id":"11111111-2222-3333-4444-555555555555","update_revision":"2"}`,
	}
	ww := win.Wire()
	if ww.UpdateID != "11111111-2222-3333-4444-555555555555" || ww.RevisionNumber != 2 {
		t.Fatalf("wire windows update identity = %+v", ww)
	}
}
