package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/bgdnvk/clanker/internal/vuln/patchwire"
)

func TestManifestBoundAuthorizationDigestTargetAndExpiry(t *testing.T) {
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	expiry := now.Add(30 * time.Minute)
	makeOp := func() patchwire.Operation {
		op := patchwire.Operation{
			ID: "POP-1", AttemptID: "PAT-1", AgentID: "AGT-1", Asset: "host01",
			Platform: "debian", Kind: patchwire.KindPackageUpgrade, Manager: "apt",
			PackageName: "curl", InstalledVersion: "1.0", TargetVersion: "2.0",
			UpdateID: "curl", PackageArchitecture: "amd64",
			Authorization: &patchwire.Authorization{
				AttemptID: "PAT-1", OperationID: "POP-1", AgentID: "AGT-1", Asset: "host01",
				Status:      patchwire.AuthorizationStatusAuthorized,
				WindowStart: now.Add(-5 * time.Minute), WindowEnd: now.Add(time.Hour),
				RebootPolicy: "manual",
				ManifestID:   "PVW-1", ManifestDigest: "sha256:" + strings.Repeat("a", 64),
				ManifestExpiresAt: &expiry,
			},
		}
		op.Authorization.PayloadDigest = patchwire.ComputePayloadDigest(op)
		return op
	}
	op := makeOp()
	if err := ValidatePatchAuthorization(op, "AGT-1", now); err != nil {
		t.Fatalf("valid manifest payload rejected: %v", err)
	}
	tampered := op
	tampered.TargetVersion = "2.1"
	if err := ValidatePatchAuthorization(tampered, "AGT-1", now); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("tampered target accepted: %v", err)
	}
	wrongEndpoint := op
	wrongEndpoint.Authorization = &patchwire.Authorization{}
	*wrongEndpoint.Authorization = *op.Authorization
	if err := ValidatePatchAuthorization(wrongEndpoint, "AGT-2", now); err == nil || !strings.Contains(err.Error(), "different endpoint") {
		t.Fatalf("wrong endpoint accepted: %v", err)
	}
	expiredTime := now.Add(-time.Second)
	expired := makeOp()
	expired.Authorization.ManifestExpiresAt = &expiredTime
	expired.Authorization.PayloadDigest = patchwire.ComputePayloadDigest(expired)
	if err := ValidatePatchAuthorization(expired, "AGT-1", now); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired manifest accepted: %v", err)
	}
	missingExpiry := makeOp()
	missingExpiry.Authorization.ManifestExpiresAt = nil
	missingExpiry.Authorization.PayloadDigest = patchwire.ComputePayloadDigest(missingExpiry)
	if err := ValidatePatchAuthorization(missingExpiry, "AGT-1", now); err == nil || !strings.Contains(err.Error(), "missing digest or expiry") {
		t.Fatalf("missing manifest expiry accepted: %v", err)
	}
	missingDigest := makeOp()
	missingDigest.Authorization.PayloadDigest = ""
	if err := ValidatePatchAuthorization(missingDigest, "AGT-1", now); err == nil || !strings.Contains(err.Error(), "missing digest or expiry") {
		t.Fatalf("missing manifest digest accepted: %v", err)
	}
	// Legacy finding-derived authorization without manifest binding still
	// validates through the existing bindings and window checks.
	legacy := makeOp()
	legacy.Authorization.ManifestID = ""
	legacy.Authorization.ManifestDigest = ""
	legacy.Authorization.ManifestExpiresAt = nil
	legacy.Authorization.PayloadDigest = ""
	if err := ValidatePatchAuthorization(legacy, "AGT-1", now); err != nil {
		t.Fatalf("legacy authorization rejected: %v", err)
	}
}
