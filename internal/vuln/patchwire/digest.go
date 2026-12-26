package patchwire

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// protectedPayload is the canonical representation of every field that affects
// what an endpoint is authorized to execute and when. Field order is fixed so
// the encoding is deterministic across server and agent builds.
type protectedPayload struct {
	Version             int    `json:"v"`
	OperationID         string `json:"operation_id"`
	AttemptID           string `json:"attempt_id"`
	AgentID             string `json:"agent_id"`
	ActionID            string `json:"action_id,omitempty"`
	Asset               string `json:"asset"`
	Platform            string `json:"platform"`
	Kind                string `json:"kind"`
	Manager             string `json:"manager"`
	PackageName         string `json:"package_name,omitempty"`
	InstalledVersion    string `json:"installed_version,omitempty"`
	TargetVersion       string `json:"target_version,omitempty"`
	TargetBuild         string `json:"target_build,omitempty"`
	KB                  string `json:"kb,omitempty"`
	UpdateID            string `json:"update_id,omitempty"`
	RevisionNumber      int    `json:"revision_number,omitempty"`
	PackageArchitecture string `json:"package_architecture,omitempty"`
	ApplicationID       string `json:"application_id,omitempty"`
	ApplicationChannel  string `json:"application_channel,omitempty"`
	PreviousVersion     string `json:"previous_version,omitempty"`
	RestartRequired     bool   `json:"restart_required,omitempty"`
	AllowReboot         bool   `json:"allow_reboot,omitempty"`
	Rollback            bool   `json:"rollback,omitempty"`
	OriginalID          string `json:"original_operation_id,omitempty"`
	AuthAttemptID       string `json:"auth_attempt_id,omitempty"`
	AuthOperationID     string `json:"auth_operation_id,omitempty"`
	AuthAgentID         string `json:"auth_agent_id,omitempty"`
	AuthAsset           string `json:"auth_asset,omitempty"`
	AuthStatus          string `json:"auth_status,omitempty"`
	WindowStart         string `json:"window_start,omitempty"`
	WindowEnd           string `json:"window_end,omitempty"`
	AuthRebootPolicy    string `json:"auth_reboot_policy,omitempty"`
	AuthAllowReboot     bool   `json:"auth_allow_reboot,omitempty"`
	ManifestID          string `json:"manifest_id,omitempty"`
	ManifestDigest      string `json:"manifest_digest,omitempty"`
	ManifestExpiresAt   string `json:"manifest_expires_at,omitempty"`
}

func canonicalTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// ComputePayloadDigest returns the deterministic SHA-256 digest of the
// protected operation parameters and authorization bounds. It excludes the
// PayloadDigest field itself so signing and verification share one canonical
// encoding.
func ComputePayloadDigest(op Operation) string {
	doc := protectedPayload{
		Version:             1,
		OperationID:         op.ID,
		AttemptID:           op.AttemptID,
		AgentID:             op.AgentID,
		ActionID:            op.ActionID,
		Asset:               op.Asset,
		Platform:            op.Platform,
		Kind:                op.Kind,
		Manager:             op.Manager,
		PackageName:         op.PackageName,
		InstalledVersion:    op.InstalledVersion,
		TargetVersion:       op.TargetVersion,
		TargetBuild:         op.TargetBuild,
		KB:                  op.KB,
		UpdateID:            op.UpdateID,
		RevisionNumber:      op.RevisionNumber,
		PackageArchitecture: op.PackageArchitecture,
		ApplicationID:       op.ApplicationID,
		ApplicationChannel:  op.ApplicationChannel,
		PreviousVersion:     op.PreviousVersion,
		RestartRequired:     op.RestartRequired,
		AllowReboot:         op.AllowReboot,
		Rollback:            op.Rollback,
		OriginalID:          op.OriginalID,
	}
	if auth := op.Authorization; auth != nil {
		doc.AuthAttemptID = auth.AttemptID
		doc.AuthOperationID = auth.OperationID
		doc.AuthAgentID = auth.AgentID
		doc.AuthAsset = auth.Asset
		doc.AuthStatus = auth.Status
		doc.WindowStart = canonicalTime(auth.WindowStart)
		doc.WindowEnd = canonicalTime(auth.WindowEnd)
		doc.AuthRebootPolicy = auth.RebootPolicy
		doc.AuthAllowReboot = auth.AllowReboot
		doc.ManifestID = auth.ManifestID
		doc.ManifestDigest = auth.ManifestDigest
		if auth.ManifestExpiresAt != nil {
			doc.ManifestExpiresAt = canonicalTime(*auth.ManifestExpiresAt)
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}
