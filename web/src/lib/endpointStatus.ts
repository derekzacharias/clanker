import type { EndpointRecord } from "./api";

export function connectivityLabel(connectivity: string): string {
  switch (connectivity) {
    case "online":
      return "Online";
    case "offline":
      return "Offline";
    default:
      return "Unknown";
  }
}

export function connectivityTone(connectivity: string): string {
  switch (connectivity) {
    case "online":
      return "border-low/35 bg-low-soft text-low";
    case "offline":
      return "border-border-strong bg-surface-2 text-muted";
    default:
      return "border-unknown/40 bg-unknown-soft text-unknown";
  }
}

export function lifecycleLabel(record: Pick<EndpointRecord, "type" | "lifecycle" | "lifecycle_reason" | "identity_conflict">): string {
  if (record.identity_conflict) return "Identity conflict";
  switch (record.lifecycle) {
    case "active":
      return "Enrolled";
    case "revoked":
      return "Revoked";
    case "scan_only":
      return "Scan-only";
    case "decommissioned":
      return record.lifecycle_reason === "agent_record_missing" ? "Orphaned history" : "Decommissioned";
    default:
      return record.lifecycle ? record.lifecycle.replaceAll("_", " ") : "Unknown";
  }
}

export function lifecycleTone(record: Pick<EndpointRecord, "type" | "lifecycle" | "lifecycle_reason" | "identity_conflict">): string {
  if (record.identity_conflict) return "border-critical/35 bg-critical-soft text-critical";
  switch (record.lifecycle) {
    case "active":
      return "border-low/35 bg-low-soft text-low";
    case "revoked":
      return "border-critical/30 bg-critical-soft text-critical";
    case "scan_only":
      return "border-accent/30 bg-accent-soft text-accent";
    default:
      return "border-border-strong bg-surface-2 text-muted";
  }
}

export function patchStatusLabel(status: string): string {
  switch (status) {
    case "eligible":
      return "Patch ready";
    case "no_updates":
      return "No eligible updates";
    case "blocked":
      return "Blocked";
    case "stale":
      return "Stale evidence";
    case "unavailable":
      return "Update source unavailable";
    case "unknown":
      return "Needs update refresh";
    case "decommissioned":
      return "Decommissioned";
    case "no_agent":
      return "No agent";
    default:
      return status ? status.replaceAll("_", " ") : "Unknown";
  }
}

export function patchStatusTone(status: string): string {
  switch (status) {
    case "eligible":
      return "border-low/35 bg-low-soft text-low";
    case "no_updates":
      return "border-low/30 bg-surface-2 text-muted";
    case "blocked":
      return "border-high/35 bg-high-soft text-high";
    case "stale":
      return "border-high/35 bg-high-soft text-high";
    case "unavailable":
      return "border-critical/30 bg-critical-soft text-critical";
    case "decommissioned":
    case "no_agent":
      return "border-border-strong bg-surface-2 text-muted";
    default:
      return "border-unknown/40 bg-unknown-soft text-unknown";
  }
}

/** Plain-English explanation and next action for a stable eligibility reason code. */
export function patchBlockerExplanation(reason?: string): string {
  const code = reason ?? "";
  switch (code) {
    case "":
      return "";
    case "agent_opt_out":
    case "endpoint_not_opted_in":
      return "Managed patching is not enabled on this endpoint. Run `clanker-guard-agent managed-patching enable` on the device, then restart the agent service.";
    case "old_agent_protocol":
      return "This agent does not advertise a compatible patch capability (old protocol). Upgrade the agent so it reports capability status; it stays assessment-only until then.";
    case "missing_privilege":
    case "service_not_privileged":
      return "The agent is not running as the privileged managed service. Install the managed service explicitly with administrator/root rights.";
    case "interactive_service":
      return "The agent is running from an interactive logon or startup fallback. Install the background managed service so patching can run unattended with privileges.";
    case "unsupported_os":
      return "The endpoint OS is not supported by the requested managed update adapter. Use manual remediation or the supported platform adapter.";
    case "unsupported_manager":
      return "The endpoint does not support the requested native update manager. Review the endpoint's package manager and update source.";
    case "stale_source":
    case "source_unreachable":
      return "The endpoint cannot reach its trusted native update source. Check network/repository access and request a read-only update refresh.";
    case "stale_update_data":
      return "Update metadata is stale. Request a read-only update refresh before approving or deploying updates.";
    case "unavailable_update":
      return "The approved update is no longer offered by the trusted source. Refresh updates and review the current candidate.";
    case "pending_conflict":
      return "A pending patch conflict or restart must be resolved first. Review the endpoint's reboot state and recent deployment history.";
    case "patch_disabled_server":
      return "Managed patch execution is disabled on the server. An administrator must enable it explicitly before deployment.";
    case "no_fresh_update_evidence":
    case "update_source_unknown":
    case "no_update_observation":
      return "No fresh update evidence has been reported yet. Request a read-only update refresh; unknown evidence is never treated as up to date.";
    case "update_source_stale":
    case "update_source_partial":
      return "The last update refresh is stale or partial. Request a fresh read-only update refresh and review the evidence before acting.";
    case "update_source_unreachable":
      return "The endpoint's update source was unreachable. Check the native source/repository and request a fresh update refresh.";
    case "update_source_unsupported":
      return "The endpoint reported an unsupported update source or manager. Review Diagnostics for the reported collector error.";
    case "no_eligible_updates":
      return "No offered update is currently eligible for deployment on this endpoint.";
    case "no_enrolled_agent":
      return "This device has no enrolled agent, so it cannot receive assessments, update refreshes or managed operations. Use Add endpoint to enroll it.";
    case "endpoint_revoked":
      return "This endpoint credential is revoked. Re-enroll the device with a new enrollment token to restore management.";
    case "agent_record_missing":
      return "The agent enrollment record no longer exists; only historical records remain. Re-enroll the device if it is still in service.";
    case "removed_asset":
      return "This asset was removed from the active inventory. Historical records are retained for audit; re-enroll or rescan to restore it.";
    default:
      return `Eligibility is blocked (${code.replaceAll("_", " ")}). Open Diagnostics for details, then confirm agent capability and update source freshness.`;
  }
}

export function assessmentLabel(record: Pick<EndpointRecord, "assessment_status" | "collection_status" | "assessment_freshness">): string {
  switch (record.assessment_status) {
    case "assessed":
      return "Assessed";
    case "unassessed":
      return "Not assessed yet";
    case "stale":
      return "Assessment stale";
    case "incomplete":
      return "Incomplete assessment";
    case "unknown":
      return "Assessment unknown";
    default:
      return record.assessment_status ? record.assessment_status.replaceAll("_", " ") : "Unknown";
  }
}

export function assessmentTone(record: Pick<EndpointRecord, "assessment_status">): string {
  switch (record.assessment_status) {
    case "assessed":
      return "border-low/35 bg-low-soft text-low";
    case "stale":
    case "incomplete":
      return "border-high/35 bg-high-soft text-high";
    case "unknown":
      return "border-unknown/40 bg-unknown-soft text-unknown";
    default:
      return "border-border-strong bg-surface-2 text-muted";
  }
}

export function missingUpdatesText(record: Pick<EndpointRecord, "updates">): { text: string; detail?: string; unknown: boolean; stale: boolean } {
  const u = record.updates;
  if (!u?.reported) {
    return { text: "Unknown", detail: "No update evidence reported yet; unknown is never treated as clean.", unknown: true, stale: true };
  }
  const offered = u.counts?.offered ?? 0;
  const eligible = u.counts?.eligible ?? 0;
  if (u.status === "fresh_complete") {
    if (offered === 0) return { text: "Up to date", detail: "Fresh complete source reported no offered updates.", unknown: false, stale: false };
    const required = u.counts?.required_missing ?? 0;
    return {
      text: `${offered} missing`,
      detail: `${required} required under default policy · ${eligible} of ${offered} eligible for deployment`,
      unknown: false,
      stale: false,
    };
  }
  const label = u.status === "partial" ? "Partial evidence" : u.status === "stale" ? "Stale evidence" : u.status === "unreachable" ? "Source unreachable" : u.status === "unsupported" ? "Unsupported source" : "Unknown";
  if (offered > 0) {
    return { text: `${offered} reported`, detail: `${label} · ${eligible} eligible; not treated as current`, unknown: false, stale: true };
  }
  return { text: label, detail: "No fresh complete update evidence is available; unknown is never treated as 0.", unknown: u.status === "unknown", stale: true };
}

export function lastUpdatedAt(record: Pick<EndpointRecord, "updates" | "last_assessment_at" | "last_seen">): string | undefined {
  const stamps = [record.updates?.observed_at, record.last_assessment_at, record.last_seen].filter(Boolean) as string[];
  if (stamps.length === 0) return undefined;
  stamps.sort((a, b) => new Date(b).getTime() - new Date(a).getTime());
  return stamps[0];
}

export function endpointFailureReasons(record: Pick<EndpointRecord, "identity_conflict" | "assessment_status" | "updates">): string[] {
  const reasons: string[] = [];
  if (record.identity_conflict) reasons.push("identity conflict");
  if (["incomplete", "stale", "unknown"].includes(record.assessment_status)) reasons.push(`assessment ${record.assessment_status}`);
  if (["partial", "stale", "unsupported", "unreachable"].includes(record.updates?.status ?? "")) reasons.push(`update evidence ${record.updates.status.replaceAll("_", " ")}`);
  return reasons;
}
