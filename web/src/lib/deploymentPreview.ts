import type { PatchPolicy } from "./api";

/** Selection passed to the reusable deployment wizard from a workspace. */
export type DeploymentWizardSelection = {
  source: "updates" | "endpoints" | "fix-plan" | "shared";
  updateIds?: string[];
  updateFilter?: Record<string, string | number | boolean | undefined>;
  updateExcludeIds?: string[];
  endpointIds?: string[];
  endpointFilter?: Record<string, string | number | boolean | undefined>;
  endpointExcludeIds?: string[];
  endpointGroup?: string;
  previewId?: string;
};

export type FilterRecord = Record<string, string | number | boolean | undefined>;

export function listParam(raw: string | null | undefined): string[] {
  return (raw ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Update workbench filter represented in the Updates page URL. */
export function updateFilterFromParams(params: URLSearchParams): FilterRecord {
  const out: FilterRecord = {};
  const copy = (key: string, target = key) => {
    const value = params.get(key);
    if (value) out[target] = value;
  };
  copy("q");
  copy("platform");
  copy("vendor");
  copy("classification");
  copy("severity");
  copy("source");
  copy("group");
  copy("disposition");
  copy("kind");
  out.state = params.get("state") || "offered";
  if (params.get("overdue") === "1") out.overdue = true;
  if (params.get("critical_kev") === "1") out.critical_kev = true;
  if (params.get("kev") === "1") out.kev = true;
  if (["1", "true"].includes(params.get("urgent") ?? "")) out.urgent = true;
  return out;
}

/** Endpoint inventory filter represented in the Endpoints page URL. */
export function endpointFilterFromParams(params: URLSearchParams): FilterRecord {
  const out: FilterRecord = {};
  for (const key of ["q", "os_family", "connectivity", "freshness", "patch_status", "lifecycle", "compliance", "group"]) {
    const value = params.get(key);
    if (value && !(key === "group" && value === "all")) out[key] = value;
  }
  for (const key of ["reboot_pending", "failure", "needs_updates", "needs_attention"]) {
    const value = params.get(key);
    if (value === "true") out[key] = true;
    if (value === "false") out[key] = false;
  }
  return out;
}

export function localTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "Local time";
  } catch {
    return "Local time";
  }
}

export function formatLocalDateTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso || "Not set";
  try {
    return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(date);
  } catch {
    return date.toLocaleString();
  }
}

export function formatUTC(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso || "Not set";
  return `${date.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

export function toLocalInputValue(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

/** Suggested default start for a scheduled window, following the saved policy. */
export function defaultScheduledStart(policy?: PatchPolicy): string {
  const now = new Date();
  let start = new Date(now.getTime() + 5 * 60_000);
  const preferred = (policy?.window_start_utc ?? "").trim();
  const match = /^(\d{2}):(\d{2})$/.exec(preferred);
  if (match) {
    const h = Number(match[1]);
    const m = Number(match[2]);
    if (h >= 0 && h <= 23 && m >= 0 && m <= 59) {
      const candidate = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), h, m));
      if (candidate.getTime() <= now.getTime() + 60_000) candidate.setUTCDate(candidate.getUTCDate() + 1);
      start = candidate;
    }
  }
  return toLocalInputValue(start);
}

const EXCLUSION_REASON_LABELS: Record<string, string> = {
  endpoint_revoked: "Endpoint credential revoked",
  endpoint_decommissioned: "Endpoint decommissioned",
  endpoint_offline: "Endpoint offline",
  endpoint_not_opted_in: "Managed patching not enabled",
  endpoint_identity_conflict: "Endpoint identity conflict",
  no_enrolled_agent: "No enrolled agent",
  agent_record_missing: "Agent record missing",
  updates_unknown: "Updates not reported yet",
  updates_unreachable: "Update source unavailable",
  updates_unsupported: "Unsupported update source",
  updates_stale: "Stale update evidence",
  updates_partial: "Partial update evidence",
  source_stale: "Stale update evidence",
  source_partial: "Partial update evidence",
  source_unsupported: "Unsupported update source",
  source_unreachable: "Update source unavailable",
  source_unknown: "Unknown update evidence",
  update_excluded: "Update excluded by package policy",
  update_hidden: "Update hidden by the system",
  update_superseded: "Update superseded",
  update_installed: "Update already installed",
  update_unknown: "Update state unknown",
  disposition_held: "Update is held",
  disposition_declined: "Update is declined",
  not_offered: "Update not offered on this endpoint",
  unsupported_target: "Unsupported update target",
  plan_not_ready: "Plan not ready",
  duplicate_action_target: "Duplicate corrective action",
  agent_opt_out: "Agent opt-out",
  old_agent_protocol: "Agent upgrade required",
  missing_privilege: "Privileged service required",
  service_not_privileged: "Privileged service required",
  interactive_service: "Interactive session cannot patch unattended",
  unsupported_os: "Unsupported operating system",
  unsupported_manager: "Unsupported update manager",
  stale_source: "Update source stale",
  stale_update_data: "Update metadata stale",
  pending_conflict: "Pending reboot or conflict",
  unavailable_update: "Update unavailable",
  patch_disabled_server: "Server patching disabled",
  unknown_status: "Capability unknown",
};

export function exclusionReasonLabel(reason: string): string {
  if (!reason) return "Excluded";
  return EXCLUSION_REASON_LABELS[reason] ?? reason.replaceAll("_", " ");
}

export function sourceStatusLabel(status: string): string {
  switch (status) {
    case "fresh_complete":
      return "Fresh and complete";
    case "stale":
      return "Stale";
    case "partial":
      return "Partial";
    case "unreachable":
      return "Unavailable";
    case "unsupported":
      return "Unsupported";
    case "unknown":
      return "Unknown";
    default:
      return status ? status.replaceAll("_", " ") : "Unknown";
  }
}

export function updateStateLabel(state: string): string {
  switch (state) {
    case "offered":
      return "Offered";
    case "excluded":
      return "Excluded";
    case "hidden":
      return "Hidden";
    case "superseded":
      return "Superseded";
    case "installed":
      return "Installed";
    case "unknown":
      return "Unknown";
    default:
      return state ? state.replaceAll("_", " ") : "Unknown";
  }
}

export function rebootPolicyLabel(value: string): string {
  switch (value) {
    case "manual":
      return "Manual — an administrator restarts when ready";
    case "defer":
      return "Defer — report restart pending and never restart automatically";
    case "automatic":
      return "Automatic — allow a controlled restart inside the window when required";
    default:
      return value || "Manual";
  }
}

export function endpointLabel(target: { host?: string; endpoint_id?: string }): string {
  return target.host || target.endpoint_id || "Unknown endpoint";
}

export function updateLabel(target: {
  title?: string;
  package_name?: string;
  update_id?: string;
  target_version?: string;
  target_build?: string;
  kb?: string;
}): string {
  const name = target.title || target.package_name || target.update_id || "Update";
  const version = target.kb || target.target_version || target.target_build;
  return version && !name.toLowerCase().includes(version.toLowerCase()) ? `${name} · ${version}` : name;
}

/** Pull a typed conflict/diff payload out of an ApiError body without trusting its shape. */
export function conflictFromData(data: unknown): {
  code?: string;
  message?: string;
  diff?: import("./api").DeploymentPreviewDiff;
  existingDeploymentId?: string;
  expiresAt?: string;
  reason?: string;
} {
  if (!data || typeof data !== "object") return {};
  const raw = data as Record<string, unknown>;
  const diff = raw.diff && typeof raw.diff === "object" ? (raw.diff as import("./api").DeploymentPreviewDiff) : undefined;
  return {
    code: typeof raw.code === "string" ? raw.code : undefined,
    message: typeof raw.error === "string" ? raw.error : undefined,
    diff,
    existingDeploymentId: typeof raw.existing_deployment_id === "string"
      ? raw.existing_deployment_id
      : typeof raw.existing_campaign_id === "string"
        ? raw.existing_campaign_id
        : undefined,
    expiresAt: typeof raw.expires_at === "string" ? raw.expires_at : undefined,
    reason: typeof raw.reason === "string" ? raw.reason : undefined,
  };
}
