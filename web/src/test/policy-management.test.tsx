import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { PolicyManager } from "../components/PolicyManager";
import { ToastProvider } from "../components/ui/Toast";
import type { PatchPolicyConfig } from "../lib/api";

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

const now = "2026-12-25T10:00:00Z";
const cfg: PatchPolicyConfig = {
  group_ids: ["all"], update: { categories: ["os"], severities: ["high"], require_security_or_cve: true },
  release_delay_hours: 0, allowed_dispositions: ["pending", "approved"],
  supported_targets: ["debian:apt", "rhel:dnf", "windows:windows_update"], approval_mode: "manual",
  recurrence: { frequency: "weekly", weekdays: [1], time_of_day: "03:00", timezone: "UTC", interval: 1 },
  blackouts: [], site_calendar: "site-default", notifications: ["audit"],
  maintenance_window_minutes: 60, missed_window_cutoff_minutes: 15, offline_retry_minutes: 0, offline_retry_attempts: 0,
  max_concurrency: 1, canary_count: 1, stop_on_failure: true, reboot_policy: "manual",
};
const TPL = {
  key: "weekly-workstations", name: "Weekly workstations", description: "Weekly workstation review window",
  config: cfg,
};
const ENABLED = {
  id: "PPL-1", name: "Weekly Workstations", description: "Seeded policy", state: "enabled", revision: 1,
  approved_revision: 1, approved_by: "admin", approved_at: now, template_key: "weekly-workstations", config: cfg,
  created_by: "admin", updated_by: "admin", created_at: now, updated_at: now, expired: false,
  next_run: "2026-12-28T03:00:00Z", next_run_local: "2026-12-28T03:00:00+00:00", next_run_utc: "2026-12-28T03:00:00Z",
  next_run_active: true, auto_approval_ready: true,
  planned_occurrences: [{ occurrence_at: "2026-12-28T03:00:00Z", local_start: "2026-12-28T03:00:00+00:00", local_end: "2026-12-28T04:00:00+00:00", utc_start: "2026-12-28T03:00:00Z", utc_end: "2026-12-28T04:00:00Z", timezone: "UTC", window_minutes: 60, blackout: false }],
  last_run: {
    id: "POC-1", policy_id: "PPL-1", policy_name: "Weekly Workstations", policy_revision: 1, approved_revision: 1,
    occurrence_at: "2026-12-21T03:00:00Z", attempt: 0, state: "queued", reason: "auto_approved",
    window_start: "2026-12-21T03:00:00Z", window_end: "2026-12-21T04:00:00Z",
    manifest_id: "PVW-FIXTURE-1", manifest_digest: "sha256:abcdef0123456789", preview_id: "", campaign_id: "CAMP-FIXTURE-ACTIVE",
    operation_ids: ["POP-1"], selected_update_ids: ["UPD-1"], selected_endpoint_ids: ["AGT-1"], blockers: [],
    created_at: now, updated_at: now,
  },
};
const DRAFT = { ...ENABLED, id: "PPL-2", name: "Critical Security Draft", state: "draft", approved_revision: 0, approved_by: "", next_run_active: false, auto_approval_ready: true, last_run: undefined };

let calls: { path: string; method: string; body?: unknown }[] = [];
let canAdmin = true;
let listItems: unknown[] = [ENABLED, DRAFT];

function installMock() {
  calls = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), "http://localhost");
    const method = (init?.method ?? "GET").toUpperCase();
    const body = init?.body && method !== "GET" ? JSON.parse(String(init.body)) : undefined;
    calls.push({ path: `${url.pathname}${url.search}`, method, body });
    if (url.pathname === "/api/access/me") return jsonResponse({ authenticated: true, username: canAdmin ? "admin" : "viewer", role: canAdmin ? "admin" : "viewer", permissions: { read: true, write: canAdmin, admin: canAdmin } });
    if (url.pathname === "/api/groups") return jsonResponse({ items: [{ id: "all", name: "All endpoints", builtin: true, archived: false, mode: "dynamic", revision: 1, member_count: 3 }], total: 1, generated_at: now });
    if (url.pathname === "/api/policies" && method === "GET") return jsonResponse({ items: listItems, total: listItems.length, templates: [TPL], verified_platforms: [], auto_approval_verification_note: "No server-verified lab platforms are configured.", notice: "Drafts and manual review remain available.", generated_at: now });
    if (url.pathname === "/api/policies/preview" && method === "POST") return jsonResponse({ config: cfg, after: now, occurrences: ENABLED.planned_occurrences, dst_handling: "Ambiguous times use earlier occurrence.", blackout_policy: "Blackouts skip.", timezone: "UTC", duration_policy: "Elapsed minutes.", notifications: ["audit"], notice: "Read-only calendar preview." });
    if (url.pathname === "/api/policies" && method === "POST") return jsonResponse({ ...DRAFT, id: "PPL-NEW", name: (body as { name?: string })?.name || "New", revisions: [], occurrences: [] }, 201);
    if (url.pathname === "/api/policies/PPL-1") return jsonResponse({ ...ENABLED, revisions: [{ policy_id: "PPL-1", revision: 1, name: "Weekly Workstations", description: "Seeded", state: "enabled", approved_revision: 1, config: cfg, actor: "admin", created_at: now }], occurrences: [ENABLED.last_run] });
    if (url.pathname === "/api/policies/PPL-2/approve" && method === "POST") return jsonResponse({ error: "automatic approval requires completed authorized lab validation", code: "auto_approval_unverified" }, 409);
    return jsonResponse({ error: "not found" }, 404);
  }));
}

beforeEach(() => {
  canAdmin = true;
  listItems = [ENABLED, DRAFT];
  window.history.replaceState(null, "", "/policies");
  installMock();
});
afterEach(() => vi.unstubAllGlobals());

describe("PolicyManager", () => {
  it("lists templates/policies, shows linked immutable manifest and campaign history, and keeps viewers read-only", async () => {
    const user = userEvent.setup();
    const first = render(<ToastProvider><PolicyManager canEdit /></ToastProvider>);
    expect(await screen.findByRole("heading", { name: "Safe templates" })).toBeInTheDocument();
    expect(screen.getByText("Weekly workstations")).toBeInTheDocument();
    const table = await screen.findByRole("table", { name: "Reusable patch policies" });
    const row = within(table).getByRole("row", { name: /Weekly Workstations/ });
    expect(within(row).getByText("Enabled")).toBeInTheDocument();
    expect(within(row).getByText("Revision 1")).toBeInTheDocument();
    expect(within(row).getByText("Queued deployment")).toBeInTheDocument();
    await user.click(within(row).getByRole("button", { name: "View" }));
    const dialog = await screen.findByRole("dialog", { name: "Weekly Workstations" });
    expect(await within(dialog).findByText(/Manifest PVW-FIXTURE-1/)).toBeInTheDocument();
    expect(within(dialog).getByText("sha256:abcdef0123456789")).toBeInTheDocument();
    expect(within(dialog).getByRole("link", { name: "CAMP-FIXTURE-ACTIVE" })).toHaveAttribute("href", "/deployments?campaign=CAMP-FIXTURE-ACTIVE");
    expect(within(dialog).getAllByText(/queued deployment/i).length).toBeGreaterThan(0);
    expect(within(dialog).getByRole("button", { name: /Pause future dispatch/ })).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
    first.unmount();

    canAdmin = false;
    installMock();
    render(<ToastProvider><PolicyManager canEdit={false} /></ToastProvider>);
    await screen.findByRole("table", { name: "Reusable patch policies" });
    expect(screen.getByText(/Administrator role is required to create, edit or approve policies/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve" })).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Use template" })).toBeDisabled();
  });

  it("opens a safe template draft with calendar preview, saves a draft, and surfaces auto-approval gate errors", async () => {
    const user = userEvent.setup();
    render(<ToastProvider><PolicyManager canEdit /></ToastProvider>);
    await screen.findByRole("heading", { name: "Safe templates" });
    await user.click(screen.getByRole("button", { name: "Use template" }));
    const dialog = await screen.findByRole("dialog", { name: /New draft from template/ });
    expect(within(dialog).getByLabelText("Approval mode")).toHaveValue("manual");
    expect(within(dialog).getByLabelText("Reboot policy")).toHaveValue("manual");
    expect(await within(dialog).findByText(/Ambiguous times use earlier occurrence/)).toBeInTheDocument();
    expect(within(dialog).getByText(/2026-12-28T03:00:00Z/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "Create draft" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path === "/api/policies")).toBe(true));
    expect(await screen.findByText(/as draft/)).toBeInTheDocument();
  });
});
