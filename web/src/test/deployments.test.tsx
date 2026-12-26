import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import Deployments from "../pages/Deployments";
import { ToastProvider } from "../components/ui/Toast";

type Call = { url: string; method: string; body?: Record<string, unknown>; signal?: AbortSignal };

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

const nowMs = Date.now();

function campaign(overrides: Record<string, unknown> = {}) {
  return {
    id: "CAMP-ACTIVE",
    name: "December security rollout",
    state: "deploying",
    created_by: "admin",
    created_at: new Date(nowMs - 3600_000).toISOString(),
    updated_at: new Date(nowMs - 60_000).toISOString(),
    window_start: new Date(nowMs - 600_000).toISOString(),
    window_end: new Date(nowMs + 3600_000).toISOString(),
    max_concurrency: 2,
    canary_count: 1,
    reboot_policy: "manual",
    stop_on_failure: true,
    total_endpoints: 3,
    total_operations: 3,
    active_operations: 3,
    pending_operations: 1,
    running_operations: 1,
    verified_operations: 1,
    failed_operations: 1,
    reboot_required_operations: 1,
    needs_reconciliation_operations: 0,
    canary_endpoints: ["host-a"],
    canary_endpoint_ids: ["agt-a"],
    canary_actions: 1,
    canary_reboot_impact: 0,
    items: [
      { operation_id: "POP-1", batch: 1, position: 0 },
      { operation_id: "POP-2", batch: 2, position: 0 },
      { operation_id: "POP-3", batch: 2, position: 1 },
    ],
    ...overrides,
  };
}

const OP_FAILED = {
  id: "POP-1", attempt_id: "PAT-1", attempt_no: 1, action_id: "ACT-1", action_label: "Upgrade openssl on host-a",
  asset: "host-a", agent_id: "agt-a", platform: "debian", kind: "package_upgrade", manager: "apt",
  package_name: "openssl", installed_version: "1.0", target_version: "2.0", target_build: "", kb: "",
  restart_required: false, allow_reboot: false, state: "failed", requested_by: "admin",
  requested_at: new Date(nowMs - 3600_000).toISOString(), approved_by: "admin",
  window_start: new Date(nowMs - 600_000).toISOString(), window_end: new Date(nowMs + 3600_000).toISOString(),
  reboot_policy: "manual", campaign_id: "CAMP-ACTIVE", task_id: "TASK-1", attempts: 1,
  note: "installer failed dependency check", created_at: new Date(nowMs - 3600_000).toISOString(),
  updated_at: new Date(nowMs - 600_000).toISOString(),
  result: { status: "failed", healthy: false, note: "installer failed dependency check", before_version: "1.0" },
};
const OP_VERIFIED = {
  id: "POP-2", attempt_id: "PAT-2", attempt_no: 1, action_id: "ACT-2", action_label: "Upgrade curl on host-b",
  asset: "host-b", agent_id: "agt-b", platform: "debian", kind: "package_upgrade", manager: "apt",
  package_name: "curl", installed_version: "7.0", target_version: "8.0", target_build: "", kb: "",
  restart_required: true, allow_reboot: false, state: "verified", requested_by: "admin",
  requested_at: new Date(nowMs - 3600_000).toISOString(), approved_by: "admin",
  window_start: new Date(nowMs - 600_000).toISOString(), window_end: new Date(nowMs + 3600_000).toISOString(),
  reboot_policy: "manual", campaign_id: "CAMP-ACTIVE", task_id: "TASK-2", attempts: 1,
  created_at: new Date(nowMs - 3600_000).toISOString(), updated_at: new Date(nowMs - 300_000).toISOString(),
  result: { status: "done", healthy: true, before_version: "7.0", after_version: "8.0", note: "installed" },
};
const OP_NOOP = {
  ...OP_VERIFIED, id: "POP-3", attempt_id: "PAT-3", action_id: "ACT-3", action_label: "Upgrade bash on host-b",
  package_name: "bash", state: "applied",
};

const ATTEMPTS: Record<string, unknown[]> = {
  "POP-1": [{ id: "PAT-1", operation_id: "POP-1", attempt_no: 1, asset: "host-a", agent_id: "agt-a", platform: "debian", kind: "package_upgrade", manager: "apt", restart_required: false, allow_reboot: false, reboot_policy: "manual", state: "failed", change_outcome: "uncertain", note: "installer failed dependency check", created_at: new Date(nowMs - 3600_000).toISOString(), updated_at: new Date(nowMs - 600_000).toISOString() }],
  "POP-2": [{ id: "PAT-2", operation_id: "POP-2", attempt_no: 1, asset: "host-b", agent_id: "agt-b", platform: "debian", kind: "package_upgrade", manager: "apt", restart_required: true, allow_reboot: false, reboot_policy: "manual", state: "verified", change_outcome: "changed", before_version: "7.0", after_version: "8.0", result: { status: "done", healthy: true, before_version: "7.0", after_version: "8.0" }, created_at: new Date(nowMs - 3600_000).toISOString(), updated_at: new Date(nowMs - 300_000).toISOString() }],
  "POP-3": [{ id: "PAT-3", operation_id: "POP-3", attempt_no: 1, asset: "host-b", agent_id: "agt-b", platform: "debian", kind: "package_upgrade", manager: "apt", restart_required: false, allow_reboot: false, reboot_policy: "manual", state: "applied", change_outcome: "noop", before_version: "5.0", after_version: "5.0", result: { status: "done", healthy: true, already_applied: true }, created_at: new Date(nowMs - 3600_000).toISOString(), updated_at: new Date(nowMs - 300_000).toISOString() }],
};
const RECEIPT = {
  id: "VR-1", action_id: "ACT-2", attempt_id: "PAT-2", asset: "host-b", vulnerability_id: "CVE-2026-0001",
  product: "curl", action_label: "Upgrade curl on host-b", outcome: "verified",
  reason: "Assessment SCAN-2 declares complete packages evidence and no longer reports this finding.",
  evidence_scope: "packages", verification_report_id: "SCAN-2", verified_at: new Date(nowMs - 120_000).toISOString(),
  source: "report", created_at: new Date(nowMs - 120_000).toISOString(),
};

let calls: Call[] = [];
let admin = true;
let listMode: "normal" | "fail-after-first" = "normal";
let listCalls = 0;
let managedEnabled = true;
let hangNextList = false;

function installMock() {
  calls = [];
  listCalls = 0;
  let currentCampaign: ReturnType<typeof campaign> = campaign();
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), "http://localhost");
    const method = (init?.method ?? "GET").toUpperCase();
    const body = init?.body && method !== "GET" ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
    calls.push({ url: `${url.pathname}${url.search}`, method, body, signal: init?.signal ?? undefined });
    if (url.pathname === "/api/access/me") {
      return jsonResponse({ authenticated: true, username: admin ? "admin" : "viewer", role: admin ? "admin" : "viewer", permissions: { read: true, write: admin, admin } });
    }
    if (url.pathname === "/api/patch/status") {
      return jsonResponse({
        enabled: managedEnabled, reason: managedEnabled ? "" : "managed execution is disabled by default", max_concurrency: 4,
        participating_endpoints: 3, supported_kinds: [], policy: { window_start_utc: "", window_minutes: 60, max_concurrency: 2, canary_count: 1, reboot_policy: "manual" },
      });
    }
    if (url.pathname === "/api/patch/campaigns" && method === "GET") {
      if (hangNextList) {
        hangNextList = false;
        return await new Promise<Response>(() => {});
      }
      listCalls += 1;
      if (listMode === "fail-after-first" && listCalls >= 2) {
        return jsonResponse({ error: "campaign store temporarily unavailable", code: "patch_error" }, 503);
      }
      const scope = url.searchParams.get("scope") ?? "active";
      const cursor = url.searchParams.get("cursor") ?? "";
      const q = (url.searchParams.get("q") ?? "").toLowerCase();
      const allByScope: Record<string, unknown[]> = {
        active: [campaign()],
        scheduled: [campaign({ id: "CAMP-SCHED", name: "Tonight scheduled rollout", state: "approved", window_start: new Date(nowMs + 3600_000).toISOString(), window_end: new Date(nowMs + 7200_000).toISOString(), next_event_at: new Date(nowMs + 3600_000).toISOString(), running_operations: 0, verified_operations: 0, failed_operations: 0, reboot_required_operations: 0 })],
        history: [
          campaign({ id: "CAMP-OLD-FAIL", name: "Older failed deployment", state: "stopped", note: "batch 2 failed health check", window_start: new Date(nowMs - 86400_000).toISOString(), window_end: new Date(nowMs - 82800_000).toISOString(), running_operations: 0, verified_operations: 3, failed_operations: 2, reboot_required_operations: 1, active_operations: 0, pending_operations: 0, total_operations: 6, next_event_at: undefined }),
        ],
      };
      let items = allByScope[scope] ?? [];
      const state = url.searchParams.get("state") ?? "";
      if (state) items = items.filter((c) => (c as { state?: string }).state === state);
      if (q) items = items.filter((c) => JSON.stringify(c).toLowerCase().includes(q));
      if (cursor === "NEXT-CURSOR") items = [];
      const payload = {
        items,
        total: scope === "active" ? (cursor ? 26 : 26) : items.length,
        state_counts: scope === "active" ? { deploying: 1, paused: 0, approved: 25 } : {},
        scope_counts: { active: 26, scheduled: 1, history: 1 },
        next_cursor: scope === "active" && !cursor ? "NEXT-CURSOR" : undefined,
        limit: 25,
      };
      return jsonResponse(payload);
    }
    if (url.pathname === "/api/patch/campaigns/CAMP-ACTIVE" && method === "GET") {
      return jsonResponse({ campaign: currentCampaign });
    }
    if (url.pathname === "/api/patch/campaigns/CAMP-ACTIVE/pause" && method === "POST") {
      currentCampaign = campaign({ state: "paused", note: "paused by admin; 1 running installer allowed to finish" });
      return jsonResponse({ campaign: currentCampaign });
    }
    if (url.pathname === "/api/patch/campaigns/CAMP-ACTIVE/resume" && method === "POST") {
      currentCampaign = campaign({ state: "approved" });
      return jsonResponse({ campaign: currentCampaign });
    }
    if (url.pathname === "/api/patch/campaigns/CAMP-ACTIVE/cancel" && method === "POST") {
      currentCampaign = campaign({ state: "canceled", note: "canceled by admin; 1 running installer allowed to finish safely" });
      return jsonResponse({ campaign: currentCampaign });
    }
    if (url.pathname === "/api/patch/operations" && method === "GET") {
      if (url.searchParams.get("campaign_id") === "CAMP-ACTIVE") {
        return jsonResponse({ items: [OP_FAILED, OP_VERIFIED, OP_NOOP], total: 3, state_counts: {}, active: 1, endpoints: 2, limit: 500 });
      }
      return jsonResponse({ items: [], total: 0 });
    }
    if (url.pathname.match(/^\/api\/patch\/operations\/[^/]+\/attempts$/)) {
      const id = decodeURIComponent(url.pathname.split("/")[4]);
      return jsonResponse({ items: ATTEMPTS[id] ?? [], total: (ATTEMPTS[id] ?? []).length });
    }
    if (url.pathname.match(/^\/api\/patch\/operations\/[^/]+\/retry$/) && method === "POST") {
      return jsonResponse({ operation: { ...OP_FAILED, attempt_no: 2, state: "approved" } });
    }
    if (url.pathname.match(/^\/api\/patch\/operations\/[^/]+\/rollback$/) && method === "POST") {
      return jsonResponse({ operation: { ...OP_VERIFIED, id: "POP-ROLLBACK", kind: "rollback", original_operation_id: OP_VERIFIED.id } }, 201);
    }
    if (url.pathname === "/api/fix-verify/receipts" && method === "GET") {
      const action = url.searchParams.get("action") ?? "";
      return jsonResponse({ items: action === "ACT-2" ? [RECEIPT] : [], total: action === "ACT-2" ? 1 : 0 });
    }
    if (url.pathname === `/api/fix-verify/receipts/${RECEIPT.id}`) {
      return jsonResponse({ receipt: RECEIPT });
    }
    return jsonResponse({ error: "not found", code: "not_found" }, 404);
  }));
}

function renderDeployments(campaignId?: string) {
  return render(<ToastProvider><Deployments campaignId={campaignId} /></ToastProvider>);
}

beforeEach(() => {
  admin = true;
  managedEnabled = true;
  listMode = "normal";
  window.history.replaceState({}, "", "/deployments");
  installMock();
});
afterEach(() => {
  vi.useRealTimers();
  document.documentElement.classList.remove("dark");
});

describe("Deployments workspace", () => {
  it("lists active/scheduled/history with true server totals, filters, cursor pagination and running-safe state labels", async () => {
    const user = userEvent.setup();
    renderDeployments();
    await screen.findByText("December security rollout");
    expect(screen.getByRole("tab", { name: /Active \(26\)/ })).toHaveAttribute("aria-selected", "true");
    expect(screen.getByRole("tab", { name: /Scheduled \(1\)/ })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: /History \(1\)/ })).toBeInTheDocument();
    const table = screen.getByRole("table", { name: /Patch deployments/ });
    const rows = within(table).getAllByRole("row");
    const row = rows[1];
    expect(within(row).getByText("deploying · 1 running")).toBeInTheDocument();
    // Failed count drills into detail with state filter preserving route query.
    await user.click(within(row).getByRole("button", { name: /1 failed operations in December security rollout/ }));
    expect(window.location.search).toContain("campaign=CAMP-ACTIVE");
    expect(window.location.search).toContain("op_state=failed");
    expect(await screen.findByLabelText("Operation state")).toHaveValue("failed");
    await user.click(screen.getByRole("button", { name: /Back to deployments/i }));
    await screen.findByText("December security rollout");

    // Cursor pagination preserves tab/filter in URL.
    await user.click(screen.getByRole("button", { name: /Next/ }));
    expect(window.location.search).toContain("cursor=NEXT-CURSOR");
    expect(calls.some((c) => c.url.includes("cursor=NEXT-CURSOR"))).toBe(true);
    await user.click(screen.getByRole("button", { name: /Previous/ }));
    expect(window.location.search).not.toContain("cursor=NEXT-CURSOR");

    // Search is URL state and scope changes reset cursor.
    const search = screen.getByLabelText(/Search deployments/) as HTMLInputElement;
    await user.type(search, "December");
    await waitFor(() => expect(window.location.search).toContain("q=December"));
    await user.clear(search);
    await waitFor(() => expect(window.location.search).not.toContain("q=December"));
    await user.click(screen.getByRole("tab", { name: /History/ }));
    expect(window.location.search).toContain("tab=history");
    await waitFor(() => expect(screen.getByText("Older failed deployment")).toBeInTheDocument());
    expect(screen.getAllByText(/stopped/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/2 failed/)).toBeInTheDocument();
    // Switch to Scheduled and see exact next event.
    await user.click(screen.getByRole("tab", { name: /Scheduled/ }));
    expect(await screen.findByText("Tonight scheduled rollout")).toBeInTheDocument();
    const scheduledRow = within(screen.getByRole("table", { name: /Patch deployments/ })).getAllByRole("row")[1];
    expect(scheduledRow.textContent).not.toContain("—");
    // State filter + empty filtered state.
    await user.selectOptions(screen.getByLabelText("State"), "completed");
    expect(await screen.findByText("No deployments match these filters")).toBeInTheDocument();
    await user.click(screen.getAllByRole("button", { name: "Clear filters" })[0]);
    await screen.findByText("Tonight scheduled rollout");
  });

  it("groups detail by endpoint and update, shows attempts/results, immutable receipt links and rollback rules with reason", async () => {
    const user = userEvent.setup();
    window.history.replaceState({}, "", "/deployments?campaign=CAMP-ACTIVE");
    renderDeployments();
    await screen.findByText("December security rollout");
    // Grouped by endpoint host.
    expect(screen.getByRole("heading", { name: "host-a" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "host-b" })).toBeInTheDocument();
    // Pending reboot count tile drills down.
    const counts = screen.getByLabelText("Deployment counts");
    await user.click(within(counts).getByRole("button", { name: /Reboot required/ }));
    expect(window.location.search).toContain("op_state=reboot_required");
    await user.click(within(counts).getByRole("button", { name: /Total/ }));

    // Open verified operation drawer: explicit attempt state, changed outcome, immutable receipt link and receipt modal.
    const verifiedCard = screen.getByTestId("operation-POP-2");
    await user.click(within(verifiedCard).getByRole("button", { name: /Attempts & receipts/ }));
    const drawer = await screen.findByRole("dialog");
    expect((await within(drawer).findAllByText("verified")).length).toBeGreaterThan(0);
    expect(within(drawer).getAllByText(/changed/i).length).toBeGreaterThan(0);
    expect(within(drawer).getByText(/Batch 2 of 2/)).toBeInTheDocument();
    const receiptLink = await within(drawer).findByRole("link", { name: "Open in Verification" });
    expect(receiptLink).toHaveAttribute("href", "/remediation?tab=verification&receipt=VR-1");
    const viewReceipt = within(drawer).getByRole("button", { name: "View receipt" });
    await user.click(viewReceipt);
    const receiptDialog = await screen.findByRole("dialog", { name: /Immutable receipt VR-1/ });
    expect(within(receiptDialog).getAllByText(/SCAN-2/).length).toBeGreaterThan(0);
    await user.click(within(receiptDialog).getByRole("button", { name: "Close receipt" }));
    // Rollback eligible for changed healthy outcome; requires reason.
    const rollbackButton = within(drawer).getByRole("button", { name: /Rollback with reason/ });
    await user.click(rollbackButton);
    const rollbackDialog = await screen.findByRole("dialog", { name: /Rollback host-b/ });
    const submitRollback = within(rollbackDialog).getByRole("button", { name: /Create rollback operation/ });
    expect(submitRollback).toBeDisabled();
    await user.type(within(rollbackDialog).getByLabelText(/Reason \(required\)/), "regression detected in app");
    expect(submitRollback).toBeEnabled();
    await user.click(submitRollback);
    await waitFor(() => {
      const call = calls.find((c) => c.url === "/api/patch/operations/POP-2/rollback" && c.method === "POST");
      expect(call?.body).toEqual({ reason: "regression detected in app" });
    });

    // No-op operation shows explicit unavailable rollback reason.
    await user.click(within(screen.getByTestId("operation-POP-3")).getByRole("button", { name: /Attempts & receipts/ }));
    const noopDrawer = await screen.findByRole("dialog");
    expect(await within(noopDrawer).findAllByText(/Rollback unavailable: no observed change/i).then((v) => v.length)).toBeGreaterThan(0);
    expect(within(noopDrawer).queryByRole("button", { name: /Rollback with reason/ })).not.toBeInTheDocument();
  });

  it("retries only selected failed operations with an independent new preview/window and reason", async () => {
    const user = userEvent.setup();
    window.history.replaceState({}, "", "/deployments?campaign=CAMP-ACTIVE");
    renderDeployments();
    await screen.findByText("December security rollout");
    await screen.findByTestId("operation-POP-1");
    // Only failed operation is selectable for retry; successful verified operation is not.
    expect(within(screen.getByTestId("operation-POP-1")).getByRole("checkbox")).toBeInTheDocument();
    expect(within(screen.getByTestId("operation-POP-2")).queryByRole("checkbox")).not.toBeInTheDocument();
    await user.click(within(screen.getByTestId("operation-POP-1")).getByRole("checkbox", { name: /Select host-a/ }));
    expect(window.location.search).toContain("ops=POP-1");
    await user.click(screen.getByRole("button", { name: /Retry selected \(1\)/ }));
    const dialog = await screen.findByRole("dialog", { name: /Retry 1 failed operation/i });
    expect(within(dialog).getByText(/Independent authorization preview/i)).toBeInTheDocument();
    expect(within(dialog).getByText(/host-a ·/)).toBeInTheDocument();
    expect(within(dialog).getByText(/UTC:/)).toBeInTheDocument();
    const reason = within(dialog).getByLabelText("Reason (optional)") as HTMLInputElement;
    await user.clear(reason);
    await user.type(reason, "retry only failed host");
    await user.click(within(dialog).getByRole("button", { name: /Retry 1 operation/ }));
    await waitFor(() => {
      const retries = calls.filter((c) => c.url.endsWith("/retry") && c.method === "POST");
      expect(retries).toHaveLength(1);
      expect(retries[0].url).toBe("/api/patch/operations/POP-1/retry");
      expect(retries[0].body).toMatchObject({ reboot_policy: "manual", reason: "retry only failed host" });
      expect(String(retries[0].body?.window_start)).toMatch(/Z$/);
      expect(String(retries[0].body?.window_end)).toMatch(/Z$/);
    });
    expect(calls.some((c) => c.url.includes("POP-2/retry"))).toBe(false);
  });

  it("pauses, resumes only in-window and cancels with truthful in-flight installer messaging", async () => {
    const user = userEvent.setup();
    window.history.replaceState({}, "", "/deployments?campaign=CAMP-ACTIVE");
    renderDeployments();
    await screen.findByText("December security rollout");
    await user.click(screen.getByRole("button", { name: /^Pause$/ }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/patch/campaigns/CAMP-ACTIVE/pause" && c.method === "POST")).toBe(true));
    // Mock keeps running_operations=1 while paused; UI must not claim stopped.
    expect(await screen.findByText("paused · 1 installer still running")).toBeInTheDocument();
    const resume = screen.getByRole("button", { name: /^Resume$/ });
    expect(resume).toBeEnabled();
    await user.click(resume);
    await waitFor(() => expect(calls.some((c) => c.url === "/api/patch/campaigns/CAMP-ACTIVE/resume" && c.method === "POST")).toBe(true));
    await user.click(screen.getByRole("button", { name: /^Cancel$/ }));
    const confirm = await screen.findByRole("dialog", { name: /Cancel deployment "December security rollout"/ });
    expect(within(confirm).getByText(/running installer will finish and record its result/i)).toBeInTheDocument();
    await user.click(within(confirm).getByRole("button", { name: /Cancel deployment \(1 still running\)/ }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/patch/campaigns/CAMP-ACTIVE/cancel" && c.method === "POST")).toBe(true));
  });

  it("hides deployment mutations from viewers while keeping read-only detail and attempts visible", async () => {
    admin = false;
    const user = userEvent.setup();
    window.history.replaceState({}, "", "/deployments?campaign=CAMP-ACTIVE");
    renderDeployments();
    await screen.findByText("December security rollout");
    expect(screen.queryByRole("button", { name: /^Pause$/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Resume$/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /^Cancel$/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Retry selected/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
    await user.click(within(screen.getByTestId("operation-POP-2")).getByRole("button", { name: /Details/ }));
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
  });

  it("keeps last data on live refresh error with backoff and aborts in-flight refresh on unmount", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    listMode = "fail-after-first";
    const { unmount } = renderDeployments();
    await screen.findByText("December security rollout");
    // Advance past the 5s live-refresh interval to trigger the failing refresh.
    await act(async () => { await vi.advanceTimersByTimeAsync(5200); });
    expect(await screen.findByText(/Live refresh failed — showing the last loaded data/i)).toBeInTheDocument();
    expect(screen.getByText("December security rollout")).toBeInTheDocument();
    expect(screen.getByText(/Retrying automatically with backoff/i)).toBeInTheDocument();
    // Start one pending live refresh, then unmount to prove the in-flight request is aborted.
    hangNextList = true;
    await act(async () => { await vi.advanceTimersByTimeAsync(10500); });
    const lastCall = calls.filter((c) => c.url.startsWith("/api/patch/campaigns")).at(-1);
    unmount();
    expect(lastCall?.signal?.aborted).toBe(true);
  });
});
