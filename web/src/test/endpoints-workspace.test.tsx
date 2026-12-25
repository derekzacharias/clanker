import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import Endpoints from "../pages/Endpoints";
import EndpointDetail from "../pages/EndpointDetail";
import { ToastProvider } from "../components/ui/Toast";

const calls: { url: string; method: string; body?: Record<string, unknown> }[] = [];
let role: "admin" | "viewer" = "admin";

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function baseRecord(i: number) {
  const active = i % 5 !== 0;
  const scanOnly = i % 17 === 0;
  return {
    id: scanOnly ? `AST-${String(i).padStart(4, "0")}` : `AGT-${String(i).padStart(4, "0")}`,
    endpoint_id: scanOnly ? `AST-${String(i).padStart(4, "0")}` : `AGT-${String(i).padStart(4, "0")}`,
    type: scanOnly ? "scan_only" : i === 3 ? "orphaned_agent" : "agent",
    identity_basis: scanOnly ? "host_only" : "enrolled_agent_id",
    identity_conflict: false,
    agent_id: scanOnly ? "" : `AGT-${String(i).padStart(4, "0")}`,
    agent_version: scanOnly ? "" : "0.5.1",
    capabilities: i === 0 ? ["update-refresh"] : [],
    host: i === 0 ? "fixture-endpoint-000" : i === 3 ? "failed-host-003" : scanOnly ? `scan-host-${i}` : `endpoint-${i}`,
    enrolled_hostname: scanOnly ? "" : `endpoint-${i}`,
    reported_hostname: i === 4 ? "renamed-host" : "",
    hostname_mismatch: i === 4,
    hostname_collision: i === 5,
    hostname_collision_with: i === 5 ? ["AGT-0006"] : [],
    reported_hostname_alt: undefined,
    lifecycle: i === 3 ? "decommissioned" : i === 4 ? "revoked" : scanOnly ? "scan_only" : "active",
    lifecycle_reason: i === 3 ? "agent_record_missing" : i === 4 ? "endpoint_revoked" : scanOnly ? "no_enrolled_agent" : "",
    connectivity: scanOnly ? "unknown" : active ? "offline" : "offline",
    connectivity_reason: scanOnly ? "not_enrolled" : i === 4 ? "endpoint_revoked" : "no_recent_activity",
    online: false,
    last_seen: i === 0 ? "2026-12-25T10:00:00Z" : undefined,
    last_assessment_at: i === 3 ? undefined : "2026-12-25T08:00:00Z",
    latest_report_id: i === 3 ? "SCAN-0003" : scanOnly ? `SCAN-SCAN-${i}` : `SCAN-${i}`,
    report_count: i === 3 ? 1 : scanOnly ? 1 : i === 2 ? 0 : 1,
    os: scanOnly ? "Debian" : i % 2 === 0 ? "Ubuntu" : "Windows",
    os_version: scanOnly ? "12" : i % 2 === 0 ? "24.04" : "11",
    os_family: scanOnly ? "debian" : i % 2 === 0 ? "debian" : "windows",
    arch: "amd64",
    assessment_status: i === 3 ? "incomplete" : i === 2 ? "unassessed" : "assessed",
    collection_status: i === 3 ? "incomplete" : i === 2 ? "unknown" : "complete",
    assessment_freshness: i === 2 ? "unknown" : "fresh",
    stale: false,
    compliance: i === 0 ? "non_compliant" : "unknown",
    freshness: i === 0 ? "fresh" : "unknown",
    updates: {
      endpoint_id: scanOnly ? `host:scan-host-${i}` : `agent:agt-${String(i).padStart(4, "0")}`,
      endpoint_id_alias: undefined,
      endpoint_id_value: undefined,
      endpoint_id_key: undefined,
      endpoint_id_placeholder: undefined,
      endpoint_id_hidden: undefined,
      endpoint_id_extra: undefined,
      endpoint_id_more: undefined,
      endpoint_id_none: undefined,
      endpoint_id_unknown: undefined,
      endpoint_id_null: undefined,
      endpoint_id_undefined: undefined,
      endpoint_id_empty: undefined,
      endpoint_id_missing: undefined,
      endpoint_id_default: undefined,
      endpoint_id_ok: undefined,
      endpoint_id_any: undefined,
      endpoint_id_all: undefined,
      endpoint_id_nonexistent: undefined,
      endpoint_id_optional: undefined,
      endpoint_id_required: undefined,
      endpoint_id_visible: undefined,
      endpoint_id_hidden2: undefined,
      endpoint_id_hidden3: undefined,
      endpoint_id_hidden4: undefined,
      endpoint_id_hidden5: undefined,
      host: i === 0 ? "fixture-endpoint-000" : scanOnly ? `scan-host-${i}` : `endpoint-${i}`,
      status: i === 0 ? "fresh_complete" : i === 3 ? "stale" : "unknown",
      freshness: i === 0 ? "fresh" : i === 3 ? "stale" : "unknown",
      reported: i === 0 || i === 3,
      stale: i !== 0,
      reason: i === 3 ? "source stale" : "no update observation",
      observed_at: i === 0 ? "2026-12-25T09:00:00Z" : undefined,
      counts: { total: i === 0 ? 1 : 0, offered: i === 0 ? 1 : 0, eligible: i === 0 ? 1 : 0, excluded: 0, hidden: 0, installed: 0, superseded: 0, unknown: 0 },
    },
    patch_status: i === 0 ? "blocked" : scanOnly ? "no_agent" : i === 3 ? "decommissioned" : "blocked",
    patch_eligible: false,
    patch_ready: i === 0,
    patch_eligibility_reason: i === 0 ? "old_agent_protocol" : scanOnly ? "no_enrolled_agent" : i === 3 ? "agent_record_missing" : "agent_opt_out",
    managed_patching: i === 0,
    reboot_pending: false,
    reboot_pending_known: i === 0,
    compliance_value: undefined,
    group: "unassigned",
    legacy_host_route_unambiguous: i !== 5,
    links: { self: `/api/endpoints/${scanOnly ? `AST-${String(i).padStart(4, "0")}` : `AGT-${String(i).padStart(4, "0")}`}` },
  };
}

function detailRecord(id: string) {
  if (id === "AST-scan") {
    return {
      ...baseRecord(17),
      id: "AST-scan",
      endpoint_id: "AST-scan",
      host: "scan-host-17",
      type: "scan_only",
      lifecycle: "scan_only",
      lifecycle_reason: "no_enrolled_agent",
      agent_id: "",
      capabilities: [],
      assessment_status: "assessed",
      latest_report_id: "SCAN-SCAN-17",
      patch_status: "no_agent",
      patch_eligibility_reason: "no_enrolled_agent",
      updates: { ...baseRecord(17).updates, reported: true, status: "unknown", freshness: "unknown", counts: { total: 0, offered: 0, eligible: 0, excluded: 0, hidden: 0, installed: 0, superseded: 0, unknown: 0 }, reason: "no update observation reported yet" },
      legacy_host_route_unambiguous: true,
      history: [],
    };
  }
  return {
    ...baseRecord(0),
    id,
    endpoint_id: id,
    host: "fixture-endpoint-000",
    lifecycle: "active",
    type: "agent",
    agent_id: "AGT-0000",
    capabilities: ["update-refresh"],
    managed_patching: true,
    patch_capability: undefined,
    patch_status: "blocked",
    patch_eligibility_reason: "old_agent_protocol",
    updates: {
      ...baseRecord(0).updates,
      reported: true,
      status: "fresh_complete",
      freshness: "fresh",
      endorsed: undefined,
      counts: { total: 1, offered: 1, eligible: 1, excluded: 0, hidden: 0, installed: 0, superseded: 0, unknown: 0 },
    },
    history: [{ report_id: "SCAN-0000", host: "fixture-endpoint-000", finished_at: "2026-12-25T08:00:00Z", mode: "local", tool_version: "fixture", findings: 0, actionable: 0, kev_count: 0 }],
  };
}

function installFetchMock() {
  calls.length = 0;
  const items = Array.from({ length: 30 }, (_, i) => baseRecord(i));
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), "http://localhost");
    const method = (init?.method ?? "GET").toUpperCase();
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
    if (url.pathname !== "/api/access/me") calls.push({ url: `${url.pathname}${url.search}`, method, body });
    if (url.pathname === "/api/access/me") {
      return jsonResponse({ authenticated: true, username: role, role, permissions: { read: true, write: role !== "viewer", admin: role === "admin" } });
    }
    if (url.pathname === "/api/patch/status") {
      return jsonResponse({ enabled: true, reason: "", max_concurrency: 4, participating_endpoints: 2, policy: { window_start_utc: "", window_minutes: 60, max_concurrency: 2, canary_count: 1, reboot_policy: "manual" } });
    }
    if (url.pathname === "/api/updates" && method === "GET") {
      return jsonResponse({ items: [], total: 0, page: 1, page_size: 1, pages: 1, counts: {}, generated: "2026-12-25T10:00:00Z", generated_at: "2026-12-25T10:00:00Z" });
    }
    if (url.pathname === "/api/patch/deployments/preview" && method === "POST") {
      return jsonResponse({ error: "not needed in this test", code: "test_preview" }, 500);
    }
    if (url.pathname === "/api/endpoints" && method === "GET") {
      const q = (url.searchParams.get("q") ?? "").toLowerCase();
      const osFamily = url.searchParams.get("os_family") ?? "";
      const failure = url.searchParams.get("failure") ?? "";
      const page = Math.max(1, Number(url.searchParams.get("page") ?? "1") || 1);
      const size = Number(url.searchParams.get("page_size") ?? "25") || 25;
      let filtered = items.filter((item) => {
        if (q && !`${item.host} ${item.os} ${item.patch_status} ${item.latest_report_id}`.toLowerCase().includes(q)) return false;
        if (osFamily && item.os_family !== osFamily) return false;
        if (failure === "true" && !(item.assessment_status === "incomplete" || item.identity_conflict)) return false;
        return true;
      });
      const total = filtered.length;
      const pages = Math.max(1, Math.ceil(total / size));
      const pageItems = filtered.slice((page - 1) * size, (page - 1) * size + size);
      return jsonResponse({
        items: pageItems, total, page, page_size: size, pages,
        counts: {
          total, lifecycle: { active: 24, scan_only: 2, decommissioned: 1, revoked: 1 }, connectivity: { offline: 28, unknown: 2 },
          patch_status: { blocked: 26, no_agent: 2, decommissioned: 1 }, assessment_status: { assessed: 27, unassessed: 1, incomplete: 1 },
          os_family: { debian: 15, windows: 15 }, freshness: { fresh: 1, unknown: 27 }, types: { agent: 28, scan_only: 2 },
          failure: items.filter((i) => i.assessment_status === "incomplete").length,
        },
        snapshot_version: "sha256:endpoint-snapshot",
        selection: {
          mode: "all_matching", criteria: {}, snapshot_version: "sha256:endpoint-snapshot", matching_count: total,
          query_token: "token", review_only: true, execution_authorization: false, notice: "review only",
        },
        criteria: {}, generated_at: "2026-12-25T10:00:00Z",
      });
    }
    if (url.pathname === "/api/endpoints/selection" && method === "POST") {
      const ids = (body?.ids as string[] | undefined) ?? [];
      const criteria = (body?.criteria as Record<string, unknown> | undefined) ?? {};
      const matched = body?.ids ? Array.from({ length: items.length }, (_, i) => baseRecord(i).id).filter((id) => ids.includes(id)) : Array.from({ length: items.length }, (_, i) => baseRecord(i).id);
      return jsonResponse({
        selection: { mode: body?.ids ? "explicit_ids" : "all_matching", criteria, snapshot_version: "sha256:endpoint-snapshot", matching_count: matched.length, review_only: true, execution_authorization: false, notice: "review" },
        requested_snapshot_version: body?.snapshot_version, current_snapshot_version: "sha256:endpoint-snapshot",
        drifted: false, drift_reasons: [], matched_count: matched.length, matched_endpoint_ids: matched,
        missing_endpoint_ids: [], review_only: true, execution_authorization: false,
      });
    }
    if (url.pathname === "/api/endpoints/AGT-0000" && method === "GET") {
      return jsonResponse({ ...detailRecord("AGT-0000"), endpoint: detailRecord("AGT-0000"), history: detailRecord("AGT-0000").history });
    }
    if (url.pathname === "/api/endpoints/AST-scan" && method === "GET") {
      const rec = detailRecord("AST-scan");
      return jsonResponse({ ...rec, endpoint: rec, history: [{ report_id: "SCAN-SCAN-17", host: "scan-host-17", finished_at: "2026-12-25T08:00:00Z", mode: "local", tool_version: "fixture", findings: 1, actionable: 1, kev_count: 0 }] });
    }
    if (url.pathname === "/api/agents" && method === "GET") {
      return jsonResponse({
        local: {}, endpoints: [],
        install: {
          published: true, version: "0.5.1", base_url: "https://example.test/releases/download/v0.5.1",
          requires_enroll_token: true, keeps_available: true,
          commands: { linux: "curl -fsSL https://example.test/install-agent.sh | bash -s -- --server https://guard.test --enroll-token <enroll-token>", macos: "mac command", windows: "powershell command" },
          oneoff_commands: { linux: "linux oneoff", macos: "mac oneoff", windows: "win oneoff" },
        },
        fleet: { server_url: "https://guard.test", reachable_window: "1m0s", count: 0, enrolled: [] },
      });
    }
    if (url.pathname === "/api/agents/enroll-token" && method === "POST") {
      return jsonResponse({
        enroll_token: "MINTED-TOKEN-123", expires_at: "2026-12-26T10:00:00Z", single_use: true,
        commands: { linux: "curl -fsSL https://example.test/install-agent.sh | bash -s -- --server https://guard.test --enroll-token MINTED-TOKEN-123", macos: "mac MINTED-TOKEN-123", windows: "win MINTED-TOKEN-123" },
        oneoff_commands: {},
      });
    }
    if (url.pathname === "/api/agents/AGT-0000/scan" && method === "POST") {
      return jsonResponse({ task: { id: "TASK-1", agent_id: "AGT-0000", kind: "scan", status: "queued", requested_at: "2026-12-25T10:00:00Z", attempts: 1 }, created: true });
    }
    if (url.pathname === "/api/agents/AGT-0000/update-refresh" && method === "POST") {
      return jsonResponse({ task: { id: "TASK-2", agent_id: "AGT-0000", kind: "update_refresh", status: "queued", requested_at: "2026-12-25T10:00:00Z", attempts: 1 }, created: true });
    }
    if (url.pathname === "/api/endpoints/AGT-0000" || url.pathname === "/api/agents/AGT-0000/events") {
      if (url.pathname.endsWith("/events")) {
        return jsonResponse({
          agent: { id: "AGT-0000", host: "fixture-endpoint-000", version: "0.5.1", state: "idle", revoked: false },
          tasks: [{ id: "TASK-PREV", agent_id: "AGT-0000", kind: "scan", status: "done", requested_at: "2026-12-25T08:00:00Z", attempts: 1 }],
          events: [{ at: "2026-12-25T08:00:00Z", state: "idle", phase: "done", percent: 100, message: "assessment complete" }],
        });
      }
    }
    if (url.pathname === "/api/updates/endpoints/AGT-0000") {
      return jsonResponse({
        endpoint_id: "agent:agt-0000", host: "fixture-endpoint-000", agent_id: "AGT-0000", status: "fresh_complete",
        sources: [{ endpoint_id: "agent:agt-0000", host: "fixture-endpoint-000", provider: "apt", platform: "debian", source: "ubuntu-main", status: "fresh_complete", freshness: "fresh", fresh: true, fresh_complete: true, observed_at: "2026-12-25T09:00:00Z", candidate_count: 1 }],
        items: [{ catalog_id: "UPD-1", endpoint_id: "agent:agt-0000", host: "fixture-endpoint-000", provider: "apt", platform: "debian", source: "ubuntu-main", source_status: "fresh_complete", freshness: "fresh", state: "offered", installed_version: "1.0", offered_version: "2.0-1", applicability: "eligible", eligible_for_deployment: true, observed_at: "2026-12-25T09:00:00Z", update_id: "fixture-agent-pkg", package_name: "fixture-agent-pkg", target_version: "2.0-1", title: "Update fixture-agent-pkg to 2.0-1", kb: "", cves: ["CVE-2026-9101"], disposition_state: "pending" }],
        total: 1, page: 1, page_size: 100, pages: 1, state_counts: { offered: 1 }, source_status_counts: { fresh_complete: 1 }, counts: {}, generated: "2026-12-25T10:00:00Z",
      });
    }
    if (url.pathname.startsWith("/api/updates/endpoints/")) {
      return jsonResponse({ endpoint_id: "host:scan", host: "scan-host-17", status: "unknown", sources: [{ endpoint_id: "host:scan", host: "scan-host-17", provider: "agent", platform: "unknown", source: "agent-report", status: "unknown", freshness: "unknown", fresh: false, fresh_complete: false, observed_at: "2026-12-25T09:00:00Z", reason: "no update observation reported yet", candidate_count: 0 }], items: [], total: 0, page: 1, page_size: 100, pages: 1, state_counts: {}, source_status_counts: {}, counts: {}, generated: "2026-12-25T10:00:00Z" });
    }
    if (url.pathname === "/api/assets/fixture-endpoint-000" && method === "GET") {
      return jsonResponse({
        host: "fixture-endpoint-000", asset: { hostname: "fixture-endpoint-000", os: "Ubuntu", os_version: "24.04" }, report_id: "SCAN-0000",
        last_scan: "2026-12-25T08:00:00Z", mode: "local", offline: false, packages: [{ name: "openssl", version: "3.0.11-1", ecosystem: "Ubuntu:24.04", source: "dpkg" }],
        package_count: 1, packages_truncated: false, findings: [], coverage: { packages_inspected: 1, packages_matched: 0, advisories_checked: 0, sources: [] },
        skipped: [], errors: [], policy: { fail_on: "high", fail_on_kev: false }, history: [],
      });
    }
    if (url.pathname === "/api/patch/operations") return jsonResponse({ items: [], total: 0 });
    if (url.pathname === "/api/fix-verify/receipts") return jsonResponse({ items: [], total: 0 });
    return jsonResponse({ error: "not found", code: "not_found" }, 404);
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

beforeEach(() => {
  role = "admin";
  window.history.replaceState({}, "", "/endpoints");
  installFetchMock();
});
afterEach(() => {
  document.documentElement.classList.remove("dark");
});

function renderEndpoints() {
  return render(<ToastProvider><Endpoints /></ToastProvider>);
}

describe("Endpoints workspace", () => {
  it("shows canonical endpoint rows, unknown not zero, scan-only and failure labels, filters and sorting via API", async () => {
    const user = userEvent.setup();
    renderEndpoints();
    await screen.findByText("fixture-endpoint-000");
    expect(screen.getAllByText(/30 endpoints/).length).toBeGreaterThan(0);
    const unassessedRow = screen.getByText("endpoint-2").closest("tr")!;
    expect(within(unassessedRow).getByText("Not assessed yet")).toBeInTheDocument();
    expect(within(unassessedRow).getByText("Unknown")).toBeInTheDocument();
    expect(within(unassessedRow).getByText("Blocked")).toBeInTheDocument();
    expect(within(unassessedRow).getByText("Unassigned")).toBeInTheDocument();
    const scanRow = screen.getByText("scan-host-17").closest("tr")!;
    expect(within(scanRow).getByText("Scan-only")).toBeInTheDocument();
    expect(within(scanRow).getByText("No agent")).toBeInTheDocument();
    const failedRow = screen.getByText("failed-host-003").closest("tr")!;
    expect(within(failedRow).getByText("Incomplete assessment")).toBeInTheDocument();
    expect(within(failedRow).getByText(/assessment incomplete/)).toBeInTheDocument();
    const renamedRow = screen.getByText("endpoint-4").closest("tr")!;
    expect(within(renamedRow).getByText(/Reports renamed-host/)).toBeInTheDocument();
    const collisionRow = screen.getByText("endpoint-5").closest("tr")!;
    expect(within(collisionRow).getByText("Name shared")).toBeInTheDocument();
    // Filters are API-driven and retained in URL.
    await user.click(screen.getByRole("button", { name: /^Filters/ }));
    await user.selectOptions(screen.getByLabelText("Operating system"), "windows");
    await waitFor(() => expect(window.location.search).toContain("os_family=windows"));
    await waitFor(() => expect(screen.queryByText("endpoint-2")).not.toBeInTheDocument());
    expect(screen.getByText("endpoint-1")).toBeInTheDocument();
    expect(calls.some((c) => c.url.includes("os_family=windows"))).toBe(true);
    await user.selectOptions(screen.getByLabelText("Operating system"), "");
    await user.selectOptions(screen.getByLabelText("Failure / attention"), "true");
    await waitFor(() => expect(screen.getByText("failed-host-003")).toBeInTheDocument());
    expect(screen.queryByText("fixture-endpoint-000")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    await screen.findByText("fixture-endpoint-000");
    // Sortable table header updates API sort parameter.
    await user.click(screen.getByRole("button", { name: "Sort by OS" }));
    await waitFor(() => expect(calls.some((c) => c.url.includes("sort=os"))).toBe(true));
    // Search with API query and empty filtered state + clear.
    await user.type(screen.getByLabelText(/Search endpoints/), "no-such-endpoint");
    await screen.findByText("No endpoints match these filters");
    await user.click(screen.getAllByRole("button", { name: "Clear filters" })[0]);
    await screen.findByText("fixture-endpoint-000");
  }, 20000);

  it("selects all matching across pages, excludes a row, reviews selection, and prevents viewer token creation", async () => {
    const user = userEvent.setup();
    const first = renderEndpoints();
    await screen.findByText("fixture-endpoint-000");
    await user.click(screen.getByRole("checkbox", { name: "Select all endpoints on this page" }));
    expect(screen.getAllByText(/25 endpoints selected/).length).toBeGreaterThan(0);
    await user.click(screen.getByRole("button", { name: "Select all 30 matching" }));
    expect(screen.getAllByText(/All 30 endpoints matching these filters are selected/).length).toBeGreaterThan(0);
    expect(window.location.search).toContain("ep_all=1");
    await user.click(screen.getByRole("button", { name: /Next/ }));
    await expect(screen.findByText("endpoint-25")).resolves.toBeInTheDocument();
    await user.click(screen.getByRole("checkbox", { name: "Select endpoint endpoint-25" }));
    expect(screen.getAllByText(/All 30 endpoints matching these filters are selected \(1 excluded\)/).length).toBeGreaterThan(0);
    expect(screen.getByRole("button", { name: "Deploy" })).toBeEnabled();
    expect(screen.getByText(/Deploy opens the shared read-only deployment wizard/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Deploy" }));
    const wizard = await screen.findByRole("dialog", { name: /Review and deploy updates/i });
    expect(within(wizard).getByRole("heading", { name: /1\. Confirm updates and endpoints/i })).toBeInTheDocument();
    expect(within(wizard).getAllByText(/all matching filter/i).length).toBeGreaterThan(0);
    expect(window.location.search).toContain("deploy=1");
    await user.click(within(wizard).getByRole("button", { name: "Close deployment wizard" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: /Review and deploy updates/i })).not.toBeInTheDocument());
    expect(window.location.search).not.toContain("deploy=1");
    await user.click(screen.getByRole("button", { name: "Review selection" }));
    const modal = await screen.findByRole("dialog", { name: "Review endpoint selection" });
    await within(modal).findByText("Selection matches current endpoint records");
    expect(within(modal).getByText(/selected population is read-only|read-only and does not authorize execution/)).toBeInTheDocument();
    expect(calls.some((c) => c.url === "/api/endpoints/selection" && c.method === "POST")).toBe(true);
    await user.click(within(modal).getByRole("button", { name: "Close review" }));
    await user.click(screen.getByRole("button", { name: "Clear" }));
    expect(window.location.search).not.toContain("ep_all");
    // Viewer can open Add endpoint but cannot mint an enrollment token.
    first.unmount();
    window.history.replaceState({}, "", "/endpoints");
    role = "viewer";
    installFetchMock();
    const second = renderEndpoints();
    await screen.findAllByText("fixture-endpoint-000");
    const addButtons = screen.getAllByRole("button", { name: "Add endpoint" });
    await user.click(addButtons[0]);
    const addDialog = await screen.findByRole("dialog", { name: "Add endpoint" });
    await within(addDialog).findByText(/Signed installers with expiring enrollment tokens/);
    expect(within(addDialog).getByText(/Creating enrollment tokens requires the administrator role/)).toBeInTheDocument();
    expect(within(addDialog).getByRole("button", { name: "Create enrollment token" })).toBeDisabled();
    second.unmount();
  }, 20000);

  it("adds an endpoint with signed install instructions and an expiring single-use token for admins", async () => {
    const user = userEvent.setup();
    renderEndpoints();
    await screen.findByText("fixture-endpoint-000");
    await user.click(screen.getAllByRole("button", { name: "Add endpoint" })[0]);
    const dialog = await screen.findByRole("dialog", { name: "Add endpoint" });
    await within(dialog).findByText(/Signed installers with expiring enrollment tokens/);
    expect(within(dialog).getByText(/SHA-256 checksum/)).toBeInTheDocument();
    expect(within(dialog).getByText(/--enroll-token <enroll-token>/)).toBeInTheDocument();
    await user.type(within(dialog).getByLabelText("Token label (optional)"), "test endpoint");
    await user.click(within(dialog).getByRole("button", { name: "Create enrollment token" }));
    await within(dialog).findByText("MINTED-TOKEN-123");
    expect(within(dialog).getByText(/Token expires/)).toBeInTheDocument();
    expect(within(dialog).getByText(/Single use:/)).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: "Copy enrollment token" })).toBeInTheDocument();
  }, 20000);

  it("opens endpoint detail from missing-updates route, requests safe actions, and blocks scan-only actions with visible reasons", async () => {
    const user = userEvent.setup();
    window.history.replaceState({}, "", "/endpoints/AGT-0000?tab=missing-updates");
    const { unmount } = render(<ToastProvider><EndpointDetail id="AGT-0000" /></ToastProvider>);
    await screen.findByText("fixture-endpoint-000");
    await waitFor(() => expect(screen.getByRole("tab", { name: "Missing updates" })).toHaveAttribute("aria-selected", "true"));
    expect(await screen.findByText(/Update fixture-agent-pkg to 2.0-1/)).toBeInTheDocument();
    expect(screen.getByText(/Eligible for deployment/)).toBeInTheDocument();
    expect(screen.getByText(/CVE-2026-9101/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Update fixture-agent-pkg/ })).toHaveAttribute("href", expect.stringContaining("/updates?q=fixture-agent-pkg&upd_open=UPD-1"));
    // Safe actions call the existing endpoint APIs.
    await user.click(screen.getByRole("button", { name: "Refresh updates" }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/agents/AGT-0000/update-refresh" && c.method === "POST")).toBe(true));
    await user.click(screen.getByRole("button", { name: "Run assessment" }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/agents/AGT-0000/scan" && c.method === "POST")).toBe(true));
    // Overview blocker explanation and diagnostics tabs.
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    expect(screen.getByText(/does not advertise a compatible patch capability/)).toBeInTheDocument();
    expect(screen.getByText(/Not eligible for patching/)).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "Installed updates & software" }));
    expect(await screen.findByText("openssl")).toBeInTheDocument();
    expect(screen.getByText("3.0.11-1")).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "Deployment history" }));
    expect(await screen.findByText(/No managed patch operations/)).toBeInTheDocument();
    expect(screen.getByText(/No verification receipts/)).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "Diagnostics" }));
    expect(await screen.findByText("TASK-PREV")).toBeInTheDocument();
    expect(screen.getByText("assessment complete")).toBeInTheDocument();
    expect(screen.getByText("SCAN-0000")).toBeInTheDocument();
    unmount();
    // Scan-only endpoints keep actions visible but disabled with an accessible reason.
    window.history.replaceState({}, "", "/endpoints/AST-scan");
    render(<ToastProvider><EndpointDetail id="AST-scan" /></ToastProvider>);
    await screen.findByText("scan-host-17");
    expect(screen.getByRole("button", { name: "Run assessment" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Refresh updates" })).toBeDisabled();
    expect(screen.getAllByText(/No enrolled agent exists for this scan-only or conflict record/).length).toBeGreaterThan(0);
    await user.click(screen.getByRole("tab", { name: "Missing updates" }));
    await screen.findByText(/Update evidence is not current/);
    expect(screen.getByText(/No current missing-update evidence/)).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "Diagnostics" }));
    expect(screen.getByText(/scan-only or historical record/)).toBeInTheDocument();
  }, 20000);
});
