import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import Updates from "../pages/Updates";
import { ToastProvider } from "../components/ui/Toast";

const itemBase = {
  provider: "apt", platform: "debian", architecture: "amd64", vendor: "Ubuntu",
  source: "ubuntu-main", classifications: ["Security Updates"], severity: "critical",
  first_seen: "2026-11-01T10:00:00Z", last_seen: "2026-11-28T10:00:00Z",
  release_date: "2026-11-20T00:00:00Z", supersedes: [], superseded_by: [],
  endpoint_count: 1, fresh_endpoint_count: 1, deployable_endpoint_count: 1,
  state_counts: { offered: 1 }, source_status_counts: { fresh_complete: 1 },
  endpoints: ["host-1"], operating_systems: ["Ubuntu 24.04"], deployable: true,
  disposition: { state: "pending", explicit: false },
  expected_restart: false, overdue: false, kind: "os", cves: [] as string[], kev: false, kev_cves: [] as string[],
  deadline: undefined as string | undefined, observations: undefined as unknown,
};

function makeItem(i: number) {
  if (i === 0) {
    return {
      ...itemBase,
      id: "UPD-openssl",
      identity_key: "openssl-identity",
      update_id: "openssl", revision: "1:3.0.13-1ubuntu3.9", package_name: "openssl",
      target_version: "1:3.0.13-1ubuntu3.9", title: "Update openssl to 1:3.0.13-1ubuntu3.9",
      severity: "critical", cves: ["CVE-2026-0001", "CVE-2026-0002"], kev: true, kev_cves: ["CVE-2026-0001"],
      endpoint_count: 300, fresh_endpoint_count: 300, deployable_endpoint_count: 300,
      endpoints: ["host-1", "host-2"], expected_restart: true, overdue: true,
      deadline: "2026-11-01T00:00:00Z",
      observations: [obsFixture("host-1", "eligible"), obsFixture("host-2", "stale")],
    };
  }
  if (i === 1) {
    return {
      ...itemBase,
      id: "UPD-curl",
      identity_key: "curl-identity",
      update_id: "curl", revision: "8.5.0-2ubuntu10.6", package_name: "curl",
      target_version: "8.5.0-2ubuntu10.6", title: "Update curl to 8.5.0-2ubuntu10.6",
      severity: "unknown", classifications: ["Updates"], cves: [], kev: false,
      endpoint_count: 3, fresh_endpoint_count: 2, deployable_endpoint_count: 2,
      endpoints: ["host-1", "host-2", "host-3"], source_status_counts: { fresh_complete: 2, stale: 1 },
      state_counts: { offered: 3 }, deadline: undefined, overdue: false,
    };
  }
  return {
    ...itemBase,
    id: `UPD-${i}`,
    identity_key: `pkg-${i}-identity`,
    update_id: `pkg-${i}`, revision: `1.0.${i}-1`, package_name: `pkg-${i}`,
    target_version: `1.0.${i}-1`, title: `Update pkg-${i} to 1.0.${i}-1`,
    severity: i % 3 === 0 ? "high" : i % 3 === 1 ? "medium" : "low",
    cves: [`CVE-2026-10${String(i).padStart(2, "0")}`],
    endpoint_count: 1, fresh_endpoint_count: 1, deployable_endpoint_count: 1,
    endpoints: [`host-${i}`], source_status_counts: { fresh_complete: 1 },
  };
}

function obsFixture(host: string, mode: "eligible" | "stale" | "unknown" | "excluded") {
  return {
    catalog_id: "UPD-openssl", provider: "apt", platform: "debian", source: "ubuntu-main",
    endpoint_id: `host:${host}`, host, endpoint_os: "Ubuntu 24.04",
    source_status: mode === "stale" ? "stale" : mode === "unknown" ? "unknown" : "fresh_complete",
    freshness: mode === "stale" ? "stale" : mode === "unknown" ? "unknown" : "fresh",
    state: mode === "excluded" ? "excluded" : "offered",
    installed_version: "1.0", offered_version: "1:3.0.13-1ubuntu3.9",
    applicability: "eligible", expected_restart: true, observed_at: "2026-11-28T10:00:00Z",
    eligible_for_deployment: mode === "eligible",
    blocked_reason: mode === "eligible" ? undefined : mode === "stale" ? "source_stale" : mode === "excluded" ? "update_state_excluded" : "source_unknown",
    disposition_state: "pending",
  };
}

const detailItem = {
  ...makeItem(0),
  observations: [
    obsFixture("web-eligible", "eligible"),
    obsFixture("web-stale", "stale"),
    obsFixture("web-unknown", "unknown"),
    obsFixture("web-excluded", "excluded"),
  ],
};
const DETAIL = {
  ...detailItem,
  item: detailItem,
  sources: [{
    endpoint_id: "host:web-eligible", host: "web-eligible", provider: "apt", platform: "debian",
    source: "ubuntu-main", status: "fresh_complete", freshness: "fresh", fresh: true, fresh_complete: true,
    observed_at: "2026-11-28T10:00:00Z", candidate_count: 4,
  }],
  dispositions: [],
};

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

let role: "admin" | "viewer" = "admin";
let mutationRequests: { url: string; method: string; body: Record<string, unknown> }[] = [];
let listRequests: string[] = [];
let failListOnce = false;

function installFetchMock() {
  const items = Array.from({ length: 30 }, (_, i) => makeItem(i));
  mutationRequests = [];
  listRequests = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), "http://localhost");
    const method = (init?.method ?? "GET").toUpperCase();
    if (url.pathname === "/api/access/me") {
      return jsonResponse({
        authenticated: true, username: role, role,
        permissions: { read: true, write: role !== "viewer", admin: role === "admin" },
      });
    }
    if (url.pathname === "/api/patch/status") {
      return jsonResponse({
        enabled: true, reason: "", max_concurrency: 4, participating_endpoints: 2, opted_in_endpoints: 2, blocked_endpoints: {},
        supported_kinds: ["package_upgrade"], policy: { window_start_utc: "", window_minutes: 60, max_concurrency: 2, canary_count: 1, reboot_policy: "manual" },
      });
    }
    if (url.pathname === "/api/patch/deployments/preview" && method === "POST") {
      return jsonResponse({ error: "not needed in this test", code: "test_preview" }, 500);
    }
    if (url.pathname === "/api/endpoints") {
      const q = (url.searchParams.get("q") ?? "").toLowerCase();
      const options = [
        { id: "AGT-1", host: "web-eligible", lifecycle: "active", type: "agent" },
        { id: "AGT-2", host: "web-stale", lifecycle: "active", type: "agent" },
      ].filter((o) => !q || o.host.includes(q));
      return jsonResponse({ items: options, total: options.length });
    }
    if (url.pathname === "/api/updates" && method === "GET") {
      listRequests.push(url.search);
      if (failListOnce) {
        failListOnce = false;
        return jsonResponse({ error: "temporarily unavailable", code: "updates_error" }, 503);
      }
      const q = (url.searchParams.get("q") ?? "").toLowerCase();
      const criticalKev = ["1", "true"].includes(url.searchParams.get("critical_kev") ?? "");
      const disposition = url.searchParams.get("disposition") ?? "";
      const page = Math.max(1, Number(url.searchParams.get("page") ?? "1") || 1);
      const size = Number(url.searchParams.get("page_size") ?? "25") || 25;
      let filtered = items.filter((item) => {
        if (criticalKev && !(item.severity === "critical" || item.kev)) return false;
        if (disposition && item.disposition.state !== disposition) return false;
        if (q) {
          const blob = `${item.title} ${item.package_name} ${item.update_id} ${item.cves.join(" ")} ${item.endpoints.join(" ")}`.toLowerCase();
          if (!blob.includes(q)) return false;
        }
        return true;
      });
      const total = filtered.length;
      const pages = Math.max(1, Math.ceil(total / size));
      const start = (page - 1) * size;
      filtered = filtered.slice(start, start + size);
      const byPlatform: Record<string, number> = {};
      const byDisposition: Record<string, number> = {};
      const bySeverity: Record<string, number> = {};
      const byState: Record<string, number> = {};
      const bySourceStatus: Record<string, number> = {};
      const byKind: Record<string, number> = {};
      for (const item of items.slice(0, total)) {
        byPlatform[item.platform] = (byPlatform[item.platform] ?? 0) + 1;
        byDisposition[item.disposition.state] = (byDisposition[item.disposition.state] ?? 0) + 1;
        bySeverity[item.severity] = (bySeverity[item.severity] ?? 0) + 1;
        byKind[item.kind] = (byKind[item.kind] ?? 0) + 1;
        for (const [k, v] of Object.entries(item.state_counts)) byState[k] = (byState[k] ?? 0) + v;
        for (const [k, v] of Object.entries(item.source_status_counts)) bySourceStatus[k] = (bySourceStatus[k] ?? 0) + v;
      }
      return jsonResponse({
        items: filtered, total, page, page_size: size, pages,
        counts: {
          updates: total, endpoints: 330, observations: 4, cves: 29,
          kev: 1, critical: 1, overdue: 1, reboot_required: 12, with_cves: 29, non_security: 1,
          pending_approval: 30, approved: 0, held: 0, declined: 0, mixed: 0, critical_or_kev: 1,
          by_severity: bySeverity, by_state: byState, by_source_status: bySourceStatus,
          by_disposition: byDisposition, by_platform: byPlatform, by_vendor: {}, by_classification: {}, by_kind: byKind,
        },
        filters: {}, generated: "2026-11-28T12:00:00Z",
      });
    }
    if (url.pathname.startsWith("/api/updates/") && url.pathname.endsWith("/disposition") && method === "PUT") {
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      mutationRequests.push({ url: url.pathname, method, body });
      const id = decodeURIComponent(url.pathname.split("/")[3]);
      return jsonResponse({
        disposition: {
          id: "DSP-1", catalog_id: id, identity_key: "openssl-identity", scope_type: (body.scope as { type: string }).type,
          scope_value: (body.scope as { value?: string }).value ?? "", state: body.state, reason: body.reason,
          actor: "admin", policy_revision: "policy-v1:test", version: 1, created_at: "2026-11-28T12:00:00Z",
          updated_at: "2026-11-28T12:00:00Z", effective_state: body.state,
        },
        created: true, unchanged: false, tasks_created: 0, approval_is_not_deployment_authorization: true,
      });
    }
    if (url.pathname === "/api/updates/dispositions/bulk" && method === "POST") {
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      mutationRequests.push({ url: url.pathname, method, body });
      const selected = body.mode === "all_matching" ? 30 - ((body.exclude_ids as string[] | undefined)?.length ?? 0) : (body.update_ids as string[]).length;
      return jsonResponse({
        total: selected, created: selected, updated: 0, unchanged: 0, tasks_created: 0,
        results: [],
      });
    }
    if (url.pathname.startsWith("/api/updates/") && method === "GET") {
      return jsonResponse(DETAIL);
    }
    if (url.pathname.startsWith("/api/update-dispositions/")) {
      return jsonResponse({ update_id: "UPD-openssl", disposition: DETAIL.disposition, items: [] });
    }
    return jsonResponse({ error: "not found", code: "not_found" }, 404);
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function renderUpdates() {
  return render(
    <ToastProvider>
      <Updates />
    </ToastProvider>,
  );
}

beforeEach(() => {
  role = "admin";
  failListOnce = false;
  window.history.replaceState({}, "", "/updates");
  installFetchMock();
});

afterEach(() => {
  document.documentElement.classList.remove("dark");
});

describe("Updates workspace", () => {
  it("groups updates, keeps CVE-less updates visible, and exposes optional columns and quick filters", async () => {
    const user = userEvent.setup();
    renderUpdates();
    await screen.findByText("Update openssl to 1:3.0.13-1ubuntu3.9");
    // 300 endpoints grouped under one update row.
    const opensslRow = screen.getByText("Update openssl to 1:3.0.13-1ubuntu3.9").closest("tr")!;
    expect(within(opensslRow).getByText("300")).toBeInTheDocument();
    expect(within(opensslRow).getByText("Restart required")).toBeInTheDocument();
    expect(within(opensslRow).getByText("Pending approval")).toBeInTheDocument();
    // CVE-less/non-security update remains visible with explicit unknown severity.
    const curlRow = screen.getByText("Update curl to 8.5.0-2ubuntu10.6").closest("tr")!;
    expect(within(curlRow).getByText("Unknown")).toBeInTheDocument();
    expect(within(curlRow).getByText("3")).toBeInTheDocument();
    expect(within(curlRow).getByText("2 eligible")).toBeInTheDocument();
    expect(within(curlRow).getByText("Evidence needs review")).toBeInTheDocument();
    // Optional CVE/KEV column starts hidden and can be enabled; state survives in URL.
    expect(screen.queryByText("CVE-2026-0001")).not.toBeInTheDocument();
    await user.click(screen.getByText("Optional columns"));
    await user.click(screen.getByRole("checkbox", { name: "CVE / KEV" }));
    expect(screen.getAllByText(/CVE-2026-0001/).length).toBeGreaterThan(0);
    expect(screen.getByText("No CVE listed")).toBeInTheDocument();
    expect(window.location.search).toContain("cols=cve");
    // Quick filter comes from the API and retains the filter in the URL.
    await user.click(screen.getByRole("button", { name: "Critical / KEV" }));
    await waitFor(() => expect(screen.queryByText("Update curl to 8.5.0-2ubuntu10.6")).not.toBeInTheDocument());
    expect(screen.getByText("Update openssl to 1:3.0.13-1ubuntu3.9")).toBeInTheDocument();
    expect(window.location.search).toContain("critical_kev=1");
    expect(listRequests.some((q) => q.includes("critical_kev=true"))).toBe(true);
  });

  it("selects all matching across pages, excludes a row, and submits one bulk disposition without creating tasks", async () => {
    const user = userEvent.setup();
    renderUpdates();
    await screen.findByText("Update openssl to 1:3.0.13-1ubuntu3.9");
    await user.click(screen.getByRole("checkbox", { name: "Select all updates on this page" }));
    expect(screen.getAllByText(/25 updates selected/).length).toBeGreaterThan(0);
    await user.click(screen.getByRole("button", { name: "Select all 30 matching" }));
    expect(screen.getAllByText(/All 30 updates matching these filters are selected/).length).toBeGreaterThan(0);
    expect(window.location.search).toContain("upd_all=1");
    await user.click(screen.getByRole("button", { name: /Next/ }));
    await screen.findByText("Update pkg-25 to 1.0.25-1");
    // Unchecking a row in all-matching mode records an exclusion and keeps 29 selected.
    await user.click(screen.getByRole("checkbox", { name: "Select pkg-25 1.0.25-1" }));
    expect(screen.getAllByText(/All 30 updates matching these filters are selected \(1 excluded\)/).length).toBeGreaterThan(0);
    const reviewDeploy = screen.getByRole("button", { name: "Review & deploy" });
    expect(reviewDeploy).toBeEnabled();
    expect(screen.getByText(/no campaign, operation or endpoint task is created until you approve the frozen preview/i)).toBeInTheDocument();
    await user.click(reviewDeploy);
    const wizard = await screen.findByRole("dialog", { name: /Review and deploy updates/i });
    expect(within(wizard).getByRole("heading", { name: /1\. Confirm updates and endpoints/i })).toBeInTheDocument();
    expect(within(wizard).getAllByText(/all matching filter/i).length).toBeGreaterThan(0);
    await user.click(within(wizard).getByRole("button", { name: "Close deployment wizard" }));
    await waitFor(() => expect(screen.queryByRole("dialog", { name: /Review and deploy updates/i })).not.toBeInTheDocument());
    await user.click(screen.getByRole("button", { name: /^Approve$/ }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getAllByText(/Approve 29 updates/).length).toBeGreaterThan(0);
    expect(within(dialog).getByText(/never creates a patch task or campaign/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: /Approve 29 updates/ }));
    await waitFor(() => expect(mutationRequests.length).toBe(1));
    const req = mutationRequests[0];
    expect(req.method).toBe("POST");
    expect(req.url).toBe("/api/updates/dispositions/bulk");
    expect(req.body).toMatchObject({
      mode: "all_matching",
      exclude_ids: ["UPD-25"],
      state: "approved",
      scope: { type: "global" },
    });
    expect(req.body.criteria).toEqual({});
    await waitFor(() => expect(screen.getByText(/No deployment tasks were created/)).toBeInTheDocument());
    // Selection state remains in the URL after the reloadable checkpoint.
    expect(window.location.search).toContain("upd_all=1");
    expect(window.location.search).toContain("page=2");
  }, 15000);

  it("opens the detail drawer with eligible, ineligible and unknown endpoints, and records a scoped hold", async () => {
    const user = userEvent.setup();
    renderUpdates();
    await screen.findByText("Update openssl to 1:3.0.13-1ubuntu3.9");
    await user.click(screen.getByRole("button", { name: "Update openssl to 1:3.0.13-1ubuntu3.9" }));
    const drawer = await screen.findByRole("dialog");
    expect(within(drawer).getByText(/Eligible for patching/)).toBeInTheDocument();
    await within(drawer).findByText("web-stale");
    expect(within(drawer).getByText(/Not eligible: stale metadata/)).toBeInTheDocument();
    expect(within(drawer).getByText(/Not eligible: unknown/)).toBeInTheDocument();
    expect(within(drawer).getByText(/Not eligible: update is excluded/)).toBeInTheDocument();
    expect(within(drawer).getByText(/CVE-2026-0001/)).toBeInTheDocument();
    expect(within(drawer).getAllByText(/Restart required/).length).toBeGreaterThan(0);
    expect(within(drawer).getByText("Technical details")).toBeInTheDocument();
    expect(within(drawer).queryByText(/apt-get|powershell|wusa/i)).not.toBeInTheDocument();
    // Drawer state is reflected in the URL.
    expect(window.location.search).toContain("upd_open=UPD-openssl");
    await user.click(within(drawer).getByRole("button", { name: /^Hold$/ }));
    const modal = await screen.findByRole("dialog", { name: /Hold 1 update/ });
    expect(within(modal).getByRole("button", { name: /Hold 1 update/ })).toBeDisabled();
    await user.selectOptions(within(modal).getByLabelText("Scope"), "endpoint");
    const endpointSelect = await within(modal).findByLabelText("Endpoint");
    await waitFor(() => expect(within(endpointSelect).getByRole("option", { name: /web-eligible/ })).toBeInTheDocument());
    await user.selectOptions(endpointSelect, "AGT-1");
    await user.type(within(modal).getByLabelText(/Reason \(required\)/), "wait for the maintenance window");
    await user.click(within(modal).getByRole("button", { name: /Hold 1 update/ }));
    await waitFor(() => expect(mutationRequests.length).toBe(1));
    expect(mutationRequests[0].method).toBe("PUT");
    expect(mutationRequests[0].url).toBe("/api/updates/UPD-openssl/disposition");
    expect(mutationRequests[0].body).toMatchObject({
      state: "held",
      reason: "wait for the maintenance window",
      scope: { type: "endpoint", value: "AGT-1" },
    });
    expect(await screen.findByText(/No deployment task was created/)).toBeInTheDocument();
  });

  it("renders viewer read-only controls, explicit empty/filtered states, retry, and dark theme", async () => {
    role = "viewer";
    document.documentElement.classList.add("dark");
    const user = userEvent.setup();
    installFetchMock();
    renderUpdates();
    await screen.findByText("Update openssl to 1:3.0.13-1ubuntu3.9");
    await user.click(screen.getByText("Update openssl to 1:3.0.13-1ubuntu3.9").closest("tr")!.querySelector("input[type=checkbox]")!);
    expect(screen.getByRole("button", { name: /^Approve$/ })).toBeDisabled();
    expect(screen.getByText(/Changing update dispositions requires the administrator role/)).toBeInTheDocument();
    // Filtered-to-nothing state has a clear action and distinct wording.
    await user.type(screen.getByLabelText(/Search updates by KB, package, vendor, CVE or host/), "zzz-no-match");
    await waitFor(() => expect(screen.getByText("No updates match these filters")).toBeInTheDocument());
    expect(screen.getAllByRole("button", { name: "Clear filters" }).length).toBeGreaterThan(0);
    await user.click(screen.getAllByRole("button", { name: "Clear filters" })[0]);
    await screen.findByText("Update openssl to 1:3.0.13-1ubuntu3.9");
    document.documentElement.classList.remove("dark");
  });

  it("shows a distinct error state and retries successfully", async () => {
    failListOnce = true;
    const user = userEvent.setup();
    renderUpdates();
    await screen.findByText(/temporarily unavailable/);
    await user.click(screen.getByRole("button", { name: /Try again/ }));
    await screen.findByText("Update openssl to 1:3.0.13-1ubuntu3.9");
  });
});
