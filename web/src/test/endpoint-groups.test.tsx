import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { EndpointGroups } from "../components/EndpointGroups";

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

const nowIso = new Date().toISOString();
const BUILTIN = {
  id: "all", scope: "global", name: "All endpoints", description: "Every canonical endpoint in the fleet.",
  mode: "dynamic", filter: {}, member_ids: [], exclude_ids: [], revision: 1, builtin: true, archived: false,
  member_count: 300, excluded_count: 0, unresolved_count: 0, evaluated_at: nowIso, last_evaluated_at: nowIso,
};

function persistent(overrides: Record<string, unknown> = {}) {
  return {
    id: "GRP-ONE", scope: "global", name: "Production Linux", description: "Pinned production servers",
    mode: "static", filter: {}, member_ids: ["AGT-1", "AGT-2"], exclude_ids: ["AGT-3"], revision: 2,
    builtin: false, archived: false, created_by: "admin", updated_by: "admin",
    created_at: nowIso, updated_at: nowIso, evaluated_at: nowIso, last_evaluated_at: nowIso,
    member_count: 2, excluded_count: 1, unresolved_count: 0, ...overrides,
  };
}

let calls: string[] = [];
let admin = true;

function installMock() {
  calls = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), "http://localhost");
    calls.push(`${url.pathname}${url.search}`);
    if (url.pathname === "/api/access/me") {
      return jsonResponse({ authenticated: true, username: admin ? "admin" : "viewer", role: admin ? "admin" : "viewer", permissions: { read: true, write: admin, admin } });
    }
    if (url.pathname === "/api/groups") {
      const include = url.searchParams.get("include_archived") === "true";
      const items = [BUILTIN, persistent(), persistent({ id: "GRP-OLD", name: "Old Desktop", mode: "dynamic", archived: true, archived_at: nowIso, archived_by: "admin", member_count: 4 })];
      return jsonResponse({ items: items.filter((g) => include || !g.archived), total: include ? items.length : 2, generated_at: nowIso });
    }
    if (url.pathname === "/api/groups/GRP-ONE") {
      const g = persistent();
      return jsonResponse({
        ...g,
        revisions: [
          { group_id: "GRP-ONE", revision: 2, scope: "global", name: "Production Linux", description: "Pinned production servers", mode: "static", filter: {}, member_ids: ["AGT-1", "AGT-2"], exclude_ids: ["AGT-3"], archived: false, actor: "admin", created_at: nowIso },
          { group_id: "GRP-ONE", revision: 1, scope: "global", name: "Production Linux", description: "Initial", mode: "static", filter: {}, member_ids: ["AGT-1"], exclude_ids: [], archived: false, actor: "admin", created_at: nowIso },
        ],
      });
    }
    if (url.pathname === "/api/groups/GRP-ONE/members") {
      return jsonResponse({
        group: persistent(), revision: 2, mode: "static", evaluated_at: nowIso, total: 2,
        page: 1, page_size: 50, pages: 1,
        members: [
          { id: "AGT-1", host: "web-01", agent_id: "AGT-1", type: "agent", os_family: "debian", arch: "amd64", os: "Ubuntu 24.04", lifecycle: "active", connectivity: "online", assessment_status: "assessed", freshness: "fresh", patch_status: "eligible", compliance: "non_compliant", capabilities: ["update-refresh"], tags: ["environment:production", "team:platform"], managed_patching: true, has_updates: true, reboot_pending: false, failure: false, needs_updates: true, needs_attention: false },
          { id: "AGT-2", host: "web-02", agent_id: "AGT-2", type: "agent", os_family: "debian", arch: "amd64", os: "Ubuntu 24.04", lifecycle: "active", connectivity: "offline", assessment_status: "assessed", freshness: "fresh", patch_status: "eligible", compliance: "compliant", capabilities: ["update-refresh"], tags: ["environment:production"], managed_patching: true, has_updates: false, reboot_pending: false, failure: false, needs_updates: false, needs_attention: false },
        ],
        exclusions: [{ id: "AGT-3", host: "web-03", reason: "excluded_by_group_rule" }],
        unresolved_ids: [],
      });
    }
    return jsonResponse({ error: "not found", code: "not_found" }, 404);
  }));
}

beforeEach(() => {
  admin = true;
  window.history.replaceState(null, "", "/endpoints?tab=groups");
  installMock();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("EndpointGroups workspace", () => {
  it("lists computed and persistent groups with exact counts and opens paginated members, exclusions, and history", async () => {
    const user = userEvent.setup();
    const onUse = vi.fn();
    render(<EndpointGroups onUseGroup={onUse} />);
    const table = await screen.findByRole("table", { name: "Persistent and built-in endpoint groups" });
    expect(within(table).getByText("All endpoints")).toBeInTheDocument();
    expect(within(table).getByText("Production Linux")).toBeInTheDocument();
    const row = within(table).getByRole("row", { name: /Production Linux/ });
    expect(within(row).getByText("Static")).toBeInTheDocument();
    expect(within(row).getAllByText("2").length).toBeGreaterThanOrEqual(2);
    expect(within(row).getByText(/just now/)).toBeInTheDocument();
    await user.click(within(row).getByRole("button", { name: "Use Production Linux in Endpoints" }));
    expect(onUse).toHaveBeenCalledWith("GRP-ONE");

    await user.click(within(row).getByRole("button", { name: "View Production Linux members and history" }));
    const dialog = await screen.findByRole("dialog", { name: "Production Linux" });
    expect(await within(dialog).findByText("Current members (2)")).toBeInTheDocument();
    expect(within(dialog).getByText("web-01")).toBeInTheDocument();
    expect(within(dialog).getAllByText("environment:production").length).toBeGreaterThanOrEqual(1);
    expect(within(dialog).getByText(/fixture|web-03/)).toBeInTheDocument();
    expect(within(dialog).getByText(/excluded by group rule/)).toBeInTheDocument();
    expect(within(dialog).getByText("2 immutable revisions")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: /Group history/ }));
    expect(within(dialog).getAllByText("Active snapshot").length).toBeGreaterThan(0);
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
  });

  it("keeps viewers read-only and loads archived groups on request", async () => {
    admin = false;
    installMock();
    const user = userEvent.setup();
    render(<EndpointGroups onUseGroup={vi.fn()} />);
    const table = await screen.findByRole("table", { name: "Persistent and built-in endpoint groups" });
    expect(screen.queryByRole("button", { name: "Create group" })).not.toBeInTheDocument();
    expect(screen.getByText(/Administrator access is required/)).toBeInTheDocument();
    expect(within(table).queryByText("Old Desktop")).not.toBeInTheDocument();
    expect(within(table).queryByRole("button", { name: "Edit Production Linux" })).not.toBeInTheDocument();
    await user.click(screen.getByLabelText("Show archived groups and history"));
    await waitFor(() => expect(calls.some((c) => c.includes("include_archived=true"))).toBe(true));
    const archivedRow = await within(table).findByRole("row", { name: /Old Desktop/ });
    expect(within(archivedRow).getAllByText("Archived").length).toBeGreaterThanOrEqual(1);
    expect(within(archivedRow).queryByRole("button", { name: /Use Old Desktop/ })).not.toBeInTheDocument();
  });
});
