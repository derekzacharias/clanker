import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { PatchReportsPanel } from "../components/PatchReportsPanel";
import { ToastProvider } from "../components/ui/Toast";
import { mockApi } from "./helpers";

const groups = { items: [{ id: "GRP-1", name: "Servers", mode: "static", member_count: 1 }], total: 1 };
const policies = { items: [{ id: "POL-1", name: "Servers policy", revision: 2, state: "enabled" }], templates: [], verified_platforms: [] };
const scope = (group: boolean) => ({
  type: group ? "group" : "all", group_id: group ? "GRP-1" : undefined,
  label: group ? "Servers" : "All endpoints", group_filter_supported: true, note: "scope note",
});
const policy = { key: "default-required-security-v1", description: "Default verified evidence only.", required_severities: ["critical", "high"], require_security_or_cve: true };
const compliance = (group: boolean) => ({
  percent: null, denominator: 0, compliant_endpoints: 0, non_compliant_endpoints: 0,
  total_endpoints: group ? 1 : 60, required_updates_count: 0, required_update_pairs: 0,
  pending_approval_required: 0, pending_approval_endpoints: 0, risk_accepted_pairs: 0, risk_accepted_endpoints: 0,
  coverage: { total_endpoints: group ? 1 : 60, active_enrolled_endpoints: 1, eligible_denominator: 0, not_assessed: 1, stale_or_partial: 0, unreachable_or_unsupported: 0, unknown_evidence: 0, excluded_endpoints: 0 },
});
const base = (group: boolean) => ({
  generated_at: "2026-12-26T12:00:00Z", snapshot_id: group ? "PRS-GRP" : "PRS-ALL",
  digest: "sha256:abc", timezone: "UTC", scope: scope(group), policy,
  filters: { group: group ? "GRP-1" : undefined }, total: group ? 1 : 60,
  page: 1, page_size: 50,
});

function report(url: string) {
  const u = new URL(url, "http://localhost");
  const group = u.searchParams.get("group") === "GRP-1";
  const kind = u.searchParams.get("kind") || "coverage";
  const page = Number(u.searchParams.get("page") || "1");
  const size = 50;
  const start = (page - 1) * size;
  if (kind === "coverage") {
    return {
      ...base(group), kind: "coverage", total: 12,
      columns: [{ key: "metric", label: "Metric" }, { key: "value", label: "Value" }],
      rows: [{ metric: "compliance_percent", value: "unknown" }, { metric: "eligible_denominator", value: "0" }],
      items: compliance(group),
      trend: { days: 30, scope_type: "all", policy_key: "default-required-security-v1", history_available: true, points: [
        { date: "2026-12-25", captured_at: "2026-12-25T12:00:00Z", compliance_percent: 50, compliant_endpoints: 5, non_compliant_endpoints: 5, denominator: 10, total_endpoints: 12, endpoints_needing_updates: 5, urgent_updates: 1, needs_attention: 1, required_updates: 5 },
        { date: "2026-12-26", captured_at: "2026-12-26T12:00:00Z", compliance_percent: 60, compliant_endpoints: 6, non_compliant_endpoints: 4, denominator: 10, total_endpoints: 12, endpoints_needing_updates: 4, urgent_updates: 1, needs_attention: 1, required_updates: 4 },
      ] },
    };
  }
  const all = Array.from({ length: group ? 1 : 60 }, (_, i) => ({
    endpoint_id: `ep-${i}`, host: `${group ? "server" : "host"}-${i}`, reasons: "pending_reboot",
    os: "Ubuntu", os_support: "supported", observed_at: "2026-12-26T11:00:00Z", update_id: "",
  }));
  const rows = all.slice(start, start + size);
  return {
    ...base(group), kind: "attention", total: all.length, page, page_size: size,
    columns: [{ key: "endpoint_id", label: "Endpoint ID" }, { key: "host", label: "Host" }, { key: "reasons", label: "Reasons" }, { key: "os_support", label: "OS support" }, { key: "observed_at", label: "Observed at" }],
    rows,
  };
}

describe("Patch reports", () => {
  it("keeps unknown compliance distinct, shows stored history, paginates, and updates group scope", async () => {
    const fetchMock = mockApi([
      ["/api/groups", groups],
      ["/api/policies", policies],
      ["/api/patch/reports", (url: string) => report(url)],
    ]);
    render(<ToastProvider><PatchReportsPanel /></ToastProvider>);
    expect(await screen.findByText("Unknown", { exact: true })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: /Stored compliance history/ })).toBeInTheDocument();
    expect(screen.getByText("50%")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Report"), { target: { value: "attention" } });
    expect(await screen.findByText("Rows 1–50 of 60")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: "host-0" })).toHaveAttribute("href", "/endpoints/ep-0");
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByText("Rows 51–60 of 60")).toBeInTheDocument();
    expect(await screen.findByRole("link", { name: "host-59" })).toHaveAttribute("href", "/endpoints/ep-59");
    expect(fetchMock.mock.calls.some(([url]) => String(url).includes("snapshot_id=PRS-ALL"))).toBe(true);
    // Expandable row detail exposes non-primary fields.
    fireEvent.click(screen.getByRole("button", { name: "Details for ep-59" }));
    expect(screen.getByText("Endpoint ID")).toBeInTheDocument();
    // Change group scope through the shared filter and reset pagination/snapshot.
    fireEvent.change(await screen.findByLabelText("Endpoint group"), { target: { value: "GRP-1" } });
    await waitFor(() => expect(screen.getByRole("link", { name: "server-0" })).toBeInTheDocument());
    expect(screen.queryByText("host-59")).not.toBeInTheDocument();
    expect(screen.getByText(/Scope: Servers/)).toBeInTheDocument();
    expect(screen.getByText("PRS-GRP")).toBeInTheDocument();
    expect(screen.getByText(/is persisted; exports use this exact snapshot/)).toBeInTheDocument();
  });

  it("requires explicit export scope confirmation and passes the snapshot id", async () => {
    const fetchMock = mockApi([
      ["/api/groups", groups],
      ["/api/policies", policies],
      ["/api/patch/reports", (url: string) => report(url)],
    ]);
    const createObjectURL = vi.fn(() => "blob:mock");
    const revokeObjectURL = vi.fn();
    Object.assign(URL, { createObjectURL, revokeObjectURL });
    render(<ToastProvider><PatchReportsPanel /></ToastProvider>);
    expect(await screen.findByText("Unknown", { exact: true })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Export patch JSON" }));
    const dialog = await screen.findByRole("dialog", { name: "Confirm patch report export" });
    expect(within(dialog).getByText(/Rows in snapshot: 12/)).toBeInTheDocument();
    expect(within(dialog).getByText("PRS-ALL")).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole("button", { name: /Download JSON/ }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => String(url).includes("/api/patch/reports/export") && String(url).includes("snapshot_id=PRS-ALL"))).toBe(true));
  });
});
