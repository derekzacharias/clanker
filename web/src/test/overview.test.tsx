import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import Overview from "../pages/Overview";
import { mockApi, overviewFixture } from "./helpers";

const dashboardFixture = {
  generated_at: "2026-12-25T12:00:00Z",
  scope: { type: "all", label: "All endpoints", group_filter_supported: false, note: "Persistent endpoint groups arrive with Prompt 26; the dashboard scope is all canonical endpoints." },
  policy: {
    key: "default-required-security-v1",
    description: "Required security updates are offered candidates with critical or high severity and either a Security Updates classification or a CVE identifier.",
    required_severities: ["critical", "high"], require_security_or_cve: true,
  },
  compliance: {
    percent: 91.3, compliant_endpoints: 252, non_compliant_endpoints: 24, denominator: 276, total_endpoints: 300,
    coverage_percent: 92, active_coverage_percent: 95.17,
    coverage: {
      total_endpoints: 300, active_enrolled_endpoints: 290, eligible_denominator: 276,
      not_assessed: 10, stale_or_partial: 4, unreachable_or_unsupported: 0, unknown_evidence: 0, excluded_endpoints: 10,
    },
    required_updates_count: 3, required_update_pairs: 28, required_by_disposition: { pending: 25, approved: 1, held: 1, declined: 1 },
    pending_approval_required: 25, pending_approval_endpoints: 24,
  },
  endpoints_needing_updates: 24,
  urgent_updates: 3,
  urgent_unknown_deadline_updates: 1,
  urgent_affected_endpoints: 24,
  urgent_details: [],
  needs_attention: {
    unique_endpoints: 15,
    by_reason: { stale_inventory: 14, failure: 2, missed_window: 2, pending_reboot: 1 },
    overlapping_endpoints: 4, total_reason_assignments: 19, items: [],
  },
  required_updates_count: 3,
  pending_approval_required: 25,
  pending_approval_endpoints: 24,
  freshness: {
    fresh_endpoints: 276, stale_or_partial: 4, unreachable: 0,
    unknown_or_not_assessed: 10, excluded_endpoints: 10, latest_update_observed: "2026-12-25T11:00:00Z",
  },
  recent_deployments: [
    { asset: "web01", action: "openssl", target: "1:3.0.13-1ubuntu3.9", state: "verified", requested_at: "2026-12-25T09:00:00Z", updated_at: "2026-12-25T10:00:00Z", result_note: "update installed and verified" },
    { asset: "db01", action: "kernel", target: "5.14.0-427.18.1.el9_4", state: "missed_window", requested_at: "2026-12-25T08:00:00Z", updated_at: "2026-12-25T09:30:00Z", result_note: "maintenance window ended before install" },
  ],
  actions: [
    { priority: 1, id: "urgent_updates", title: "Review 3 urgent updates", reason: "Critical, known-exploited or overdue updates affect 24 endpoints; 1 urgent update have no recorded deadline.", affected_endpoints: 24, count: 3, href: "/updates?urgent=true" },
    { priority: 2, id: "pending_approvals", title: "Review 25 required updates waiting for approval", reason: "Pending approval still counts as missing; review the required updates on 24 endpoints.", affected_endpoints: 24, count: 25, href: "/updates?disposition=pending" },
    { priority: 2, id: "endpoints_needing_updates", title: "Update 24 endpoints with required updates", reason: "Fresh complete evidence shows at least one required critical or high security update missing on these endpoints.", affected_endpoints: 24, count: 24, href: "/endpoints?needs_updates=true" },
    { priority: 3, id: "needs_attention", title: "Investigate 15 endpoints needing attention", reason: "failure: 2 · pending reboot: 1 · missed window: 2 · stale inventory: 14 (4 with overlapping reasons).", affected_endpoints: 15, count: 15, href: "/endpoints?needs_attention=true" },
  ],
  onboarding_required: false,
  trend: {
    days: 30, scope_type: "all", policy_key: "default-required-security-v1", history_available: true,
    points: [
      { date: "2026-12-23", captured_at: "2026-12-23T12:00:00Z", compliance_percent: 80, compliant_endpoints: 220, non_compliant_endpoints: 56, denominator: 276, total_endpoints: 300, endpoints_needing_updates: 56, urgent_updates: 4, needs_attention: 12, required_updates: 5 },
      { date: "2026-12-24", captured_at: "2026-12-24T12:00:00Z", compliance_percent: 85, compliant_endpoints: 234, non_compliant_endpoints: 42, denominator: 276, total_endpoints: 300, endpoints_needing_updates: 42, urgent_updates: 3, needs_attention: 14, required_updates: 4 },
      { date: "2026-12-25", captured_at: "2026-12-25T12:00:00Z", compliance_percent: 91.3, compliant_endpoints: 252, non_compliant_endpoints: 24, denominator: 276, total_endpoints: 300, endpoints_needing_updates: 24, urgent_updates: 3, needs_attention: 15, required_updates: 3 },
    ],
  },
};

function emptyDashboard(overrides: Record<string, unknown> = {}) {
  return {
    ...dashboardFixture,
    compliance: {
      ...dashboardFixture.compliance,
      percent: null, compliant_endpoints: 0, non_compliant_endpoints: 0, denominator: 0, total_endpoints: 0,
      coverage_percent: null, active_coverage_percent: null, required_updates_count: 0, required_update_pairs: 0,
      required_by_disposition: {}, pending_approval_required: 0, pending_approval_endpoints: 0,
      coverage: { total_endpoints: 0, active_enrolled_endpoints: 0, eligible_denominator: 0, not_assessed: 0, stale_or_partial: 0, unreachable_or_unsupported: 0, unknown_evidence: 0, excluded_endpoints: 0 },
    },
    endpoints_needing_updates: 0, urgent_updates: 0, urgent_unknown_deadline_updates: 0, urgent_affected_endpoints: 0,
    needs_attention: { unique_endpoints: 0, by_reason: {}, overlapping_endpoints: 0, total_reason_assignments: 0, items: [] },
    freshness: { fresh_endpoints: 0, stale_or_partial: 0, unreachable: 0, unknown_or_not_assessed: 0, excluded_endpoints: 0 },
    recent_deployments: [],
    actions: [{ priority: 0, id: "onboarding", title: "Add or assess an endpoint", reason: "No active endpoint has fresh complete update evidence yet.", affected_endpoints: 0, count: 0, href: "/endpoints?add=1" }],
    onboarding_required: true,
    trend: { days: 30, scope_type: "all", policy_key: "default-required-security-v1", history_available: false, points: [] },
    ...overrides,
  };
}

function renderOverview() {
  return render(<Overview />);
}

afterEach(() => {
  document.documentElement.classList.remove("dark");
});

describe("Patch overview dashboard", () => {
  it("shows four linked patch KPI cards, prioritised actions, real stored trend, deployments and freshness warnings", async () => {
    const user = userEvent.setup();
    mockApi([
      ["/api/patch/dashboard", dashboardFixture],
      ["/api/overview", overviewFixture],
    ]);
    renderOverview();
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeInTheDocument();
    expect(screen.getByText("Patch compliance")).toBeInTheDocument();
    expect(screen.getAllByText("91.3%").length).toBeGreaterThan(0);
    expect(screen.getByText("252 of 276 fresh eligible endpoints have zero required updates")).toBeInTheDocument();
    expect(screen.getByText("Endpoints needing updates")).toBeInTheDocument();
    expect(screen.getByText("Urgent updates")).toBeInTheDocument();
    expect(screen.getByText("Needs attention")).toBeInTheDocument();
    expect(screen.getByText(/Critical, known-exploited or overdue updates affect 24 endpoints/)).toBeInTheDocument();
    expect(screen.getByText(/stale inventory 14/)).toBeInTheDocument();
    expect(screen.getByText(/failure 2/)).toBeInTheDocument();
    expect(screen.getByText(/Fresh complete update evidence covers 276 of 290 active endpoints/)).toBeInTheDocument();
    expect(screen.getByText(/Not assessed 10, stale\/partial 4/)).toBeInTheDocument();
    // KPI drill-downs carry exact URL filters matching the API counts.
    expect(screen.getByRole("link", { name: "Patch compliance" })).toHaveAttribute("href", "/endpoints?compliance=non_compliant");
    expect(screen.getByRole("link", { name: "Endpoints needing updates" })).toHaveAttribute("href", "/endpoints?needs_updates=true");
    expect(screen.getByRole("link", { name: "Urgent updates" })).toHaveAttribute("href", "/updates?urgent=true");
    expect(screen.getByRole("link", { name: "Needs attention" })).toHaveAttribute("href", "/endpoints?needs_attention=true");
    expect(screen.getByRole("link", { name: "Review 3 urgent updates" })).toHaveAttribute("href", "/updates?urgent=true");
    // Real stored trend chart is accessible and exposes the stored values as text.
    const chart = screen.getByRole("img", { name: /Patch compliance trend with 3 stored daily snapshots/ });
    expect(chart).toHaveAttribute("aria-label", expect.stringContaining("latest compliance is 91.3 percent"));
    await user.click(screen.getByText("View stored snapshot values (3)"));
    expect(screen.getByText("80.0%")).toBeInTheDocument();
    expect(screen.getAllByText("91.3%").length).toBeGreaterThan(0);
    // Recent deployments from server history.
    expect(screen.getByText("web01")).toBeInTheDocument();
    expect(screen.getByText("missed window")).toBeInTheDocument();
    expect(screen.getByText("update installed and verified")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open deployment history" })).toHaveAttribute("href", "/remediation?tab=verification");
    expect(screen.getByRole("button", { name: "Review updates" })).toBeInTheDocument();
    // Current vulnerability details remain accessible behind Security diagnostics.
    expect(screen.getByText("CVE-2026-0001")).not.toBeVisible();
    await user.click(screen.getByRole("button", { name: /Priority findings, coverage and limitations/ }));
    expect(await screen.findByText("CVE-2026-0001")).toBeInTheDocument();
    expect(screen.getByText(/version-correlation only/)).toBeInTheDocument();
    expect(screen.getByText(/Vulnerability intelligence is stale/)).toBeInTheDocument();
    expect(screen.queryByText(/Review proposals/i)).not.toBeInTheDocument();
    document.documentElement.classList.add("dark");
    expect(screen.getByRole("heading", { name: "Overview" })).toBeInTheDocument();
  }, 20000);

  it("renders Not assessed onboarding with Add endpoint and never fabricates a trend or green zero", async () => {
    const user = userEvent.setup();
    window.history.replaceState({}, "", "/");
    mockApi([
      ["/api/patch/dashboard", emptyDashboard()],
      ["/api/overview", { ...overviewFixture, has_data: false, metrics: { ...overviewFixture.metrics, assets: 0, actionable: 0 } }],
    ]);
    renderOverview();
    await screen.findByRole("heading", { name: "Overview" });
    expect(screen.getAllByText("Not assessed").length).toBeGreaterThan(0);
    expect(screen.getByText("No historical compliance trend yet")).toBeInTheDocument();
    expect(screen.queryByRole("img", { name: /Patch compliance trend/ })).not.toBeInTheDocument();
    expect(screen.queryByText("0%")).not.toBeInTheDocument();
    expect(screen.queryByText("0.0%")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Add endpoint" }));
    await waitFor(() => expect(window.location.pathname).toBe("/endpoints"));
    expect(window.location.search).toBe("?add=1");
  }, 20000);

  it("shows no fabricated line when a single snapshot exists, and surfaces dashboard errors without zeroes", async () => {
    const single = emptyDashboard({
      onboarding_required: false,
      compliance: { ...dashboardFixture.compliance, percent: null, denominator: 0, total_endpoints: 20, coverage_percent: 0, active_coverage_percent: 0, coverage: { total_endpoints: 20, active_enrolled_endpoints: 0, eligible_denominator: 0, not_assessed: 0, stale_or_partial: 0, unreachable_or_unsupported: 0, unknown_evidence: 0, excluded_endpoints: 20 } },
      actions: [],
      trend: { days: 30, scope_type: "all", policy_key: "default-required-security-v1", history_available: false, points: [{ ...dashboardFixture.trend.points[0], compliance_percent: null, denominator: 0 }] },
    });
    mockApi([
      ["/api/patch/dashboard", single],
      ["/api/overview", { ...overviewFixture, has_data: false }],
    ]);
    renderOverview();
    await screen.findByRole("heading", { name: "Overview" });
    expect(screen.getByText("No historical compliance trend yet")).toBeInTheDocument();
    expect(screen.getByText(/no fresh eligible denominator/)).toBeInTheDocument();
    expect(screen.queryByRole("img", { name: /Patch compliance trend/ })).not.toBeInTheDocument();
    expect(screen.getAllByText("Not assessed").length).toBeGreaterThan(0);
  }, 20000);

  it("keeps metric values unknown on a failed dashboard request and recovers on retry", async () => {
    const user = userEvent.setup();
    let calls = 0;
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.startsWith("/api/patch/dashboard")) {
        calls++;
        if (calls === 1) return new Response(JSON.stringify({ error: "temporarily unavailable", code: "patch_dashboard_error" }), { status: 500 });
        return new Response(JSON.stringify(dashboardFixture), { status: 200 });
      }
      if (url.startsWith("/api/overview")) return new Response(JSON.stringify(overviewFixture), { status: 200 });
      return new Response(JSON.stringify({ error: "not found", code: "not_found" }), { status: 404 });
    });
    vi.stubGlobal("fetch", fetchMock);
    renderOverview();
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(screen.getByText(/Could not load the patch dashboard/)).toBeInTheDocument();
    expect(screen.queryByText("0%")).not.toBeInTheDocument();
    expect(screen.queryByText("0.0%")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Try again/ }));
    await waitFor(() => expect(screen.getAllByText("91.3%").length).toBeGreaterThan(0));
    expect(screen.getByText("Patch compliance")).toBeInTheDocument();
    vi.unstubAllGlobals();
  }, 20000);
});
