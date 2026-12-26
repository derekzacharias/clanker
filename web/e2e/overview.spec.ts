import { expect, test } from "@playwright/test";
import { apiGet, expectNoIssues, trackIssues } from "./helpers";

type Dashboard = {
  compliance: {
    percent: number | null; compliant_endpoints: number; non_compliant_endpoints: number;
    denominator: number; total_endpoints: number; coverage_percent: number | null;
    required_updates_count: number;
  };
  endpoints_needing_updates: number;
  urgent_updates: number;
  urgent_unknown_deadline_updates: number;
  urgent_affected_endpoints: number;
  needs_attention: { unique_endpoints: number; overlapping_endpoints: number; total_reason_assignments: number; by_reason: Record<string, number> };
  actions: { id: string; title: string; href: string; count: number; affected_endpoints: number }[];
  trend: { history_available: boolean; points: { date: string; compliance_percent: number | null; compliant_endpoints: number; denominator: number }[] };
  onboarding_required: boolean;
  policy: { key: string };
};

type Overview = {
  has_data: boolean;
  metrics: { assets: number; critical: number; high: number; kev: number; actionable: number; needs_investigation: number };
  severity: { key: string; count: number }[];
  priority: { id: string; cve: string; product: string; severity: string; risk_score: number; asset: string }[];
  coverage: { assessed: number; stale: number; last_scan_at: string; stale_after_days: number; failed_recent: number; incomplete?: number };
  feeds: { source: string; stale: boolean }[];
  limitations: string[];
  improvements_available: number;
};

test.describe("patch dashboard overview", () => {
  test("core patch metrics match the API exactly and each KPI drill-down matches the filtered list", async ({ page }) => {
    const issues = trackIssues(page);
    const dash = await apiGet<Dashboard>(page, "/api/patch/dashboard");
    expect(dash.compliance.denominator).toBeGreaterThan(0);
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Dashboard" })).toBeVisible();
    // Four linked KPI cards.
    const cards = page.locator("div.metric-card");
    await expect(cards).toHaveCount(4);
    const complianceValue = dash.compliance.percent === null ? "Not assessed" : `${dash.compliance.percent.toFixed(1)}%`;
    await expect(page.getByText("Patch compliance", { exact: true })).toBeVisible();
    const metricCard = (name: string) => page.locator("div.metric-card", { hasText: name }).first();
    await expect(metricCard("Patch compliance")).toContainText(complianceValue);
    await expect(metricCard("Patch compliance")).toContainText(`${dash.compliance.compliant_endpoints} of ${dash.compliance.denominator}`);
    await expect(metricCard("Endpoints needing updates")).toContainText(String(dash.endpoints_needing_updates));
    await expect(metricCard("Urgent updates")).toContainText(String(dash.urgent_updates));
    await expect(metricCard("Urgent updates")).toContainText(`${dash.urgent_unknown_deadline_updates} with unknown deadline`);
    await expect(metricCard("Needs attention")).toContainText(String(dash.needs_attention.unique_endpoints));
    await expect(page.getByText(`Policy:`, { exact: false }).first()).toContainText(dash.policy.key);
    // Prioritized action list carries reason, affected endpoints and links.
    if (dash.actions.some((a) => a.id === "urgent_updates")) {
      const urgentAction = dash.actions.find((a) => a.id === "urgent_updates")!;
      await expect(page.getByRole("link", { name: urgentAction.title, exact: true })).toHaveAttribute("href", "/updates?urgent=true");
    }
    if (dash.actions.some((a) => a.id === "needs_attention")) {
      await expect(page.getByText(/with overlapping reasons/).first()).toBeVisible();
    }
    // Stored historical snapshots drive the accessible trend chart and values table.
    expect(dash.trend.history_available).toBeTruthy();
    const chart = page.getByRole("img", { name: /Patch compliance trend with \d+ stored daily snapshots/ });
    await expect(chart).toBeVisible();
    await page.getByText(/View stored snapshot values/).click();
    for (const point of dash.trend.points) {
      const expected = point.compliance_percent === null ? "Not assessed" : `${point.compliance_percent.toFixed(1)}%`;
      await expect(page.locator("details table").getByText(expected).first()).toBeVisible();
    }
    // Drill-down: patch compliance -> non-compliant endpoints (exact count).
    await page.getByRole("link", { name: "Patch compliance", exact: true }).click();
    await expect(page).toHaveURL(/\/endpoints\?compliance=non_compliant/);
    const nonCompliantList = await apiGet<{ total: number }>(page, "/api/endpoints?compliance=non_compliant&page_size=1");
    expect(nonCompliantList.total).toBe(dash.compliance.non_compliant_endpoints);
    await expect(page.getByText(new RegExp(`${nonCompliantList.total} endpoints`)).first()).toBeVisible();
    // Endpoints needing updates.
    await page.goto("/");
    await page.getByRole("link", { name: "Endpoints needing updates", exact: true }).click();
    await expect(page).toHaveURL(/\/endpoints\?needs_updates=true/);
    const needsList = await apiGet<{ total: number }>(page, "/api/endpoints?needs_updates=true&page_size=1");
    expect(needsList.total).toBe(dash.endpoints_needing_updates);
    await expect(page.getByText(new RegExp(`${needsList.total} endpoints`)).first()).toBeVisible();
    // Urgent updates.
    await page.goto("/");
    await page.getByRole("link", { name: "Urgent updates", exact: true }).click();
    await expect(page).toHaveURL(/\/updates\?urgent=true/);
    const urgentList = await apiGet<{ total: number }>(page, "/api/updates?urgent=true&page_size=1");
    expect(urgentList.total).toBe(dash.urgent_updates);
    await expect(page.getByText(new RegExp(`${urgentList.total} updates`)).first()).toBeVisible();
    // Needs attention.
    await page.goto("/");
    await page.getByRole("link", { name: "Needs attention", exact: true }).click();
    await expect(page).toHaveURL(/\/endpoints\?needs_attention=true/);
    const attentionList = await apiGet<{ total: number }>(page, "/api/endpoints?needs_attention=true&page_size=1");
    expect(attentionList.total).toBe(dash.needs_attention.unique_endpoints);
    await expect(page.getByText(new RegExp(`${attentionList.total} endpoints`)).first()).toBeVisible();
    // Primary action Review updates.
    await page.goto("/");
    await page.getByRole("button", { name: "Review updates" }).click();
    await expect(page).toHaveURL(/\/updates$/);
    expectNoIssues(issues);
  });

  test("keeps current vulnerability details accessible, hides noisy improvement banners, and shows recent deployment empty state honestly", async ({ page }) => {
    const issues = trackIssues(page);
    const overview = await apiGet<Overview>(page, "/api/overview");
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Dashboard" })).toBeVisible();
    await expect(page.getByText(/Review proposals/i)).toHaveCount(0);
    // No extra severity/aging charts on the default patch dashboard.
    await expect(page.getByRole("img", { name: /Findings by severity/i })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Recent deployments" })).toBeVisible();
    // Recent deployments is either real rows or the explicit empty state.
    const deploymentTable = page.getByRole("table", { name: "Recent managed deployments" });
    if (await deploymentTable.count()) {
      await expect(deploymentTable.locator("tbody tr").first()).toBeVisible();
    } else {
      await expect(page.getByText(/No managed deployments have been recorded yet/)).toBeVisible();
    }
    // Security diagnostics holds existing findings and coverage details.
    await page.getByRole("button", { name: /Priority findings, coverage and limitations/ }).click();
    if (overview.has_data && overview.priority.length > 0) {
      const priority = page.getByRole("link", { name: new RegExp(overview.priority[0].cve) });
      await expect(priority).toBeVisible();
      await priority.click();
      await expect(page).toHaveURL(new RegExp(`/vulnerabilities\\?q=${encodeURIComponent(overview.priority[0].cve).replace(/%/g, "%")}`));
      await expect(page.getByRole("table")).toContainText(overview.priority[0].cve);
    } else {
      await expect(page.getByText(/No actionable findings|No vulnerability assessment/)).toBeVisible();
    }
    if (overview.feeds.some((f) => f.stale)) {
      await page.goto("/");
      await page.getByRole("button", { name: /Priority findings, coverage and limitations/ }).click();
      await expect(page.getByText("Vulnerability intelligence is stale")).toBeVisible();
    }
    await page.goto("/");
    await page.getByRole("button", { name: /Priority findings, coverage and limitations/ }).click();
    await expect(page.getByText("Coverage and limitations", { exact: true })).toBeVisible();
    await expect(page.getByText(/A completed scan is not proof the environment is secure/)).toBeVisible();
    expectNoIssues(issues);
  });

  test("reloading preserves the patch dashboard and dark theme stays overflow-free", async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/");
    const before = await page.getByRole("heading", { level: 1 }).textContent();
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);
    await page.getByRole("button", { name: /Switch to dark theme/ }).click();
    await expect(page.locator("html")).toHaveClass(/dark/);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);
    await page.reload();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText(before ?? "");
    await expect(page.locator("html")).toHaveClass(/dark/);
    await page.getByRole("button", { name: /Switch to light theme/ }).click();
  });
});
