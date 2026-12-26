import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { apiGet, expectNoIssues, trackIssues } from "./helpers";

async function expectNoSeriousAxe(page: import("@playwright/test").Page) {
  // axe-core's Firefox content process crashes on large pages and after
  // repeated scans; Chromium and WebKit cover accessibility across the suite.
  if (page.context().browser()?.browserType().name() === "firefox") return;
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  const bad = results.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  if (bad.length > 0) {
    console.log(JSON.stringify(bad.map((v) => ({ id: v.id, impact: v.impact, nodes: v.nodes.slice(0, 3).map((n) => n.target) })), null, 2));
  }
  expect(bad).toEqual([]);
}

test.describe("Endpoints workspace", () => {
  test("shows 300 seeded endpoints, distinguishes unknown/stale/failure states, filters reload, and reviews selections across pages", async ({ page }) => {
    const issues = trackIssues(page);
    const api = await apiGet<{ total: number; items: { id: string; host: string }[] }>(page, "/api/endpoints?page_size=1");
    expect(api.total).toBeGreaterThanOrEqual(300);
    await page.goto("/endpoints");
    await expect(page.getByRole("heading", { level: 1, name: "Endpoints" })).toBeVisible();
    const table = page.getByRole("table", { name: "Canonical endpoint inventory and patch readiness" });
    await expect(table).toBeVisible();
    await expect(page.getByText(new RegExp(`${api.total} endpoints`)).first()).toBeVisible();
    await expect(table.locator("tbody tr")).toHaveCount(25);

    // Newly enrolled/unassessed endpoint: unknown is explicit, never 0 missing.
    const search = page.getByLabel("Search endpoints by host, OS, status or report");
    await search.fill("fixture-endpoint-025");
    const unassessed = table.locator("tbody tr", { hasText: "fixture-endpoint-025" }).first();
    await expect(unassessed).toBeVisible();
    await expect(unassessed.getByText("Not assessed yet")).toBeVisible();
    await expect(unassessed.getByText("Unknown", { exact: true })).toBeVisible();
    await expect(unassessed.getByText("Offline")).toBeVisible();
    await expect(unassessed.getByText("Unassigned")).toBeVisible();
    await expect(unassessed.getByText("Blocked")).toBeVisible();
    // Scan-only record is distinct from enrolled endpoints.
    await search.fill("openclaw");
    const scanRow = table.locator("tbody tr", { hasText: "openclaw" }).first();
    await expect(scanRow.getByText("Scan-only")).toBeVisible();
    await expect(scanRow.getByText("No agent", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Clear filters" }).click();

    // Failure filter persists across reload and returns the incomplete assessment.
    await page.getByRole("button", { name: /^Filters/ }).click();
    await page.getByLabel("Failure / attention").selectOption("true");
    await expect(page).toHaveURL(/failure=true/);
    const failedRow = table.locator("tbody tr", { hasText: "fixture-endpoint-003" }).first();
    await expect(failedRow.getByText("Incomplete assessment")).toBeVisible();
    await expect(failedRow.getByText(/assessment incomplete/)).toBeVisible();
    await page.reload();
    await expect(table.locator("tbody tr", { hasText: "fixture-endpoint-003" })).toBeVisible();
    await page.getByRole("button", { name: "Clear filters" }).click();
    await expect(table.locator("tbody tr")).toHaveCount(25);

    // OS filter and search are URL state.
    await page.getByRole("button", { name: /^Filters/ }).click();
    await page.getByLabel("Operating system").selectOption("windows");
    await expect(page).toHaveURL(/os_family=windows/);
    await expect(table.locator("tbody tr", { hasText: "Windows" }).first()).toBeVisible();
    await page.reload();
    await expect(page.getByLabel("Operating system")).toHaveValue("windows");
    await page.getByRole("button", { name: "Clear filters" }).click();
    await expect(table.locator("tbody tr")).toHaveCount(25);

    // Select all matching across pages, reload preserving selection, exclude a row and review.
    await page.getByRole("checkbox", { name: "Select all endpoints on this page" }).check();
    await expect(page.getByText(/25 endpoints selected/).first()).toBeVisible();
    await page.getByRole("button", { name: `Select all ${api.total} matching` }).click();
    await expect(page.getByText(new RegExp(`All ${api.total} endpoints matching these filters are selected`)).first()).toBeVisible();
    await page.getByRole("button", { name: /Next/ }).click();
    await expect(page).toHaveURL(/page=2/);
    await page.reload();
    await expect(page.getByText(new RegExp(`All ${api.total} endpoints matching these filters are selected`)).first()).toBeVisible();
    const firstRow = table.locator("tbody tr").first();
    await firstRow.getByRole("checkbox").uncheck();
    await expect(page.getByText(new RegExp(`All ${api.total} endpoints matching these filters are selected \\(1 excluded\\)`)).first()).toBeVisible();
    await expect(page.getByRole("button", { name: "Deploy" })).toBeEnabled();
    await expect(page.getByText(/Deploy opens the shared read-only deployment wizard/)).toBeVisible();
    await page.getByRole("button", { name: "Review selection" }).click();
    const review = page.getByRole("dialog", { name: "Review endpoint selection" });
    await expect(review).toBeVisible();
    await expect(review.getByText("Selection matches current endpoint records")).toBeVisible();
    await expect(review.getByText(/read-only and does not authorize execution/)).toBeVisible();
    await expect(review.getByText(/Deploy opens the read-only deployment wizard/)).toBeVisible();
    await review.getByRole("button", { name: "Close review" }).click();
    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: "Clear", exact: true }).click();
    await expect(page).not.toHaveURL(/ep_all/);

    // Add endpoint dialog: signed installers and expiring single-use token management.
    await page.getByRole("button", { name: "Add endpoint" }).click();
    const add = page.getByRole("dialog", { name: "Add endpoint" });
    await expect(add.getByText(/Signed installers with expiring enrollment tokens/)).toBeVisible();
    await expect(add.getByText(/SHA-256 checksum/)).toBeVisible();
    await expect(add.getByText(/--enroll-token/).first()).toBeVisible();
    await add.getByLabel("Token label (optional)").fill("e2e endpoint token");
    await add.getByRole("button", { name: "Create enrollment token" }).click();
    await expect(add.getByText(/Token expires/)).toBeVisible();
    await expect(add.getByText("Enrollment token (shown once)")).toBeVisible();
    await expect(add.getByText(/Single use:/)).toBeVisible();
    await expect(add.locator("pre code").first()).toContainText("--enroll-token ");
    await add.getByRole("button", { name: "Close", exact: true }).click();
    await page.keyboard.press("Escape");
    expectNoIssues(issues);
  });

  test("inspects missing updates, software, deployments, trends and diagnostics with safe actions and blocked scan-only causes", async ({ page }) => {
    const issues = trackIssues(page);
    await page.goto("/endpoints/AGT-FIXTURE0000?tab=missing-updates");
    await expect(page.getByRole("heading", { level: 1, name: "fixture-endpoint-000" })).toBeVisible();
    await expect(page.getByRole("tab", { name: "Missing updates" })).toHaveAttribute("aria-selected", "true");
    await expect(page.getByRole("link", { name: /Update fixture-agent-pkg to 2.0-1/ })).toBeVisible();
    await expect(page.getByText(/Eligible for deployment/)).toBeVisible();
    await expect(page.getByRole("link", { name: /Update fixture-agent-pkg/ })).toHaveAttribute("href", /\/updates\?q=fixture-agent-pkg&upd_open=UPD-/);
    // Safe actions are enabled for a capable active agent and queue the real read-only tasks.
    const refresh = page.getByRole("button", { name: "Refresh updates" });
    const assess = page.getByRole("button", { name: "Run assessment" });
    await expect(refresh).toBeEnabled();
    await expect(assess).toBeEnabled();
    await assess.click();
    await expect(page.getByText(/Assessment queued for fixture-endpoint-000|assessment is already queued/)).toBeVisible();
    await refresh.click();
    await expect(page.getByText(/Read-only update refresh queued|update refresh is already queued/)).toBeVisible();
    // Overview has the accessible eligibility blocker and never claims patch readiness.
    await page.getByRole("tab", { name: "Overview" }).click();
    await expect(page.getByText(/does not advertise a compatible patch capability/)).toBeVisible();
    await expect(page.getByText("Not eligible for patching")).toBeVisible();
    await expect(page.getByRole("button", { name: "Open updates for this endpoint" })).toBeVisible();
    // Installed software tab.
    await page.getByRole("tab", { name: "Installed updates & software" }).click();
    await expect(page.getByRole("heading", { name: "Installed software" })).toBeVisible();
    await expect(page.getByText("openssl").first()).toBeVisible();
    await expect(page.getByLabel("Search installed software")).toBeVisible();
    // Deployment history tab links remain available.
    await page.getByRole("tab", { name: "Deployment history" }).click();
    await expect(page.getByRole("heading", { name: "Managed deployment history" })).toBeVisible();
    await expect(page.getByRole("link", { name: "Open Verification" })).toHaveAttribute("href", "/remediation?tab=verification");
    await expect(page.getByRole("heading", { name: "Verified receipts" })).toBeVisible();
    // Diagnostics keeps raw identifiers, events and report history.
    await page.getByRole("tab", { name: "Diagnostics" }).click();
    await expect(page.getByText("AGT-FIXTURE0000").first()).toBeVisible();
    await expect(page.getByRole("heading", { name: "Report history" })).toBeVisible();
    await expect(page.getByRole("link", { name: "SCAN-FIXTURE-EP-000" }).first()).toBeVisible();

    // Scan-only endpoint: actions remain visible but disabled with reasons, and trends/findings remain.
    const scan = await apiGet<{ items: { id: string; host: string }[] }>(page, "/api/endpoints?q=openclaw");
    expect(scan.items.length).toBe(1);
    await page.goto(`/endpoints/${encodeURIComponent(scan.items[0].id)}`);
    await expect(page.getByRole("heading", { level: 1, name: "openclaw" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Run assessment" })).toBeDisabled();
    await expect(page.getByRole("button", { name: "Refresh updates" })).toBeDisabled();
    await expect(page.getByText(/No enrolled agent exists for this scan-only or conflict record/).first()).toBeVisible();
    await page.getByRole("tab", { name: "Vulnerabilities" }).click();
    await expect(page.getByRole("heading", { name: /Vulnerability Trends/ })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Findings on this endpoint" })).toBeVisible();
    await expect(page.getByText("CVE-2026-0001").first()).toBeVisible();
    await expect(page.getByRole("link", { name: "Risk exceptions" })).toHaveAttribute("href", "/remediation?tab=exceptions");
    await page.getByRole("tab", { name: "Diagnostics" }).click();
    await expect(page.getByText(/scan-only or historical record/)).toBeVisible();
    expectNoIssues(issues);
  });

  test("keeps revoked, renamed and duplicate-name identities distinct and preserves legacy routes", async ({ page }) => {
    // The duplicate-hostname detail intentionally returns 409; that expected
    // conflict response is asserted directly rather than treated as a defect.
    // Revoked endpoint: visible read-only history with blocked reasons.
    await page.goto("/endpoints/AGT-FIXTURE0013");
    await expect(page.getByText(/Credential revoked/)).toBeVisible();
    await expect(page.getByRole("button", { name: "Run assessment" })).toBeDisabled();
    await expect(page.getByRole("button", { name: "Refresh updates" })).toBeDisabled();
    await expect(page.getByText(/Re-enroll the device with a new token/).first()).toBeVisible();
    // Renamed/mismatched endpoint.
    await page.goto("/endpoints/AGT-FIXTURERENAMED");
    await expect(page.getByText(/Hostname changed/)).toBeVisible();
    await expect(page.getByText(/Revoke the old credential and re-enroll/)).toBeVisible();
    // Duplicate hostname: list keeps two records and hostname detail route refuses to guess.
    await page.goto("/endpoints?q=fixture-dup-host");
    const table = page.getByRole("table", { name: "Canonical endpoint inventory and patch readiness" });
    await expect(table.locator("tbody tr")).toHaveCount(2);
    await expect(table.getByText("Name shared").first()).toBeVisible();
    await page.goto("/endpoints/fixture-dup-host");
    await expect(page.getByText(/Could not load this endpoint/)).toBeVisible();
    await expect(page.getByText(/multiple endpoints; use a canonical endpoint id/)).toBeVisible();
    // Legacy URLs remain compatible safe views.
    await page.goto("/assets");
    await expect(page.getByRole("heading", { level: 1, name: "Assets" })).toBeVisible();
    await page.goto("/assets/openclaw");
    await expect(page.getByRole("heading", { level: 1, name: "openclaw" })).toBeVisible();
    await page.goto("/fleet");
    await expect(page.getByRole("heading", { level: 1, name: "Fleet" })).toBeVisible();
  });

  test("keeps mobile layout overflow-free, keyboard tables operable, and light/dark axe-clean", async ({ page }) => {
    const issues = trackIssues(page);
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto("/endpoints");
    await expect(page.getByRole("heading", { level: 1, name: "Endpoints" })).toBeVisible();
    const table = page.getByRole("table", { name: "Canonical endpoint inventory and patch readiness" });
    await expect(table).toBeVisible();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(overflow).toBeLessThanOrEqual(1);
    await expect(table.getByRole("columnheader").first()).toBeVisible();
    // Keyboard filter and sort controls are reachable.
    const sortByOs = page.getByRole("button", { name: "Sort by OS" });
    await sortByOs.focus();
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(/sort=os/);
    await expectNoSeriousAxe(page);
    await page.getByRole("button", { name: /Switch to dark theme/ }).click();
    await expect(page.locator("html")).toHaveClass(/dark/);
    // Let the 120ms color transition settle before sampling contrast.
    await page.waitForTimeout(250);
    await expectNoSeriousAxe(page);
    await page.goto("/endpoints/AGT-FIXTURE0000");
    await expect(page.getByRole("heading", { level: 1, name: "fixture-endpoint-000" })).toBeVisible();
    const detailOverflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    expect(detailOverflow).toBeLessThanOrEqual(1);
    await expectNoSeriousAxe(page);
    await page.getByRole("button", { name: /Switch to light theme/ }).click();
    await expect(page.locator("html")).not.toHaveClass(/dark/);
    expectNoIssues(issues);
  });
});
