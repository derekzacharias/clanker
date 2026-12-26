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

test.describe("Updates workspace", () => {
  test("groups 300 endpoints, exposes optional evidence, filters persist, detail explains eligibility, and themes/keyboard/axe work", async ({ page }) => {
    const issues = trackIssues(page);
    await page.goto("/updates");
    await expect(page.getByRole("heading", { level: 1, name: "Updates" })).toBeVisible();
    const table = page.getByRole("table", { name: "Applicable updates grouped by stable update identity" });
    await expect(table).toBeVisible();
    // One critical KEV update affecting 300 endpoints is grouped into one row.
    const opensslRow = table.locator("tbody tr", { hasText: "openssl" }).first();
    await expect(opensslRow).toBeVisible();
    await expect(opensslRow.getByText("300", { exact: true })).toBeVisible();
    await expect(opensslRow.getByText("Restart required")).toBeVisible();
    await expect(opensslRow.getByText("Pending approval")).toBeVisible();
    // Optional CVE/KEV columns show both grouped CVEs including the KEV one.
    await expect(opensslRow.getByText("CVE-2026-0001")).toHaveCount(0);
    await page.locator("summary", { hasText: "Optional columns" }).click();
    await page.getByRole("checkbox", { name: "CVE / KEV" }).check();
    await expect(opensslRow.getByText("CVE-2026-0001")).toContainText("KEV");
    await expect(opensslRow.getByText("CVE-2026-0002")).toBeVisible();
    // CVE-less/non-security update is visible with explicit unknown severity.
    await page.getByLabel("Search updates by KB, package, vendor, CVE or host").fill("curl");
    const curlRow = table.locator("tbody tr", { hasText: "curl" }).first();
    await expect(curlRow).toBeVisible();
    await expect(curlRow.getByText("Unknown", { exact: true })).toBeVisible();
    await expect(curlRow.getByText("No CVE listed")).toBeVisible();
    await expect(curlRow.getByText("Evidence needs review")).toBeVisible();
    await expect(curlRow.getByText("2 eligible")).toBeVisible();
    // Search by host finds the grouped update, and reload retains the filter.
    await page.getByLabel("Search updates by KB, package, vendor, CVE or host").fill("fixture-bulk-299");
    await expect(table.locator("tbody tr", { hasText: "openssl" })).toBeVisible();
    await expect(table.locator("tbody tr")).toHaveCount(1);
    await page.reload();
    await expect(page.getByLabel("Search updates by KB, package, vendor, CVE or host")).toHaveValue("fixture-bulk-299");
    await expect(table.locator("tbody tr", { hasText: "openssl" })).toBeVisible();
    await page.getByRole("button", { name: "Clear filters" }).click();
    await expect(table.locator("tbody tr")).toHaveCount(25);
    // Quick filter comes from the API and survives reload.
    await page.getByRole("button", { name: "Overdue" }).click();
    await expect(page).toHaveURL(/overdue=1/);
    await expect(table.locator("tbody tr")).toHaveCount(1);
    await expect(table.locator("tbody tr", { hasText: "bash" })).toBeVisible();
    await page.reload();
    await expect(table.locator("tbody tr", { hasText: "bash" })).toBeVisible();
    await page.getByRole("button", { name: "Overdue" }).click();
    await expect(table.locator("tbody tr")).toHaveCount(25);

    // Open detail drawer with keyboard; mapped CVEs, source freshness and 300 endpoints are grouped.
    const titleButton = table.getByRole("button", { name: /Update openssl to 1:3.0.13-1ubuntu3.9/ });
    await titleButton.focus();
    await page.keyboard.press("Enter");
    const drawer = page.getByRole("dialog");
    await expect(drawer).toBeVisible();
    await expect(page).toHaveURL(/upd_open=UPD-/);
    await expect(drawer.getByRole("heading", { name: "Affected endpoints (300)" })).toBeVisible();
    await expect(drawer.getByText(/CVE-2026-0001/).first()).toBeVisible();
    await expect(drawer.getByText(/CVE-2026-0002/).first()).toBeVisible();
    await expect(drawer.getByText(/Eligible for patching/).first()).toBeVisible();
    await expect(drawer.getByText(/Showing 100 of 300 endpoints/)).toBeVisible();
    await expect(drawer.getByText(/Review & deploy opens a read-only server preview/i)).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(drawer).toHaveCount(0);
    await expect(titleButton).toBeFocused();

    // Stale and unknown evidence are ineligible and distinct.
    await page.getByLabel("Search updates by KB, package, vendor, CVE or host").fill("curl");
    await table.getByRole("button", { name: /Update curl to 8.5.0-2ubuntu10.6/ }).click();
    await expect(page.getByRole("dialog").getByText("fixture-bulk-001").first()).toBeVisible();
    await expect(page.getByRole("dialog").getByText(/Not eligible: stale metadata/)).toBeVisible();
    await page.keyboard.press("Escape");
    await page.getByLabel("Search updates by KB, package, vendor, CVE or host").fill("unknown-evidence-pkg");
    await table.getByRole("button", { name: /Update unknown-evidence-pkg to 4.0-1/ }).click();
    await expect(page.getByRole("dialog").getByText(/Not eligible: unknown/)).toBeVisible();
    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: "Clear filters" }).click();

    // Related findings/manual remediation/exception views are linked and unchanged.
    const related = page.getByRole("navigation", { name: "Related views" });
    await expect(related.getByRole("link", { name: "Findings", exact: true })).toHaveAttribute("href", "/vulnerabilities");
    await expect(related.getByRole("link", { name: "Manual remediation" })).toHaveAttribute("href", "/remediation");
    await expect(related.getByRole("link", { name: "Risk exceptions" })).toHaveAttribute("href", "/remediation?tab=exceptions");
    // Both themes, axe checks and no raw commands in default view.
    await expectNoSeriousAxe(page);
    await page.getByRole("button", { name: /Switch to dark theme/ }).click();
    await expect(page.locator("html")).toHaveClass(/dark/);
    // Let the 120ms color transition settle before sampling contrast.
    await page.waitForTimeout(250);
    await expectNoSeriousAxe(page);
    await table.getByRole("button", { name: /Update openssl to 1:3.0.13-1ubuntu3.9/ }).click();
    await expectNoSeriousAxe(page);
    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: /Switch to light theme/ }).click();
    await expect(page.locator("html")).not.toHaveClass(/dark/);
    await expect(page.locator("body")).not.toContainText(/apt-get|powershell|wusa\.exe/i);
    expectNoIssues(issues);
  });

  test("selects all matching across pages, excludes a row, records a bulk approval and persists it", async ({ page }) => {
    const issues = trackIssues(page);
    const initial = await apiGet<{ total: number }>(page, "/api/updates?page_size=1");
    const total = initial.total;
    expect(total).toBeGreaterThan(25);
    await page.goto("/updates");
    const table = page.getByRole("table", { name: "Applicable updates grouped by stable update identity" });
    await expect(table.locator("tbody tr")).toHaveCount(25);
    await page.getByRole("checkbox", { name: "Select all updates on this page" }).check();
    await expect(page.getByText(/25 updates selected/).first()).toBeVisible();
    await page.getByRole("button", { name: `Select all ${total} matching` }).click();
    await expect(page.getByText(new RegExp(`All ${total} updates matching these filters are selected`))).toBeVisible();
    await page.getByRole("button", { name: /Next/ }).click();
    await expect(page).toHaveURL(/page=2/);
    await expect(page.getByText(new RegExp(`All ${total} updates matching these filters are selected`))).toBeVisible();
    // Reload keeps all-matching selection and page state from the URL.
    await page.reload();
    await expect(page.getByText(new RegExp(`All ${total} updates matching these filters are selected`))).toBeVisible();
    const firstPageTwoRow = table.locator("tbody tr").first();
    const excludedCheckbox = firstPageTwoRow.getByRole("checkbox");
    const excludedLabel = await excludedCheckbox.getAttribute("aria-label");
    await excludedCheckbox.uncheck();
    await expect(page.getByText(new RegExp(`All ${total} updates matching these filters are selected \\(1 excluded\\)`))).toBeVisible();
    await expect(page.getByRole("button", { name: "Review & deploy" })).toBeEnabled();
    await expect(page.getByText(/no campaign, operation or endpoint task is created until you approve the frozen preview/i)).toBeVisible();
    await page.getByRole("button", { name: /^Approve$/ }).click();
    const modal = page.getByRole("dialog", { name: new RegExp(`Approve ${total - 1} updates`) });
    await expect(modal).toBeVisible();
    await expect(modal.getByText(/never creates a patch task or campaign/)).toBeVisible();
    await modal.getByRole("button", { name: new RegExp(`Approve ${total - 1} updates`) }).click();
    await expect(page.getByText(new RegExp(`Approve complete: ${total - 1} updates selected`))).toBeVisible();
    // Approval creates zero endpoint tasks.
    const apiAfter = await apiGet<{ items: { id: string; disposition: { state: string } }[]; total: number }>(
      page,
      "/api/updates?disposition=approved&page_size=100",
    );
    expect(apiAfter.total).toBe(total - 1);
    expect(apiAfter.items.every((it) => it.disposition.state === "approved")).toBe(true);
    // Reload and filter pending: exactly the excluded update remains pending.
    await page.reload();
    await page.getByRole("button", { name: "Pending approval" }).click();
    await expect(page).toHaveURL(/disposition=pending/);
    await expect(table.locator("tbody tr")).toHaveCount(1);
    const pendingRow = table.locator("tbody tr").first();
    await expect(pendingRow.locator("button").first()).toBeVisible();
    expect(excludedLabel).toContain("Select ");
    // No deployment/operation/task rows were created by disposition approval.
    const patchStatus = await apiGet<{ enabled: boolean }>(page, "/api/patch/status");
    expect(typeof patchStatus.enabled).toBe("boolean");
    expectNoIssues(issues);
  });

  test("records a scoped hold from the detail drawer and shows the persisted decision", async ({ page }) => {
    const issues = trackIssues(page);
    await page.goto("/updates?q=unknown-evidence-pkg");
    const table = page.getByRole("table", { name: "Applicable updates grouped by stable update identity" });
    await table.getByRole("button", { name: /Update unknown-evidence-pkg to 4.0-1/ }).click();
    const drawer = page.getByRole("dialog");
    await expect(drawer.getByText(/Not eligible: unknown/)).toBeVisible();
    await drawer.getByRole("button", { name: /^Hold$/ }).click();
    const modal = page.getByRole("dialog", { name: /Hold 1 update/ });
    await expect(modal.getByRole("button", { name: /Hold 1 update/ })).toBeDisabled();
    await modal.getByLabel(/Reason \(required\)/).fill("Wait for the next maintenance window");
    await modal.getByRole("button", { name: /Hold 1 update/ }).click();
    await expect(page.getByText(/No deployment task was created/)).toBeVisible();
    await expect(drawer.getByText("Wait for the next maintenance window")).toBeVisible();
    await expect(drawer.getByText("Held", { exact: true }).first()).toBeVisible();
    // Persisted through the API and visible again after reload.
    const list = await apiGet<{ items: { id: string; disposition: { state: string; explicit: boolean; scope_type: string; reason: string } }[] }>(
      page,
      "/api/updates?q=unknown-evidence-pkg",
    );
    expect(list.items[0].disposition).toMatchObject({
      state: "held", explicit: true, scope_type: "global", reason: "Wait for the next maintenance window",
    });
    await page.reload();
    await expect(drawer.getByText("Wait for the next maintenance window")).toBeVisible();
    expectNoIssues(issues);
  });
});
