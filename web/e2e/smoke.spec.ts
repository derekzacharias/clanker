import { test, expect } from "@playwright/test";
import { trackIssues, expectNoIssues } from "./helpers";

/**
 * Route inventory: every reachable screen must render, be titled, and produce no
 * console errors, page errors or failed requests.
 */
const ROUTES: { path: string; heading: RegExp }[] = [
  { path: "/", heading: /^Dashboard$/i },
  { path: "/assets", heading: /^Assets$/i },
  { path: "/endpoints", heading: /^Endpoints$/i },
  { path: "/endpoints/AGT-FIXTURE0000", heading: /fixture-endpoint-000/i },
  { path: "/assets/openclaw", heading: /openclaw/i },
  { path: "/vulnerabilities", heading: /^Findings$/i },
  { path: "/scans", heading: /^Scans$/i },
  { path: "/scans/new", heading: /^New scan$/i },
  { path: "/reports", heading: /^Reports$/i },
  { path: "/deployments", heading: /^Deployments$/i },
  { path: "/deployments?campaign=CAMP-FIXTURE-ACTIVE", heading: /^Deployments$/i },
  { path: "/policies", heading: /^Policies$/i },
  { path: "/settings", heading: /^Administration$/i },
  { path: "/settings?tab=intelligence", heading: /^Administration$/i },
  { path: "/fleet", heading: /^Fleet$/i },
  { path: "/remediation", heading: /^Remediation$/i },
  { path: "/remediation?tab=verification", heading: /^Remediation$/i },
  { path: "/remediation?tab=exceptions", heading: /^Remediation$/i },
  { path: "/remediation?tab=team", heading: /^Remediation$/i },
  { path: "/fix-verify", heading: /^Remediation$/i },
  { path: "/settings?tab=improvement", heading: /^Administration$/i },
  { path: "/settings?tab=advanced&section=ask", heading: /^Administration$/i },
  { path: "/settings?tab=access", heading: /^Administration$/i },
  { path: "/account", heading: /^Profile & Account$/i },
];

for (const route of ROUTES) {
  test(`route ${route.path} renders cleanly`, async ({ page }) => {
    const issues = trackIssues(page);
    await page.goto(route.path);
    await expect(page.getByRole("heading", { level: 1, name: route.heading })).toBeVisible();
    // No crash card, no auth prompt with a valid token.
    await expect(page.getByRole("alert").filter({ hasText: /could not be displayed/i })).toHaveCount(0);
    await expect(page.getByRole("dialog")).toHaveCount(0);
    expectNoIssues(issues);
  });
}

test("unknown route shows a recoverable 404 screen", async ({ page }) => {
  const issues = trackIssues(page);
  await page.goto("/does-not-exist");
  await expect(page.getByRole("heading", { name: /Page not found/i })).toBeVisible();
  await expect(page.getByRole("link", { name: /Back to overview/i })).toBeVisible();
  expectNoIssues(issues);
});

test("sidebar navigation reaches every section", async ({ page }) => {
  await page.goto("/");
  for (const [label, url] of [
    ["Endpoints", /\/endpoints$/],
    ["Updates", /\/updates$/],
    ["Deployments", /\/deployments$/],
    ["Policies", /\/policies$/],
    ["Reports", /\/reports$/],
    ["Administration", /\/settings/],
    ["Dashboard", /\/$/],
  ] as const) {
    const group = label === "Administration" ? "Administration" : "Workflow";
    const nav = page.getByRole("navigation", { name: group, exact: true });
    await nav.getByRole("link", { name: label, exact: true }).click();
    await expect(page).toHaveURL(url);
  }
});

test("active navigation item is marked for assistive technology", async ({ page }) => {
  await page.goto("/deployments");
  await expect(page.getByRole("navigation", { name: /Workflow/i }).getByRole("link", { name: "Deployments" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  // Legacy routes stay reachable and map to the relevant primary destination.
  await page.goto("/scans");
  await expect(page.getByRole("navigation", { name: /Workflow/i }).getByRole("link", { name: "Reports" })).toHaveAttribute("aria-current", "page");
  await page.goto("/fleet");
  await expect(page.getByRole("navigation", { name: /Workflow/i }).getByRole("link", { name: "Endpoints" })).toHaveAttribute("aria-current", "page");
});
