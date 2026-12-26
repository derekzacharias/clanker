import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { apiGet, enrollEndpoint, expectNoIssues, trackIssues, type TestEndpoint } from "./helpers";

function agentHeaders(token: string) {
  return { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
}

async function expectNoSeriousAxe(page: Page) {
  // axe-core's Firefox content process crashes on large modals and after
  // repeated scans; Chromium and WebKit cover accessibility across the suite.
  if (page.context().browser()?.browserType().name() === "firefox") return;
  const results = await new AxeBuilder({ page })
    .include('[role="dialog"]')
    .setLegacyMode()
    .options({ resultTypes: ["violations"] })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  const bad = results.violations.filter((v) => v.impact === "serious" || v.impact === "critical");
  if (bad.length > 0) {
    console.log(JSON.stringify(bad.map((v) => ({ id: v.id, impact: v.impact, nodes: v.nodes.slice(0, 3).map((n) => n.target) })), null, 2));
  }
  expect(bad).toEqual([]);
}

function capability(platform = "debian", adapter = "apt") {
  const at = new Date().toISOString();
  const ok = { ok: true, status: "ok", observed_at: at };
  return {
    protocol_version: 1,
    service_identity: platform === "windows" ? "windows-system-task" : "systemd-system",
    elevated: true,
    platform,
    adapter,
    adapter_version: "1",
    service: ok,
    privilege: ok,
    adapter_check: ok,
    source_reachability: ok,
    update_data_freshness: ok,
    ready: true,
    observed_at: at,
  };
}

async function checkinWizardEndpoint(page: Page, endpoint: TestEndpoint, opts: { managed?: boolean; withCapability?: boolean; platform?: string; adapter?: string } = {}) {
  const body = {
    state: "idle", phase: "watching", percent: 100, message: "e2e wizard watcher",
    os: "Ubuntu 24.04", version: "0.5.1",
    managed_patching: opts.managed ?? true,
    ...(opts.withCapability === false ? {} : { patch_capability: capability(opts.platform, opts.adapter) }),
    capabilities: ["update-refresh"],
  };
  const res = await page.request.post("/api/agents/checkin", { headers: agentHeaders(endpoint.token), data: body });
  expect(res.status(), `checkin ${endpoint.host}: ${await res.text()}`).toBe(204);
}

async function uploadWizardUpdate(page: Page, endpoint: TestEndpoint, opts: { status?: "fresh_complete" | "stale"; pkg?: string; revision?: string; target?: string; title?: string; cves?: string[]; restart?: boolean } = {}) {
  const pkg = opts.pkg ?? "fixture-wizard-pkg";
  const revision = opts.revision ?? "2.0-1";
  const target = opts.target ?? "2.0-1";
  const now = new Date().toISOString();
  const status = opts.status ?? "fresh_complete";
  const report = {
    schema_version: "1.0",
    report_id: `WIZ-${endpoint.id}-${status}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    metadata: {
      complete: true, tool_version: "e2e-wizard", mode: "update_refresh", host: endpoint.host,
      started_at: now, finished_at: now, offline: true,
    },
    inventory: {
      asset: { hostname: endpoint.host, os: "Ubuntu", os_version: "24.04", arch: "amd64" },
      collected_at: now, packages: [],
    },
    findings: [],
    summary: { total: 0, actionable: 0, kev_count: 0, by_severity: {}, by_affected: {}, not_affected: 0 },
    update_observations: [{
      provider: "apt", platform: "debian", source: "e2e-wizard", source_kind: "native",
      status, freshness: status === "stale" ? "stale" : "fresh", reason: status === "stale" ? "e2e simulated stale update metadata" : "",
      collected_at: now, product: "Ubuntu 24.04 LTS", build: "24.04", architecture: "amd64",
      candidates: [{
        update_id: pkg, revision, package_name: pkg, architecture: "amd64",
        target_version: target, offered_version: target, installed_version: "1.0",
        title: opts.title ?? `Update ${pkg} to ${target}`, vendor: "Ubuntu",
        classifications: ["Security Updates"], severity: "high", cves: opts.cves ?? ["CVE-2026-7777"],
        source: "e2e-wizard", state: "offered", applicability: "eligible", expected_restart: opts.restart ?? true,
      }],
    }],
  };
  const res = await page.request.post("/api/agents/report", { headers: agentHeaders(endpoint.token), data: report });
  expect(res.status(), `update report ${endpoint.host}: ${res.status()} ${await res.text()}`).toBe(200);
}

async function setupWizardFleet(page: Page, suffix: string) {
  const pkg = `wizard-pkg-${suffix}`;
  const a = await enrollEndpoint(page, `fixture-wizard-a-${suffix}`);
  const b = await enrollEndpoint(page, `fixture-wizard-b-${suffix}`);
  const stale = await enrollEndpoint(page, `fixture-wizard-stale-${suffix}`);
  const incompatible = await enrollEndpoint(page, `fixture-wizard-old-${suffix}`);
  for (const ep of [a, b]) {
    await checkinWizardEndpoint(page, ep);
    await uploadWizardUpdate(page, ep, { pkg, title: `Update ${pkg} to 2.0-1`, cves: ["CVE-2026-7777"], restart: ep === a });
  }
  await checkinWizardEndpoint(page, stale);
  await uploadWizardUpdate(page, stale, { pkg, title: `Update ${pkg} to 2.0-1`, status: "stale" });
  await checkinWizardEndpoint(page, incompatible, { managed: true, withCapability: false });
  await uploadWizardUpdate(page, incompatible, { pkg, title: `Update ${pkg} to 2.0-1` });
  return { a, b, stale, incompatible, packageName: pkg };
}

test.describe("Deployment wizard", () => {
  test("starts in Updates with 300 endpoint data, reviews exact targets/exclusions/UTC/reboot, and double-click confirms once", async ({ page, browserName }) => {
    const issues = trackIssues(page);
    const suffix = `upd-${page.context().browser()?.browserType().name() ?? "b"}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const fleet = await setupWizardFleet(page, suffix);
    const endpointsBefore = await apiGet<{ total: number }>(page, "/api/endpoints?page_size=1");
    expect(endpointsBefore.total).toBeGreaterThanOrEqual(300);
    const campaignName = `E2E wizard rollout ${suffix}`;

    await page.goto(`/updates?q=${encodeURIComponent(fleet.packageName)}`);
    const table = page.getByRole("table", { name: "Applicable updates grouped by stable update identity" });
    await expect(table).toBeVisible();
    const row = table.locator("tbody tr", { hasText: `Update ${fleet.packageName} to 2.0-1` }).first();
    await expect(row).toBeVisible();
    await row.getByRole("checkbox").check();
    const reviewDeploy = page.getByRole("button", { name: "Review & deploy" }).first();
    await expect(reviewDeploy).toBeEnabled();
    await reviewDeploy.click();

    const dialog = page.getByRole("dialog", { name: /Review and deploy updates/i });
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole("heading", { name: /1\. Confirm updates and endpoints/i })).toBeVisible();
    await expect(dialog.getByText("Explicit selection", { exact: true })).toBeVisible();
    await expect(dialog.getByText(/1 update explicitly selected/i)).toBeVisible();
    await expect(dialog.getByText(/endpoints match the current filter/i)).toBeVisible();
    await dialog.getByRole("button", { name: /Continue to schedule/i }).click();
    await expect(dialog.getByRole("heading", { name: /2\. Schedule and reboot/i })).toBeVisible();
    await dialog.getByLabel("Deployment name").fill(campaignName);
    // Safe defaults are manual reboot, Run now bounded window and stop on failure.
    await expect(dialog.getByLabel("Reboot policy")).toHaveValue("manual");
    await expect(dialog.getByRole("button", { name: /Run now/i })).toHaveAttribute("aria-pressed", "true");
    await dialog.getByText("Advanced canary and concurrency").click();
    await expect(dialog.getByLabel("Max concurrency")).toBeVisible();
    await expect(dialog.getByLabel("Max concurrency")).toHaveValue("1");
    await expect(dialog.getByText(/Missed-window and expiry rules/i)).toBeVisible();
    await dialog.getByRole("button", { name: /Preview deployment/i }).click();

    await expect(dialog.getByRole("heading", { name: /3\. Review the read-only server preview/i })).toBeVisible({ timeout: 15_000 });
    await expect(dialog.getByText(/Exact preview summary/i)).toBeVisible();
    const summary = dialog.getByTestId("preview-summary");
    await expect(summary).toContainText("Eligible targets");
    await expect(dialog.getByText(/Exact eligible targets \(2\)/)).toBeVisible();
    await expect(dialog.getByText(fleet.a.host).first()).toBeVisible();
    await expect(dialog.getByText(fleet.b.host).first()).toBeVisible();
    await expect(dialog.getByText(/target 2\.0-1/i).first()).toBeVisible();
    await expect(dialog.getByText(/installed 1\.0/i).first()).toBeVisible();
    // Exclusions include 300-endpoint offline/unmanaged devices and the stale endpoint.
    await expect(dialog.getByText(/Exclusion reasons/i).first()).toBeVisible();
    await expect(dialog.getByText(/Endpoint offline/i).first()).toBeVisible();
    await expect(dialog.getByText(/Managed patching not enabled/i).first()).toBeVisible();
    await expect(dialog.getByText(/Stale update evidence/i).first()).toBeVisible();
    await expect(dialog.getByText(/Agent upgrade required/i).first()).toBeVisible();
    // Exact UTC + local schedule review and reboot/rollback/dependency impact.
    const utc = dialog.getByTestId("review-window-utc");
    await expect(utc).toContainText("UTC");
    await expect(utc).toContainText(/\d{4}-\d{2}-\d{2}T/);
    await expect(dialog.getByTestId("review-window-local")).toBeVisible();
    await expect(dialog.getByText(/require a restart/i).first()).toBeVisible();
    await expect(dialog.getByText(/Dependencies and removals/i)).toBeVisible();
    await expect(dialog.getByText(/Rollback risk/i).first()).toBeVisible();
    await expect(dialog.getByText(/Canary batch:/i)).toBeVisible();
    // The large preview audit crashes Firefox during or after axe runs.
    if (browserName !== "firefox") await expectNoSeriousAxe(page);
    await expect(dialog.getByRole("button", { name: /Request approval/i })).toHaveCount(0);
    const approve = dialog.getByRole("button", { name: /Approve deployment/i });
    await expect(approve).toBeEnabled();
    // Double-click must yield one authorized deployment.
    let confirmRequests = 0;
    page.on("request", (req) => {
      if (req.method() === "POST" && req.url().includes("/api/patch/deployments/previews/") && req.url().endsWith("/confirm")) confirmRequests++;
    });
    try {
      await approve.dblclick();
      await expect(page).toHaveURL(/\/deployments\?campaign=/, { timeout: 15_000 });
      await expect(page.getByRole("heading", { level: 1, name: "Deployments" })).toBeVisible();
      expect(confirmRequests).toBe(1);
      const campaigns = await apiGet<{ items: { id: string; name: string }[]; total: number }>(page, `/api/patch/campaigns?q=${encodeURIComponent(campaignName)}`);
      expect(campaigns.items.filter((c) => c.name === campaignName)).toHaveLength(1);
      const ops = await apiGet<{ items: { asset: string; campaign_id?: string }[]; total: number }>(page, `/api/patch/operations?q=${encodeURIComponent(suffix)}`);
      const wizardAssets = new Set([fleet.a.host, fleet.b.host]);
      expect(ops.items.filter((op) => wizardAssets.has(op.asset))).toHaveLength(2);
      await expect(page.getByText(campaignName).first()).toBeVisible();
      await expect(page.getByRole("heading", { name: fleet.a.host })).toBeVisible();
    } finally {
      // A failed assertion after approval must not leave queued work that
      // consumes the shared fixture server's deployment capacity.
      const campaigns = await apiGet<{ items: { id: string; name: string }[] }>(page, `/api/patch/campaigns?q=${encodeURIComponent(campaignName)}`);
      for (const campaign of campaigns.items.filter((c) => c.name === campaignName)) {
        const canceled = await page.request.post(`/api/patch/campaigns/${campaign.id}/cancel`);
        expect(canceled.status(), await canceled.text()).toBe(200);
      }
    }
    expectNoIssues(issues);
  });

  test("starts in Endpoints with all 300 matching, filters updates, shows exclusion reasons, and cancel/back/Escape create no jobs", async ({ page }) => {
    const issues = trackIssues(page);
    const suffix = `ep-${page.context().browser()?.browserType().name() ?? "b"}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const fleet = await setupWizardFleet(page, suffix);
    const campaignsBefore = await apiGet<{ total: number }>(page, "/api/patch/campaigns?page_size=1");
    const opsBefore = await apiGet<{ total: number }>(page, "/api/patch/operations?page_size=1");

    await page.goto("/endpoints");
    await expect(page.getByRole("heading", { level: 1, name: "Endpoints" })).toBeVisible();
    // Switch to the dark theme before opening the wizard so both themes are exercised cleanly.
    await page.getByRole("button", { name: /Switch to dark theme/ }).click();
    await expect(page.locator("html")).toHaveClass(/dark/);
    const table = page.getByRole("table", { name: "Canonical endpoint inventory and patch readiness" });
    await expect(table.locator("tbody tr")).toHaveCount(25);
    await page.getByRole("checkbox", { name: "Select all endpoints on this page" }).check();
    await page.getByRole("button", { name: /Select all \d+ matching/ }).click();
    await expect(page.getByText(/All \d+ endpoints matching these filters are selected/).first()).toBeVisible();
    const deploy = page.getByRole("button", { name: "Deploy" });
    await expect(deploy).toBeEnabled();
    await deploy.click();

    const dialog = page.getByRole("dialog", { name: /Review and deploy updates/i });
    await expect(dialog).toBeVisible();
    await expect(dialog.getByRole("heading", { name: /1\. Confirm updates and endpoints/i })).toBeVisible();
    await expect(dialog.getByText("Updates: all offered updates · Endpoints: all matching filter")).toBeVisible();
    await expect(dialog.getByText(/endpoints match the current filter/i)).toBeVisible();
    await dialog.getByLabel("Update scope").selectOption("filter");
    await dialog.getByLabel("Update search").fill(fleet.packageName);
    await expect(dialog.getByText(/1 update match the current filter/i)).toBeVisible({ timeout: 15_000 });
    await dialog.getByRole("button", { name: /Continue to schedule/i }).click();
    await expect(dialog.getByRole("heading", { name: /2\. Schedule and reboot/i })).toBeVisible();
    await dialog.getByLabel("Deployment name").fill(`E2E endpoint wizard ${suffix}`);
    // Back retains scope and configuration.
    await dialog.getByRole("button", { name: /^Back$/ }).click();
    await expect(dialog.getByLabel("Update search")).toHaveValue(fleet.packageName);
    await dialog.getByRole("button", { name: /Continue to schedule/i }).click();
    await expect(dialog.getByLabel("Deployment name")).toHaveValue(`E2E endpoint wizard ${suffix}`);
    await dialog.getByRole("button", { name: /Preview deployment/i }).click();
    await expect(dialog.getByRole("heading", { name: /3\. Review the read-only server preview/i })).toBeVisible({ timeout: 15_000 });
    await expect(dialog.getByText(/Exact eligible targets \(2\)/)).toBeVisible();
    await expect(dialog.getByText(fleet.a.host).first()).toBeVisible();
    await expect(dialog.getByText(fleet.b.host).first()).toBeVisible();
    const exclusionTable = dialog.getByRole("table", { name: "Preview exclusion reasons" });
    await expect(exclusionTable).toBeVisible();
    await expect(exclusionTable.locator("tbody tr").first()).toBeVisible();
    await expect(dialog.getByText(/Stale update evidence/i).first()).toBeVisible();
    await expect(dialog.getByText(/Agent upgrade required/i).first()).toBeVisible();
    await expect(dialog.getByText(/Endpoint offline/i).first()).toBeVisible();
    await expect(dialog.getByTestId("review-window-utc")).toContainText("UTC");

    // Responsive, dark theme, accessibility and keyboard focus trap inside the wizard.
    await expectNoSeriousAxe(page);
    await page.setViewportSize({ width: 390, height: 844 });
    const box = await dialog.boundingBox();
    expect(box?.width ?? 0).toBeLessThanOrEqual(390);
    for (let i = 0; i < 6; i++) {
      await page.keyboard.press("Tab");
      const inside = await page.evaluate(() => Boolean(document.activeElement?.closest('[role="dialog"]')));
      expect(inside).toBe(true);
    }
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Deploy" })).toBeFocused();
    // Close/cancel creates no campaign, operation or task.
    const campaignsAfter = await apiGet<{ total: number }>(page, "/api/patch/campaigns?page_size=1");
    const opsAfter = await apiGet<{ total: number }>(page, "/api/patch/operations?page_size=1");
    expect(campaignsAfter.total).toBe(campaignsBefore.total);
    expect(opsAfter.total).toBe(opsBefore.total);
    expectNoIssues(issues);
  });
});
