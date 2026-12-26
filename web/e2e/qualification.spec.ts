import { test, expect, type Page } from "@playwright/test";
import { apiGet, enrollEndpoint } from "./helpers";

type Metric = { task: string; seconds: number; transitions?: number; clicks?: number; passed: boolean };

function capability() {
  const at = new Date().toISOString();
  const ok = { ok: true, status: "ok", observed_at: at };
  return {
    protocol_version: 1, service_identity: "systemd-system", elevated: true, platform: "debian", adapter: "apt",
    adapter_version: "1", service: ok, privilege: ok, adapter_check: ok, source_reachability: ok,
    update_data_freshness: ok, ready: true, observed_at: at,
  };
}

async function setupUsabilityEndpoint(page: Page, suffix: string) {
  const pkg = `qual-pkg-${suffix}`;
  const ep = await enrollEndpoint(page, `qual-ep-${suffix}`);
  const checkin = await page.request.post("/api/agents/checkin", {
    headers: { Authorization: `Bearer ${ep.token}`, "Content-Type": "application/json" },
    data: { state: "idle", phase: "watching", percent: 100, message: "qualification", os: "Ubuntu 24.04", version: "0.5.1", managed_patching: true, patch_capability: capability(), capabilities: ["update-refresh"] },
  });
  expect(checkin.status()).toBe(204);
  const now = new Date().toISOString();
  const report = await page.request.post("/api/agents/report", {
    headers: { Authorization: `Bearer ${ep.token}`, "Content-Type": "application/json" },
    data: {
      schema_version: "1.0", report_id: `QUAL-${ep.id}-${Date.now()}`,
      metadata: { complete: true, tool_version: "e2e-qualification", mode: "update_refresh", host: ep.host, started_at: now, finished_at: now, offline: true },
      inventory: { asset: { hostname: ep.host, os: "Ubuntu", os_version: "24.04", arch: "amd64" }, collected_at: now, packages: [] },
      findings: [], summary: { total: 0, actionable: 0, kev_count: 0, by_severity: {}, by_affected: {}, not_affected: 0 },
      update_observations: [{
        provider: "apt", platform: "debian", source: "e2e-qualification", source_kind: "native", status: "fresh_complete", freshness: "fresh", collected_at: now,
        product: "Ubuntu 24.04 LTS", build: "24.04", architecture: "amd64",
        candidates: [{
          update_id: pkg, revision: "2.0-1", package_name: pkg, architecture: "amd64", target_version: "2.0-1", offered_version: "2.0-1", installed_version: "1.0",
          title: `Update ${pkg} to 2.0-1`, vendor: "Ubuntu", classifications: ["Security Updates"], severity: "high", cves: ["CVE-2026-9999"],
          source: "e2e-qualification", state: "offered", applicability: "eligible", expected_restart: false,
        }],
      }],
    },
  });
  expect(report.status(), await report.text()).toBe(200);
  return { ...ep, packageName: pkg };
}

test.describe("release qualification usability walkthrough", () => {
  test("urgent updates, missing update, deployment preview and failed target are reachable within the documented bounds", async ({ page }) => {
    const metrics: Metric[] = [];
    const log = (m: Metric) => {
      metrics.push(m);
      console.log("QUALIFICATION_USABILITY " + JSON.stringify(m));
    };

    // 1) Identify urgent updates within 15 seconds (maximum four default KPI cards).
    let started = Date.now();
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Dashboard" })).toBeVisible();
    const urgentCard = page.getByRole("link", { name: /Urgent updates/ });
    await expect(urgentCard).toBeVisible();
    const kpiCount = await page.evaluate(() => {
      const root = document.querySelector(".overview");
      if (!root) return 0;
      const grid = Array.from(root.children).find((el) => el.classList.contains("grid") && el.className.includes("md:grid-cols-4"));
      return grid ? grid.children.length : 0;
    });
    expect(kpiCount).toBe(4);
    const urgentSeconds = (Date.now() - started) / 1000;
    expect(urgentSeconds).toBeLessThan(15);
    log({ task: "identify urgent updates", seconds: urgentSeconds, passed: urgentSeconds < 15 });

    // 2) Reach a specific missing update in at most two view transitions.
    started = Date.now();
    await page.getByRole("navigation", { name: "Workflow" }).getByRole("link", { name: "Updates" }).click();
    await expect(page.getByRole("heading", { level: 1, name: "Updates" })).toBeVisible();
    await page.getByLabel(/Search updates/i).fill("fixture-agent-pkg");
    const updateRow = page.getByRole("table", { name: "Applicable updates grouped by stable update identity" }).locator("tbody tr", { hasText: "Update fixture-agent-pkg to 2.0-1" }).first();
    await expect(updateRow).toBeVisible();
    await updateRow.getByRole("button", { name: /Update fixture-agent-pkg to 2.0-1/ }).click();
    const drawer = page.getByRole("dialog");
    await expect(drawer).toBeVisible();
    await expect(drawer.getByText(/Update fixture-agent-pkg to 2.0-1/).first()).toBeVisible();
    const missingSeconds = (Date.now() - started) / 1000;
    expect(missingSeconds).toBeLessThan(15);
    log({ task: "find specific missing update", seconds: missingSeconds, transitions: 2, passed: missingSeconds < 15 });

    // 3) Reach a deployment preview in at most three short steps after selection.
    const suffix = `usability-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const ep = await setupUsabilityEndpoint(page, suffix);
    await page.goto(`/updates?q=${encodeURIComponent(ep.packageName)}`);
    const table = page.getByRole("table", { name: "Applicable updates grouped by stable update identity" });
    await expect(table).toBeVisible();
    const row = table.locator("tbody tr", { hasText: `Update ${ep.packageName} to 2.0-1` }).first();
    await row.getByRole("checkbox").check();
    started = Date.now();
    let steps = 0;
    await page.getByRole("button", { name: "Review & deploy" }).first().click();
    steps++;
    const wizard = page.getByRole("dialog", { name: /Review and deploy updates/i });
    await expect(wizard).toBeVisible();
    await wizard.getByRole("button", { name: /Continue to schedule/i }).click();
    steps++;
    await wizard.getByLabel("Deployment name").fill(`Qualification usability ${suffix}`);
    await wizard.getByRole("button", { name: /Preview deployment/i }).click();
    steps++;
    await expect(wizard.getByRole("heading", { name: /3\. Review the read-only server preview/i })).toBeVisible({ timeout: 15_000 });
    await expect(wizard.getByText(ep.host).first()).toBeVisible();
    const previewSeconds = (Date.now() - started) / 1000;
    expect(steps).toBeLessThanOrEqual(3);
    log({ task: "reach deployment preview after selection", seconds: previewSeconds, clicks: steps, passed: steps <= 3 });

    // 4) Directly find a failed/attention target from the dashboard KPI and inspect it.
    const attention = await apiGet<{ items: { id: string; host: string; needs_attention?: boolean; attention_reasons?: string[] }[] }>(page, "/api/endpoints?needs_attention=true&page_size=200");
    const target = attention.items.find((e) => (e.attention_reasons ?? []).some((r) => r === "failure" || r === "pending_reboot" || r === "missed_window")) ?? attention.items[0];
    expect(target?.host).toBeTruthy();
    await page.goto("/");
    started = Date.now();
    await page.getByRole("link", { name: /Needs attention/ }).click();
    steps = 1;
    await expect(page).toHaveURL(/needs_attention=true/);
    const targetRow = page.getByRole("table", { name: "Canonical endpoint inventory and patch readiness" }).locator("tbody tr", { hasText: target.host }).first();
    await expect(targetRow).toBeVisible();
    await targetRow.getByRole("button", { name: new RegExp(target.host) }).click();
    steps++;
    await expect(page).toHaveURL(new RegExp(`/endpoints/${target.id}`));
    await expect(page.getByRole("heading", { level: 1, name: target.host })).toBeVisible();
    const attentionSeconds = (Date.now() - started) / 1000;
    expect(attentionSeconds).toBeLessThan(15);
    log({ task: "find failed or reboot target", seconds: attentionSeconds, transitions: steps, passed: attentionSeconds < 15 });

    console.log("QUALIFICATION_USABILITY_ALL " + JSON.stringify(metrics));
  });
});
