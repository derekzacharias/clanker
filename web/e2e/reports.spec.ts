import { test, expect } from "@playwright/test";
import { apiGet, trackIssues, expectNoIssues } from "./helpers";

type Run = { id: string; host: string; findings: number; actionable: number; kev_count: number };
type Report = {
  schema_version: string;
  report_id: string;
  metadata: { host: string; mode: string; coverage: { packages_inspected: number } };
  summary: { total: number; actionable: number; kev_count: number };
  findings: unknown[];
};

test.describe("reports", () => {
  test("patch report coverage matches the dashboard and downloads scoped JSON", async ({ page }) => {
    const issues = trackIssues(page);
    const dash = await apiGet<{ compliance: { denominator: number; total_endpoints: number } }>(page, "/api/patch/dashboard");
    await page.goto("/reports", { waitUntil: "domcontentloaded" });
    const panel = page.getByRole("heading", { name: "Patch reports" });
    await expect(panel).toBeVisible();
    const coverage = page.getByRole("table", { name: "Patch coverage and compliance" });
    await expect(coverage.getByRole("row", { name: `Eligible endpoints ${dash.compliance.denominator}` })).toBeVisible();
    await expect(coverage.getByRole("row", { name: `Total endpoints ${dash.compliance.total_endpoints}` })).toBeVisible();
    await page.getByRole("button", { name: "Export patch JSON" }).click();
    const exportDialog = page.getByRole("dialog", { name: "Confirm patch report export" });
    await expect(exportDialog).toBeVisible();
    await expect(exportDialog.getByText(/Rows in snapshot:/)).toBeVisible();
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      exportDialog.getByRole("button", { name: /Download JSON/ }).click(),
    ]);
    await expect(exportDialog).toHaveCount(0);
    expect(download.suggestedFilename()).toBe("clanker-guard-patch-coverage.json");
    const stream = await download.createReadStream();
    let body = "";
    for await (const chunk of stream) body += chunk.toString();
    const parsed = JSON.parse(body) as { kind: string; items: { denominator: number; total_endpoints: number } };
    expect(parsed.kind).toBe("coverage");
    expect(parsed.items.denominator).toBe(dash.compliance.denominator);
    expect(parsed.items.total_endpoints).toBe(dash.compliance.total_endpoints);
    await page.getByLabel("Report", { exact: true }).selectOption("attention");
    await expect(page.getByRole("button", { name: "Export patch CSV" })).toBeEnabled();
    await expect(page).toHaveURL(/\/reports$/);
    expectNoIssues(issues);
  });

  test("patch compliance report filters, expands details and exports the persisted snapshot", async ({ page }) => {
    const issues = trackIssues(page);
    await page.goto("/reports", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("heading", { name: "Patch reports" })).toBeVisible();
    await page.getByLabel("Report", { exact: true }).selectOption("compliance");
    const table = page.getByRole("table", { name: "Patch report rows: Endpoint compliance detail" });
    await expect(table).toBeVisible();
    const row = table.locator("tbody tr", { hasText: "fixture-endpoint-000" }).first();
    await expect(row).toBeVisible();
    await expect(row).toContainText(/non.compliant/i);
    await table.getByRole("button", { name: "Details for AGT-FIXTURE0000" }).click();
    await expect(table.getByText("fixture-agent-pkg").first()).toBeVisible();
    await expect(table.getByText(/Missing update IDs/)).toBeVisible();

    // Shared filters apply server-side and reset the persisted snapshot.
    await page.getByLabel("OS", { exact: true }).fill("Ubuntu");
    await page.getByLabel("Status", { exact: true }).fill("non_compliant");
    await expect(page.locator(".mono", { hasText: /^PRS-/ }).first()).toBeVisible();
    await expect(table.locator("tbody tr", { hasText: "fixture-endpoint-001" })).toHaveCount(0);

    // Policy selector changes required-update scope and is shown in report metadata.
    await page.getByLabel("Required update policy").selectOption({ index: 3 });
    await expect(page.getByText(/Policy scope: Weekly Workstations/)).toBeVisible();

    await page.getByLabel("Status", { exact: true }).fill("");
    await page.getByLabel("OS", { exact: true }).fill("");
    await expect(table.locator("tbody tr", { hasText: "fixture-endpoint-000" }).first()).toBeVisible();
    const csvRow = table.locator("tbody tr", { hasText: "fixture-endpoint-000" }).first();
    await expect(csvRow).toBeVisible();
    await page.getByRole("button", { name: "Export patch CSV" }).click();
    const dialog = page.getByRole("dialog", { name: "Confirm patch report export" });
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      dialog.getByRole("button", { name: /Download CSV/ }).click(),
    ]);
    expect(download.suggestedFilename()).toBe("clanker-guard-patch-compliance.csv");
    const stream = await download.createReadStream();
    let body = "";
    for await (const chunk of stream) body += chunk.toString();
    expect(body.split("\n")[0]).toContain("snapshot_id");
    expect(body).toContain("fixture-endpoint-000");

    // The existing assessment report list remains below the patch reports panel.
    await expect(page.getByRole("table", { name: "Stored assessment reports" })).toBeVisible();
    expectNoIssues(issues);
  });

  test("list matches the API and opens the selected report", async ({ page }) => {
    const issues = trackIssues(page);
    const api = await apiGet<{ items: Run[] }>(page, "/api/reports");
    test.skip(api.items.length === 0, "no stored reports");
    // WebKit on CI occasionally held the load event past the suite timeout even
    // though the SPA had rendered; wait for DOM readiness and the API-backed row
    // explicitly instead of depending on the browser's load event.
    await page.goto("/reports", { waitUntil: "domcontentloaded" });
    const row = page.getByRole("row", { name: new RegExp(api.items[0].id) });
    await expect(row).toBeVisible({ timeout: 20_000 });

    await row.getByRole("button", { name: api.items[0].id }).click();
    await expect(page).toHaveURL(new RegExp(`/reports/${api.items[0].id}`));
    await expect(page.getByRole("heading", { level: 1, name: new RegExp(`Report ${api.items[0].id}`) })).toBeVisible();

    const report = await apiGet<Report>(page, `/api/reports/${api.items[0].id}`);
    await expect(page.getByText(String(report.summary.kev_count)).first()).toBeVisible();
    await expect(page.getByText(new RegExp(`${report.metadata.host}`)).first()).toBeVisible();
    expectNoIssues(issues);
  });

  test("exports are valid in every advertised format", async ({ page }) => {
    const api = await apiGet<{ items: Run[] }>(page, "/api/reports");
    test.skip(api.items.length === 0, "no stored reports");
    // Pick a report with findings so SARIF result assertions are meaningful even
    // when this spec runs standalone without other specs creating reports.
    const id = (api.items.find((r) => r.findings > 0) ?? api.items[0]).id;
    const token = process.env.CLANKER_GUARD_TOKEN ?? "e2e-token";

    const json = await page.request.get(`/api/reports/${id}/export?format=json`, { headers: { "X-Guard-Token": token } });
    expect(json.headers()["content-disposition"]).toContain("attachment");
    const doc = (await json.json()) as Report;
    expect(doc.report_id).toBe(id);
    expect(doc.schema_version).toBe("1.0");

    const sarif = await page.request.get(`/api/reports/${id}/export?format=sarif`, { headers: { "X-Guard-Token": token } });
    const sarifDoc = (await sarif.json()) as { version: string; runs: { tool: { driver: { name: string } }; results: unknown[] }[] };
    expect(sarifDoc.version).toBe("2.1.0");
    expect(sarifDoc.runs[0].tool.driver.name).toBe("clanker-guard");
    expect(sarifDoc.runs[0].results.length).toBeGreaterThan(0);

    const md = await page.request.get(`/api/reports/${id}/export?format=markdown`, { headers: { "X-Guard-Token": token } });
    expect(await md.text()).toContain("# Clanker Guard assessment");

    const html = await page.request.get(`/api/reports/${id}/export?format=html`, { headers: { "X-Guard-Token": token } });
    expect((await html.text()).toLowerCase()).toContain("<!doctype html>");

    const bad = await page.request.get(`/api/reports/${id}/export?format=pdf`, { headers: { "X-Guard-Token": token } });
    expect(bad.status()).toBe(400);
  });

  test("export buttons download without leaving the app", async ({ page }) => {
    const api = await apiGet<{ items: Run[] }>(page, "/api/reports");
    test.skip(api.items.length === 0, "no stored reports");
    const id = api.items[0].id;
    await page.goto(`/reports/${id}`);

    // Regression: these used to be plain <a href> navigations, which the browser
    // sent without X-Guard-Token and landed on a 401 page.
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      page.getByRole("button", { name: "json", exact: true }).click(),
    ]);
    expect(download.suggestedFilename()).toMatch(/^clanker-guard-SCAN-.*\.json$/);
    const stream = await download.createReadStream();
    let body = "";
    for await (const chunk of stream) body += chunk.toString();
    const parsed = JSON.parse(body) as { report_id: string };
    expect(parsed.report_id).toBe(id);

    await expect(page).toHaveURL(new RegExp(`/reports/${id}$`));
    await expect(page.getByText(/Downloaded clanker-guard-/)).toBeVisible();
  });

  test("Windows report shows scan diagnostics and per-CVE exclusion reasons", async ({ page }) => {
    await page.goto("/reports/SCAN-windows-report");
    await expect(page.getByRole("heading", { name: "Windows scan diagnostics" })).toBeVisible();
    await expect(page.getByText("22631 / 6199")).toBeVisible();
    await expect(page.getByText(/already supersedes/)).toBeVisible();
    await page.getByText(/Excluded CVEs \(1\)/).click();
    await expect(page.getByText(/already includes its fix/)).toBeVisible();
    await expect(page.getByText("superseded")).toBeVisible();
  });

  test("the reports list exports rows without navigating away", async ({ page }) => {
    const api = await apiGet<{ items: Run[] }>(page, "/api/reports");
    test.skip(api.items.length === 0, "no stored reports");
    await page.goto("/reports");
    const row = page.getByRole("row", { name: new RegExp(api.items[0].id) });
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      row.getByRole("button", { name: "sarif", exact: true }).click(),
    ]);
    expect(download.suggestedFilename()).toMatch(/\.sarif$/);
    await expect(page).toHaveURL(/\/reports$/);
  });

  test("software inventory exports are a usable asset list and a valid SBOM", async ({ page }) => {
    const api = await apiGet<{ items: Run[] }>(page, "/api/reports");
    test.skip(api.items.length === 0, "no stored reports");
    const id = api.items[0].id;

    const report = await apiGet<{ inventory: { packages: { name: string; version: string }[] } }>(page, `/api/reports/${id}`);
    const expected = report.inventory.packages.length;

    await page.goto(`/reports/${id}`);

    // CSV: the "what is installed" list an asset register imports.
    const [csv] = await Promise.all([
      page.waitForEvent("download"),
      page.getByRole("button", { name: "software (csv)", exact: true }).click(),
    ]);
    expect(csv.suggestedFilename()).toMatch(/-software\.csv$/);
    const csvStream = await csv.createReadStream();
    let csvBody = "";
    for await (const chunk of csvStream) csvBody += chunk.toString();
    const lines = csvBody.trim().split("\n");
    expect(lines[0]).toMatch(/^host,os,os_version,/);
    expect(lines[0]).toContain("known_findings,max_severity");
    expect(lines.length).toBe(expected + 1);
    for (const pkg of report.inventory.packages.slice(0, 5)) {
      expect(csvBody).toContain(pkg.name);
    }

    // CycloneDX: a real SBOM a scanner can consume.
    const [cdx] = await Promise.all([
      page.waitForEvent("download"),
      page.getByRole("button", { name: "cyclonedx", exact: true }).click(),
    ]);
    expect(cdx.suggestedFilename()).toMatch(/\.cdx\.json$/);
    const cdxStream = await cdx.createReadStream();
    let cdxBody = "";
    for await (const chunk of cdxStream) cdxBody += chunk.toString();
    const bom = JSON.parse(cdxBody) as { bomFormat: string; specVersion: string; components: unknown[] };
    expect(bom.bomFormat).toBe("CycloneDX");
    expect(bom.specVersion).toBe("1.5");
    expect(bom.components.length).toBe(expected);
    await expect(page).toHaveURL(new RegExp(`/reports/${id}$`));
  });

  test("the reports page exports the whole environment as a software asset list", async ({ page }) => {
    // The APIRequestContext has no localStorage, so the token goes in the header
    // exactly as the agent and scripts would send it.
    const token = process.env.CLANKER_GUARD_TOKEN ?? "e2e-token";
    const res = await page.request.get("/api/software/export?format=csv", {
      headers: { "X-Guard-Token": token },
    });
    if (res.status() === 404) test.skip(true, "no stored reports");
    expect(res.status()).toBe(200);
    const body = await res.text();
    const lines = body.trim().split("\n");
    expect(lines[0]).toMatch(/^host,/);
    // Every host with a stored assessment appears, and rows carry their report id.
    const runs = await apiGet<{ items: Run[] }>(page, "/api/reports");
    for (const host of [...new Set(runs.items.map((r) => r.host))]) {
      expect(body).toContain(host);
    }

    await page.goto("/reports");
    const exportButton = page.getByRole("button", { name: /Software inventory \(all hosts\)/ });
    await expect(exportButton).toBeVisible({ timeout: 20_000 });
    const [download] = await Promise.all([
      page.waitForEvent("download", { timeout: 30_000 }),
      exportButton.click(),
    ]);
    expect(download.suggestedFilename()).toBe("clanker-guard-software-inventory.csv");
    await expect(page).toHaveURL(/\/reports$/);
  });

  test("unknown report id shows a recoverable error", async ({ page }) => {
    await page.goto("/reports/SCAN-does-not-exist");
    await expect(page.getByRole("alert")).toContainText(/no stored assessment/i);
    await expect(page.getByRole("button", { name: /Try again/i })).toBeVisible();
  });

  test("report states coverage limits instead of claiming security", async ({ page }) => {
    const api = await apiGet<{ items: Run[] }>(page, "/api/reports");
    test.skip(api.items.length === 0, "no stored reports");
    await page.goto(`/reports/${api.items[0].id}`);
    await expect(page.getByText(/not a statement that the environment is secure/i).first()).toBeVisible();
  });
});
