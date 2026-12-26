import { expect, test, type Page } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";
import { apiGet, enrollEndpoint, expectNoIssues, trackIssues, type TestEndpoint } from "./helpers";

const TOKEN = process.env.CLANKER_GUARD_TOKEN ?? "e2e-token";

function adminHeaders() {
  return { "X-Guard-Token": TOKEN, "Content-Type": "application/json" };
}

function agentHeaders(token: string) {
  return { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
}

async function expectNoSeriousAxe(page: Page) {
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

function capability() {
  const at = new Date().toISOString();
  const ok = { ok: true, status: "ok", observed_at: at };
  return {
    protocol_version: 1, service_identity: "systemd-system", elevated: true, platform: "debian", adapter: "apt",
    adapter_version: "1", service: ok, privilege: ok, adapter_check: ok, source_reachability: ok,
    update_data_freshness: ok, ready: true, observed_at: at,
  };
}

async function setupEndpoint(page: Page, host: string, pkg: string) {
  const ep = await enrollEndpoint(page, host);
  const checkin = await page.request.post("/api/agents/checkin", {
    headers: agentHeaders(ep.token),
    data: { state: "idle", phase: "watching", percent: 100, message: "deployments e2e", os: "Ubuntu 24.04", version: "0.5.1", managed_patching: true, patch_capability: capability(), capabilities: ["update-refresh"] },
  });
  expect(checkin.status(), await checkin.text()).toBe(204);
  const now = new Date().toISOString();
  const report = await page.request.post("/api/agents/report", {
    headers: agentHeaders(ep.token),
    data: {
      schema_version: "1.0", report_id: `DEP-${ep.id}-${Date.now()}`,
      metadata: { complete: true, tool_version: "e2e-deploy", mode: "update_refresh", host: ep.host, started_at: now, finished_at: now, offline: true },
      inventory: { asset: { hostname: ep.host, os: "Ubuntu", os_version: "24.04", arch: "amd64" }, collected_at: now, packages: [] },
      findings: [], summary: { total: 0, actionable: 0, kev_count: 0, by_severity: {}, by_affected: {}, not_affected: 0 },
      update_observations: [{
        provider: "apt", platform: "debian", source: "e2e-deploy", source_kind: "native", status: "fresh_complete", freshness: "fresh", collected_at: now,
        product: "Ubuntu 24.04 LTS", build: "24.04", architecture: "amd64",
        candidates: [{
          update_id: pkg, revision: "2.0-1", package_name: pkg, architecture: "amd64",
          target_version: "2.0-1", offered_version: "2.0-1", installed_version: "1.0",
          title: `Update ${pkg} to 2.0-1`, vendor: "Ubuntu", classifications: ["Security Updates"], severity: "high",
          cves: ["CVE-2026-8888"], source: "e2e-deploy", state: "offered", applicability: "eligible", expected_restart: false,
        }],
      }],
    },
  });
  expect(report.status(), await report.text()).toBe(200);
  return ep;
}

async function claimTask(page: Page, ep: TestEndpoint) {
  const res = await page.request.post("/api/agents/tasks/claim?wait=0", { headers: agentHeaders(ep.token) });
  expect(res.status(), await res.text()).toBe(200);
  const parsed = (await res.json()) as { task?: { id: string; attempts?: number; patch?: { id: string; attempt_id: string } } };
  expect(parsed.task?.id).toBeTruthy();
  expect(parsed.task?.patch?.id).toBeTruthy();
  return parsed.task!;
}

test.describe("Deployments workspace", () => {
  test("lists seeded deployments with true totals, finds the older failure on page 2, groups detail by endpoint and shows attempts, receipts and truthful running states", async ({ page }) => {
    const issues = trackIssues(page);
    await page.goto("/deployments");
    await expect(page.getByRole("heading", { level: 1, name: "Deployments" })).toBeVisible();
    const counts = await apiGet<{ scope_counts: Record<string, number> }>(page, "/api/patch/campaigns?page_size=1");
    const activeTab = page.getByRole("tab", { name: new RegExp(`Active \\(${counts.scope_counts.active}\\)`) });
    const scheduledTab = page.getByRole("tab", { name: new RegExp(`Scheduled \\(${counts.scope_counts.scheduled}\\)`) });
    const historyTab = page.getByRole("tab", { name: new RegExp(`History \\(${counts.scope_counts.history}\\)`) });
    await expect(activeTab).toHaveAttribute("aria-selected", "true");
    await expect(scheduledTab).toBeVisible();
    await expect(historyTab).toBeVisible();
    const table = page.getByRole("table", { name: /Patch deployments/ });
    const activeRow = table.locator("tbody tr", { hasText: "Fixture active canary rollout" }).first();
    await expect(activeRow).toBeVisible();
    await expect(activeRow.getByText("deploying · 1 running")).toBeVisible();
    const pausedRow = table.locator("tbody tr", { hasText: "Fixture paused rollout" }).first();
    await expect(pausedRow.getByText("paused · 1 installer still running")).toBeVisible();

    // Search/filter state survives reload.
    await page.getByLabel(/Search deployments/).fill("active canary");
    await expect(page).toHaveURL(/q=active/);
    await page.reload();
    await expect(table.locator("tbody tr")).toHaveCount(1);
    await page.getByRole("button", { name: "Clear filters" }).click();
    await expect(table.locator("tbody tr", { hasText: "Fixture paused rollout" })).toBeVisible();

    // History page 2 exposes the older failure.
    await historyTab.click();
    await expect(page).toHaveURL(/tab=history/);
    await expect(table.locator("tbody tr")).toHaveCount(25);
    await page.getByRole("button", { name: /Next/ }).click();
    await expect(page).toHaveURL(/cursor=/);
    const older = table.locator("tbody tr", { hasText: "Fixture older failed rollout" }).first();
    await expect(older).toBeVisible();
    await older.getByRole("button", { name: /failed operations in Fixture older failed rollout/ }).click();
    await expect(page).toHaveURL(/campaign=CAMP-FIXTURE-ARCHIVE-01/);
    await expect(page).toHaveURL(/op_state=failed/);
    await expect(page.getByText(/fixture older failure: installer failed signature check/i)).toBeVisible();
    await expect(page.getByRole("heading", { name: "fixture-endpoint-005" })).toBeVisible();

    // Back preserves the history page/filter, then open active detail with grouped endpoints and immutable receipt link.
    await page.getByRole("button", { name: /Back to deployments/i }).click();
    await expect(historyTab).toHaveAttribute("aria-selected", "true");
    await activeTab.click();
    await table.locator("tbody tr", { hasText: "Fixture active canary rollout" }).first().getByRole("button", { name: "View" }).click();
    await expect(page.getByRole("heading", { name: "fixture-endpoint-000" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "fixture-endpoint-001" })).toBeVisible();
    await expect(page.getByText(/batch 1 \/ 2/i).first()).toBeVisible();
    const verifiedOp = page.getByTestId("operation-POP-FIXTURE-ACTIVE-2");
    await verifiedOp.getByRole("button", { name: /Attempts & receipts/ }).click();
    const drawer = page.getByRole("dialog");
    await expect(drawer.getByText(/Batch 2 of 2/)).toBeVisible();
    await expect(drawer.getByText(/No rollout ring assigned/)).toBeVisible();
    await expect(drawer.getByText(/Immutable receipt links/i)).toBeVisible();
    await expect(drawer.getByRole("link", { name: "Open in Verification" })).toHaveAttribute("href", /remediation\?tab=verification&receipt=VR-FIXTURE-ACTIVE-2/);
    await drawer.getByRole("button", { name: "View receipt" }).click();
    const receipt = page.getByRole("dialog", { name: /Immutable receipt VR-FIXTURE-ACTIVE-2/ });
    await expect(receipt).toBeVisible();
    await expect(receipt.getByText(/SCAN-FIXTURE-EP-002/).first()).toBeVisible();
    await receipt.getByRole("button", { name: "Close receipt" }).click();
    await drawer.getByRole("button", { name: "Close details" }).click();

    // Pause before next starts, resume inside window, then cancel paused fixture and see truthful in-flight state.
    await page.getByRole("button", { name: /^Pause$/ }).click();
    await expect(page.getByText("paused · 1 installer still running")).toBeVisible();
    await expect(page.getByRole("button", { name: /^Resume$/ })).toBeEnabled();
    await page.getByRole("button", { name: /^Resume$/ }).click();
    await expect(page.getByRole("button", { name: /^Pause$/ })).toBeVisible();
    await page.getByRole("button", { name: /Back to deployments/i }).click();
    await table.locator("tbody tr", { hasText: "Fixture paused rollout" }).first().getByRole("button", { name: "View" }).click();
    await page.getByRole("button", { name: /^Cancel$/ }).click();
    const cancelDialog = page.getByRole("dialog", { name: /Cancel deployment "Fixture paused rollout"/ });
    await expect(cancelDialog.getByText(/Installers already running are left alone to finish safely/i)).toBeVisible();
    await cancelDialog.getByRole("button", { name: /Cancel deployment \(1 still running\)/ }).click();
    await expect(page.getByText(/canceled · 1 installer finishing safely/)).toBeVisible();

    // Light/dark axe and mobile overflow on the detail view.
    await expectNoSeriousAxe(page);
    await page.getByRole("button", { name: /Back to deployments/i }).click();
    await page.getByRole("button", { name: /Switch to dark theme/ }).click();
    await expect(page.locator("html")).toHaveClass(/dark/);
    // Let the 120ms color transition settle before sampling contrast.
    await page.waitForTimeout(250);
    await expectNoSeriousAxe(page);
    await page.getByRole("button", { name: /Switch to light theme/ }).click();
    await page.setViewportSize({ width: 390, height: 844 });
    await expect(table).toBeVisible();
    await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(1);
    expectNoIssues(issues);
  });

  test("pauses before claim, resumes with a fresh task, retries only the failed device with an independent window and leaves the successful device untouched", async ({ page }) => {
    const issues = trackIssues(page);
    const stamp = Date.now();
    const pkg = `deploy-e2e-${stamp}`;
    const epA = await setupEndpoint(page, `deploy-ep-a-${stamp}`, pkg);
    const epB = await setupEndpoint(page, `deploy-ep-b-${stamp}`, pkg);
    const cat = await apiGet<{ items: { id: string; provider: string; package_name?: string }[] }>(page, `/api/updates?q=${encodeURIComponent(pkg)}&page_size=10`);
    const item = cat.items.find((it) => it.provider === "apt" && it.package_name === pkg);
    expect(item?.id).toBeTruthy();
    const start = new Date(Date.now() - 60_000).toISOString();
    const end = new Date(Date.now() + 3600_000).toISOString();
    const campaignName = `E2E control deployment ${stamp}`;
    const preview = await page.request.post("/api/patch/deployments/preview", {
      headers: adminHeaders(),
      data: {
        update_ids: [item!.id], endpoint_ids: [epA.id, epB.id], window_start: start, window_end: end,
        reboot_policy: "manual", max_concurrency: 2, canary_count: 0, stop_on_failure: true,
        name: campaignName, expires_in_minutes: 240,
      },
    });
    expect(preview.status(), await preview.text()).toBe(201);
    const previewBody = (await preview.json()) as { manifest: { id: string; digest: string; schedule: { window_start: string; window_end: string } } };
    const confirm = await page.request.post(`/api/patch/deployments/previews/${previewBody.manifest.id}/confirm`, {
      headers: adminHeaders(),
      data: {
        manifest_digest: previewBody.manifest.digest,
        window_start: previewBody.manifest.schedule.window_start,
        window_end: previewBody.manifest.schedule.window_end,
        reboot_policy: "manual",
      },
    });
    expect(confirm.status(), await confirm.text()).toBe(201);
    const confirmed = (await confirm.json()) as { campaign_id: string; operation_ids: string[] };
    expect(confirmed.operation_ids).toHaveLength(2);

    await page.goto(`/deployments?campaign=${confirmed.campaign_id}`);
    await expect(page.getByText(campaignName).first()).toBeVisible();
    // Both operations were queued by confirm; pause returns them to approved and cancels queued tasks.
    await page.getByRole("button", { name: /^Pause$/ }).click();
    await expect(page.getByText(/paused/i).first()).toBeVisible();
    const opsPaused = await apiGet<{ items: { state: string; task_id?: string }[] }>(page, `/api/patch/operations?campaign_id=${confirmed.campaign_id}`);
    expect(opsPaused.items).toHaveLength(2);
    expect(opsPaused.items.map((op) => [op.state, op.task_id ?? ""])).toEqual([["approved", ""], ["approved", ""]]);
    // Resume inside the original window queues fresh claimable tasks.
    await page.getByRole("button", { name: /^Resume$/ }).click();
    await expect.poll(async () => {
      const ops = await apiGet<{ items: { state: string }[] }>(page, `/api/patch/operations?campaign_id=${confirmed.campaign_id}`);
      return ops.items.map((op) => op.state);
    }).toEqual(["queued", "queued"]);
    const taskA = await claimTask(page, epA);
    const taskB = await claimTask(page, epB);
    const patchA = taskA.patch!;
    const patchB = taskB.patch!;
    // A succeeds healthy; B fails.
    const resultA = await page.request.post("/api/agents/patch-result", {
      headers: agentHeaders(epA.token),
      data: { task_id: taskA.id, attempt: taskA.attempts ?? 1, result: { operation_id: patchA.id, attempt_id: patchA.attempt_id, status: "done", stage: "verify", healthy: true, before_version: "1.0", after_version: "2.0", note: "fixture success" } },
    });
    expect(resultA.status(), await resultA.text()).toBe(200);
    const resultB = await page.request.post("/api/agents/patch-result", {
      headers: agentHeaders(epB.token),
      data: { task_id: taskB.id, attempt: taskB.attempts ?? 1, result: { operation_id: patchB.id, attempt_id: patchB.attempt_id, status: "failed", stage: "install", healthy: false, before_version: "1.0", note: "fixture install failure" } },
    });
    expect(resultB.status(), await resultB.text()).toBe(200);
    await page.reload();
    await expect(page.getByTestId(`operation-${patchB.id}`)).toBeVisible();
    // Only failed operation is retryable; success stays verification_pending.
    await page.getByTestId(`operation-${patchB.id}`).getByRole("checkbox").check();
    await expect(page.getByRole("button", { name: /Retry selected \(1\)/ })).toBeEnabled();
    await page.getByRole("button", { name: /Retry selected \(1\)/ }).click();
    const retryDialog = page.getByRole("dialog", { name: /Retry 1 failed operation/ });
    await expect(retryDialog.getByText(new RegExp(epB.host))).toBeVisible();
    await retryDialog.getByLabel(/Reason \(optional\)/).fill("retry only failed device");
    await retryDialog.getByRole("button", { name: /Retry 1 operation/ }).click();
    await expect(page.getByText(/scheduled for an independent retry/i).first()).toBeVisible({ timeout: 15_000 });
    await expect.poll(async () => {
      const ops = await apiGet<{ items: { id: string; state: string; attempt_no?: number; window_start?: string }[] }>(page, `/api/patch/operations?campaign_id=${confirmed.campaign_id}`);
      const b = ops.items.find((op) => op.id === patchB.id);
      return b?.state === "approved" && b?.attempt_no === 2;
    }).toBeTruthy();
    const finalOps = await apiGet<{ items: { id: string; state: string; attempt_no?: number }[] }>(page, `/api/patch/operations?campaign_id=${confirmed.campaign_id}`);
    const a = finalOps.items.find((op) => op.id === patchA.id);
    const b = finalOps.items.find((op) => op.id === patchB.id);
    expect(a?.state).toBe("verification_pending");
    expect(a?.attempt_no).toBe(1);
    expect(b?.attempt_no).toBe(2);
    expectNoIssues(issues);
  });
});
