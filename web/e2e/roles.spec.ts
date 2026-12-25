import { expect, test, type Browser, type BrowserContext, type Page } from "@playwright/test";

/**
 * Role visibility and enforcement in a real browser against the password-mode
 * server. The server is authoritative; the UI must hide admin configuration
 * from non-administrators and the API must refuse their mutations.
 */
const AUTH_PORT = Number(process.env.E2E_AUTH_PORT ?? 8791);
const BASE = `http://127.0.0.1:${AUTH_PORT}`;
const ADMIN_PASSWORD = process.env.E2E_PASSWORD ?? "e2e-dashboard-password";
const USER_PASSWORD = "role-test-password-123";

test.describe.configure({ mode: "serial" });

async function login(page: Page, username: string, password: string) {
  await page.goto(BASE + "/login");
  await page.getByLabel("Username").fill(username);
  await page.getByRole("textbox", { name: "Password" }).fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/);
}

async function ensureAccount(admin: Page, username: string, role: string, password: string) {
  const res = await admin.request.post(BASE + "/api/users", {
    headers: { Origin: BASE },
    data: { username, password, role },
  });
  expect([200, 409], `create ${username}: ${res.status()} ${await res.text()}`).toContain(res.status());
}

async function contextFor(browser: Browser, username: string, role: string) {
  const ctx: BrowserContext = await browser.newContext({ baseURL: BASE, extraHTTPHeaders: {} });
  const page = await ctx.newPage();
  if (username === "admin") {
    await login(page, "admin", ADMIN_PASSWORD);
  } else {
    const adminCtx = await browser.newContext({ baseURL: BASE, extraHTTPHeaders: {} });
    const adminPage = await adminCtx.newPage();
    await login(adminPage, "admin", ADMIN_PASSWORD);
    await ensureAccount(adminPage, username, role, USER_PASSWORD);
    await adminCtx.close();
    await login(page, username, USER_PASSWORD);
  }
  return { ctx, page };
}

test("viewer and operator cannot see or use admin configuration; admin can", async ({ browser }) => {
  const admin = await contextFor(browser, "admin", "admin");
  await ensureAccount(admin.page, "e2e-viewer", "viewer", USER_PASSWORD);
  await ensureAccount(admin.page, "e2e-operator", "operator", USER_PASSWORD);
  // Admin succeeds on an admin configuration mutation.
  const adminPut = await admin.ctx.request.put(BASE + "/api/settings", {
    headers: { Origin: BASE },
    data: { policy: { fail_on: "high", fail_on_kev: false } },
  });
  expect(adminPut.status()).toBe(200);

  for (const [username, role] of [
    ["e2e-viewer", "viewer"],
    ["e2e-operator", "operator"],
  ] as const) {
    const user = await contextFor(browser, username, role);
    await user.page.goto(BASE + "/settings");
    await expect(user.page.getByRole("heading", { level: 1, name: /Administration/i })).toBeVisible();
    // Access/accounts tab is admin-only and must not be rendered.
    await expect(user.page.getByRole("tab", { name: "Access" })).toHaveCount(0);
    // Admin configuration mutations are refused by the server.
    for (const [method, path, body] of [
      ["PUT", "/api/settings", { policy: { fail_on: "low", fail_on_kev: false } }],
      ["PUT", "/api/settings/ai", {}],
      ["PUT", "/api/settings/nvd-key", { api_key: "" }],
      ["PUT", "/api/remediation/policy", {}],
      ["POST", "/api/feeds/update", {}],
    ] as const) {
      const res = await user.ctx.request.fetch(BASE + path, {
        method,
        headers: { Origin: BASE },
        data: body,
      });
      expect(res.status(), `${role} ${method} ${path}`).toBe(403);
    }
    await user.ctx.close();
  }
  await admin.ctx.close();
});

test("operator requests approval, creates no work, and admin confirms the shared preview as the only approver", async ({ browser }) => {
  const stamp = Date.now();
  const host = `wizard-role-${stamp}`;
  const pkg = `wizard-role-pkg-${stamp}`;
  const admin = await contextFor(browser, "admin", "admin");
  const operatorName = `e2e-wizard-op-${stamp % 100000}`;
  await ensureAccount(admin.page, operatorName, "operator", USER_PASSWORD);
  const operator = await contextFor(browser, operatorName, "operator", USER_PASSWORD);

  const mint = await admin.page.request.post(BASE + "/api/agents/enroll-token", {
    headers: { Origin: BASE },
    data: { label: `wizard role ${host}` },
  });
  expect(mint.ok(), `mint: ${mint.status()} ${await mint.text()}`).toBeTruthy();
  const { enroll_token } = (await mint.json()) as { enroll_token: string };
  const enroll = await admin.page.request.post(BASE + "/api/agents/enroll", {
    headers: { "X-Guard-Enroll-Token": enroll_token },
    data: { host, os: "Ubuntu 24.04", version: "0.5.1" },
  });
  expect(enroll.ok(), `enroll: ${enroll.status()} ${await enroll.text()}`).toBeTruthy();
  const enrolled = (await enroll.json()) as { agent_id: string; agent_token: string };
  const at = new Date().toISOString();
  const okCheck = { ok: true, status: "ok", observed_at: at };
  const checkin = await admin.page.request.post(BASE + "/api/agents/checkin", {
    headers: { Authorization: `Bearer ${enrolled.agent_token}` },
    data: {
      state: "idle", phase: "watching", percent: 100, message: "role wizard endpoint",
      os: "Ubuntu 24.04", version: "0.5.1", managed_patching: true,
      capabilities: ["update-refresh"],
      patch_capability: {
        protocol_version: 1, service_identity: "systemd-system", elevated: true,
        platform: "debian", adapter: "apt", adapter_version: "1",
        service: okCheck, privilege: okCheck, adapter_check: okCheck,
        source_reachability: okCheck, update_data_freshness: okCheck,
        ready: true, observed_at: at,
      },
    },
  });
  expect(checkin.status(), `checkin: ${await checkin.text()}`).toBe(204);
  const report = await admin.page.request.post(BASE + "/api/agents/report", {
    headers: { Authorization: `Bearer ${enrolled.agent_token}` },
    data: {
      schema_version: "1.0",
      report_id: `WIZ-ROLE-${stamp}`,
      metadata: {
        complete: true, tool_version: "e2e-role", mode: "update_refresh", host,
        started_at: at, finished_at: at, offline: true,
      },
      inventory: { asset: { hostname: host, os: "Ubuntu", os_version: "24.04", arch: "amd64" }, collected_at: at, packages: [] },
      findings: [],
      summary: { total: 0, actionable: 0, kev_count: 0, by_severity: {}, by_affected: {}, not_affected: 0 },
      update_observations: [{
        provider: "apt", platform: "debian", source: "e2e-wizard", source_kind: "native",
        status: "fresh_complete", freshness: "fresh", collected_at: at,
        product: "Ubuntu 24.04 LTS", build: "24.04", architecture: "amd64",
        candidates: [{
          update_id: pkg, revision: "2.0-1", package_name: pkg, architecture: "amd64",
          target_version: "2.0-1", offered_version: "2.0-1", installed_version: "1.0",
          title: `Update ${pkg} to 2.0-1`, vendor: "Ubuntu", classifications: ["Security Updates"],
          severity: "high", cves: [`CVE-2026-${String(stamp % 9000 + 1000)}`], source: "e2e-wizard",
          state: "offered", applicability: "eligible", expected_restart: false,
        }],
      }],
    },
  });
  expect(report.status(), `report: ${report.status()} ${await report.text()}`).toBe(200);

  // Operator can create a preview and sees Request approval, not the administrator confirmation.
  await operator.page.goto(BASE + `/updates?q=${encodeURIComponent(pkg)}`);
  const table = operator.page.getByRole("table", { name: "Applicable updates grouped by stable update identity" });
  const row = table.locator("tbody tr", { hasText: `Update ${pkg} to 2.0-1` }).first();
  await expect(row).toBeVisible();
  await row.getByRole("checkbox").check();
  await operator.page.getByRole("button", { name: "Review & deploy" }).first().click();
  const dialog = operator.page.getByRole("dialog", { name: /Review and deploy updates/i });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: /Continue to schedule/i }).click();
  await dialog.getByRole("button", { name: /Preview deployment/i }).click();
  await expect(dialog.getByRole("heading", { name: /3\. Review the read-only server preview/i })).toBeVisible({ timeout: 15_000 });
  await expect(dialog.getByRole("button", { name: /Request approval/i })).toBeEnabled();
  await expect(dialog.getByRole("button", { name: /Approve deployment/i })).toHaveCount(0);
  await dialog.getByRole("button", { name: /Request approval/i }).click();
  const link = await dialog.locator("code").filter({ hasText: "/deployments/review?preview=" }).textContent();
  expect(link).toBeTruthy();
  expect(link).toContain("/deployments/review?preview=PVW-");
  const opsBefore = await admin.page.request.get(BASE + `/api/patch/operations?q=${encodeURIComponent(host)}`);
  expect(opsBefore.ok()).toBeTruthy();
  expect(((await opsBefore.json()) as { total: number }).total).toBe(0);

  // Admin opens the shared read-only preview, sees Approve deployment, and confirms once.
  const path = new URL(link!).pathname + new URL(link!).search;
  await admin.page.goto(BASE + path);
  const shared = admin.page.getByRole("dialog", { name: /Review and deploy updates/i });
  await expect(shared).toBeVisible();
  await expect(shared.getByRole("heading", { name: /3\. Review the read-only server preview/i })).toBeVisible({ timeout: 15_000 });
  await expect(shared.getByText(/Shared read-only preview/i)).toBeVisible();
  const approve = shared.getByRole("button", { name: /Approve deployment/i });
  await expect(approve).toBeEnabled();
  await expect(shared.getByRole("button", { name: /Request approval/i })).toHaveCount(0);
  await approve.click();
  await expect(admin.page).toHaveURL(/\/deployments\?campaign=/, { timeout: 15_000 });
  await expect(admin.page.getByRole("heading", { level: 1, name: "Deployments" })).toBeVisible();
  const opsAfter = await admin.page.request.get(BASE + `/api/patch/operations?q=${encodeURIComponent(host)}`);
  expect(opsAfter.ok()).toBeTruthy();
  expect(((await opsAfter.json()) as { total: number }).total).toBe(1);

  // Operator sees the dedicated Deployments workspace read-only: no pause/resume/cancel/retry controls.
  await operator.page.goto(BASE + "/deployments?campaign=CAMP-FIXTURE-ACTIVE");
  await expect(operator.page.getByRole("heading", { level: 1, name: "Deployments" })).toBeVisible();
  await expect(operator.page.getByRole("button", { name: /^Pause$/ })).toHaveCount(0);
  await expect(operator.page.getByRole("button", { name: /^Resume$/ })).toHaveCount(0);
  await expect(operator.page.getByRole("button", { name: /^Cancel$/ })).toHaveCount(0);
  await expect(operator.page.getByRole("button", { name: /Retry selected/ })).toHaveCount(0);
  await expect(operator.page.getByTestId("operation-POP-FIXTURE-ACTIVE-2").getByRole("button", { name: /Details/ })).toBeVisible();

  await operator.ctx.close();
  await admin.ctx.close();
});
