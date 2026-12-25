import { expect, test } from "@playwright/test";
import {
  apiGet,
  claimEndpointTask,
  endpointReport,
  enrollEndpoint,
  expectNoIssues,
  trackIssues,
  uploadEndpointReport,
  type TestEndpoint,
} from "./helpers";

async function queueScan(page: import("@playwright/test").Page, endpoint: TestEndpoint) {
  const token = process.env.CLANKER_GUARD_TOKEN ?? "e2e-token";
  const res = await page.request.post(`/api/agents/${endpoint.id}/scan`, {
    headers: { "X-Guard-Token": token, "Content-Type": "application/json" },
  });
  expect(res.ok(), `queue scan ${endpoint.host}: ${res.status()} ${await res.text()}`).toBeTruthy();
}

test.describe("Remediation workflow", () => {
  test("plan → apply → rescan → verified proof with receipts", async ({ page }) => {
    const issues = trackIssues(page);
    const endpoint = await enrollEndpoint(page, "e2e-fixverify");
    const cve = `CVE-2026-${String(Date.now() % 9000 + 1000)}`;
    await queueScan(page, endpoint);
    const task1 = await claimEndpointTask(page, endpoint);
    const first = endpointReport(endpoint.host, `SCAN-FV1-${endpoint.id}`, {
      complete: true,
      findings: [{ cve, severity: "high" }],
    });
    first.metadata.finished_at = "2026-12-02T10:00:00Z";
    await uploadEndpointReport(page, endpoint, task1, first);

    await page.goto("/remediation");
    await expect(page.getByRole("heading", { level: 1, name: "Remediation" })).toBeVisible();
    const summary = page.getByLabel("Remediation summary");
    await expect(summary.getByRole("button", { name: /Ready to patch/ })).toBeVisible();
    await expect(summary.getByRole("button", { name: /Needs investigation/ })).toBeVisible();
    await expect(summary.getByRole("button", { name: /Waiting for verification/ })).toBeVisible();
    await expect(summary.getByRole("button", { name: /Verified recently/ })).toBeVisible();
    await expect(summary.getByRole("button", { name: /Accepted risk/ })).toBeVisible();

    // Filter to the disposable endpoint's action and review it.
    await page.goto(`/remediation?q=${encodeURIComponent(endpoint.host)}`);
    const row = page.locator("section.card", { hasText: endpoint.host }).first();
    await expect(row).toBeVisible();
    await expect(row.getByText(cve).first()).toBeVisible({ timeout: 10_000 });
    await row.getByRole("button", { name: /Review & commands/ }).click();
    const drawer = page.getByRole("dialog");
    await expect(drawer.getByText("Manual remediation guidance")).toBeVisible();
    await expect(drawer.getByText(/apt-get install --only-upgrade openssl=3\.0\.13-0ubuntu3\.9/)).toBeVisible();
    await expect(drawer.getByText("Dry run")).toBeVisible();
    await expect(drawer.getByText(/Findings behind this action/)).toBeVisible();
    await expect(drawer.getByText(cve).first()).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(drawer).toHaveCount(0);

    // Record applied; the rescan checkbox queues the verification scan.
    await row.getByRole("button", { name: /Record external fix/ }).click();
    const modal = page.getByRole("dialog");
    await expect(modal.getByText(/does not resolve any finding/i)).toBeVisible();
    await modal.getByLabel(/What did you apply/).fill("installed from vendor repository in e2e");
    await expect(modal.getByRole("checkbox", { name: /Queue a rescan/ })).toBeChecked();
    await modal.getByRole("button", { name: /^Record applied$/ }).click();
    await expect(page.getByText(/Recorded as applied and queued a rescan/)).toBeVisible({ timeout: 10_000 });

    // Verification tab shows the action waiting and no false resolution.
    await page.getByRole("tab", { name: /Verification/ }).click();
    await expect(page.getByRole("heading", { name: "Proof & reporting" })).toBeVisible();
    const actionCard = page.locator("div.rounded-md.border", { hasText: endpoint.host }).filter({ hasText: /Waiting for verification/ }).first();
    await expect(actionCard).toBeVisible();

    // Claim the queued rescan and upload the follow-up complete assessment with no findings.
    const task2 = await claimEndpointTask(page, endpoint);
    const second = endpointReport(endpoint.host, `SCAN-FV2-${endpoint.id}`, { complete: true, findings: [] });
    second.metadata.finished_at = "2026-12-03T10:00:00Z";
    second.metadata.started_at = "2026-12-03T09:59:00Z";
    await uploadEndpointReport(page, endpoint, task2, second);

    // Reload: automatic verification creates a receipt and marks the action verified.
    await page.reload();
    await expect(page.getByText(/^Verified$/).first()).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText(/Assessment SCAN-FV2-/).first()).toBeVisible();
    await expect(page.getByRole("heading", { name: "Verification receipts" })).toBeVisible();
    await expect(page.getByText(cve).first()).toBeVisible();

    // The API proof is backed by the durable receipt.
    const receipts = await apiGet<{ items: { outcome: string; verification_report_id: string; asset: string; vulnerability_id: string }[] }>(
      page,
      `/api/fix-verify/receipts?asset=${encodeURIComponent(endpoint.host)}`,
    );
    expect(receipts.items.some((r) => r.outcome === "verified" && r.vulnerability_id === cve && r.verification_report_id === second.report_id)).toBeTruthy();
    expectNoIssues(issues);
  });

  test("Fix Plan summary cards link to records and exceptions return to the plan", async ({ page }) => {
    const endpoint = await enrollEndpoint(page, "e2e-fixexception");
    const cve = `CVE-2026-${String(Date.now() % 9000 + 1000)}`;
    await queueScan(page, endpoint);
    const task = await claimEndpointTask(page, endpoint);
    const report = endpointReport(endpoint.host, `SCAN-FVX-${endpoint.id}`, {
      complete: true,
      findings: [{ cve, severity: "medium" }],
    });
    report.metadata.finished_at = "2026-12-02T10:00:00Z";
    await uploadEndpointReport(page, endpoint, task, report);

    await page.goto(`/remediation?q=${encodeURIComponent(endpoint.host)}`);
    const row = page.locator("section.card", { hasText: endpoint.host }).first();
    await expect(row.getByText(cve).first()).toBeVisible();
    await row.getByRole("button", { name: /Accept risk/ }).click();
    const modal = page.getByRole("dialog");
    const submit = modal.getByRole("button", { name: /Accept risk until the review date/ });
    await expect(submit).toBeDisabled();
    await modal.getByLabel(/Reason/).fill("e2e: vendor patch arrives next quarter with compensating control");
    await modal.getByLabel(/Review in/).selectOption("60");
    await submit.click();
    await expect(page.getByText(/Accepted risk for 1 finding/)).toBeVisible({ timeout: 10_000 });

    // Card navigation goes to the Exceptions tab and shows the recorded exception.
    await page.getByRole("button", { name: /Accepted risk/ }).click();
    await expect(page.getByRole("tab", { name: /Exceptions/ })).toHaveAttribute("aria-selected", "true");
    await expect(page.getByText("vendor patch arrives next quarter with compensating control")).toBeVisible();
    // Return it to the Fix Plan.
    const excRow = page.locator("tr", { hasText: cve });
    await excRow.getByRole("button", { name: /Return to Fix Plan/ }).click();
    await expect(page.getByText(/returned to the Fix Plan/)).toBeVisible({ timeout: 10_000 });
    await page.goto(`/remediation?q=${encodeURIComponent(endpoint.host)}&readiness=ready`);
    await expect(page.locator("section.card", { hasText: endpoint.host }).first().getByText(cve).first()).toBeVisible();
  });

  test("Team Queue keeps ticket controls hidden when no provider is configured", async ({ page }) => {
    await page.goto("/remediation?tab=team");
    await expect(page.getByText("Optional enterprise workflow")).toBeVisible();
    await expect(page.getByRole("heading", { name: "Ownership" })).toBeVisible();
    await expect(page.getByRole("button", { name: /File .* ticket/i })).toHaveCount(0);
  });
});

test("direct legacy /fix-verify route renders Fix Plan with manual and external paths and no required integrations", async ({ page }) => {
  const issues = trackIssues(page);
  await page.goto("/fix-verify");
  await expect(page).toHaveURL(/\/fix-verify$/);
  await expect(page.getByRole("heading", { level: 1, name: "Remediation" })).toBeVisible();
  await expect(page.getByRole("tab", { name: /Fix Plan/ })).toHaveAttribute("aria-selected", "true");
  // Manual and external paths remain available without a ticket provider or LLM.
  const manualOrEmpty = page.getByRole("button", { name: /Review & commands/ }).first();
  if (await manualOrEmpty.count()) {
    await expect(manualOrEmpty).toBeVisible();
  } else {
    await expect(page.getByText(/No open fixes in the plan|No fix actions match these filters|No open findings/i).first()).toBeVisible();
  }
  await expect(page.getByRole("button", { name: /Patch with agent/ })).toHaveCount(0);
  expectNoIssues(issues);
});
