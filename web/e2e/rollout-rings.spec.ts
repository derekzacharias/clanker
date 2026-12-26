import { expect, test } from "@playwright/test";
import { expectNoIssues, trackIssues } from "./helpers";

test.describe("Staged rollout rings", () => {
  test("shows per-stage frozen counts, promotion criteria, hold reasons and supports safe pause/resume without killing in-flight work", async ({ page }) => {
    const issues = trackIssues(page);
    await page.goto("/deployments");
    await expect(page.getByRole("heading", { level: 1, name: "Deployments" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Rollout rings", exact: true })).toBeVisible();
    const run = page.getByRole("region", { name: /Rollout ring run Staged Rollout Rings/ });
    await expect(run).toBeVisible();
    await expect(run.getByText("Ring running")).toBeVisible();
    const pilotRow = run.locator("tbody tr", { hasText: "Pilot" }).first();
    await expect(pilotRow).toContainText("held");
    await expect(pilotRow).toContainText("insufficient_verified");
    await expect(pilotRow).toContainText("success_rate_below_minimum");
    await expect(pilotRow).toContainText("1/2 verified");
    await expect(pilotRow).toContainText("unknown/pending");
    await expect(pilotRow).toContainText("min verified 2");
    await expect(pilotRow).toContainText("success rate 50.0%");
    await expect(run.getByRole("link", { name: "CAMP-FIXTURE-ACTIVE" })).toBeVisible();
    await expect(run.getByText(/manifest PVW-FIXTURE-RING-01/)).toBeVisible();

    await run.getByText(/Per-update ring progress and holds/).click();
    const updateRow = run.getByText(/fixture-ring-pkg revision 2\.0-1/).locator("..");
    await run.getByRole("button", { name: "Pause update" }).click();
    await expect(page.getByText(/Paused fixture-ring-pkg in this and future stages/)).toBeVisible();
    await expect(updateRow).toContainText(/paused:/);
    await run.getByRole("button", { name: "Resume update" }).click();
    await expect(page.getByText(/Resumed fixture-ring-pkg revision 2\.0-1 after fresh review/)).toBeVisible();
    await expect(run.getByRole("button", { name: "Pause update" })).toBeVisible();

    await run.getByRole("button", { name: "Pause run" }).click();
    await expect(page.getByText(/Future ring stages paused; in-flight installations continue/)).toBeVisible();
    await expect(run.getByText(/Paused:/)).toBeVisible();
    await run.getByRole("button", { name: "Resume run" }).click();
    await expect(page.getByText(/Rollout ring run resumed after fresh administrator review/)).toBeVisible();
    expectNoIssues(issues);
  });
});
