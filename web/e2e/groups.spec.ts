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

type GroupList = {
  items: {
    id: string; name: string; mode: string; member_count: number; excluded_count: number; revision: number; archived: boolean; builtin: boolean;
  }[];
};

test.describe("Endpoint groups", () => {
  test("creates a dynamic group with preview/exclusion, targets it from Endpoints and Updates, persists URL state, and keeps archived history", async ({ page }) => {
    const issues = trackIssues(page);
    const groupName = `E2E Managed Fixture ${Date.now()}`;
    await page.goto("/endpoints?tab=groups");
    await expect(page.getByRole("heading", { level: 1, name: "Endpoints" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Endpoint groups" })).toBeVisible();
    await expect(page.getByText("Built-in", { exact: false }).first()).toBeVisible();

    await page.getByRole("button", { name: "Create group" }).first().click();
    const dialog = page.getByRole("dialog", { name: "Create endpoint group" });
    await expect(dialog).toBeVisible();
    await dialog.getByLabel("Group name").fill(groupName);
    await dialog.getByLabel("Description").fill("Managed fixture endpoints for e2e targeting");
    await dialog.getByRole("radio", { name: /Dynamic/ }).check();
    await dialog.getByLabel("Managed patching enabled").selectOption("true");
    await dialog.getByRole("checkbox", { name: "update-refresh" }).check();
    await dialog.getByLabel("Endpoint search text").fill("fixture-endpoint-00");
    const preview = dialog.locator('section[aria-labelledby="group-preview-heading"]');
    await expect(preview.getByText(/First 3 members/)).toBeVisible({ timeout: 10_000 });
    await expect(preview.getByText("Current members", { exact: true }).locator("..")).toContainText("3");

    // Exclude one matching endpoint and verify preview counts are exact.
    const pickerSearch = dialog.getByLabel("Search endpoints for group membership");
    await pickerSearch.fill("fixture-endpoint-002");
    await expect(dialog.getByRole("checkbox", { name: "Exclude fixture-endpoint-002 from group" })).toBeVisible();
    await dialog.getByRole("checkbox", { name: "Exclude fixture-endpoint-002 from group" }).check();
    await expect(preview.getByText(/First 2 members/)).toBeVisible({ timeout: 10_000 });
    await expect(preview.getByText("Excluded by rule or explicit exclusion")).toBeVisible();
    await expect(preview.getByText(/fixture-endpoint-002/)).toBeVisible();
    await expect(preview.getByText(/excluded by group rule/)).toBeVisible();
    await expect(preview.getByText("Excluded", { exact: true }).locator("..")).toContainText("1");

    await dialog.getByRole("button", { name: "Create group" }).click();
    await expect(dialog).toHaveCount(0);
    await expect(page.getByText(new RegExp(`Saved ${groupName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} · 2 members · revision 1`))).toBeVisible();
    const list = await apiGet<GroupList>(page, "/api/groups");
    const created = list.items.find((g) => g.name === groupName);
    expect(created, "created group visible through API").toBeTruthy();
    expect(created!.mode).toBe("dynamic");
    expect(created!.member_count).toBe(2);
    expect(created!.excluded_count).toBe(1);
    const groupId = created!.id;

    const row = page.getByRole("row", { name: new RegExp(groupName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")) });
    await expect(row).toBeVisible();
    await expect(row).toContainText("Dynamic");
    await expect(row).toContainText("2");

    // Group detail shows current members, the excluded endpoint and revision history.
    await page.getByRole("button", { name: `View ${groupName} members and history` }).click();
    const detail = page.getByRole("dialog", { name: groupName });
    await expect(detail).toBeVisible();
    await expect(detail.getByText("Current members (2)")).toBeVisible();
    await expect(detail.getByText(/fixture-endpoint-002/)).toBeVisible();
    await expect(detail.getByText(/excluded by group rule/)).toBeVisible();
    await expect(detail.getByText("1 immutable revision")).toBeVisible();
    await detail.getByRole("button", { name: /Group history/ }).click();
    await expect(detail.getByText("Active snapshot")).toBeVisible();
    await expectNoSeriousAxe(page);
    await detail.getByRole("button", { name: "Close", exact: true }).click();
    await expect(detail).toHaveCount(0);

    // Use the group in Endpoints: URL filter persists and exact member count is 2.
    await page.getByRole("button", { name: `Use ${groupName} in Endpoints` }).click();
    await expect(page).toHaveURL(new RegExp(`group=${groupId}`));
    await expect(page.getByRole("heading", { level: 1, name: "Endpoints" })).toBeVisible();
    const endpointTable = page.getByRole("table", { name: "Canonical endpoint inventory and patch readiness" });
    await expect(endpointTable.locator("tbody tr")).toHaveCount(2);
    await expect(endpointTable.getByText("fixture-endpoint-000").first()).toBeVisible();
    await expect(endpointTable.getByText("fixture-endpoint-001").first()).toBeVisible();
    await expect(endpointTable.getByText("fixture-endpoint-002")).toHaveCount(0);
    await expect(page.getByLabel("Group")).toHaveValue(groupId);
    await page.reload();
    await expect(page.getByLabel("Group")).toHaveValue(groupId);
    await expect(page.getByText("2 endpoints").first()).toBeVisible();

    // Select from group-filtered Endpoints and open the read-only wizard scope.
    await endpointTable.locator("tbody tr").first().getByRole("checkbox").check();
    await page.getByRole("button", { name: "Select all 2 matching" }).click();
    await expect(page.getByText(/All 2 endpoints matching these filters are selected/).first()).toBeVisible();
    await page.getByRole("button", { name: "Deploy", exact: true }).click();
    const wizard = page.getByRole("dialog", { name: /Review and deploy updates/i });
    await expect(wizard).toBeVisible();
    await expect(wizard.getByText(/2 endpoints match the current filter/i)).toBeVisible();
    await expect(wizard.getByText(new RegExp(groupId))).toBeVisible();
    await wizard.getByRole("button", { name: "Cancel" }).click();
    await expect(wizard).toHaveCount(0);

    // Updates group selector filters to updates affecting current members and persists.
    await page.goto(`/updates?group=${encodeURIComponent(groupId)}`);
    await expect(page.getByRole("heading", { level: 1, name: "Updates" })).toBeVisible();
    await expect(page.getByLabel("Group")).toHaveValue(groupId);
    const updateTable = page.getByRole("table", { name: "Applicable updates grouped by stable update identity" });
    await expect(updateTable).toBeVisible();
    await expect(page.getByText(/endpoint affects|Group|update/i).first()).toBeVisible();
    await page.reload();
    await expect(page.getByLabel("Group")).toHaveValue(groupId);
    await expect(updateTable).toBeVisible();
    const filteredUpdates = await apiGet<{ total: number; counts: { endpoints: number } }>(page, `/api/updates?group=${encodeURIComponent(groupId)}`);
    if (filteredUpdates.total > 0) {
      expect(filteredUpdates.counts.endpoints).toBeLessThanOrEqual(2);
      const updateRow = updateTable.locator("tbody tr").first();
      await updateRow.getByRole("checkbox").check();
      await page.getByRole("button", { name: "Review & deploy" }).first().click();
      const updateWizard = page.getByRole("dialog", { name: /Review and deploy updates/i });
      await expect(updateWizard).toBeVisible();
      await expect(updateWizard.getByText(/2 endpoints match the current filter/i)).toBeVisible({ timeout: 10_000 });
      await expect(updateWizard.getByLabel("Endpoint group")).toHaveValue(groupId);
      await updateWizard.getByRole("button", { name: /Continue to schedule/i }).click();
      await expect(updateWizard.getByRole("heading", { name: /2\. Schedule and reboot/i })).toBeVisible();
      await updateWizard.getByRole("button", { name: /Preview deployment/i }).click();
      await expect(updateWizard.getByRole("heading", { name: /3\. Review the read-only server preview/i })).toBeVisible({ timeout: 15_000 });
      await expect(updateWizard.getByText("Group membership frozen in this manifest")).toBeVisible();
      await expect(updateWizard.getByText(new RegExp(`Included group ${groupName}`))).toBeVisible();
      await expect(updateWizard.getByText(/2 evaluated members/)).toBeVisible();
      await updateWizard.getByRole("button", { name: "Cancel" }).click();
      await expect(updateWizard).toHaveCount(0);
    }

    // Dashboard group selector scopes metrics to current members and persists.
    await page.goto(`/?group=${encodeURIComponent(groupId)}`);
    await expect(page.getByRole("heading", { level: 1, name: "Dashboard" })).toBeVisible();
    await expect(page.getByLabel("Group scope")).toHaveValue(groupId);
    await expect(page.getByText(`Scope: ${groupName}`).first()).toBeVisible();
    await page.reload();
    await expect(page.getByLabel("Group scope")).toHaveValue(groupId);
    await expect(page.getByText(`Scope: ${groupName}`).first()).toBeVisible();

    // Deployment tracking group selector filters campaigns and keeps URL state.
    const campaignsForGroup = await apiGet<{ total: number }>(page, `/api/patch/campaigns?group=${encodeURIComponent(groupId)}`);
    await page.goto(`/deployments?group=${encodeURIComponent(groupId)}`);
    await expect(page.getByRole("heading", { level: 1, name: "Deployments" })).toBeVisible();
    await expect(page.getByLabel("Group")).toHaveValue(groupId);
    await expect(page.getByText(new RegExp(`${campaignsForGroup.total} deployment`)).first()).toBeVisible();
    await page.reload();
    await expect(page.getByLabel("Group")).toHaveValue(groupId);

    // Edit the group: revision increments and history keeps both snapshots.
    await page.goto("/endpoints?tab=groups");
    await page.getByRole("button", { name: `Edit ${groupName}` }).click();
    const edit = page.getByRole("dialog", { name: new RegExp(`Edit group`) });
    await expect(edit).toBeVisible();
    await edit.getByLabel("Description").fill("Updated dynamic rules for history");
    await edit.getByRole("button", { name: "Save group" }).click();
    await expect(edit).toHaveCount(0);
    await page.getByRole("button", { name: `View ${groupName} members and history` }).click();
    const detail2 = page.getByRole("dialog", { name: groupName });
    await expect(detail2.getByText("2 immutable revisions")).toBeVisible();
    await expect(detail2.getByText("Updated dynamic rules for history")).toBeVisible();
    await detail2.getByRole("button", { name: "Close", exact: true }).click();

    // Archive: show archived history, URL persists, frozen membership remains visible.
    await page.getByRole("button", { name: `Archive ${groupName}` }).click();
    const archiveDialog = page.getByRole("dialog", { name: `Archive ${groupName}?` });
    await expect(archiveDialog).toBeVisible();
    await archiveDialog.getByRole("button", { name: "Archive group" }).click();
    await expect(archiveDialog).toHaveCount(0);
    await page.getByLabel("Show archived groups and history").check();
    await expect(page).toHaveURL(/groups_archived=1/);
    await page.reload();
    await expect(page.getByLabel("Show archived groups and history")).toBeChecked();
    const archivedRow = page.getByRole("row", { name: new RegExp(groupName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")) });
    await expect(archivedRow).toContainText("Archived");
    await page.getByRole("button", { name: `View ${groupName} members and history` }).click();
    const archivedDetail = page.getByRole("dialog", { name: groupName });
    await expect(archivedDetail.getByText("Archived group")).toBeVisible();
    await expect(archivedDetail.getByText("Current members (2)")).toBeVisible();
    await expect(archivedDetail.getByText("3 immutable revisions")).toBeVisible();
    await expect(archivedDetail.getByRole("button", { name: "Use group in Endpoints" })).toHaveCount(0);
    await archivedDetail.getByRole("button", { name: "Close", exact: true }).click();
    await expectNoSeriousAxe(page);
    expectNoIssues(issues);
  });
});
