import { expect, test } from "@playwright/test";

const check = { ok: true, status: "ok", observed_at: "2026-12-26T12:00:00Z" };
const blockedCheck = { ...check, ok: false, status: "blocked", reason: "missing_privilege" };

function appAdapter(ready: boolean, reason?: string) {
  return {
    app_id: "microsoft-edge", display_name: "Microsoft Edge", manager: "edge_enterprise",
    channel: "stable", architecture: "x64", adapter_version: "1",
    adapter_check: ready ? check : blockedCheck, source_reachability: check, metadata_freshness: check,
    ready, blocked_reason: reason, observed_at: "2026-12-26T12:00:00Z",
  };
}

function capability(apps: unknown[] | undefined, ready = true) {
  return {
    protocol_version: 1, service_identity: "windows-system-task", elevated: true, platform: "windows",
    adapter: "windows_update", adapter_version: "1", service: check, privilege: check, adapter_check: check,
    source_reachability: check, update_data_freshness: check, application_adapters: apps,
    ready, blocked_reason: ready ? undefined : "stale_update_data", observed_at: "2026-12-26T12:00:00Z",
  };
}

const agent = (id: string, host: string, cap: unknown) => ({
  id, host, os: "Windows 11 Pro", version: "0.5.1", state: "idle", phase: "idle", percent: 100,
  message: "watching for work", findings: 0, last_report_id: "S1", enrolled_at: "2026-12-26T10:00:00Z",
  last_seen: "2026-12-26T12:00:00Z", seconds_since_seen: 5, online: true, watching: true, revoked: false,
  managed_patching: true, managed_patch_ready: true, patch_capability: cap,
});

const edgeItem = {
  id: "UPD-edge", identity_key: "edge-identity", provider: "windows_app", platform: "windows",
  update_id: "microsoft-edge:stable:x64", revision: "159.0.4402.78", package_name: "MicrosoftEdge",
  product: "Microsoft Edge", architecture: "x64", target_version: "159.0.4402.78",
  title: "Microsoft Edge 159.0.4402.78 (Stable x64 Enterprise MSI)", vendor: "Microsoft Corporation",
  severity: "high", cves: ["CVE-2027-1080"], classifications: ["Application Update", "Security Update"],
  source: "edge_enterprise", kind: "app", first_seen: "2026-12-26T11:00:00Z", last_seen: "2026-12-26T12:00:00Z",
  release_date: "2026-12-21T17:55:00Z", endpoint_count: 1, fresh_endpoint_count: 1, deployable_endpoint_count: 1,
  state_counts: { offered: 1 }, source_status_counts: { fresh_complete: 1 }, endpoints: ["win11"],
  operating_systems: ["Windows 11 Pro"], deployable: true, disposition: { state: "pending", explicit: false },
  expected_restart: false, overdue: false, kev: false, kev_cves: [], supersedes: [], superseded_by: [],
};

function observation(supported: boolean) {
  return {
    catalog_id: "UPD-edge", provider: "windows_app", platform: "windows", source: "edge_enterprise",
    endpoint_id: "agent:agt-edge", host: "win11", agent_id: "AGT-EDGE", endpoint_os: "Windows 11 Pro",
    source_status: "fresh_complete", freshness: "fresh", state: "offered",
    installed_version: "159.0.4402.55", offered_version: "159.0.4402.78", observed_at: "2026-12-26T12:00:00Z",
    update_id: "microsoft-edge:stable:x64", target_version: "159.0.4402.78",
    eligible_for_deployment: supported,
    blocked_reason: supported ? undefined : "unsupported_manager",
    adapter_supported: supported,
    adapter_blocked_reason: supported ? undefined : "unsupported_manager",
    disposition_state: "pending",
  };
}

test.describe("curated Windows application adapter UI", () => {
  test("Fleet shows supported, blocked and unknown application adapter states", async ({ page }) => {
    await page.route("**/api/**", async (route) => {
      const url = new URL(route.request().url());
      if (url.pathname === "/api/access/me") {
        return route.fulfill({ json: { authenticated: true, username: "admin", role: "admin", permissions: { read: true, write: true, admin: true } } });
      }
      if (url.pathname === "/api/agents") {
        return route.fulfill({
          json: {
            local: { host: "guard", version: "0.16.5", cache_path: "/tmp/intel.db", platform: "linux/amd64", installed: true },
            endpoints: [],
            install: { published: false, version: "0.5.1", base_url: "", keeps_available: true, requires_enroll_token: true, mint_endpoint: "/api/agents/enroll-token", commands: { linux: "", macos: "", windows: "" }, oneoff_commands: { linux: "", macos: "", windows: "" } },
            fleet: {
              server_url: "http://guard.example", enroll_token: "", reachable_window: "1m0s", count: 3,
              enrolled: [
                agent("AGT-EDGE", "win-ready", capability([appAdapter(true)], false)),
                agent("AGT-BLOCK", "win-blocked", capability([appAdapter(false, "missing_privilege")], true)),
                agent("AGT-OLD", "win-unknown", capability(undefined, true)),
              ],
            },
            managed_mode: true, managed_note: "",
          },
        });
      }
      return route.fulfill({ status: 404, json: { error: "not found" } });
    });
    await page.goto("/fleet");
    const table = page.getByRole("table", { name: /Enrolled endpoints/i });
    await expect(table).toBeVisible();
    await expect(table.locator("tbody tr", { hasText: "win-ready" })).toContainText("Microsoft Edge: supported");
    await expect(table.locator("tbody tr", { hasText: "win-blocked" })).toContainText("Microsoft Edge: blocked (missing privilege)");
    await expect(table.locator("tbody tr", { hasText: "win-unknown" })).toContainText("Curated app adapter: unknown (not reported)");
  });

  test("Updates shows curated adapter supported vs unavailable distinction", async ({ page }) => {
    let activeSupported = true;
    await page.route("**/api/**", async (route) => {
      const url = new URL(route.request().url());
      const item = { ...edgeItem, observations: [observation(activeSupported)] };
      if (url.pathname === "/api/access/me") {
        return route.fulfill({ json: { authenticated: true, username: "admin", role: "admin", permissions: { read: true, write: true, admin: true } } });
      }
      if (url.pathname === "/api/patch/status") {
        return route.fulfill({ json: { enabled: true, reason: "", max_concurrency: 4, participating_endpoints: 1, opted_in_endpoints: 1, blocked_endpoints: {}, supported_kinds: [], policy: { window_start_utc: "", window_minutes: 60, max_concurrency: 2, canary_count: 1, reboot_policy: "manual" } } });
      }
      if (url.pathname === "/api/updates" && route.request().method() === "GET") {
        return route.fulfill({
          json: {
            items: [item], total: 1, page: 1, page_size: 25, pages: 1,
            counts: { updates: 1, endpoints: 1, observations: 1, cves: 1, kev: 0, critical: 0, overdue: 0, reboot_required: 0, with_cves: 1, non_security: 0, pending_approval: 1, approved: 0, held: 0, declined: 0, mixed: 0, critical_or_kev: 0, by_severity: { high: 1 }, by_state: { offered: 1 }, by_source_status: { fresh_complete: 1 }, by_disposition: { pending: 1 }, by_platform: { windows: 1 }, by_vendor: {}, by_classification: {}, by_kind: { app: 1 } },
            filters: {}, generated: "2026-12-26T12:00:00Z",
          },
        });
      }
      if (url.pathname === "/api/updates/UPD-edge") {
        return route.fulfill({ json: { ...item, item, sources: [], dispositions: [] } });
      }
      if (url.pathname === "/api/endpoints") {
        return route.fulfill({ json: { items: [{ id: "AGT-EDGE", host: "win11", lifecycle: "active", type: "agent" }], total: 1 } });
      }
      if (url.pathname === "/api/update-dispositions/UPD-edge") {
        return route.fulfill({ json: { update_id: "UPD-edge", disposition: { state: "pending", explicit: false }, items: [] } });
      }
      return route.fulfill({ status: 404, json: { error: "not found" } });
    });
    await page.goto("/updates?upd_open=UPD-edge");
    const drawer = page.getByRole("dialog");
    await expect(drawer).toBeVisible();
    await expect(drawer.getByText("Application adapter")).toBeVisible();
    await expect(drawer.getByText("microsoft-edge:stable:x64 · curated adapter supported")).toBeVisible();
    await expect(drawer.getByText("Curated adapter supported").first()).toBeVisible();

    activeSupported = false;
    await page.reload();
    const blockedDrawer = page.getByRole("dialog");
    await expect(blockedDrawer).toBeVisible();
    await expect(blockedDrawer.getByText("microsoft-edge:stable:x64 · unsupported: unsupported manager")).toBeVisible();
    await expect(blockedDrawer.getByText("Curated adapter unavailable: unsupported manager").first()).toBeVisible();
    await expect(blockedDrawer.getByText("Curated adapter supported")).toHaveCount(0);
  });
});
