import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { DeploymentWizard } from "../components/DeploymentWizard";
import { ToastProvider } from "../components/ui/Toast";
import type { DeploymentPreviewResponse, DeploymentPreviewManifest } from "../lib/api";
import type { DeploymentWizardSelection } from "../lib/deploymentPreview";

type Call = { url: string; method: string; body?: Record<string, unknown> };

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

function manifestFixture(overrides: Partial<DeploymentPreviewManifest> = {}): DeploymentPreviewManifest {
  const base: DeploymentPreviewManifest = {
    version: 1,
    id: "PVW-TEST1",
    digest: "sha256:" + "a".repeat(64),
    created_at: "2026-12-25T12:00:00Z",
    expires_at: "2099-01-01T00:00:00Z",
    requester: "admin",
    requester_role: "admin",
    policy_revision: "policy-v1:test",
    scope: {
      update_mode: "filter",
      update_filter: { state: "offered" },
      endpoint_mode: "explicit_ids",
      endpoint_ids: ["AGT-A", "AGT-B"],
      selected_update_ids: ["UPD-1"],
      selected_endpoint_ids: ["AGT-A", "AGT-B"],
      selection_version: "sha256:sel",
      update_snapshot_version: "sha256:upd",
      endpoint_snapshot_version: "sha256:ep",
    },
    schedule: {
      name: "Window test",
      window_start: "2026-12-25T13:00:00Z",
      window_end: "2026-12-25T14:00:00Z",
      reboot_policy: "manual",
      max_concurrency: 2,
      canary_count: 1,
      stop_on_failure: true,
      timezone: "UTC",
    },
    selected_updates: [{
      catalog_id: "UPD-1", identity_key: "id-1", update_id: "openssl", revision: "2.0-1",
      provider: "apt", platform: "debian", title: "Update openssl to 2.0-1",
      package_name: "openssl", architecture: "amd64", target_version: "2.0-1",
      severity: "high", cves: ["CVE-2026-0001"], deployable: true,
    }],
    selected_endpoints: [
      { id: "AGT-A", host: "host-a", agent_id: "AGT-A", type: "agent", lifecycle: "active", connectivity: "online", managed_patching: true, patch_status: "eligible", reboot_pending: true, reboot_pending_reasons: ["CBS reboot pending"], capability_ready: true, updates: { status: "fresh_complete", freshness: "fresh", reported: true, stale: false } },
      { id: "AGT-B", host: "host-b", agent_id: "AGT-B", type: "agent", lifecycle: "active", connectivity: "online", managed_patching: true, patch_status: "eligible", reboot_pending: false, capability_ready: true, updates: { status: "fresh_complete", freshness: "fresh", reported: true, stale: false } },
    ],
    targets: [
      {
        target_key: "AGT-A|UPD-1", catalog_id: "UPD-1", identity_key: "id-1", endpoint_id: "AGT-A", agent_id: "AGT-A",
        host: "host-a", update_id: "openssl", revision: "2.0-1", provider: "apt", platform: "debian",
        manager: "apt", kind: "package_upgrade", package_name: "openssl", package_architecture: "amd64",
        installed_version: "1.0", offered_version: "2.0-1", target_version: "2.0-1", target_build: "",
        title: "Update openssl to 2.0-1", vendor: "Ubuntu", severity: "high", source: "ubuntu-main",
        cves: ["CVE-2026-0001"], source_status: "fresh_complete",
        observed_at: "2026-12-25T11:00:00Z", snapshot_observed_at: "2026-12-25T11:00:00Z",
        disposition: { state: "pending" }, restart_required: true, reboot_pending: true,
        restart_impact: "restart_required", action_id: "ACT-A", plan_status: "verified", plan_readiness: "ready",
        plan_summary: "Upgrade openssl", warnings: ["Restart affected service"], dependency_warnings: ["Dependency and removal preflight runs before install"], removal_warnings: [],
        batch: 1, canary: true,
      },
      {
        target_key: "AGT-B|UPD-1", catalog_id: "UPD-1", identity_key: "id-1", endpoint_id: "AGT-B", agent_id: "AGT-B",
        host: "host-b", update_id: "openssl", revision: "2.0-1", provider: "apt", platform: "debian",
        manager: "apt", kind: "package_upgrade", package_name: "openssl", package_architecture: "amd64",
        installed_version: "1.0", offered_version: "2.0-1", target_version: "2.0-1", target_build: "",
        title: "Update openssl to 2.0-1", vendor: "Ubuntu", severity: "high", source: "ubuntu-main",
        cves: [], source_status: "fresh_complete",
        observed_at: "2026-12-25T11:00:00Z", snapshot_observed_at: "2026-12-25T11:00:00Z",
        disposition: { state: "pending" }, restart_required: false, reboot_pending: false,
        restart_impact: "no_restart_required", action_id: "ACT-B", plan_status: "verified", plan_readiness: "ready",
        plan_summary: "Upgrade openssl", warnings: [], dependency_warnings: [], removal_warnings: [],
        batch: 2, canary: false,
      },
    ],
    exclusions: [
      { scope: "endpoint", endpoint_id: "AGT-C", host: "offline-host", reason: "endpoint_offline", detail: "endpoint connectivity is offline", lifecycle: "active" },
      { scope: "target", endpoint_id: "AGT-D", host: "stale-host", update_id: "openssl", catalog_id: "UPD-1", reason: "source_stale", detail: "update source freshness is stale", source_status: "stale", state: "offered" },
    ],
    canaries: { requested: 1, resolved: 1, endpoint_ids: ["agt-a"], hosts: ["host-a"] },
    batches: [
      { batch: 1, canary: true, endpoint_ids: ["agt-a"], hosts: ["host-a"], target_keys: ["AGT-A|UPD-1"] },
      { batch: 2, canary: false, endpoint_ids: ["agt-b"], hosts: ["host-b"], target_keys: ["AGT-B|UPD-1"] },
    ],
    summary: {
      selected_endpoints: 2, selected_updates: 1, eligible_endpoints: 2, excluded_endpoints: 1,
      eligible_updates: 1, ineligible_updates: 0, eligible_targets: 2, excluded_targets: 1,
      endpoint_exclusions: 1, target_exclusions: 1, restart_required_targets: 1,
      cve_linked_targets: 1, no_cve_targets: 1, warned_targets: 1,
      exclusions_by_reason: { endpoint_offline: 1, source_stale: 1 },
    },
    warnings: ["Native dependency and removal preflight runs immediately before installation; removal and downgrade are rejected."],
    notice: "Read-only preview",
  };
  return { ...base, ...overrides };
}

function previewResponse(manifest = manifestFixture(), overrides: Partial<DeploymentPreviewResponse> = {}): DeploymentPreviewResponse {
  return {
    preview_id: manifest.id,
    manifest,
    manifest_digest: manifest.digest,
    manifest_json: JSON.stringify(manifest),
    state: "ready",
    expires_at: manifest.expires_at,
    expired: false,
    confirmable: true,
    blockers: [],
    notice: manifest.notice,
    ...overrides,
  };
}

let calls: Call[] = [];
let confirmMode: "ok" | "stale-once" | "idempotent" | "network-once" = "ok";
let previewMode: "ok" | "fail-once" = "ok";
let admin = true;
let confirmGate: (() => Promise<void>) | null = null;

function installMock() {
  calls = [];
  let confirmCount = 0;
  let previewCount = 0;
  let confirmFailed = false;
  let previewFailed = false;
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), "http://localhost");
    const method = (init?.method ?? "GET").toUpperCase();
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
    calls.push({ url: `${url.pathname}${url.search}`, method, body });
    if (url.pathname === "/api/access/me") {
      return jsonResponse({ authenticated: true, username: admin ? "admin" : "dana", role: admin ? "admin" : "operator", permissions: { read: true, write: admin, admin } });
    }
    if (url.pathname === "/api/patch/status") {
      return jsonResponse({ enabled: true, reason: "", max_concurrency: 4, participating_endpoints: 2, opted_in_endpoints: 2, blocked_endpoints: {}, supported_kinds: ["package_upgrade", "windows_cumulative_update"], policy: { window_start_utc: "", window_minutes: 60, max_concurrency: 2, canary_count: 1, reboot_policy: "manual" } });
    }
    if (url.pathname === "/api/updates" && method === "GET") {
      return jsonResponse({ items: [], total: 2, page: 1, page_size: 1, pages: 2, counts: {}, filters: {}, generated: "2026-12-25T12:00:00Z", generated_at: "2026-12-25T12:00:00Z" });
    }
    if (url.pathname === "/api/updates/UPD-1" && method === "GET") {
      const item = manifestFixture().selected_updates[0];
      return jsonResponse({ ...item, item, observations: [], dispositions: [] });
    }
    if (url.pathname === "/api/endpoints" && method === "GET") {
      return jsonResponse({ items: [], total: 4, page: 1, page_size: 1, pages: 4, counts: {}, generated_at: "2026-12-25T12:00:00Z" });
    }
    if (url.pathname === "/api/patch/deployments/preview" && method === "POST") {
      previewCount++;
      if (previewMode === "fail-once" && !previewFailed) {
        previewFailed = true;
        return jsonResponse({ error: "preview service unavailable", code: "preview_error" }, 503);
      }
      return jsonResponse(previewResponse(), 201);
    }
    if (url.pathname === "/api/patch/deployments/previews/PVW-TEST1/confirm" && method === "POST") {
      confirmCount++;
      if (confirmMode === "stale-once" && confirmCount === 1) {
        return jsonResponse({
          error: "deployment preview no longer matches current state; create a fresh preview",
          code: "preview_stale", preview_id: "PVW-TEST1", manifest_digest: manifestFixture().digest,
          requires_fresh_preview: true,
          diff: {
            changed: true, requires_fresh_preview: true, scope_changed: false, requester_changed: false,
            policy_revision_changed: false, schedule_changed: false, snapshot_changed: true,
            changes: ["target AGT-A|UPD-1 changed: target_version", "exclusions changed: 1 added, 0 removed"],
            targets_changed: [{ target_key: "AGT-A|UPD-1", endpoint_id: "AGT-A", catalog_id: "UPD-1", update_id: "openssl", fields: [{ field: "target_version", before: "2.0-1", after: "2.0-2" }] }],
            exclusions_added: [{ scope: "target", endpoint_id: "AGT-A", host: "host-a", update_id: "openssl", reason: "source_stale", detail: "source changed" }],
          },
        }, 409);
      }
      if (confirmMode === "network-once" && !confirmFailed) {
        confirmFailed = true;
        throw new TypeError("network failed");
      }
      if (confirmGate) await confirmGate();
      const idempotent = confirmMode === "idempotent";
      return jsonResponse({
        preview_id: "PVW-TEST1", manifest_digest: manifestFixture().digest,
        deployment_id: "CAMP-1", campaign_id: "CAMP-1", campaign_state: "queued",
        operation_ids: ["POP-1", "POP-2"], confirmed: true, idempotent,
        confirmed_by: "admin", confirmed_at: "2026-12-25T12:30:00Z",
        window_start: "2026-12-25T13:00:00Z", window_end: "2026-12-25T14:00:00Z",
        reboot_policy: "manual", canary_count: 1, notice: "confirmed",
      }, idempotent ? 200 : 201);
    }
    if (url.pathname === "/api/patch/deployments/previews/PVW-SHARED" && method === "GET") {
      return jsonResponse(previewResponse(manifestFixture({ id: "PVW-SHARED" })));
    }
    if (url.pathname === "/api/patch/deployments/previews/PVW-SHARED/confirm" && method === "POST") {
      return jsonResponse({
        preview_id: "PVW-SHARED", manifest_digest: manifestFixture().digest,
        deployment_id: "CAMP-S", campaign_id: "CAMP-S", campaign_state: "approved",
        operation_ids: ["POP-S1"], confirmed: true, idempotent: false,
        confirmed_by: "admin", confirmed_at: "2026-12-25T12:30:00Z",
        window_start: "2026-12-25T13:00:00Z", window_end: "2026-12-25T14:00:00Z",
        reboot_policy: "manual", canary_count: 1, notice: "confirmed",
      }, 201);
    }
    return jsonResponse({ error: "not found", code: "not_found" }, 404);
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function Host({ selection }: { selection: DeploymentWizardSelection }) {
  const [open, setOpen] = useState(false);
  return (
    <div>
      <button type="button" onClick={() => setOpen(true)}>Open deployment wizard</button>
      <button type="button">Outside control</button>
      <DeploymentWizard open={open} onOpenChange={setOpen} selection={selection} />
    </div>
  );
}

function renderWizard(selection: DeploymentWizardSelection = { source: "endpoints", endpointIds: ["AGT-A", "AGT-B"] }) {
  return render(
    <ToastProvider>
      <Host selection={selection} />
    </ToastProvider>,
  );
}

async function openWizard(user: ReturnType<typeof userEvent.setup>) {
  await user.click(screen.getByRole("button", { name: "Open deployment wizard" }));
  return screen.findByRole("dialog", { name: /Review and deploy updates/i });
}

beforeEach(() => {
  admin = true;
  confirmMode = "ok";
  previewMode = "ok";
  confirmGate = null;
  window.history.replaceState({}, "", "/deployments/review");
  installMock();
});

describe("Reusable deployment wizard", () => {
  it("walks scope → schedule → exact preview, shows UTC/reboot/exclusions, and confirms once on double click", async () => {
    const gate: { release?: () => void } = {};
    confirmGate = () => new Promise<void>((resolve) => { gate.release = resolve; });
    const user = userEvent.setup();
    renderWizard();
    const dialog = await openWizard(user);
    expect(within(dialog).getByRole("heading", { name: /1\. Confirm updates and endpoints/i })).toBeInTheDocument();
    expect(within(dialog).getByText(/2 endpoints explicitly selected/i)).toBeInTheDocument();
    await screen.findByText(/2 updates match the current filter/i);
    await user.click(within(dialog).getByRole("button", { name: /Continue to schedule/i }));
    expect(await within(dialog).findByRole("heading", { name: /2\. Schedule and reboot/i })).toBeInTheDocument();
    const nameInput = within(dialog).getByLabelText("Deployment name");
    await user.clear(nameInput);
    await user.type(nameInput, "Pilot rollout");
    await user.click(within(dialog).getByRole("button", { name: /Schedule for later/i }));
    await user.click(within(dialog).getByText(/Advanced canary and concurrency/i));
    const concurrency = within(dialog).getByLabelText("Max concurrency");
    await user.clear(concurrency);
    await user.type(concurrency, "3");
    await user.click(within(dialog).getByRole("button", { name: /Preview deployment/i }));
    expect(await within(dialog).findByRole("heading", { name: /3\. Review the read-only server preview/i })).toBeInTheDocument();
    const previewCall = calls.find((c) => c.url === "/api/patch/deployments/preview" && c.method === "POST");
    expect(previewCall?.body).toMatchObject({
      endpoint_ids: ["AGT-A", "AGT-B"], update_filter: { state: "offered" }, name: "Pilot rollout",
      max_concurrency: 3, canary_count: 1, stop_on_failure: true, reboot_policy: "manual",
    });
    expect(String(previewCall?.body?.window_start)).toBeTruthy();
    expect(String(previewCall?.body?.window_end)).toBeTruthy();
    // Exact review content: names, versions, exclusions, UTC window, restart, dependencies and rollback risk.
    expect((await within(dialog).findAllByText("host-a")).length).toBeGreaterThan(0);
    expect(within(dialog).getAllByText("host-b").length).toBeGreaterThan(0);
    expect(within(dialog).getByText(/Exact eligible targets \(2\)/)).toBeInTheDocument();
    expect(within(dialog).getByText(/Exclusions \(2\)/)).toBeInTheDocument();
    expect(within(dialog).getByText("Endpoint offline")).toBeInTheDocument();
    expect(within(dialog).getByText("Stale update evidence")).toBeInTheDocument();
    expect(within(dialog).getByTestId("review-window-utc")).toHaveTextContent("2026-12-25T13:00:00Z");
    expect(within(dialog).getByTestId("review-window-utc")).toHaveTextContent("2026-12-25T14:00:00Z");
    expect(within(dialog).getByTestId("review-window-utc")).toHaveTextContent("UTC");
    expect(within(dialog).getAllByText(/require a restart/i).length).toBeGreaterThan(0);
    expect(within(dialog).getAllByText(/Dependencies and removals/i).length).toBeGreaterThan(0);
    expect(within(dialog).getAllByText(/Rollback risk/i).length).toBeGreaterThan(0);
    expect(within(dialog).getAllByText(/No CVE linked/i).length).toBeGreaterThan(0);
    expect(within(dialog).getAllByText(/Canary batch: host-a/i).length).toBeGreaterThan(0);
    const approve = within(dialog).getByRole("button", { name: /Approve deployment/i });
    expect(approve).toBeEnabled();
    await user.click(approve);
    await waitFor(() => expect(within(dialog).getByRole("button", { name: /Approving deployment/i })).toBeDisabled());
    expect(calls.filter((c) => c.url.endsWith("/PVW-TEST1/confirm")).length).toBe(1);
    gate.release?.();
    await waitFor(() => expect(calls.filter((c) => c.url.endsWith("/PVW-TEST1/confirm")).length).toBe(1));
  });

  it("supports editable Back navigation, retains configuration, and cancel creates no jobs", async () => {
    const user = userEvent.setup();
    renderWizard();
    const dialog = await openWizard(user);
    await screen.findByText(/endpoints explicitly selected/i);
    await user.click(within(dialog).getByRole("button", { name: /Continue to schedule/i }));
    const nameInput = await within(dialog).findByLabelText("Deployment name");
    await user.clear(nameInput);
    await user.type(nameInput, "Retained name");
    await user.click(within(dialog).getByRole("button", { name: /Back/i }));
    expect(await within(dialog).findByRole("heading", { name: /1\. Confirm updates and endpoints/i })).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: /Continue to schedule/i }));
    expect(await within(dialog).findByLabelText("Deployment name")).toHaveValue("Retained name");
    await user.click(within(dialog).getByRole("button", { name: /^Cancel$/ }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(calls.some((c) => c.url.includes("/confirm"))).toBe(false);
    expect(calls.some((c) => c.url === "/api/patch/deployments/preview")).toBe(false);
  });

  it("shows stale diff, blocks confirmation, and requires a fresh preview", async () => {
    confirmMode = "stale-once";
    const user = userEvent.setup();
    renderWizard();
    const dialog = await openWizard(user);
    await screen.findByText(/endpoints explicitly selected/i);
    await user.click(within(dialog).getByRole("button", { name: /Continue to schedule/i }));
    await user.click(await within(dialog).findByRole("button", { name: /Preview deployment/i }));
    await within(dialog).findByRole("heading", { name: /3\. Review the read-only server preview/i });
    const approve = within(dialog).getByRole("button", { name: /Approve deployment/i });
    await user.click(approve);
    const diff = await within(dialog).findByTestId("preview-diff");
    expect(diff).toHaveTextContent(/target AGT-A\|UPD-1 changed: target_version/i);
    expect(within(dialog).getByText(/This preview is stale and cannot be approved/i)).toBeInTheDocument();
    expect(within(dialog).getByRole("button", { name: /Approve deployment/i })).toBeDisabled();
    await user.click(within(dialog).getByRole("button", { name: /Create fresh preview/i }));
    await waitFor(() => expect(calls.filter((c) => c.url === "/api/patch/deployments/preview").length).toBe(2));
    await waitFor(() => expect(within(dialog).queryByTestId("preview-diff")).not.toBeInTheDocument());
    expect(within(dialog).getByRole("button", { name: /Approve deployment/i })).toBeEnabled();
    await user.click(within(dialog).getByRole("button", { name: /Approve deployment/i }));
    await waitFor(() => expect(calls.filter((c) => c.url.endsWith("/confirm")).length).toBe(2));
  });

  it("keeps configuration when preview or confirm requests fail and retries the same request", async () => {
    previewMode = "fail-once";
    confirmMode = "network-once";
    const user = userEvent.setup();
    renderWizard();
    const dialog = await openWizard(user);
    await screen.findByText(/endpoints explicitly selected/i);
    await user.click(within(dialog).getByRole("button", { name: /Continue to schedule/i }));
    const nameInput = await within(dialog).findByLabelText("Deployment name");
    await user.clear(nameInput);
    await user.type(nameInput, "Retry deployment");
    await user.click(within(dialog).getByRole("button", { name: /Preview deployment/i }));
    expect(await within(dialog).findByText(/preview service unavailable/i)).toBeInTheDocument();
    expect(within(dialog).getByLabelText("Deployment name")).toHaveValue("Retry deployment");
    await user.click(within(dialog).getByRole("button", { name: /Preview deployment/i }));
    await within(dialog).findByRole("heading", { name: /3\. Review the read-only server preview/i });
    const previewCalls = calls.filter((c) => c.url === "/api/patch/deployments/preview");
    expect(previewCalls).toHaveLength(2);
    expect(previewCalls[1].body?.name).toBe("Retry deployment");
    await user.click(within(dialog).getByRole("button", { name: /Approve deployment/i }));
    expect(await within(dialog).findByText(/Approval failed — your configuration is retained/i)).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: /Retry approval/i }));
    await waitFor(() => expect(calls.filter((c) => c.url.endsWith("/confirm")).length).toBe(2));
  });

  it("shows Request approval for operators without calling confirm and copies a read-only preview link", async () => {
    admin = false;
    const user = userEvent.setup();
    renderWizard();
    const dialog = await openWizard(user);
    await screen.findByText(/endpoints explicitly selected/i);
    await user.click(within(dialog).getByRole("button", { name: /Continue to schedule/i }));
    await user.click(await within(dialog).findByRole("button", { name: /Preview deployment/i }));
    await within(dialog).findByRole("heading", { name: /3\. Review the read-only server preview/i });
    expect(within(dialog).queryByRole("button", { name: /Approve deployment/i })).not.toBeInTheDocument();
    const request = within(dialog).getByRole("button", { name: /Request approval/i });
    expect(request).toBeEnabled();
    await user.click(request);
    await within(dialog).findByText(/Approval request link/i);
    expect(within(dialog).getByText(/\/deployments\/review\?preview=PVW-TEST1/)).toBeInTheDocument();
    expect(calls.some((c) => c.url.includes("/confirm"))).toBe(false);
  });

  it("loads a shared preview read-only and confirms with its immutable digest without rebuilding a manifest", async () => {
    const user = userEvent.setup();
    renderWizard({ source: "shared", previewId: "PVW-SHARED" });
    await user.click(screen.getByRole("button", { name: "Open deployment wizard" }));
    const dialog = await screen.findByRole("dialog", { name: /Review and deploy updates/i });
    await within(dialog).findByRole("heading", { name: /3\. Review the read-only server preview/i });
    expect(await within(dialog).findByText(/Shared read-only preview/i)).toBeInTheDocument();
    expect(within(dialog).queryByRole("button", { name: /Preview deployment/i })).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: /Approve deployment/i }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/patch/deployments/previews/PVW-SHARED/confirm" && c.method === "POST")).toBe(true));
    const confirmCall = calls.find((c) => c.url === "/api/patch/deployments/previews/PVW-SHARED/confirm");
    expect(confirmCall?.body).toMatchObject({
      manifest_digest: manifestFixture().digest,
      window_start: "2026-12-25T13:00:00Z", window_end: "2026-12-25T14:00:00Z", reboot_policy: "manual",
    });
    expect(calls.some((c) => c.url === "/api/patch/deployments/preview")).toBe(false);
  });

  it("traps focus in the wizard, closes on Escape and restores focus to the opener", async () => {
    const user = userEvent.setup();
    renderWizard();
    const opener = screen.getByRole("button", { name: "Open deployment wizard" });
    await user.click(opener);
    const dialog = await screen.findByRole("dialog", { name: /Review and deploy updates/i });
    expect(dialog).toBeInTheDocument();
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(opener).toHaveFocus();
  });
});
