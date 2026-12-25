import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import FixVerify from "../pages/FixVerify";
import { ToastProvider } from "../components/ui/Toast";

const READY_PLAN = {
  action_id: "ACT-ready1",
  asset: "web01",
  product: "openssl",
  installed_version: "3.0.11-1ubuntu3.1",
  target_version: "3.0.13-1ubuntu3.9",
  target_build: "",
  kb: "",
  package_name: "openssl",
  kind: "debian_package",
  platform: "debian",
  manager: "apt",
  status: "verified",
  readiness: "ready",
  status_label: "Ready to apply",
  confidence: "high",
  title: "Apply 3.0.13-1ubuntu3.9 to openssl on web01",
  summary: "3.0.13-1ubuntu3.9 fixes 2 finding(s) on web01. Includes 1 known-exploited finding(s).",
  impact: {
    findings: 2, confirmed: 2, uncertain: 0, critical: 1, high: 1, medium: 0, low: 0, unknown: 0,
    kev: 1, cves: ["CVE-2026-1001", "CVE-2026-1002"], superseded_updates: [],
  },
  restart: { required: false, services: ["openssl"], reason: "openssl backs running services; restart the affected service.", check_pending_reboot: false },
  operational_considerations: ["The package manager may also upgrade dependencies; review the dry-run output before applying."],
  prerequisites: ["Root or sudo access on the host"],
  warnings: ["Install only from the distribution's trusted vendor repositories."],
  guidance: [{ title: "Install the vendor-fixed package", detail: "Upgrade only openssl.", commands: [{ lang: "bash", lines: ["sudo apt-get install --only-upgrade openssl=3.0.13-1ubuntu3.9"] }] }],
  preflight: [{ lang: "bash", lines: ["dpkg-query -W openssl"] }],
  dry_run: [{ lang: "bash", lines: ["sudo apt-get --simulate install --only-upgrade openssl=3.0.13-1ubuntu3.9"] }],
  verify: [{ lang: "bash", lines: ["dpkg-query -W -f='${Version}\\n' openssl"] }],
  rollback: [{ lang: "bash", lines: ["sudo apt-get install openssl=3.0.11-1ubuntu3.1"] }],
  recovery_note: "Rollback installs the previous version if available.",
  disruptive: false,
  evidence: [{ kind: "advisory", source: "Ubuntu", detail: "fixed in 3.0.13-1ubuntu3.9", url: "https://ubuntu.com/security/CVE-2026-1001" }],
  references: [{ label: "Ubuntu", url: "https://ubuntu.com/security/CVE-2026-1001" }],
  finding_ids: ["REM-1", "REM-2"],
  agent_id: "AGT-1",
  agent_online: true,
  can_rescan: true,
  managed_supported: true,
  agent_managed_patching: true,
};

const INVESTIGATE_PLAN = {
  ...READY_PLAN,
  action_id: "ACT-invest1",
  product: "blob",
  package_name: "blob",
  status: "needs_investigation",
  readiness: "needs_investigation",
  status_label: "Needs investigation",
  confidence: "none",
  title: "Investigate blob on mystery",
  asset: "mystery",
  agent_id: "",
  agent_online: false,
  can_rescan: false,
  managed_supported: false,
  agent_managed_patching: false,
  target_version: "",
  reason: "Applicability is needs_investigation, not confirmed or validated; verify the finding before changing the system.",
  impact: { ...READY_PLAN.impact, findings: 1, confirmed: 0, uncertain: 1, critical: 0, high: 1, kev: 0, cves: ["CVE-2026-2001"] },
  guidance: [],
  dry_run: [],
  evidence: [{ kind: "assessment", detail: "needs investigation" }],
  finding_ids: ["REM-3"],
};

const SUMMARY = {
  cards: [
    { id: "ready", label: "Ready to patch", count: 2, actions: 1, hint: "2 finding(s) across 1 fix action(s)" },
    { id: "investigation", label: "Needs investigation", count: 1, actions: 1, hint: "1 finding(s) need more evidence" },
    { id: "waiting", label: "Waiting for verification", count: 1, actions: 1, hint: "1 action(s) awaiting a qualifying rescan" },
    { id: "verified", label: "Verified recently", count: 4, actions: 0, hint: "findings verified in the last 30 days" },
    { id: "accepted", label: "Accepted risk", count: 1, actions: 0, hint: "active, time-boxed exceptions" },
  ],
  totals: {
    waiting_for_verification: 1, verified_recently: 4, verified_window_days: 30,
    accepted_risk: 1, resolved: 4, false_positive: 0, actions_waiting: 1,
  },
  generated: new Date().toISOString(),
  automation: { enabled: false, reason: "managed endpoint patch execution is disabled by default" },
};

const PENDING_ITEM = {
  id: "REM-9", asset: "web01", finding_key: "fk9", vulnerability_id: "CVE-2026-9001", product: "openssl",
  installed_version: "3.0.11", ecosystem: "Ubuntu:24.04", severity: "high", category: "os_package",
  state: "pending_verification", priority: "P2", fixed_version: "3.0.13", evidence: "high · fixed in 3.0.13",
  report_id: "SCAN-1", first_seen: "2026-01-01T00:00:00Z", last_seen: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z", overdue: false,
};

const RECEIPT = {
  id: "VR-1", action_id: "ACT-ready1", item_id: "REM-1", asset: "web01", vulnerability_id: "CVE-2026-1001",
  product: "openssl", action_label: "Apply 3.0.13 to openssl on web01", outcome: "verified",
  reason: "Assessment SCAN-2 declares complete packages evidence and no longer reports this finding.",
  evidence_scope: "packages", verification_report_id: "SCAN-2", verified_at: "2026-01-02T00:00:00Z",
  source: "report", created_at: "2026-01-02T00:00:00Z",
};

type Call = { url: string; method: string; body?: string };

function previewFixture() {
  return {
    version: 1, id: "PVW-FIX1", digest: "sha256:" + "b".repeat(64),
    created_at: "2026-12-25T12:00:00Z", expires_at: "2099-01-01T00:00:00Z",
    requester: "dana", requester_role: "admin", policy_revision: "policy-v1:test",
    scope: {
      update_mode: "explicit_ids", update_ids: ["UPD-OPENSSL"], endpoint_mode: "explicit_ids", endpoint_ids: ["AGT-1"],
      selected_update_ids: ["UPD-OPENSSL"], selected_endpoint_ids: ["AGT-1"],
      selection_version: "sha256:sel", update_snapshot_version: "sha256:u", endpoint_snapshot_version: "sha256:e",
    },
    schedule: {
      name: "Update deployment", window_start: "2026-12-25T13:00:00Z", window_end: "2026-12-25T14:00:00Z",
      reboot_policy: "manual", max_concurrency: 1, canary_count: 0, stop_on_failure: true, timezone: "UTC",
    },
    selected_updates: [{
      catalog_id: "UPD-OPENSSL", identity_key: "id-open", update_id: "openssl", revision: "3.0.13-1ubuntu3.9",
      provider: "apt", platform: "debian", title: "Update openssl to 3.0.13-1ubuntu3.9",
      package_name: "openssl", architecture: "amd64", target_version: "3.0.13-1ubuntu3.9",
      severity: "high", cves: ["CVE-2026-1001"], deployable: true,
    }],
    selected_endpoints: [{
      id: "AGT-1", host: "web01", agent_id: "AGT-1", type: "agent", lifecycle: "active", connectivity: "online",
      managed_patching: true, patch_status: "eligible", reboot_pending: false, capability_ready: true,
      updates: { status: "fresh_complete", freshness: "fresh", reported: true, stale: false },
    }],
    targets: [{
      target_key: "AGT-1|UPD-OPENSSL", catalog_id: "UPD-OPENSSL", identity_key: "id-open", endpoint_id: "AGT-1",
      agent_id: "AGT-1", host: "web01", update_id: "openssl", revision: "3.0.13-1ubuntu3.9",
      provider: "apt", platform: "debian", manager: "apt", kind: "package_upgrade", package_name: "openssl",
      package_architecture: "amd64", installed_version: "3.0.11-1ubuntu3.1", offered_version: "3.0.13-1ubuntu3.9",
      target_version: "3.0.13-1ubuntu3.9", title: "Update openssl to 3.0.13-1ubuntu3.9", vendor: "Ubuntu",
      severity: "high", source: "ubuntu-main", cves: ["CVE-2026-1001"], source_status: "fresh_complete",
      observed_at: "2026-12-25T11:00:00Z", snapshot_observed_at: "2026-12-25T11:00:00Z",
      disposition: { state: "pending" }, restart_required: false, reboot_pending: false, restart_impact: "no_restart_required",
      action_id: "ACT-1", plan_status: "verified", plan_readiness: "ready", plan_summary: "Upgrade openssl",
      warnings: [], dependency_warnings: [], removal_warnings: [], batch: 1, canary: false,
    }],
    exclusions: [], canaries: { requested: 0, resolved: 0, endpoint_ids: [], hosts: [] },
    batches: [{ batch: 1, canary: false, endpoint_ids: ["agt-1"], hosts: ["web01"], target_keys: ["AGT-1|UPD-OPENSSL"] }],
    summary: {
      selected_endpoints: 1, selected_updates: 1, eligible_endpoints: 1, excluded_endpoints: 0,
      eligible_updates: 1, ineligible_updates: 0, eligible_targets: 1, excluded_targets: 0,
      endpoint_exclusions: 0, target_exclusions: 0, restart_required_targets: 0,
      cve_linked_targets: 1, no_cve_targets: 0, warned_targets: 0, exclusions_by_reason: {},
    },
    warnings: [], notice: "Read-only preview",
  };
}

function mockApi(options: { ticketsReady?: boolean; managedEnabled?: boolean; managedNoop?: boolean; managedNoMatch?: boolean; opsOverride?: Array<Record<string, unknown>> } = {}) {
  const calls: Call[] = [];
  const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      calls.push({ url, method, body: typeof init?.body === "string" ? init.body : undefined });
      if (url.startsWith("/api/access/me")) return json({ authenticated: true, username: "dana", role: options.managedEnabled ? "admin" : "operator", permissions: { read: true, write: true, admin: Boolean(options.managedEnabled) }, accounts: 1 });
      if (url.startsWith("/api/patch/status")) return json(options.managedEnabled ? { enabled: true, reason: "", max_concurrency: 4, participating_endpoints: 1, supported_kinds: [], policy: { window_start_utc: "", window_minutes: 60, max_concurrency: 1, canary_count: 1, reboot_policy: "manual" } } : { enabled: false, reason: "managed endpoint patch execution is disabled by default", max_concurrency: 4, participating_endpoints: 0, supported_kinds: [] });
      if (url.startsWith("/api/updates/endpoints/web01")) {
        return json({
          endpoint_id: "agent:agt-1", host: "web01", agent_id: "AGT-1", status: "fresh_complete", sources: [],
          items: options.managedNoMatch ? [] : [{
            catalog_id: "UPD-OPENSSL", endpoint_id: "agent:agt-1", host: "web01", agent_id: "AGT-1",
            provider: "apt", platform: "debian", source: "ubuntu-main", source_status: "fresh_complete",
            freshness: "fresh", state: "offered", installed_version: "3.0.11-1ubuntu3.1",
            offered_version: "3.0.13-1ubuntu3.9", applicability: "eligible", eligible_for_deployment: true,
            observed_at: "2026-12-25T11:00:00Z", update_id: "openssl", package_name: "openssl",
            target_version: "3.0.13-1ubuntu3.9", title: "Update openssl to 3.0.13-1ubuntu3.9", kb: "",
            cves: ["CVE-2026-1001"], disposition_state: "pending",
          }],
          total: options.managedNoMatch ? 0 : 1, page: 1, page_size: 200, pages: 1,
          state_counts: {}, source_status_counts: {}, counts: {}, generated: "2026-12-25T12:00:00Z",
        });
      }
      if (url.startsWith("/api/patch/deployments/preview") && method === "POST") {
        const manifest = previewFixture();
        return json({
          preview_id: manifest.id, manifest, manifest_digest: manifest.digest, manifest_json: JSON.stringify(manifest),
          state: "ready", expires_at: manifest.expires_at, expired: false, confirmable: true, blockers: [], notice: manifest.notice,
        });
      }
      if (url.startsWith("/api/fix-verify/actions/") && url.endsWith("/operations") && method === "POST") {
        return json({ operation: { id: "POP-1", action_id: "ACT-ready1", asset: "web01", state: "awaiting_approval", reboot_policy: "manual" } });
      }
      if (url.startsWith("/api/patch/operations/") && url.endsWith("/approve")) {
        return json({ operation: { id: "POP-1", action_id: "ACT-ready1", asset: "web01", state: "queued", reboot_policy: "manual", target_version: "3.0.13", kind: "package_upgrade" } });
      }
      if (url.startsWith("/api/patch/operations/export")) return new Response("id\nPOP-1\n", { status: 200, headers: { "Content-Type": "text/csv" } });
      if (url.startsWith("/api/patch/operations")) {
        const allOps: Array<Record<string, unknown>> = options.opsOverride ?? (options.managedEnabled ? [options.managedNoop ? {
          id: "POP-1", action_id: "ACT-ready1", action_label: "Apply 3.0.13 to openssl on web01", asset: "web01", agent_id: "AGT-1", platform: "debian", kind: "package_upgrade", manager: "apt", target_version: "3.0.13", restart_required: false, allow_reboot: false, state: "applied", requested_at: "2026-01-01T00:00:00Z", reboot_policy: "manual", attempts: 0, attempt_no: 1, created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z", result: { status: "done", healthy: true, already_applied: true, before_version: "2.0", after_version: "2.0" },
        } : { id: "POP-1", action_id: "ACT-ready1", action_label: "Apply 3.0.13 to openssl on web01", asset: "web01", agent_id: "AGT-1", platform: "debian", kind: "package_upgrade", manager: "apt", target_version: "3.0.13", restart_required: false, allow_reboot: false, state: "queued", requested_at: "2026-01-01T00:00:00Z", reboot_policy: "manual", attempts: 0, created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z" }] : []);
        const terminal = new Set(["verified", "still_present", "rolled_back", "canceled", "missed_window", "failed"]);
        const stateCounts: Record<string, number> = {};
        for (const op of allOps) stateCounts[String(op.state)] = (stateCounts[String(op.state)] ?? 0) + 1;
        const active = allOps.filter((op) => !terminal.has(String(op.state))).length;
        const parsed = new URL(url, "http://localhost");
        const status = parsed.searchParams.get("status") ?? "";
        const asset = (parsed.searchParams.get("asset") ?? "").toLowerCase();
        const q = (parsed.searchParams.get("q") ?? "").toLowerCase();
        const items = allOps.filter((op) => {
          if (status === "active" && terminal.has(String(op.state))) return false;
          if (status && status !== "active" && String(op.state) !== status) return false;
          if (asset && String(op.asset ?? "").toLowerCase() !== asset) return false;
          if (q && !`${op.asset} ${op.action_label} ${op.id}`.toLowerCase().includes(q)) return false;
          return true;
        });
        return json({ items, total: items.length, state_counts: stateCounts, active, endpoints: 1, limit: 200 });
      }
      if (url.startsWith("/api/patch/campaigns/from-actions") && method === "POST") {
        return json({ campaign: { id: "CAMP-1", name: "Patch selected fixes", state: "queued", created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z", window_start: "2026-01-01T00:00:00Z", window_end: "2026-01-01T01:00:00Z", max_concurrency: 1, canary_count: 1, reboot_policy: "manual", stop_on_failure: true, items: [] }, created: 1 });
      }
      if (url.startsWith("/api/patch/campaigns")) return json({ items: [], total: 0 });
      if (url.startsWith("/api/session")) return json({ username: "dana", role: "operator" });
      if (url.startsWith("/api/fix-verify/summary")) return json({ ...SUMMARY, automation: options.managedEnabled ? { enabled: true, reason: "" } : SUMMARY.automation });
      if (url.startsWith("/api/fix-verify/plan")) {
        const u = new URL(url, "http://localhost");
        const readiness = u.searchParams.get("readiness") ?? "";
        const items = readiness === "needs_investigation" ? [INVESTIGATE_PLAN] : readiness === "ready" ? [READY_PLAN] : [READY_PLAN, INVESTIGATE_PLAN];
        return json({ items, total: items.length, page: 1, page_size: 20, pages: 1, generated: new Date().toISOString() });
      }
      if (url.match(/\/api\/fix-verify\/actions\/[^/]+\/apply$/) && method === "POST") {
        return json({ action: { id: "ACT-ready1", state: "awaiting_verification", counts: { total: 2, pending: 2, verified: 0, still_present: 0, inconclusive: 0 } }, plan: READY_PLAN });
      }
      if (url.startsWith("/api/fix-verify/actions/")) {
        return json({
          action: null, plan: READY_PLAN, can_rescan: true, agent_online: true,
          items: [
            { item: { ...PENDING_ITEM, id: "REM-1", vulnerability_id: "CVE-2026-1001", state: "detected" }, outcome: "open" },
            { item: { ...PENDING_ITEM, id: "REM-2", vulnerability_id: "CVE-2026-1002", state: "detected" }, outcome: "open" },
          ],
        });
      }
      if (url.startsWith("/api/fix-verify/assets/")) return json({ asset: "web01", agent_id: "AGT-1", task: { id: "TASK-1", status: "queued" }, created: true });
      if (url.startsWith("/api/fix-verify/verification")) {
        return json({
          actions: [{ id: "ACT-ready1", asset: "web01", product: "openssl", action_label: "Apply 3.0.13 to openssl on web01", state: "partially_verified", restart_required: false, applied_by: "dana", applied_at: "2026-01-01T12:00:00Z", notes: "ran apt", created_at: "2026-01-01T12:00:00Z", updated_at: "2026-01-02T00:00:00Z", counts: { total: 3, pending: 0, verified: 1, still_present: 1, inconclusive: 1 } }],
          pending_items: [PENDING_ITEM],
          receipts: [RECEIPT],
          totals: SUMMARY.totals,
          proof: {
            since: "2026-01-01T00:00:00Z", generated_at: "2026-01-02T00:00:00Z", outcome_counts: { verified: 1, still_present: 1, inconclusive: 1 },
            targeted_findings: 3, verified_findings: 1, still_present_findings: 1, inconclusive_findings: 1, verification_rate: 0.3333,
            actions_applied: 1, actions_verified: 0, actions_partially_verified: 1, actions_still_open: 1, findings_remaining: 2,
            pending_verification: 1, reopened_findings: 0, systems_requiring_reboot: 0, systems_requiring_action: 1,
            median_time_to_verify_hours: 12.5, resolved_total: 1, accepted_risk_total: 1, false_positive_total: 0,
          },
          generated: "2026-01-02T00:00:00Z",
        });
      }
      if (url.startsWith("/api/fix-verify/exceptions")) {
        return json({
          items: [{ ...PENDING_ITEM, id: "REM-7", vulnerability_id: "CVE-EX-1", state: "risk_accepted", accept_reason: "vendor patch arrives next month", accepted_by: "dana", accept_expires_at: "2026-03-01T00:00:00Z", overdue: false, accept_expired: false, accept_ends_soon: false }],
          false_positives: [], total: 1, accepted_risk: 1, false_positive: 0, generated: "2026-01-02T00:00:00Z",
        });
      }
      if (url.startsWith("/api/remediation/summary")) {
        return json({ summary: { total: 2, open: 2, unassigned: 0, overdue: 0, triage_assets: 0, resolved: 0, by_state: {}, by_team: {}, by_priority: {} }, teams: ["Infrastructure"], generated: "2026-01-02T00:00:00Z", automation: { enabled: false, reason: "disabled" } });
      }
      if (url.startsWith("/api/remediation/groups")) return json({ items: [], total: 0, findings: 0 });
      if (url.startsWith("/api/remediation/groups/action")) return json({ changed: 2, action: "accept" });
      if (url.startsWith("/api/remediation/") && method === "PATCH") return json({ item: { ...PENDING_ITEM, state: "detected" } });
      if (url.startsWith("/api/remediation/") && url.includes("/verify")) return json({ item: { ...PENDING_ITEM, state: "resolved" } });
      if (url.startsWith("/api/remediation")) return json({ items: [PENDING_ITEM], total: 1 });
      if (url.startsWith("/api/ownership")) return json({ items: [], total: 0 });
      if (url.startsWith("/api/integrations/ticketing/providers")) {
        return json({
          items: options.ticketsReady
            ? [{ id: "github", name: "GitHub Issues", ready: true, capabilities: {} }]
            : [{ id: "gitlab", name: "GitLab", ready: false, blocked: "disabled", capabilities: {} }, { id: "github", name: "GitHub Issues", ready: false, blocked: "disabled", capabilities: {} }],
          total: 2,
        });
      }
      if (url.startsWith("/api/metrics")) return json({ open: 2, overdue: 0, unassigned: 0, acceptances_due: 0, age_buckets: [], time_to_fix: [], reopened: 0, verified: 1, units: 1, findings: 2 });
      return json({});
    }),
  );
  return calls;
}

function renderPage(ui = <FixVerify />) {
  return render(<ToastProvider>{ui}</ToastProvider>);
}

beforeEach(() => {
  window.history.replaceState({}, "", "/fix-verify");
});

describe("Remediation workspace", () => {
  it("renders five interactive summary cards and navigates to matching records", async () => {
    mockApi();
    renderPage();
    const cards = await screen.findAllByRole("button", { name: /Ready to patch|Needs investigation|Waiting for verification|Verified recently|Accepted risk/ });
    expect(cards).toHaveLength(5);
    expect(screen.getByRole("button", { name: /Waiting for verification/ })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Accepted risk/ }));
    expect(window.location.search).toContain("tab=exceptions");
    await userEvent.click(screen.getByRole("button", { name: /Ready to patch/ }));
    expect(window.location.search).toContain("readiness=ready");
    expect(await screen.findByRole("tab", { name: /Fix Plan/i })).toHaveAttribute("aria-selected", "true");
  });

  it("renders actionable rows with impact, exact update, restart and evidence, and opens full guidance", async () => {
    mockApi();
    renderPage();
    expect(await screen.findByText("Apply 3.0.13-1ubuntu3.9 to openssl on web01")).toBeInTheDocument();
    expect(screen.getByText(/2 corrective actions/)).toBeInTheDocument();
    expect(screen.getAllByText(/3\.0\.13-1ubuntu3\.9/).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Service restart: openssl/).length).toBeGreaterThan(0);
    expect(screen.getByText(/fixed in 3\.0\.13-1ubuntu3\.9/)).toBeInTheDocument();
    expect(screen.getByText(/No update command is recommended yet/i)).toBeInTheDocument();
    await userEvent.click(screen.getAllByRole("button", { name: /Review & commands/ })[0]);
    const drawer = await screen.findByRole("dialog");
    expect(await within(drawer).findByText(/Manual remediation guidance/)).toBeInTheDocument();
    expect(within(drawer).getByText(/sudo apt-get install --only-upgrade openssl=3\.0\.13-1ubuntu3\.9/)).toBeInTheDocument();
    expect(within(drawer).getByText(/Dry run/)).toBeInTheDocument();
    expect(within(drawer).getByText(/Recovery and rollback/)).toBeInTheDocument();
    expect(await within(drawer).findByText(/Findings behind this action \(2\)/)).toBeInTheDocument();
    expect(within(drawer).getAllByText("CVE-2026-1001").length).toBeGreaterThan(0);
  });

  it("records an applied action and queues a rescan, clarifying it is not resolution", async () => {
    const calls = mockApi();
    renderPage();
    await screen.findByText("Apply 3.0.13-1ubuntu3.9 to openssl on web01");
    await userEvent.click(screen.getByRole("button", { name: /Record external fix/ }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText(/does not resolve any finding/i)).toBeInTheDocument();
    await userEvent.type(within(dialog).getByLabelText(/What did you apply/), "ran apt upgrade");
    expect(within(dialog).getByRole("checkbox", { name: /Queue a rescan on this asset now/ })).toBeChecked();
    await userEvent.click(within(dialog).getByRole("button", { name: /^Record applied$/ }));
    await waitFor(() => {
      const apply = calls.find((c) => c.url.endsWith("/api/fix-verify/actions/ACT-ready1/apply") && c.method === "POST");
      expect(apply).toBeDefined();
      expect(JSON.parse(String(apply?.body))).toEqual({ note: "ran apt upgrade" });
      expect(calls.some((c) => c.url === "/api/fix-verify/assets/web01/rescan" && c.method === "POST")).toBe(true);
    });
  });

  it("supports direct rescan and group risk acceptance", async () => {
    const calls = mockApi();
    renderPage();
    await screen.findByText("Apply 3.0.13-1ubuntu3.9 to openssl on web01");
    await userEvent.click(screen.getAllByRole("button", { name: /^Rescan$/ })[0]);
    await waitFor(() => expect(calls.some((c) => c.url === "/api/fix-verify/assets/web01/rescan")).toBe(true));
    await userEvent.click(screen.getAllByRole("button", { name: /Accept risk/ })[0]);
    const dialog = await screen.findByRole("dialog");
    const submit = within(dialog).getByRole("button", { name: /Accept risk until the review date/ });
    expect(submit).toBeDisabled();
    await userEvent.type(within(dialog).getByLabelText(/Reason/), "vendor patch lands in Q3; isolated host");
    await userEvent.selectOptions(within(dialog).getByLabelText(/Review in/), "60");
    await userEvent.click(submit);
    await waitFor(() => {
      const post = calls.find((c) => c.url === "/api/remediation/groups/action" && c.method === "POST");
      expect(post).toBeDefined();
      expect(JSON.parse(String(post?.body))).toMatchObject({ asset: "web01", product: "openssl", action: "accept", days: 60 });
    });
  });

  it("shows verification proof, outcomes, pending items, receipts and verifies using the latest assessment", async () => {
    const calls = mockApi();
    window.history.replaceState({}, "", "/fix-verify?tab=verification");
    renderPage();
    expect(await screen.findByText("Proof & reporting")).toBeInTheDocument();
    expect(screen.getByText("Targeted findings verified")).toBeInTheDocument();
    expect(screen.getByText("Still present")).toBeInTheDocument();
    expect(screen.getByText("Inconclusive")).toBeInTheDocument();
    expect(screen.getByText(/Apply 3.0.13 to openssl on web01/)).toBeInTheDocument();
    expect(screen.getByText("CVE-2026-9001")).toBeInTheDocument();
    expect(screen.getByText(/Assessment SCAN-2 declares complete packages evidence/)).toBeInTheDocument();
    expect(screen.getByText("CVE-2026-1001")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Check latest assessment/ }));
    await waitFor(() => {
      const post = calls.find((c) => c.url === "/api/remediation/REM-9/verify" && c.method === "POST");
      expect(post).toBeDefined();
    });
  });

  it("keeps managed operation filters and selection across refresh and drills into status counts", async () => {
    const calls = mockApi({
      managedEnabled: true,
      opsOverride: [
        { id: "POP-live", action_id: "ACT-1", action_label: "Update openssl", asset: "web01", agent_id: "AGT-1", platform: "debian", kind: "package_upgrade", manager: "apt", state: "awaiting_approval", requested_at: "2026-01-01T00:00:00Z", reboot_policy: "manual", attempts: 0, attempt_no: 1, created_at: "2026-01-01T00:00:00Z", updated_at: "2026-01-01T00:00:00Z" },
        { id: "POP-old-failed", action_id: "ACT-0", action_label: "Update openssl", asset: "web02", agent_id: "AGT-2", platform: "debian", kind: "package_upgrade", manager: "apt", state: "failed", requested_at: "2025-12-31T00:00:00Z", reboot_policy: "manual", attempts: 1, attempt_no: 1, created_at: "2025-12-31T00:00:00Z", updated_at: "2025-12-31T00:00:00Z" },
      ],
    });
    window.history.replaceState({}, "", "/fix-verify?tab=verification&patch_status=awaiting_approval&patch_q=web&patch_selected=POP-live");
    const first = renderPage();
    const active = await screen.findByTestId("patch-active-count");
    expect(active).toHaveTextContent("Active 1");
    expect(await screen.findByRole("checkbox", { name: "Select operation POP-live" })).toBeChecked();
    expect(calls.some((c) => c.url.includes("/api/patch/operations?") && c.url.includes("status=awaiting_approval") && c.url.includes("q=web"))).toBe(true);
    first.unmount();

    renderPage();
    expect(await screen.findByRole("checkbox", { name: "Select operation POP-live" })).toBeChecked();
    expect(window.location.search).toContain("patch_selected=POP-live");
    expect(window.location.search).toContain("patch_q=web");

    await userEvent.click(screen.getByRole("button", { name: /failed \(1\)/i }));
    await waitFor(() => {
      expect(window.location.search).toContain("patch_status=failed");
      expect(calls.some((c) => c.url.includes("/api/patch/operations?") && c.url.includes("status=failed") && c.url.includes("q=web"))).toBe(true);
    });
    expect(window.location.search).toContain("patch_selected=POP-live");
    expect(screen.getByTestId("patch-active-count")).toHaveTextContent("Active 1");
  });

  it("disables rollback with an explanation for a no-op observed patch", async () => {
    mockApi({ managedEnabled: true, managedNoop: true });
    window.history.replaceState({}, "", "/fix-verify?tab=verification");
    renderPage();
    expect(await screen.findByText("Proof & reporting")).toBeInTheDocument();
    expect(await screen.findByText(/Rollback unavailable: the patch reported no change \(already applied\)/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Rollback/ })).not.toBeInTheDocument();
  });

  it("manages exceptions and can return an accepted risk to the Fix Plan", async () => {
    const calls = mockApi();
    window.history.replaceState({}, "", "/fix-verify?tab=exceptions");
    renderPage();
    expect(await screen.findByText("vendor patch arrives next month")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Accepted risk" })).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Return to Fix Plan/ }));
    await waitFor(() => {
      const patch = calls.find((c) => c.url === "/api/remediation/REM-7" && c.method === "PATCH");
      expect(patch).toBeDefined();
      expect(JSON.parse(String(patch?.body))).toEqual({ state: "detected" });
    });
  });

  it("keeps optional team workflow without ticket controls when no provider is configured", async () => {
    mockApi({ ticketsReady: false });
    window.history.replaceState({}, "", "/fix-verify?tab=team");
    renderPage();
    expect(await screen.findByText("Optional enterprise workflow")).toBeInTheDocument();
    expect(await screen.findByText("Ownership")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("button", { name: /File .* ticket/i })).not.toBeInTheDocument());
  });

  it("routes a Fix Plan managed action through the read-only deployment wizard instead of direct approval", async () => {
    const calls = mockApi({ managedEnabled: true });
    renderPage();
    await screen.findByText("Apply 3.0.13-1ubuntu3.9 to openssl on web01");
    expect(screen.queryByRole("button", { name: /Patch with agent/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Automate all ready/ })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /^Review & deploy$/ }));
    const dialog = await screen.findByRole("dialog", { name: /Review and deploy updates/i });
    expect(await within(dialog).findByText(/This Fix Plan action was matched/i)).toBeInTheDocument();
    expect(calls.some((c) => c.url.startsWith("/api/updates/endpoints/web01"))).toBe(true);
    expect(calls.some((c) => c.url.includes("/api/fix-verify/actions/ACT-ready1/operations"))).toBe(false);
    await userEvent.click(within(dialog).getByRole("button", { name: /Continue to schedule/i }));
    await userEvent.click(await within(dialog).findByRole("button", { name: /Preview deployment/i }));
    await within(dialog).findByRole("heading", { name: /3\. Review the read-only server preview/i });
    const previewCall = calls.find((c) => c.url === "/api/patch/deployments/preview" && c.method === "POST");
    expect(previewCall).toBeDefined();
    expect(JSON.parse(String(previewCall?.body))).toMatchObject({
      update_ids: ["UPD-OPENSSL"], endpoint_ids: ["AGT-1"], reboot_policy: "manual",
    });
    expect(calls.some((c) => c.url.includes("/confirm"))).toBe(false);
    expect(calls.some((c) => c.url.includes("/api/patch/campaigns/from-actions"))).toBe(false);
  });

  it("blocks a Fix Plan managed action without current offered update evidence and creates no direct work", async () => {
    const calls = mockApi({ managedEnabled: true, managedNoMatch: true });
    renderPage();
    await screen.findByText("Apply 3.0.13-1ubuntu3.9 to openssl on web01");
    await userEvent.click(screen.getByRole("button", { name: /^Review & deploy$/ }));
    expect(await screen.findByText(/No current offered update evidence matches this Fix Plan action/i)).toBeInTheDocument();
    expect(screen.queryByRole("dialog", { name: /Review and deploy updates/i })).not.toBeInTheDocument();
    expect(calls.some((c) => c.url.includes("/api/fix-verify/actions/ACT-ready1/operations"))).toBe(false);
    expect(calls.some((c) => c.url.includes("/api/patch/campaigns/from-actions"))).toBe(false);
    expect(calls.some((c) => c.url.includes("/api/patch/operations") && c.method !== "GET")).toBe(false);
    expect(calls.some((c) => c.url.endsWith("/confirm"))).toBe(false);
  });

});
