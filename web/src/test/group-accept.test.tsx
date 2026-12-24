import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import FixVerify from "../pages/FixVerify";
import { ToastProvider } from "../components/ui/Toast";

/**
 * Regression test for the defect this cycle targeted: group risk acceptance used `window.prompt`,
 * which blocks the page, cannot be labelled, cannot validate, and returns "" on cancel — leaving the
 * operator with a 409 after confirming. The Fix Plan dialog must be in-app, must require a reason,
 * and must post the chosen review period for the whole corrective action.
 */
const PLAN = {
  action_id: "ACT-win1",
  asset: "win01",
  product: "Windows 11 Pro",
  installed_version: "10.0.22631.5000",
  target_version: "KB5127648",
  target_build: "10.0.22631.6199",
  kb: "KB5127648",
  package_name: "Windows 11 Pro",
  kind: "windows_cumulative_update",
  platform: "windows",
  manager: "windows_update",
  status: "verified",
  readiness: "ready",
  status_label: "Ready to apply",
  confidence: "high",
  title: "Apply KB5127648 to Windows 11 Pro on win01",
  summary: "KB5127648 fixes 1067 finding(s) on win01.",
  impact: { findings: 1067, confirmed: 1067, uncertain: 0, critical: 1067, high: 0, medium: 0, low: 0, unknown: 0, kev: 0, cves: ["CVE-2026-1"] },
  restart: { required: true, reason: "A restart is required.", check_pending_reboot: true },
  operational_considerations: ["Windows servicing is not transactional."],
  prerequisites: ["An elevated PowerShell session"],
  warnings: ["No dry-run transaction exists."],
  guidance: [{ title: "Install the cumulative update", commands: [{ lang: "powershell", lines: ["UsoClient StartScan"] }] }],
  preflight: [{ lang: "powershell", lines: ["Get-HotFix"] }],
  dry_run: [],
  verify: [{ lang: "powershell", lines: ["Get-HotFix -Id KB5127648"] }],
  rollback: [],
  recovery_note: "Take a snapshot first.",
  disruptive: true,
  evidence: [{ kind: "windows_update", detail: "KB5127648 applicable" }],
  references: [],
  finding_ids: ["REM-1"],
  agent_id: "AGT-1",
  agent_online: true,
  can_rescan: true,
};

type Call = { url: string; method: string; body?: string };

function mock() {
  const calls: Call[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();
      calls.push({ url, method, body: typeof init?.body === "string" ? init.body : undefined });
      const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
      if (url.startsWith("/api/fix-verify/summary")) {
        return json({
          cards: [
            { id: "ready", label: "Ready to patch", count: 1067, actions: 1, hint: "" },
            { id: "investigation", label: "Needs investigation", count: 0, actions: 0, hint: "" },
            { id: "waiting", label: "Waiting for verification", count: 0, actions: 0, hint: "" },
            { id: "verified", label: "Verified recently", count: 0, actions: 0, hint: "" },
            { id: "accepted", label: "Accepted risk", count: 0, actions: 0, hint: "" },
          ],
          totals: { waiting_for_verification: 0, verified_recently: 0, verified_window_days: 30, accepted_risk: 0, resolved: 0, false_positive: 0, actions_waiting: 0 },
          generated: new Date().toISOString(),
          automation: { enabled: false, reason: "disabled" },
        });
      }
      if (url.startsWith("/api/fix-verify/plan")) return json({ items: [PLAN], total: 1, page: 1, page_size: 20, pages: 1, generated: new Date().toISOString() });
      if (url.startsWith("/api/remediation/groups/action")) return json({ changed: 1067, action: "accept" });
      return json({});
    }),
  );
  return calls;
}

function renderPage() {
  return render(
    <ToastProvider>
      <FixVerify />
    </ToastProvider>,
  );
}

describe("group risk acceptance", () => {
  it("asks in the app, requires a reason, and posts the chosen review period", async () => {
    const calls = mock();
    renderPage();
    await screen.findByText("Apply KB5127648 to Windows 11 Pro on win01");

    fireEvent.click(screen.getByRole("button", { name: /Accept risk/ }));
    const dialog = await screen.findByRole("dialog");
    const submit = screen.getByRole("button", { name: /Accept risk until the review date/ });
    expect(submit).toBeDisabled();

    fireEvent.change(within(dialog).getByLabelText(/Reason/), {
      target: { value: "vendor patch lands in Q3; host is isolated by a network rule" },
    });
    fireEvent.change(within(dialog).getByLabelText(/Review in/), { target: { value: "60" } });
    expect(submit).toBeEnabled();
    fireEvent.click(submit);

    await waitFor(() => {
      const post = calls.find((c) => c.url === "/api/remediation/groups/action" && c.method === "POST");
      expect(post).toBeDefined();
      expect(JSON.parse(String(post?.body))).toMatchObject({
        asset: "win01",
        product: "Windows 11 Pro",
        fixed_version: "KB5127648",
        action: "accept",
        days: 60,
        item_ids: ["REM-1"],
      });
    });
  });

  it("sends nothing when the dialog is cancelled", async () => {
    const calls = mock();
    renderPage();
    await screen.findByText("Apply KB5127648 to Windows 11 Pro on win01");
    fireEvent.click(screen.getByRole("button", { name: /Accept risk/ }));
    await screen.findByRole("dialog");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(calls.some((c) => c.url === "/api/remediation/groups/action")).toBe(false);
  });
});
