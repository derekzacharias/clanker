import { render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it } from "vitest";
import Policies from "../pages/Policies";
import Reports from "../pages/Reports";
import { mockApi } from "./helpers";
import { ToastProvider } from "../components/ui/Toast";

const POLICY = { window_start_utc: "", window_minutes: 60, max_concurrency: 1, canary_count: 1, reboot_policy: "manual" };
const EMPTY_POLICIES = { items: [], total: 0, templates: [], verified_platforms: [], auto_approval_verification_note: "No verified platforms", notice: "Drafts and manual review remain available.", generated_at: "2026-12-25T10:00:00Z" };
const EMPTY_GROUPS = { items: [], total: 0, generated_at: "2026-12-25T10:00:00Z" };
const REPORT = {
  id: "SCAN-1", host: "web01", mode: "local", finished_at: "2026-12-25T10:00:00Z",
  complete: true, findings: 2, actionable: 1, kev_count: 0,
};

beforeEach(() => {
  window.history.replaceState({}, "", "/policies");
});

describe("Policies and Reports primary destinations", () => {
  it("Policies manages reusable drafts and preserves one-off defaults with administrator-only editing", async () => {
    mockApi([
      ["/api/access/me", { authenticated: true, username: "admin", role: "admin", permissions: { read: true, write: true, admin: true } }],
      ["/api/policies", EMPTY_POLICIES],
      ["/api/groups", EMPTY_GROUPS],
      ["/api/patch/policy", { policy: POLICY }],
    ]);
    const first = render(<ToastProvider><Policies /></ToastProvider>);
    expect(await screen.findByRole("heading", { level: 1, name: "Policies" })).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "Reusable patch policies" })).toBeInTheDocument();
    expect(screen.getByText(/saving them never enables recurring execution on upgrade/i)).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "One-off patch deployment defaults" })).toBeInTheDocument();
    expect(await screen.findByLabelText(/Maintenance window length/)).toBeEnabled();
    expect(screen.getByRole("button", { name: /Save defaults/ })).toBeEnabled();
    first.unmount();

    mockApi([
      ["/api/access/me", { authenticated: true, username: "viewer", role: "viewer", permissions: { read: true, write: false, admin: false } }],
      ["/api/policies", EMPTY_POLICIES],
      ["/api/groups", EMPTY_GROUPS],
      ["/api/patch/policy", { policy: POLICY }],
    ]);
    render(<ToastProvider><Policies /></ToastProvider>);
    expect(await screen.findByText(/Administrator role required to change defaults/i)).toBeInTheDocument();
    expect(await screen.findByLabelText(/Maintenance window length/)).toBeDisabled();
    expect(screen.getByRole("button", { name: /Save defaults/ })).toBeDisabled();
  });

  it("Reports labels stored vulnerability assessments truthfully and links to history, deployments and receipts", async () => {
    mockApi([
      ["/api/reports", { items: [REPORT], total: 1, limit: 100, truncated: false }],
    ]);
    render(<ToastProvider><Reports /></ToastProvider>);
    expect(await screen.findByRole("heading", { level: 1, name: "Reports" })).toBeInTheDocument();
    expect(screen.getByText(/Vulnerability assessment reports only/i)).toBeInTheDocument();
    expect(screen.getByText(/does not prove a patch was deployed or that an endpoint is compliant/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Deployments" })).toHaveAttribute("href", "/deployments");
    expect(screen.getByRole("link", { name: "Verification receipts" })).toHaveAttribute("href", "/remediation?tab=verification");
    expect(screen.getByRole("link", { name: "assessment history" })).toHaveAttribute("href", "/scans");
    expect(screen.getByRole("button", { name: "Assessment history" })).toBeEnabled();
    expect(screen.getByRole("button", { name: /Deployments & receipts/ })).toBeEnabled();
    await waitFor(() => expect(screen.getByText("SCAN-1")).toBeInTheDocument());
  });
});
