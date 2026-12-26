import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import Policies from "../pages/Policies";
import { mockApi } from "./helpers";
import { ToastProvider } from "../components/ui/Toast";

describe("Policies: one-off patch deployment defaults", () => {
  it("loads scheduling defaults and saves updated policy values", async () => {
    let saved: Record<string, unknown> | null = null;
    mockApi([
      ["/api/access/me", { authenticated: true, username: "dana", role: "admin", permissions: { read: true, write: true, admin: true }, accounts: 1 }],
      ["/api/groups", { items: [], total: 0, generated_at: "2026-12-25T10:00:00Z" }],
      ["/api/policies", { items: [], total: 0, templates: [], verified_platforms: [], auto_approval_verification_note: "", notice: "", generated_at: "2026-12-25T10:00:00Z" }],
      ["/api/patch/policy", (_url: string, init?: RequestInit) => {
        const fallback = { window_start_utc: "", window_minutes: 60, max_concurrency: 1, canary_count: 1, reboot_policy: "manual" };
        if (init?.method === "PUT" && typeof init.body === "string") {
          saved = JSON.parse(init.body) as Record<string, unknown>;
          return { policy: saved };
        }
        return { policy: fallback };
      }],
    ]);
    render(<ToastProvider><Policies /></ToastProvider>);

    expect(await screen.findByRole("heading", { name: "One-off patch deployment defaults" })).toBeInTheDocument();
    const windowMinutes = await screen.findByLabelText(/Maintenance window length/);
    await waitFor(() => expect(windowMinutes).toHaveValue(60));
    await userEvent.clear(windowMinutes);
    await userEvent.type(windowMinutes, "90");
    const concurrency = screen.getByLabelText(/Max concurrent deployments/);
    await userEvent.clear(concurrency);
    await userEvent.type(concurrency, "2");
    const canary = screen.getByLabelText(/Canary batch size/);
    await userEvent.clear(canary);
    await userEvent.type(canary, "3");
    await userEvent.selectOptions(screen.getByLabelText(/Default reboot policy/), "defer");
    await userEvent.click(screen.getByRole("button", { name: /Save defaults/ }));

    await waitFor(() => {
      expect(saved).toMatchObject({ window_minutes: 90, max_concurrency: 2, canary_count: 3, reboot_policy: "defer" });
    });
    expect(await screen.findByRole("status")).toHaveTextContent("Saved");
    expect(screen.getByText(/every deployment still requires an explicit administrator approval/i)).toBeInTheDocument();
  });
});
