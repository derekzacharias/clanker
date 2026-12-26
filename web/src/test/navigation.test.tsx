import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi, afterEach } from "vitest";
import { AppShell } from "../components/AppShell";

function mockSession() {
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.startsWith("/api/auth/session")) {
      return new Response(JSON.stringify({
        authenticated: true, required: true, principal: "token", username: "api-token", role: "admin",
        permissions: { read: true, write: true, admin: true }, methods: { password: false, token: true },
      }), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    return new Response(JSON.stringify({}), { status: 200, headers: { "Content-Type": "application/json" } });
  }));
}

afterEach(() => {
  window.history.replaceState({}, "", "/");
});

describe("patch-first navigation", () => {
  it("shows six primary destinations plus Administration and no AI/ticket topbar action", async () => {
    mockSession();
    window.history.replaceState({}, "", "/");
    render(<AppShell><p>content</p></AppShell>);
    const workflow = screen.getByRole("navigation", { name: "Workflow" });
    const labels = within(workflow).getAllByRole("link").map((a) => a.textContent?.trim());
    expect(labels).toEqual(["Dashboard", "Endpoints", "Updates", "Deployments", "Policies", "Reports"]);
    const admin = screen.getByRole("navigation", { name: "Administration" });
    expect(within(admin).getByRole("link", { name: "Administration" })).toHaveAttribute("href", "/settings");
    expect(screen.getByRole("link", { name: "Dashboard" })).toHaveAttribute("aria-current", "page");
    // Optional Ask Guard is no longer a primary topbar action.
    expect(screen.queryByRole("button", { name: /Ask Guard/i })).not.toBeInTheDocument();
  });

  it("keeps legacy routes active under the relevant primary destination", () => {
    const cases: [string, string][] = [
      ["/assets", "Endpoints"],
      ["/assets/openclaw", "Endpoints"],
      ["/fleet", "Endpoints"],
      ["/endpoints/AGT-1", "Endpoints"],
      ["/deployments/CAMP-1", "Deployments"],
      ["/deployments/review", "Deployments"],
      ["/policies", "Policies"],
      ["/reports", "Reports"],
      ["/reports/SCAN-1", "Reports"],
      ["/scans", "Reports"],
      ["/scans/new", "Reports"],
      ["/settings", "Administration"],
    ];
    for (const [path, label] of cases) {
      mockSession();
      window.history.replaceState({}, "", path);
      const { unmount } = render(<AppShell><p>content</p></AppShell>);
      const link = screen.getByRole("link", { name: label });
      expect(link.getAttribute("aria-current"), `${path} should activate ${label}`).toBe("page");
      unmount();
    }
  });
});
