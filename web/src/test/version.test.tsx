import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import Login from "../pages/Login";

/**
 * The unauthenticated sign-in page must not disclose deployment facts:
 * attackers can read this page before authenticating, so it must not fetch or
 * render the server version or say where vulnerability data is stored.
 */
describe("sign-in page disclosure", () => {
  it("does not request or display the server version", async () => {
    const urls: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        urls.push(url);
        if (url === "/api/health") {
          return new Response(JSON.stringify({ status: "ok", version: "9.9.9-test", uptime: "1s" }), { status: 200 });
        }
        if (url === "/api/auth/session") {
          return new Response(
            JSON.stringify({ authenticated: false, required: true, methods: { password: true, token: false } }),
            { status: 200 },
          );
        }
        return new Response("{}", { status: 200 });
      }),
    );
    window.history.replaceState({}, "", "/login");
    render(<Login />);
    await screen.findByLabelText("Username");
    expect(urls).not.toContain("/api/health");
    expect(screen.queryByText(/v9\.9\.9-test/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Clanker Guard · v/i)).not.toBeInTheDocument();
  });

  it("does not disclose that vulnerability data is stored on this machine", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        if (String(input) === "/api/auth/session") {
          return new Response(
            JSON.stringify({ authenticated: false, required: true, methods: { password: true, token: false } }),
            { status: 200 },
          );
        }
        return new Response("{}", { status: 200 });
      }),
    );
    window.history.replaceState({}, "", "/login");
    render(<Login />);
    await waitFor(() => expect(screen.getByLabelText("Username")).toBeInTheDocument());
    expect(screen.queryByText(/keeps vulnerability data/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/on this machine only/i)).not.toBeInTheDocument();
  });
});
