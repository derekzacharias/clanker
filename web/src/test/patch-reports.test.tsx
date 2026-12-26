import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { PatchReportsPanel } from "../components/PatchReportsPanel";
import { ToastProvider } from "../components/ui/Toast";
import { mockApi } from "./helpers";

const groups = { items: [{ id: "GRP-1", name: "Servers", mode: "static", member_count: 1 }], total: 1 };
const data = (group: boolean) => ({
  generated_at: "2026-12-26T12:00:00Z", scope: { type: group ? "group" : "all", group_id: group ? "GRP-1" : undefined, label: group ? "Servers" : "All endpoints" },
  policy: { description: "Default verified evidence only." },
  compliance: { percent: null, denominator: 0, compliant_endpoints: 0, non_compliant_endpoints: 0, total_endpoints: group ? 1 : 60, required_update_pairs: 0, coverage: { not_assessed: 1, stale_or_partial: 0, unreachable_or_unsupported: 0, unknown_evidence: 0, excluded_endpoints: 0 } },
  urgent_details: [], needs_attention: { items: Array.from({ length: group ? 1 : 60 }, (_, i) => ({ endpoint_id: `ep-${i}`, host: `${group ? "server" : "host"}-${i}`, reasons: ["pending_reboot"] })) },
});

describe("Patch reports", () => {
  it("keeps unknown compliance distinct, paginates, and updates group scope", async () => {
    mockApi([["/api/groups", groups], ["/api/patch/dashboard", (url: string) => data(url.includes("group=GRP-1"))]]);
    render(<ToastProvider><PatchReportsPanel /></ToastProvider>);
    expect(await screen.findByText("Unknown", { exact: true })).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Report"), { target: { value: "attention" } });
    expect(await screen.findByText("Rows 1–50 of 60")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(screen.getByText("Rows 51–60 of 60")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "host-59" })).toHaveAttribute("href", "/endpoints/ep-59");
    fireEvent.change(await screen.findByLabelText("Endpoint group"), { target: { value: "GRP-1" } });
    await waitFor(() => expect(screen.getByRole("link", { name: "server-0" })).toBeInTheDocument());
    expect(screen.queryByText("host-59")).not.toBeInTheDocument();
    expect(screen.getByText(/Scope: Servers/)).toBeInTheDocument();
  });
});
