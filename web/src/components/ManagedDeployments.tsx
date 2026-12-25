import { CheckCircle2, Loader2, Power, RotateCcw, ShieldAlert, Timer, Wrench, XCircle } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import {
  api,
  friendlyError,
  type FixPlanRow,
  type PatchCampaign,
  type PatchOperation,
  type PatchPolicy,
  type PatchStatus,
} from "../lib/api";
import { useAsync } from "../lib/useApi";
import { formatDate } from "../lib/format";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";
import { Card, CardBody, CardHeader } from "./ui/Card";
import { Modal } from "./ui/Dialog";
import { Banner, EmptyState, ErrorState, LoadingBlock } from "./ui/Feedback";
import { Field, Input, Select } from "./ui/Field";

type Push = (message: string, tone?: "success" | "error") => void;

function localInput(offsetMinutes: number): string {
  const d = new Date(Date.now() + offsetMinutes * 60_000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
function iso(value: string): string {
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? "" : d.toISOString();
}

function localDateTime(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

const DEFAULT_POLICY: PatchPolicy = {
  window_start_utc: "",
  window_minutes: 60,
  max_concurrency: 1,
  canary_count: 1,
  reboot_policy: "manual",
};

/** Compute maintenance-window form inputs from the saved patch policy. */
function windowInputsFromPolicy(policy?: PatchPolicy): { start: string; end: string } {
  const p = policy ?? DEFAULT_POLICY;
  const now = new Date();
  let start = new Date(now.getTime() + 5 * 60_000);
  const preferred = (p.window_start_utc ?? "").trim();
  const match = /^(\d{2}):(\d{2})$/.exec(preferred);
  if (match) {
    const h = Number(match[1]);
    const m = Number(match[2]);
    if (h >= 0 && h <= 23 && m >= 0 && m <= 59) {
      const candidate = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), h, m));
      if (candidate.getTime() <= now.getTime() + 60_000) candidate.setUTCDate(candidate.getUTCDate() + 1);
      start = candidate;
    }
  }
  const end = new Date(start.getTime() + Math.max(5, p.window_minutes || 60) * 60_000);
  return { start: localDateTime(start), end: localDateTime(end) };
}

function skippedSummary(skipped?: Record<string, number>): string {
  if (!skipped) return "";
  const parts = Object.entries(skipped).filter(([, n]) => n > 0).map(([code, n]) => `${code.replaceAll("_", " ")} (${n})`);
  return parts.length ? ` Skipped ${parts.join(", ")}.` : "";
}

function stateTone(state: string): string {
  switch (state) {
    case "verified":
      return "border-low/30 bg-low-soft text-low";
    case "failed":
    case "missed_window":
    case "still_present":
      return "border-critical/30 bg-critical-soft text-critical";
    case "partially_verified":
    case "inconclusive":
    case "awaiting_approval":
    case "reboot_required":
    case "needs_reconciliation":
      return "border-high/30 bg-high-soft text-high";
    case "approved":
    case "queued":
    case "running":
    case "applied":
    case "verification_pending":
      return "border-accent/40 bg-accent-soft text-accent";
    default:
      return "border-border bg-surface-2 text-muted";
  }
}

function stateLabel(state: string): string {
  return state.replaceAll("_", " ");
}

function rollbackEligibility(op: PatchOperation): { eligible: boolean; reason?: string } {
  if (!["apt", "dnf", "windows_update", "wusa"].includes(op.manager)) {
    return { eligible: false, reason: "Automated rollback is not supported for this platform; use the documented recovery path." };
  }
  if (op.kind === "rollback" || op.original_operation_id) {
    return { eligible: false, reason: "Rollback unavailable: this operation is already a rollback." };
  }
  const result = op.result;
  if (!result) {
    return { eligible: false, reason: "Rollback unavailable: no observed patch result is recorded." };
  }
  if (result.already_applied) {
    return { eligible: false, reason: "Rollback unavailable: the patch reported no change (already applied)." };
  }
  if (result.status !== "done" || !result.healthy) {
    return { eligible: false, reason: "Rollback unavailable: patch outcome is uncertain or unhealthy; reconciliation is required." };
  }
  const windows = op.manager === "windows_update" || op.manager === "wusa";
  const before = (windows ? result.before_build : result.before_version)?.trim();
  const after = (windows ? result.after_build : result.after_version)?.trim();
  if (!before || !after) {
    return { eligible: false, reason: "Rollback unavailable: observed before/after state was not recorded." };
  }
  if (before.toLowerCase() === after.toLowerCase()) {
    return { eligible: false, reason: "Rollback unavailable: no observed change; refusing a no-op reversal." };
  }
  return { eligible: true };
}

function RetryHistory({ operationId }: { operationId: string }) {
  const attempts = useAsync(() => api.patchOperationAttempts(operationId), [operationId]);
  if (!attempts.data || attempts.data.total < 2) return null;
  return (
    <p className="mt-1 text-xs text-subtle">
      Attempt history:{" "}
      {attempts.data.items
        .map((a) => `#${a.attempt_no} ${stateLabel(a.state)}${a.note ? ` — ${a.note}` : ""}`)
        .join(" · ")}
    </p>
  );
}

/** Modal used from Fix Plan to request and (for an admin) approve a managed operation. */
export function ManagedRequestModal({
  open,
  onOpenChange,
  row,
  isAdmin,
  policy,
  onDone,
  push,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  row: FixPlanRow | null;
  isAdmin: boolean;
  policy?: PatchPolicy;
  onDone: () => void;
  push: Push;
}) {
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [rebootPolicy, setRebootPolicy] = useState("manual");
  const [approveNow, setApproveNow] = useState(isAdmin);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    const window = windowInputsFromPolicy(policy);
    setStart(window.start);
    setEnd(window.end);
    setRebootPolicy(policy?.reboot_policy || "manual");
    setApproveNow(isAdmin);
  }, [open, isAdmin, policy]);

  async function submit() {
    if (!row) return;
    if (!start || !end) {
      push("Choose a maintenance window before continuing.", "error");
      return;
    }
    setBusy(true);
    try {
      const res = await api.requestManagedOperation(row.action_id);
      if (approveNow && isAdmin) {
        await api.approvePatchOperation(res.operation.id, {
          window_start: iso(start),
          window_end: iso(end),
          reboot_policy: rebootPolicy,
        });
        push(`Patch with agent approved for ${row.asset}. The agent applies it inside the maintenance window and verification runs automatically.`);
      } else {
        push(`Patch request recorded for ${row.asset}. An administrator must approve a maintenance window before the agent runs it.`);
      }
      onOpenChange(false);
      onDone();
    } catch (err) {
      push(friendlyError(err, "Could not request the managed update"), "error");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title={row ? `Patch with agent: ${row.title}` : "Patch with agent"}
      description="The endpoint agent applies only the validated package or Windows KB update, then a verification scan runs automatically. The endpoint must explicitly opt in, and approval requires an administrator and a maintenance window."
    >
      <div className="space-y-3">
        {row ? (
          <div className="rounded-md border border-border bg-surface-2 p-2.5 text-xs">
            <p><span className="text-muted">Exact update:</span> <span className="mono">{row.kb || row.target_version}</span></p>
            <p className="mt-1"><span className="text-muted">Endpoint agent:</span> <span className="mono">{row.agent_id}</span> ({row.agent_online ? "online" : "offline"})</p>
            {row.restart.required ? (
              <p className="mt-1 inline-flex items-center gap-1 text-critical"><Power className="h-3 w-3" aria-hidden="true" /> A restart is required after installation.</p>
            ) : null}
          </div>
        ) : null}
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Maintenance window starts" htmlFor="managed-window-start">
            <Input id="managed-window-start" type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} />
          </Field>
          <Field label="Maintenance window ends" htmlFor="managed-window-end">
            <Input id="managed-window-end" type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} />
          </Field>
        </div>
        <Field label="Reboot policy" htmlFor="managed-reboot-policy" hint="Manual and defer never reboot automatically; automatic allows a fixed restart after a successful install reports it is required.">
          <Select id="managed-reboot-policy" value={rebootPolicy} onChange={(e) => setRebootPolicy(e.target.value)}>
            <option value="manual">Manual — administrator restarts when ready</option>
            <option value="defer">Defer — never restart automatically</option>
            <option value="automatic">Automatic — allow a controlled restart when required</option>
          </Select>
        </Field>
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-0.5 h-4 w-4"
            checked={approveNow}
            disabled={!isAdmin}
            onChange={(e) => setApproveNow(e.target.checked)}
          />
          <span>
            Approve and patch with agent now (administrator)
            {!isAdmin ? <span className="block text-xs text-subtle">Your request will wait for an administrator to approve a maintenance window.</span> : null}
          </span>
        </label>
        <div className="flex flex-wrap gap-2">
          <Button variant="primary" onClick={submit} disabled={busy || !row}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Wrench className="h-4 w-4" aria-hidden="true" />}
            {approveNow && isAdmin ? "Patch with agent" : "Request patch approval"}
          </Button>
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
        </div>
      </div>
    </Modal>
  );
}

/** Bulk campaign creation directly from the Fix Plan selection or current scope. */
export function PatchCampaignModal({
  open,
  onOpenChange,
  mode,
  actionIds,
  scope,
  policy,
  onDone,
  push,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  mode: "selected" | "all";
  actionIds: string[];
  scope?: { asset?: string; severity?: string; q?: string };
  policy?: PatchPolicy;
  onDone: () => void;
  push: Push;
}) {
  const [name, setName] = useState("Automated patch campaign");
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [concurrency, setConcurrency] = useState(1);
  const [canary, setCanary] = useState(1);
  const [rebootPolicy, setRebootPolicy] = useState("manual");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    const window = windowInputsFromPolicy(policy);
    setStart(window.start);
    setEnd(window.end);
    setConcurrency(policy?.max_concurrency ?? 1);
    setCanary(policy?.canary_count ?? 1);
    setRebootPolicy(policy?.reboot_policy ?? "manual");
    setName(mode === "selected" ? "Patch selected fixes" : "Automated patch campaign");
  }, [open, mode, policy]);

  async function submit() {
    if (!name.trim()) {
      push("Name the patch campaign.", "error");
      return;
    }
    if (!start || !end) {
      push("Choose a maintenance window for the campaign.", "error");
      return;
    }
    if (mode === "selected" && actionIds.length === 0) {
      push("Select at least one ready action.", "error");
      return;
    }
    setBusy(true);
    try {
      const effectiveCanary = mode === "selected" ? Math.min(canary, actionIds.length) : canary;
      const res = await api.createPatchCampaignFromActions({
        ...(mode === "selected"
          ? { action_ids: actionIds }
          : { scope: { ...scope, readiness: "ready" } }),
        name: name.trim(),
        window_start: iso(start),
        window_end: iso(end),
        max_concurrency: concurrency,
        canary_count: effectiveCanary,
        reboot_policy: rebootPolicy,
        stop_on_failure: true,
      });
      push(
        `Campaign "${res.campaign.name}" approved for ${res.created} action${res.created === 1 ? "" : "s"} across ${res.campaign.canary_endpoints?.length ? `${res.campaign.canary_endpoints.length} canary endpoint(s)` : `${res.campaign.total_endpoints ?? res.created} endpoint(s)`}. Agents apply updates inside the maintenance window and verification runs automatically.${res.canary_shortfall ? ` ${res.canary_shortfall}.` : ""}${skippedSummary(res.skipped)}`,
      );
      onOpenChange(false);
      onDone();
    } catch (err) {
      push(friendlyError(err, "Could not create the patch campaign"), "error");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onOpenChange={onOpenChange}
      title={mode === "selected" ? `Patch ${actionIds.length} selected action${actionIds.length === 1 ? "" : "s"} with agent` : "Automate all ready fixes with agent"}
      description="One administrator approval schedules this campaign. A canary batch must verify before later batches start; a failed health check or verification stops the campaign. Endpoints apply only validated package or Windows KB updates, then the server queues verification scans."
    >
      <div className="space-y-3">
        <Field label="Campaign name" htmlFor="fix-campaign-name">
          <Input id="fix-campaign-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Monthly security patches" />
        </Field>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Maintenance window starts" htmlFor="fix-campaign-start">
            <Input id="fix-campaign-start" type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} />
          </Field>
          <Field label="Maintenance window ends" htmlFor="fix-campaign-end">
            <Input id="fix-campaign-end" type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} />
          </Field>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Max concurrency" htmlFor="fix-campaign-concurrency" hint="Maximum agent patch tasks running at once inside this campaign.">
            <Input
              id="fix-campaign-concurrency"
              type="number"
              min={1}
              max={100}
              value={concurrency}
              onChange={(e) => setConcurrency(Math.max(1, Math.min(100, Number(e.target.value) || 1)))}
            />
          </Field>
          <Field label="Canary endpoints" htmlFor="fix-campaign-canary" hint="Distinct eligible endpoints patched first; all actions on a selected endpoint stay in its canary batch. Later batches start only after every canary action passes health and verification.">
            <Input
              id="fix-campaign-canary"
              type="number"
              min={0}
              max={mode === "selected" ? Math.max(0, actionIds.length) : 100}
              value={canary}
              onChange={(e) => setCanary(Math.max(0, Number(e.target.value) || 0))}
            />
          </Field>
        </div>
        <Field
          label="Reboot policy"
          htmlFor="fix-campaign-reboot"
          hint="Manual and defer never reboot automatically. Automatic allows a fixed controlled restart only after a successful install reports that a restart is required."
        >
          <Select id="fix-campaign-reboot" value={rebootPolicy} onChange={(e) => setRebootPolicy(e.target.value)}>
            <option value="manual">Manual — administrator restarts when ready</option>
            <option value="defer">Defer — never restart automatically</option>
            <option value="automatic">Automatic — allow a controlled restart when required</option>
          </Select>
        </Field>
        <div className="rounded-md border border-border bg-surface-2 p-2.5 text-xs text-muted">
          <p>
            {mode === "selected"
              ? `${actionIds.length} selected action${actionIds.length === 1 ? "" : "s"} will be validated and included.`
              : "All ready actions matching the current Fix Plan filters will be validated; actions whose endpoint has not opted in or whose platform is unsupported are skipped and reported."}
          </p>
          <p className="mt-1">Stop on failure is always on: any failed health check or still-present/inconclusive verification stops later batches.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button variant="primary" onClick={submit} disabled={busy || !name.trim()}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <ShieldAlert className="h-4 w-4" aria-hidden="true" />}
            Approve and schedule campaign
          </Button>
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
        </div>
      </div>
    </Modal>
  );
}

/** Compact status strip on Fix Plan showing automated deployments and their verification state. */
export function PatchAutomationPanel({
  managed,
  refreshKey,
  onOpenVerification,
}: {
  managed?: PatchStatus;
  refreshKey: number;
  onOpenVerification: () => void;
}) {
  const ops = useAsync(() => api.patchOperations(), [refreshKey]);
  const campaigns = useAsync(() => api.patchCampaigns(), [refreshKey]);
  const operations = ops.data?.items ?? [];
  const campaignList = campaigns.data?.items ?? [];
  const visible = Boolean(managed?.enabled) || operations.length > 0 || campaignList.length > 0;
  if (!visible) return null;
  const activeOps = operations.filter((o) => !["verified", "still_present", "rolled_back", "canceled", "missed_window", "failed"].includes(o.state));
  const recentCampaigns = campaignList.slice(0, 3);
  const policyText = managed?.enabled
    ? `Default window ${managed.policy?.window_minutes ?? 60} min · concurrency ${managed.policy?.max_concurrency ?? 1} · canary ${managed.policy?.canary_count ?? 1} · reboot ${managed.policy?.reboot_policy ?? "manual"}`
    : managed?.reason;
  return (
    <Card>
      <CardHeader
        title="Automated patch deployments"
        description="Approved campaigns are executed by opted-in endpoint agents; the server then queues a read-only verification assessment and records a receipt."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {managed?.enabled ? (
              <Badge className="border-border bg-surface-2 text-muted">
                {managed.participating_endpoints} endpoint{managed.participating_endpoints === 1 ? "" : "s"} eligible for managed patching
              </Badge>
            ) : null}
            <Button size="sm" variant="secondary" onClick={onOpenVerification}>
              Open verification
            </Button>
          </div>
        }
      />
      <CardBody className="space-y-3">
        {policyText ? <p className="text-xs text-subtle">{policyText}</p> : null}
        {managed?.blocked_endpoints && Object.keys(managed.blocked_endpoints).length > 0 ? (
          <p className="text-xs text-subtle">
            Blocked endpoints:{" "}
            {Object.entries(managed.blocked_endpoints).map(([reason, count]) => `${reason.replaceAll("_", " ")} (${count})`).join(" · ")}
          </p>
        ) : null}
        {managed?.enabled && managed.participating_endpoints === 0 && (managed.opted_in_endpoints ?? 0) === 0 ? (
          <Banner tone="info" title="No endpoint has opted in yet">
            Run <span className="mono">clanker-guard-agent managed-patching enable</span> on an endpoint and restart its agent service.
          </Banner>
        ) : null}
        {recentCampaigns.length > 0 ? (
          <div className="space-y-1.5">
            {recentCampaigns.map((c) => (
              <div key={c.id} className="flex flex-wrap items-center gap-2 rounded-md border border-border bg-surface-2 px-2.5 py-2 text-xs">
                <span className="font-medium text-fg">{c.name}</span>
                <Badge className={stateTone(c.state)}>{stateLabel(c.state)}</Badge>
                <span className="text-muted">{c.items?.length ?? 0} action(s)</span>
                {c.items && c.items.length > 0 ? <span className="text-subtle">batch {Math.max(...c.items.map((i) => i.batch))} planned</span> : null}
                <span className="ml-auto text-subtle">{formatDate(c.window_start)} → {formatDate(c.window_end)}</span>
              </div>
            ))}
          </div>
        ) : null}
        {activeOps.length > 0 ? (
          <div className="space-y-1.5">
            {activeOps.slice(0, 5).map((op) => (
              <div key={op.id} className="flex flex-wrap items-center gap-2 rounded-md border border-border px-2.5 py-2 text-xs">
                <span className="font-medium text-fg">{op.action_label || op.kind}</span>
                <span className="mono text-muted">{op.asset}</span>
                <Badge className={stateTone(op.state)}>{stateLabel(op.state)}</Badge>
                {op.reboot_policy ? <span className="text-subtle">reboot {op.reboot_policy}</span> : null}
                {op.note ? <span className="text-muted">{op.note}</span> : null}
              </div>
            ))}
            {activeOps.length > 5 ? <p className="text-xs text-subtle">+{activeOps.length - 5} more active operation(s) in Verification</p> : null}
          </div>
        ) : null}
        {recentCampaigns.length === 0 && activeOps.length === 0 ? (
          <p className="text-xs text-muted">
            No automated deployments yet. Select ready actions and choose Patch with agent, or approve a campaign for all ready fixes matching the current filters.
          </p>
        ) : null}
      </CardBody>
    </Card>
  );
}

type OperationModal = { kind: "approve" | "retry"; op: PatchOperation };

/** Managed deployment operations and campaigns inside the Verification tab. */
export function ManagedDeployments({
  managed,
  isAdmin,
  refreshKey,
  onChanged,
  push,
}: {
  managed?: PatchStatus;
  isAdmin: boolean;
  refreshKey: number;
  onChanged: () => void;
  push: Push;
}) {
  const initialParams = useMemo(() => new URLSearchParams(window.location.search), []);
  const [opStatus, setOpStatus] = useState(initialParams.get("patch_status") ?? "");
  const [opQuery, setOpQuery] = useState(initialParams.get("patch_q") ?? "");
  const [opAsset, setOpAsset] = useState(initialParams.get("patch_asset") ?? "");
  const [opCampaign, setOpCampaign] = useState(initialParams.get("patch_campaign") ?? "");
  const [opCursor, setOpCursor] = useState(initialParams.get("patch_cursor") ?? "");
  const [cursorStack, setCursorStack] = useState<string[]>([]);
  const [selected, setSelected] = useState<string[]>(() => (initialParams.get("patch_selected") ?? "").split(",").filter(Boolean));
  const [campaignState, setCampaignState] = useState(initialParams.get("campaign_state") ?? "");
  const [campaignQuery, setCampaignQuery] = useState(initialParams.get("campaign_q") ?? "");
  const [campaignCursor, setCampaignCursor] = useState(initialParams.get("campaign_cursor") ?? "");
  const [campaignCursorStack, setCampaignCursorStack] = useState<string[]>([]);
  const ops = useAsync(
    () => api.patchOperations({
      status: opStatus || undefined, q: opQuery.trim() || undefined,
      asset: opAsset.trim() || undefined, campaign_id: opCampaign || undefined,
      cursor: opCursor || undefined,
    }),
    [refreshKey, opStatus, opQuery, opAsset, opCampaign, opCursor],
  );
  const campaigns = useAsync(
    () => api.patchCampaigns({
      state: campaignState || undefined, q: campaignQuery.trim() || undefined,
      cursor: campaignCursor || undefined, limit: 50,
    }),
    [refreshKey, campaignState, campaignQuery, campaignCursor],
  );
  const [opModal, setOpModal] = useState<OperationModal | null>(null);
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [rebootPolicy, setRebootPolicy] = useState("manual");
  const [busy, setBusy] = useState<string | null>(null);
  const [rollbackOp, setRollbackOp] = useState<PatchOperation | null>(null);
  const [campaignOpen, setCampaignOpen] = useState(false);

  useEffect(() => {
    const p = new URLSearchParams(window.location.search);
    const set = (key: string, value: string) => { if (value) p.set(key, value); else p.delete(key); };
    set("patch_status", opStatus);
    set("patch_q", opQuery.trim());
    set("patch_asset", opAsset.trim());
    set("patch_campaign", opCampaign);
    set("patch_cursor", opCursor);
    set("patch_selected", selected.join(","));
    set("campaign_state", campaignState);
    set("campaign_q", campaignQuery.trim());
    set("campaign_cursor", campaignCursor);
    const qs = p.toString();
    window.history.replaceState({}, "", window.location.pathname + (qs ? `?${qs}` : "") + window.location.hash);
  }, [opStatus, opQuery, opAsset, opCampaign, opCursor, selected, campaignState, campaignQuery, campaignCursor]);

  function resetPage() {
    setOpCursor("");
    setCursorStack([]);
  }

  function resetCampaignPage() {
    setCampaignCursor("");
    setCampaignCursorStack([]);
  }

  async function exportOperations() {
    try {
      await api.exportPatchOperations({
        status: opStatus || undefined, q: opQuery.trim() || undefined,
        asset: opAsset.trim() || undefined, campaign_id: opCampaign || undefined, format: "csv",
      });
      push("Exported the complete filtered operation set.");
    } catch (err) {
      push(friendlyError(err, "Could not export managed operations"), "error");
    }
  }
  const [campaignName, setCampaignName] = useState("");
  const [campaignConcurrency, setCampaignConcurrency] = useState(1);
  const [campaignCanary, setCampaignCanary] = useState(1);
  const [campaignPolicy, setCampaignPolicy] = useState("manual");

  const operations = ops.data?.items ?? [];
  const campaignList = campaigns.data?.items ?? [];
  const awaiting = useMemo(() => operations.filter((o) => o.state === "awaiting_approval"), [operations]);
  const visible = managed?.enabled || operations.length > 0 || campaignList.length > 0;
  if (!visible && !ops.data && !campaigns.data) return null;

  function openOpModal(kind: "approve" | "retry", op: PatchOperation) {
    setOpModal({ kind, op });
    setStart(localInput(0));
    setEnd(localInput(60));
    setRebootPolicy(op.reboot_policy || "manual");
  }

  async function submitOpModal() {
    if (!opModal) return;
    if (!start || !end) {
      push("Choose a maintenance window.", "error");
      return;
    }
    setBusy(`modal:${opModal.op.id}`);
    try {
      if (opModal.kind === "approve") {
        await api.approvePatchOperation(opModal.op.id, {
          window_start: iso(start), window_end: iso(end), reboot_policy: rebootPolicy,
        });
        push(`Operation approved for ${opModal.op.asset}.`);
      } else {
        await api.retryPatchOperation(opModal.op.id, {
          window_start: iso(start), window_end: iso(end), reboot_policy: rebootPolicy,
        });
        push(`Retry scheduled for ${opModal.op.asset}.`);
      }
      setOpModal(null);
      onChanged();
    } catch (err) {
      push(friendlyError(err, "Could not update this managed operation"), "error");
    } finally {
      setBusy(null);
    }
  }

  async function cancelOp(op: PatchOperation) {
    setBusy(`cancel:${op.id}`);
    try {
      await api.cancelPatchOperation(op.id);
      push(`Operation for ${op.asset} cancelled.`);
      onChanged();
    } catch (err) {
      push(friendlyError(err, "Could not cancel this operation"), "error");
    } finally {
      setBusy(null);
    }
  }

  async function rollback() {
    if (!rollbackOp) return;
    setBusy(`rollback:${rollbackOp.id}`);
    try {
      await api.rollbackPatchOperation(rollbackOp.id);
      push(`Rollback requested for ${rollbackOp.asset}.`);
      setRollbackOp(null);
      onChanged();
    } catch (err) {
      push(friendlyError(err, "Could not request a rollback"), "error");
    } finally {
      setBusy(null);
    }
  }

  async function createCampaign() {
    if (!campaignName.trim() || selected.length === 0) {
      push("Name the campaign and select at least one requested operation.", "error");
      return;
    }
    if (!start || !end) {
      push("Choose a maintenance window.", "error");
      return;
    }
    setBusy("campaign");
    try {
      await api.createPatchCampaign({
        name: campaignName.trim(), operation_ids: selected,
        window_start: iso(start), window_end: iso(end),
        max_concurrency: campaignConcurrency, canary_count: campaignCanary,
        reboot_policy: campaignPolicy, stop_on_failure: true,
      });
      push(`Deployment campaign ${campaignName.trim()} created.`);
      setCampaignOpen(false);
      setSelected([]);
      setCampaignName("");
      onChanged();
    } catch (err) {
      push(friendlyError(err, "Could not create the deployment campaign"), "error");
    } finally {
      setBusy(null);
    }
  }

  function toggle(id: string) {
    setSelected((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  }

  return (
    <Card>
      <CardHeader
        title="Managed deployments"
        description={
          managed?.enabled
            ? "Authorized endpoint execution: administrator approval, explicit endpoint opt-in, maintenance windows, bounded concurrency and automatic post-install verification."
            : "Managed execution is disabled on this server; historical managed operations remain visible for audit."
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <Badge className="border-border bg-surface-2 text-muted">{ops.data?.total ?? operations.length} operation(s)</Badge>
            {managed?.enabled && awaiting.length > 0 && isAdmin ? (
              <Button size="sm" variant="secondary" onClick={() => {
                setStart(localInput(0));
                setEnd(localInput(60));
                setCampaignCanary(1);
                setCampaignConcurrency(1);
                setCampaignPolicy("manual");
                setCampaignOpen(true);
              }}>
                Create campaign ({awaiting.length})
              </Button>
            ) : null}
          </div>
        }
      />
      <CardBody className="space-y-4">
        {managed?.enabled && !managed.reason.includes("disabled") && managed.participating_endpoints === 0 ? (
          <Banner tone="info" title="No endpoint has opted in yet">
            Run <span className="mono">clanker-guard-agent managed-patching enable</span> on an endpoint and restart its watcher/service.
            Requests wait until an opted-in endpoint is enrolled.
          </Banner>
        ) : null}
        {managed && !managed.enabled ? <Banner tone="info" title="Managed execution disabled">{managed.reason}</Banner> : null}
        {ops.data ? (
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-muted" data-testid="patch-active-count">
                Active {ops.data.active ?? "unknown"} · {ops.data.endpoints ?? "unknown"} endpoint(s) · {ops.data.total} total
              </span>
              <Button size="sm" variant={opStatus === "" ? "primary" : "ghost"} onClick={() => { setOpStatus(""); resetPage(); }}>
                All ({ops.data.total})
              </Button>
              <Button size="sm" variant={opStatus === "active" ? "primary" : "secondary"} onClick={() => { setOpStatus("active"); resetPage(); }}>
                Active ({ops.data.active ?? 0})
              </Button>
              {Object.entries(ops.data.state_counts ?? {}).sort(([a], [b]) => a.localeCompare(b)).map(([state, count]) => (
                <Button key={state} size="sm" variant={opStatus === state ? "primary" : "secondary"} onClick={() => { setOpStatus(state); resetPage(); }}>
                  {stateLabel(state)} ({count})
                </Button>
              ))}
            </div>
            <div className="flex flex-wrap items-end gap-2">
              <Input aria-label="Search managed operations" placeholder="Search asset, target, action, ID…" value={opQuery} onChange={(e) => { setOpQuery(e.target.value); resetPage(); }} className="w-64" />
              <Input aria-label="Filter managed operations by endpoint" placeholder="Endpoint or asset" value={opAsset} onChange={(e) => { setOpAsset(e.target.value); resetPage(); }} className="w-48" />
              <Select aria-label="Filter managed operations by campaign" value={opCampaign} onChange={(e) => { setOpCampaign(e.target.value); resetPage(); }}>
                <option value="">All campaigns</option>
                {campaignList.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
              </Select>
              <Button size="sm" variant="secondary" onClick={exportOperations}>Export CSV</Button>
            </div>
          </div>
        ) : null}
        {ops.loading && !ops.data ? <LoadingBlock label="Loading managed operations" /> : null}
        {ops.error ? <ErrorState message={ops.error.message} onRetry={ops.reload} /> : null}
        {ops.data && operations.length === 0 ? (
          <EmptyState
            title="No managed operations"
            description={
              managed?.enabled
                ? "Request a managed update from a ready Fix Plan action, or create a deployment campaign from requested operations."
                : "When managed execution is enabled and approved, its operations and verification state appear here."
            }
          />
        ) : null}
        {operations.length > 0 ? (
          <div className="space-y-2">
            {operations.map((op) => (
              <div key={op.id} className="rounded-md border border-border p-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      {managed?.enabled && isAdmin && op.state === "awaiting_approval" ? (
                        <input
                          type="checkbox"
                          aria-label={`Select operation ${op.id}`}
                          checked={selected.includes(op.id)}
                          onChange={() => toggle(op.id)}
                          className="h-4 w-4"
                        />
                      ) : null}
                      <h3 className="text-sm font-semibold">{op.action_label || op.kind}</h3>
                      <Badge className={stateTone(op.state)}>{stateLabel(op.state)}</Badge>
                      {op.reboot_policy ? <Badge className="border-border bg-surface-2 text-muted">reboot: {op.reboot_policy}</Badge> : null}
                    </div>
                    <p className="mt-1 text-xs text-muted">
                      <span className="mono">{op.asset}</span> · <span className="mono">{op.id}</span>
                      {op.target_version ? <> · target <span className="mono">{op.kb || op.target_version}</span></> : null}
                      {op.campaign_id ? <> · campaign <span className="mono">{op.campaign_id}</span></> : null}
                    </p>
                    <p className="mt-1 text-xs text-subtle">
                      {op.window_start && op.window_end ? `window ${formatDate(op.window_start)} → ${formatDate(op.window_end)}` : "no maintenance window"}
                      {op.approved_by ? ` · approved by ${op.approved_by}` : ""}
                      {op.attempt_no ? ` · attempt ${op.attempt_no}` : ""}
                      {op.attempts ? ` · claim ${op.attempts}` : ""}
                    </p>
                    {op.note ? <p className="mt-1 text-xs text-muted">Note: {op.note}</p> : null}
                    {op.attempt_no && op.attempt_no > 1 ? <RetryHistory operationId={op.id} /> : null}
                    {op.result ? (
                      <p className="mt-1 text-xs text-muted">
                        Result: {op.result.status}{op.result.healthy ? " · healthy" : " · unhealthy"}
                        {op.result.after_version ? ` · ${op.result.before_version || "?"} → ${op.result.after_version}` : ""}
                        {op.result.restart_pending ? " · restart pending" : ""}
                        {op.result.note ? ` · ${op.result.note}` : ""}
                      </p>
                    ) : null}
                  </div>
                  {isAdmin && managed?.enabled ? (
                    <div className="flex flex-wrap gap-1.5">
                      {op.state === "awaiting_approval" ? (
                        <Button size="sm" variant="primary" onClick={() => openOpModal("approve", op)}>
                          <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" /> Approve
                        </Button>
                      ) : null}
                      {op.state === "approved" || op.state === "queued" ? (
                        <Button size="sm" variant="secondary" onClick={() => cancelOp(op)} disabled={busy === `cancel:${op.id}`}>
                          <XCircle className="h-3.5 w-3.5" aria-hidden="true" /> Cancel
                        </Button>
                      ) : null}
                      {op.state === "failed" || op.state === "canceled" ? (
                        <Button size="sm" variant="secondary" onClick={() => openOpModal("retry", op)}>
                          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> Retry
                        </Button>
                      ) : null}
                      {["applied", "verification_pending", "verified", "partially_verified", "still_present", "inconclusive"].includes(op.state)
                        ? (() => {
                            const eligibility = rollbackEligibility(op);
                            return eligibility.eligible ? (
                              <Button size="sm" variant="secondary" onClick={() => setRollbackOp(op)}>
                                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> Rollback
                              </Button>
                            ) : (
                              <span className="self-center text-xs text-subtle" data-testid={`rollback-unavailable-${op.id}`}>
                                {eligibility.reason}
                              </span>
                            );
                          })()
                        : null}
                    </div>
                  ) : null}
                </div>
              </div>
            ))}
          </div>
        ) : null}

        {campaigns.data ? (
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-muted" data-testid="patch-campaign-count">
                {campaigns.data.total} deployment campaign(s)
              </span>
              <Button size="sm" variant={campaignState === "" ? "primary" : "ghost"} onClick={() => { setCampaignState(""); resetCampaignPage(); }}>
                All ({campaigns.data.total})
              </Button>
              {Object.entries(campaigns.data.state_counts ?? {}).sort(([a], [b]) => a.localeCompare(b)).map(([state, count]) => (
                <Button key={state} size="sm" variant={campaignState === state ? "primary" : "secondary"} onClick={() => { setCampaignState(state); resetCampaignPage(); }}>
                  {stateLabel(state)} ({count})
                </Button>
              ))}
            </div>
            <Input aria-label="Search deployment campaigns" placeholder="Search campaign name or ID…" value={campaignQuery} onChange={(e) => { setCampaignQuery(e.target.value); resetCampaignPage(); }} className="w-64" />
          </div>
        ) : null}
        {campaignList.length > 0 ? (
          <div>
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">Deployment campaigns</h3>
            <div className="space-y-2">
              {campaignList.map((c: PatchCampaign) => (
                <div key={c.id} className="rounded-md border border-border bg-surface-2 p-3 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-fg">{c.name}</span>
                    <Badge className={stateTone(c.state)}>{stateLabel(c.state)}</Badge>
                    <span className="text-muted">{c.items?.length ?? 0} operation(s) · {c.items ? new Set(c.items.map((i) => i.batch)).size : 0} batch(es)</span>
                    <span className="ml-auto inline-flex items-center gap-1 text-subtle"><Timer className="h-3.5 w-3.5" aria-hidden="true" />{formatDate(c.window_start)} → {formatDate(c.window_end)}</span>
                  </div>
                  <p className="mt-1 text-muted">
                    canary {c.canary_count} endpoint{c.canary_count === 1 ? "" : "s"} · concurrency {c.max_concurrency} · reboot {c.reboot_policy} · stop on failure {c.stop_on_failure ? "yes" : "no"}
                    {c.note ? ` · ${c.note}` : ""}
                  </p>
                  {c.canary_endpoints && c.canary_endpoints.length > 0 ? (
                    <p className="mt-1 text-muted">
                      Canary endpoints: {c.canary_endpoints.join(", ")} ({c.canary_endpoints.length} of {c.total_endpoints ?? c.canary_endpoints.length}; {c.canary_actions ?? 0} action{c.canary_actions === 1 ? "" : "s"}
                      {c.canary_reboot_impact ? `, ${c.canary_reboot_impact} may require restart` : ""})
                    </p>
                  ) : null}
                </div>
              ))}
            </div>
          </div>
        ) : null}
        {campaigns.data && (campaignCursorStack.length > 0 || campaigns.data.next_cursor) ? (
          <div className="flex flex-wrap gap-2">
            {campaignCursorStack.length > 0 ? (
              <Button size="sm" variant="secondary" onClick={() => {
                const prev = campaignCursorStack[campaignCursorStack.length - 1];
                setCampaignCursorStack(campaignCursorStack.slice(0, -1));
                setCampaignCursor(prev);
              }}>Previous campaigns</Button>
            ) : null}
            {campaigns.data.next_cursor ? (
              <Button size="sm" variant="secondary" onClick={() => {
                setCampaignCursorStack([...campaignCursorStack, campaignCursor]);
                setCampaignCursor(campaigns.data?.next_cursor ?? "");
              }}>Next campaigns</Button>
            ) : null}
          </div>
        ) : null}
        {ops.data && (cursorStack.length > 0 || ops.data.next_cursor) ? (
          <div className="flex flex-wrap gap-2">
            {cursorStack.length > 0 ? (
              <Button size="sm" variant="secondary" onClick={() => {
                const prev = cursorStack[cursorStack.length - 1];
                setCursorStack(cursorStack.slice(0, -1));
                setOpCursor(prev);
              }}>Previous page</Button>
            ) : null}
            {ops.data.next_cursor ? (
              <Button size="sm" variant="secondary" onClick={() => {
                setCursorStack([...cursorStack, opCursor]);
                setOpCursor(ops.data?.next_cursor ?? "");
              }}>Next page</Button>
            ) : null}
          </div>
        ) : null}
      </CardBody>

      <Modal
        open={opModal !== null}
        onOpenChange={(open) => {
          if (!open) setOpModal(null);
        }}
        title={opModal ? `${opModal.kind === "approve" ? "Approve" : "Retry"}: ${opModal.op.action_label || opModal.op.id}` : "Managed operation"}
        description="Choose a maintenance window and reboot policy. The operation can only run inside the window, on an opted-in endpoint."
      >
        <div className="space-y-3">
          {opModal?.kind === "retry" ? (
            <Banner tone="info" title={`Retry ${opModal.op.asset} only`}>
              {opModal.op.action_label || opModal.op.kind} · {opModal.op.kb || opModal.op.target_version || "recorded target"}. This
              creates a new independently approved attempt and preserves the prior {stateLabel(opModal.op.state)} attempt and its
              evidence. Prior reason: {opModal.op.note || "not recorded"}. The retry can run only inside the new window below;
              successful endpoints and unrelated batches are not repeated.
            </Banner>
          ) : null}
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Window starts" htmlFor="managed-op-start">
              <Input id="managed-op-start" type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} />
            </Field>
            <Field label="Window ends" htmlFor="managed-op-end">
              <Input id="managed-op-end" type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} />
            </Field>
          </div>
          <Field label="Reboot policy" htmlFor="managed-op-reboot">
            <Select id="managed-op-reboot" value={rebootPolicy} onChange={(e) => setRebootPolicy(e.target.value)}>
              <option value="manual">Manual</option>
              <option value="defer">Defer</option>
              <option value="automatic">Automatic</option>
            </Select>
          </Field>
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" onClick={submitOpModal} disabled={busy !== null}>
              {busy?.startsWith("modal:") ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : null}
              {opModal?.kind === "approve" ? "Approve operation" : "Schedule retry"}
            </Button>
            <Button variant="ghost" onClick={() => setOpModal(null)}>
              Cancel
            </Button>
          </div>
        </div>
      </Modal>

      <Modal
        open={campaignOpen}
        onOpenChange={setCampaignOpen}
        title="Create deployment campaign"
        description="Approved operations are deployed in ordered batches. A canary batch must verify before later batches start; a failed health check or verification outcome stops the campaign."
      >
        <div className="space-y-3">
          <Field label="Campaign name" htmlFor="campaign-name">
            <Input id="campaign-name" value={campaignName} onChange={(e) => setCampaignName(e.target.value)} placeholder="e.g. December security updates" />
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Window starts" htmlFor="campaign-start">
              <Input id="campaign-start" type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} />
            </Field>
            <Field label="Window ends" htmlFor="campaign-end">
              <Input id="campaign-end" type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} />
            </Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Max concurrency" htmlFor="campaign-concurrency">
              <Input id="campaign-concurrency" type="number" min={1} max={100} value={campaignConcurrency} onChange={(e) => setCampaignConcurrency(Math.max(1, Number(e.target.value) || 1))} />
            </Field>
            <Field label="Canary endpoints" htmlFor="campaign-canary">
              <Input id="campaign-canary" type="number" min={0} max={Math.max(0, selected.length)} value={campaignCanary} onChange={(e) => setCampaignCanary(Math.max(0, Math.min(selected.length, Number(e.target.value) || 0)))} />
            </Field>
          </div>
          <Field label="Reboot policy" htmlFor="campaign-reboot">
            <Select id="campaign-reboot" value={campaignPolicy} onChange={(e) => setCampaignPolicy(e.target.value)}>
              <option value="manual">Manual</option>
              <option value="defer">Defer</option>
              <option value="automatic">Automatic</option>
            </Select>
          </Field>
          <p className="text-xs text-muted">{selected.length} requested operation(s) selected as {awaiting.length} awaiting approval.</p>
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" onClick={createCampaign} disabled={busy !== null || selected.length === 0 || !campaignName.trim()}>
              {busy === "campaign" ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <ShieldAlert className="h-4 w-4" aria-hidden="true" />}
              Create campaign
            </Button>
            <Button variant="ghost" onClick={() => setCampaignOpen(false)}>
              Cancel
            </Button>
          </div>
        </div>
      </Modal>

      <Modal
        open={rollbackOp !== null}
        onOpenChange={(open) => {
          if (!open) setRollbackOp(null);
        }}
        title={rollbackOp ? `Roll back ${rollbackOp.action_label || rollbackOp.id} on ${rollbackOp.asset}?` : "Rollback"}
        description="A rollback creates a new independently approved, bounded operation for the exact observed change (or removes the Windows KB). It requires an opted-in endpoint, preflight/dry-run revalidation and is audited."
      >
        <div className="space-y-3">
          {rollbackOp ? (
            <Banner tone="info" title={`Recovery target for ${rollbackOp.asset}`}>
              {rollbackOp.manager === "windows_update" || rollbackOp.manager === "wusa"
                ? `Observed build ${rollbackOp.result?.before_build || "?"} → ${rollbackOp.result?.after_build || "?"}. This requests removal of ${rollbackOp.kb}; if the KB is unavailable for uninstall or the current build changed, reconciliation is required. Manual recovery guidance remains available.`
                : `Observed version ${rollbackOp.result?.before_version || "?"} → ${rollbackOp.result?.after_version || "?"}. This targets exactly ${rollbackOp.result?.before_version || "the recorded prior version"} for ${rollbackOp.package_name}; the package must still be available from trusted repositories or the recovery fails safely.`}
            </Banner>
          ) : null}
          <p className="text-sm text-muted">
            {rollbackOp ? (
              rollbackOp.manager === "windows_update" || rollbackOp.manager === "wusa"
                ? `This will remove ${rollbackOp.kb} from ${rollbackOp.asset}.`
                : `This will reinstall ${rollbackOp.package_name} ${rollbackOp.result?.before_version || rollbackOp.installed_version} on ${rollbackOp.asset}.`
            ) : null}
          </p>
          <div className="flex flex-wrap gap-2">
            <Button variant="danger" onClick={rollback} disabled={busy !== null}>
              {busy?.startsWith("rollback:") ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <RotateCcw className="h-4 w-4" aria-hidden="true" />}
              Request rollback
            </Button>
            <Button variant="ghost" onClick={() => setRollbackOp(null)}>
              Cancel
            </Button>
          </div>
        </div>
      </Modal>
    </Card>
  );
}
