import { CheckCircle2, Loader2, Power, RotateCcw, ShieldAlert, Timer, Wrench, XCircle } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import {
  api,
  friendlyError,
  type FixPlanRow,
  type PatchCampaign,
  type PatchOperation,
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

function stateTone(state: string): string {
  switch (state) {
    case "verified":
      return "border-low/30 bg-low-soft text-low";
    case "failed":
    case "still_present":
      return "border-critical/30 bg-critical-soft text-critical";
    case "partially_verified":
    case "inconclusive":
    case "awaiting_approval":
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

/** Modal used from Fix Plan to request and (for an admin) approve a managed operation. */
export function ManagedRequestModal({
  open,
  onOpenChange,
  row,
  isAdmin,
  onDone,
  push,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  row: FixPlanRow | null;
  isAdmin: boolean;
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
    setStart(localInput(0));
    setEnd(localInput(60));
    setRebootPolicy("manual");
    setApproveNow(isAdmin);
  }, [open, isAdmin]);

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
        push(`Managed update approved for ${row.asset} inside the maintenance window.`);
      } else {
        push(`Managed update requested for ${row.asset}. An administrator must approve a maintenance window.`);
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
      title={row ? `Managed update: ${row.title}` : "Managed update"}
      description="The endpoint receives only the validated package/update identity. It must explicitly enable managed patching, and approval requires an administrator and a maintenance window."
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
            Approve and schedule now (administrator)
            {!isAdmin ? <span className="block text-xs text-subtle">Your request will wait for an administrator to approve it.</span> : null}
          </span>
        </label>
        <div className="flex flex-wrap gap-2">
          <Button variant="primary" onClick={submit} disabled={busy || !row}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Wrench className="h-4 w-4" aria-hidden="true" />}
            {approveNow && isAdmin ? "Request and approve" : "Request managed update"}
          </Button>
          <Button variant="ghost" onClick={() => onOpenChange(false)} disabled={busy}>
            Cancel
          </Button>
        </div>
      </div>
    </Modal>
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
  const ops = useAsync(() => api.patchOperations(), [refreshKey]);
  const campaigns = useAsync(() => api.patchCampaigns(), [refreshKey]);
  const [opModal, setOpModal] = useState<OperationModal | null>(null);
  const [start, setStart] = useState("");
  const [end, setEnd] = useState("");
  const [rebootPolicy, setRebootPolicy] = useState("manual");
  const [busy, setBusy] = useState<string | null>(null);
  const [rollbackOp, setRollbackOp] = useState<PatchOperation | null>(null);
  const [selected, setSelected] = useState<string[]>([]);
  const [campaignOpen, setCampaignOpen] = useState(false);
  const [campaignName, setCampaignName] = useState("");
  const [campaignConcurrency, setCampaignConcurrency] = useState(1);
  const [campaignCanary, setCampaignCanary] = useState(1);
  const [campaignPolicy, setCampaignPolicy] = useState("manual");

  const operations = ops.data?.items ?? [];
  const campaignList = campaigns.data?.items ?? [];
  const awaiting = useMemo(() => operations.filter((o) => o.state === "awaiting_approval"), [operations]);
  const visible = managed?.enabled || operations.length > 0 || campaignList.length > 0;
  if (!visible) return null;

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
            <Badge className="border-border bg-surface-2 text-muted">{operations.length} operation(s)</Badge>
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
                      {op.attempts ? ` · attempt ${op.attempts}` : ""}
                    </p>
                    {op.note ? <p className="mt-1 text-xs text-muted">Note: {op.note}</p> : null}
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
                      {["applied", "verification_pending", "verified", "partially_verified", "still_present", "inconclusive"].includes(op.state) &&
                      (op.manager === "apt" || op.manager === "dnf" || op.manager === "windows_update") ? (
                        <Button size="sm" variant="secondary" onClick={() => setRollbackOp(op)}>
                          <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> Rollback
                        </Button>
                      ) : null}
                    </div>
                  ) : null}
                </div>
              </div>
            ))}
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
                    canary {c.canary_count} · concurrency {c.max_concurrency} · reboot {c.reboot_policy} · stop on failure {c.stop_on_failure ? "yes" : "no"}
                    {c.note ? ` · ${c.note}` : ""}
                  </p>
                </div>
              ))}
            </div>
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
            <Field label="Canary batch size" htmlFor="campaign-canary">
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
        description="A rollback creates a new controlled operation targeting the previously installed version (or removing the Windows KB). It still requires an opted-in endpoint and is audited."
      >
        <div className="space-y-3">
          <p className="text-sm text-muted">
            {rollbackOp ? (
              rollbackOp.manager === "windows_update" || rollbackOp.manager === "wusa"
                ? `This will remove ${rollbackOp.kb} from ${rollbackOp.asset}.`
                : `This will reinstall ${rollbackOp.package_name} ${rollbackOp.installed_version} on ${rollbackOp.asset}.`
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
