import {
  AlertTriangle,
  ArrowLeft,
  ChevronLeft,
  ChevronRight,
  Clock3,
  Eye,
  Loader2,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  XCircle,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  ApiError,
  friendlyError,
  withAbortSignal,
  type PatchAttempt,
  type PatchCampaign,
  type PatchOperation,
  type VerificationReceipt,
} from "../lib/api";
import { useAsync } from "../lib/useApi";
import { useUrlState } from "../lib/useUrlState";
import { Link, navigate } from "../lib/router";
import { formatDate, pluralize, relativeTime } from "../lib/format";
import { cn } from "../lib/cn";
import { PageHeader } from "../components/PageHeader";
import { GroupSelect } from "../components/GroupSelect";
import { RolloutRingsPanel } from "../components/RolloutRingsPanel";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Card, CardBody, CardHeader } from "../components/ui/Card";
import { Collapsible } from "../components/ui/Collapsible";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { Drawer, Modal } from "../components/ui/Dialog";
import { Banner, EmptyState, ErrorState, LoadingBlock } from "../components/ui/Feedback";
import { Field, Input, Select } from "../components/ui/Field";
import { Table, TableWrap, Td, Th, Tr } from "../components/ui/Table";
import { useToast } from "../components/ui/Toast";

type Scope = "active" | "scheduled" | "history";

function scopeFromParam(raw: string | null): Scope {
  return raw === "scheduled" || raw === "history" ? raw : "active";
}

function listParam(raw: string | null | undefined): string[] {
  return (raw ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function campaignStateTone(state: string): string {
  switch (state) {
    case "verified":
    case "completed":
      return "border-low/35 bg-low-soft text-low";
    case "failed":
    case "stopped":
    case "missed_window":
    case "still_present":
      return "border-critical/35 bg-critical-soft text-critical";
    case "paused":
    case "partially_verified":
    case "inconclusive":
    case "needs_reconciliation":
    case "reboot_required":
    case "awaiting_approval":
      return "border-high/35 bg-high-soft text-high";
    case "approved":
    case "deploying":
    case "queued":
    case "running":
    case "applied":
    case "verification_pending":
      return "border-accent/35 bg-accent-soft text-accent";
    default:
      return "border-border-strong bg-surface-2 text-muted";
  }
}

function humanState(state: string): string {
  return state ? state.replaceAll("_", " ") : "unknown";
}

/** Never imply stopped/canceled/paused when an in-flight installer is still running. */
function campaignStateLabel(c: PatchCampaign): string {
  const base = humanState(c.state);
  const running = c.running_operations ?? 0;
  if (running <= 0) return base;
  if (c.state === "canceled") return `${base} · ${running} installer${running === 1 ? "" : "s"} finishing safely`;
  if (c.state === "paused") return `${base} · ${running} installer${running === 1 ? "" : "s"} still running`;
  if (c.state === "stopped") return `${base} · ${running} installer${running === 1 ? "" : "s"} still running`;
  return `${base} · ${running} running`;
}

function operationStateTone(state: string): string {
  return campaignStateTone(state);
}

function nextEventText(c: PatchCampaign, now: number): string {
  if (c.state === "paused") return "Paused — no new starts";
  if (c.state === "completed" || c.state === "stopped" || c.state === "canceled") return "—";
  if (c.next_event_at) {
    const ms = Date.parse(c.next_event_at);
    if (!Number.isNaN(ms)) return `${formatDate(c.next_event_at)} · ${ms <= now ? "due now" : relativeTime(c.next_event_at)}`;
  }
  if (c.window_end && Date.parse(c.window_end) <= now) return "Window ended";
  return "Active window now";
}

function operationExpectedTime(op: PatchOperation): string {
  if (!op.window_start && !op.window_end) return "No approved window yet";
  const start = op.window_start ? formatDate(op.window_start) : "?";
  const end = op.window_end ? formatDate(op.window_end) : "?";
  return `${start} → ${end}${op.scheduled_for ? ` · scheduled ${formatDate(op.scheduled_for)}` : ""}`;
}

function operationTarget(op: PatchOperation): string {
  return op.kb || op.target_version || op.target_build || op.package_name || op.action_label || op.id;
}

function operationBlockedReason(op: PatchOperation): string {
  if (op.note) return op.note;
  switch (op.state) {
    case "awaiting_approval":
      return "Awaiting administrator approval and maintenance window";
    case "approved":
      return "Approved; waiting for the maintenance window or batch start";
    case "queued":
      return "Queued for endpoint claim";
    case "missed_window":
      return "Maintenance window ended before the operation started";
    case "needs_reconciliation":
      return "Task lease expired or outcome is uncertain; reconciliation is required";
    case "failed":
      return "Operation failed; see result evidence";
    case "canceled":
      return "Operation was canceled";
    default:
      return "";
  }
}

function localInput(offsetMinutes: number): string {
  const d = new Date(Date.now() + offsetMinutes * 60_000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function toIso(value: string): string {
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? "" : d.toISOString();
}

function utcShort(value: string): string {
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return value;
  return `${d.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

/** Cursor fetch for all operations in one campaign (detail grouping must show every page). */
async function fetchAllCampaignOperations(campaignId: string): Promise<PatchOperation[]> {
  const all: PatchOperation[] = [];
  let cursor = "";
  for (let page = 0; page < 100; page++) {
    const res = await api.patchOperations({ campaign_id: campaignId, limit: 500, cursor: cursor || undefined });
    all.push(...(res.items ?? []));
    if (!res.next_cursor) break;
    cursor = res.next_cursor;
  }
  return all;
}

function useLiveData<T>(
  fetcher: () => Promise<T>,
  deps: unknown[],
  intervalMs = 5000,
): { data: T | null; error: ApiError | null; loading: boolean; lastUpdated: Date | null; reload: () => void } {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [nonce, setNonce] = useState(0);
  const fnRef = useRef(fetcher);
  fnRef.current = fetcher;

  useEffect(() => {
    let cancelled = false;
    let controller = new AbortController();
    let timer = 0;
    let failures = 0;
    const schedule = () => {
      const delay = failures === 0 ? intervalMs : Math.min(30_000, intervalMs * Math.pow(2, Math.min(failures, 4)));
      timer = window.setTimeout(() => void tick(), delay);
    };
    const tick = async () => {
      if (cancelled) return;
      if (typeof document !== "undefined" && document.visibilityState === "hidden") {
        schedule();
        return;
      }
      controller.abort();
      controller = new AbortController();
      try {
        const res = await withAbortSignal(controller.signal, () => fnRef.current());
        if (cancelled) return;
        setData(res);
        setError(null);
        setLoading(false);
        setLastUpdated(new Date());
        failures = 0;
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError && err.code === "aborted") return;
        const apiErr = err instanceof ApiError ? err : new ApiError(0, "unknown", err instanceof Error ? err.message : String(err));
        setError(apiErr);
        setLoading(false);
        failures += 1;
      }
      if (!cancelled) schedule();
    };
    const onVisible = () => {
      if (document.visibilityState !== "visible" || cancelled) return;
      window.clearTimeout(timer);
      failures = 0;
      void tick();
    };
    document.addEventListener("visibilitychange", onVisible);
    void tick();
    return () => {
      cancelled = true;
      controller.abort();
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, nonce, intervalMs]);

  return {
    data,
    error,
    loading,
    lastUpdated,
    reload: useCallback(() => setNonce((n) => n + 1), []),
  };
}

function LiveStatus({ lastUpdated, error, onRetry }: { lastUpdated: Date | null; error: ApiError | null; onRetry: () => void }) {
  if (error) {
    return (
      <Banner tone="warn" title="Live refresh failed — showing the last loaded data">
        <p>{error.message}. Retrying automatically with backoff.</p>
        <Button size="sm" variant="secondary" className="mt-2" onClick={onRetry}>
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" /> Retry now
        </Button>
      </Banner>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 text-xs text-muted" title="The list refreshes automatically with backoff on errors and aborts on navigation">
      <Clock3 className="h-3.5 w-3.5" aria-hidden="true" />
      {lastUpdated ? `Updated ${relativeTime(lastUpdated.toISOString())}` : "Loading…"}
    </span>
  );
}

function CampaignActions({
  campaign,
  isAdmin,
  busy,
  managedEnabled,
  onPause,
  onResume,
  onCancel,
  compact = false,
}: {
  campaign: PatchCampaign;
  isAdmin: boolean;
  busy: boolean;
  managedEnabled: boolean;
  onPause: () => void;
  onResume: () => void;
  onCancel: () => void;
  compact?: boolean;
}) {
  if (!isAdmin) return null;
  const canPause = campaign.state === "approved" || campaign.state === "deploying";
  const windowEnded = campaign.window_end ? Date.parse(campaign.window_end) <= Date.now() : false;
  const canResume = campaign.state === "paused";
  const canCancel = campaign.state === "approved" || campaign.state === "deploying" || campaign.state === "paused";
  const resumeBlocked = !managedEnabled
    ? "Managed execution is disabled on this server; resume cannot authorize new starts."
    : windowEnded
      ? "The maintenance window has ended; create a fresh deployment preview for a new window."
      : "";
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {canPause ? (
        <Button size="sm" variant="secondary" onClick={onPause} disabled={busy} title="Stop new starts; running installers finish safely">
          {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : <Pause className="h-3.5 w-3.5" aria-hidden="true" />}
          Pause
        </Button>
      ) : null}
      {canResume ? (
        <Button
          size="sm"
          variant="secondary"
          onClick={onResume}
          disabled={busy || Boolean(resumeBlocked)}
          title={resumeBlocked || "Resume inside the original maintenance window"}
          aria-describedby={resumeBlocked ? `resume-reason-${campaign.id}` : undefined}
        >
          {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : <Play className="h-3.5 w-3.5" aria-hidden="true" />}
          Resume
        </Button>
      ) : null}
      {canCancel ? (
        <Button size="sm" variant="ghost" onClick={onCancel} disabled={busy}>
          <XCircle className="h-3.5 w-3.5" aria-hidden="true" /> Cancel
        </Button>
      ) : null}
      {canResume && resumeBlocked ? (
        <span id={`resume-reason-${campaign.id}`} className={compact ? "sr-only" : "w-full text-xs text-high"}>
          {resumeBlocked}
        </span>
      ) : null}
    </div>
  );
}

function RetryModal({
  campaign,
  operations,
  onClose,
  onDone,
}: {
  campaign: PatchCampaign;
  operations: PatchOperation[];
  onClose: () => void;
  onDone: (message: string) => void;
}) {
  const { push } = useToast();
  const [start, setStart] = useState(localInput(5));
  const [end, setEnd] = useState(localInput(65));
  const [rebootPolicy, setRebootPolicy] = useState(campaign.reboot_policy || "manual");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [resultErrors, setResultErrors] = useState<{ id: string; asset: string; message: string }[]>([]);

  async function submit() {
    setError("");
    setResultErrors([]);
    const startIso = toIso(start);
    const endIso = toIso(end);
    if (!startIso || !endIso) {
      setError("Choose a valid new window start and end in local time.");
      return;
    }
    if (Date.parse(endIso) <= Date.parse(startIso)) {
      setError("The retry window must end after it starts.");
      return;
    }
    if (Date.parse(endIso) <= Date.now()) {
      setError("The retry window must end in the future.");
      return;
    }
    if (operations.length === 0) {
      setError("Select at least one failed or canceled operation to retry.");
      return;
    }
    setBusy(true);
    let succeeded = 0;
    const failures: { id: string; asset: string; message: string }[] = [];
    for (const op of operations) {
      try {
        await api.retryPatchOperation(op.id, {
          window_start: startIso,
          window_end: endIso,
          reboot_policy: rebootPolicy,
          ...(reason.trim() ? { reason: reason.trim() } : {}),
        });
        succeeded++;
      } catch (err) {
        failures.push({ id: op.id, asset: op.asset, message: friendlyError(err, "Retry was refused") });
      }
    }
    setBusy(false);
    if (failures.length > 0) {
      setResultErrors(failures);
      setError(`${succeeded} of ${operations.length} retry request(s) succeeded. Failed operations were left unchanged.`);
      if (succeeded > 0) {
        push(`${pluralize(succeeded, "operation")} scheduled as a new independent attempt.`, "success");
        onDone(`${pluralize(succeeded, "operation")} scheduled for retry; ${failures.length} refused`);
      }
      return;
    }
    push(`${pluralize(succeeded, "operation")} scheduled as a new independent attempt inside ${utcShort(startIso)} → ${utcShort(endIso)}.`, "success");
    onDone(`${pluralize(succeeded, "failed operation")} scheduled for an independent retry`);
    onClose();
  }

  return (
    <Modal
      open
      onOpenChange={(next) => { if (!next && !busy) onClose(); }}
      title={`Retry ${pluralize(operations.length, "failed operation")}`}
      description="Each selected operation receives a new immutable attempt with its own approval window. Successful operations and unrelated endpoints are not touched. Needs-reconciliation or uncertain outcomes remain blocked."
    >
      <div className="space-y-3">
        <Banner tone="info" title="Independent authorization preview">
          <p>{pluralize(operations.length, "operation")} on {pluralize(new Set(operations.map((o) => o.asset)).size, "endpoint")} will be retried; all other operations stay unchanged.</p>
          <ul className="mt-1 list-disc pl-4">
            {operations.map((op) => <li key={op.id}>{op.asset} · {operationTarget(op)} ({humanState(op.state)})</li>)}
          </ul>
        </Banner>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="New window starts (local time)" htmlFor="retry-start">
            <Input id="retry-start" type="datetime-local" value={start} onChange={(e) => setStart(e.target.value)} />
          </Field>
          <Field label="New window ends (local time)" htmlFor="retry-end">
            <Input id="retry-end" type="datetime-local" value={end} onChange={(e) => setEnd(e.target.value)} />
          </Field>
        </div>
        <p className="text-xs text-muted">UTC: {toIso(start) ? utcShort(toIso(start)) : "invalid"} → {toIso(end) ? utcShort(toIso(end)) : "invalid"}</p>
        <Field label="Reboot policy" htmlFor="retry-reboot">
          <Select id="retry-reboot" value={rebootPolicy} onChange={(e) => setRebootPolicy(e.target.value)}>
            <option value="manual">Manual — administrator restarts when ready</option>
            <option value="defer">Defer — never restart automatically</option>
            <option value="automatic">Automatic — allow a controlled restart when required</option>
          </Select>
        </Field>
        <Field label="Reason (optional)" htmlFor="retry-reason" hint="Recorded in the new attempt and audit trail.">
          <Input id="retry-reason" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={300} placeholder="e.g. retry only failed host" />
        </Field>
        {error ? <Banner tone="danger" title="Retry was not fully accepted">{error}</Banner> : null}
        {resultErrors.length > 0 ? (
          <ul className="list-disc space-y-1 pl-4 text-xs text-critical">
            {resultErrors.map((e) => <li key={e.id}>{e.asset}: {e.message}</li>)}
          </ul>
        ) : null}
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="ghost" onClick={onClose} disabled={busy}>Cancel</Button>
          <Button variant="primary" onClick={() => void submit()} disabled={busy || operations.length === 0}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <RotateCcw className="h-4 w-4" aria-hidden="true" />}
            {busy ? "Scheduling retry…" : `Retry ${pluralize(operations.length, "operation")}`}
          </Button>
        </div>
      </div>
    </Modal>
  );
}

function RollbackModal({
  operation,
  onClose,
  onDone,
}: {
  operation: PatchOperation;
  onClose: () => void;
  onDone: (message: string) => void;
}) {
  const { push } = useToast();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit() {
    setError("");
    if (!reason.trim()) {
      setError("A rollback reason is required for the audit trail.");
      return;
    }
    setBusy(true);
    try {
      const res = await api.rollbackPatchOperation(operation.id, { reason: reason.trim() });
      push(`Rollback operation ${res.operation.id} created for ${operation.asset}. It runs inside its own authorization window.`, "success");
      onDone(`Rollback ${res.operation.id} created for ${operation.asset}`);
      onClose();
    } catch (err) {
      setError(friendlyError(err, "Rollback was refused by the server"));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open
      onOpenChange={(next) => { if (!next && !busy) onClose(); }}
      title={`Rollback ${operation.asset}?`}
      description="Rollback creates a new independently approved inverse operation for the exact observed change. It is only allowed for a supported adapter with a verified changed outcome and no later intervening change."
    >
      <div className="space-y-3">
        <p className="text-sm">
          Target: <span className="mono">{operationTarget(operation)}</span> · original attempt <span className="mono">{operation.attempt_id || "—"}</span>
        </p>
        <Field label="Reason (required)" htmlFor="rollback-reason" hint="Stored with the rollback operation and audit event.">
          <Input id="rollback-reason" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={400} placeholder="Why is this change being reversed?" />
        </Field>
        {error ? <Banner tone="danger" title="Rollback was not accepted">{error}</Banner> : null}
        <div className="flex flex-wrap justify-end gap-2">
          <Button variant="ghost" onClick={onClose} disabled={busy}>Cancel</Button>
          <Button variant="primary" onClick={() => void submit()} disabled={busy || !reason.trim()}>
            {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <RotateCcw className="h-4 w-4" aria-hidden="true" />}
            {busy ? "Creating rollback…" : "Create rollback operation"}
          </Button>
        </div>
      </div>
    </Modal>
  );
}

function ReceiptModal({ receiptId, onClose }: { receiptId: string; onClose: () => void }) {
  const receipt = useAsync(() => api.fixVerifyReceipt(receiptId), [receiptId]);
  const r = receipt.data?.receipt;
  return (
    <Modal
      open
      onOpenChange={(next) => { if (!next) onClose(); }}
      title={r ? `Immutable receipt ${r.id}` : "Immutable receipt"}
      description="This verification receipt is append-only evidence tied to the assessment and attempt that produced it."
      footer={<Button onClick={onClose}>Close receipt</Button>}
    >
      {receipt.loading && !r ? <LoadingBlock label="Loading receipt" /> : null}
      {receipt.error ? <ErrorState message={receipt.error.message} onRetry={receipt.reload} /> : null}
      {r ? (
        <dl className="grid gap-x-4 gap-y-1.5 text-xs sm:grid-cols-2">
          <div><dt className="text-muted">Outcome</dt><dd>{r.outcome}</dd></div>
          <div><dt className="text-muted">Asset</dt><dd className="mono">{r.asset}</dd></div>
          <div><dt className="text-muted">Vulnerability</dt><dd className="mono">{r.vulnerability_id}</dd></div>
          <div><dt className="text-muted">Attempt</dt><dd className="mono break-all">{r.attempt_id || "—"}</dd></div>
          <div><dt className="text-muted">Verification report</dt><dd className="mono break-all">{r.verification_report_id}</dd></div>
          <div><dt className="text-muted">Verified at</dt><dd>{formatDate(r.verified_at)}</dd></div>
          <div className="sm:col-span-2"><dt className="text-muted">Reason</dt><dd>{r.reason || "No reason recorded"}</dd></div>
          <div className="sm:col-span-2"><dt className="text-muted">Evidence scope</dt><dd>{r.evidence_scope || "Not recorded"}</dd></div>
        </dl>
      ) : null}
    </Modal>
  );
}

function rollbackEligibility(op: PatchOperation, attempt: PatchAttempt | undefined): { eligible: boolean; reason: string } {
  if (!["apt", "dnf", "windows_update", "wusa"].includes(op.manager)) {
    return { eligible: false, reason: "Automated rollback is not supported for this adapter; use the documented manual recovery path." };
  }
  if (op.kind === "rollback" || op.original_operation_id) {
    return { eligible: false, reason: "Rollback unavailable: this operation is already a rollback." };
  }
  if (!["applied", "verification_pending", "verified", "partially_verified", "still_present", "inconclusive"].includes(op.state)) {
    return { eligible: false, reason: "Rollback unavailable: the operation has not produced an applied outcome yet." };
  }
  if (!attempt) return { eligible: false, reason: "Rollback unavailable: the exact attempt evidence is still loading or missing." };
  if (attempt.legacy_ambiguous) return { eligible: false, reason: "Rollback unavailable: legacy ambiguous attempt association requires reconciliation." };
  if (attempt.change_outcome === "noop") return { eligible: false, reason: "Rollback unavailable: no observed change (already applied)." };
  if (attempt.change_outcome !== "changed") return { eligible: false, reason: "Rollback unavailable: the observed outcome is uncertain; reconciliation is required." };
  const result = attempt.result ?? op.result;
  if (!result || result.status !== "done" || !result.healthy) {
    return { eligible: false, reason: "Rollback unavailable: no healthy completed installer result is recorded." };
  }
  const windows = op.manager === "windows_update" || op.manager === "wusa";
  const before = (windows ? attempt.before_build || result.before_build : attempt.before_version || result.before_version)?.trim();
  const after = (windows ? attempt.after_build || result.after_build : attempt.after_version || result.after_version)?.trim();
  if (!before || !after) return { eligible: false, reason: "Rollback unavailable: observed before/after state was not recorded." };
  if (before.toLowerCase() === after.toLowerCase()) return { eligible: false, reason: "Rollback unavailable: no observed change." };
  return { eligible: true, reason: "" };
}

function OperationDrawer({
  operation,
  campaign,
  batch,
  maxBatch,
  onClose,
  onRollback,
  onRefresh,
}: {
  operation: PatchOperation;
  campaign: PatchCampaign;
  batch: number;
  maxBatch: number;
  onClose: () => void;
  onRollback: (op: PatchOperation) => void;
  onRefresh: () => void;
}) {
  const attempts = useAsync(() => api.patchOperationAttempts(operation.id), [operation.id, operation.updated_at]);
  const receipts = useAsync(
    () =>
      operation.action_id
        ? api.fixVerifyReceipts({ asset: operation.asset, action: operation.action_id, limit: 20 })
        : Promise.resolve({ items: [], total: 0 }),
    [operation.id, operation.action_id, operation.asset, operation.state, operation.updated_at],
  );
  const [receiptId, setReceiptId] = useState("");
  const attempt = attempts.data?.items.find((a) => a.id === operation.attempt_id) ?? attempts.data?.items[0];
  const eligibility = rollbackEligibility(operation, attempt);
  const canary = campaign.canary_count > 0 && batch === 1;
  const ring = "No rollout ring assigned (staged rings arrive in a later release).";
  const result = operation.result;
  const blocked = operationBlockedReason(operation);
  const matchingReceipts = (receipts.data?.items ?? []).filter((r) => !r.action_id || r.action_id === operation.action_id);

  return (
    <Drawer
      open
      onOpenChange={(next) => { if (!next) onClose(); }}
      width="lg"
      title={operation.action_label || operationTarget(operation)}
      description={`${operation.asset} · ${operation.id} · ${humanState(operation.state)}`}
      footer={
        <div className="flex flex-wrap items-center gap-2">
          {eligibility.eligible ? (
            <Button size="sm" variant="secondary" onClick={() => onRollback(operation)}>
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> Rollback with reason…
            </Button>
          ) : (
            <span className="text-xs text-muted">Rollback: {eligibility.reason}</span>
          )}
          <Button size="sm" variant="ghost" className="ml-auto" onClick={onClose}>Close details</Button>
        </div>
      }
    >
      <div className="space-y-4">
        <section className="space-y-2" aria-label="Operation evidence">
          <h3 className="text-sm font-semibold">Attempt, progress and evidence</h3>
          <dl className="grid gap-x-4 gap-y-1.5 text-xs sm:grid-cols-2">
            <div><dt className="text-muted">Explicit attempt state</dt><dd><Badge className={operationStateTone(operation.state)}>{humanState(operation.state)}</Badge> <span className="text-muted">attempt #{operation.attempt_no ?? 1}</span></dd></div>
            <div><dt className="text-muted">Batch / ring progress</dt><dd>Batch {batch || "?"} of {maxBatch || "?"}{canary ? " · canary" : ""} · {ring}</dd></div>
            <div><dt className="text-muted">Expected time</dt><dd>{operationExpectedTime(operation)}</dd></div>
            <div><dt className="text-muted">Reboot</dt><dd>{operation.restart_required ? "Restart required" : "No restart required"}{result?.restart_pending ? " · restart pending reported" : ""}</dd></div>
            <div><dt className="text-muted">Blocked reason / note</dt><dd>{blocked || "No blocker recorded"}</dd></div>
            <div><dt className="text-muted">Health</dt><dd>{result ? `${result.status}${result.healthy ? " · healthy" : " · unhealthy"}` : "No result yet"}</dd></div>
            {result ? (
              <>
                <div><dt className="text-muted">Observed versions</dt><dd className="mono">{result.before_version || "?"} → {result.after_version || "?"}</dd></div>
                <div><dt className="text-muted">Observed builds</dt><dd className="mono">{result.before_build || "?"} → {result.after_build || "?"}</dd></div>
                <div><dt className="text-muted">Change outcome</dt><dd>{attempt?.change_outcome || "not classified"}</dd></div>
                <div><dt className="text-muted">Installer window overrun</dt><dd>{result.window_overrun || attempt?.window_overrun ? "Yes — completed after window end" : "No"}</dd></div>
                <div className="sm:col-span-2"><dt className="text-muted">Result note</dt><dd>{result.note || "No note"}</dd></div>
              </>
            ) : null}
          </dl>
        </section>

        <Collapsible title="Attempt history" count={attempts.data?.total ?? 0} summary={attempt ? `attempt #${attempt.attempt_no} · ${humanState(attempt.state)}` : "Loading attempts"} defaultOpen={false}>
          {attempts.loading && !attempts.data ? <LoadingBlock label="Loading attempts" /> : null}
          {attempts.error ? <ErrorState message={attempts.error.message} onRetry={attempts.reload} /> : null}
          {attempts.data ? (
            <div className="space-y-2">
              {attempts.data.items.map((a) => (
                <div key={a.id} className="rounded-md border border-border bg-surface-2 p-3 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold">Attempt #{a.attempt_no}</span>
                    <Badge className={operationStateTone(a.state)}>{humanState(a.state)}</Badge>
                    <span className="mono text-muted">{a.id}</span>
                  </div>
                  <p className="mt-1 text-muted">
                    {a.window_start && a.window_end ? `${formatDate(a.window_start)} → ${formatDate(a.window_end)}` : "no approval window"} · reboot {a.reboot_policy}
                    {a.approved_by ? ` · approved by ${a.approved_by}` : ""}
                    {a.change_outcome ? ` · outcome ${a.change_outcome}` : ""}
                  </p>
                  {a.note ? <p className="mt-1 text-muted">{a.note}</p> : null}
                </div>
              ))}
            </div>
          ) : null}
        </Collapsible>

        <section className="space-y-2" aria-label="Immutable verification receipts">
          <h3 className="text-sm font-semibold">Immutable receipt links</h3>
          {receipts.loading && !receipts.data ? <LoadingBlock label="Loading verification receipts" /> : null}
          {receipts.error ? <ErrorState message={receipts.error.message} onRetry={receipts.reload} /> : null}
          {receipts.data && matchingReceipts.length === 0 ? (
            <p className="text-xs text-muted">No immutable verification receipt is recorded for this action yet. Receipts appear after a qualifying later assessment.</p>
          ) : null}
          {matchingReceipts.map((r: VerificationReceipt) => (
            <div key={r.id} className="flex flex-wrap items-center gap-2 rounded-md border border-border bg-surface-2 p-2.5 text-xs">
              <Badge className={campaignStateTone(r.outcome === "verified" ? "verified" : r.outcome === "still_present" ? "failed" : "inconclusive")}>{r.outcome}</Badge>
              <span className="mono">{r.id}</span>
              <span className="text-muted">{formatDate(r.verified_at)} · assessment {r.verification_report_id}</span>
              <div className="ml-auto flex items-center gap-2">
                <Button size="sm" variant="ghost" onClick={() => setReceiptId(r.id)}>View receipt</Button>
                <Link to={`/remediation?tab=verification&receipt=${encodeURIComponent(r.id)}`} className="font-medium text-accent underline underline-offset-2">
                  Open in Verification
                </Link>
              </div>
            </div>
          ))}
        </section>
        <div className="text-xs text-muted">
          <Link to="/remediation?tab=verification" className="text-accent underline underline-offset-2">Open verification and receipts</Link>
          {" · "}
          <button type="button" className="text-accent underline underline-offset-2" onClick={onRefresh}>Refresh evidence</button>
        </div>
      </div>
      {receiptId ? <ReceiptModal receiptId={receiptId} onClose={() => setReceiptId("")} /> : null}
    </Drawer>
  );
}

function OperationCard({
  operation,
  campaign,
  batch,
  maxBatch,
  isAdmin,
  selectable,
  selected,
  onToggle,
  onOpen,
}: {
  operation: PatchOperation;
  campaign: PatchCampaign;
  batch: number;
  maxBatch: number;
  isAdmin: boolean;
  selectable: boolean;
  selected: boolean;
  onToggle: () => void;
  onOpen: () => void;
}) {
  const result = operation.result;
  const canary = campaign.canary_count > 0 && batch === 1;
  return (
    <div className={cn("rounded-md border border-border p-3", selected && "border-accent/50 bg-accent-soft/20")} data-testid={`operation-${operation.id}`}>
      <div className="flex flex-wrap items-start gap-2">
        {selectable ? (
          <input
            type="checkbox"
            checked={selected}
            onChange={onToggle}
            aria-label={`Select ${operation.asset} ${operationTarget(operation)} for retry`}
            className="mt-1 h-4 w-4"
          />
        ) : null}
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-sm font-semibold">{operation.action_label || operationTarget(operation)}</span>
            <Badge className={operationStateTone(operation.state)}>{humanState(operation.state)}</Badge>
            <span className="text-xs text-muted">attempt #{operation.attempt_no ?? 1}</span>
            <span className="text-xs text-muted">batch {batch || "?"} / {maxBatch || "?"}{canary ? " · canary" : ""}</span>
            {operation.restart_required ? <Badge className="border-high/35 bg-high-soft text-high"><AlertTriangle className="h-3 w-3" aria-hidden="true" /> Restart required</Badge> : null}
            {result?.restart_pending ? <Badge className="border-high/35 bg-high-soft text-high">Restart pending reported</Badge> : null}
          </div>
          <p className="mt-1 text-xs text-muted">
            <span className="mono">{operationTarget(operation)}</span> · {operation.manager} · expected {operationExpectedTime(operation)}
          </p>
          {result ? (
            <p className="mt-1 text-xs text-muted">
              Result: {result.status}{result.healthy ? " · healthy" : " · unhealthy"}
              {result.before_version || result.after_version ? ` · ${result.before_version || "?"} → ${result.after_version || "?"}` : ""}
              {result.note ? ` · ${result.note}` : ""}
            </p>
          ) : operation.note ? (
            <p className="mt-1 text-xs text-muted">{operation.note}</p>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {isAdmin ? <Button size="sm" variant="ghost" onClick={onOpen}>Attempts &amp; receipts</Button> : <Button size="sm" variant="ghost" onClick={onOpen}><Eye className="h-3.5 w-3.5" aria-hidden="true" /> Details</Button>}
        </div>
      </div>
    </div>
  );
}

function DeploymentDetail({
  campaignId,
  onBack,
  onChanged,
}: {
  campaignId: string;
  onBack: () => void;
  onChanged: () => void;
}) {
  const [params, updateParams] = useUrlState();
  const opStateFilter = params.get("op_state") ?? "";
  const opQuery = params.get("op_q") ?? "";
  const selectedIds = useMemo(() => listParam(params.get("ops")), [params]);
  const [searchInput, setSearchInput] = useState(opQuery);
  const [drawerOp, setDrawerOp] = useState<PatchOperation | null>(null);
  const [retryOpen, setRetryOpen] = useState(false);
  const [rollbackOp, setRollbackOp] = useState<PatchOperation | null>(null);
  const [confirmCancel, setConfirmCancel] = useState(false);
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState("");
  const { push } = useToast();
  const access = useAsync(() => api.accessMe(), []);
  const patchStatus = useAsync(() => api.patchStatus(), [campaignId]);
  const isAdmin = Boolean(access.data?.permissions?.admin);
  const managedEnabled = patchStatus.data?.enabled !== false;

  useEffect(() => setSearchInput(opQuery), [opQuery]);

  const detail = useLiveData(
    async () => {
      const [campaignRes, ops] = await Promise.all([
        api.patchCampaign(campaignId),
        fetchAllCampaignOperations(campaignId),
      ]);
      return { campaign: campaignRes.campaign, operations: ops };
    },
    [campaignId],
    5000,
  );
  const campaign = detail.data?.campaign;
  const operations = detail.data?.operations ?? [];
  const batchByOp = useMemo(() => {
    const map = new Map<string, number>();
    for (const item of campaign?.items ?? []) map.set(item.operation_id, item.batch);
    return map;
  }, [campaign]);
  const maxBatch = useMemo(() => Math.max(1, ...(campaign?.items ?? []).map((i) => i.batch)), [campaign]);

  useEffect(() => {
    if (searchInput === opQuery) return;
    const timer = window.setTimeout(() => updateParams({ op_q: searchInput || null }, { replace: true }), 200);
    return () => window.clearTimeout(timer);
  }, [searchInput, opQuery, updateParams]);

  const filteredOps = useMemo(() => {
    const q = opQuery.trim().toLowerCase();
    return operations.filter((op) => {
      if (opStateFilter && op.state !== opStateFilter) return false;
      if (q) {
        const blob = `${op.asset} ${op.action_label || ""} ${operationTarget(op)} ${op.id} ${op.agent_id}`.toLowerCase();
        if (!q.split(/\s+/).every((tok) => blob.includes(tok))) return false;
      }
      return true;
    });
  }, [operations, opStateFilter, opQuery]);

  const groups = useMemo(() => {
    const map = new Map<string, { key: string; host: string; agentID: string; ops: PatchOperation[] }>();
    for (const op of filteredOps) {
      const key = (op.agent_id || op.asset || "unknown").toLowerCase();
      if (!map.has(key)) map.set(key, { key, host: op.asset, agentID: op.agent_id, ops: [] });
      map.get(key)!.ops.push(op);
    }
    const list = Array.from(map.values());
    for (const g of list) g.ops.sort((a, b) => (operationTarget(a) + a.id).localeCompare(operationTarget(b) + b.id));
    list.sort((a, b) => a.host.localeCompare(b.host));
    return list;
  }, [filteredOps]);

  const retryable = useMemo(() => operations.filter((op) => op.state === "failed" || op.state === "canceled"), [operations]);
  const selectedOps = useMemo(() => retryable.filter((op) => selectedIds.includes(op.id)), [retryable, selectedIds]);

  function toggleSelected(id: string) {
    const next = selectedIds.includes(id) ? selectedIds.filter((x) => x !== id) : [...selectedIds, id];
    updateParams({ ops: next.length ? next.sort().join(",") : null });
  }

  async function campaignAction(action: "pause" | "resume" | "cancel") {
    if (!campaign || busy) return;
    setBusy(true);
    setActionError("");
    try {
      const res = action === "pause"
        ? await api.pausePatchCampaign(campaign.id)
        : action === "resume"
          ? await api.resumePatchCampaign(campaign.id)
          : await api.cancelPatchCampaign(campaign.id);
      push(
        action === "pause"
          ? `Deployment paused. Running installers may finish; no new starts occur.`
          : action === "resume"
            ? `Deployment resumed inside its original authorization window.`
            : `Deployment canceled. In-flight installers were allowed to finish safely.`,
        "success",
      );
      setConfirmCancel(false);
      detail.reload();
      onChanged();
      const running = res.campaign.running_operations ?? 0;
      if (running > 0 && action !== "resume") {
        push(`${running} installer${running === 1 ? "" : "s"} already running will finish safely.`, "success");
      }
    } catch (err) {
      setActionError(friendlyError(err, `Could not ${action} the deployment`));
    } finally {
      setBusy(false);
    }
  }

  function setOpState(state: string | null) {
    updateParams({ op_state: state, ops: null });
  }

  const back = (
    <Button variant="ghost" size="sm" onClick={onBack}>
      <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" /> Back to deployments
    </Button>
  );
  if (detail.loading && !detail.data) return <div>{back}<LoadingBlock label="Loading deployment detail" /></div>;
  if (detail.error && !campaign) {
    return (
      <div className="space-y-3">
        {back}
        <ErrorState title="Could not load deployment" message={detail.error.message} onRetry={detail.reload} />
      </div>
    );
  }
  if (!campaign) return null;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        {back}
        <LiveStatus lastUpdated={detail.lastUpdated} error={detail.error} onRetry={detail.reload} />
      </div>
      <Card>
        <CardHeader
          title={
            <span className="flex flex-wrap items-center gap-2">
              {campaign.name}
              <Badge className={campaignStateTone(campaign.state)}>{campaignStateLabel(campaign)}</Badge>
            </span>
          }
          description={
            <span>
              <span className="mono">{campaign.id}</span> · window {formatDate(campaign.window_start)} → {formatDate(campaign.window_end)}
              {campaign.scheduled_for ? ` · scheduled ${formatDate(campaign.scheduled_for)}` : ""} · reboot {campaign.reboot_policy} · concurrency {campaign.max_concurrency} · canary {campaign.canary_count}
            </span>
          }
          actions={
            <CampaignActions
              campaign={campaign}
              isAdmin={isAdmin}
              busy={busy}
              managedEnabled={managedEnabled}
              onPause={() => void campaignAction("pause")}
              onResume={() => void campaignAction("resume")}
              onCancel={() => setConfirmCancel(true)}
            />
          }
        />
        <CardBody className="space-y-4">
          {actionError ? <Banner tone="danger" title="Deployment action failed">{actionError}</Banner> : null}
          {campaign.note ? <Banner tone={campaign.state === "paused" ? "warn" : campaign.state === "canceled" || campaign.state === "stopped" ? "danger" : "info"} title="Deployment state">{campaign.note}</Banner> : null}
          {(campaign.running_operations ?? 0) > 0 ? (
            <Banner tone="warn" title={`${pluralize(campaign.running_operations ?? 0, "installer")} still running`}>
              Pausing or canceling stops new starts only. The running native installer is allowed to finish safely and record its result; this page will not call the deployment stopped while it is still in flight.
            </Banner>
          ) : null}
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7" aria-label="Deployment counts">
            {[
              { key: "", label: "Total", value: campaign.total_operations ?? operations.length },
              { key: "verified", label: "Verified", value: campaign.verified_operations ?? 0 },
              { key: "failed", label: "Failed", value: campaign.failed_operations ?? 0 },
              { key: "reboot_required", label: "Reboot required", value: campaign.reboot_required_operations ?? 0 },
              { key: "running", label: "Running", value: campaign.running_operations ?? 0 },
              { key: "approved", label: "Pending approval", value: campaign.pending_operations ?? 0 },
              { key: "needs_reconciliation", label: "Needs reconciliation", value: campaign.needs_reconciliation_operations ?? 0 },
            ].map((tile) => (
              <button
                key={tile.label}
                type="button"
                aria-pressed={opStateFilter === tile.key}
                onClick={() => setOpState(tile.key || null)}
                className={cn(
                  "rounded-md border p-2.5 text-left transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent",
                  opStateFilter === tile.key ? "border-accent bg-accent-soft" : "border-border bg-surface-2 hover:border-accent/50",
                )}
              >
                <span className="block text-[0.6875rem] font-semibold uppercase tracking-wide text-muted">{tile.label}</span>
                <span className="num mt-0.5 block text-xl font-semibold">{tile.value}</span>
                <span className="text-[0.6875rem] text-muted">click to filter</span>
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-[min(100%,15rem)] flex-1">
              <label htmlFor="deployment-op-search" className="sr-only">Search operations in this deployment</label>
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-subtle" aria-hidden="true" />
                <Input id="deployment-op-search" value={searchInput} onChange={(e) => setSearchInput(e.target.value)} placeholder="Endpoint, update, target or operation ID…" className="pl-8" />
              </div>
            </div>
            <Field label="Operation state" htmlFor="deployment-op-state" className="min-w-[11rem]">
              <Select id="deployment-op-state" value={opStateFilter} onChange={(e) => setOpState(e.target.value || null)}>
                <option value="">All operation states</option>
                {["awaiting_approval", "approved", "queued", "running", "applied", "reboot_required", "verification_pending", "verified", "partially_verified", "still_present", "inconclusive", "needs_reconciliation", "failed", "missed_window", "canceled", "rolled_back"].map((s) => (
                  <option key={s} value={s}>{humanState(s)}</option>
                ))}
              </Select>
            </Field>
            {isAdmin && retryable.length > 0 ? (
              <Button variant="secondary" size="sm" onClick={() => setRetryOpen(true)} disabled={selectedOps.length === 0}>
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> Retry selected ({selectedOps.length})
              </Button>
            ) : null}
            {isAdmin && retryable.length > 0 ? (
              <Button variant="ghost" size="sm" onClick={() => updateParams({ ops: retryable.map((o) => o.id).sort().join(",") })}>
                Select all retryable ({retryable.length})
              </Button>
            ) : null}
            {selectedIds.length > 0 ? (
              <Button variant="ghost" size="sm" onClick={() => updateParams({ ops: null })}>Clear selection</Button>
            ) : null}
          </div>
          {opStateFilter ? (
            <p className="text-xs text-muted">
              Filtered to operations in state <span className="font-medium">{humanState(opStateFilter)}</span> · {pluralize(filteredOps.length, "operation")} shown · <button type="button" className="text-accent underline underline-offset-2" onClick={() => setOpState(null)}>Clear state filter</button>
            </p>
          ) : null}
          {operations.length === 0 ? (
            <EmptyState title="No operations in this deployment" description="The campaign exists but has no operation records. Check the deployment ID or audit log." />
          ) : filteredOps.length === 0 ? (
            <EmptyState title="No operations match these filters" description="Clear the operation state or search filter to see every group and attempt." action={<Button variant="secondary" onClick={() => { setSearchInput(""); updateParams({ op_state: null, op_q: null, ops: null }); }}>Clear operation filters</Button>} />
          ) : (
            <div className="space-y-4">
              {groups.map((group) => (
                <section key={group.key} className="space-y-2" aria-labelledby={`deployment-group-${group.key}`}>
                  <div className="flex flex-wrap items-baseline gap-2">
                    <h3 id={`deployment-group-${group.key}`} className="text-sm font-semibold">{group.host}</h3>
                    <span className="mono text-xs text-muted">{group.agentID || "no agent ID"}</span>
                    <span className="text-xs text-muted">{pluralize(group.ops.length, "operation")}</span>
                  </div>
                  <div className="space-y-2">
                    {group.ops.map((op) => (
                      <OperationCard
                        key={op.id}
                        operation={op}
                        campaign={campaign}
                        batch={batchByOp.get(op.id) ?? 0}
                        maxBatch={maxBatch}
                        isAdmin={isAdmin}
                        selectable={isAdmin && (op.state === "failed" || op.state === "canceled")}
                        selected={selectedOps.some((x) => x.id === op.id)}
                        onToggle={() => toggleSelected(op.id)}
                        onOpen={() => setDrawerOp(op)}
                      />
                    ))}
                  </div>
                </section>
              ))}
            </div>
          )}
        </CardBody>
      </Card>

      {drawerOp ? (
        <OperationDrawer
          operation={operations.find((o) => o.id === drawerOp.id) ?? drawerOp}
          campaign={campaign}
          batch={batchByOp.get(drawerOp.id) ?? 0}
          maxBatch={maxBatch}
          onClose={() => setDrawerOp(null)}
          onRollback={(op) => { setDrawerOp(null); setRollbackOp(op); }}
          onRefresh={() => { detail.reload(); onChanged(); }}
        />
      ) : null}
      {retryOpen ? (
        <RetryModal
          campaign={campaign}
          operations={selectedOps}
          onClose={() => setRetryOpen(false)}
          onDone={(message) => {
            push(message, "success");
            updateParams({ ops: null });
            detail.reload();
            onChanged();
          }}
        />
      ) : null}
      {rollbackOp ? (
        <RollbackModal
          operation={rollbackOp}
          onClose={() => setRollbackOp(null)}
          onDone={(message) => { push(message, "success"); detail.reload(); onChanged(); }}
        />
      ) : null}
      <ConfirmDialog
        open={confirmCancel}
        onOpenChange={(next) => { if (!next) setConfirmCancel(false); }}
        title={`Cancel deployment "${campaign.name}"?`}
        description="Cancels every approved and queued operation that has not started and prevents new starts. Installers already running are left alone to finish safely and report their evidence."
        confirmLabel={`Cancel deployment${campaign.running_operations ? ` (${campaign.running_operations} still running)` : ""}`}
        cancelLabel="Keep deployment"
        tone="danger"
        onConfirm={() => campaignAction("cancel")}
      >
        <p>{pluralize(campaign.pending_operations ?? 0, "pending operation")} will be canceled.</p>
        {campaign.running_operations ? <p className="mt-1">{pluralize(campaign.running_operations, "running installer")} will finish and record its result.</p> : null}
      </ConfirmDialog>
    </div>
  );
}

export default function Deployments({ campaignId: routeCampaignId }: { campaignId?: string } = {}) {
  const [params, updateParams] = useUrlState();
  const campaignId = routeCampaignId || params.get("campaign") || "";
  const scope = scopeFromParam(params.get("tab"));
  const query = params.get("q") ?? "";
  const stateFilter = params.get("state") ?? "";
  const group = params.get("group") ?? "";
  const scopeGroup = group && group !== "all" ? group : "";
  const cursor = params.get("cursor") ?? "";
  const [searchInput, setSearchInput] = useState(query);
  const [cursorStack, setCursorStack] = useState<string[]>([]);
  const [busyId, setBusyId] = useState("");
  const [cancelCampaign, setCancelCampaign] = useState<PatchCampaign | null>(null);
  const [actionError, setActionError] = useState("");
  const { push } = useToast();
  const access = useAsync(() => api.accessMe(), []);
  const patchStatus = useAsync(() => api.patchStatus(), []);
  const isAdmin = Boolean(access.data?.permissions?.admin);
  const managedEnabled = patchStatus.data?.enabled !== false;

  useEffect(() => setSearchInput(query), [query]);
  useEffect(() => {
    if (searchInput === query) return;
    const timer = window.setTimeout(() => {
      setCursorStack([]);
      updateParams({ q: searchInput || null, cursor: null }, { replace: true });
    }, 200);
    return () => window.clearTimeout(timer);
  }, [searchInput, query, updateParams]);

  const list = useLiveData(
    () =>
      campaignId
        ? Promise.resolve(null)
        : api.patchCampaigns({ scope, state: stateFilter || undefined, q: query || undefined, group: scopeGroup || undefined, cursor: cursor || undefined, limit: 25 }),
    [campaignId, scope, stateFilter, query, scopeGroup, cursor],
    5000,
  );
  const data = list.data;
  const campaigns = data?.items ?? [];

  function setScope(next: Scope) {
    setCursorStack([]);
    setActionError("");
    updateParams({ tab: next === "active" ? null : next, cursor: null, state: null, campaign: null, ops: null });
  }

  function openCampaign(id: string, opState?: string) {
    setActionError("");
    updateParams({ campaign: id, ...(opState ? { op_state: opState, ops: null } : { op_state: null, ops: null }) });
  }

  function closeCampaign() {
    if (routeCampaignId) {
      navigate("/deployments");
      return;
    }
    updateParams({ campaign: null, op_state: null, op_q: null, ops: null });
  }

  async function rowAction(campaign: PatchCampaign, action: "pause" | "resume" | "cancel") {
    if (busyId) return;
    setBusyId(campaign.id);
    setActionError("");
    try {
      if (action === "pause") await api.pausePatchCampaign(campaign.id);
      else if (action === "resume") await api.resumePatchCampaign(campaign.id);
      else await api.cancelPatchCampaign(campaign.id);
      push(action === "pause" ? "Deployment paused; running installers may finish." : action === "resume" ? "Deployment resumed." : "Deployment canceled; running installers may finish.", "success");
      list.reload();
    } catch (err) {
      setActionError(friendlyError(err, `Could not ${action} deployment`));
    } finally {
      setBusyId("");
    }
  }

  if (campaignId) {
    return (
      <div className="space-y-4">
        <PageHeader
          title="Deployments"
          description="Deployment detail: endpoint groups, exact attempts, results, reboot and verification evidence."
          help="Pause or cancel stops new starts while any running native installer finishes safely. Retry creates independent approved attempts for selected failed or canceled operations only; rollback requires a supported adapter, a verified changed outcome and a reason."
        />
        <DeploymentDetail campaignId={campaignId} onBack={closeCampaign} onChanged={list.reload} />
      </div>
    );
  }

  const tabs: { id: Scope; label: string }[] = [
    { id: "active", label: "Active" },
    { id: "scheduled", label: "Scheduled" },
    { id: "history", label: "History" },
  ];
  const total = data?.total ?? 0;
  const hasFilters = Boolean(query || stateFilter || scopeGroup);
  const emptyAll = !list.loading && !list.error && campaigns.length === 0 && !hasFilters;

  return (
    <div className="space-y-4">
      <PageHeader
        title="Deployments"
        description="Track approved patch deployments, pause or cancel new starts safely, retry failed devices and follow verification evidence."
        help="Deployments are ordered patch operations created from an immutable preview. A deployment can be paused or canceled without interrupting a native installer already running; post-install verification and immutable receipts show whether each change actually landed."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <LiveStatus lastUpdated={list.lastUpdated} error={list.error} onRetry={list.reload} />
            <Button variant="secondary" size="sm" onClick={() => navigate("/updates")}>Review updates</Button>
            <Button variant="secondary" size="sm" onClick={() => navigate("/endpoints")}>Review endpoints</Button>
          </div>
        }
      />

      <div className="flex flex-wrap gap-1 border-b border-border" role="tablist" aria-label="Deployment views">
        {tabs.map((item) => {
          const selected = scope === item.id;
          return (
            <button
              key={item.id}
              id={`deployments-tab-${item.id}`}
              type="button"
              role="tab"
              aria-controls="deployments-panel"
              aria-selected={selected}
              onClick={() => setScope(item.id)}
              className={cn(
                "-mb-px border-b-2 px-3 py-2 text-sm focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent",
                selected ? "border-accent font-medium text-accent" : "border-transparent text-muted hover:text-fg",
              )}
            >
              {item.label} ({data?.scope_counts?.[item.id] ?? 0})
            </button>
          );
        })}
      </div>

      {actionError ? <Banner tone="danger" title="Deployment action failed">{actionError}</Banner> : null}

      <RolloutRingsPanel canEdit={isAdmin} />

      <Card>
        <div className="space-y-3 border-b border-border p-4">
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-[min(100%,16rem)] flex-1">
              <label htmlFor="deployments-search" className="sr-only">Search deployments by name, ID, creator or note</label>
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-subtle" aria-hidden="true" />
                <Input id="deployments-search" value={searchInput} onChange={(e) => setSearchInput(e.target.value)} placeholder="Deployment name, ID, creator or note…" className="pl-8" />
              </div>
            </div>
            <Field label="State" htmlFor="deployments-state" className="min-w-[10rem]">
              <Select
                id="deployments-state"
                value={stateFilter}
                onChange={(e) => { setCursorStack([]); updateParams({ state: e.target.value || null, cursor: null }); }}
              >
                <option value="">Any state</option>
                {["approved", "deploying", "paused", "completed", "stopped", "canceled"].map((s) => (
                  <option key={s} value={s}>{humanState(s)}</option>
                ))}
              </Select>
            </Field>
            <GroupSelect
              id="deployments-group"
              value={scopeGroup}
              onChange={(value) => { setCursorStack([]); updateParams({ group: value || null, cursor: null }); }}
              label="Group"
              allLabel="All endpoint groups"
              className="min-w-[13rem]"
            />
            {hasFilters ? (
              <Button variant="ghost" size="sm" onClick={() => { setSearchInput(""); setCursorStack([]); updateParams({ q: null, state: null, group: null, cursor: null }); }}>
                Clear filters
              </Button>
            ) : null}
          </div>
          <p className="text-xs text-muted">
            {data ? `${pluralize(total, "deployment")} in ${scope}${hasFilters ? " matching the current filters" : ""}` : "Loading deployment totals…"}
            {scopeGroup ? ` · grouped deployments include frozen operations for endpoints currently in the selected group` : ""}
          </p>
        </div>
        <div id="deployments-panel" role="tabpanel" aria-labelledby={`deployments-tab-${scope}`} tabIndex={0}>
          {list.loading && !list.data ? <LoadingBlock label="Loading deployments" /> : null}
          {list.error && !list.data ? <ErrorState title="Could not load deployments" message={list.error.message} onRetry={list.reload} /> : null}
          {emptyAll ? (
            <EmptyState
              title={scope === "history" ? "No deployment history yet" : scope === "scheduled" ? "No scheduled deployments" : "No active deployments"}
              description={
                scope === "history"
                  ? "Completed, stopped and canceled deployments remain here with their immutable attempts and receipts."
                  : "Start from Updates or Endpoints to review an immutable preview and approve a deployment."
              }
              action={
                <div className="flex flex-wrap justify-center gap-2">
                  <Button variant="primary" onClick={() => navigate("/updates")}>Open Updates</Button>
                  <Button variant="secondary" onClick={() => navigate("/endpoints")}>Open Endpoints</Button>
                </div>
              }
            />
          ) : !list.loading && !list.error && campaigns.length === 0 ? (
            <EmptyState
              title="No deployments match these filters"
              description="Clear the search or state filter to see deployments in this view."
              action={<Button variant="secondary" onClick={() => { setSearchInput(""); setCursorStack([]); updateParams({ q: null, state: null, group: null, cursor: null }); }}>Clear filters</Button>}
            />
          ) : campaigns.length > 0 ? (
            <>
              <TableWrap>
                <Table caption="Patch deployments with state, target counts, verification totals and next event">
                  <thead>
                    <tr>
                      <Th>Deployment</Th>
                      <Th>State</Th>
                      <Th className="text-right">Targets</Th>
                      <Th className="text-right">Verified</Th>
                      <Th className="text-right">Failed</Th>
                      <Th className="text-right">Reboot</Th>
                      <Th>Next event</Th>
                      <Th>Actions</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {campaigns.map((c) => (
                      <Tr key={c.id}>
                        <Td>
                          <button type="button" className="text-left font-semibold text-accent underline underline-offset-2" onClick={() => openCampaign(c.id)}>
                            {c.name}
                          </button>
                          <span className="mono mt-0.5 block text-[0.6875rem] text-muted">{c.id}</span>
                          {c.note ? <span className="mt-0.5 block max-w-[24rem] text-xs text-muted">{c.note}</span> : null}
                        </Td>
                        <Td>
                          <Badge className={campaignStateTone(c.state)}>{campaignStateLabel(c)}</Badge>
                    </Td>
                        <Td className="text-right">
                          <button type="button" aria-label={`${c.total_operations ?? 0} target operations in ${c.name}`} className="num font-medium text-accent underline underline-offset-2" onClick={() => openCampaign(c.id)}>
                            {c.total_operations ?? 0}
                          </button>
                          <span className="block text-xs text-muted">{pluralize(c.total_endpoints ?? 0, "endpoint")}</span>
                        </Td>
                        <Td className="text-right">
                          <button type="button" aria-label={`${c.verified_operations ?? 0} verified operations in ${c.name}`} className="num font-medium text-accent underline underline-offset-2" onClick={() => openCampaign(c.id, "verified")}>
                            {c.verified_operations ?? 0}
                          </button>
                        </Td>
                        <Td className="text-right">
                          <button type="button" aria-label={`${c.failed_operations ?? 0} failed operations in ${c.name}`} className={cn("num font-medium underline underline-offset-2", (c.failed_operations ?? 0) > 0 ? "text-critical" : "text-accent")} onClick={() => openCampaign(c.id, "failed")}>
                            {c.failed_operations ?? 0}
                          </button>
                        </Td>
                        <Td className="text-right">
                          <button type="button" aria-label={`${c.reboot_required_operations ?? 0} reboot-required operations in ${c.name}`} className={cn("num font-medium underline underline-offset-2", (c.reboot_required_operations ?? 0) > 0 ? "text-high" : "text-accent")} onClick={() => openCampaign(c.id, "reboot_required")}>
                            {c.reboot_required_operations ?? 0}
                          </button>
                        </Td>
                        <Td className="whitespace-nowrap text-xs">{nextEventText(c, Date.now())}</Td>
                        <Td>
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Button size="sm" variant="ghost" onClick={() => openCampaign(c.id)}>View</Button>
                            <CampaignActions
                              campaign={c}
                              isAdmin={isAdmin}
                              busy={busyId === c.id}
                              managedEnabled={managedEnabled}
                              compact
                              onPause={() => void rowAction(c, "pause")}
                              onResume={() => void rowAction(c, "resume")}
                              onCancel={() => setCancelCampaign(c)}
                            />
                          </div>
                        </Td>
                      </Tr>
                    ))}
                  </tbody>
                </Table>
              </TableWrap>
            </>
          ) : null}
          {data && (campaigns.length > 0 || cursor) ? (
              <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-4 py-3 text-xs text-muted">
                <span>
                  Showing {campaigns.length} of {total} deployment{total === 1 ? "" : "s"}
                </span>
                <span className="flex items-center gap-2">
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={cursorStack.length === 0 || list.loading}
                    onClick={() => {
                      const prev = cursorStack[cursorStack.length - 1] ?? "";
                      setCursorStack(cursorStack.slice(0, -1));
                      updateParams({ cursor: prev || null });
                    }}
                  >
                    <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" /> Previous
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={!data?.next_cursor || list.loading}
                    onClick={() => {
                      setCursorStack([...cursorStack, cursor]);
                      updateParams({ cursor: data?.next_cursor ?? null });
                    }}
                  >
                    Next <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </Button>
                </span>
              </div>
          ) : null}
        </div>
      </Card>

      <p className="text-xs text-muted">
        Receipts and detailed assessment history live in <Link to="/remediation?tab=verification" className="text-accent underline underline-offset-2">Verification</Link> and <Link to="/reports" className="text-accent underline underline-offset-2">Reports</Link>. New deployments start with a read-only preview from <Link to="/updates" className="text-accent underline underline-offset-2">Updates</Link> or <Link to="/endpoints" className="text-accent underline underline-offset-2">Endpoints</Link>.
      </p>

      <ConfirmDialog
        open={cancelCampaign !== null}
        onOpenChange={(next) => { if (!next) setCancelCampaign(null); }}
        title={cancelCampaign ? `Cancel deployment "${cancelCampaign.name}"?` : "Cancel deployment"}
        description="Cancels approved and queued work that has not started and prevents new starts. Any running native installer is allowed to finish safely and record its result."
        confirmLabel={cancelCampaign?.running_operations ? `Cancel deployment (${cancelCampaign.running_operations} still running)` : "Cancel deployment"}
        cancelLabel="Keep deployment"
        tone="danger"
        onConfirm={async () => {
          if (cancelCampaign) await rowAction(cancelCampaign, "cancel");
          setCancelCampaign(null);
        }}
      >
        {cancelCampaign ? (
          <p>{pluralize(cancelCampaign.pending_operations ?? 0, "pending operation")} will be canceled.{cancelCampaign.running_operations ? ` ${pluralize(cancelCampaign.running_operations, "running installer")} will finish safely.` : ""}</p>
        ) : null}
      </ConfirmDialog>
    </div>
  );
}
