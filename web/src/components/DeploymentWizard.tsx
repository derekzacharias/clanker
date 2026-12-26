import * as DialogPrimitive from "@radix-ui/react-dialog";
import {
  ArrowLeft,
  ArrowRight,
  CalendarClock,
  CheckCircle2,
  ClipboardCopy,
  Clock,
  Loader2,
  Power,
  RefreshCw,
  X,
} from "lucide-react";
import { useCallback, useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import {
  api,
  ApiError,
  friendlyError,
  type DeploymentConfirmResponse,
  type DeploymentExclusion,
  type DeploymentPreviewDiff,
  type DeploymentPreviewManifest,
  type DeploymentPreviewRequest,
  type DeploymentPreviewResponse,
  type DeploymentTarget,
  type PatchPolicy,
  type UpdateCatalogItem,
} from "../lib/api";
import { pluralize } from "../lib/format";
import { navigate } from "../lib/router";
import { useAsync } from "../lib/useApi";
import { copyText } from "../lib/clipboard";
import {
  conflictFromData,
  defaultScheduledStart,
  exclusionReasonLabel,
  formatLocalDateTime,
  formatUTC,
  localTimeZone,
  rebootPolicyLabel,
  sourceStatusLabel,
  updateLabel,
  type DeploymentWizardSelection,
  type FilterRecord,
} from "../lib/deploymentPreview";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";
import { Collapsible } from "./ui/Collapsible";
import { Banner, EmptyState, ErrorState, LoadingBlock } from "./ui/Feedback";
import { Field, Input, Select } from "./ui/Field";
import { Table, TableWrap, Td, Th, Tr } from "./ui/Table";
import { useToast } from "./ui/Toast";
import { GroupSelect } from "./GroupSelect";

type WizardConfig = {
  name: string;
  scheduleMode: "now" | "later";
  startLocal: string;
  durationMinutes: number;
  rebootPolicy: string;
  maxConcurrency: number;
  canaryCount: number;
  stopOnFailure: boolean;
  endpointMode: "all" | "filter";
  endpointQuery: string;
  endpointOS: string;
  endpointConnectivity: string;
  endpointFreshness: string;
  endpointPatchStatus: string;
  endpointLifecycle: string;
  endpointGroup: string;
  updateMode: "all" | "filter";
  updateQuery: string;
  updateSeverity: string;
  updatePlatform: string;
};

type ResolvedSelection = {
  updateIds?: string[];
  updateFilter?: FilterRecord;
  endpointIds?: string[];
  endpointFilter?: FilterRecord;
  updateMode: "explicit" | "filter";
  endpointMode: "explicit" | "filter";
};

const TARGET_PAGE_SIZE = 25;
const EXCLUSION_PAGE_SIZE = 25;

function clampInt(value: number, min: number, max: number, fallback: number): number {
  if (!Number.isFinite(value)) return fallback;
  return Math.max(min, Math.min(max, Math.trunc(value)));
}

function cleanFilter(input: FilterRecord | undefined): FilterRecord {
  const out: FilterRecord = {};
  if (!input) return out;
  for (const [key, value] of Object.entries(input)) {
    if (value === undefined || value === null || value === "") continue;
    out[key] = value;
  }
  return out;
}

function filterSummary(filter: FilterRecord | undefined): string {
  const clean = cleanFilter(filter);
  const parts = Object.entries(clean).map(([key, value]) => `${key.replaceAll("_", " ")}: ${String(value)}`);
  return parts.length ? parts.join(" · ") : "No extra filters";
}

function defaultConfig(policy?: PatchPolicy, initialGroup = ""): WizardConfig {
  return {
    name: "Update deployment",
    scheduleMode: "now",
    startLocal: defaultScheduledStart(policy),
    durationMinutes: clampInt(policy?.window_minutes ?? 60, 5, 1440, 60),
    rebootPolicy: policy?.reboot_policy || "manual",
    maxConcurrency: clampInt(policy?.max_concurrency ?? 1, 1, 100, 1),
    canaryCount: clampInt(policy?.canary_count ?? 1, 0, 100, 1),
    stopOnFailure: true,
    endpointMode: initialGroup ? "filter" : "all",
    endpointQuery: "",
    endpointOS: "",
    endpointConnectivity: "",
    endpointFreshness: "",
    endpointPatchStatus: "",
    endpointLifecycle: "",
    endpointGroup: initialGroup,
    updateMode: "all",
    updateQuery: "",
    updateSeverity: "",
    updatePlatform: "",
  };
}

function workspaceUpdateFilter(config: WizardConfig): FilterRecord {
  const filter: FilterRecord = { state: "offered" };
  if (config.updateMode === "filter") {
    const q = config.updateQuery.trim();
    if (q) filter.q = q;
    if (config.updateSeverity) filter.severity = config.updateSeverity;
    if (config.updatePlatform) filter.platform = config.updatePlatform;
  }
  return filter;
}

function workspaceEndpointFilter(config: WizardConfig): FilterRecord {
  const filter: FilterRecord = {};
  if (config.endpointMode !== "filter") return filter;
  const q = config.endpointQuery.trim();
  if (q) filter.q = q;
  if (config.endpointOS) filter.os_family = config.endpointOS;
  if (config.endpointConnectivity) filter.connectivity = config.endpointConnectivity;
  if (config.endpointFreshness) filter.freshness = config.endpointFreshness;
  if (config.endpointPatchStatus) filter.patch_status = config.endpointPatchStatus;
  if (config.endpointLifecycle) filter.lifecycle = config.endpointLifecycle;
  if (config.endpointGroup) filter.group = config.endpointGroup;
  return filter;
}

function resolveSelections(selection: DeploymentWizardSelection, config: WizardConfig): ResolvedSelection {
  if (selection.updateIds && selection.updateIds.length > 0) {
    return resolveEndpointSide(selection, config, {
      updateIds: [...selection.updateIds], updateMode: "explicit",
    });
  }
  if (selection.source === "updates" && selection.updateFilter) {
    return resolveEndpointSide(selection, config, {
      updateFilter: cleanFilter(selection.updateFilter), updateMode: "filter",
    });
  }
  // Endpoint-origin (or Fix Plan fallback): choose updates in the wizard.
  const updateSide = { updateFilter: workspaceUpdateFilter(config), updateMode: "filter" as const };
  if (selection.endpointIds && selection.endpointIds.length > 0) {
    return { ...updateSide, endpointIds: [...selection.endpointIds], endpointMode: "explicit" };
  }
  if (selection.endpointFilter) {
    return { ...updateSide, endpointFilter: cleanFilter(selection.endpointFilter), endpointMode: "filter" };
  }
  return { ...updateSide, endpointFilter: workspaceEndpointFilter(config), endpointMode: "filter" };
}

function resolveEndpointSide(
  selection: DeploymentWizardSelection,
  config: WizardConfig,
  updateSide: Pick<ResolvedSelection, "updateIds" | "updateFilter" | "updateMode">,
): ResolvedSelection {
  if (selection.endpointIds && selection.endpointIds.length > 0) {
    return { ...updateSide, endpointIds: [...selection.endpointIds], endpointMode: "explicit" };
  }
  if (selection.source === "endpoints" && selection.endpointFilter) {
    return { ...updateSide, endpointFilter: cleanFilter(selection.endpointFilter), endpointMode: "filter" };
  }
  if (selection.endpointFilter && selection.source === "fix-plan") {
    return { ...updateSide, endpointFilter: cleanFilter(selection.endpointFilter), endpointMode: "filter" };
  }
  return { ...updateSide, endpointFilter: workspaceEndpointFilter(config), endpointMode: "filter" };
}

function normalizedSelectionKey(selection: DeploymentWizardSelection): string {
  return JSON.stringify({
    source: selection.source,
    previewId: selection.previewId ?? "",
    updateIds: selection.updateIds ?? [],
    updateFilter: cleanFilter(selection.updateFilter),
    updateExcludeIds: selection.updateExcludeIds ?? [],
    endpointIds: selection.endpointIds ?? [],
    endpointFilter: cleanFilter(selection.endpointFilter),
    endpointExcludeIds: selection.endpointExcludeIds ?? [],
    endpointGroup: selection.endpointGroup ?? "",
  });
}

function StepIndicator({ step }: { step: 1 | 2 | 3 }) {
  const steps = [
    { n: 1, label: "Scope" },
    { n: 2, label: "Schedule & reboot" },
    { n: 3, label: "Review" },
  ] as const;
  return (
    <ol className="flex flex-wrap items-center gap-1.5 text-xs" aria-label="Deployment wizard steps">
      {steps.map((item, index) => (
        <li key={item.n} className="flex items-center gap-1.5">
          <span
            aria-current={step === item.n ? "step" : undefined}
            className={
              step === item.n
                ? "inline-flex items-center gap-1.5 rounded-full border border-accent bg-accent-soft px-2.5 py-1 font-semibold text-accent"
                : step > item.n
                  ? "inline-flex items-center gap-1.5 rounded-full border border-low/40 bg-low-soft px-2.5 py-1 font-medium text-low"
                  : "inline-flex items-center gap-1.5 rounded-full border border-border bg-surface-2 px-2.5 py-1 text-muted"
            }
          >
            <span className="num">{step > item.n ? "✓" : item.n}</span>
            {item.label}
          </span>
          {index < steps.length - 1 ? <span className="text-subtle" aria-hidden="true">/</span> : null}
        </li>
      ))}
    </ol>
  );
}

function DiffPanel({ diff }: { diff: DeploymentPreviewDiff }) {
  return (
    <div className="space-y-2 rounded-md border border-high/40 bg-high-soft p-3 text-xs" data-testid="preview-diff">
      <p className="text-sm font-semibold text-high">Changes since this preview was created</p>
      <ul className="list-disc space-y-1 pl-4">
        {(diff.changes ?? []).map((line, i) => <li key={`${line}-${i}`}>{line}</li>)}
      </ul>
      <div className="grid gap-2 sm:grid-cols-2">
        {(diff.targets_added?.length ?? 0) > 0 ? (
          <div>
            <p className="font-semibold">Targets added ({diff.targets_added?.length})</p>
            <ul className="pl-4">
              {diff.targets_added?.map((t) => <li key={t.target_key}>{t.host || t.endpoint_id} · {t.update_id}</li>)}
            </ul>
          </div>
        ) : null}
        {(diff.targets_removed?.length ?? 0) > 0 ? (
          <div>
            <p className="font-semibold">Targets removed ({diff.targets_removed?.length})</p>
            <ul className="pl-4">
              {diff.targets_removed?.map((t) => <li key={t.target_key}>{t.host || t.endpoint_id} · {t.update_id}</li>)}
            </ul>
          </div>
        ) : null}
        {(diff.targets_changed?.length ?? 0) > 0 ? (
          <div className="sm:col-span-2">
            <p className="font-semibold">Targets changed ({diff.targets_changed?.length})</p>
            <ul className="space-y-1 pl-4">
              {diff.targets_changed?.map((t) => (
                <li key={t.target_key}>
                  {t.endpoint_id} · {t.update_id}: {t.fields.map((f) => f.field.replaceAll("_", " ")).join(", ")}
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        {(diff.exclusions_added?.length ?? 0) > 0 ? (
          <div>
            <p className="font-semibold">New exclusions ({diff.exclusions_added?.length})</p>
            <ul className="pl-4">
              {diff.exclusions_added?.slice(0, 8).map((ex, i) => (
                <li key={`${ex.scope}-${ex.endpoint_id}-${ex.reason}-${i}`}>{ex.host || ex.endpoint_id || "Endpoint"}: {exclusionReasonLabel(ex.reason)}</li>
              ))}
            </ul>
          </div>
        ) : null}
        {(diff.exclusions_removed?.length ?? 0) > 0 ? (
          <div>
            <p className="font-semibold">Exclusions removed ({diff.exclusions_removed?.length})</p>
            <ul className="pl-4">
              {diff.exclusions_removed?.slice(0, 8).map((ex, i) => (
                <li key={`${ex.scope}-${ex.endpoint_id}-${ex.reason}-${i}`}>{ex.host || ex.endpoint_id || "Endpoint"}: {exclusionReasonLabel(ex.reason)}</li>
              ))}
            </ul>
          </div>
        ) : null}
      </div>
      {diff.policy_revision_changed ? (
        <p>Policy revision changed: <span className="mono">{diff.policy_revision_before}</span> → <span className="mono">{diff.policy_revision_after}</span></p>
      ) : null}
      {diff.requester_changed ? (
        <p>Requester role/account changed: {diff.requester_before || "unknown"} → {diff.requester_after || "inactive"}</p>
      ) : null}
      {diff.schedule_changed ? <p>The confirmation schedule no longer matches the frozen preview schedule.</p> : null}
      {diff.snapshot_changed ? <p>Endpoint or update evidence changed since the preview snapshot.</p> : null}
      {diff.canaries_before && diff.canaries_after ? <p>Canary selection or shortfall changed.</p> : null}
    </div>
  );
}

function WizardShell({
  open,
  onOpenChange,
  busy,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  busy: boolean;
  children: ReactNode;
}) {
  const opener = useRef<HTMLElement | null>(null);
  const titleId = useId();
  useEffect(() => {
    if (open) opener.current = document.activeElement as HTMLElement | null;
  }, [open]);
  return (
    <DialogPrimitive.Root
      open={open}
      onOpenChange={(next) => {
        if (!next && busy) return;
        onOpenChange(next);
      }}
    >
      <DialogPrimitive.Portal>
        <DialogPrimitive.Overlay className="panel-scrim fixed inset-0 z-40" />
        <DialogPrimitive.Content
          aria-labelledby={titleId}
          aria-describedby={`${titleId}-desc`}
          onOpenAutoFocus={(event) => event.preventDefault()}
          onCloseAutoFocus={(event) => {
            event.preventDefault();
            const target = opener.current;
            if (target && document.contains(target)) target.focus();
          }}
          className="panel-dialog fixed left-1/2 top-1/2 z-50 flex max-h-[92dvh] w-[min(76rem,96vw)] -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-card border border-border bg-surface shadow-xl"
        >
          <header className="flex items-start justify-between gap-3 border-b border-border px-5 py-4">
            <div className="min-w-0">
              <DialogPrimitive.Title id={titleId} className="text-lg font-semibold tracking-[-0.02em]">
                Review and deploy updates
              </DialogPrimitive.Title>
              <DialogPrimitive.Description id={`${titleId}-desc`} className="mt-1 text-[0.8125rem] leading-5 text-muted">
                Configure the target scope, maintenance window and reboot policy. The server freezes an immutable read-only preview; nothing runs until an authorized administrator approves it.
              </DialogPrimitive.Description>
            </div>
            <button
              type="button"
              aria-label="Close deployment wizard"
              disabled={busy}
              onClick={() => onOpenChange(false)}
              className="rounded-md p-1.5 text-muted hover:bg-surface-2 hover:text-fg disabled:opacity-50"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </header>
          <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}

function PreviewSection({ manifest, blockers, expired, diff, conflictMessage, blockedConflict, allowBack, onFreshPreview, refreshing, canApprove, submitting, onBack, onCancel, onConfirm, onRequestApproval, finalReason, shareLink }: {
  manifest: DeploymentPreviewManifest;
  blockers: string[];
  expired: boolean;
  diff?: DeploymentPreviewDiff;
  conflictMessage?: string;
  blockedConflict: boolean;
  allowBack: boolean;
  onFreshPreview: () => void;
  refreshing: boolean;
  canApprove: boolean;
  submitting: boolean;
  onBack: () => void;
  onCancel: () => void;
  onConfirm: () => void;
  onRequestApproval: () => void;
  finalReason: string;
  shareLink?: string;
}) {
  const [targetPage, setTargetPage] = useState(0);
  const [exclusionPage, setExclusionPage] = useState(0);
  const [batchPage, setBatchPage] = useState(0);
  const summary = manifest.summary;
  const targets = manifest.targets ?? [];
  const exclusions = manifest.exclusions ?? [];
  const targetPages = Math.max(1, Math.ceil(targets.length / TARGET_PAGE_SIZE));
  const exclusionPages = Math.max(1, Math.ceil(exclusions.length / EXCLUSION_PAGE_SIZE));
  const batchPages = Math.max(1, Math.ceil((manifest.batches?.length ?? 0) / 10));
  const shownTargets = targets.slice(targetPage * TARGET_PAGE_SIZE, (targetPage + 1) * TARGET_PAGE_SIZE);
  const shownExclusions = exclusions.slice(exclusionPage * EXCLUSION_PAGE_SIZE, (exclusionPage + 1) * EXCLUSION_PAGE_SIZE);
  const shownBatches = (manifest.batches ?? []).slice(batchPage * 10, (batchPage + 1) * 10);
  const reasonCounts = Object.entries(summary.exclusions_by_reason ?? {}).sort((a, b) => b[1] - a[1]);
  const zone = localTimeZone();
  const finalDisabled = submitting || blockers.length > 0 || expired || Boolean(diff) || blockedConflict;
  const restartPendingEndpoints = (manifest.selected_endpoints ?? []).filter((e) => e.reboot_pending).length;

  return (
    <div className="space-y-4">
      {diff ? (
        <div className="space-y-2" role="alert" ref={(el) => { if (el) el.setAttribute("tabindex", "-1"); }}>
          <Banner tone="danger" title="This preview is stale and cannot be approved">
            {conflictMessage || "The selection, evidence, policy, disposition or permissions changed after the preview was created. Review the differences, then create a fresh preview."}
          </Banner>
          <DiffPanel diff={diff} />
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" size="sm" onClick={onFreshPreview} disabled={refreshing}>
              {refreshing ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              Create fresh preview
            </Button>
            <Button variant="ghost" size="sm" onClick={onBack} disabled={submitting}>Edit schedule</Button>
          </div>
        </div>
      ) : null}
      {blockers.length > 0 || expired ? (
        <Banner tone="warn" title="This preview cannot be approved">
          <ul className="list-disc space-y-1 pl-4">
            {blockers.map((blocker) => <li key={blocker}>{humanBlocker(blocker)}</li>)}
            {expired ? <li>Preview expired at {formatUTC(manifest.expires_at)}. Create a fresh preview.</li> : null}
          </ul>
          {expired ? (
            <Button size="sm" className="mt-2" onClick={onFreshPreview} disabled={refreshing}>
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" /> Create fresh preview
            </Button>
          ) : null}
        </Banner>
      ) : null}

      {summary.restart_required_targets > 0 ? (
        <Banner tone="warn" title={`${pluralize(summary.restart_required_targets, "target")} require a restart`}>
          {manifest.schedule.reboot_policy === "automatic"
            ? "Automatic reboot policy is selected. The endpoint agent may restart inside the authorized window after a healthy install reports a restart is required."
            : manifest.schedule.reboot_policy === "defer"
              ? "Deferred reboot policy is selected. The agent reports restart pending and never restarts automatically; plan a later manual restart."
              : "Manual reboot policy is selected. The agent reports restart pending and an administrator restarts the endpoint when ready."}
          {restartPendingEndpoints > 0 ? ` ${pluralize(restartPendingEndpoints, "endpoint")} already report a pending restart.` : ""}
        </Banner>
      ) : restartPendingEndpoints > 0 ? (
        <Banner tone="info" title={`${pluralize(restartPendingEndpoints, "endpoint")} already report a pending restart`}>
          These endpoints need a restart before or after patching; the preview lists them in the target details.
        </Banner>
      ) : null}

      {(diff ? null : conflictMessage) ? (
        <Banner tone="danger" title="Confirmation was not accepted">
          <p>{conflictMessage}</p>
          <div className="mt-2 flex flex-wrap gap-2">
            <Button size="sm" variant="secondary" onClick={onFreshPreview} disabled={refreshing}>
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" /> Create fresh preview
            </Button>
            {allowBack ? <Button size="sm" variant="ghost" onClick={onBack} disabled={submitting}>Edit schedule</Button> : null}
          </div>
        </Banner>
      ) : null}

      {((manifest.scope.group_refs?.length ?? 0) > 0 || (manifest.scope.exclude_group_refs?.length ?? 0) > 0) ? (
        <section className="space-y-1 rounded-md border border-border bg-surface-2 p-3 text-xs" aria-label="Frozen endpoint group membership">
          <p className="font-semibold text-fg">Group membership frozen in this manifest</p>
          {(manifest.scope.group_refs ?? []).map((g) => (
            <p key={`in-${g.id}`} className="text-muted">
              Included group <span className="font-medium text-fg">{g.name}</span> ({g.mode}, revision {g.revision}, {pluralize(g.member_count, "evaluated member")}){g.archived ? " · archived" : ""}. Membership is evaluated current at preview; changes require a fresh preview.
            </p>
          ))}
          {(manifest.scope.exclude_group_refs ?? []).map((g) => (
            <p key={`out-${g.id}`} className="text-muted">
              Excluded group <span className="font-medium text-fg">{g.name}</span> ({g.mode}, revision {g.revision}, {pluralize(g.member_count, "current member")}).
            </p>
          ))}
        </section>
      ) : null}

      <section aria-labelledby="wizard-summary-heading" className="space-y-2">
        <h3 id="wizard-summary-heading" className="text-sm font-semibold">Exact preview summary</h3>
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4" data-testid="preview-summary">
          <SummaryTile label="Selected updates" value={summary.selected_updates} detail={`${summary.eligible_updates} with eligible targets`} />
          <SummaryTile label="Selected endpoints" value={summary.selected_endpoints} detail={`${summary.eligible_endpoints} eligible`} />
          <SummaryTile label="Eligible targets" value={summary.eligible_targets} detail={`${summary.excluded_targets} target exclusions`} />
          <SummaryTile label="Excluded endpoints" value={summary.excluded_endpoints} detail={`${summary.endpoint_exclusions} endpoint reasons`} />
          <SummaryTile label="Restart required" value={summary.restart_required_targets} detail={`policy: ${manifest.schedule.reboot_policy}`} />
          <SummaryTile label="No-CVE targets" value={summary.no_cve_targets} detail={`${summary.cve_linked_targets} linked to CVEs`} />
          <SummaryTile label="Canary endpoints" value={manifest.canaries.resolved} detail={`requested ${manifest.canaries.requested}`} />
          <SummaryTile label="Batches" value={manifest.batches?.length ?? 0} detail={`max concurrency ${manifest.schedule.max_concurrency}`} />
        </div>
      </section>

      <section aria-labelledby="wizard-schedule-heading" className="space-y-2 rounded-md border border-border bg-surface-2 p-3 text-sm">
        <h3 id="wizard-schedule-heading" className="text-sm font-semibold">Schedule, scope and reboot review</h3>
        <dl className="grid gap-x-6 gap-y-1.5 sm:grid-cols-2">
          <div>
            <dt className="text-xs text-muted">Maintenance window (local time, {zone})</dt>
            <dd data-testid="review-window-local">{formatLocalDateTime(manifest.schedule.window_start)} → {formatLocalDateTime(manifest.schedule.window_end)}</dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Maintenance window (UTC — the authoritative time)</dt>
            <dd data-testid="review-window-utc" className="mono text-xs">
              {manifest.schedule.window_start} → {manifest.schedule.window_end}
              <span className="mt-0.5 block font-sans text-muted">{formatUTC(manifest.schedule.window_start)} → {formatUTC(manifest.schedule.window_end)}</span>
            </dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Reboot policy</dt>
            <dd>{rebootPolicyLabel(manifest.schedule.reboot_policy)}</dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Preview expires</dt>
            <dd className="mono text-xs">{manifest.expires_at} <span className="block font-sans text-muted">{formatUTC(manifest.expires_at)}</span></dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Deployment name</dt>
            <dd>{manifest.schedule.name}</dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Stop on failure</dt>
            <dd>{manifest.schedule.stop_on_failure ? "Yes — later batches stop after a failed health check or verification" : "No"}</dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Canary endpoints ({manifest.canaries.resolved})</dt>
            <dd>{manifest.canaries.hosts.length ? manifest.canaries.hosts.join(", ") : "No canary endpoints selected"}</dd>
          </div>
          <div>
            <dt className="text-xs text-muted">Excluded endpoints / targets</dt>
            <dd>{summary.excluded_endpoints} endpoints, {summary.excluded_targets} target candidates</dd>
          </div>
        </dl>
        {manifest.canaries.shortfall ? <p className="text-xs text-high">{manifest.canaries.shortfall}</p> : null}
        <p className="text-xs leading-5 text-muted">
          Missed-window rule: the maintenance window must end before or at the preview expiry. If the preview expires, evidence changes, or the window passes before approval, nothing is installed and you must create a fresh preview. An approval runs agents only inside the UTC window above.
        </p>
      </section>

      {reasonCounts.length > 0 ? (
        <section aria-labelledby="wizard-exclusion-summary" className="space-y-2">
          <h3 id="wizard-exclusion-summary" className="text-sm font-semibold">Exclusion reasons ({exclusions.length})</h3>
          <div className="flex flex-wrap gap-1.5">
            {reasonCounts.map(([reason, count]) => (
              <Badge key={reason} className="border-border bg-surface-2 text-muted">
                {exclusionReasonLabel(reason)}: {count}
              </Badge>
            ))}
          </div>
        </section>
      ) : null}

      <section aria-labelledby="wizard-targets-heading" className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 id="wizard-targets-heading" className="text-sm font-semibold">Exact eligible targets ({targets.length})</h3>
          <span className="text-xs text-muted">
            Showing {targets.length === 0 ? 0 : targetPage * TARGET_PAGE_SIZE + 1}–{Math.min(targets.length, (targetPage + 1) * TARGET_PAGE_SIZE)} of {targets.length}
          </span>
        </div>
        <p className="text-xs leading-5 text-muted">
          Each target is a frozen update identity and endpoint baseline. The endpoint agent receives only these validated package/update identities; no arbitrary shell command is sent.
        </p>
        {targets.length === 0 ? (
          <EmptyState title="No eligible targets" description="Every selected update/endpoint pair is excluded. Review the exclusion reasons below and adjust the scope or endpoint readiness." />
        ) : (
          <>
            <TableWrap>
              <Table caption="Frozen eligible deployment targets">
                <thead>
                  <tr>
                    <Th>Endpoint</Th>
                    <Th>Exact update</Th>
                    <Th>Target / baseline</Th>
                    <Th>Platform / manager</Th>
                    <Th>Restart</Th>
                    <Th>Batch</Th>
                    <Th>Warnings / CVE</Th>
                  </tr>
                </thead>
                <tbody>
                  {shownTargets.map((t) => <TargetRow key={t.target_key} target={t} />)}
                </tbody>
              </Table>
            </TableWrap>
            {targetPages > 1 ? (
              <Pager page={targetPage} pages={targetPages} label="targets" onPage={setTargetPage} />
            ) : null}
          </>
        )}
      </section>

      <section aria-labelledby="wizard-exclusions-heading" className="space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 id="wizard-exclusions-heading" className="text-sm font-semibold">Exclusions ({exclusions.length})</h3>
          <span className="text-xs text-muted">
            Showing {exclusions.length === 0 ? 0 : exclusionPage * EXCLUSION_PAGE_SIZE + 1}–{Math.min(exclusions.length, (exclusionPage + 1) * EXCLUSION_PAGE_SIZE)} of {exclusions.length}
          </span>
        </div>
        {exclusions.length === 0 ? (
          <p className="rounded-md border border-border bg-surface-2 px-3 py-2 text-xs text-muted">No endpoint or target exclusions in this preview.</p>
        ) : (
          <>
            <TableWrap>
              <Table caption="Preview exclusion reasons">
                <thead>
                  <tr>
                    <Th>Scope</Th>
                    <Th>Endpoint</Th>
                    <Th>Update</Th>
                    <Th>Reason</Th>
                    <Th>Detail</Th>
                  </tr>
                </thead>
                <tbody>
                  {shownExclusions.map((ex, i) => <ExclusionRow key={`${ex.scope}-${ex.endpoint_id}-${ex.catalog_id}-${ex.reason}-${i}`} exclusion={ex} />)}
                </tbody>
              </Table>
            </TableWrap>
            {exclusionPages > 1 ? (
              <Pager page={exclusionPage} pages={exclusionPages} label="exclusions" onPage={setExclusionPage} />
            ) : null}
          </>
        )}
      </section>

      <section aria-labelledby="wizard-canary-heading" className="space-y-2">
        <h3 id="wizard-canary-heading" className="text-sm font-semibold">Canaries and batching</h3>
        <p className="text-sm">
          Canary batch: {manifest.canaries.hosts.length ? manifest.canaries.hosts.join(", ") : "none"} · {pluralize(manifest.batches?.length ?? 0, "batch")} with up to {manifest.schedule.max_concurrency} endpoint{manifest.schedule.max_concurrency === 1 ? "" : "s"} per batch · stop on failure {manifest.schedule.stop_on_failure ? "on" : "off"}.
        </p>
        {(manifest.batches?.length ?? 0) > 0 ? (
          <Collapsible
            title="Batch plan"
            count={manifest.batches.length}
            summary={`${manifest.batches.length} batch${manifest.batches.length === 1 ? "" : "es"} · up to ${manifest.schedule.max_concurrency} endpoints`}
            defaultOpen={manifest.batches.length <= 5}
          >
            <div className="space-y-2">
              {shownBatches.map((batch) => (
                <div key={batch.batch} className="rounded-md border border-border bg-surface-2 px-3 py-2 text-xs">
                  <p className="font-semibold">Batch {batch.batch}{batch.canary ? " · canary" : ""} · {pluralize(batch.endpoint_ids.length, "endpoint")} · {pluralize(batch.target_keys.length, "target")}</p>
                  <p className="mt-1 text-muted">{batch.hosts.join(", ") || batch.endpoint_ids.join(", ")}</p>
                </div>
              ))}
              {batchPages > 1 ? <Pager page={batchPage} pages={batchPages} label="batches" onPage={setBatchPage} /> : null}
            </div>
          </Collapsible>
        ) : null}
      </section>

      <section aria-labelledby="wizard-risk-heading" className="space-y-2 rounded-md border border-border bg-surface-2 p-3 text-xs leading-5">
        <h3 id="wizard-risk-heading" className="text-sm font-semibold">Dependency, removal and rollback risk</h3>
        <p>
          <span className="font-medium text-fg">Dependencies and removals:</span>{" "}
          {(manifest.warnings ?? []).join(" ") || "Native dependency and removal validation runs before mutation."}
        </p>
        <p>
          <span className="font-medium text-fg">Outage and restart:</span>{" "}
          {summary.restart_required_targets} target{summary.restart_required_targets === 1 ? "" : "s"} may require a restart; {restartPendingEndpoints} endpoint{restartPendingEndpoints === 1 ? "" : "s"} already report a pending restart. Policy: {rebootPolicyLabel(manifest.schedule.reboot_policy)}.
        </p>
        <p>
          <span className="font-medium text-fg">Rollback risk:</span>{" "}
          Automated rollback is not guaranteed. It is available only for a verified changed outcome on a supported adapter; staged, unhealthy, uncertain or unsupported changes require manual recovery.
        </p>
        {targets.some((t) => (t.removal_warnings?.length ?? 0) > 0 || (t.dependency_warnings?.length ?? 0) > 0) ? (
          <p className="text-high">Some targets carry dependency or removal warnings; review them in the target table before approving.</p>
        ) : null}
      </section>

      <details className="rounded-md border border-border bg-surface px-3 py-2 text-xs">
        <summary className="cursor-pointer font-semibold">Technical manifest details</summary>
        <dl className="mt-2 grid gap-x-6 gap-y-1 sm:grid-cols-2">
          <div><dt className="text-muted">Preview ID</dt><dd className="mono break-all">{manifest.id}</dd></div>
          <div><dt className="text-muted">Manifest digest</dt><dd className="mono break-all">{manifest.digest}</dd></div>
          <div><dt className="text-muted">Requester</dt><dd>{manifest.requester} ({manifest.requester_role || "unknown role"})</dd></div>
          <div><dt className="text-muted">Policy revision</dt><dd className="mono break-all">{manifest.policy_revision}</dd></div>
          <div><dt className="text-muted">Selection version</dt><dd className="mono break-all">{manifest.scope.selection_version}</dd></div>
          <div><dt className="text-muted">Endpoint snapshot</dt><dd className="mono break-all">{manifest.scope.endpoint_snapshot_version}</dd></div>
          <div><dt className="text-muted">Update snapshot</dt><dd className="mono break-all">{manifest.scope.update_snapshot_version}</dd></div>
          <div><dt className="text-muted">Freeze created</dt><dd className="mono">{manifest.created_at}</dd></div>
        </dl>
      </details>

      {shareLink ? (
        <Banner tone="info" title="Approval request link">
          Share this read-only preview with an administrator. No deployment was created:
          <div className="mt-1"><code tabIndex={0} className="scroll-x block break-all rounded bg-surface px-2 py-1 text-xs">{shareLink}</code></div>
        </Banner>
      ) : null}

      <div className="sticky bottom-0 -mx-5 -mb-4 flex flex-wrap items-center gap-2 border-t border-border bg-surface px-5 py-3">
        {allowBack ? (
          <Button variant="ghost" onClick={onBack} disabled={submitting}>
            <ArrowLeft className="h-4 w-4" aria-hidden="true" /> Back
          </Button>
        ) : null}
        <Button variant="ghost" onClick={onCancel} disabled={submitting}>Cancel</Button>
        <div className="ml-auto flex flex-wrap items-center justify-end gap-2">
          <span id="wizard-final-reason" className="max-w-md text-right text-xs leading-5 text-muted">{finalReason}</span>
          {canApprove ? (
            <Button
              variant="primary"
              onClick={onConfirm}
              disabled={finalDisabled}
              aria-describedby="wizard-final-reason"
            >
              {submitting ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <CheckCircle2 className="h-4 w-4" aria-hidden="true" />}
              {submitting ? "Approving deployment…" : "Approve deployment"}
            </Button>
          ) : (
            <Button
              variant="primary"
              onClick={onRequestApproval}
              disabled={finalDisabled}
              aria-describedby="wizard-final-reason"
            >
              <ClipboardCopy className="h-4 w-4" aria-hidden="true" /> Request approval
            </Button>
          )}
        </div>
      </div>
    </div>
  );
}

function SummaryTile({ label, value, detail }: { label: string; value: number; detail: string }) {
  return (
    <div className="rounded-md border border-border bg-surface-2 p-2.5">
      <p className="text-[0.6875rem] font-semibold uppercase tracking-wide text-muted">{label}</p>
      <p className="num mt-0.5 text-xl font-semibold">{value}</p>
      <p className="text-[0.6875rem] text-muted">{detail}</p>
    </div>
  );
}

function Pager({ page, pages, label, onPage }: { page: number; pages: number; label: string; onPage: (page: number) => void }) {
  return (
    <div className="flex items-center justify-between gap-2 text-xs text-muted">
      <span>Page {page + 1} of {pages}</span>
      <span className="flex gap-1.5">
        <Button size="sm" variant="ghost" disabled={page <= 0} onClick={() => onPage(page - 1)}>Previous {label}</Button>
        <Button size="sm" variant="ghost" disabled={page + 1 >= pages} onClick={() => onPage(page + 1)}>Next {label}</Button>
      </span>
    </div>
  );
}

function TargetRow({ target }: { target: DeploymentTarget }) {
  const version = target.kb || target.target_version || target.target_build || "Exact update";
  const baseline = target.installed_version || "Not reported";
  const warnings = [...(target.dependency_warnings ?? []), ...(target.removal_warnings ?? []), ...(target.warnings ?? [])];
  const uniqueWarnings = Array.from(new Set(warnings));
  return (
    <Tr>
      <Td>
        <span className="block font-medium">{target.host || target.endpoint_id}</span>
        <span className="block text-[0.6875rem] text-muted">{target.endpoint_id}</span>
      </Td>
      <Td>
        <span className="block">{target.title || target.package_name || target.update_id}</span>
        <span className="mono block text-[0.6875rem] text-muted">{target.update_id}{target.revision ? ` · r${target.revision}` : ""}</span>
        {target.package_architecture ? <span className="block text-[0.6875rem] text-muted">arch {target.package_architecture}</span> : null}
      </Td>
      <Td className="text-xs">
        <span className="mono block">target {version}</span>
        <span className="mono block text-muted">installed {baseline}</span>
        {target.target_build && target.target_build !== version ? <span className="block text-muted">build {target.target_build}</span> : null}
      </Td>
      <Td className="text-xs">
        <span className="block">{target.platform} · {target.manager}</span>
        <span className="block text-muted">{target.kind} · source {sourceStatusLabel(target.source_status)}</span>
        <span className="block text-muted">disposition {target.disposition?.state || "pending"}</span>
      </Td>
      <Td className="text-xs">
        {target.restart_required ? (
          <Badge className="border-high/35 bg-high-soft text-high"><Power className="h-3 w-3" aria-hidden="true" /> Restart required</Badge>
        ) : (
          <span className="text-muted">No restart required</span>
        )}
        {target.reboot_pending ? <span className="mt-1 block text-high">Restart already pending</span> : null}
      </Td>
      <Td className="text-xs">
        Batch {target.batch}{target.canary ? " · canary" : ""}
      </Td>
      <Td className="max-w-[18rem] text-xs">
        {target.cves && target.cves.length > 0 ? (
          <span className="mono block">{target.cves.join(", ")}</span>
        ) : (
          <span className="block text-muted">No CVE linked (valid offered update)</span>
        )}
        {uniqueWarnings.length > 0 ? (
          <ul className="mt-1 list-disc space-y-0.5 pl-4 text-muted">
            {uniqueWarnings.slice(0, 3).map((w) => <li key={w}>{w}</li>)}
          </ul>
        ) : (
          <span className="mt-1 block text-muted">No plan warning</span>
        )}
      </Td>
    </Tr>
  );
}

function ExclusionRow({ exclusion }: { exclusion: DeploymentExclusion }) {
  return (
    <Tr>
      <Td className="text-xs capitalize">{exclusion.scope}</Td>
      <Td>
        <span className="block">{exclusion.host || exclusion.endpoint_id || "All selected endpoints"}</span>
        {exclusion.endpoint_id && exclusion.host ? <span className="mono block text-[0.6875rem] text-muted">{exclusion.endpoint_id}</span> : null}
      </Td>
      <Td className="text-xs">
        {exclusion.update_id ? <span className="mono block">{exclusion.update_id}</span> : <span className="text-muted">Endpoint-level (all updates)</span>}
        {exclusion.state ? <span className="block text-muted">state {exclusion.state}</span> : null}
        {exclusion.source_status ? <span className="block text-muted">source {sourceStatusLabel(exclusion.source_status)}</span> : null}
      </Td>
      <Td>
        <Badge className="border-high/35 bg-high-soft text-high">{exclusionReasonLabel(exclusion.reason)}</Badge>
      </Td>
      <Td className="max-w-[20rem] text-xs text-muted">{exclusion.detail || exclusionReasonLabel(exclusion.reason)}</Td>
    </Tr>
  );
}

function humanBlocker(code: string): string {
  switch (code) {
    case "managed_execution_disabled":
      return "Managed patch execution is disabled on this server. Ask an administrator to enable it before approving a deployment.";
    case "no_eligible_targets":
      return "No selected update/endpoint pair is eligible. Review the exclusions and adjust the selection.";
    case "preview_expired":
      return "This preview has expired. Create a fresh preview to revalidate current evidence.";
    case "preview_already_confirmed":
      return "This preview was already confirmed. Open the deployment history instead of confirming again.";
    case "preview_confirmation_in_progress":
      return "Another confirmation attempt is in progress. Retry shortly.";
    case "maintenance_window_outlives_preview":
      return "The maintenance window ends after the preview expiry. Choose a shorter/later window that fits within the preview expiry.";
    default:
      return code.replaceAll("_", " ");
  }
}

export function DeploymentWizard({
  open,
  onOpenChange,
  selection,
  onCommitted,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  selection: DeploymentWizardSelection;
  onCommitted?: (result: DeploymentConfirmResponse) => void;
}) {
  const { push } = useToast();
  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [config, setConfig] = useState<WizardConfig>(() => defaultConfig());
  const [preview, setPreview] = useState<DeploymentPreviewResponse | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<ApiError | null>(null);
  const [confirmError, setConfirmError] = useState<string>("");
  const [conflict, setConflict] = useState<{ code?: string; message?: string; diff?: DeploymentPreviewDiff; existingDeploymentId?: string } | null>(null);
  const [shareLink, setShareLink] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [updateCount, setUpdateCount] = useState<number | null>(null);
  const [endpointCount, setEndpointCount] = useState<number | null>(null);
  const [countsLoading, setCountsLoading] = useState(false);
  const [explicitUpdates, setExplicitUpdates] = useState<UpdateCatalogItem[]>([]);
  const [formError, setFormError] = useState("");
  const confirmingRef = useRef(false);
  const initializedFor = useRef("");
  const selectionKey = useMemo(() => normalizedSelectionKey(selection), [selection]);
  const stepHeadingRef = useRef<HTMLHeadingElement | null>(null);
  const errorRef = useRef<HTMLDivElement | null>(null);
  const access = useAsync(() => (open ? api.accessMe() : Promise.resolve(null)), [open]);
  const patchStatus = useAsync(() => (open ? api.patchStatus() : Promise.resolve(null)), [open]);
  const canApprove = Boolean(access.data?.permissions?.admin);
  const managedEnabled = Boolean(patchStatus.data?.enabled);
  const managedReason = patchStatus.data?.reason || "Managed patch execution is disabled on this server.";
  const zone = localTimeZone();
  const resolved = useMemo(() => resolveSelections(selection, config), [selection, config]);

  useEffect(() => {
    if (!open) {
      initializedFor.current = "";
      return;
    }
    if (initializedFor.current === selectionKey) return;
    initializedFor.current = selectionKey;
    configTouched.current = false;
    const policy = patchStatus.data?.policy;
    const initialGroup = selection.endpointGroup || (typeof selection.endpointFilter?.group === "string" ? selection.endpointFilter.group : "");
    setConfig(defaultConfig(policy, initialGroup));
    setPreview(null);
    setPreviewError(null);
    setConfirmError("");
    setConflict(null);
    setFormError("");
    setShareLink("");
    setStep(selection.previewId ? 3 : 1);
  }, [open, selectionKey, selection.previewId, patchStatus.data?.policy]);

  // If the policy arrives after the dialog opens, apply its defaults until the
  // operator edits a field (config still equals the generic defaults).
  const configTouched = useRef(false);
  useEffect(() => {
    const policy = patchStatus.data?.policy;
    if (!open || !policy || configTouched.current) return;
    const initialGroup = selection.endpointGroup || (typeof selection.endpointFilter?.group === "string" ? selection.endpointFilter.group : "");
    setConfig(defaultConfig(policy, initialGroup));
  }, [open, patchStatus.data?.policy]);

  const startSharedPreview = useCallback(async (previewId: string) => {
    setPreviewLoading(true);
    setPreviewError(null);
    setConfirmError("");
    setConflict(null);
    try {
      const resp = await api.deploymentPreview(previewId);
      setPreview(resp);
      setStep(3);
    } catch (err) {
      setPreviewError(err instanceof ApiError ? err : new ApiError(0, "preview_error", friendlyError(err, "Could not load the shared preview")));
    } finally {
      setPreviewLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!open || !selection.previewId) return;
    setStep(3);
    void startSharedPreview(selection.previewId);
  }, [open, selection.previewId, startSharedPreview]);

  // Count the current selection in step 1 (explicit counts are known).
  useEffect(() => {
    if (!open || step !== 1 || selection.previewId) return;
    let cancelled = false;
    setCountsLoading(true);
    const run = async () => {
      try {
        if (resolved.updateIds) {
          if (!cancelled) setUpdateCount(resolved.updateIds.length);
          const details = await Promise.all(resolved.updateIds.slice(0, 10).map((id) => api.update(id).catch(() => null)));
          if (!cancelled) setExplicitUpdates(details.filter((x): x is NonNullable<typeof x> => Boolean(x)).map((x) => x.item ?? x));
        } else {
          const res = await api.updates({ ...cleanFilter(resolved.updateFilter), page: 1, page_size: 1 });
          if (!cancelled) {
            setUpdateCount(res.total);
            setExplicitUpdates([]);
          }
        }
      } catch {
        if (!cancelled) setUpdateCount(null);
      }
      try {
        if (resolved.endpointIds) {
          if (!cancelled) setEndpointCount(resolved.endpointIds.length);
        } else {
          const res = await api.endpoints({ ...cleanFilter(resolved.endpointFilter), page: 1, page_size: 1 });
          if (!cancelled) setEndpointCount(res.total);
        }
      } catch {
        if (!cancelled) setEndpointCount(null);
      } finally {
        if (!cancelled) setCountsLoading(false);
      }
    };
    void run();
    return () => { cancelled = true; };
  }, [open, step, selection.previewId, resolved.updateIds?.join(","), JSON.stringify(resolved.updateFilter), resolved.endpointIds?.join(","), JSON.stringify(resolved.endpointFilter)]);

  useEffect(() => {
    if (!open) return;
    if (formError || previewError || confirmError) errorRef.current?.focus();
  }, [open, formError, previewError, confirmError]);

  function focusStep() {
    window.setTimeout(() => stepHeadingRef.current?.focus(), 0);
  }

  function updateConfig<K extends keyof WizardConfig>(key: K, value: WizardConfig[K]) {
    configTouched.current = true;
    setFormError("");
    setConfig((current) => ({ ...current, [key]: value }));
  }

  function buildPreviewRequest(): { request?: DeploymentPreviewRequest; error?: string } {
    const duration = clampInt(config.durationMinutes, 1, 1440, 0);
    if (duration <= 0) return { error: "Window duration must be between 1 and 1440 minutes." };
    let start: Date;
    if (config.scheduleMode === "now") {
      start = new Date();
    } else {
      start = new Date(config.startLocal);
      if (Number.isNaN(start.getTime())) return { error: "Choose a valid local start date and time for the maintenance window." };
    }
    const end = new Date(start.getTime() + duration * 60_000);
    if (end.getTime() <= Date.now()) return { error: "The maintenance window must end in the future." };
    if (!Number.isFinite(config.maxConcurrency) || config.maxConcurrency < 1 || config.maxConcurrency > 100) {
      return { error: "Max concurrency must be between 1 and 100." };
    }
    if (!Number.isFinite(config.canaryCount) || config.canaryCount < 0 || config.canaryCount > 100) {
      return { error: "Canary endpoints must be between 0 and 100." };
    }
    const updatePart: Partial<DeploymentPreviewRequest> = resolved.updateIds
      ? { update_ids: resolved.updateIds }
      : { update_filter: cleanFilter(resolved.updateFilter) };
    const endpointPart: Partial<DeploymentPreviewRequest> = resolved.endpointIds
      ? { endpoint_ids: resolved.endpointIds }
      : { endpoint_filter: cleanFilter(resolved.endpointFilter) };
    return {
      request: {
        ...updatePart,
        ...endpointPart,
        update_exclude_ids: selection.updateExcludeIds?.length ? selection.updateExcludeIds : undefined,
        endpoint_exclude_ids: selection.endpointExcludeIds?.length ? selection.endpointExcludeIds : undefined,
        window_start: start.toISOString(),
        window_end: end.toISOString(),
        reboot_policy: config.rebootPolicy,
        max_concurrency: config.maxConcurrency,
        canary_count: config.canaryCount,
        stop_on_failure: config.stopOnFailure,
        name: config.name.trim() || "Update deployment",
      },
    };
  }

  async function runPreview() {
    if (previewLoading) return;
    const built = buildPreviewRequest();
    if (!built.request) {
      setFormError(built.error || "Check the deployment configuration.");
      return;
    }
    setPreviewLoading(true);
    setPreviewError(null);
    setFormError("");
    setConfirmError("");
    setConflict(null);
    setShareLink("");
    try {
      const res = await api.createDeploymentPreview(built.request);
      setPreview(res);
      setStep(3);
      focusStep();
    } catch (err) {
      setPreviewError(err instanceof ApiError ? err : new ApiError(0, "preview_error", friendlyError(err, "Could not create the deployment preview")));
      errorRef.current?.focus();
    } finally {
      setPreviewLoading(false);
    }
  }

  function goBackToStep(targetStep: 1 | 2) {
    setFormError("");
    setPreviewError(null);
    setConfirmError("");
    setConflict(null);
    setShareLink("");
    setStep(targetStep);
    focusStep();
  }

  async function confirm() {
    if (!preview || confirmingRef.current) return;
    if (!canApprove) return;
    if (preview.blockers.length > 0 || preview.expired || conflict) return;
    if (Date.parse(preview.expires_at) <= Date.now()) return;
    confirmingRef.current = true;
    setSubmitting(true);
    setConfirmError("");
    try {
      const m = preview.manifest;
      const result = await api.confirmDeploymentPreview(m.id, {
        manifest_digest: m.digest || preview.manifest_digest,
        window_start: m.schedule.window_start,
        window_end: m.schedule.window_end,
        ...(m.schedule.scheduled_for ? { scheduled_for: m.schedule.scheduled_for } : {}),
        reboot_policy: m.schedule.reboot_policy,
      });
      push(
        result.idempotent
          ? "This deployment was already confirmed. Opening the existing deployment."
          : `Deployment approved for ${pluralize(result.operation_ids.length, "operation")} in campaign ${result.campaign_id}.`,
        "success",
      );
      onCommitted?.(result);
      onOpenChange(false);
      navigate(`/deployments?campaign=${encodeURIComponent(result.campaign_id)}`);
    } catch (err) {
      if (err instanceof ApiError) {
        const parsed = conflictFromData(err.data);
        const code = parsed.code || err.code;
        const blockingCodes = new Set([
          "preview_stale", "preview_already_confirmed", "manifest_digest_mismatch", "preview_expired",
          "schedule_expired", "window_exceeds_manifest_expiry", "managed_execution_disabled",
          "manifest_integrity_failed", "no_eligible_targets", "preview_confirmation_in_progress",
        ]);
        if (code === "preview_stale") {
          setConflict({ code, message: parsed.message || err.message, diff: parsed.diff });
        } else if (blockingCodes.has(code)) {
          setConflict({ code, message: parsed.message || err.message, existingDeploymentId: parsed.existingDeploymentId });
        } else {
          setConfirmError(parsed.message || friendlyError(err, "Could not approve the deployment. Your configuration is unchanged."));
        }
      } else {
        setConfirmError(friendlyError(err, "Could not approve the deployment. Your configuration is unchanged."));
      }
      errorRef.current?.focus();
    } finally {
      confirmingRef.current = false;
      setSubmitting(false);
    }
  }

  async function requestApproval() {
    if (!preview || preview.blockers.length > 0 || conflict || preview.expired) return;
    const link = `${window.location.origin}/deployments/review?preview=${encodeURIComponent(preview.manifest.id)}`;
    const outcome = await copyText(link);
    setShareLink(link);
    push(
      outcome === "copied"
        ? "Approval request link copied. No deployment was created; an administrator must review and approve this preview."
        : "Approval request link is shown below. Copy it and ask an administrator to review and approve; no deployment was created.",
      "success",
    );
  }

  function cancel() {
    onOpenChange(false);
  }

  const nowPastExpiry = preview ? preview.expired || Date.parse(preview.expires_at) <= Date.now() : false;
  const blockers = useMemo(() => {
    if (!preview) return [];
    const out = [...(preview.blockers ?? [])];
    if (!managedEnabled && !out.includes("managed_execution_disabled")) out.push("managed_execution_disabled");
    if (!preview.confirmable && out.length === 0) out.push("preview_not_confirmable");
    return out;
  }, [preview, managedEnabled]);
  const finalReason = (() => {
    if (!preview) return "";
    if (submitting) return "Approval is in progress. Do not close this window.";
    if (conflict?.code === "preview_stale") return "The preview changed. Create a fresh preview and review it again before approving.";
    if (conflict?.code === "preview_already_confirmed") return "This preview was already confirmed.";
    if (nowPastExpiry) return "The preview has expired. Create a fresh preview before approving.";
    if (blockers.length > 0) return humanBlocker(blockers[0]);
    if (!managedEnabled) return managedReason;
    if (!canApprove) return "An administrator must approve this immutable preview. Request approval only shares the read-only preview; it creates no operations or tasks.";
    return `Approving creates ${pluralize(preview.manifest.targets.length, "operation")} in one campaign, assigned to the patchops queue and bound to the UTC window above.`;
  })();

  const scopeModeText = (source: DeploymentWizardSelection, resolvedSel: ResolvedSelection) => {
    if (source.source === "shared") return "Shared read-only preview";
    const updateLabel = source.source === "endpoints" || source.source === "fix-plan"
      ? (config.updateMode === "all" && !source.updateIds?.length && source.source !== "fix-plan" ? "all offered updates" : "filtered updates")
      : resolvedSel.updateMode === "explicit" ? "explicit selection" : "all matching filter";
    const endpointLabel = resolvedSel.endpointMode === "explicit"
      ? "explicit selection"
      : source.source === "updates" || source.source === "endpoints" || source.source === "fix-plan"
        ? "all matching filter"
        : config.endpointMode === "filter" ? "filtered endpoints" : "all endpoints";
    return `Updates: ${updateLabel} · Endpoints: ${endpointLabel}`;
  };

  const zeroUpdateMatches = Boolean(resolved.updateFilter) && updateCount === 0;
  const zeroEndpointMatches = Boolean(resolved.endpointFilter) && endpointCount === 0;
  const step1BlockedReason = !resolved.updateIds && !resolved.updateFilter
    ? "Select updates in Updates or configure an update filter."
    : !resolved.endpointIds && !resolved.endpointFilter
      ? "Select endpoints in Endpoints or configure an endpoint filter."
      : zeroUpdateMatches ? "No updates match the current update filter." : zeroEndpointMatches ? "No endpoints match the current endpoint filter." : "";

  return (
    <WizardShell open={open} onOpenChange={onOpenChange} busy={submitting}>
      {selection.previewId && step === 3 && previewLoading && !preview ? <LoadingBlock label="Loading shared deployment preview" /> : null}
      {selection.previewId && previewError && step === 3 ? (
        <ErrorState title="Could not load the shared preview" message={previewError.message} onRetry={() => void startSharedPreview(selection.previewId!)} />
      ) : null}

      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <StepIndicator step={step} />
          <span className="text-xs text-muted">{scopeModeText(selection, resolved)}</span>
        </div>

        {!managedEnabled && patchStatus.data ? (
          <Banner tone="warn" title="Managed patch execution is disabled on this server">
            You can still create a read-only preview, but approval is blocked until an administrator enables managed execution. No operations or tasks can be created.
          </Banner>
        ) : null}
        {patchStatus.data && managedEnabled && (patchStatus.data.participating_endpoints ?? 0) === 0 ? (
          <Banner tone="info" title="No endpoint is currently patch-capable">
            Endpoints remain visible in the preview with exclusion reasons until the managed-patching opt-in, privileged service and update source checks pass.
          </Banner>
        ) : null}
        {formError ? (
          <div ref={errorRef} tabIndex={-1} role="alert" className="rounded-lg border border-critical/30 bg-critical-soft p-3 text-sm">
            <p className="font-semibold text-critical">Check the configuration</p>
            <p className="mt-1 text-fg">{formError}</p>
          </div>
        ) : null}
        {confirmError ? (
          <div ref={errorRef} tabIndex={-1} role="alert" className="space-y-2 rounded-lg border border-critical/30 bg-critical-soft p-3 text-sm">
            <p className="font-semibold text-critical">Approval failed — your configuration is retained</p>
            <p className="text-fg">{confirmError}</p>
            <Button size="sm" variant="secondary" onClick={() => void confirm()} disabled={submitting}>Retry approval</Button>
          </div>
        ) : null}

        {step === 1 ? (
          <div className="space-y-4">
            <h2 ref={stepHeadingRef} tabIndex={-1} className="text-base font-semibold outline-none">
              1. Confirm updates and endpoints
            </h2>
            <p className="text-sm leading-5 text-muted">
              The server resolves every selected update against current offered-update evidence. The preview lists exact eligible targets and every excluded endpoint with its reason; nothing is queued here.
            </p>
            <div className="grid gap-3 lg:grid-cols-2">
              <section className="space-y-2 rounded-md border border-border bg-surface-2 p-3" aria-labelledby="wizard-updates-scope">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 id="wizard-updates-scope" className="text-sm font-semibold">Updates</h3>
                  <Badge className="border-accent/30 bg-accent-soft text-accent">
                    {resolved.updateMode === "explicit" ? "Explicit selection" : "All matching filter"}
                  </Badge>
                  {selection.updateExcludeIds?.length ? <Badge className="border-border bg-surface text-muted">{selection.updateExcludeIds.length} excluded</Badge> : null}
                </div>
                <p className="text-xs text-muted">
                  {resolved.updateMode === "explicit"
                    ? `${pluralize(resolved.updateIds?.length ?? 0, "update")} explicitly selected.`
                    : `${updateCount === null ? "Counting" : `${pluralize(updateCount, "update")}`} match the current filter${countsLoading ? "…" : "."}`}
                </p>
                {resolved.updateMode === "filter" ? (
                  <p className="break-words rounded-md border border-border bg-surface px-2 py-1.5 text-xs text-muted">
                    {filterSummary(resolved.updateFilter)}
                  </p>
                ) : explicitUpdates.length > 0 ? (
                  <ul className="space-y-1 text-xs">
                    {explicitUpdates.slice(0, 6).map((item) => (
                      <li key={item.id} className="truncate">{updateLabel(item)} <span className="text-muted">· {item.endpoint_count} endpoint{item.endpoint_count === 1 ? "" : "s"}</span></li>
                    ))}
                    {(resolved.updateIds?.length ?? 0) > 6 ? <li className="text-muted">+{pluralize((resolved.updateIds?.length ?? 0) - 6, "more update")} in the exact preview</li> : null}
                  </ul>
                ) : null}
                {selection.source !== "updates" && selection.source !== "fix-plan" ? (
                  <div className="space-y-2 border-t border-border pt-2">
                    <Field label="Update scope" htmlFor="wizard-update-mode">
                      <Select id="wizard-update-mode" value={config.updateMode} onChange={(e) => updateConfig("updateMode", e.target.value as "all" | "filter")}>
                        <option value="all">All offered updates</option>
                        <option value="filter">Filter updates</option>
                      </Select>
                    </Field>
                    {config.updateMode === "filter" ? (
                      <div className="grid gap-2 sm:grid-cols-2">
                        <Field label="Update search" htmlFor="wizard-update-q" className="sm:col-span-2">
                          <Input id="wizard-update-q" value={config.updateQuery} onChange={(e) => updateConfig("updateQuery", e.target.value)} placeholder="Package, KB, CVE or title…" />
                        </Field>
                        <Field label="Update severity" htmlFor="wizard-update-severity">
                          <Select id="wizard-update-severity" value={config.updateSeverity} onChange={(e) => updateConfig("updateSeverity", e.target.value)}>
                            <option value="">Any severity</option>
                            <option value="critical">Critical</option>
                            <option value="high">High</option>
                            <option value="medium">Medium</option>
                            <option value="low">Low</option>
                            <option value="unknown">Unknown</option>
                          </Select>
                        </Field>
                        <Field label="Update platform" htmlFor="wizard-update-platform">
                          <Select id="wizard-update-platform" value={config.updatePlatform} onChange={(e) => updateConfig("updatePlatform", e.target.value)}>
                            <option value="">Any platform</option>
                            <option value="debian">Debian / Ubuntu</option>
                            <option value="rhel">RHEL / Rocky</option>
                            <option value="windows">Windows</option>
                          </Select>
                        </Field>
                      </div>
                    ) : (
                      <p className="text-xs text-muted">All offered updates are considered; the preview intersects them with the selected endpoints and shows every exclusion.</p>
                    )}
                  </div>
                ) : (
                  <p className="text-xs text-muted">
                    {selection.source === "updates" ? "Change the selection or filters in Updates to alter this side." : "This Fix Plan action was matched to the exact offered update catalog identity."}
                  </p>
                )}
              </section>

              <section className="space-y-2 rounded-md border border-border bg-surface-2 p-3" aria-labelledby="wizard-endpoints-scope">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 id="wizard-endpoints-scope" className="text-sm font-semibold">Endpoints</h3>
                  <Badge className="border-accent/30 bg-accent-soft text-accent">
                    {resolved.endpointMode === "explicit" ? "Explicit selection" : "All matching filter"}
                  </Badge>
                  {selection.endpointExcludeIds?.length ? <Badge className="border-border bg-surface text-muted">{selection.endpointExcludeIds.length} excluded</Badge> : null}
                </div>
                <p className="text-xs text-muted">
                  {resolved.endpointMode === "explicit"
                    ? `${pluralize(resolved.endpointIds?.length ?? 0, "endpoint")} explicitly selected.`
                    : `${endpointCount === null ? "Counting" : pluralize(endpointCount, "endpoint")} match the current filter${countsLoading ? "…" : "."}`}
                </p>
                {resolved.endpointMode === "filter" ? (
                  <p className="break-words rounded-md border border-border bg-surface px-2 py-1.5 text-xs text-muted">
                    {filterSummary(resolved.endpointFilter)}
                  </p>
                ) : (
                  <p className="text-xs text-muted">Actual hostnames and exclusion reasons are listed in the read-only preview.</p>
                )}
                {selection.source === "updates" ? (
                  <div className="space-y-2 border-t border-border pt-2">
                    <Field label="Endpoint scope" htmlFor="wizard-endpoint-mode">
                      <Select id="wizard-endpoint-mode" value={config.endpointMode} onChange={(e) => updateConfig("endpointMode", e.target.value as "all" | "filter")}>
                        <option value="all">All endpoints</option>
                        <option value="filter">Filter endpoints</option>
                      </Select>
                    </Field>
                    {config.endpointMode === "filter" ? (
                      <div className="grid gap-2 sm:grid-cols-2">
                        <Field label="Endpoint search" htmlFor="wizard-endpoint-q" className="sm:col-span-2">
                          <Input id="wizard-endpoint-q" value={config.endpointQuery} onChange={(e) => updateConfig("endpointQuery", e.target.value)} placeholder="Hostname, ID or OS…" />
                        </Field>
                        <Field label="Operating system" htmlFor="wizard-endpoint-os">
                          <Select id="wizard-endpoint-os" value={config.endpointOS} onChange={(e) => updateConfig("endpointOS", e.target.value)}>
                            <option value="">Any OS</option>
                            <option value="windows">Windows</option>
                            <option value="debian">Debian / Ubuntu</option>
                            <option value="rhel">RHEL / Rocky</option>
                            <option value="macos">macOS</option>
                            <option value="other">Other</option>
                          </Select>
                        </Field>
                        <Field label="Connectivity" htmlFor="wizard-endpoint-connectivity">
                          <Select id="wizard-endpoint-connectivity" value={config.endpointConnectivity} onChange={(e) => updateConfig("endpointConnectivity", e.target.value)}>
                            <option value="">Any connectivity</option>
                            <option value="online">Online</option>
                            <option value="offline">Offline</option>
                            <option value="unknown">Unknown</option>
                          </Select>
                        </Field>
                        <Field label="Freshness" htmlFor="wizard-endpoint-freshness">
                          <Select id="wizard-endpoint-freshness" value={config.endpointFreshness} onChange={(e) => updateConfig("endpointFreshness", e.target.value)}>
                            <option value="">Any freshness</option>
                            <option value="fresh">Fresh</option>
                            <option value="stale">Stale</option>
                            <option value="unknown">Unknown</option>
                          </Select>
                        </Field>
                        <Field label="Patch status" htmlFor="wizard-endpoint-patch">
                          <Select id="wizard-endpoint-patch" value={config.endpointPatchStatus} onChange={(e) => updateConfig("endpointPatchStatus", e.target.value)}>
                            <option value="">Any patch status</option>
                            <option value="eligible">Eligible</option>
                            <option value="blocked">Blocked</option>
                            <option value="stale">Stale</option>
                            <option value="unavailable">Unavailable</option>
                            <option value="no_updates">No updates</option>
                            <option value="unknown">Unknown</option>
                          </Select>
                        </Field>
                        <Field label="Lifecycle" htmlFor="wizard-endpoint-lifecycle">
                          <Select id="wizard-endpoint-lifecycle" value={config.endpointLifecycle} onChange={(e) => updateConfig("endpointLifecycle", e.target.value)}>
                            <option value="">Any lifecycle</option>
                            <option value="active">Enrolled active</option>
                            <option value="scan_only">Scan-only</option>
                            <option value="revoked">Revoked</option>
                            <option value="decommissioned">Decommissioned</option>
                          </Select>
                        </Field>
                        <GroupSelect
                          id="wizard-endpoint-group"
                          value={config.endpointGroup}
                          onChange={(value) => updateConfig("endpointGroup", value)}
                          label="Endpoint group"
                          allLabel="Any group"
                        />
                      </div>
                    ) : (
                      <p className="text-xs text-muted">All canonical endpoints are considered; offline, scan-only, opt-out, stale and unsupported endpoints appear in the preview with exact exclusion reasons.</p>
                    )}
                  </div>
                ) : (
                  <p className="text-xs text-muted">
                    {selection.source === "endpoints" ? "Change the selection or filters in Endpoints to alter this side." : "Endpoint scope is fixed for this entry point."}
                  </p>
                )}
              </section>
            </div>
            {step1BlockedReason ? (
              <p className="text-xs text-high" id="wizard-scope-reason">{step1BlockedReason}</p>
            ) : null}
            <div className="sticky bottom-0 -mx-5 -mb-4 flex flex-wrap items-center gap-2 border-t border-border bg-surface px-5 py-3">
              <Button variant="ghost" onClick={cancel}>Cancel</Button>
              <Button
                variant="primary"
                className="ml-auto"
                onClick={() => { setFormError(""); setStep(2); focusStep(); }}
                disabled={Boolean(step1BlockedReason)}
                aria-describedby={step1BlockedReason ? "wizard-scope-reason" : undefined}
              >
                Continue to schedule <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </Button>
            </div>
          </div>
        ) : null}

        {step === 2 ? (
          <div className="space-y-4">
            <h2 ref={stepHeadingRef} tabIndex={-1} className="text-base font-semibold outline-none">
              2. Schedule and reboot
            </h2>
            {previewError ? (
              <div ref={errorRef} tabIndex={-1}>
                <ErrorState
                  title="Could not create the deployment preview"
                  message={previewError.message}
                  onRetry={() => void runPreview()}
                />
              </div>
            ) : null}
            <div className="grid gap-3 lg:grid-cols-2">
              <Field label="Deployment name" htmlFor="wizard-name" hint="Shown in the deployment history and audit log.">
                <Input id="wizard-name" value={config.name} onChange={(e) => updateConfig("name", e.target.value)} maxLength={160} />
              </Field>
              <Field label="Reboot policy" htmlFor="wizard-reboot" hint={rebootPolicyLabel(config.rebootPolicy)}>
                <Select id="wizard-reboot" value={config.rebootPolicy} onChange={(e) => updateConfig("rebootPolicy", e.target.value)}>
                  <option value="manual">Manual — administrator restarts when ready</option>
                  <option value="defer">Defer — never restart automatically</option>
                  <option value="automatic">Automatic — allow restart inside the window</option>
                </Select>
              </Field>
            </div>
            {config.rebootPolicy === "automatic" ? (
              <Banner tone="warn" title="Automatic restart is enabled">
                The endpoint agent may restart a target inside the authorized maintenance window when a healthy install reports that a restart is required. Manual is the safe default for most maintenance.
              </Banner>
            ) : null}
            <fieldset className="space-y-2 rounded-md border border-border p-3">
              <legend className="px-1 text-sm font-semibold">Maintenance window</legend>
              <div className="flex flex-wrap gap-2" role="group" aria-label="Schedule mode">
                <Button
                  size="sm"
                  variant={config.scheduleMode === "now" ? "primary" : "secondary"}
                  aria-pressed={config.scheduleMode === "now"}
                  onClick={() => updateConfig("scheduleMode", "now")}
                >
                  <Clock className="h-3.5 w-3.5" aria-hidden="true" /> Run now
                </Button>
                <Button
                  size="sm"
                  variant={config.scheduleMode === "later" ? "primary" : "secondary"}
                  aria-pressed={config.scheduleMode === "later"}
                  onClick={() => updateConfig("scheduleMode", "later")}
                >
                  <CalendarClock className="h-3.5 w-3.5" aria-hidden="true" /> Schedule for later
                </Button>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                {config.scheduleMode === "later" ? (
                  <Field label={`Window starts (local time, ${zone})`} htmlFor="wizard-start">
                    <Input id="wizard-start" type="datetime-local" value={config.startLocal} onChange={(e) => updateConfig("startLocal", e.target.value)} />
                  </Field>
                ) : (
                  <div className="rounded-md border border-border bg-surface-2 p-2.5 text-xs">
                    <p className="font-semibold">Run now</p>
                    <p className="mt-1 text-muted">The server opens a bounded maintenance window from the approval time for the duration below. It is not open-ended.</p>
                  </div>
                )}
                <Field label="Window duration (minutes)" htmlFor="wizard-duration" hint="Bounded window; the preview and confirmation use the exact UTC start and end shown in review.">
                  <Input
                    id="wizard-duration"
                    type="number"
                    min={1}
                    max={1440}
                    value={config.durationMinutes}
                    onChange={(e) => updateConfig("durationMinutes", Number(e.target.value) || 0)}
                  />
                </Field>
              </div>
              {config.scheduleMode === "later" && config.startLocal ? (
                <p className="text-xs text-muted">
                  Local start: {formatLocalDateTime(new Date(config.startLocal).toISOString())} ({zone}) · UTC: {formatUTC(new Date(config.startLocal).toISOString())}
                </p>
              ) : null}
            </fieldset>
            <Collapsible
              title="Advanced canary and concurrency"
              summary={`max concurrency ${config.maxConcurrency} · canary endpoints ${config.canaryCount} · stop on failure ${config.stopOnFailure ? "on" : "off"}`}
            >
              <div className="grid gap-3 sm:grid-cols-3">
                <Field label="Max concurrency" htmlFor="wizard-concurrency" hint="Maximum endpoints active in one batch.">
                  <Input
                    id="wizard-concurrency"
                    type="number"
                    min={1}
                    max={100}
                    value={config.maxConcurrency}
                    onChange={(e) => updateConfig("maxConcurrency", Number(e.target.value) || 0)}
                  />
                </Field>
                <Field label="Canary endpoints" htmlFor="wizard-canary" hint="Distinct endpoints in the first batch; later batches start after canary health and verification.">
                  <Input
                    id="wizard-canary"
                    type="number"
                    min={0}
                    max={100}
                    value={config.canaryCount}
                    onChange={(e) => updateConfig("canaryCount", Number(e.target.value) || 0)}
                  />
                </Field>
                <label className="flex items-start gap-2 pt-6 text-sm">
                  <input
                    type="checkbox"
                    className="mt-0.5 h-4 w-4"
                    checked={config.stopOnFailure}
                    onChange={(e) => updateConfig("stopOnFailure", e.target.checked)}
                  />
                  <span>Stop later batches on failure</span>
                </label>
              </div>
              <p className="mt-2 text-xs leading-5 text-muted">
                At least one canary endpoint is recommended. A failed health check or verification outcome always stops later batches. Critical restart and rollback impact stays visible in the review step.
              </p>
            </Collapsible>
            <p className="text-xs leading-5 text-muted">
              Missed-window and expiry rules: the maintenance window must end before or at the preview expiry. If the window passes, the preview expires, or evidence changes before approval, nothing is installed and a fresh preview is required.
            </p>
            <div className="sticky bottom-0 -mx-5 -mb-4 flex flex-wrap items-center gap-2 border-t border-border bg-surface px-5 py-3">
              <Button variant="ghost" onClick={() => goBackToStep(1)} disabled={previewLoading}>
                <ArrowLeft className="h-4 w-4" aria-hidden="true" /> Back
              </Button>
              <Button variant="ghost" onClick={cancel} disabled={previewLoading}>Cancel</Button>
              <Button variant="primary" className="ml-auto" onClick={() => void runPreview()} disabled={previewLoading}>
                {previewLoading ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <ArrowRight className="h-4 w-4" aria-hidden="true" />}
                {previewLoading ? "Creating read-only preview…" : "Preview deployment"}
              </Button>
            </div>
          </div>
        ) : null}

        {step === 3 ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 ref={stepHeadingRef} tabIndex={-1} className="text-base font-semibold outline-none">
                3. Review the read-only server preview
              </h2>
              {selection.previewId ? (
                <Button size="sm" variant="ghost" onClick={() => { onOpenChange(false); navigate("/updates"); }}>
                  Start a new deployment
                </Button>
              ) : null}
            </div>
            {previewLoading && !preview ? <LoadingBlock label="Creating read-only deployment preview" /> : null}
            {previewError ? (
              <ErrorState
                title="Could not create the deployment preview"
                message={previewError.message}
                onRetry={() => {
                  if (selection.previewId) void startSharedPreview(selection.previewId);
                  else void runPreview();
                }}
              />
            ) : null}
            {preview ? (
              <PreviewSection
                manifest={preview.manifest}
                blockers={blockers}
                expired={nowPastExpiry}
                diff={conflict?.diff}
                conflictMessage={conflict?.message}
                onFreshPreview={() => {
                  if (selection.previewId) {
                    onOpenChange(false);
                    navigate("/updates");
                    return;
                  }
                  void runPreview();
                }}
                blockedConflict={Boolean(conflict)}
                allowBack={selection.source !== "shared"}
                refreshing={previewLoading}
                canApprove={canApprove}
                submitting={submitting}
                onBack={() => goBackToStep(2)}
                onCancel={cancel}
                onConfirm={() => void confirm()}
                onRequestApproval={() => void requestApproval()}
                finalReason={finalReason}
                shareLink={shareLink}
              />
            ) : null}
          </div>
        ) : null}
      </div>
    </WizardShell>
  );
}
