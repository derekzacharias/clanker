import {
  Ban,
  Check,
  ChevronLeft,
  ChevronRight,
  Filter,
  Package,
  PauseCircle,
  RotateCcw,
  Search,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  friendlyError,
  type Severity,
  type UpdateCatalogItem,
  type UpdateDetailResponse,
  type UpdateDispositionBulkInput,
  type UpdateDispositionInput,
  type UpdateDispositionSummary,
  type UpdateObservation,
  type UpdateSourceState,
} from "../lib/api";
import { useAsync, useDebouncedValue } from "../lib/useApi";
import { useUrlState } from "../lib/useUrlState";
import { Link } from "../lib/router";
import { formatDate, pluralize, severityClass, severityLabel } from "../lib/format";
import { cn } from "../lib/cn";
import { PageHeader } from "../components/PageHeader";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { Collapsible } from "../components/ui/Collapsible";
import { DetailRow } from "../components/ui/DetailRow";
import { Drawer, Modal } from "../components/ui/Dialog";
import { Banner, EmptyState, ErrorState, LoadingBlock } from "../components/ui/Feedback";
import { Field, Input, Select } from "../components/ui/Field";
import { Table, TableWrap, Td, Th, Tr } from "../components/ui/Table";
import { useToast } from "../components/ui/Toast";
import { KevBadge } from "../components/badges";
import { DeploymentWizard } from "../components/DeploymentWizard";
import { GroupSelect } from "../components/GroupSelect";
import { updateFilterFromParams, type DeploymentWizardSelection } from "../lib/deploymentPreview";

const PAGE_SIZE = 25;
const OPTIONAL_COLUMNS = [
  { id: "cve", label: "CVE / KEV" },
  { id: "deadline", label: "Deadline" },
  { id: "source", label: "Source" },
] as const;

type DispositionState = "pending" | "approved" | "held" | "declined";

function listParam(raw: string | null): string[] {
  return (raw ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function displayTarget(item: UpdateCatalogItem): string {
  if (item.kb) return item.kb;
  return item.target_version || item.target_build || item.target_version || item.update_id;
}

function displayTitle(item: UpdateCatalogItem): string {
  return item.title || `${item.package_name || item.update_id} ${displayTarget(item)}`;
}

function severityValue(raw: string): Severity {
  const s = raw.toLowerCase();
  if (s === "critical" || s === "high" || s === "medium" || s === "low" || s === "none") return s;
  return "unknown";
}

function dispositionLabel(state: string, expired = false): string {
  if (expired) return "Review due";
  switch (state) {
    case "approved":
      return "Approved";
    case "held":
      return "Held";
    case "declined":
      return "Declined";
    case "mixed":
      return "Mixed";
    case "pending":
      return "Pending approval";
    default:
      return state ? state.replaceAll("_", " ") : "Pending approval";
  }
}

function dispositionTone(state: string, expired = false): string {
  if (expired) return "border-high/35 bg-high-soft text-high";
  switch (state) {
    case "approved":
      return "border-low/35 bg-low-soft text-low";
    case "held":
      return "border-high/35 bg-high-soft text-high";
    case "declined":
      return "border-border-strong bg-surface-2 text-muted";
    case "mixed":
      return "border-medium/40 bg-medium-soft text-medium";
    default:
      return "border-medium/35 bg-medium-soft text-medium";
  }
}

function DispositionBadge({ disposition }: { disposition: UpdateDispositionSummary }) {
  const expired = Boolean(disposition.expired);
  const label = disposition.mixed ? "Mixed scope decisions" : dispositionLabel(disposition.state, expired);
  return (
    <span className="inline-flex flex-col gap-0.5">
      <Badge className={dispositionTone(disposition.state, expired)}>
        {disposition.state === "approved" ? <Check className="h-3 w-3" aria-hidden="true" /> : null}
        {disposition.state === "held" ? <PauseCircle className="h-3 w-3" aria-hidden="true" /> : null}
        {disposition.state === "declined" ? <Ban className="h-3 w-3" aria-hidden="true" /> : null}
        {label}
      </Badge>
      {expired ? (
        <span className="text-[0.6875rem] text-high">
          {disposition.expired_reason === "review_due" ? "Review date passed" : "Decision expired"} · effective pending
        </span>
      ) : null}
    </span>
  );
}

function stateLabel(state: string): string {
  switch (state) {
    case "offered":
      return "Offered";
    case "excluded":
      return "Excluded";
    case "hidden":
      return "Hidden";
    case "installed":
      return "Installed";
    case "superseded":
      return "Superseded";
    case "unknown":
      return "Unknown";
    default:
      return state ? state.replaceAll("_", " ") : "Unknown";
  }
}

function sourceStatusLabel(status: string): string {
  switch (status) {
    case "fresh_complete":
      return "Fresh and complete";
    case "stale":
      return "Stale metadata";
    case "partial":
      return "Partial metadata";
    case "unreachable":
      return "Source unreachable";
    case "unsupported":
      return "Unsupported source";
    case "unknown":
      return "Unknown";
    default:
      return status ? status.replaceAll("_", " ") : "Unknown";
  }
}

function observationEligibility(obs: UpdateObservation): { eligible: boolean; label: string } {
  if (obs.eligible_for_deployment) return { eligible: true, label: "Eligible for patching" };
  if (obs.state !== "offered") return { eligible: false, label: `Not eligible: update is ${stateLabel(obs.state).toLowerCase()}` };
  if (obs.source_status && obs.source_status !== "fresh_complete") {
    return { eligible: false, label: `Not eligible: ${sourceStatusLabel(obs.source_status).toLowerCase()}` };
  }
  if (obs.blocked_reason) return { eligible: false, label: `Not eligible: ${obs.blocked_reason.replaceAll("_", " ")}` };
  return { eligible: false, label: "Not eligible: no current evidence" };
}

function SelectionCheckbox({
  checked,
  indeterminate = false,
  onChange,
  label,
}: {
  checked: boolean;
  indeterminate?: boolean;
  onChange: () => void;
  label: string;
}) {
  const ref = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = indeterminate;
  }, [indeterminate]);
  return (
    <input
      ref={ref}
      type="checkbox"
      checked={checked}
      onChange={onChange}
      aria-label={label}
      className="h-4 w-4 cursor-pointer rounded border-border-strong accent-accent focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
    />
  );
}

type DispositionTarget =
  | { kind: "single"; item: UpdateCatalogItem; id: string; count: number; platforms: string[] }
  | {
      kind: "bulk";
      mode: "explicit_ids" | "all_matching";
      updateIds: string[];
      excludeIds: string[];
      count: number;
      platforms: string[];
      criteria: Record<string, string | number | boolean | undefined>;
    };

function EndpointPicker({
  value,
  label,
  onChange,
}: {
  value: string;
  label: string;
  onChange: (id: string, host: string) => void;
}) {
  const [search, setSearch] = useState("");
  const debounced = useDebouncedValue(search, 200);
  const results = useAsync(
    () => api.endpoints({ q: debounced || undefined, page_size: 25, sort: "host" }),
    [debounced],
  );
  const options = results.data?.items ?? [];
  const selected = options.find((o) => o.id === value);
  return (
    <div className="space-y-2">
      <Field label="Find endpoint" htmlFor="upd-endpoint-search" hint="Search by hostname, then choose one affected endpoint.">
        <Input
          id="upd-endpoint-search"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Hostname or status…"
        />
      </Field>
      <Field label="Endpoint" htmlFor="upd-endpoint-select">
        <Select
          id="upd-endpoint-select"
          value={value}
          onChange={(e) => {
            const chosen = options.find((o) => o.id === e.target.value);
            onChange(e.target.value, chosen?.host ?? "");
          }}
        >
          <option value="">Choose an endpoint</option>
          {value && !selected ? <option value={value}>{label || "Selected endpoint"}</option> : null}
          {options.map((opt) => (
            <option key={opt.id} value={opt.id}>
              {opt.host} · {opt.lifecycle.replaceAll("_", " ")}
            </option>
          ))}
        </Select>
      </Field>
      {results.loading ? <p className="text-xs text-muted">Looking up endpoints…</p> : null}
      {results.error ? (
        <p role="alert" className="text-xs text-critical">
          Could not search endpoints: {results.error.message}
        </p>
      ) : null}
      {!results.loading && !results.error && options.length === 0 ? (
        <p className="text-xs text-muted">No endpoints match that search.</p>
      ) : null}
    </div>
  );
}

function toIsoDateTime(local: string): string | undefined | null {
  if (!local.trim()) return undefined;
  const d = new Date(local);
  if (Number.isNaN(d.getTime())) return null;
  return d.toISOString();
}

function DispositionDialog({
  open,
  actionState,
  target,
  canAdmin,
  initialReason,
  initialReview,
  initialExpires,
  onClose,
  onDone,
}: {
  open: boolean;
  actionState: DispositionState;
  target: DispositionTarget | null;
  canAdmin: boolean;
  initialReason?: string;
  initialReview?: string;
  initialExpires?: string;
  onClose: () => void;
  onDone: (message: string) => void;
}) {
  const [scopeType, setScopeType] = useState<"global" | "platform" | "endpoint">("global");
  const [platformValue, setPlatformValue] = useState("");
  const [endpointId, setEndpointId] = useState("");
  const [endpointHost, setEndpointHost] = useState("");
  const [reason, setReason] = useState(initialReason ?? "");
  const [reviewAt, setReviewAt] = useState(initialReview ?? "");
  const [expiresAt, setExpiresAt] = useState(initialExpires ?? "");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    if (!open) return;
    setScopeType("global");
    setPlatformValue(target?.platforms.length === 1 ? target.platforms[0] : "");
    setEndpointId("");
    setEndpointHost("");
    setReason(initialReason ?? "");
    setReviewAt(initialReview ?? "");
    setExpiresAt(initialExpires ?? "");
    setError("");
    setSubmitting(false);
    // Reset only when the dialog opens or its action target changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, actionState, target?.kind === "single" ? target.id : target?.mode]);
  if (!target) return null;
  const count = target.count;
  const actionVerb = actionState === "approved" ? "Approve" : actionState === "held" ? "Hold" : actionState === "declined" ? "Decline" : "Reset to pending";
  const requiresReason = actionState === "held" || actionState === "declined";
  const reasonMissing = requiresReason && reason.trim().length === 0;
  const platformMissing = scopeType === "platform" && !platformValue;
  const endpointMissing = scopeType === "endpoint" && !endpointId;
  const submitDisabled = submitting || !canAdmin || reasonMissing || platformMissing || endpointMissing;
  const apiPlatforms = Array.from(new Set(["debian", "rhel", "windows", ...(target.platforms ?? [])])).filter(Boolean);

  async function submit() {
    if (!target || submitDisabled) return;
    const review = toIsoDateTime(reviewAt);
    const expires = toIsoDateTime(expiresAt);
    if (review === null || expires === null) {
      setError("Review and expiry dates must be valid dates and times.");
      return;
    }
    const scope: UpdateDispositionInput["scope"] =
      scopeType === "global"
        ? { type: "global" }
        : scopeType === "platform"
          ? { type: "platform", value: platformValue }
          : { type: "endpoint", value: endpointId };
    setSubmitting(true);
    setError("");
    try {
      if (target.kind === "single") {
        const res = await api.setUpdateDisposition(target.id, {
          state: actionState,
          scope,
          reason: reason.trim() || undefined,
          review_at: review,
          expires_at: expires,
        });
        const verb = res.unchanged ? "No change needed" : res.created ? "Recorded" : "Updated";
        onDone(
          `${verb} ${actionState === "pending" ? "pending review" : actionState} for ${displayTitle(target.item)}. No deployment task was created.`,
        );
      } else {
        const body: UpdateDispositionBulkInput = {
          mode: target.mode,
          update_ids: target.mode === "explicit_ids" ? target.updateIds : undefined,
          exclude_ids: target.mode === "all_matching" && target.excludeIds.length ? target.excludeIds : undefined,
          criteria: target.mode === "all_matching" ? target.criteria : undefined,
          state: actionState,
          scope,
          reason: reason.trim() || undefined,
          review_at: review,
          expires_at: expires,
        };
        const res = await api.bulkUpdateDispositions(body);
        onDone(
          `${actionVerb} complete: ${res.total} update${res.total === 1 ? "" : "s"} selected (${res.created} recorded, ${res.updated} updated, ${res.unchanged} unchanged). No deployment tasks were created.`,
        );
      }
    } catch (err) {
      setError(friendlyError(err, "The update disposition could not be saved."));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Modal
      open={open}
      onOpenChange={(next) => {
        if (!next && !submitting) onClose();
      }}
      title={`${actionVerb} ${count} update${count === 1 ? "" : "s"}`}
      description="Record an update disposition. This is not deployment authorization and never creates a patch task or campaign."
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={submitting}>
            Cancel
          </Button>
          <Button variant={actionState === "declined" ? "danger" : "primary"} onClick={submit} disabled={submitDisabled}>
            {submitting ? "Saving…" : `${actionVerb} ${count} update${count === 1 ? "" : "s"}`}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {!canAdmin ? (
          <Banner tone="warn" title="Administrator role required">
            Your account can review updates, but only an administrator can approve, hold or decline them.
          </Banner>
        ) : null}
        <Field label="Scope" htmlFor="upd-disposition-scope" hint="Scope must match the selected update platform or an affected endpoint. Endpoint groups filter affected endpoints through the group selector; a disposition is still stored per platform or endpoint.">
          <Select id="upd-disposition-scope" value={scopeType} onChange={(e) => setScopeType(e.target.value as typeof scopeType)}>
            <option value="global">All endpoints (global)</option>
            <option value="platform">One platform</option>
            <option value="endpoint">One affected endpoint</option>
          </Select>
        </Field>
        {scopeType === "platform" ? (
          <Field label="Platform" htmlFor="upd-disposition-platform" hint="Every selected update must belong to this platform; otherwise the server rejects the selection before changing anything.">
            <Select id="upd-disposition-platform" value={platformValue} onChange={(e) => setPlatformValue(e.target.value)}>
              <option value="">Choose a platform</option>
              {apiPlatforms.map((p) => (
                <option key={p} value={p}>
                  {p}
                </option>
              ))}
            </Select>
          </Field>
        ) : null}
        {scopeType === "endpoint" ? (
          <>
            <EndpointPicker value={endpointId} label={endpointHost} onChange={(id, host) => { setEndpointId(id); setEndpointHost(host); }} />
            <p className="text-xs text-muted">The endpoint must be affected by every selected update; the server validates this before saving anything.</p>
          </>
        ) : null}
        <Field
          label={requiresReason ? "Reason (required)" : "Reason"}
          htmlFor="upd-disposition-reason"
          hint={requiresReason ? "Explain why this update is held or declined so the next reviewer understands the decision." : "Optional context for the audit trail."}
        >
          <textarea
            id="upd-disposition-reason"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            rows={3}
            maxLength={500}
            className="control-field w-full rounded-control border border-border-strong bg-surface px-3 py-2 text-sm text-fg placeholder:text-subtle focus-visible:border-accent"
            placeholder={requiresReason ? "Why is this update not being applied now?" : "Optional note…"}
          />
        </Field>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Review date (optional)" htmlFor="upd-disposition-review" hint="When due, the decision becomes effectively pending until reviewed again.">
            <Input id="upd-disposition-review" type="datetime-local" value={reviewAt} onChange={(e) => setReviewAt(e.target.value)} />
          </Field>
          <Field label="Expiry date (optional)" htmlFor="upd-disposition-expiry" hint="After expiry the decision is no longer effective.">
            <Input id="upd-disposition-expiry" type="datetime-local" value={expiresAt} onChange={(e) => setExpiresAt(e.target.value)} />
          </Field>
        </div>
        {reasonMissing ? <p className="text-xs text-high">A reason is required when holding or declining an update.</p> : null}
        {error ? <Banner tone="danger" title="Could not save disposition">{error}</Banner> : null}
      </div>
    </Modal>
  );
}

function dispositionCriteria(params: URLSearchParams): Record<string, string | number | boolean | undefined> {
  const out: Record<string, string | number | boolean | undefined> = {};
  const copy = (key: string, target = key) => {
    const value = params.get(key);
    if (value) out[target] = value;
  };
  copy("q");
  copy("platform");
  copy("vendor");
  copy("classification");
  copy("severity");
  copy("source");
  copy("group");
  copy("state");
  copy("disposition");
  copy("kind");
  if (params.get("overdue") === "1") out.overdue = true;
  if (params.get("critical_kev") === "1") out.critical_kev = true;
  if (params.get("kev") === "1") out.kev = true;
  if (["1", "true"].includes(params.get("urgent") ?? "")) out.urgent = true;
  return out;
}

function ObservationRow({ obs }: { obs: UpdateObservation }) {
  const eligibility = observationEligibility(obs);
  const dispLabel = obs.disposition_state
    ? dispositionLabel(obs.disposition_state, Boolean(obs.disposition_expired))
    : "Pending approval";
  return (
    <Tr>
      <Td>
        {obs.canonical_endpoint_id ? (
          <Link
            to={`/endpoints/${encodeURIComponent(obs.canonical_endpoint_id)}?tab=missing-updates`}
            className="font-medium text-accent underline underline-offset-2"
          >
            {obs.host || "Unknown endpoint"}
          </Link>
        ) : (
          <span className="font-medium">{obs.host || "Unknown endpoint"}</span>
        )}
        {obs.endpoint_os ? <span className="block text-xs text-muted">{obs.endpoint_os}</span> : null}
      </Td>
      <Td className="mono text-xs">
        {obs.installed_version || "Not reported"}
        <span className="mx-1 text-subtle" aria-hidden="true">→</span>
        {obs.offered_version || "Not reported"}
      </Td>
      <Td>
        <span className="block">{stateLabel(obs.state)}</span>
        <span className={cn("text-xs", obs.source_status === "fresh_complete" ? "text-muted" : "text-high")}>
          {sourceStatusLabel(obs.source_status)}
        </span>
      </Td>
      <Td>
        <Badge className={eligibility.eligible ? "border-low/35 bg-low-soft text-low" : "border-border-strong bg-surface-2 text-muted"}>
          {eligibility.eligible ? "Eligible" : "Ineligible"}
        </Badge>
        <span className="mt-1 block text-xs text-muted">{eligibility.label}</span>
        {obs.provider === "windows_app" ? (
          <span className="mt-1 block text-xs text-muted">
            {obs.adapter_supported
              ? "Curated adapter supported"
              : `Curated adapter unavailable: ${(obs.adapter_blocked_reason || "not reported").replaceAll("_", " ")}`}
          </span>
        ) : null}
      </Td>
      <Td className="text-xs">
        <Badge className={dispositionTone(obs.disposition_state || "pending", Boolean(obs.disposition_expired))}>{dispLabel}</Badge>
        {obs.disposition_reason ? <span className="mt-1 block text-muted">{obs.disposition_reason}</span> : null}
      </Td>
    </Tr>
  );
}

function UpdateDetailDrawer({
  updateId,
  refreshKey,
  canAdmin,
  onClose,
  onAction,
  onReviewDeploy,
}: {
  updateId: string;
  refreshKey: number;
  canAdmin: boolean;
  onClose: () => void;
  onAction: (state: DispositionState, item: UpdateCatalogItem) => void;
  onReviewDeploy: (item: UpdateCatalogItem) => void;
}) {
  const detail = useAsync(() => api.update(updateId), [updateId, refreshKey]);
  const [showAllEndpoints, setShowAllEndpoints] = useState(false);
  useEffect(() => {
    setShowAllEndpoints(false);
  }, [updateId]);
  const open = Boolean(updateId);
  if (!open) return null;
  const loading = detail.loading && !detail.data;
  const data: UpdateDetailResponse | null = detail.data;
  const item = data?.item ?? data;
  const observations = item?.observations ?? [];
  const shownObservations = showAllEndpoints ? observations : observations.slice(0, 100);
  const appObservation = observations.find((obs) => obs.provider === "windows_app");
  const appAdapterText = item?.provider !== "windows_app"
    ? ""
    : appObservation
      ? appObservation.adapter_supported
        ? `${appObservation.update_id || item.update_id} · curated adapter supported`
        : `${appObservation.update_id || item.update_id} · unsupported: ${(appObservation.adapter_blocked_reason || "not reported").replaceAll("_", " ")}`
      : "Unknown — no endpoint adapter capability recorded";
  const sources: UpdateSourceState[] = data?.sources ?? [];
  const dispositions = data?.dispositions ?? [];
  return (
    <Drawer
      open={open}
      onOpenChange={(next) => {
        if (!next) onClose();
      }}
      width="lg"
      title={item ? displayTitle(item) : "Update detail"}
      description={item ? `${item.vendor || "Unknown vendor"} · ${item.platform || "Unknown platform"} · ${item.endpoint_count} affected endpoint${item.endpoint_count === 1 ? "" : "s"}` : "Loading update evidence"}
    >
      {loading ? <LoadingBlock label="Loading update detail" /> : null}
      {detail.error && !loading ? <ErrorState message={detail.error.message} onRetry={detail.reload} /> : null}
      {item && !loading ? (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center gap-2">
            <Badge className={severityClass[severityValue(item.severity)]}>{severityLabel[severityValue(item.severity)]} severity</Badge>
            <DispositionBadge disposition={item.disposition ?? { state: "pending" }} />
            {item.kev ? <KevBadge /> : null}
            {item.overdue ? <Badge className="border-high/35 bg-high-soft text-high">Overdue</Badge> : null}
            {item.expected_restart ? (
              <Badge className="border-medium/40 bg-medium-soft text-medium">
                <RotateCcw className="h-3 w-3" aria-hidden="true" /> Restart required
              </Badge>
            ) : (
              <span className="text-xs text-muted">No restart reported</span>
            )}
            {item.endpoint_count > 0 && item.deployable_endpoint_count < item.endpoint_count ? (
              <Badge className="border-high/35 bg-high-soft text-high">
                {item.deployable_endpoint_count} of {item.endpoint_count} endpoints eligible
              </Badge>
            ) : null}
          </div>
          {item.disposition?.expired ? (
            <Banner tone="warn" title="The recorded decision is not currently effective">
              The {item.disposition.raw_state?.replaceAll("_", " ") || "previous"} decision is {item.disposition.expired_reason === "review_due" ? "due for review" : "expired"} and is treated as pending until reviewed again. It never authorizes execution.
            </Banner>
          ) : null}
          {item.disposition?.mixed ? (
            <Banner tone="info" title="Endpoint-scoped decisions are mixed">
              Some endpoints have a different disposition from others. Review the per-endpoint disposition states below; the whole update is not treated as one state.
            </Banner>
          ) : null}

          <section aria-labelledby="upd-detail-candidate" className="space-y-2">
            <h3 id="upd-detail-candidate" className="text-sm font-semibold">Candidate and source</h3>
            <div className="grid gap-x-6 gap-y-1.5 text-sm sm:grid-cols-2">
              <DetailRow label="Target" value={<span className="mono">{displayTarget(item)}</span>} />
              <DetailRow label="Update" value={<span className="mono">{item.package_name || item.update_id}</span>} />
              <DetailRow label="Vendor" value={item.vendor || "Not reported"} />
              <DetailRow label="Platform" value={item.platform || "Unknown"} />
              <DetailRow label="Source" value={item.source || "Not reported"} />
              <DetailRow label="Published" value={item.release_date ? formatDate(item.release_date) : "Not reported"} />
              <DetailRow label="First seen" value={formatDate(item.first_seen)} />
              <DetailRow label="Last seen" value={formatDate(item.last_seen)} />
              <DetailRow
                label="Deadline"
                value={item.deadline ? <span className={item.overdue ? "text-high" : ""}>{formatDate(item.deadline)}{item.overdue ? " · overdue" : ""}</span> : "No remediation deadline recorded"}
              />
              <DetailRow label="Classification" value={item.classifications?.length ? item.classifications.join(", ") : "Not reported"} />
              {item.provider === "windows_app" ? <DetailRow label="Application adapter" value={appAdapterText} /> : null}
              <DetailRow label="Severity" value={severityLabel[severityValue(item.severity)]} />
              <DetailRow label="Expected restart" value={item.expected_restart ? "Restart required after install" : "No restart reported by the candidate"} />
            </div>
            <div className="overflow-x-auto">
              <Table caption="Update source freshness for this update">
                <thead>
                  <tr>
                    <Th>Endpoint</Th>
                    <Th>Source</Th>
                    <Th>Evidence status</Th>
                    <Th>Observed</Th>
                  </tr>
                </thead>
                <tbody>
                  {sources.length === 0 ? (
                    <tr>
                      <Td colSpan={4} className="text-muted">No source observation is recorded for this update.</Td>
                    </tr>
                  ) : sources.map((src) => (
                    <tr key={`${src.endpoint_id}-${src.provider}-${src.source}`}>
                      <Td>{src.host || src.endpoint_id}</Td>
                      <Td className="text-xs">{src.provider} · {src.source}</Td>
                      <Td>
                        <span className={cn("text-xs", src.status === "fresh_complete" ? "text-muted" : "text-high")}>
                          {sourceStatusLabel(src.status)}
                        </span>
                        {src.reason ? <span className="block text-xs text-muted">{src.reason}</span> : null}
                      </Td>
                      <Td className="text-xs">{src.observed_at ? formatDate(src.observed_at) : "Unknown"}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            </div>
          </section>

          <section aria-labelledby="upd-detail-disposition" className="space-y-2">
            <h3 id="upd-detail-disposition" className="text-sm font-semibold">Disposition</h3>
            <p className="text-xs leading-5 text-muted">
              An update disposition records an approval, hold or decline for review. It does not authorize deployment, create a patch task or resolve CVE risk. Risk acceptance for findings stays in Remediation exceptions.
            </p>
            {dispositions.length > 0 ? (
              <div className="overflow-x-auto">
                <Table caption="Recorded update dispositions">
                  <thead>
                    <tr>
                      <Th>Scope</Th>
                      <Th>State</Th>
                      <Th>Reason</Th>
                      <Th>Review / expiry</Th>
                      <Th>Revision</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {dispositions.map((d) => (
                      <tr key={d.id}>
                        <Td className="text-xs">{d.scope_type === "global" ? "All endpoints" : d.scope_type === "platform" ? `Platform ${d.scope_value}` : `Endpoint ${d.scope_value}`}</Td>
                        <Td>
                          <Badge className={dispositionTone(d.effective_state || d.state, d.expired)}>
                            {dispositionLabel(d.effective_state || d.state, d.expired)}
                          </Badge>
                          {d.expired ? <span className="mt-1 block text-xs text-high">{d.expired_reason === "review_due" ? "Review date passed" : "Expired"}</span> : null}
                        </Td>
                        <Td className="max-w-[14rem] text-xs">{d.reason || "No reason recorded"}</Td>
                        <Td className="text-xs">
                          {d.review_at ? <span className="block">Review: {formatDate(d.review_at)}</span> : null}
                          {d.expires_at ? <span className="block">Expires: {formatDate(d.expires_at)}</span> : null}
                          {!d.review_at && !d.expires_at ? "No review or expiry" : null}
                        </Td>
                        <Td className="text-xs">
                          {d.actor || "Unknown actor"} · v{d.version}
                          <span className="block text-subtle">{d.policy_revision || "No policy revision"}</span>
                        </Td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              </div>
            ) : (
              <p className="rounded-md border border-border bg-surface-2 px-3 py-2 text-xs text-muted">
                Pending approval. No decision is recorded for this exact update revision.
              </p>
            )}
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="primary" size="sm" disabled={!canAdmin} onClick={() => item && onAction("approved", item)}>
                <Check className="h-3.5 w-3.5" aria-hidden="true" /> Approve
              </Button>
              <Button size="sm" disabled={!canAdmin} onClick={() => item && onAction("held", item)}>
                <PauseCircle className="h-3.5 w-3.5" aria-hidden="true" /> Hold
              </Button>
              <Button size="sm" disabled={!canAdmin} onClick={() => item && onAction("declined", item)}>
                <Ban className="h-3.5 w-3.5" aria-hidden="true" /> Decline
              </Button>
              <Button variant="ghost" size="sm" disabled={!canAdmin} onClick={() => item && onAction("pending", item)}>
                Reset to pending
              </Button>
              <Button variant="secondary" size="sm" onClick={() => item && onReviewDeploy(item)}>
                Review &amp; deploy
              </Button>
            </div>
            <p id="upd-review-deploy-reason" className="text-xs leading-5 text-muted">
              {canAdmin
                ? "Review & deploy opens a read-only server preview. Nothing is installed until you approve the frozen manifest in the final step; a disposition alone never authorizes execution."
                : "Only administrators can change update dispositions or approve a deployment. Review & deploy opens a read-only preview you can share for approval; it creates no tasks."}
            </p>
          </section>

          <section aria-labelledby="upd-detail-cves" className="space-y-2">
            <h3 id="upd-detail-cves" className="text-sm font-semibold">CVE associations and risk</h3>
            {item.cves && item.cves.length > 0 ? (
              <div className="flex flex-wrap gap-1.5">
                {item.cves.map((cve) => (
                  <Badge key={cve} className={cn("mono", item.kev_cves?.includes(cve) ? "border-critical/40 bg-critical-soft text-critical" : "border-border bg-surface-2 text-muted")}>
                    {cve}
                    {item.kev_cves?.includes(cve) ? " · KEV" : ""}
                  </Badge>
                ))}
              </div>
            ) : (
              <p className="text-sm text-muted">
                No CVE identifiers were reported for this update. It remains visible as a non-security or CVE-less update with unknown severity where no vendor severity exists.
              </p>
            )}
            <p className="text-xs leading-5 text-muted">
              Holding or declining an update is separate from accepting CVE risk. Risk acceptance is managed per finding in{" "}
              <Link to="/remediation?tab=exceptions" className="text-accent underline underline-offset-2">Remediation exceptions</Link>.
            </p>
          </section>

          <section aria-labelledby="upd-detail-endpoints" className="space-y-2">
            <h3 id="upd-detail-endpoints" className="text-sm font-semibold">
              Affected endpoints ({item.endpoint_count})
            </h3>
            <p className="text-xs text-muted">
              Eligible endpoints have fresh complete evidence and an offered candidate. Ineligible endpoints show the blocking reason; unknown evidence is never treated as eligible.
            </p>
            {observations.length === 0 ? (
              <p className="rounded-md border border-border bg-surface-2 px-3 py-2 text-xs text-muted">
                No endpoint observation is recorded for this update.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <Table caption="Affected endpoints and eligibility for this update">
                  <thead>
                    <tr>
                      <Th>Endpoint</Th>
                      <Th>Installed → offered</Th>
                      <Th>Evidence</Th>
                      <Th>Eligibility</Th>
                      <Th>Disposition</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {shownObservations.map((obs) => (
                      <ObservationRow key={`${obs.endpoint_id}-${obs.catalog_id}`} obs={obs} />
                    ))}
                  </tbody>
                </Table>
              </div>
            )}
            {observations.length > 100 ? (
              <p className="text-xs text-muted">
                Showing {shownObservations.length} of {observations.length} endpoints.{" "}
                {!showAllEndpoints ? (
                  <button type="button" className="text-accent underline underline-offset-2" onClick={() => setShowAllEndpoints(true)}>
                    Show all {observations.length} endpoints
                  </button>
                ) : (
                  <button type="button" className="text-accent underline underline-offset-2" onClick={() => setShowAllEndpoints(false)}>
                    Show fewer endpoints
                  </button>
                )}
              </p>
            ) : null}
          </section>

          <Collapsible title="Technical details" summary="Update identity, versions and evidence metadata">
            <div className="grid gap-x-6 gap-y-1.5 text-xs sm:grid-cols-2">
              <DetailRow label="Update ID" value={<span className="mono">{item.update_id}</span>} />
              <DetailRow label="Revision" value={<span className="mono">{item.revision || "Not reported"}</span>} />
              <DetailRow label="Package" value={<span className="mono">{item.package_name || "Not reported"}</span>} />
              <DetailRow label="Architecture" value={item.architecture || "Not reported"} />
              <DetailRow label="Target version" value={<span className="mono">{item.target_version || "Not reported"}</span>} />
              <DetailRow label="Target build" value={<span className="mono">{item.target_build || "Not reported"}</span>} />
              <DetailRow label="Product" value={item.product || "Not reported"} />
              <DetailRow label="Provider" value={item.provider || "Not reported"} />
              <DetailRow label="Kind" value={item.kind || "Unknown"} />
              <DetailRow label="Fresh endpoints" value={`${item.fresh_endpoint_count} of ${item.endpoint_count}`} />
              <DetailRow label="Deployable endpoints" value={`${item.deployable_endpoint_count} of ${item.endpoint_count}`} />
              <DetailRow label="Supersedes" value={item.supersedes?.length ? item.supersedes.join(", ") : "None recorded"} />
            </div>
          </Collapsible>
        </div>
      ) : null}
    </Drawer>
  );
}

export default function Updates() {
  const [params, updateParams] = useUrlState();
  const { push } = useToast();
  const access = useAsync(() => api.accessMe(), []);
  const canAdmin = Boolean(access.data?.permissions?.admin);
  const query = params.get("q") ?? "";
  const platform = params.get("platform") ?? "";
  const vendor = params.get("vendor") ?? "";
  const classification = params.get("classification") ?? "";
  const severity = params.get("severity") ?? "";
  const source = params.get("source") ?? "";
  const group = params.get("group") ?? "";
  const state = params.get("state") ?? "";
  const disposition = params.get("disposition") ?? "";
  const kind = params.get("kind") ?? "";
  const overdue = params.get("overdue") === "1";
  const criticalKev = params.get("critical_kev") === "1";
  const kevOnly = params.get("kev") === "1";
  const urgentOnly = ["1", "true"].includes(params.get("urgent") ?? "");
  const sort = params.get("sort") ?? "risk";
  const order = params.get("order") ?? "";
  const page = Math.max(1, Number(params.get("page") ?? "1") || 1);
  const selectedAll = params.get("upd_all") === "1";
  const explicitIds = useMemo(() => listParam(params.get("upd_ids")), [params]);
  const excludedIds = useMemo(() => listParam(params.get("upd_ex")), [params]);
  const wizardOpen = params.get("deploy") === "1";
  const optionalColumns = useMemo(() => new Set(listParam(params.get("cols"))), [params]);
  const openUpdateId = params.get("upd_open") ?? "";
  const [wizardSingle, setWizardSingle] = useState<string | null>(null);
  const wizardSelection = useMemo<DeploymentWizardSelection>(() => {
    const endpointGroup = group && group !== "all" ? group : undefined;
    if (wizardSingle) return { source: "updates", updateIds: [wizardSingle], endpointGroup };
    if (selectedAll) {
      return { source: "updates", updateFilter: updateFilterFromParams(params), updateExcludeIds: [...excludedIds], endpointGroup };
    }
    return { source: "updates", updateIds: [...explicitIds], endpointGroup };
  }, [wizardSingle, selectedAll, params, excludedIds, explicitIds, group]);
  const [searchInput, setSearchInput] = useState(query);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [refreshKey, setRefreshKey] = useState(0);
  const [dialog, setDialog] = useState<{ action: DispositionState; target: DispositionTarget } | null>(null);

  useEffect(() => {
    setSearchInput(query);
  }, [query]);

  const setFilter = useCallback(
    (key: string, value: string | null) => {
      updateParams({
        [key]: value,
        page: null,
        upd_ids: null,
        upd_all: null,
        upd_ex: null,
      });
    },
    [updateParams],
  );

  useEffect(() => {
    if (searchInput === query) return;
    const timer = window.setTimeout(() => setFilter("q", searchInput || null), 200);
    return () => window.clearTimeout(timer);
  }, [searchInput, query, setFilter]);

  const fetcher = useCallback(
    () =>
      api.updates({
        q: query || undefined,
        platform: platform || undefined,
        vendor: vendor || undefined,
        classification: classification || undefined,
        severity: severity || undefined,
        source: source || undefined,
        group: group && group !== "all" ? group : undefined,
        state: state || undefined,
        disposition: disposition || undefined,
        kind: kind || undefined,
        overdue: overdue || undefined,
        critical_kev: criticalKev || undefined,
        kev: kevOnly || undefined,
        urgent: urgentOnly || undefined,
        sort,
        order: order || undefined,
        page,
        page_size: PAGE_SIZE,
      }),
    [query, platform, vendor, classification, severity, source, group, state, disposition, kind, overdue, criticalKev, kevOnly, urgentOnly, sort, order, page, refreshKey],
  );
  const { data, error, loading, reload } = useAsync(fetcher, [fetcher]);

  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const excludedSet = useMemo(() => new Set(excludedIds), [excludedIds]);
  const explicitSet = useMemo(() => new Set(explicitIds), [explicitIds]);
  const selectedCount = selectedAll ? Math.max(0, total - excludedIds.length) : explicitIds.length;
  const pageIds = items.map((item) => item.id);
  const isRowSelected = (id: string) => (selectedAll ? !excludedSet.has(id) : explicitSet.has(id));
  const allPageSelected = items.length > 0 && items.every((item) => isRowSelected(item.id));
  const somePageSelected = items.some((item) => isRowSelected(item.id));

  function toggleRow(id: string) {
    if (selectedAll) {
      const next = new Set(excludedSet);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      updateParams({ upd_ex: Array.from(next).sort().join(",") || null });
    } else {
      const next = new Set(explicitSet);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      updateParams({ upd_ids: Array.from(next).sort().join(",") || null });
    }
  }

  function togglePage() {
    if (selectedAll) {
      const next = new Set(excludedSet);
      if (allPageSelected) pageIds.forEach((id) => next.add(id));
      else pageIds.forEach((id) => next.delete(id));
      updateParams({ upd_ex: Array.from(next).sort().join(",") || null });
    } else {
      const next = new Set(explicitSet);
      if (allPageSelected) pageIds.forEach((id) => next.delete(id));
      else pageIds.forEach((id) => next.add(id));
      updateParams({ upd_ids: Array.from(next).sort().join(",") || null });
    }
  }

  function selectAllMatching() {
    updateParams({ upd_all: "1", upd_ids: null, upd_ex: null });
  }

  function selectPageOnly() {
    updateParams({ upd_all: null, upd_ids: pageIds.join(",") || null, upd_ex: null });
  }

  function clearSelection() {
    updateParams({ upd_ids: null, upd_all: null, upd_ex: null });
  }

  function openWizard(singleUpdateId?: string) {
    setWizardSingle(singleUpdateId ?? null);
    updateParams({ deploy: "1" });
  }

  function closeWizard() {
    setWizardSingle(null);
    updateParams({ deploy: null });
  }

  function toggleColumn(id: string) {
    const next = new Set(optionalColumns);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    updateParams({ cols: Array.from(next).sort().join(",") || null });
  }

  function setPage(next: number) {
    updateParams({ page: next <= 1 ? null : String(next) });
  }

  const activeFilterCount =
    [query, platform, vendor, classification, severity, source, group && group !== "all" ? group : "", state, disposition, kind].filter(Boolean).length +
    (overdue ? 1 : 0) +
    (criticalKev ? 1 : 0) +
    (kevOnly ? 1 : 0) +
    (urgentOnly ? 1 : 0);

  function clearFilters() {
    setSearchInput("");
    updateParams({
      q: null, platform: null, vendor: null, classification: null, severity: null, source: null,
      group: null, state: null, disposition: null, kind: null, overdue: null, critical_kev: null, kev: null,
      urgent: null, sort: null, order: null, page: null, upd_ids: null, upd_all: null, upd_ex: null,
    });
  }

  function openUpdate(id: string) {
    updateParams({ upd_open: id });
  }

  function closeUpdate() {
    updateParams({ upd_open: null });
  }

  function buildBulkTarget(): DispositionTarget {
    const platforms = Object.keys(data?.counts.by_platform ?? {});
    if (selectedAll) {
      return {
        kind: "bulk",
        mode: "all_matching",
        updateIds: [],
        excludeIds: [...excludedIds],
        count: selectedCount,
        platforms,
        criteria: dispositionCriteria(params),
      };
    }
    const selectedItems = items.filter((item) => explicitSet.has(item.id));
    const selectedPlatforms = Array.from(new Set(selectedItems.map((item) => item.platform).filter(Boolean)));
    return {
      kind: "bulk",
      mode: "explicit_ids",
      updateIds: [...explicitIds],
      excludeIds: [],
      count: selectedCount,
      platforms: selectedPlatforms.length ? selectedPlatforms : platforms,
      criteria: {},
    };
  }

  function openBulkAction(action: DispositionState) {
    if (selectedCount <= 0) return;
    setDialog({ action, target: buildBulkTarget() });
  }

  function openSingleAction(action: DispositionState, item: UpdateCatalogItem) {
    setDialog({
      action,
      target: { kind: "single", item, id: item.id, count: 1, platforms: item.platform ? [item.platform] : [] },
    });
  }

  const noUpdatesAtAll = !loading && !error && total === 0 && activeFilterCount === 0 && !selectedAll;
  const filteredEmpty = !loading && !error && total === 0 && activeFilterCount > 0;

  return (
    <div>
      <PageHeader
        title="Updates"
        description="Review applicable missing updates by stable update identity, see affected endpoints and evidence freshness, and record approval or hold decisions."
        help="Updates are grouped by their stable installer identity, including exact revision, package architecture and target version. Severity and CVEs come from validated vendor/advisory evidence; an update without CVEs stays visible with unknown severity rather than being hidden. Approving, holding or declining an update records a review disposition only: it does not deploy anything, create a patch task or accept CVE risk."
        actions={
          data ? (
            <span className="rounded-lg border border-border bg-surface px-3 py-2 text-[0.8125rem] font-medium text-muted">
              {pluralize(data.total, "update")} · {pluralize(data.counts.endpoints ?? 0, "endpoint")}
              {(data.counts.kev ?? 0) > 0 ? ` · ${data.counts.kev} KEV` : ""}
            </span>
          ) : null
        }
      />

      <nav aria-label="Related views" className="mb-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
        <span aria-current="page" className="font-semibold text-fg">Updates</span>
        <Link to="/vulnerabilities" className="text-accent underline underline-offset-2">Findings</Link>
        <Link to="/remediation?readiness=needs_investigation" className="text-accent underline underline-offset-2">Findings needing investigation</Link>
        <Link to="/remediation" className="text-accent underline underline-offset-2">Manual remediation</Link>
        <Link to="/remediation?tab=exceptions" className="text-accent underline underline-offset-2">Risk exceptions</Link>
        <Link to="/deployments" className="text-accent underline underline-offset-2">Deployments &amp; receipts</Link>
      </nav>

      <Card>
        <div className="space-y-3 border-b border-border p-4">
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-[min(100%,16rem)] flex-1">
              <label htmlFor="updates-search" className="sr-only">
                Search updates by KB, package, vendor, CVE or host
              </label>
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-subtle" aria-hidden="true" />
                <Input
                  id="updates-search"
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder="KB, package, vendor, CVE or host…"
                  className="pl-8"
                />
              </div>
            </div>
            <div>
              <label htmlFor="updates-sort" className="sr-only">Sort updates</label>
              <Select
                id="updates-sort"
                value={sort}
                onChange={(e) => setFilter("sort", e.target.value === "risk" ? null : e.target.value)}
              >
                <option value="risk">Sort: risk first</option>
                <option value="severity">Sort: severity</option>
                <option value="endpoints">Sort: affected endpoints</option>
                <option value="published">Sort: published date</option>
                <option value="title">Sort: title</option>
                <option value="updated">Sort: last observed</option>
              </Select>
            </div>
            <div>
              <label htmlFor="updates-kind" className="sr-only">Update type</label>
              <Select id="updates-kind" value={kind} onChange={(e) => setFilter("kind", e.target.value || null)}>
                <option value="">OS and application updates</option>
                <option value="os">OS updates</option>
                <option value="app">Application updates</option>
              </Select>
            </div>
            <GroupSelect
              id="updates-group"
              value={group && group !== "all" ? group : ""}
              onChange={(value) => setFilter("group", value || null)}
              label="Group"
              allLabel="All endpoint groups"
              className="min-w-[13rem]"
            />
            <Button
              variant={filtersOpen ? "secondary" : "ghost"}
              size="sm"
              onClick={() => setFiltersOpen((v) => !v)}
              aria-expanded={filtersOpen}
              aria-controls="update-filters"
            >
              <Filter className="h-3.5 w-3.5" aria-hidden="true" />
              Filters{activeFilterCount > 0 ? ` (${activeFilterCount})` : ""}
            </Button>
            {activeFilterCount > 0 ? (
              <Button variant="ghost" size="sm" onClick={clearFilters}>
                Clear filters
              </Button>
            ) : null}
          </div>

          <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Quick filters">
            {[
              { id: "critical", label: "Critical / KEV", active: criticalKev, onClick: () => setFilter("critical_kev", criticalKev ? null : "1") },
              { id: "urgent", label: "Urgent", active: urgentOnly, onClick: () => setFilter("urgent", urgentOnly ? null : "1") },
              { id: "overdue", label: "Overdue", active: overdue, onClick: () => setFilter("overdue", overdue ? null : "1") },
              { id: "pending", label: "Pending approval", active: disposition === "pending", onClick: () => setFilter("disposition", disposition === "pending" ? null : "pending") },
              { id: "approved", label: "Approved", active: disposition === "approved", onClick: () => setFilter("disposition", disposition === "approved" ? null : "approved") },
              { id: "held", label: "Held", active: disposition === "held", onClick: () => setFilter("disposition", disposition === "held" ? null : "held") },
            ].map((chip) => (
              <button
                key={chip.id}
                type="button"
                aria-pressed={chip.active}
                onClick={chip.onClick}
                className={cn(
                  "rounded-full border px-3 py-1 text-xs font-medium transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent",
                  chip.active
                    ? "border-accent bg-accent-soft text-accent"
                    : "border-border bg-surface text-muted hover:bg-surface-2 hover:text-fg",
                )}
              >
                {chip.label}
              </button>
            ))}
            <details className="relative">
              <summary className="cursor-pointer list-none rounded-full border border-border bg-surface px-3 py-1 text-xs font-medium text-muted hover:bg-surface-2 hover:text-fg focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent">
                Optional columns
              </summary>
              <div className="absolute left-0 z-20 mt-2 w-56 space-y-1 rounded-card border border-border bg-surface p-3 shadow-lg">
                {OPTIONAL_COLUMNS.map((col) => (
                  <label key={col.id} className="flex items-center gap-2 text-xs">
                    <input
                      type="checkbox"
                      checked={optionalColumns.has(col.id)}
                      onChange={() => toggleColumn(col.id)}
                      className="h-4 w-4 accent-accent"
                    />
                    {col.label}
                  </label>
                ))}
              </div>
            </details>
          </div>

          <div id="update-filters" hidden={!filtersOpen} className="grid gap-3 border-t border-border pt-3 sm:grid-cols-2 lg:grid-cols-4">
            <Field label="Platform" htmlFor="updates-filter-platform">
              <Select id="updates-filter-platform" value={platform} onChange={(e) => setFilter("platform", e.target.value || null)}>
                <option value="">Any platform</option>
                <option value="debian">Debian / Ubuntu</option>
                <option value="rhel">RHEL / Rocky</option>
                <option value="windows">Windows</option>
              </Select>
            </Field>
            <Field label="Severity" htmlFor="updates-filter-severity">
              <Select id="updates-filter-severity" value={severity} onChange={(e) => setFilter("severity", e.target.value || null)}>
                <option value="">Any severity</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="unknown">Unknown</option>
              </Select>
            </Field>
            <Field label="State" htmlFor="updates-filter-state">
              <Select id="updates-filter-state" value={state} onChange={(e) => setFilter("state", e.target.value || null)}>
                <option value="">Applicable missing (offered)</option>
                <option value="all">All states</option>
                <option value="hidden">Hidden</option>
                <option value="excluded">Excluded</option>
                <option value="installed">Installed</option>
                <option value="superseded">Superseded</option>
              </Select>
            </Field>
            <Field label="Source" htmlFor="updates-filter-source">
              <Input id="updates-filter-source" value={source || ""} onChange={(e) => setFilter("source", e.target.value || null)} placeholder="e.g. ubuntu-main" />
            </Field>
            <Field label="Vendor" htmlFor="updates-filter-vendor">
              <Input id="updates-filter-vendor" value={vendor || ""} onChange={(e) => setFilter("vendor", e.target.value || null)} placeholder="e.g. Ubuntu" />
            </Field>
            <Field label="Classification" htmlFor="updates-filter-classification">
              <Input id="updates-filter-classification" value={classification || ""} onChange={(e) => setFilter("classification", e.target.value || null)} placeholder="e.g. Security Updates" />
            </Field>
          </div>
          {selectedAll || selectedCount > 0 ? (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-accent/30 bg-accent-soft px-3 py-2 text-xs" role="status" aria-live="polite">
              <span>
                {selectedAll
                  ? `All ${total} updates matching these filters are selected${excludedIds.length ? ` (${excludedIds.length} excluded)` : ""}.`
                  : `${selectedCount} update${selectedCount === 1 ? "" : "s"} selected.`}
              </span>
              <span className="flex flex-wrap items-center gap-2">
                {!selectedAll && total > selectedCount ? (
                  <button type="button" onClick={selectAllMatching} className="font-semibold text-accent underline underline-offset-2">
                    Select all {total} matching
                  </button>
                ) : null}
                {selectedAll ? (
                  <button type="button" onClick={selectPageOnly} className="font-semibold text-accent underline underline-offset-2">
                    Select this page only
                  </button>
                ) : null}
                <button type="button" onClick={clearSelection} className="font-semibold text-accent underline underline-offset-2">
                  Clear selection
                </button>
              </span>
            </div>
          ) : null}
        </div>

        {loading && !data ? <LoadingBlock label="Loading updates" /> : null}
        {error && !data ? <ErrorState title="Could not load updates" message={error.message} onRetry={reload} /> : null}
        {error && data ? (
          <div className="p-4">
            <ErrorState title="Could not refresh updates" message={error.message} onRetry={reload} />
          </div>
        ) : null}
        {noUpdatesAtAll ? (
          <EmptyState
            icon={<Package className="h-5 w-5" />}
            title="No applicable missing updates have been reported yet"
            description="Updates appear after an endpoint completes a read-only update refresh and reports offered candidates from its trusted native source. An endpoint without update evidence stays unknown, never clean."
          />
        ) : null}
        {filteredEmpty ? (
          <EmptyState
            icon={<Package className="h-5 w-5" />}
            title="No updates match these filters"
            description="Try clearing a filter or search term. Pending, held, declined and expired decisions remain visible in the all-states view."
            action={<Button onClick={clearFilters}>Clear filters</Button>}
          />
        ) : null}
        {data && total > 0 ? (
          <div>
            <TableWrap>
              <Table caption="Applicable updates grouped by stable update identity">
                <thead>
                  <tr>
                    <Th className="w-10">
                      <SelectionCheckbox
                        checked={allPageSelected}
                        indeterminate={!allPageSelected && somePageSelected}
                        onChange={togglePage}
                        label="Select all updates on this page"
                      />
                    </Th>
                    <Th>Update</Th>
                    <Th>OS / vendor</Th>
                    <Th>Severity</Th>
                    <Th className="text-right">Affected endpoints</Th>
                    {optionalColumns.has("cve") ? <Th>CVE / KEV</Th> : null}
                    <Th>Approval / disposition</Th>
                    <Th>Published</Th>
                    {optionalColumns.has("deadline") ? <Th>Deadline</Th> : null}
                    {optionalColumns.has("source") ? <Th>Source</Th> : null}
                    <Th>Restart</Th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item) => {
                    const selected = isRowSelected(item.id);
                    const target = displayTarget(item);
                    const blockedEndpoints = Math.max(0, item.endpoint_count - item.deployable_endpoint_count);
                    const staleEvidence = Object.entries(item.source_status_counts ?? {}).some(([status]) => status !== "fresh_complete");
                    return (
                      <Tr key={item.id} className={selected ? "bg-accent-soft/40" : undefined}>
                        <Td>
                          <SelectionCheckbox
                            checked={selected}
                            onChange={() => toggleRow(item.id)}
                            label={`Select ${item.package_name || item.update_id} ${target}`}
                          />
                        </Td>
                        <Td className="max-w-[22rem]">
                          <button
                            type="button"
                            onClick={() => openUpdate(item.id)}
                            className="text-left font-semibold text-fg hover:text-accent focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
                          >
                            {displayTitle(item)}
                          </button>
                          <span className="mt-0.5 block text-xs text-muted">
                            Target <span className="mono">{target}</span>
                            {item.kind === "app" ? " · Application" : " · OS"}
                          </span>
                          {item.overdue ? <span className="mt-1 inline-block text-xs font-semibold text-high">Overdue</span> : null}
                        </Td>
                        <Td className="text-xs">
                          <span className="block">{item.vendor || "Unknown vendor"}</span>
                          <span className="text-muted">{item.operating_systems?.join(", ") || item.platform || "Unknown OS"}</span>
                        </Td>
                        <Td>
                          <Badge className={severityClass[severityValue(item.severity)]}>
                            {severityLabel[severityValue(item.severity)]}
                          </Badge>
                          {item.kev ? <span className="mt-1 block"><KevBadge /></span> : null}
                        </Td>
                        <Td className="text-right">
                          <span className="num font-semibold">{item.endpoint_count}</span>
                          {blockedEndpoints > 0 ? (
                            <span className="mt-0.5 block text-xs text-muted">{item.deployable_endpoint_count} eligible</span>
                          ) : null}
                          {staleEvidence || (item.source_status_counts && Object.keys(item.source_status_counts).length > 0 && !item.source_status_counts.fresh_complete) ? (
                            <span className="mt-0.5 block text-xs text-high">Evidence needs review</span>
                          ) : null}
                        </Td>
                        {optionalColumns.has("cve") ? (
                          <Td className="max-w-[13rem] text-xs">
                            {item.cves && item.cves.length > 0 ? (
                              <span className="flex flex-wrap gap-1">
                                {item.cves.slice(0, 3).map((cve) => (
                                  <Badge key={cve} className={cn("mono", item.kev_cves?.includes(cve) ? "border-critical/40 bg-critical-soft text-critical" : "border-border bg-surface-2 text-muted")}>
                                    {cve}
                                    {item.kev_cves?.includes(cve) ? " · KEV" : ""}
                                  </Badge>
                                ))}
                                {item.cves.length > 3 ? <span className="text-muted">+{item.cves.length - 3}</span> : null}
                              </span>
                            ) : (
                              <span className="text-muted">No CVE listed</span>
                            )}
                          </Td>
                        ) : null}
                        <Td>
                          <DispositionBadge disposition={item.disposition ?? { state: "pending" }} />
                        </Td>
                        <Td className="whitespace-nowrap text-xs">
                          {item.release_date ? formatDate(item.release_date) : <span className="text-muted">Not reported</span>}
                        </Td>
                        {optionalColumns.has("deadline") ? (
                          <Td className="whitespace-nowrap text-xs">
                            {item.deadline ? (
                              <span className={item.overdue ? "text-high" : ""}>{formatDate(item.deadline)}</span>
                            ) : (
                              <span className="text-muted">No deadline</span>
                            )}
                          </Td>
                        ) : null}
                        {optionalColumns.has("source") ? (
                          <Td className="max-w-[12rem] text-xs">
                            <span className="block">{item.source || "Not reported"}</span>
                            <span className="text-muted">{item.platform || "Unknown"}</span>
                          </Td>
                        ) : null}
                        <Td className="whitespace-nowrap text-xs">
                          {item.expected_restart ? (
                            <span className="inline-flex items-center gap-1 font-medium text-medium">
                              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> Restart required
                            </span>
                          ) : (
                            <span className="text-muted" title="No restart reported by the candidate">No restart reported</span>
                          )}
                        </Td>
                      </Tr>
                    );
                  })}
                </tbody>
              </Table>
            </TableWrap>
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-4 py-3 text-xs text-muted">
              <span>
                Showing {items.length} of {total} updates · page {data.page} of {data.pages}
                {(data.counts.critical_or_kev ?? 0) > 0 ? ` · ${data.counts.critical_or_kev} critical or KEV` : ""}
                {(data.counts.overdue ?? 0) > 0 ? ` · ${data.counts.overdue} overdue` : ""}
              </span>
              <span className="flex items-center gap-2">
                <Button size="sm" variant="ghost" disabled={data.page <= 1 || loading} onClick={() => setPage(data.page - 1)}>
                  <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" /> Previous
                </Button>
                <Button size="sm" variant="ghost" disabled={data.page >= data.pages || loading} onClick={() => setPage(data.page + 1)}>
                  Next <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
                </Button>
              </span>
            </div>
          </div>
        ) : null}
      </Card>

      {selectedCount > 0 ? (
        <div className="sticky bottom-3 z-20 mt-4 rounded-card border border-border bg-surface p-3 shadow-lg" role="region" aria-label="Bulk update actions">
          <div className="flex flex-wrap items-center gap-2">
            <span className="mr-auto text-sm font-semibold">
              {selectedCount} update{selectedCount === 1 ? "" : "s"} selected
              {selectedAll ? " (all matching)" : ""}
              {selectedAll && excludedIds.length > 0 ? ` · ${excludedIds.length} excluded` : ""}
            </span>
            <Button variant="secondary" size="sm" onClick={() => openWizard()} aria-describedby="upd-bulk-review-reason">
              Review &amp; deploy
            </Button>
            <Button variant="primary" size="sm" disabled={!canAdmin} onClick={() => openBulkAction("approved")}>
              <Check className="h-3.5 w-3.5" aria-hidden="true" /> Approve
            </Button>
            <Button size="sm" disabled={!canAdmin} onClick={() => openBulkAction("held")}>
              <PauseCircle className="h-3.5 w-3.5" aria-hidden="true" /> Hold
            </Button>
            <Button size="sm" disabled={!canAdmin} onClick={() => openBulkAction("declined")}>
              <Ban className="h-3.5 w-3.5" aria-hidden="true" /> Decline
            </Button>
            <Button variant="ghost" size="sm" onClick={clearSelection}>
              <X className="h-3.5 w-3.5" aria-hidden="true" /> Clear
            </Button>
          </div>
          <p id="upd-bulk-review-reason" className="mt-1.5 text-xs leading-5 text-muted">
            {canAdmin
              ? "Review & deploy opens the read-only deployment wizard for this selection; no campaign, operation or endpoint task is created until you approve the frozen preview in the final step."
              : "Changing update dispositions requires the administrator role. Review & deploy opens a read-only preview you can share for approval; it creates no deployment."}
          </p>
        </div>
      ) : null}

      <UpdateDetailDrawer
        updateId={openUpdateId}
        refreshKey={refreshKey}
        canAdmin={canAdmin}
        onClose={closeUpdate}
        onAction={openSingleAction}
        onReviewDeploy={(item) => openWizard(item.id)}
      />

      <DispositionDialog
        open={Boolean(dialog)}
        actionState={dialog?.action ?? "approved"}
        target={dialog?.target ?? null}
        canAdmin={canAdmin}
        onClose={() => setDialog(null)}
        onDone={(message) => {
          setDialog(null);
          push(message, "success");
          setRefreshKey((k) => k + 1);
        }}
      />

      <DeploymentWizard
        open={wizardOpen}
        onOpenChange={(next) => { if (!next) closeWizard(); }}
        selection={wizardSelection}
      />
    </div>
  );
}
