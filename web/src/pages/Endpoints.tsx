import {
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Filter,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  Users,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api } from "../lib/api";
import { useAsync } from "../lib/useApi";
import { useUrlState } from "../lib/useUrlState";
import { navigate } from "../lib/router";
import { formatDate, pluralize, relativeTime } from "../lib/format";
import { cn } from "../lib/cn";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/ui/Card";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Collapsible } from "../components/ui/Collapsible";
import { Modal } from "../components/ui/Dialog";
import { Banner, EmptyState, ErrorState, LoadingBlock } from "../components/ui/Feedback";
import { Field, Input, Select } from "../components/ui/Field";
import { Table, TableWrap, Td, Th, Tr } from "../components/ui/Table";
import { AddEndpointDialog } from "../components/AddEndpointDialog";
import { EndpointGroups } from "../components/EndpointGroups";
import { GroupSelect } from "../components/GroupSelect";
import { DeploymentWizard } from "../components/DeploymentWizard";
import { endpointFilterFromParams, type DeploymentWizardSelection } from "../lib/deploymentPreview";
import {
  assessmentLabel,
  assessmentTone,
  connectivityLabel,
  connectivityTone,
  endpointFailureReasons,
  lastUpdatedAt,
  lifecycleLabel,
  lifecycleTone,
  missingUpdatesText,
  patchStatusLabel,
  patchStatusTone,
} from "../lib/endpointStatus";

const PAGE_SIZE = 25;
const PATCH_STATUSES = ["eligible", "no_updates", "blocked", "stale", "unavailable", "unknown", "decommissioned", "no_agent"];

function listParam(raw: string | null): string[] {
  return (raw ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function sortDirection(value: string, key: string): "asc" | "desc" | null {
  if (value === key) return "asc";
  if (value === `-${key}`) return "desc";
  return null;
}

function SortHeader({
  label,
  sortKey,
  current,
  onSort,
  className,
}: {
  label: string;
  sortKey: string;
  current: string;
  onSort: (next: string) => void;
  className?: string;
}) {
  const dir = sortDirection(current, sortKey);
  const next = dir === "asc" ? `-${sortKey}` : sortKey;
  return (
    <Th className={className} aria-sort={dir === "asc" ? "ascending" : dir === "desc" ? "descending" : "none"}>
      <button
        type="button"
        onClick={() => onSort(next)}
        className="inline-flex items-center gap-1 text-left uppercase tracking-[0.055em] hover:text-fg focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
        aria-label={`Sort by ${label}`}
      >
        {label}
        {dir === "asc" ? <ChevronUp className="h-3 w-3" aria-hidden="true" /> : null}
        {dir === "desc" ? <ChevronDown className="h-3 w-3" aria-hidden="true" /> : null}
      </button>
    </Th>
  );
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

function filterCriteriaFromParams(params: URLSearchParams, selectedSort: string): Record<string, string | number | boolean | undefined> {
  const out: Record<string, string | number | boolean | undefined> = { sort: selectedSort };
  for (const key of ["q", "os_family", "connectivity", "freshness", "patch_status", "lifecycle", "group"]) {
    const value = params.get(key);
    if (value) out[key] = value;
  }
  if (params.get("reboot_pending") === "true") out.reboot_pending = true;
  if (params.get("reboot_pending") === "false") out.reboot_pending = false;
  if (params.get("failure") === "true") out.failure = true;
  if (params.get("failure") === "false") out.failure = false;
  return out;
}

function SelectionReviewModal({
  open,
  onClose,
  mode,
  explicitIds,
  excludedIds,
  selectedCount,
  expectedMatching,
  snapshotVersion,
  generatedAt,
  criteria,
}: {
  open: boolean;
  onClose: () => void;
  mode: "all_matching" | "explicit_ids";
  explicitIds: string[];
  excludedIds: string[];
  selectedCount: number;
  expectedMatching: number;
  snapshotVersion: string;
  generatedAt: string;
  criteria: Record<string, string | number | boolean | undefined>;
}) {
  const resolved = useAsync(
    () =>
      open
        ? api.resolveEndpointSelection(
            mode === "all_matching"
              ? { criteria, snapshot_version: snapshotVersion, expected_count: expectedMatching }
              : { ids: explicitIds, expected_count: explicitIds.length },
          )
        : Promise.resolve(null),
    [open, mode, explicitIds.join(","), snapshotVersion, expectedMatching],
  );
  const result = resolved.data;
  const selectedAfterExclusions = mode === "all_matching" ? Math.max(0, (result?.matched_count ?? expectedMatching) - excludedIds.length) : (result?.matched_count ?? 0);
  const driftLabels: Record<string, string> = {
    snapshot_changed: "Endpoint data changed since this page loaded.",
    count_changed: "The number of matching endpoints changed.",
    missing_endpoint_ids: "Some selected endpoints no longer exist.",
  };
  return (
    <Modal
      open={open}
      onOpenChange={(next) => {
        if (!next) onClose();
      }}
      title="Review endpoint selection"
      description="Review the selected population before opening the deployment wizard. This review is read-only and does not authorize execution."
      footer={<Button onClick={onClose}>Close review</Button>}
    >
      <div className="space-y-4">
        {resolved.loading && !result ? <LoadingBlock label="Checking selection against current endpoints" /> : null}
        {resolved.error ? <ErrorState message={resolved.error.message} onRetry={resolved.reload} /> : null}
        {result ? (
          <>
            {result.drifted || (mode === "explicit_ids" && (result.missing_endpoint_ids?.length ?? 0) > 0) ? (
              <Banner tone="warn" title="The selection changed or is incomplete">
                <ul className="list-disc pl-4">
                  {(result.drift_reasons ?? []).map((reason) => (
                    <li key={reason}>{driftLabels[reason] ?? reason.replaceAll("_", " ")}</li>
                  ))}
                  {result.missing_endpoint_ids?.length ? (
                    <li>{pluralize(result.missing_endpoint_ids.length, "selected endpoint")} could not be found and was not counted.</li>
                  ) : null}
                </ul>
              </Banner>
            ) : (
              <Banner tone="success" title="Selection matches current endpoint records">
                The selected population is current for this review snapshot.
              </Banner>
            )}
            <div className="grid grid-cols-2 gap-3 rounded-md border border-border bg-surface-2 p-3 text-sm sm:grid-cols-4">
              <div>
                <p className="text-xs uppercase tracking-wide text-muted">Selected</p>
                <p className="num text-xl font-semibold">{selectedCount}</p>
                <p className="text-xs text-muted">{mode === "all_matching" ? "all matching, minus exclusions" : "explicit unique endpoints"}</p>
              </div>
              <div>
                <p className="text-xs uppercase tracking-wide text-muted">Matching now</p>
                <p className="num text-xl font-semibold">{selectedAfterExclusions}</p>
                <p className="text-xs text-muted">current server evaluation</p>
              </div>
              <div>
                <p className="text-xs uppercase tracking-wide text-muted">Excluded</p>
                <p className="num text-xl font-semibold">{excludedIds.length}</p>
                <p className="text-xs text-muted">removed from all-matching set</p>
              </div>
              <div>
                <p className="text-xs uppercase tracking-wide text-muted">Snapshot</p>
                <p className="text-sm font-semibold">{generatedAt ? relativeTime(generatedAt) : "Current"}</p>
                <p className="text-xs text-muted">{result.drifted ? "changed since page load" : "stable"}</p>
              </div>
            </div>
            <p className="text-xs leading-5 text-muted">
              Deploy opens the read-only deployment wizard for this endpoint selection and lets you choose the exact updates. The preview revalidates eligibility, approvals and maintenance windows; nothing runs until an administrator approves the frozen manifest.
            </p>
            <Collapsible title="Technical selection details" summary="Mode, snapshot version and drift reasons">
              <dl className="grid grid-cols-1 gap-1.5 text-xs sm:grid-cols-2">
                <div><dt className="text-muted">Mode</dt><dd className="mono">{result.selection.mode}</dd></div>
                <div><dt className="text-muted">Snapshot version</dt><dd className="mono break-all">{result.current_snapshot_version}</dd></div>
                <div><dt className="text-muted">Review only</dt><dd>{result.review_only ? "Yes" : "No"}</dd></div>
                <div><dt className="text-muted">Execution authorization</dt><dd>{result.execution_authorization ? "Yes" : "No"}</dd></div>
                <div><dt className="text-muted">Drift reasons</dt><dd>{result.drift_reasons?.length ? result.drift_reasons.join(", ") : "None"}</dd></div>
                <div><dt className="text-muted">Matched IDs</dt><dd className="mono break-all">{result.matched_endpoint_ids.length ? result.matched_endpoint_ids.join(", ") : "None"}</dd></div>
              </dl>
            </Collapsible>
          </>
        ) : null}
      </div>
    </Modal>
  );
}

export default function Endpoints() {
  const [params, updateParams] = useUrlState();
  const query = params.get("q") ?? "";
  const osFamily = params.get("os_family") ?? "";
  const connectivity = params.get("connectivity") ?? "";
  const freshness = params.get("freshness") ?? "";
  const patchStatus = params.get("patch_status") ?? "";
  const lifecycle = params.get("lifecycle") ?? "";
  const rebootPending = params.get("reboot_pending") ?? "";
  const failure = params.get("failure") ?? "";
  const needsUpdates = params.get("needs_updates") ?? "";
  const needsAttention = params.get("needs_attention") ?? "";
  const compliance = params.get("compliance") ?? "";
  const group = params.get("group") ?? "";
  const tab = params.get("tab") === "groups" ? "groups" : "endpoints";
  const sort = params.get("sort") ?? "host";
  const page = Math.max(1, Number(params.get("page") ?? "1") || 1);
  const allMode = params.get("ep_all") === "1";
  const explicitIds = useMemo(() => listParam(params.get("ep_ids")), [params]);
  const excludedIds = useMemo(() => listParam(params.get("ep_ex")), [params]);
  const wizardOpen = params.get("deploy") === "1";
  const wizardSelection = useMemo<DeploymentWizardSelection>(() => {
    if (allMode) {
      return { source: "endpoints", endpointFilter: endpointFilterFromParams(params), endpointExcludeIds: [...excludedIds] };
    }
    return { source: "endpoints", endpointIds: [...explicitIds] };
  }, [allMode, params, excludedIds, explicitIds]);
  const [searchInput, setSearchInput] = useState(query);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [addOpen, setAddOpen] = useState(params.get("add") === "1");
  const [reviewOpen, setReviewOpen] = useState(false);
  const access = useAsync(() => api.accessMe(), []);
  const canAdmin = Boolean(access.data?.permissions?.admin);

  useEffect(() => {
    setSearchInput(query);
  }, [query]);

  useEffect(() => {
    if (params.get("add") === "1") setAddOpen(true);
  }, [params]);

  const setFilter = useCallback(
    (key: string, value: string | null) => {
      updateParams({ [key]: value, page: null, ep_ids: null, ep_all: null, ep_ex: null });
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
      api.endpoints({
        q: query || undefined,
        os_family: osFamily || undefined,
        connectivity: connectivity || undefined,
        freshness: freshness || undefined,
        patch_status: patchStatus || undefined,
        lifecycle: lifecycle || undefined,
        group: group && group !== "all" ? group : undefined,
        reboot_pending: rebootPending || undefined,
        failure: failure || undefined,
        needs_updates: needsUpdates || undefined,
        needs_attention: needsAttention || undefined,
        compliance: compliance || undefined,
        sort,
        page,
        page_size: PAGE_SIZE,
      }),
    [query, osFamily, connectivity, freshness, patchStatus, lifecycle, group, rebootPending, failure, needsUpdates, needsAttention, compliance, sort, page],
  );
  const { data, error, loading, reload } = useAsync(fetcher, [fetcher]);
  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const excludedSet = useMemo(() => new Set(excludedIds), [excludedIds]);
  const explicitSet = useMemo(() => new Set(explicitIds), [explicitIds]);
  const selectedCount = allMode ? Math.max(0, total - excludedIds.length) : explicitIds.length;
  const pageIds = items.map((item) => item.id);
  const isRowSelected = (id: string) => (allMode ? !excludedSet.has(id) : explicitSet.has(id));
  const allPageSelected = items.length > 0 && items.every((item) => isRowSelected(item.id));
  const somePageSelected = items.some((item) => isRowSelected(item.id));

  function toggleRow(id: string) {
    if (allMode) {
      const next = new Set(excludedSet);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      updateParams({ ep_ex: Array.from(next).sort().join(",") || null });
    } else {
      const next = new Set(explicitSet);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      updateParams({ ep_ids: Array.from(next).sort().join(",") || null });
    }
  }

  function togglePage() {
    if (allMode) {
      const next = new Set(excludedSet);
      if (allPageSelected) pageIds.forEach((id) => next.add(id));
      else pageIds.forEach((id) => next.delete(id));
      updateParams({ ep_ex: Array.from(next).sort().join(",") || null });
    } else {
      const next = new Set(explicitSet);
      if (allPageSelected) pageIds.forEach((id) => next.delete(id));
      else pageIds.forEach((id) => next.add(id));
      updateParams({ ep_ids: Array.from(next).sort().join(",") || null });
    }
  }

  function selectAllMatching() {
    updateParams({ ep_all: "1", ep_ids: null, ep_ex: null });
  }

  function selectPageOnly() {
    updateParams({ ep_all: null, ep_ids: pageIds.join(",") || null, ep_ex: null });
  }

  function clearSelection() {
    updateParams({ ep_ids: null, ep_all: null, ep_ex: null });
  }

  function setPage(next: number) {
    updateParams({ page: next <= 1 ? null : String(next) });
  }

  const activeFilterCount =
    [query, osFamily, connectivity, freshness, patchStatus, lifecycle, group && group !== "all" ? group : "", rebootPending, failure, needsUpdates, needsAttention, compliance].filter(Boolean).length;

  function clearFilters() {
    setSearchInput("");
    updateParams({
      q: null, os_family: null, connectivity: null, freshness: null, patch_status: null,
      lifecycle: null, group: null, reboot_pending: null, failure: null, needs_updates: null,
      needs_attention: null, compliance: null, sort: null, page: null,
      ep_ids: null, ep_all: null, ep_ex: null,
    });
  }

  const noEndpointsAtAll = !loading && !error && total === 0 && activeFilterCount === 0;
  const filteredEmpty = !loading && !error && total === 0 && activeFilterCount > 0;

  return (
    <div>
      <PageHeader
        title="Endpoints"
        description="One workspace for enrolled devices, scan-only assets, update readiness and patch eligibility."
        help="Endpoints are anchored to enrolled agent IDs when present; scan-only reports stay separate host-only records and hostname collisions are never auto-merged. Unknown update evidence is shown as unknown, never 0. Select endpoints to review a population, then open the deployment wizard for a read-only preview."
        actions={
          <>
            {data ? (
              <span className="rounded-lg border border-border bg-surface px-3 py-2 text-[0.8125rem] font-medium text-muted">
                {pluralize(data.total, "endpoint")}
                {(data.counts.failure ?? 0) > 0 ? ` · ${data.counts.failure} need attention` : ""}
              </span>
            ) : null}
            <Button variant="secondary" size="sm" onClick={() => navigate("/scans")}>Scan history</Button>
            <Button variant="secondary" size="sm" onClick={() => navigate("/reports")}>Reports</Button>
            <Button variant="primary" onClick={() => setAddOpen(true)} aria-haspopup="dialog">
              <Plus className="h-4 w-4" aria-hidden="true" /> Add endpoint
            </Button>
          </>
        }
      />

      <div className="mb-4 flex flex-wrap gap-1 border-b border-border" role="tablist" aria-label="Endpoint views">
        {[
          { id: "endpoints", label: "Endpoints" },
          { id: "groups", label: "Groups" },
        ].map((item) => {
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              id={`endpoints-view-tab-${item.id}`}
              type="button"
              role="tab"
              aria-selected={active}
              aria-controls="endpoints-view-panel"
              onClick={() => updateParams({ tab: item.id === "groups" ? "groups" : null, group_view: null, groups_archived: null })}
              className={cn(
                "-mb-px border-b-2 px-3 py-2 text-sm focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent",
                active ? "border-accent font-medium text-accent" : "border-transparent text-muted hover:text-fg",
              )}
            >
              {item.label}
            </button>
          );
        })}
      </div>

      {tab === "groups" ? (
        <div id="endpoints-view-panel" role="tabpanel" aria-labelledby="endpoints-view-tab-groups">
          <EndpointGroups
            onUseGroup={(groupId) => updateParams({
              tab: null, group: groupId, group_view: null, groups_archived: null,
              page: null, ep_ids: null, ep_all: null, ep_ex: null,
            })}
          />
        </div>
      ) : (
      <div id="endpoints-view-panel" role="tabpanel" aria-labelledby="endpoints-view-tab-endpoints">
      <Card>
        <div className="space-y-3 border-b border-border p-4">
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-[min(100%,16rem)] flex-1">
              <label htmlFor="endpoints-search" className="sr-only">
                Search endpoints by host, OS, status or report
              </label>
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-subtle" aria-hidden="true" />
                <Input
                  id="endpoints-search"
                  value={searchInput}
                  onChange={(e) => setSearchInput(e.target.value)}
                  placeholder="Host, OS, report or status…"
                  className="pl-8"
                />
              </div>
            </div>
            <div>
              <label htmlFor="endpoints-sort" className="sr-only">Sort endpoints</label>
              <Select id="endpoints-sort" value={sort} onChange={(e) => setFilter("sort", e.target.value === "host" ? null : e.target.value)}>
                <option value="host">Sort: hostname</option>
                <option value="-host">Sort: hostname (reverse)</option>
                <option value="-last_seen">Sort: last seen</option>
                <option value="-last_assessment">Sort: last assessment</option>
                <option value="-updates">Sort: missing updates</option>
                <option value="patch_status">Sort: patch status</option>
                <option value="-lifecycle">Sort: lifecycle</option>
                <option value="os">Sort: operating system</option>
              </Select>
            </div>
            <GroupSelect
              id="endpoints-group"
              value={group && group !== "all" ? group : ""}
              onChange={(value) => setFilter("group", value || null)}
              label="Group"
              className="min-w-[13rem]"
            />
            <Button
              variant={filtersOpen ? "secondary" : "ghost"}
              size="sm"
              onClick={() => setFiltersOpen((v) => !v)}
              aria-expanded={filtersOpen}
              aria-controls="endpoint-filters"
            >
              <Filter className="h-3.5 w-3.5" aria-hidden="true" />
              Filters{activeFilterCount > 0 ? ` (${activeFilterCount})` : ""}
            </Button>
            {activeFilterCount > 0 ? (
              <Button variant="ghost" size="sm" onClick={clearFilters}>Clear filters</Button>
            ) : null}
          </div>

          <div id="endpoint-filters" hidden={!filtersOpen} className="grid gap-3 border-t border-border pt-3 sm:grid-cols-2 lg:grid-cols-4">
            <Field label="Operating system" htmlFor="endpoints-filter-os">
              <Select id="endpoints-filter-os" value={osFamily} onChange={(e) => setFilter("os_family", e.target.value || null)}>
                <option value="">Any operating system</option>
                <option value="windows">Windows</option>
                <option value="debian">Debian / Ubuntu</option>
                <option value="rhel">RHEL / Rocky</option>
                <option value="macos">macOS</option>
                <option value="other">Other</option>
              </Select>
            </Field>
            <Field label="Connection" htmlFor="endpoints-filter-connectivity">
              <Select id="endpoints-filter-connectivity" value={connectivity} onChange={(e) => setFilter("connectivity", e.target.value || null)}>
                <option value="">Any connection state</option>
                <option value="online">Online</option>
                <option value="offline">Offline</option>
                <option value="unknown">Unknown</option>
              </Select>
            </Field>
            <Field label="Freshness" htmlFor="endpoints-filter-freshness">
              <Select id="endpoints-filter-freshness" value={freshness} onChange={(e) => setFilter("freshness", e.target.value || null)}>
                <option value="">Any freshness</option>
                <option value="fresh">Fresh</option>
                <option value="stale">Stale</option>
                <option value="unknown">Unknown</option>
              </Select>
            </Field>
            <Field label="Patch status" htmlFor="endpoints-filter-patch">
              <Select id="endpoints-filter-patch" value={patchStatus} onChange={(e) => setFilter("patch_status", e.target.value || null)}>
                <option value="">Any patch status</option>
                {PATCH_STATUSES.map((status) => (
                  <option key={status} value={status}>{patchStatusLabel(status)}</option>
                ))}
              </Select>
            </Field>
            <Field label="Reboot pending" htmlFor="endpoints-filter-reboot">
              <Select id="endpoints-filter-reboot" value={rebootPending} onChange={(e) => setFilter("reboot_pending", e.target.value || null)}>
                <option value="">Any restart state</option>
                <option value="true">Restart pending reported</option>
                <option value="false">No restart reported</option>
              </Select>
            </Field>
            <Field label="Failure / attention" htmlFor="endpoints-filter-failure">
              <Select id="endpoints-filter-failure" value={failure} onChange={(e) => setFilter("failure", e.target.value || null)}>
                <option value="">Any condition</option>
                <option value="true">Needs attention or failed evidence</option>
                <option value="false">No failure detected</option>
              </Select>
            </Field>
            <Field label="Lifecycle" htmlFor="endpoints-filter-lifecycle">
              <Select id="endpoints-filter-lifecycle" value={lifecycle} onChange={(e) => setFilter("lifecycle", e.target.value || null)}>
                <option value="">Any lifecycle</option>
                <option value="active">Enrolled active</option>
                <option value="scan_only">Scan-only</option>
                <option value="revoked">Revoked</option>
                <option value="decommissioned">Decommissioned</option>
              </Select>
            </Field>
            <Field label="Required updates" htmlFor="endpoints-filter-needs-updates">
              <Select id="endpoints-filter-needs-updates" value={needsUpdates} onChange={(e) => setFilter("needs_updates", e.target.value || null)}>
                <option value="">Any update need</option>
                <option value="true">Needs required updates</option>
                <option value="false">No required updates needed</option>
              </Select>
            </Field>
            <Field label="Attention" htmlFor="endpoints-filter-needs-attention">
              <Select id="endpoints-filter-needs-attention" value={needsAttention} onChange={(e) => setFilter("needs_attention", e.target.value || null)}>
                <option value="">Any attention state</option>
                <option value="true">Needs attention</option>
                <option value="false">No attention reasons</option>
              </Select>
            </Field>
            <Field label="Compliance" htmlFor="endpoints-filter-compliance">
              <Select id="endpoints-filter-compliance" value={compliance} onChange={(e) => setFilter("compliance", e.target.value || null)}>
                <option value="">Any compliance state</option>
                <option value="compliant">Compliant</option>
                <option value="non_compliant">Non-compliant</option>
                <option value="unknown">Unknown</option>
              </Select>
            </Field>
          </div>

          {allMode || selectedCount > 0 ? (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-accent/30 bg-accent-soft px-3 py-2 text-xs" role="status" aria-live="polite">
              <span>
                {allMode
                  ? `All ${total} endpoints matching these filters are selected${excludedIds.length ? ` (${excludedIds.length} excluded)` : ""}.`
                  : `${selectedCount} endpoint${selectedCount === 1 ? "" : "s"} selected.`}
              </span>
              <span className="flex flex-wrap items-center gap-2">
                {!allMode && total > selectedCount ? (
                  <button type="button" onClick={selectAllMatching} className="font-semibold text-accent underline underline-offset-2">
                    Select all {total} matching
                  </button>
                ) : null}
                {allMode ? (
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

        {loading && !data ? <LoadingBlock label="Loading endpoints" /> : null}
        {error && !data ? <ErrorState title="Could not load endpoints" message={error.message} onRetry={reload} /> : null}
        {error && data ? (
          <div className="p-4">
            <ErrorState title="Could not refresh endpoints" message={error.message} onRetry={reload} />
          </div>
        ) : null}
        {noEndpointsAtAll ? (
          <EmptyState
            icon={<Users className="h-5 w-5" />}
            title="No endpoints have been enrolled or assessed yet"
            description="Use Add endpoint to install the signed agent with an expiring enrollment token. A device appears here as soon as it enrolls, even before its first assessment; scan-only reports also appear as separate host-only records."
            action={<Button variant="primary" onClick={() => setAddOpen(true)}>Add endpoint</Button>}
          />
        ) : null}
        {filteredEmpty ? (
          <EmptyState
            icon={<Users className="h-5 w-5" />}
            title="No endpoints match these filters"
            description="Try clearing a filter or search term. Unknown and stale evidence stay visible when the filters are cleared."
            action={<Button onClick={clearFilters}>Clear filters</Button>}
          />
        ) : null}
        {data && total > 0 ? (
          <div>
            <TableWrap>
              <Table caption="Canonical endpoint inventory and patch readiness">
                <thead>
                  <tr>
                    <Th className="w-10">
                      <SelectionCheckbox
                        checked={allPageSelected}
                        indeterminate={!allPageSelected && somePageSelected}
                        onChange={togglePage}
                        label="Select all endpoints on this page"
                      />
                    </Th>
                    <Th aria-sort={sortDirection(sort, "host") === "asc" ? "ascending" : sortDirection(sort, "host") === "desc" ? "descending" : "none"}>
                      <button type="button" onClick={() => setFilter("sort", sort === "host" ? "-host" : "host")} className="inline-flex items-center gap-1 uppercase tracking-[0.055em] hover:text-fg">Endpoint {sortDirection(sort, "host") === "asc" ? <ChevronUp className="h-3 w-3" aria-hidden="true" /> : sortDirection(sort, "host") === "desc" ? <ChevronDown className="h-3 w-3" aria-hidden="true" /> : null}</button>
                    </Th>
                    <SortHeader label="OS" sortKey="os" current={sort} onSort={(next) => setFilter("sort", next === "host" ? null : next)} />
                    <Th>Group</Th>
                    <SortHeader label="Connectivity" sortKey="last_seen" current={sort} onSort={(next) => setFilter("sort", next === "host" ? null : next)} />
                    <SortHeader label="Missing updates" sortKey="updates" current={sort} onSort={(next) => setFilter("sort", next === "host" ? null : next)} className="text-right" />
                    <SortHeader label="Patch status" sortKey="patch_status" current={sort} onSort={(next) => setFilter("sort", next === "host" ? null : next)} />
                    <SortHeader label="Last updated" sortKey="last_assessment" current={sort} onSort={(next) => setFilter("sort", next === "host" ? null : next)} />
                  </tr>
                </thead>
                <tbody>
                  {items.map((rec) => {
                    const selected = isRowSelected(rec.id);
                    const missing = missingUpdatesText(rec);
                    const updated = lastUpdatedAt(rec);
                    const failureReasons = endpointFailureReasons(rec);
                    return (
                      <Tr key={rec.id} className={selected ? "bg-accent-soft/40" : undefined}>
                        <Td>
                          <SelectionCheckbox checked={selected} onChange={() => toggleRow(rec.id)} label={`Select endpoint ${rec.host || rec.id}`} />
                        </Td>
                        <Td className="max-w-[20rem]">
                          <button
                            type="button"
                            onClick={() => navigate(`/endpoints/${encodeURIComponent(rec.id)}`)}
                            className="text-left font-semibold text-fg hover:text-accent focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
                          >
                            {rec.host || "Unknown endpoint"}
                          </button>
                          <div className="mt-1 flex flex-wrap items-center gap-1">
                            <Badge className={lifecycleTone(rec)}>{lifecycleLabel(rec)}</Badge>
                            {rec.assessment_status !== "assessed" ? (
                              <Badge className={assessmentTone(rec)}>{assessmentLabel(rec)}</Badge>
                            ) : null}
                            {rec.hostname_mismatch ? (
                              <Badge className="border-high/35 bg-high-soft text-high">
                                Reports {rec.reported_hostname || "different hostname"}
                              </Badge>
                            ) : null}
                            {rec.hostname_collision ? (
                              <Badge className="border-high/35 bg-high-soft text-high" title="Distinct enrolled identities share this display hostname; they are not merged.">
                                Name shared
                              </Badge>
                            ) : null}
                            {rec.identity_conflict ? (
                              <Badge className="border-critical/35 bg-critical-soft text-critical">
                                Identity conflict
                              </Badge>
                            ) : null}
                            {rec.agent_version ? <span className="text-[0.6875rem] text-muted">Agent {rec.agent_version}</span> : null}
                          </div>
                          {rec.hostname_mismatch ? (
                            <span className="mt-1 block text-xs text-high">
                              Enrolled as {rec.enrolled_hostname || rec.host}; machine reports {rec.reported_hostname}. Revoke and re-enroll to restore management.
                            </span>
                          ) : null}
                          {rec.hostname_collision ? (
                            <span className="mt-1 block text-xs text-muted">Another endpoint shares this display name; identities stay separate.</span>
                          ) : null}
                        </Td>
                        <Td className="text-xs">
                          <span className="block">{rec.os || "Unknown OS"}</span>
                          <span className="text-muted">{rec.os_version || rec.os_family || "Version unknown"}</span>
                        </Td>
                        <Td className="text-xs text-muted">{rec.group && rec.group !== "unassigned" ? rec.group : "Unassigned"}</Td>
                        <Td>
                          <Badge className={connectivityTone(rec.connectivity)}>{connectivityLabel(rec.connectivity)}</Badge>
                          <span className="mt-1 block text-xs text-muted">
                            {rec.last_seen ? `Seen ${relativeTime(rec.last_seen)}` : "Never seen"}
                          </span>
                          {rec.connectivity_reason && rec.connectivity_reason !== "no_recent_activity" ? (
                            <span className="block text-[0.6875rem] text-muted">
                              {rec.connectivity_reason === "not_enrolled" ? "No agent enrolled" : rec.connectivity_reason === "endpoint_revoked" ? "Credential revoked" : rec.connectivity_reason.replaceAll("_", " ")}
                            </span>
                          ) : null}
                        </Td>
                        <Td className="text-right">
                          <span className={cn("num font-semibold", missing.stale && "text-high")}>{missing.text}</span>
                          {missing.detail ? <span className="mt-0.5 block text-xs text-muted">{missing.detail}</span> : null}
                        </Td>
                        <Td>
                          <Badge className={patchStatusTone(rec.patch_status)}>{patchStatusLabel(rec.patch_status)}</Badge>
                          {rec.patch_eligibility_reason ? (
                            <span className="mt-1 block max-w-[14rem] text-xs text-muted">{rec.patch_eligibility_reason.replaceAll("_", " ")}</span>
                          ) : null}
                        </Td>
                        <Td className="whitespace-nowrap text-xs">
                          {updated ? (
                            <>
                              <span className="block">{relativeTime(updated)}</span>
                              <span className="block text-muted">{formatDate(updated)}</span>
                            </>
                          ) : (
                            <span className="text-muted">Never</span>
                          )}
                          {failureReasons.length > 0 ? (
                            <span className="mt-1 block text-[0.6875rem] text-high"><ShieldAlert className="mr-1 inline h-3 w-3" aria-hidden="true" />{failureReasons.join(" · ")}</span>
                          ) : null}
                        </Td>
                      </Tr>
                    );
                  })}
                </tbody>
              </Table>
            </TableWrap>
            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-border px-4 py-3 text-xs text-muted">
              <span>
                Showing {items.length} of {total} endpoints · page {data.page} of {data.pages}
                {data.counts.assessment_status.unassessed ? ` · ${data.counts.assessment_status.unassessed} unassessed` : ""}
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
        <div className="sticky bottom-3 z-20 mt-4 rounded-card border border-border bg-surface p-3 shadow-lg" role="region" aria-label="Endpoint selection actions">
          <div className="flex flex-wrap items-center gap-2">
            <span className="mr-auto text-sm font-semibold">
              {selectedCount} endpoint{selectedCount === 1 ? "" : "s"} selected
              {allMode ? " (all matching)" : ""}
              {allMode && excludedIds.length > 0 ? ` · ${excludedIds.length} excluded` : ""}
            </span>
            <Button variant="secondary" size="sm" onClick={() => setReviewOpen(true)}>
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" /> Review selection
            </Button>
            <Button variant="primary" size="sm" onClick={() => updateParams({ deploy: "1" })} aria-describedby="endpoint-deploy-reason">
              Deploy
            </Button>
            <Button variant="ghost" size="sm" onClick={clearSelection}>
              <X className="h-3.5 w-3.5" aria-hidden="true" /> Clear
            </Button>
          </div>
          <p id="endpoint-deploy-reason" className="mt-1.5 text-xs leading-5 text-muted">
            Deploy opens the shared read-only deployment wizard for this selection. You choose the updates in the wizard, review exact exclusions and UTC windows, and only an administrator can approve the frozen preview; selecting endpoints never bypasses eligibility, approval or maintenance-window checks.
          </p>
        </div>
      ) : null}

      <AddEndpointDialog
        open={addOpen}
        onOpenChange={(next) => {
          setAddOpen(next);
          if (!next && params.get("add")) updateParams({ add: null });
        }}
        canAdmin={canAdmin}
      />
      {data ? (
        <SelectionReviewModal
          open={reviewOpen}
          onClose={() => setReviewOpen(false)}
          mode={allMode ? "all_matching" : "explicit_ids"}
          explicitIds={explicitIds}
          excludedIds={allMode ? excludedIds : []}
          selectedCount={selectedCount}
          expectedMatching={allMode ? total : explicitIds.length}
          snapshotVersion={data.snapshot_version}
          generatedAt={data.generated_at}
          criteria={filterCriteriaFromParams(params, sort)}
        />
      ) : null}

      <DeploymentWizard
        open={wizardOpen}
        onOpenChange={(next) => { if (!next) updateParams({ deploy: null }); }}
        selection={wizardSelection}
      />
      </div>
      )}
    </div>
  );
}
