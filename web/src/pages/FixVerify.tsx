import {
  ExternalLink,
  FileCheck2,
  ListChecks,
  Loader2,
  PlayCircle,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { api, friendlyError, type FixActionDetail, type FixPlanRow, type PatchStatus, type RemediationItem } from "../lib/api";
import { Link } from "../lib/router";
import { useAsync, useDebouncedValue } from "../lib/useApi";
import { useUrlState } from "../lib/useUrlState";
import { PageHeader } from "../components/PageHeader";
import { PlanPreview } from "../components/PlanPreview";
import { DeploymentWizard } from "../components/DeploymentWizard";
import type { DeploymentWizardSelection } from "../lib/deploymentPreview";

function patchBlockedLabel(reason?: string): string {
  switch (reason) {
    case "agent_opt_out":
    case "endpoint_not_opted_in":
      return "Agent opt-in required";
    case "old_agent_protocol":
      return "Agent upgrade required";
    case "missing_privilege":
    case "service_not_privileged":
      return "Privileged service required";
    case "unsupported_os":
    case "unsupported_manager":
      return "Unsupported platform";
    case "stale_source":
    case "source_unreachable":
    case "stale_update_data":
    case "unavailable_update":
      return "Update source unavailable";
    case "pending_conflict":
      return "Patch conflict pending";
    case "patch_disabled_server":
      return "Server managed patching disabled";
    default:
      return "Patch capability blocked";
  }
}
import Ownership from "./Ownership";
import { Card, CardBody, CardHeader } from "../components/ui/Card";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Drawer, Modal } from "../components/ui/Dialog";
import { Banner, EmptyState, ErrorState, LoadingBlock } from "../components/ui/Feedback";
import { Field, Input, Select } from "../components/ui/Field";
import { Table, TableWrap, Td, Th, Tr } from "../components/ui/Table";
import { useToast } from "../components/ui/Toast";
import { formatDate, relativeTime } from "../lib/format";

type Tab = "fix-plan" | "verification" | "exceptions" | "team";
const TABS: { id: Tab; label: string; icon: typeof ListChecks }[] = [
  { id: "fix-plan", label: "Fix Plan", icon: ListChecks },
  { id: "verification", label: "Verification", icon: FileCheck2 },
  { id: "exceptions", label: "Exceptions", icon: ShieldAlert },
];
// Team Queue is an optional workflow moved to Administration → Advanced & optional.
// Legacy /remediation?tab=team and /ownership URLs still render its secondary surface.

const OUTCOME_LABEL: Record<string, string> = {
  verified: "Verified",
  still_present: "Still present",
  inconclusive: "Inconclusive",
  pending: "Waiting",
  open: "Open",
};

function outcomeTone(outcome: string): string {
  switch (outcome) {
    case "verified":
      return "border-low/30 bg-low-soft text-low";
    case "still_present":
      return "border-critical/30 bg-critical-soft text-critical";
    case "inconclusive":
      return "border-high/30 bg-high-soft text-high";
    default:
      return "border-border bg-surface-2 text-muted";
  }
}

function stateTone(state: string): string {
  switch (state) {
    case "verified":
      return "border-low/30 bg-low-soft text-low";
    case "still_present":
      return "border-critical/30 bg-critical-soft text-critical";
    case "partially_verified":
    case "inconclusive":
      return "border-high/30 bg-high-soft text-high";
    case "awaiting_verification":
      return "border-accent/40 bg-accent-soft text-accent";
    default:
      return "border-border bg-surface-2 text-muted";
  }
}

function actionStateLabel(state: string): string {
  switch (state) {
    case "awaiting_verification":
      return "Waiting for verification";
    case "partially_verified":
      return "Partially verified";
    case "still_present":
      return "Still present";
    case "inconclusive":
      return "Inconclusive";
    case "verified":
      return "Verified";
    default:
      return state;
  }
}

function planBadgeTone(status: string): string {
  switch (status) {
    case "verified":
      return "border-low/30 bg-low-soft text-low";
    case "requires_review":
      return "border-high/30 bg-high-soft text-high";
    case "no_fix":
      return "border-high/30 bg-high-soft text-high";
    default:
      return "border-border bg-surface-2 text-muted";
  }
}

/** Canonical Remediation workspace. Legacy /fix-verify and /ownership routes render this too. */
export default function FixVerify({ initialTab }: { initialTab?: Tab | "queue" | "upgrades" | "ownership" } = {}) {
  const [params, updateParams] = useUrlState();
  const rawTab = params.get("tab");
  const tab: Tab =
    rawTab === "verification" || rawTab === "exceptions" || rawTab === "team"
      ? rawTab
      : rawTab === "fix-plan"
        ? "fix-plan"
        : rawTab === "ownership"
          ? "team"
          : rawTab === "queue" || rawTab === "upgrades"
            ? "fix-plan"
            : initialTab === "team" || initialTab === "ownership"
              ? "team"
              : "fix-plan";
  const [refreshKey, setRefreshKey] = useState(0);
  const summary = useAsync(() => api.fixVerifySummary(), [refreshKey]);
  const patchStatus = useAsync(() => api.patchStatus(), [refreshKey]);
  const { push } = useToast();

  function setTab(next: Tab) {
    updateParams({ tab: next === "fix-plan" && !params.get("tab") ? null : next });
  }

  function refreshAll() {
    setRefreshKey((k) => k + 1);
    summary.reload();
  }

  function cardTarget(id: string) {
    switch (id) {
      case "ready":
        updateParams({ tab: "fix-plan", readiness: "ready", page: null });
        break;
      case "investigation":
        updateParams({ tab: "fix-plan", readiness: "needs_investigation", page: null });
        break;
      case "waiting":
        updateParams({ tab: "verification", readiness: null, page: null });
        break;
      case "verified":
        updateParams({ tab: "verification", readiness: null, page: null });
        break;
      case "accepted":
        updateParams({ tab: "exceptions", readiness: null, page: null });
        break;
    }
  }

  const cards = summary.data?.cards ?? [];

  return (
    <div className="space-y-4">
      <PageHeader
        title="Remediation"
        description="See exactly what to update, apply it safely, and prove with a later assessment that the vulnerability is gone."
        help={`Findings are grouped into one compatible corrective action per asset: one package upgrade or one Windows cumulative update can close many findings. Recording an update does not resolve findings — only a later complete assessment can verify them, and every outcome leaves a receipt.`}
        actions={
          <Button variant="secondary" onClick={refreshAll}>
            <RefreshCw className="h-4 w-4" aria-hidden="true" /> Refresh
          </Button>
        }
      />

      {summary.error ? (
        <ErrorState title="Could not load the Remediation summary" message={summary.error.message} onRetry={summary.reload} />
      ) : null}

      {summary.data ? (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-5" aria-label="Remediation summary">
          {cards.map((card) => (
            <button
              key={card.id}
              type="button"
              onClick={() => cardTarget(card.id)}
              className="card metric-card min-w-0 p-4 text-left transition-colors hover:border-accent/50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
            >
              <p className="text-[0.8125rem] font-medium text-muted">{card.label}</p>
              <p className="num mt-1.5 text-[1.75rem] font-bold tracking-tight">{card.count}</p>
              <p className="mt-0.5 text-xs leading-4 text-subtle">{card.hint}</p>
            </button>
          ))}
        </div>
      ) : summary.loading ? (
        <LoadingBlock label="Loading Remediation summary" />
      ) : null}

      {summary.data && !summary.data.automation.enabled ? (
        <p className="text-xs leading-5 text-muted">
          Managed endpoint execution is disabled by default. Apply the update yourself with the exact guidance below, then record it
          and rescan to verify. <span className="text-subtle">{summary.data.automation.reason}</span>
        </p>
      ) : null}

      <div className="flex flex-wrap gap-1 border-b border-border" role="tablist" aria-label="Remediation views">
        {TABS.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            id={`fixverify-tab-${id}`}
            role="tab"
            type="button"
            aria-controls={`fixverify-panel-${id}`}
            aria-selected={tab === id}
            onClick={() => setTab(id)}
            className={`-mb-px inline-flex items-center gap-1.5 border-b-2 px-3 py-2 text-sm ${
              tab === id ? "border-accent font-medium text-accent" : "border-transparent text-muted hover:text-fg"
            }`}
          >
            <Icon className="h-4 w-4" aria-hidden="true" />
            {label}
            {id === "verification" && summary.data && summary.data.totals.waiting_for_verification > 0 ? (
              <span className="rounded-full bg-accent-soft px-1.5 text-xs text-accent">
                {summary.data.totals.waiting_for_verification}
              </span>
            ) : null}
            {id === "exceptions" && summary.data && summary.data.totals.accepted_risk > 0 ? (
              <span className="rounded-full bg-surface-2 px-1.5 text-xs text-muted">
                {summary.data.totals.accepted_risk}
              </span>
            ) : null}
          </button>
        ))}
      </div>

      {tab === "fix-plan" ? (
        <div id="fixverify-panel-fix-plan" role="tabpanel" aria-labelledby="fixverify-tab-fix-plan" tabIndex={0}>
          <FixPlanTab
            params={params}
            updateParams={updateParams}
            refreshKey={refreshKey}
            onChanged={refreshAll}
            push={push}
            managed={patchStatus.data ?? undefined}
          />
        </div>
      ) : null}
      {tab === "verification" ? (
        <div id="fixverify-panel-verification" role="tabpanel" aria-labelledby="fixverify-tab-verification" tabIndex={0}>
          <VerificationTab refreshKey={refreshKey} onChanged={refreshAll} push={push} />
        </div>
      ) : null}
      {tab === "exceptions" ? (
        <div id="fixverify-panel-exceptions" role="tabpanel" aria-labelledby="fixverify-tab-exceptions" tabIndex={0}>
          <ExceptionsTab refreshKey={refreshKey} onChanged={refreshAll} push={push} />
        </div>
      ) : null}
      {tab === "team" ? (
        <div id="fixverify-panel-team" role="tabpanel" aria-label="Optional Team Queue legacy view" tabIndex={0} className="space-y-3">
          <Banner tone="info" title="Optional workflow moved to Administration → Advanced & optional">
            Team Queue and ownership are optional and never required for routine patching. This legacy URL still works; open{" "}
            <Link to="/settings?tab=advanced&section=team" className="text-accent underline underline-offset-2">Advanced &amp; optional</Link>{" "}
            for the canonical location.
          </Banner>
          <TeamQueueTab push={push} />
        </div>
      ) : null}
    </div>
  );
}

type Push = (message: string, tone?: "success" | "error") => void;
type UpdateParams = (changes: Record<string, string | null | undefined>, options?: { replace?: boolean }) => void;

function FixPlanTab({
  params,
  updateParams,
  refreshKey,
  onChanged,
  push,
  managed,
}: {
  params: URLSearchParams;
  updateParams: UpdateParams;
  refreshKey: number;
  onChanged: () => void;
  push: Push;
  managed?: PatchStatus;
}) {
  const readiness = params.get("readiness") ?? "";
  const severity = params.get("severity") ?? "";
  const page = Math.max(1, Number(params.get("page") ?? "1") || 1);
  const urlQuery = params.get("q") ?? "";
  const [search, setSearch] = useState(urlQuery);
  const debouncedSearch = useDebouncedValue(search, 250);
  useEffect(() => setSearch(urlQuery), [urlQuery]);
  useEffect(() => {
    if (debouncedSearch !== urlQuery) updateParams({ q: debouncedSearch || null, page: null });
  }, [debouncedSearch, urlQuery, updateParams]);

  const plan = useAsync(
    () =>
      api.fixVerifyPlan({
        readiness: readiness || undefined,
        severity: severity || undefined,
        q: urlQuery || undefined,
        page,
        page_size: 20,
      }),
    [readiness, severity, urlQuery, page, refreshKey],
  );
  const [detailId, setDetailId] = useState<string | null>(null);
  const [applying, setApplying] = useState<FixPlanRow | null>(null);
  const [applyNote, setApplyNote] = useState("");
  const [queueRescan, setQueueRescan] = useState(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [wizardSelection, setWizardSelection] = useState<DeploymentWizardSelection | null>(null);
  const [managedLookup, setManagedLookup] = useState<string | null>(null);
  const [accepting, setAccepting] = useState<FixPlanRow | null>(null);
  const [acceptReason, setAcceptReason] = useState("");
  const [acceptDays, setAcceptDays] = useState(30);
  const { push: localPush } = useToast();
  const notify = push ?? localPush;

  async function rescan(row: FixPlanRow) {
    setBusyAction(`rescan:${row.action_id}`);
    try {
      const res = await api.rescanFixVerifyAsset(row.asset);
      notify(res.created ? `Rescan queued for ${row.asset}` : `A rescan is already queued for ${row.asset}`);
    } catch (err) {
      notify(friendlyError(err, `Could not queue a rescan for ${row.asset}`), "error");
    } finally {
      setBusyAction(null);
    }
  }

  async function submitApplied() {
    if (!applying) return;
    setBusyAction(`apply:${applying.action_id}`);
    try {
      await api.applyFixVerifyAction(applying.action_id, { note: applyNote });
      if (queueRescan && applying.can_rescan) {
        try {
          await api.rescanFixVerifyAsset(applying.asset);
          notify(`Recorded as applied and queued a rescan for ${applying.asset}. Findings stay open until the assessment verifies them.`);
        } catch (err) {
          notify(
            `Recorded as applied, but the rescan could not be queued: ${friendlyError(err, "rescan failed")}`,
            "error",
          );
        }
      } else {
        notify(`Recorded as applied on ${applying.asset}. A later complete assessment is required to verify it.`);
      }
      setApplying(null);
      setApplyNote("");
      onChanged();
    } catch (err) {
      notify(friendlyError(err, "Could not record this action as applied"), "error");
    } finally {
      setBusyAction(null);
    }
  }

  async function submitAccept() {
    if (!accepting) return;
    setBusyAction(`accept:${accepting.action_id}`);
    try {
      const res = await api.remediationGroupAction({
        asset: accepting.asset,
        product: accepting.product,
        fixed_version: accepting.target_version ?? "",
        item_ids: accepting.finding_ids,
        action: "accept",
        reason: acceptReason,
        days: acceptDays,
      });
      notify(`Accepted risk for ${res.changed} finding(s) on ${accepting.asset} until the review date.`);
      setAccepting(null);
      setAcceptReason("");
      onChanged();
    } catch (err) {
      notify(friendlyError(err, "Could not record the risk acceptance"), "error");
    } finally {
      setBusyAction(null);
    }
  }

  function clearFilters() {
    setSearch("");
    updateParams({ readiness: null, severity: null, q: null, page: null });
  }

  const hasFilters = Boolean(readiness || severity || urlQuery);
  const data = plan.data;

  async function openManagedPreview(row: FixPlanRow) {
    if (managedLookup) return;
    setManagedLookup(row.action_id);
    try {
      const target = (row.kb || row.target_version || row.target_build || "").trim().toLowerCase();
      const product = (row.package_name || row.product || "").trim().toLowerCase();
      const endpointUpdates = await api.endpointUpdates(row.asset, { state: "offered", source_status: "fresh_complete", page_size: 200 });
      const match = endpointUpdates.items.find((obs) => {
        if (obs.state && obs.state !== "offered") return false;
        if (obs.source_status && obs.source_status !== "fresh_complete") return false;
        const obsTarget = (obs.kb || obs.target_version || "").trim().toLowerCase();
        const obsPackage = (obs.package_name || obs.update_id || "").trim().toLowerCase();
        const targetMatches = !target || obsTarget === target;
        const productMatches = !product || obsPackage === product || obsPackage.includes(product) || product.includes(obsPackage);
        return targetMatches && productMatches;
      });
      if (!match?.catalog_id) {
        notify(
          "No current offered update evidence matches this Fix Plan action. Refresh endpoint updates or use Review & commands / Record external fix; no deployment was created.",
          "error",
        );
        return;
      }
      setWizardSelection({
        source: "fix-plan",
        updateIds: [match.catalog_id],
        endpointIds: row.agent_id ? [row.agent_id] : undefined,
        endpointFilter: row.agent_id ? undefined : { q: row.asset },
      });
    } catch (err) {
      notify(friendlyError(err, "Could not match this Fix Plan action to an offered update"), "error");
    } finally {
      setManagedLookup(null);
    }
  }

  return (
    <div className="space-y-3">
      <Card>
        <CardBody className="space-y-3">
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-[min(100%,16rem)] flex-1">
              <label htmlFor="fix-plan-search" className="sr-only">
                Search fix actions by component, asset or CVE
              </label>
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-subtle" aria-hidden="true" />
                <Input
                  id="fix-plan-search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="CVE, package, host or fixed version…"
                  className="pl-8"
                />
              </div>
            </div>
            <label className="text-xs text-muted">
              <span className="mb-1 block">Severity</span>
              <Select
                value={severity}
                onChange={(e) => updateParams({ severity: e.target.value || null, page: null })}
                aria-label="Filter fix plan by severity"
              >
                <option value="">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </Select>
            </label>
            <label className="text-xs text-muted">
              <span className="mb-1 block">Lane</span>
              <Select
                value={readiness}
                onChange={(e) => updateParams({ readiness: e.target.value || null, page: null })}
                aria-label="Filter fix plan lane"
              >
                <option value="">All fixes</option>
                <option value="ready">Ready to patch</option>
                <option value="needs_investigation">Needs investigation</option>
              </Select>
            </label>
            {hasFilters ? (
              <Button variant="ghost" onClick={clearFilters}>
                Clear filters
              </Button>
            ) : null}
            <Button variant="ghost" onClick={plan.reload}>
              Refresh
            </Button>
          </div>
          <p className="text-xs text-subtle">
            {data ? `${data.total} corrective action${data.total === 1 ? "" : "s"} · page ${data.page} of ${data.pages}` : "Loading fix plan…"}
          </p>
        </CardBody>
      </Card>

      {managed?.enabled && data ? (
        <Card>
          <CardBody className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium text-fg">Managed deployment</span>
            <span className="min-w-0 flex-1 text-xs leading-5 text-muted">
              Managed patch execution now uses the shared immutable preview wizard. Use <span className="font-medium text-fg">Review &amp; deploy</span> on a ready fix, or start from Updates or Endpoints to select updates and a target population. Manual <span className="font-medium text-fg">Review &amp; commands</span> and <span className="font-medium text-fg">Record external fix</span> remain secondary paths for fixes without managed support.
            </span>
          </CardBody>
        </Card>
      ) : null}

      {plan.loading && !data ? <LoadingBlock label="Loading Fix Plan" /> : null}
      {plan.error ? <ErrorState message={plan.error.message} onRetry={plan.reload} /> : null}
      {data && data.items.length === 0 ? (
        <Card>
          <EmptyState
            title={hasFilters ? "No fix actions match these filters" : "No open fixes in the plan"}
            description={
              hasFilters
                ? "Clear the filters to see every open corrective action. Findings waiting for verification live in the Verification tab."
                : "Open findings appear here as soon as a complete assessment produces an actionable corrective action."
            }
            action={hasFilters ? <Button variant="secondary" onClick={clearFilters}>Clear filters</Button> : null}
          />
        </Card>
      ) : null}

      <div className="space-y-3">
        {(data?.items ?? []).map((row) => (
          <Card key={row.action_id} className="overflow-hidden">
            <CardBody className="space-y-3">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="flex min-w-0 items-start gap-2">
                  <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="text-base font-semibold tracking-tight">{row.title}</h2>
                    <Badge className={planBadgeTone(row.status)}>{row.status_label}</Badge>
                    {row.impact.kev > 0 ? (
                      <Badge className="border-critical/40 bg-critical-soft text-critical">KEV {row.impact.kev}</Badge>
                    ) : null}
                    {row.restart.required ? (
                      <Badge className="border-critical/40 bg-critical-soft text-critical">restart required</Badge>
                    ) : null}
                  </div>
                  <p className="mt-1 text-sm leading-5 text-muted">{row.summary}</p>
                  <p className="mt-1 text-xs text-subtle">
                    <span className="mono">{row.asset}</span>
                    {row.agent_id ? ` · agent ${row.agent_id}` : " · no active agent"}
                    {row.agent_id ? ` · ${row.agent_online ? "online" : "offline"}` : ""}
                  </p>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {row.readiness === "ready" && managed?.enabled && row.managed_supported && row.can_rescan && row.agent_managed_patching ? (
                    <Button variant="primary" size="sm" onClick={() => void openManagedPreview(row)} disabled={managedLookup === row.action_id}>
                      {managedLookup === row.action_id ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : <Wrench className="h-3.5 w-3.5" aria-hidden="true" />}
                      Review &amp; deploy
                    </Button>
                  ) : null}
                  {row.readiness === "ready" && managed?.enabled && row.managed_supported && row.can_rescan && !row.agent_managed_patching ? (
                    <Badge
                      className="border-border bg-surface-2 text-muted"
                      title={row.agent_patch_blocked_reason || "Run clanker-guard-agent managed-patching enable and install the privileged managed service on this endpoint."}
                    >
                      {patchBlockedLabel(row.agent_patch_blocked_reason)}
                    </Badge>
                  ) : null}
                  <Button variant="secondary" size="sm" onClick={() => setDetailId(row.action_id)}>
                    Review &amp; commands
                  </Button>
                  {row.can_rescan ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => rescan(row)}
                      disabled={busyAction === `rescan:${row.action_id}`}
                    >
                      {busyAction === `rescan:${row.action_id}` ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                      ) : (
                        <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                      )}
                      Rescan
                    </Button>
                  ) : null}
                  {row.readiness === "ready" ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => {
                        setApplying(row);
                        setApplyNote("");
                        setQueueRescan(Boolean(row.can_rescan));
                      }}
                    >
                      <PlayCircle className="h-3.5 w-3.5" aria-hidden="true" /> Record external fix
                    </Button>
                  ) : null}
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => {
                      setAccepting(row);
                      setAcceptReason("");
                      setAcceptDays(30);
                    }}
                  >
                    <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" /> Accept risk
                  </Button>
                </div>
              </div>

              {row.reason ? <p className="rounded-md border border-border bg-surface-2 px-2.5 py-2 text-xs text-muted">{row.reason}</p> : null}

              <div className="grid gap-2 text-xs sm:grid-cols-2 xl:grid-cols-4">
                <div className="rounded-md border border-border bg-surface-2 px-2.5 py-2">
                  <p className="font-semibold uppercase tracking-wide text-subtle">Expected impact</p>
                  <p className="mt-1 text-fg">
                    <span className="font-semibold">{row.impact.findings}</span> finding{row.impact.findings === 1 ? "" : "s"} ·{" "}
                    {row.impact.critical > 0 ? `${row.impact.critical} critical ` : ""}
                    {row.impact.high > 0 ? `${row.impact.high} high ` : ""}
                    {row.impact.kev > 0 ? `${row.impact.kev} KEV` : ""}
                  </p>
                  <p className="mt-0.5 text-subtle">
                    {row.impact.confirmed} confirmed{row.impact.uncertain > 0 ? ` · ${row.impact.uncertain} needs review` : ""}
                  </p>
                </div>
                <div className="rounded-md border border-border bg-surface-2 px-2.5 py-2">
                  <p className="font-semibold uppercase tracking-wide text-subtle">Exact update</p>
                  <p className="mono mt-1 break-words text-fg">{row.kb || row.target_version || row.target_build || "Not determined"}</p>
                  <p className="mt-0.5 text-subtle">
                    {row.installed_version ? `from ${row.installed_version}` : "installed version not recorded"}
                    {row.kb && row.target_build ? ` · build ${row.target_build}` : ""}
                  </p>
                </div>
                <div className="rounded-md border border-border bg-surface-2 px-2.5 py-2">
                  <p className="font-semibold uppercase tracking-wide text-subtle">Restart &amp; disruption</p>
                  <p className="mt-1 text-fg">
                    {row.restart.required
                      ? "OS restart required"
                      : row.restart.services && row.restart.services.length > 0
                        ? `Service restart: ${row.restart.services.join(", ")}`
                        : "No OS restart reported"}
                  </p>
                  <p className="mt-0.5 text-subtle">{row.disruptive ? "Schedule a maintenance window" : "Check operational notes before applying"}</p>
                </div>
                <div className="rounded-md border border-border bg-surface-2 px-2.5 py-2">
                  <p className="font-semibold uppercase tracking-wide text-subtle">Evidence</p>
                  <p className="mt-1 text-fg">
                    {row.evidence[0]?.detail || row.evidence[0]?.kind || "See review panel"}
                  </p>
                  {row.evidence.length > 1 ? <p className="mt-0.5 text-subtle">+{row.evidence.length - 1} more evidence record(s)</p> : null}
                </div>
              </div>

              {row.impact.cves.length > 0 ? (
                <p className="text-xs leading-5 text-muted">
                  <span className="font-medium text-fg">CVEs:</span>{" "}
                  <span className="mono break-words">{row.impact.cves.slice(0, 8).join(", ")}</span>
                  {row.impact.cves.length > 8 ? <span className="text-subtle"> +{row.impact.cves.length - 8} more</span> : null}
                </p>
              ) : null}

              {row.operational_considerations.length > 0 ? (
                <p className="text-xs leading-5 text-muted">
                  <span className="font-medium text-fg">Operational:</span> {row.operational_considerations[0]}
                  {row.operational_considerations.length > 1 ? ` (+${row.operational_considerations.length - 1} more in review)` : ""}
                </p>
              ) : null}

              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="text-subtle">Next action:</span>
                {row.readiness === "ready" ? (
                  managed?.enabled && row.managed_supported && row.can_rescan && row.agent_managed_patching ? (
                    <>
                      <span className="text-fg">Patch with agent inside an approved maintenance window; verification and its receipt run automatically.</span>
                      <span className="text-subtle">Manual commands remain available under Review &amp; commands.</span>
                    </>
                  ) : managed?.enabled && row.managed_supported && row.can_rescan && !row.agent_managed_patching ? (
                    <>
                      <span className="text-fg">
                        {row.agent_patch_blocked_reason === "old_agent_protocol"
                          ? "Upgrade the agent to advertise a compatible patch capability, or apply manually under Review & commands."
                          : row.agent_patch_blocked_reason === "missing_privilege" || row.agent_patch_blocked_reason === "service_not_privileged"
                            ? "Install the privileged managed service (service install --managed) on this endpoint, or apply manually under Review & commands."
                            : row.agent_patch_blocked_reason && row.agent_patch_blocked_reason !== "agent_opt_out" && row.agent_patch_blocked_reason !== "endpoint_not_opted_in"
                              ? `Resolve ${row.agent_patch_blocked_reason.replaceAll("_", " ")} on this endpoint, or apply manually under Review & commands.`
                              : "Run clanker-guard-agent managed-patching enable on this endpoint, or apply manually under Review & commands."}
                      </span>
                    </>
                  ) : (
                    <>
                      <span className="text-fg">Apply the update using the exact commands, record it as an external fix, then rescan to verify.</span>
                      {!row.can_rescan ? (
                        <span className="text-subtle">No active agent — install one in Fleet or run a scan from Scans.</span>
                      ) : null}
                    </>
                  )
                ) : (
                  <span className="text-fg">Investigate the evidence before changing anything; no update command is recommended yet.</span>
                )}
              </div>
            </CardBody>
          </Card>
        ))}
      </div>

      {data && data.pages > 1 ? (
        <div className="flex items-center justify-between gap-2">
          <Button
            variant="secondary"
            size="sm"
            disabled={data.page <= 1}
            onClick={() => updateParams({ page: String(data.page - 1) })}
          >
            Previous
          </Button>
          <span className="text-xs text-muted">Page {data.page} of {data.pages}</span>
          <Button
            variant="secondary"
            size="sm"
            disabled={data.page >= data.pages}
            onClick={() => updateParams({ page: String(data.page + 1) })}
          >
            Next
          </Button>
        </div>
      ) : null}

      <ActionDetailDrawer actionId={detailId} onClose={() => setDetailId(null)} />

      <Modal
        open={applying !== null}
        onOpenChange={(open) => {
          if (!open) setApplying(null);
        }}
        title={applying ? `Record external fix: ${applying.title}` : "Record external fix"}
        description="Manual fallback when an agent cannot patch this action. Recording a change opens a verification expectation; it does not resolve any finding, and only a later complete assessment can do that."
      >
        <div className="space-y-3">
          <Field label="What did you apply? (optional)" htmlFor="fix-apply-note" hint="Example: installed OpenSSL 3.0.13-1ubuntu3.9 from the vendor repository.">
            <Input
              id="fix-apply-note"
              value={applyNote}
              onChange={(e) => setApplyNote(e.target.value)}
              placeholder="Maintenance note for the audit trail"
            />
          </Field>
          <label className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              checked={queueRescan}
              onChange={(e) => setQueueRescan(e.target.checked)}
              disabled={!applying?.can_rescan}
              className="mt-0.5 h-4 w-4"
            />
            <span>
              Queue a rescan on this asset now
              {applying && !applying.can_rescan ? (
                <span className="block text-xs text-subtle">No active agent is enrolled, so a rescan cannot be queued from here.</span>
              ) : (
                <span className="block text-xs text-subtle">Runs the same read-only assessment and lets the server verify the outcome.</span>
              )}
            </span>
          </label>
          {applying ? (
            <p className="text-xs text-muted">
              Targets <span className="num font-medium">{applying.impact.findings}</span> finding(s) on{" "}
              <span className="mono">{applying.asset}</span>.
            </p>
          ) : null}
          <div className="flex flex-wrap gap-2">
            <Button variant="primary" onClick={submitApplied} disabled={busyAction !== null}>
              {busyAction?.startsWith("apply:") ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : null}
              Record applied
            </Button>
            <Button variant="ghost" onClick={() => setApplying(null)}>
              Cancel
            </Button>
          </div>
        </div>
      </Modal>

      <DeploymentWizard
        open={wizardSelection !== null}
        onOpenChange={(next) => { if (!next) setWizardSelection(null); }}
        selection={wizardSelection ?? { source: "fix-plan" }}
        onCommitted={() => onChanged()}
      />

      <Modal
        open={accepting !== null}
        onOpenChange={(open) => {
          if (!open) setAccepting(null);
        }}
        title={accepting ? `Accept risk for ${accepting.product} on ${accepting.asset}` : "Accept risk"}
        description="A risk acceptance is temporary and documented: the findings stay visible, keep their history, and reopen when the review date passes."
      >
        <div className="space-y-3">
          <Field label="Reason" htmlFor="fix-accept-reason" hint="What makes this acceptable, and what is covering the risk in the meantime?">
            <Input
              id="fix-accept-reason"
              value={acceptReason}
              onChange={(e) => setAcceptReason(e.target.value)}
              placeholder="e.g. vendor patch lands in Q3; host is isolated by a network rule"
            />
          </Field>
          <Field label="Review in" htmlFor="fix-accept-days">
            <Select id="fix-accept-days" value={String(acceptDays)} onChange={(e) => setAcceptDays(Number(e.target.value))}>
              {[30, 60, 90, 180].map((d) => (
                <option key={d} value={d}>
                  {d} days
                </option>
              ))}
            </Select>
          </Field>
          <p className="text-xs text-muted">
            The server requires a stated reason; accepting risk never marks a finding resolved.
          </p>
          <div className="flex flex-wrap gap-2">
            <Button
              variant="primary"
              onClick={submitAccept}
              disabled={acceptReason.trim().length < 8 || busyAction !== null}
            >
              <ShieldAlert className="h-4 w-4" aria-hidden="true" /> Accept risk until the review date
            </Button>
            <Button variant="ghost" onClick={() => setAccepting(null)}>
              Cancel
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
}

function ActionDetailDrawer({ actionId, onClose }: { actionId: string | null; onClose: () => void }) {
  const detail = useAsync<FixActionDetail | null>(
    () => (actionId ? api.fixVerifyAction(actionId) : Promise.resolve(null)),
    [actionId],
  );
  return (
    <Drawer
      open={actionId !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={detail.data?.plan.title ?? "Fix details"}
      description={detail.data?.plan.summary}
      width="lg"
    >
      {detail.loading && !detail.data ? <LoadingBlock label="Loading fix details" /> : null}
      {detail.error ? <ErrorState message={detail.error.message} onRetry={detail.reload} /> : null}
      {detail.data ? (
        <div className="space-y-5">
          <PlanPreview plan={detail.data.plan} />
          <div>
            <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">
              Findings behind this action ({detail.data.items.length})
            </h3>
            {detail.data.items.length === 0 ? (
              <p className="text-sm text-muted">No individual findings are attached to this action.</p>
            ) : (
              <div className="space-y-1.5">
                {detail.data.items.map(({ item, outcome, reason, outcome_report_id }) => (
                  <div key={item.id} className="rounded-md border border-border bg-surface-2 px-2.5 py-2 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="mono font-medium">{item.vulnerability_id}</span>
                      <Badge className={outcomeTone(outcome)}>{OUTCOME_LABEL[outcome] ?? outcome}</Badge>
                      <span className="text-muted">{item.product} {item.installed_version}</span>
                      <a
                        href={`/vulnerabilities?q=${encodeURIComponent(item.vulnerability_id)}&asset=${encodeURIComponent(item.asset)}`}
                        className="ml-auto inline-flex items-center gap-1 text-accent underline underline-offset-2"
                      >
                        Open finding <ExternalLink className="h-3 w-3" aria-hidden="true" />
                      </a>
                    </div>
                    {reason ? <p className="mt-1 text-muted">{reason}</p> : null}
                    {outcome_report_id ? <p className="mt-0.5 text-subtle">Assessment {outcome_report_id}</p> : null}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      ) : null}
    </Drawer>
  );
}

function VerificationTab({
  refreshKey,
  onChanged,
  push,
}: {
  refreshKey: number;
  onChanged: () => void;
  push: Push;
}) {
  const verification = useAsync(() => api.fixVerifyVerification(), [refreshKey]);
  const [busy, setBusy] = useState<string | null>(null);
  const [detailActionId, setDetailActionId] = useState<string | null>(null);
  const { push: localPush } = useToast();
  const notify = push ?? localPush;
  const data = verification.data;

  async function rescan(asset: string) {
    setBusy(`rescan:${asset}`);
    try {
      const res = await api.rescanFixVerifyAsset(asset);
      notify(res.created ? `Rescan queued for ${asset}` : `A rescan is already queued for ${asset}`);
      onChanged();
    } catch (err) {
      notify(friendlyError(err, `Could not queue a rescan for ${asset}`), "error");
    } finally {
      setBusy(null);
    }
  }

  async function verifyNow(item: RemediationItem) {
    setBusy(`verify:${item.id}`);
    try {
      await api.verifyRemediation(item.id, {});
      notify(`${item.vulnerability_id} verified with the stored assessment.`);
      onChanged();
    } catch (err) {
      notify(friendlyError(err, "Could not verify this finding with the stored assessment"), "error");
    } finally {
      setBusy(null);
    }
  }

  const proof = data?.proof;

  return (
    <div className="space-y-4">
      {verification.loading && !data ? <LoadingBlock label="Loading verification status" /> : null}
      {verification.error ? <ErrorState message={verification.error.message} onRetry={verification.reload} /> : null}
      {data ? (
        <>
          <Card>
            <CardHeader
              title="Proof & reporting"
              description="Measured from durable verification receipts and current work state; never from installation success alone."
              actions={<Badge className="border-border bg-surface-2 text-muted">last 30 days</Badge>}
            />
            <CardBody>
              {proof ? (
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                  {[
                    { label: "Targeted findings verified", value: proof.verified_findings, hint: `${Math.round(proof.verification_rate * 100)}% of ${(proof.outcome_counts.verified ?? 0) + (proof.outcome_counts.still_present ?? 0) + (proof.outcome_counts.inconclusive ?? 0)} outcomes` },
                    { label: "Still present", value: proof.still_present_findings, hint: "returned to the fix plan" },
                    { label: "Inconclusive", value: proof.inconclusive_findings, hint: "need additional evidence" },
                    { label: "Findings remaining", value: proof.findings_remaining, hint: "open in the fix plan" },
                    { label: "Waiting for verification", value: proof.pending_verification, hint: "awaiting a qualifying assessment" },
                    { label: "Systems needing reboot", value: proof.systems_requiring_reboot, hint: "applied actions with pending restart" },
                    { label: "Systems needing action", value: proof.systems_requiring_action, hint: "still present or inconclusive" },
                    { label: "Updates applied", value: proof.actions_applied, hint: `${proof.actions_failed} failed · ${proof.actions_canceled} canceled` },
                    { label: "Reopened findings", value: proof.reopened_findings, hint: "reported again after closure" },
                    { label: "Median time to verify", value: proof.median_time_to_verify_hours > 0 ? `${proof.median_time_to_verify_hours.toFixed(1)}h` : "—", hint: "from first seen to verified receipt" },
                  ].map((m) => (
                    <div key={m.label} className="rounded-md border border-border bg-surface-2 px-3 py-2">
                      <p className="text-xs font-medium text-muted">{m.label}</p>
                      <p className="num mt-1 text-2xl font-semibold">{m.value}</p>
                      <p className="mt-0.5 text-xs text-subtle">{m.hint}</p>
                    </div>
                  ))}
                </div>
              ) : null}
              {(proof?.requires_reboot_assets ?? []).length > 0 ||
              (proof?.requires_action_assets ?? []).length > 0 ||
              (proof?.reopened_details ?? []).length > 0 ? (
                <div className="mt-3 grid gap-2 text-xs sm:grid-cols-2">
                  {(proof?.requires_reboot_assets ?? []).length > 0 ? (
                    <div className="rounded-md border border-border p-2">
                      <p className="font-medium text-fg">Systems requiring reboot</p>
                      <p className="mt-1 mono break-words text-muted">{proof!.requires_reboot_assets!.join(", ")}</p>
                    </div>
                  ) : null}
                  {(proof?.requires_action_assets ?? []).length > 0 ? (
                    <div className="rounded-md border border-border p-2">
                      <p className="font-medium text-fg">Systems requiring administrator action</p>
                      <p className="mt-1 mono break-words text-muted">{proof!.requires_action_assets!.join(", ")}</p>
                    </div>
                  ) : null}
                  {(proof?.reopened_details ?? []).length > 0 ? (
                    <div className="rounded-md border border-border p-2 sm:col-span-2">
                      <p className="font-medium text-fg">Vulnerabilities that returned</p>
                      <p className="mt-1 mono break-words text-muted">{proof!.reopened_details!.join(" · ")}</p>
                    </div>
                  ) : null}
                </div>
              ) : null}
              <p className="mt-3 text-xs text-subtle">
                Verified reopens automatically if a later assessment reports the vulnerability again. Inconclusive outcomes never close
                findings.
              </p>
            </CardBody>
          </Card>

          <Card>
            <CardHeader
              title="Applied actions awaiting verification"
              description="Each applied change targets specific findings. A later complete assessment decides Verified, Still present or Inconclusive."
            />
            <CardBody className="space-y-3">
              {data.actions.length === 0 ? (
                <EmptyState
                  title="No applied actions yet"
                  description="Record an update as applied from the Fix Plan, then rescan. Verification outcomes and receipts appear here."
                />
              ) : (
                data.actions.map((action) => (
                  <div key={action.id} className="rounded-md border border-border p-3">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="text-sm font-semibold">{action.action_label || action.product || action.id}</h3>
                          <Badge className={stateTone(action.state)}>{actionStateLabel(action.state)}</Badge>
                        </div>
                        <p className="mt-1 text-xs text-muted">
                          <span className="mono">{action.asset}</span>
                          {action.applied_by ? ` · recorded by ${action.applied_by}` : ""}
                          {action.applied_at ? ` · ${formatDate(action.applied_at)}` : ""}
                        </p>
                        {action.notes ? <p className="mt-1 text-xs text-muted">Note: {action.notes}</p> : null}
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        <Button size="sm" variant="secondary" onClick={() => setDetailActionId(action.id)}>
                          View findings
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => rescan(action.asset)}
                          disabled={busy === `rescan:${action.asset}`}
                        >
                          {busy === `rescan:${action.asset}` ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                          ) : (
                            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
                          )}
                          Rescan asset
                        </Button>
                      </div>
                    </div>
                    <div className="mt-2 flex flex-wrap gap-1.5 text-xs">
                      <Badge className="border-low/30 bg-low-soft text-low">Verified {action.counts.verified}</Badge>
                      <Badge className="border-critical/30 bg-critical-soft text-critical">Still present {action.counts.still_present}</Badge>
                      <Badge className="border-high/30 bg-high-soft text-high">Inconclusive {action.counts.inconclusive}</Badge>
                      <Badge className="border-border bg-surface-2 text-muted">Waiting {action.counts.pending}</Badge>
                    </div>
                  </div>
                ))
              )}
            </CardBody>
          </Card>

          <Card>
            <CardHeader
              title="Findings waiting for verification"
              description="A finding only resolves when a qualifying assessment no longer reports it. Incomplete evidence produces an inconclusive outcome, never a closure."
            />
            <CardBody>
              {data.pending_items.length === 0 ? (
                <EmptyState
                  title="Nothing waiting for verification"
                  description="Findings that disappeared from a complete assessment but are not tied to a recorded action also appear here."
                />
              ) : (
                <TableWrap>
                  <Table caption="Findings waiting for verification">
                    <thead>
                      <tr>
                        <Th>Asset</Th>
                        <Th>Finding</Th>
                        <Th>State</Th>
                        <Th>Evidence</Th>
                        <Th>Next action</Th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.pending_items.map((item) => (
                        <Tr key={item.id}>
                          <Td className="mono text-xs">{item.asset}</Td>
                          <Td>
                            <span className="mono text-xs">{item.vulnerability_id}</span>
                            <span className="block text-xs text-subtle">{item.product} {item.installed_version}</span>
                          </Td>
                          <Td><Badge className={outcomeTone("pending")}>{OUTCOME_LABEL.pending}</Badge></Td>
                          <Td className="text-xs text-muted">{item.evidence}</Td>
                          <Td>
                            <div className="flex flex-wrap gap-1.5">
                              <Button size="sm" variant="secondary" onClick={() => rescan(item.asset)} disabled={busy === `rescan:${item.asset}`}>
                                Rescan
                              </Button>
                              <Button size="sm" variant="secondary" onClick={() => verifyNow(item)} disabled={busy === `verify:${item.id}`}>
                                Check latest assessment
                              </Button>
                            </div>
                          </Td>
                        </Tr>
                      ))}
                    </tbody>
                  </Table>
                </TableWrap>
              )}
            </CardBody>
          </Card>

          <Card>
            <CardHeader
              title="Verification receipts"
              description="Immutable records of verified, still-present and inconclusive outcomes. Each names the assessment that produced it."
            />
            <CardBody>
              {data.receipts.length === 0 ? (
                <EmptyState
                  title="No verification receipts yet"
                  description="Receipts are created when an assessment verifies a fix, disproves it, or cannot determine the outcome from complete evidence."
                />
              ) : (
                <TableWrap>
                  <Table caption="Verification receipts">
                    <thead>
                      <tr>
                        <Th>When</Th>
                        <Th>Outcome</Th>
                        <Th>Asset</Th>
                        <Th>Finding</Th>
                        <Th>Assessment</Th>
                        <Th>Detail</Th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.receipts.map((r) => (
                        <Tr key={r.id}>
                          <Td className="whitespace-nowrap text-xs">{formatDate(r.verified_at)}<span className="block text-subtle">{relativeTime(r.verified_at)}</span></Td>
                          <Td><Badge className={outcomeTone(r.outcome)}>{OUTCOME_LABEL[r.outcome] ?? r.outcome}</Badge></Td>
                          <Td className="mono text-xs">{r.asset}</Td>
                          <Td><span className="mono text-xs">{r.vulnerability_id}</span><span className="block text-xs text-subtle">{r.product}</span></Td>
                          <Td className="mono text-xs">{r.verification_report_id}</Td>
                          <Td className="max-w-md text-xs text-muted">{r.reason}</Td>
                        </Tr>
                      ))}
                    </tbody>
                  </Table>
                </TableWrap>
              )}
            </CardBody>
          </Card>

          <Card>
            <CardHeader
              title="Managed deployments"
              description="Deployment controls, batch progress, failed-operation retry and immutable receipt links moved to the dedicated Deployments workspace."
              actions={
                <Link to="/deployments" className="inline-flex min-h-9 items-center rounded-control border border-border-strong bg-surface px-3 py-1.5 text-xs font-semibold text-fg hover:bg-surface-2">
                  Open Deployments
                </Link>
              }
            />
            <CardBody className="text-xs leading-5 text-muted">
              Verification receipts below remain the immutable proof for managed and manual work. Legacy finding-derived operations remain managed from Deployments; new patching starts from Updates or Endpoints with a read-only preview.
            </CardBody>
          </Card>
        </>
      ) : null}
      <ActionDetailDrawer actionId={detailActionId} onClose={() => setDetailActionId(null)} />
    </div>
  );
}

function ExceptionsTab({ refreshKey, onChanged, push }: { refreshKey: number; onChanged: () => void; push: Push }) {
  const exceptions = useAsync(() => api.fixVerifyExceptions(), [refreshKey]);
  const [busy, setBusy] = useState<string | null>(null);
  const { push: localPush } = useToast();
  const notify = push ?? localPush;

  async function reopen(id: string, vuln: string) {
    setBusy(id);
    try {
      await api.updateRemediation(id, { state: "detected" });
      notify(`${vuln} returned to the Fix Plan.`);
      onChanged();
    } catch (err) {
      notify(friendlyError(err, "Could not reopen this exception"), "error");
    } finally {
      setBusy(null);
    }
  }

  const data = exceptions.data;
  return (
    <div className="space-y-4">
      {exceptions.loading && !data ? <LoadingBlock label="Loading exceptions" /> : null}
      {exceptions.error ? <ErrorState message={exceptions.error.message} onRetry={exceptions.reload} /> : null}
      {data ? (
        <>
          <Card>
            <CardHeader
              title="Accepted risk"
              description="Time-boxed, documented exceptions. They reopen automatically when the review date passes and never count as verified."
              actions={<Badge className="border-border bg-surface-2 text-muted">{data.accepted_risk} active</Badge>}
            />
            <CardBody>
              {data.items.length === 0 ? (
                <EmptyState
                  title="No accepted risks"
                  description="Accept a risk from a Fix Plan row when a fix cannot be applied immediately. The reason and review date are required."
                />
              ) : (
                <TableWrap>
                  <Table caption="Accepted risk exceptions">
                    <thead>
                      <tr>
                        <Th>Asset</Th>
                        <Th>Finding</Th>
                        <Th>Reason</Th>
                        <Th>Accepted by</Th>
                        <Th>Review date</Th>
                        <Th />
                      </tr>
                    </thead>
                    <tbody>
                      {data.items.map((item) => (
                        <Tr key={item.id}>
                          <Td className="mono text-xs">{item.asset}</Td>
                          <Td><span className="mono text-xs">{item.vulnerability_id}</span><span className="block text-xs text-subtle">{item.product} {item.installed_version}</span></Td>
                          <Td className="max-w-md text-xs text-muted">{item.accept_reason}</Td>
                          <Td className="text-xs">{item.accepted_by || "—"}</Td>
                          <Td className="text-xs">
                            {item.accept_expires_at ? formatDate(item.accept_expires_at) : "—"}
                            {item.accept_expired ? <span className="block text-critical">expired</span> : null}
                            {!item.accept_expired && item.accept_ends_soon ? <span className="block text-high">ends soon</span> : null}
                          </Td>
                          <Td>
                            <Button size="sm" variant="secondary" onClick={() => reopen(item.id, item.vulnerability_id)} disabled={busy === item.id}>
                              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> Return to Fix Plan
                            </Button>
                          </Td>
                        </Tr>
                      ))}
                    </tbody>
                  </Table>
                </TableWrap>
              )}
            </CardBody>
          </Card>

          <Card>
            <CardHeader
              title="False positives"
              description="Findings closed as false positives. Rescans never reopen them; a changed finding is a new item."
            />
            <CardBody>
              {data.false_positives.length === 0 ? (
                <EmptyState
                  title="No false positives recorded"
                  description="Analyst false-positive reviews stay in Findings with their evidence and history."
                />
              ) : (
                <TableWrap>
                  <Table caption="False-positive exceptions">
                    <thead>
                      <tr>
                        <Th>Asset</Th>
                        <Th>Finding</Th>
                        <Th>Evidence</Th>
                        <Th>Updated</Th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.false_positives.map((item) => (
                        <Tr key={item.id}>
                          <Td className="mono text-xs">{item.asset}</Td>
                          <Td><span className="mono text-xs">{item.vulnerability_id}</span><span className="block text-xs text-subtle">{item.product} {item.installed_version}</span></Td>
                          <Td className="text-xs text-muted">{item.evidence}</Td>
                          <Td className="text-xs">{relativeTime(item.updated_at)}</Td>
                        </Tr>
                      ))}
                    </tbody>
                  </Table>
                </TableWrap>
              )}
            </CardBody>
          </Card>
        </>
      ) : null}
    </div>
  );
}

function TeamQueueTab({ push }: { push: Push }) {
  const { push: localPush } = useToast();
  const notify = push ?? localPush;
  const [params, updateParams] = useUrlState();
  const team = params.get("team") ?? "";
  const state = params.get("state") ?? "";
  const overdueOnly = params.get("overdue") === "1" || params.get("overdue") === "true";
  const access = useAsync(() => api.accessMe());
  const role = access.data?.role ?? "";
  const mineParam = params.get("mine");
  const mineOnly = mineParam === "1" || (mineParam === null && role === "operator");
  const session = useAsync(() => api.session());
  const me = session.data?.username ?? "";
  const summary = useAsync(() => api.remediationSummary());
  const items = useAsync(
    () =>
      api.remediation({
        team: team || undefined,
        state: state || undefined,
        overdue: overdueOnly || undefined,
        owner: mineOnly && me ? me : undefined,
      }),
    [team, state, overdueOnly, mineOnly, me],
  );
  // Ticket UI is optional and is only rendered when a provider is configured.
  const providers = useAsync(() => api.ticketingProviders(), []);
  const readyProvider = providers.data?.items?.find((p) => p.ready);
  const groups = useAsync(
    () => api.remediationGroups({ team: team || undefined, state: state || undefined, overdue: overdueOnly || undefined }),
    [team, state, overdueOnly],
  );
  const [busy, setBusy] = useState<string | null>(null);

  const teams = useMemo(() => {
    const known = new Set<string>(["Infrastructure", "Development", "DevOps", "Platform Engineering", "Cloud Engineering", "Security"]);
    (summary.data?.teams ?? []).forEach((t) => known.add(t));
    // Include ownership teams observed on this page.
    return [...known].sort();
  }, [summary.data]);

  async function assign(id: string, nextTeam: string) {
    try {
      await api.updateRemediation(id, { team: nextTeam });
      items.reload();
      summary.reload();
    } catch (err) {
      notify(friendlyError(err, "Could not assign this item"), "error");
    }
  }

  async function claim(id: string) {
    if (!me) return;
    try {
      await api.updateRemediation(id, { owner: me });
      items.reload();
    } catch (err) {
      notify(friendlyError(err, "Could not assign this item to you"), "error");
    }
  }

  async function fileTicket(group: { asset: string; product: string; fixed_version?: string; item_ids: string[]; key?: string }) {
    if (!readyProvider) return;
    setBusy(group.key ?? group.asset);
    try {
      const res = await api.ticketingGroupTicket(readyProvider.id, {
        asset: group.asset,
        product: group.product,
        fixed_version: group.fixed_version ?? "",
        item_ids: group.item_ids,
      });
      notify(res.message);
    } catch (err) {
      notify(friendlyError(err, "Could not file the ticket"), "error");
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-4">
      <Banner tone="info" title="Optional enterprise workflow">
        Team Queue adds ownership, assignment, SLA and optional ticketing for organisations that need routing. The default Fix Plan,
        Verification and Exceptions workflow never requires an owner, a ticket or an external integration.
      </Banner>
      <Ownership embedded />

      <Card>
        <CardHeader
          title="Team work queue"
          description="Findings routed by ownership and SLA policy. Assignment and deadlines are optional enterprise controls."
          actions={
            summary.data ? (
              <Badge className="border-border bg-surface-2 text-muted">
                {summary.data.summary.open} open · {summary.data.summary.overdue} overdue
              </Badge>
            ) : null
          }
        />
        <CardBody className="space-y-3">
          <div className="flex flex-wrap items-end gap-2">
            <label className="text-xs text-muted">
              <span className="mb-1 block">Team</span>
              <Select value={team} onChange={(e) => updateParams({ team: e.target.value || null })} aria-label="Filter by team">
                <option value="">All teams</option>
                {teams.map((t) => <option key={t} value={t}>{t}</option>)}
              </Select>
            </label>
            <label className="text-xs text-muted">
              <span className="mb-1 block">State</span>
              <Select value={state} onChange={(e) => updateParams({ state: e.target.value || null })} aria-label="Filter by state">
                <option value="">All states</option>
                {["detected", "validated", "awaiting_ownership", "assigned", "awaiting_approval", "scheduled", "in_progress", "failed", "pending_verification", "resolved", "risk_accepted", "false_positive"].map((s) => (
                  <option key={s} value={s}>{s.replaceAll("_", " ")}</option>
                ))}
              </Select>
            </label>
            <Button variant={overdueOnly ? "primary" : "secondary"} onClick={() => updateParams({ overdue: overdueOnly ? null : "1" })}>
              {overdueOnly ? "Overdue only" : "Show overdue"}
            </Button>
            {me ? (
              <Button variant={mineOnly ? "primary" : "secondary"} onClick={() => updateParams({ mine: mineOnly ? "0" : "1" })}>
                My work
              </Button>
            ) : null}
            <Button variant="ghost" onClick={() => { items.reload(); summary.reload(); groups.reload(); }}>
              Refresh
            </Button>
          </div>

          {items.loading && !items.data ? <LoadingBlock label="Loading team work" /> : null}
          {items.error ? <ErrorState message={items.error.message} onRetry={items.reload} /> : null}

          {items.data && items.data.items.length === 0 ? (
            <EmptyState title="No work matches these filters" description="Items appear here as soon as an assessment reports an actionable finding." />
          ) : null}

          {items.data && items.data.items.length > 0 ? (
            <TableWrap>
              <Table caption="Remediation work items">
                <thead>
                  <tr>
                    <Th>Asset</Th>
                    <Th>Finding</Th>
                    <Th>Severity</Th>
                    <Th>State</Th>
                    <Th>Team / owner</Th>
                    <Th>Due</Th>
                  </tr>
                </thead>
                <tbody>
                  {items.data.items.map((item) => (
                    <Tr key={item.id}>
                      <Td className="mono text-xs">{item.asset}</Td>
                      <Td><span className="mono text-xs">{item.vulnerability_id}</span><span className="block text-xs text-subtle">{item.product} {item.installed_version}</span></Td>
                      <Td><Badge className="border-border bg-surface-2 text-fg">{item.severity}</Badge> <span className="text-xs text-subtle">{item.priority}</span></Td>
                      <Td className="text-xs">{item.state.replaceAll("_", " ")}</Td>
                      <Td>
                        <div className="flex flex-wrap items-center gap-1">
                          <Select value={item.team ?? ""} onChange={(e) => assign(item.id, e.target.value)} aria-label={`Assign ${item.vulnerability_id} on ${item.asset}`}>
                            <option value="">Unassigned</option>
                            {teams.map((t) => <option key={t} value={t}>{t}</option>)}
                          </Select>
                          {me && item.owner !== me ? <Button size="sm" variant="secondary" onClick={() => claim(item.id)}>Claim</Button> : null}
                        </div>
                        <span className="mt-1 block text-xs text-subtle">{item.owner || "no engineer"}</span>
                      </Td>
                      <Td className="text-xs">{item.due_at ? formatDate(item.due_at) : "—"}{item.overdue ? <span className="block text-critical">overdue</span> : null}</Td>
                    </Tr>
                  ))}
                </tbody>
              </Table>
            </TableWrap>
          ) : null}

          {readyProvider && groups.data && groups.data.items.length > 0 ? (
            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-muted">Optional ticketing</h3>
              <TableWrap>
                <Table caption="Remediation units for optional ticketing">
                  <thead>
                    <tr>
                      <Th>Upgrade</Th>
                      <Th>Findings</Th>
                      <Th>Severity</Th>
                      <Th>Ticket</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {groups.data.items.map((g) => (
                      <Tr key={g.key}>
                        <Td><span className="font-medium">{g.product}</span><span className="mono block text-xs text-muted">{g.asset}</span></Td>
                        <Td className="num text-xs">{g.items}</Td>
                        <Td className="text-xs">{g.severity}</Td>
                        <Td>
                          <Button size="sm" variant="secondary" onClick={() => fileTicket(g)} disabled={busy === g.key}>
                            {busy === g.key ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : null}
                            File {readyProvider.name} ticket
                          </Button>
                        </Td>
                      </Tr>
                    ))}
                  </tbody>
                </Table>
              </TableWrap>
            </div>
          ) : null}
        </CardBody>
      </Card>
    </div>
  );
}
