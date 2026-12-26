import {
  ArrowRight,
  CheckCircle2,
  Clock3,
  ListChecks,
  Plus,
  Server,
  ShieldAlert,
  TriangleAlert,
} from "lucide-react";
import { api } from "../lib/api";
import { useAsync } from "../lib/useApi";
import { useUrlState } from "../lib/useUrlState";
import { Link, navigate } from "../lib/router";
import { formatDate, pluralize, relativeTime, riskTone } from "../lib/format";
import { PageHeader } from "../components/PageHeader";
import { GroupSelect } from "../components/GroupSelect";
import { MetricCard } from "../components/MetricCard";
import { Card, CardBody, CardHeader } from "../components/ui/Card";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { Collapsible } from "../components/ui/Collapsible";
import { Banner, EmptyState, ErrorState, LoadingBlock } from "../components/ui/Feedback";
import { InfoTooltip } from "../components/ui/InfoTooltip";
import { Table, TableWrap, Td, Th, Tr } from "../components/ui/Table";
import { ApplicabilityBadge, KevBadge, SeverityBadge } from "../components/badges";
import { PatchComplianceTrend } from "../components/charts/PatchComplianceTrend";
import { effectiveApplicability } from "../lib/applicability";

const REASON_LABELS: Record<string, string> = {
  failure: "failure",
  pending_reboot: "pending reboot",
  missed_window: "missed window",
  stale_inventory: "stale inventory",
};

function reasonLabel(reason: string): string {
  return REASON_LABELS[reason] ?? reason.replaceAll("_", " ");
}

function deploymentTone(state: string): string {
  switch (state) {
    case "verified":
      return "border-low/35 bg-low-soft text-low";
    case "failed":
    case "still_present":
    case "missed_window":
      return "border-critical/30 bg-critical-soft text-critical";
    case "awaiting_approval":
    case "approved":
    case "queued":
    case "running":
    case "reboot_required":
    case "verification_pending":
    case "needs_reconciliation":
      return "border-high/35 bg-high-soft text-high";
    default:
      return "border-border-strong bg-surface-2 text-muted";
  }
}

function deploymentLabel(state: string): string {
  return state ? state.replaceAll("_", " ") : "Unknown";
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-baseline justify-between gap-3">
      <span className="text-muted">{label}</span>
      <span className="num font-medium">{value}</span>
    </div>
  );
}

export default function Overview() {
  const [params, updateParams] = useUrlState();
  const groupParam = params.get("group") ?? "";
  const scopeGroup = groupParam && groupParam !== "all" ? groupParam : "";
  const dashboard = useAsync(() => api.patchDashboard({ group: scopeGroup || undefined }), [scopeGroup]);
  const overview = useAsync(() => api.overview());
  const linkWithGroup = (path: string) => {
    if (!scopeGroup) return path;
    return `${path}${path.includes("?") ? "&" : "?"}group=${encodeURIComponent(scopeGroup)}`;
  };

  if (dashboard.loading && !dashboard.data) {
    return <LoadingBlock label="Loading patch dashboard" />;
  }
  if (dashboard.error) {
    return (
      <div>
        <PageHeader
          title="Dashboard"
          description="Operational patch compliance, urgent updates, endpoint attention and recent deployments."
          help="Patch metrics come from the shared patch metric contract and server-side update evidence. If the dashboard request fails, values stay unknown rather than becoming zero."
        />
        <ErrorState title="Could not load the patch dashboard" message={dashboard.error.message} onRetry={dashboard.reload} />
      </div>
    );
  }
  if (!dashboard.data) return null;
  const d = dashboard.data;
  const compliance = d.compliance;
  const coverage = compliance.coverage;
  const percent = compliance.percent;
  const complianceValue = percent === null ? "Not assessed" : `${percent.toFixed(1)}%`;
  const complianceHint =
    compliance.denominator > 0
      ? `${compliance.compliant_endpoints} of ${compliance.denominator} fresh eligible endpoints have zero required updates`
      : "No fresh eligible endpoints in scope; compliance is unknown, not zero";
  const complianceTone = percent === null ? "neutral" : percent >= 100 ? "positive" : "high";
  const attention = d.needs_attention;
  const attentionReasons = Object.entries(attention.by_reason)
    .filter(([, count]) => count > 0)
    .sort((a, b) => b[1] - a[1])
    .map(([reason, count]) => `${reasonLabel(reason)} ${count}`)
    .join(" · ");
  const nonFresh = coverage.stale_or_partial + coverage.unreachable_or_unsupported + coverage.not_assessed + coverage.unknown_evidence;
  const coveragePct = compliance.coverage_percent === null ? "Unknown" : `${compliance.coverage_percent.toFixed(1)}%`;
  const onboarding = d.onboarding_required || coverage.total_endpoints === 0;
  const notAssessed = compliance.denominator === 0;
  const staleFeeds = (overview.data?.feeds ?? []).filter((f) => f.stale);
  const security = overview.data;
  const priority = security?.priority ?? [];
  const limitations = security?.limitations ?? [];
  const securityErrors = security?.errors ?? [];

  return (
    <div className="overview space-y-4 xl:space-y-5">
      <PageHeader
        title="Dashboard"
        description={
          <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-1">
            <span>Scope: {d.scope.label}</span>
            <span className="inline-flex items-center gap-1.5">
              <Server className="size-3.5" aria-hidden="true" />
              {pluralize(coverage.active_enrolled_endpoints, "active endpoint")}
            </span>
            <span className="inline-flex items-center gap-1.5">
              <Clock3 className="size-3.5" aria-hidden="true" />Updated {relativeTime(d.generated_at)}
            </span>
            <span>{formatDate(d.generated_at)}</span>
          </span>
        }
        help="This dashboard answers the patch-management questions first: what percentage of freshly assessed eligible endpoints are compliant, how many endpoints need required updates, which distinct updates are urgent (critical, known-exploited or overdue), which endpoints need attention, and what was deployed recently. Unknown, stale and excluded evidence is shown separately and is never counted as compliant."
        actions={
          <Button variant="primary" onClick={() => navigate(linkWithGroup("/updates"))}>
            Review updates <ArrowRight className="size-4" aria-hidden="true" />
          </Button>
        }
      />

      <Card className="flex flex-wrap items-center justify-between gap-2 p-3 text-xs">
        <span className="flex flex-wrap items-center gap-2">
          <GroupSelect
            id="dashboard-group-scope"
            value={scopeGroup}
            onChange={(value) => updateParams({ group: value || null })}
            label="Group scope"
            className="min-w-[14rem]"
          />
          <Badge className="border-accent/30 bg-accent-soft text-accent">Scope: {d.scope.label}</Badge>
          <span className="inline-flex items-center gap-1 text-muted">
            Policy: <span className="mono">{d.policy.key}</span>
            <InfoTooltip label="About the required update policy">
              {d.policy.description} Required severities: {d.policy.required_severities.join(", ")}. Pending approval, held and declined updates all remain missing until independent verification proves them installed. Accepted CVE risk exceptions are separate and do not change this metric.
            </InfoTooltip>
          </span>
          <span className="text-subtle">{d.scope.note}</span>
        </span>
        <span className="flex flex-wrap items-center gap-x-3 gap-y-1 text-muted">
          <span>Overall coverage {coveragePct}</span>
          <span>Eligible denominator {compliance.denominator}</span>
          <span>Excluded {coverage.excluded_endpoints}</span>
        </span>
      </Card>

      {onboarding ? (
        <Card>
          <EmptyState
            icon={<Server className="h-5 w-5" />}
            title="Not assessed"
            description="No endpoint has fresh complete update evidence yet, so patch compliance, urgent updates and attention counts are unknown rather than zero. Enroll an endpoint with the signed agent and expiring single-use token, or run a first scan."
            action={
              <div className="flex flex-wrap justify-center gap-2">
                <Button variant="primary" onClick={() => navigate("/endpoints?add=1")}>
                  <Plus className="h-4 w-4" aria-hidden="true" /> Add endpoint
                </Button>
                <Button variant="secondary" onClick={() => navigate("/scans/new")}>
                  Run first scan
                </Button>
              </div>
            }
          />
        </Card>
      ) : null}

      {!onboarding && notAssessed ? (
        <Banner tone="warn" title="Not assessed: no fresh complete update evidence yet">
          {coverage.active_enrolled_endpoints} active endpoint{coverage.active_enrolled_endpoints === 1 ? "" : "s"} exist, but none has fresh complete update evidence ({coverage.not_assessed} not assessed, {coverage.stale_or_partial} stale or partial, {coverage.unreachable_or_unsupported + coverage.unknown_evidence} unavailable or unknown). Compliance stays unknown instead of zero. Use{" "}
          <Link to={linkWithGroup("/endpoints?freshness=stale")} className="text-accent underline underline-offset-2">Endpoints</Link>{" "}
          to inspect evidence or{" "}
          <Link to="/endpoints?add=1" className="text-accent underline underline-offset-2">Add endpoint</Link>.
        </Banner>
      ) : null}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:gap-5">
        <MetricCard
          label="Patch compliance"
          value={complianceValue}
          hint={complianceHint}
          icon={CheckCircle2}
          to={linkWithGroup("/endpoints?compliance=non_compliant")}
          tone={complianceTone}
          help={<>Compliance is fresh eligible endpoints with zero required missing updates divided by all fresh eligible endpoints. Required updates are critical or high offered candidates with a Security Updates classification or CVE under the default policy. Pending approval, held and declined updates remain missing; accepted CVE risk exceptions do not change this metric. Opening this card lists non-compliant endpoints.</>}
        />
        <MetricCard
          label="Endpoints needing updates"
          value={d.endpoints_needing_updates}
          hint={`${pluralize(d.required_updates_count, "required update identity")} across ${compliance.denominator} fresh eligible endpoint${compliance.denominator === 1 ? "" : "s"}`}
          icon={ListChecks}
          to={linkWithGroup("/endpoints?needs_updates=true")}
          tone={d.endpoints_needing_updates > 0 ? "high" : "neutral"}
          help={<>Distinct fresh eligible endpoints with at least one required applicable missing candidate. One update identity can affect many endpoints; pending/hold/decline decisions do not make a required update installed.</>}
        />
        <MetricCard
          label="Urgent updates"
          value={d.urgent_updates}
          hint={`${pluralize(d.urgent_affected_endpoints, "affected endpoint")} · ${d.urgent_unknown_deadline_updates} with unknown deadline`}
          icon={ShieldAlert}
          to={linkWithGroup("/updates?urgent=true")}
          tone={d.urgent_updates > 0 ? "critical" : "neutral"}
          help={<>Distinct update identities with at least one critical, CISA KEV or overdue affected system. Missing remediation deadlines are reported as unknown, never as on time or overdue. Opening this card lists urgent updates in the Updates workspace.</>}
        />
        <MetricCard
          label="Needs attention"
          value={attention.unique_endpoints}
          hint={`${attention.overlapping_endpoints} overlapping reason${attention.overlapping_endpoints === 1 ? "" : "s"} · ${attention.total_reason_assignments} reason assignment${attention.total_reason_assignments === 1 ? "" : "s"}`}
          icon={TriangleAlert}
          to={linkWithGroup("/endpoints?needs_attention=true")}
          tone={attention.unique_endpoints > 0 ? "high" : "neutral"}
          help={<>Distinct active or scan-only endpoints with failure, pending reboot, missed patch window or stale/unavailable inventory evidence. Reasons overlap; the endpoint count is unique while each reason and overlap is shown separately. Revoked and decommissioned records are excluded and shown in coverage.</>}
        />
      </div>

      {!notAssessed && (nonFresh > 0 || coverage.excluded_endpoints > 0 || attention.unique_endpoints > 0) ? (
        <Banner tone="warn" title="Freshness and attention">
          <div className="space-y-1">
            <p>
              Fresh complete update evidence covers {compliance.denominator} of {coverage.active_enrolled_endpoints} active endpoints ({compliance.active_coverage_percent === null ? "unknown" : `${compliance.active_coverage_percent.toFixed(1)}%`}); overall scope coverage {coveragePct}. Not assessed {coverage.not_assessed}, stale/partial {coverage.stale_or_partial}, unreachable/unsupported {coverage.unreachable_or_unsupported}, unknown evidence {coverage.unknown_evidence}, excluded from compliance scope {coverage.excluded_endpoints} (scan-only, revoked, decommissioned or identity-conflict records).
            </p>
            {attention.unique_endpoints > 0 ? (
              <p>
                Needs attention: {pluralize(attention.unique_endpoints, "endpoint")} with {attentionReasons || "overlapping reasons"} ({attention.overlapping_endpoints} with overlapping reasons).{" "}
                <Link to={linkWithGroup("/endpoints?needs_attention=true")} className="text-accent underline underline-offset-2">Open affected endpoints</Link>
              </p>
            ) : null}
            {nonFresh > 0 ? (
              <p>
                Unknown or stale evidence is excluded from the compliance denominator and never treated as compliant.{" "}
                <Link to={linkWithGroup("/endpoints?freshness=stale")} className="text-accent underline underline-offset-2">Review stale evidence</Link>
              </p>
            ) : null}
          </div>
        </Banner>
      ) : null}

      <div className="grid min-w-0 items-start gap-4 xl:grid-cols-3 xl:gap-5">
        <Card className="min-w-0 xl:col-span-2">
          <CardHeader
            title="30-day patch compliance trend"
            description="Drawn only from real stored daily snapshots. Missing denominators are gaps, never zero."
            actions={
              <span className="inline-flex items-center gap-1 text-xs text-muted">
                {d.trend.days}-day window
                <InfoTooltip label="About the compliance trend">
                  Daily snapshots are recorded from the same shared metric definition as the cards above. A trend appears only after at least two stored daily snapshots exist; no intermediate points or sample data are invented. The table exposes every stored value without relying on colour or hover.
                </InfoTooltip>
              </span>
            }
          />
          <CardBody className="min-w-0">
            {d.trend.history_available ? (
              <PatchComplianceTrend points={d.trend.points} />
            ) : (
              <div className="space-y-2 text-sm text-muted">
                <p className="font-medium text-fg">No historical compliance trend yet</p>
                {d.trend.points.length === 1 ? (
                  <p>
                    One stored snapshot exists for {d.trend.points[0].date}
                    {d.trend.points[0].compliance_percent === null
                      ? " with no fresh eligible denominator."
                      : ` (${d.trend.points[0].compliance_percent.toFixed(1)}%).`}{" "}
                    A line appears only after a second stored day, so nothing is interpolated or fabricated.
                  </p>
                ) : (
                  <p>No stored compliance snapshots in the last 30 days yet. Unknown is not plotted as zero.</p>
                )}
              </div>
            )}
          </CardBody>
        </Card>

        <Card>
          <CardHeader title="Prioritized actions" description="Ordered by patch impact; each link opens the matching filtered list." />
          <CardBody className="p-0">
            {d.actions.length === 0 ? (
              <p className="p-4 text-sm text-muted">
                No patch actions are pending. Compliance is {complianceValue} across {pluralize(compliance.denominator, "fresh eligible endpoint")}; review the Updates workspace for optional non-required updates.
              </p>
            ) : (
              <ol className="divide-y divide-border">
                {d.actions.map((action) => (
                  <li key={action.id} className="p-4">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 flex-1">
                        <p className="text-sm font-semibold">{action.title}</p>
                        <p className="mt-1 text-xs leading-5 text-muted">{action.reason}</p>
                        {action.affected_endpoints > 0 ? (
                          <p className="mt-1 text-xs text-subtle">{pluralize(action.affected_endpoints, "affected endpoint")}</p>
                        ) : null}
                      </div>
                      <Link
                        to={action.href}
                        className="inline-flex max-w-full shrink items-center gap-1 rounded-control border border-border-strong bg-surface px-3 py-1.5 text-left text-xs font-semibold text-fg hover:bg-surface-2 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
                      >
                        {action.title} <ArrowRight className="size-3.5" aria-hidden="true" />
                      </Link>
                    </div>
                  </li>
                ))}
              </ol>
            )}
          </CardBody>
        </Card>
      </div>

      <Card>
        <CardHeader
          title="Recent deployments"
          description="Latest managed patch operations and their server-recorded states."
          actions={
            <Link to="/deployments" className="inline-flex items-center gap-1 text-xs font-semibold text-accent hover:underline">
              Open deployment history <ArrowRight className="size-3.5" aria-hidden="true" />
            </Link>
          }
        />
        {d.recent_deployments.length === 0 ? (
          <CardBody>
            <p className="text-sm text-muted">No managed deployments have been recorded yet. Deployment history appears here after an authorized operation is requested.</p>
          </CardBody>
        ) : (
          <TableWrap>
            <Table caption="Recent managed deployments">
              <thead>
                <tr>
                  <Th>Endpoint</Th>
                  <Th>Action</Th>
                  <Th>State</Th>
                  <Th>Updated</Th>
                  <Th>Result</Th>
                </tr>
              </thead>
              <tbody>
                {d.recent_deployments.map((dep, index) => (
                  <Tr key={`${dep.asset}-${dep.action}-${dep.updated_at}-${index}`}>
                    <Td className="font-medium">{dep.asset}</Td>
                    <Td>
                      <span>{dep.action}</span>
                      {dep.target ? <span className="mono block text-xs text-muted">{dep.target}</span> : null}
                    </Td>
                    <Td><Badge className={deploymentTone(dep.state)}>{deploymentLabel(dep.state)}</Badge></Td>
                    <Td className="whitespace-nowrap text-xs">{formatDate(dep.updated_at)}<span className="block text-subtle">{relativeTime(dep.updated_at)}</span></Td>
                    <Td className="max-w-[20rem] text-xs text-muted">{dep.result_note || "No result note recorded"}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
      </Card>

      <Card>
        <CardHeader
          title="Security diagnostics"
          description="Vulnerability findings, severity and coverage remain available below. Patch metrics above do not hide, resolve or replace findings."
          actions={
            <span className="flex flex-wrap gap-3 text-xs">
              <Link to="/vulnerabilities" className="text-accent underline underline-offset-2">Open Findings</Link>
              <Link to="/remediation" className="text-accent underline underline-offset-2">Open Remediation</Link>
              <Link to="/remediation?tab=exceptions" className="text-accent underline underline-offset-2">Risk exceptions</Link>
            </span>
          }
        />
        <CardBody className="space-y-3">
          {overview.loading && !security ? <LoadingBlock label="Loading vulnerability diagnostics" /> : null}
          {overview.error ? <ErrorState title="Vulnerability diagnostics unavailable" message={overview.error.message} onRetry={overview.reload} /> : null}
          {security && !security.has_data ? (
            <p className="text-sm text-muted">
              No vulnerability assessment is stored yet. Run a scan to add finding and coverage details; patch metrics stay independent.
            </p>
          ) : null}
          {security && security.has_data ? (
            <>
              <div className="flex flex-wrap gap-2 text-xs">
                <Badge className="border-border bg-surface-2 text-muted">{pluralize(security.metrics.assets, "assessed asset")}</Badge>
                <Badge className="border-border bg-surface-2 text-muted">{pluralize(security.metrics.actionable ?? 0, "actionable finding")}</Badge>
                <Badge className="border-critical/30 bg-critical-soft text-critical">{security.metrics.critical} critical</Badge>
                <Badge className="border-high/30 bg-high-soft text-high">{security.metrics.high} high</Badge>
                <Badge className="border-critical/30 bg-critical-soft text-critical">{security.metrics.kev} KEV</Badge>
                {security.metrics.needs_investigation > 0 ? (
                  <Badge className="border-unknown/40 bg-unknown-soft text-unknown">{security.metrics.needs_investigation} need investigation</Badge>
                ) : null}
              </div>
              {staleFeeds.length > 0 ? (
                <Banner tone="warn" title="Vulnerability intelligence is stale">
                  {staleFeeds.map((f) => `${f.source} last synced ${relativeTime(f.last_sync)}`).join(" · ")}. Findings may be incomplete until feeds are refreshed.{" "}
                  <Link to="/settings?tab=intelligence" className="text-accent underline underline-offset-2">Update intelligence</Link>
                </Banner>
              ) : null}
              {security.apps && security.apps.nvd_missing > 0 ? (
                <Banner tone="warn" title="Installed applications are not being assessed">
                  {security.apps.nvd_missing === 1
                    ? "One asset has installed applications that were inventoried but not evaluated"
                    : `${security.apps.nvd_missing} assets have installed applications that were inventoried but not evaluated`}{" "}
                  because the NVD dataset has never been synchronized. Zero application findings means "not assessed", not "patched". Run <span className="mono">clanker-guard-agent feeds update --with-nvd</span> on the server to close this gap.
                </Banner>
              ) : null}
              {security.apps ? (
                <div className="rounded-md border border-border bg-surface-2 p-3">
                  <p className="flex items-center gap-1 text-sm font-semibold">
                    Application assessment
                    <InfoTooltip label="About application assessment">
                      Installed desktop applications are correlated against the local NVD CVE dataset. Coverage is the proportion of discovered applications evaluated; an unmapped application stays visible as a gap and is never counted as secure.
                    </InfoTooltip>
                  </p>
                  <dl className="mt-2 grid gap-x-6 gap-y-1 sm:grid-cols-2">
                    <Row label="Applications discovered" value={String(security.apps.apps_discovered)} />
                    <Row label="Applications evaluated" value={String(security.apps.apps_evaluated)} />
                    <Row label="Applications without a mapping" value={String(security.apps.apps_unmapped)} />
                    <Row label="Applications with vulnerabilities" value={String(security.apps.apps_with_findings)} />
                    <Row label="Application findings" value={`${security.metrics.app_findings ?? 0} (${security.metrics.os_findings ?? 0} OS)`} />
                    <Row label="Application findings in KEV" value={String(security.metrics.app_kev ?? 0)} />
                  </dl>
                  <p className="mt-2 text-xs text-muted">
                    Operating-system findings (distribution advisories and Windows servicing) are counted separately so a patched OS never hides vulnerable applications.{" "}
                    <Link to="/vulnerabilities?category=application" className="text-accent underline underline-offset-2">Open application findings</Link>
                  </p>
                </div>
              ) : null}
              <Collapsible
                title="Priority findings, coverage and limitations"
                summary={`${priority.length} priority rows · ${security.coverage.assessed} assessed · ${security.coverage.stale} stale · ${limitations.length} limitations`}
              >
                <div className="space-y-4">
                  <div>
                    <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted">Most urgent findings</h3>
                    {priority.length === 0 ? (
                      <p className="text-sm text-muted">No actionable findings in the assessed scope. That is not proof the environment is secure — review coverage below.</p>
                    ) : (
                      <ul className="divide-y divide-border rounded-md border border-border">
                        {priority.slice(0, 5).map((f) => (
                          <li key={f.id}>
                            <Link
                              to={`/vulnerabilities?q=${encodeURIComponent(f.cve)}&asset=${encodeURIComponent(f.asset)}`}
                              className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 hover:bg-surface-2 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
                            >
                              <span className="min-w-0">
                                <span className="block text-sm font-semibold">{f.cve}</span>
                                <span className="text-xs text-subtle">{f.product} <span className="mono">{f.installed_version}</span> · {f.asset}</span>
                              </span>
                              <span className="flex flex-wrap items-center gap-1.5">
                                <SeverityBadge severity={f.severity} />
                                {f.kev ? <KevBadge ransomware={f.kev_ransomware} /> : null}
                                <ApplicabilityBadge value={effectiveApplicability(f) as typeof f.affected} />
                                <span className={`num text-xs font-semibold ${riskTone(f.risk_score)}`}>{f.risk_score.toFixed(1)}</span>
                              </span>
                            </Link>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                  <div>
                    <h3 className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted">Coverage and limitations</h3>
                    <dl className="space-y-1.5 text-sm">
                      <Row label="Assets assessed" value={String(security.coverage.assessed)} />
                      <Row label={`Not scanned in ${security.coverage.stale_after_days} days`} value={String(security.coverage.stale)} />
                      <Row label="Failed assessments (24 h)" value={String(security.coverage.failed_recent)} />
                      <Row label="Incomplete or unassessed" value={String(security.coverage.incomplete ?? "Unknown")} />
                      <Row label="Latest scan" value={formatDate(security.coverage.last_scan_at)} />
                    </dl>
                    <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-muted">
                      {(limitations.length ? limitations : ["No limitations reported."]).map((l) => (
                        <li key={l}>{l}</li>
                      ))}
                    </ul>
                    {securityErrors.length > 0 ? (
                      <div className="mt-2">
                        <h4 className="text-xs font-semibold uppercase tracking-wide text-muted">Degraded coverage</h4>
                        <ul className="mt-1 space-y-1 text-sm text-high">
                          {securityErrors.map((e) => <li key={e}>{e}</li>)}
                        </ul>
                      </div>
                    ) : null}
                    <p className="mt-2 text-xs text-muted">
                      A completed scan is not proof the environment is secure: it covers only the packages and sources listed here.
                    </p>
                  </div>
                </div>
              </Collapsible>
            </>
          ) : null}
        </CardBody>
      </Card>
    </div>
  );
}
