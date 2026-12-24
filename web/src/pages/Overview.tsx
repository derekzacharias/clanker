import { ArrowRight, CheckCircle2, ChevronRight, Clock3, ListChecks, Plus, Radar, Server, ShieldAlert, TriangleAlert } from "lucide-react";
import { RadarArt } from "../components/RadarArt";
import { api } from "../lib/api";
import { useAsync } from "../lib/useApi";
import { Link, navigate } from "../lib/router";
import { formatDate, pluralize, relativeTime, riskTone } from "../lib/format";
import { Card, CardBody, CardHeader } from "../components/ui/Card";
import { SeverityBadge, KevBadge, ApplicabilityBadge } from "../components/badges";
import { Banner, EmptyState, ErrorState, LoadingBlock } from "../components/ui/Feedback";
import { Button } from "../components/ui/Button";
import { PageHeader } from "../components/PageHeader";
import { ProcessStrip, type ProcessStep } from "../components/ProcessStrip";
import { MetricCard } from "../components/MetricCard";
import { SeverityDonut } from "../components/charts/SeverityDonut";
import { AgingBars } from "../components/charts/AgingBars";
import { Collapsible } from "../components/ui/Collapsible";
import { InfoTooltip } from "../components/ui/InfoTooltip";


import { postureFor, coverageIsCurrent } from "../lib/posture";
import { effectiveApplicability } from "../lib/applicability";
export default function Overview() {

  const overview = useAsync(() => api.overview());
  const fixSummary = useAsync(() => api.fixVerifySummary());
  const metrics = useAsync(() => api.metrics());

  const loading = (overview.loading && !overview.data) || (fixSummary.loading && !fixSummary.data);
  if (loading) return <LoadingBlock label="Loading security overview" />;
  if (overview.error) return <ErrorState message={overview.error.message} onRetry={overview.reload} />;
  if (!overview.data) return null;

  const data = overview.data;
  if (!data.has_data) {
    return (
      <div className="mx-auto max-w-2xl">
        <Card className="first-scan mt-6 overflow-hidden sm:mt-14">
          <div className="brand-gradient relative h-32 overflow-hidden" aria-hidden="true">
            <RadarArt className="absolute left-1/2 top-1/2 w-96 -translate-x-[59%] -translate-y-1/2" />
          </div>
          <EmptyState
            icon={<ShieldAlert className="size-7" />}
            title="Run your first scan"
            description={
              <>
                Clanker Guard inventories the software on an endpoint, correlates it against public vulnerability
                intelligence, and shows what actually applies — with the evidence behind every finding.
                <br />
                <br />
                Nothing is measured until you scan, so there are no metrics to show yet.
              </>
            }
            action={
              <Button variant="primary" onClick={() => navigate("/scans/new")}>
                <Radar className="h-4 w-4" aria-hidden="true" /> Run your first scan
              </Button>
            }
          />
        </Card>
      </div>
    );
  }

  const errors = data.errors ?? [];
  const limitations = data.limitations ?? [];
  const priority = data.priority ?? [];
  const feeds = data.feeds ?? [];
  const severity = data.severity ?? [];
  const staleFeeds = feeds.filter((f) => f.stale);
  const m = metrics.data;
  const fixKnown = Boolean(fixSummary.data) && !fixSummary.error;
  const cards = fixSummary.data?.cards ?? [];
  const card = (id: string) => cards.find((c) => c.id === id);
  const readyFindings = card("ready")?.count ?? 0;
  const readyActions = card("ready")?.actions ?? 0;
  const investigationFindings = card("investigation")?.count ?? 0;
  const investigationActions = card("investigation")?.actions ?? 0;
  const waiting = card("waiting")?.count ?? 0;
  const verifiedRecently = card("verified")?.count ?? 0;
  const accepted = card("accepted")?.count ?? 0;
  const open = readyFindings + investigationFindings;
  const units = readyActions + investigationActions;
  const coverageComplete = coverageIsCurrent(data.coverage);
  const posture = postureFor({ coverageComplete, remediationKnown: fixKnown, open, actionable: data.metrics.actionable ?? 0 });
  const staleAssets = data.coverage.stale;
  const loadErrors: { label: string; message: string; retry: () => void }[] = [];
  if (fixSummary.error) loadErrors.push({ label: "Remediation summary", message: fixSummary.error.message, retry: fixSummary.reload });
  if (metrics.error) loadErrors.push({ label: "Remediation metrics", message: metrics.error.message, retry: metrics.reload });

  // The next action is derived, not decorative: the first thing that is actually blocking
  // the workflow, in workflow order: scan → prioritize → review fix → apply → verify → proof.
  const nextAction = (() => {
    if (!fixKnown) {
      return {
        title: "Remediation status unavailable",
        why: fixSummary.error?.message ?? "The Remediation summary could not be loaded, so actionable and verification counts are unknown rather than zero.",
        label: "Open Remediation",
        to: "/remediation",
      };
    }
    if (staleFeeds.length > 0) {
      return {
        title: "Refresh vulnerability intelligence",
        why: `${staleFeeds.length} feed${staleFeeds.length === 1 ? " is" : "s are"} stale, so priorities and KEV flags may be wrong.`,
        label: "Update intelligence",
        to: "/settings?tab=intelligence",
      };
    }
    if (waiting > 0) {
      return {
        title: `Verify ${pluralize(waiting, "finding")} waiting for proof`,
        why: "A later complete assessment is the only thing that proves a finding is gone; an install success is not proof.",
        label: "Review verification",
        to: "/remediation?tab=verification",
      };
    }
    if (readyFindings > 0) {
      return {
        title: `Review ${pluralize(readyActions, "ready fix action")}`,
        why: `${pluralize(readyFindings, "finding")} have an exact update, preflight checks and verification guidance ready to review.`,
        label: "Open Fix Plan",
        to: "/remediation?tab=fix-plan&readiness=ready",
      };
    }
    if (investigationFindings > 0) {
      return {
        title: `Investigate ${pluralize(investigationFindings, "finding")}`,
        why: "These findings need more evidence before a confirmed update can be recommended.",
        label: "Review investigation",
        to: "/remediation?tab=fix-plan&readiness=needs_investigation",
      };
    }
    if (staleAssets > 0) {
      return {
        title: `Assess ${pluralize(staleAssets, "stale asset")}`,
        why: "Their findings are from an old scan, so the current picture is unknown.",
        label: "Open scans",
        to: "/scans",
      };
    }
    return {
      title: "No open findings in the fix plan",
      why: "Check scan coverage and reassess after changes.",
      label: "Run a scan",
      to: "/scans/new",
    };
  })();

  const steps: ProcessStep[] = [
    {
      key: "scan", label: "Scan", to: "/scans",
      count: data.coverage.assessed, tone: coverageComplete ? "done" : "action",
      hint: staleAssets > 0 ? `${staleAssets} stale` : coverageComplete ? "all current" : "coverage incomplete",
    },
    {
      key: "prioritize", label: "Prioritize", to: "/vulnerabilities",
      count: data.metrics.actionable ?? 0, tone: "info",
      hint: "actionable findings",
    },
    {
      key: "review-fix", label: "Review fix", to: "/remediation?tab=fix-plan",
      count: units, tone: units > 0 ? "info" : "done",
      hint: fixKnown ? `${pluralize(readyActions, "ready action")} · ${investigationActions} to investigate` : "fix plan unavailable",
    },
    {
      key: "apply", label: "Apply", to: "/remediation?tab=fix-plan&readiness=ready",
      count: readyActions, tone: "info",
      hint: "updates to apply manually",
    },
    {
      key: "verify", label: "Verify", to: "/remediation?tab=verification",
      count: waiting, tone: waiting > 0 ? "action" : "info",
      hint: "waiting for a qualifying rescan",
    },
    {
      key: "proof", label: "Proof", to: "/remediation?tab=verification",
      count: verifiedRecently, tone: "info",
      hint: "verified in the last 30 days",
    },
  ];

  return (
    <div className="overview space-y-4 xl:space-y-5">
      <PageHeader
        title="Overview"
        description={
          <>
            <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-1 align-middle">
              <span className="inline-flex items-center gap-1.5">
                <Server className="size-3.5" aria-hidden="true" />{pluralize(data.metrics.assets, "asset")}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <Clock3 className="size-3.5" aria-hidden="true" />Last scan {relativeTime(data.coverage.last_scan_at)}
              </span>
              <span className="text-muted">{formatDate(data.coverage.last_scan_at)}</span>
            </span>
          </>
        }
        help={`This page answers four questions: how exposed you are right now, what needs attention, what to do next, and whether things are improving. The numbers come from the most recent completed assessment of each system, so a system scanned a week ago still counts with its old results until it is scanned again.`}
        actions={
          <Button className="hidden lg:inline-flex" variant="primary" onClick={() => navigate("/scans/new")}>
            <Plus className="size-[18px]" aria-hidden="true" /> New scan
          </Button>
        }
      />

      {loadErrors.length > 0 ? (
        <Banner tone="danger" title="Some overview data could not be loaded">
          <ul className="list-disc pl-4">
            {loadErrors.map((e) => (
              <li key={e.label}>
                {e.label}: {e.message}{" "}
                <button type="button" className="underline underline-offset-2" onClick={e.retry}>
                  Retry
                </button>
              </li>
            ))}
          </ul>
          <p className="mt-1">Counts from the failed request are shown as unknown (—), not zero.</p>
        </Banner>
      ) : null}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:gap-5">
        <MetricCard
          label="Ready to patch"
          value={fixKnown ? readyFindings : "—"}
          hint={fixKnown ? `${pluralize(readyActions, "fix action")} with exact update guidance` : "Remediation summary unavailable"}
          icon={ListChecks}
          to="/remediation?tab=fix-plan&readiness=ready"
          help={<>Open findings with an exact, evidence-backed corrective action. One package upgrade or cumulative update can close many findings, so the number of actions is smaller than the number of findings.</>}
        />
        <MetricCard
          label="Needs investigation"
          value={fixKnown ? investigationFindings : "—"}
          hint={fixKnown ? `${pluralize(investigationActions, "action")} without a confirmed update` : "unknown"}
          icon={TriangleAlert}
          to="/remediation?tab=fix-plan&readiness=needs_investigation"
          tone={investigationFindings > 0 ? "high" : "neutral"}
          help={<>Findings where the evidence is uncertain, no fixed version is published, or the update path needs a human decision. Clanker never presents an uncertain update as confirmed remediation.</>}
        />
        <MetricCard
          label="Waiting for verification"
          value={fixKnown ? waiting : "—"}
          hint={fixKnown ? "Awaiting a qualifying rescan" : "unknown"}
          icon={Clock3}
          to="/remediation?tab=verification"
          tone={waiting > 0 ? "high" : "neutral"}
          help={<>Findings whose update was recorded as applied but has not yet been proven gone by a complete later assessment. Installation success is not verification.</>}
        />
        <MetricCard
          label="Verified recently"
          value={fixKnown ? verifiedRecently : "—"}
          hint={fixKnown ? "Verified in the last 30 days" : "unknown"}
          icon={CheckCircle2}
          to="/remediation?tab=verification"
          tone={verifiedRecently > 0 ? "positive" : "neutral"}
          help={<>Findings independently verified resolved by a later qualifying assessment, each backed by an immutable receipt referencing that assessment.</>}
        />
      </div>

      <div className="overview-summary grid gap-4 xl:gap-5">
        <Card className="posture-card brand-gradient relative isolate flex flex-col overflow-hidden text-white">
          <RadarArt className="posture-art" />
          <div className="posture-summary relative flex flex-1 flex-col justify-center px-5 py-5 sm:px-6">
            <h2 className="relative flex items-center gap-1 text-[0.6875rem] font-semibold uppercase tracking-[0.12em] text-cyan-200">
              Current posture
              <InfoTooltip label="About current posture">
                A partial scan can add findings. Only a complete scan can establish that
                an earlier finding is absent. Check the report for skipped checks.
              </InfoTooltip>
            </h2>
            <p className={`relative mt-1.5 max-w-[32rem] text-balance leading-snug tracking-tight ${posture.kind === "unknown" ? "text-sm" : "text-lg sm:text-[1.375rem]"}`}>
              {posture.kind === "unknown" ? (
                <>
                  {!coverageComplete ? "Scan coverage is incomplete, stale or unknown" : "Remediation status is unavailable or inconsistent"}
                  {data.metrics.actionable ? ` (${data.metrics.actionable} actionable in the last assessment)` : ""}. Review scan history before relying on these counts.
                </>
              ) : posture.kind === "clear" ? (
                <>No actionable findings in scope.</>
              ) : (
                <>
                  <span className="block font-semibold">
                    {pluralize(open, "open finding")} across{" "}
                    <span className="whitespace-nowrap">{pluralize(units, "fix action")}</span>
                  </span>
                  <span className="mt-1.5 block text-sm tracking-normal text-blue-100">
                    {waiting > 0 ? (
                      <span className="font-semibold text-[#ffd091]">{pluralize(waiting, "finding")} waiting for verification</span>
                    ) : (
                      "Nothing waiting for verification"
                    )}
                    {accepted > 0 ? (
                      <span className="font-semibold text-[#ffd091]"> · {pluralize(accepted, "accepted risk")}</span>
                    ) : null}
                  </span>
                </>
              )}
            </p>
          </div>
          <div className="next-action relative flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-[min(100%,14rem)] flex-1">
              <p className="mb-1 text-[0.6875rem] font-semibold uppercase tracking-[0.12em] text-cyan-200">Next action</p>
              <p className="text-sm font-semibold">{nextAction.title}</p>
              <p className="mt-1 text-xs leading-[1.125rem] text-blue-100">{nextAction.why}</p>
            </div>
            <Button variant="secondary" size="sm" className="posture-action" onClick={() => navigate(nextAction.to)}>
              {nextAction.label} <ArrowRight className="size-3.5" aria-hidden="true" />
            </Button>
          </div>
        </Card>
        <Card className="severity-panel flex flex-col p-4 sm:p-5">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-x-2">
            <h2 className="flex items-center gap-1 text-base font-semibold tracking-[-0.025em]">
              Severity mix
              <InfoTooltip label="About severity mix">
                What the open findings look like by advisory severity, across every assessed system.
                Select a band to jump to those findings. Severity is the advisory&apos;s rating; priority
                on the Remediation page is when this organisation should act.
              </InfoTooltip>
            </h2>
            <Link to="/vulnerabilities" className="inline-flex items-center gap-1 text-xs font-semibold text-accent hover:underline">
              Open the findings list <ArrowRight className="size-3.5" aria-hidden="true" />
            </Link>
          </div>
          <div className="my-auto">
            <SeverityDonut
              rows={severity.map((r) => ({ key: r.key, count: r.count }))}
              onSelect={(sev) => navigate(`/vulnerabilities?severity=${encodeURIComponent(sev)}`)}
            />
          </div>
        </Card>
      </div>

      {staleFeeds.length > 0 ? (
        <Banner tone="warn" title="Vulnerability intelligence is stale">
          {staleFeeds.map((f) => `${f.source} last synced ${relativeTime(f.last_sync)}`).join(" · ")}. Findings may be
          incomplete until the feeds are refreshed.{" "}
          <Link to="/settings?tab=intelligence" className="text-accent underline underline-offset-2 hover:text-accent-hover">
            Update intelligence
          </Link>
        </Banner>
      ) : null}

      {data.apps && data.apps.nvd_missing > 0 ? (
        <Banner tone="warn" title="Installed applications are not being assessed">
          {data.apps.nvd_missing === 1
            ? "One asset has installed applications that were inventoried but not evaluated"
            : `${data.apps.nvd_missing} assets have installed applications that were inventoried but not evaluated`}{" "}
          because the NVD dataset has never been synchronized. Zero application findings means &ldquo;not
          assessed&rdquo;, not &ldquo;patched&rdquo;. Run <span className="mono">clanker-guard-agent feeds update --with-nvd</span>{" "}
          on the server to close this gap.
        </Banner>
      ) : null}

      {data.metrics.needs_investigation > 0 ? (
        <Banner
          tone="info"
          title={`${pluralize(data.metrics.needs_investigation, "finding")} ${data.metrics.needs_investigation === 1 ? "needs" : "need"} investigation`}
        >
          These matched an advisory but the evidence is incomplete or conflicting (often a vendor backport). They are
          excluded from the actionable count until confirmed.
        </Banner>
      ) : null}

      <div className="overview-analysis grid gap-4 xl:gap-5">
        <Card className="min-w-0">
          <CardHeader
            title="Most urgent findings"
            description="Ranked by risk, including exploitation, exposure and confidence."
            actions={
              <Link to="/vulnerabilities" className="inline-flex items-center gap-1 text-xs font-semibold text-accent hover:underline">
                View all <ArrowRight className="size-3.5" aria-hidden="true" />
              </Link>
            }
          />
          <CardBody className="p-0">
            {priority.length === 0 ? (
              <p className="p-4 text-sm text-muted">
                No actionable findings in the assessed scope. That is not proof the environment is secure — see coverage
                below.
              </p>
            ) : (
              <ul className="urgent-list divide-y divide-border">
                {priority.slice(0, 5).map((f) => (
                  <li key={f.id}>
                    <Link
                      to={`/vulnerabilities?q=${encodeURIComponent(f.cve)}&asset=${encodeURIComponent(f.asset)}`}
                      className="urgent-row hover:bg-surface-2"
                    >
                      <span className="min-w-0">
                        <span className="block text-sm font-semibold">{f.cve}</span>
                        <span className="mt-1 flex flex-wrap items-baseline gap-x-1 text-xs text-subtle">
                          <span>{f.product}</span>
                          <span className="font-mono">{f.installed_version}</span>
                        </span>
                      </span>
                      <span className="flex min-w-0 items-center gap-1.5 text-[0.8125rem] text-muted">
                        <Server className="size-3.5 shrink-0" aria-hidden="true" />{f.asset}
                      </span>
                      <span className="flex flex-wrap items-center gap-1.5">
                        <SeverityBadge severity={f.severity} />
                        {f.kev ? <KevBadge ransomware={f.kev_ransomware} /> : null}
                        <ApplicabilityBadge value={effectiveApplicability(f) as typeof f.affected} />
                      </span>
                      <span className="flex items-center justify-end gap-2">
                        <span className={`num text-sm font-semibold ${riskTone(f.risk_score)}`}>{f.risk_score.toFixed(1)}</span>
                        <ChevronRight className="size-4 text-subtle" aria-hidden="true" />
                      </span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </CardBody>
        </Card>
        <Card className="flex flex-col p-4 sm:p-5">
          <h2 className="mb-4 flex items-center gap-1 text-base font-semibold tracking-[-0.025em]">
            Age of open findings
            <InfoTooltip label="About finding age">
              How long open findings have been known, measured from the first scan that reported them.
              A shape that piles up on the right means fixes are not keeping up with discovery, even
              if the total stays flat.
            </InfoTooltip>
          </h2>
          <AgingBars buckets={metrics.data?.age_buckets ?? []} />
        </Card>
      </div>

      <ProcessStrip steps={steps} />

      {data.improvements_available > 0 ? (
        <Banner tone="success" title={`${pluralize(data.improvements_available, "detection improvement")} available for review`}>
          Generated from verified analyst reviews, tested against fixtures. Nothing is deployed without approval.{" "}
          <Link to="/settings?tab=improvement" className="text-accent underline underline-offset-2 hover:text-accent-hover">
            Review proposals
          </Link>
        </Banner>
      ) : null}

      <div className="grid items-start gap-4 lg:grid-cols-2 xl:gap-5">
        {/* 4: progress, from stored evidence. */}
        <Card className="p-4 sm:p-5">
          <h2 className="flex items-center gap-1 text-base font-semibold tracking-[-0.025em]">
            Fix &amp; verification progress
            <InfoTooltip label="About process metrics">
              Time to fix is measured from the first scan that reported a finding to the scan that
              proved it gone. It only appears for findings that have been verified, so a new
              installation shows a dash rather than an invented number. Ageing counts open findings
              by how long ago they were first seen.
            </InfoTooltip>
          </h2>
          {m ? (
            <>
              <dl className="mt-3 space-y-2.5 text-sm">
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-muted">Median time to fix</dt>
                  <dd className="num font-medium">
                    {m.time_to_fix?.length ? `${m.time_to_fix[0].median_days} d` : "—"}
                  </dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-muted">Verified closed</dt>
                  <dd className="num font-medium">{m.verified ?? 0}</dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-muted">Reopened</dt>
                  <dd className="num font-medium">{m.reopened ?? 0}</dd>
                </div>
                <div className="flex items-baseline justify-between gap-2">
                  <dt className="text-muted">Exceptions expiring</dt>
                  <dd className="num font-medium">{m.acceptances_due ?? 0}</dd>
                </div>
              </dl>
              <p className="mt-3 text-xs text-subtle">
                Time to fix appears once findings are closed by a later scan. Nothing here is estimated.
              </p>
            </>
          ) : (
            <p className="mt-2 text-sm text-muted">Process metrics are unavailable on this server.</p>
          )}
        </Card>
        <Card className="p-4 sm:p-5">
          <Collapsible
            title="Coverage and limitations"
            summary={`${data.coverage.assessed} assessed · ${data.coverage.incomplete ?? "unknown"} incomplete · ${data.coverage.stale} stale · ${limitations.length} limits`}
          >
            <dl className="space-y-1.5 text-sm">
              <Row label="Assets assessed" value={String(data.coverage.assessed)} />
              <Row label={`Not scanned in ${data.coverage.stale_after_days} days`} value={String(data.coverage.stale)} />
              <Row label="Failed assessments (24 h)" value={String(data.coverage.failed_recent)} />
              <Row label="Incomplete or unassessed" value={String(data.coverage.incomplete ?? "Unknown")} />
              <Row label="Latest scan" value={formatDate(data.coverage.last_scan_at)} />
            </dl>
            <ul className="mt-3 list-disc space-y-1 pl-5 text-xs text-muted">
              {(limitations.length ? limitations : ["No limitations reported."]).map((l) => (
                <li key={l}>{l}</li>
              ))}
            </ul>
            {errors.length > 0 ? (
              <div className="mt-3">
                <h4 className="text-xs font-semibold uppercase tracking-wide text-muted">Degraded coverage</h4>
                <ul className="mt-1 space-y-1 text-sm text-high">
                  {errors.map((e) => (
                    <li key={e}>{e}</li>
                  ))}
                </ul>
              </div>
            ) : null}
            <p className="mt-2 text-xs text-muted">
              A completed scan is not proof the environment is secure: it covers only the packages and sources listed
              here.
            </p>
          </Collapsible>
        </Card>
      </div>

      {data.apps ? (
        <Card className="p-4 sm:p-5">
          <p className="flex items-center gap-1 text-base font-semibold tracking-[-0.025em] mb-4">
            Application assessment
            <InfoTooltip label="About application assessment">
              Installed desktop applications (browsers, Office, runtimes, third-party software) are
              correlated against the local NVD CVE dataset. Coverage is the proportion of discovered
              applications that were successfully evaluated: an application without a vulnerability
              mapping stays visible as a gap — it is never counted as secure.
            </InfoTooltip>
          </p>
          <dl className="space-y-1.5 text-sm">
            <Row label="Applications discovered" value={String(data.apps.apps_discovered)} />
            <Row label="Applications evaluated" value={String(data.apps.apps_evaluated)} />
            <Row label="Applications without a mapping" value={String(data.apps.apps_unmapped)} />
            <Row label="Applications with vulnerabilities" value={String(data.apps.apps_with_findings)} />
            <Row label="Application findings" value={`${data.metrics.app_findings} (${data.metrics.os_findings} OS)`} />
            <Row label="Application findings in KEV" value={String(data.metrics.app_kev)} />
          </dl>
          <p className="mt-3 text-xs text-subtle">
            Operating-system findings (distribution advisories and Windows servicing) are counted
            separately so a patched OS never hides vulnerable applications.{" "}
            <Link to="/vulnerabilities?category=application" className="text-accent underline underline-offset-2">
              Open application findings
            </Link>
          </p>
        </Card>
      ) : null}
    </div>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-baseline justify-between gap-3">
      <span className="text-muted">{label}</span>
      <span className="num font-medium">{value}</span>
    </div>
  );
}
