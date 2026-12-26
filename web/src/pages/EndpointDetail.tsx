import {
  ArrowLeft,
  CheckCircle2,
  ClipboardList,
  History,
  Loader2,
  Play,
  RefreshCw,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import { useMemo, useState } from "react";
import {
  api,
  friendlyError,
  type EndpointDetailResponse,
  type EndpointRecord,
  type PackageRow,
  type PatchOperation,
  type VerificationReceipt,
} from "../lib/api";
import { useAsync, useDebouncedValue } from "../lib/useApi";
import { useUrlState } from "../lib/useUrlState";
import { Link, navigate } from "../lib/router";
import { formatDate, pluralize } from "../lib/format";
import { cn } from "../lib/cn";
import { PageHeader } from "../components/PageHeader";
import { Card, CardBody, CardHeader } from "../components/ui/Card";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { DetailRow } from "../components/ui/DetailRow";
import { Banner, EmptyState, ErrorState, LoadingBlock } from "../components/ui/Feedback";
import { Input, Select } from "../components/ui/Field";
import { Table, TableWrap, Td, Th, Tr } from "../components/ui/Table";
import { useToast } from "../components/ui/Toast";
import { KevBadge, SeverityBadge } from "../components/badges";
import { AssetVulnerabilityTrends } from "../components/AssetVulnerabilityTrends";
import {
  assessmentLabel,
  assessmentTone,
  connectivityLabel,
  connectivityTone,
  endpointFailureReasons,
  lifecycleLabel,
  missingUpdatesText,
  patchBlockerExplanation,
  patchStatusLabel,
  patchStatusTone,
} from "../lib/endpointStatus";

type TabId = "overview" | "missing-updates" | "software" | "deployments" | "vulnerabilities" | "diagnostics";
const TABS: { id: TabId; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "missing-updates", label: "Missing updates" },
  { id: "software", label: "Installed updates & software" },
  { id: "deployments", label: "Deployment history" },
  { id: "vulnerabilities", label: "Vulnerabilities" },
  { id: "diagnostics", label: "Diagnostics" },
];

function normalizeTab(raw: string): TabId {
  const value = raw.toLowerCase();
  if (value === "missing" || value === "updates" || value === "missing-updates" || value === "missing_updates") return "missing-updates";
  if (value === "installed" || value === "installed-updates" || value === "software") return "software";
  if (value === "deployments" || value === "deployment-history" || value === "history") return "deployments";
  if (value === "vulnerabilities" || value === "findings") return "vulnerabilities";
  if (value === "diagnostics" || value === "details") return "diagnostics";
  return "overview";
}

function stateLabel(state: string): string {
  switch (state) {
    case "offered": return "Offered";
    case "excluded": return "Excluded";
    case "hidden": return "Hidden";
    case "installed": return "Installed";
    case "superseded": return "Superseded";
    default: return state ? state.replaceAll("_", " ") : "Unknown";
  }
}

function sourceStatusLabel(status: string): string {
  switch (status) {
    case "fresh_complete": return "Fresh and complete";
    case "stale": return "Stale metadata";
    case "partial": return "Partial metadata";
    case "unreachable": return "Source unreachable";
    case "unsupported": return "Unsupported source";
    default: return status ? status.replaceAll("_", " ") : "Unknown";
  }
}

function patchOperationTone(state: string): string {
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

function operationStateLabel(state: string): string {
  switch (state) {
    case "awaiting_approval": return "Awaiting approval";
    case "reboot_required": return "Reboot required";
    case "verification_pending": return "Verification pending";
    case "needs_reconciliation": return "Needs reconciliation";
    case "still_present": return "Still present";
    case "missed_window": return "Missed window";
    case "rolled_back": return "Rolled back";
    default: return state ? state.replaceAll("_", " ") : "Unknown";
  }
}

function receiptTone(outcome: string): string {
  switch (outcome) {
    case "verified":
      return "border-low/35 bg-low-soft text-low";
    case "still_present":
      return "border-critical/30 bg-critical-soft text-critical";
    default:
      return "border-high/35 bg-high-soft text-high";
  }
}

function EndpointMissingUpdatesTab({ record }: { record: EndpointRecord }) {
  const asset = record.agent_id || record.host || record.id;
  const updates = useAsync(() => api.endpointUpdates(asset, { state: "all", page_size: 100 }), [asset]);
  const data = updates.data;
  if (updates.loading && !data) return <LoadingBlock label="Loading missing updates" />;
  if (updates.error) return <ErrorState message={updates.error.message} onRetry={updates.reload} />;
  if (!data) return null;
  const unknown = data.status === "unknown" || data.status === "unreachable" || data.status === "unsupported" || data.status === "stale" || data.status === "partial";
  return (
    <div className="space-y-4">
      {unknown ? (
        <Banner tone="warn" title="Update evidence is not current">
          The last update source status is {sourceStatusLabel(data.status).toLowerCase()}. Unknown, stale or partial evidence is never treated as up to date and updates are not deployable until a fresh read-only refresh completes.
          {record.agent_id ? " Use Refresh updates above to request a read-only collection." : ""}
        </Banner>
      ) : null}
      {data.sources?.length ? (
        <Card>
          <CardHeader title="Update sources" description="Freshness and provenance reported by this endpoint." />
          <TableWrap>
            <Table caption="Update source freshness for this endpoint">
              <thead>
                <tr>
                  <Th>Source</Th>
                  <Th>Evidence status</Th>
                  <Th>Observed</Th>
                  <Th>Reason</Th>
                </tr>
              </thead>
              <tbody>
                {data.sources.map((src) => (
                  <Tr key={`${src.provider}-${src.source}`}>
                    <Td className="text-xs">{src.provider} · {src.source}</Td>
                    <Td>
                      <Badge className={src.status === "fresh_complete" ? "border-low/35 bg-low-soft text-low" : "border-high/35 bg-high-soft text-high"}>
                        {sourceStatusLabel(src.status)}
                      </Badge>
                    </Td>
                    <Td className="whitespace-nowrap text-xs">{src.observed_at ? formatDate(src.observed_at) : "Unknown"}</Td>
                    <Td className="max-w-[18rem] text-xs text-muted">{src.reason || "No issue reported"}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        </Card>
      ) : null}
      <Card>
        <CardHeader
          title="Missing updates"
          description={
            data.status === "fresh_complete"
              ? `${pluralize(data.total, "update")} offered or observed for this exact endpoint. Open an update to inspect it in the Updates workspace.`
              : "No fresh complete update evidence is available yet; an unknown source is never shown as zero missing updates."
          }
        />
        {data.items.length === 0 ? (
          <CardBody>
            <EmptyState
              title={unknown ? "No current missing-update evidence" : "No missing updates reported"}
              description={
                unknown
                  ? "The update source did not return fresh complete evidence. Request a read-only refresh or review the source status above; this endpoint stays unknown rather than clean."
                  : "The last fresh complete update refresh reported no offered updates for this endpoint."
              }
            />
          </CardBody>
        ) : (
          <TableWrap>
            <Table caption={`Missing updates for ${record.host}`}>
              <thead>
                <tr>
                  <Th>Update</Th>
                  <Th>Installed → offered</Th>
                  <Th>Evidence</Th>
                  <Th>Eligibility</Th>
                  <Th>Disposition</Th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((obs) => {
                  const eligible = obs.eligible_for_deployment;
                  const reason = eligible
                    ? "Eligible for deployment"
                    : obs.state !== "offered"
                      ? `Not eligible: update is ${stateLabel(obs.state).toLowerCase()}`
                      : obs.source_status !== "fresh_complete"
                        ? `Not eligible: ${sourceStatusLabel(obs.source_status).toLowerCase()}`
                        : obs.blocked_reason
                          ? `Not eligible: ${obs.blocked_reason.replaceAll("_", " ")}`
                          : "Not eligible: no current evidence";
                  const title = obs.title || `${obs.package_name || obs.update_id || "Update"}${obs.target_version ? ` to ${obs.target_version}` : ""}`;
                  return (
                    <Tr key={`${obs.catalog_id}-${obs.endpoint_id}`}>
                      <Td className="max-w-[20rem]">
                        <Link
                          to={`/updates?q=${encodeURIComponent(obs.package_name || obs.update_id || "")}&upd_open=${encodeURIComponent(obs.catalog_id)}`}
                          className="font-semibold text-accent underline underline-offset-2"
                        >
                          {title}
                        </Link>
                        <span className="mt-0.5 block text-xs text-muted">
                          {obs.kb ? <span className="mono">{obs.kb} · </span> : null}
                          <span className="mono">{obs.target_version || "Target not reported"}</span>
                        </span>
                        {obs.cves?.length ? (
                          <span className="mt-1 flex flex-wrap gap-1">
                            {obs.cves.slice(0, 3).map((cve) => <Badge key={cve} className="mono border-border bg-surface-2 text-muted">{cve}</Badge>)}
                          </span>
                        ) : (
                          <span className="mt-1 block text-xs text-muted">No CVE listed</span>
                        )}
                      </Td>
                      <Td className="mono text-xs">
                        {obs.installed_version || "Not reported"}
                        <span className="mx-1 text-subtle" aria-hidden="true">→</span>
                        {obs.offered_version || "Not reported"}
                      </Td>
                      <Td className="text-xs">
                        <span className="block">{stateLabel(obs.state)}</span>
                        <span className={cn(obs.source_status === "fresh_complete" ? "text-muted" : "text-high")}>{sourceStatusLabel(obs.source_status)}</span>
                      </Td>
                      <Td className="max-w-[16rem] text-xs">
                        <Badge className={eligible ? "border-low/35 bg-low-soft text-low" : "border-border-strong bg-surface-2 text-muted"}>
                          {eligible ? "Eligible" : "Not eligible"}
                        </Badge>
                        <span className="mt-1 block text-muted">{reason}</span>
                      </Td>
                      <Td className="text-xs">
                        <Badge className={obs.disposition_state === "approved" ? "border-low/35 bg-low-soft text-low" : obs.disposition_state === "mixed" ? "border-medium/40 bg-medium-soft text-medium" : "border-border bg-surface-2 text-muted"}>
                          {obs.disposition_state ? obs.disposition_state.replaceAll("_", " ") : "Pending approval"}
                        </Badge>
                        {obs.disposition_expired ? <span className="mt-1 block text-high">Decision expired; effective pending</span> : null}
                      </Td>
                    </Tr>
                  );
                })}
              </tbody>
            </Table>
          </TableWrap>
        )}
        {data.total > data.items.length ? (
          <div className="border-t border-border px-4 py-2 text-xs text-muted">
            Showing {data.items.length} of {data.total} updates for this endpoint. Open the Updates workspace to filter the complete catalog.
          </div>
        ) : null}
      </Card>
    </div>
  );
}

function EndpointSoftwareTab({ record }: { record: EndpointRecord }) {
  const assessed = Boolean(record.latest_report_id) && record.assessment_status !== "unassessed";
  const asset = useAsync(() => (assessed ? api.asset(record.host) : Promise.resolve(null)), [record.host, assessed]);
  const [query, setQuery] = useState("");
  const debounced = useDebouncedValue(query, 150);
  const [ecosystem, setEcosystem] = useState("all");
  const data = asset.data;
  const packages = data?.packages ?? [];
  const ecosystems = useMemo(() => Array.from(new Set(packages.map((p) => p.ecosystem))).sort(), [packages]);
  const filtered = packages.filter((p) => {
    if (debounced && !`${p.name} ${p.version} ${p.publisher ?? ""}`.toLowerCase().includes(debounced.toLowerCase())) return false;
    if (ecosystem !== "all" && p.ecosystem !== ecosystem) return false;
    return true;
  });
  if (!assessed) {
    return (
      <EmptyState
        icon={<ClipboardList className="h-5 w-5" />}
        title="No assessment has run for this endpoint yet"
        description="Installed software and update history appear after the first assessment completes. Use Run assessment above; this endpoint is enrolled and visible even before that first scan."
      />
    );
  }
  if (asset.loading && !data) return <LoadingBlock label="Loading installed software" />;
  if (asset.error) return <ErrorState message={asset.error.message} onRetry={asset.reload} />;
  if (!data) return null;
  return (
    <div className="space-y-4">
      {data.packages_truncated ? (
        <Banner tone="warn" title="Installed software is truncated">
          Only the first {data.package_count} packages are shown by the detail API. Export or narrow the inventory through the assessment report if you need every package.
        </Banner>
      ) : null}
      <Card>
        <CardHeader
          title="Installed software"
          description={`${pluralize(data.package_count, "package")} reported by the latest assessment${data.report_id ? ` (report ${data.report_id})` : ""}.`}
          actions={data.report_id ? <Link to={`/reports/${encodeURIComponent(data.report_id)}`} className="text-xs text-accent underline underline-offset-2">Open full report</Link> : undefined}
        />
        <div className="flex flex-wrap items-end gap-2 border-b border-border p-4">
          <div className="min-w-[min(100%,16rem)] flex-1">
            <label htmlFor="endpoint-package-search" className="sr-only">Search installed software</label>
            <Input id="endpoint-package-search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search package, version or publisher…" />
          </div>
          <div>
            <label htmlFor="endpoint-package-ecosystem" className="sr-only">Filter by ecosystem</label>
            <Select id="endpoint-package-ecosystem" value={ecosystem} onChange={(e) => setEcosystem(e.target.value)}>
              <option value="all">All ecosystems</option>
              {ecosystems.map((eco) => <option key={eco} value={eco}>{eco}</option>)}
            </Select>
          </div>
        </div>
        {filtered.length === 0 ? (
          <CardBody><p className="text-sm text-muted">No installed software matches these filters.</p></CardBody>
        ) : (
          <TableWrap>
            <Table caption={`Installed software on ${record.host}`}>
              <thead>
                <tr>
                  <Th>Package / application</Th>
                  <Th>Version</Th>
                  <Th>Ecosystem</Th>
                  <Th>Source</Th>
                  <Th>Patch state</Th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((p: PackageRow) => (
                  <Tr key={`${p.name}-${p.version}-${p.arch ?? ""}`}>
                    <Td>
                      <span className="font-medium">{p.name}</span>
                      {p.publisher ? <span className="block text-xs text-muted">{p.publisher}</span> : null}
                    </Td>
                    <Td className="mono text-xs">{p.version}</Td>
                    <Td className="text-xs">{p.ecosystem}</Td>
                    <Td className="text-xs">{p.source}</Td>
                    <Td className="text-xs">{p.patch_status || "Not reported"}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        )}
        <div className="border-t border-border px-4 py-2 text-xs text-muted">
          Showing {filtered.length} of {packages.length} packages returned by the assessment detail. Windows installed-update history is retained in the latest assessment report and Diagnostics history.
        </div>
      </Card>
    </div>
  );
}

function EndpointDeploymentsTab({ record }: { record: EndpointRecord }) {
  const ops = useAsync(() => api.patchOperations({ asset: record.host, limit: 50 }), [record.host]);
  const receipts = useAsync(() => api.fixVerifyReceipts({ asset: record.host, limit: 50 }), [record.host]);
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader
          title="Managed deployment history"
          description="Authorized update operations recorded for this endpoint. States come from server receipts; no local result is shown as verified."
          actions={<Link to="/remediation" className="text-xs text-accent underline underline-offset-2">Open Remediation</Link>}
        />
        {ops.loading && !ops.data ? <LoadingBlock label="Loading deployment history" /> : null}
        {ops.error ? <ErrorState message={ops.error.message} onRetry={ops.reload} /> : null}
        {ops.data && ops.data.items.length === 0 ? (
          <CardBody><p className="text-sm text-muted">No managed patch operations have been recorded for this endpoint.</p></CardBody>
        ) : null}
        {ops.data && ops.data.items.length > 0 ? (
          <TableWrap>
            <Table caption={`Managed deployment operations for ${record.host}`}>
              <thead>
                <tr>
                  <Th>Action</Th>
                  <Th>State</Th>
                  <Th>Window</Th>
                  <Th>Requested</Th>
                  <Th>Result</Th>
                </tr>
              </thead>
              <tbody>
                {ops.data.items.map((op: PatchOperation) => (
                  <Tr key={op.id}>
                    <Td>
                      <span className="font-medium">{op.action_label || op.package_name || "Package operation"}</span>
                      <span className="mt-0.5 block text-xs text-muted">
                        {op.kb ? `${op.kb} · ` : ""}
                        {op.installed_version || "?"} → {op.target_version || op.target_build || "target"}
                      </span>
                    </Td>
                    <Td>
                      <Badge className={patchOperationTone(op.state)}>{operationStateLabel(op.state)}</Badge>
                      {op.attempts > 1 ? <span className="mt-1 block text-xs text-muted">{op.attempts} attempts</span> : null}
                    </Td>
                    <Td className="text-xs">
                      {op.window_start ? <span className="block">Start {formatDate(op.window_start)}</span> : null}
                      {op.window_end ? <span className="block">End {formatDate(op.window_end)}</span> : null}
                      {!op.window_start && !op.window_end ? "Not scheduled" : null}
                    </Td>
                    <Td className="text-xs">{formatDate(op.requested_at)}</Td>
                    <Td className="max-w-[18rem] text-xs text-muted">
                      {op.result?.note || op.note || (op.result?.after_version ? `After: ${op.result.after_version}` : "No result note")}
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        ) : null}
      </Card>
      <Card>
        <CardHeader
          title="Verified receipts"
          description="Independent verification receipts for work applied on this asset. A receipt links the evidence report that established the outcome."
          actions={<Link to="/remediation?tab=verification" className="text-xs text-accent underline underline-offset-2">Open Verification</Link>}
        />
        {receipts.loading && !receipts.data ? <LoadingBlock label="Loading verification receipts" /> : null}
        {receipts.error ? <ErrorState message={receipts.error.message} onRetry={receipts.reload} /> : null}
        {receipts.data && receipts.data.items.length === 0 ? (
          <CardBody><p className="text-sm text-muted">No verification receipts have been recorded for this endpoint.</p></CardBody>
        ) : null}
        {receipts.data && receipts.data.items.length > 0 ? (
          <TableWrap>
            <Table caption={`Verification receipts for ${record.host}`}>
              <thead>
                <tr>
                  <Th>When</Th>
                  <Th>Outcome</Th>
                  <Th>Finding</Th>
                  <Th>Assessment</Th>
                  <Th>Detail</Th>
                </tr>
              </thead>
              <tbody>
                {receipts.data.items.map((r: VerificationReceipt) => (
                  <Tr key={r.id}>
                    <Td className="whitespace-nowrap text-xs">{formatDate(r.verified_at)}</Td>
                    <Td><Badge className={receiptTone(r.outcome)}>{r.outcome.replaceAll("_", " ")}</Badge></Td>
                    <Td className="text-xs"><span className="mono">{r.vulnerability_id}</span><span className="block text-muted">{r.product}</span></Td>
                    <Td className="text-xs"><Link to={`/reports/${encodeURIComponent(r.verification_report_id)}`} className="text-accent underline underline-offset-2">{r.verification_report_id}</Link></Td>
                    <Td className="max-w-[16rem] text-xs text-muted">{r.reason || "No reason recorded"}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        ) : null}
      </Card>
    </div>
  );
}

function EndpointVulnerabilitiesTab({ record }: { record: EndpointRecord }) {
  const assessed = Boolean(record.latest_report_id) && record.assessment_status !== "unassessed";
  const asset = useAsync(() => (assessed ? api.asset(record.host) : Promise.resolve(null)), [record.host, assessed]);
  if (!assessed) {
    return (
      <EmptyState
        icon={<ShieldAlert className="h-5 w-5" />}
        title="No assessment has run for this endpoint yet"
        description="Vulnerability findings and the trend chart appear after the first completed assessment. Findings without an automated fix remain available in Remediation with an investigation reason."
        action={<Link to={`/remediation?q=${encodeURIComponent(record.host)}`} className="text-sm text-accent underline underline-offset-2">Open Remediation</Link>}
      />
    );
  }
  const data = asset.data;
  return (
    <div className="space-y-4">
      <AssetVulnerabilityTrends host={record.host} />
      <Card>
        <CardHeader
          title="Findings on this endpoint"
          description={data ? `${data.findings.length} finding records from the latest assessment. Non-patchable findings stay available for manual investigation or risk exceptions.` : "Loading findings"}
          actions={
            <span className="flex flex-wrap gap-3 text-xs">
              <Link to={`/vulnerabilities?asset=${encodeURIComponent(record.host)}`} className="text-accent underline underline-offset-2">Open Findings</Link>
              <Link to={`/remediation?q=${encodeURIComponent(record.host)}`} className="text-accent underline underline-offset-2">Open Remediation</Link>
              <Link to="/remediation?tab=exceptions" className="text-accent underline underline-offset-2">Risk exceptions</Link>
            </span>
          }
        />
        {asset.loading && !data ? <LoadingBlock label="Loading findings" /> : null}
        {asset.error ? <ErrorState message={asset.error.message} onRetry={asset.reload} /> : null}
        {data && data.findings.length === 0 ? (
          <CardBody><p className="text-sm text-muted">No findings were recorded for this endpoint in the assessed scope. Review coverage in Diagnostics and the full report.</p></CardBody>
        ) : null}
        {data && data.findings.length > 0 ? (
          <TableWrap>
            <Table caption={`Findings on ${record.host}`}>
              <thead>
                <tr>
                  <Th>Finding</Th>
                  <Th>Product</Th>
                  <Th>Severity</Th>
                  <Th>Applicability</Th>
                  <Th>Fix</Th>
                  <Th>Status</Th>
                </tr>
              </thead>
              <tbody>
                {data.findings.slice(0, 200).map((f) => (
                  <Tr key={f.id}>
                    <Td>
                      <Link to={`/vulnerabilities?asset=${encodeURIComponent(record.host)}&q=${encodeURIComponent(f.cve)}`} className="mono text-accent underline underline-offset-2">
                        {f.cve}
                      </Link>
                      {f.kev ? <span className="ml-1"><KevBadge ransomware={f.kev_ransomware} /></span> : null}
                    </Td>
                    <Td className="text-xs">{f.product}<span className="mono block text-muted">{f.installed_version}</span></Td>
                    <Td><SeverityBadge severity={(f.severity || "unknown") as "critical" | "high" | "medium" | "low" | "unknown"} /></Td>
                    <Td className="text-xs">{f.affected.replaceAll("_", " ")}</Td>
                    <Td className="text-xs">{f.fixed_version ? <span className="mono">{f.fixed_version}</span> : <span className="text-muted">No fixed version</span>}</Td>
                    <Td className="text-xs">
                      {f.remediation_item ? f.remediation_item.state.replaceAll("_", " ") : f.fixed_version ? "Actionable" : "Needs investigation"}
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        ) : null}
      </Card>
    </div>
  );
}

function EndpointDiagnosticsTab({ detail }: { detail: EndpointDetailResponse }) {
  const record = detail.endpoint ?? detail;
  const events = useAsync(
    () => (record.agent_id && (record.type === "agent" || record.type === "orphaned_agent") ? api.agentEvents(record.agent_id) : Promise.resolve(null)),
    [record.agent_id, record.type],
  );
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader title="Diagnostics" description="Technical identifiers, report history and agent diagnostics. These details are kept out of the default overview." />
        <CardBody className="space-y-4">
          <div className="grid gap-x-6 gap-y-1.5 text-xs sm:grid-cols-2">
            <DetailRow label="Endpoint ID" value={<span className="mono">{record.id}</span>} />
            <DetailRow label="Identity basis" value={record.identity_basis || "Unknown"} />
            <DetailRow label="Type" value={record.type || "Unknown"} />
            <DetailRow label="Lifecycle" value={`${record.lifecycle}${record.lifecycle_reason ? ` (${record.lifecycle_reason})` : ""}`} />
            <DetailRow label="Agent ID" value={<span className="mono">{record.agent_id || "None"}</span>} />
            <DetailRow label="Agent state" value={record.agent_state || "Not reported"} />
            <DetailRow label="Agent version" value={<span className="mono">{record.agent_version || "Not reported"}</span>} />
            <DetailRow label="Capabilities" value={record.capabilities?.length ? <span className="mono">{record.capabilities.join(", ")}</span> : "None reported"} />
            <DetailRow label="Enrolled hostname" value={record.enrolled_hostname || "Not enrolled"} />
            <DetailRow label="Reported hostname" value={record.reported_hostname || "Not reported"} />
            <DetailRow label="Identity conflict" value={record.identity_conflict ? record.identity_conflict_reason || "Yes" : "None"} />
            <DetailRow label="Hostname collision" value={record.hostname_collision ? (record.hostname_collision_with ?? []).join(", ") : "None"} />
            <DetailRow label="Latest report" value={record.latest_report_id ? <Link to={`/reports/${encodeURIComponent(record.latest_report_id)}`} className="mono text-accent underline underline-offset-2">{record.latest_report_id}</Link> : "None"} />
            <DetailRow label="Report count" value={String(record.report_count ?? 0)} />
            <DetailRow label="Stale reason" value={record.stale_reason || "None"} />
            <DetailRow label="Scan mode" value={record.scan_mode || "Not reported"} />
          </div>
          <div className="flex flex-wrap gap-3 text-xs">
            {record.links?.updates ? <Link to="/updates" className="text-accent underline underline-offset-2">Updates workspace</Link> : null}
            {record.links?.report ? <Link to={`/reports/${encodeURIComponent(record.latest_report_id ?? "")}`} className="text-accent underline underline-offset-2">Latest report</Link> : null}
            {record.legacy_host_route_unambiguous ? <Link to={`/assets/${encodeURIComponent(record.host)}`} className="text-accent underline underline-offset-2">Legacy asset view</Link> : null}
          </div>
        </CardBody>
      </Card>
      <Card>
        <CardHeader title="Agent events and tasks" description={record.agent_id ? "Recent agent activity reported through the authenticated agent channel." : "No enrolled agent exists for this record."} />
        {!record.agent_id ? (
          <CardBody><p className="text-sm text-muted">This is a scan-only or historical record; there is no agent event stream to display.</p></CardBody>
        ) : null}
        {record.agent_id && events.loading && !events.data ? <LoadingBlock label="Loading agent diagnostics" /> : null}
        {record.agent_id && events.error ? <ErrorState message={events.error.message} onRetry={events.reload} /> : null}
        {events.data ? (
          <CardBody className="space-y-3">
            {events.data.tasks?.length ? (
              <TableWrap>
                <Table caption="Agent tasks">
                  <thead><tr><Th>Task</Th><Th>Kind</Th><Th>Status</Th><Th>Requested</Th><Th>Note</Th></tr></thead>
                  <tbody>
                    {events.data.tasks.slice(0, 20).map((task) => (
                      <Tr key={task.id}>
                        <Td className="mono text-xs">{task.id}</Td>
                        <Td className="text-xs">{task.kind}</Td>
                        <Td className="text-xs">{task.status}</Td>
                        <Td className="text-xs">{formatDate(task.requested_at)}</Td>
                        <Td className="text-xs text-muted">{task.note || "—"}</Td>
                      </Tr>
                    ))}
                  </tbody>
                </Table>
              </TableWrap>
            ) : <p className="text-xs text-muted">No agent tasks are recorded for this endpoint.</p>}
            {events.data.events?.length ? (
              <TableWrap>
                <Table caption="Agent events">
                  <thead><tr><Th>When</Th><Th>State</Th><Th>Phase</Th><Th>Progress</Th><Th>Message</Th></tr></thead>
                  <tbody>
                    {events.data.events.slice(0, 50).map((event, i) => (
                      <Tr key={`${event.at}-${i}`}>
                        <Td className="whitespace-nowrap text-xs">{formatDate(event.at)}</Td>
                        <Td className="text-xs">{event.state}</Td>
                        <Td className="text-xs">{event.phase || "—"}</Td>
                        <Td className="num text-xs">{event.percent}%</Td>
                        <Td className="max-w-[20rem] text-xs text-muted">{event.message || "—"}</Td>
                      </Tr>
                    ))}
                  </tbody>
                </Table>
              </TableWrap>
            ) : <p className="text-xs text-muted">No agent events are recorded for this endpoint.</p>}
          </CardBody>
        ) : null}
      </Card>
      <Card>
        <CardHeader title="Report history" description="Stored assessments for this endpoint, newest first." />
        {detail.history?.length ? (
          <TableWrap>
            <Table caption="Assessment report history">
              <thead><tr><Th>Report</Th><Th>Finished</Th><Th>Mode</Th><Th>Findings</Th><Th>Actionable</Th><Th>KEV</Th></tr></thead>
              <tbody>
                {detail.history.map((h) => (
                  <Tr key={h.report_id}>
                    <Td><Link to={`/reports/${encodeURIComponent(h.report_id)}`} className="mono text-xs text-accent underline underline-offset-2">{h.report_id}</Link></Td>
                    <Td className="whitespace-nowrap text-xs">{formatDate(h.finished_at)}</Td>
                    <Td className="text-xs">{h.mode || "—"}</Td>
                    <Td className="num text-xs">{h.findings}</Td>
                    <Td className="num text-xs">{h.actionable}</Td>
                    <Td className="num text-xs">{h.kev_count}</Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        ) : <CardBody><p className="text-sm text-muted">No reports are stored for this endpoint yet.</p></CardBody>}
      </Card>
    </div>
  );
}

export default function EndpointDetail({ id }: { id: string }) {
  const [params, updateParams] = useUrlState();
  const { push } = useToast();
  const tab = normalizeTab(params.get("tab") ?? "overview");
  const [refreshKey, setRefreshKey] = useState(0);
  const [scanning, setScanning] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const detail = useAsync(() => api.endpoint(id), [id, refreshKey]);
  const record = detail.data ? (detail.data.endpoint ?? detail.data) : null;

  function setTab(next: TabId) {
    updateParams({ tab: next === "overview" ? null : next });
  }

  const active = Boolean(record && record.lifecycle === "active" && record.agent_id);
  const scanBlockedReason = !record
    ? ""
    : record.lifecycle === "revoked"
      ? "This endpoint credential is revoked. Re-enroll the device with a new token before running assessments."
      : record.lifecycle === "decommissioned"
        ? "This endpoint is decommissioned or historical. Re-enroll the device if it is still in service."
        : !record.agent_id
          ? "No enrolled agent exists for this scan-only or conflict record; remote assessment is unavailable."
          : !active
            ? "The agent is not active; check Diagnostics."
            : "";
  const hasRefreshCapability = Boolean(record?.capabilities?.some((c) => c.toLowerCase() === "update-refresh"));
  const refreshBlockedReason = !record
    ? ""
    : scanBlockedReason
      ? scanBlockedReason
      : !hasRefreshCapability
        ? "This agent does not advertise read-only update refresh capability. Upgrade the agent or send a check-in so it reports capabilities; assessment evidence stays unknown until then."
        : "";

  async function runAssessment() {
    if (!record?.agent_id || scanBlockedReason) return;
    setScanning(true);
    try {
      const res = await api.queueAgentScan(record.agent_id);
      push(res.created ? `Assessment queued for ${record.host}; the agent will pull it at its next check-in.` : "An assessment is already queued for this endpoint.");
      setRefreshKey((k) => k + 1);
    } catch (err) {
      push(friendlyError(err, "Could not queue the assessment."), "error");
    } finally {
      setScanning(false);
    }
  }

  async function refreshUpdates() {
    if (!record?.agent_id || refreshBlockedReason) return;
    setRefreshing(true);
    try {
      const res = await api.requestAgentUpdateRefresh(record.agent_id, false);
      push(res.created ? "Read-only update refresh queued; it never installs or downloads updates." : "An update refresh is already queued or running for this endpoint.");
      setRefreshKey((k) => k + 1);
    } catch (err) {
      push(friendlyError(err, "Could not request an update refresh."), "error");
    } finally {
      setRefreshing(false);
    }
  }

  const header = (
    <PageHeader
      title={record?.host || "Endpoint"}
      description={
        record ? (
          <span>
            {record.os || "Unknown OS"} {record.os_version ? `· ${record.os_version}` : ""} · {lifecycleLabel(record)}
            {record.report_count ? ` · ${pluralize(record.report_count, "report")}` : ""}
          </span>
        ) : "Canonical endpoint detail"
      }
      help="This page combines enrollment, assessment, update readiness and patch eligibility for one endpoint. Scan-only records are host-only and never merged with an enrolled device sharing the hostname. Raw identifiers and agent logs live under Diagnostics."
      actions={
        <>
          <Button variant="ghost" onClick={() => navigate("/endpoints")}>
            <ArrowLeft className="h-4 w-4" aria-hidden="true" /> All endpoints
          </Button>
          <Button onClick={() => void runAssessment()} disabled={!active || Boolean(scanBlockedReason) || scanning} aria-describedby={scanBlockedReason ? "endpoint-assessment-blocker" : undefined}>
            {scanning ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Play className="h-4 w-4" aria-hidden="true" />}
            {scanning ? "Queueing…" : "Run assessment"}
          </Button>
          <Button variant="primary" onClick={() => void refreshUpdates()} disabled={!active || Boolean(refreshBlockedReason) || refreshing} aria-describedby={refreshBlockedReason ? "endpoint-refresh-blocker" : undefined}>
            {refreshing ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <RefreshCw className="h-4 w-4" aria-hidden="true" />}
            {refreshing ? "Requesting…" : "Refresh updates"}
          </Button>
        </>
      }
    />
  );

  if (detail.loading && !detail.data) {
    return (
      <div>
        {header}
        <LoadingBlock label="Loading endpoint" />
      </div>
    );
  }
  if (detail.error) {
    return (
      <div>
        {header}
        <ErrorState title="Could not load this endpoint" message={detail.error.message} onRetry={detail.reload} />
        <div className="mt-4">
          <Button onClick={() => navigate("/endpoints")}>Back to endpoints</Button>
        </div>
      </div>
    );
  }
  if (!record) return header;

  const missing = missingUpdatesText(record);
  const failures = endpointFailureReasons(record);
  const blocker = patchBlockerExplanation(record.patch_eligibility_reason);
  const assetLink = record.legacy_host_route_unambiguous ? `/assets/${encodeURIComponent(record.host)}` : "";

  return (
    <div className="space-y-4">
      {header}

      {scanBlockedReason ? (
        <p id="endpoint-assessment-blocker" className="text-xs text-muted">Run assessment: {scanBlockedReason}</p>
      ) : null}
      {refreshBlockedReason ? (
        <p id="endpoint-refresh-blocker" className={cn("text-xs", active ? "text-muted" : "sr-only")}>Refresh updates: {refreshBlockedReason}</p>
      ) : null}

      {record.identity_conflict ? (
        <Banner tone="danger" title="Identity conflict">
          This record was preserved from a malformed stored identity ({record.identity_conflict_reason || "invalid identity"}). History is retained for audit, but the record is not eligible for managed actions.
        </Banner>
      ) : null}
      {record.hostname_mismatch ? (
        <Banner tone="warn" title="Hostname changed">
          This agent is enrolled as {record.enrolled_hostname || record.host} but reports {record.reported_hostname || "a different hostname"}. Revoke the old credential and re-enroll the device under its current hostname; identities are not silently merged.
        </Banner>
      ) : null}
      {record.hostname_collision ? (
        <Banner tone="warn" title="Shared hostname">
          Another distinct endpoint shares this display hostname. Records are kept separate rather than auto-merged; use the endpoint ID in links for this device.
        </Banner>
      ) : null}
      {record.lifecycle === "revoked" ? (
        <Banner tone="warn" title="Credential revoked">
          Assessment and deployment actions are unavailable for a revoked endpoint. Re-enroll the device with a new single-use token to restore management; historical findings, updates and receipts remain readable.
        </Banner>
      ) : null}
      {record.lifecycle === "decommissioned" ? (
        <Banner tone="info" title="Decommissioned or historical record">
          {record.lifecycle_reason === "removed_asset"
            ? "This asset was removed from the active inventory. History remains readable for audit."
            : "The enrolled agent record is gone; only historical assessment evidence remains."}
        </Banner>
      ) : null}

      <div className="scroll-x flex gap-1 border-b border-border" role="tablist" aria-label="Endpoint views">
        {TABS.map((item) => (
          <button
            key={item.id}
            id={`endpoint-tab-${item.id}`}
            type="button"
            role="tab"
            aria-selected={tab === item.id}
            aria-controls={`endpoint-panel-${item.id}`}
            tabIndex={tab === item.id ? 0 : -1}
            onClick={() => setTab(item.id)}
            onKeyDown={(e) => {
              if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
              e.preventDefault();
              const idx = TABS.findIndex((t) => t.id === tab);
              const next = TABS[(idx + (e.key === "ArrowRight" ? 1 : TABS.length - 1)) % TABS.length];
              setTab(next.id);
              document.getElementById(`endpoint-tab-${next.id}`)?.focus();
            }}
            className={cn(
              "whitespace-nowrap border-b-2 px-3 py-2 text-sm transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent",
              tab === item.id ? "border-accent font-medium text-accent" : "border-transparent text-muted hover:text-fg",
            )}
          >
            {item.label}
          </button>
        ))}
      </div>

      <div id={`endpoint-panel-${tab}`} role="tabpanel" aria-labelledby={`endpoint-tab-${tab}`} tabIndex={0}>
        {tab === "overview" ? (
          <div className="space-y-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
              <Card className="p-4">
                <p className="text-xs uppercase tracking-wide text-muted">Operating system</p>
                <p className="mt-1 text-lg font-semibold">{record.os || "Unknown OS"}</p>
                <p className="text-xs text-muted">{record.os_version || record.os_family || "Version unknown"}{record.arch ? ` · ${record.arch}` : ""}</p>
              </Card>
              <Card className="p-4">
                <p className="text-xs uppercase tracking-wide text-muted">Connectivity</p>
                <p className="mt-1"><Badge className={connectivityTone(record.connectivity)}>{connectivityLabel(record.connectivity)}</Badge></p>
                <p className="text-xs text-muted">{record.last_seen ? `Last seen ${formatDate(record.last_seen)}` : "Never seen"}</p>
              </Card>
              <Card className="p-4">
                <p className="text-xs uppercase tracking-wide text-muted">Assessment</p>
                <p className="mt-1"><Badge className={assessmentTone(record)}>{assessmentLabel(record)}</Badge></p>
                <p className="text-xs text-muted">{record.last_assessment_at ? `Last assessment ${formatDate(record.last_assessment_at)}` : "No assessment recorded yet"}</p>
              </Card>
              <Card className="p-4">
                <p className="text-xs uppercase tracking-wide text-muted">Missing updates</p>
                <p className={cn("mt-1 text-lg font-semibold", missing.stale && "text-high")}>{missing.text}</p>
                <p className="text-xs text-muted">{missing.detail || "No update evidence detail"}</p>
              </Card>
            </div>

            <Card>
              <CardHeader
                title="Patch readiness"
                description="Eligibility requires live agent capability evidence and fresh complete update evidence. Unknown or stale evidence is never treated as patch ready."
                actions={
                  <Button variant="secondary" size="sm" onClick={() => navigate(`/updates?q=${encodeURIComponent(record.host)}`)}>
                    Open updates for this endpoint
                  </Button>
                }
              />
              <CardBody className="space-y-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge className={patchStatusTone(record.patch_status)}>{patchStatusLabel(record.patch_status)}</Badge>
                  {record.patch_eligible ? <Badge className="border-low/35 bg-low-soft text-low"><CheckCircle2 className="h-3 w-3" aria-hidden="true" /> Eligible for patching</Badge> : <Badge className="border-border-strong bg-surface-2 text-muted">Not eligible for patching</Badge>}
                  {record.managed_patching ? <Badge className="border-low/30 bg-surface-2 text-muted">Managed patching opted in</Badge> : <Badge className="border-border-strong bg-surface-2 text-muted">Managed patching not enabled</Badge>}
                  {record.compliance === "compliant" ? <Badge className="border-low/35 bg-low-soft text-low">Update compliant</Badge> : record.compliance === "non_compliant" ? <Badge className="border-high/35 bg-high-soft text-high">Updates outstanding</Badge> : <Badge className="border-unknown/40 bg-unknown-soft text-unknown">Compliance unknown</Badge>}
                </div>
                {blocker ? (
                  <Banner tone={record.patch_status === "eligible" || record.patch_status === "no_updates" ? "info" : "warn"} title={record.patch_eligible ? "Ready for a future deployment review" : "Why patching is not available yet"}>
                    {blocker}
                  </Banner>
                ) : null}
                {record.patch_eligible ? (
                  <p className="text-sm text-muted">
                    This endpoint has fresh complete update evidence and live capability. Approval, scheduling and deployment still require the dedicated preview and confirmation flow; nothing is executed from this page.
                  </p>
                ) : null}
                {record.patch_capability?.application_adapters?.length ? (
                  <div className="space-y-1">
                    <p className="text-xs font-medium uppercase tracking-wide text-muted">Curated application adapters</p>
                    {record.patch_capability.application_adapters.map((app) => (
                      <div key={app.app_id} className="flex flex-wrap items-center gap-2 text-xs">
                        <Badge className={app.ready ? "border-low/35 bg-low-soft text-low" : "border-border-strong bg-surface-2 text-muted"}>
                          {app.ready ? "Supported" : "Blocked"}
                        </Badge>
                        <span className="font-medium">{app.display_name || app.app_id}</span>
                        <span className="text-muted">{app.channel} · {app.architecture} · {app.manager}</span>
                        {!app.ready ? <span className="text-high">{(app.blocked_reason || "unknown_status").replaceAll("_", " ")}</span> : null}
                      </div>
                    ))}
                  </div>
                ) : /windows/i.test(record.os || "") ? (
                  <p className="text-xs text-muted">Curated application adapters: unknown (agent capability did not report an adapter)</p>
                ) : null}
                {failures.length > 0 ? (
                  <Banner tone="warn" title="Needs attention">
                    <ul className="list-disc pl-4">
                      {failures.map((reason) => <li key={reason}>{reason}</li>)}
                    </ul>
                  </Banner>
                ) : null}
                <div className="grid gap-x-6 gap-y-1.5 text-sm sm:grid-cols-2">
                  <DetailRow label="Missing updates" value={missing.text} />
                  <DetailRow label="Eligible updates" value={record.updates?.reported ? String(record.updates.counts.eligible) : "Unknown"} />
                  <DetailRow label="Update source" value={record.updates?.reported ? sourceStatusLabel(record.updates.status) : "Not reported"} />
                  <DetailRow label="Reboot pending" value={record.reboot_pending_known ? (record.reboot_pending ? "Yes" : "No") : "Not reported"} />
                  {record.reboot_pending_reasons?.length ? <DetailRow label="Restart reasons" value={record.reboot_pending_reasons.join(", ")} /> : null}
                  <DetailRow label="Assessment freshness" value={record.assessment_freshness || "Unknown"} />
                  <DetailRow label="Collection" value={record.collection_status || "Unknown"} />
                  <DetailRow label="Last updated" value={record.last_assessment_at ? formatDate(record.last_assessment_at) : record.last_seen ? formatDate(record.last_seen) : "Never"} />
                </div>
              </CardBody>
            </Card>

            <Card>
              <CardHeader title="Related views" description="Continue in the workflow without losing this endpoint's identity." />
              <CardBody>
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" variant="secondary" onClick={() => setTab("missing-updates")}>Missing updates ({record.updates?.reported ? record.updates.counts.offered : "unknown"})</Button>
                  <Button size="sm" variant="secondary" onClick={() => setTab("software")}><Wrench className="h-3.5 w-3.5" aria-hidden="true" /> Installed software</Button>
                  <Button size="sm" variant="secondary" onClick={() => setTab("deployments")}><History className="h-3.5 w-3.5" aria-hidden="true" /> Deployment history</Button>
                  <Button size="sm" variant="secondary" onClick={() => setTab("vulnerabilities")}>Findings &amp; trends</Button>
                  {record.latest_report_id ? <Button size="sm" variant="ghost" onClick={() => navigate(`/reports/${encodeURIComponent(record.latest_report_id ?? "")}`)}>Open latest report</Button> : null}
                  {assetLink ? <Button size="sm" variant="ghost" onClick={() => navigate(assetLink)}>Legacy asset detail</Button> : null}
                </div>
              </CardBody>
            </Card>
          </div>
        ) : null}
        {tab === "missing-updates" ? <EndpointMissingUpdatesTab record={record} /> : null}
        {tab === "software" ? <EndpointSoftwareTab record={record} /> : null}
        {tab === "deployments" ? <EndpointDeploymentsTab record={record} /> : null}
        {tab === "vulnerabilities" ? <EndpointVulnerabilitiesTab record={record} /> : null}
        {tab === "diagnostics" && detail.data ? <EndpointDiagnosticsTab detail={detail.data} /> : null}
      </div>
    </div>
  );
}
