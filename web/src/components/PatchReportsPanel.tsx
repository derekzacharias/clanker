import { useMemo, useState } from "react";
import { Download, FileBarChart2, RotateCcw } from "lucide-react";
import {
  api,
  downloadPatchReport,
  type PatchMetricCompliance,
  type PatchReportKind,
  type PatchReportPayload,
} from "../lib/api";
import { useAsync } from "../lib/useApi";
import { Link } from "../lib/router";
import { formatDate, relativeTime } from "../lib/format";
import { GroupSelect } from "./GroupSelect";
import { Button } from "./ui/Button";
import { Card, CardBody, CardHeader } from "./ui/Card";
import { Field, Input, Select } from "./ui/Field";
import { EmptyState, ErrorState, LoadingBlock } from "./ui/Feedback";
import { Modal } from "./ui/Dialog";
import { Table, TableWrap, Td, Th, Tr } from "./ui/Table";
import { useToast } from "./ui/Toast";

const pageSize = 50;
const REPORT_OPTIONS: { value: PatchReportKind; label: string }[] = [
  { value: "coverage", label: "Patch coverage and compliance summary" },
  { value: "compliance", label: "Endpoint compliance detail" },
  { value: "urgent", label: "Critical, known-exploited and overdue updates" },
  { value: "attention", label: "Pending reboots, failures and missed windows" },
  { value: "deployments", label: "Deployment history and failures" },
  { value: "installed", label: "Installed updates and verified changes" },
  { value: "receipts", label: "Independent verification receipts" },
];

const primaryKeys: Record<PatchReportKind, string[]> = {
  coverage: ["metric", "value"],
  compliance: ["host", "os", "report_status", "required_missing_count", "observed_at"],
  urgent: ["title", "severity", "reasons", "deadline_status", "affected_endpoints"],
  attention: ["host", "reasons", "os_support", "observed_at"],
  deployments: ["attempt_id", "asset", "state", "change_outcome", "updated_at"],
  installed: ["host", "source", "update_id", "status", "observed_at"],
  receipts: ["receipt_id", "asset", "outcome", "verified_at", "verification_report_id"],
};

const labels: Record<string, string> = {
  pending_reboot: "Pending reboot", missed_window: "Missed window",
  stale_inventory: "Stale or unavailable inventory", failure: "Failure or incomplete evidence",
  critical: "Critical", kev: "Known exploited vulnerability", overdue: "Overdue",
  unknown: "Unknown", on_track: "On track", non_compliant: "Non-compliant", compliant: "Compliant",
  end_of_servicing: "OS end of servicing", unsupported_os: "OS unsupported",
  stale_or_partial: "Stale or partial", unreachable_or_unsupported: "Unreachable or unsupported",
  unknown_evidence: "Unknown evidence", not_assessed: "Not assessed", excluded: "Excluded",
  no_applicable_updates: "No applicable updates", no_applicable_updates_os_eol: "No applicable updates (OS end of servicing)",
  os_unsupported: "OS unsupported", required_updates_missing: "Required updates missing",
  still_present: "Still present", inconclusive: "Inconclusive", rolled_back: "Rolled back", verified: "Verified",
  needs_reconciliation: "Needs reconciliation", partially_verified: "Partially verified", failed: "Failed",
  missed_window_state: "Missed window", canceled: "Canceled", queued: "Queued", running: "Running",
  approved: "Approved", awaiting_approval: "Awaiting approval", verification_pending: "Verification pending",
  reboot_required: "Reboot required", applied: "Applied", changed: "Changed", noop: "No change",
  update_observation: "Native update observation", windows_installed_update: "Windows installed update",
  patch_attempt: "Verified patch attempt", installed: "Installed", fresh_complete: "Fresh complete",
};
const display = (value: string) => labels[value] ?? value.replaceAll("_", " ");

function statusTone(value: string): string {
  const v = value.toLowerCase();
  if (/(non_compliant|failed|unsupported_os|still_present|inconclusive|unreachable|end_of_servicing)/.test(v)) return "text-high";
  if (/(verification_pending|pending|stale|unknown|compliance_pending)/.test(v)) return "text-medium";
  if (/(verified|compliant|installed)/.test(v) && !v.includes("non_")) return "text-low";
  return "";
}

function cellLink(kind: PatchReportKind, key: string, row: Record<string, string>, group: string) {
  if ((kind === "compliance" || kind === "attention" || kind === "deployments" || kind === "installed") && key === "host") {
    if (row.endpoint_id) return <Link className="text-accent underline" to={`/endpoints/${encodeURIComponent(row.endpoint_id)}`}>{row.host || row.endpoint_id}</Link>;
    return <Link className="text-accent underline" to={`/endpoints/${encodeURIComponent(row.host || "")}`}>{row.host || row.endpoint_id}</Link>;
  }
  if (kind === "deployments" && key === "campaign_id" && row.campaign_id) {
    return <Link className="text-accent underline" to={`/deployments?campaign=${encodeURIComponent(row.campaign_id)}`}>{row.campaign_id}</Link>;
  }
  if (kind === "installed" && key === "campaign_id" && row.campaign_id) {
    return <Link className="text-accent underline" to={`/deployments?campaign=${encodeURIComponent(row.campaign_id)}`}>{row.campaign_id}</Link>;
  }
  if (kind === "urgent" && (key === "title" || key === "update_id")) {
    const q = encodeURIComponent(row.update_id || row.package_name || row.title || row.catalog_id || "");
    return <Link className="text-accent underline" to={`/updates?q=${q}${group ? `&group=${encodeURIComponent(group)}` : ""}`}>{row[key] || row.title || row.update_id}</Link>;
  }
  if (kind === "receipts" && key === "receipt_id") {
    return <Link className="text-accent underline" to={`/remediation?tab=verification&receipt=${encodeURIComponent(row.receipt_id)}`}>{row.receipt_id}</Link>;
  }
  return null;
}

function ReportTable({ data, group }: { data: PatchReportPayload; group: string }) {
  const columns = data.columns ?? [];
  const wanted = primaryKeys[data.kind] ?? [];
  const primary = wanted.map((key) => columns.find((c) => c.key === key)).filter((c): c is { key: string; label: string } => Boolean(c));
  const shown = primary.length ? primary : columns.slice(0, 5);
  const extra = columns.filter((c) => !shown.some((p) => p.key === c.key));
  const [expanded, setExpanded] = useState<string | null>(null);
  const rows = data.rows ?? [];
  const anchor = (row: Record<string, string>) => row.attempt_id || row.receipt_id || row.endpoint_id || row.catalog_id || row.update_id || row.host || row.metric || "row";
  return <TableWrap>
    <Table caption={`Patch report rows: ${REPORT_OPTIONS.find((o) => o.value === data.kind)?.label ?? display(data.kind)}`}>
      <thead>
        <tr>
          {shown.map((c) => <Th key={c.key}>{c.label}</Th>)}
          {extra.length ? <Th>Details</Th> : null}
        </tr>
      </thead>
      <tbody>
        {rows.map((row, idx) => {
          const id = `${anchor(row)}-${idx}`;
          const open = expanded === id;
          const link = (key: string) => cellLink(data.kind, key, row, group);
          return [
            <Tr key={id}>
              {shown.map((c) => <Td key={c.key} className={c.key === "reasons" ? "text-xs" : ""}>
                {link(c.key) ?? <span className={statusTone(row[c.key] ?? "")}>{c.key === "metric" ? c.label : display(row[c.key] ?? "")}</span>}
              </Td>)}
              {extra.length ? <Td>
                <Button size="sm" variant="ghost" aria-label={`Details for ${anchor(row)}`} onClick={() => setExpanded(open ? null : id)}>
                  {open ? "Hide" : "Details"}
                </Button>
              </Td> : null}
            </Tr>,
            open ? <Tr key={`${id}-detail`}>
              <Td colSpan={shown.length + (extra.length ? 1 : 0)}>
                <dl className="grid gap-x-6 gap-y-2 text-xs sm:grid-cols-2 lg:grid-cols-3">
                  {columns.map((c) => <div key={c.key} className="min-w-0">
                    <dt className="font-medium text-muted">{c.label}</dt>
                    <dd className="break-words">{link(c.key) ?? (row[c.key] ? display(row[c.key]) : "—")}</dd>
                  </div>)}
                </dl>
              </Td>
            </Tr> : null,
          ];
        })}
      </tbody>
    </Table>
  </TableWrap>;
}

export function PatchReportsPanel() {
  const [kind, setKind] = useState<PatchReportKind>("coverage");
  const [group, setGroup] = useState("");
  const [policy, setPolicy] = useState("");
  const [os, setOs] = useState("");
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [q, setQ] = useState("");
  const [page, setPage] = useState(0);
  const [snapshotId, setSnapshotId] = useState("");
  const [pendingExport, setPendingExport] = useState<"csv" | "json" | null>(null);
  const [exporting, setExporting] = useState(false);
  const { push } = useToast();
  const policies = useAsync(() => api.policies(), []);
  const report = useAsync(
    () => api.patchReport({
      kind, group: group || undefined, policy: policy || undefined, os: os.trim() || undefined,
      status: status.trim() || undefined, severity: severity || undefined,
      from: from || undefined, to: to || undefined, q: q.trim() || undefined,
      page: page + 1, page_size: pageSize, snapshot_id: snapshotId || undefined,
    }),
    [kind, group, policy, os, status, severity, from, to, q, page, snapshotId],
  );
  const data = report.loading || report.error ? null : report.data;
  const compliance = data?.kind === "coverage" ? (data.items as PatchMetricCompliance | undefined) : undefined;
  const coverageRows: [string, string | number][] = compliance ? [
    ["Compliance (fresh eligible endpoints)", compliance.percent === null ? "Unknown" : `${compliance.percent}%`],
    ["Eligible endpoints", compliance.denominator],
    ["Compliant endpoints", compliance.compliant_endpoints],
    ["Noncompliant endpoints", compliance.non_compliant_endpoints],
    ["Total endpoints", compliance.total_endpoints],
    ["Required missing update pairs", compliance.required_update_pairs],
    ["Required updates", compliance.required_updates_count],
    ["Pending approval required", compliance.pending_approval_required],
    ["Risk-accepted pairs", (compliance as PatchMetricCompliance & { risk_accepted_pairs?: number }).risk_accepted_pairs ?? 0],
    ["Not assessed", compliance.coverage.not_assessed],
    ["Stale or partial", compliance.coverage.stale_or_partial],
    ["Unreachable or unsupported", compliance.coverage.unreachable_or_unsupported],
    ["Unknown evidence", compliance.coverage.unknown_evidence],
    ["Excluded endpoints", compliance.coverage.excluded_endpoints],
  ] : [];
  const total = data?.total ?? 0;
  const rows = data?.rows ?? [];
  const serverPage = data?.page ?? page + 1;
  const currentPage = serverPage - 1;
  const start = currentPage * pageSize;

  const resetView = () => {
    setPage(0);
    setSnapshotId("");
  };
  const clearFilters = () => {
    setGroup(""); setPolicy(""); setOs(""); setStatus(""); setSeverity("");
    setFrom(""); setTo(""); setQ(""); setPendingExport(null); resetView();
  };
  const filtersActive = Boolean(group || policy || os || status || severity || from || to || q);
  const goPage = (next: number) => {
    if (data?.snapshot_id) setSnapshotId(data.snapshot_id);
    setPage(Math.max(0, next));
  };
  const exportReport = async (format: "csv" | "json") => {
    if (!data || exporting) return;
    setExporting(true);
    try {
      const name = await downloadPatchReport({
        kind: data.kind, format, snapshot_id: data.snapshot_id,
        group: group || undefined, policy: policy || undefined, os: os || undefined,
        status: status || undefined, severity: severity || undefined,
        from: from || undefined, to: to || undefined, q: q || undefined,
      });
      push(`Downloaded ${name}`);
      setPendingExport(null);
    } catch (err) {
      push(err instanceof Error ? err.message : String(err), "error");
    } finally {
      setExporting(false);
    }
  };
  const history = useMemo(() => {
    const trend = data?.trend;
    if (!trend || !trend.points?.length) return null;
    return trend;
  }, [data]);

  return <Card>
    <CardHeader
      title="Patch reports"
      description="Server-persisted patch evidence across compliance, urgent updates, attention, deployments, installed updates and verification receipts. Every export uses the exact snapshot shown."
    />
    <CardBody className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4" aria-label="Patch report filters">
        <Field label="Report" htmlFor="patch-report-kind">
          <Select id="patch-report-kind" value={kind} onChange={(e) => { setKind(e.target.value as PatchReportKind); setPendingExport(null); resetView(); }}>
            {REPORT_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          </Select>
        </Field>
        <GroupSelect id="patch-report-group" value={group} onChange={(value) => { setGroup(value); setPendingExport(null); resetView(); }} />
        <Field label="Required update policy" htmlFor="patch-report-policy" hint="Defaults to the shared critical/high security policy; choose a saved policy to use its update rules and group scope.">
          <Select id="patch-report-policy" value={policy} onChange={(e) => { setPolicy(e.target.value); setPendingExport(null); resetView(); }}>
            <option value="">Default security policy</option>
            {(policies.data?.items ?? []).map((p) => <option key={p.id} value={p.id}>{p.name} · revision {p.revision}</option>)}
          </Select>
        </Field>
        <Field label="Severity" htmlFor="patch-report-severity">
          <Select id="patch-report-severity" value={severity} onChange={(e) => { setSeverity(e.target.value); setPendingExport(null); resetView(); }}>
            <option value="">Any severity</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="unknown">Unknown</option>
          </Select>
        </Field>
        <Field label="OS" htmlFor="patch-report-os">
          <Input id="patch-report-os" value={os} placeholder="Windows, Ubuntu, Debian…" onChange={(e) => { setOs(e.target.value); setPendingExport(null); resetView(); }} />
        </Field>
        <Field label="Status" htmlFor="patch-report-status">
          <Input id="patch-report-status" value={status} placeholder="non_compliant, failed, verified…" onChange={(e) => { setStatus(e.target.value); setPendingExport(null); resetView(); }} />
        </Field>
        <Field label="Observed from (UTC date)" htmlFor="patch-report-from">
          <Input id="patch-report-from" type="date" value={from} onChange={(e) => { setFrom(e.target.value); setPendingExport(null); resetView(); }} />
        </Field>
        <Field label="Observed to (UTC date)" htmlFor="patch-report-to">
          <Input id="patch-report-to" type="date" value={to} onChange={(e) => { setTo(e.target.value); setPendingExport(null); resetView(); }} />
        </Field>
        <Field label="Search rows" htmlFor="patch-report-q" >
          <Input id="patch-report-q" value={q} placeholder="Host, update, receipt, campaign…" onChange={(e) => { setQ(e.target.value); setPendingExport(null); resetView(); }} />
        </Field>
        <div className="flex items-end">
          <Button variant="secondary" size="sm" onClick={clearFilters} disabled={!filtersActive && kind === "coverage"}><RotateCcw className="h-3.5 w-3.5" aria-hidden="true" /> Clear filters</Button>
        </div>
      </div>
      {report.error ? <ErrorState title="Could not load patch report" message={report.error.message} onRetry={report.reload} /> : null}
      {report.loading ? <LoadingBlock label="Building patch report snapshot" /> : null}
      {data ? <>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1 text-xs text-muted">
            <p role="status">Scope: {data.scope.label}. Policy: {data.policy.description}</p>
            <p>
              Observed {formatDate(data.generated_at)} ({relativeTime(data.generated_at)}). Timezone {data.timezone}.
              {data.snapshot_id ? <> Snapshot <span className="mono">{data.snapshot_id}</span> is persisted; exports use this exact snapshot.</> : null}
            </p>
            {data.digest ? <p className="mono break-all text-[0.6875rem]">Digest {data.digest}</p> : null}
          </div>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" disabled={exporting || !rows.length} onClick={() => setPendingExport("csv")}><Download className="h-4 w-4" aria-hidden="true" /> Export patch CSV</Button>
            <Button size="sm" disabled={exporting || !rows.length} onClick={() => setPendingExport("json")}><Download className="h-4 w-4" aria-hidden="true" /> Export patch JSON</Button>
          </div>
        </div>
        {data.kind === "coverage" ? <>
          <p className="text-xs text-muted">{data.policy.description} Unknown, unsupported and excluded systems are not counted as compliant. Coverage summary rows reflect the current snapshot; use Endpoint compliance detail for filtered endpoint rows.</p>
          <TableWrap><Table caption="Patch coverage and compliance"><thead><tr><Th>Metric</Th><Th className="text-right">Value</Th></tr></thead><tbody>{coverageRows.map(([label, value]) => <Tr key={label}><Td>{label}</Td><Td className="num text-right">{value}</Td></Tr>)}</tbody></Table></TableWrap>
          {history?.points?.length ? <div className="space-y-2">
            <h3 className="text-sm font-semibold">Stored compliance history ({history.days} day window)</h3>
            <p className="text-xs text-muted">{history.history_available ? "Each row is a real persisted UTC-day snapshot, not a reconstructed trend." : "Only one stored day exists in this window; a trend is not claimed until at least two real snapshots exist."}</p>
            <TableWrap><Table caption="Stored compliance history"><thead><tr><Th>Date</Th><Th className="text-right">Compliance</Th><Th className="text-right">Eligible</Th><Th>Captured</Th></tr></thead><tbody>{history.points.map((p) => <Tr key={p.date}><Td className="mono text-xs">{p.date}</Td><Td className="num text-right">{p.compliance_percent === null ? "Unknown" : `${p.compliance_percent}%`}</Td><Td className="num text-right">{p.denominator}</Td><Td className="text-xs">{formatDate(p.captured_at)}</Td></Tr>)}</tbody></Table></TableWrap>
          </div> : null}
        </> : rows.length === 0 ? <EmptyState icon={<FileBarChart2 className="h-5 w-5" aria-hidden="true" />} title="No matching report rows" description="No rows match these filters and scope. This is not a fleet-wide compliance claim." /> : <>
          <ReportTable data={data} group={group} />
          {total > pageSize ? <div className="flex items-center justify-between gap-2 text-sm">
            <span>Rows {start + 1}–{Math.min(start + pageSize, total)} of {total}</span>
            <div className="flex gap-2">
              <Button size="sm" disabled={currentPage === 0 || report.loading} onClick={() => goPage(currentPage - 1)}>Previous</Button>
              <Button size="sm" disabled={start + pageSize >= total || report.loading} onClick={() => goPage(currentPage + 1)}>Next</Button>
            </div>
          </div> : <p className="text-xs text-muted">Showing all {total} row{total === 1 ? "" : "s"} in this snapshot.</p>}
        </>}
      </> : null}
      <p className="text-sm text-muted">For exact deployment attempts, installed changes and independent verification, use <Link to="/deployments" className="text-accent underline">deployment history</Link> and <Link to="/remediation?tab=verification" className="text-accent underline">verification evidence</Link>. Assessment reports remain below.</p>
      <Modal
        open={Boolean(pendingExport)}
        onOpenChange={(next) => { if (!next) setPendingExport(null); }}
        title="Confirm patch report export"
        description="The download contains the complete persisted snapshot, regardless of the current page."
        footer={<>
          <Button variant="ghost" onClick={() => setPendingExport(null)}>Cancel</Button>
          <Button variant="primary" disabled={exporting} onClick={() => void exportReport(pendingExport ?? "csv")}>
            <Download className="h-4 w-4" aria-hidden="true" /> {exporting ? "Preparing…" : `Download ${pendingExport?.toUpperCase() ?? "CSV"}`}
          </Button>
        </>}
      >
        {data ? <div className="space-y-2 text-sm">
          <p>Report: <strong>{REPORT_OPTIONS.find((o) => o.value === data.kind)?.label ?? data.kind}</strong></p>
          <p>Scope: {data.scope.label} · Policy: {data.policy.key}</p>
          <p>Rows in snapshot: {data.total}. Snapshot: <span className="mono text-xs">{data.snapshot_id}</span></p>
          {filtersActive ? <p className="text-xs text-muted">Filters: {JSON.stringify(data.filters)}</p> : null}
          <p className="text-xs text-muted">CSV neutralises spreadsheet formulas; JSON preserves structured fields and identifiers.</p>
        </div> : null}
      </Modal>
    </CardBody>
  </Card>;
}
