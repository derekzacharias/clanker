import { useState } from "react";
import { Download } from "lucide-react";
import { api, downloadPatchReport, type PatchReportKind } from "../lib/api";
import { useAsync } from "../lib/useApi";
import { Link } from "../lib/router";
import { formatDate } from "../lib/format";
import { GroupSelect } from "./GroupSelect";
import { Button } from "./ui/Button";
import { Card, CardBody, CardHeader } from "./ui/Card";
import { Field, Select } from "./ui/Field";
import { EmptyState, ErrorState, LoadingBlock } from "./ui/Feedback";
import { Table, TableWrap, Td, Th, Tr } from "./ui/Table";
import { useToast } from "./ui/Toast";

const pageSize = 50;
const labels: Record<string, string> = { pending_reboot: "Pending reboot", missed_window: "Missed window", stale_inventory: "Stale or unavailable inventory", failure: "Failure or incomplete evidence", critical: "Critical", kev: "Known exploited vulnerability", overdue: "Overdue", unknown: "Unknown", on_track: "On track" };
const text = (code: string) => labels[code] ?? code.replaceAll("_", " ");

export function PatchReportsPanel() {
  const [group, setGroup] = useState("");
  const [kind, setKind] = useState<PatchReportKind>("coverage");
  const [page, setPage] = useState(0);
  const [exporting, setExporting] = useState(false);
  const { push } = useToast();
  const report = useAsync(() => api.patchDashboard({ group: group || undefined }), [group]);
  // useAsync keeps the previous response during refetch. Never display it as
  // a new group's evidence or make an export actionable against that view.
  const data = !report.loading && !report.error && (report.data?.scope.group_id || "") === group ? report.data : null;
  const c = data?.compliance;
  const coverageRows: [string, string | number][] = c ? [
    ["Compliance (fresh eligible endpoints)", c.percent === null ? "Unknown" : `${c.percent}%`],
    ["Eligible endpoints", c.denominator], ["Compliant endpoints", c.compliant_endpoints],
    ["Noncompliant endpoints", c.non_compliant_endpoints], ["Total endpoints", c.total_endpoints],
    ["Required missing update pairs", c.required_update_pairs], ["Not assessed", c.coverage.not_assessed],
    ["Stale or partial", c.coverage.stale_or_partial], ["Unreachable or unsupported", c.coverage.unreachable_or_unsupported],
    ["Unknown evidence", c.coverage.unknown_evidence], ["Excluded endpoints", c.coverage.excluded_endpoints],
  ] : [];
  const total = kind === "coverage" ? coverageRows.length : kind === "urgent" ? data?.urgent_details.length ?? 0 : data?.needs_attention.items.length ?? 0;
  const currentPage = Math.min(page, Math.max(0, Math.ceil(total / pageSize) - 1));
  const start = currentPage * pageSize;
  const exportReport = async (format: "csv" | "json") => {
    if (!data || exporting) return;
    setExporting(true);
    try {
      const name = await downloadPatchReport({ kind, format, group: group || undefined });
      push(`Downloaded ${name}`);
    } catch (err) { push(err instanceof Error ? err.message : String(err), "error"); }
    finally { setExporting(false); }
  };
  return <Card>
    <CardHeader title="Patch reports" description="Review current patch coverage, urgent updates and endpoints needing attention." />
    <CardBody className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Report" htmlFor="patch-report-kind">
          <Select id="patch-report-kind" value={kind} onChange={(e) => { setKind(e.target.value as PatchReportKind); setPage(0); }}>
            <option value="coverage">Patch coverage and compliance</option>
            <option value="urgent">Critical, known-exploited and overdue updates</option>
            <option value="attention">Pending reboots, failures and missed windows</option>
          </Select>
        </Field>
        <GroupSelect id="patch-report-group" value={group} onChange={(value) => { setGroup(value); setPage(0); }} />
      </div>
      {report.loading ? <LoadingBlock label="Loading patch report" /> : null}
      {report.error ? <ErrorState message={report.error.message} onRetry={report.reload} /> : null}
      {data ? <>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs text-muted" role="status">Scope: {data.scope.label}. Observed {formatDate(data.generated_at)}. Downloads generate a current snapshot of this report and scope.</div>
          <div className="flex gap-2">
            <Button size="sm" disabled={exporting} onClick={() => exportReport("csv")}><Download className="h-4 w-4" aria-hidden="true" /> Export patch CSV</Button>
            <Button size="sm" disabled={exporting} onClick={() => exportReport("json")}><Download className="h-4 w-4" aria-hidden="true" /> Export patch JSON</Button>
          </div>
        </div>
        {kind === "coverage" ? <>
          <p className="text-xs text-muted">{data.policy.description} Unknown and excluded systems are not counted as compliant. This is the dashboard's default security policy, not proof of compliance with every custom policy.</p>
          <TableWrap><Table caption="Patch coverage and compliance"><thead><tr><Th>Metric</Th><Th className="text-right">Value</Th></tr></thead><tbody>{coverageRows.map(([label, value]) => <Tr key={label}><Td>{label}</Td><Td className="num text-right">{value}</Td></Tr>)}</tbody></Table></TableWrap>
        </> : total === 0 ? <EmptyState title="No matching observations" description="No rows match this report and scope. This is not a fleet-wide compliance claim." /> : kind === "urgent" ? <TableWrap><Table caption="Urgent missing updates"><thead><tr><Th>Update</Th><Th>Severity</Th><Th>Reasons</Th><Th>Deadline</Th><Th className="text-right">Endpoints</Th></tr></thead><tbody>{data.urgent_details.slice(start, start + pageSize).map((u) => <Tr key={u.catalog_id}>
          <Td><Link className="text-accent underline" to={`/updates?q=${encodeURIComponent(u.update_id || u.package_name || u.title || u.catalog_id)}${group ? `&group=${encodeURIComponent(group)}` : ""}`}>{u.title || u.package_name || u.update_id || u.catalog_id}</Link><div className="text-xs text-muted mono">{u.target_version}</div></Td>
          <Td>{u.severity || "Unknown"}</Td><Td>{u.reasons.map(text).join(", ")}</Td><Td>{text(u.deadline_status)}{u.earliest_deadline ? ` · ${formatDate(u.earliest_deadline)}` : ""}</Td><Td className="num text-right">{u.affected_endpoints}</Td></Tr>)}</tbody></Table></TableWrap> : <TableWrap><Table caption="Endpoints needing attention"><thead><tr><Th>Endpoint</Th><Th>Reasons</Th></tr></thead><tbody>{data.needs_attention.items.slice(start, start + pageSize).map((v) => <Tr key={v.endpoint_id}><Td><Link className="text-accent underline" to={`/endpoints/${encodeURIComponent(v.endpoint_id)}`}>{v.host || v.endpoint_id}</Link></Td><Td>{v.reasons.map(text).join(", ")}</Td></Tr>)}</tbody></Table></TableWrap>}
        {total > pageSize ? <div className="flex items-center justify-between gap-2 text-sm"><span>Rows {start + 1}–{Math.min(start + pageSize, total)} of {total}</span><div className="flex gap-2"><Button size="sm" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>Previous</Button><Button size="sm" disabled={start + pageSize >= total} onClick={() => setPage(currentPage + 1)}>Next</Button></div></div> : null}
      </> : null}
      <p className="text-sm text-muted">For exact deployment attempts, installed changes and independent verification receipts, use <Link to="/deployments" className="text-accent underline">deployment history</Link> and <Link to="/remediation?tab=verification" className="text-accent underline">verification evidence</Link>.</p>
    </CardBody>
  </Card>;
}
