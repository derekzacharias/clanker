import {
  AlertTriangle,
  CheckCircle2,
  CircleHelp,
  Clock3,
  FileText,
  Power,
  ShieldAlert,
  Terminal,
  Wrench,
} from "lucide-react";
import { useRef } from "react";
import type { FixPlan, FixPlanCommand, FixPlanStep } from "../lib/api";
import { Badge } from "./ui/Badge";
import { CopyButton } from "./ui/CopyButton";
import { severityLabel } from "../lib/format";

const STATUS_TONE: Record<FixPlan["status"], { className: string; icon: typeof CheckCircle2 }> = {
  verified: { className: "border-low/30 bg-low-soft text-low", icon: CheckCircle2 },
  requires_review: { className: "border-high/30 bg-high-soft text-high", icon: AlertTriangle },
  no_fix: { className: "border-high/30 bg-high-soft text-high", icon: AlertTriangle },
  unsupported: { className: "border-border bg-surface-2 text-muted", icon: ShieldAlert },
  needs_investigation: { className: "border-border bg-surface-2 text-muted", icon: CircleHelp },
};

function CommandBlock({ command, caption }: { command: FixPlanCommand; caption?: string }) {
  const ref = useRef<HTMLPreElement>(null);
  const text = command.lines.join("\n");
  return (
    <div className="mt-1.5 overflow-hidden rounded-md border border-border bg-surface-2">
      <div className="flex items-center justify-between gap-2 border-b border-border px-2.5 py-1">
        <span className="mono text-[0.6875rem] uppercase tracking-wide text-subtle">{caption ?? command.lang}</span>
        <CopyButton value={text} label={`Copy ${command.lang} command`} selectRef={ref} />
      </div>
      <pre ref={ref} className="mono overflow-x-auto px-2.5 py-2 text-xs leading-5 text-fg">
        {text}
      </pre>
    </div>
  );
}

function StepView({ step, index }: { step: FixPlanStep; index: number }) {
  return (
    <div>
      <h4 className="flex flex-wrap items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-muted">
        <Terminal className="h-3.5 w-3.5" aria-hidden="true" />
        Step {index + 1} · {step.title}
        {step.disruptive ? <Badge className="border-critical/40 bg-critical-soft text-critical">disruptive</Badge> : null}
      </h4>
      {step.detail ? <p className="mt-0.5 text-xs leading-5 text-muted">{step.detail}</p> : null}
      {(step.commands ?? []).map((c, i) => (
        <CommandBlock key={`${step.title}-${i}`} command={c} />
      ))}
    </div>
  );
}

function CommandList({ title, commands, note }: { title: string; commands: FixPlanCommand[]; note?: string }) {
  if (commands.length === 0 && !note) return null;
  return (
    <div>
      <h4 className="text-xs font-semibold uppercase tracking-wide text-muted">{title}</h4>
      {note ? <p className="mt-0.5 text-xs leading-5 text-muted">{note}</p> : null}
      {commands.map((c, i) => (
        <CommandBlock key={`${title}-${i}`} command={c} />
      ))}
    </div>
  );
}

/**
 * Deterministic plan view shared by Fix Plan and action detail.
 * Nothing here executes a command; every block is manual guidance.
 */
export function PlanPreview({ plan }: { plan: FixPlan }) {
  const tone = STATUS_TONE[plan.status] ?? STATUS_TONE.needs_investigation;
  const Icon = tone.icon;
  return (
    <div className="space-y-4">
      <div className={`flex flex-wrap items-center gap-2 rounded-md border px-3 py-2 text-xs ${tone.className}`}>
        <Icon className="h-4 w-4" aria-hidden="true" />
        <span className="font-semibold">{plan.status_label}</span>
        <span className="opacity-80">confidence: {plan.confidence}</span>
        {plan.manager ? <span className="mono opacity-80">{plan.manager}</span> : null}
        {plan.restart.required ? (
          <span className="ml-auto inline-flex items-center gap-1 rounded border border-critical/40 bg-critical-soft px-1.5 py-0.5 text-critical">
            <Power className="h-3 w-3" aria-hidden="true" /> restart required
          </span>
        ) : plan.restart.services && plan.restart.services.length > 0 ? (
          <span className="ml-auto inline-flex items-center gap-1 rounded border border-high/40 bg-high-soft px-1.5 py-0.5 text-high">
            <Clock3 className="h-3 w-3" aria-hidden="true" /> service restart
          </span>
        ) : null}
      </div>
      {plan.reason ? <p className="text-sm text-muted">{plan.reason}</p> : null}

      <div className="grid gap-2 rounded-md border border-border bg-surface-2 p-3 text-xs sm:grid-cols-2">
        <div><span className="text-muted">Asset </span><span className="mono">{plan.asset}</span></div>
        <div><span className="text-muted">Product </span><span className="mono">{plan.product || "—"}</span></div>
        <div><span className="text-muted">Installed </span><span className="mono">{plan.installed_version || "not recorded"}</span></div>
        <div>
          <span className="text-muted">Proposed update </span>
          <span className="mono font-medium">{plan.kb || plan.target_version || plan.target_build || "none"}</span>
          {plan.target_build && plan.kb ? <span className="mono text-muted"> · build {plan.target_build}</span> : null}
        </div>
        {plan.package_name ? <div><span className="text-muted">Package </span><span className="mono">{plan.package_name}</span></div> : null}
        {plan.platform ? <div><span className="text-muted">Platform </span><span className="mono">{plan.platform}</span></div> : null}
      </div>

      <div>
        <h4 className="text-xs font-semibold uppercase tracking-wide text-muted">Expected impact</h4>
        <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
          <Badge className="border-border bg-surface-2 text-fg"><Wrench className="h-3 w-3" aria-hidden="true" />{plan.impact.findings} finding{plan.impact.findings === 1 ? "" : "s"}</Badge>
          {plan.impact.confirmed > 0 ? <Badge className="border-low/30 bg-low-soft text-low">{plan.impact.confirmed} confirmed</Badge> : null}
          {plan.impact.uncertain > 0 ? <Badge className="border-high/30 bg-high-soft text-high">{plan.impact.uncertain} uncertain</Badge> : null}
          {(["critical", "high", "medium", "low"] as const).map((sev) =>
            plan.impact[sev] > 0 ? (
              <Badge key={sev} className="border-border bg-surface-2 text-fg">
                {severityLabel[sev]} {plan.impact[sev]}
              </Badge>
            ) : null,
          )}
          {plan.impact.kev > 0 ? <Badge className="border-critical/40 bg-critical-soft text-critical">KEV {plan.impact.kev}</Badge> : null}
          {(plan.impact.superseded_updates ?? []).length > 0 ? (
            <Badge className="border-border bg-surface-2 text-muted">supersedes {plan.impact.superseded_updates!.join(", ")}</Badge>
          ) : null}
        </div>
        {plan.impact.cves.length > 0 ? (
          <p className="mt-1.5 break-words text-xs text-muted">
            <span className="font-medium">CVEs:</span> {plan.impact.cves.slice(0, 20).join(", ")}
            {plan.impact.cves.length > 20 ? ` +${plan.impact.cves.length - 20} more` : ""}
          </p>
        ) : null}
      </div>

      <div className="rounded-md border border-border p-3 text-xs">
        <h4 className="text-xs font-semibold uppercase tracking-wide text-muted">Restart &amp; disruption</h4>
        <p className="mt-1 leading-5 text-fg">
          {plan.restart.required
            ? plan.restart.reason || "A restart is required for this change to take effect."
            : plan.restart.reason || "No OS restart was reported as required for this change."}
        </p>
        {plan.restart.services && plan.restart.services.length > 0 ? (
          <p className="mt-1 leading-5 text-muted">Service restart: <span className="mono">{plan.restart.services.join(", ")}</span></p>
        ) : null}
        {plan.restart.check_pending_reboot ? (
          <p className="mt-1 leading-5 text-muted">Check for pending reboots before and after applying.</p>
        ) : null}
        {plan.disruptive ? <p className="mt-1 font-medium text-critical">Schedule a maintenance window before applying.</p> : null}
      </div>

      {plan.operational_considerations.length > 0 ? (
        <div>
          <h4 className="text-xs font-semibold uppercase tracking-wide text-muted">Operational considerations</h4>
          <ul className="mt-1 list-disc space-y-1 pl-4 text-xs leading-5 text-muted">
            {plan.operational_considerations.map((c) => <li key={c}>{c}</li>)}
          </ul>
        </div>
      ) : null}

      {plan.warnings.length > 0 ? (
        <div className="rounded-md border border-high/30 bg-high-soft p-2.5">
          <p className="text-xs font-semibold text-high">Before you start</p>
          <ul className="mt-1 list-disc space-y-1 pl-4 text-xs leading-5 text-high/90">
            {plan.warnings.map((w) => <li key={w}>{w}</li>)}
          </ul>
        </div>
      ) : null}

      {plan.prerequisites.length > 0 ? (
        <div>
          <h4 className="text-xs font-semibold uppercase tracking-wide text-muted">Prerequisites</h4>
          <ul className="mt-1 list-disc space-y-1 pl-4 text-xs leading-5 text-muted">
            {plan.prerequisites.map((p) => <li key={p}>{p}</li>)}
          </ul>
        </div>
      ) : null}

      {plan.evidence.length > 0 ? (
        <div>
          <h4 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wide text-muted">
            <FileText className="h-3.5 w-3.5" aria-hidden="true" /> Supporting evidence
          </h4>
          <ul className="mt-1 space-y-1 text-xs leading-5 text-muted">
            {plan.evidence.map((e, i) => (
              <li key={`${e.kind}-${i}`} className="rounded border border-border/70 bg-surface-2 px-2 py-1.5">
                <span className="font-medium text-fg">{e.kind}</span>
                {e.source ? <span className="text-subtle"> · {e.source}</span> : null}
                {e.detail ? <span className="block">{e.detail}</span> : null}
                {e.url ? (
                  <a href={e.url} target="_blank" rel="noreferrer" className="break-all text-accent underline underline-offset-2">
                    {e.url}
                  </a>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {plan.guidance.length > 0 ? (
        <div className="space-y-3">
          <h4 className="text-xs font-semibold uppercase tracking-wide text-muted">Manual remediation guidance</h4>
          {plan.guidance.map((step, i) => <StepView key={step.title + i} step={step} index={i} />)}
        </div>
      ) : null}

      {plan.preflight.length > 0 ? <CommandList title="Preflight checks (read-only)" commands={plan.preflight} /> : null}
      {plan.dry_run.length > 0 ? (
        <CommandList title="Dry run" commands={plan.dry_run} note="Review the transaction output before applying anything." />
      ) : null}
      {plan.guidance.length > 0 || plan.verify.length > 0 ? (
        <CommandList
          title="Local verification"
          commands={plan.verify}
          note="A local version check is not resolution. A later qualifying assessment must stop reporting the finding."
        />
      ) : null}
      {plan.rollback.length > 0 || plan.recovery_note ? (
        <CommandList title="Recovery and rollback" commands={plan.rollback} note={plan.recovery_note} />
      ) : null}

      {plan.references.length > 0 ? (
        <div>
          <h4 className="text-xs font-semibold uppercase tracking-wide text-muted">References</h4>
          <ul className="mt-1 space-y-1 text-xs">
            {plan.references.map((r) => (
              <li key={r.url}>
                <a href={r.url} target="_blank" rel="noreferrer" className="break-all text-accent underline underline-offset-2">
                  {r.label || r.url}
                </a>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
