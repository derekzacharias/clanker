import { ArrowRight, CalendarClock, ShieldCheck } from "lucide-react";
import { useAsync } from "../lib/useApi";
import { api } from "../lib/api";
import { Link, navigate } from "../lib/router";
import { PageHeader } from "../components/PageHeader";
import { PatchPolicySettings } from "../components/PatchPolicySettings";
import { PolicyManager } from "../components/PolicyManager";
import { Banner } from "../components/ui/Feedback";
import { Button } from "../components/ui/Button";
import { Card, CardBody, CardHeader } from "../components/ui/Card";

/** Policies hosts reusable versioned patch policies and the preserved one-off defaults. */
export default function Policies() {
  const access = useAsync(() => api.accessMe(), []);
  const canEdit = Boolean(access.data?.permissions?.admin);
  return (
    <div className="space-y-4">
      <PageHeader
        title="Policies"
        description="Reusable versioned patch policies, local maintenance calendars and one-off deployment defaults."
        help="Named policies are drafts until an administrator approves the exact revision. Manual-approval policies create a reviewable read-only deployment manifest; automatic approval queues only matching candidates inside server-verified lab platform scope and stays gated until real OS proof is recorded. Every deployment still respects endpoint opt-in, capability, maintenance windows, blackouts, exclusions and independent verification."
        actions={
          <div className="flex flex-wrap gap-2">
            <Button variant="secondary" size="sm" onClick={() => navigate("/updates")}>Review updates</Button>
            <Button variant="primary" size="sm" onClick={() => navigate("/endpoints")}>Review endpoints</Button>
          </div>
        }
      />
      <div className="grid gap-3 lg:grid-cols-3" aria-label="Policy safety guardrails">
        <Card>
          <CardHeader title="Explicit revision approval" description="Editing any enabled policy returns it to draft and stops future dispatch until the new revision is approved." />
          <CardBody className="text-xs leading-5 text-muted">
            <ShieldCheck className="mb-2 h-4 w-4 text-low" aria-hidden="true" />
            Held and declined updates are never automatically approved. Expired or paused policies cannot queue work.
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Allowlisted targets and bounded retries" description="Only APT, DNF and Windows Update cumulative targets are supported; offline retries are bounded by explicit policy minutes and attempts." />
          <CardBody className="text-xs leading-5 text-muted">
            No arbitrary commands, repository trust changes or automatic privilege escalation. Post-install verification remains independent.
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Automatic approval stays gated" description="Unattended activation requires completed server-verified lab validation for every selected target." />
          <CardBody className="text-xs leading-5 text-muted">
            <CalendarClock className="mb-2 h-4 w-4 text-muted" aria-hidden="true" />
            Drafts, calendar previews and manual-review occurrences remain available while real OS proof is unresolved.
          </CardBody>
        </Card>
      </div>
      <PolicyManager canEdit={canEdit} />
      <div>
        <Banner tone="info" title="One-off deployment defaults remain compatible">
          <p>
            These saved defaults pre-fill maintenance-window length, concurrency, canary count and reboot behavior for one-off deployments from the shared wizard. They are a default template only: saving them never enables recurring execution on upgrade.
          </p>
        </Banner>
      </div>
      <PatchPolicySettings canEdit={canEdit} />
      <Card>
        <CardBody className="flex flex-wrap items-center gap-2 text-sm">
          <span className="min-w-0 flex-1 text-muted">
            Ready to apply updates? Start with a read-only preview from Updates or Endpoints; only an administrator can approve the frozen manifest.
          </span>
          <Link to="/updates" className="inline-flex min-h-9 items-center gap-1.5 rounded-control border border-border-strong bg-surface px-3 py-1.5 text-xs font-semibold hover:bg-surface-2">
            Open Updates <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
          <Link to="/deployments" className="inline-flex min-h-9 items-center gap-1.5 rounded-control border border-border-strong bg-surface px-3 py-1.5 text-xs font-semibold hover:bg-surface-2">
            Open Deployments <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        </CardBody>
      </Card>
    </div>
  );
}
