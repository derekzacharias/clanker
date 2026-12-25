import { ArrowRight, CalendarClock, ShieldCheck } from "lucide-react";
import { useAsync } from "../lib/useApi";
import { api } from "../lib/api";
import { Link, navigate } from "../lib/router";
import { PageHeader } from "../components/PageHeader";
import { PatchPolicySettings } from "../components/PatchPolicySettings";
import { Banner } from "../components/ui/Feedback";
import { Button } from "../components/ui/Button";
import { Card, CardBody, CardHeader } from "../components/ui/Card";

/** Policies starts with the existing one-off patch defaults until recurring policies arrive. */
export default function Policies() {
  const access = useAsync(() => api.accessMe(), []);
  const canEdit = Boolean(access.data?.permissions?.admin);
  return (
    <div className="space-y-4">
      <PageHeader
        title="Policies"
        description="Saved scheduling defaults and safe guardrails for one-off patch deployments."
        help="Today these saved values pre-fill the review-and-deploy wizard for one-off deployments. Recurring maintenance calendars, automatic dispatch and rollout rings are not implemented yet; this page states that limit instead of showing controls that do nothing."
        actions={
          <div className="flex flex-wrap gap-2">
            <Button variant="secondary" size="sm" onClick={() => navigate("/updates")}>Review updates</Button>
            <Button variant="primary" size="sm" onClick={() => navigate("/endpoints")}>Review endpoints</Button>
          </div>
        }
      />
      <Banner tone="info" title="Current policy scope: defaults for one-off deployments only">
        <p>
          These defaults pre-fill maintenance-window length, concurrency, canary count and reboot behavior in the shared deployment wizard. They do not create recurring schedules, assign rollout rings or dispatch automatically. Every deployment still requires an administrator to review and approve the immutable preview.
        </p>
      </Banner>
      <div className="grid gap-3 lg:grid-cols-3" aria-label="Active policy guardrails">
        <Card>
          <CardHeader title="Explicit approval and bounded windows" description="Every deployment freezes scope, target identities, schedule and expiry before approval." />
          <CardBody className="text-xs leading-5 text-muted">
            <ShieldCheck className="mb-2 h-4 w-4 text-low" aria-hidden="true" />
            No automatic dispatch. A maintenance window ends before or at the preview expiry; missed windows fail closed.
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Opt-in capability and allowlisted adapters" description="Only active, online, opted-in endpoints with a ready managed service and native adapter qualify." />
          <CardBody className="text-xs leading-5 text-muted">
            Supported targets stay limited to APT, DNF and Windows Update cumulative updates. Unsupported platforms appear as preview exclusions.
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Recurring policies arrive later" description="Prompt 27 adds reusable policies and maintenance calendars after platform validation." />
          <CardBody className="text-xs leading-5 text-muted">
            <CalendarClock className="mb-2 h-4 w-4 text-muted" aria-hidden="true" />
            Until then, use one-off review-and-deploy from Updates or Endpoints. Routine patching needs no AI, ticket provider or repository change.
          </CardBody>
        </Card>
      </div>
      <PatchPolicySettings canEdit={canEdit} />
      <Card>
        <CardBody className="flex flex-wrap items-center gap-2 text-sm">
          <span className="min-w-0 flex-1 text-muted">
            Ready to apply these defaults? Start with a read-only preview from Updates or Endpoints; only an administrator can approve the frozen manifest.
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
