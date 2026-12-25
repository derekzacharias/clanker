import { Link, navigate } from "../lib/router";
import { useUrlState } from "../lib/useUrlState";
import { DeploymentWizard } from "../components/DeploymentWizard";
import { PageHeader } from "../components/PageHeader";
import { Card } from "../components/ui/Card";
import { EmptyState } from "../components/ui/Feedback";

/** Shared read-only preview route used for approval-request links. */
export default function DeploymentReview() {
  const [params] = useUrlState();
  const previewId = params.get("preview")?.trim() ?? "";
  if (!previewId) {
    return (
      <div className="space-y-4">
        <PageHeader
          title="Deployment review"
          description="Open a read-only deployment preview shared by another operator, or start a new review from Updates or Endpoints."
          help="A shared preview is an immutable server manifest. Only an administrator can confirm it; preview links never create operations or tasks on their own."
        />
        <Card>
          <EmptyState
            title="No preview selected"
            description="Start from Updates to choose updates, or from Endpoints to choose target endpoints. The shared wizard creates a read-only preview before any approval."
            action={
              <div className="flex flex-wrap justify-center gap-2">
                <Link to="/updates" className="inline-flex min-h-10 items-center rounded-control border border-border-strong bg-surface px-4 py-2 text-sm font-semibold text-fg hover:bg-surface-2">
                  Open Updates
                </Link>
                <Link to="/endpoints" className="inline-flex min-h-10 items-center rounded-control border border-border-strong bg-surface px-4 py-2 text-sm font-semibold text-fg hover:bg-surface-2">
                  Open Endpoints
                </Link>
              </div>
            }
          />
        </Card>
      </div>
    );
  }
  return (
    <div className="space-y-4">
      <PageHeader
        title="Deployment review"
        description="Review the immutable preview and approve it as an authorized administrator, or request approval."
        help="The preview is read-only. Approval revalidates the manifest against current update evidence, endpoint readiness, dispositions, role and policy; any difference requires a fresh preview."
      />
      <DeploymentWizard
        open
        onOpenChange={(next) => {
          if (!next) navigate("/updates");
        }}
        selection={{ source: "shared", previewId }}
      />
    </div>
  );
}
