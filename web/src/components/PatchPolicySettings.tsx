import { Check, Loader2, Save } from "lucide-react";
import { useEffect, useState } from "react";
import { api, friendlyError, type PatchPolicy } from "../lib/api";
import { useAsync } from "../lib/useApi";
import { Banner, ErrorState, LoadingBlock } from "./ui/Feedback";
import { Card, CardBody, CardHeader } from "./ui/Card";
import { Button } from "./ui/Button";
import { Field, Input, Select } from "./ui/Field";
import { useToast } from "./ui/Toast";

const FALLBACK_POLICY: PatchPolicy = {
  window_start_utc: "",
  window_minutes: 60,
  max_concurrency: 1,
  canary_count: 1,
  reboot_policy: "manual",
};

/** Saved scheduling defaults for automated patch campaigns. */
export function PatchPolicySettings({ canEdit = true }: { canEdit?: boolean }) {
  const policy = useAsync(() => api.patchPolicy(), []);
  const { push } = useToast();
  const [draft, setDraft] = useState<PatchPolicy>(FALLBACK_POLICY);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    if (policy.data?.policy) setDraft(policy.data.policy);
  }, [policy.data]);

  function update<K extends keyof PatchPolicy>(key: K, value: PatchPolicy[K]) {
    setDraft((prev) => ({ ...prev, [key]: value }));
    setSaved(false);
  }

  async function save() {
    if (draft.window_minutes < 5 || draft.window_minutes > 1440) {
      push("Maintenance window length must be between 5 and 1440 minutes.", "error");
      return;
    }
    if (draft.max_concurrency < 1 || draft.max_concurrency > 100) {
      push("Max concurrency must be between 1 and 100.", "error");
      return;
    }
    if (draft.canary_count < 0 || draft.canary_count > 100) {
      push("Canary batch size must be between 0 and 100.", "error");
      return;
    }
    setBusy(true);
    try {
      const res = await api.savePatchPolicy({
        ...draft,
        window_start_utc: draft.window_start_utc.trim(),
      });
      setDraft(res.policy);
      setSaved(true);
      push("Patch automation defaults saved");
    } catch (err) {
      push(friendlyError(err, "Could not save patch automation defaults"), "error");
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader
        title="One-off patch deployment defaults"
        description="Saved scheduling defaults used when an administrator creates a one-off managed patch deployment. The saved policy only pre-fills the review-and-deploy wizard; every deployment still requires an explicit administrator approval and maintenance window. Recurring schedules are not active yet."
      />
      <CardBody className="space-y-4">
        {policy.loading && !policy.data ? <LoadingBlock label="Loading patch automation policy" /> : null}
        {policy.error ? <ErrorState message={policy.error.message} onRetry={policy.reload} /> : null}
        {!canEdit ? (
          <Banner tone="info" title="Administrator role required to change defaults">
            You can read the saved defaults. Changing them requires an administrator account; the server enforces the same rule.
          </Banner>
        ) : null}
        {policy.data ? (
          <>
            <Banner tone="info" title="Safety defaults remain enforced">
              Endpoints must explicitly opt in, updates come only from validated package or Windows KB identities, deployments run in canary batches with bounded concurrency, and a failed health check or verification stops later batches.
            </Banner>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field
                label="Preferred maintenance window start (UTC)"
                htmlFor="policy-window-start"
                hint="Optional HH:MM in 24-hour UTC. Leave empty to default to five minutes from now when scheduling."
              >
                <Input
                  id="policy-window-start"
                  type="time"
                  value={draft.window_start_utc}
                  disabled={!canEdit}
                  onChange={(e) => update("window_start_utc", e.target.value)}
                />
              </Field>
              <Field label="Maintenance window length (minutes)" htmlFor="policy-window-minutes" hint="How long the approved window lasts, from 5 to 1440 minutes.">
                <Input
                  id="policy-window-minutes"
                  type="number"
                  min={5}
                  max={1440}
                  value={draft.window_minutes}
                  disabled={!canEdit}
                  onChange={(e) => update("window_minutes", Number(e.target.value) || 0)}
                />
              </Field>
              <Field label="Max concurrent deployments" htmlFor="policy-concurrency" hint="Maximum operations running at once inside a campaign, from 1 to 100.">
                <Input
                  id="policy-concurrency"
                  type="number"
                  min={1}
                  max={100}
                  value={draft.max_concurrency}
                  disabled={!canEdit}
                  onChange={(e) => update("max_concurrency", Number(e.target.value) || 0)}
                />
              </Field>
              <Field label="Canary batch size" htmlFor="policy-canary" hint="How many endpoints deploy first before the rest of the campaign may begin. Set to 0 to skip a separate canary batch.">
                <Input
                  id="policy-canary"
                  type="number"
                  min={0}
                  max={100}
                  value={draft.canary_count}
                  disabled={!canEdit}
                  onChange={(e) => update("canary_count", Math.max(0, Number(e.target.value) || 0))}
                />
              </Field>
            </div>
            <Field
              label="Default reboot policy"
              htmlFor="policy-reboot"
              hint="Manual and defer never restart automatically. Automatic allows a controlled restart only after a successful install reports that a restart is required."
            >
              <Select
                id="policy-reboot"
                value={draft.reboot_policy}
                disabled={!canEdit}
                onChange={(e) => update("reboot_policy", e.target.value)}
              >
                <option value="manual">Manual — administrator restarts when ready</option>
                <option value="defer">Defer — never restart automatically</option>
                <option value="automatic">Automatic — allow a controlled restart when required</option>
              </Select>
            </Field>
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="primary" onClick={save} disabled={busy || !canEdit}>
                {busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" /> : <Save className="h-4 w-4" aria-hidden="true" />}
                Save defaults
              </Button>
              {saved ? (
                <span className="inline-flex items-center gap-1 text-xs text-low" role="status">
                  <Check className="h-3.5 w-3.5" aria-hidden="true" /> Saved
                </span>
              ) : null}
            </div>
          </>
        ) : null}
      </CardBody>
    </Card>
  );
}
