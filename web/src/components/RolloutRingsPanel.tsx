import { Pause, Play } from "lucide-react";
import { useState } from "react";
import { api, friendlyError, type PatchRolloutView } from "../lib/api";
import { useAsync } from "../lib/useApi";
import { Link } from "../lib/router";
import { pluralize, relativeTime } from "../lib/format";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";
import { Card } from "./ui/Card";
import { Banner, ErrorState } from "./ui/Feedback";
import { Table, TableWrap, Td, Th, Tr } from "./ui/Table";

function rolloutStateLabel(state: string): string {
  switch (state) {
    case "ring_running": return "Ring running";
    case "ring_held": return "Ring held";
    case "ring_completed": return "Completed";
    default: return state.replaceAll("_", " ");
  }
}

function stageCountsText(counts: { verified: number; failed: number; pending_reboot: number; noop: number; inconclusive: number; offline: number; unknown: number; denominator: number }): string {
  const parts = [`${counts.verified}/${counts.denominator} verified`];
  if (counts.failed) parts.push(`${counts.failed} failed`);
  if (counts.pending_reboot) parts.push(`${counts.pending_reboot} pending reboot`);
  if (counts.noop) parts.push(`${counts.noop} no-op`);
  if (counts.inconclusive) parts.push(`${counts.inconclusive} inconclusive`);
  if (counts.offline) parts.push(`${counts.offline} offline`);
  if (counts.unknown) parts.push(`${counts.unknown} unknown/pending`);
  return parts.join(" · ");
}

export function RolloutRingsPanel({ canEdit }: { canEdit: boolean }) {
  const rollouts = useAsync(() => api.patchRollouts(), []);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [runs, setRuns] = useState<PatchRolloutView[] | null>(null);
  const items = runs ?? rollouts.data?.items ?? [];

  async function refresh() {
    const res = await api.patchRollouts();
    setRuns(res.items);
  }

  async function action(run: PatchRolloutView, key: string, fn: () => Promise<PatchRolloutView>, message: string) {
    void run;
    if (busy) return;
    setBusy(key);
    setError("");
    setNotice("");
    try {
      await fn();
      setNotice(message);
      await refresh();
    } catch (err) {
      setError(friendlyError(err, "Rollout ring action failed"));
    } finally {
      setBusy("");
    }
  }

  if (rollouts.loading && !rollouts.data) return null;
  if (rollouts.error) return <ErrorState title="Could not load rollout rings" message={rollouts.error.message} onRetry={rollouts.reload} />;
  if (items.length === 0) return null;

  return (
    <Card>
      <div className="space-y-3 p-4">
        <div>
          <h2 className="text-lg font-semibold">Rollout rings</h2>
          <p className="text-sm text-muted">Staged policy runs freeze ring assignments and promote per update revision only after independent verification, wait periods and conservative criteria. Pausing stops future stages; in-flight native installers continue safely.</p>
        </div>
        {error ? <Banner tone="danger" title="Rollout ring action failed">{error}</Banner> : null}
        {notice ? <Banner tone="info" title="Rollout ring updated">{notice}</Banner> : null}
        {items.map((run) => (
          <section key={run.id} aria-label={`Rollout ring run ${run.policy_name}`} className="space-y-2 rounded-md border border-border bg-surface-2 p-3">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-sm font-semibold">{run.policy_name}</h3>
                  <Badge className={run.state === "ring_completed" ? "border-low/35 bg-low-soft text-low" : run.paused ? "border-medium/40 bg-medium-soft text-medium" : "border-accent/30 bg-accent-soft text-accent"}>{rolloutStateLabel(run.state)}</Badge>
                  {run.paused ? <Badge className="border-medium/40 bg-medium-soft text-medium">Paused: {run.pause_reason || "operator"}</Badge> : null}
                </div>
                <p className="mt-1 text-xs text-muted">
                  Occurrence {relativeTime(run.occurrence_at)} · {pluralize(run.selected_endpoints, "frozen endpoint")} · {pluralize(run.selected_updates, "update")} · manifest <span className="mono">{run.manifest_id}</span>
                </p>
                <p className="mono break-all text-[0.6875rem] text-muted">{run.manifest_digest}</p>
                <p className="mt-1 text-xs text-muted">Next action: {run.next_action}</p>
              </div>
              {canEdit ? (
                <div className="flex flex-wrap gap-2">
                  {!run.paused ? (
                    <Button variant="secondary" size="sm" disabled={busy === run.id} onClick={() => void action(run, run.id, () => api.pausePatchRollout(run.id, "paused from Deployments workspace"), "Future ring stages paused; in-flight installations continue.")}>
                      <Pause className="h-3.5 w-3.5" aria-hidden="true" /> Pause run
                    </Button>
                  ) : (
                    <Button variant="primary" size="sm" disabled={busy === run.id} onClick={() => void action(run, run.id, () => api.resumePatchRollout(run.id, "fresh administrator review from Deployments workspace"), "Rollout ring run resumed after fresh administrator review.")}>
                      <Play className="h-3.5 w-3.5" aria-hidden="true" /> Resume run
                    </Button>
                  )}
                </div>
              ) : null}
            </div>
            <TableWrap>
              <Table caption={`Rollout ring stages for ${run.policy_name}`}>
                <thead>
                  <tr>
                    <Th>Stage</Th><Th>Endpoints</Th><Th>Updates</Th><Th>Status</Th><Th>Promotion criteria</Th><Th>Wait / next action</Th><Th>Verification rates &amp; exceptions</Th>
                  </tr>
                </thead>
                <tbody>
                  {run.stages.map((stage) => (
                    <Tr key={stage.stage}>
                      <Td><p className="font-medium">{stage.name}</p><p className="text-xs text-muted">Groups: {stage.group_ids.join(", ")}</p></Td>
                      <Td className="num">{stage.assigned_endpoints}</Td>
                      <Td className="num">{stage.update_count}</Td>
                      <Td>
                        <Badge className="border-border-strong bg-surface text-muted">{stage.status.replaceAll("_", " ")}</Badge>
                        {stage.hold_reasons?.length ? <p className="mt-1 text-xs text-high">{stage.hold_reasons.join(", ")}</p> : null}
                      </Td>
                      <Td className="text-xs">
                        <p>min verified {stage.criteria.min_verified} · min rate {(stage.criteria.min_success_rate * 100).toFixed(0)}%</p>
                        <p className="text-muted">no failures {stage.criteria.require_no_failures === false ? "optional" : "required"} · no unknown {stage.criteria.require_no_unknown === false ? "optional" : "required"} · wait {stage.criteria.wait_after_minutes}m</p>
                      </Td>
                      <Td className="text-xs">
                        {stage.wait_until ? <p>until {stage.wait_until}</p> : null}
                        <p className="text-muted">{stage.next_action || "Awaiting prior stage"}</p>
                      </Td>
                      <Td className="text-xs">
                        <p>{stageCountsText(stage.counts)}</p>
                        <p className="text-muted">success rate {stage.success_rate === undefined || stage.success_rate === null ? "unknown" : `${(stage.success_rate * 100).toFixed(1)}%`}</p>
                        {stage.campaign_ids?.length ? (
                          <p className="mt-1 flex flex-wrap gap-1">
                            {stage.campaign_ids.map((id) => <Link key={id} to={`/deployments?campaign=${encodeURIComponent(id)}`} className="text-accent underline underline-offset-2">{id}</Link>)}
                          </p>
                        ) : null}
                      </Td>
                    </Tr>
                  ))}
                </tbody>
              </Table>
            </TableWrap>
            <details className="text-xs">
              <summary className="cursor-pointer text-muted">Per-update ring progress and holds ({run.updates.length})</summary>
              <div className="mt-2 space-y-2">
                {run.updates.map((upd) => (
                  <div key={upd.key} className="rounded border border-border bg-surface p-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span>
                        <strong>{upd.update_id}</strong> revision {upd.revision} · stage {upd.current_stage + 1} · {upd.completed ? "completed all rings" : upd.paused ? `paused: ${upd.pause_reason || "operator"}` : `active: ${upd.states[upd.current_stage]?.status ?? "pending"}`}
                      </span>
                      {canEdit && !upd.completed ? (
                        upd.paused ? (
                          <Button variant="ghost" size="sm" disabled={busy === `${run.id}-${upd.key}`} onClick={() => void action(run, `${run.id}-${upd.key}`, () => api.resumePatchRolloutUpdate(run.id, upd.catalog_id, { revision: upd.revision, reason: "fresh administrator review from Deployments workspace" }), `Resumed ${upd.update_id} revision ${upd.revision} after fresh review.`)}>Resume update</Button>
                        ) : (
                          <Button variant="ghost" size="sm" disabled={busy === `${run.id}-${upd.key}`} onClick={() => void action(run, `${run.id}-${upd.key}`, () => api.pausePatchRolloutUpdate(run.id, upd.catalog_id, { revision: upd.revision, reason: "paused update from Deployments workspace" }), `Paused ${upd.update_id} in this and future stages; in-flight installers continue.`)}>Pause update</Button>
                        )
                      ) : null}
                    </div>
                    <div className="mt-1 grid gap-1 sm:grid-cols-3">
                      {upd.states.map((st) => (
                        <p key={st.stage} className="text-muted">
                          Stage {st.stage + 1}: {st.status} · {st.counts.verified}/{st.counts.denominator} verified{st.hold_reasons?.length ? ` · ${st.hold_reasons.join(", ")}` : ""}{st.campaign_id ? ` · ${st.campaign_id}` : ""}
                        </p>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </details>
          </section>
        ))}
      </div>
    </Card>
  );
}
