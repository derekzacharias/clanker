import { Archive, CalendarClock, CheckCircle2, PauseCircle, Pencil, PlayCircle, Plus, Save, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import {
  api,
  ApiError,
  friendlyError,
  type PatchPolicyBlackout,
  type PatchPolicyConfig,
  type PatchPolicyDefinition,
  type PatchPolicyDetail,
  type PatchPolicyOccurrence,
  type PatchPolicyPreviewResponse,
  type PatchPolicyTemplate,
} from "../lib/api";
import { useAsync, useDebouncedValue } from "../lib/useApi";
import { useUrlState } from "../lib/useUrlState";
import { Link } from "../lib/router";
import { formatDate, pluralize, relativeTime } from "../lib/format";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";
import { Card } from "./ui/Card";
import { Collapsible } from "./ui/Collapsible";
import { Modal } from "./ui/Dialog";
import { Banner, EmptyState, ErrorState, LoadingBlock } from "./ui/Feedback";
import { Field, Input, Select } from "./ui/Field";
import { Table, TableWrap, Td, Th, Tr } from "./ui/Table";
import { useToast } from "./ui/Toast";

const WEEKDAYS = [
  { v: 0, label: "Sun" }, { v: 1, label: "Mon" }, { v: 2, label: "Tue" }, { v: 3, label: "Wed" },
  { v: 4, label: "Thu" }, { v: 5, label: "Fri" }, { v: 6, label: "Sat" },
];
const TARGETS = [
  { v: "debian:apt", label: "Debian/Ubuntu · APT" },
  { v: "rhel:dnf", label: "Rocky/RHEL · DNF" },
  { v: "windows:windows_update", label: "Windows · Windows Update" },
];

function policyStateTone(state: string): string {
  switch (state) {
    case "enabled": return "border-low/35 bg-low-soft text-low";
    case "paused": return "border-medium/40 bg-medium-soft text-medium";
    case "archived": return "border-border-strong bg-surface-2 text-muted";
    default: return "border-accent/30 bg-accent-soft text-accent";
  }
}

function policyStateLabel(state: string): string {
  switch (state) {
    case "enabled": return "Enabled";
    case "paused": return "Paused";
    case "archived": return "Archived";
    case "draft": return "Draft";
    default: return state || "Unknown";
  }
}

function occurrenceStateLabel(state: string): string {
  switch (state) {
    case "review": return "Review draft";
    case "queued": return "Queued deployment";
    case "blocked": return "Blocked";
    case "held": return "Held";
    case "skipped": return "Skipped";
    case "missed": return "Missed";
    case "waiting_retry": return "Waiting for offline endpoint";
    case "retry_scheduled": return "Retry scheduled";
    case "evaluating": return "Evaluating";
    default: return state.replaceAll("_", " ");
  }
}

function checklist<T extends string>(label: string, options: { v: T; label: string }[], selected: T[], onChange: (next: T[]) => void) {
  return (
    <fieldset>
      <legend className="mb-1 text-xs font-medium text-muted">{label}</legend>
      <div className="flex flex-wrap gap-1.5">
        {options.map((opt) => {
          const active = selected.includes(opt.v);
          return (
            <label key={opt.v} className={`inline-flex cursor-pointer items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs ${active ? "border-accent bg-accent-soft text-accent" : "border-border bg-surface text-muted"}`}>
              <input type="checkbox" checked={active} onChange={() => onChange(active ? selected.filter((v) => v !== opt.v) : [...selected, opt.v])} className="h-3.5 w-3.5 accent-accent" />
              {opt.label}
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}

function splitCsv(value: string): string[] {
  return value.split(",").map((v) => v.trim()).filter(Boolean);
}

function localInputFromIso(iso?: string): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function isoFromLocalInput(value: string): string | undefined {
  if (!value.trim()) return undefined;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return undefined;
  return d.toISOString();
}

function PolicyEditor({
  open,
  editing,
  template,
  groups,
  verifiedPlatforms,
  onClose,
  onSaved,
}: {
  open: boolean;
  editing: PatchPolicyDetail | null;
  template: PatchPolicyTemplate | null;
  groups: { id: string; name: string; archived?: boolean; builtin?: boolean }[];
  verifiedPlatforms: string[];
  onClose: () => void;
  onSaved: (saved: PatchPolicyDetail) => void;
}) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [config, setConfig] = useState<PatchPolicyConfig | null>(null);
  const [groupsText, setGroupsText] = useState("");
  const [excludeGroupsText, setExcludeGroupsText] = useState("");
  const [tags, setTags] = useState<Record<string, string>>({});
  const [blackoutDraft, setBlackoutDraft] = useState<PatchPolicyBlackout | null>(null);
  const [expiresLocal, setExpiresLocal] = useState("");
  const [saveError, setSaveError] = useState("");
  const [saving, setSaving] = useState(false);

  const baseConfig = editing?.config ?? template?.config ?? null;
  useEffect(() => {
    if (!open || !baseConfig) return;
    setName(editing?.name ?? template?.name ?? "");
    setDescription(editing?.description ?? template?.description ?? "");
    setConfig(JSON.parse(JSON.stringify(baseConfig)) as PatchPolicyConfig);
    setGroupsText((baseConfig.group_ids ?? []).join(", "));
    setExcludeGroupsText((baseConfig.exclude_group_ids ?? []).join(", "));
    setTags({
      vendors: (baseConfig.update.vendors ?? []).join(", "),
      classifications: (baseConfig.update.classifications ?? []).join(", "),
      providers: (baseConfig.update.providers ?? []).join(", "),
      platforms: (baseConfig.update.platforms ?? []).join(", "),
      exclude_update_ids: (baseConfig.update.exclude_update_ids ?? []).join(", "),
      exclude_packages: (baseConfig.update.exclude_packages ?? []).join(", "),
      blackout: "",
    });
    setExpiresLocal(localInputFromIso(baseConfig.expires_at));
    setBlackoutDraft(null);
    setSaveError("");
  }, [open, editing, template, baseConfig]);

  const effectiveConfig = useMemo<PatchPolicyConfig | null>(() => {
    if (!config) return null;
    const out: PatchPolicyConfig = {
      ...config,
      group_ids: splitCsv(groupsText),
      exclude_group_ids: splitCsv(excludeGroupsText),
      update: {
        ...config.update,
        vendors: splitCsv(tags.vendors ?? ""),
        classifications: splitCsv(tags.classifications ?? ""),
        providers: splitCsv(tags.providers ?? ""),
        platforms: splitCsv(tags.platforms ?? ""),
        exclude_update_ids: splitCsv(tags.exclude_update_ids ?? ""),
        exclude_packages: splitCsv(tags.exclude_packages ?? ""),
      },
      expires_at: isoFromLocalInput(expiresLocal),
    };
    return out;
  }, [config, groupsText, excludeGroupsText, tags, expiresLocal]);

  const previewKey = useDebouncedValue(JSON.stringify(effectiveConfig ?? {}), 350);
  const preview = useAsync<({ error: string } | PatchPolicyPreviewResponse) | null>(
    () => {
      if (!open || !effectiveConfig) return Promise.resolve(null);
      const parsed = JSON.parse(previewKey) as PatchPolicyConfig;
      return api.previewPolicy({ config: parsed, count: 3 }).catch((err): { error: string } | PatchPolicyPreviewResponse => {
        if (err instanceof ApiError && err.status === 400) return { error: err.message };
        throw err;
      });
    },
    [open, previewKey],
  );
  const previewData: PatchPolicyPreviewResponse | null = preview.data && !("error" in preview.data) ? preview.data : null;
  const previewError = preview.data && "error" in preview.data ? preview.data.error : preview.error?.message ?? "";

  if (!open || !effectiveConfig) return null;

  function updateConfig(patch: Partial<PatchPolicyConfig>) {
    setConfig((current) => (current ? { ...current, ...patch } : current));
  }
  function updateRule(patch: Partial<PatchPolicyConfig["update"]>) {
    setConfig((current) => (current ? { ...current, update: { ...current.update, ...patch } } : current));
  }
  function updateRecurrence(patch: Partial<PatchPolicyConfig["recurrence"]>) {
    setConfig((current) => (current ? { ...current, recurrence: { ...current.recurrence, ...patch } } : current));
  }

  function addBlackout() {
    if (!blackoutDraft || !effectiveConfig) return;
    updateConfig({ blackouts: [...(effectiveConfig.blackouts ?? []), blackoutDraft] });
    setBlackoutDraft(null);
  }

  async function save() {
    if (saving) return;
    setSaving(true);
    setSaveError("");
    try {
      const body = {
        name: name.trim(), description: description.trim(),
        ...(template?.key ? { template_key: template.key } : editing?.template_key ? { template_key: editing.template_key } : {}),
        config: effectiveConfig as PatchPolicyConfig,
        ...(editing ? { expected_revision: editing.revision } : {}),
      };
      const saved = editing ? await api.updatePolicy(editing.id, body) : await api.createPolicy(body);
      onSaved(saved);
    } catch (err) {
      setSaveError(err instanceof ApiError ? err.message : friendlyError(err, "Could not save policy draft"));
    } finally {
      setSaving(false);
    }
  }

  const missingAuto = effectiveConfig.approval_mode === "auto"
    ? effectiveConfig.supported_targets.filter((t) => !verifiedPlatforms.includes(t))
    : [];

  return (
    <Modal
      open={open}
      onOpenChange={(next) => { if (!next) onClose(); }}
      title={editing ? `Edit policy · ${editing.name}` : template ? `New draft from template · ${template.name}` : "New patch policy"}
      description="Policies are versioned drafts until an administrator approves the exact revision. Editing an enabled policy returns it to draft so changed rules require fresh review."
      size="xl"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant="primary" onClick={() => void save()} disabled={saving}>
            <Save className="h-4 w-4" aria-hidden="true" /> {saving ? "Saving…" : editing ? "Save draft revision" : "Create draft"}
          </Button>
        </>
      }
    >
      <div className="max-h-[72vh] space-y-4 overflow-y-auto pr-1" tabIndex={0}>
        {saveError ? <Banner tone="danger" title="Policy was not saved">{saveError}</Banner> : null}
        {editing?.state === "enabled" ? (
          <Banner tone="warn" title="Editing the enabled policy returns it to draft">
            Future occurrences stop dispatching until the edited revision is approved again. Already queued or running deployments are not interrupted.
          </Banner>
        ) : null}
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Policy name" htmlFor="policy-name">
            <Input id="policy-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Critical security — production" />
          </Field>
          <Field label="Description" htmlFor="policy-description">
            <Input id="policy-description" value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Owner, intent and approval notes" />
          </Field>
        </div>

        <section className="space-y-3 rounded-md border border-border bg-surface-2 p-3">
          <h4 className="text-sm font-semibold">Target scope and update rules</h4>
          <Field label="Included endpoint groups" htmlFor="policy-groups" hint="Group IDs separated by commas. Use builtin all explicitly for the whole fleet. Groups are re-evaluated at each occurrence.">
            <Input id="policy-groups" value={groupsText} onChange={(e) => setGroupsText(e.target.value)} placeholder="all or GRP-…" />
          </Field>
          {groups.length > 0 ? (
            <div className="flex flex-wrap gap-1.5">
              {groups.filter((g) => !g.archived).map((g) => (
                <button key={g.id} type="button" onClick={() => setGroupsText(splitCsv(groupsText).includes(g.id) ? splitCsv(groupsText).filter((x) => x !== g.id).join(", ") : [...splitCsv(groupsText), g.id].join(", "))}
                  className={`rounded-full border px-2 py-0.5 text-[0.6875rem] ${splitCsv(groupsText).includes(g.id) ? "border-accent bg-accent-soft text-accent" : "border-border bg-surface text-muted"}`}>
                  {g.name}
                </button>
              ))}
            </div>
          ) : null}
          <Field label="Excluded endpoint groups (optional)" htmlFor="policy-exclude-groups" hint="Members of these groups are removed after inclusion.">
            <Input id="policy-exclude-groups" value={excludeGroupsText} onChange={(e) => setExcludeGroupsText(e.target.value)} placeholder="GRP-…" />
          </Field>
          <div className="grid gap-3 sm:grid-cols-2">
            {checklist("Update categories", [{ v: "os", label: "OS updates" }, { v: "app", label: "Application updates" }], config!.update.categories ?? [], (next) => updateRule({ categories: next }))}
            {checklist("Severities", ["critical", "high", "medium", "low", "unknown"].map((v) => ({ v, label: v })), config!.update.severities ?? [], (next) => updateRule({ severities: next }))}
          </div>
          <div className="flex flex-wrap gap-4">
            <label className="inline-flex items-center gap-2 text-xs"><input type="checkbox" checked={Boolean(config!.update.require_security_or_cve)} onChange={(e) => updateRule({ require_security_or_cve: e.target.checked })} className="h-4 w-4 accent-accent" /> Require Security Updates classification or CVE</label>
            <label className="inline-flex items-center gap-2 text-xs"><input type="checkbox" checked={Boolean(config!.update.require_known_cve)} onChange={(e) => updateRule({ require_known_cve: e.target.checked })} className="h-4 w-4 accent-accent" /> Require known CVE</label>
            <label className="inline-flex items-center gap-2 text-xs"><input type="checkbox" checked={Boolean(config!.update.kev_only)} onChange={(e) => updateRule({ kev_only: e.target.checked })} className="h-4 w-4 accent-accent" /> KEV only</label>
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Release delay (hours)" htmlFor="policy-delay" hint="Updates are not selected until this many hours after release/first seen. Unknown dates fail closed.">
              <Input id="policy-delay" type="number" min={0} max={8760} value={config!.release_delay_hours} onChange={(e) => updateConfig({ release_delay_hours: Number(e.target.value) || 0 })} />
            </Field>
            <Field label="Supported adapter targets" htmlFor="policy-targets">
              <div id="policy-targets" className="space-y-1.5">
                {TARGETS.map((t) => (
                  <label key={t.v} className="flex items-center gap-2 text-sm">
                    <input type="checkbox" checked={config!.supported_targets.includes(t.v)} onChange={(e) => updateConfig({ supported_targets: e.target.checked ? [...config!.supported_targets, t.v].sort() : config!.supported_targets.filter((x) => x !== t.v) })} className="h-4 w-4 accent-accent" />
                    {t.label}
                  </label>
                ))}
              </div>
            </Field>
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="Vendors (any-of)" htmlFor="policy-vendors"><Input id="policy-vendors" value={tags.vendors} onChange={(e) => setTags({ ...tags, vendors: e.target.value })} placeholder="Ubuntu, Microsoft" /></Field>
            <Field label="Classifications (any-of)" htmlFor="policy-classifications"><Input id="policy-classifications" value={tags.classifications} onChange={(e) => setTags({ ...tags, classifications: e.target.value })} placeholder="Security Updates" /></Field>
            <Field label="Providers (any-of)" htmlFor="policy-providers"><Input id="policy-providers" value={tags.providers} onChange={(e) => setTags({ ...tags, providers: e.target.value })} placeholder="apt, dnf" /></Field>
            <Field label="Platforms (any-of)" htmlFor="policy-platforms"><Input id="policy-platforms" value={tags.platforms} onChange={(e) => setTags({ ...tags, platforms: e.target.value })} placeholder="debian, windows" /></Field>
            <Field label="Exclude update IDs" htmlFor="policy-exclude-updates"><Input id="policy-exclude-updates" value={tags.exclude_update_ids} onChange={(e) => setTags({ ...tags, exclude_update_ids: e.target.value })} placeholder="comma-separated" /></Field>
            <Field label="Exclude packages" htmlFor="policy-exclude-packages"><Input id="policy-exclude-packages" value={tags.exclude_packages} onChange={(e) => setTags({ ...tags, exclude_packages: e.target.value })} placeholder="comma-separated" /></Field>
          </div>
        </section>

        <section className="space-y-3 rounded-md border border-border bg-surface-2 p-3">
          <h4 className="text-sm font-semibold">Approval and safety bounds</h4>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Approval mode" htmlFor="policy-approval-mode">
              <Select id="policy-approval-mode" value={config!.approval_mode} onChange={(e) => updateConfig({ approval_mode: e.target.value })}>
                <option value="manual">Manual approval — occurrence creates a reviewable draft manifest only</option>
                <option value="auto">Automatic approval — queues only matching targets in verified lab scope</option>
              </Select>
            </Field>
            <Field label="Reboot policy" htmlFor="policy-reboot-policy">
              <Select id="policy-reboot-policy" value={config!.reboot_policy} onChange={(e) => updateConfig({ reboot_policy: e.target.value })}>
                <option value="manual">Manual — administrator restarts when ready</option>
                <option value="defer">Defer — report restart pending, never restart</option>
                <option value="automatic">Automatic — controlled restart only when required and authorized</option>
              </Select>
            </Field>
          </div>
          {config!.approval_mode === "auto" ? (
            <Banner tone={missingAuto.length ? "warn" : "info"} title={missingAuto.length ? "Automatic approval is gated by server verification" : "Verified server scope covers the selected targets"}>
              {missingAuto.length
                ? `Real OS proof is not recorded for ${missingAuto.join(", ")}. You can save this draft, but approval and dispatch remain blocked. Server-verified targets: ${verifiedPlatforms.length ? verifiedPlatforms.join(", ") : "none"}.`
                : "Every selected target is in the server-side verified lab scope. Automatic dispatch still never overrides held/declined decisions, capability, opt-in, blackouts, windows or expiry."}
            </Banner>
          ) : (
            <p className="text-xs text-muted">Manual policies create a frozen read-only deployment manifest for administrator review; no install task is queued by policy evaluation.</p>
          )}
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="Maintenance window (minutes)" htmlFor="policy-window"><Input id="policy-window" type="number" min={5} max={1440} value={config!.maintenance_window_minutes} onChange={(e) => updateConfig({ maintenance_window_minutes: Number(e.target.value) || 0 })} /></Field>
            <Field label="Missed-window cutoff (minutes)" htmlFor="policy-cutoff" hint="Maximum late start after the occurrence time; 0 means no lateness."><Input id="policy-cutoff" type="number" min={0} max={1440} value={config!.missed_window_cutoff_minutes} onChange={(e) => updateConfig({ missed_window_cutoff_minutes: Number(e.target.value) || 0 })} /></Field>
            <Field label="Offline retry bound (minutes)" htmlFor="policy-retry-minutes" hint="0 disables offline retries. Bounded within the maintenance window."><Input id="policy-retry-minutes" type="number" min={0} max={1440} value={config!.offline_retry_minutes} onChange={(e) => updateConfig({ offline_retry_minutes: Number(e.target.value) || 0 })} /></Field>
            <Field label="Offline retry attempts" htmlFor="policy-retry-attempts"><Input id="policy-retry-attempts" type="number" min={0} max={5} value={config!.offline_retry_attempts} onChange={(e) => updateConfig({ offline_retry_attempts: Number(e.target.value) || 0 })} /></Field>
            <Field label="Max concurrency" htmlFor="policy-concurrency"><Input id="policy-concurrency" type="number" min={1} max={100} value={config!.max_concurrency} onChange={(e) => updateConfig({ max_concurrency: Number(e.target.value) || 0 })} /></Field>
            <Field label="Canary endpoints" htmlFor="policy-canary"><Input id="policy-canary" type="number" min={0} max={100} value={config!.canary_count} onChange={(e) => updateConfig({ canary_count: Math.max(0, Number(e.target.value) || 0) })} /></Field>
          </div>
          <div className="flex flex-wrap gap-4">
            <label className="inline-flex items-center gap-2 text-xs"><input type="checkbox" checked={config!.stop_on_failure} onChange={(e) => updateConfig({ stop_on_failure: e.target.checked })} className="h-4 w-4 accent-accent" /> Stop later batches on failure</label>
            <label className="inline-flex items-center gap-2 text-xs"><input type="checkbox" checked={(config!.allowed_dispositions ?? []).includes("approved")} onChange={(e) => updateConfig({ allowed_dispositions: e.target.checked ? ["pending", "approved"] : ["pending"] })} className="h-4 w-4 accent-accent" /> Allow explicitly approved updates (held/declined never allowed)</label>
          </div>
          <Field label="Policy expiry (optional, local time)" htmlFor="policy-expires" hint="After expiry, approval and dispatch fail closed until a fresh revision is approved.">
            <Input id="policy-expires" type="datetime-local" value={expiresLocal} onChange={(e) => setExpiresLocal(e.target.value)} />
          </Field>
        </section>

        <section className="space-y-3 rounded-md border border-border bg-surface-2 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h4 className="text-sm font-semibold">Staged rollout rings (pilot / early / broad)</h4>
              <p className="text-xs text-muted">Ordered stages freeze group assignment at occurrence time; a duplicate endpoint belongs only to the earliest ring. Ring policies require automatic approval mode within server-verified lab scope and cannot be approved as manual drafts.</p>
            </div>
            {(config!.rings?.length ?? 0) === 0 ? (
              <Button variant="secondary" size="sm" onClick={() => updateConfig({ rings: [
                { name: "Pilot", group_ids: ["pilot"], wait_after_minutes: 0, min_verified: 2, min_success_rate: 1 },
                { name: "Early", group_ids: ["early"], wait_after_minutes: 30, min_verified: 2, min_success_rate: 1 },
                { name: "Broad", group_ids: ["broad"], wait_after_minutes: 60, min_verified: 2, min_success_rate: 1 },
              ] })}><Plus className="h-3.5 w-3.5" aria-hidden="true" /> Add ring stages</Button>
            ) : null}
          </div>
          {(config!.rings?.length ?? 0) > 0 ? (
            <div className="space-y-2">
              {config!.rings!.map((ring, idx) => (
                <div key={`${ring.name}-${idx}`} className="grid gap-2 rounded border border-border bg-surface p-2 sm:grid-cols-5">
                  <Field label={`Ring ${idx + 1} name`} htmlFor={`ring-name-${idx}`}><Input id={`ring-name-${idx}`} value={ring.name} onChange={(e) => updateConfig({ rings: config!.rings!.map((r, i) => i === idx ? { ...r, name: e.target.value } : r) })} /></Field>
                  <Field label="Groups (comma)" htmlFor={`ring-groups-${idx}`}><Input id={`ring-groups-${idx}`} value={ring.group_ids.join(", ")} onChange={(e) => updateConfig({ rings: config!.rings!.map((r, i) => i === idx ? { ...r, group_ids: splitCsv(e.target.value) } : r) })} /></Field>
                  <Field label="Min verified" htmlFor={`ring-min-${idx}`}><Input id={`ring-min-${idx}`} type="number" min={1} value={ring.min_verified} onChange={(e) => updateConfig({ rings: config!.rings!.map((r, i) => i === idx ? { ...r, min_verified: Number(e.target.value) || 1 } : r) })} /></Field>
                  <Field label="Min success rate (0-1)" htmlFor={`ring-rate-${idx}`}><Input id={`ring-rate-${idx}`} type="number" min={0.01} max={1} step={0.01} value={ring.min_success_rate} onChange={(e) => updateConfig({ rings: config!.rings!.map((r, i) => i === idx ? { ...r, min_success_rate: Number(e.target.value) || 1 } : r) })} /></Field>
                  <Field label="Wait after prior (min)" htmlFor={`ring-wait-${idx}`}><Input id={`ring-wait-${idx}`} type="number" min={0} max={1440} value={ring.wait_after_minutes} onChange={(e) => updateConfig({ rings: config!.rings!.map((r, i) => i === idx ? { ...r, wait_after_minutes: Number(e.target.value) || 0 } : r) })} /></Field>
                </div>
              ))}
              <Button variant="ghost" size="sm" onClick={() => updateConfig({ rings: [] })}>Remove ring stages</Button>
            </div>
          ) : null}
        </section>

        <section className="space-y-3 rounded-md border border-border bg-surface-2 p-3">
          <h4 className="text-sm font-semibold">Local maintenance calendar</h4>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="Frequency" htmlFor="policy-frequency">
              <Select id="policy-frequency" value={config!.recurrence.frequency} onChange={(e) => updateRecurrence({ frequency: e.target.value })}>
                <option value="daily">Daily</option>
                <option value="weekly">Weekly</option>
                <option value="monthly">Monthly</option>
              </Select>
            </Field>
            <Field label="Interval" htmlFor="policy-interval" hint="1 to 12. Interval > 1 requires a start date.">
              <Input id="policy-interval" type="number" min={1} max={12} value={config!.recurrence.interval ?? 1} onChange={(e) => updateRecurrence({ interval: Number(e.target.value) || 1 })} />
            </Field>
            <Field label="Local time of day" htmlFor="policy-time" hint="24-hour local time in the IANA timezone.">
              <Input id="policy-time" type="time" value={config!.recurrence.time_of_day} onChange={(e) => updateRecurrence({ time_of_day: e.target.value })} />
            </Field>
            <Field label="IANA timezone" htmlFor="policy-timezone" hint="e.g. America/New_York, Europe/Berlin, UTC.">
              <Input id="policy-timezone" value={config!.recurrence.timezone} onChange={(e) => updateRecurrence({ timezone: e.target.value.trim() })} placeholder="UTC" />
            </Field>
            <Field label="Start date (optional)" htmlFor="policy-start-date" hint="YYYY-MM-DD local anchor; required for interval > 1.">
              <Input id="policy-start-date" value={config!.recurrence.start_date ?? ""} onChange={(e) => updateRecurrence({ start_date: e.target.value.trim() })} placeholder="2026-01-01" />
            </Field>
            <Field label="Site calendar label (optional)" htmlFor="policy-site-calendar" hint="Documented per-site calendar metadata; blackouts below define non-dispatch ranges.">
              <Input id="policy-site-calendar" value={config!.site_calendar ?? ""} onChange={(e) => updateConfig({ site_calendar: e.target.value.trim() })} placeholder="site-default" />
            </Field>
          </div>
          {config!.recurrence.frequency === "weekly" ? (
            checklist("Weekdays", WEEKDAYS.map((w) => ({ v: String(w.v), label: w.label })), (config!.recurrence.weekdays ?? []).map(String), (next) => updateRecurrence({ weekdays: next.map(Number).sort() }))
          ) : null}
          {config!.recurrence.frequency === "monthly" ? (
            <Field label="Day of month (clamps to month end)" htmlFor="policy-dom">
              <Input id="policy-dom" type="number" min={1} max={31} value={config!.recurrence.day_of_month ?? 1} onChange={(e) => updateRecurrence({ day_of_month: Number(e.target.value) || 1 })} />
            </Field>
          ) : null}
          <p className="text-xs text-muted">Fixed DST handling: ambiguous fall-back times use the earlier occurrence; nonexistent spring-forward times advance to the first valid local minute at or after the nominal time. Duration is elapsed UTC minutes.</p>
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <h5 className="text-xs font-semibold uppercase tracking-wide text-muted">Blackout ranges</h5>
              <Button variant="secondary" size="sm" onClick={() => setBlackoutDraft({ name: "Blackout", start_date: "2026-01-01", end_date: "2026-01-01" })}><Plus className="h-3.5 w-3.5" aria-hidden="true" /> Add blackout</Button>
            </div>
            {(config!.blackouts ?? []).length === 0 ? <p className="text-xs text-muted">No blackout ranges. Occurrences overlapping a blackout are recorded skipped and never dispatch.</p> : null}
            {(config!.blackouts ?? []).map((b, i) => (
              <div key={`${b.name}-${i}`} className="flex flex-wrap items-center justify-between gap-2 rounded border border-border bg-surface px-2 py-1 text-xs">
                <span><strong>{b.name}</strong> — {b.start_date ? `${b.start_date} to ${b.end_date} (${b.timezone ?? config!.recurrence.timezone})` : `${(b.weekdays ?? []).map((w) => WEEKDAYS.find((x) => x.v === w)?.label ?? w).join(",") || "daily"} ${b.start_time}–${b.end_time} (${b.timezone ?? config!.recurrence.timezone})`}</span>
                <Button variant="ghost" size="sm" aria-label={`Remove blackout ${b.name}`} onClick={() => updateConfig({ blackouts: (config!.blackouts ?? []).filter((_, idx) => idx !== i) })}><Trash2 className="h-3.5 w-3.5" aria-hidden="true" /></Button>
              </div>
            ))}
            {blackoutDraft ? (
              <div className="grid gap-2 rounded border border-border bg-surface p-2 sm:grid-cols-3">
                <Field label="Blackout name" htmlFor="blackout-name"><Input id="blackout-name" value={blackoutDraft.name} onChange={(e) => setBlackoutDraft({ ...blackoutDraft, name: e.target.value })} /></Field>
                {blackoutDraft.start_date !== undefined ? (
                  <>
                    <Field label="Start date" htmlFor="blackout-start"><Input id="blackout-start" type="date" value={blackoutDraft.start_date || ""} onChange={(e) => setBlackoutDraft({ ...blackoutDraft, start_date: e.target.value })} /></Field>
                    <Field label="End date" htmlFor="blackout-end"><Input id="blackout-end" type="date" value={blackoutDraft.end_date || ""} onChange={(e) => setBlackoutDraft({ ...blackoutDraft, end_date: e.target.value })} /></Field>
                  </>
                ) : (
                  <>
                    <Field label="Start time" htmlFor="blackout-start-time"><Input id="blackout-start-time" type="time" value={blackoutDraft.start_time ?? ""} onChange={(e) => setBlackoutDraft({ ...blackoutDraft, start_time: e.target.value })} /></Field>
                    <Field label="End time" htmlFor="blackout-end-time"><Input id="blackout-end-time" type="time" value={blackoutDraft.end_time ?? ""} onChange={(e) => setBlackoutDraft({ ...blackoutDraft, end_time: e.target.value })} /></Field>
                  </>
                )}
                <Field label="Timezone" htmlFor="blackout-tz"><Input id="blackout-tz" value={blackoutDraft.timezone ?? config!.recurrence.timezone} onChange={(e) => setBlackoutDraft({ ...blackoutDraft, timezone: e.target.value.trim() })} /></Field>
                <div className="flex items-end gap-2 sm:col-span-2">
                  <Button variant="primary" size="sm" onClick={addBlackout}>Add range</Button>
                  <Button variant="ghost" size="sm" onClick={() => setBlackoutDraft(null)}>Cancel</Button>
                  <Button variant="ghost" size="sm" onClick={() => setBlackoutDraft(blackoutDraft.start_date !== undefined ? { name: blackoutDraft.name, weekdays: [1], start_time: "23:00", end_time: "03:00" } : { name: blackoutDraft.name, start_date: "2026-01-01", end_date: "2026-01-01" })}>
                    Switch to {blackoutDraft.start_date !== undefined ? "weekly time window" : "date range"}
                  </Button>
                </div>
              </div>
            ) : null}
          </div>
          <p className="text-xs text-muted">Approved notification channel: audit. Every policy lifecycle and occurrence decision writes an audit event; no external email provider is configured.</p>
        </section>

        <section className="space-y-2 rounded-md border border-border p-3" aria-labelledby="policy-calendar-preview-heading">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h4 id="policy-calendar-preview-heading" className="text-sm font-semibold"><CalendarClock className="mr-1 inline h-4 w-4" aria-hidden="true" /> Next occurrence preview</h4>
            {preview.loading ? <span className="text-xs text-muted">Calculating local/UTC windows…</span> : null}
          </div>
          {previewError ? <Banner tone="warn" title="Calendar preview unavailable">{previewError}</Banner> : null}
          {previewData ? (
            <>
              <p className="text-xs text-muted">{previewData.dst_handling} {previewData.duration_policy}</p>
              <TableWrap>
                <Table caption="Next policy occurrence preview">
                  <thead><tr><Th>Local start</Th><Th>Local end</Th><Th>UTC window</Th><Th>Blackout</Th></tr></thead>
                  <tbody>
                    {previewData.occurrences.map((o) => (
                      <Tr key={o.utc_start}>
                        <Td>{o.local_start}{o.nonexistent_time_adjusted ? <span className="block text-xs text-medium">DST gap adjusted</span> : null}</Td>
                        <Td>{o.local_end}</Td>
                        <Td><span className="mono text-xs">{o.utc_start}</span><span className="block text-xs text-muted">to {o.utc_end} · {o.window_minutes}m</span></Td>
                        <Td>{o.blackout ? <Badge className="border-high/35 bg-high-soft text-high">{o.blackout_reasons?.join(", ") || "Blackout"}</Badge> : "Allowed"}</Td>
                      </Tr>
                    ))}
                  </tbody>
                </Table>
              </TableWrap>
              <p className="text-xs text-muted">{previewData.notice}</p>
            </>
          ) : null}
        </section>
      </div>
    </Modal>
  );
}

function OccurrencesTable({ items }: { items: PatchPolicyOccurrence[] }) {
  if (!items.length) return <p className="text-sm text-muted">No occurrences have been evaluated yet.</p>;
  return (
    <TableWrap>
      <Table caption="Policy occurrence and deployment history">
        <thead><tr><Th>Occurrence</Th><Th>Attempt</Th><Th>State / reason</Th><Th>Window</Th><Th>Manifest / deployment</Th><Th>Blockers</Th></tr></thead>
        <tbody>
          {items.map((o) => (
            <Tr key={o.id}>
              <Td><p className="font-medium">{formatDate(o.occurrence_at)}</p><p className="text-xs text-muted">{relativeTime(o.occurrence_at)}</p></Td>
              <Td className="num">{o.attempt + 1}</Td>
              <Td>
                <Badge className="border-border-strong bg-surface-2 text-muted">{occurrenceStateLabel(o.state)}</Badge>
                {o.reason ? <p className="mt-1 text-xs text-muted">{o.reason.replaceAll("_", " ")}</p> : null}
              </Td>
              <Td><p className="text-xs mono">{o.window_start}</p><p className="text-xs mono text-muted">{o.window_end}</p></Td>
              <Td>
                {o.campaign_id ? <Link to={`/deployments?campaign=${encodeURIComponent(o.campaign_id)}`} className="text-accent underline underline-offset-2">{o.campaign_id}</Link> : null}
                {o.preview_id ? <Link to={`/deployments/review?preview=${encodeURIComponent(o.preview_id)}`} className="block text-accent underline underline-offset-2">Review manifest {o.preview_id}</Link> : null}
                {o.manifest_id ? <p className="text-xs text-muted">Manifest {o.manifest_id}</p> : null}
                {o.manifest_digest ? <p className="mono break-all text-[0.6875rem] text-muted">{o.manifest_digest}</p> : null}
                {o.retry_until ? <p className="text-xs text-medium">Retry until {o.retry_until}</p> : null}
              </Td>
              <Td>
                {(o.blockers ?? []).length ? (
                  <ul className="list-disc space-y-0.5 pl-4 text-xs">{o.blockers!.map((b) => <li key={b}>{b}</li>)}</ul>
                ) : (
                  <span className="text-xs text-muted">None</span>
                )}
              </Td>
            </Tr>
          ))}
        </tbody>
      </Table>
    </TableWrap>
  );
}

function PolicyDetailModal({
  policyId,
  canEdit,
  onClose,
  onEdit,
  onAction,
  busy,
}: {
  policyId: string;
  canEdit: boolean;
  onClose: () => void;
  onEdit: (detail: PatchPolicyDetail) => void;
  onAction: (detail: PatchPolicyDetail, action: "approve" | "pause" | "resume" | "archive") => void;
  busy: string;
}) {
  const detail = useAsync(() => api.policy(policyId), [policyId]);
  const d = detail.data;
  return (
    <Modal
      open={Boolean(policyId)}
      onOpenChange={(next) => { if (!next) onClose(); }}
      title={d ? d.name : "Patch policy"}
      description={d ? `${policyStateLabel(d.state)} · revision ${d.revision} · approved revision ${d.approved_revision || "none"}` : "Loading policy"}
      size="xl"
      footer={
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="ghost" onClick={onClose}>Close</Button>
          {d && canEdit && !d.archived_at && d.state !== "archived" ? (
            <>
              {d.state === "draft" ? <Button variant="primary" onClick={() => onAction(d, "approve")} disabled={busy === d.id}>Approve revision {d.revision}</Button> : null}
              {d.state === "enabled" ? <Button variant="secondary" onClick={() => onAction(d, "pause")} disabled={busy === d.id}><PauseCircle className="h-4 w-4" aria-hidden="true" /> Pause future dispatch</Button> : null}
              {d.state === "paused" ? <Button variant="primary" onClick={() => onAction(d, "resume")} disabled={busy === d.id}><PlayCircle className="h-4 w-4" aria-hidden="true" /> Resume once approved</Button> : null}
              <Button variant="secondary" onClick={() => onEdit(d)}><Pencil className="h-4 w-4" aria-hidden="true" /> Edit</Button>
              <Button variant="ghost" onClick={() => onAction(d, "archive")} disabled={busy === d.id}><Archive className="h-4 w-4" aria-hidden="true" /> Archive</Button>
            </>
          ) : null}
        </div>
      }
    >
      <div className="max-h-[70vh] space-y-4 overflow-y-auto pr-1" tabIndex={0}>
        {detail.loading && !d ? <LoadingBlock label="Loading patch policy" /> : null}
        {detail.error ? <ErrorState message={detail.error.message} onRetry={detail.reload} /> : null}
        {d ? (
          <>
            {d.state === "archived" ? <Banner tone="info" title="Archived policy">History is retained read-only. No future occurrences dispatch.</Banner> : null}
            {d.expired ? <Banner tone="warn" title="Policy expired">Approval and dispatch fail closed until this policy is edited and a fresh revision is approved.</Banner> : null}
            {d.config.approval_mode === "auto" && d.auto_approval_ready === false ? (
              <Banner tone="warn" title="Automatic approval is gated">{d.auto_approval_blocker}</Banner>
            ) : null}
            {d.state === "paused" ? <Banner tone="info" title="Paused policy">Future occurrences stop dispatching. Already queued or running deployments keep their authorization and in-flight installers finish safely.</Banner> : null}
            <p className="text-sm text-muted">{d.description || "No description recorded."}</p>
            <div className="grid grid-cols-2 gap-3 rounded-md border border-border bg-surface-2 p-3 text-sm sm:grid-cols-4">
              <div><p className="text-xs uppercase tracking-wide text-muted">State</p><p className="font-semibold">{policyStateLabel(d.state)}</p></div>
              <div><p className="text-xs uppercase tracking-wide text-muted">Approval mode</p><p className="font-semibold">{d.config.approval_mode === "auto" ? "Automatic (gated)" : "Manual review"}</p></div>
              <div><p className="text-xs uppercase tracking-wide text-muted">Next run</p><p className="text-xs font-semibold">{d.next_run_local || "Unknown"}</p><p className="text-xs text-muted">{d.next_run_utc}</p></div>
              <div><p className="text-xs uppercase tracking-wide text-muted">Last evaluated</p><p className="text-xs font-semibold">{d.last_evaluated_at ? relativeTime(d.last_evaluated_at) : "Not yet"}</p></div>
            </div>
            <div className="grid gap-3 text-xs sm:grid-cols-2">
              <div className="rounded-md border border-border p-3">
                <p className="font-semibold">Scope and schedule</p>
                <p className="mt-1 text-muted">Groups: {(d.config.group_ids ?? []).join(", ")}{d.config.exclude_group_ids?.length ? ` (excluding ${d.config.exclude_group_ids.join(", ")})` : ""}</p>
                <p className="text-muted">Recurrence: {d.config.recurrence.frequency}{d.config.recurrence.interval && d.config.recurrence.interval > 1 ? ` every ${d.config.recurrence.interval}` : ""} at {d.config.recurrence.time_of_day} {d.config.recurrence.timezone}{d.config.recurrence.weekdays?.length ? ` on ${d.config.recurrence.weekdays.join(",")}` : ""}{d.config.recurrence.day_of_month ? ` day ${d.config.recurrence.day_of_month}` : ""}</p>
                <p className="text-muted">Window: {d.config.maintenance_window_minutes}m · cutoff {d.config.missed_window_cutoff_minutes}m · retry {d.config.offline_retry_minutes}m / {d.config.offline_retry_attempts} attempts</p>
                <p className="text-muted">Reboot: {d.config.reboot_policy} · concurrency {d.config.max_concurrency} · canary {d.config.canary_count} · stop on failure {d.config.stop_on_failure ? "yes" : "no"}</p>
                <p className="text-muted">Targets: {(d.config.supported_targets ?? []).join(", ")} · release delay {d.config.release_delay_hours}h</p>
                <p className="text-muted">Site calendar: {d.config.site_calendar || "not labelled"} · notifications {d.config.notifications?.join(", ") || "audit"}</p>
                {d.config.blackouts?.length ? <p className="text-muted">Blackouts: {d.config.blackouts.map((b) => b.name).join(", ")}</p> : null}
              </div>
              <div className="rounded-md border border-border p-3">
                <p className="font-semibold">Update rules</p>
                <p className="mt-1 text-muted">Categories: {(d.config.update.categories ?? []).join(", ") || "any"} · severities {(d.config.update.severities ?? []).join(", ") || "any"}</p>
                <p className="text-muted">Security/CVE required: {d.config.update.require_security_or_cve ? "yes" : "no"} · known CVE {d.config.update.require_known_cve ? "yes" : "no"} · KEV only {d.config.update.kev_only ? "yes" : "no"}</p>
                <p className="text-muted">Vendors: {(d.config.update.vendors ?? []).join(", ") || "any"} · classifications {(d.config.update.classifications ?? []).join(", ") || "any"}</p>
                <p className="text-muted">Excluded updates: {(d.config.update.exclude_update_ids ?? []).join(", ") || "none"} · packages {(d.config.update.exclude_packages ?? []).join(", ") || "none"}</p>
                <p className="text-muted">Allowed dispositions: {(d.config.allowed_dispositions ?? []).join(", ") || "pending, approved"} (held/declined never auto-approved)</p>
              </div>
            </div>
            {(d.config.rings?.length ?? 0) > 0 ? (
              <div className="rounded-md border border-border p-3 text-xs">
                <p className="font-semibold">Staged rollout rings</p>
                <p className="mt-1 text-muted">{d.config.rings!.map((r) => `${r.name} [${r.group_ids.join(",")}] min verified ${r.min_verified}, rate ≥ ${(r.min_success_rate * 100).toFixed(0)}%, wait ${r.wait_after_minutes}m`).join(" → ")}</p>
                <p className="mt-1 text-muted">Promotion is per update identity/revision and ring; pilot proof, waits, reconnects and holds appear in the Deployments rollout ring detail.</p>
              </div>
            ) : null}
            {(d.planned_occurrences?.length ?? 0) > 0 ? (
              <div>
                <h4 className="mb-1 text-sm font-semibold">Next occurrence windows</h4>
                <TableWrap>
                  <Table caption="Next policy occurrence windows">
                    <thead><tr><Th>Local start</Th><Th>Local end</Th><Th>UTC window</Th><Th>Blackout</Th></tr></thead>
                    <tbody>
                      {d.planned_occurrences!.map((o) => (
                        <Tr key={o.utc_start}>
                          <Td>{o.local_start}{o.nonexistent_time_adjusted ? " (DST gap adjusted)" : ""}</Td>
                          <Td>{o.local_end}</Td>
                          <Td><span className="mono text-xs">{o.utc_start}</span> → {o.utc_end}</Td>
                          <Td>{o.blackout ? (o.blackout_reasons?.join(", ") || "Blackout") : "Allowed"}</Td>
                        </Tr>
                      ))}
                    </tbody>
                  </Table>
                </TableWrap>
              </div>
            ) : null}
            <div>
              <h4 className="mb-1 text-sm font-semibold">Occurrence and deployment history</h4>
              <OccurrencesTable items={d.occurrences ?? []} />
            </div>
            {d.revisions?.length ? (
              <Collapsible title="Policy revision history" summary={`${pluralize(d.revisions.length, "revision")} recorded`}>
                <TableWrap>
                  <Table caption="Policy revision history">
                    <thead><tr><Th>Revision</Th><Th>State</Th><Th>Approved revision</Th><Th>Actor</Th><Th>When</Th></tr></thead>
                    <tbody>
                      {d.revisions.map((r, i) => (
                        <Tr key={`${r.revision}-${r.state}-${i}`}>
                          <Td className="num">{r.revision}</Td>
                          <Td>{policyStateLabel(r.state)}</Td>
                          <Td className="num">{r.approved_revision || "—"}</Td>
                          <Td>{r.actor || "system"}</Td>
                          <Td>{formatDate(r.created_at)} · {relativeTime(r.created_at)}</Td>
                        </Tr>
                      ))}
                    </tbody>
                  </Table>
                </TableWrap>
              </Collapsible>
            ) : null}
          </>
        ) : null}
      </div>
    </Modal>
  );
}

export function PolicyManager({ canEdit }: { canEdit: boolean }) {
  const [params, updateParams] = useUrlState();
  const { push } = useToast();
  const list = useAsync(() => api.policies(), []);
  const groups = useAsync(() => api.groups(), []);
  const [editor, setEditor] = useState<{ editing: PatchPolicyDetail | null; template: PatchPolicyTemplate | null } | null>(null);
  const [busy, setBusy] = useState("");
  const [actionError, setActionError] = useState("");
  const [notice, setNotice] = useState("");
  const viewId = params.get("policy") ?? "";
  const templates = list.data?.templates ?? [];
  const policies = list.data?.items ?? [];
  const activeGroups = (groups.data?.items ?? []).filter((g) => !g.archived);

  function openPolicy(id: string) {
    setActionError("");
    updateParams({ policy: id });
  }

  async function runAction(policy: PatchPolicyDefinition, action: "approve" | "pause" | "resume" | "archive") {
    if (busy) return;
    setBusy(policy.id);
    setActionError("");
    setNotice("");
    try {
      if (action === "approve") {
        await api.approvePolicy(policy.id, policy.revision);
        setNotice(`Approved revision ${policy.revision} of ${policy.name}.`);
      } else if (action === "pause") {
        const res = await api.pausePolicy(policy.id);
        setNotice(res.in_flight_notice);
      } else if (action === "resume") {
        await api.resumePolicy(policy.id);
        setNotice(`Resumed ${policy.name}; future occurrences will dispatch.`);
      } else {
        await api.archivePolicy(policy.id);
        setNotice(`Archived ${policy.name}; history remains readable.`);
      }
      list.reload();
      if (viewId === policy.id) {
        // Detail modal reloads on its own when reopened; keep URL state.
      }
      push(action === "approve" ? "Policy revision approved." : action === "pause" ? "Policy paused for future dispatch." : action === "resume" ? "Policy resumed." : "Policy archived.", "success");
    } catch (err) {
      const data = err instanceof ApiError ? (err.data as { error?: unknown } | undefined) : undefined;
      const message = err instanceof ApiError
        ? (typeof data?.error === "string" ? data.error : err.message)
        : friendlyError(err, `Could not ${action} policy`);
      setActionError(message);
    } finally {
      setBusy("");
    }
  }

  return (
    <div className="space-y-4">
      {actionError ? <Banner tone="danger" title="Policy action was not accepted">{actionError}</Banner> : null}
      {notice ? <Banner tone="info" title="Policy updated">{notice}</Banner> : null}
      {list.error ? <ErrorState title="Could not load patch policies" message={list.error.message} onRetry={list.reload} /> : null}
      <Card>
        <div className="space-y-3 p-4">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h2 className="text-lg font-semibold">Reusable patch policies</h2>
              <p className="text-sm text-muted">Versioned scope, update rules, local calendar recurrence and approval mode. Drafts and manual review work without AI, Git or ticket providers.</p>
            </div>
            {!canEdit ? <span className="text-xs text-muted">Administrator role is required to create, edit or approve policies.</span> : null}
          </div>
          {list.data ? (
            <Banner tone={list.data.verified_platforms.length ? "info" : "warn"} title="Unattended activation safety gate">
              {list.data.auto_approval_verification_note} {list.data.notice}
            </Banner>
          ) : null}
          {list.loading && !list.data ? <LoadingBlock label="Loading patch policies and templates" /> : null}
          {templates.length > 0 ? (
            <section aria-labelledby="policy-templates-heading" className="space-y-2">
              <h3 id="policy-templates-heading" className="text-sm font-semibold">Safe templates</h3>
              <div className="grid gap-3 lg:grid-cols-3">
                {templates.map((tpl) => (
                  <div key={tpl.key} className="rounded-md border border-border bg-surface-2 p-3">
                    <p className="font-semibold">{tpl.name}</p>
                    <p className="mt-1 text-xs leading-5 text-muted">{tpl.description}</p>
                    <p className="mt-2 text-xs text-muted">
                      {tpl.config.recurrence.frequency} at {tpl.config.recurrence.time_of_day} {tpl.config.recurrence.timezone} · window {tpl.config.maintenance_window_minutes}m · manual approval · {tpl.config.reboot_policy} reboot
                    </p>
                    <Button variant="secondary" size="sm" className="mt-2" disabled={!canEdit} onClick={() => setEditor({ editing: null, template: tpl })}>
                      <Plus className="h-3.5 w-3.5" aria-hidden="true" /> Use template
                    </Button>
                  </div>
                ))}
              </div>
            </section>
          ) : null}
        </div>
      </Card>

      <Card>
        <div className="border-b border-border p-4">
          <h2 className="text-lg font-semibold">Policy list</h2>
          <p className="text-sm text-muted">State, scope, schedule, approved revision, next run and last run. Pausing stops future dispatch without interrupting in-flight installers.</p>
        </div>
        {!list.loading && !list.error && policies.length === 0 ? (
          <EmptyState
            icon={<CalendarClock className="h-5 w-5" aria-hidden="true" />}
            title="No reusable patch policies yet"
            description="Start from a safe template draft. Nothing dispatches until an administrator approves the exact revision; automatic approval remains gated on verified lab scope."
            action={canEdit && templates.length ? <Button variant="primary" onClick={() => setEditor({ editing: null, template: templates[0] })}>Use {templates[0].name} template</Button> : undefined}
          />
        ) : null}
        {policies.length > 0 ? (
          <TableWrap>
            <Table caption="Reusable patch policies">
              <thead>
                <tr><Th>Policy</Th><Th>State</Th><Th>Scope &amp; schedule</Th><Th>Approval</Th><Th>Next run</Th><Th>Last run</Th><Th className="text-right">Actions</Th></tr>
              </thead>
              <tbody>
                {policies.map((p) => (
                  <Tr key={p.id}>
                    <Td>
                      <button type="button" onClick={() => openPolicy(p.id)} className="text-left font-medium text-accent underline underline-offset-2 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent">{p.name}</button>
                      <p className="text-xs text-muted">{p.description || "No description"}</p>
                      {p.template_key ? <p className="text-[0.6875rem] text-subtle">Template: {p.template_key}</p> : null}
                    </Td>
                    <Td>
                      <Badge className={policyStateTone(p.state)}>{policyStateLabel(p.state)}</Badge>
                      {p.expired ? <p className="mt-1 text-xs text-high">Expired</p> : null}
                      {p.auto_approval_ready === false ? <p className="mt-1 text-xs text-high">Auto gated: {p.auto_approval_missing_targets?.join(", ")}</p> : null}
                    </Td>
                    <Td>
                      <p className="text-xs">Groups: {(p.config.group_ids ?? []).length ? (p.config.group_ids ?? []).join(", ") : "none"}</p>
                      <p className="text-xs text-muted">{p.config.recurrence.frequency} at {p.config.recurrence.time_of_day} {p.config.recurrence.timezone} · {p.config.maintenance_window_minutes}m window</p>
                      <p className="text-xs text-muted">{p.config.update.categories?.join(", ") || "any category"} · {p.config.approval_mode === "auto" ? "automatic (gated)" : "manual approval"} · reboot {p.config.reboot_policy}</p>
                    </Td>
                    <Td>
                      <p className="text-xs">Revision {p.revision}</p>
                      <p className="text-xs text-muted">Approved: {p.approved_revision ? `${p.approved_revision}${p.approved_by ? ` by ${p.approved_by}` : ""}` : "not approved"}</p>
                      {p.approved_at ? <p className="text-xs text-muted">{relativeTime(p.approved_at)}</p> : null}
                    </Td>
                    <Td>
                      {p.next_run_local ? <p className="text-xs font-medium">{p.next_run_local}</p> : <p className="text-xs text-muted">Unknown</p>}
                      <p className="text-xs text-muted">{p.next_run_utc || ""}</p>
                      {!p.next_run_active ? <p className="text-xs text-subtle">{p.state === "draft" ? "Planned (draft)" : p.state === "paused" ? "Paused" : p.expired ? "Expired" : "Inactive"}</p> : null}
                    </Td>
                    <Td>
                      {p.last_run ? (
                        <><p className="text-xs font-medium">{occurrenceStateLabel(p.last_run.state)}</p><p className="text-xs text-muted">{relativeTime(p.last_run.occurrence_at)}</p></>
                      ) : <span className="text-xs text-muted">Never run</span>}
                    </Td>
                    <Td>
                      <div className="flex flex-wrap justify-end gap-1">
                        <Button variant="ghost" size="sm" onClick={() => openPolicy(p.id)}>View</Button>
                        {canEdit && p.state === "draft" && !p.expired ? <Button variant="secondary" size="sm" onClick={() => void runAction(p, "approve")} disabled={busy === p.id}><CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" /> Approve</Button> : null}
                        {canEdit && p.state === "enabled" ? <Button variant="ghost" size="sm" onClick={() => void runAction(p, "pause")} disabled={busy === p.id}><PauseCircle className="h-3.5 w-3.5" aria-hidden="true" /> Pause</Button> : null}
                        {canEdit && p.state === "paused" && !p.expired ? <Button variant="secondary" size="sm" onClick={() => void runAction(p, "resume")} disabled={busy === p.id}><PlayCircle className="h-3.5 w-3.5" aria-hidden="true" /> Resume</Button> : null}
                        {canEdit && p.state !== "archived" ? <Button variant="ghost" size="sm" onClick={() => void api.policy(p.id).then((detail) => setEditor({ editing: detail, template: null })).catch((err) => setActionError(friendlyError(err, "Could not load policy for editing")))}><Pencil className="h-3.5 w-3.5" aria-hidden="true" /><span className="sr-only">Edit {p.name}</span></Button> : null}
                        {canEdit && p.state !== "archived" ? <Button variant="ghost" size="sm" onClick={() => void runAction(p, "archive")} disabled={busy === p.id} aria-label={`Archive ${p.name}`}><Archive className="h-3.5 w-3.5" aria-hidden="true" /></Button> : null}
                      </div>
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        ) : null}
      </Card>

      {editor ? (
        <PolicyEditor
          open={Boolean(editor)}
          editing={editor.editing}
          template={editor.template}
          groups={activeGroups}
          verifiedPlatforms={list.data?.verified_platforms ?? []}
          onClose={() => setEditor(null)}
          onSaved={(saved) => {
            setEditor(null);
            setNotice(`Saved revision ${saved.revision} of ${saved.name} as draft. Approve the exact revision before any occurrence can dispatch.`);
            updateParams({ policy: saved.id });
            list.reload();
            push("Policy draft saved.", "success");
          }}
        />
      ) : null}
      {viewId ? (
        <PolicyDetailModal
          policyId={viewId}
          canEdit={canEdit}
          busy={busy}
          onClose={() => updateParams({ policy: null })}
          onEdit={(detail) => setEditor({ editing: detail, template: null })}
          onAction={(detail, action) => void runAction(detail, action)}
        />
      ) : null}
    </div>
  );
}
