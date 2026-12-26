import { Archive, Eye, Pencil, Plus, Search, Users, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import {
  api,
  ApiError,
  friendlyError,
  type EndpointGroupFilter,
  type EndpointGroupInput,
  type EndpointGroupMember,
  type EndpointGroupSummary,
} from "../lib/api";
import { useAsync, useDebouncedValue } from "../lib/useApi";
import { useUrlState } from "../lib/useUrlState";
import { formatDate, pluralize, relativeTime } from "../lib/format";
import { cn } from "../lib/cn";
import { Badge } from "./ui/Badge";
import { Button } from "./ui/Button";
import { Card } from "./ui/Card";
import { Collapsible } from "./ui/Collapsible";
import { Modal } from "./ui/Dialog";
import { Banner, EmptyState, ErrorState, LoadingBlock } from "./ui/Feedback";
import { Field, Input, Select } from "./ui/Field";
import { Table, TableWrap, Td, Th, Tr } from "./ui/Table";

const PAGE_SIZE = 50;
const EP_PICKER_PAGE_SIZE = 25;

const FILTER_ENUMS: { key: keyof EndpointGroupFilter; label: string; options: { value: string; label: string }[] }[] = [
  { key: "os_family", label: "Operating system", options: [
    { value: "windows", label: "Windows" }, { value: "debian", label: "Debian / Ubuntu" },
    { value: "rhel", label: "RHEL / Rocky" }, { value: "macos", label: "macOS" }, { value: "other", label: "Other" },
  ] },
  { key: "connectivity", label: "Connectivity", options: [
    { value: "online", label: "Online" }, { value: "offline", label: "Offline" }, { value: "unknown", label: "Unknown" },
  ] },
  { key: "lifecycle", label: "Lifecycle", options: [
    { value: "active", label: "Active enrolled" }, { value: "scan_only", label: "Scan-only" },
    { value: "revoked", label: "Revoked" }, { value: "decommissioned", label: "Decommissioned" },
  ] },
  { key: "assessment_status", label: "Assessment status", options: [
    { value: "assessed", label: "Assessed" }, { value: "unassessed", label: "Unassessed" },
    { value: "stale", label: "Stale" }, { value: "incomplete", label: "Incomplete" }, { value: "unknown", label: "Unknown" },
  ] },
  { key: "freshness", label: "Freshness", options: [
    { value: "fresh", label: "Fresh" }, { value: "stale", label: "Stale" }, { value: "partial", label: "Partial" },
    { value: "unsupported", label: "Unsupported" }, { value: "unavailable", label: "Unavailable" }, { value: "unknown", label: "Unknown" },
  ] },
  { key: "patch_status", label: "Patch status", options: [
    { value: "eligible", label: "Eligible" }, { value: "no_updates", label: "No updates" },
    { value: "blocked", label: "Blocked" }, { value: "stale", label: "Stale" }, { value: "unavailable", label: "Unavailable" },
    { value: "unknown", label: "Unknown" }, { value: "decommissioned", label: "Decommissioned" }, { value: "no_agent", label: "No agent" },
  ] },
  { key: "compliance", label: "Compliance", options: [
    { value: "compliant", label: "Compliant" }, { value: "non_compliant", label: "Non-compliant" }, { value: "unknown", label: "Unknown" },
  ] },
  { key: "capabilities", label: "Agent capabilities (all required)", options: [
    { value: "update-refresh", label: "update-refresh" }, { value: "managed-patching", label: "managed-patching" },
    { value: "hostname-reporting", label: "hostname-reporting" }, { value: "task-attempts", label: "task-attempts" },
    { value: "heartbeat", label: "heartbeat" }, { value: "idle-version", label: "idle-version" },
    { value: "durable-queue", label: "durable-queue" },
  ] },
];

const FILTER_BOOLS: { key: keyof EndpointGroupFilter; label: string }[] = [
  { key: "managed", label: "Managed patching enabled" },
  { key: "has_updates", label: "Has offered updates" },
  { key: "reboot_pending", label: "Reboot pending" },
  { key: "failure", label: "Failure / attention evidence" },
  { key: "needs_updates", label: "Needs required updates" },
  { key: "needs_attention", label: "Needs attention" },
];

function modeLabel(mode: string, builtin?: boolean): string {
  if (builtin) return "Built-in computed";
  return mode === "static" ? "Static" : "Dynamic";
}

function tagList(raw: string): string[] {
  return raw.split(",").map((s) => s.trim()).filter(Boolean);
}

function triValue(filter: EndpointGroupFilter, key: keyof EndpointGroupFilter): "any" | "true" | "false" {
  const value = filter[key];
  if (value === true) return "true";
  if (value === false) return "false";
  return "any";
}

function GroupStatusBadge({ group }: { group: EndpointGroupSummary }) {
  if (group.archived) return <Badge className="border-border-strong bg-surface-2 text-muted">Archived</Badge>;
  if (group.builtin) return <Badge className="border-accent/30 bg-accent-soft text-accent">Built-in</Badge>;
  return group.mode === "static"
    ? <Badge className="border-border-strong bg-surface-2 text-muted">Static</Badge>
    : <Badge className="border-accent/30 bg-accent-soft text-accent">Dynamic</Badge>;
}

function MemberTags({ member }: { member: EndpointGroupMember }) {
  const tags = member.tags ?? [];
  if (!tags.length) return <span className="text-xs text-subtle">No metadata tags</span>;
  return (
    <span className="flex flex-wrap gap-1">
      {tags.slice(0, 4).map((tag) => (
        <span key={tag} className="rounded border border-border bg-surface-2 px-1.5 py-0.5 text-[0.6875rem] text-muted">{tag}</span>
      ))}
      {tags.length > 4 ? <span className="text-[0.6875rem] text-subtle">+{tags.length - 4}</span> : null}
    </span>
  );
}

function FilterChecks({
  label,
  options,
  selected,
  onChange,
}: {
  label: string;
  options: { value: string; label: string }[];
  selected: string[];
  onChange: (next: string[]) => void;
}) {
  function toggle(value: string) {
    onChange(selected.includes(value) ? selected.filter((v) => v !== value) : [...selected, value].sort());
  }
  return (
    <fieldset>
      <legend className="mb-1 text-xs font-medium text-muted">{label}</legend>
      <div className="flex flex-wrap gap-1.5">
        {options.map((opt) => {
          const active = selected.includes(opt.value);
          return (
            <label
              key={opt.value}
              className={cn(
                "inline-flex cursor-pointer items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs focus-within:outline focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-accent",
                active ? "border-accent bg-accent-soft text-accent" : "border-border bg-surface text-muted hover:bg-surface-2",
              )}
            >
              <input
                type="checkbox"
                checked={active}
                onChange={() => toggle(opt.value)}
                className="h-3.5 w-3.5 accent-accent"
              />
              {opt.label}
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}

function EndpointPicker({
  mode,
  memberIds,
  excludeIds,
  onMembersChange,
  onExcludesChange,
}: {
  mode: "static" | "dynamic";
  memberIds: string[];
  excludeIds: string[];
  onMembersChange: (next: string[]) => void;
  onExcludesChange: (next: string[]) => void;
}) {
  const [query, setQuery] = useState("");
  const debounced = useDebouncedValue(query, 250);
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [debounced]);
  const result = useAsync(
    () => api.endpoints({ q: debounced.trim() || undefined, page, page_size: EP_PICKER_PAGE_SIZE }),
    [debounced, page],
  );
  const items = result.data?.items ?? [];
  const memberSet = useMemo(() => new Set(memberIds), [memberIds]);
  const excludeSet = useMemo(() => new Set(excludeIds), [excludeIds]);
  function toggleMember(id: string) {
    onMembersChange(memberSet.has(id) ? memberIds.filter((v) => v !== id) : [...memberIds, id].sort());
  }
  function toggleExclude(id: string) {
    onExcludesChange(excludeSet.has(id) ? excludeIds.filter((v) => v !== id) : [...excludeIds, id].sort());
  }
  return (
    <div className="space-y-2 rounded-md border border-border bg-surface-2 p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h4 className="text-sm font-semibold">{mode === "static" ? "Static members and exclusions" : "Exclusions"}</h4>
          <p className="text-xs text-muted">
            {mode === "static"
              ? `${pluralize(memberIds.length, "member")} pinned by immutable endpoint ID. Exclusions always win.`
              : "Exclusions remove matching endpoints from the dynamic rule result."}
          </p>
        </div>
        <span className="flex gap-1.5">
          {mode === "static" ? <Badge className="border-border bg-surface">{memberIds.length} members</Badge> : null}
          <Badge className="border-border bg-surface">{excludeIds.length} excluded</Badge>
        </span>
      </div>
      <div className="relative">
        <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-subtle" aria-hidden="true" />
        <Input
          aria-label="Search endpoints for group membership"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search host, ID, OS or tags…"
          className="pl-8"
        />
      </div>
      {result.error ? <ErrorState message={result.error.message} onRetry={result.reload} /> : null}
      {result.loading && !result.data ? <LoadingBlock label="Loading endpoints for membership" /> : null}
      {result.data ? (
        <TableWrap>
          <Table caption="Endpoint membership picker">
            <thead>
              <tr>
                <Th>Endpoint</Th>
                <Th>OS / status</Th>
                {mode === "static" ? <Th className="w-24">Member</Th> : null}
                <Th className="w-24">Exclude</Th>
              </tr>
            </thead>
            <tbody>
              {items.map((ep) => (
                <Tr key={ep.id}>
                  <Td>
                    <p className="font-medium">{ep.host || ep.id}</p>
                    <p className="mono text-[0.6875rem] text-muted">{ep.id}</p>
                  </Td>
                  <Td>
                    <p className="text-xs">{ep.os_family || "Unknown OS"} · {ep.patch_status}</p>
                    <div className="mt-1"><MemberTags member={{ tags: ep.tags ?? [] } as EndpointGroupMember} /></div>
                  </Td>
                  {mode === "static" ? (
                    <Td>
                      <input
                        type="checkbox"
                        aria-label={`Include ${ep.host || ep.id} in group`}
                        checked={memberSet.has(ep.id)}
                        onChange={() => toggleMember(ep.id)}
                        className="h-4 w-4 accent-accent"
                      />
                    </Td>
                  ) : null}
                  <Td>
                    <input
                      type="checkbox"
                      aria-label={`Exclude ${ep.host || ep.id} from group`}
                      checked={excludeSet.has(ep.id)}
                      onChange={() => toggleExclude(ep.id)}
                      className="h-4 w-4 accent-accent"
                    />
                  </Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        </TableWrap>
      ) : null}
      {items.length === 0 && result.data ? <p className="text-xs text-muted">No endpoints match this search.</p> : null}
      {result.data && result.data.pages > 1 ? (
        <div className="flex items-center justify-between gap-2 text-xs">
          <Button variant="ghost" size="sm" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Previous</Button>
          <span>Page {result.data.page} of {result.data.pages}</span>
          <Button variant="ghost" size="sm" disabled={page >= result.data.pages} onClick={() => setPage((p) => p + 1)}>Next</Button>
        </div>
      ) : null}
      {memberIds.length > 0 ? (
        <div>
          <p className="mb-1 text-xs font-medium text-muted">Selected members</p>
          <div className="flex flex-wrap gap-1">
            {memberIds.map((id) => (
              <button
                key={id}
                type="button"
                onClick={() => toggleMember(id)}
                className="inline-flex items-center gap-1 rounded-full border border-border bg-surface px-2 py-0.5 text-[0.6875rem] hover:border-border-strong"
                aria-label={`Remove member ${id}`}
              >
                <span className="mono">{id}</span><X className="h-3 w-3" aria-hidden="true" />
              </button>
            ))}
          </div>
        </div>
      ) : null}
      {excludeIds.length > 0 ? (
        <div>
          <p className="mb-1 text-xs font-medium text-muted">Excluded endpoints</p>
          <div className="flex flex-wrap gap-1">
            {excludeIds.map((id) => (
              <button
                key={id}
                type="button"
                onClick={() => toggleExclude(id)}
                className="inline-flex items-center gap-1 rounded-full border border-high/30 bg-high-soft px-2 py-0.5 text-[0.6875rem] text-high"
                aria-label={`Remove exclusion ${id}`}
              >
                <span className="mono">{id}</span><X className="h-3 w-3" aria-hidden="true" />
              </button>
            ))}
          </div>
        </div>
      ) : null}
    </div>
  );
}

function GroupEditor({
  open,
  editing,
  onClose,
  onSaved,
}: {
  open: boolean;
  editing: EndpointGroupSummary | null;
  onClose: () => void;
  onSaved: (saved: EndpointGroupSummary) => void;
}) {
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [mode, setMode] = useState<"static" | "dynamic">("static");
  const [memberIds, setMemberIds] = useState<string[]>([]);
  const [excludeIds, setExcludeIds] = useState<string[]>([]);
  const [filter, setFilter] = useState<EndpointGroupFilter>({});
  const [tagsText, setTagsText] = useState("");
  const [archText, setArchText] = useState("");
  const [distroText, setDistroText] = useState("");
  const [qText, setQText] = useState("");
  const [saveError, setSaveError] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (!open) return;
    setSaveError("");
    if (editing) {
      setName(editing.name);
      setDescription(editing.description || "");
      setMode(editing.mode === "dynamic" ? "dynamic" : "static");
      setMemberIds([...(editing.member_ids ?? [])]);
      setExcludeIds([...(editing.exclude_ids ?? [])]);
      const f = editing.filter ?? {};
      setFilter({ ...f });
      setTagsText((f.tags ?? []).join(", "));
      setArchText((f.arch ?? []).join(", "));
      setDistroText((f.distro_id ?? []).join(", "));
      setQText(f.q ?? "");
    } else {
      setName("");
      setDescription("");
      setMode("static");
      setMemberIds([]);
      setExcludeIds([]);
      setFilter({});
      setTagsText("");
      setArchText("");
      setDistroText("");
      setQText("");
    }
  }, [open, editing]);

  const payloadBase = useMemo<EndpointGroupInput>(() => {
    const built: EndpointGroupFilter = { ...filter };
    delete built.tags;
    delete built.arch;
    delete built.distro_id;
    delete built.q;
    if (tagsText.trim()) built.tags = tagList(tagsText);
    if (archText.trim()) built.arch = tagList(archText);
    if (distroText.trim()) built.distro_id = tagList(distroText);
    if (qText.trim()) built.q = qText.trim();
    for (const b of FILTER_BOOLS) {
      const existing = built[b.key];
      if (existing === undefined) delete built[b.key];
    }
    const input: EndpointGroupInput = {
      name: name.trim(),
      description: description.trim(),
      scope: "global",
      mode,
      exclude_ids: excludeIds,
    };
    if (mode === "static") {
      input.member_ids = memberIds;
    } else {
      input.filter = built;
      input.member_ids = [];
    }
    if (editing) input.expected_revision = editing.revision;
    return input;
  }, [name, description, mode, memberIds, excludeIds, filter, tagsText, archText, distroText, qText, editing]);

  const previewKey = useDebouncedValue(JSON.stringify(payloadBase), 300);
  const preview = useAsync(
    () => {
      if (!open) return Promise.resolve(null);
      const payload = JSON.parse(previewKey) as EndpointGroupInput;
      if (!payload.name) payload.name = "Preview group";
      return api.previewGroup(payload).catch((err) => {
        if (err instanceof ApiError && err.status === 400) return { error: err.message } as const;
        throw err;
      });
    },
    [open, previewKey],
  );
  const previewData = preview.data && !("error" in preview.data) ? preview.data : null;
  const previewErrorText = preview.data && "error" in preview.data ? preview.data.error : preview.error?.message ?? "";

  function setBoolFilter(key: keyof EndpointGroupFilter, value: "any" | "true" | "false") {
    setFilter((current) => {
      const updated = { ...current };
      if (value === "any") delete (updated as Record<string, unknown>)[key];
      else (updated as Record<string, unknown>)[key] = value === "true";
      return updated;
    });
  }

  async function save() {
    if (saving) return;
    setSaving(true);
    setSaveError("");
    try {
      const saved = editing ? await api.updateGroup(editing.id, payloadBase) : await api.createGroup(payloadBase);
      onSaved(saved);
    } catch (err) {
      setSaveError(err instanceof ApiError ? err.message : friendlyError(err, "Could not save endpoint group"));
    } finally {
      setSaving(false);
    }
  }


  return (
    <Modal
      open={open}
      onOpenChange={(next) => { if (!next) onClose(); }}
      title={editing ? `Edit group · ${editing.name}` : "Create endpoint group"}
      description="Groups resolve on the server from canonical endpoint records. Static members are pinned by immutable endpoint ID; dynamic rules use an allowlisted filter. Archived groups keep their history but cannot target new work."
      size="xl"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button variant="primary" onClick={() => void save()} disabled={saving}>
            {saving ? "Saving…" : editing ? "Save group" : "Create group"}
          </Button>
        </>
      }
    >
      <div className="max-h-[70vh] space-y-4 overflow-y-auto pr-1" tabIndex={0}>
        {saveError ? <Banner tone="danger" title="Group was not saved">{saveError}</Banner> : null}
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Group name" htmlFor="group-name" hint="Letters, numbers, spaces and simple punctuation; up to 80 characters.">
            <Input id="group-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Production Debian servers" autoComplete="off" />
          </Field>
          <Field label="Scope" htmlFor="group-scope" hint="Groups are fleet-wide (global) in this release.">
            <Input id="group-scope" value="Global fleet" disabled readOnly />
          </Field>
          <Field label="Description" htmlFor="group-description" className="sm:col-span-2">
            <Input id="group-description" value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Why this group exists and who owns it" />
          </Field>
        </div>
        <fieldset>
          <legend className="mb-1 text-xs font-medium text-muted">Membership mode</legend>
          <div className="flex flex-wrap gap-3" role="radiogroup" aria-label="Membership mode">
            {(["static", "dynamic"] as const).map((value) => (
              <label key={value} className={cn(
                "flex cursor-pointer items-start gap-2 rounded-md border p-3 text-sm focus-within:outline focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-accent",
                mode === value ? "border-accent bg-accent-soft" : "border-border bg-surface",
              )}>
                <input
                  type="radio"
                  name="group-mode"
                  value={value}
                  checked={mode === value}
                  onChange={() => setMode(value)}
                  className="mt-0.5 accent-accent"
                />
                <span>
                  <span className="block font-medium">{value === "static" ? "Static" : "Dynamic"}</span>
                  <span className="block text-xs text-muted">
                    {value === "static" ? "Explicit endpoint IDs that stay stable across device rename." : "Server-evaluated allowlisted rules, re-evaluated each time membership is needed."}
                  </span>
                </span>
              </label>
            ))}
          </div>
        </fieldset>

        {mode === "dynamic" ? (
          <div className="space-y-3 rounded-md border border-border bg-surface-2 p-3">
            <div>
              <h4 className="text-sm font-semibold">Dynamic rules</h4>
              <p className="text-xs text-muted">Every selected condition must match. Values within one field are any-of; capabilities and tags require every listed value. Unknown attributes are never accepted.</p>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              {FILTER_ENUMS.map((group) => (
                <FilterChecks
                  key={group.key}
                  label={group.label}
                  options={group.options}
                  selected={Array.isArray(filter[group.key]) ? (filter[group.key] as string[]) : []}
                  onChange={(next) => {
                    setFilter((current) => {
                      const updated = { ...current };
                      if (next.length) (updated as Record<string, unknown>)[group.key] = next;
                      else delete (updated as Record<string, unknown>)[group.key];
                      return updated;
                    });
                  }}
                />
              ))}
            </div>
            <div className="grid gap-3 sm:grid-cols-3">
              {FILTER_BOOLS.map((b) => (
                <Field key={b.key} label={b.label} htmlFor={`group-filter-${b.key}`}>
                  <Select
                    id={`group-filter-${b.key}`}
                    value={triValue(filter, b.key)}
                    onChange={(e) => setBoolFilter(b.key, e.target.value as "any" | "true" | "false")}
                  >
                    <option value="any">Any</option>
                    <option value="true">Yes</option>
                    <option value="false">No</option>
                  </Select>
                </Field>
              ))}
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Metadata tags (all required)" htmlFor="group-filter-tags" hint="Comma-separated ownership tags such as environment:production, criticality:high, team:platform, service:payments, exposure:internet.">
                <Input id="group-filter-tags" value={tagsText} onChange={(e) => setTagsText(e.target.value)} placeholder="environment:production, criticality:high" />
              </Field>
              <Field label="Architecture" htmlFor="group-filter-arch" hint="Optional comma-separated architecture values such as amd64, arm64.">
                <Input id="group-filter-arch" value={archText} onChange={(e) => setArchText(e.target.value)} placeholder="amd64" />
              </Field>
              <Field label="Distribution ID" htmlFor="group-filter-distro" hint="Optional comma-separated distribution IDs such as ubuntu, rocky, debian.">
                <Input id="group-filter-distro" value={distroText} onChange={(e) => setDistroText(e.target.value)} placeholder="ubuntu" />
              </Field>
              <Field label="Endpoint search text" htmlFor="group-filter-q" hint="Safe substring match on host, ID, agent ID, OS, distro or architecture (not a query language).">
                <Input id="group-filter-q" value={qText} onChange={(e) => setQText(e.target.value)} placeholder="e.g. web- or 10.0.0" maxLength={100} />
              </Field>
            </div>
            {!payloadBase.filter || Object.keys(payloadBase.filter).length === 0 ? (
              <p className="text-xs text-high">Add at least one rule. Dynamic groups cannot match every endpoint implicitly; use the built-in All endpoints view for that.</p>
            ) : null}
          </div>
        ) : null}

        <EndpointPicker
          mode={mode}
          memberIds={memberIds}
          excludeIds={excludeIds}
          onMembersChange={setMemberIds}
          onExcludesChange={setExcludeIds}
        />

        <section className="space-y-2 rounded-md border border-border p-3" aria-labelledby="group-preview-heading">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h4 id="group-preview-heading" className="text-sm font-semibold">Membership preview</h4>
            {preview.loading ? <span className="text-xs text-muted">Evaluating current endpoints…</span> : null}
          </div>
          {previewErrorText ? <Banner tone="warn" title="Preview unavailable">{previewErrorText}</Banner> : null}
          {previewData ? (
            <>
              <div className="grid grid-cols-2 gap-2 text-sm sm:grid-cols-4">
                <div><p className="text-xs text-muted">Current members</p><p className="num text-lg font-semibold">{previewData.total}</p></div>
                <div><p className="text-xs text-muted">Excluded</p><p className="num text-lg font-semibold">{previewData.excluded_count}</p></div>
                <div><p className="text-xs text-muted">Unresolved IDs</p><p className="num text-lg font-semibold">{previewData.unresolved_ids.length}</p></div>
                <div><p className="text-xs text-muted">Last evaluated</p><p className="text-xs font-medium">{relativeTime(previewData.evaluated_at)}</p></div>
              </div>
              {previewData.warnings.map((w) => <p key={w} className="text-xs text-high">{w}</p>)}
              {previewData.exclusions.length > 0 ? (
                <div>
                  <p className="mb-1 text-xs font-medium text-muted">Excluded by rule or explicit exclusion</p>
                  <ul className="space-y-1 text-xs">
                    {previewData.exclusions.slice(0, 8).map((ex) => (
                      <li key={ex.id}><span className="mono">{ex.host || ex.id}</span> — {ex.reason.replaceAll("_", " ")}</li>
                    ))}
                  </ul>
                </div>
              ) : null}
              {previewData.members.length > 0 ? (
                <div>
                  <p className="mb-1 text-xs font-medium text-muted">First {Math.min(previewData.members.length, 8)} members</p>
                  <div className="flex flex-wrap gap-1">
                    {previewData.members.slice(0, 8).map((m) => (
                      <span key={m.id} className="rounded border border-border bg-surface px-2 py-0.5 text-xs">{m.host || m.id}</span>
                    ))}
                    {previewData.total > 8 ? <span className="text-xs text-muted">+{previewData.total - 8} more</span> : null}
                  </div>
                </div>
              ) : <p className="text-xs text-muted">This rule currently matches no endpoints.</p>}
              {previewData.unresolved_ids.length > 0 ? (
                <p className="text-xs text-high">Unresolved IDs: <span className="mono break-all">{previewData.unresolved_ids.join(", ")}</span></p>
              ) : null}
            </>
          ) : null}
        </section>
      </div>
    </Modal>
  );
}

function GroupDetail({
  groupId,
  refreshNonce,
  canAdmin,
  onClose,
  onEdit,
  onArchive,
  onUse,
}: {
  groupId: string;
  refreshNonce: number;
  canAdmin: boolean;
  onClose: () => void;
  onEdit: (group: EndpointGroupSummary) => void;
  onArchive: (group: EndpointGroupSummary) => void;
  onUse: (group: EndpointGroupSummary) => void;
}) {
  const [page, setPage] = useState(1);
  useEffect(() => setPage(1), [groupId]);
  const detail = useAsync(() => api.group(groupId), [groupId, refreshNonce]);
  const members = useAsync(() => api.groupMembers(groupId, { page, page_size: PAGE_SIZE }), [groupId, page, refreshNonce]);
  const group = detail.data;
  const data = members.data;
  return (
    <Modal
      open={Boolean(groupId)}
      onOpenChange={(next) => { if (!next) onClose(); }}
      title={group ? `${group.name}` : "Endpoint group"}
      description={group ? `${modeLabel(group.mode, group.builtin)} · revision ${group.revision} · scope ${group.scope}` : "Loading endpoint group history"}
      size="xl"
      footer={
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="ghost" onClick={onClose}>Close</Button>
          {group && !group.builtin && !group.archived && canAdmin ? (
            <Button variant="secondary" onClick={() => onEdit(group)}>
              <Pencil className="h-4 w-4" aria-hidden="true" /> Edit
            </Button>
          ) : null}
          {group && !group.builtin && !group.archived && canAdmin ? (
            <Button variant="ghost" onClick={() => onArchive(group)}>
              <Archive className="h-4 w-4" aria-hidden="true" /> Archive
            </Button>
          ) : null}
          {group && !group.archived ? (
            <Button variant="primary" onClick={() => onUse(group)}>
              <Users className="h-4 w-4" aria-hidden="true" /> Use group in Endpoints
            </Button>
          ) : null}
        </div>
      }
    >
      <div className="max-h-[70vh] space-y-4 overflow-y-auto pr-1" tabIndex={0}>
        {detail.error ? <ErrorState title="Could not load endpoint group" message={detail.error.message} onRetry={detail.reload} /> : null}
        {members.error ? <ErrorState title="Could not load group members" message={members.error.message} onRetry={members.reload} /> : null}
        {detail.loading && !group ? <LoadingBlock label="Loading group history" /> : null}
        {group ? (
          <>
            {group.archived ? (
              <Banner tone="warn" title="Archived group">
                This group is immutable history. Its last membership ({pluralize(group.member_count, "endpoint")}) remains visible for audit; it cannot be edited or used to target new work, and deployments already approved keep their frozen endpoint IDs.
              </Banner>
            ) : null}
            <p className="text-sm text-muted">{group.description || "No description recorded."}</p>
            <div className="grid grid-cols-2 gap-3 rounded-md border border-border bg-surface-2 p-3 text-sm sm:grid-cols-4">
              <div><p className="text-xs uppercase tracking-wide text-muted">Members</p><p className="num text-xl font-semibold">{group.member_count}</p></div>
              <div><p className="text-xs uppercase tracking-wide text-muted">Exclusions</p><p className="num text-xl font-semibold">{group.excluded_count}</p></div>
              <div><p className="text-xs uppercase tracking-wide text-muted">Revision</p><p className="num text-xl font-semibold">{group.revision}</p></div>
              <div><p className="text-xs uppercase tracking-wide text-muted">Last evaluated</p><p className="text-sm font-semibold">{group.evaluated_at ? relativeTime(group.evaluated_at) : "Unknown"}</p></div>
            </div>
            <p className="text-xs text-muted">
              Mode: {modeLabel(group.mode, group.builtin)}. Scope: {group.scope}. Created {group.created_at ? formatDate(group.created_at) : "as a computed view"}
              {group.created_by ? ` by ${group.created_by}` : ""}. Last evaluated timestamp is server evaluation time; membership is recalculated from current canonical endpoint records each time.
            </p>
            {members.loading && !data ? <LoadingBlock label="Loading current members" /> : null}
            {data ? (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-sm font-semibold">Current members ({data.total})</h4>
                  <span className="text-xs text-muted">Evaluated {relativeTime(data.evaluated_at)}</span>
                </div>
                {data.members.length === 0 ? (
                  <p className="rounded-md border border-border bg-surface-2 p-3 text-sm text-muted">This group currently matches no endpoints. Counts are exact server results, not estimates.</p>
                ) : (
                  <TableWrap>
                    <Table caption={`Members of ${group.name}`}>
                      <thead>
                        <tr><Th>Endpoint</Th><Th>OS / family</Th><Th>Assessment</Th><Th>Status</Th><Th>Metadata tags</Th></tr>
                      </thead>
                      <tbody>
                        {data.members.map((m) => (
                          <Tr key={m.id}>
                            <Td><p className="font-medium">{m.host || m.id}</p><p className="mono text-[0.6875rem] text-muted">{m.id}</p></Td>
                            <Td>{m.os || m.os_family} · {m.arch || "unknown arch"}</Td>
                            <Td><p>{m.assessment_status}</p><p className="text-xs text-muted">freshness: {m.freshness}</p></Td>
                            <Td><p>{m.patch_status}</p><p className="text-xs text-muted">{m.lifecycle} · {m.connectivity}</p></Td>
                            <Td><MemberTags member={m} /></Td>
                          </Tr>
                        ))}
                      </tbody>
                    </Table>
                  </TableWrap>
                )}
                {data.pages > 1 ? (
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <Button variant="ghost" size="sm" disabled={page <= 1} onClick={() => setPage((p) => Math.max(1, p - 1))}>Previous members</Button>
                    <span>Page {data.page} of {data.pages}</span>
                    <Button variant="ghost" size="sm" disabled={page >= data.pages} onClick={() => setPage((p) => p + 1)}>Next members</Button>
                  </div>
                ) : null}
                {data.exclusions.length > 0 ? (
                  <div>
                    <h4 className="mb-1 text-sm font-semibold">Excluded endpoints ({data.exclusions.length})</h4>
                    <ul className="space-y-1 rounded-md border border-border bg-surface-2 p-2 text-xs">
                      {data.exclusions.map((ex) => (
                        <li key={ex.id}><span className="font-medium">{ex.host || ex.id}</span> <span className="mono text-muted">{ex.id}</span> — {ex.reason.replaceAll("_", " ")}</li>
                      ))}
                    </ul>
                  </div>
                ) : null}
                {data.unresolved_ids.length > 0 ? (
                  <Banner tone="warn" title="Unresolved endpoint IDs">
                    {data.unresolved_ids.join(", ")} no longer match a canonical endpoint record and are not counted as members.
                  </Banner>
                ) : null}
              </>
            ) : null}
            {group.exclude_ids?.length ? (
              <p className="text-xs text-muted">Configured exclusions: <span className="mono break-all">{group.exclude_ids.join(", ")}</span></p>
            ) : null}
            {group.revisions?.length ? (
              <Collapsible title="Group history" summary={`${group.revisions.length} immutable revision${group.revisions.length === 1 ? "" : "s"}`}>
                <TableWrap>
                  <Table caption={`Revision history for ${group.name}`}>
                    <thead>
                      <tr><Th>Revision</Th><Th>Changed</Th><Th>Actor</Th><Th>Mode</Th><Th>State</Th></tr>
                    </thead>
                    <tbody>
                      {group.revisions.map((rev) => (
                        <Tr key={rev.revision}>
                          <Td className="num">{rev.revision}</Td>
                          <Td><p>{rev.name}</p><p className="text-xs text-muted">{formatDate(rev.created_at)} · {relativeTime(rev.created_at)}</p></Td>
                          <Td>{rev.actor || "system"}</Td>
                          <Td>{modeLabel(rev.mode)}</Td>
                          <Td>{rev.archived ? "Archived snapshot" : "Active snapshot"}</Td>
                        </Tr>
                      ))}
                    </tbody>
                  </Table>
                </TableWrap>
              </Collapsible>
            ) : (
              <p className="text-xs text-muted">Built-in computed groups are evaluated from live endpoint records and do not carry user revision history.</p>
            )}
          </>
        ) : null}
      </div>
    </Modal>
  );
}

export function EndpointGroups({ onUseGroup }: { onUseGroup: (groupId: string) => void }) {
  const [params, updateParams] = useUrlState();
  const includeArchived = params.get("groups_archived") === "1";
  const viewId = params.get("group_view") ?? "";
  const access = useAsync(() => api.accessMe(), []);
  const canAdmin = Boolean(access.data?.permissions?.admin);
  const list = useAsync(() => api.groups({ include_archived: includeArchived }), [includeArchived]);
  const [editorOpen, setEditorOpen] = useState(false);
  const [editing, setEditing] = useState<EndpointGroupSummary | null>(null);
  const [archiveTarget, setArchiveTarget] = useState<EndpointGroupSummary | null>(null);
  const [archiveError, setArchiveError] = useState("");
  const [nonce, setNonce] = useState(0);
  const [notice, setNotice] = useState("");
  const groups = list.data?.items ?? [];

  function openEditor(group: EndpointGroupSummary | null) {
    setEditing(group);
    setEditorOpen(true);
    setNotice("");
  }

  async function confirmArchive() {
    if (!archiveTarget) return;
    setArchiveError("");
    try {
      await api.archiveGroup(archiveTarget.id, archiveTarget.revision);
      setNotice(`Archived ${archiveTarget.name}. Its history remains readable when archived groups are shown.`);
      setArchiveTarget(null);
      setNonce((n) => n + 1);
      list.reload();
    } catch (err) {
      setArchiveError(err instanceof ApiError ? err.message : friendlyError(err, "Could not archive group"));
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold">Endpoint groups</h2>
          <p className="text-sm text-muted">Reusable static lists and dynamic rule-based populations for scoped targeting. Membership is always evaluated on the server; counts come from current canonical endpoint records.</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="inline-flex items-center gap-2 text-xs text-muted">
            <input
              type="checkbox"
              checked={includeArchived}
              onChange={(e) => updateParams({ groups_archived: e.target.checked ? "1" : null })}
              className="h-4 w-4 accent-accent"
            />
            Show archived groups and history
          </label>
          {canAdmin ? (
            <Button variant="primary" onClick={() => openEditor(null)}>
              <Plus className="h-4 w-4" aria-hidden="true" /> Create group
            </Button>
          ) : (
            <span className="text-xs text-muted">Administrator access is required to create, edit or archive groups.</span>
          )}
        </div>
      </div>
      {notice ? <Banner tone="success" title="Group updated">{notice}</Banner> : null}
      {archiveError ? <Banner tone="danger" title="Could not archive group">{archiveError}</Banner> : null}
      {list.error ? <ErrorState title="Could not load endpoint groups" message={list.error.message} onRetry={list.reload} /> : null}
      <Card>
        {list.loading && !list.data ? <LoadingBlock label="Loading endpoint groups" /> : null}
        {!list.loading && !list.error && groups.length === 0 ? (
          <EmptyState icon={<Users className="h-5 w-5" />} title="No endpoint groups yet" description="Create a static list or a dynamic rule to target a reviewed population from Endpoints, Updates and the deployment preview." action={canAdmin ? <Button variant="primary" onClick={() => openEditor(null)}>Create group</Button> : undefined} />
        ) : null}
        {groups.length > 0 ? (
          <TableWrap>
            <Table caption="Persistent and built-in endpoint groups">
              <thead>
                <tr>
                  <Th>Group</Th>
                  <Th>Mode</Th>
                  <Th>Members</Th>
                  <Th>Exclusions</Th>
                  <Th>Revision</Th>
                  <Th>Last evaluated</Th>
                  <Th>State</Th>
                  <Th className="text-right">Actions</Th>
                </tr>
              </thead>
              <tbody>
                {groups.map((g) => (
                  <Tr key={g.id}>
                    <Td>
                      <button
                        type="button"
                        onClick={() => updateParams({ group_view: g.id })}
                        className="text-left font-medium text-accent underline underline-offset-2 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
                      >
                        {g.name}
                      </button>
                      <p className="text-xs text-muted">{g.description || (g.builtin ? "Computed from canonical endpoint records" : "No description")}</p>
                    </Td>
                    <Td><GroupStatusBadge group={g} /></Td>
                    <Td className="num">{g.member_count}</Td>
                    <Td className="num">{g.excluded_count}</Td>
                    <Td className="num">{g.revision}</Td>
                    <Td>
                      <p>{g.evaluated_at ? relativeTime(g.evaluated_at) : "Unknown"}</p>
                      <p className="text-xs text-muted">{g.evaluated_at ? formatDate(g.evaluated_at) : ""}</p>
                    </Td>
                    <Td>
                      {g.archived ? "Archived" : g.unresolved_count > 0 ? `${g.unresolved_count} unresolved ID${g.unresolved_count === 1 ? "" : "s"}` : "Current"}
                    </Td>
                    <Td>
                      <div className="flex flex-wrap justify-end gap-1">
                        <Button variant="ghost" size="sm" onClick={() => updateParams({ group_view: g.id })} aria-label={`View ${g.name} members and history`}>
                          <Eye className="h-3.5 w-3.5" aria-hidden="true" /> View
                        </Button>
                        {!g.archived ? (
                          <Button variant="ghost" size="sm" onClick={() => onUseGroup(g.id)} aria-label={`Use ${g.name} in Endpoints`}>
                            <Users className="h-3.5 w-3.5" aria-hidden="true" /> Use
                          </Button>
                        ) : null}
                        {canAdmin && !g.builtin && !g.archived ? (
                          <>
                            <Button variant="ghost" size="sm" onClick={() => openEditor(g)} aria-label={`Edit ${g.name}`}>
                              <Pencil className="h-3.5 w-3.5" aria-hidden="true" />
                            </Button>
                            <Button variant="ghost" size="sm" onClick={() => setArchiveTarget(g)} aria-label={`Archive ${g.name}`}>
                              <Archive className="h-3.5 w-3.5" aria-hidden="true" />
                            </Button>
                          </>
                        ) : null}
                      </div>
                    </Td>
                  </Tr>
                ))}
              </tbody>
            </Table>
          </TableWrap>
        ) : null}
      </Card>

      {editorOpen ? (
        <GroupEditor
          open={editorOpen}
          editing={editing}
          onClose={() => setEditorOpen(false)}
          onSaved={(saved) => {
            setEditorOpen(false);
            setNotice(`Saved ${saved.name} · ${pluralize(saved.member_count, "member")} · revision ${saved.revision}.`);
            setNonce((n) => n + 1);
            list.reload();
          }}
        />
      ) : null}
      {viewId ? (
        <GroupDetail
          groupId={viewId}
          refreshNonce={nonce}
          canAdmin={canAdmin}
          onClose={() => updateParams({ group_view: null })}
          onEdit={(group) => { updateParams({ group_view: null }); openEditor(group); }}
          onArchive={(group) => setArchiveTarget(group)}
          onUse={(group) => onUseGroup(group.id)}
        />
      ) : null}
      {archiveTarget ? (
        <Modal
          open={Boolean(archiveTarget)}
          onOpenChange={(next) => { if (!next) setArchiveTarget(null); }}
          title={`Archive ${archiveTarget.name}?`}
          description="Archiving keeps every revision and the last evaluated membership as read-only history. It cannot target new previews or deployments, and active deployments keep their frozen targets."
          footer={
            <>
              <Button variant="ghost" onClick={() => setArchiveTarget(null)}>Cancel</Button>
              <Button variant="primary" onClick={() => void confirmArchive()}>Archive group</Button>
            </>
          }
        >
          {archiveError ? <Banner tone="danger" title="Archive failed">{archiveError}</Banner> : null}
          <p className="text-sm text-muted">The group currently has {pluralize(archiveTarget.member_count, "member")} at revision {archiveTarget.revision}.</p>
        </Modal>
      ) : null}
    </div>
  );
}
