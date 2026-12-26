import { useAsync } from "../lib/useApi";
import { api } from "../lib/api";
import { Field, Select } from "./ui/Field";

export function GroupSelect({
  id,
  value,
  onChange,
  label = "Endpoint group",
  allLabel = "All endpoints",
  className,
  hideLabel = false,
  disabled = false,
}: {
  id: string;
  value: string;
  onChange: (value: string) => void;
  label?: string;
  allLabel?: string;
  className?: string;
  hideLabel?: boolean;
  disabled?: boolean;
}) {
  const groups = useAsync(() => api.groups(), []);
  const items = (groups.data?.items ?? []).filter((g) => !g.archived);
  const select = (
    <Select
      id={id}
      value={value}
      disabled={disabled || groups.loading}
      onChange={(e) => onChange(e.target.value)}
      aria-label={hideLabel ? label : undefined}
    >
      <option value="">{groups.loading ? "Loading groups…" : allLabel}</option>
      {items.map((g) => (
        <option key={g.id} value={g.id}>
          {g.name}
          {g.builtin ? " (built-in computed)" : ` · ${g.mode} · ${g.member_count}`}
        </option>
      ))}
    </Select>
  );
  if (hideLabel) {
    return <div className={className}>{select}</div>;
  }
  return (
    <Field label={label} htmlFor={id} className={className}>
      {select}
    </Field>
  );
}
