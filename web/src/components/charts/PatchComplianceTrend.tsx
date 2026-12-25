import { useId } from "react";
import type { PatchMetricTrendPoint } from "../../lib/api";
import { formatDate } from "../../lib/format";
import { chartColors } from "./chartTheme";

/**
 * 30-day patch compliance trend rendered only from real stored daily snapshots.
 * Points without a compliance percentage (no fresh eligible denominator) are
 * gaps, never plotted as zero. A text table carries the same numbers so nothing
 * depends on colour or hover.
 */
export function PatchComplianceTrend({ points }: { points: PatchMetricTrendPoint[] }) {
  const gradientId = useId().replace(/[^a-zA-Z0-9_-]/g, "");
  const width = 760;
  const height = 220;
  const left = 44;
  const right = 18;
  const top = 16;
  const bottom = 34;
  const innerW = width - left - right;
  const innerH = height - top - bottom;
  const ordered = [...points].sort((a, b) => a.date.localeCompare(b.date));
  const numeric = ordered.filter((p) => p.compliance_percent !== null && Number.isFinite(p.compliance_percent));
  const xFor = (i: number) => left + (ordered.length <= 1 ? innerW / 2 : (i / (ordered.length - 1)) * innerW);
  const yFor = (value: number) => top + innerH - (Math.max(0, Math.min(100, value)) / 100) * innerH;
  // Build line segments, breaking at missing (unknown/not-assessed) values.
  const segments: { x: number; y: number }[][] = [];
  let current: { x: number; y: number }[] = [];
  ordered.forEach((p, i) => {
    if (p.compliance_percent === null || !Number.isFinite(p.compliance_percent)) {
      if (current.length > 0) {
        segments.push(current);
        current = [];
      }
      return;
    }
    current.push({ x: xFor(i), y: yFor(p.compliance_percent) });
  });
  if (current.length > 0) segments.push(current);
  const last = numeric.length ? numeric[numeric.length - 1].compliance_percent ?? 0 : null;
  const ariaLabel =
    numeric.length > 0
      ? `Patch compliance trend with ${ordered.length} stored daily snapshots from ${ordered[0].date} to ${ordered[ordered.length - 1].date}; latest compliance is ${last?.toFixed(1)} percent.`
      : `Patch compliance trend with ${ordered.length} stored daily snapshots; no stored snapshot has a compliance percentage.`;

  return (
    <div className="min-w-0 max-w-full space-y-3">
      <div className="min-w-0 max-w-full overflow-x-auto">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          role="img"
          aria-label={ariaLabel}
          className="h-auto w-full min-w-[34rem]"
        >
          <title>{ariaLabel}</title>
          <defs>
            <linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={chartColors.total} stopOpacity="0.24" />
              <stop offset="100%" stopColor={chartColors.total} stopOpacity="0.02" />
            </linearGradient>
          </defs>
          {[0, 25, 50, 75, 100].map((tick) => (
            <g key={tick}>
              <line
                x1={left}
                x2={width - right}
                y1={yFor(tick)}
                y2={yFor(tick)}
                stroke="var(--chart-grid)"
                strokeWidth="1"
              />
              <text x={left - 8} y={yFor(tick) + 4} textAnchor="end" fontSize="10" fill="var(--fg-muted)">
                {tick}%
              </text>
            </g>
          ))}
          {segments.map((seg, idx) => (
            <g key={idx}>
              {seg.length > 1 ? (
                <path
                  d={`${seg.map((p, i) => `${i === 0 ? "M" : "L"} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(" ")}`}
                  fill="none"
                  stroke={chartColors.total}
                  strokeWidth="2.5"
                  strokeLinejoin="round"
                  strokeLinecap="round"
                />
              ) : null}
              {seg.map((p, i) => (
                <circle key={i} cx={p.x} cy={p.y} r="4" fill="var(--surface)" stroke={chartColors.total} strokeWidth="2" />
              ))}
            </g>
          ))}
          {segments.length === 1 && segments[0].length > 1 ? (
            <path
              d={`${segments[0].map((p, i) => `${i === 0 ? "M" : "L"} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(" ")} L ${segments[0][segments[0].length - 1].x.toFixed(1)} ${(top + innerH).toFixed(1)} L ${segments[0][0].x.toFixed(1)} ${(top + innerH).toFixed(1)} Z`}
              fill={`url(#${gradientId})`}
            />
          ) : null}
          {ordered.map((p, i) => (
            <text
              key={`${p.date}-${i}`}
              x={xFor(i)}
              y={height - 10}
              textAnchor={ordered.length > 1 && i === ordered.length - 1 ? "end" : ordered.length > 1 && i === 0 ? "start" : "middle"}
              fontSize="10"
              fill="var(--fg-muted)"
            >
              {p.date.slice(5)}
            </text>
          ))}
        </svg>
      </div>
      {numeric.length === 0 ? (
        <p className="text-sm text-muted">
          Stored snapshots exist, but none had a fresh eligible denominator, so there is no compliance percentage to
          chart. Unknown is not plotted as zero.
        </p>
      ) : null}
      <details className="text-xs text-muted">
        <summary className="cursor-pointer font-semibold text-accent underline-offset-2 hover:underline">
          View stored snapshot values ({ordered.length})
        </summary>
        <div className="mt-2 overflow-x-auto">
          <table className="w-full min-w-[26rem] border-collapse text-xs">
            <caption className="sr-only">Stored daily patch compliance snapshots</caption>
            <thead>
              <tr className="border-b border-border text-left uppercase tracking-wide text-muted">
                <th scope="col" className="py-1.5 pr-3">Date</th>
                <th scope="col" className="py-1.5 pr-3">Compliance</th>
                <th scope="col" className="py-1.5 pr-3">Compliant</th>
                <th scope="col" className="py-1.5">Denominator</th>
              </tr>
            </thead>
            <tbody>
              {ordered.map((p) => (
                <tr key={p.date} className="border-b border-border/60">
                  <td className="py-1.5 pr-3">{formatDate(p.captured_at || `${p.date}T00:00:00Z`)}</td>
                  <td className="num py-1.5 pr-3">
                    {p.compliance_percent === null ? "Not assessed" : `${p.compliance_percent.toFixed(1)}%`}
                  </td>
                  <td className="num py-1.5 pr-3">{p.compliant_endpoints}</td>
                  <td className="num py-1.5">{p.denominator}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </div>
  );
}
