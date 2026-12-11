'use client';

import { useState } from 'react';
import type { TrendPoint } from '@/lib/types';
import { formatCount, formatTime, parseTime } from '@/lib/format';
import { count, time, useClientSort, type SortSpec } from '@/lib/sort';
import { Table, Td, Th } from './Table';

// Categorical slots 1-3 of the chart palette (validated light and dark): the failure kinds stacked
// in every bar, always in this order.
export const series = [
  { key: 'handshake', label: 'Failed handshakes', color: 'var(--series-1)' },
  { key: 'auth', label: 'Failed authentication', color: 'var(--series-2)' },
  { key: 'authz', label: 'Refused commands', color: 'var(--series-3)' },
] as const;

// The table view's columns: points arrive oldest first.
const tableSort: SortSpec<TrendPoint> = {
  columns: {
    start: time<TrendPoint>((p) => parseTime(p.start)),
    handshake: count<TrendPoint>((p) => p.handshake),
    auth: count<TrendPoint>((p) => p.auth),
    authz: count<TrendPoint>((p) => p.authz),
    total: count<TrendPoint>((p) => p.total),
  },
  arrival: { key: 'start', dir: 'asc' },
};

const W = 720;
const H = 220;
const PAD = { left: 44, right: 8, top: 10, bottom: 26 };
const GAP = 2; // surface gap between stacked segments and between bars

function niceMax(v: number): number {
  if (v <= 0) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

function label(d: Date | undefined, bucket: string): string {
  if (!d) return '';
  const t = formatTime(d);
  return bucket === 'day' ? t.slice(0, 10) : t.slice(5, 16);
}

/**
 * TrendChart stacks failed handshakes, failed authentication and refused commands per bucket, with
 * a legend, a tooltip per bar, and a table view of the same numbers.
 */
export function TrendChart({ points, bucket }: { points: TrendPoint[]; bucket: string }) {
  const [hover, setHover] = useState<number | null>(null);
  const [asTable, setAsTable] = useState(false);
  const sort = useClientSort(tableSort);
  const total = points.reduce((s, p) => s + p.total, 0);
  const top = niceMax(Math.max(0, ...points.map((p) => p.total)));
  const plotW = W - PAD.left - PAD.right;
  const plotH = H - PAD.top - PAD.bottom;
  const step = points.length ? plotW / points.length : plotW;
  const barW = Math.max(1, step - GAP);
  const y = (v: number) => (v / top) * plotH;
  const hovered = hover !== null ? points[hover] : undefined;

  return (
    <figure className="viz-root space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <ul className="flex flex-wrap gap-4 text-xs text-ink-700 dark:text-ink-200" aria-label="Legend">
          {series.map((s) => (
            <li key={s.key} className="flex items-center gap-1.5">
              <span aria-hidden className="inline-block h-2.5 w-2.5 rounded-sm" style={{ background: s.color }} />
              {s.label}
            </li>
          ))}
        </ul>
        <button
          type="button"
          className="text-xs text-sky-700 underline dark:text-sky-400"
          onClick={() => setAsTable(!asTable)}
          aria-pressed={asTable}
        >
          {asTable ? 'Show chart' : 'Show as table'}
        </button>
      </div>
      {asTable ? (
        <Table caption="Failures per bucket">
          <thead>
            <tr>
              <Th sort={sort.th('start')}>Starting</Th>
              {series.map((s) => (
                <Th key={s.key} num sort={sort.th(s.key)}>
                  {s.label}
                </Th>
              ))}
              <Th num sort={sort.th('total')}>
                Total
              </Th>
            </tr>
          </thead>
          <tbody>
            {sort.apply(points).map((p) => (
              <tr key={p.start}>
                <Td>{formatTime(parseTime(p.start))}</Td>
                {series.map((s) => (
                  <Td key={s.key} num>
                    {formatCount(p[s.key])}
                  </Td>
                ))}
                <Td num>{formatCount(p.total)}</Td>
              </tr>
            ))}
          </tbody>
        </Table>
      ) : (
        <div className="relative">
          <svg
            viewBox={`0 0 ${W} ${H}`}
            className="h-auto w-full"
            role="img"
            aria-label={`Failures per ${bucket}: ${formatCount(total)} in ${points.length} ${bucket}s`}
            onMouseLeave={() => setHover(null)}
          >
            {[0, 0.5, 1].map((f) => (
              <g key={f}>
                <line
                  x1={PAD.left}
                  x2={W - PAD.right}
                  y1={PAD.top + plotH - f * plotH}
                  y2={PAD.top + plotH - f * plotH}
                  stroke="var(--grid)"
                  strokeWidth={1}
                />
                <text x={PAD.left - 6} y={PAD.top + plotH - f * plotH + 4} textAnchor="end" fontSize={11} fill="var(--text-secondary)">
                  {formatCount(f * top)}
                </text>
              </g>
            ))}
            {points.map((p, i) => {
              const x = PAD.left + i * step + GAP / 2;
              let base = PAD.top + plotH;
              return (
                <g key={p.start} onMouseEnter={() => setHover(i)}>
                  {/* the hit target is the whole column, wider than the marks */}
                  <rect x={PAD.left + i * step} y={PAD.top} width={step} height={plotH} fill="transparent" />
                  {series.map((s, k) => {
                    const v = p[s.key];
                    if (!v) return null;
                    // A segment above another leaves a surface gap under it.
                    const gap = base < PAD.top + plotH ? GAP : 0;
                    const segBottom = base - gap;
                    const h = Math.max(1, y(v) - gap);
                    base -= y(v);
                    const isTop = series.slice(k + 1).every((t) => !p[t.key]);
                    const r = isTop ? Math.min(4, barW / 2, h) : 0;
                    return (
                      <path
                        key={s.key}
                        d={roundedTop(x, segBottom, barW, h, r)}
                        fill={s.color}
                        opacity={hover === null || hover === i ? 1 : 0.55}
                      />
                    );
                  })}
                </g>
              );
            })}
            {points.length > 0 &&
              [0, Math.floor(points.length / 2), points.length - 1]
                .filter((v, i, a) => a.indexOf(v) === i)
                .map((i) => (
                  <text
                    key={i}
                    x={PAD.left + i * step + step / 2}
                    y={H - 8}
                    textAnchor={i === 0 ? 'start' : i === points.length - 1 ? 'end' : 'middle'}
                    fontSize={11}
                    fill="var(--text-secondary)"
                  >
                    {label(parseTime(points[i].start), bucket)}
                  </text>
                ))}
          </svg>
          {hovered && hover !== null && (
            <div
              role="tooltip"
              className="pointer-events-none absolute top-0 z-10 rounded-md border border-ink-200 bg-white px-2 py-1 text-xs shadow dark:border-ink-700 dark:bg-ink-900"
              style={{
                left: `${(Math.min(Math.max(PAD.left + hover * step, 0), W - 180) / W) * 100}%`,
              }}
            >
              <div className="font-medium">{formatTime(parseTime(hovered.start))}</div>
              {series.map((s) => (
                <div key={s.key} className="flex items-center gap-1.5">
                  <span aria-hidden className="inline-block h-2 w-2 rounded-sm" style={{ background: s.color }} />
                  {s.label}: {formatCount(hovered[s.key])}
                </div>
              ))}
              <div>Total: {formatCount(hovered.total)}</div>
            </div>
          )}
        </div>
      )}
    </figure>
  );
}

/** roundedTop is a bar from (x, bottom) up h, with its top corners rounded by r. */
function roundedTop(x: number, bottom: number, w: number, h: number, r: number): string {
  const top = bottom - h;
  if (r <= 0) return `M${x},${bottom}V${top}H${x + w}V${bottom}Z`;
  return `M${x},${bottom}V${top + r}Q${x},${top} ${x + r},${top}H${x + w - r}Q${x + w},${top} ${x + w},${top + r}V${bottom}Z`;
}
