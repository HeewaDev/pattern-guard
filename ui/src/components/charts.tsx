import { useMemo, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Point, Range, TopEntry } from "@/lib/api";
import { ACTION_SERIES, num, pct, timeFull, timeTick } from "@/lib/format";
import { cn } from "@/lib/utils";

const axisTick = { fill: "var(--muted-foreground)", fontSize: 11 };

/** A stat tile: label, value, an optional sub-line. Proportional figures (not tabular). */
export function StatTile({
  label,
  value,
  sub,
  tone,
  dim,
}: {
  label: string;
  value: string;
  sub?: React.ReactNode;
  tone?: "block" | "challenge" | "allow";
  dim?: boolean;
}) {
  return (
    <div className={cn("rounded-lg border bg-card p-4 transition-opacity", dim && "opacity-60")}>
      <div className="flex items-center gap-2 text-[13px] text-muted-foreground">
        {tone && <span className="size-2 rounded-full" style={{ background: `var(--chart-${tone})` }} aria-hidden />}
        {label}
      </div>
      <div className="mt-1 text-[26px] font-semibold leading-tight tracking-tight">{value}</div>
      <div className="mt-1 min-h-5 text-[12.5px] text-muted-foreground">{sub}</div>
    </div>
  );
}

/** Legend for a stacked chart: swatches mirror the marks (rects), with each series' total. */
export function SeriesLegend({ items }: { items: { label: string; color: string; value?: string }[] }) {
  return (
    <ul className="flex flex-wrap gap-x-5 gap-y-1 text-[12.5px]">
      {items.map((i) => (
        <li key={i.label} className="flex items-center gap-2">
          <span className="h-2.5 w-2.5 rounded-[2px]" style={{ background: i.color }} aria-hidden />
          <span className="text-muted-foreground">{i.label}</span>
          {i.value !== undefined && <span className="font-medium tabular">{i.value}</span>}
        </li>
      ))}
    </ul>
  );
}

interface TipRow {
  label: string;
  color: string;
  value: number;
}

function ChartTip({ title, rows, total }: { title: string; rows: TipRow[]; total?: number }) {
  return (
    <div className="min-w-44 rounded-md border bg-popover px-3 py-2 text-[12.5px] shadow-md">
      <div className="mb-1.5 text-muted-foreground">{title}</div>
      <ul className="space-y-1">
        {rows.map((r) => (
          <li key={r.label} className="flex items-center gap-2">
            <span className="h-0.5 w-3 rounded-full" style={{ background: r.color }} aria-hidden />
            <span className="font-semibold tabular">{num(r.value)}</span>
            <span className="text-muted-foreground">{r.label}</span>
          </li>
        ))}
      </ul>
      {total !== undefined && (
        <div className="mt-1.5 border-t pt-1.5 text-muted-foreground">
          <span className="font-semibold text-foreground tabular">{num(total)}</span> requests
        </div>
      )}
    </div>
  );
}

/**
 * Requests over time, stacked by action (allowed, delayed, challenged, blocked; warnings
 * count as allowed). `only` limits it to some actions (the mitigations).
 */
export function TrafficChart({
  series,
  range,
  height = 260,
  only,
}: {
  series: Point[];
  range: Range;
  height?: number;
  only?: ("allow" | "delay" | "challenge" | "block")[];
}) {
  const shown = ACTION_SERIES.filter((s) => !only || only.includes(s.key));
  const data = useMemo(() => series.map((p) => ({ ...p, allow: p.allow + p.warn })), [series]);
  return (
    <div style={{ height }} className="w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 8, right: 4, bottom: 0, left: -12 }} barCategoryGap={1}>
          <CartesianGrid vertical={false} stroke="var(--grid)" />
          <XAxis
            dataKey="t"
            tickFormatter={(t: number) => timeTick(t, range)}
            tick={axisTick}
            tickLine={false}
            axisLine={{ stroke: "var(--axis)" }}
            minTickGap={36}
          />
          <YAxis tick={axisTick} tickLine={false} axisLine={false} tickFormatter={(v: number) => num(v)} allowDecimals={false} width={48} />
          <Tooltip
            cursor={{ fill: "var(--muted)", opacity: 0.6 }}
            content={({ active, payload, label }) => {
              if (!active || !payload?.length) return null;
              const p = payload[0]?.payload as (typeof data)[number] | undefined;
              if (!p) return null;
              return (
                <ChartTip
                  title={timeFull(Number(label))}
                  rows={[...shown].reverse().map((s) => ({ label: s.label, color: s.color, value: p[s.key] }))}
                  total={only ? undefined : p.requests}
                />
              );
            }}
          />
          {shown.map((s, i) => (
            <Bar
              key={s.key}
              dataKey={s.key}
              stackId="a"
              fill={s.color}
              stroke="var(--card)"
              strokeWidth={1}
              maxBarSize={24}
              radius={i === shown.length - 1 ? [3, 3, 0, 0] : 0}
              isAnimationActive={false}
            />
          ))}
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

/** A ranked list as thin horizontal bars, one series (one colour), value at the tip. */
export function RankedBars({
  items,
  label = (k) => k,
  color = "var(--chart-allow)",
  empty = "Nothing in this period",
  max: maxItems = 8,
}: {
  items: [string, number][];
  label?: (k: string) => string;
  color?: string;
  empty?: string;
  max?: number;
}) {
  const rows = items.filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]).slice(0, maxItems);
  if (!rows.length) return <p className="py-6 text-center text-[13px] text-muted-foreground">{empty}</p>;
  const max = rows[0]?.[1] ?? 1;
  const total = items.reduce((a, [, v]) => a + v, 0);
  return (
    <ul className="space-y-2.5">
      {rows.map(([k, v]) => (
        <li key={k} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1" title={`${label(k)}: ${num(v)}`}>
          <span className="truncate text-[13px]">{label(k)}</span>
          <span className="text-[12.5px] tabular">
            <span className="font-medium">{num(v)}</span>
            <span className="ml-1.5 text-muted-foreground">{pct(v, total, 0)}</span>
          </span>
          <div className="col-span-2 h-1.5 rounded-full bg-muted">
            <div className="h-full rounded-full" style={{ width: `${Math.max(1.5, (100 * v) / max)}%`, background: color }} />
          </div>
        </li>
      ))}
    </ul>
  );
}

/**
 * A top list: key, requests, and how many of them were mitigated (blocked or
 * challenged). Counts are lower bounds (space-saving counters, see analytics.rs).
 */
export function TopList({ entries, mono, empty, onPick }: { entries: TopEntry[]; mono?: boolean; empty?: string; onPick?: (k: string) => void }) {
  if (!entries.length) return <p className="py-6 text-center text-[13px] text-muted-foreground">{empty ?? "Nothing in this period"}</p>;
  const max = entries[0]?.count ?? 1;
  return (
    <table className="w-full text-[13px]">
      <thead className="text-[11.5px] text-muted-foreground">
        <tr>
          <th className="pb-1 text-left font-normal"><span className="sr-only">Name</span></th>
          <th className="pb-1 text-right font-normal">Requests</th>
          <th className="pb-1 pl-3 text-right font-normal">Mitigated</th>
        </tr>
      </thead>
      <tbody>
        {entries.map((e) => (
          <tr
            key={e.key}
            className={cn("group border-b last:border-0", onPick && "cursor-pointer hover:bg-muted/60")}
            onClick={onPick ? () => onPick(e.key) : undefined}
          >
            <td className="max-w-0 py-2 pr-3">
              <div className={cn("truncate", mono && "font-mono text-[12.5px]")} title={e.key}>
                {e.key}
              </div>
              <div className="mt-1 h-1 rounded-full bg-muted">
                <div className="h-full rounded-full bg-[var(--chart-allow)]" style={{ width: `${Math.max(1.5, (100 * e.count) / max)}%` }} />
              </div>
            </td>
            <td className="w-16 py-2 text-right align-top font-medium tabular">{num(e.count)}</td>
            <td className="w-20 whitespace-nowrap py-2 pl-3 text-right align-top text-muted-foreground tabular">
              {e.mitigated > 0 ? (
                <span className="inline-flex items-center gap-1.5" title={`${num(e.mitigated)} of ${num(e.count)} blocked or challenged`}>
                  <span className="size-1.5 rounded-full bg-[var(--chart-block)]" aria-hidden />
                  {pct(e.mitigated, e.count, 0)}
                </span>
              ) : (
                "—"
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/** Bot score distribution: 10 bins from 1 (automated) to 99 (human), one series. */
export function BotScoreChart({ bins, height = 220 }: { bins: number[]; height?: number }) {
  const data = bins.map((n, i) => ({ bin: i === 9 ? "91–99" : `${i * 10 + 1}–${i * 10 + 10}`, n }));
  const total = bins.reduce((a, b) => a + b, 0);
  return (
    <div>
      <div style={{ height }}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 8, right: 4, bottom: 0, left: -12 }} barCategoryGap="22%">
            <CartesianGrid vertical={false} stroke="var(--grid)" />
            <XAxis dataKey="bin" tick={axisTick} tickLine={false} axisLine={{ stroke: "var(--axis)" }} interval={0} />
            <YAxis tick={axisTick} tickLine={false} axisLine={false} tickFormatter={(v: number) => num(v)} allowDecimals={false} width={48} />
            <Tooltip
              cursor={{ fill: "var(--muted)", opacity: 0.6 }}
              content={({ active, payload }) => {
                const p = active ? (payload?.[0]?.payload as { bin: string; n: number } | undefined) : undefined;
                if (!p) return null;
                return (
                  <div className="rounded-md border bg-popover px-3 py-2 text-[12.5px] shadow-md">
                    <div className="text-muted-foreground">Bot score {p.bin}</div>
                    <div>
                      <span className="font-semibold tabular">{num(p.n)}</span>{" "}
                      <span className="text-muted-foreground">requests · {pct(p.n, total)}</span>
                    </div>
                  </div>
                );
              }}
            />
            <Bar dataKey="n" fill="var(--chart-allow)" maxBarSize={24} radius={[4, 4, 0, 0]} isAnimationActive={false} />
          </BarChart>
        </ResponsiveContainer>
      </div>
      <div className="mt-1 flex justify-between pl-9 text-[11.5px] text-muted-foreground">
        <span>← Automated</span>
        <span>Human →</span>
      </div>
    </div>
  );
}

/** A table view of a time series (every chart's values without hovering). */
export function SeriesTable({ series, range }: { series: Point[]; range: Range }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="mt-3">
      <button type="button" className="text-[12.5px] text-muted-foreground underline-offset-4 hover:underline" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
        {open ? "Hide table" : "Show as table"}
      </button>
      {open && (
        <div className="mt-2 max-h-72 overflow-auto rounded-md border">
          <table className="w-full text-[12.5px] tabular">
            <thead className="sticky top-0 bg-muted text-muted-foreground">
              <tr>
                <th className="px-3 py-1.5 text-left font-medium">Time</th>
                <th className="px-3 py-1.5 text-right font-medium">Requests</th>
                {ACTION_SERIES.map((s) => (
                  <th key={s.key} className="px-3 py-1.5 text-right font-medium">
                    {s.label}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {[...series].reverse().map((p) => (
                <tr key={p.t} className="border-t">
                  <td className="px-3 py-1">{range === "7d" ? timeFull(p.t) : timeTick(p.t, range)}</td>
                  <td className="px-3 py-1 text-right">{num(p.requests)}</td>
                  <td className="px-3 py-1 text-right">{num(p.allow + p.warn)}</td>
                  <td className="px-3 py-1 text-right">{num(p.delay)}</td>
                  <td className="px-3 py-1 text-right">{num(p.challenge)}</td>
                  <td className="px-3 py-1 text-right">{num(p.block)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
