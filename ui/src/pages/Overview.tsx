import type { Analytics, Range, Summary } from "@/lib/api";
import { ACTION_SERIES, RANGES, classLabel, layerLabel, ms, num, pct } from "@/lib/format";
import { RankedBars, SeriesLegend, SeriesTable, StatTile, TopList, TrafficChart } from "@/components/charts";
import { Panel } from "@/components/shell";

export function Overview({
  analytics,
  summary,
  range,
  refreshing,
  onFilter,
}: {
  analytics: Analytics | null;
  summary: Summary | null;
  range: Range;
  refreshing: boolean;
  onFilter: (q: string) => void;
}) {
  if (!analytics) return <Loading />;
  const t = analytics.totals;
  const a = t.actions;
  const mitigated = a.block + a.challenge;
  const served = a.allow + a.warn + a.delay;
  const detect = summary?.mode === "detect";
  const rangeLong = RANGES.find((r) => r.id === range)?.long ?? range;
  // over the range, or since the gateway started when that is shorter
  const window = Math.max(1, Math.min(analytics.range_secs, summary?.uptime_secs ?? analytics.range_secs));
  const perSec = t.requests / window;
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile label="Requests" value={num(t.requests)} sub={`${perSec >= 1 ? perSec.toFixed(1) : perSec.toFixed(3)}/s average`} dim={refreshing} />
        <StatTile
          label={detect ? "Would be mitigated" : "Mitigated"}
          tone="block"
          value={num(mitigated)}
          sub={`${pct(mitigated, t.requests)} of requests${detect ? " · not enforced" : ""}`}
          dim={refreshing}
        />
        <StatTile label="Served by origin" tone="allow" value={num(served)} sub={`${pct(served, t.requests)} of requests`} dim={refreshing} />
        <StatTile
          label="Decision time"
          value={ms(analytics.decision_ms.p95)}
          sub={`p95 · p50 ${ms(analytics.decision_ms.p50)} · p99 ${ms(analytics.decision_ms.p99)}`}
          dim={refreshing}
        />
      </div>

      <Panel
        title="Traffic"
        description={`Requests by what the gateway decided, ${rangeLong}`}
        actions={<SeriesLegend items={ACTION_SERIES.map((s) => ({ label: s.label, color: s.color, value: num(s.key === "allow" ? a.allow + a.warn : a[s.key]) }))} />}
        dim={refreshing}
      >
        <TrafficChart series={analytics.series} range={range} />
        <SeriesTable series={analytics.series} range={range} />
      </Panel>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Mitigations by layer" description="Which part of the gateway blocked, challenged or delayed" dim={refreshing}>
          <RankedBars items={Object.entries(analytics.layers)} label={layerLabel} color="var(--chart-block)" empty="Nothing mitigated in this period" />
        </Panel>
        <Panel title="WAF attack classes" description="The strongest finding of each request the WAF flagged" dim={refreshing}>
          <RankedBars items={Object.entries(analytics.waf_classes)} label={classLabel} color="var(--chart-challenge)" empty="No WAF findings in this period" />
        </Panel>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Top clients" description="By requests; click one for its events" dim={refreshing}>
          <TopList entries={analytics.top.ip} mono onPick={onFilter} />
        </Panel>
        <Panel title="Top countries" description={summary && !summary.features.geo ? "Needs a geo database ([geo])" : "By requests"} dim={refreshing}>
          <TopList entries={analytics.top.country} />
        </Panel>
        <Panel title="Top paths" description="As route templates; click one for its events" dim={refreshing}>
          <TopList entries={analytics.top.path} mono onPick={onFilter} />
        </Panel>
        <Panel title="Top user agents" dim={refreshing}>
          <TopList entries={analytics.top.user_agent} />
        </Panel>
      </div>

      <Panel title="Responses by status class" description="What clients received (the gateway's own answers included)" dim={refreshing}>
        <RankedBars items={Object.entries(t.status)} />
      </Panel>
    </div>
  );
}

export function Loading() {
  return (
    <div className="grid gap-3 lg:grid-cols-4" aria-busy="true">
      {[0, 1, 2, 3].map((i) => (
        <div key={i} className="h-28 animate-pulse rounded-lg border bg-card" />
      ))}
      <div className="h-80 animate-pulse rounded-lg border bg-card lg:col-span-4" />
    </div>
  );
}
