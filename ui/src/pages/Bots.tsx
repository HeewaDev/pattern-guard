import type { Analytics, Range } from "@/lib/api";
import { RANGES, num, pct } from "@/lib/format";
import { BotScoreChart, StatTile, TopList } from "@/components/charts";
import { Panel } from "@/components/shell";
import { Loading } from "./Overview";

/** Bot scores: 1 means certainly automated, 99 certainly human (the behavioural engine). */
export function Bots({ analytics, range, refreshing }: { analytics: Analytics | null; range: Range; refreshing: boolean }) {
  if (!analytics) return <Loading />;
  const bins = analytics.bot_scores;
  const total = bins.reduce((a, b) => a + b, 0);
  const automated = (bins[0] ?? 0) + (bins[1] ?? 0) + (bins[2] ?? 0); // 1–30
  const likelyHuman = bins.slice(7).reduce((a, b) => a + b, 0); // 71–99
  const unsure = total - automated - likelyHuman;
  const rangeLong = RANGES.find((r) => r.id === range)?.long ?? range;
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <StatTile label="Likely automated" value={pct(automated, total)} sub={`${num(automated)} requests with a bot score of 1–30`} dim={refreshing} />
        <StatTile label="Uncertain" value={pct(unsure, total)} sub={`${num(unsure)} requests scored 31–70`} dim={refreshing} />
        <StatTile label="Likely human" value={pct(likelyHuman, total)} sub={`${num(likelyHuman)} requests scored 71–99`} dim={refreshing} />
      </div>
      <Panel
        title="Bot score distribution"
        description={`Requests by the behavioural engine's bot score, ${rangeLong}. 1 is certainly automated, 99 certainly human.`}
        dim={refreshing}
      >
        <BotScoreChart bins={bins} />
      </Panel>
      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Top user agents" description="What clients say they are (the score doesn't trust it)" dim={refreshing}>
          <TopList entries={analytics.top.user_agent} />
        </Panel>
        <Panel title="Top clients" dim={refreshing}>
          <TopList entries={analytics.top.ip} mono />
        </Panel>
      </div>
      <p className="text-[12px] text-muted-foreground">
        The score comes from behaviour (timing, sequences, route diversity, failures, shared evidence across clients), TLS fingerprints when the gateway terminates
        TLS, and solved challenges. A low score alone doesn't block: the thresholds in the engine config decide.
      </p>
    </div>
  );
}
