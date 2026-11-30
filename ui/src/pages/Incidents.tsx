import { useMemo } from "react";
import { AlertOctagon, AlertTriangle, Info } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import type { DecisionEvent } from "@/lib/api";
import { classLabel, clock, duration, layerLabel, num } from "@/lib/format";
import { StatTile } from "@/components/charts";

/** A quiet spell this long ends a client's incident. */
const GAP_SECS = 15 * 60;

type Severity = "high" | "medium" | "low";

export interface Incident {
  id: string;
  ip: string;
  country: string | null;
  start: number;
  end: number;
  events: DecisionEvent[];
  blocks: number;
  challenges: number;
  delays: number;
  layers: [string, number][];
  classes: string[];
  paths: string[];
  userAgents: string[];
  banned: boolean;
  enforced: boolean;
  severity: Severity;
}

const time = (e: DecisionEvent) => new Date(e.timestamp).getTime() / 1000;
const pathOf = (e: DecisionEvent) => (e.http.url ?? "").split("?")[0] ?? "";

/**
 * The latest mitigations grouped into incidents: one per client, split where the client
 * was quiet for 15 minutes. Severity: high when the client was banned, blocked five times
 * or more, or tried two kinds of attack; medium with any block; low otherwise.
 */
export function groupIncidents(events: DecisionEvent[]): Incident[] {
  const sorted = [...events].sort((a, b) => time(a) - time(b));
  const open = new Map<string, DecisionEvent[]>();
  const groups: DecisionEvent[][] = [];
  for (const e of sorted) {
    const cur = open.get(e.src_ip);
    const last = cur?.[cur.length - 1];
    if (cur && last && time(e) - time(last) <= GAP_SECS) {
      cur.push(e);
    } else {
      const g = [e];
      open.set(e.src_ip, g);
      groups.push(g);
    }
  }
  return groups
    .map((g) => {
      const first = g[0]!;
      const pg = g.map((e) => e.pattern_guard);
      const count = (a: string) => pg.filter((p) => p.action === a).length;
      const layerCounts = new Map<string, number>();
      for (const p of pg) layerCounts.set(p.layer, (layerCounts.get(p.layer) ?? 0) + 1);
      const classes = [...new Set(pg.flatMap((p) => p.waf.map((w) => w.class)))];
      const banned = pg.some((p) => p.reasons.some((r) => r.startsWith("banned for") || r.startsWith("gateway:ban")) || p.layer === "trap");
      const blocks = count("block");
      const severity: Severity = banned || blocks >= 5 || classes.length >= 2 ? "high" : blocks > 0 ? "medium" : "low";
      return {
        id: `${first.src_ip}@${first.timestamp}`,
        ip: first.src_ip,
        country: first.pattern_guard.country ?? null,
        start: time(first),
        end: time(g[g.length - 1]!),
        events: g,
        blocks,
        challenges: count("challenge"),
        delays: count("delay"),
        layers: [...layerCounts.entries()].sort((a, b) => b[1] - a[1]),
        classes,
        paths: [...new Set(g.map(pathOf))],
        userAgents: [...new Set(g.map((e) => e.http.http_user_agent ?? "").filter(Boolean))],
        banned,
        enforced: pg.some((p) => p.enforced),
        severity,
      };
    })
    .sort((a, b) => b.end - a.end);
}

const SEVERITY: Record<Severity, { label: string; icon: typeof Info; color: string }> = {
  high: { label: "High", icon: AlertOctagon, color: "var(--critical)" },
  medium: { label: "Medium", icon: AlertTriangle, color: "var(--warning)" },
  low: { label: "Low", icon: Info, color: "var(--muted-foreground)" },
};

function SeverityMark({ s }: { s: Severity }) {
  const { label, icon: Icon, color } = SEVERITY[s];
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap font-medium">
      <Icon className="size-4" style={{ color }} aria-hidden />
      {label}
    </span>
  );
}

export function Incidents({
  events,
  refreshing,
  onOpen,
}: {
  events: DecisionEvent[] | null;
  refreshing: boolean;
  onOpen: (ip: string) => void;
}) {
  const incidents = useMemo(() => groupIncidents(events ?? []), [events]);
  const high = incidents.filter((i) => i.severity === "high").length;
  const banned = new Set(incidents.filter((i) => i.banned).map((i) => i.ip)).size;
  const classes = new Set(incidents.flatMap((i) => i.classes)).size;
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile label="Incidents" value={num(incidents.length)} sub="clients with mitigations, split by 15 quiet minutes" dim={refreshing} />
        <StatTile label="High severity" tone="block" value={num(high)} sub="banned, 5+ blocks or several attack kinds" dim={refreshing} />
        <StatTile label="Clients banned" value={num(banned)} sub="by a trap, repeated blocks or decoys" dim={refreshing} />
        <StatTile label="Attack kinds" value={num(classes)} sub="WAF classes across incidents" dim={refreshing} />
      </div>
      <div className={`overflow-x-auto rounded-lg border bg-card transition-opacity ${refreshing ? "opacity-80" : ""}`}>
        <table className="w-full text-[13px]">
          <thead className="border-b text-left text-[12px] text-muted-foreground">
            <tr>
              <th className="px-3 py-2 font-medium">Severity</th>
              <th className="px-3 py-2 font-medium">Client</th>
              <th className="px-3 py-2 font-medium">When</th>
              <th className="px-3 py-2 text-right font-medium">Mitigated</th>
              <th className="px-3 py-2 font-medium">How</th>
              <th className="px-3 py-2 font-medium">Attacks</th>
              <th className="px-3 py-2 font-medium">Paths</th>
              <th className="px-3 py-2 font-medium">Outcome</th>
            </tr>
          </thead>
          <tbody>
            {incidents.map((i) => (
              <tr
                key={i.id}
                tabIndex={0}
                className="cursor-pointer border-b align-top last:border-0 hover:bg-muted/60 focus-visible:bg-muted/60 focus-visible:outline-none"
                onClick={() => onOpen(i.ip)}
                onKeyDown={(k) => k.key === "Enter" && onOpen(i.ip)}
                title="Open this client's events"
              >
                <td className="px-3 py-2.5"><SeverityMark s={i.severity} /></td>
                <td className="whitespace-nowrap px-3 py-2.5">
                  <div className="font-mono text-[12.5px]">{i.ip}</div>
                  <div className="max-w-56 truncate text-[11.5px] text-muted-foreground" title={i.userAgents.join("\n")}>
                    {[i.country, i.userAgents[0]].filter(Boolean).join(" · ") || "—"}
                  </div>
                </td>
                <td className="whitespace-nowrap px-3 py-2.5 tabular">
                  <div>
                    {clock(new Date(i.start * 1000).toISOString())}
                    {i.end - i.start >= 1 && <>–{clock(new Date(i.end * 1000).toISOString())}</>}
                  </div>
                  <div className="text-[11.5px] text-muted-foreground">{i.end - i.start >= 1 ? duration(i.end - i.start) : "under a second"}</div>
                </td>
                <td className="px-3 py-2.5 text-right tabular">
                  <div className="font-medium">{num(i.events.length)}</div>
                  <div className="text-[11.5px] text-muted-foreground">
                    {[i.blocks && `${i.blocks} blocked`, i.challenges && `${i.challenges} challenged`, i.delays && `${i.delays} delayed`].filter(Boolean).join(" · ")}
                  </div>
                </td>
                <td className="px-3 py-2.5">
                  <div className="flex max-w-64 flex-wrap gap-1">
                    {i.layers.slice(0, 3).map(([l, n]) => (
                      <Badge key={l} variant="secondary" className="font-normal">{layerLabel(l)}{n > 1 ? ` ×${n}` : ""}</Badge>
                    ))}
                  </div>
                </td>
                <td className="px-3 py-2.5">
                  <div className="flex max-w-64 flex-wrap gap-1">
                    {i.classes.length ? i.classes.map((c) => <Badge key={c} variant="outline" className="font-normal">{classLabel(c)}</Badge>) : <span className="text-muted-foreground">—</span>}
                  </div>
                </td>
                <td className="px-3 py-2.5">
                  <div className="max-w-56 truncate font-mono text-[12px]" title={i.paths.join("\n")}>{i.paths[0]}</div>
                  {i.paths.length > 1 && <div className="text-[11.5px] text-muted-foreground">and {i.paths.length - 1} more</div>}
                </td>
                <td className="whitespace-nowrap px-3 py-2.5">
                  {i.banned ? <span className="font-medium">Banned</span> : i.blocks ? "Blocked" : "Challenged"}
                  {!i.enforced && <div className="text-[11.5px] text-muted-foreground">detect mode: logged only</div>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {events && !incidents.length && <p className="px-4 py-10 text-center text-[13px] text-muted-foreground">No incidents: nothing was blocked, challenged or delayed lately.</p>}
      </div>
      <p className="text-[12px] text-muted-foreground">Built from the latest 500 mitigations. Click an incident for its events.</p>
    </div>
  );
}
