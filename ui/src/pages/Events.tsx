import { useMemo, useState } from "react";
import { Copy, Search, X } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import type { Action, Analytics, DecisionEvent, Range, WafFinding } from "@/lib/api";
import { ACTION_LABEL, ACTION_SERIES, RANGES, classLabel, clock, layerLabel, num } from "@/lib/format";
import { SeriesLegend, TrafficChart } from "@/components/charts";
import { Panel } from "@/components/shell";
import { cn } from "@/lib/utils";

const ACTION_DOT: Record<Action, string> = {
  allow: "var(--chart-allow)",
  warn: "var(--chart-allow)",
  delay: "var(--chart-delay)",
  challenge: "var(--chart-challenge)",
  block: "var(--chart-block)",
};

export function ActionBadge({ action, enforced }: { action: Action; enforced: boolean }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <span className="size-2 rounded-full" style={{ background: ACTION_DOT[action] }} aria-hidden />
      <span className="font-medium">{ACTION_LABEL[action]}</span>
      {!enforced && <span className="text-[11.5px] text-muted-foreground">(logged only)</span>}
    </span>
  );
}

function haystack(e: DecisionEvent): string {
  const pg = e.pattern_guard;
  return [e.src_ip, e.http.url, e.http.http_method, e.http.hostname, pg.layer, layerLabel(pg.layer), pg.action, pg.request_id, pg.country, ...pg.reasons, ...pg.waf.map((w) => w.class)]
    .join(" ")
    .toLowerCase();
}

export function Events({
  events,
  analytics,
  range,
  refreshing,
  query,
  setQuery,
}: {
  events: DecisionEvent[] | null;
  analytics: Analytics | null;
  range: Range;
  refreshing: boolean;
  query: string;
  setQuery: (q: string) => void;
}) {
  const [action, setAction] = useState<string>("all");
  const [layer, setLayer] = useState<string>("all");
  const [open, setOpen] = useState<DecisionEvent | null>(null);
  const layers = useMemo(() => [...new Set((events ?? []).map((e) => e.pattern_guard.layer))].sort(), [events]);
  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (events ?? []).filter(
      (e) =>
        (action === "all" || e.pattern_guard.action === action) &&
        (layer === "all" || e.pattern_guard.layer === layer) &&
        (!q || haystack(e).includes(q)),
    );
  }, [events, action, layer, query]);
  const a = analytics?.totals.actions;
  const rangeLong = RANGES.find((r) => r.id === range)?.long ?? range;

  return (
    <div className="space-y-4">
      <Panel
        title="Mitigated requests"
        description={`Blocks, challenges and delays, ${rangeLong}`}
        actions={
          a && (
            <SeriesLegend
              items={ACTION_SERIES.filter((s) => s.key !== "allow").map((s) => ({ label: s.label, color: s.color, value: num(a[s.key]) }))}
            />
          )
        }
        dim={refreshing}
      >
        {analytics ? <TrafficChart series={analytics.series} range={range} only={["delay", "challenge", "block"]} height={180} /> : <div className="h-44" />}
      </Panel>

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-60 flex-1 sm:max-w-sm">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
          <Input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="IP, path, request id, reason…" className="pl-8" aria-label="Search events" />
          {query && (
            <button type="button" className="absolute right-2 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground" onClick={() => setQuery("")} aria-label="Clear search">
              <X className="size-4" />
            </button>
          )}
        </div>
        <ToggleGroup type="single" variant="outline" size="sm" value={action} onValueChange={(v) => setAction(v || "all")} aria-label="Action">
          <ToggleGroupItem value="all" className="px-2.5 text-[12.5px]">All</ToggleGroupItem>
          <ToggleGroupItem value="block" className="px-2.5 text-[12.5px]">Blocked</ToggleGroupItem>
          <ToggleGroupItem value="challenge" className="px-2.5 text-[12.5px]">Challenged</ToggleGroupItem>
          <ToggleGroupItem value="delay" className="px-2.5 text-[12.5px]">Delayed</ToggleGroupItem>
        </ToggleGroup>
        <Select value={layer} onValueChange={setLayer}>
          <SelectTrigger size="sm" className="w-44" aria-label="Layer">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All layers</SelectItem>
            {layers.map((l) => (
              <SelectItem key={l} value={l}>
                {layerLabel(l)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <span className="text-[12.5px] text-muted-foreground tabular">
          {events ? (shown.length === events.length ? `${num(events.length)} latest` : `${num(shown.length)} of ${num(events.length)}`) : ""}
        </span>
      </div>

      <div className={cn("overflow-x-auto rounded-lg border bg-card transition-opacity", refreshing && "opacity-80")}>
        <table className="w-full text-[13px]">
          <thead className="border-b text-left text-[12px] text-muted-foreground">
            <tr>
              <th className="px-3 py-2 font-medium">Time</th>
              <th className="px-3 py-2 font-medium">Action</th>
              <th className="px-3 py-2 font-medium">Layer</th>
              <th className="px-3 py-2 font-medium">Client</th>
              <th className="px-3 py-2 font-medium">Request</th>
              <th className="px-3 py-2 text-right font-medium">Status</th>
              <th className="px-3 py-2 font-medium">Reason</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((e) => (
              <tr
                key={e.pattern_guard.request_id}
                tabIndex={0}
                className="cursor-pointer border-b last:border-0 hover:bg-muted/60 focus-visible:bg-muted/60 focus-visible:outline-none"
                onClick={() => setOpen(e)}
                onKeyDown={(k) => {
                  if (k.key === "Enter" || k.key === " ") {
                    k.preventDefault();
                    setOpen(e);
                  }
                }}
              >
                <td className="whitespace-nowrap px-3 py-2 text-muted-foreground tabular" title={e.timestamp}>{clock(e.timestamp)}</td>
                <td className="px-3 py-2"><ActionBadge action={e.pattern_guard.action} enforced={e.pattern_guard.enforced} /></td>
                <td className="whitespace-nowrap px-3 py-2">{layerLabel(e.pattern_guard.layer)}</td>
                <td className="whitespace-nowrap px-3 py-2 font-mono text-[12.5px]">
                  {e.src_ip}
                  {e.pattern_guard.country && <span className="ml-1.5 font-sans text-[11.5px] text-muted-foreground">{e.pattern_guard.country}</span>}
                </td>
                <td className="max-w-[28rem] truncate px-3 py-2 font-mono text-[12.5px]" title={`${e.http.http_method ?? ""} ${e.http.url ?? ""}`}>
                  <span className="text-muted-foreground">{e.http.http_method}</span> {e.http.url}
                </td>
                <td className="px-3 py-2 text-right tabular">{e.http.status}</td>
                <td className="max-w-[22rem] truncate px-3 py-2 text-muted-foreground" title={e.pattern_guard.reasons.join("\n")}>
                  {e.pattern_guard.reasons[0]}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {events && !shown.length && (
          <p className="px-4 py-10 text-center text-[13px] text-muted-foreground">
            {events.length ? "No events match these filters." : "No blocks, challenges or delays yet. Allowed requests are in the decision log, not here."}
          </p>
        )}
      </div>
      <p className="text-[12px] text-muted-foreground">The latest 500 blocks, challenges and delays, kept in memory. Every request is in the decision log ([log] decisions).</p>

      <EventSheet event={open} onClose={() => setOpen(null)} />
    </div>
  );
}

/** The `[[waf.exclusions]]` entry that leaves this finding's indicators out at its
 *  location on this request's path. TOML basic strings take JSON's escapes. */
export function exclusionToml(e: DecisionEvent, f: WafFinding): string {
  const path = (e.http.url ?? "/").split("?")[0] || "/";
  const q = (s: string) => JSON.stringify(s);
  return [
    "[[waf.exclusions]]",
    `name = ${q(`${f.class} at ${f.location} on ${path}`)}`,
    `paths = [${q(path)}]`,
    `locations = [${q(f.location)}]`,
    `indicators = [${f.indicators.map(q).join(", ")}]`,
  ].join("\n");
}

function ExclusionSnippet({ event, finding }: { event: DecisionEvent; finding: WafFinding }) {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const toml = exclusionToml(event, finding);
  return (
    <div className="mt-2">
      <Button variant="ghost" size="sm" className="-ml-2 h-7 text-[12.5px]" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
        {open ? "Hide exclusion" : "Exclusion for a false positive…"}
      </Button>
      {open && (
        <div className="mt-1 rounded-md border bg-muted/50 p-2.5">
          <p className="mb-2 text-[12px] text-muted-foreground">
            If this request was legitimate, add this to the gateway config and reload: these indicators are then left out in this field on this path (a prefix;
            use <code className="font-mono">*</code> for a pattern). Everything else is still inspected.
          </p>
          <pre className="overflow-x-auto rounded bg-background p-2 font-mono text-[11.5px]">{toml}</pre>
          <Button
            variant="outline"
            size="sm"
            className="mt-2"
            onClick={() => {
              void navigator.clipboard?.writeText(toml).then(() => {
                setCopied(true);
                window.setTimeout(() => setCopied(false), 1500);
              });
            }}
          >
            <Copy className="size-3.5" /> {copied ? "Copied" : "Copy"}
          </Button>
        </div>
      )}
    </div>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </>
  );
}

function EventSheet({ event, onClose }: { event: DecisionEvent | null; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  const e = event;
  return (
    <Sheet open={!!e} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full gap-0 overflow-y-auto p-0 sm:max-w-xl">
        {e && (
          <>
            <SheetHeader className="border-b p-5">
              <SheetTitle className="flex items-center gap-3 text-[16px]">
                <ActionBadge action={e.pattern_guard.action} enforced={e.pattern_guard.enforced} />
                <Badge variant="secondary">{layerLabel(e.pattern_guard.layer)}</Badge>
              </SheetTitle>
              <SheetDescription className="break-all font-mono text-[12.5px]">
                {e.http.http_method} {e.http.url}
              </SheetDescription>
            </SheetHeader>
            <div className="space-y-6 p-5 text-[13px]">
              <section>
                <h3 className="mb-2 text-[12px] font-semibold uppercase tracking-wide text-muted-foreground">Request</h3>
                <dl className="grid grid-cols-[8.5rem_minmax(0,1fr)] gap-x-4 gap-y-1.5">
                  <Field label="Time">{new Date(e.timestamp).toLocaleString()}</Field>
                  <Field label="Client"><span className="font-mono">{e.src_ip}</span>{e.peer_ip !== e.src_ip && <span className="text-muted-foreground"> via {e.peer_ip}</span>}</Field>
                  {e.pattern_guard.country && <Field label="Country">{e.pattern_guard.country}</Field>}
                  {e.http.hostname && <Field label="Host">{e.http.hostname}</Field>}
                  {e.http.http_user_agent && <Field label="User agent">{e.http.http_user_agent}</Field>}
                  {e.tls?.ja4 && <Field label="TLS (JA4)"><span className="font-mono text-[12px]">{e.tls.ja4}</span></Field>}
                  <Field label="Status">{e.http.status}{e.pattern_guard.response_mode ? ` (${e.pattern_guard.response_mode})` : ""}</Field>
                  <Field label="Bot score">{e.pattern_guard.bot_score} <span className="text-muted-foreground">· risk {e.pattern_guard.risk}</span></Field>
                  {e.pattern_guard.user && <Field label="User">{e.pattern_guard.user}</Field>}
                  <Field label="Request id"><span className="font-mono">{e.pattern_guard.request_id}</span></Field>
                  <Field label="Mode">{e.pattern_guard.enforced ? "Enforced" : "Detect mode: logged, not enforced"}</Field>
                </dl>
              </section>

              <section>
                <h3 className="mb-2 text-[12px] font-semibold uppercase tracking-wide text-muted-foreground">Why</h3>
                <ul className="space-y-1.5">
                  {e.pattern_guard.reasons.map((r, i) => (
                    <li key={i} className="rounded-md bg-muted px-2.5 py-1.5 font-mono text-[12px] break-words">{r}</li>
                  ))}
                </ul>
              </section>

              {e.pattern_guard.waf.length > 0 && (
                <section>
                  <h3 className="mb-2 text-[12px] font-semibold uppercase tracking-wide text-muted-foreground">WAF findings</h3>
                  <ul className="space-y-3">
                    {e.pattern_guard.waf.map((f, i) => (
                      <li key={i} className="rounded-md border p-3">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-medium">{classLabel(f.class)}</span>
                          <Badge variant="outline" className="tabular">score {f.score.toFixed(1)}</Badge>
                          <span className="font-mono text-[12px] text-muted-foreground">{f.location}</span>
                        </div>
                        {f.indicators.length > 0 && (
                          <div className="mt-2 flex flex-wrap gap-1">
                            {f.indicators.map((n) => (
                              <Badge key={n} variant="secondary" className="font-mono text-[11px]">{n}</Badge>
                            ))}
                          </div>
                        )}
                        {f.sample && <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all rounded bg-muted p-2 font-mono text-[12px]">{f.sample}</pre>}
                        <ExclusionSnippet event={e} finding={f} />
                      </li>
                    ))}
                  </ul>
                  {e.pattern_guard.waf_omitted ? <p className="mt-2 text-muted-foreground">and {e.pattern_guard.waf_omitted} weaker findings</p> : null}
                </section>
              )}

              {e.pattern_guard.reputation && (
                <section>
                  <h3 className="mb-2 text-[12px] font-semibold uppercase tracking-wide text-muted-foreground">Reputation</h3>
                  <p>
                    <span className="font-medium">{e.pattern_guard.reputation.source}</span>
                    <span className="text-muted-foreground"> · {e.pattern_guard.reputation.reason}</span>
                  </p>
                </section>
              )}

              <section>
                <div className="mb-2 flex items-center justify-between">
                  <h3 className="text-[12px] font-semibold uppercase tracking-wide text-muted-foreground">Decision-log line</h3>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => {
                      void navigator.clipboard?.writeText(JSON.stringify(e, null, 2)).then(() => {
                        setCopied(true);
                        window.setTimeout(() => setCopied(false), 1500);
                      });
                    }}
                  >
                    <Copy className="size-3.5" /> {copied ? "Copied" : "Copy JSON"}
                  </Button>
                </div>
                <pre className="max-h-72 overflow-auto rounded-md bg-muted p-3 font-mono text-[11.5px]">{JSON.stringify(e, null, 2)}</pre>
              </section>
            </div>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}
