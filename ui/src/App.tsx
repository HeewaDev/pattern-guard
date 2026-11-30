import { useEffect, useState } from "react";
import { KeyRound, ShieldCheck, TriangleAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { TooltipProvider } from "@/components/ui/tooltip";
import { UNAUTHORISED_EVENT, hasToken, setToken, usePoll, type Analytics, type Ban, type DecisionEvent, type Inventory as Inv, type Range, type Summary } from "@/lib/api";
import { ErrorNote, MobileNav, ModeBadge, NAV, RangePicker, Sidebar, SignOut, ThemeMenu, type Page } from "@/components/shell";
import { Overview } from "@/pages/Overview";
import { Events } from "@/pages/Events";
import { Incidents } from "@/pages/Incidents";
import { Bots } from "@/pages/Bots";
import { Bans } from "@/pages/Bans";
import { Inventory } from "@/pages/Inventory";
import { System } from "@/pages/System";

const PAGES: Page[] = ["overview", "events", "incidents", "bots", "bans", "inventory", "system"];

function pageFromHash(): Page {
  const h = window.location.hash.replace("#", "") as Page;
  return PAGES.includes(h) ? h : "overview";
}

function storedRange(): Range | null {
  try {
    const r = localStorage.getItem("pattern-guard-range");
    if (r === "30m" || r === "1h" || r === "6h" || r === "24h" || r === "7d") return r;
  } catch {
    /* none */
  }
  return null;
}

function readRange(): Range {
  try {
    const r = localStorage.getItem("pattern-guard-range");
    if (r === "30m" || r === "1h" || r === "6h" || r === "24h" || r === "7d") return r;
  } catch {
    /* default */
  }
  return "24h";
}

const DESCRIPTION: Record<Page, string> = {
  overview: "Traffic and what the gateway did about it",
  events: "Blocks, challenges and delays, and why",
  incidents: "Mitigations grouped by client and time",
  bots: "How automated the traffic looks",
  bans: "Clients the gateway has banned",
  inventory: "The API as the gateway has seen it",
  system: "Configuration at a glance",
};

export default function App() {
  const [page, setPage] = useState<Page>(pageFromHash);
  const [range, setRangeState] = useState<Range>(readRange);
  const [rangePicked, setRangePicked] = useState(() => storedRange() !== null);
  const setRange = (r: Range) => {
    setRangePicked(true);
    setRangeState(r);
  };
  const [locked, setLocked] = useState(false);
  const [query, setQuery] = useState("");

  useEffect(() => {
    const onHash = () => setPage(pageFromHash());
    const onLocked = () => setLocked(true);
    window.addEventListener("hashchange", onHash);
    window.addEventListener(UNAUTHORISED_EVENT, onLocked);
    return () => {
      window.removeEventListener("hashchange", onHash);
      window.removeEventListener(UNAUTHORISED_EVENT, onLocked);
    };
  }, []);
  useEffect(() => {
    if (!rangePicked) return;
    try {
      localStorage.setItem("pattern-guard-range", range);
    } catch {
      /* not remembered */
    }
  }, [range, rangePicked]);

  const live = !locked;
  const ranged = NAV.find((n) => n.id === page)?.ranged ?? false;
  const summary = usePoll<Summary>(live ? "/summary" : null, 15_000);
  const analytics = usePoll<Analytics>(live && ranged ? `/analytics?range=${range}` : null, 10_000);
  const events = usePoll<{ events: DecisionEvent[] }>(live && (page === "events" || page === "incidents") ? "/events?limit=500" : null, 5_000);
  const bans = usePoll<{ bans: Ban[] }>(live && page === "bans" ? "/bans" : null, 10_000);
  const inventory = usePoll<Inv>(live && page === "inventory" ? "/inventory" : null, 30_000);

  // a gateway younger than 6 hours has nothing to show in the older part of a day
  const young = summary.data !== null && summary.data.uptime_secs < 6 * 3600;
  useEffect(() => {
    if (!rangePicked && young && range === "24h") setRangeState("1h");
  }, [rangePicked, young, range]);

  if (locked) {
    return (
      <SignIn
        onToken={(t) => {
          setToken(t);
          setLocked(false);
        }}
      />
    );
  }

  const s = summary.data;
  const updated = [analytics, events, bans, inventory, summary].find((p) => p.updatedAt)?.updatedAt;
  const error = summary.error ?? analytics.error ?? events.error ?? bans.error ?? inventory.error;
  const title = NAV.find((n) => n.id === page)?.label ?? "";
  const pick = (p: Page) => setPage(p);

  return (
    <TooltipProvider delayDuration={300}>
      <div className="flex min-h-full">
        <Sidebar page={page} onPick={pick} summary={s} />
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-20 border-b bg-background/90 backdrop-blur supports-[backdrop-filter]:bg-background/75">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3 md:px-6">
              <MobileNav page={page} onPick={pick} summary={s} />
              <div className="mr-auto min-w-0">
                <h1 className="text-[17px] font-semibold leading-tight">{title}</h1>
                <p className="hidden text-[12.5px] text-muted-foreground sm:block">{DESCRIPTION[page]}</p>
              </div>
              {s && <ModeBadge mode={s.mode} />}
              {ranged && <RangePicker value={range} onChange={setRange} />}
              <div className="flex items-center">
                <ThemeMenu />
                {hasToken() && (
                  <SignOut
                    onClick={() => {
                      setToken("");
                      setLocked(true);
                    }}
                  />
                )}
              </div>
            </div>
          </header>
          <main className="mx-auto w-full max-w-[1400px] flex-1 space-y-4 px-4 py-5 md:px-6">
            {s && !s.admin_token && (
              <div className="flex items-start gap-2.5 rounded-md border border-[var(--warning)]/50 bg-[color-mix(in_oklab,var(--warning)_10%,transparent)] px-3 py-2 text-[13px]">
                <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-label="Warning" />
                <span>
                  This admin port has no token: anyone who reaches it can lift bans and read decisions. Set <code className="font-mono">[admin] token_env</code>.
                </span>
              </div>
            )}
            <ErrorNote error={error} />
            {page === "overview" && (
              <Overview
                analytics={analytics.data}
                summary={s}
                range={range}
                refreshing={analytics.refreshing}
                onFilter={(q) => {
                  setQuery(q);
                  window.location.hash = "#events";
                }}
              />
            )}
            {page === "events" && <Events events={events.data?.events ?? null} analytics={analytics.data} range={range} refreshing={events.refreshing} query={query} setQuery={setQuery} />}
            {page === "incidents" && (
              <Incidents
                events={events.data?.events ?? null}
                refreshing={events.refreshing}
                onOpen={(ip) => {
                  setQuery(ip);
                  window.location.hash = "#events";
                }}
              />
            )}
            {page === "bots" && <Bots analytics={analytics.data} range={range} refreshing={analytics.refreshing} />}
            {page === "bans" && <Bans bans={bans.data?.bans ?? null} reload={() => void bans.reload()} refreshing={bans.refreshing} />}
            {page === "inventory" && <Inventory inventory={inventory.data} refreshing={inventory.refreshing} />}
            {page === "system" && <System summary={s} />}
          </main>
          <footer className="px-4 pb-5 text-[12px] text-muted-foreground md:px-6">
            <span className="inline-flex items-center gap-1.5" aria-live="polite">
              <span className="size-1.5 rounded-full bg-[var(--good)]" aria-hidden />
              {updated ? `Live · updated ${updated.toLocaleTimeString([], { hour12: false })}` : "Connecting…"}
            </span>
          </footer>
        </div>
      </div>
    </TooltipProvider>
  );
}

function SignIn({ onToken }: { onToken: (t: string) => void }) {
  const [value, setValue] = useState("");
  const [tried, setTried] = useState(hasToken());
  return (
    <div className="flex min-h-full items-center justify-center p-4">
      <form
        className="w-full max-w-sm rounded-xl border bg-card p-6 shadow-sm"
        onSubmit={(e) => {
          e.preventDefault();
          setTried(true);
          onToken(value.trim());
        }}
      >
        <div className="mb-4 flex items-center gap-2.5">
          <ShieldCheck className="size-6 text-primary" aria-hidden />
          <h1 className="text-[17px] font-semibold">Pattern-Guard console</h1>
        </div>
        <p className="mb-4 text-[13px] text-muted-foreground">
          This admin port asks for the token set by <code className="font-mono">[admin] token_env</code>. It's kept for this browser tab only.
        </p>
        <label htmlFor="token" className="mb-1.5 block text-[13px] font-medium">
          Admin token
        </label>
        <div className="relative">
          <KeyRound className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
          <Input id="token" type="password" autoComplete="off" spellCheck={false} required autoFocus value={value} onChange={(e) => setValue(e.target.value)} className="pl-8" />
        </div>
        {tried && hasToken() && <p className="mt-2 text-[12.5px] text-[var(--critical)]" role="alert">That token was refused.</p>}
        <Button type="submit" className="mt-4 w-full">
          Sign in
        </Button>
      </form>
    </div>
  );
}
