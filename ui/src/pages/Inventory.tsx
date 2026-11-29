import { useMemo, useState } from "react";
import { Download, Search } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { api, Unauthorised, type Inventory as Inv, type Route } from "@/lib/api";
import { num, pct } from "@/lib/format";
import { StatTile } from "@/components/charts";
import { ErrorNote } from "@/components/shell";

const SPEC_LABEL: Record<string, string> = {
  documented: "Documented",
  shadow: "Shadow (not in the spec)",
  unserved: "Unserved",
  unconfirmed: "Unconfirmed",
};

async function downloadOpenApi(setError: (e: string | null) => void) {
  try {
    const blob = await (await api("/inventory/openapi.json")).blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "openapi-draft.json";
    document.body.append(a);
    a.click();
    window.setTimeout(() => {
      URL.revokeObjectURL(a.href);
      a.remove();
    }, 1000);
  } catch (e) {
    if (!(e instanceof Unauthorised)) setError(e instanceof Error ? e.message : String(e));
  }
}

export function Inventory({ inventory, refreshing }: { inventory: Inv | null; refreshing: boolean }) {
  const [q, setQ] = useState("");
  const [open, setOpen] = useState<Route | null>(null);
  const [error, setError] = useState<string | null>(null);
  const routes = useMemo(() => {
    const s = q.trim().toLowerCase();
    return (inventory?.routes ?? []).filter((r) => !s || r.route.toLowerCase().includes(s));
  }, [inventory, q]);
  const shadow = (inventory?.routes ?? []).filter((r) => r.spec?.status === "shadow").length;
  const sensitive = (inventory?.routes ?? []).filter((r) => r.data.sensitivity).length;
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatTile label="Routes" value={num(inventory?.count ?? 0)} sub={`${num(inventory?.confirmed ?? 0)} confirmed · ${num(inventory?.probation ?? 0)} on probation`} dim={refreshing} />
        <StatTile label="Shadow routes" value={inventory?.spec ? num(shadow) : "—"} sub={inventory?.spec ? "served but not in your OpenAPI spec" : "needs [api] spec"} dim={refreshing} />
        <StatTile label="Zombie operations" value={inventory?.spec ? num(inventory.spec.zombies?.length ?? 0) : "—"} sub={inventory?.spec ? "in the spec, never served" : "needs [api] spec"} dim={refreshing} />
        <StatTile label="Routes with sensitive data" value={num(sensitive)} sub="from sampled responses" dim={refreshing} />
      </div>
      <ErrorNote error={error} />
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-60 flex-1 sm:max-w-sm">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
          <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Method or path…" className="pl-8" aria-label="Search routes" />
        </div>
        <Button variant="outline" size="sm" onClick={() => void downloadOpenApi(setError)}>
          <Download className="size-3.5" /> Draft OpenAPI
        </Button>
      </div>
      <div className={`overflow-x-auto rounded-lg border bg-card transition-opacity ${refreshing ? "opacity-80" : ""}`}>
        <table className="w-full text-[13px]">
          <thead className="border-b text-left text-[12px] text-muted-foreground">
            <tr>
              <th className="px-3 py-2 font-medium">Route</th>
              <th className="px-3 py-2 text-right font-medium">Requests</th>
              <th className="px-3 py-2 text-right font-medium">Blocked</th>
              <th className="px-3 py-2 font-medium">Authenticated</th>
              <th className="px-3 py-2 font-medium">Parameters</th>
              <th className="px-3 py-2 font-medium">Data</th>
              <th className="px-3 py-2 font-medium">Spec</th>
            </tr>
          </thead>
          <tbody>
            {routes.map((r) => {
              const sampled = r.auth.with + r.auth.without;
              return (
                <tr key={r.route} tabIndex={0} className="cursor-pointer border-b last:border-0 hover:bg-muted/60 focus-visible:bg-muted/60 focus-visible:outline-none" onClick={() => setOpen(r)} onKeyDown={(k) => k.key === "Enter" && setOpen(r)}>
                  <td className="whitespace-nowrap px-3 py-2 font-mono text-[12.5px]">
                    <span className="mr-2 inline-block w-14 text-muted-foreground">{r.method}</span>
                    {r.template}
                    {!r.confirmed && <Badge variant="outline" className="ml-2 font-sans text-[11px]">probation</Badge>}
                  </td>
                  <td className="px-3 py-2 text-right tabular">{num(r.stats.requests)}</td>
                  <td className="px-3 py-2 text-right tabular">{r.stats.blocked ? num(r.stats.blocked) : "—"}</td>
                  <td className="px-3 py-2 whitespace-nowrap">{sampled ? `${pct(r.auth.with, sampled, 0)}${r.auth.schemes.length ? ` · ${r.auth.schemes.join(", ")}` : ""}` : "—"}</td>
                  <td className="max-w-64 truncate px-3 py-2 font-mono text-[12px] text-muted-foreground">{r.params.map((p) => p.name).join(", ") || "—"}</td>
                  <td className="px-3 py-2">{r.data.sensitivity ? <Badge variant="secondary">{r.data.sensitivity}</Badge> : <span className="text-muted-foreground">—</span>}</td>
                  <td className="px-3 py-2 whitespace-nowrap text-muted-foreground">{r.spec ? SPEC_LABEL[r.spec.status] ?? r.spec.status : "—"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {inventory && !routes.length && <p className="px-4 py-10 text-center text-[13px] text-muted-foreground">{inventory.routes.length ? "No routes match." : "No routes seen yet."}</p>}
      </div>
      <RouteSheet route={open} onClose={() => setOpen(null)} />
    </div>
  );
}

function RouteSheet({ route: r, onClose }: { route: Route | null; onClose: () => void }) {
  return (
    <Sheet open={!!r} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full gap-0 overflow-y-auto p-0 sm:max-w-xl">
        {r && (
          <>
            <SheetHeader className="border-b p-5">
              <SheetTitle className="font-mono text-[15px]">{r.method} {r.template}</SheetTitle>
              <SheetDescription>
                {num(r.stats.requests)} requests · first seen {new Date(r.stats.first_seen * 1000).toLocaleString()} · last {new Date(r.stats.last_seen * 1000).toLocaleString()}
              </SheetDescription>
            </SheetHeader>
            <div className="space-y-6 p-5 text-[13px]">
              <section>
                <h3 className="mb-2 text-[12px] font-semibold uppercase tracking-wide text-muted-foreground">Responses</h3>
                <div className="flex flex-wrap gap-2">
                  {Object.entries(r.stats.statuses).map(([s, n]) => (
                    <Badge key={s} variant="outline" className="tabular">{s} · {num(n)}</Badge>
                  ))}
                </div>
              </section>
              <section>
                <h3 className="mb-2 text-[12px] font-semibold uppercase tracking-wide text-muted-foreground">Parameters</h3>
                {r.params.length ? (
                  <table className="w-full text-[12.5px]">
                    <thead className="text-left text-muted-foreground">
                      <tr><th className="py-1 font-medium">Name</th><th className="py-1 font-medium">In</th><th className="py-1 font-medium">Type</th><th className="py-1 text-right font-medium">Seen</th></tr>
                    </thead>
                    <tbody>
                      {r.params.map((p) => (
                        <tr key={`${p.in}:${p.name}`} className="border-t">
                          <td className="py-1.5 font-mono">{p.name}</td>
                          <td className="py-1.5 text-muted-foreground">{p.in}</td>
                          <td className="py-1.5">{p.type}</td>
                          <td className="py-1.5 text-right tabular">{num(p.seen)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                ) : (
                  <p className="text-muted-foreground">None seen.</p>
                )}
              </section>
              <section>
                <h3 className="mb-2 text-[12px] font-semibold uppercase tracking-wide text-muted-foreground">Data in responses</h3>
                <p>{r.data.classes.length ? r.data.classes.join(", ") : "Nothing sensitive found"} <span className="text-muted-foreground">({num(r.data.classified)} sampled)</span></p>
              </section>
              <section>
                <h3 className="mb-2 text-[12px] font-semibold uppercase tracking-wide text-muted-foreground">Authentication</h3>
                <p>{num(r.auth.with)} with, {num(r.auth.without)} without{r.auth.schemes.length ? ` · ${r.auth.schemes.join(", ")}` : ""}</p>
              </section>
              {r.spec && (
                <section>
                  <h3 className="mb-2 text-[12px] font-semibold uppercase tracking-wide text-muted-foreground">OpenAPI spec</h3>
                  <p>{SPEC_LABEL[r.spec.status] ?? r.spec.status}{r.spec.path ? ` as ${r.spec.path}` : ""}</p>
                </section>
              )}
            </div>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}
