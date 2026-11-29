import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api, Unauthorised, type Ban } from "@/lib/api";
import { duration, num } from "@/lib/format";
import { ErrorNote } from "@/components/shell";

export function Bans({ bans, reload, refreshing }: { bans: Ban[] | null; reload: () => void; refreshing: boolean }) {
  const [q, setQ] = useState("");
  const [lifting, setLifting] = useState<Ban | null>(null);
  const [error, setError] = useState<string | null>(null);
  const shown = useMemo(() => {
    const s = q.trim().toLowerCase();
    return (bans ?? [])
      .filter((b) => !s || b.ip.toLowerCase().includes(s) || b.reason.toLowerCase().includes(s))
      .sort((a, b) => (b.expires_in_secs ?? Infinity) - (a.expires_in_secs ?? Infinity));
  }, [bans, q]);

  async function lift(b: Ban) {
    try {
      await api(`/bans/unban?ip=${encodeURIComponent(b.ip)}`, { method: "POST" });
      setError(null);
      reload();
    } catch (e) {
      if (!(e instanceof Unauthorised)) setError(e instanceof Error ? e.message : String(e));
    }
  }

  return (
    <div className="space-y-4">
      <p className="max-w-3xl text-[13px] text-muted-foreground">
        The gateway's own bans: honeypot traps, repeat offenders, near-duplicate floods and decoy touches. Lifting one also lifts the marks its decoy touches left.
        A ban pushed to CrowdSec is lifted there with <code className="font-mono">cscli decisions delete --ip</code>.
      </p>
      <ErrorNote error={error} />
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-60 flex-1 sm:max-w-sm">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
          <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="IP or reason…" className="pl-8" aria-label="Search bans" />
        </div>
        <span className="text-[12.5px] text-muted-foreground tabular">{bans ? `${num(bans.length)} active` : ""}</span>
      </div>
      <div className={`overflow-x-auto rounded-lg border bg-card transition-opacity ${refreshing ? "opacity-80" : ""}`}>
        <table className="w-full text-[13px]">
          <thead className="border-b text-left text-[12px] text-muted-foreground">
            <tr>
              <th className="px-3 py-2 font-medium">Client</th>
              <th className="px-3 py-2 font-medium">Reason</th>
              <th className="px-3 py-2 font-medium">Expires in</th>
              <th className="px-3 py-2"><span className="sr-only">Lift</span></th>
            </tr>
          </thead>
          <tbody>
            {shown.map((b) => (
              <tr key={b.ip} className="border-b last:border-0">
                <td className="whitespace-nowrap px-3 py-2 font-mono text-[12.5px]">{b.ip}</td>
                <td className="px-3 py-2">{b.reason}</td>
                <td className="whitespace-nowrap px-3 py-2 text-muted-foreground tabular">{duration(b.expires_in_secs)}</td>
                <td className="px-3 py-1.5 text-right">
                  <Button variant="outline" size="sm" onClick={() => setLifting(b)}>
                    Lift ban
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {bans && !shown.length && <p className="px-4 py-10 text-center text-[13px] text-muted-foreground">{bans.length ? "No bans match." : "No active bans."}</p>}
      </div>

      <AlertDialog open={!!lifting} onOpenChange={(o) => !o && setLifting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Lift the ban on {lifting?.ip}?</AlertDialogTitle>
            <AlertDialogDescription>
              {lifting?.reason}. The client can send requests again at once; it is banned again if it trips the same protection.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep the ban</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                if (lifting) void lift(lifting);
                setLifting(null);
              }}
            >
              Lift ban
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
