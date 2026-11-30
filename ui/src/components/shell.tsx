import { useEffect, useState } from "react";
import { Ban, Bot, LayoutDashboard, LogOut, Menu, Monitor, Moon, Network, Server, ShieldAlert, Siren, Sun } from "lucide-react";
import { Button } from "@/components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Sheet, SheetContent, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import type { Range, Summary } from "@/lib/api";
import { RANGES, duration } from "@/lib/format";
import { cn } from "@/lib/utils";

export type Page = "overview" | "events" | "incidents" | "bots" | "bans" | "inventory" | "system";

export const NAV: { id: Page; label: string; icon: typeof LayoutDashboard; ranged: boolean }[] = [
  { id: "overview", label: "Overview", icon: LayoutDashboard, ranged: true },
  { id: "events", label: "Security events", icon: ShieldAlert, ranged: true },
  { id: "incidents", label: "Incidents", icon: Siren, ranged: false },
  { id: "bots", label: "Bot analytics", icon: Bot, ranged: true },
  { id: "bans", label: "Bans", icon: Ban, ranged: false },
  { id: "inventory", label: "API inventory", icon: Network, ranged: false },
  { id: "system", label: "System", icon: Server, ranged: false },
];

function Brand() {
  return (
    <div className="flex items-center gap-2.5 px-3 py-4">
      <svg viewBox="0 0 32 32" className="size-7 shrink-0" aria-hidden>
        <defs>
          <linearGradient id="pg" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0" stopColor="#2b59c3" />
            <stop offset="1" stopColor="#4a8f63" />
          </linearGradient>
        </defs>
        <rect x="2" y="2" width="28" height="28" rx="8" fill="url(#pg)" />
        <path d="M10 16.5l4 4 8-9" fill="none" stroke="#fff" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
      <div className="leading-tight">
        <div className="text-[15px] font-semibold">Pattern-Guard</div>
        <div className="text-[11.5px] text-muted-foreground">Gateway console</div>
      </div>
    </div>
  );
}

function NavList({ page, onPick }: { page: Page; onPick: (p: Page) => void }) {
  return (
    <nav aria-label="Sections" className="flex flex-col gap-0.5 px-2">
      {NAV.map(({ id, label, icon: Icon }) => (
        <a
          key={id}
          href={`#${id}`}
          onClick={() => onPick(id)}
          aria-current={page === id ? "page" : undefined}
          className={cn(
            "flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[13.5px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground",
            page === id && "bg-accent font-medium text-accent-foreground hover:bg-accent hover:text-accent-foreground",
          )}
        >
          <Icon className="size-4 shrink-0" aria-hidden />
          {label}
        </a>
      ))}
    </nav>
  );
}

function SidebarFooter({ summary }: { summary: Summary | null }) {
  if (!summary) return null;
  return (
    <div className="mt-auto space-y-1 border-t px-4 py-3 text-[11.5px] text-muted-foreground">
      <div>v{summary.version}</div>
      <div className="truncate" title={`${summary.listen} → ${summary.upstream}`}>
        → {summary.upstream}
      </div>
      <div>up {duration(summary.uptime_secs)}</div>
    </div>
  );
}

export function Sidebar({ page, onPick, summary }: { page: Page; onPick: (p: Page) => void; summary: Summary | null }) {
  return (
    <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r bg-sidebar md:flex">
      <Brand />
      <NavList page={page} onPick={onPick} />
      <SidebarFooter summary={summary} />
    </aside>
  );
}

export function MobileNav({ page, onPick, summary }: { page: Page; onPick: (p: Page) => void; summary: Summary | null }) {
  const [open, setOpen] = useState(false);
  return (
    <Sheet open={open} onOpenChange={setOpen}>
      <SheetTrigger asChild>
        <Button variant="ghost" size="icon" className="md:hidden" aria-label="Open navigation">
          <Menu className="size-5" />
        </Button>
      </SheetTrigger>
      <SheetContent side="left" className="flex w-64 flex-col gap-0 p-0">
        <SheetTitle className="sr-only">Navigation</SheetTitle>
        <Brand />
        <NavList
          page={page}
          onPick={(p) => {
            onPick(p);
            setOpen(false);
          }}
        />
        <SidebarFooter summary={summary} />
      </SheetContent>
    </Sheet>
  );
}

export function ModeBadge({ mode }: { mode: Summary["mode"] }) {
  return mode === "detect" ? (
    <span className="inline-flex items-center gap-1.5 rounded-full bg-[color-mix(in_oklab,var(--warning)_18%,transparent)] px-2.5 py-0.5 text-[12px] font-medium text-foreground">
      <span className="size-1.5 rounded-full bg-[var(--warning)]" aria-hidden />
      Detect · logging only
    </span>
  ) : (
    <span className="inline-flex items-center gap-1.5 rounded-full bg-[color-mix(in_oklab,var(--good)_16%,transparent)] px-2.5 py-0.5 text-[12px] font-medium text-foreground">
      <span className="size-1.5 rounded-full bg-[var(--good)]" aria-hidden />
      Prevent · enforcing
    </span>
  );
}

export function RangePicker({ value, onChange }: { value: Range; onChange: (r: Range) => void }) {
  return (
    <ToggleGroup
      type="single"
      variant="outline"
      size="sm"
      value={value}
      onValueChange={(v) => v && onChange(v as Range)}
      aria-label="Time range"
    >
      {RANGES.map((r) => (
        <ToggleGroupItem key={r.id} value={r.id} aria-label={r.long} className="px-2.5 text-[12.5px]">
          {r.label}
        </ToggleGroupItem>
      ))}
    </ToggleGroup>
  );
}

type Theme = "system" | "light" | "dark";

function readTheme(): Theme {
  try {
    const t = localStorage.getItem("pattern-guard-theme");
    return t === "light" || t === "dark" ? t : "system";
  } catch {
    return "system";
  }
}

/** Applies the theme to <html> (`dark` class), following the system unless picked. */
export function useTheme() {
  const [theme, setTheme] = useState<Theme>(readTheme);
  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      const dark = theme === "dark" || (theme === "system" && mq.matches);
      document.documentElement.classList.toggle("dark", dark);
    };
    apply();
    mq.addEventListener("change", apply);
    try {
      if (theme === "system") localStorage.removeItem("pattern-guard-theme");
      else localStorage.setItem("pattern-guard-theme", theme);
    } catch {
      /* not remembered */
    }
    return () => mq.removeEventListener("change", apply);
  }, [theme]);
  return [theme, setTheme] as const;
}

export function ThemeMenu() {
  const [theme, setTheme] = useTheme();
  const Icon = theme === "dark" ? Moon : theme === "light" ? Sun : Monitor;
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon" aria-label="Theme">
          <Icon className="size-4" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuRadioGroup value={theme} onValueChange={(v) => setTheme(v as Theme)}>
          <DropdownMenuRadioItem value="system">System</DropdownMenuRadioItem>
          <DropdownMenuRadioItem value="light">Light</DropdownMenuRadioItem>
          <DropdownMenuRadioItem value="dark">Dark</DropdownMenuRadioItem>
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

export function SignOut({ onClick }: { onClick: () => void }) {
  return (
    <Button variant="ghost" size="icon" aria-label="Sign out" title="Sign out" onClick={onClick}>
      <LogOut className="size-4" />
    </Button>
  );
}

/** A content card: title, optional description and actions, then the body. */
export function Panel({
  title,
  description,
  actions,
  children,
  className,
  dim,
}: {
  title: string;
  description?: React.ReactNode;
  actions?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  dim?: boolean;
}) {
  return (
    <section className={cn("rounded-lg border bg-card", className)}>
      <header className="flex flex-wrap items-start justify-between gap-2 px-4 pt-4">
        <div>
          <h2 className="text-[14px] font-semibold">{title}</h2>
          {description && <p className="mt-0.5 text-[12.5px] text-muted-foreground">{description}</p>}
        </div>
        {actions}
      </header>
      <div className={cn("px-4 pt-3 pb-4 transition-opacity", dim && "opacity-60")}>{children}</div>
    </section>
  );
}

export function ErrorNote({ error }: { error: string | null }) {
  if (!error) return null;
  return (
    <div role="alert" className="rounded-md border border-[var(--critical)]/40 bg-[color-mix(in_oklab,var(--critical)_8%,transparent)] px-3 py-2 text-[13px]">
      Could not load: {error}
    </div>
  );
}
