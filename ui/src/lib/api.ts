// The admin API the UI reads (crates/gateway/src/admin/mod.rs). Every value that came from
// a client (paths, user agents, WAF samples) is rendered by React as text, never as HTML.
import { useCallback, useEffect, useRef, useState } from "react";

export type Action = "allow" | "warn" | "delay" | "challenge" | "block";
export type Range = "30m" | "1h" | "6h" | "24h" | "7d";

export interface Summary {
  version: string;
  mode: "detect" | "prevent";
  listen: string;
  upstream: string;
  uptime_secs: number;
  model: string;
  admin_token: boolean;
  decision_log: boolean;
  features: Record<string, boolean | number>;
}

export interface TopEntry {
  key: string;
  count: number;
  mitigated: number;
}

export interface Point {
  t: number;
  requests: number;
  allow: number;
  warn: number;
  delay: number;
  challenge: number;
  block: number;
}

export interface Analytics {
  now: number;
  range_secs: number;
  step_secs: number;
  series: Point[];
  totals: {
    requests: number;
    actions: Record<Action, number>;
    logged_only: number;
    status: Record<string, number>;
  };
  layers: Record<string, number>;
  waf_classes: Record<string, number>;
  bot_scores: number[];
  decision_ms: { p50: number | null; p95: number | null; p99: number | null };
  top: { ip: TopEntry[]; country: TopEntry[]; path: TopEntry[]; user_agent: TopEntry[] };
}

export interface WafFinding {
  class: string;
  score: number;
  location: string;
  indicators: string[];
  sample: string;
}

export interface DecisionEvent {
  timestamp: string;
  event_type: string;
  src_ip: string;
  peer_ip: string;
  http: {
    hostname?: string | null;
    url?: string | null;
    http_method?: string;
    http_user_agent?: string | null;
    status?: number;
  };
  pattern_guard: {
    request_id: string;
    action: Action;
    layer: string;
    enforced: boolean;
    mode: string;
    risk: number;
    bot_score: number;
    reasons: string[];
    waf: WafFinding[];
    country?: string | null;
    reputation?: { source: string; reason: string } | null;
    user?: string;
    response_mode?: string;
    bola?: unknown;
    waf_omitted?: number;
  };
  tls?: { ja4?: string };
}

export interface Ban {
  ip: string;
  reason: string;
  expires_in_secs: number | null;
}

export interface Route {
  route: string;
  method: string;
  template: string;
  confirmed: boolean;
  stats: { requests: number; blocked: number; served: number; statuses: Record<string, number>; first_seen: number; last_seen: number };
  auth: { with: number; without: number; schemes: string[] };
  params: { name: string; in: string; type: string; types: Record<string, number>; seen: number; first_seen: number; last_seen: number }[];
  data: { classified: number; classes: string[]; sensitivity: string | null };
  spec?: { status: string; path?: string };
}

export interface Inventory {
  routes: Route[];
  count: number;
  confirmed: number;
  probation: number;
  spec?: { zombies?: unknown[] };
}

const TOKEN_KEY = "pattern-guard-admin-token";

export function readToken(): string {
  try {
    return sessionStorage.getItem(TOKEN_KEY) ?? "";
  } catch {
    return "";
  }
}

export function writeToken(t: string) {
  try {
    if (t) sessionStorage.setItem(TOKEN_KEY, t);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    /* private mode: the token lives in memory only */
  }
}

let token = readToken();
export const setToken = (t: string) => {
  token = t;
  writeToken(t);
};
export const hasToken = () => token !== "";

export class Unauthorised extends Error {}

/** Fired when the admin port refuses the token: the app shows the sign-in screen. */
export const UNAUTHORISED_EVENT = "pattern-guard-unauthorised";

export async function api(path: string, init: RequestInit = {}): Promise<Response> {
  const headers: Record<string, string> = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  const r = await fetch(path, { ...init, headers, cache: "no-store", credentials: "omit" });
  if (r.status === 401) {
    window.dispatchEvent(new Event(UNAUTHORISED_EVENT));
    throw new Unauthorised("admin token required");
  }
  if (!r.ok) throw new Error(`${path}: HTTP ${r.status} ${(await r.text()).slice(0, 200)}`);
  return r;
}

export const getJson = async <T,>(path: string): Promise<T> => (await api(path)).json() as Promise<T>;

/**
 * Polls `path` every `intervalMs` while the tab is visible. Keeps the last data while
 * refetching (the frame holds; `refreshing` dims it), so nothing jumps.
 */
export function usePoll<T>(path: string | null, intervalMs: number) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null);
  const seq = useRef(0);

  const load = useCallback(async () => {
    if (!path) return;
    const mine = ++seq.current;
    setRefreshing(true);
    try {
      const d = await getJson<T>(path);
      if (mine !== seq.current) return;
      setData(d);
      setError(null);
      setUpdatedAt(new Date());
    } catch (e) {
      if (mine !== seq.current || e instanceof Unauthorised) return;
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      if (mine === seq.current) setRefreshing(false);
    }
  }, [path]);

  useEffect(() => {
    void load();
    if (!intervalMs) return;
    const id = window.setInterval(() => {
      if (!document.hidden) void load();
    }, intervalMs);
    const onVisible = () => {
      if (!document.hidden) void load();
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [load, intervalMs]);

  return { data, error, refreshing, updatedAt, reload: load };
}
