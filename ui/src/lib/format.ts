import type { Action, Range } from "./api";

const full = new Intl.NumberFormat();
const compact = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });

/** 1,284 below ten thousand, 12.9K above. */
export const num = (v: number) => (Math.abs(v) < 10_000 ? full.format(Math.round(v)) : compact.format(v));
export const fullNum = (v: number) => full.format(Math.round(v));

export function pct(part: number, whole: number, digits = 1): string {
  if (!whole) return "0 %";
  const p = (100 * part) / whole;
  if (p > 0 && p < 0.1) return "< 0.1 %";
  return `${p.toFixed(digits)} %`;
}

export function duration(secs: number | null | undefined): string {
  if (secs === null || secs === undefined) return "never";
  const s = Math.max(0, Math.round(secs));
  const d = Math.floor(s / 86400);
  const h = Math.floor((s % 86400) / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (d) return `${d} d ${h} h`;
  if (h) return `${h} h ${m} min`;
  if (m) return `${m} min`;
  return `${s} s`;
}

export function ms(v: number | null | undefined): string {
  if (v === null || v === undefined) return "—";
  return v < 1 ? `${(v * 1000).toFixed(0)} µs` : `${v.toFixed(v < 10 ? 2 : 1)} ms`;
}

export const RANGES: { id: Range; label: string; long: string }[] = [
  { id: "30m", label: "30 min", long: "last 30 minutes" },
  { id: "1h", label: "1 h", long: "last hour" },
  { id: "6h", label: "6 h", long: "last 6 hours" },
  { id: "24h", label: "24 h", long: "last 24 hours" },
  { id: "7d", label: "7 d", long: "last 7 days" },
];

export function timeTick(t: number, range: Range): string {
  const d = new Date(t * 1000);
  if (range === "7d") return d.toLocaleDateString([], { weekday: "short", day: "numeric" });
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false });
}

export function timeFull(t: number): string {
  return new Date(t * 1000).toLocaleString([], {
    weekday: "short",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

export function clock(ts: string): string {
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleTimeString([], { hour12: false });
}

/** The actions as the charts stack them (bottom to top), with their names and colours. */
export const ACTION_SERIES: { key: Exclude<Action, "warn">; label: string; color: string }[] = [
  { key: "allow", label: "Allowed", color: "var(--chart-allow)" },
  { key: "delay", label: "Delayed", color: "var(--chart-delay)" },
  { key: "challenge", label: "Challenged", color: "var(--chart-challenge)" },
  { key: "block", label: "Blocked", color: "var(--chart-block)" },
];

export const ACTION_LABEL: Record<Action, string> = {
  allow: "Allowed",
  warn: "Allowed (logged)",
  delay: "Delayed",
  challenge: "Challenged",
  block: "Blocked",
};

/** `pattern_guard.layer` values, as people read them. */
export const LAYER_LABEL: Record<string, string> = {
  deny_list: "Deny list",
  protocol: "Protocol",
  trap: "Honeypot trap",
  rule: "Custom rule",
  geo: "Geo policy",
  rate_limit: "Rate limit",
  operation: "Business operation",
  challenge_list: "Challenge list",
  reputation: "IP reputation",
  waf: "WAF",
  behaviour: "Behavioural ML",
  data_leak: "Data leak",
  bola: "BOLA",
  exploit: "Exploit success",
  session: "Attack session",
  crawler: "Fake crawler",
  api: "API schema",
};

export const layerLabel = (l: string) => LAYER_LABEL[l] ?? l;
const CLASS_LABEL: Record<string, string> = {
  sql_injection: "SQL injection",
  nosql_injection: "NoSQL injection",
  xss: "Cross-site scripting (XSS)",
  ssrf: "Server-side request forgery (SSRF)",
  xxe: "XML external entities (XXE)",
  jndi_injection: "JNDI injection (Log4Shell)",
  php_injection: "PHP injection",
  java_injection: "Java injection",
  remote_file_inclusion: "Remote file inclusion",
};
export const classLabel = (c: string) => CLASS_LABEL[c] ?? c.replace(/_/g, " ").replace(/^./, (x) => x.toUpperCase());
