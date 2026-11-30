import { Check, Minus } from "lucide-react";
import type { Summary } from "@/lib/api";
import { duration } from "@/lib/format";
import { ModeBadge, Panel } from "@/components/shell";

const FEATURES: { key: string; label: string; hint: string }[] = [
  { key: "waf", label: "WAF", hint: "[waf]" },
  { key: "tls", label: "TLS termination, HTTP/2, JA4", hint: "[tls]" },
  { key: "authz", label: "Decision endpoint for nginx / Envoy", hint: "[authz]" },
  { key: "crowdsec", label: "CrowdSec decisions", hint: "[crowdsec]" },
  { key: "crowdsec_push", label: "Push bans to CrowdSec", hint: "[crowdsec] push" },
  { key: "exploit_detection", label: "Exploit-success detection", hint: "[exploit_detection]" },
  { key: "sessions", label: "Attack-session scoring", hint: "[sessions]" },
  { key: "websocket", label: "WebSocket passthrough", hint: "[websocket]" },
  { key: "persistence", label: "Learned state survives restarts", hint: "[persistence]" },
  { key: "verified_bots", label: "Verified search-engine and AI crawlers", hint: "[verified_bots]" },
  { key: "geo", label: "Countries (geo database)", hint: "[geo]" },
];

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[10rem_minmax(0,1fr)] gap-4 border-b py-2.5 last:border-0">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

export function System({ summary }: { summary: Summary | null }) {
  if (!summary) return null;
  const f = summary.features;
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Panel title="Gateway">
        <dl className="text-[13px]">
          <Row label="Mode"><ModeBadge mode={summary.mode} /></Row>
          <Row label="Version">{summary.version}</Row>
          <Row label="Listening on"><span className="font-mono">{summary.listen}</span></Row>
          <Row label="Upstream"><span className="font-mono">{summary.upstream}</span></Row>
          <Row label="Uptime">{duration(summary.uptime_secs)}</Row>
          <Row label="Behavioural model">{summary.model}</Row>
          <Row label="Admin token">{summary.admin_token ? "Required" : <span>Not set: anyone who reaches the admin port can use it. Set <code className="font-mono">[admin] token_env</code>.</span>}</Row>
          <Row label="Decision log">{summary.decision_log ? "Written" : <span>Not written (<code className="font-mono">[log] decisions</code>): only the latest 500 mitigations are kept, in memory.</span>}</Row>
        </dl>
      </Panel>
      <Panel title="Protections and integrations" description="Turned on in the gateway config">
        <ul className="text-[13px]">
          {FEATURES.map(({ key, label, hint }) => {
            const on = Boolean(f[key]);
            return (
              <li key={key} className="flex items-center gap-3 border-b py-2.5 last:border-0">
                {on ? <Check className="size-4 text-[var(--good)]" aria-label="on" /> : <Minus className="size-4 text-muted-foreground" aria-label="off" />}
                <span className={on ? "" : "text-muted-foreground"}>
                  {label}
                  {key === "waf" && on ? ` (paranoia ${String(f.waf_paranoia)})` : ""}
                </span>
                <code className="ml-auto font-mono text-[11.5px] text-muted-foreground">{hint}</code>
              </li>
            );
          })}
        </ul>
      </Panel>
      <Panel title="Endpoints" description="On this admin port" className="lg:col-span-2">
        <ul className="grid gap-x-8 gap-y-1.5 text-[13px] sm:grid-cols-2">
          {[
            ["/metrics", "Prometheus metrics"],
            ["/healthz", "Health (no token)"],
            ["/analytics?range=24h", "This console's traffic data"],
            ["/events?limit=500", "Latest mitigations as decision-log lines"],
            ["/bans", "Active bans"],
            ["/inventory", "API inventory"],
          ].map(([p, d]) => (
            <li key={p} className="flex gap-3">
              <code className="font-mono text-[12.5px]">{p}</code>
              <span className="text-muted-foreground">{d}</span>
            </li>
          ))}
        </ul>
      </Panel>
    </div>
  );
}
