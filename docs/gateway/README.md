# Pattern-Guard Gateway

A reverse proxy that sits in front of any HTTP application and enforces its decisions:

```
client ─► [TLS terminator / CDN] ─► pattern-guard-gateway ─► your app
                                        │
   every request:  allow / deny / challenge lists · custom rules · country policy
                   → verified identity (JWT: HS256, RS256, ES256)
                   → protocol enforcement · honeypot traps and decoys · rate limits
                   → business operations (per-account budgets, allowed sources, replay protection)
                     · login protection (distributed brute force, credential stuffing)
                   → IP reputation (automatic bans, CrowdSec community blocklist, Suricata & Wazuh alerts)
                   → WAF payload inspection (SQLi, XSS, traversal, RFI, RCE, SSRF, PHP/Java/Node code,
                     Log4Shell, XXE, SSTI, NoSQL, prototype pollution, session fixation,
                     malicious uploads)
                   → behavioural ML (bots, scraping, credential stuffing, L7 floods)
                   → one decision: allow · delay · proof-of-work challenge · block (403 / 429 / 4xx)
   every response: security headers · data-leak blocking · decoys (hidden link, comment,
                   honeypot field, robots.txt)
   alongside:      API discovery (inventory, shadow / zombie / changed APIs, draft OpenAPI)
```

## Pages

The reference, one page per group of sections, in this order:

- **[Quick start and decisions](decisions.md)**
  - [Quick start](decisions.md#quick-start)
  - [What each decision does (`mode = "prevent"`)](decisions.md#what-each-decision-does-mode--prevent)
  - [What detect mode still does](decisions.md#what-detect-mode-still-does)
  - [Watching some layers](decisions.md#watching-some-layers)
  - [Client kinds](decisions.md#client-kinds)
  - [Block responses](decisions.md#block-responses)
- **[Client IP and verified identity](identity.md)**
  - [Client IP](identity.md#client-ip)
  - [Verified identity](identity.md#verified-identity)
- **[Rules, rate limits, operations and logins](rules.md)**
  - [Custom rules](rules.md#custom-rules)
  - [Rate limits](rules.md#rate-limits)
  - [Business operations](rules.md#business-operations)
  - [Login protection](rules.md#login-protection)
- **[Object-level authorization (BOLA)](bola.md)**
  - [BOLA detection](bola.md#bola-detection)
- **[Crawlers, bans, traps and deception](bans-and-deception.md)**
  - [Verified crawlers](bans-and-deception.md#verified-crawlers)
  - [Bans and honeypot traps](bans-and-deception.md#bans-and-honeypot-traps)
  - [Deception](bans-and-deception.md#deception)
    - [Who touched it](bans-and-deception.md#who-touched-it)
- **[Protocol, headers, origin, leaks and exploits](hardening.md)**
  - [Protocol enforcement](hardening.md#protocol-enforcement)
  - [Security headers](hardening.md#security-headers)
  - [Origin authentication](hardening.md#origin-authentication)
  - [Data-leak blocking](hardening.md#data-leak-blocking)
  - [Exploit-success detection](hardening.md#exploit-success-detection)
- **[Sessions, APIs, sensitive data, countries and intel](api-and-intel.md)**
  - [Session-sequence scoring](api-and-intel.md#session-sequence-scoring)
  - [API discovery](api-and-intel.md#api-discovery)
    - [Enforcing the spec](api-and-intel.md#enforcing-the-spec)
  - [Sensitive data: endpoint labels and log masking](api-and-intel.md#sensitive-data-endpoint-labels-and-log-masking)
  - [Country access control](api-and-intel.md#country-access-control)
  - [Threat intelligence](api-and-intel.md#threat-intelligence)
- **[Tuning the WAF](waf.md)**
  - [WAF tuning](waf.md#waf-tuning)
    - [Near-duplicates of a blocked payload (`[waf.near_duplicate]`)](waf.md#near-duplicates-of-a-blocked-payload-wafnear_duplicate)
- **[The decision endpoint](decision-endpoint.md)**
  - [Decision endpoint: nginx `auth_request`, Envoy `ext_authz`](decision-endpoint.md#decision-endpoint-nginx-auth_request-envoy-ext_authz)
- **[TLS, WebSockets and connections](connections.md)**
  - [TLS, HTTP/2 and JA4](connections.md#tls-http2-and-ja4)
  - [WebSockets](connections.md#websockets)
  - [Connection-level protection](connections.md#connection-level-protection)
- **[Reload, shutdown, persistence and admin](lifecycle.md)**
  - [Reloading the config](lifecycle.md#reloading-the-config)
  - [Graceful shutdown](lifecycle.md#graceful-shutdown)
  - [Persistence](lifecycle.md#persistence)
  - [Admin endpoints (`admin_listen`, keep private)](lifecycle.md#admin-endpoints-admin_listen-keep-private)
- **[Performance and limits](performance.md)**
  - [Performance](performance.md#performance)
    - [Memory bounds](performance.md#memory-bounds)
  - [Limits of this version](performance.md#limits-of-this-version)
