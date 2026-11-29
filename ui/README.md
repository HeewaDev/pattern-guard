# Pattern-Guard console (admin UI)

The web console on the gateway's admin port (`http://127.0.0.1:9901/`): overview,
security events, bot analytics, bans, API inventory, system. React 19, TypeScript,
Tailwind 4, shadcn/ui (Radix), Recharts, lucide icons; built with Vite.

The build is **committed** in `crates/gateway/src/admin/ui/dist/` and embedded in the
gateway binary (`include_str!` in `crates/gateway/src/admin/mod.rs`), so building the
gateway never needs Node. After changing anything here:

```bash
cd ui
npm ci            # once
npm run build     # type-checks, then writes ../crates/gateway/src/admin/ui/dist
```

and commit the source and the build together. CI (`.github/workflows/ui.yml`) rebuilds
and fails if the committed build differs, if a production dependency has a licence other
than MIT / ISC / Apache-2.0 / BSD, or if the source writes HTML from strings.

Development against a running gateway: `npm run dev` (proxies the API to
`127.0.0.1:9901`).

Rules:

- Everything shown comes from clients (paths, user agents, WAF samples): render it as
  React text, never `dangerouslySetInnerHTML`, `innerHTML` or similar.
- No network beyond the admin port (CSP `connect-src 'self'`), no CDN, no web fonts.
- Charts follow the validated palette in `src/index.css` (allowed, delayed, challenged,
  blocked); a chart with two or more series has a legend, and every chart has a tooltip
  and its values reachable without hovering.
- Licences: MIT, ISC, Apache-2.0 or BSD only (`npm run licences`).
