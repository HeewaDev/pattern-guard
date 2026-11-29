// Pattern-Guard admin UI. Served by the admin port, talks only to it (CSP connect-src
// 'self'). Everything shown is built with textContent, never parsed as HTML: values
// come from clients (paths, user agents, WAF samples).
'use strict';

const TOKEN_KEY = 'pattern-guard-admin-token';
const POLL_MS = 5000;
const INVENTORY_POLL_MS = 30000;

const state = {
  token: readToken(),
  tab: 'overview',
  prev: null, // { t, requests, decisionSum, decisionCount } of the last overview poll
  events: [],
  expanded: new Set(),
  inventoryAt: 0,
  timer: null,
};

function readToken() {
  try { return sessionStorage.getItem(TOKEN_KEY) || ''; } catch (_) { return ''; }
}
function writeToken(t) {
  try { if (t) sessionStorage.setItem(TOKEN_KEY, t); else sessionStorage.removeItem(TOKEN_KEY); } catch (_) { /* private mode */ }
}

const $ = (id) => document.getElementById(id);

// el('td', { className: 'mono' }, 'text', child, ...)
function el(tag, props, ...children) {
  const e = document.createElement(tag);
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v === undefined || v === null) continue;
      if (k === 'className' || k === 'textContent' || k === 'title' || k === 'type' || k === 'colSpan') e[k] = v;
      else e.setAttribute(k, v);
    }
  }
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    e.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return e;
}

class Unauthorised extends Error {}

async function api(path, opts = {}) {
  const headers = {};
  if (state.token) headers.Authorization = 'Bearer ' + state.token;
  const r = await fetch(path, { ...opts, headers, cache: 'no-store', credentials: 'omit' });
  if (r.status === 401) {
    showLogin(state.token ? 'That token was refused.' : '');
    throw new Unauthorised();
  }
  if (!r.ok) throw new Error(path + ': HTTP ' + r.status + ' ' + (await r.text()).slice(0, 200));
  return r;
}
const getJson = async (path) => (await api(path)).json();

// ---- formatting ----

const nf = new Intl.NumberFormat();
const n = (v) => nf.format(Math.round(v));
function rate(v) {
  if (!Number.isFinite(v)) return '—';
  return v >= 100 ? n(v) + '/s' : v.toFixed(v >= 10 ? 1 : 2) + '/s';
}
function duration(secs) {
  if (secs === null || secs === undefined) return 'never';
  secs = Math.max(0, Math.round(secs));
  const d = Math.floor(secs / 86400), h = Math.floor(secs % 86400 / 3600), m = Math.floor(secs % 3600 / 60);
  if (d) return d + ' d ' + h + ' h';
  if (h) return h + ' h ' + m + ' min';
  if (m) return m + ' min';
  return secs + ' s';
}
function clock(ts) {
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? String(ts) : d.toLocaleTimeString([], { hour12: false });
}

// ---- Prometheus text ----

function parseMetrics(text) {
  const m = new Map();
  for (const line of text.split('\n')) {
    if (!line || line[0] === '#') continue;
    const x = /^([a-zA-Z_:][\w:]*)(?:\{([^}]*)\})?\s+(\S+)/.exec(line);
    if (!x) continue;
    const labels = {};
    if (x[2]) for (const p of x[2].matchAll(/(\w+)="((?:[^"\\]|\\.)*)"/g)) labels[p[1]] = p[2];
    if (!m.has(x[1])) m.set(x[1], []);
    m.get(x[1]).push({ labels, v: Number(x[3]) });
  }
  return m;
}
const total = (m, name, keep) => (m.get(name) || []).filter((s) => !keep || keep(s.labels)).reduce((a, s) => a + s.v, 0);
function byLabel(m, name, label) {
  const out = {};
  for (const s of m.get(name) || []) {
    const k = s.labels[label] || '—';
    out[k] = (out[k] || 0) + s.v;
  }
  return out;
}

// ---- views ----

function bars(target, entries, kind) {
  const rows = entries.filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]);
  const box = $(target);
  box.replaceChildren();
  if (!rows.length) { box.append(el('div', { className: 'none' }, 'Nothing yet')); return; }
  const max = rows[0][1];
  for (const [name, v] of rows) {
    const fill = el('div', { className: 'bar-fill ' + (kind ? kind(name) : '') });
    fill.style.width = (100 * v / max).toFixed(1) + '%';
    box.append(el('div', { className: 'bar-row' },
      el('span', { className: 'name', title: name }, name),
      el('div', { className: 'bar-track' }, fill),
      el('span', { className: 'count' }, n(v))));
  }
}

function tile(label, value, sub) {
  return el('div', { className: 'tile' },
    el('div', { className: 'label' }, label),
    el('div', { className: 'value' }, value),
    el('div', { className: 'sub' }, sub || ' '));
}

let summary = null;

function renderHeader(s) {
  summary = s;
  const mode = $('mode');
  mode.hidden = false;
  mode.className = 'pill ' + s.mode;
  mode.textContent = s.mode === 'detect' ? 'Detect: logging only' : 'Prevent';
  $('meta').textContent = 'v' + s.version + ' · ' + s.listen + ' → ' + s.upstream + ' · up ' + duration(s.uptime_secs);
  const banner = $('banner');
  const notes = [];
  if (!s.admin_token) notes.push('This admin port has no token: anyone who reaches it can lift bans and read the decisions. Set [admin] token_env.');
  if (!s.decision_log) notes.push('No decision log is written ([log] decisions): only the latest 500 blocks, challenges and delays are kept, in memory.');
  banner.hidden = !notes.length;
  banner.replaceChildren(...notes.map((t) => el('p', null, t)));
  $('signout').hidden = !state.token;
}

async function overview() {
  const [s, text, bans] = await Promise.all([getJson('/summary'), api('/metrics').then((r) => r.text()), getJson('/bans')]);
  renderHeader(s);
  const m = parseMetrics(text);
  const now = Date.now();
  const requests = total(m, 'pattern_guard_requests_total');
  const actions = byLabel(m, 'pattern_guard_requests_total', 'action');
  const decisionSum = total(m, 'pattern_guard_decision_seconds_sum');
  const decisionCount = total(m, 'pattern_guard_decision_seconds_count');
  let perSec = NaN, recentMs = NaN;
  if (state.prev) {
    const dt = (now - state.prev.t) / 1000;
    perSec = (requests - state.prev.requests) / dt;
    const dc = decisionCount - state.prev.decisionCount;
    if (dc > 0) recentMs = 1000 * (decisionSum - state.prev.decisionSum) / dc;
  }
  state.prev = { t: now, requests, decisionSum, decisionCount };
  const avgMs = decisionCount ? 1000 * decisionSum / decisionCount : 0;
  const blocked = actions.block || 0;
  const passed = total(m, 'pattern_guard_challenges_passed_total');
  const failed = total(m, 'pattern_guard_challenges_failed_total');
  const tiles = [
    tile('Requests', n(requests), state.prev && Number.isFinite(perSec) ? rate(perSec) + ' now' : 'since start'),
    tile('Blocked', n(blocked), requests ? (100 * blocked / requests).toFixed(2) + ' % of requests' : ''),
    tile('Challenged', n(actions.challenge || 0), 'passed ' + n(passed) + ' · failed ' + n(failed)),
    s.mode === 'detect'
      ? tile('Would mitigate', n(total(m, 'pattern_guard_would_mitigate_total')), 'detect mode: not enforced')
      : tile('Delayed', n(actions.delay || 0), ''),
    tile('Decision time', avgMs.toFixed(2) + ' ms', Number.isFinite(recentMs) ? recentMs.toFixed(2) + ' ms now' : 'average, upstream excluded'),
    tile('Active bans', n(bans.bans.length), n(total(m, 'pattern_guard_intel_entries')) + ' reputation entries'),
  ];
  $('tiles').replaceChildren(...tiles);
  bars('by-action', Object.entries(actions), (a) => a);
  bars('by-layer', Object.entries(byLabel(m, 'pattern_guard_blocked_total', 'layer')), () => 'block');
  bars('by-class', Object.entries(byLabel(m, 'pattern_guard_waf_findings_total', 'class')));
  const nd = byLabel(m, 'pattern_guard_near_duplicates_total', 'result');
  bars('agent', [
    ['Near-duplicates blocked', nd.block || 0],
    ['Near-duplicates counted', nd.count || 0],
    ['Banned for near-duplicates', nd.ban || 0],
    ['Exploit successes seen', total(m, 'pattern_guard_exploit_successes_total')],
    ['Sessions decided', total(m, 'pattern_guard_sessions_decided_total')],
    ['Decoy touches', total(m, 'pattern_guard_decoy_touches_total')],
    ['Bans pushed to CrowdSec', total(m, 'pattern_guard_crowdsec_bans_pushed_total')],
  ]);
  const f = s.features;
  const chips = [
    ['WAF' + (f.waf ? ' (paranoia ' + f.waf_paranoia + ')' : ''), f.waf],
    ['TLS', f.tls], ['Decision endpoint', f.authz], ['CrowdSec', f.crowdsec], ['CrowdSec push', f.crowdsec_push],
    ['Exploit detection', f.exploit_detection], ['Sessions', f.sessions], ['WebSockets', f.websocket],
    ['Persistence', f.persistence], ['Decision log', s.decision_log], ['Admin token', s.admin_token],
  ].map(([name, on]) => el('span', { className: 'chip' + (on ? ' on' : ''), title: on ? 'on' : 'off' }, (on ? '● ' : '○ ') + name));
  chips.push(el('span', { className: 'chip', title: 'behavioural model' }, s.model));
  $('features').replaceChildren(...chips);
}

function eventText(e) {
  const pg = e.pattern_guard || {}, h = e.http || {};
  return [e.src_ip, h.url, h.http_method, h.hostname, pg.layer, pg.action, (pg.reasons || []).join(' '), pg.request_id]
    .join(' ').toLowerCase();
}

function renderEvents() {
  const q = $('filter').value.trim().toLowerCase();
  const act = $('action-filter').value;
  const shown = state.events.filter((e) => (!act || (e.pattern_guard || {}).action === act) && (!q || eventText(e).includes(q)));
  $('dec-count').textContent = shown.length === state.events.length
    ? n(shown.length) + ' latest'
    : n(shown.length) + ' of ' + n(state.events.length);
  $('dec-empty').hidden = state.events.length > 0;
  const body = $('dec-table').tBodies[0];
  body.replaceChildren();
  for (const e of shown) {
    const pg = e.pattern_guard || {}, h = e.http || {};
    const id = pg.request_id || '';
    const open = state.expanded.has(id);
    const row = el('tr', { className: 'event', tabindex: '0', 'aria-expanded': String(open) },
      el('td', { className: 'time', title: e.timestamp }, clock(e.timestamp)),
      el('td', { className: 'action ' + pg.action }, pg.action, pg.enforced ? null : el('span', { className: 'would' }, ' (would)')),
      el('td', null, pg.layer),
      el('td', { className: 'mono' }, e.src_ip),
      el('td', { className: 'mono clip', title: (h.http_method || '') + ' ' + (h.url || '') }, (h.http_method || '') + ' ' + (h.url || '')),
      el('td', { className: 'num' }, h.status),
      el('td', { className: 'reason', title: (pg.reasons || []).join('\n') }, (pg.reasons || [])[0] || ''));
    const toggle = () => {
      if (state.expanded.has(id)) state.expanded.delete(id); else state.expanded.add(id);
      renderEvents();
    };
    row.addEventListener('click', toggle);
    row.addEventListener('keydown', (k) => { if (k.key === 'Enter' || k.key === ' ') { k.preventDefault(); toggle(); } });
    body.append(row);
    if (open) body.append(detailRow(e));
  }
}

function detailRow(e) {
  const pg = e.pattern_guard || {}, h = e.http || {};
  const dl = el('dl');
  const add = (k, v) => { if (v !== undefined && v !== null && v !== '') dl.append(el('dt', null, k), el('dd', null, v)); };
  add('Request id', el('span', { className: 'mono' }, pg.request_id));
  add('Time', e.timestamp);
  add('Host', h.hostname);
  add('User agent', h.http_user_agent);
  add('Peer', e.peer_ip !== e.src_ip ? e.peer_ip : null);
  add('Mode', pg.enforced ? 'enforced' : 'detect mode: not enforced');
  add('Risk · bot score', pg.risk + ' · ' + pg.bot_score);
  add('Country', pg.country);
  if (pg.reputation) add('Reputation', pg.reputation.source + ': ' + pg.reputation.reason);
  if (pg.user) add('User', pg.user);
  if ((pg.reasons || []).length) add('Reasons', el('ul', null, ...pg.reasons.map((r) => el('li', null, r))));
  if ((pg.waf || []).length) {
    add('WAF', el('ul', null, ...pg.waf.map((f) => el('li', null,
      f.class + ' ' + Number(f.score).toFixed(1) + ' at ', el('span', { className: 'mono' }, f.location),
      f.sample ? el('div', { className: 'mono muted' }, f.sample) : null))));
  }
  return el('tr', { className: 'detail' }, el('td', { colSpan: 7 }, dl));
}

async function decisions() {
  const [s, ev] = await Promise.all([getJson('/summary'), getJson('/events?limit=500')]);
  renderHeader(s);
  state.events = ev.events;
  renderEvents();
}

async function bans() {
  const [s, b] = await Promise.all([getJson('/summary'), getJson('/bans')]);
  renderHeader(s);
  const body = $('ban-table').tBodies[0];
  body.replaceChildren();
  $('ban-empty').hidden = b.bans.length > 0;
  const list = b.bans.slice().sort((x, y) => (y.expires_in_secs ?? Infinity) - (x.expires_in_secs ?? Infinity));
  for (const ban of list) {
    const button = el('button', { type: 'button', className: 'danger' }, 'Lift');
    let armed = null;
    button.addEventListener('click', async () => {
      if (!armed) {
        button.classList.add('armed');
        button.textContent = 'Lift ban on ' + ban.ip + '?';
        armed = setTimeout(() => { armed = null; button.classList.remove('armed'); button.textContent = 'Lift'; }, 4000);
        return;
      }
      clearTimeout(armed);
      button.disabled = true;
      try {
        await api('/bans/unban?ip=' + encodeURIComponent(ban.ip), { method: 'POST' });
        await bans();
      } catch (err) { if (!(err instanceof Unauthorised)) fail(err); }
    });
    body.append(el('tr', null,
      el('td', { className: 'mono' }, ban.ip),
      el('td', null, ban.reason),
      el('td', { className: 'time' }, duration(ban.expires_in_secs)),
      el('td', { className: 'num' }, button)));
  }
}

async function inventory() {
  const [s, inv] = await Promise.all([getJson('/summary'), getJson('/inventory')]);
  renderHeader(s);
  state.inventoryAt = Date.now();
  $('inv-summary').textContent = n(inv.count) + ' routes · ' + n(inv.confirmed) + ' confirmed · ' + n(inv.probation) + ' on probation'
    + (inv.spec ? ' · ' + n((inv.spec.zombies || []).length) + ' zombie operations in the spec' : '');
  $('inv-empty').hidden = inv.routes.length > 0;
  const body = $('inv-table').tBodies[0];
  body.replaceChildren();
  for (const r of inv.routes) {
    const params = (r.params || []).map((p) => p.in + ':' + p.name + ' (' + p.type + ')');
    const auth = r.auth || {};
    const sampled = (auth.with || 0) + (auth.without || 0);
    body.append(el('tr', null,
      el('td', { className: 'mono' }, r.method + ' ' + r.template, r.confirmed ? null : el('span', { className: 'would' }, ' probation')),
      el('td', { className: 'num' }, n(r.stats.requests)),
      el('td', { className: 'num' }, n(r.stats.blocked)),
      el('td', null, sampled ? Math.round(100 * auth.with / sampled) + ' %' + ((auth.schemes || []).length ? ' · ' + auth.schemes.join(', ') : '') : '—'),
      el('td', { className: 'mono clip', title: params.join('\n') }, params.length ? params.join(', ') : '—'),
      el('td', null, (r.data && r.data.sensitivity) || '—'),
      el('td', null, r.spec === undefined || r.spec === null ? '—' : (typeof r.spec === 'string' ? r.spec : (r.spec.status || JSON.stringify(r.spec))))));
  }
}

// ---- shell ----

const VIEWS = { overview, decisions, bans, inventory };

function showLogin(message) {
  for (const v of document.querySelectorAll('.view')) v.hidden = true;
  $('login').hidden = false;
  $('login-error').hidden = !message;
  $('login-error').textContent = message || '';
  $('token').focus();
}

function fail(err) {
  const banner = $('banner');
  banner.hidden = false;
  banner.textContent = 'Could not load: ' + err.message;
}

async function refresh() {
  clearTimeout(state.timer);
  if (document.hidden) return;
  if (state.tab === 'inventory' && Date.now() - state.inventoryAt < INVENTORY_POLL_MS - 500 && $('inv-table').tBodies[0].rows.length) {
    state.timer = setTimeout(refresh, POLL_MS);
    return;
  }
  try {
    await VIEWS[state.tab]();
    $('login').hidden = true;
    for (const v of document.querySelectorAll('.view')) v.hidden = v.id !== state.tab;
    $('updated').textContent = 'Updated ' + new Date().toLocaleTimeString([], { hour12: false }) + ' · refreshes every ' + POLL_MS / 1000 + ' s';
  } catch (err) {
    if (err instanceof Unauthorised) return; // the login form is showing
    fail(err);
  }
  state.timer = setTimeout(refresh, POLL_MS);
}

function route() {
  const tab = location.hash.replace('#', '');
  state.tab = Object.hasOwn(VIEWS, tab) ? tab : 'overview';
  for (const a of document.querySelectorAll('.tabs a')) {
    if (a.dataset.tab === state.tab) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  }
  if (state.tab === 'inventory') state.inventoryAt = 0;
  refresh();
}

document.addEventListener('DOMContentLoaded', () => {
  $('login-form').addEventListener('submit', (e) => {
    e.preventDefault();
    state.token = $('token').value.trim();
    writeToken(state.token);
    $('token').value = '';
    refresh();
  });
  $('signout').addEventListener('click', () => {
    state.token = '';
    writeToken('');
    showLogin('');
  });
  $('filter').addEventListener('input', renderEvents);
  $('action-filter').addEventListener('change', renderEvents);
  $('openapi').addEventListener('click', async (e) => {
    // the draft needs the token too: fetch it and save it as a file
    e.preventDefault();
    try {
      const blob = await (await api('/inventory/openapi.json')).blob();
      const a = el('a', { href: URL.createObjectURL(blob), download: 'openapi-draft.json' });
      document.body.append(a);
      a.click();
      setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    } catch (err) { if (!(err instanceof Unauthorised)) fail(err); }
  });
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
  window.addEventListener('hashchange', route);
  route();
});
