//! Traffic analytics for the admin UI (`/analytics`): what the gateway decided, per minute
//! for the last 24 hours and per hour for the last 7 days. Counts by action, by the layer
//! that mitigated, by status class; histograms of bot scores and decision times; the
//! top clients, countries, paths (as templates: `/api/items/{n}`) and user agents.
//!
//! Bounded: 1 440 minute and 168 hour buckets, each with at most [`MINUTE_TOP`] /
//! [`HOUR_TOP`] entries per top list (about 6 MB when every entry holds a long user
//! agent). The top lists are space-saving counters: a key's count can be overstated by
//! at most its `err`, so the UI shows `count - err`, a lower bound, and a key with more
//! than 1/K of a bucket's requests is always listed.
//!
//! Recording takes one of [`STRIPES`] locks for the current minute, the one of the
//! worker thread (so threads rarely meet on a lock, whichever clients they serve); the
//! minute is merged into the history when it is over (by the next request on that
//! stripe, or by a read). Nothing waits on I/O.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde_json::{Value, json};

/// Stripes for the current minute.
pub const STRIPES: usize = 8;
/// Top-list entries kept per minute bucket, per hour bucket, and while a minute is
/// recorded (per stripe).
pub const MINUTE_TOP: usize = 10;
pub const HOUR_TOP: usize = 24;
const LIVE_TOP: usize = 32;
const MINUTES: u64 = 24 * 60;
const HOURS: u64 = 7 * 24;
/// Top lists: client address, country, path template, user agent.
const DIMS: [&str; 4] = ["ip", "country", "path", "user_agent"];
/// Actions in the order of the series.
pub const ACTIONS: [&str; 5] = ["allow", "warn", "delay", "challenge", "block"];
const STATUS: [&str; 6] = ["1xx", "2xx", "3xx", "4xx", "5xx", "other"];
/// Decision time histogram: below 25 µs, 50 µs, 100 µs, … doubling; the last is the rest.
const LATENCY_BUCKETS: usize = 14;
const MAX_KEY: usize = 120;

/// One request, as recorded.
pub struct Sample<'a> {
    /// Unix seconds.
    pub now: u64,
    /// An index into [`ACTIONS`].
    pub action: usize,
    /// Whether a mitigation was enforced (`false` in detect mode).
    pub enforced: bool,
    /// The layer that decided a block, challenge or delay.
    pub layer: Option<&'static str>,
    pub status: u16,
    /// 1 (bot) to 99 (human).
    pub bot_score: u8,
    pub decide_us: u64,
    pub ip: IpAddr,
    pub country: Option<&'a str>,
    pub path_template: &'a str,
    pub user_agent: Option<&'a str>,
    /// The strongest WAF finding's class.
    pub waf_class: Option<&'static str>,
}

impl Sample<'_> {
    fn mitigated(&self) -> bool {
        self.action >= 3
    }
}

/// A space-saving counter: at most `cap` keys; a new key takes the place of the
/// smallest, inheriting its count as its error.
#[derive(Clone, Default, Debug)]
struct Top(Vec<Entry>);

#[derive(Clone, Debug)]
struct Entry {
    key: Box<str>,
    count: u64,
    mitigated: u64,
    err: u64,
}

impl Top {
    fn add(&mut self, key: &str, n: u64, mitigated: u64, err: u64, cap: usize) {
        if let Some(e) = self.0.iter_mut().find(|e| &*e.key == key) {
            e.count += n;
            e.mitigated += mitigated;
            e.err += err;
            return;
        }
        if self.0.len() < cap {
            self.0.push(Entry {
                key: key.into(),
                count: n,
                mitigated,
                err,
            });
            return;
        }
        let Some(min) = (0..self.0.len()).min_by_key(|&i| self.0[i].count) else {
            return;
        };
        let floor = self.0[min].count;
        if n + err < floor {
            // smaller than every listed key: it can't be a heavy hitter of this list
            return;
        }
        self.0[min] = Entry {
            key: key.into(),
            count: floor + n,
            mitigated,
            err: floor + err,
        };
    }

    fn merge(&mut self, other: &Top, cap: usize) {
        for e in &other.0 {
            self.add(&e.key, e.count, e.mitigated, e.err, cap);
        }
    }

    /// Entries by their lower bound, largest first, at most `n`; those with a lower
    /// bound of 0 are left out.
    fn json(&self, n: usize) -> Value {
        let mut v: Vec<&Entry> = self.0.iter().filter(|e| e.count > e.err).collect();
        v.sort_by(|a, b| {
            (b.count - b.err)
                .cmp(&(a.count - a.err))
                .then_with(|| a.key.cmp(&b.key))
        });
        Value::Array(
            v.into_iter()
                .take(n)
                .map(|e| {
                    json!({
                        "key": &*e.key,
                        "count": e.count - e.err,
                        "mitigated": e.mitigated.min(e.count - e.err),
                    })
                })
                .collect(),
        )
    }
}

/// A small map from names to counts (layers, WAF classes).
#[derive(Clone, Default, Debug)]
struct Tally(Vec<(&'static str, u64)>);

impl Tally {
    fn add(&mut self, k: &'static str, n: u64) {
        match self.0.iter_mut().find(|(x, _)| *x == k) {
            Some(e) => e.1 += n,
            None => self.0.push((k, n)),
        }
    }
    fn merge(&mut self, o: &Tally) {
        for (k, n) in &o.0 {
            self.add(k, *n);
        }
    }
    fn json(&self) -> Value {
        let mut v = self.0.clone();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        Value::Object(
            v.into_iter()
                .map(|(k, n)| (k.to_string(), n.into()))
                .collect(),
        )
    }
}

#[derive(Clone, Default, Debug)]
struct Counts {
    requests: u64,
    actions: [u64; 5],
    /// Mitigations decided but not enforced (detect mode).
    logged_only: u64,
    layers: Tally,
    waf: Tally,
    status: [u64; 6],
    bot: [u64; 10],
    latency: [u64; LATENCY_BUCKETS],
    top: [Top; 4],
}

impl Counts {
    fn record(&mut self, s: &Sample<'_>, keys: [&str; 4], cap: usize) {
        self.requests += 1;
        self.actions[s.action.min(4)] += 1;
        if s.action >= 2 && !s.enforced {
            self.logged_only += 1;
        }
        if let (Some(l), true) = (s.layer, s.action >= 2) {
            self.layers.add(l, 1);
        }
        if let Some(c) = s.waf_class {
            self.waf.add(c, 1);
        }
        self.status[match s.status {
            100..=199 => 0,
            200..=299 => 1,
            300..=399 => 2,
            400..=499 => 3,
            500..=599 => 4,
            _ => 5,
        }] += 1;
        self.bot[usize::from(s.bot_score.clamp(1, 99) - 1) / 10] += 1;
        self.latency[latency_bucket(s.decide_us)] += 1;
        let m = u64::from(s.mitigated());
        for (top, k) in self.top.iter_mut().zip(keys) {
            top.add(k, 1, m, 0, cap);
        }
    }

    fn merge(&mut self, o: &Counts, cap: usize) {
        self.requests += o.requests;
        for (a, b) in self.actions.iter_mut().zip(o.actions) {
            *a += b;
        }
        self.logged_only += o.logged_only;
        self.layers.merge(&o.layers);
        self.waf.merge(&o.waf);
        for (a, b) in self.status.iter_mut().zip(o.status) {
            *a += b;
        }
        for (a, b) in self.bot.iter_mut().zip(o.bot) {
            *a += b;
        }
        for (a, b) in self.latency.iter_mut().zip(o.latency) {
            *a += b;
        }
        for (a, b) in self.top.iter_mut().zip(&o.top) {
            a.merge(b, cap);
        }
    }
}

fn clip(s: &str) -> &str {
    if s.len() <= MAX_KEY {
        return s;
    }
    let mut end = MAX_KEY;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn latency_bucket(us: u64) -> usize {
    let mut limit = 25;
    for i in 0..LATENCY_BUCKETS - 1 {
        if us < limit {
            return i;
        }
        limit *= 2;
    }
    LATENCY_BUCKETS - 1
}

/// The upper end of a latency bucket, in milliseconds (the last: the one before × 2).
fn latency_upper_ms(i: usize) -> f64 {
    25.0 * f64::from(1u32 << i.min(LATENCY_BUCKETS - 1)) / 1000.0
}

/// A ring of buckets, each stamped with the period it holds.
struct Ring {
    buckets: Vec<Option<(u64, Counts)>>,
    cap: usize,
}

impl Ring {
    fn new(len: u64, cap: usize) -> Self {
        Self {
            buckets: vec![None; len as usize],
            cap,
        }
    }

    fn add(&mut self, period: u64, c: &Counts) {
        let len = self.buckets.len() as u64;
        let slot = &mut self.buckets[(period % len) as usize];
        match slot {
            Some((p, b)) if *p == period => b.merge(c, self.cap),
            _ => {
                let mut b = Counts::default();
                b.merge(c, self.cap);
                *slot = Some((period, b));
            }
        }
    }

    /// The buckets of periods `from..=to`.
    fn range(&self, from: u64, to: u64) -> impl Iterator<Item = (u64, &Counts)> {
        self.buckets.iter().filter_map(move |b| match b {
            Some((p, c)) if (from..=to).contains(p) => Some((*p, c)),
            _ => None,
        })
    }
}

struct Live {
    minute: u64,
    counts: Counts,
}

struct History {
    minutes: Ring,
    hours: Ring,
}

/// The analytics of one gateway process (not persisted: a restart starts empty).
pub struct Analytics {
    live: Vec<Mutex<Live>>,
    history: Mutex<History>,
}

/// Worker threads take stripes in turn.
static NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static STRIPE: usize = NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) % STRIPES;
}

impl Default for Analytics {
    fn default() -> Self {
        Self {
            live: (0..STRIPES)
                .map(|_| {
                    Mutex::new(Live {
                        minute: 0,
                        counts: Counts::default(),
                    })
                })
                .collect(),
            history: Mutex::new(History {
                minutes: Ring::new(MINUTES, MINUTE_TOP),
                hours: Ring::new(HOURS, HOUR_TOP),
            }),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Analytics {
    pub fn record(&self, s: &Sample<'_>) {
        let minute = s.now / 60;
        // the keys before the lock
        let ip = s.ip.to_string();
        let keys = [
            clip(&ip),
            clip(s.country.unwrap_or("unknown")),
            clip(s.path_template),
            clip(s.user_agent.unwrap_or("(none)")),
        ];
        let stripe = STRIPE.with(|s| *s);
        let mut live = lock(&self.live[stripe]);
        if live.minute != minute {
            self.flush(&mut live);
            live.minute = minute;
        }
        live.counts.record(s, keys, LIVE_TOP);
    }

    /// Moves a finished minute into the history.
    fn flush(&self, live: &mut Live) {
        if live.counts.requests == 0 {
            return;
        }
        let counts = std::mem::take(&mut live.counts);
        let mut h = lock(&self.history);
        h.minutes.add(live.minute, &counts);
        h.hours.add(live.minute / 60, &counts);
    }

    /// The analytics of the last `range_secs` (at most 7 days) at `now`, in steps of
    /// `step_secs`: minute buckets up to 24 hours, hour buckets beyond.
    pub fn json(&self, now: u64, range_secs: u64, step_secs: u64) -> Value {
        let range_secs = range_secs.clamp(60, HOURS * 3600);
        let hourly = range_secs > MINUTES * 60;
        let period = if hourly { 3600 } else { 60 };
        let step = step_secs.max(period) / period * period;
        let now_minute = now / 60;
        // finished minutes still on a stripe; the current one is read live
        let mut current = Counts::default();
        for s in &self.live {
            let mut live = lock(s);
            match live.minute.cmp(&now_minute) {
                std::cmp::Ordering::Less => {
                    self.flush(&mut live);
                    live.minute = now_minute;
                }
                std::cmp::Ordering::Equal => current.merge(&live.counts, LIVE_TOP),
                // a request stamped later than this read's clock: next read
                std::cmp::Ordering::Greater => {}
            }
        }
        let h = lock(&self.history);
        let ring = if hourly { &h.hours } else { &h.minutes };
        let cap = ring.cap;
        let to = now / period;
        let from = (now.saturating_sub(range_secs) / period) + 1;
        let first_step = (from * period) / step * step;
        let n_steps = ((to * period - first_step) / step + 1) as usize;
        let mut series: Vec<Counts> = vec![Counts::default(); n_steps];
        let mut total = Counts::default();
        let mut add = |p: u64, c: &Counts| {
            let i = ((p * period - first_step) / step) as usize;
            if let Some(s) = series.get_mut(i) {
                s.merge(c, 0);
            }
            total.merge(c, cap);
        };
        for (p, c) in ring.range(from, to) {
            add(p, c);
        }
        drop(h);
        // the minute in progress (not in the history yet)
        add(if hourly { now_minute / 60 } else { now_minute }, &current);
        let points: Vec<Value> = series
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let mut o = serde_json::Map::new();
                o.insert("t".into(), (first_step + i as u64 * step).into());
                o.insert("requests".into(), c.requests.into());
                for (a, n) in ACTIONS.iter().zip(c.actions) {
                    o.insert((*a).into(), n.into());
                }
                Value::Object(o)
            })
            .collect();
        let top: serde_json::Map<String, Value> = DIMS
            .iter()
            .zip(&total.top)
            .map(|(d, t)| ((*d).to_string(), t.json(10)))
            .collect();
        json!({
            "now": now,
            "range_secs": range_secs,
            "step_secs": step,
            "series": points,
            "totals": {
                "requests": total.requests,
                "actions": ACTIONS.iter().zip(total.actions).map(|(a, n)| ((*a).to_string(), Value::from(n))).collect::<serde_json::Map<_, _>>(),
                "logged_only": total.logged_only,
                "status": STATUS.iter().zip(total.status).map(|(a, n)| ((*a).to_string(), Value::from(n))).collect::<serde_json::Map<_, _>>(),
            },
            "layers": total.layers.json(),
            "waf_classes": total.waf.json(),
            "bot_scores": total.bot.to_vec(),
            "decision_ms": percentiles(&total.latency),
            "top": top,
        })
    }
}

/// p50, p95, p99 of a latency histogram (each the upper end of its bucket).
fn percentiles(h: &[u64; LATENCY_BUCKETS]) -> Value {
    let total: u64 = h.iter().sum();
    let at = |q: f64| -> Value {
        if total == 0 {
            return Value::Null;
        }
        let want = (q * total as f64).ceil() as u64;
        let mut seen = 0;
        for (i, n) in h.iter().enumerate() {
            seen += n;
            if seen >= want {
                return latency_upper_ms(i).into();
            }
        }
        latency_upper_ms(LATENCY_BUCKETS - 1).into()
    };
    json!({ "p50": at(0.5), "p95": at(0.95), "p99": at(0.99) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(now: u64, ip: &str, action: usize, path: &'static str) -> Sample<'static> {
        Sample {
            now,
            action,
            enforced: true,
            layer: (action >= 3).then_some("waf"),
            status: if action == 4 { 403 } else { 200 },
            bot_score: if action == 4 { 2 } else { 90 },
            decide_us: 120,
            ip: ip.parse().unwrap(),
            country: Some("DE"),
            path_template: path,
            user_agent: Some("curl/8"),
            waf_class: (action == 4).then_some("sql_injection"),
        }
    }

    #[test]
    fn series_totals_and_tops_over_minutes_and_the_live_one() {
        let a = Analytics::default();
        let t0 = 1_800_000_000; // a minute boundary (30 000 000 minutes)
        for m in 0..30u64 {
            for i in 0..10 {
                a.record(&sample(
                    t0 + m * 60 + i,
                    "198.51.100.1",
                    0,
                    "/api/items/{n}",
                ));
            }
            a.record(&sample(t0 + m * 60 + 30, "203.0.113.9", 4, "/login"));
        }
        let now = t0 + 29 * 60 + 40; // inside the last minute, still live
        let v = a.json(now, 30 * 60, 60);
        assert_eq!(v["totals"]["requests"], 330);
        assert_eq!(v["totals"]["actions"]["block"], 30);
        assert_eq!(v["layers"]["waf"], 30);
        assert_eq!(v["waf_classes"]["sql_injection"], 30);
        assert_eq!(v["totals"]["status"]["4xx"], 30);
        let series = v["series"].as_array().unwrap();
        assert_eq!(series.len(), 30);
        assert!(
            series
                .iter()
                .all(|p| p["requests"] == 11 && p["block"] == 1),
            "{series:?}"
        );
        assert_eq!(series.last().unwrap()["t"], t0 + 29 * 60);
        let ips = v["top"]["ip"].as_array().unwrap();
        assert_eq!(
            (ips[0]["key"].as_str(), ips[0]["count"].as_u64()),
            (Some("198.51.100.1"), Some(300))
        );
        assert_eq!(
            (ips[1]["key"].as_str(), ips[1]["mitigated"].as_u64()),
            (Some("203.0.113.9"), Some(30))
        );
        assert_eq!(v["top"]["path"][0]["key"], "/api/items/{n}");
        assert_eq!(v["bot_scores"][0], 30);
        assert_eq!(v["bot_scores"][8], 300);
        assert_eq!(v["decision_ms"]["p50"], 0.2);
        // steps of 5 minutes add up
        let v5 = a.json(now, 30 * 60, 300);
        let s5 = v5["series"].as_array().unwrap();
        assert_eq!(
            s5.iter()
                .map(|p| p["requests"].as_u64().unwrap())
                .sum::<u64>(),
            330
        );
        // hourly buckets beyond 24 h hold the same requests
        let w = a.json(now, 7 * 86_400, 3600);
        assert_eq!(w["totals"]["requests"], 330);
        // outside the range: nothing
        let later = a.json(now + 3 * 3600, 30 * 60, 60);
        assert_eq!(later["totals"]["requests"], 0);
    }

    #[test]
    fn top_lists_stay_bounded_and_keep_heavy_hitters() {
        let a = Analytics::default();
        let t0 = 1_800_000_000;
        // a heavy client among 5 000 one-off addresses
        for i in 0..5000u32 {
            let ip = std::net::Ipv4Addr::from(0x0a00_0000 + i).to_string();
            a.record(&Sample {
                ip: ip.parse().unwrap(),
                ..sample(t0 + u64::from(i % 60), "0.0.0.0", 0, "/")
            });
            if i % 10 == 0 {
                a.record(&sample(t0 + u64::from(i % 60), "198.51.100.200", 4, "/"));
            }
        }
        let v = a.json(t0 + 61, 3600, 60);
        let ips = v["top"]["ip"].as_array().unwrap();
        assert_eq!(ips[0]["key"], "198.51.100.200");
        assert!(
            ips[0]["count"].as_u64().unwrap() <= 500,
            "a lower bound never overstates"
        );
        assert!(ips.len() <= 10);
        let h = lock(&a.history);
        let kept: usize = h
            .minutes
            .buckets
            .iter()
            .flatten()
            .map(|(_, c)| c.top[0].0.len())
            .sum();
        assert!(kept <= MINUTE_TOP * 2, "{kept}");
    }

    #[test]
    fn latency_buckets_and_long_keys() {
        assert_eq!(latency_bucket(10), 0);
        assert_eq!(latency_bucket(30), 1);
        assert_eq!(latency_bucket(u64::MAX), LATENCY_BUCKETS - 1);
        let long = "é".repeat(200);
        assert!(clip(&long).len() <= MAX_KEY && clip(&long).is_char_boundary(clip(&long).len()));
    }
}
