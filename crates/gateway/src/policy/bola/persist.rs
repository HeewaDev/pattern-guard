//! `[bola]` state across restarts: the owned objects of each user (their Bloom filters,
//! hashed by construction) and the endpoints' baselines, in `<persistence.path>.bola`
//! (written and read by `persistence.rs`). Windows and sharers are short-lived and
//! start empty.
//!
//! Users are written least recently active first, so restoring them in file order gives
//! back the recency order the LRU had, and `max_users` keeps the most recent. A file made
//! with another filter size (`max_ids_per_user` changed) restores no users. Baselines of
//! endpoints no longer configured are dropped.
//!
//! Both directions stream: the save copies 256 users per hold of the lock and
//! writes them before copying more (filter words as fixed-width hex, never a string per
//! user for the whole table), and the restore keeps only the last `max_users` users while
//! it reads, so memory stays at about one table whatever the file holds. The file itself
//! may be at most [`max_file_bytes`].

use std::collections::VecDeque;
use std::fmt;
use std::marker::PhantomData;

use serde::de::{DeserializeOwned, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::store::{BUCKETS, Baseline, BolaState, Histogram, Limits, Owned, bloom_bits};

/// Version of the `.bola` file (2: ids keyed by resource namespace, levels that move at
/// a bounded rate).
pub const FORMAT: u32 = 2;

/// Users copied per hold of the lock while saving.
const CHUNK: usize = 256;

/// The largest `.bola` file restored for `limits`: four times what `max_users` users
/// can need, so lowering `max_users` up to four times keeps the file usable, plus room
/// for the baselines. A larger file is refused without being read.
pub fn max_file_bytes(limits: Limits) -> u64 {
    let per_user = bloom_bits(limits.max_ids_per_user) as u64 / 2 + 96;
    16 * 1024 * 1024 + 4 * limits.max_users as u64 * per_user
}

/// Filter words as one string, 16 hex digits each.
struct Words<'a>(&'a [u64]);

impl fmt::Display for Words<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|w| write!(f, "{w:016x}"))
    }
}

fn parse_words(s: &str) -> Option<Vec<u64>> {
    if s.len() % 16 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len() / 16)
        .map(|i| u64::from_str_radix(&s[i * 16..i * 16 + 16], 16).ok())
        .collect()
}

fn parse_hash(s: &str) -> Option<u64> {
    (s.len() == 16).then(|| u64::from_str_radix(s, 16).ok())?
}

fn histogram(w: &[f64]) -> Option<Histogram> {
    if w.len() != BUCKETS || !w.iter().all(|x| x.is_finite() && *x >= 0.0) {
        return None;
    }
    let mut h = Histogram::default();
    h.w.copy_from_slice(w);
    Some(h)
}

/// The state to save ([`BolaState::export`]), serialised as it is copied.
pub struct Export<'a> {
    state: &'a BolaState,
    bits: usize,
}

struct Users<'a> {
    state: &'a BolaState,
    /// Least recently active first.
    keys: Vec<u64>,
}

impl Serialize for Export<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let (keys, baselines): (Vec<u64>, Vec<(u64, Baseline)>) = {
            let g = self.state.lock();
            (
                g.owned.iter().rev().map(|(k, _)| *k).collect(),
                g.baselines.iter().rev().map(|(k, b)| (*k, *b)).collect(),
            )
        };
        let baselines: Vec<SavedBaseline> = (baselines.into_iter())
            .map(|(k, b)| SavedBaseline {
                endpoint: format!("{k:016x}"),
                folded: b.folded,
                unowned: b.unowned.w.to_vec(),
                distinct: b.distinct.w.to_vec(),
                level: b.level,
                moved_at: b.moved_at,
            })
            .collect();
        let mut st = s.serialize_struct("Saved", 4)?;
        st.serialize_field("format", &FORMAT)?;
        st.serialize_field("bits", &self.bits)?;
        st.serialize_field(
            "users",
            &Users {
                state: self.state,
                keys,
            },
        )?;
        st.serialize_field("baselines", &baselines)?;
        st.end()
    }
}

impl Serialize for Users<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut seq = s.serialize_seq(None)?;
        for chunk in self.keys.chunks(CHUNK) {
            // copied under the lock, written (maybe to disk) after it
            let copied: Vec<(u64, Owned)> = {
                let g = self.state.lock();
                (chunk.iter())
                    .filter_map(|k| g.owned.peek(k).map(|o| (*k, o.clone())))
                    .collect()
            };
            for (k, o) in &copied {
                seq.serialize_element(&UserRef(*k, o))?;
            }
        }
        seq.end()
    }
}

struct UserRef<'a>(u64, &'a Owned);

impl Serialize for UserRef<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        struct Collect<T>(T);
        impl<T: fmt::Display> Serialize for Collect<T> {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(&self.0)
            }
        }
        let mut st = s.serialize_struct("SavedUser", 4)?;
        st.serialize_field("user", &Collect(format_args!("{:016x}", self.0)))?;
        st.serialize_field("n", &self.1.n)?;
        st.serialize_field("cur", &Collect(Words(&self.1.cur)))?;
        st.serialize_field("prev", &Collect(Words(&self.1.prev)))?;
        st.end()
    }
}

#[derive(Deserialize)]
struct SavedUser {
    /// The user's hash, 16 hex digits.
    user: String,
    /// Ids in the current generation.
    n: u32,
    /// The filter words, 16 hex digits each (`prev` is empty until there is one).
    cur: String,
    prev: String,
}

#[derive(Serialize, Deserialize)]
struct SavedBaseline {
    /// The endpoint's id, 16 hex digits.
    endpoint: String,
    folded: u64,
    unowned: Vec<f64>,
    distinct: Vec<f64>,
    level: [u32; 2],
    moved_at: [u64; 2],
}

/// What a restore took over.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Restored {
    pub users: usize,
    pub baselines: usize,
    /// Users or baselines that were malformed, of another filter size, of endpoints no
    /// longer configured, or older than the last `max_users`.
    pub dropped: usize,
}

/// A list read keeping only its last `max` items.
struct Last<T> {
    max: usize,
    _t: PhantomData<T>,
}

impl<'de, T: DeserializeOwned> DeserializeSeed<'de> for Last<T> {
    /// The last `max` items, and how many came before them.
    type Value = (VecDeque<T>, usize);

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de, T: DeserializeOwned> Visitor<'de> for Last<T> {
    type Value = (VecDeque<T>, usize);

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut kept = VecDeque::new();
        let mut before = 0;
        while let Some(item) = seq.next_element::<T>()? {
            if kept.len() >= self.max {
                kept.pop_front();
                before += 1;
            }
            if self.max > 0 {
                kept.push_back(item);
            } else {
                before += 1;
            }
        }
        Ok((kept, before))
    }
}

/// The `.bola` file, read with bounded lists.
#[derive(Default)]
struct Parsed {
    format: Option<u32>,
    bits: Option<usize>,
    users: VecDeque<SavedUser>,
    baselines: VecDeque<SavedBaseline>,
    /// Items that came before the kept ones.
    cut: usize,
}

struct File {
    max_users: usize,
}

impl<'de> DeserializeSeed<'de> for File {
    type Value = Parsed;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Parsed, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for File {
    type Value = Parsed;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a BOLA state file")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Parsed, A::Error> {
        let mut p = Parsed::default();
        while let Some(k) = m.next_key::<String>()? {
            match k.as_str() {
                "format" => p.format = Some(m.next_value()?),
                "bits" => p.bits = Some(m.next_value()?),
                "users" => {
                    let (users, cut) = m.next_value_seed(Last {
                        max: self.max_users,
                        _t: PhantomData,
                    })?;
                    p.users = users;
                    p.cut += cut;
                }
                "baselines" => {
                    let (b, cut) = m.next_value_seed(Last {
                        max: super::store::MAX_BASELINES,
                        _t: PhantomData,
                    })?;
                    p.baselines = b;
                    p.cut += cut;
                }
                _ => {
                    m.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(p)
    }
}

impl BolaState {
    /// The state to save, for `serde_json::to_writer`: users are copied a chunk per hold
    /// of the lock and written before the next, so requests never wait for the whole
    /// table and no copy of it is built; a user evicted meanwhile is left out.
    pub fn export(&self, limits: Limits) -> Export<'_> {
        Export {
            state: self,
            bits: bloom_bits(limits.max_ids_per_user),
        }
    }

    /// Reads a saved state from `r` and takes over what it holds (see the module docs).
    /// `endpoints` are the ids of the configured endpoints; `now` (Unix seconds) bounds
    /// when a baseline level last moved.
    pub fn import(
        &self,
        r: impl std::io::Read,
        limits: Limits,
        endpoints: &[u64],
        now: u64,
    ) -> Result<Restored, String> {
        let mut de = serde_json::Deserializer::from_reader(r);
        let saved = (File {
            max_users: limits.max_users,
        })
        .deserialize(&mut de)
        .and_then(|p| de.end().map(|()| p))
        .map_err(|e| format!("not a valid state file ({e})"))?;
        let format = saved.format.unwrap_or(0);
        if format != FORMAT {
            return Err(format!(
                "BOLA state format {format}, this build reads {FORMAT}"
            ));
        }
        let mut r = Restored {
            dropped: saved.cut,
            ..Restored::default()
        };
        let bits = bloom_bits(limits.max_ids_per_user);
        let mut g = self.lock();
        g.fit(limits);
        if saved.bits != Some(bits) {
            r.dropped += saved.users.len();
        } else {
            let n = bits / 64;
            for u in saved.users {
                let parsed = (|| {
                    let user = parse_hash(&u.user)?;
                    let cur = parse_words(&u.cur).filter(|w| w.len() == n)?;
                    let prev = parse_words(&u.prev).filter(|w| w.is_empty() || w.len() == n)?;
                    let o = Owned {
                        cur,
                        prev,
                        n: u.n.min(limits.max_ids_per_user as u32),
                    };
                    Some((user, o))
                })();
                match parsed {
                    Some((user, o)) => {
                        g.owned.put(user, o);
                        r.users += 1;
                    }
                    None => r.dropped += 1,
                }
            }
            r.users = r.users.min(g.owned.len());
        }
        for b in saved.baselines {
            let parsed = (|| {
                let ep = parse_hash(&b.endpoint).filter(|e| endpoints.contains(e))?;
                let top = super::store::BUCKET_TOP[BUCKETS - 1];
                let base = Baseline {
                    folded: b.folded,
                    unowned: histogram(&b.unowned)?,
                    distinct: histogram(&b.distinct)?,
                    level: b.level.map(|l| l.min(top)),
                    moved_at: b.moved_at.map(|t| t.min(now)),
                };
                Some((ep, base))
            })();
            match parsed {
                Some((ep, base)) => {
                    g.baselines.put(ep, base);
                    r.baselines += 1;
                }
                None => r.dropped += 1,
            }
        }
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const LIM: Limits = Limits {
        max_users: 8,
        max_ids_per_user: 16,
    };
    const NOW: u64 = 1_800_000_000;

    fn save(s: &BolaState, lim: Limits) -> String {
        serde_json::to_string(&s.export(lim)).unwrap()
    }

    fn load(text: &str, lim: Limits, endpoints: &[u64]) -> (BolaState, Result<Restored, String>) {
        let b = BolaState::new(lim.max_users);
        let r = b.import(text.as_bytes(), lim, endpoints, NOW);
        (b, r)
    }

    /// A state with users 0..10 (two generations each) and a baseline for endpoint 7.
    fn sample() -> BolaState {
        let a = BolaState::new(LIM.max_users);
        for u in 0..10u64 {
            let ids: Vec<u64> = (0..20).map(|i| u * 1000 + i).collect();
            a.learn(u, &ids[..8], LIM); // 20 > 16: a second generation
            a.learn(u, &ids[8..16], LIM);
            a.learn(u, &ids[16..], LIM);
        }
        {
            let mut g = a.lock();
            for user in 0..40 {
                g.window(7, user, 1000, 900).unowned = 2;
            }
            let _ = g.window(7, 99, 5000, 900); // folds ended windows
        }
        a
    }

    #[test]
    fn owned_sets_and_baselines_round_trip() {
        let a = sample();
        let text = save(&a, LIM);
        let v: Value = serde_json::from_str(&text).unwrap();
        let users = v["users"].as_array().unwrap();
        assert_eq!(users.len(), 8, "the cap");
        assert_eq!(users[7]["user"], format!("{:016x}", 9), "most recent last");
        assert_eq!(
            users[7]["cur"].as_str().unwrap().len(),
            16 * 4,
            "fixed-width hex"
        );

        let (b, r) = load(&text, LIM, &[7]);
        assert_eq!(
            r.unwrap(),
            Restored {
                users: 8,
                baselines: 1,
                dropped: 0
            }
        );
        let (ga, gb) = (a.lock(), b.lock());
        for u in 2..10u64 {
            assert_eq!(ga.owned.peek(&u), gb.owned.peek(&u), "user {u}");
            assert!(gb.owns(u, &[u * 1000 + 19]) && gb.owns(u, &[u * 1000]));
        }
        assert_eq!(gb.baselines.peek(&7), ga.baselines.peek(&7));
        assert!(gb.baseline(7).is_some());
        // the same recency order: the next user in evicts the oldest (user 2)
        drop(ga);
        drop(gb);
        b.learn(100, &[1], LIM);
        let g = b.lock();
        assert!(!g.owned.contains(&2) && g.owned.contains(&3));
    }

    #[test]
    fn only_the_most_recent_users_are_read() {
        // a file with more users than max_users keeps the last ones, reading no more
        // than max_users at a time
        let big = Limits {
            max_users: 1000,
            ..LIM
        };
        let a = BolaState::new(big.max_users);
        for u in 0..1000u64 {
            a.learn(u, &[u], big);
        }
        let text = save(&a, big);
        let (b, r) = load(&text, LIM, &[]);
        assert_eq!(
            r.unwrap(),
            Restored {
                users: 8,
                baselines: 0,
                dropped: 992
            }
        );
        let g = b.lock();
        assert!(g.owns(999, &[999]) && g.owns(992, &[992]) && !g.owned.contains(&991));
        assert!(max_file_bytes(LIM) < max_file_bytes(big));
        assert_eq!(
            max_file_bytes(Limits {
                max_users: 20_000,
                max_ids_per_user: 512
            }),
            16 * 1024 * 1024 + 4 * 20_000 * (8192 / 2 + 96)
        );
    }

    #[test]
    fn foreign_or_broken_state_is_dropped() {
        let a = BolaState::new(LIM.max_users);
        a.learn(1, &[5], LIM);
        a.learn(2, &[6], LIM);
        {
            let mut g = a.lock();
            for user in 0..40 {
                let _ = g.window(3, user, 1000, 900);
            }
            let _ = g.window(3, 99, 5000, 900);
        }
        let text = save(&a, LIM);
        // another filter size: no users; an endpoint no longer configured: no baseline
        let other = Limits {
            max_ids_per_user: 1024,
            ..LIM
        };
        let (_, r) = load(&text, other, &[4]);
        assert_eq!(
            r.unwrap(),
            Restored {
                users: 0,
                baselines: 0,
                dropped: 3
            }
        );
        // malformed entries are dropped one by one
        let mut v: Value = serde_json::from_str(&text).unwrap();
        let cur = v["users"][0]["cur"].as_str().unwrap().to_string();
        v["users"][0]["cur"] = Value::from(format!("{cur}00000000000000ff"));
        v["users"][1]["user"] = Value::from("nothex");
        v["baselines"][0]["unowned"][0] = Value::from("x");
        let (_, r) = load(&v.to_string(), LIM, &[3]);
        assert!(r.is_err(), "a histogram of the wrong type is a broken file");
        v["baselines"][0]["unowned"] = Value::from(vec![1.0; 3]);
        let (_, r) = load(&v.to_string(), LIM, &[3]);
        assert_eq!(
            r.unwrap(),
            Restored {
                users: 0,
                baselines: 0,
                dropped: 3
            }
        );
        // a level from the future, or above the top bucket, is held to what can be
        let mut v: Value = serde_json::from_str(&text).unwrap();
        v["baselines"][0]["level"] = serde_json::json!([999, 1]);
        v["baselines"][0]["moved_at"] = serde_json::json!([u64::MAX, 0]);
        let (b, r) = load(&v.to_string(), LIM, &[3]);
        assert_eq!(r.unwrap().baselines, 1);
        let base = *b.lock().baselines.peek(&3).unwrap();
        assert_eq!((base.level, base.moved_at), ([128, 1], [NOW, 0]));
        // another format, or not a state file at all
        let mut v: Value = serde_json::from_str(&text).unwrap();
        v["format"] = Value::from(1);
        assert!(
            load(&v.to_string(), LIM, &[3])
                .1
                .unwrap_err()
                .contains("format 1")
        );
        assert!(load("[1,2]", LIM, &[3]).1.is_err());
        assert!(
            load(&format!("{text} x"), LIM, &[3]).1.is_err(),
            "trailing bytes"
        );
    }
}
