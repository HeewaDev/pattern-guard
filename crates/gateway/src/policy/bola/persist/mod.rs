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
mod tests;
