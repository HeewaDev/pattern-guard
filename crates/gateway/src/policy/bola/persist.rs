//! `[bola]` state across restarts: the owned objects of each user (their Bloom filters,
//! hashed by construction) and the endpoints' baselines, in `<persistence.path>.bola`
//! (written and read by `persistence.rs`). Windows and sharers are short-lived and
//! start empty.
//!
//! Users are written least recently active first, so restoring them in file order gives
//! back the recency order the LRU had, and `max_users` keeps the most recent. A file made
//! with another filter size (`max_ids_per_user` changed) restores no users. Baselines of
//! endpoints no longer configured are dropped.

use serde::{Deserialize, Serialize};

use super::store::{BUCKETS, Baseline, BolaState, Histogram, Limits, Owned, bloom_bits};

/// Version of the `.bola` file.
pub const FORMAT: u32 = 1;

/// Users copied per hold of the lock while saving.
const CHUNK: usize = 256;

#[derive(Serialize, Deserialize)]
pub struct Saved {
    pub format: u32,
    /// Bits of each owned-object filter generation.
    pub bits: usize,
    /// Least recently active first.
    pub users: Vec<SavedUser>,
    pub baselines: Vec<SavedBaseline>,
}

#[derive(Serialize, Deserialize)]
pub struct SavedUser {
    /// The user's hash, 16 hex digits.
    pub user: String,
    /// Ids in the current generation.
    pub n: u32,
    /// The filter words in hex, comma-separated (`prev` is empty until there is one).
    pub cur: String,
    pub prev: String,
}

#[derive(Serialize, Deserialize)]
pub struct SavedBaseline {
    /// The endpoint's id, 16 hex digits.
    pub endpoint: String,
    pub folded: u64,
    pub unowned: Vec<f64>,
    pub distinct: Vec<f64>,
}

/// What a restore took over.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Restored {
    pub users: usize,
    pub baselines: usize,
    /// Users or baselines that were malformed, of another filter size, or of endpoints no
    /// longer configured.
    pub dropped: usize,
}

fn words(f: &[u64]) -> String {
    let w: Vec<String> = f.iter().map(|x| format!("{x:x}")).collect();
    w.join(",")
}

fn parse_words(s: &str, n: usize) -> Option<Vec<u64>> {
    if s.is_empty() {
        return (n == 0).then(Vec::new);
    }
    let w = (s.split(','))
        .map(|x| u64::from_str_radix(x, 16).ok())
        .collect::<Option<Vec<u64>>>()?;
    (w.len() == n).then_some(w)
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

impl BolaState {
    /// The state to save. Users are copied a chunk per hold of the lock, so requests
    /// never wait for the whole table; a user evicted meanwhile is left out.
    pub fn export(&self, limits: Limits) -> Saved {
        let (keys, baselines): (Vec<u64>, Vec<(u64, Baseline)>) = {
            let g = self.lock();
            (
                g.owned.iter().rev().map(|(k, _)| *k).collect(),
                g.baselines.iter().rev().map(|(k, b)| (*k, *b)).collect(),
            )
        };
        let mut users = Vec::with_capacity(keys.len());
        for chunk in keys.chunks(CHUNK) {
            let copied: Vec<(u64, Owned)> = {
                let g = self.lock();
                (chunk.iter())
                    .filter_map(|k| g.owned.peek(k).map(|o| (*k, o.clone())))
                    .collect()
            };
            users.extend(copied.into_iter().map(|(k, o)| SavedUser {
                user: format!("{k:016x}"),
                n: o.n,
                cur: words(&o.cur),
                prev: words(&o.prev),
            }));
        }
        Saved {
            format: FORMAT,
            bits: bloom_bits(limits.max_ids_per_user),
            users,
            baselines: (baselines.into_iter())
                .map(|(k, b)| SavedBaseline {
                    endpoint: format!("{k:016x}"),
                    folded: b.folded,
                    unowned: b.unowned.w.to_vec(),
                    distinct: b.distinct.w.to_vec(),
                })
                .collect(),
        }
    }

    /// Takes over what `saved` holds (see the module docs). `endpoints` are the ids of
    /// the configured endpoints.
    pub fn import(
        &self,
        saved: Saved,
        limits: Limits,
        endpoints: &[u64],
    ) -> Result<Restored, String> {
        if saved.format != FORMAT {
            return Err(format!(
                "BOLA state format {}, this build reads {FORMAT}",
                saved.format
            ));
        }
        let mut r = Restored::default();
        let bits = bloom_bits(limits.max_ids_per_user);
        let mut g = self.lock();
        g.fit(limits);
        if saved.bits != bits {
            r.dropped += saved.users.len();
        } else {
            let n = bits / 64;
            for u in saved.users {
                let parsed = (|| {
                    let user = parse_hash(&u.user)?;
                    let cur = parse_words(&u.cur, n)?;
                    let prev = parse_words(&u.prev, if u.prev.is_empty() { 0 } else { n })?;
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
                let base = Baseline {
                    folded: b.folded,
                    unowned: histogram(&b.unowned)?,
                    distinct: histogram(&b.distinct)?,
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

    const LIM: Limits = Limits {
        max_users: 8,
        max_ids_per_user: 16,
    };

    #[test]
    fn owned_sets_and_baselines_round_trip() {
        let a = BolaState::new(LIM.max_users);
        for u in 0..10u64 {
            let ids: Vec<u64> = (0..20).map(|i| u * 1000 + i).collect();
            a.learn(u, &ids, LIM); // 20 > 16: a second generation
        }
        {
            let mut g = a.lock();
            for user in 0..40 {
                g.window(7, user, 1000, 900).unowned = 2;
            }
            let _ = g.window(7, 99, 5000, 900); // folds ended windows
        }
        let saved = a.export(LIM);
        assert_eq!(saved.users.len(), 8, "the cap");
        assert_eq!(
            saved.users[7].user,
            format!("{:016x}", 9),
            "most recent last"
        );
        let text = serde_json::to_string(&saved).unwrap();
        let back: Saved = serde_json::from_str(&text).unwrap();

        let b = BolaState::new(LIM.max_users);
        let r = b.import(back, LIM, &[7]).unwrap();
        assert_eq!((r.users, r.baselines, r.dropped), (8, 1, 0));
        let (ga, gb) = (a.lock(), b.lock());
        for u in 2..10u64 {
            assert_eq!(ga.owned.peek(&u), gb.owned.peek(&u), "user {u}");
            assert!(gb.owns(u, u * 1000 + 19) && gb.owns(u, u * 1000));
        }
        assert_eq!(gb.baseline(7), ga.baseline(7));
        assert!(gb.baseline(7).is_some());
        // the same recency order: the next user in evicts the oldest (user 2)
        drop(ga);
        drop(gb);
        b.learn(100, &[1], LIM);
        let g = b.lock();
        assert!(!g.owned.contains(&2) && g.owned.contains(&3));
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
        // another filter size: no users; an endpoint no longer configured: no baseline
        let other = Limits {
            max_ids_per_user: 1024,
            ..LIM
        };
        let b = BolaState::new(8);
        let r = b.import(a.export(LIM), other, &[4]).unwrap();
        assert_eq!((r.users, r.baselines, r.dropped), (0, 0, 3));
        // malformed entries are dropped one by one
        let mut s = a.export(LIM);
        s.users[0].cur.push_str(",ff");
        s.users[1].user = "nothex".into();
        s.baselines[0].unowned[0] = f64::NAN;
        let r = BolaState::new(8).import(s, LIM, &[3]).unwrap();
        assert_eq!((r.users, r.baselines, r.dropped), (0, 0, 3));
        let mut s = a.export(LIM);
        s.format = 9;
        assert!(BolaState::new(8).import(s, LIM, &[3]).is_err());
    }
}
