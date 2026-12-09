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
