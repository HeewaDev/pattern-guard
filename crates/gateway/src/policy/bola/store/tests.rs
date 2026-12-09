use std::sync::atomic::Ordering::Relaxed;

use super::baseline::step;
use super::inner::Inner;

use super::*;

#[test]
fn bloom_remembers_recent_ids_in_fixed_memory() {
    let cap = 512;
    let mut o = Owned::new(bloom_bits(cap));
    assert_eq!(o.cur.len() * 8, 1024, "1 KiB per generation");
    for h in 0..cap as u64 {
        o.insert(h.wrapping_mul(0x9e37_79b9_7f4a_7c15), cap);
    }
    assert!((0..cap as u64).all(|h| o.contains(h.wrapping_mul(0x9e37_79b9_7f4a_7c15))));
    // false positives stay around 1 %
    let fp = (1_000_000..1_010_000u64)
        .filter(|h| o.contains(h.wrapping_mul(0xbf58_476d_1ce4_e5b9)))
        .count();
    assert!(fp < 300, "{fp} of 10 000");
    // a second generation keeps the first; a third forgets it
    for h in 0..cap as u64 {
        o.insert(h ^ 0x5555_0000_0000, cap);
    }
    assert!(o.contains(7u64.wrapping_mul(0x9e37_79b9_7f4a_7c15)));
    for h in 0..=cap as u64 {
        o.insert(h ^ 0xaaaa_0000_0000, cap);
    }
    let kept = (0..cap as u64)
        .filter(|h| o.contains(h.wrapping_mul(0x9e37_79b9_7f4a_7c15)))
        .count();
    assert!(
        kept < 30,
        "the oldest generation is gone ({kept} false hits)"
    );
    // re-adding an id of the current generation doesn't use it up; one of the
    // previous generation is renewed into the current one
    let n = o.n;
    o.insert(cap as u64 ^ 0xaaaa_0000_0000, cap);
    assert_eq!(o.n, n);
    o.insert(3 ^ 0xaaaa_0000_0000, cap);
    assert_eq!(o.n, n + 1);
}

#[test]
fn windows_count_distinct_objects_and_cap_memory() {
    let mut w = Window::new(0);
    assert!(w.touch(1));
    assert!(!w.touch(1));
    for i in 2..200 {
        w.touch(i);
    }
    assert_eq!(w.distinct, 199);
    assert_eq!(w.seen.len() * 8, 512, "fixed memory");
    assert!(!w.touch(150), "still deduplicated");
    // a collision under-counts, never over-counts: 500 objects count 490 to 500
    let mut w = Window::new(0);
    for i in 0..500u64 {
        w.touch(i.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    }
    assert!((480..=500).contains(&w.distinct), "{}", w.distinct);
}

#[test]
fn nearby_ids_count_among_the_recent_ones_and_never_stop_counting() {
    let mut w = Window::new(0);
    assert_eq!(w.add_blocks([10, 11]), 1);
    assert_eq!(w.add_blocks([10, 12]), 2, "the first grid");
    assert_eq!(w.add_blocks([13, 12]), 2, "the second grid");
    assert_eq!(w.block_count([10, 99]), 2);
    // filling the list with ids far apart (the old table stopped counting when full)
    for b in 100..200 {
        w.add_blocks([b, b + 1000]);
    }
    assert_eq!(w.recent.len(), RECENT_IDS, "fixed memory");
    let run: Vec<u32> = (0..5).map(|_| w.add_blocks([7, 7])).collect();
    assert_eq!(run, [1, 2, 3, 4, 5], "a run is still seen");
    // a run spread thinner than the list is long is not
    let mut w = Window::new(0);
    let mut most = 0;
    for i in 0..5u64 {
        most = most.max(w.add_blocks([7, 7]));
        for b in 0..RECENT_IDS as u64 {
            w.add_blocks([1000 * i + b + 100, 1000 * i + b + 100]);
        }
    }
    assert_eq!(most, 1);
    // taking one back
    let mut w = Window::new(0);
    w.add_blocks([1, 1]);
    w.add_blocks([1, 2]);
    w.unblock([1, 2]);
    assert_eq!(w.block_count([1, 2]), 1);
}

#[test]
fn windows_roll_over_and_fold_into_the_baseline() {
    let s = BolaState::new(10);
    let mut g = s.lock();
    for user in 0..40 {
        let w = g.window(1, user, 1000, 900);
        w.touch(user);
        w.unowned = 1;
    }
    // 10 windows live; 30 were evicted and folded
    assert_eq!(g.windows.len(), 10);
    assert_eq!(g.baseline(1), Some((1, 1)));
    // an expired window starts over, and two ended windows of users who did not
    // come back are folded on the way
    let w = g.window(1, 39, 1000 + 900, 900);
    assert_eq!((w.start, w.distinct), (1900, 0));
    assert_eq!(g.baselines.peek(&1).unwrap().folded, 33);
    assert_eq!(g.windows.len(), 8);
    // a flagged window (a signal, a refused request) stays out of the baseline
    let s = BolaState::new(10);
    let mut g = s.lock();
    g.window(1, 38, 1000, 900).flagged = true;
    g.window(1, 37, 1000, 900).unowned = 1;
    let _ = g.window(1, 38, 5000, 900);
    assert_eq!(g.baselines.peek(&1).unwrap().folded, 1, "only user 37's");
    drop(g);
    let w = s.lock().window(1, 36, 5000, 900).start;
    s.refused(1, 36, w + 1); // another window: nothing
    assert!(!s.lock().windows.peek(&(1, 36)).unwrap().flagged);
    s.refused(1, 36, w);
    assert!(s.lock().windows.peek(&(1, 36)).unwrap().flagged);
}

/// Folds `n` windows holding `unowned` unowned objects each into endpoint 1, ending at
/// `now`.
fn fold_n(g: &mut Inner, n: u64, unowned: u32, now: u64) {
    for i in 0..n {
        let user = now * 1000 + i;
        g.window(1, user, now - 900, 900).unowned = unowned;
        let _ = g.window(1, user, now, 900);
    }
}

#[test]
fn the_baseline_moves_one_bucket_per_hour() {
    let s = BolaState::new(100_000);
    let mut g = s.lock();
    let t0 = 1_000_000;
    fold_n(&mut g, 30, 4, t0);
    assert_eq!(g.baseline(1).map(|l| l.0), Some(4), "formed at once");
    // windows of 40 take over the histogram at once, the level follows an hour apart
    fold_n(&mut g, 400, 40, t0 + 60);
    assert_eq!(g.baselines.peek(&1).unwrap().unowned.p95(), 64);
    assert_eq!(g.baseline(1).map(|l| l.0), Some(4), "not within the hour");
    let mut seen = vec![];
    for h in 1..=4 {
        fold_n(&mut g, 1, 40, t0 + h * MOVE_SECS);
        seen.push(g.baseline(1).unwrap().0);
    }
    assert_eq!(seen, [8, 16, 32, 64]);
    // and down again just as slowly
    fold_n(&mut g, 2000, 0, t0 + 4 * MOVE_SECS + 60);
    assert_eq!(g.baseline(1).map(|l| l.0), Some(64));
    fold_n(&mut g, 1, 0, t0 + 5 * MOVE_SECS);
    assert_eq!(g.baseline(1).map(|l| l.0), Some(32));
    assert_eq!(step(0, 128), 1);
    assert_eq!(step(128, 0), 64);
    assert_eq!(step(1, 0), 0);
    assert_eq!(step(4, 5), 5, "never past the target");
}

#[test]
fn histogram_percentile() {
    let mut h = Histogram::default();
    // decayed: the newest windows weigh most
    for i in 0..100 {
        h.add(if i < 97 { 1 } else { 40 });
    }
    assert_eq!(h.p95(), 1);
    for _ in 0..10 {
        h.add(40);
    }
    assert_eq!(h.p95(), 64);
}

#[test]
fn sharers_cap_and_dedupe() {
    let s = BolaState::new(10);
    let mut g = s.lock();
    g.add_sharer(1, 9, 100);
    g.add_sharer(1, 9, 100);
    assert!(!g.shared(1, 9, 2));
    g.add_sharer(1, 9, 101);
    assert!(g.shared(1, 9, 2));
    assert!(!g.shared(2, 9, 2), "per endpoint");
    assert!(!g.shared(1, 9, 0), "0 = never shared");
    for u in 0..10 {
        g.add_sharer(1, 9, 200 + u);
    }
    assert_eq!(g.sharers.peek(&(1, 9)).unwrap().n, 4);
}

#[test]
fn one_response_never_pushes_out_what_was_owned_before() {
    let s = BolaState::new(4);
    let lim = Limits {
        max_users: 4,
        max_ids_per_user: 512,
    };
    assert_eq!(s.learn(1, &[1, 2, 3, 4, 5], lim), 5);
    assert_eq!(s.learn(1, &[1, 2, 3], lim), 0, "already owned");
    let catalog: Vec<u64> = (1000..3000).collect();
    assert_eq!(s.learn(1, &catalog, lim), 256, "half a generation");
    assert_eq!(s.learn(1, &catalog[256..], lim), 256);
    assert!(s.lock().owns(1, &[3]), "two answers in: still remembered");
    assert_eq!(s.learned_ids.load(Relaxed), 517);
    assert_eq!(lim.per_response(), 256);
}

#[test]
fn learning_follows_a_reloaded_cap() {
    let s = BolaState::new(4);
    let lim = Limits {
        max_users: 4,
        max_ids_per_user: 16,
    };
    for u in 0..10 {
        s.learn(u, &[u + 1000], lim);
    }
    assert_eq!(s.users(), 4);
    let g = s.lock();
    assert!(g.owns(9, &[1009]) && !g.owns(9, &[1008]) && !g.owns(0, &[1000]));
    assert!(g.owns(9, &[5, 1009]), "any of the keys");
    drop(g);
    s.learn(
        1,
        &[1],
        Limits {
            max_users: 2,
            max_ids_per_user: 16,
        },
    );
    assert_eq!(s.users(), 2);
}
