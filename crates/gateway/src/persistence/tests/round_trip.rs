//! A save and its restore: what comes back, what a save writes, and when saves start.

use super::*;

#[test]
fn save_then_restore() {
    let d = dir("round-trip");
    let path = d.join("state.json");
    let a = state("");
    learn(&a);
    for (c, e) in [
        ban("203.0.113.7", Some(3600)),
        ban("2001:db8:1:2::/64", Some(60)),
    ] {
        a.learned.intel.add(c, e);
    }
    a.learned.inventory.confirm_for_test("GET", "/item/{n}");
    let saved = save(&a, &path).unwrap();
    let all = [path.clone(), engine_path(&path), inventory_path(&path)]
        .iter()
        .map(|f| fs::metadata(f).unwrap().len())
        .sum::<u64>();
    assert_eq!(saved.bytes, all);
    for f in [path.clone(), engine_path(&path), inventory_path(&path)] {
        assert!(!sibling(&f, ".tmp").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&f).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
    assert_eq!(a.runtime.metrics.state_saves_ok.load(Relaxed), 1);
    let v = json(&path);
    assert_eq!(v["format"], 1);
    assert_eq!(v["intel"].as_array().unwrap().len(), 2);
    let key = v["challenge_secret"].as_str().unwrap().to_string();
    assert_eq!(key.len(), 64);

    let b = state("");
    restore(&b, &path);
    assert!(b.learned.intel.lookup(ip("203.0.113.7")).is_some());
    assert!(b.learned.intel.lookup(ip("2001:db8:1:2::9")).is_some());
    assert_eq!(
        b.compiled().challenger.generated_secret().map(hex),
        Some(key.clone())
    );
    assert_eq!(b.learned.guard.snapshot().actors(), 20);
    assert_eq!(b.learned.inventory.len(), 1);
    assert!(
        path.exists() && engine_path(&path).exists() && inventory_path(&path).exists(),
        "good files stay"
    );

    // the restored key survives a reload that keeps the (empty) secret
    crate::reload(&b, cfg("mode = \"detect\"\n")).unwrap();
    assert_eq!(
        b.compiled().challenger.generated_secret().map(hex),
        Some(key)
    );
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_configured_secret_is_never_written() {
    let d = dir("secret");
    let path = d.join("state.json");
    let secret = "0123456789abcdef".repeat(4);
    let s = state(&format!("[challenge]\nsecret = \"{secret}\"\n"));
    save(&s, &path).unwrap();
    for f in [path.clone(), engine_path(&path)] {
        assert!(!String::from_utf8_lossy(&fs::read(&f).unwrap()).contains(&secret));
    }
    assert!(json(&path).get("challenge_secret").is_none());
    // nor a generated one when challenges are off
    let off = state("[challenge]\nenabled = false\n");
    save(&off, &path).unwrap();
    assert!(json(&path).get("challenge_secret").is_none());
    // unless the decoys are derived from it
    let own = format!("[deception]\nenabled = true\nsecret = \"{secret}\"\n");
    save(
        &state(&format!("[challenge]\nenabled = false\n{own}")),
        &path,
    )
    .unwrap();
    assert!(json(&path).get("challenge_secret").is_none());
    let derived = "[challenge]\nenabled = false\n[deception]\nenabled = true\n";
    save(&state(derived), &path).unwrap();
    assert!(json(&path).get("challenge_secret").is_some());
    let _ = fs::remove_dir_all(&d);
}

#[tokio::test]
async fn start_is_off_by_default() {
    assert!(start(&state("")).await.unwrap().is_none());
}
