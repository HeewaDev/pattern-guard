//! Files that are damaged or in the way: each costs only its own part, is kept aside,
//! and a failed save leaves no temporary file.

use super::*;

#[test]
fn a_bad_engine_file_costs_only_the_behaviour() {
    let d = dir("engine");
    let path = d.join("state.json");
    let a = state("");
    learn(&a);
    let (c, e) = ban("203.0.113.7", Some(600));
    a.learned.intel.add(c, e);
    save(&a, &path).unwrap();
    let engine = engine_path(&path);
    // a corrupt number deep in an actor, a shape change, another layout, garbage
    let mut corrupt = json(&engine);
    corrupt["state"]["features"]["actors"][0][1][4][0][0] = Value::from("x");
    let mut shape = json(&engine);
    shape["state"]["cooldowns"] = Value::from(vec![Value::from(vec![1, 2, 3])]);
    let mut layout = json(&engine);
    layout["layout"] = Value::from(1u64);
    for bad in [
        serde_json::to_vec(&corrupt).unwrap(),
        serde_json::to_vec(&shape).unwrap(),
        serde_json::to_vec(&layout).unwrap(),
        b"{\"format\": 1, \"layout\"".to_vec(),
    ] {
        save(&a, &path).unwrap();
        fs::write(&engine, bad).unwrap();
        let b = state("");
        restore(&b, &path);
        assert_eq!(b.learned.guard.snapshot().actors(), 0);
        assert!(
            b.learned.intel.lookup(ip("203.0.113.7")).is_some(),
            "the ban still comes back"
        );
        assert!(b.compiled().challenger.generated_secret().is_some());
        assert_eq!(
            b.compiled().challenger.generated_secret(),
            a.compiled().challenger.generated_secret(),
            "and the key"
        );
        assert!(sibling(&engine, ".bad").exists() && !engine.exists());
        assert!(path.exists(), "the reputation file is fine");
    }
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_bad_inventory_file_costs_only_the_inventory() {
    let d = dir("inventory");
    let path = d.join("state.json");
    let a = state("");
    learn(&a);
    a.learned.inventory.confirm_for_test("GET", "/item/{n}");
    let (c, e) = ban("203.0.113.7", Some(600));
    a.learned.intel.add(c, e);
    let file = inventory_path(&path);
    let mut other_format = Value::Null;
    for i in 0..3 {
        save(&a, &path).unwrap();
        match i {
            0 => fs::write(&file, b"{\"format\": 1, \"routes\": [").unwrap(),
            1 => {
                other_format = json(&file);
                other_format["format"] = Value::from(99);
                fs::write(&file, serde_json::to_vec(&other_format).unwrap()).unwrap();
            }
            _ => fs::write(&file, b"\x00").unwrap(),
        }
        let b = state("");
        restore(&b, &path);
        assert!(b.learned.inventory.is_empty());
        assert_eq!(
            b.learned.guard.snapshot().actors(),
            20,
            "the engine still comes back"
        );
        assert!(
            b.learned.intel.lookup(ip("203.0.113.7")).is_some(),
            "and the ban"
        );
        assert!(sibling(&file, ".bad").exists() && !file.exists());
        let _ = fs::remove_file(sibling(&file, ".bad"));
    }
    assert_eq!(other_format["routes"][0]["route"], "GET /item/{n}");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn unusable_files_are_kept_aside_and_the_gateway_starts_empty() {
    let d = dir("bad");
    let path = d.join("state.json");
    let s = state("");
    restore(&s, &path); // missing: nothing happens
    assert!(s.learned.intel.is_empty() && !sibling(&path, ".bad").exists());

    for garbage in [
        &b"{\"format\": 1, \"saved_at\": 5, \"intel\": ["[..],
        b"\x00\x01",
        b"[]",
    ] {
        fs::write(&path, garbage).unwrap();
        let s = state("");
        restore(&s, &path);
        assert!(!path.exists() && sibling(&path, ".bad").exists());
        assert!(s.learned.intel.is_empty());
    }

    // another format
    let a = state("");
    let (c, e) = ban("203.0.113.7", Some(600));
    a.learned.intel.add(c, e);
    save(&a, &path).unwrap();
    let mut v = json(&path);
    v["format"] = Value::from(2);
    fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    let s = state("");
    restore(&s, &path);
    assert!(s.learned.intel.is_empty());
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn the_path_must_be_a_regular_file_in_an_existing_directory() {
    let d = dir("path");
    let with = |p: &Path| {
        cfg(&format!(
            "[persistence]\npath = {:?}\n",
            p.display().to_string()
        ))
    };
    let e = crate::build_state(with(Path::new("/nonexistent-pg-dir/state.json")))
        .err()
        .unwrap();
    assert!(
        e.contains("persistence.path") && e.contains("does not exist"),
        "{e}"
    );
    // a directory where the file should be: a config error, and it is never renamed
    let taken = d.join("state.json");
    fs::create_dir_all(&taken).unwrap();
    let e = crate::build_state(with(&taken)).err().unwrap();
    assert!(e.contains("not a regular file"), "{e}");
    let s = state("");
    restore(&s, &taken);
    assert!(taken.is_dir() && !sibling(&taken, ".bad").exists());
    fs::remove_dir(&taken).unwrap();
    fs::create_dir_all(engine_path(&taken)).unwrap();
    assert!(
        crate::build_state(with(&taken)).is_err(),
        "the engine file too"
    );
    fs::remove_dir(engine_path(&taken)).unwrap();
    assert!(crate::build_state(with(&taken)).is_ok());
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_failed_save_leaves_no_temporary_file() {
    let d = dir("tmp");
    let path = d.join("state.json");
    let s = state("");
    // the rename fails: a directory is in the way of the engine file
    fs::create_dir_all(engine_path(&path)).unwrap();
    assert!(save(&s, &path).is_err());
    assert!(!sibling(&engine_path(&path), ".tmp").exists());
    assert_eq!(s.runtime.metrics.state_saves_failed.load(Relaxed), 1);
    fs::remove_dir(engine_path(&path)).unwrap();
    // the write fails half-way
    let other = d.join("other.json");
    let r = write_atomic(&other, |_| Err(io::Error::other("disk full")));
    assert!(r.is_err() && !sibling(&other, ".tmp").exists() && !other.exists());
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn the_state_file_is_written_when_the_engine_file_cannot_be() {
    let d = dir("engine-fails");
    let path = d.join("state.json");
    let s = state("");
    let (c, e) = ban("203.0.113.9", Some(3600));
    s.learned.intel.add(c, e);
    // a full or slow disk refusing the large engine file, here a directory in its way
    fs::create_dir_all(engine_path(&path)).unwrap();
    assert!(save(&s, &path).is_err(), "the failure is still reported");
    let saved = json(&path);
    assert_eq!(saved["intel"].as_array().map(Vec::len), Some(1));
    fs::remove_dir(engine_path(&path)).unwrap();
    let t = state("");
    restore(&t, &path);
    assert!(t.learned.intel.lookup(ip("203.0.113.9")).is_some());
    let _ = fs::remove_dir_all(&d);
}
