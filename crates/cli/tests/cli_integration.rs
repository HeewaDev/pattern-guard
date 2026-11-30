//! Spawns the `pattern-guard` binary (requires `cargo test` to build it).

use std::path::PathBuf;
use std::process::Command;

fn repo_file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(name)
}

fn pattern_guard_exe() -> PathBuf {
    option_env!("CARGO_BIN_EXE_pattern-guard")
        .or(option_env!("CARGO_BIN_EXE_pattern_guard"))
        .map(PathBuf::from)
        .expect("CARGO_BIN_EXE_pattern-guard should be set when running integration tests")
}

#[test]
fn cli_accepts_command_after_flags_without_double_dash() {
    let status = Command::new(pattern_guard_exe())
        .args([
            "--config",
            repo_file("config/demo/burst.toml").to_str().unwrap(),
            "true",
        ])
        .status()
        .expect("spawn pattern-guard");
    assert!(status.success());
}

#[test]
fn cli_rejects_unknown_flag() {
    let output = Command::new(pattern_guard_exe())
        .args([
            "--config",
            repo_file("config/demo/burst.toml").to_str().unwrap(),
            "--not-a-real-flag",
            "true",
        ])
        .output()
        .expect("spawn pattern-guard");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("unknown flag") || stderr.contains("pattern-guard:"),
        "stderr: {}",
        stderr
    );
}

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pattern_guard_it_{}_{}", name, std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// 20 minutes of labelled traffic: browsing users + a credential-stuffing botnet.
fn write_labelled_jsonl(path: &std::path::Path) {
    use std::fmt::Write as _;
    let mut s = String::new();
    let t0 = 1_700_000_000.0;
    let mut lines: Vec<(f64, String)> = Vec::new();
    for u in 0..40u32 {
        let ip = format!("198.51.100.{}", u + 1);
        let mut t = u as f64 * 13.0;
        while t < 1200.0 {
            for (k, path) in [
                format!("/product/{}", (u * 37 + t as u32) % 900),
                "/api/cart".into(),
                format!("/img/{}.jpg", u),
            ]
            .iter()
            .enumerate()
            {
                lines.push((t + k as f64 * 0.1, format!(
                    r#"{{"ts":{},"ip":"{ip}","method":"GET","path":"{path}","status":200,"ua":"Mozilla/5.0 Chrome/130","label":0,"scenario":"browsing"}}"#,
                    t0 + t + k as f64 * 0.1
                )));
            }
            t += 20.0 + (u % 7) as f64 * 3.0;
        }
    }
    for b in 0..60u32 {
        let ip = format!("203.0.113.{}", b + 1);
        let mut t = 400.0 + b as f64;
        while t < 1200.0 {
            lines.push((t, format!(
                r#"{{"ts":{},"ip":"{ip}","method":"POST","path":"/login","status":401,"ua":"python-requests/2.32","label":1,"scenario":"stuffing"}}"#,
                t0 + t
            )));
            t += 30.0;
        }
    }
    lines.sort_by(|a, b| a.0.total_cmp(&b.0));
    for (_, l) in lines {
        writeln!(s, "{l}").unwrap();
    }
    std::fs::write(path, s).unwrap();
}

#[test]
fn cli_train_and_replay_labelled_jsonl() {
    let dir = temp_dir("train");
    let log = dir.join("traffic.jsonl");
    let model = dir.join("model.toml");
    write_labelled_jsonl(&log);

    let out = Command::new(pattern_guard_exe())
        .args([
            "train",
            "--epochs",
            "200",
            "-o",
            model.to_str().unwrap(),
            log.to_str().unwrap(),
        ])
        .output()
        .expect("spawn train");
    assert!(
        out.status.success(),
        "train failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let model_text = std::fs::read_to_string(&model).unwrap();
    assert!(model_text.contains("actor_fail_ratio"));

    let out = Command::new(pattern_guard_exe())
        .args([
            "replay",
            "--model",
            model.to_str().unwrap(),
            log.to_str().unwrap(),
        ])
        .output()
        .expect("spawn replay");
    assert!(
        out.status.success(),
        "replay failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Detection:"), "{stdout}");
    assert!(stdout.contains("stuffing"), "{stdout}");
}

#[test]
fn cli_replay_combined_log() {
    let dir = temp_dir("combined");
    let log = dir.join("access.log");
    let mut s = String::new();
    for i in 0..50 {
        s.push_str(&format!(
            "203.0.113.9 - - [10/Oct/2024:13:{:02}:{:02} +0000] \"GET /product/{} HTTP/1.1\" 200 512 \"-\" \"Mozilla/5.0\"\n",
            i / 60,
            i % 60,
            i
        ));
    }
    std::fs::write(&log, s).unwrap();
    let out = Command::new(pattern_guard_exe())
        .args(["replay", log.to_str().unwrap()])
        .output()
        .expect("spawn replay");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("Replayed 50 requests from 1 actors"));
}

/// Replay reports per layer: the WAF's blocks on what a log line holds (an injection in
/// the query, a traversal in the path), by class and location, and none with `--no-waf`.
#[test]
fn cli_replay_reports_waf_blocks_per_layer() {
    let dir = temp_dir("layers");
    let log = dir.join("access.log");
    let mut s = String::new();
    for i in 0..40 {
        let target = match i {
            7 => "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--".to_string(),
            21 => "/download/..%2f..%2f..%2fetc%2fpasswd".to_string(),
            _ => format!("/product/{i}?ref=home"),
        };
        s.push_str(&format!(
            "198.51.100.{} - - [10/Oct/2024:13:00:{:02} +0000] \"GET {target} HTTP/1.1\" 200 512 \"-\" \"Mozilla/5.0\"\n",
            i % 8,
            i
        ));
    }
    std::fs::write(&log, s).unwrap();
    let run = |extra: &[&str]| {
        let out = Command::new(pattern_guard_exe())
            .arg("replay")
            .args(extra)
            .arg(log.to_str().unwrap())
            .output()
            .expect("spawn replay");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let out = run(&[]);
    let waf_row = out
        .lines()
        .find(|l| l.starts_with("waf "))
        .unwrap_or_default();
    assert!(waf_row.split_whitespace().nth(1) == Some("2"), "{out}");
    assert!(out.contains("sql_injection at query:q"), "{out}");
    assert!(out.contains("path_traversal at path"), "{out}");
    let out = run(&["--no-waf"]);
    assert!(!out.lines().any(|l| l.starts_with("waf ")), "{out}");
}

/// A far-future timestamp (bad clock or forged line) must not freeze the replay clock,
/// and a Basic-auth user name must not be read as the time.
#[test]
fn cli_replay_skips_far_future_line() {
    let dir = temp_dir("future");
    let log = dir.join("access.log");
    let mut s = String::new();
    for i in 0..600 {
        let user = if i == 100 {
            "x [01/Jan/2099:00:00:00 +0000]"
        } else {
            "-"
        };
        let day = if i == 300 {
            "01/Jan/2099"
        } else {
            "10/Oct/2024"
        };
        s.push_str(&format!(
            "203.0.113.{} - {user} [{day}:13:{:02}:{:02} +0000] \"GET /api/status HTTP/1.1\" 200 512 \"-\" \"Mozilla/5.0\"\n",
            i % 20,
            i / 60,
            i % 60,
        ));
    }
    std::fs::write(&log, s).unwrap();
    let out = Command::new(pattern_guard_exe())
        .args(["replay", log.to_str().unwrap()])
        .output()
        .expect("spawn replay");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("line 301:"), "{stderr}");
    assert!(
        stdout.contains("Replayed 599 requests from 20 actors over 10.0 min"),
        "{stdout}"
    );
    assert!(stdout.contains("block 0.0%"), "{stdout}");
}

#[test]
fn cli_train_requires_labels() {
    let dir = temp_dir("nolabels");
    let log = dir.join("t.jsonl");
    std::fs::write(
        &log,
        "{\"ts\":1700000000,\"ip\":\"1.2.3.4\",\"path\":\"/\"}\n",
    )
    .unwrap();
    let out = Command::new(pattern_guard_exe())
        .args([
            "train",
            "-o",
            dir.join("m.toml").to_str().unwrap(),
            log.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
}

/// `--export` writes each stopped request (not labelled abusive) as a JSON line: the
/// request, the layer, the reasons, and for a WAF finding the exclusion that leaves it out.
#[test]
fn cli_replay_exports_what_it_would_stop() {
    let dir = temp_dir("export");
    let log = dir.join("access.log");
    let out_file = dir.join("stopped.jsonl");
    let mut s = String::new();
    for i in 0..40 {
        let target = match i {
            7 => "/search?q=1%27%20UNION%20SELECT%20password%20FROM%20users--".to_string(),
            _ => format!("/product/{i}?ref=home"),
        };
        s.push_str(&format!(
            "198.51.100.{} - - [10/Oct/2024:13:00:{:02} +0000] \"GET {target} HTTP/1.1\" 200 512 \"-\" \"Mozilla/5.0\"\n",
            i % 8,
            i
        ));
    }
    std::fs::write(&log, s).unwrap();
    let out = Command::new(pattern_guard_exe())
        .args([
            "replay",
            "--export",
            out_file.to_str().unwrap(),
            log.to_str().unwrap(),
        ])
        .output()
        .expect("spawn replay");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("exported"));
    let lines: Vec<serde_json::Value> = std::fs::read_to_string(&out_file)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let waf: Vec<&serde_json::Value> = lines.iter().filter(|l| l["waf"].is_object()).collect();
    assert_eq!(waf.len(), 1, "{lines:?}");
    let w = waf[0];
    assert_eq!(w["method"], "GET");
    assert!(w["target"].as_str().unwrap().starts_with("/search?q="));
    assert!(matches!(w["layer"].as_str(), Some("waf" | "both")));
    assert_eq!(w["waf"]["class"], "sql_injection");
    assert_eq!(w["waf"]["location"], "query:q");
    let exclusion = w["waf"]["exclusion"].as_str().unwrap();
    assert!(exclusion.starts_with("[[waf.exclusions]]\n"), "{exclusion}");
    assert!(
        exclusion.contains("paths = [\"/search\"]")
            && exclusion.contains("locations = [\"query:q\"]")
    );
    // every exported line is a stopped request
    assert!(
        lines
            .iter()
            .all(|l| l["decision"].is_string() && l["layer"].is_string())
    );
}
