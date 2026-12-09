//! The decision log: client values truncated, findings capped per line, and the queue
//! bounded by bytes.

use std::path::PathBuf;
use std::time::Duration;
// used by decision_log_queue_is_bounded_by_bytes only, which is compiled on Linux only
#[cfg(target_os = "linux")]
use std::sync::atomic::Ordering::Relaxed;
#[cfg(target_os = "linux")]
use std::time::Instant;

use tokio::net::TcpStream;

use crate::harness::{roundtrip, start_gateway};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pg-limits-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn wait_for_lines(path: &std::path::Path, n: usize) -> Vec<String> {
    for _ in 0..100 {
        if let Ok(s) = std::fs::read_to_string(path) {
            let lines: Vec<String> = s.lines().map(str::to_string).collect();
            if lines.len() >= n {
                return lines;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("decision log {} has fewer than {n} lines", path.display());
}

/// A 300 KB Host header used to be copied whole into the decision-log line.
#[tokio::test]
async fn decision_log_truncates_huge_client_values() {
    let dir = temp_dir("huge-host");
    let log = dir.join("decisions.jsonl");
    let (gw, _state) = start_gateway(&format!("[log]\ndecisions = \"{}\"\n", log.display())).await;
    let host = "h".repeat(300_000);
    let ua = "u".repeat(50_000);
    let mut s = TcpStream::connect(gw).await.unwrap();
    let head = format!(
        "GET /?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nhost: {host}\r\nuser-agent: {ua}\r\n\r\n"
    );
    // over the protocol header limit: blocked and logged
    assert_eq!(roundtrip(&mut s, &head, b"").await, 431);
    let lines = wait_for_lines(&log, 1).await;
    assert!(
        lines[0].len() < 16 * 1024,
        "decision-log line of {} bytes",
        lines[0].len()
    );
    let v: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    let logged = v["http"]["hostname"].as_str().unwrap();
    assert!(
        logged.starts_with("hhhh") && logged.ends_with('…'),
        "{logged}"
    );
    assert!(
        v["http"]["http_user_agent"]
            .as_str()
            .unwrap()
            .ends_with('…')
    );
    assert_eq!(v["pattern_guard"]["layer"], "protocol");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every WAF finding used to be written to the line: a 31 KB cookie of tiny XSS crumbs
/// (1 300 findings) gave a 247 KB line. The strongest findings are kept, the rest
/// counted.
#[tokio::test]
async fn decision_log_caps_findings_per_line() {
    let dir = temp_dir("findings");
    let log = dir.join("decisions.jsonl");
    let (gw, _state) = start_gateway(&format!(
        "mode = \"detect\"\n[log]\ndecisions = \"{}\"\n",
        log.display()
    ))
    .await;
    let cookie = "a=<svg/onload=alert(1)>;".repeat(1300); // under the 32 KiB header limit
    let head = format!("GET / HTTP/1.1\r\nhost: x\r\ncookie: {cookie}\r\n\r\n");
    let mut s = TcpStream::connect(gw).await.unwrap();
    assert_eq!(roundtrip(&mut s, &head, b"").await, 200);
    let lines = wait_for_lines(&log, 1).await;
    println!(
        "request of {} bytes → decision-log line of {} bytes",
        head.len(),
        lines[0].len()
    );
    assert!(
        lines[0].len() < 16 * 1024,
        "decision-log line of {} bytes",
        lines[0].len()
    );
    let v: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    let pg = &v["pattern_guard"];
    let logged = pg["waf"].as_array().unwrap().len();
    let omitted = pg["waf_omitted"].as_u64().unwrap() as usize;
    assert_eq!(logged, 16);
    assert!(omitted >= 1000, "{omitted} omitted");
    assert_eq!(pg["layer"], "waf");
    assert_eq!(v["event_type"], "alert");
    let _ = std::fs::remove_dir_all(&dir);
}

/// With a stalled writer (a FIFO nobody reads), queued lines are bounded by bytes, not
/// only by their count.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn decision_log_queue_is_bounded_by_bytes() {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let dir = temp_dir("fifo");
    let fifo = dir.join("decisions.fifo");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    // If an assertion fails before the reader is opened, the writer would stay blocked
    // in open() and keep the runtime from shutting down: open (and close) it on drop.
    struct Unblock(PathBuf);
    impl Drop for Unblock {
        fn drop(&mut self) {
            let _ = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(0o4000)
                .open(&self.0);
        }
    }
    let _unblock = Unblock(fifo.clone());
    let budget = 64 * 1024;
    let (gw, state) = start_gateway(&format!(
        "mode = \"detect\"\n[limits]\ndecision_log_queue_bytes = {budget}\n[log]\ndecisions = \"{}\"\n",
        fifo.display()
    ))
    .await;
    // ~8 KB URL with one XSS finding: every request is logged with a ~9 KB line
    let pad = "a".repeat(8000);
    let mut s = TcpStream::connect(gw).await.unwrap();
    let n = 40;
    for _ in 0..n {
        let head = format!(
            "GET /?q=%3Cscript%3Ealert(1)%3C/script%3E&pad={pad} HTTP/1.1\r\nhost: x\r\n\r\n"
        );
        assert_eq!(roundtrip(&mut s, &head, b"").await, 200);
    }
    let queued = state.runtime.log.as_ref().unwrap().queued_bytes();
    let dropped = state.runtime.metrics.decision_log_dropped.load(Relaxed);

    // Let the writer through (before any assertion: a writer blocked in open() would
    // keep the runtime from shutting down) and count what it had queued.
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(0o4000) // O_NONBLOCK
        .open(&fifo)
        .unwrap();
    let (mut total, mut lines) = (0usize, 0usize);
    let mut buf = vec![0u8; 64 * 1024];
    let mut idle = Instant::now();
    while idle.elapsed() < Duration::from_secs(1) {
        match f.read(&mut buf) {
            Ok(n) if n > 0 => {
                total += n;
                lines += buf[..n].iter().filter(|b| **b == b'\n').count();
                idle = Instant::now();
            }
            _ => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    println!(
        "{n} logged requests, writer stalled: {lines} lines ({total} bytes) queued, {dropped} dropped"
    );
    assert!(queued <= budget, "{queued} bytes queued");
    assert!(dropped > 0, "nothing dropped");
    assert!(lines >= 1);
    assert!(total <= budget + lines, "{total} bytes were queued");
    assert_eq!(lines as u64 + dropped, n as u64);
    let _ = std::fs::remove_dir_all(&dir);
}
