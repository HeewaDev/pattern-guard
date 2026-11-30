//! `[identity] jwks_url`: verification keys fetched from the identity provider and kept
//! fresh, so its key rotations need no config change.
//!
//! One background task ([`run`]) fetches the JWKS at start, every `jwks_refresh_secs`
//! (a minute after a failure), soon after a reload, and when a token fails with no key to
//! verify it (a new `kid`: the provider rotated) — at most once every
//! [`MIN_GAP_SECS`], so bad tokens can't make the gateway hammer the provider. Requests
//! only read the last keys ([`RemoteKeys::keys_for`]); they never wait for a fetch. The
//! keys live in the runtime, so a reload keeps them; keys fetched from another URL than
//! the configured one are not used.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use super::jwt::Key;
use crate::state::State;

/// Fetches are at least this far apart (wake-ups included).
pub const MIN_GAP_SECS: u64 = 10;
/// Largest JWKS document read.
const MAX_BYTES: usize = 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(10);

/// The keys fetched last, and what wakes the task.
#[derive(Default)]
pub struct RemoteKeys {
    keys: RwLock<Option<(String, Arc<Vec<Key>>)>>,
    wake: tokio::sync::Notify,
    /// Unix seconds of the last refresh a token asked for.
    asked: AtomicU64,
}

impl RemoteKeys {
    /// The keys fetched from `url`, if any.
    pub fn keys_for(&self, url: &str) -> Option<Arc<Vec<Key>>> {
        let g = self.keys.read().unwrap_or_else(PoisonError::into_inner);
        g.as_ref().filter(|(u, _)| u == url).map(|(_, k)| k.clone())
    }

    /// Stores what `url` gave; whether the set of key ids changed.
    pub fn store(&self, url: &str, keys: Vec<Key>) -> bool {
        let ids = |k: &[Key]| {
            let mut v: Vec<Option<String>> = k.iter().map(|k| k.kid.clone()).collect();
            v.sort();
            v
        };
        let mut g = self.keys.write().unwrap_or_else(PoisonError::into_inner);
        let changed = g
            .as_ref()
            .is_none_or(|(u, old)| u != url || ids(old) != ids(&keys));
        *g = Some((url.to_string(), Arc::new(keys)));
        changed
    }

    /// Wakes the task now (after a reload).
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// A token found no key: wakes the task, at most once every [`MIN_GAP_SECS`].
    pub fn ask_refresh(&self, now: u64) {
        let last = self.asked.load(Relaxed);
        if now.saturating_sub(last) >= MIN_GAP_SECS
            && self
                .asked
                .compare_exchange(last, now, Relaxed, Relaxed)
                .is_ok()
        {
            self.wake.notify_one();
        }
    }

    /// Keys currently held (for metrics).
    pub fn len(&self) -> usize {
        let g = self.keys.read().unwrap_or_else(PoisonError::into_inner);
        g.as_ref().map_or(0, |(_, k)| k.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// One fetch of `url` into `remote`: the number of keys, or why not.
pub async fn refresh(url: &str, remote: &RemoteKeys) -> Result<usize, String> {
    let text = super::fetch::get(url, MAX_BYTES, TIMEOUT).await?;
    let keys = super::keys::jwks(&text)?;
    if keys.is_empty() {
        return Err("no usable RS256 or ES256 key".into());
    }
    if keys.len() > super::MAX_KEYS {
        return Err(format!("more than {} keys", super::MAX_KEYS));
    }
    let n = keys.len();
    if remote.store(url, keys) {
        eprintln!("pattern-guard-gateway: identity.jwks_url: {n} keys from {url}");
    }
    Ok(n)
}

/// The refresh task (runs forever; reads the config on every round, so reloads apply).
pub async fn run(state: Arc<State>) {
    let remote = state.runtime.jwks.clone();
    let t = &state.runtime.metrics.identity_tokens;
    loop {
        let target = (state.compiled().cfg.identity.as_ref())
            .and_then(|i| i.jwks_url.clone().map(|u| (u, i.jwks_refresh_secs)));
        let wait = match target {
            None => Duration::from_secs(3600),
            Some((url, every)) => match refresh(&url, &remote).await {
                Ok(n) => {
                    t.jwks_ok.fetch_add(1, Relaxed);
                    t.jwks_keys.store(n as u64, Relaxed);
                    Duration::from_secs(every)
                }
                Err(e) => {
                    t.jwks_failed.fetch_add(1, Relaxed);
                    eprintln!(
                        "pattern-guard-gateway: identity.jwks_url {url}: {e} (kept the last keys)"
                    );
                    Duration::from_secs(every.min(60))
                }
            },
        };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = remote.wake.notified() => {}
        }
        tokio::time::sleep(Duration::from_secs(MIN_GAP_SECS)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    const FIXTURE: &str = include_str!("testdata/jwks.json");

    /// A JWKS server whose document can change; counts the requests.
    async fn server(doc: Arc<Mutex<String>>, hits: Arc<AtomicU64>) -> String {
        use hyper::service::service_fn;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (s, _) = l.accept().await.unwrap();
                let (doc, hits) = (doc.clone(), hits.clone());
                tokio::spawn(async move {
                    let svc = service_fn(move |_req| {
                        hits.fetch_add(1, Relaxed);
                        let body = doc.lock().unwrap().clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                http_body_util::Full::new(bytes::Bytes::from(body)),
                            ))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(s), svc)
                        .await;
                });
            }
        });
        format!("http://{addr}/.well-known/jwks.json")
    }

    #[tokio::test]
    async fn fetches_keeps_the_last_good_keys_and_follows_rotation() {
        let doc = Arc::new(Mutex::new(FIXTURE.to_string()));
        let hits = Arc::new(AtomicU64::new(0));
        let url = server(doc.clone(), hits.clone()).await;
        let remote = RemoteKeys::default();
        // the fixture's usable keys: rsa-1 (RS256) and ec-1 (ES256); enc, PS256, oct skipped
        assert_eq!(refresh(&url, &remote).await, Ok(2));
        let kids = |r: &RemoteKeys| {
            let mut v: Vec<String> = r
                .keys_for(&url)
                .unwrap()
                .iter()
                .filter_map(|k| k.kid.clone())
                .collect();
            v.sort();
            v
        };
        assert_eq!(kids(&remote), ["ec-1", "rsa-1"]);
        assert!(
            remote.keys_for("https://other.example/jwks.json").is_none(),
            "keys of another URL aren't used"
        );
        // the provider rotates: only ec-1 left
        let rotated: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
        let keep: Vec<_> = rotated["keys"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|k| k["kid"] == "ec-1")
            .cloned()
            .collect();
        *doc.lock().unwrap() = serde_json::json!({ "keys": keep }).to_string();
        assert_eq!(refresh(&url, &remote).await, Ok(1));
        assert_eq!(kids(&remote), ["ec-1"]);
        // a broken document: an error, and the last good keys stay
        *doc.lock().unwrap() = r#"{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}"#.into();
        assert!(refresh(&url, &remote).await.is_err());
        *doc.lock().unwrap() = "not json".into();
        assert!(refresh(&url, &remote).await.is_err());
        assert_eq!(kids(&remote), ["ec-1"]);
        assert_eq!(hits.load(Relaxed), 4);
        // nobody listening: an error, quickly
        let dead = "http://127.0.0.1:9/jwks.json";
        assert!(
            refresh(dead, &remote)
                .await
                .unwrap_err()
                .contains("connect")
        );
    }

    async fn woken(r: &RemoteKeys) -> bool {
        tokio::time::timeout(Duration::from_millis(50), r.wake.notified())
            .await
            .is_ok()
    }

    #[tokio::test]
    async fn tokens_ask_for_a_refresh_at_most_every_min_gap() {
        let remote = RemoteKeys::default();
        remote.ask_refresh(1_000);
        assert!(woken(&remote).await, "the first ask wakes the task");
        remote.ask_refresh(1_000 + MIN_GAP_SECS - 1);
        assert!(!woken(&remote).await, "too soon: no second fetch");
        remote.ask_refresh(1_000 + MIN_GAP_SECS);
        assert!(woken(&remote).await);
        assert!(remote.is_empty());
    }
}
