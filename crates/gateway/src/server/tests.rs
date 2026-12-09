//! The tests of the connection-level protection, one module per subject: a request that
//! panics, the start of a TLS connection's first request, the write timeout, and the
//! budgets of buffered bytes.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering::Relaxed;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body as _, Frame};

use super::budget::{BodyReservation, Buffered, Held};
use super::request::guarded;
use super::stream::ClientStream;
use super::tls::{H2_PREFACE, read_start};
use crate::observability::metrics::Metrics;

mod guard_tests {
    use super::*;

    #[tokio::test]
    async fn a_panic_while_handling_answers_503_and_is_counted() {
        let cfg =
            crate::config::GatewayConfig::from_toml_str("upstream = \"http://127.0.0.1:1\"\n")
                .unwrap();
        let st = crate::build_state(cfg).unwrap();
        let ok = guarded(&st, async {
            Ok(crate::proxy::responses::respond(
                hyper::StatusCode::OK,
                "text/plain",
                "fine",
            ))
        })
        .await
        .unwrap();
        assert_eq!(ok.status(), hyper::StatusCode::OK);
        let failed = guarded(&st, async {
            if st.runtime.started.elapsed().as_secs() < u64::MAX {
                panic!("a bug in a layer");
            }
            Ok(crate::proxy::responses::respond(
                hyper::StatusCode::OK,
                "text/plain",
                "",
            ))
        })
        .await
        .unwrap();
        assert_eq!(failed.status(), hyper::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            st.runtime
                .metrics
                .internal_errors
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }
}

mod start_tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// What [`read_start`] takes of `sent` when the client then waits (or closes).
    async fn start_of(sent: &[u8], close: bool) -> Vec<u8> {
        let (mut ours, mut client) = tokio::io::duplex(1024);
        client.write_all(sent).await.unwrap();
        if close {
            drop(client);
        } else {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(60)).await;
                drop(client);
            });
        }
        let mut start = Vec::new();
        let read = read_start(&mut ours, &mut start);
        let _ = tokio::time::timeout(Duration::from_millis(100), read).await;
        start
    }

    #[tokio::test]
    async fn the_http2_preface_or_up_to_the_first_byte_that_isnt_one() {
        // HTTP/2: the preface and not a byte more (the SETTINGS stay for hyper)
        let h2 = [H2_PREFACE, &[0, 0, 0, 4, 0, 0, 0, 0, 0]].concat();
        assert_eq!(start_of(&h2, false).await, H2_PREFACE);
        // HTTP/1.1: what the first read brought, at most the preface's length
        let h1 = b"GET /a HTTP/1.1\r\nhost: example\r\n\r\n";
        let got = start_of(h1, false).await;
        assert!(!got.is_empty() && got.len() <= H2_PREFACE.len() && h1.starts_with(&got));
        // half a preface: still waiting when the timeout comes, with what it has
        assert_eq!(start_of(&H2_PREFACE[..10], false).await, &H2_PREFACE[..10]);
        // closed: what came, or nothing
        assert_eq!(start_of(b"PRI", true).await, b"PRI");
        assert!(start_of(b"", true).await.is_empty());
    }
}

mod write_timeout_tests {
    use super::*;
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn cut(m: &Metrics) -> u64 {
        m.rejected_write_timeout.load(Relaxed)
    }

    /// The gateway's end of a connection whose client end has a 64-byte buffer.
    fn conn(
        limit: Option<Duration>,
    ) -> (
        ClientStream<tokio::io::DuplexStream>,
        tokio::io::DuplexStream,
        Arc<Metrics>,
    ) {
        let (ours, client) = tokio::io::duplex(64);
        let m = Arc::new(Metrics::default());
        (ClientStream::new(ours, limit, m.clone()), client, m)
    }

    #[tokio::test]
    async fn a_client_that_takes_nothing_is_cut_and_counted() {
        let (mut s, _client, m) = conn(Some(Duration::from_millis(50)));
        let start = Instant::now();
        let r = tokio::time::timeout(Duration::from_secs(5), s.write_all(&[b'x'; 1024]))
            .await
            .expect("cut by the write timeout, not by the test's");
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= Duration::from_millis(50));
        assert_eq!(cut(&m), 1);
    }

    #[tokio::test]
    async fn a_slow_client_that_keeps_taking_bytes_is_never_cut() {
        let limit = Duration::from_millis(100);
        let (mut s, mut client, m) = conn(Some(limit));
        // 64 bytes every 30 ms: 1 KiB takes ~0.5 s, five times the limit
        let reader = tokio::spawn(async move {
            let mut got = 0;
            let mut buf = [0u8; 64];
            while got < 1024 {
                tokio::time::sleep(Duration::from_millis(30)).await;
                got += client.read(&mut buf).await.unwrap();
            }
            got
        });
        let start = Instant::now();
        s.write_all(&[b'x'; 1024]).await.unwrap();
        s.flush().await.unwrap();
        assert_eq!(reader.await.unwrap(), 1024);
        assert!(start.elapsed() > limit * 3, "{:?}", start.elapsed());
        assert_eq!(cut(&m), 0);
    }

    #[tokio::test]
    async fn an_idle_connection_has_no_write_waiting() {
        let (mut s, mut client, m) = conn(Some(Duration::from_millis(50)));
        tokio::time::sleep(Duration::from_millis(150)).await;
        s.write_all(b"after a quiet spell").await.unwrap();
        s.flush().await.unwrap();
        let mut buf = [0u8; 32];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"after a quiet spell");
        assert_eq!(cut(&m), 0);
    }

    #[tokio::test]
    async fn without_a_limit_a_write_waits_for_ever() {
        let (mut s, _client, m) = conn(None);
        let r = tokio::time::timeout(Duration::from_millis(200), s.write_all(&[b'x'; 1024])).await;
        assert!(r.is_err(), "still waiting");
        assert_eq!(cut(&m), 0);
    }
}

mod budget_tests {
    use super::*;
    use std::collections::VecDeque;

    fn answers(m: &Metrics) -> u64 {
        m.buffered_response_bytes.load(Relaxed)
    }

    #[test]
    fn a_response_budget_reserves_refuses_past_its_cap_and_releases_on_drop() {
        let m = Arc::new(Metrics::default());
        let new = || BodyReservation::new(m.clone(), Buffered::Responses, Some(100));
        let (mut a, mut b) = (new(), new());
        assert!(a.try_reserve(60));
        assert!(!b.try_reserve(50), "60 + 50 is over 100");
        assert_eq!(answers(&m), 60, "a refusal reserves nothing");
        assert!(b.try_reserve(40));
        assert!(!a.try_reserve(1), "exactly full");
        assert_eq!(answers(&m), 100);
        assert_eq!(
            m.buffered_body_bytes.load(Relaxed),
            0,
            "request bodies have their own budget"
        );
        drop(a);
        assert_eq!(answers(&m), 40);
        let mut c = new();
        assert!(c.try_reserve(60), "what was released can be reserved again");
        drop((b, c));
        assert_eq!(answers(&m), 0);
        // no budget: anything fits, and is still counted and given back
        let mut free = BodyReservation::new(m.clone(), Buffered::Responses, None);
        assert!(free.try_reserve(u64::from(u32::MAX)));
        assert_eq!(answers(&m), u64::from(u32::MAX));
        drop(free);
        assert_eq!(answers(&m), 0);
        // the request side counts on its own counter
        let mut body = BodyReservation::new(m.clone(), Buffered::Requests, Some(10));
        assert!(body.try_reserve(10) && !body.try_reserve(1));
        assert_eq!((m.buffered_body_bytes.load(Relaxed), answers(&m)), (10, 0));
        drop(body);
        assert_eq!(m.buffered_body_bytes.load(Relaxed), 0);
    }

    /// A body of these frames; `Err` frames fail it.
    struct Frames(VecDeque<Result<Bytes, std::io::Error>>);

    impl hyper::body::Body for Frames {
        type Data = Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
            Poll::Ready(self.get_mut().0.pop_front().map(|r| r.map(Frame::data)))
        }
        fn is_end_stream(&self) -> bool {
            self.0.is_empty()
        }
    }

    fn frames(sizes: &[usize]) -> Frames {
        Frames(
            sizes
                .iter()
                .map(|&n| Ok(Bytes::from(vec![b'x'; n])))
                .collect(),
        )
    }

    /// A body holding `reserved` bytes of `m`'s response budget.
    fn held(m: &Arc<Metrics>, body: Frames, reserved: u64) -> Held<Frames> {
        let mut r = BodyReservation::new(m.clone(), Buffered::Responses, None);
        assert!(r.try_reserve(reserved));
        Held::new(body, r)
    }

    #[tokio::test]
    async fn held_bytes_are_released_once_handed_on_and_on_every_other_end() {
        let m = Arc::new(Metrics::default());
        // the buffered part (20 bytes) is handed on in two frames, then the stream goes on
        let mut b = held(&m, frames(&[10, 10, 500, 500]), 20);
        assert_eq!(answers(&m), 20);
        assert_eq!(
            b.frame().await.unwrap().unwrap().into_data().unwrap().len(),
            10
        );
        assert_eq!(answers(&m), 20, "half of it is still here");
        b.frame().await.unwrap().unwrap();
        assert_eq!(
            answers(&m),
            0,
            "handed on: not held for the rest of the stream"
        );
        let rest = b.collect().await.unwrap().to_bytes();
        assert_eq!(rest.len(), 1000);
        assert_eq!(answers(&m), 0);

        // the client goes away before anything was sent
        let b = held(&m, frames(&[30]), 30);
        assert_eq!(answers(&m), 30);
        drop(b);
        assert_eq!(answers(&m), 0);

        // the body fails half way
        let body = Frames(VecDeque::from([
            Ok(Bytes::from_static(b"0123456789")),
            Err(std::io::Error::other("upstream gone")),
        ]));
        let mut b = held(&m, body, 40);
        b.frame().await.unwrap().unwrap();
        assert_eq!(answers(&m), 40, "held as a whole until handed on");
        assert!(b.frame().await.unwrap().is_err());
        assert_eq!(answers(&m), 0, "released on the error");
        drop(b);
        assert_eq!(answers(&m), 0, "and not given back twice");

        // the body ends before as many bytes as were reserved (a rewritten page is shorter)
        let mut b = held(&m, frames(&[5]), 50);
        b.frame().await.unwrap().unwrap();
        assert_eq!(answers(&m), 0, "released at its end");
        assert!(b.frame().await.is_none());

        // a complete answer keeps its exact length (`Content-Length` towards the client)
        let mut r = BodyReservation::new(m.clone(), Buffered::Responses, None);
        assert!(r.try_reserve(7));
        let mut b = Held::new(http_body_util::Full::new(Bytes::from_static(b"1234567")), r);
        assert_eq!(b.size_hint().exact(), Some(7));
        assert!(!b.is_end_stream());
        assert_eq!(answers(&m), 7);
        b.frame().await.unwrap().unwrap();
        assert!(b.is_end_stream());
        assert_eq!(answers(&m), 0);
    }
}
