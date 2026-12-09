//! Connection-level protection: the accept loop for the protected listener (per-IP
//! connection cap with trusted proxies exempt, kept by a WebSocket tunnel for its life,
//! header-read timeout against slowloris, with `[tls]` also on the handshake and the
//! start of the first request, HTTP/2 keep-alive pings, write timeout against slow
//! readers ([`ClientStream`](stream::ClientStream)), one task per connection, stopped by
//! the graceful shutdown in `shutdown.rs`), the
//! in-flight request cap per resolved client IP, and the
//! request-body reader (minimum rate / stall timeout, global budget for buffered body
//! bytes). The global budget for answers read before they are passed on
//! ([`Buffered::Responses`], [`Held`]) works the same way.
//!
//! The folder, one file per stage of a connection: `accept.rs` (the accept loops, the TLS
//! handshake included), `stream.rs` (the client's side of a connection), `tls.rs` (the
//! start of a TLS connection's first request), `request.rs` (one request: its admission
//! and its handling), `slot.rs` (the per-IP counts), `body.rs` (the request-body reader),
//! `budget.rs` (the global budgets of buffered bytes), `refusal.rs` (the refusal they send).

mod accept;
mod body;
mod budget;
mod refusal;
mod request;
mod slot;
mod stream;
#[cfg(test)]
mod tests;
mod tls;

use std::sync::Arc;

use tokio::net::TcpListener;

use crate::shutdown::Token;
use crate::state::State;

pub(crate) use accept::{serve_authz_until, serve_until};
pub(crate) use body::read_body;
pub(crate) use budget::{BodyReservation, Buffered, Held};
pub(crate) use slot::ConnectionSlot;

/// Accept loop for the protected listener. Runs forever (accept errors are retried).
pub async fn serve(state: Arc<State>, listener: TcpListener) {
    serve_until(state, listener, Token::never()).await
}
