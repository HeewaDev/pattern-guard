//! `[tls]`: the start of a TLS connection's first request, read under the header timeout
//! once the handshake is done (the handshake itself is in the accept loop).

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

/// The HTTP/2 connection preface (RFC 9113, section 3.4).
pub(super) const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Reads the start of a TLS connection's first request into `start`, as hyper's protocol
/// detection would: the whole HTTP/2 preface, or up to the first byte that shows it isn't
/// one (an HTTP/1.1 request line, whose head hyper then reads under its own header
/// timeout), or until the client closes. Run under the header timeout: hyper's detection
/// has none, so a client that sent nothing after the handshake, or half a preface, kept
/// its connection until it closed it.
pub(super) async fn read_start<S: AsyncRead + Unpin>(
    stream: &mut S,
    start: &mut Vec<u8>,
) -> io::Result<()> {
    let mut buf = [0u8; H2_PREFACE.len()];
    while start.len() < H2_PREFACE.len() && H2_PREFACE.starts_with(start) {
        let n = stream
            .read(&mut buf[..H2_PREFACE.len() - start.len()])
            .await?;
        if n == 0 {
            break;
        }
        start.extend_from_slice(&buf[..n]);
    }
    Ok(())
}
