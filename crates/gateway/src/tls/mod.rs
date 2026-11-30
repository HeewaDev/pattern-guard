//! TLS termination (`[tls]`): the gateway accepts HTTPS itself, with HTTP/2 through ALPN,
//! and fingerprints every client's TLS stack (JA4, [`ja4`]) on the way.
//!
//! The ClientHello is read off the connection first ([`read_client_hello`], at most one
//! 16 KiB record of it), fingerprinted, then replayed into rustls ([`Prefixed`]), which
//! does the handshake. The fingerprint goes with every request of the connection as the
//! client's fingerprint (the behavioural engine groups clients by it), unless
//! `client_ip.fingerprint_header` names a header a trusted proxy sets.

pub mod ja4;

use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::config::TlsConfig;

/// The TLS fingerprint of a connection, carried in each request's extensions.
#[derive(Debug, Clone)]
pub struct Fingerprint(pub Arc<str>);

/// The rustls server configuration of `[tls]` (certificate chain and key read now: a
/// reload reads them again).
pub fn server_config(cfg: &TlsConfig) -> Result<Arc<ServerConfig>, String> {
    let (cert, key) = match (&cfg.cert, &cfg.key) {
        (Some(c), Some(k)) => (c, k),
        _ => return Err("tls: set cert and key".into()),
    };
    let certs = load_certs(cert)?;
    let key =
        PrivateKeyDer::from_pem_file(key).map_err(|e| format!("tls.key {}: {e}", key.display()))?;
    let versions: &[&rustls::SupportedProtocolVersion] = if cfg.min_version == "1.3" {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut sc = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| format!("tls: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("tls: certificate and key: {e}"))?;
    sc.alpn_protocols = if cfg.http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Ok(Arc::new(sc))
}

/// A TLS client configuration for connections the gateway makes (the upstream, a JWKS):
/// the system's trusted CAs, and those of `extra_ca` (a PEM bundle) if given. Verifies
/// certificates always; there is no way to turn that off.
pub fn client_config(extra_ca: Option<&Path>) -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    if let Some(p) = extra_ca {
        for cert in load_certs(p).map_err(|e| e.replace("tls.cert", "upstream_ca_file"))? {
            roots
                .add(cert)
                .map_err(|e| format!("upstream_ca_file {}: {e}", p.display()))?;
        }
    }
    if roots.is_empty() {
        return Err("no trusted certificate authorities on this system (install ca-certificates, or set upstream_ca_file)".into());
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path)
        .map_err(|e| format!("tls.cert {}: {e}", path.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("tls.cert {}: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("tls.cert {}: no certificate", path.display()));
    }
    Ok(certs)
}

/// Reads the first TLS record off `stream` and fingerprints its ClientHello. Returns the
/// bytes read (to replay into the handshake) and the JA4 fingerprint, `None` when the
/// record holds no complete ClientHello (rustls then refuses the connection itself).
pub async fn read_client_hello<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<(Vec<u8>, Option<String>)> {
    let mut head = [0u8; 5];
    stream.read_exact(&mut head).await?;
    let len = usize::from(u16::from_be_bytes([head[3], head[4]]));
    let mut record = head.to_vec();
    // a TLS record is at most 16 KiB (+ 256 for a ciphertext's expansion)
    if head[0] != 0x16 || len > 16 * 1024 + 256 {
        return Ok((record, None));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    record.extend_from_slice(&payload);
    // handshake header: type 1 (ClientHello) and a 24-bit length
    let hello = (payload.len() >= 4 && payload[0] == 1)
        .then(|| {
            let n = (usize::from(payload[1]) << 16)
                | (usize::from(payload[2]) << 8)
                | usize::from(payload[3]);
            payload.get(4..4 + n).and_then(ja4::parse)
        })
        .flatten();
    Ok((record, hello.as_ref().map(ja4::ja4)))
}

/// A stream that yields `prefix` first, then reads on from `inner`; writes go to `inner`.
pub struct Prefixed<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> Prefixed<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let n = buf.remaining().min(this.prefix.len() - this.pos);
            buf.put_slice(&this.prefix[this.pos..this.pos + n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix = Vec::new(); // freed once replayed
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
