//! Accept loops for the `pg`, `pg-tls`, `control` and `data` listeners and the
//! health endpoint.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::budget::Source;
use crate::preamble;
use crate::protocol::backend::{self, Severity};
use crate::protocol::{GSSENC_REQUEST_CODE, SSL_REQUEST_CODE};
use crate::router::Router;
use crate::session::{self, Entry};

/// Counts a client connection for its lifetime, also by its address when it has one.
struct ConnSlot(Arc<Router>, Option<Source>);

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.0.connections.fetch_sub(1, Ordering::AcqRel);
        if let Some(source) = self.1 {
            let mut by = self.0.connections_by_source.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(n) = by.get_mut(&source) {
                *n -= 1;
                if *n == 0 {
                    by.remove(&source);
                }
            }
        }
    }
}

/// A slot within the caps: all connections, and those of one address (`source`; the control
/// plane's connections are not counted by address) as [`crate::budget::source_may_take`] allows
/// (one office, or a proxy, is often one address).
fn take_slot(router: &Arc<Router>, source: Option<Source>) -> Option<ConnSlot> {
    let n = router.connections.fetch_add(1, Ordering::AcqRel) + 1;
    if n == 1 {
        router.pressure.wake();
    }
    let mut slot = ConnSlot(router.clone(), None);
    let max = router.config.max_client_connections;
    if n > max {
        return None;
    }
    if let Some(source) = source {
        let mut by = router.connections_by_source.lock().unwrap_or_else(|p| p.into_inner());
        let mine = by.get(&source).copied().unwrap_or(0);
        if !crate::budget::source_may_take(max, n - 1, mine, 1) {
            return None;
        }
        *by.entry(source).or_insert(0) += 1;
        slot.1 = Some(source);
    }
    Some(slot)
}

/// Refuses a connection over the global cap with a Postgres error.
async fn refuse(mut stream: TcpStream) {
    let mut out = BytesMut::new();
    backend::put_error(&mut out, Severity::Fatal, "53300", "sorry, too many clients already");
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.write_all(&out)).await;
}

/// Pauses after `accept` errors such as EMFILE instead of spinning.
async fn accept_backoff(e: &std::io::Error) {
    tracing::warn!(error = %e, "accept failed");
    tokio::time::sleep(Duration::from_millis(50)).await;
}

/// The `pg` listener, and with `tls` the one beside it for code that insists on TLS.
pub async fn run_pg(router: Arc<Router>, listener: TcpListener, tls: Option<TlsAcceptor>) {
    let mut shutdown = router.subscribe_shutdown();
    loop {
        let (stream, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    accept_backoff(&e).await;
                    continue;
                }
            },
            _ = shutdown.changed() => return,
        };
        if !router.config.pg_allow.is_empty() && !router.config.pg_allow.iter().any(|c| c.contains(peer.ip())) {
            tracing::debug!(%peer, "connection from a source outside the allow-list");
            continue;
        }
        let _ = stream.set_nodelay(true);
        crate::sockopt::client(&stream);
        if router.pressure.tight() {
            crate::sockopt::client_lowat(&stream, true);
        }
        let Some(slot) = take_slot(&router, Some(Source::of(peer.ip()))) else {
            tokio::spawn(refuse(stream));
            continue;
        };
        let (router, tls) = (router.clone(), tls.clone());
        tokio::spawn(async move {
            let _slot = slot;
            // A replacement accepts beside the old router before its first
            // routes snapshot: hold the connection instead of failing it.
            if !router.routes.has_snapshot() {
                router.routes.first_snapshot(FIRST_SNAPSHOT_WAIT).await;
            }
            match tls {
                None => session::serve(router, stream, peer, Entry::Pg, BytesMut::new()).await,
                // Boxed: a client of the `pg` listener does not keep the room for it.
                Some(acceptor) => Box::pin(pg_tls_connection(router, acceptor, stream, peer)).await,
            }
        });
    }
}

/// How a TLS handshake begins; a Postgres client's first packet begins with a 0.
const TLS_HANDSHAKE: u8 = 0x16;

/// The packet that asks for encryption: its length and its code.
const fn asks(code: u32) -> [u8; 8] {
    let [a, b, c, d] = code.to_be_bytes();
    [0, 0, 0, 8, a, b, c, d]
}

const ASKS_FOR_TLS: [u8; 8] = asks(SSL_REQUEST_CODE);
const ASKS_FOR_GSSAPI: [u8; 8] = asks(GSSENC_REQUEST_CODE);

/// Whether TLS comes next, after a client's question or without one (`sslnegotiation=direct`): `None`, or the
/// first bytes of a client that does without it, as all may on this port too.
async fn begins_without_tls(stream: &mut TcpStream) -> std::io::Result<Option<BytesMut>> {
    for _ in 0..2 {
        let mut first = [0u8];
        if stream.peek(&mut first).await? == 1 && first[0] == TLS_HANDSHAKE {
            return Ok(None);
        }
        // Not a byte more than the question: what somebody else has put behind it is no TLS and ends the
        // handshake, instead of counting as said by the client (CVE-2021-23214).
        let mut head = [0u8; 8];
        stream.read_exact(&mut head).await?;
        match head {
            ASKS_FOR_TLS => {
                stream.write_all(b"S").await?;
                return Ok(None);
            }
            ASKS_FOR_GSSAPI => stream.write_all(b"N").await?,
            _ => return Ok(Some(BytesMut::from(&head[..]))),
        }
    }
    Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "too many encryption requests"))
}

/// A connection with TLS, or as it came and what has been read of it.
type Begun = Result<TlsStream<TcpStream>, (TcpStream, BytesMut)>;

async fn begin_tls(acceptor: TlsAcceptor, mut stream: TcpStream) -> std::io::Result<Begun> {
    if let Some(read) = begins_without_tls(&mut stream).await? {
        return Ok(Err((stream, read)));
    }
    let mut tls = acceptor.accept(stream).await?;
    tls.get_mut().1.set_buffer_limit(Some(TLS_BUFFER_LIMIT));
    Ok(Ok(tls))
}

async fn pg_tls_connection(router: Arc<Router>, acceptor: TlsAcceptor, stream: TcpStream, peer: SocketAddr) {
    match tokio::time::timeout(router.config.auth_timeout, begin_tls(acceptor, stream)).await {
        Ok(Ok(Ok(tls))) => session::serve(router, tls, peer, Entry::Pg, BytesMut::new()).await,
        Ok(Ok(Err((stream, read)))) => session::serve(router, stream, peer, Entry::Pg, read).await,
        Ok(Err(e)) => tracing::debug!(%peer, error = %e, "TLS with a client failed"),
        Err(_) => tracing::debug!(%peer, "TLS with a client timed out"),
    }
}

/// Longest a connection waits for the router's first routes snapshot (fleet-protocol.md).
const FIRST_SNAPSHOT_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

pub async fn run_control(router: Arc<Router>, listener: TcpListener) {
    let mut shutdown = router.subscribe_shutdown();
    loop {
        let (stream, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    accept_backoff(&e).await;
                    continue;
                }
            },
            _ = shutdown.changed() => return,
        };
        let _ = stream.set_nodelay(true);
        crate::sockopt::client(&stream);
        let Some(slot) = take_slot(&router, None) else {
            continue;
        };
        let router = router.clone();
        tokio::spawn(async move {
            let _slot = slot;
            if !router.routes.has_snapshot() {
                router.routes.first_snapshot(FIRST_SNAPSHOT_WAIT).await;
            }
            control_connection(router, stream, peer).await;
        });
    }
}

/// The most ciphertext a client's TLS session keeps that the socket has not taken.
pub const TLS_BUFFER_LIMIT: usize = 32 << 10;

async fn control_connection(router: Arc<Router>, stream: TcpStream, peer: SocketAddr) {
    let Some(identity) = router.identity.current() else {
        tracing::warn!(%peer, "control connection refused: no service identity loaded");
        return;
    };
    let acceptor = TlsAcceptor::from(identity.control_server.clone());
    let setup = async {
        let mut tls = match acceptor.accept(stream).await {
            Ok(t) => t,
            Err(e) => {
                tracing::info!(%peer, error = %e, "control TLS handshake failed");
                return None;
            }
        };
        // rustls keeps up to 64 KiB of ciphertext the socket did not take; 32 KiB is enough.
        tls.get_mut().1.set_buffer_limit(Some(TLS_BUFFER_LIMIT));
        let mut buf = BytesMut::with_capacity(preamble::MAX_PREAMBLE);
        let end = loop {
            match preamble::find_line(&buf) {
                Ok(Some(n)) => break n,
                Ok(None) => {}
                Err(e) => {
                    tracing::info!(%peer, error = e.0, "control preamble refused");
                    return None;
                }
            }
            match tls.read_buf(&mut buf).await {
                Ok(0) | Err(_) => return None,
                Ok(_) => {}
            }
        };
        let line = buf.split_to(end);
        match preamble::parse(&line) {
            Ok(entry) => Some((tls, entry, buf)),
            Err(e) => {
                tracing::info!(%peer, error = e.0, "control preamble refused");
                let mut out = BytesMut::new();
                backend::put_error(&mut out, Severity::Fatal, "08P01", e.0);
                let _ = tls.write_all(&out).await;
                let _ = tls.shutdown().await;
                None
            }
        }
    };
    let Ok(Some((tls, entry, rest))) = tokio::time::timeout(router.config.auth_timeout, setup).await else {
        return;
    };
    match &entry {
        Entry::Trusted { db_ref, role } => tracing::info!(%peer, db_ref = %db_ref, role = %role, "console session"),
        Entry::Relay { db_ref } => tracing::debug!(%peer, db_ref = %db_ref, "relay session"),
        Entry::Pg | Entry::Data { .. } => {}
    }
    session::serve(router, tls, peer, entry, rest).await;
}

/// Counts a `data` listener connection for its lifetime.
struct DataSlot(Arc<Router>);

impl Drop for DataSlot {
    fn drop(&mut self) {
        self.0.data_connections.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A slot on the `data` listener: its own cap, so that `oxa-data` never takes the place of the
/// applications on `pg` (nor they its).
fn take_data_slot(router: &Arc<Router>) -> Option<DataSlot> {
    let n = router.data_connections.fetch_add(1, Ordering::AcqRel) + 1;
    let slot = DataSlot(router.clone());
    if n == 1 && router.connections.load(Ordering::Acquire) == 0 {
        router.pressure.wake();
    }
    (n <= router.config.max_data_connections).then_some(slot)
}

/// The `data` listener (fleet-protocol.md "Data API service"): `oxa-data` instances only, by
/// their certificate; a preamble names the database and one of the Data API's two logins, or a
/// cancel.
pub async fn run_data(router: Arc<Router>, listener: TcpListener) {
    let mut shutdown = router.subscribe_shutdown();
    loop {
        let (stream, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    accept_backoff(&e).await;
                    continue;
                }
            },
            _ = shutdown.changed() => return,
        };
        let _ = stream.set_nodelay(true);
        crate::sockopt::client(&stream);
        // Over the cap: closed before TLS, which is what costs.
        let Some(slot) = take_data_slot(&router) else {
            continue;
        };
        let router = router.clone();
        tokio::spawn(async move {
            let _slot = slot;
            if !router.routes.has_snapshot() {
                router.routes.first_snapshot(FIRST_SNAPSHOT_WAIT).await;
            }
            data_connection(router, stream, peer).await;
        });
    }
}

async fn data_connection(router: Arc<Router>, stream: TcpStream, peer: SocketAddr) {
    let Some(identity) = router.identity.current() else {
        tracing::warn!(%peer, "data connection refused: no service identity loaded");
        return;
    };
    let acceptor = TlsAcceptor::from(identity.data_server.clone());
    let setup = async {
        let mut tls = match acceptor.accept(stream).await {
            Ok(t) => t,
            Err(e) => {
                tracing::info!(%peer, error = %e, "data TLS handshake failed");
                return None;
            }
        };
        tls.get_mut().1.set_buffer_limit(Some(TLS_BUFFER_LIMIT));
        let mut buf = BytesMut::with_capacity(preamble::MAX_PREAMBLE);
        let end = loop {
            match preamble::find_line(&buf) {
                Ok(Some(n)) => break n,
                Ok(None) => {}
                Err(e) => {
                    tracing::info!(%peer, error = e.0, "data preamble refused");
                    return None;
                }
            }
            match tls.read_buf(&mut buf).await {
                Ok(0) | Err(_) => return None,
                Ok(_) => {}
            }
        };
        let line = buf.split_to(end);
        match preamble::parse_data(&line) {
            Ok(p) => Some((tls, p, buf)),
            Err(e) => {
                tracing::info!(%peer, error = e.0, "data preamble refused");
                let mut out = BytesMut::new();
                backend::put_error(&mut out, Severity::Fatal, "08P01", e.0);
                let _ = tls.write_all(&out).await;
                let _ = tls.shutdown().await;
                None
            }
        }
    };
    // A preamble that never ends is bounded like a login that never ends.
    let Ok(Some((tls, preamble, rest))) = tokio::time::timeout(router.config.auth_timeout, setup).await else {
        return;
    };
    match preamble {
        preamble::DataPreamble::Session { db_ref, login } => {
            tracing::debug!(%peer, db_ref = %db_ref, login = %login, "data session");
            session::serve(router, tls, peer, Entry::Data { db_ref, login }, rest).await;
        }
        preamble::DataPreamble::Cancel => session::serve_cancel(&router, tls, rest).await,
    }
}

/// `GET /healthz` on loopback.
pub async fn run_health(router: Arc<Router>, listener: TcpListener) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let router = router.clone();
        tokio::spawn(async move {
            let mut buf = Vec::with_capacity(512);
            let read = async {
                let mut chunk = [0u8; 512];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 4096 {
                    let n = stream.read(&mut chunk).await.ok()?;
                    if n == 0 {
                        return None;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Some(())
            };
            if tokio::time::timeout(Duration::from_secs(2), read).await.ok().flatten().is_none() {
                return;
            }
            let healthz = buf.starts_with(b"GET /healthz ") || buf.starts_with(b"GET /healthz?");
            let response = if healthz {
                let snapshot = router.routes.snapshot();
                let body = serde_json::json!({
                    "status": if router.shutting_down() { "stopping" } else { "ok" },
                    "version": env!("CARGO_PKG_VERSION"),
                    "routes_loaded": router.routes.has_snapshot(),
                    "routes_generation": snapshot.generation,
                    "databases": snapshot.databases.len(),
                    "connections": router.connections.load(Ordering::Relaxed),
                    "data_connections": router.data_connections.load(Ordering::Relaxed),
                    "pool_slots_unaccounted": router.pools.all().iter().map(|p| p.unaccounted_slots()).sum::<usize>(),
                })
                .to_string();
                let status = if router.shutting_down() { "503 Service Unavailable" } else { "200 OK" };
                format!(
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                )
            } else {
                "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_owned()
            };
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
        });
    }
}

/// The `healthcheck` subcommand: exit status 0 when `/healthz` answers 200.
pub async fn healthcheck(addr: SocketAddr) -> bool {
    let check = async {
        let mut s = TcpStream::connect(addr).await.ok()?;
        s.write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n").await.ok()?;
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf).await;
        Some(buf.starts_with(b"HTTP/1.1 200 "))
    };
    matches!(tokio::time::timeout(Duration::from_secs(3), check).await, Ok(Some(true)))
}
