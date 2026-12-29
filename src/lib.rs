//! `oxarium-router`: the Postgres router of Oxarium (`contract/database.md`,
//! "The DB router").
//!
//! It accepts Postgres connections on the fleet overlay and from the control
//! plane, authenticates clients with SCRAM-SHA-256 against the routes
//! published by the control plane, pools server connections per database
//! (transaction or session mode), wakes sleeping databases through their
//! node agent, and reports per-database statistics.

pub mod apps;
pub mod budget;
pub mod cancel;
pub mod config;
pub mod cpclient;
pub mod farewell;
pub mod https;
pub mod identity;
pub mod listener;
pub mod params;
pub mod pool;
pub mod preamble;
pub mod prepared;
pub mod pressure;
pub mod protocol;
pub mod rand;
pub mod router;
pub mod routes;
pub mod scram;
pub mod server;
pub mod session;
pub mod sockopt;
pub mod stats;
pub mod tls;
pub mod traffic;
pub mod unchecked;
pub mod wake;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::config::Config;
use crate::router::Router;

/// Bound listeners, so callers (and tests) know the actual addresses.
pub struct Listeners {
    pub pg: TcpListener,
    /// The `pg-tls` listener (`None` without an address for it), or its address while something else
    /// on the server holds it: nobody's database waits for that.
    pub pg_tls: Option<Result<TcpListener, SocketAddr>>,
    pub control: TcpListener,
    /// The `data` listener (`None` without an address for it).
    pub data: Option<TcpListener>,
    /// The health listener, or its address while the previous router still
    /// holds it (bound when it lets go).
    pub health: Result<TcpListener, SocketAddr>,
}

impl Listeners {
    pub async fn bind(config: &Config) -> std::io::Result<Self> {
        let pg = bind(config.pg_listen)?;
        let pg_tls = config.pg_tls_listen.map(|addr| {
            bind(addr).map_err(|e| {
                tracing::warn!(error = %e, "no TLS for applications until the port is free");
                addr
            })
        });
        let control = bind(config.control_listen)?;
        let data = config.data_listen.map(bind).transpose()?;
        let health = match bind_exclusive(config.health_listen) {
            Ok(listener) => Ok(listener),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                tracing::info!(addr = %config.health_listen, "health port held by the previous router; bound when it stops");
                Err(config.health_listen)
            }
            Err(e) => return Err(e),
        };
        Ok(Self { pg, pg_tls, control, data, health })
    }

    /// The health listener's address (the configured one while it waits).
    pub fn health_addr(&self) -> std::io::Result<SocketAddr> {
        match &self.health {
            Ok(listener) => listener.local_addr(),
            Err(addr) => Ok(*addr),
        }
    }
}

/// How long a replacement waits for the previous router to free the health port.
const HEALTH_PORT_WAIT: Duration = Duration::from_secs(60);

/// A replacement on the same host binds next to the running router; the kernel
/// spreads new connections over both until the old one closes its listeners
/// (fleet-protocol.md, "Replacing a host-network instance on the same node").
fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    bind_with(addr, true)
}

/// The health port has no `SO_REUSEPORT`: another process of the same uid on
/// the host network could otherwise bind beside it and answer the checks.
fn bind_exclusive(addr: SocketAddr) -> std::io::Result<TcpListener> {
    bind_with(addr, false)
}

fn bind_with(addr: SocketAddr, reuseport: bool) -> std::io::Result<TcpListener> {
    let socket = match addr {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.set_reuseport(reuseport)?;
    socket.set_nodelay(true)?;
    socket.bind(addr).map_err(|e| std::io::Error::new(e.kind(), format!("cannot bind {addr}: {e}")))?;
    socket.listen(4096)
}

/// Binds the health port once the previous router has closed it; `None` after `within`.
async fn bind_health_when_free(addr: SocketAddr, within: Duration) -> Option<TcpListener> {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        match bind_exclusive(addr) {
            Ok(listener) => return Some(listener),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => {
                tracing::error!(addr = %addr, error = %e, "cannot bind the health port");
                return None;
            }
        }
    }
}

/// How often the router looks whether the `pg-tls` port is free.
const PG_TLS_AGAIN: Duration = Duration::from_secs(2);

/// Runs the `pg-tls` listener, as soon as its port is there.
async fn run_pg_tls(router: Arc<Router>, listener: Result<TcpListener, SocketAddr>) {
    let acceptor = match unchecked::listener() {
        Ok(config) => TlsAcceptor::from(config),
        Err(e) => {
            tracing::error!(error = %e, "no TLS for applications");
            return;
        }
    };
    let mut shutdown = router.subscribe_shutdown();
    let listener = match listener {
        Ok(listener) => listener,
        Err(addr) => loop {
            tokio::select! {
                () = tokio::time::sleep(PG_TLS_AGAIN) => {}
                _ = shutdown.changed() => return,
            }
            if let Ok(listener) = bind(addr) {
                tracing::info!(%addr, "the port for TLS is free now");
                break listener;
            }
        },
    };
    router.pg_tls_open.store(true, Ordering::Relaxed);
    listener::run_pg(router, listener, Some(acceptor)).await;
}

/// Starts every task of a router and returns it. The listeners run until
/// [`Router::begin_shutdown`].
pub fn start(config: Config, listeners: Listeners) -> Arc<Router> {
    let router = Router::new(config);
    if let Err(e) = router.identity.refresh() {
        tracing::warn!(error = %e, "service identity not loaded yet; retrying in the background");
    }
    background(&router, identity_refresher(router.clone()));
    background(&router, cpclient::run_routes(router.clone()));
    background(&router, cpclient::run_reports(router.clone()));
    background(&router, router.clone().run_reaper());
    background(&router, router.clone().run_expiry());
    background(&router, router.clone().run_pressure());
    tokio::spawn(listener::run_pg(router.clone(), listeners.pg, None));
    if let Some(pg_tls) = listeners.pg_tls {
        tokio::spawn(run_pg_tls(router.clone(), pg_tls));
    }
    tokio::spawn(listener::run_control(router.clone(), listeners.control));
    if let Some(data) = listeners.data {
        tokio::spawn(listener::run_data(router.clone(), data));
    }
    let health_router = router.clone();
    background(&router, async move {
        let listener = match listeners.health {
            Ok(listener) => listener,
            Err(addr) => match bind_health_when_free(addr, HEALTH_PORT_WAIT).await {
                Some(listener) => listener,
                // Someone else holds the port: fail visibly rather than let it answer for us.
                None => std::process::exit(1),
            },
        };
        listener::run_health(health_router, listener).await;
    });
    router
}

/// Runs a background task until shutdown completes.
fn background(router: &Arc<Router>, task: impl std::future::Future<Output = ()> + Send + 'static) {
    let mut done = router.subscribe_stopped();
    tokio::spawn(async move {
        tokio::select! {
            _ = task => {}
            _ = done.wait_for(|stopped| *stopped) => {}
        }
    });
}

/// Picks up renewed certificates for the `control` listener even when no
/// control-plane request triggers a reload.
async fn identity_refresher(router: Arc<Router>) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(15));
    let mut warned = false;
    loop {
        interval.tick().await;
        match router.identity.refresh() {
            Ok(true) => {
                tracing::info!("service identity loaded");
                warned = false;
            }
            Ok(false) => {}
            Err(e) => {
                if !warned {
                    tracing::warn!(error = %e, "cannot load the service identity");
                    warned = true;
                }
            }
        }
    }
}

/// How often another share of the sessions is told to leave.
const LEAVE_TICK: std::time::Duration = std::time::Duration::from_millis(50);

/// A session still for this long leaves first: the common pools (pgx, HikariCP) check a connection
/// idle for a second (half a second) before they use it again, so its client sees no error. A
/// little more than a second, as the session's stillness is counted in the pressure watcher's looks.
const STILL_FIRST: std::time::Duration = std::time::Duration::from_millis(1200);

/// Graceful shutdown: stop accepting; every session in transaction mode leaves at its first quiet
/// moment (no transaction open, nothing unanswered, no server connection held), and session mode
/// and what still runs at the end of the grace end as before. Sessions still for [`STILL_FIRST`]
/// are told at once and at every tick; those in constant use from half of the grace on, a share at
/// a time over a quarter of it (so that clients that reconnect do not all come to the new router in
/// the same millisecond, and the last quarter is left for their transactions to finish).
pub async fn shutdown(router: &Arc<Router>) {
    router.begin_shutdown();
    let start = tokio::time::Instant::now();
    let grace = router.config.shutdown_grace;
    let deadline = start + grace;
    let busy_from = start + grace / 2;
    let ticks = ((grace / 4).as_millis() / LEAVE_TICK.as_millis()).max(1) as usize;
    // Fixed at half of the grace; ones that register later (a login that was under way) are told
    // in the ticks that follow.
    let mut per_tick = None;
    while router.all_connections() > 0 && tokio::time::Instant::now() < deadline {
        let mut told = router.pools.leave_some(usize::MAX, STILL_FIRST);
        if tokio::time::Instant::now() >= busy_from {
            let n = *per_tick.get_or_insert_with(|| router.all_connections().div_ceil(ticks).max(1));
            told += router.pools.leave_some(n, std::time::Duration::ZERO);
        }
        if told > 0 {
            tracing::debug!(told, "sessions told to leave at their next quiet moment");
        }
        tokio::time::sleep(LEAVE_TICK).await;
    }
    router.pools.kill_all(pool::KillReason::Shutdown);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while router.all_connections() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    router.pools.close_all_idle();
    router.mark_stopped();
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Nothing binds beside the health port; a replacement takes it when the old router lets go.
    #[tokio::test]
    async fn the_health_port_is_not_shared_and_is_taken_over_when_freed() -> std::io::Result<()> {
        let first = super::bind_exclusive("127.0.0.1:0".parse().map_err(std::io::Error::other)?)?;
        let addr = first.local_addr()?;
        assert_eq!(super::bind_exclusive(addr).err().map(|e| e.kind()), Some(std::io::ErrorKind::AddrInUse));
        assert_eq!(super::bind(addr).err().map(|e| e.kind()), Some(std::io::ErrorKind::AddrInUse));
        let waiting = tokio::spawn(super::bind_health_when_free(addr, Duration::from_secs(5)));
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(!waiting.is_finished(), "waits while the previous router holds it");
        drop(first);
        let second = waiting.await.map_err(std::io::Error::other)?.ok_or_else(|| std::io::Error::other("not bound"))?;
        assert_eq!(second.local_addr()?, addr);
        let held = super::bind_exclusive("127.0.0.1:0".parse().map_err(std::io::Error::other)?)?;
        let gave_up = super::bind_health_when_free(held.local_addr()?, Duration::from_millis(300)).await;
        assert!(gave_up.is_none(), "gives up when the port stays taken");
        Ok(())
    }

    /// The outage of 2026-12-14 (demo.10): a replacement could not bind the pg port while the
    /// old router drained. Now it binds next to it and keeps accepting once the old one closes.
    #[tokio::test]
    async fn a_second_router_binds_next_to_the_first() -> std::io::Result<()> {
        let first = super::bind("127.0.0.1:0".parse().map_err(std::io::Error::other)?)?;
        let addr = first.local_addr()?;
        let second = super::bind(addr)?;
        drop(first);
        let mut client = tokio::net::TcpStream::connect(addr).await?;
        let (mut served, _) = second.accept().await?;
        client.write_all(b"x").await?;
        let mut byte = [0u8; 1];
        served.read_exact(&mut byte).await?;
        assert_eq!(&byte, b"x");
        Ok(())
    }
}
