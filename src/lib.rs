//! `oxarium-router`: the Postgres router of Oxarium (`contract/database.md`,
//! "The DB router").
//!
//! It accepts Postgres connections on the fleet overlay and from the control
//! plane, authenticates clients with SCRAM-SHA-256 against the routes
//! published by the control plane, pools server connections per database
//! (transaction or session mode), wakes sleeping databases through their
//! node agent, and reports per-database statistics.

pub mod cancel;
pub mod config;
pub mod cpclient;
pub mod https;
pub mod identity;
pub mod listener;
pub mod params;
pub mod pool;
pub mod preamble;
pub mod prepared;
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
pub mod wake;

use std::sync::Arc;

use tokio::net::TcpListener;

use crate::config::Config;
use crate::router::Router;

/// Bound listeners, so callers (and tests) know the actual addresses.
pub struct Listeners {
    pub pg: TcpListener,
    pub control: TcpListener,
    pub health: TcpListener,
}

impl Listeners {
    pub async fn bind(config: &Config) -> std::io::Result<Self> {
        let pg = bind(config.pg_listen).await?;
        let control = bind(config.control_listen).await?;
        let health = bind(config.health_listen).await?;
        Ok(Self { pg, control, health })
    }
}

async fn bind(addr: std::net::SocketAddr) -> std::io::Result<TcpListener> {
    let socket = match addr {
        std::net::SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        std::net::SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    socket.set_reuseaddr(true)?;
    socket.set_nodelay(true)?;
    socket.bind(addr).map_err(|e| std::io::Error::new(e.kind(), format!("cannot bind {addr}: {e}")))?;
    socket.listen(4096)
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
    tokio::spawn(listener::run_pg(router.clone(), listeners.pg));
    tokio::spawn(listener::run_control(router.clone(), listeners.control));
    background(&router, listener::run_health(router.clone(), listeners.health));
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

/// Graceful shutdown: stop accepting, let clients finish for the grace
/// period, then end the remaining sessions.
pub async fn shutdown(router: &Arc<Router>) {
    router.begin_shutdown();
    let deadline = tokio::time::Instant::now() + router.config.shutdown_grace;
    while router.connections.load(std::sync::atomic::Ordering::Acquire) > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    router.pools.kill_all(pool::KillReason::Shutdown);
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while router.connections.load(std::sync::atomic::Ordering::Acquire) > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    router.pools.close_all_idle();
    router.mark_stopped();
}
