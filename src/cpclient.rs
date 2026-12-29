//! The control-plane client: routes long-poll and stats reports on the
//! agent listener (`OXARIUM_CONTROL_PLANE_URL`), with mTLS using the
//! router's service certificate.
//!
//! While the control plane is unreachable the router keeps serving the
//! last snapshot and retries with exponential backoff and jitter
//! (1 s → 60 s, as agents do).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use http::{Method, Uri};
use rustls::pki_types::ServerName;
use serde::Serialize;

use crate::https::{self, HttpError, Target};
use crate::router::Router;

/// Largest routes snapshot accepted.
const MAX_SNAPSHOT: usize = 64 << 20;

#[derive(Debug)]
pub enum CpError {
    NoIdentity(String),
    Resolve(String),
    Http(HttpError),
    Status(u16),
    Body(String),
}

impl std::fmt::Display for CpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoIdentity(e) => write!(f, "service identity unavailable: {e}"),
            Self::Resolve(e) => write!(f, "cannot resolve the control plane: {e}"),
            Self::Http(e) => write!(f, "{e}"),
            Self::Status(s) => write!(f, "control plane answered HTTP {s}"),
            Self::Body(e) => write!(f, "{e}"),
        }
    }
}

/// Exponential backoff with full jitter.
#[derive(Debug)]
pub struct Backoff {
    current: Duration,
    min: Duration,
    max: Duration,
}

impl Backoff {
    pub fn new(min: Duration, max: Duration) -> Self {
        Self { current: min, min, max }
    }

    pub fn reset(&mut self) {
        self.current = self.min;
    }

    /// The next delay: half the current step plus up to half of it at
    /// random; the step then doubles up to `max`.
    pub fn next_delay(&mut self) -> Duration {
        let step = self.current.as_millis() as u64;
        let delay = Duration::from_millis(step / 2 + crate::rand::jitter_ms(step / 2));
        self.current = (self.current * 2).min(self.max);
        delay
    }
}

struct Endpoint {
    host: String,
    port: u16,
    authority: String,
    server_name: ServerName<'static>,
}

fn endpoint(url: &Uri) -> Result<Endpoint, CpError> {
    let host = url.host().ok_or_else(|| CpError::Resolve("no host".to_owned()))?;
    let bare = host.trim_start_matches('[').trim_end_matches(']').to_owned();
    let port = url.port_u16().unwrap_or(443);
    let server_name = ServerName::try_from(bare.clone()).map_err(|_| CpError::Resolve("invalid host".to_owned()))?;
    let authority = url.authority().map(|a| a.as_str().to_owned()).unwrap_or_else(|| format!("{host}:{port}"));
    Ok(Endpoint { host: bare, port, authority, server_name })
}

async fn send(
    router: &Router,
    method: Method,
    path: &str,
    body: Option<Vec<u8>>,
    max_body: usize,
    timeout: Duration,
) -> Result<https::Response, CpError> {
    if let Err(e) = router.identity.refresh() {
        if router.identity.current().is_none() {
            return Err(CpError::NoIdentity(e.0));
        }
        tracing::warn!(error = %e, "cannot reload the service identity; using the loaded one");
    }
    let identity = router.identity.current().ok_or_else(|| CpError::NoIdentity("not loaded".to_owned()))?;
    let ep = endpoint(&router.config.control_plane_url)?;
    let addr: SocketAddr = match ep.host.parse::<std::net::IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, ep.port),
        Err(_) => tokio::net::lookup_host((ep.host.as_str(), ep.port))
            .await
            .map_err(|e| CpError::Resolve(e.to_string()))?
            .next()
            .ok_or_else(|| CpError::Resolve("no address".to_owned()))?,
    };
    let base = router.config.control_plane_url.path().trim_end_matches('/');
    let full = format!("{base}{path}");
    https::request(
        identity.cp_client.clone(),
        Target { addr, server_name: ep.server_name, authority: &ep.authority },
        method,
        &full,
        body,
        max_body,
        timeout,
    )
    .await
    .map_err(CpError::Http)
}

/// The longest wait between two polls while the router has no snapshot yet.
const FIRST_SNAPSHOT_RETRY: Duration = Duration::from_secs(4);

/// Long-polls the routes forever, applying each new snapshot.
pub async fn run_routes(router: Arc<Router>) {
    let mut since: u64 = 0;
    let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(60));
    // Without a first snapshot the router serves nothing and holds new connections for it
    // (crate::listener): it looks again every few seconds, not every minute.
    let mut first = Backoff::new(Duration::from_secs(1), FIRST_SNAPSHOT_RETRY);
    let mut failing = false;
    loop {
        let wait = if router.routes.has_snapshot() { router.config.routes_wait_s } else { 0 };
        let path = format!("/agent/v1/router/routes?since={since}&wait={wait}");
        let timeout = Duration::from_secs(u64::from(wait) + 15);
        let result = send(&router, Method::GET, &path, None, MAX_SNAPSHOT, timeout).await;
        let outcome = match result {
            Ok(r) if r.status == 200 => {
                let parsed = crate::routes::parse_snapshot(&r.body);
                // The body holds secrets: wipe it (best effort; it is the
                // only reference once parsed).
                if let Ok(mut body) = r.body.try_into_mut() {
                    zeroize::Zeroize::zeroize(body.as_mut());
                }
                match parsed {
                    Ok((snapshot, skipped)) => {
                        since = snapshot.generation;
                        if !skipped.is_empty() {
                            tracing::warn!(skipped = skipped.len(), "routes snapshot had invalid databases");
                        }
                        router.apply_snapshot(snapshot);
                        Ok(())
                    }
                    Err(e) => Err(CpError::Body(e.0)),
                }
            }
            Ok(r) if r.status == 204 => Ok(()),
            Ok(r) => Err(CpError::Status(r.status)),
            Err(e) => Err(e),
        };
        match outcome {
            Ok(()) => {
                if failing {
                    tracing::info!("control plane reachable again");
                    failing = false;
                }
                backoff.reset();
            }
            Err(e) => {
                let delay = if router.routes.has_snapshot() { backoff.next_delay() } else { first.next_delay() };
                if !failing || matches!(e, CpError::Status(401 | 403)) {
                    tracing::warn!(error = %e, retry_ms = delay.as_millis() as u64, "routes poll failed; serving the last snapshot");
                } else {
                    tracing::debug!(error = %e, retry_ms = delay.as_millis() as u64, "routes poll failed");
                }
                failing = true;
                tokio::time::sleep(delay).await;
            }
        }
    }
}

#[derive(Serialize)]
struct Report<'a> {
    router_version: &'a str,
    /// The control plane gives out the port with TLS only where a router says that it is open.
    pg_tls: bool,
    databases: Vec<DbReport>,
}

#[derive(Serialize)]
struct DbReport {
    #[serde(rename = "ref")]
    db_ref: String,
    clients: usize,
    server_connections: usize,
    waiting: usize,
    wakes: WakeStats,
    errors: u64,
    /// Iteration 7 additions (#42), left out when empty: an older control
    /// plane ignores them.
    #[serde(skip_serializing_if = "Option::is_none")]
    transactions: Option<LatencyStats>,
    #[serde(skip_serializing_if = "Option::is_none")]
    queue_wait: Option<LatencyStats>,
    bytes_to_client: u64,
    /// Traffic control since the last report (#37), left out when all 0.
    #[serde(skip_serializing_if = "Option::is_none")]
    traffic: Option<TrafficStats>,
}

#[derive(Serialize, Debug, PartialEq, Eq, Clone, Copy)]
pub struct TrafficStats {
    pub rejected: u64,
    pub warned: u64,
    pub denied: u64,
}

/// Milliseconds with three decimals (nearest rank, within 6.25 %; `max_ms`
/// exact).
#[derive(Serialize, Debug, PartialEq)]
pub struct LatencyStats {
    pub count: u64,
    pub p50_ms: f64,
    pub p99_ms: f64,
    pub p999_ms: f64,
    pub max_ms: f64,
}

pub fn latency_stats(s: &crate::stats::Snapshot) -> Option<LatencyStats> {
    use crate::stats::ms;
    (s.count > 0).then(|| LatencyStats {
        count: s.count,
        p50_ms: ms(s.percentile(0.50)),
        p99_ms: ms(s.percentile(0.99)),
        p999_ms: ms(s.percentile(0.999)),
        max_ms: ms(s.max_us),
    })
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct WakeStats {
    pub count: usize,
    pub p50_ms: u32,
    pub p95_ms: u32,
    pub max_ms: u32,
}

/// Nearest-rank percentiles of wake latencies.
pub fn wake_stats(samples: &[u32]) -> WakeStats {
    if samples.is_empty() {
        return WakeStats { count: 0, p50_ms: 0, p95_ms: 0, max_ms: 0 };
    }
    let mut s = samples.to_vec();
    s.sort_unstable();
    let rank = |p: f64| {
        let i = ((p * s.len() as f64).ceil() as usize).clamp(1, s.len()) - 1;
        s[i]
    };
    WakeStats { count: s.len(), p50_ms: rank(0.50), p95_ms: rank(0.95), max_ms: s[s.len() - 1] }
}

/// Posts stats every `report_interval`.
pub async fn run_reports(router: Arc<Router>) {
    let mut interval = tokio::time::interval(router.config.report_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    interval.tick().await;
    loop {
        interval.tick().await;
        let pools = router.pools.all();
        let mut taken = Vec::with_capacity(pools.len());
        let mut databases = Vec::new();
        for pool in &pools {
            let wakes = pool.stats.take_wakes();
            let errors = pool.stats.errors.swap(0, Ordering::Relaxed);
            let clients = pool.stats.clients.load(Ordering::Relaxed);
            let txns = pool.stats.transactions.take();
            let queue = pool.stats.queue_wait.take();
            let bytes = pool.stats.bytes_to_client.swap(0, Ordering::Relaxed);
            let traffic = TrafficStats {
                rejected: pool.stats.traffic_rejected.swap(0, Ordering::Relaxed),
                warned: pool.stats.traffic_warned.swap(0, Ordering::Relaxed),
                denied: pool.stats.traffic_denied.swap(0, Ordering::Relaxed),
            };
            let traffic_seen = traffic.rejected + traffic.warned + traffic.denied > 0;
            let (servers, waiting) = pool.gauges();
            if clients > 0
                || servers > 0
                || waiting > 0
                || errors > 0
                || !wakes.is_empty()
                || txns.count > 0
                || queue.count > 0
                || bytes > 0
                || traffic_seen
            {
                databases.push(DbReport {
                    db_ref: pool.db_ref.to_string(),
                    clients,
                    server_connections: servers,
                    waiting,
                    wakes: wake_stats(&wakes),
                    errors,
                    transactions: latency_stats(&txns),
                    queue_wait: latency_stats(&queue),
                    bytes_to_client: bytes,
                    traffic: traffic_seen.then_some(traffic),
                });
            }
            taken.push((pool.clone(), wakes, errors, txns, queue, bytes, traffic));
        }
        let pg_tls = router.pg_tls_open.load(Ordering::Relaxed);
        let report = Report { router_version: env!("CARGO_PKG_VERSION"), pg_tls, databases };
        let body = match serde_json::to_vec(&report) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let result =
            send(&router, Method::POST, "/agent/v1/router/report", Some(body), 64 * 1024, Duration::from_secs(10))
                .await;
        let ok = matches!(&result, Ok(r) if (200..300).contains(&r.status));
        if !ok {
            match result {
                Ok(r) => tracing::warn!(status = r.status, "stats report refused"),
                Err(e) => tracing::debug!(error = %e, "stats report failed"),
            }
            // Count them in the next report instead.
            for (pool, wakes, errors, txns, queue, bytes, traffic) in taken {
                pool.stats.traffic_rejected.fetch_add(traffic.rejected, Ordering::Relaxed);
                pool.stats.traffic_warned.fetch_add(traffic.warned, Ordering::Relaxed);
                pool.stats.traffic_denied.fetch_add(traffic.denied, Ordering::Relaxed);
                pool.stats.restore_wakes(wakes);
                pool.stats.errors.fetch_add(errors, Ordering::Relaxed);
                pool.stats.transactions.restore(&txns);
                pool.stats.queue_wait.restore(&queue);
                pool.stats.bytes_to_client.fetch_add(bytes, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles() {
        assert_eq!(wake_stats(&[]), WakeStats { count: 0, p50_ms: 0, p95_ms: 0, max_ms: 0 });
        let samples: Vec<u32> = (1..=100).collect();
        assert_eq!(wake_stats(&samples), WakeStats { count: 100, p50_ms: 50, p95_ms: 95, max_ms: 100 });
        assert_eq!(wake_stats(&[400]), WakeStats { count: 1, p50_ms: 400, p95_ms: 400, max_ms: 400 });
    }

    #[test]
    fn backoff_grows_and_resets() {
        let mut b = Backoff::new(Duration::from_secs(1), Duration::from_secs(60));
        let first = b.next_delay();
        assert!(first >= Duration::from_millis(500) && first <= Duration::from_secs(1));
        for _ in 0..20 {
            assert!(b.next_delay() <= Duration::from_secs(60));
        }
        let late = b.next_delay();
        assert!(late >= Duration::from_secs(30));
        b.reset();
        assert!(b.next_delay() <= Duration::from_secs(1));
    }

    #[test]
    fn endpoints() {
        let ep = endpoint(&"https://oxarium-backend-1:8443".parse().unwrap()).unwrap();
        assert_eq!(ep.host, "oxarium-backend-1");
        assert_eq!(ep.port, 8443);
        assert_eq!(ep.authority, "oxarium-backend-1:8443");
        let ep = endpoint(&"https://[::1]:8443/".parse().unwrap()).unwrap();
        assert_eq!(ep.host, "::1");
    }
}
