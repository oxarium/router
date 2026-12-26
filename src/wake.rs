//! Waking a sleeping database through its node's agent:
//! `POST https://<overlay_address>:8491/node/v1/instances/{id}/wake`
//! (mTLS: the router's service certificate; the server must present the
//! node certificate `urn:oxarium:node:<node_id>` from the fleet CA).
//!
//! Concurrent wakes of one database coalesce into one request: the first
//! caller starts it in a detached task (so it completes even if that client
//! goes away) and every caller waits for the same outcome.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::Method;
use rustls::pki_types::{IpAddr as PkiIpAddr, ServerName};
use serde::Deserialize;
use tokio::sync::watch;

use crate::https::{self, Target};
use crate::identity::IdentityStore;
use crate::routes::{Upstream, WakeTarget};

/// The agent answers within 15 s; allow for the network.
const WAKE_REQUEST_TIMEOUT: Duration = Duration::from_secs(17);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WakeOutcome {
    /// Running; connect here.
    Ready { addr: SocketAddr, woke: bool },
    /// `404 instance_not_found` or `409 instance_not_wakeable`: the routes
    /// are stale or the instance is being restored/moved; wait for routes.
    NotWakeable,
    /// `503 wake_timeout`, network or TLS failure: may be retried.
    Failed(String),
}

#[derive(Deserialize)]
struct WakeResponse {
    address: String,
    port: u16,
    #[serde(default)]
    woke: bool,
}

/// One request to the agent of `node_id` at `target`, with this router's service certificate; the
/// server must present that node's.
pub async fn ask_agent(
    identity: &IdentityStore,
    node_id: &str,
    target: &WakeTarget,
    method: Method,
    body: Option<Vec<u8>>,
    timeout: Duration,
) -> Result<https::Response, String> {
    let _ = identity.refresh();
    let identity = identity.current().ok_or("no service identity")?;
    let config = identity.wake_client(node_id).map_err(|e| e.to_string())?;
    let addr = SocketAddr::new(target.host, target.port);
    let authority = addr.to_string();
    let server_name = ServerName::IpAddress(PkiIpAddr::from(target.host));
    let server = Target { addr, server_name, authority: &authority };
    https::request(config, server, method, &target.path, body, 64 * 1024, timeout).await.map_err(|e| e.to_string())
}

pub struct Waker {
    identity: Arc<IdentityStore>,
    inflight: Mutex<HashMap<String, watch::Receiver<Option<WakeOutcome>>>>,
}

impl Waker {
    pub fn new(identity: Arc<IdentityStore>) -> Self {
        Self { identity, inflight: Mutex::new(HashMap::new()) }
    }

    /// Wakes `upstream` of database `db_ref`, joining a wake already in
    /// flight. Returns the outcome and whether this call started the wake.
    pub async fn wake(self: &Arc<Self>, db_ref: &str, upstream: &Upstream) -> (WakeOutcome, bool) {
        let (mut rx, leader) = {
            let mut map = self.inflight.lock().unwrap_or_else(|p| p.into_inner());
            match map.get(db_ref) {
                Some(rx) => (rx.clone(), false),
                None => {
                    let (tx, rx) = watch::channel(None);
                    map.insert(db_ref.to_owned(), rx.clone());
                    let this = self.clone();
                    let key = db_ref.to_owned();
                    let upstream = upstream.clone();
                    tokio::spawn(async move {
                        let outcome = this.call(&key, &upstream).await;
                        this.inflight.lock().unwrap_or_else(|p| p.into_inner()).remove(&key);
                        let _ = tx.send(Some(outcome));
                    });
                    (rx, true)
                }
            }
        };
        let outcome = match rx.wait_for(Option::is_some).await {
            Ok(v) => v.clone().unwrap_or(WakeOutcome::Failed("wake task ended".to_owned())),
            Err(_) => WakeOutcome::Failed("wake task ended".to_owned()),
        };
        (outcome, leader)
    }

    async fn call(&self, db_ref: &str, upstream: &Upstream) -> WakeOutcome {
        let Some(target) = upstream.wake.as_ref() else {
            return WakeOutcome::Failed("no wake_url in the routes".to_owned());
        };
        let started = std::time::Instant::now();
        let body = Some(b"{}".to_vec());
        let resp = ask_agent(&self.identity, &upstream.node_id, target, Method::POST, body, WAKE_REQUEST_TIMEOUT).await;
        let outcome = match resp {
            Err(e) => WakeOutcome::Failed(e),
            Ok(r) if r.status == 200 => match serde_json::from_slice::<WakeResponse>(&r.body) {
                Ok(w) => match w.address.parse() {
                    Ok(ip) if w.port != 0 => WakeOutcome::Ready { addr: SocketAddr::new(ip, w.port), woke: w.woke },
                    _ => WakeOutcome::Failed("invalid address in the wake response".to_owned()),
                },
                Err(_) => WakeOutcome::Failed("invalid wake response".to_owned()),
            },
            Ok(r) if r.status == 404 || r.status == 409 => WakeOutcome::NotWakeable,
            Ok(r) => WakeOutcome::Failed(format!("wake answered HTTP {}", r.status)),
        };
        match &outcome {
            WakeOutcome::Ready { woke, .. } => {
                tracing::info!(db_ref, woke, elapsed_ms = started.elapsed().as_millis() as u64, "wake succeeded")
            }
            WakeOutcome::NotWakeable => tracing::info!(db_ref, "instance is not wakeable"),
            WakeOutcome::Failed(e) => tracing::warn!(db_ref, error = %e, "wake failed"),
        }
        outcome
    }
}
