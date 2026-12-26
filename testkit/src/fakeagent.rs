//! A fake node agent's endpoints for the router, a wake
//! (`POST /node/v1/instances/{id}/wake`) and where an instance is
//! (`GET /node/v1/instances/{id}`), served with a node certificate
//! (clientAuth EKU only, like the control plane issues them) and requiring a
//! client certificate from the fleet CA.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde_json::json;
use tokio::task::JoinHandle;

use crate::httpsrv::{self, Req, json_response};
use crate::pki::TestPki;

pub enum WakeReply {
    Ready {
        addr: SocketAddr,
        woke: bool,
    },
    /// An error status with its contract code.
    Error(u16, &'static str),
}

pub type WakeFn = Arc<dyn Fn(String) -> Pin<Box<dyn Future<Output = WakeReply> + Send>> + Send + Sync>;

/// The addresses of the instances on a fake node.
pub type Addresses = Arc<Mutex<HashMap<String, IpAddr>>>;

pub struct FakeAgent {
    pub addr: SocketAddr,
    pub node_id: String,
    pub addresses: Addresses,
    calls: Arc<AtomicUsize>,
    questions: Arc<AtomicUsize>,
    callers: Arc<Mutex<Vec<String>>>,
    task: JoinHandle<()>,
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeAgent {
    pub async fn start(pki: &TestPki, node_id: &str, wake: WakeFn) -> Self {
        Self::start_on(pki, node_id, "127.0.0.1:0".parse().unwrap(), wake).await
    }

    /// As [`FakeAgent::start`], listening on `addr`: an agent that comes
    /// back after a restart.
    pub async fn start_on(pki: &TestPki, node_id: &str, addr: SocketAddr, wake: WakeFn) -> Self {
        let calls = Arc::new(AtomicUsize::new(0));
        let questions = Arc::new(AtomicUsize::new(0));
        let addresses = Addresses::default();
        let callers = Arc::new(Mutex::new(Vec::new()));
        let (c, who) = (calls.clone(), callers.clone());
        let (q, places) = (questions.clone(), addresses.clone());
        let handler: httpsrv::Handler = Arc::new(move |req: Req| {
            let wake = wake.clone();
            let c = c.clone();
            let who = who.clone();
            let (q, places) = (q.clone(), places.clone());
            Box::pin(async move {
                who.lock().unwrap().extend(req.client_uris.iter().cloned());
                if !req.client_uris.iter().any(|u| u.starts_with("urn:oxarium:service:db-router:")) {
                    return json_response(403, &json!({ "error": { "code": "forbidden" } }));
                }
                let instance = req.path.strip_prefix("/node/v1/instances/");
                if let (Some(id), "GET") = (instance, req.method.as_str()) {
                    q.fetch_add(1, Ordering::SeqCst);
                    let address = places.lock().unwrap().get(id).copied();
                    return match address {
                        Some(a) => json_response(200, &json!({ "address": a.to_string() })),
                        None => json_response(404, &json!({ "error": { "code": "instance_not_found" } })),
                    };
                }
                let id = instance.and_then(|p| p.strip_suffix("/wake")).map(str::to_owned);
                let (Some(id), "POST") = (id, req.method.as_str()) else {
                    return json_response(404, &json!({ "error": { "code": "not_found" } }));
                };
                c.fetch_add(1, Ordering::SeqCst);
                let started = Instant::now();
                match wake(id).await {
                    WakeReply::Ready { addr, woke } => json_response(
                        200,
                        &json!({
                            "address": addr.ip().to_string(),
                            "port": addr.port(),
                            "woke": woke,
                            "duration_ms": started.elapsed().as_millis() as u64,
                        }),
                    ),
                    WakeReply::Error(status, code) => json_response(status, &json!({ "error": { "code": code } })),
                }
            })
        });
        let config = httpsrv::server_config(pki, &pki.node(node_id));
        let (addr, task) = httpsrv::serve_on(addr, config, handler).await;
        Self { addr, node_id: node_id.to_owned(), addresses, calls, questions, callers, task }
    }

    pub fn wake_url(&self, instance_id: &str) -> String {
        format!("https://{}/node/v1/instances/{instance_id}/wake", self.addr)
    }

    /// Where the router asks for the address of `instance_id`.
    pub fn instance_url(&self, instance_id: &str) -> String {
        format!("https://{}/node/v1/instances/{instance_id}", self.addr)
    }

    /// Gives `instance_id` an address, or takes its address away.
    pub fn place(&self, instance_id: &str, address: Option<IpAddr>) {
        let mut addresses = self.addresses.lock().unwrap();
        match address {
            Some(a) => addresses.insert(instance_id.to_owned(), a),
            None => addresses.remove(instance_id),
        };
    }

    /// How often it was asked for an address.
    pub fn questions(&self) -> usize {
        self.questions.load(Ordering::SeqCst)
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    pub fn reset_calls(&self) {
        self.calls.store(0, Ordering::SeqCst);
    }

    pub fn caller_uris(&self) -> Vec<String> {
        self.callers.lock().unwrap().clone()
    }
}
