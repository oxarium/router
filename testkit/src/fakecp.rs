//! A fake control plane: the agent listener's `/agent/v1/router/*` routes
//! with the contract's long-poll rules, over mTLS.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::httpsrv::{self, Req, empty_response, json_response};
use crate::pki::TestPki;
use crate::routes::DbSpec;

struct State {
    databases: Mutex<Vec<DbSpec>>,
    extra: Mutex<serde_json::Map<String, Value>>,
    generation: watch::Sender<u64>,
    reports: Mutex<Vec<Value>>,
    route_requests: AtomicUsize,
    down: AtomicBool,
    client_uris: Mutex<Vec<String>>,
}

pub struct FakeCp {
    pub addr: SocketAddr,
    state: Arc<State>,
    task: JoinHandle<()>,
}

impl Drop for FakeCp {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeCp {
    pub async fn start(pki: &TestPki) -> Self {
        let (generation, _) = watch::channel(1u64);
        let state = Arc::new(State {
            databases: Mutex::new(Vec::new()),
            extra: Mutex::new(serde_json::Map::new()),
            generation,
            reports: Mutex::new(Vec::new()),
            route_requests: AtomicUsize::new(0),
            down: AtomicBool::new(false),
            client_uris: Mutex::new(Vec::new()),
        });
        let st = state.clone();
        let handler: httpsrv::Handler = Arc::new(move |req: Req| {
            let st = st.clone();
            Box::pin(async move { handle(st, req).await })
        });
        let (addr, task) = httpsrv::serve(httpsrv::server_config(pki, &pki.agent_listener()), handler).await;
        Self { addr, state, task }
    }

    pub fn url(&self) -> String {
        format!("https://{}", self.addr)
    }

    pub fn generation(&self) -> u64 {
        *self.state.generation.borrow()
    }

    /// Changes the databases and publishes a new generation.
    pub fn update(&self, f: impl FnOnce(&mut Vec<DbSpec>)) -> u64 {
        f(&mut self.state.databases.lock().unwrap());
        let mut next = 0;
        self.state.generation.send_modify(|g| {
            *g += 1;
            next = *g;
        });
        next
    }

    pub fn add(&self, db: DbSpec) -> u64 {
        self.update(|dbs| {
            dbs.retain(|d| d.db_ref != db.db_ref);
            dbs.push(db);
        })
    }

    pub fn modify(&self, db_ref: &str, f: impl FnOnce(&mut DbSpec)) -> u64 {
        self.update(|dbs| {
            if let Some(d) = dbs.iter_mut().find(|d| d.db_ref == db_ref) {
                f(d);
            }
        })
    }

    pub fn remove(&self, db_ref: &str) -> u64 {
        self.update(|dbs| dbs.retain(|d| d.db_ref != db_ref))
    }

    /// Sets an extra top-level snapshot field.
    pub fn set_extra(&self, key: &str, value: Value) -> u64 {
        self.state.extra.lock().unwrap().insert(key.to_owned(), value);
        self.update(|_| {})
    }

    /// While down, every request answers `503`.
    pub fn set_down(&self, down: bool) {
        self.state.down.store(down, Ordering::SeqCst);
    }

    pub fn reports(&self) -> Vec<Value> {
        self.state.reports.lock().unwrap().clone()
    }

    pub fn clear_reports(&self) {
        self.state.reports.lock().unwrap().clear();
    }

    pub fn route_requests(&self) -> usize {
        self.state.route_requests.load(Ordering::SeqCst)
    }

    pub fn client_uris(&self) -> Vec<String> {
        self.state.client_uris.lock().unwrap().clone()
    }

    pub fn snapshot(&self) -> Value {
        snapshot(&self.state)
    }
}

fn snapshot(st: &State) -> Value {
    let dbs: Vec<Value> = st.databases.lock().unwrap().iter().map(DbSpec::to_json).collect();
    let mut body = json!({ "generation": *st.generation.borrow(), "databases": dbs });
    for (k, v) in st.extra.lock().unwrap().iter() {
        body[k] = v.clone();
    }
    body
}

async fn handle(st: Arc<State>, req: Req) -> http::Response<http_body_util::Full<bytes::Bytes>> {
    {
        let mut uris = st.client_uris.lock().unwrap();
        for u in &req.client_uris {
            if !uris.contains(u) {
                uris.push(u.clone());
            }
        }
    }
    if !req.client_uris.iter().any(|u| u.starts_with("urn:oxarium:service:db-router:")) {
        return json_response(403, &json!({ "error": { "code": "forbidden" } }));
    }
    if st.down.load(Ordering::SeqCst) {
        return json_response(503, &json!({ "error": { "code": "unavailable" } }));
    }
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/agent/v1/router/routes") => {
            st.route_requests.fetch_add(1, Ordering::SeqCst);
            let since: u64 = req.query_param("since").and_then(|v| v.parse().ok()).unwrap_or(0);
            let wait: u64 = req.query_param("wait").and_then(|v| v.parse().ok()).unwrap_or(55).min(60);
            let mut rx = st.generation.subscribe();
            let ready = rx.borrow_and_update().gt(&since);
            if !ready {
                let changed = tokio::time::timeout(Duration::from_secs(wait), rx.wait_for(|g| *g > since)).await;
                if !matches!(changed, Ok(Ok(_))) {
                    return empty_response(204);
                }
            }
            if st.down.load(Ordering::SeqCst) {
                return json_response(503, &json!({ "error": { "code": "unavailable" } }));
            }
            json_response(200, &snapshot(&st))
        }
        ("POST", "/agent/v1/router/report") => match serde_json::from_slice::<Value>(&req.body) {
            Ok(v) => {
                st.reports.lock().unwrap().push(v);
                empty_response(204)
            }
            Err(_) => json_response(400, &json!({ "error": { "code": "invalid_body" } })),
        },
        _ => json_response(404, &json!({ "error": { "code": "not_found" } })),
    }
}
