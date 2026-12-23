//! The shared router state and its background tasks.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::budget::{Budget, Source};
use crate::cancel::CancelRegistry;
use crate::config::Config;
use crate::identity::IdentityStore;
use crate::pool::Pools;
use crate::routes::{RouteStore, Snapshot};
use crate::scram::KEY_LEN;
use crate::wake::Waker;

pub struct Router {
    pub config: Config,
    pub routes: RouteStore,
    pub identity: Arc<IdentityStore>,
    pub waker: Arc<Waker>,
    pub cancels: Arc<CancelRegistry>,
    pub pools: Pools,
    /// Memory for what passes: messages held whole (crate::budget).
    pub budget: Arc<Budget>,
    /// Memory for what stays: statement definitions and their names; a database gets a
    /// quarter.
    pub stays: Arc<Budget>,
    /// Client connections (authenticated or not).
    pub connections: AtomicUsize,
    /// Client connections by address (crate::budget::Source), those that have one.
    pub connections_by_source: Mutex<HashMap<Source, usize>>,
    next_session: AtomicU64,
    /// Per-process secret for fake-verifier salts (used unless the routes
    /// carry a shared one).
    local_mock_secret: Zeroizing<[u8; KEY_LEN]>,
    shutdown: watch::Sender<bool>,
    stopped: watch::Sender<bool>,
}

impl Router {
    pub fn new(config: Config) -> Arc<Self> {
        let identity = Arc::new(IdentityStore::new(config.identity_dir.clone()));
        let mut secret = Zeroizing::new([0u8; KEY_LEN]);
        crate::rand::fill(secret.as_mut());
        let (shutdown, _) = watch::channel(false);
        let (stopped, _) = watch::channel(false);
        Arc::new(Self {
            routes: RouteStore::new(),
            waker: Arc::new(Waker::new(identity.clone())),
            identity,
            cancels: Arc::new(CancelRegistry::default()),
            pools: Pools::default(),
            budget: Budget::new(config.buffer_budget_bytes),
            stays: Budget::with_database_share(config.statement_budget_bytes, config.statement_budget_bytes / 4),
            connections: AtomicUsize::new(0),
            connections_by_source: Mutex::new(HashMap::new()),
            next_session: AtomicU64::new(1),
            local_mock_secret: secret,
            shutdown,
            stopped,
            config,
        })
    }

    pub fn next_session_id(&self) -> u64 {
        self.next_session.fetch_add(1, Ordering::Relaxed)
    }

    /// Secret for fake verifiers: the routes' shared one if present.
    pub fn mock_secret(&self, snapshot: &Snapshot) -> [u8; KEY_LEN] {
        match &snapshot.mock_secret {
            Some(s) => **s,
            None => *self.local_mock_secret,
        }
    }

    /// Installs a snapshot and applies it to the pools.
    pub fn apply_snapshot(&self, snapshot: Snapshot) {
        let generation = snapshot.generation;
        let databases = snapshot.databases.len();
        self.routes.replace_then(snapshot, |current| self.pools.apply(current));
        tracing::info!(generation, databases, "routes updated");
    }

    pub fn shutting_down(&self) -> bool {
        *self.shutdown.borrow()
    }

    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    pub fn begin_shutdown(&self) {
        self.shutdown.send_replace(true);
    }

    /// Shutdown finished: background tasks end.
    pub fn mark_stopped(&self) {
        self.stopped.send_replace(true);
    }

    pub fn subscribe_stopped(&self) -> watch::Receiver<bool> {
        self.stopped.subscribe()
    }

    /// Closes idle server connections every few seconds.
    pub async fn run_reaper(self: Arc<Self>) {
        let tick = (self.config.server_idle_timeout / 4).clamp(Duration::from_millis(250), Duration::from_secs(5));
        let mut interval = tokio::time::interval(tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            let n = self.pools.reap_idle(self.config.server_idle_timeout);
            if n > 0 {
                tracing::debug!(closed = n, "closed idle server connections");
            }
        }
    }

    /// Ends sessions of `s_…` logins when they expire, and connections opened with a rotated
    /// password when its old keys end.
    pub async fn run_expiry(self: Arc<Self>) {
        let mut rx = self.routes.subscribe();
        loop {
            let now = SystemTime::now();
            let n = self.pools.expire_sessions(now);
            if n > 0 {
                tracing::info!(sessions_ended = n, "session logins expired or old passwords ended");
            }
            // Sleep until the next future expiry (or a routes change).
            let wait = self
                .next_future_expiry(now)
                .and_then(|t| t.duration_since(now).ok())
                .unwrap_or(Duration::from_secs(60));
            tokio::select! {
                _ = tokio::time::sleep(wait.min(Duration::from_secs(60))) => {}
                r = rx.changed() => { if r.is_err() { return; } }
            }
        }
    }

    fn next_future_expiry(&self, now: SystemTime) -> Option<SystemTime> {
        self.routes
            .snapshot()
            .databases
            .values()
            .flat_map(|d| d.logins.values())
            .flat_map(|l| [l.expires_at, l.previous.as_ref().map(|p| p.until)])
            .flatten()
            .filter(|t| *t > now)
            .min()
            .map(|t| t + Duration::from_millis(5))
    }
}
