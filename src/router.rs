//! The shared router state and its background tasks.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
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

/// Sessions of one database that are asked to rest at once (crate::session, "rest").
const REST_AT_ONCE: usize = 8;

pub struct Router {
    pub config: Config,
    pub routes: RouteStore,
    pub identity: Arc<IdentityStore>,
    pub waker: Arc<Waker>,
    pub cancels: Arc<CancelRegistry>,
    pub pools: Pools,
    /// Memory for what passes: messages held whole (crate::budget).
    pub budget: Arc<Budget>,
    /// Memory for what stays: statement definitions and their names; a database gets half.
    pub stays: Arc<Budget>,
    /// Client connections (authenticated or not) on `pg` and `control`.
    pub connections: AtomicUsize,
    /// Connections on the `data` listener, counted apart (`max_data_connections`).
    pub data_connections: AtomicUsize,
    /// Whether the `pg-tls` listener takes connections: something else on the server may hold its port.
    pub pg_tls_open: AtomicBool,
    /// What memory is really used (crate::pressure).
    pub pressure: crate::pressure::Pressure,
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
            stays: Budget::without_reserve(config.statement_budget_bytes),
            connections: AtomicUsize::new(0),
            data_connections: AtomicUsize::new(0),
            pg_tls_open: AtomicBool::new(false),
            pressure: crate::pressure::Pressure::default(),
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
        let mut tick = (self.config.server_idle_timeout / 4).clamp(Duration::from_millis(250), Duration::from_secs(5));
        let rest_after = self.config.app_rest_after;
        if !rest_after.is_zero() {
            tick = tick.min(rest_after / 2).max(Duration::from_millis(50));
        }
        let mut interval = tokio::time::interval(tick);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            // A few at a time: each has Postgres look at what it would leave.
            while !rest_after.is_zero() && self.pools.ask_to_rest(REST_AT_ONCE, rest_after) > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let n = self.pools.reap_idle(self.config.server_idle_timeout);
            if n > 0 {
                tracing::debug!(closed = n, "closed idle server connections");
            }
            // In calm, connections bounded under pressure are replaced, one per pool and tick.
            if self.pressure.level() == crate::pressure::Level::Calm {
                for pool in self.pools.all() {
                    if pool.replace_tightened(&self).await {
                        tracing::debug!(db_ref = %pool.db_ref, "replaced a server connection bounded under pressure");
                    }
                }
            }
        }
    }

    /// Client connections on every listener.
    pub fn all_connections(&self) -> usize {
        self.connections.load(Ordering::Acquire) + self.data_connections.load(Ordering::Acquire)
    }

    /// Watches what memory is really used and sets the pressure level (crate::pressure): every
    /// tick while there are client connections, nothing while there are none.
    pub async fn run_pressure(self: Arc<Self>) {
        use crate::pressure::{Hysteresis, Level, STILL_FOR, Sources, TICK, wanted};
        let sources = Sources::discover();
        let mut hysteresis = Hysteresis::default();
        let mut last_shed: Option<std::time::Instant> = None;
        loop {
            if self.all_connections() == 0 && hysteresis.level() == Level::Calm {
                self.pressure.woken().await;
            }
            tokio::time::sleep(TICK).await;
            self.pressure.looks.look();
            let reading = sources.read();
            let level = hysteresis.step(wanted(reading.ratio()), std::time::Instant::now());
            if level != self.pressure.level() {
                tracing::info!(level = level.as_str(), share = reading.ratio(), "memory pressure");
                // The level first, then the sessions: one that registers meanwhile reads it.
                self.pressure.set(level);
                for pool in self.pools.all() {
                    for ctl in pool.session_ctls() {
                        ctl.set_level(level);
                    }
                }
            }
            // Over: at most once a second (the machine's socket table is read).
            if level == Level::Over && last_shed.is_none_or(|t| t.elapsed() >= STILL_FOR) {
                last_shed = Some(std::time::Instant::now());
                let ended = self.shed(&reading);
                if ended > 0 {
                    tracing::warn!(sessions = ended, "ended sessions that held much without moving");
                }
            }
        }
    }

    /// Ends the sessions that moved nothing for a second and hold the most, until what is used
    /// would be under half (crate::pressure::pick).
    fn shed(&self, reading: &crate::pressure::Reading) -> usize {
        use crate::pressure::{Candidate, STILL_FOR, machine_queues, pick};
        let mut ctls = Vec::new();
        let mut given_back = 0u64;
        for pool in self.pools.all() {
            for ctl in pool.session_ctls() {
                if ctl.killed().is_some() {
                    given_back += ctl.queued.load(Ordering::Relaxed) as u64;
                } else {
                    ctls.push(ctl);
                }
            }
        }
        let still: Vec<_> = ctls.into_iter().filter(|c| c.still() >= STILL_FOR).collect();
        if still.is_empty() {
            return 0;
        }
        let inodes: std::collections::HashSet<u64> = still
            .iter()
            .flat_map(|c| [c.client_inode.load(Ordering::Relaxed), c.server_inode.load(Ordering::Relaxed)])
            .filter(|i| *i != 0)
            .collect();
        let kernel = machine_queues(&inodes);
        let candidates: Vec<Candidate> = still
            .iter()
            .map(|c| {
                let of = |inode: u64| if inode == 0 { 0 } else { kernel.get(&inode).copied().unwrap_or(0) };
                let holds = c.queued.load(Ordering::Relaxed) as u64
                    + of(c.client_inode.load(Ordering::Relaxed))
                    + of(c.server_inode.load(Ordering::Relaxed));
                Candidate { holds, still: c.still() }
            })
            .collect();
        let chosen = pick(&candidates, reading, given_back);
        for &i in &chosen {
            still[i].kill(crate::pool::KillReason::Pressure);
        }
        chosen.len()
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
