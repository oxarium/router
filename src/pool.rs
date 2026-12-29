//! Per-database server-connection pools.
//!
//! A database's pool holds at most `pool.size` server connections in total
//! (open or being opened), shared by its roles. A client that finds no idle
//! connection of its role opens one if the pool has room, replaces an idle
//! connection of another role if not, and otherwise queues (FIFO) for up to
//! the queue timeout. Idle connections close after the idle timeout so
//! pooled connections never keep a database awake.
//!
//! Opening a connection follows `database.md`'s failure mapping: wake the
//! database through its agent when the upstream refuses or is unreachable
//! (retrying for up to 15 s), hold the client while the database is
//! `restoring`/`moving` or has no upstream (up to 30 s, until the routes
//! change), and otherwise fail with `57P03`.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::Context;
use std::time::{Duration, Instant, SystemTime};

use futures_util::task::AtomicWaker;
use tokio::sync::{Notify, Semaphore, oneshot};

use crate::params::ParamMap;
use crate::protocol::backend::ErrorFields;
use crate::router::Router;
use crate::routes::{DbRoute, DbStatus, Login, PoolMode, Snapshot};
use crate::server::{self, Conn, ConnectError, ServerConn};
use crate::wake::WakeOutcome;

/// Idle connections unused for longer are checked before reuse.
const LIVENESS_CHECK_AFTER: Duration = Duration::from_secs(1);

/// Which share outside `pool_size` a session-mode connection came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outside {
    /// The `platform` role (sign-in and billing in a Workspace DB, auth.md): `pool.platform`.
    Platform,
    /// The Data API's two logins (fleet-protocol.md "Data API service"): `pool.data`.
    Data,
}

/// The connections a role may hold per database on this router on top of `pool_size`, so
/// that its traffic never takes the tenant's connections: one share for `platform`, one for
/// the Data API's logins. Its size follows the route (`pool.platform`, `pool.data`); a
/// connection out when it shrinks is dropped on its return instead of coming back as a permit.
struct OutsideShare {
    permits: Semaphore,
    /// (size, permits still to drop as they come back).
    sizing: Mutex<(usize, usize)>,
}

impl OutsideShare {
    fn new(size: usize) -> Self {
        Self { permits: Semaphore::new(size), sizing: Mutex::new((size, 0)) }
    }

    fn resize(&self, new: usize) {
        let mut sizing = self.sizing.lock().unwrap_or_else(|p| p.into_inner());
        let (size, debt) = &mut *sizing;
        if new > *size {
            let grow = new - *size;
            let cancelled = grow.min(*debt);
            *debt -= cancelled;
            self.permits.add_permits(grow - cancelled);
        } else if new < *size {
            let shrink = *size - new;
            *debt += shrink - self.permits.forget_permits(shrink);
        }
        *size = new;
    }

    /// A connection taken from the share is done with.
    fn give_back(&self) {
        let mut sizing = self.sizing.lock().unwrap_or_else(|p| p.into_inner());
        if sizing.1 > 0 {
            sizing.1 -= 1;
        } else {
            self.permits.add_permits(1);
        }
    }
}

/// How long a `platform` or Data API client waits for one of those connections.
const OUTSIDE_WAIT: Duration = Duration::from_secs(2);
/// Longest a session-mode client waits for its share of the pool before the
/// `53300` refusal: a slot frees up when another session client leaves, as
/// during a router rollout.
pub const SESSION_WAIT: Duration = Duration::from_secs(2);
/// While somebody waits for that, an app's session that has been quiet for this long is asked to
/// rest, the quietest first.
const MAKE_ROOM_AFTER: Duration = Duration::from_secs(1);

/// How long a connection for an app is asked for again when Postgres has no place for it (`53300`).
/// The pool keeps to its size, so a place that is missing is one that a connection had until a
/// moment ago: Postgres counts it until its process has ended.
const PLACE_WAIT: Duration = Duration::from_secs(2);

/// How long a client waits for new routes when Postgres refuses the role's key and the routes
/// have no old one to try (database.md "During a rotation").
const KEYS_HOLD: Duration = Duration::from_secs(5);

/// Why a session was ended by the router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KillReason {
    LoginExpired = 1,
    LoginRemoved = 2,
    DatabaseRemoved = 3,
    UpstreamChanged = 4,
    Shutdown = 5,
    PasswordRotated = 6,
    /// The machine or the router is short of memory and the session held much without moving
    /// (crate::pressure).
    Pressure = 7,
    /// The router stops: the session leaves at its first quiet moment (no transaction, nothing of
    /// the client's unanswered or half read, no server connection held; for the Data API's
    /// sessions, which keep theirs: nothing owed on it either). Its last word is
    /// [`Self::Shutdown`]'s and says that nothing was running, and nothing the client sends after
    /// it is passed on, so a client may send again elsewhere what it had not seen an answer to.
    /// Any other reason replaces it.
    Leaving = 8,
}

impl KillReason {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::LoginExpired),
            2 => Some(Self::LoginRemoved),
            3 => Some(Self::DatabaseRemoved),
            4 => Some(Self::UpstreamChanged),
            5 => Some(Self::Shutdown),
            6 => Some(Self::PasswordRotated),
            7 => Some(Self::Pressure),
            8 => Some(Self::Leaving),
            _ => None,
        }
    }

    /// SQLSTATE and message sent to the client.
    pub fn error(self) -> (&'static str, &'static str) {
        match self {
            Self::LoginExpired => ("57P01", "terminating connection because the session login expired"),
            Self::LoginRemoved => ("57P01", "terminating connection because the login was revoked"),
            Self::DatabaseRemoved => ("57P01", "terminating connection because the database was removed"),
            Self::UpstreamChanged => ("57P01", "terminating connection because the database moved; reconnect"),
            Self::Shutdown => ("57P01", "terminating connection because the router is shutting down"),
            Self::Leaving => ("57P01", LEAVING_MESSAGE),
            Self::PasswordRotated => ("57P01", "terminating connection because its password was rotated"),
            Self::Pressure => ("53200", "terminating connection because the server is short of memory"),
        }
    }
}

/// The last word of [`KillReason::Leaving`]: the shutdown's, and that nothing was running. A
/// client that gets it before any answer to what it sent knows that none of it ran.
pub const LEAVING_MESSAGE: &str = "terminating connection because the router is shutting down; nothing was running";

/// Lets the router end a running session.
#[derive(Debug, Default)]
pub struct SessionCtl {
    kill: AtomicU8,
    waker: AtomicWaker,
    /// Upstream generation of the attached server connection (0: none).
    pub attached_gen: AtomicU64,
    /// Its server connection is outside the pool's slots ([`Outside`]).
    pub outside: std::sync::atomic::AtomicBool,
    /// The watcher's look at which the session last moved a byte.
    moved_at: AtomicU64,
    looks: crate::pressure::Looks,
    /// What the router queues for the session (its buffers both ways).
    pub queued: AtomicUsize,
    /// The inodes of its client socket and of its attached server socket (0: none).
    pub client_inode: AtomicU64,
    pub server_inode: AtomicU64,
    /// The pressure level the session works by (crate::pressure::Level), set by the watcher.
    level: AtomicU8,
    /// Whether it may give its server connection back while it is quiet ([`MAY_REST`]), and
    /// whether it was asked to ([`ASKED_TO_REST`]).
    rest: AtomicU8,
    /// When it was asked and kept the connection: `moved_at` and one.
    kept_at: AtomicU64,
}

/// An app's session (crate::session, "rest").
const MAY_REST: u8 = 1;
const ASKED_TO_REST: u8 = 2;

/// What the router knows of the code in an app's database, its functions, views, defaults and
/// policies: whether any of it can leave something in a session that nobody can see afterwards
/// (crate::session, "rest").
///
/// Postgres is asked as the app's first sessions begin ([`Code::said`]). After that every change
/// passes as a text of the app's ([`Code::changes`]); code that can change code itself counts as
/// hiding something. So while it [`Code::is_plain`], no session can have called code that hides
/// something, also none that is gone by now.
#[derive(Debug, Default)]
pub struct Code {
    /// The instance it is in, as the pool counts them.
    upstream_gen: u64,
    /// 0: nobody has asked Postgres.
    known: AtomicU8,
}

/// Postgres did not say. A session that begins does not ask again: one that rests does.
const CODE_SILENT: u8 = 1;
const CODE_PLAIN: u8 = 2;
/// For as long as the router and the instance run.
const CODE_HIDES: u8 = 3;

impl Code {
    /// Whether Postgres has yet to be asked.
    pub fn is_unknown(&self) -> bool {
        self.known.load(Ordering::Acquire) == 0
    }

    /// Postgres says that the code is plain, or that some of it hides something; `None`: it did not
    /// say.
    pub fn said(&self, plain: Option<bool>) {
        self.goes_on(|now| match plain {
            Some(false) => Some(CODE_HIDES),
            Some(true) => (now < CODE_PLAIN).then_some(CODE_PLAIN),
            None => (now == 0).then_some(CODE_SILENT),
        });
    }

    /// A text that changes code is about to pass. `hides`: it makes some that hides something.
    /// While nothing is known, nobody can say what the text takes away.
    pub fn changes(&self, hides: bool) {
        self.goes_on(|now| (hides || now < CODE_PLAIN).then_some(CODE_HIDES));
    }

    fn goes_on(&self, to: impl Fn(u8) -> Option<u8>) {
        let mut now = self.known.load(Ordering::Acquire);
        while let Some(then) = to(now) {
            match self.known.compare_exchange_weak(now, then, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return,
                Err(other) => now = other,
            }
        }
    }

    pub fn is_plain(&self) -> bool {
        self.known.load(Ordering::Acquire) == CODE_PLAIN
    }

    pub fn hides(&self) -> bool {
        self.known.load(Ordering::Acquire) == CODE_HIDES
    }
}

impl SessionCtl {
    /// For a session that moves now, by `looks` ([`crate::pressure::Pressure`]).
    pub fn new(looks: crate::pressure::Looks) -> Self {
        let ctl = Self { looks, ..Self::default() };
        ctl.moved();
        ctl
    }

    /// The session moved a byte.
    pub fn moved(&self) {
        self.moved_at.store(self.looks.count(), Ordering::Relaxed);
    }

    /// How long it has moved nothing, at least.
    pub fn still(&self) -> Duration {
        self.looks.since(self.moved_at.load(Ordering::Relaxed))
    }

    /// Whether the session may give its server connection back while it is quiet.
    pub fn may_rest(&self, may: bool) {
        self.rest.store(if may { MAY_REST } else { 0 }, Ordering::Release);
    }

    /// Whether there is a reason to ask it to: it may, it has a server connection, and it has
    /// moved nothing for `still` (nor since it was asked last and kept the connection).
    fn could_rest(&self, still: Duration) -> bool {
        self.rest.load(Ordering::Acquire) == MAY_REST
            && self.attached_gen.load(Ordering::Acquire) != 0
            && self.still() >= still
            && self.kept_at.load(Ordering::Relaxed) != self.moved_at.load(Ordering::Relaxed) + 1
    }

    /// Asks it to give its server connection back at its next quiet moment.
    fn ask_to_rest(&self) -> bool {
        let asked = self.rest.compare_exchange(MAY_REST, ASKED_TO_REST, Ordering::AcqRel, Ordering::Acquire).is_ok();
        if asked {
            self.waker.wake();
        }
        asked
    }

    /// Whether it was asked to since it was looked at last (for its own task).
    pub fn asked_to_rest(&self) -> bool {
        self.rest.compare_exchange(ASKED_TO_REST, MAY_REST, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    /// It was asked and keeps the connection: it is asked again once it has moved something.
    pub fn keeps_its_connection(&self) {
        self.kept_at.store(self.moved_at.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
    }

    /// A new pressure level: the session's task wakes and applies it.
    pub fn set_level(&self, level: crate::pressure::Level) {
        if self.level.swap(level as u8, Ordering::AcqRel) != level as u8 {
            self.waker.wake();
        }
    }

    pub fn level(&self) -> crate::pressure::Level {
        crate::pressure::Level::from_u8(self.level.load(Ordering::Acquire))
    }

    /// The first reason stays, except [`KillReason::Leaving`], which any other replaces.
    pub fn kill(&self, reason: KillReason) {
        let leaving = KillReason::Leaving as u8;
        let mut current = self.kill.load(Ordering::Acquire);
        loop {
            if (current != 0 && current != leaving) || current == reason as u8 {
                return;
            }
            match self.kill.compare_exchange_weak(current, reason as u8, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    self.waker.wake();
                    return;
                }
                Err(now) => current = now,
            }
        }
    }

    pub fn killed(&self) -> Option<KillReason> {
        KillReason::from_u8(self.kill.load(Ordering::Acquire))
    }

    /// The reason the session is told to end, with the task registered for the next one when there
    /// is none yet or it is only [`KillReason::Leaving`] (which the end of the grace replaces).
    pub fn poll_killed(&self, cx: &mut Context<'_>) -> Option<KillReason> {
        if let Some(r) = self.killed()
            && r != KillReason::Leaving
        {
            return Some(r);
        }
        self.waker.register(cx.waker());
        self.killed()
    }
}

struct SessionEntry {
    login: Option<Arc<Login>>,
    /// The role it is logged in upstream as.
    role: Arc<str>,
    /// The `StoredKey` the client logged in with (none for trusted sessions).
    stored_key: Option<crate::scram::Key>,
    mode: PoolMode,
    ctl: Arc<SessionCtl>,
}

/// The one decision whether a session may go on in `route` at `now`, used by
/// [`DbPool::update_route`], [`DbPool::expire_sessions`] and [`DbPool::register_session`]:
/// - its login went away, or its role changed: [`KillReason::LoginRemoved`];
/// - its login expired (a session login `s_…`): [`KillReason::LoginExpired`];
/// - it logged in with keys its login no longer accepts (a rotation's old password after its
///   end, or once the old keys left the routes): [`KillReason::PasswordRotated`]. Session logins
///   keep their one password, and trusted sessions (`platform`, the console) have no keys.
fn verdict(s: &SessionEntry, route: &DbRoute, now: SystemTime) -> Option<KillReason> {
    // A Data API session ends when the API goes off or its login's keys leave the route.
    if crate::routes::is_data_role(&s.role) && !route.serves_data(&s.role) {
        return Some(KillReason::LoginRemoved);
    }
    let login = s.login.as_ref()?;
    let current = match route.logins.get(&login.user) {
        Some(current) if current.role == login.role => current,
        _ => return Some(KillReason::LoginRemoved),
    };
    if login.expired(now) || current.expired(now) {
        return Some(KillReason::LoginExpired);
    }
    let stored_key = s.stored_key.as_ref()?;
    (!login.is_session_login() && !current.accepts(stored_key, now)).then_some(KillReason::PasswordRotated)
}

/// Why a server connection could not be had.
#[derive(Debug)]
pub enum AcquireError {
    /// Queue wait exceeded (`53300`).
    QueueTimeout,
    /// The database is unavailable (`57P03`).
    Unavailable(&'static str),
    /// Postgres refused with this error; forward it.
    Upstream(ErrorFields),
    /// The pool was closed (database removed).
    Gone,
    /// Session-mode clients already hold their share of the pool (`53300`).
    SessionLimit,
    /// The session was killed while it waited (never from the pool itself).
    Killed(KillReason),
}

enum Grant {
    Conn(Conn),
    Slot,
}

struct Waiter {
    role: Arc<str>,
    since: Instant,
    tx: oneshot::Sender<Grant>,
}

struct PoolState {
    size: usize,
    /// Connections open or being opened.
    total: usize,
    idle: Vec<Conn>,
    /// In the order of `since`.
    waiters: VecDeque<Waiter>,
    upstream_gen: u64,
    closed: bool,
    /// Connections held (or being acquired) by session-mode clients.
    session_held: usize,
    /// The roles whose defaults have changed, and when ([`DbPool::defaults_changed`]).
    defaults_since: HashMap<Arc<str>, Instant>,
}

/// Most connections session-mode clients may hold: all but two, so
/// transaction-mode traffic always has two. Pools of one or two
/// connections (tests, development) have nothing to spare and no cap.
pub fn session_cap(pool_size: usize) -> usize {
    if pool_size > 2 { pool_size - 2 } else { pool_size }
}

impl PoolState {
    /// The idle connection of `role` used last. Those that turn out to be of an earlier upstream
    /// or closed go to `dead` (dropped by the caller, outside the lock).
    fn take_idle(&mut self, role: &Arc<str>, now: Instant, dead: &mut Vec<Conn>) -> Option<Conn> {
        while let Some(i) = self.idle.iter().rposition(|c| c.role == *role) {
            let c = self.idle.swap_remove(i);
            // A connection used within the last second is assumed alive; older ones are checked
            // (one non-blocking read).
            if c.upstream_gen == self.upstream_gen
                && (now.saturating_duration_since(c.last_used) < LIVENESS_CHECK_AFTER || c.is_alive())
            {
                return Some(c);
            }
            self.total -= 1;
            dead.push(c);
        }
        None
    }

    /// Whether `conn` has defaults that its role's next sessions do not.
    fn is_outdated(&self, conn: &ServerConn) -> bool {
        self.defaults_since.get(&conn.role).is_some_and(|since| conn.opened_at < *since)
    }

    /// At the end of the queue, unless `since` is before others began to wait.
    fn queue(&mut self, waiter: Waiter) {
        if self.waiters.back().is_none_or(|last| last.since <= waiter.since) {
            self.waiters.push_back(waiter);
        } else {
            let place = self.waiters.partition_point(|w| w.since <= waiter.since);
            self.waiters.insert(place, waiter);
        }
    }

    /// The first waiter that still waits, taken out of the queue.
    fn next_waiter(&mut self) -> Option<Waiter> {
        while let Some(w) = self.waiters.pop_front() {
            if !w.tx.is_closed() {
                return Some(w);
            }
        }
        None
    }

    /// Hands free slots to waiters.
    fn grant_slots(&mut self) {
        while self.total < self.size {
            let Some(w) = self.waiters.pop_front() else { break };
            self.total += 1;
            if w.tx.send(Grant::Slot).is_err() {
                self.total -= 1;
            }
        }
    }
}

/// Counters reported to the control plane.
#[derive(Debug, Default)]
pub struct DbStats {
    pub clients: AtomicUsize,
    pub errors: AtomicU64,
    wakes: Mutex<Vec<u32>>,
    /// How long a transaction-mode client held a server connection (#42).
    pub transactions: crate::stats::Histogram,
    /// How long a client waited for a server connection (#42).
    pub queue_wait: crate::stats::Histogram,
    /// Bytes written to clients, protocol framing included (#42).
    pub bytes_to_client: AtomicU64,
    /// Traffic control (#37): active transactions per class, and what was
    /// refused, let through over budget, or denied.
    pub traffic_active: crate::traffic::Active,
    pub traffic_rejected: AtomicU64,
    pub traffic_warned: AtomicU64,
    pub traffic_denied: AtomicU64,
}

impl DbStats {
    pub fn error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    fn record_wake(&self, ms: u32) {
        let mut w = self.wakes.lock().unwrap_or_else(|p| p.into_inner());
        if w.len() < 10_000 {
            w.push(ms);
        }
    }

    /// Takes the wake samples recorded so far.
    pub fn take_wakes(&self) -> Vec<u32> {
        std::mem::take(&mut *self.wakes.lock().unwrap_or_else(|p| p.into_inner()))
    }

    /// Puts samples back after a failed report.
    pub fn restore_wakes(&self, mut samples: Vec<u32>) {
        let mut w = self.wakes.lock().unwrap_or_else(|p| p.into_inner());
        samples.append(&mut w);
        samples.truncate(10_000);
        *w = samples;
    }
}

/// A waiter's receiver: dropped with a grant in it (the waiting future was dropped after
/// `release` or `grant_slots` sent it, before it was polled again: a session killed or timed out
/// at that moment), it gives back what it holds, so that `total` stays true.
pub struct GrantGuard<'a> {
    pool: &'a DbPool,
    rx: oneshot::Receiver<Grant>,
}

impl Drop for GrantGuard<'_> {
    fn drop(&mut self) {
        self.rx.close();
        match self.rx.try_recv() {
            // As if its session had used it: the next waiter gets it.
            Ok(Grant::Conn(c)) => self.pool.release(c, true),
            Ok(Grant::Slot) => {
                let mut st = self.pool.lock();
                st.total = st.total.saturating_sub(1);
                st.grant_slots();
            }
            Err(_) => {}
        }
    }
}

/// Gives a session-mode slot back unless defused.
struct SessionSlotGuard<'a> {
    pool: &'a DbPool,
    armed: bool,
}

impl Drop for SessionSlotGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.pool.give_back_session_slot();
        }
    }
}

/// Gives a permit of a share outside `pool_size` back unless defused.
struct OutsideGuard<'a> {
    pool: &'a DbPool,
    which: Outside,
    armed: bool,
}

impl Drop for OutsideGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.pool.share(self.which).give_back();
        }
    }
}

/// Decrements `total` unless defused (an open that did not complete).
pub struct SlotGuard<'a> {
    pool: &'a DbPool,
    armed: bool,
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut st = self.pool.lock();
            st.total = st.total.saturating_sub(1);
            st.grant_slots();
        }
    }
}

pub struct DbPool {
    pub db_ref: Arc<str>,
    route: RwLock<Arc<DbRoute>>,
    /// What every transaction asks of the route ([`SERVABLE`], [`TRAFFIC`]): a load, where the
    /// lock and the count of the route itself go from CPU to CPU.
    route_flags: AtomicU8,
    state: Mutex<PoolState>,
    welcome: Mutex<HashMap<Arc<str>, Arc<ParamMap>>>,
    /// Of each app's database, by its role.
    codes: Mutex<HashMap<Arc<str>, Arc<Code>>>,
    sessions: Mutex<HashMap<u64, SessionEntry>>,
    /// Free `platform` connections ([`OutsideShare`]).
    platform: OutsideShare,
    /// Free Data API connections ([`OutsideShare`]).
    data: OutsideShare,
    /// Woken when a session-mode client gives its slot back.
    session_freed: Notify,
    pub stats: DbStats,
    /// Its statement definitions, one copy each (transaction mode).
    pub definitions: Arc<crate::prepared::Definitions>,
    /// How its clients' connections end.
    pub farewells: crate::farewell::Farewells,
}

impl std::fmt::Debug for DbPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbPool").field("ref", &self.db_ref).finish_non_exhaustive()
    }
}

/// Status values for which a new server connection may be used or opened.
fn servable(status: DbStatus) -> bool {
    matches!(status, DbStatus::Ready | DbStatus::Sleeping | DbStatus::Failed)
}

/// A server connection may be used or opened.
const SERVABLE: u8 = 1;
/// The route has traffic rules.
const TRAFFIC: u8 = 2;

fn flags(route: &DbRoute) -> u8 {
    let servable = servable(route.status) && route.upstream.is_some();
    (u8::from(servable) * SERVABLE) | (u8::from(route.traffic.is_some()) * TRAFFIC)
}

impl DbPool {
    fn new(route: Arc<DbRoute>) -> Self {
        let platform = OutsideShare::new(route.platform_size);
        let data = OutsideShare::new(route.data_size);
        Self {
            db_ref: route.db_ref.as_str().into(),
            state: Mutex::new(PoolState {
                size: route.pool_size,
                total: 0,
                idle: Vec::new(),
                waiters: VecDeque::new(),
                upstream_gen: 1,
                closed: false,
                session_held: 0,
                defaults_since: HashMap::new(),
            }),
            route_flags: AtomicU8::new(flags(&route)),
            route: RwLock::new(route),
            welcome: Mutex::new(HashMap::new()),
            codes: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            platform,
            data,
            session_freed: Notify::new(),
            stats: DbStats::default(),
            definitions: Arc::default(),
            farewells: crate::farewell::Farewells::default(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn route(&self) -> Arc<DbRoute> {
        self.route.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// The traffic rules, if there are any.
    pub fn traffic(&self) -> Option<Arc<crate::traffic::Rules>> {
        if self.route_flags.load(Ordering::Acquire) & TRAFFIC == 0 {
            return None;
        }
        self.route().traffic.clone()
    }

    pub fn max_clients(&self) -> usize {
        self.route().max_clients
    }

    /// Open (or opening) server connections and waiting clients.
    pub fn gauges(&self) -> (usize, usize) {
        let st = self.lock();
        (st.total, st.waiters.iter().filter(|w| !w.tx.is_closed()).count())
    }

    /// The role's default parameters, from its last fresh connection.
    pub fn welcome(&self, role: &str) -> Option<Arc<ParamMap>> {
        self.welcome.lock().unwrap_or_else(|p| p.into_inner()).get(role).cloned()
    }

    // ---- sessions ----------------------------------------------------------

    /// Registers a session, then asks [`verdict`] about it against the route of this moment: a
    /// handshake that began before a route change and ended after it cannot slip past the change's
    /// scan, because [`DbPool::update_route`] replaces the route before it scans, so one of the two
    /// sees the other. `Some`: the session is killed already and must get no server connection.
    pub fn register_session(
        &self,
        id: u64,
        login: Option<Arc<Login>>,
        role: Arc<str>,
        stored_key: Option<crate::scram::Key>,
        mode: PoolMode,
        ctl: Arc<SessionCtl>,
    ) -> Option<KillReason> {
        let entry = SessionEntry { login, role, stored_key, mode, ctl: ctl.clone() };
        let route = {
            let mut sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            let route = self.route();
            let reason = verdict(&entry, &route, SystemTime::now());
            sessions.insert(id, entry);
            reason
        };
        if let Some(reason) = route {
            ctl.kill(reason);
        }
        route
    }

    /// Slots counted that are neither idle, nor attached to a session, nor being opened: none,
    /// unless one was lost. Exact only for a pool with nothing being opened (`/healthz`, for the
    /// tests at the end of an attack).
    pub fn unaccounted_slots(&self) -> usize {
        let attached = self
            .sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .filter(|s| s.ctl.attached_gen.load(Ordering::Acquire) != 0 && !s.ctl.outside.load(Ordering::Relaxed))
            .count();
        let st = self.lock();
        st.total.saturating_sub(st.idle.len() + attached)
    }

    /// The sessions' controls (crate::pressure).
    pub fn session_ctls(&self) -> Vec<Arc<SessionCtl>> {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).values().map(|s| s.ctl.clone()).collect()
    }

    pub fn unregister_session(&self, id: u64) {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
    }

    /// Up to `max` sessions in transaction mode or of the Data API that are not told to end yet,
    /// and have moved nothing for `still` at least, are told to leave at their first quiet moment
    /// ([`KillReason::Leaving`]), and so are those that hold no server connection; other sessions in
    /// session mode go on to the end of the grace. Returns how many were told.
    fn leave_some(&self, max: usize, still: Duration) -> usize {
        let sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let mut n = 0;
        for s in sessions.values() {
            if n == max {
                break;
            }
            let leaves = s.mode == PoolMode::Transaction
                || crate::routes::is_data_role(&s.role)
                || s.ctl.attached_gen.load(Ordering::Acquire) == 0;
            if leaves && s.ctl.killed().is_none() && s.ctl.still() >= still {
                s.ctl.kill(KillReason::Leaving);
                n += 1;
            }
        }
        n
    }

    /// Asks up to `most` sessions that have been quiet for `still` to give their server connection
    /// back, the quietest first. Returns how many were asked.
    fn ask_to_rest(&self, most: usize, still: Duration) -> usize {
        let mut quiet: Vec<Arc<SessionCtl>> = {
            let sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            sessions.values().filter(|s| s.ctl.could_rest(still)).map(|s| s.ctl.clone()).collect()
        };
        quiet.sort_by_key(|ctl| std::cmp::Reverse(ctl.still()));
        quiet.iter().take(most).filter(|ctl| ctl.ask_to_rest()).count()
    }

    /// What the router knows of the code in the database that `conn` goes to, an app's.
    pub fn code_of(&self, conn: &ServerConn) -> Arc<Code> {
        let upstream_gen = conn.upstream_gen;
        let mut codes = self.codes.lock().unwrap_or_else(|p| p.into_inner());
        match codes.get(&conn.role) {
            Some(code) if code.upstream_gen == upstream_gen => code.clone(),
            // Its instance has gone, and so does its session.
            Some(code) if code.upstream_gen > upstream_gen => Arc::default(),
            _ => {
                let code = Arc::new(Code { upstream_gen, ..Code::default() });
                codes.insert(conn.role.clone(), code.clone());
                code
            }
        }
    }

    /// Whether `conn` goes to the instance that the routes name now.
    pub fn is_current(&self, conn: &ServerConn) -> bool {
        self.lock().upstream_gen == conn.upstream_gen
    }

    /// The open sessions of `role`, with those that rest.
    pub fn sessions_of(&self, role: &str) -> usize {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner()).values().filter(|s| *s.role == *role).count()
    }

    fn kill_sessions(&self, mut pick: impl FnMut(&SessionEntry) -> Option<KillReason>) -> usize {
        let sessions = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        let mut n = 0;
        for s in sessions.values() {
            if let Some(reason) = pick(s) {
                s.ctl.kill(reason);
                n += 1;
            }
        }
        n
    }

    /// Ends the sessions [`verdict`] ends at `now`: logins that expired, and passwords whose old
    /// keys ended.
    pub fn expire_sessions(&self, now: SystemTime) -> usize {
        let route = self.route();
        self.kill_sessions(|s| verdict(s, &route, now))
    }

    // ---- route changes -------------------------------------------------------

    /// Applies a new route for this database.
    fn update_route(&self, new: Arc<DbRoute>) {
        let old = {
            let mut route = self.route.write().unwrap_or_else(|p| p.into_inner());
            // Under the lock: two updates cannot leave the one's route with the other's answers.
            self.route_flags.store(flags(&new), Ordering::Release);
            std::mem::replace(&mut *route, new.clone())
        };
        let key = |r: &DbRoute| r.upstream.as_ref().map(|u| (u.instance_id.clone(), u.addr));
        let upstream_changed = key(&old) != key(&new);
        let mut closing = Vec::new();
        let new_gen = {
            let mut st = self.lock();
            st.size = new.pool_size;
            self.platform.resize(new.platform_size);
            self.data.resize(new.data_size);
            if upstream_changed {
                st.upstream_gen += 1;
                closing = std::mem::take(&mut st.idle);
                st.total -= closing.len();
            }
            st.grant_slots();
            st.upstream_gen
        };
        for c in closing {
            tokio::spawn(c.terminate());
        }
        if upstream_changed {
            // Session-mode clients on the old upstream would keep writing to
            // an instance that is being replaced.
            let n = self.kill_sessions(|s| {
                let g = s.ctl.attached_gen.load(Ordering::Acquire);
                (s.mode == PoolMode::Session && g != 0 && g < new_gen).then_some(KillReason::UpstreamChanged)
            });
            tracing::info!(db_ref = %self.db_ref, sessions_ended = n, "upstream changed");
        }
        // Logins that went away or expired, and passwords that are neither the current one nor a
        // living old one ([`verdict`]). The route was replaced above, before this scan: a session
        // that registers meanwhile is judged by `register_session` against the new one.
        let now = SystemTime::now();
        let n = self.kill_sessions(|s| verdict(s, &new, now));
        if n > 0 {
            tracing::info!(db_ref = %self.db_ref, sessions_ended = n, "sessions ended by the new routes");
        }
    }

    fn close(&self, reason: KillReason) {
        let (idle, waiters) = {
            let mut st = self.lock();
            st.closed = true;
            self.platform.permits.close();
            self.data.permits.close();
            st.total -= st.idle.len();
            (std::mem::take(&mut st.idle), std::mem::take(&mut st.waiters))
        };
        drop(waiters);
        for c in idle {
            tokio::spawn(c.terminate());
        }
        self.kill_sessions(|_| Some(reason));
    }

    // ---- acquire / release ---------------------------------------------------

    /// Asks for a server connection for `role`: one look at the pool, whatever comes of it. An idle
    /// connection is the caller's at once, without a future; [`DbPool::follow`] does the rest.
    /// `since` is its place in the queue: `now`, or earlier for a client that already waited for
    /// something else.
    pub fn ask(&self, role: &Arc<str>, now: Instant, since: Instant) -> Asked<'_> {
        if !self.is_servable() {
            return Asked::Held;
        }
        let mut dead = Vec::new();
        let asked = {
            let mut st = self.lock();
            if st.closed {
                Asked::Gone
            } else if let Some(c) = st.take_idle(role, now, &mut dead) {
                Asked::Got(c)
            } else if st.total < st.size {
                st.total += 1;
                Asked::Slot(SlotGuard { pool: self, armed: true }, None)
            } else if !st.idle.is_empty() {
                // Replace the least recently used idle connection of
                // another role; the slot carries over.
                let i = st.idle.iter().enumerate().min_by_key(|(_, c)| c.last_used).map(|(i, _)| i).unwrap_or(0);
                Asked::Slot(SlotGuard { pool: self, armed: true }, Some(st.idle.swap_remove(i)))
            } else {
                let (tx, rx) = oneshot::channel();
                st.queue(Waiter { role: role.clone(), since, tx });
                Asked::Queued(GrantGuard { pool: self, rx })
            }
        };
        drop(dead);
        asked
    }

    /// Takes a server connection for `role`.
    pub async fn acquire(&self, router: &Router, role: &Arc<str>) -> Result<Conn, AcquireError> {
        let now = Instant::now();
        self.follow(self.ask(role, now, now), router, role, now).await
    }

    /// What comes after [`DbPool::ask`] (with the same `since`, from which the queue timeout
    /// counts) until there is a connection. What is rare,
    /// opening one or a database that is moving, waits in a box of its own: this future is made
    /// for every transaction that finds the pool empty, and it stays small.
    pub async fn follow(
        &self,
        mut asked: Asked<'_>,
        router: &Router,
        role: &Arc<str>,
        since: Instant,
    ) -> Result<Conn, AcquireError> {
        let deadline = tokio::time::Instant::from_std(since) + router.config.queue_timeout;
        loop {
            match asked {
                Asked::Got(c) => return Ok(c),
                Asked::Gone => return Err(AcquireError::Gone),
                Asked::Held => Box::pin(self.wait_servable(router)).await?,
                Asked::Slot(slot, evicted) => {
                    if let Some(c) = evicted {
                        tokio::spawn(c.terminate());
                    }
                    return Box::pin(self.open_in(slot, router, role)).await;
                }
                Asked::Queued(mut place) => match tokio::time::timeout_at(deadline, &mut place.rx).await {
                    Ok(Ok(grant)) => return self.take(grant, router, role).await,
                    // The pool let go of its side: ask again.
                    Ok(Err(_)) => {}
                    Err(_) => {
                        // A grant sent just as the time ran out is used, not given back.
                        place.rx.close();
                        return match place.rx.try_recv() {
                            Ok(grant) => self.take(grant, router, role).await,
                            Err(_) => Err(AcquireError::QueueTimeout),
                        };
                    }
                },
            }
            asked = self.ask(role, Instant::now(), since);
        }
    }

    /// Uses what a place in the queue brought.
    async fn take(&self, grant: Grant, router: &Router, role: &Arc<str>) -> Result<Conn, AcquireError> {
        match grant {
            Grant::Conn(c) => Ok(c),
            Grant::Slot => Box::pin(self.open_in(SlotGuard { pool: self, armed: true }, router, role)).await,
        }
    }

    /// Takes a server connection for a session-mode client, which holds it
    /// until it disconnects or rests. While session clients already hold
    /// [`session_cap`] connections it waits up to `within` ([`SESSION_WAIT`]
    /// for a new client) for one to leave, then refuses with
    /// [`AcquireError::SessionLimit`].
    pub async fn acquire_session(
        &self,
        router: &Router,
        role: &Arc<str>,
        within: Duration,
    ) -> Result<Conn, AcquireError> {
        self.take_session_slot(within).await?;
        // Given back on an error, and if this future is dropped while it waits.
        let mut slot = SessionSlotGuard { pool: self, armed: true };
        let mut conn = self.acquire(router, role).await?;
        slot.armed = false;
        conn.session = true;
        Ok(conn)
    }

    /// The client of `conn`, in transaction mode, keeps it from now on: it counts as a session, as
    /// in [`Self::acquire_session`].
    pub async fn keep(&self, conn: &mut Conn) -> Result<(), AcquireError> {
        if !conn.session {
            self.take_session_slot(SESSION_WAIT).await?;
            conn.session = true;
        }
        Ok(())
    }

    /// Counts a session client against [`session_cap`], waiting up to
    /// `within` for a slot. Re-checks every 100 ms as well, so a grown pool
    /// (a new routes snapshot) is seen without a release.
    async fn take_session_slot(&self, within: Duration) -> Result<(), AcquireError> {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let freed = self.session_freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            {
                let mut st = self.lock();
                if st.session_held < session_cap(st.size) {
                    st.session_held += 1;
                    return Ok(());
                }
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(AcquireError::SessionLimit);
            }
            self.ask_to_rest(1, MAKE_ROOM_AFTER);
            let _ = tokio::time::timeout((deadline - now).min(Duration::from_millis(100)), freed).await;
        }
    }

    fn give_back_session_slot(&self) {
        {
            let mut st = self.lock();
            st.session_held = st.session_held.saturating_sub(1);
        }
        self.session_freed.notify_waiters();
    }

    fn share(&self, which: Outside) -> &OutsideShare {
        match which {
            Outside::Platform => &self.platform,
            Outside::Data => &self.data,
        }
    }

    /// Takes a session-mode connection outside `pool_size`: one of the route's
    /// `pool.platform` for the `platform` role, of its `pool.data` for the Data API's logins,
    /// so the tenant's pool is never touched. Waits up to [`OUTSIDE_WAIT`] for a free one
    /// ([`AcquireError::QueueTimeout`] after that). The connection belongs to its client alone
    /// and is closed with it ([`Self::release_at`]).
    pub async fn acquire_outside(
        &self,
        router: &Router,
        role: &Arc<str>,
        which: Outside,
    ) -> Result<Conn, AcquireError> {
        match tokio::time::timeout(OUTSIDE_WAIT, self.share(which).permits.acquire()).await {
            Ok(Ok(permit)) => permit.forget(),
            Ok(Err(_)) => return Err(AcquireError::Gone),
            Err(_) => return Err(AcquireError::QueueTimeout),
        }
        // Given back on an error, and if this future is dropped while it opens.
        let mut permit = OutsideGuard { pool: self, which, armed: true };
        self.wait_servable(router).await?;
        if self.lock().closed {
            return Err(AcquireError::Gone);
        }
        let mut conn = self.open(router, role).await?;
        permit.armed = false;
        conn.outside = Some(which);
        Ok(conn)
    }

    /// Returns a connection. `reusable`: its state is known to be clean.
    pub fn release(&self, conn: Conn, reusable: bool) {
        self.release_at(conn, reusable, Instant::now());
    }

    /// [`Self::release`], with the time at which it was used last.
    pub fn release_at(&self, mut conn: Conn, reusable: bool, now: Instant) {
        if let Some(which) = conn.outside {
            // Session mode, held for the client's whole connection: closed
            // rather than pooled, so no state (nor an answer still owed) carries over.
            self.share(which).give_back();
            tokio::spawn(conn.terminate());
            return;
        }
        conn.shrink();
        conn.last_used = now;
        let was_session = std::mem::take(&mut conn.session);
        if was_session {
            // Nobody has looked whose statement without a name that client left.
            conn.state.unnamed = None;
            self.give_back_session_slot();
        }
        // To the first waiter that still waits, else to the idle ones. The waiter is woken after the
        // lock is given back: waking a task can take a system call, and every transaction of the
        // database takes this lock. The connection stays counted in `total` meanwhile; each round
        // looks at the pool anew.
        loop {
            let waiter = {
                let mut st = self.lock();
                let reusable = reusable && conn.upstream_gen == st.upstream_gen && !st.is_outdated(&conn);
                if !reusable || st.closed || st.total > st.size {
                    st.total -= 1;
                    st.grant_slots();
                    break;
                }
                let Some(w) = st.next_waiter() else {
                    st.idle.push(conn);
                    return;
                };
                w
            };
            if waiter.role == conn.role {
                match waiter.tx.send(Grant::Conn(conn)) {
                    Ok(()) | Err(Grant::Slot) => return,
                    // It left just now.
                    Err(Grant::Conn(c)) => conn = c,
                }
            } else if waiter.tx.send(Grant::Slot).is_ok() {
                // The waiter needs another role: this one is closed, and it has the slot.
                break;
            }
        }
        tokio::spawn(conn.terminate());
    }

    /// The defaults of `role` or of its database have changed (`ALTER ROLE … SET`): its next
    /// sessions get server connections that were opened after that.
    pub fn defaults_changed(&self, role: &Arc<str>) {
        let closing: Vec<Conn> = {
            let mut st = self.lock();
            st.defaults_since.insert(role.clone(), Instant::now());
            let (close, keep): (Vec<_>, Vec<_>) =
                std::mem::take(&mut st.idle).into_iter().partition(|c| c.role == *role);
            st.idle = keep;
            st.total -= close.len();
            st.grant_slots();
            close
        };
        for c in closing {
            tokio::spawn(c.terminate());
        }
    }

    /// Closes idle connections unused for `max_idle`. Returns how many.
    pub fn reap_idle(&self, max_idle: Duration) -> usize {
        let now = Instant::now();
        let closing: Vec<Conn> = {
            let mut st = self.lock();
            let (keep, close): (Vec<_>, Vec<_>) =
                std::mem::take(&mut st.idle).into_iter().partition(|c| now.duration_since(c.last_used) < max_idle);
            st.idle = keep;
            st.total -= close.len();
            close
        };
        let n = closing.len();
        for c in closing {
            tokio::spawn(c.terminate());
        }
        n
    }

    /// Replaces one idle connection whose receive buffer was bounded under pressure
    /// (crate::server::ServerConn::tightened): the new one is opened first, while the marked one
    /// stays usable, then takes its place if it is still idle. No query waits for this connect.
    /// Returns whether one was replaced.
    pub async fn replace_tightened(&self, router: &Router) -> bool {
        let marked = {
            let st = self.lock();
            if st.closed {
                return false;
            }
            st.idle.iter().find(|c| c.tightened).map(|c| (c.inode, c.role.clone()))
        };
        let Some((inode, role)) = marked else { return false };
        let Ok(fresh) = self.open(router, &role).await else { return false };
        let old = {
            let mut st = self.lock();
            match st.idle.iter().position(|c| c.inode == inode) {
                Some(i) if fresh.upstream_gen == st.upstream_gen => {
                    let old = st.idle.swap_remove(i);
                    st.idle.push(fresh);
                    Ok(old)
                }
                // Taken meanwhile, or the upstream changed: the fresh one is one too many.
                _ => Err(fresh),
            }
        };
        match old {
            Ok(old) => {
                tokio::spawn(old.terminate());
                true
            }
            Err(fresh) => {
                tokio::spawn(fresh.terminate());
                false
            }
        }
    }

    async fn open_in(&self, mut slot: SlotGuard<'_>, router: &Router, role: &Arc<str>) -> Result<Conn, AcquireError> {
        let conn = self.open(router, role).await?;
        slot.armed = false;
        Ok(conn)
    }

    /// Whether a server connection may be used or opened now.
    fn is_servable(&self) -> bool {
        self.route_flags.load(Ordering::Acquire) & SERVABLE != 0
    }

    /// Waits while the database is restoring, moving or has no upstream.
    async fn wait_servable(&self, router: &Router) -> Result<(), AcquireError> {
        if self.is_servable() {
            return Ok(());
        }
        let deadline = tokio::time::Instant::now() + router.config.hold_timeout;
        let mut rx = router.routes.subscribe();
        loop {
            let route = self.route();
            match route.status {
                DbStatus::Deleting | DbStatus::Unknown => {
                    return Err(AcquireError::Unavailable("database unavailable"));
                }
                s if servable(s) && route.upstream.is_some() => return Ok(()),
                _ => {}
            }
            if self.lock().closed {
                return Err(AcquireError::Gone);
            }
            if !wait_change(&mut rx, deadline).await {
                return Err(AcquireError::Unavailable("database unavailable"));
            }
        }
    }

    /// Opens a connection, waking or holding as the route requires.
    async fn open(&self, router: &Router, role: &Arc<str>) -> Result<Conn, AcquireError> {
        let cfg = &router.config;
        let started = Instant::now();
        let hold_deadline = tokio::time::Instant::now() + cfg.hold_timeout;
        let mut routes_rx = router.routes.subscribe();
        let mut wake_deadline: Option<Instant> = None;
        let mut woke_addr: Option<(String, std::net::SocketAddr)> = None;
        let mut leader = false;
        let mut attempts: u32 = 0;
        // A refused key during a rotation (database.md "During a rotation"): the old one once, or
        // new routes once, never a loop that hammers Postgres with a wrong key.
        let mut use_previous = false;
        let mut tried_previous = false;
        let mut held_for_keys = false;
        let mut no_place_since: Option<Instant> = None;
        loop {
            let route = self.route();
            let generation = self.lock().upstream_gen;
            let up = match (&route.upstream, route.status) {
                (_, DbStatus::Deleting | DbStatus::Unknown) => {
                    return Err(AcquireError::Unavailable("database unavailable"));
                }
                (Some(up), s) if servable(s) => up.clone(),
                _ => {
                    if wait_change(&mut routes_rx, hold_deadline).await {
                        continue;
                    }
                    return Err(AcquireError::Unavailable("database unavailable"));
                }
            };
            let Some(current) = route.roles.get(&**role) else {
                tracing::warn!(db_ref = %self.db_ref, role = %role, "no upstream credentials for the role");
                return Err(AcquireError::Unavailable("database unavailable"));
            };
            let creds = match current.previous.as_deref() {
                Some(previous) if use_previous => previous,
                _ => current,
            };
            let addr = woke_addr.as_ref().filter(|(i, _)| *i == up.instance_id).map(|(_, a)| *a).unwrap_or(up.addr);

            // A database known to be asleep is woken before trying it.
            let skip_connect = route.status == DbStatus::Sleeping && wake_deadline.is_none() && up.wake.is_some();
            let result = if skip_connect {
                Err(ConnectError::Unreachable(std::io::ErrorKind::NotConnected.into()))
            } else {
                attempts += 1;
                server::connect(
                    addr,
                    role,
                    creds,
                    generation,
                    cfg.upstream_connect_timeout,
                    Duration::from_secs(10),
                    router.pressure.tight(),
                )
                .await
            };
            match result {
                Ok(conn) => {
                    self.welcome
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(role.clone(), Arc::new(conn.state.params.clone()));
                    if leader {
                        let ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                        self.stats.record_wake(ms);
                    }
                    return Ok(conn);
                }
                Err(ConnectError::Unreachable(e)) => {
                    if route.status == DbStatus::Failed || up.wake.is_none() {
                        tracing::info!(db_ref = %self.db_ref, error = %e, "upstream unreachable and not wakeable");
                        let deadline = tokio::time::Instant::now() + cfg.failed_hold_timeout;
                        if wait_change(&mut routes_rx, deadline.min(hold_deadline)).await {
                            continue;
                        }
                        return Err(AcquireError::Unavailable("database unavailable"));
                    }
                    let now = Instant::now();
                    let deadline = *wake_deadline.get_or_insert(now + cfg.wake_retry_window);
                    if now >= deadline {
                        return Err(AcquireError::Unavailable("database unavailable"));
                    }
                    let (outcome, started_it) = router.waker.wake(&self.db_ref, &up).await;
                    leader |= started_it;
                    match outcome {
                        WakeOutcome::Ready { addr, .. } => woke_addr = Some((up.instance_id.clone(), addr)),
                        WakeOutcome::NotWakeable => {
                            // Stale routes (new ones are on their way), or an
                            // agent that has just restarted and not yet taken
                            // the instance back: wait for new routes, asking again.
                            let pause = Duration::from_millis(250 * u64::from(attempts.clamp(1, 8)));
                            if wait_change(&mut routes_rx, hold_deadline.min(tokio::time::Instant::now() + pause)).await
                            {
                                continue;
                            }
                            if tokio::time::Instant::now() >= hold_deadline {
                                return Err(AcquireError::Unavailable("database unavailable"));
                            }
                        }
                        WakeOutcome::Failed(_) => {
                            let pause = Duration::from_millis(100 * u64::from(attempts.clamp(1, 10)));
                            tokio::time::sleep(pause.min(deadline.saturating_duration_since(Instant::now()))).await;
                        }
                    }
                }
                Err(ConnectError::Starting) => {
                    let now = Instant::now();
                    let deadline = *wake_deadline.get_or_insert(now + cfg.wake_retry_window);
                    if now >= deadline {
                        return Err(AcquireError::Unavailable("database unavailable"));
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(ConnectError::Server(fields)) => {
                    let waited = no_place_since.get_or_insert_with(Instant::now).elapsed();
                    if fields.code != "53300" || !crate::routes::is_app_role(role) || waited >= PLACE_WAIT {
                        return Err(AcquireError::Upstream(fields));
                    }
                    // As long again as it has been so far.
                    tokio::time::sleep(waited.clamp(Duration::from_millis(20), Duration::from_millis(500))).await;
                }
                Err(ConnectError::Refused) if !tried_previous && current.previous.is_some() => {
                    // Postgres has not got the new verifier yet.
                    tried_previous = true;
                    use_previous = true;
                }
                Err(ConnectError::Refused) if !held_for_keys => {
                    // The router has not got the new keys yet: wait for routes, 5 s at most, once.
                    held_for_keys = true;
                    use_previous = false;
                    tracing::info!(db_ref = %self.db_ref, role = %role, "upstream refused the key; waiting for new routes");
                    let deadline = tokio::time::Instant::now() + KEYS_HOLD;
                    let _ = wait_change(&mut routes_rx, deadline.min(hold_deadline)).await;
                }
                Err(e) => {
                    tracing::warn!(db_ref = %self.db_ref, role = %role, error = %e, "cannot open a server connection");
                    return Err(AcquireError::Unavailable("database unavailable"));
                }
            }
        }
    }
}

/// Waits for a routes change until `deadline`. `false` on timeout.
async fn wait_change(rx: &mut tokio::sync::watch::Receiver<u64>, deadline: tokio::time::Instant) -> bool {
    matches!(tokio::time::timeout_at(deadline, rx.changed()).await, Ok(Ok(())))
}

/// What [`DbPool::ask`] found.
pub enum Asked<'a> {
    /// An idle connection.
    Got(Conn),
    /// A slot to open one in, and the idle connection of another role that goes for it.
    Slot(SlotGuard<'a>, Option<Conn>),
    /// The pool is full: a place in its queue.
    Queued(GrantGuard<'a>),
    /// The database is restoring, moving or has no upstream.
    Held,
    /// The pool is closed.
    Gone,
}

/// All pools, by database ref.
#[derive(Default)]
pub struct Pools {
    map: Mutex<HashMap<Arc<str>, Arc<DbPool>>>,
}

impl Pools {
    /// The pool for `db_ref` as of the current snapshot (`None` if the
    /// database is no longer routed).
    pub fn get_or_create(&self, router: &Router, db_ref: &str) -> Option<Arc<DbPool>> {
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        let route = router.routes.get(db_ref)?;
        if let Some(p) = map.get(db_ref) {
            return Some(p.clone());
        }
        let pool = Arc::new(DbPool::new(route));
        map.insert(pool.db_ref.clone(), pool.clone());
        Some(pool)
    }

    pub fn all(&self) -> Vec<Arc<DbPool>> {
        self.map.lock().unwrap_or_else(|p| p.into_inner()).values().cloned().collect()
    }

    /// Applies a new snapshot to existing pools.
    pub fn apply(&self, snapshot: &Snapshot) {
        let mut removed = Vec::new();
        let mut updated = Vec::new();
        {
            let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
            map.retain(|r, pool| match snapshot.databases.get(&**r) {
                Some(route) => {
                    updated.push((pool.clone(), route.clone()));
                    true
                }
                None => {
                    removed.push(pool.clone());
                    false
                }
            });
        }
        for (pool, route) in updated {
            pool.update_route(route);
        }
        for pool in removed {
            tracing::info!(db_ref = %pool.db_ref, "database removed from the routes");
            pool.close(KillReason::DatabaseRemoved);
        }
    }

    /// Tells up to `max` sessions that can leave ([`DbPool::leave_some`]) and have moved nothing for
    /// `still` to do so at their first quiet moment (shutdown). Returns how many were told.
    pub fn leave_some(&self, max: usize, still: Duration) -> usize {
        let mut told = 0;
        for pool in self.all() {
            if told == max {
                break;
            }
            told += pool.leave_some(max - told, still);
        }
        told
    }

    /// Asks up to `most` sessions of each database that have been quiet for `still` to give their
    /// server connection back. Returns how many were asked.
    pub fn ask_to_rest(&self, most: usize, still: Duration) -> usize {
        self.all().iter().map(|p| p.ask_to_rest(most, still)).sum()
    }

    /// Ends every session (shutdown).
    pub fn kill_all(&self, reason: KillReason) {
        for pool in self.all() {
            pool.kill_sessions(|_| Some(reason));
        }
    }

    pub fn reap_idle(&self, max_idle: Duration) -> usize {
        self.all().iter().map(|p| p.reap_idle(max_idle)).sum()
    }

    /// Closes every idle server connection (shutdown).
    pub fn close_all_idle(&self) -> usize {
        self.reap_idle(Duration::ZERO)
    }

    pub fn expire_sessions(&self, now: SystemTime) -> usize {
        self.all().iter().map(|p| p.expire_sessions(now)).sum()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;

    use super::{AcquireError, Code, DbPool, KillReason, OutsideShare, SessionCtl, session_cap};
    use crate::routes::{DbRoute, DbStatus};

    #[test]
    fn leaving_gives_way_to_any_other_reason() {
        let ctl = SessionCtl::default();
        ctl.kill(KillReason::Leaving);
        assert_eq!(ctl.killed(), Some(KillReason::Leaving));
        ctl.kill(KillReason::Leaving);
        ctl.kill(KillReason::Shutdown);
        assert_eq!(ctl.killed(), Some(KillReason::Shutdown), "the end of the grace replaces it");
        ctl.kill(KillReason::Leaving);
        ctl.kill(KillReason::Pressure);
        assert_eq!(ctl.killed(), Some(KillReason::Shutdown), "a real reason stays");
        let (leaving, shutdown) = (KillReason::Leaving.error(), KillReason::Shutdown.error());
        assert_eq!(leaving.0, shutdown.0, "the same SQLSTATE");
        assert!(leaving.1.starts_with(shutdown.1), "the shutdown's last word …");
        assert!(leaving.1.ends_with("nothing was running"), "… and that nothing ran");
    }

    /// Code is known to be plain only if nothing has changed it while nobody knew.
    #[test]
    fn code_is_plain_from_the_first_look_on() {
        type Step<'a> = &'a dyn Fn(&Code);
        let after = |steps: &[Step]| {
            let code = Code::default();
            steps.iter().for_each(|step| step(&code));
            (code.is_unknown(), code.is_plain(), code.hides())
        };
        let plain: Step = &|c| c.said(Some(true));
        let hides: Step = &|c| c.said(Some(false));
        let silent: Step = &|c| c.said(None);
        let change: Step = &|c| c.changes(false);
        let hiding_change: Step = &|c| c.changes(true);
        assert_eq!(after(&[]), (true, false, false));
        assert_eq!(after(&[silent]), (false, false, false));
        assert_eq!(after(&[plain, change]), (false, true, false));
        assert_eq!(after(&[silent, plain, change]), (false, true, false));
        assert_eq!(after(&[plain, silent, plain]), (false, true, false));
        let never = (false, false, true);
        assert_eq!(after(&[hides, plain]), never);
        assert_eq!(after(&[change, plain]), never);
        assert_eq!(after(&[silent, change, plain]), never);
        assert_eq!(after(&[plain, hiding_change, plain]), never);
        assert_eq!(after(&[plain, hides, plain, silent]), never);
    }

    /// A session of an app is asked to give its connection back when it is quiet, once: again only
    /// after it has moved, if it kept the connection.
    #[test]
    fn a_quiet_session_is_asked_to_rest_once() {
        let pool = pool(5);
        let looks = crate::pressure::Looks::default();
        let session = |id: u64, role: &str, may: bool| {
            let ctl = Arc::new(SessionCtl::new(looks.clone()));
            pool.register_session(id, None, role.into(), None, crate::routes::PoolMode::Session, ctl.clone());
            ctl.may_rest(may);
            ctl.attached_gen.store(1, std::sync::atomic::Ordering::Release);
            ctl
        };
        let first = session(1, "a_aaaaaaaa", true);
        looks.look();
        let (second, other) = (session(2, "a_aaaaaaaa", true), session(3, "app", false));
        let ask = |most: usize| pool.ask_to_rest(most, Duration::from_millis(100));
        assert_eq!(ask(8), 0, "none is quiet yet");
        for _ in 0..4 {
            looks.look();
        }
        assert_eq!(ask(1), 1);
        assert!(first.asked_to_rest() && !first.asked_to_rest(), "the quietest, and it hears it once");
        assert!(!second.asked_to_rest());
        first.keeps_its_connection();
        assert_eq!(ask(8), 1);
        assert!(second.asked_to_rest() && !first.asked_to_rest() && !other.asked_to_rest());
        // The second one rests; the first one moves again.
        second.attached_gen.store(0, std::sync::atomic::Ordering::Release);
        first.moved();
        assert_eq!(ask(8), 0);
        for _ in 0..4 {
            looks.look();
        }
        assert_eq!(ask(8), 1);
        assert!(first.asked_to_rest());
        assert_eq!((pool.sessions_of("a_aaaaaaaa"), pool.sessions_of("app")), (2, 1), "one that rests counts");
        // At a stop those without a server connection go at their first quiet moment.
        assert_eq!(pool.leave_some(8, Duration::ZERO), 1);
        assert_eq!(second.killed(), Some(KillReason::Leaving));
    }

    fn pool(size: usize) -> Arc<DbPool> {
        Arc::new(DbPool::new(Arc::new(DbRoute {
            db_ref: "aaaaaaaaaaaaaa".to_owned(),
            database_id: "db".to_owned(),
            status: DbStatus::Ready,
            upstream: None,
            pool_size: size,
            max_clients: 100,
            platform_size: 0,
            data_size: 0,
            roles: HashMap::new(),
            logins: HashMap::new(),
            traffic: None,
        })))
    }

    /// A session client past the cap waits for a slot instead of being refused at once
    /// (the 53300s of a db-router rollout), and is refused once the wait runs out.
    #[tokio::test]
    async fn a_session_client_waits_for_a_slot_then_is_refused() {
        let pool = pool(5);
        for _ in 0..session_cap(5) {
            pool.take_session_slot(Duration::ZERO).await.expect("under the cap");
        }
        let started = tokio::time::Instant::now();
        let refused = pool.take_session_slot(Duration::from_millis(300)).await;
        assert!(matches!(refused, Err(AcquireError::SessionLimit)), "full: refused after the wait");
        assert!(started.elapsed() >= Duration::from_millis(300), "not at once");

        let waiting = tokio::spawn({
            let pool = pool.clone();
            async move { pool.take_session_slot(Duration::from_secs(2)).await }
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!waiting.is_finished(), "waits while the cap is full");
        let freed = tokio::time::Instant::now();
        pool.give_back_session_slot();
        assert!(waiting.await.expect("join").is_ok(), "takes the freed slot");
        assert!(freed.elapsed() < Duration::from_millis(100), "woken by the release, not the 100 ms re-check");
    }

    /// A Data API session ends when the API goes off (no `pool.data`) or its login's keys leave
    /// the route; other trusted sessions are not touched by that.
    #[test]
    fn a_data_session_ends_when_the_api_goes_off() {
        use super::{KillReason, SessionEntry, verdict};
        let route = |data_size: usize, with_keys: bool| {
            let mut roles = HashMap::new();
            if with_keys {
                roles.insert(
                    "authenticator".to_owned(),
                    crate::routes::RoleCreds { client_key: Default::default(), server_key: None, previous: None },
                );
            }
            DbRoute {
                db_ref: "aaaaaaaaaaaaaa".to_owned(),
                database_id: "db".to_owned(),
                status: DbStatus::Ready,
                upstream: None,
                pool_size: 5,
                max_clients: 100,
                platform_size: 2,
                data_size,
                roles,
                logins: HashMap::new(),
                traffic: None,
            }
        };
        let session = |role: &str| SessionEntry {
            login: None,
            role: role.into(),
            stored_key: None,
            mode: crate::routes::PoolMode::Session,
            ctl: Arc::default(),
        };
        let now = std::time::SystemTime::now();
        let data = session("authenticator");
        assert!(verdict(&data, &route(8, true), now).is_none(), "the API is on");
        assert!(matches!(verdict(&data, &route(0, true), now), Some(KillReason::LoginRemoved)), "off");
        assert!(matches!(verdict(&data, &route(8, false), now), Some(KillReason::LoginRemoved)), "no keys");
        assert!(verdict(&session("readonly"), &route(0, false), now).is_none(), "the console stays");
    }

    #[test]
    fn the_platform_share_follows_the_route_even_with_connections_out() {
        let share = OutsideShare::new(2);
        let taken = [share.permits.try_acquire().unwrap(), share.permits.try_acquire().unwrap()];
        taken.into_iter().for_each(|p| p.forget());
        share.resize(4);
        assert_eq!(share.permits.available_permits(), 2, "grown while both were out");
        share.resize(1);
        assert_eq!(share.permits.available_permits(), 0, "the two free ones are dropped at once");
        share.give_back();
        assert_eq!(share.permits.available_permits(), 0, "one more out than the new size: dropped on return");
        share.give_back();
        assert_eq!(share.permits.available_permits(), 1);
        share.resize(3);
        assert_eq!(share.permits.available_permits(), 3);
        let out = share.permits.try_acquire().unwrap();
        out.forget();
        share.resize(1);
        share.resize(2);
        share.give_back();
        assert_eq!(share.permits.available_permits(), 2, "a shrink then a grow cancel out");
    }

    fn router() -> Arc<crate::router::Router> {
        let env: HashMap<String, String> = [
            ("OXARIUM_CONTROL_PLANE_URL", "https://127.0.0.1:1"),
            ("OXARIUM_ROUTER_PG_LISTEN", "127.0.0.1:0"),
            ("OXARIUM_ROUTER_CONTROL_LISTEN", "127.0.0.1:0"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        crate::router::Router::new(crate::config::Config::from_env(&env).unwrap())
    }

    /// A pool of `size` with an upstream, all of it counted as out (nothing idle).
    fn full_pool(size: usize) -> Arc<DbPool> {
        let pool = Arc::new(DbPool::new(Arc::new(DbRoute {
            db_ref: "bbbbbbbbbbbbbb".to_owned(),
            database_id: "db".to_owned(),
            status: DbStatus::Ready,
            upstream: Some(crate::routes::Upstream {
                instance_id: "i".to_owned(),
                node_id: "n".to_owned(),
                addr: "127.0.0.1:1".parse().unwrap(),
                wake: None,
            }),
            pool_size: size,
            max_clients: 100,
            platform_size: 0,
            data_size: 0,
            roles: HashMap::new(),
            logins: HashMap::new(),
            traffic: None,
        })));
        pool.lock().total = size;
        pool
    }

    /// A server connection of `role` over a local socket pair.
    async fn conn(role: &Arc<str>) -> (super::Conn, tokio::net::TcpStream) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (peer, _) = l.accept().await.unwrap();
        let conn = Box::new(crate::server::ServerConn {
            stream,
            role: role.clone(),
            addr,
            upstream_gen: 1,
            opened_at: std::time::Instant::now(),
            cancel: Arc::new(crate::cancel::CancelTarget::new(addr, 1, 1)),
            state: Default::default(),
            last_used: std::time::Instant::now(),
            rbuf: bytes::BytesMut::new(),
            received: 0,
            session: false,
            outside: None,
            tightened: false,
            inode: 0,
        });
        (conn, peer)
    }

    /// A session killed (or timed out) just after `release` handed its waiting `acquire` a
    /// connection, before that future was polled again: the connection goes on to the next.
    /// No timing: the waiting future is polled by hand.
    #[tokio::test]
    async fn a_connection_granted_to_a_dropped_waiter_is_not_lost() {
        use std::task::{Context, Poll, Waker};
        let (router, pool, role): (_, _, Arc<str>) = (router(), full_pool(1), "app".into());
        let mut cx = Context::from_waker(Waker::noop());
        let (c, _peer) = conn(&role).await;
        let mut waiting = Box::pin(pool.acquire(&router, &role));
        assert!(waiting.as_mut().poll(&mut cx).is_pending(), "the pool is full: it waits");
        assert_eq!(pool.lock().waiters.len(), 1);
        pool.release(c, true);
        assert!(pool.lock().idle.is_empty(), "handed to the waiter");
        drop(waiting);
        {
            let st = pool.lock();
            assert_eq!((st.total, st.idle.len(), st.waiters.len()), (1, 1, 0), "back in the pool");
        }
        let mut next = Box::pin(pool.acquire(&router, &role));
        assert!(matches!(next.as_mut().poll(&mut cx), Poll::Ready(Ok(_))), "the next one gets it at once");
    }

    /// The idle ones close at once, one that a session has when it comes back.
    #[tokio::test]
    async fn a_connection_with_old_defaults_serves_no_other_session() {
        let pool = full_pool(3);
        let (role, other): (Arc<str>, Arc<str>) = ("a_aaaaaaaa".into(), "a_bbbbbbbb".into());
        let left = || {
            let st = pool.lock();
            (st.total, st.idle.iter().map(|c| c.role.clone()).collect::<Vec<_>>())
        };
        let (idle, _first) = conn(&role).await;
        let (used, _second) = conn(&role).await;
        let (others, _third) = conn(&other).await;
        pool.release(idle, true);
        pool.release(others, true);
        pool.defaults_changed(&role);
        assert_eq!(left(), (2, vec![other.clone()]));
        pool.release(used, true);
        assert_eq!(left(), (1, vec![other.clone()]));
        let (new, _fourth) = conn(&role).await;
        pool.lock().total += 1;
        pool.release(new, true);
        assert_eq!(left(), (2, vec![other, role]));
    }

    /// Whoever waited for something else first (its share of the memory) stands where it would
    /// have stood without: behind those that waited before it, before those that came later.
    #[tokio::test]
    async fn the_queue_is_in_the_order_in_which_its_waiters_began_to_wait() {
        use std::task::{Context, Poll, Waker};
        let (router, pool, role): (_, _, Arc<str>) = (router(), full_pool(1), "app".into());
        let mut cx = Context::from_waker(Waker::noop());
        let start = std::time::Instant::now();
        let at = |ms: u64| start + Duration::from_millis(ms);
        // Asked at, waiting since; in the order in which they ask.
        let mut waiting: Vec<_> = [(10, 10), (30, 30), (40, 20), (50, 50), (60, 5)]
            .into_iter()
            .map(|(now, since)| {
                let asked = pool.ask(&role, at(now), at(since));
                (since, Box::pin(pool.follow(asked, &router, &role, at(since))))
            })
            .collect();
        let (mut c, _peer) = conn(&role).await;
        for expected in [5, 10, 20, 30, 50] {
            pool.release(c, true);
            let mut served = Vec::new();
            waiting.retain_mut(|(since, w)| match w.as_mut().poll(&mut cx) {
                Poll::Ready(got) => {
                    served.push((*since, got.unwrap()));
                    false
                }
                Poll::Pending => true,
            });
            assert_eq!(served.len(), 1, "one connection, one waiter");
            let (since, conn) = served.remove(0);
            assert_eq!(since, expected);
            c = conn;
        }
    }

    /// The same for a slot: a connection closed instead of reused gives its slot to the waiter
    /// (`grant_slots`), whose future is then dropped: the slot is free again.
    #[tokio::test]
    async fn a_slot_granted_to_a_dropped_waiter_is_not_lost() {
        use std::task::{Context, Waker};
        let (router, pool, role): (_, _, Arc<str>) = (router(), full_pool(1), "app".into());
        let mut cx = Context::from_waker(Waker::noop());
        let (c, _peer) = conn(&role).await;
        let mut waiting = Box::pin(pool.acquire(&router, &role));
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        pool.release(c, false);
        assert_eq!(pool.lock().total, 1, "the slot is counted for the waiter");
        drop(waiting);
        let st = pool.lock();
        assert_eq!((st.total, st.waiters.len()), (0, 0), "the slot is free again");
    }

    #[test]
    fn session_clients_leave_two_connections_to_transactions() {
        assert_eq!(session_cap(5), 3, "free tier");
        assert_eq!(session_cap(15), 13, "paid tier");
        assert_eq!(session_cap(3), 1);
        assert_eq!(session_cap(2), 2, "too small to reserve anything");
        assert_eq!(session_cap(1), 1);
    }
}
