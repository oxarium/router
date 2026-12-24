//! What the router holds for clients beyond their connections (fleet-protocol.md "The routers
//! bound themselves"), in two budgets of an eighth of the memory limit each:
//!
//! * what passes: Postgres messages held whole, both ways, until they are written out; one
//!   database gets half;
//! * what stays: statement definitions (one copy per database) and the names clients give them;
//!   one database gets half (drivers keep about 100 names a connection: 600 connections of one
//!   database need about 5 MiB of them).
//!
//! One client address (IPv6: its /64) gets of these, as of the connections, what
//! [`source_may_take`] allows.
//!
//! Nothing waits for its share without a time limit. A session that holds a server connection
//! never waits for what only a session without one can give back: of what passes, a quarter of
//! each cap (the total, the database's, the address's) is for sessions that hold one, and those
//! are served first. Otherwise those with a share wait for a connection and those with a
//! connection for a share, until the time limit. What a message waited for its share counts in the
//! queue for a server connection (crate::pool), so it does not wait twice.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::oneshot;

/// A client's address as the caps count it: an IPv4 address, or the /64 of an IPv6 one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Source(u128);

impl Source {
    pub fn of(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            // ::ffff:a.b.c.d: its low 64 bits are never 0, a masked /64's always are.
            IpAddr::V4(a) => Self(u128::from(a.to_ipv6_mapped())),
            IpAddr::V6(a) => Self(u128::from(a) & !u128::from(u64::MAX)),
        }
    }
}

/// Whether one client address that holds `mine` of a cap may take `cost` more while `used` of
/// it is in use (fleet-protocol.md "The routers bound themselves"): up to half of the cap while
/// less than half of it is in use, and above that at most a quarter of what is still free. The
/// first comer gets half, the next ones 10, 8, 6.4 %: four addresses that take all they can
/// get leave a quarter of the cap to everybody else. The cap itself is checked apart.
pub fn source_may_take(cap: usize, used: usize, mine: usize, cost: usize) -> bool {
    mine + cost <= source_allowed(cap, used)
}

fn source_allowed(cap: usize, used: usize) -> usize {
    let half = cap.div_ceil(2);
    if used < half { half } else { (cap - used.min(cap)) / 4 }
}

pub struct Budget {
    total: usize,
    per_database: usize,
    /// Whether a quarter of each cap is kept for sessions that hold a server connection.
    reserve: bool,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    counts: Counts,
    /// Who waits, in order: sessions that hold a server connection, then the others. A share
    /// given back goes to the first of them it fits, and wakes only those it is given to.
    serving: VecDeque<Waiter>,
    others: VecDeque<Waiter>,
}

#[derive(Default)]
struct Counts {
    used: usize,
    sources: HashMap<Source, usize>,
    databases: HashMap<Arc<str>, usize>,
}

struct Waiter {
    ask: Ask,
    grant: oneshot::Sender<Share>,
}

struct Ask {
    bytes: usize,
    source: Option<Source>,
    database: Arc<str>,
    server: bool,
}

/// Bytes taken from the budget, given back when dropped. One pointer: a session keeps several
/// `Option<Share>`, mostly `None`.
pub struct Share(Box<Taken>);

/// What the box of a share takes.
pub const SHARE_BYTES: usize = size_of::<Taken>();

struct Taken {
    budget: Arc<Budget>,
    bytes: usize,
    source: Option<Source>,
    database: Arc<str>,
}

impl std::fmt::Debug for Share {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Share").field("bytes", &self.0.bytes).finish_non_exhaustive()
    }
}

impl Share {
    pub fn bytes(&self) -> usize {
        self.0.bytes
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let t = &self.0;
        t.budget.give_back(t.bytes, t.source, &t.database);
    }
}

fn less<K: std::hash::Hash + Eq>(map: &mut HashMap<K, usize>, key: &K, bytes: usize) {
    if let Some(v) = map.get_mut(key) {
        *v = v.saturating_sub(bytes);
        if *v == 0 {
            map.remove(key);
        }
    }
}

impl Budget {
    /// What passes: `total` bytes, half of it per database, a quarter of each cap for sessions
    /// that hold a server connection.
    pub fn new(total: usize) -> Arc<Self> {
        Arc::new(Self { total, per_database: total / 2, reserve: true, state: Mutex::new(State::default()) })
    }

    /// What stays: `total` bytes, half of it per database, nothing kept apart (a session that
    /// holds a server connection gets it at once or not at all, and never waits for it).
    pub fn without_reserve(total: usize) -> Arc<Self> {
        Arc::new(Self { total, per_database: total / 2, reserve: false, state: Mutex::new(State::default()) })
    }

    /// What of a cap a session may take: all of it with a server connection, three quarters
    /// without one where a quarter is kept.
    fn kept(&self, cap: usize, server: bool) -> usize {
        if self.reserve && !server { cap - cap / 4 } else { cap }
    }

    /// The largest share one message can ever get (an address alone gets half).
    pub fn largest(&self, server: bool) -> usize {
        self.kept(self.total.div_ceil(2), server).min(self.kept(self.per_database, server))
    }

    /// The bytes taken now.
    pub fn used(&self) -> usize {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).counts.used
    }

    /// `bytes` now, or `None` when a cap would be exceeded. `source` is `None` for clients that
    /// are not counted by address (the control plane's console); `server` says whether the
    /// session holds a server connection.
    pub fn try_take(
        self: &Arc<Self>,
        bytes: usize,
        source: Option<Source>,
        database: &Arc<str>,
        server: bool,
    ) -> Option<Share> {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        self.take_locked(&mut s.counts, &Ask { bytes, source, database: database.clone(), server })
    }

    fn take_locked(self: &Arc<Self>, s: &mut Counts, ask: &Ask) -> Option<Share> {
        let Ask { bytes, source, ref database, server } = *ask;
        let by_source = source.map(|k| s.sources.get(&k).copied().unwrap_or(0));
        let by_database = s.databases.get(database).copied().unwrap_or(0);
        if s.used + bytes > self.kept(self.total, server)
            || by_database + bytes > self.kept(self.per_database, server)
            || by_source.is_some_and(|mine| mine + bytes > self.kept(source_allowed(self.total, s.used), server))
        {
            return None;
        }
        s.used += bytes;
        *s.databases.entry(database.clone()).or_default() += bytes;
        if let Some(k) = source {
            *s.sources.entry(k).or_default() += bytes;
        }
        Some(Share(Box::new(Taken { budget: self.clone(), bytes, source, database: database.clone() })))
    }

    /// `bytes` as soon as they are free, for `wait` at most.
    pub async fn take(
        self: &Arc<Self>,
        bytes: usize,
        source: Option<Source>,
        database: &Arc<str>,
        server: bool,
        wait: Duration,
    ) -> Option<Share> {
        if bytes > self.largest(server) {
            return None;
        }
        let ask = Ask { bytes, source, database: database.clone(), server };
        let mut granted = {
            let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(share) = self.take_locked(&mut s.counts, &ask) {
                return Some(share);
            }
            if wait.is_zero() {
                return None;
            }
            let (grant, granted) = oneshot::channel();
            let queue = if server { &mut s.serving } else { &mut s.others };
            // Those that gave up meanwhile go first, so the queues stay as long as who waits.
            while queue.front().is_some_and(|w| w.grant.is_closed()) {
                queue.pop_front();
            }
            queue.push_back(Waiter { ask, grant });
            granted
        };
        match tokio::time::timeout(wait, &mut granted).await {
            Ok(share) => share.ok(),
            // Given just as the time ran out: taken rather than lost.
            Err(_) => {
                granted.close();
                granted.try_recv().ok()
            }
        }
    }

    fn give_back(self: &Arc<Self>, bytes: usize, source: Option<Source>, database: &Arc<str>) {
        // Shares whose waiter left before they arrived; given back once the lock is free.
        let mut unwanted = Vec::new();
        {
            let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
            let State { counts, serving, others } = &mut *guard;
            counts.used = counts.used.saturating_sub(bytes);
            less(&mut counts.databases, database, bytes);
            if let Some(k) = source {
                less(&mut counts.sources, &k, bytes);
            }
            // The last ask that did not fit: one of the same database and address that wants as
            // much or more does not fit either (what is taken only grows here, and the caps of
            // the second queue are lower), so it is passed over without a lookup. With one
            // database waiting, a release costs a lookup or two, not one per waiter.
            let mut miss: Option<(*const u8, Option<Source>, usize)> = None;
            for (queue, server) in [(serving, true), (others, false)] {
                let mut i = 0;
                // Nobody of a queue fits once the total is at its cap.
                while i < queue.len() && counts.used < self.kept(self.total, server) {
                    if queue[i].grant.is_closed() {
                        queue.remove(i);
                        continue;
                    }
                    let ask = &queue[i].ask;
                    let key = (Arc::as_ptr(&ask.database).cast::<u8>(), ask.source);
                    if miss.is_some_and(|(db, source, bytes)| (db, source) == key && ask.bytes >= bytes) {
                        i += 1;
                        continue;
                    }
                    let Some(share) = self.take_locked(counts, ask) else {
                        miss = Some((key.0, key.1, ask.bytes));
                        i += 1;
                        continue;
                    };
                    if let Some(w) = queue.remove(i)
                        && let Err(share) = w.grant.send(share)
                    {
                        unwanted.push(share);
                    }
                }
            }
        }
        drop(unwanted);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn db(name: &str) -> Arc<str> {
        Arc::from(name)
    }

    #[test]
    fn an_address_gets_half_alone_then_a_quarter_of_what_is_free_and_a_database_half() {
        let b = Budget::new(64);
        let (a, c) = (Some(Source::of("10.96.0.1".parse().unwrap())), Some(Source::of("10.96.0.2".parse().unwrap())));
        let x = b.try_take(32, a, &db("x"), true).unwrap();
        assert!(b.try_take(1, a, &db("y"), true).is_none(), "the address has its half");
        // Then a quarter of what is free: (64 - 32) / 4 = 8.
        assert!(b.try_take(9, c, &db("y"), true).is_none());
        let y = b.try_take(8, c, &db("y"), true).unwrap();
        assert!(b.try_take(1, None, &db("x"), true).is_none(), "the database has its half");
        let z = b.try_take(24, None, &db("z"), true).unwrap();
        assert!(b.try_take(1, None, &db("w"), true).is_none(), "all of it");
        assert_eq!(b.used(), 64);
        drop((x, y, z));
        assert_eq!(b.used(), 0);
        assert!(
            b.state.lock().unwrap().counts.sources.is_empty() && b.state.lock().unwrap().counts.databases.is_empty()
        );
    }

    #[test]
    fn four_greedy_addresses_leave_room_for_a_fifth() {
        let b = Budget::new(100);
        let addr = |i: u8| Some(Source::of(IpAddr::from([10, 96, 0, i])));
        let mut held = Vec::new();
        for (i, expect) in [(1, 50), (2, 10), (3, 8), (4, 6)] {
            let mut n = 0;
            while let Some(s) = b.try_take(1, addr(i), &db(&format!("d{i}")), true) {
                held.push(s);
                n += 1;
            }
            assert_eq!(n, expect, "address {i}");
        }
        assert!(b.try_take(1, addr(5), &db("d5"), true).is_some(), "a fifth address");
    }

    #[test]
    fn the_rule_in_numbers() {
        assert!(source_may_take(100, 0, 0, 50));
        assert!(!source_may_take(100, 0, 0, 51));
        assert!(source_may_take(100, 49, 49, 1));
        assert!(!source_may_take(100, 50, 50, 1));
        assert!(source_may_take(100, 60, 0, 10));
        assert!(!source_may_take(100, 60, 0, 11));
        assert!(!source_may_take(100, 100, 0, 1));
    }

    #[test]
    fn an_ipv6_client_is_counted_by_its_64() {
        let one = Source::of("2001:db8:1:2::1".parse().unwrap());
        assert_eq!(one, Source::of("2001:db8:1:2:ffff::9".parse().unwrap()));
        assert_ne!(one, Source::of("2001:db8:1:3::1".parse().unwrap()));
        assert_eq!(Source::of("::ffff:10.0.0.1".parse().unwrap()), Source::of("10.0.0.1".parse().unwrap()));
        assert_ne!(Source::of("10.0.0.1".parse().unwrap()), Source::of("10.0.0.2".parse().unwrap()));
        assert_ne!(Source::of("::".parse().unwrap()), Source::of("0.0.0.0".parse().unwrap()));
    }

    #[tokio::test(start_paused = true)]
    async fn nobody_waits_without_a_limit() {
        let b = Budget::new(64);
        let held = b.try_take(32, None, &db("x"), true).unwrap();
        let t = tokio::time::Instant::now();
        assert!(b.take(1, None, &db("x"), true, Duration::from_secs(2)).await.is_none());
        assert_eq!(t.elapsed(), Duration::from_secs(2));
        assert!(b.take(33, None, &db("y"), true, Duration::from_secs(2)).await.is_none(), "over half: never");
        let waiting = {
            let b = b.clone();
            tokio::spawn(async move { b.take(8, None, &db("x"), true, Duration::from_secs(5)).await.is_some() })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(held);
        assert!(waiting.await.unwrap(), "a share given back wakes who waits");
    }

    #[test]
    fn a_quarter_is_kept_for_sessions_that_hold_a_server_connection() {
        let b = Budget::new(64);
        let addr = Some(Source::of("10.96.0.1".parse().unwrap()));
        // The database's half is 32: 24 without a server connection.
        let x = b.try_take(24, addr, &db("x"), false).unwrap();
        assert!(b.try_take(1, None, &db("x"), false).is_none(), "three quarters of the database's");
        assert!(b.try_take(1, addr, &db("y"), false).is_none(), "three quarters of the address's half");
        let x2 = b.try_take(8, addr, &db("x"), true).unwrap();
        // The total: 48 without one, of which 32 are taken.
        assert!(b.try_take(17, None, &db("y"), false).is_none());
        let y = b.try_take(16, None, &db("y"), false).unwrap();
        let z = b.try_take(16, None, &db("y"), true).unwrap();
        assert_eq!(b.used(), 64);
        assert_eq!((b.largest(false), b.largest(true)), (24, 32));
        drop((x, x2, y, z));
        assert_eq!(b.used(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn who_holds_a_server_connection_is_served_first() {
        let b = Budget::new(64);
        let most = b.try_take(24, None, &db("x"), true).unwrap();
        let rest = b.try_take(8, None, &db("x"), true).unwrap();
        let other = b.try_take(32, None, &db("y"), true).unwrap();
        let wait = |bytes, server| {
            let b = b.clone();
            tokio::spawn(async move { b.take(bytes, None, &db("x"), server, Duration::from_secs(5)).await })
        };
        // In this order: one without a server connection, then one with.
        let without = wait(8, false);
        tokio::time::sleep(Duration::from_millis(1)).await;
        let with = wait(8, true);
        tokio::time::sleep(Duration::from_millis(1)).await;
        // 8 of the database's come back: enough for the second only, which holds a server.
        drop(rest);
        let with = with.await.unwrap().expect("the session with a server connection");
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(!without.is_finished(), "the database is at three quarters for it");
        drop(most);
        let without = without.await.unwrap().expect("then the other");
        assert_eq!(b.used(), 48);
        drop((with, without, other));
        assert_eq!(b.used(), 0);
        let s = b.state.lock().unwrap();
        assert!(s.serving.is_empty() && s.others.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_smaller_ask_behind_one_that_does_not_fit_is_served() {
        let b = Budget::new(64);
        // The database's half (32) is taken.
        let most = b.try_take(24, None, &db("x"), true).unwrap();
        let some = b.try_take(8, None, &db("x"), true).unwrap();
        let mut waiting = Vec::new();
        for bytes in [16, 24, 4] {
            let b = b.clone();
            waiting
                .push(tokio::spawn(async move { b.take(bytes, None, &db("x"), true, Duration::from_secs(5)).await }));
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let [large, larger, small] = <[_; 3]>::try_from(waiting).unwrap();
        // 8 come back: the 16 do not fit, the 24 behind them are passed over, the 4 fit.
        drop(some);
        let small = small.await.unwrap().expect("the small one");
        assert!(!large.is_finished() && !larger.is_finished());
        // 24 more: the 16 fit, the 24 do not (4 + 16 + 24 is over the 32).
        drop(most);
        let large = large.await.unwrap().expect("then the large one");
        assert!(larger.await.unwrap().is_none(), "until its time runs out");
        drop((small, large));
        assert_eq!(b.used(), 0);
    }

    #[tokio::test]
    async fn a_waiter_that_left_takes_nothing() {
        let b = Budget::new(64);
        let held = b.try_take(32, None, &db("x"), true).unwrap();
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        let x = db("x");
        {
            let left = std::pin::pin!(b.take(8, None, &x, true, Duration::from_secs(5)));
            assert!(left.poll(&mut cx).is_pending());
        }
        drop(held);
        assert_eq!(b.used(), 0, "nothing given to who is gone");
        let s = b.state.lock().unwrap();
        assert!(s.serving.is_empty());
    }
}
