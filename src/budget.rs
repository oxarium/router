//! What the router holds for clients beyond their connections (fleet-protocol.md "The routers
//! bound themselves"), in two budgets of an eighth of the memory limit each:
//!
//! * what passes: Postgres messages held whole, both ways, until they are written out; one
//!   database gets half;
//! * what stays: statement definitions (one copy per database) and the names clients give them;
//!   one database gets a quarter.
//!
//! One client address (IPv6: its /64) gets of these, as of the connections, what
//! [`source_may_take`] allows.
//!
//! Nothing waits for its share without a time limit.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::Notify;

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
    let half = cap.div_ceil(2);
    let allowed = if used < half { half } else { (cap - used.min(cap)) / 4 };
    mine + cost <= allowed
}

pub struct Budget {
    total: usize,
    per_database: usize,
    state: Mutex<State>,
    freed: Notify,
}

#[derive(Default)]
struct State {
    used: usize,
    sources: HashMap<Source, usize>,
    databases: HashMap<Arc<str>, usize>,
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
    /// `total` bytes; half of it per database.
    pub fn new(total: usize) -> Arc<Self> {
        Self::with_database_share(total, total / 2)
    }

    /// `total` bytes; `per_database` per database.
    pub fn with_database_share(total: usize, per_database: usize) -> Arc<Self> {
        Arc::new(Self { total, per_database, state: Mutex::new(State::default()), freed: Notify::new() })
    }

    /// The largest share one message can ever get (an address alone gets half).
    pub fn largest(&self) -> usize {
        (self.total / 2).min(self.per_database)
    }

    /// The bytes taken now.
    pub fn used(&self) -> usize {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).used
    }

    /// `bytes` now, or `None` when a cap would be exceeded. `source` is `None` for clients that
    /// are not counted by address (the control plane's console).
    pub fn try_take(self: &Arc<Self>, bytes: usize, source: Option<Source>, database: &Arc<str>) -> Option<Share> {
        let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let by_source = source.map(|k| s.sources.get(&k).copied().unwrap_or(0));
        let by_database = s.databases.get(database).copied().unwrap_or(0);
        if s.used + bytes > self.total
            || by_database + bytes > self.per_database
            || by_source.is_some_and(|mine| !source_may_take(self.total, s.used, mine, bytes))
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
        wait: Duration,
    ) -> Option<Share> {
        if bytes > self.largest() {
            return None;
        }
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let freed = self.freed.notified();
            let mut freed = std::pin::pin!(freed);
            freed.as_mut().enable();
            if let Some(share) = self.try_take(bytes, source, database) {
                return Some(share);
            }
            if tokio::time::timeout_at(deadline, freed).await.is_err() {
                return None;
            }
        }
    }

    fn give_back(&self, bytes: usize, source: Option<Source>, database: &Arc<str>) {
        {
            let mut s = self.state.lock().unwrap_or_else(|p| p.into_inner());
            s.used = s.used.saturating_sub(bytes);
            less(&mut s.databases, database, bytes);
            if let Some(k) = source {
                less(&mut s.sources, &k, bytes);
            }
        }
        self.freed.notify_waiters();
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
        let x = b.try_take(32, a, &db("x")).unwrap();
        assert!(b.try_take(1, a, &db("y")).is_none(), "the address has its half");
        // Then a quarter of what is free: (64 - 32) / 4 = 8.
        assert!(b.try_take(9, c, &db("y")).is_none());
        let y = b.try_take(8, c, &db("y")).unwrap();
        assert!(b.try_take(1, None, &db("x")).is_none(), "the database has its half");
        let z = b.try_take(24, None, &db("z")).unwrap();
        assert!(b.try_take(1, None, &db("w")).is_none(), "all of it");
        assert_eq!(b.used(), 64);
        drop((x, y, z));
        assert_eq!(b.used(), 0);
        assert!(b.state.lock().unwrap().sources.is_empty() && b.state.lock().unwrap().databases.is_empty());
    }

    #[test]
    fn four_greedy_addresses_leave_room_for_a_fifth() {
        let b = Budget::new(100);
        let addr = |i: u8| Some(Source::of(IpAddr::from([10, 96, 0, i])));
        let mut held = Vec::new();
        for (i, expect) in [(1, 50), (2, 10), (3, 8), (4, 6)] {
            let mut n = 0;
            while let Some(s) = b.try_take(1, addr(i), &db(&format!("d{i}"))) {
                held.push(s);
                n += 1;
            }
            assert_eq!(n, expect, "address {i}");
        }
        assert!(b.try_take(1, addr(5), &db("d5")).is_some(), "a fifth address");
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
        let held = b.try_take(32, None, &db("x")).unwrap();
        let t = tokio::time::Instant::now();
        assert!(b.take(1, None, &db("x"), Duration::from_secs(2)).await.is_none());
        assert_eq!(t.elapsed(), Duration::from_secs(2));
        assert!(b.take(33, None, &db("y"), Duration::from_secs(2)).await.is_none(), "over half: never");
        let waiting = {
            let b = b.clone();
            tokio::spawn(async move { b.take(8, None, &db("x"), Duration::from_secs(5)).await.is_some() })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(held);
        assert!(waiting.await.unwrap(), "a share given back wakes who waits");
    }
}
