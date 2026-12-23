//! What the router holds for clients beyond their connections (fleet-protocol.md "The routers
//! bound themselves"), in two budgets of an eighth of the memory limit each:
//!
//! * what passes: Postgres messages held whole, both ways, until they are written out; one
//!   client address (IPv6: its /64) gets a quarter, one database half;
//! * what stays: statement definitions (one copy per database) and the names clients give them;
//!   one address gets a quarter, one database a quarter.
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

pub struct Budget {
    total: usize,
    per_source: usize,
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
    /// `total` bytes; a quarter of it per source, half per database.
    pub fn new(total: usize) -> Arc<Self> {
        Self::with_database_share(total, total / 2)
    }

    /// `total` bytes; a quarter of it per source, `per_database` per database.
    pub fn with_database_share(total: usize, per_database: usize) -> Arc<Self> {
        Arc::new(Self {
            total,
            per_source: total / 4,
            per_database,
            state: Mutex::new(State::default()),
            freed: Notify::new(),
        })
    }

    /// The largest share one message can ever get.
    pub fn largest(&self) -> usize {
        self.per_source.min(self.per_database)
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
            || by_source.is_some_and(|u| u + bytes > self.per_source)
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
    fn an_address_gets_a_quarter_and_a_database_half() {
        let b = Budget::new(64);
        let (a, c) = (Some(Source::of("10.96.0.1".parse().unwrap())), Some(Source::of("10.96.0.2".parse().unwrap())));
        let x = b.try_take(16, a, &db("x")).unwrap();
        assert!(b.try_take(1, a, &db("y")).is_none(), "the address has its quarter");
        let y = b.try_take(16, c, &db("x")).unwrap();
        assert!(b.try_take(1, None, &db("x")).is_none(), "the database has its half");
        let z = b.try_take(32, None, &db("z")).unwrap();
        assert!(b.try_take(1, None, &db("w")).is_none(), "all of it");
        assert_eq!(b.used(), 64);
        drop((x, y, z));
        assert_eq!(b.used(), 0);
        assert!(b.state.lock().unwrap().sources.is_empty() && b.state.lock().unwrap().databases.is_empty());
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
        assert!(b.take(17, None, &db("y"), Duration::from_secs(2)).await.is_none(), "over a quarter: never");
        let waiting = {
            let b = b.clone();
            tokio::spawn(async move { b.take(8, None, &db("x"), Duration::from_secs(5)).await.is_some() })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(held);
        assert!(waiting.await.unwrap(), "a share given back wakes who waits");
    }
}
