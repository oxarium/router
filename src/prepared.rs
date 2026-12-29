//! Named prepared statements in transaction mode.
//!
//! A client's statement names mean nothing to the server connection that
//! happens to run its next transaction. The router therefore gives every
//! statement a server-side name derived from its content — SHA-256 of the
//! query, the parameter types and the client's `search_path` (which decides
//! what the query's names resolve to) — so clients of the same role share
//! statements on a server connection, and re-prepares a statement on a
//! server connection that does not have it yet, just before it is used.
//!
//! * [`ClientStatements`]: client name → statement definition.
//! * [`ServerStatements`]: statements present on one server connection, with
//!   LRU eviction (statements used by the current batch are never evicted).
//!
//! The statement without a name is one per connection, and most drivers bind it in the batch
//! that makes it. Some do not (lib/pq, pg8000, sqlx without its cache): they end the batch to
//! learn the parameters' types, and bind it in the next one, which may run on another server
//! connection, where another client has left a statement of its own. So the router knows whose
//! is there ([`Unnamed`]), and makes the client's again where it is not.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

use ring::digest;

use crate::budget::Share;

/// Length of a statement id (160 bits of SHA-256).
pub const ID_LEN: usize = 20;
pub type StmtId = [u8; ID_LEN];

/// Prefix of server-side statement names created by the router.
pub const NAME_PREFIX: &[u8] = b"oxr_";

/// A statement as the client defined it.
#[derive(Debug)]
pub struct StmtDef {
    pub id: StmtId,
    pub query: Box<[u8]>,
    /// Parameter-type block as sent in `Parse` (count word + OIDs).
    pub param_types: Box<[u8]>,
    pub locks: Locks,
    /// What it takes ([`StmtDef::cost`]), from the database's budget for what stays
    /// (crate::budget), for as long as any client of the database has it.
    pub share: Option<Share>,
    /// The database's definitions it is kept in: it takes its entry out when it goes.
    home: Option<Weak<Definitions>>,
}

impl Drop for StmtDef {
    fn drop(&mut self) {
        let Some(home) = self.home.take().and_then(|h| h.upgrade()) else { return };
        let me: *const StmtDef = self;
        let mut m = home.map.lock().unwrap_or_else(|p| p.into_inner());
        // Only its own entry: another copy of the same statement may have come since.
        if m.live.get(&self.id).is_some_and(|w| std::ptr::eq(w.as_ptr(), me)) {
            m.live.remove(&self.id);
        }
    }
}

/// What an allocation of `n` bytes takes: the allocator's size classes are about an eighth
/// apart, the smallest 16 bytes.
const fn allocated(n: usize) -> usize {
    if n == 0 { 0 } else { n + n / 8 + 16 }
}

/// What a definition takes besides its texts: the `Arc` (two counts and the `StmtDef`), the box
/// of its share, and its entry in the database's map at the map's lowest load (half full: key,
/// `Weak` and control byte twice). About 250 bytes; a `select 1` takes about 300.
const DEFINITION_OVERHEAD: usize = allocated(2 * size_of::<usize>() + size_of::<StmtDef>())
    + allocated(crate::budget::SHARE_BYTES)
    + 2 * (size_of::<StmtId>() + size_of::<Weak<StmtDef>>() + 1);

impl PartialEq for StmtDef {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for StmtDef {}

/// The id of a statement: SHA-256 of its text, its parameter types and the `search_path`, so
/// equal ids are equal statements.
pub fn statement_id(query: &[u8], param_types: &[u8], search_path: &[u8]) -> StmtId {
    let mut ctx = digest::Context::new(&digest::SHA256);
    for part in [query, param_types, search_path] {
        ctx.update(&(part.len() as u64).to_be_bytes());
        ctx.update(part);
    }
    let mut id = [0u8; ID_LEN];
    id.copy_from_slice(&ctx.finish().as_ref()[..ID_LEN]);
    id
}

impl StmtDef {
    pub fn new(query: &[u8], param_types: &[u8], search_path: &[u8]) -> Self {
        Self::with_id(statement_id(query, param_types, search_path), query, param_types, None)
    }

    pub fn with_id(id: StmtId, query: &[u8], param_types: &[u8], share: Option<Share>) -> Self {
        let locks = Locks::of(query);
        Self { id, query: query.into(), param_types: param_types.into(), locks, share, home: None }
    }

    /// What a definition of these texts takes (its share), as the allocator counts it.
    pub fn cost(query: &[u8], param_types: &[u8]) -> usize {
        allocated(query.len()) + allocated(param_types.len()) + DEFINITION_OVERHEAD
    }

    /// The length of the `Parse` that prepares it on a server connection.
    pub fn parse_len(&self) -> usize {
        1 + 4 + NAME_PREFIX.len() + 2 * ID_LEN + 1 + self.query.len() + 1 + self.param_types.len()
    }

    /// The server-side name: `oxr_` + 40 hex digits (44 bytes < NAMEDATALEN).
    pub fn server_name(&self) -> [u8; NAME_PREFIX.len() + 2 * ID_LEN] {
        server_name(&self.id)
    }
}

pub fn server_name(id: &StmtId) -> [u8; NAME_PREFIX.len() + 2 * ID_LEN] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; NAME_PREFIX.len() + 2 * ID_LEN];
    out[..NAME_PREFIX.len()].copy_from_slice(NAME_PREFIX);
    for (i, b) in id.iter().enumerate() {
        out[NAME_PREFIX.len() + 2 * i] = HEX[(b >> 4) as usize];
        out[NAME_PREFIX.len() + 2 * i + 1] = HEX[(b & 0xf) as usize];
    }
    out
}

/// The statement definitions of one database, one copy each however many clients prepared it
/// (a client holds an `Arc`; the copy and its entry go when the last one lets go).
#[derive(Debug, Default)]
pub struct Definitions {
    map: Mutex<DefinitionMap>,
}

#[derive(Debug, Default)]
struct DefinitionMap {
    live: HashMap<StmtId, Weak<StmtDef>>,
    /// The size of `live` after its last sweep of dead entries.
    swept: usize,
}

impl Definitions {
    pub fn get(&self, id: &StmtId) -> Option<Arc<StmtDef>> {
        self.map.lock().unwrap_or_else(|p| p.into_inner()).live.get(id)?.upgrade()
    }

    /// Keeps `def`, or gives the copy that is already there.
    pub fn intern(self: &Arc<Self>, mut def: StmtDef) -> Arc<StmtDef> {
        let mut m = self.map.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(existing) = m.live.get(&def.id).and_then(Weak::upgrade) {
            // `def` has no home yet: dropping it here does not lock the map again.
            return existing;
        }
        def.home = Some(Arc::downgrade(self));
        // Entries go with their definitions; a sweep is only a net.
        if m.live.len() >= 2 * m.swept.max(64) {
            m.live.retain(|_, w| w.strong_count() > 0);
            m.swept = m.live.len();
        }
        let def = Arc::new(def);
        m.live.insert(def.id, Arc::downgrade(&def));
        def
    }

    pub fn len(&self) -> usize {
        self.map.lock().unwrap_or_else(|p| p.into_inner()).live.values().filter(|w| w.strong_count() > 0).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A client's named statements.
#[derive(Debug, Default)]
pub struct ClientStatements {
    map: HashMap<Box<[u8]>, Arc<StmtDef>>,
    /// What the names take, counted in the router's budget for what stays (crate::budget); the
    /// definitions are the database's.
    bytes: usize,
    /// The longest [`StmtDef::parse_len`] of those it has or had.
    longest: usize,
}

/// What a name takes: the name and its map entry with the `Arc` at the map's lowest load.
fn cost(name: &[u8], _def: &StmtDef) -> usize {
    allocated(name.len()) + 2 * (size_of::<Box<[u8]>>() + size_of::<Arc<StmtDef>>() + 1)
}

impl ClientStatements {
    /// The bytes the definitions take.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// No `Parse` of one of its statements is longer.
    pub fn longest(&self) -> usize {
        self.longest
    }

    fn put(&mut self, name: &[u8], def: Arc<StmtDef>) -> Option<Arc<StmtDef>> {
        self.bytes += cost(name, &def);
        self.longest = self.longest.max(def.parse_len());
        let previous = self.map.insert(name.into(), def);
        if let Some(p) = &previous {
            self.bytes -= cost(name, p);
        }
        previous
    }

    pub fn get(&self, name: &[u8]) -> Option<&Arc<StmtDef>> {
        self.map.get(name)
    }

    /// Inserts or replaces; returns the previous definition.
    pub fn insert(&mut self, name: &[u8], def: Arc<StmtDef>) -> Option<Arc<StmtDef>> {
        self.put(name, def)
    }

    pub fn remove(&mut self, name: &[u8]) -> Option<Arc<StmtDef>> {
        let previous = self.map.remove(name);
        if let Some(p) = &previous {
            self.bytes -= cost(name, p);
        }
        previous
    }

    /// Puts back what an undone `insert`/`remove` changed.
    pub fn restore(&mut self, name: &[u8], previous: Option<Arc<StmtDef>>) {
        match previous {
            Some(def) => {
                self.put(name, def);
            }
            None => {
                self.remove(name);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.bytes = 0;
        self.longest = 0;
    }
}

/// What a text does with the locks that Postgres keeps for a session (`pg_advisory_lock`). They
/// outlive their transaction, and belong to the server connection.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Locks {
    #[default]
    None,
    GivesBack,
    Takes,
}

impl Locks {
    /// By the names of Postgres's functions. A lock that a function of the database takes is not
    /// seen.
    pub fn of(query: &[u8]) -> Self {
        let is = |at: usize, word: &[u8]| {
            query.get(at..at + word.len()).is_some_and(|found| found.eq_ignore_ascii_case(word))
        };
        let mut found = Self::None;
        for at in memchr::memchr_iter(b'_', query) {
            if at < 8 || !is(at - 8, b"advisory") {
                continue;
            }
            if is(at + 1, b"lock") {
                return Self::Takes;
            }
            if is(at + 1, b"unlock") {
                found = Self::GivesBack;
            }
        }
        found
    }
}

/// Which statement without a name: the number of its session, and how many that one had made.
pub type UnnamedId = (u64, u64);

/// A client's statement without a name.
#[derive(Debug, Default)]
pub struct Unnamed {
    session: u64,
    made: u64,
    /// It has one: no text and no `Close` has ended it.
    is: bool,
    /// For a server connection that does not have it. A statement that is bound in its own batch
    /// needs none.
    copy: Option<Arc<StmtDef>>,
    locks: Locks,
}

impl Unnamed {
    pub fn of(session: u64) -> Self {
        Self { session, ..Self::default() }
    }

    /// The client makes a new one.
    pub fn new_one(&mut self, copy: Option<Arc<StmtDef>>, locks: Locks) -> UnnamedId {
        self.made += 1;
        self.is = true;
        self.copy = copy;
        self.locks = locks;
        (self.session, self.made)
    }

    pub fn id(&self) -> Option<UnnamedId> {
        self.is.then_some((self.session, self.made))
    }

    pub fn copy(&self) -> Option<&Arc<StmtDef>> {
        self.copy.as_ref()
    }

    pub fn locks(&self) -> Locks {
        self.locks
    }

    pub fn ends(&mut self) {
        self.is = false;
        self.copy = None;
    }
}

/// Statements prepared on one server connection.
#[derive(Debug, Default)]
pub struct ServerStatements {
    /// id → last use (a per-connection counter).
    map: HashMap<StmtId, u64>,
    clock: u64,
    /// Clock value at the start of the current batch (last `Sync`).
    batch_start: u64,
}

impl ServerStatements {
    pub fn contains(&self, id: &StmtId) -> bool {
        self.map.contains_key(id)
    }

    /// Marks `id` as used (present or about to be prepared).
    pub fn touch(&mut self, id: StmtId) {
        self.clock += 1;
        self.map.insert(id, self.clock);
    }

    /// Marks `id` as used if it is present, and says whether it is.
    pub fn touch_present(&mut self, id: &StmtId) -> bool {
        let Some(used) = self.map.get_mut(id) else { return false };
        self.clock += 1;
        *used = self.clock;
        true
    }

    pub fn remove(&mut self, id: &StmtId) {
        self.map.remove(id);
    }

    /// Starts a new batch: statements touched from now on are protected
    /// from eviction until the next call.
    pub fn new_batch(&mut self) {
        self.batch_start = self.clock;
    }

    /// The least recently used statement not used by the current batch,
    /// if the set holds `cap` or more statements.
    pub fn eviction_candidate(&self, cap: usize) -> Option<StmtId> {
        if self.map.len() < cap {
            return None;
        }
        self.map.iter().filter(|(_, used)| **used <= self.batch_start).min_by_key(|(_, used)| **used).map(|(id, _)| *id)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// After `DISCARD ALL` / `DEALLOCATE ALL`.
    pub fn clear(&mut self) {
        self.map.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_text_that_takes_a_lock_of_its_session_is_known() {
        for (query, locks) in [
            ("SELECT pg_advisory_lock($1)", Locks::Takes),
            ("select PG_TRY_ADVISORY_LOCK(1, 2)", Locks::Takes),
            ("SELECT pg_advisory_lock_shared(1)", Locks::Takes),
            ("SELECT pg_advisory_unlock(1), pg_advisory_lock(2)", Locks::Takes),
            ("SELECT pg_advisory_unlock_all()", Locks::GivesBack),
            ("SELECT pg_advisory_unlock_shared(1) FROM a_b_c", Locks::GivesBack),
            // They end with their transaction.
            ("SELECT pg_advisory_xact_lock(1), pg_try_advisory_xact_lock_shared(2)", Locks::None),
            ("SELECT created_at FROM advisory_board", Locks::None),
            ("_ advisory_", Locks::None),
            ("", Locks::None),
        ] {
            assert_eq!(Locks::of(query.as_bytes()), locks, "{query}");
        }
    }

    #[test]
    fn ids_depend_on_query_types_and_search_path() {
        let a = StmtDef::new(b"select 1", b"\0\0", b"public");
        let b = StmtDef::new(b"select 1", b"\0\0", b"public");
        assert_eq!(a.id, b.id);
        assert_ne!(a.id, StmtDef::new(b"select 2", b"\0\0", b"public").id);
        assert_ne!(a.id, StmtDef::new(b"select 1", b"\0\x01\0\0\0\x17", b"public").id);
        assert_ne!(a.id, StmtDef::new(b"select 1", b"\0\0", b"other").id);
        // Length prefixes keep field boundaries unambiguous.
        assert_ne!(StmtDef::new(b"ab", b"c", b"").id, StmtDef::new(b"a", b"bc", b"").id);
    }

    #[test]
    fn a_clients_statements_are_counted_in_bytes() {
        let mut c = ClientStatements::default();
        let big = Arc::new(StmtDef::new(&[b'x'; 1000], b"\0\0", b""));
        let small = Arc::new(StmtDef::new(b"select 1", b"\0\0", b""));
        // Names only: the definitions are the database's.
        let name = |len: usize| cost(&vec![b'n'; len], &big);
        assert!((60..=90).contains(&name(1)), "{}", name(1));
        c.insert(b"a", big.clone());
        assert_eq!(c.bytes(), name(1));
        let previous = c.insert(b"a", small.clone());
        assert_eq!(c.bytes(), name(1));
        c.restore(b"a", previous);
        assert_eq!(c.bytes(), name(1));
        c.insert(b"bb", small);
        c.remove(b"a");
        c.restore(b"c", None);
        assert_eq!(c.bytes(), name(2));
        c.clear();
        assert_eq!(c.bytes(), 0);
    }

    #[test]
    fn a_database_keeps_one_copy_of_a_definition() {
        let defs = Arc::new(Definitions::default());
        let a = defs.intern(StmtDef::new(b"select 1", b"\0\0", b"public"));
        let b = defs.intern(StmtDef::new(b"select 1", b"\0\0", b"public"));
        assert!(Arc::ptr_eq(&a, &b));
        assert!(defs.get(&a.id).is_some());
        assert_eq!(defs.len(), 1);
        let id = a.id;
        drop((a, b));
        assert!(defs.get(&id).is_none(), "the copy goes with the last client");
        assert!(defs.is_empty());
        // A definition takes its entry with it.
        assert!(defs.map.lock().unwrap().live.is_empty());
        for i in 0..1000u32 {
            drop(defs.intern(StmtDef::new(&i.to_be_bytes(), b"\0\0", b"")));
        }
        assert!(defs.map.lock().unwrap().live.is_empty());
        // Not the entry of a newer copy.
        let old = defs.intern(StmtDef::new(b"select 2", b"\0\0", b""));
        let id = old.id;
        defs.map.lock().unwrap().live.remove(&id);
        let new = defs.intern(StmtDef::new(b"select 2", b"\0\0", b""));
        drop(old);
        assert!(defs.get(&id).is_some_and(|d| Arc::ptr_eq(&d, &new)));
    }

    #[test]
    fn a_definition_costs_what_it_takes() {
        let small = StmtDef::cost(b"select 1", b"\0\0");
        assert!((250..=320).contains(&small), "{small}");
        assert!(StmtDef::cost(&[0; 60 << 10], b"\0\0") > (60 << 10) * 9 / 8);
    }

    #[test]
    fn server_names_are_short_and_stable() {
        let def = StmtDef::new(b"select 1", b"\0\0", b"");
        let name = def.server_name();
        assert_eq!(name.len(), 44);
        assert!(name.starts_with(b"oxr_"));
        assert!(name[4..].iter().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(name, server_name(&def.id));
    }

    #[test]
    fn client_statements_undo() {
        let mut c = ClientStatements::default();
        let d1 = Arc::new(StmtDef::new(b"q1", b"\0\0", b""));
        let d2 = Arc::new(StmtDef::new(b"q2", b"\0\0", b""));
        assert!(c.insert(b"s", d1.clone()).is_none());
        let prev = c.insert(b"s", d2.clone());
        assert_eq!(prev.as_ref(), Some(&d1));
        c.restore(b"s", prev);
        assert_eq!(c.get(b"s"), Some(&d1));
        c.restore(b"s", None);
        assert!(c.get(b"s").is_none());
        assert!(c.is_empty());
    }

    #[test]
    fn eviction_spares_the_current_batch() {
        let mut s = ServerStatements::default();
        let ids: Vec<StmtId> = (0u8..4).map(|i| [i; ID_LEN]).collect();
        for id in &ids[..3] {
            s.touch(*id);
        }
        assert_eq!(s.eviction_candidate(4), None);
        assert_eq!(s.eviction_candidate(3), None, "all three belong to the current batch");
        s.new_batch();
        s.touch(ids[0]);
        s.touch(ids[3]);
        // ids[1] is the least recently used outside the batch.
        assert_eq!(s.eviction_candidate(3), Some(ids[1]));
        s.remove(&ids[1]);
        assert_eq!(s.eviction_candidate(3), Some(ids[2]));
        s.clear();
        assert!(s.is_empty());
    }
}
