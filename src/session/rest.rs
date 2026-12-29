//! An app's session that rests.
//!
//! An app's login has session mode: its server connection is its own until it goes, as if there
//! were no router. Most apps hold more connections than they use, though, and each is a process of
//! Postgres's with caches of its own: 1.7 MiB when it is new, 3.4 MiB once it has worked with 40
//! tables. So a session that has been quiet for a while
//! ([`crate::config::Config::app_rest_after`]) gives its server connection back to the pool
//! ([`rest`]). With the client's next message it takes one again ([`wake`]) and makes it what the
//! last one was, before anything of that message goes on.
//!
//! What the session would leave on the server connection is asked of Postgres, not guessed from
//! what the client sent ([`LOOK`]):
//!
//! * its settings and its prepared statements are written down and made again;
//! * a session that listens, runs as another role, or holds an advisory lock, a cursor or a
//!   temporary object keeps its connection.
//!
//! For some things Postgres has no view:
//!
//! * settings of an app's own (`app.tenant`), which `pg_settings` leaves out;
//! * the seed of `random()`, and what `currval` and `lastval` say;
//! * the process id, once somebody has asked for it.
//!
//! The router finds them in the texts that pass ([`Words`]): that session keeps its connection. So
//! does one that calls a function which runs a text it is given, such as `query_to_xml($1, …)`: the
//! values of parameters are not read. If the database has a function of its own that may do such a
//! thing, no text says so, and all its sessions keep theirs ([`Code`]). A false alarm costs memory
//! and nothing else.
//!
//! The statement without a name is in no view either: the router keeps a copy of its text.
//! Connections of `dblink`, `%_SHARED` of PL/Perl and their like need extensions that the image
//! does not have.

use std::hash::{DefaultHasher, Hasher};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::{BufMut, BytesMut};
use tokio::io::AsyncWriteExt;

use super::pump::{ClientIo, DefinitionStore, Pump};
use super::tracker::statement_name;
use super::{CANCEL_FENCE_TIMEOUT, Ended, RESET_TIMEOUT};
use super::{acquire_error, fatal, fatal_fields, killed, run_internal, unless_killed};
use crate::budget::Share;
use crate::cancel::{CancelTarget, ClientCancel};
use crate::params::{self, ParamMap};
use crate::pool::{AcquireError, Code, DbPool, SessionCtl};
use crate::prepared::{StmtDef, statement_id};
use crate::protocol::backend::{self, ErrorFields};
use crate::protocol::{self as proto, ProtocolError, Reader, frontend, put_cstr, put_message};
use crate::router::Router;
use crate::server::ServerConn;

/// The name of what the router prepares of its own.
const OWN: &[u8] = b"oxarium look";

/// Whether the code in the database can leave something that no view shows, or change code without a
/// text that says so. In a view, a default or a policy a function is its number ([`HIDING`]); each of
/// them is unpacked once.
macro_rules! code_hides {
    () => {
        r#"(EXISTS (SELECT FROM pg_catalog.pg_proc WHERE oid >= 16384
      AND CASE WHEN prosqlbody IS NULL THEN prosrc ELSE pg_catalog.pg_get_function_sqlbody(oid) END
        ~* $oxr$(?x)\m(set_config|setseed|pg_backend_pid|currval|lastval|execute|create|alter|drop
            |query_to_xml\w*|ts_stat|ts_rewrite|crosstab\w*|connectby\w*)\M
          |\mset\s+(session\s+)?(seed\M|("[^"]*"|[[:alnum:]_$]+)\s*[.]|"[^"]*[.])$oxr$)
    OR EXISTS (SELECT FROM (SELECT packed OPERATOR(pg_catalog.||) '' AS tree FROM (
        SELECT ev_action::pg_catalog.text FROM pg_catalog.pg_rewrite WHERE oid >= 16384
        UNION ALL SELECT ev_qual::pg_catalog.text FROM pg_catalog.pg_rewrite WHERE oid >= 16384
        UNION ALL SELECT adbin::pg_catalog.text FROM pg_catalog.pg_attrdef
        UNION ALL SELECT polqual::pg_catalog.text FROM pg_catalog.pg_policy
        UNION ALL SELECT polwithcheck::pg_catalog.text FROM pg_catalog.pg_policy
        UNION ALL SELECT conbin::pg_catalog.text FROM pg_catalog.pg_constraint WHERE oid >= 16384
        UNION ALL SELECT tgqual::pg_catalog.text FROM pg_catalog.pg_trigger WHERE oid >= 16384
        UNION ALL SELECT typdefaultbin::pg_catalog.text FROM pg_catalog.pg_type WHERE oid >= 16384
        UNION ALL SELECT proargdefaults::pg_catalog.text FROM pg_catalog.pg_proc WHERE oid >= 16384
      ) AS found (packed) WHERE packed IS NOT NULL OFFSET 0) AS trees
      WHERE pg_catalog.strpos(tree, ':funcid 2078 ') > 0 OR pg_catalog.strpos(tree, ':funcid 1599 ') > 0
        OR pg_catalog.strpos(tree, ':funcid 2026 ') > 0 OR pg_catalog.strpos(tree, ':funcid 1575 ') > 0
        OR pg_catalog.strpos(tree, ':funcid 2559 ') > 0 OR pg_catalog.strpos(tree, ':funcid 2924 ') > 0
        OR pg_catalog.strpos(tree, ':funcid 2927 ') > 0 OR pg_catalog.strpos(tree, ':funcid 2930 ') > 0
        OR pg_catalog.strpos(tree, ':funcid 3685 ') > 0 OR pg_catalog.strpos(tree, ':funcid 3689 ') > 0
        OR pg_catalog.strpos(tree, ':funcid 3690 ') > 0))"#
    };
}

/// The question of [`know_the_code`]. Its answer is a row as [`LOOK`] has them.
const CODE: &str = concat!(
    "/* oxarium: what the code of this database may hide */ SELECT 'session', CASE WHEN ",
    code_hides!(),
    " THEN 'never' ELSE 'rests' END, NULL, NULL"
);

/// What the session would leave on its server connection. One row says whether it rests; if so, its
/// settings and its prepared statements follow, in the order they were made: 1,000 statements,
/// 512 KiB of them and 8 KiB of settings at most.
///
/// * It asks for the code once more: somebody may have changed it past this router.
/// * A setting whose name has a dot belongs to an extension: on a server connection that has not
///   loaded it yet, it would be one of those that `pg_settings` leaves out.
const LOOK: &str = concat!(
    r#"/* oxarium: what this session would leave behind */
WITH settings AS MATERIALIZED (SELECT name, setting FROM pg_catalog.pg_settings
  WHERE source = 'session'
    AND name NOT IN ('transaction_isolation', 'transaction_read_only', 'transaction_deferrable')),
statements AS MATERIALIZED (SELECT name, statement, from_sql, prepare_time,
    pg_catalog.array_to_string(parameter_types::pg_catalog.oid[], ' ') AS types
  FROM pg_catalog.pg_prepared_statements WHERE name <> 'oxarium look'),
verdict AS MATERIALIZED (SELECT CASE
  WHEN "#,
    code_hides!(),
    r#"
  THEN 'never'
  WHEN pg_catalog.current_setting('client_encoding') <> 'UTF8'
    OR pg_catalog.current_setting('standard_conforming_strings') <> 'on'
    OR current_user <> session_user
    OR pg_catalog.current_setting('role') <> 'none'
    OR EXISTS (SELECT FROM settings WHERE pg_catalog.strpos(name, '.') > 0)
    OR (SELECT pg_catalog.sum(pg_catalog.octet_length(setting)) > 8192 FROM settings) IS TRUE
    OR EXISTS (SELECT FROM statements WHERE from_sql
      OR pg_catalog.octet_length(statement) + pg_catalog.octet_length(types) > 49152)
    OR (SELECT pg_catalog.count(*) > 1000
      OR pg_catalog.sum(pg_catalog.octet_length(statement)) > 524288 FROM statements) IS TRUE
    OR EXISTS (SELECT FROM pg_catalog.pg_listening_channels())
    OR EXISTS (SELECT FROM pg_catalog.pg_cursors WHERE name <> '')
    OR EXISTS (SELECT FROM pg_catalog.pg_locks
      WHERE locktype = 'advisory' AND pid = pg_catalog.pg_backend_pid())
    OR EXISTS (SELECT FROM pg_catalog.pg_depend
      WHERE refclassid = 'pg_catalog.pg_namespace'::pg_catalog.regclass
        AND refobjid = pg_catalog.pg_my_temp_schema())
  THEN 'stays'
  ELSE 'rests' END AS it)
SELECT kind, name, value, types FROM (
  SELECT 'session' AS kind, it AS name, NULL AS value, NULL AS types,
    NULL::pg_catalog.timestamptz AS made FROM verdict
  UNION ALL SELECT 'setting', name, setting, NULL, NULL FROM verdict, settings WHERE it = 'rests'
  UNION ALL SELECT 'statement', name, statement, types, prepare_time FROM verdict, statements WHERE it = 'rests'
) AS found ORDER BY made NULLS FIRST"#
);

/// How long a look may take. Usually it is a few milliseconds; a table that somebody has locked, or
/// a machine that is busy, must not keep the client's next message waiting.
const LOOK_FOR: Duration = Duration::from_secs(1);

/// A statement waits this long for a table that somebody has locked, when it is described or made
/// again; and the client's own time limit is for its own statements.
const LOCKED_FOR: &str = "SELECT pg_catalog.set_config('lock_timeout', '50ms', true), \
    pg_catalog.set_config('statement_timeout', '0', true)";

/// No more goes to the server at once: it has room for that much while its answers wait.
const AT_ONCE: usize = 16 << 10;

/// The largest message in an answer to the router: a description of Postgres's 1,664 columns.
const LONGEST_ANSWER: usize = 1 << 20;

/// The copy of the statement without a name takes this much of a session for nothing, and with a
/// share of what stays (crate::budget) up to [`KEPT_AT_MOST`].
const KEPT_FREE: usize = 2 << 10;
const KEPT_AT_MOST: usize = 48 << 10;

/// What Postgres says of a prepared statement that it does not have.
const NO_STATEMENT: &str = "26000";
/// … and of a connection for which there is no place.
const NO_PLACE: &str = "53300";

/// The functions whose traces no view shows (`set_config`, `setseed`, `pg_backend_pid`, `currval`,
/// `lastval`), and those that run a text (`query_to_xml`, `query_to_xmlschema`,
/// `query_to_xml_and_xmlschema`, `ts_rewrite`, `ts_stat`).
const HIDING: [u32; 11] = [2078, 1599, 2026, 1575, 2559, 2924, 2927, 2930, 3685, 3689, 3690];

/// Whether one of these settings, which a client asked for at its startup, is in no view
/// afterwards.
pub fn hidden(settings: &[(String, String)]) -> bool {
    settings.iter().any(|(name, _)| name.contains('.') || name.eq_ignore_ascii_case("seed"))
}

/// The client's statement without a name.
#[derive(Debug, Default, PartialEq, Eq)]
enum Unnamed {
    #[default]
    None,
    /// Its text is in [`Rest::kept`], and its parameters' types from here on.
    Text(usize),
    /// It has been through a rest.
    Def(Arc<StmtDef>),
    /// There may be one, and the router has no copy of it.
    Unsure,
}

/// Where in a message that streams the router is.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Streaming {
    #[default]
    No,
    /// At the name of a `Parse`, and in it.
    Name,
    Named,
    Text,
    /// At a function's number.
    Call,
}

/// What the router knows of a session that may rest.
pub struct Rest {
    store: DefinitionStore,
    code: Arc<Code>,
    words: Words,
    streaming: Streaming,
    /// Something of it is in no view of Postgres's.
    stays: bool,
    /// A text of it may have changed the defaults of its role or its database.
    pub(super) defaults: bool,
    unnamed: Unnamed,
    kept: Vec<u8>,
    kept_share: Option<Share>,
    /// Statements that the client has and the server has not: they could not be made again as they
    /// were.
    lost: Vec<Box<[u8]>>,
    /// While it rests.
    away: Option<Box<Away>>,
}

/// What a session that rests gets back.
#[derive(Default)]
struct Away {
    /// The query that sets its settings.
    settings: Option<String>,
    /// The parameters as the client heard them last.
    reported: ParamMap,
    /// In the order they were made, the one without a name last.
    statements: Vec<Kept>,
    _share: Option<Share>,
}

/// A prepared statement of a session that rests.
struct Kept {
    name: Box<[u8]>,
    def: Arc<StmtDef>,
    /// What its answers look like ([`shape`]).
    shape: u64,
}

impl Rest {
    /// `stays`: it never rests, and its texts are read for what they say of the database's code.
    pub fn new(store: DefinitionStore, code: Arc<Code>, stays: bool) -> Self {
        Self {
            store,
            code,
            words: Words::default(),
            streaming: Streaming::No,
            stays,
            defaults: false,
            unnamed: Unnamed::None,
            kept: Vec::new(),
            kept_share: None,
            lost: Vec::new(),
            away: None,
        }
    }

    /// It keeps its server connection until it goes.
    pub fn stays(&self) -> bool {
        self.stays || self.code.hides()
    }

    /// A message of the client's that goes to the server whole. `escapes`: a backslash escapes in
    /// `'…'` (`standard_conforming_strings` is off).
    pub fn saw(&mut self, tag: u8, body: &[u8], escapes: bool) {
        self.text_ends();
        let text = match tag {
            frontend::QUERY => {
                self.unnamed_ends();
                body.strip_suffix(&[0]).unwrap_or(body)
            }
            frontend::PARSE => {
                // The tracker answers one that is broken.
                let Ok(p) = frontend::parse_parse(body) else { return };
                if p.name.is_empty() {
                    self.keep(p.query, p.param_types);
                }
                self.no_longer_lost(p.name);
                p.query
            }
            frontend::CLOSE => {
                if let Ok(t) = frontend::parse_target(body)
                    && t.kind == b'S'
                {
                    if t.name.is_empty() {
                        self.unnamed_ends();
                    }
                    self.no_longer_lost(t.name);
                }
                return;
            }
            frontend::FUNCTION_CALL => return self.calls(body),
            _ => return,
        };
        self.words.read(text, true, escapes);
        self.streaming = Streaming::Text;
        self.text_ends();
    }

    /// A message too long to hold begins to stream; [`Self::passes`] gets its body.
    pub fn streams(&mut self, tag: u8) {
        self.text_ends();
        self.streaming = match tag {
            frontend::QUERY => {
                self.unnamed_ends();
                Streaming::Text
            }
            frontend::PARSE => Streaming::Name,
            frontend::FUNCTION_CALL => Streaming::Call,
            _ => Streaming::No,
        };
    }

    /// The next part of a message that streams, from its body on.
    pub fn passes(&mut self, mut part: &[u8], escapes: bool) {
        if part.is_empty() {
            return;
        }
        if self.streaming == Streaming::Call {
            self.calls(part);
            self.streaming = Streaming::No;
        }
        if matches!(self.streaming, Streaming::Name | Streaming::Named) {
            let Some(end) = part.iter().position(|b| *b == 0) else {
                self.streaming = Streaming::Named;
                return;
            };
            if end == 0 && self.streaming == Streaming::Name {
                self.forget();
                self.unnamed = Unnamed::Unsure;
            }
            part = &part[end + 1..];
            self.streaming = Streaming::Text;
        }
        if self.streaming == Streaming::Text {
            let end = part.iter().position(|b| *b == 0);
            self.words.read(&part[..end.unwrap_or(part.len())], false, escapes);
            if end.is_some() {
                self.text_ends();
            }
        }
    }

    /// The text that passes is over, if there is one.
    fn text_ends(&mut self) {
        if std::mem::take(&mut self.streaming) != Streaming::Text {
            return;
        }
        let read = self.words.end();
        if read.changes_code {
            self.code.changes(read.code_hides);
        }
        self.defaults |= read.defaults;
        if read.hides {
            self.keeps_its_connection();
        }
    }

    /// Something of the session is in no view, and nothing else of it has to be known any more.
    fn keeps_its_connection(&mut self) {
        self.stays = true;
        self.forget();
        self.unnamed = Unnamed::Unsure;
    }

    /// An error on its way to the client. `Some`: what it hears instead. A statement that could
    /// not be made again as it was is not there; Postgres would have said that its result has
    /// changed, and drivers know that word: they prepare it again.
    pub fn failed(&mut self, body: &[u8]) -> Option<BytesMut> {
        // What came after the message that failed was skipped: the last `Parse` too, perhaps.
        self.unnamed_ends();
        if self.lost.is_empty() {
            return None;
        }
        let e = backend::parse_error(body).ok()?;
        let named = |name: &[u8]| match name {
            b"" => e.message.starts_with("unnamed "),
            name => e.message.contains(&format!("\"{}\"", String::from_utf8_lossy(name))),
        };
        if e.code != NO_STATEMENT || !self.lost.iter().any(|name| named(name)) {
            return None;
        }
        let mut msg = BytesMut::new();
        put_message(&mut msg, backend::ERROR_RESPONSE, |b| {
            for (field, value) in [
                (b'S', "ERROR"),
                (b'V', "ERROR"),
                (b'C', "0A000"),
                (b'M', "cached plan must not change result type"),
                (b'R', "RevalidateCachedQuery"),
            ] {
                b.put_u8(field);
                put_cstr(b, value.as_bytes());
            }
            b.put_u8(0);
        });
        Some(msg)
    }

    /// A function call by number; `body` is at least its beginning.
    fn calls(&mut self, body: &[u8]) {
        if Reader::new(body).u32().map_or(true, |function| HIDING.contains(&function)) {
            self.keeps_its_connection();
        }
    }

    fn no_longer_lost(&mut self, name: &[u8]) {
        self.lost.retain(|lost| **lost != *statement_name(name));
    }

    /// Whether there still is a statement without a name, Postgres says at the next look.
    fn unnamed_ends(&mut self) {
        if self.unnamed != Unnamed::None {
            self.forget();
            self.unnamed = Unnamed::Unsure;
        }
    }

    fn forget(&mut self) {
        self.kept = Vec::new();
        self.kept_share = None;
    }

    /// Keeps a copy of the statement without a name.
    fn keep(&mut self, query: &[u8], param_types: &[u8]) {
        let bytes = query.len() + param_types.len();
        self.kept = Vec::new();
        self.unnamed = Unnamed::Unsure;
        if self.stays() {
            return;
        }
        if bytes <= KEPT_FREE || bytes > KEPT_AT_MOST {
            self.kept_share = None;
        } else if self.kept_share.as_ref().is_none_or(|s| s.bytes() < bytes || s.bytes() > 4 * bytes) {
            self.kept_share = None;
            self.kept_share = self.store.share(bytes.next_multiple_of(4 << 10));
        }
        if bytes > KEPT_FREE && self.kept_share.is_none() {
            return;
        }
        self.kept.reserve_exact(bytes);
        self.kept.extend_from_slice(query);
        self.kept.extend_from_slice(param_types);
        self.unnamed = Unnamed::Text(query.len());
    }

    /// The statement without a name as one of the database's definitions. `None`: the router has no
    /// copy of it, or no memory.
    fn unnamed_definition(&mut self) -> Option<Arc<StmtDef>> {
        let def = match &self.unnamed {
            Unnamed::None | Unnamed::Unsure => return None,
            Unnamed::Def(def) => return Some(def.clone()),
            Unnamed::Text(types_at) => {
                let (query, types) = self.kept.split_at_checked(*types_at)?;
                self.store.definition(query, types, b"")?
            }
        };
        self.forget();
        self.unnamed = Unnamed::Def(def.clone());
        Some(def)
    }

    /// Asks Postgres what the session would leave on `conn` and writes it down, within [`LOOK_FOR`].
    /// `Ok(None)`: the session keeps the connection, which is as it was. `Err`: it is unusable.
    /// What the server tells the client meanwhile goes to `out`.
    async fn write_down(&mut self, conn: &mut ServerConn, out: &mut BytesMut) -> Result<Option<Away>, ()> {
        let busy = conn.cancel.clone();
        in_time(&busy, self.look(conn, out, Instant::now() + LOOK_FOR)).await
    }

    async fn look(&mut self, conn: &mut ServerConn, out: &mut BytesMut, until: Instant) -> Result<Option<Away>, ()> {
        let mut ask = BytesMut::new();
        put_own(&mut ask, LOOK);
        put_message(&mut ask, frontend::SYNC, |_| {});
        let (mut left, store) = (Left::default(), &self.store);
        let said = answers(conn, &ask, out, |row| left.row(row, store)).await?;
        if let Some(e) = said.error {
            tracing::debug!(code = %e.code, error = %e.message, "Postgres did not say what a session leaves");
            return Ok(None);
        }
        match left.verdict {
            Some(Verdict::Rests) => self.code.said(Some(true)),
            Some(Verdict::Never) => self.code.said(Some(false)),
            Some(Verdict::Stays) | None => {}
        }
        if left.verdict != Some(Verdict::Rests) || !self.code.is_plain() {
            return Ok(None);
        }
        let Ok(settings) = params::set_statement(&left.settings) else { return Ok(None) };
        let mut statements = left.statements;
        let mut done = 0;
        while let Some(todo) = statements.get_mut(done..).filter(|s| !s.is_empty()) {
            if Instant::now() > until {
                return Ok(None);
            }
            let put = |b: &mut BytesMut, s: &Kept| frontend::put_target(b, frontend::DESCRIBE, b'S', &s.name);
            let said = describe(conn, todo, out, put).await?;
            // One that Postgres would refuse by now is the client's to hear about.
            if said.error.is_some() || said.shapes.is_empty() {
                return Ok(None);
            }
            for (statement, shape) in todo.iter_mut().zip(&said.shapes) {
                statement.shape = *shape;
            }
            done += said.shapes.len();
        }
        if self.unnamed != Unnamed::None {
            if Instant::now() > until {
                return Ok(None);
            }
            let put = |b: &mut BytesMut, _: &()| frontend::put_target(b, frontend::DESCRIBE, b'S', b"");
            let said = describe(conn, &[()], out, put).await?;
            match (said.shapes.first(), said.error) {
                (Some(shape), _) => {
                    let Some(def) = self.unnamed_definition() else { return Ok(None) };
                    statements.push(Kept { name: Box::default(), def, shape: *shape });
                }
                // There is none.
                (None, Some(e)) if e.code == NO_STATEMENT => {
                    self.forget();
                    self.unnamed = Unnamed::None;
                }
                (None, _) => return Ok(None),
            }
        }
        let bytes: usize = statements.iter().map(|s| size_of::<Kept>() + s.name.len() + 16).sum();
        let share = if bytes > 0 { self.store.share(bytes) } else { None };
        if bytes > 0 && share.is_none() {
            return Ok(None);
        }
        Ok(Some(Away { settings, reported: conn.state.params.clone(), statements, _share: share }))
    }
}

/// Asks Postgres about the code in the database of `conn`, if nothing is known of it. `Err`: the
/// connection is unusable.
pub(super) async fn know_the_code(conn: &mut ServerConn, code: &Code) -> Result<(), ()> {
    if !code.is_unknown() {
        return Ok(());
    }
    let mut ask = BytesMut::new();
    put_own(&mut ask, CODE);
    put_message(&mut ask, frontend::SYNC, |_| {});
    let (mut said, mut out) = (None, BytesMut::new());
    let busy = conn.cancel.clone();
    in_time(&busy, answers(conn, &ask, &mut out, |row| said = verdict(row))).await?;
    code.said(said.map(|said| said == Verdict::Rests));
    Ok(())
}

/// What outlives a transaction although it belongs to the server connection. A row: there is some.
const HOLDS: &str = "/* oxarium: whether this session holds a lock or listens */ SELECT 1 \
    WHERE EXISTS (SELECT FROM pg_catalog.pg_locks \
      WHERE locktype = 'advisory' AND pid = pg_catalog.pg_backend_pid()) \
    OR EXISTS (SELECT FROM pg_catalog.pg_listening_channels())";

/// A client in transaction mode may hold a lock of its session, or listen to a channel. If it does, it
/// keeps the server connection, as a session, until it has given that back. `Some`: it has ended.
pub async fn holds_on<C: ClientIo>(pool: &DbPool, pump: &mut Pump<C>) -> Option<Ended> {
    let conn = pump.server.as_mut()?;
    let mut ask = BytesMut::new();
    put_own(&mut ask, HOLDS);
    put_message(&mut ask, frontend::SYNC, |_| {});
    let (busy, mut holds) = (conn.cancel.clone(), false);
    let Ok(said) = in_time(&busy, answers(conn, &ask, &mut pump.cout, |_| holds = true)).await else {
        fatal(&mut pump.client, &mut pump.cout, "08006", "server connection lost").await;
        return Some(Ended::Server);
    };
    // Where Postgres did not say, it may.
    if holds || said.error.is_some() {
        if let Err(full) = pool.keep(conn).await {
            let (code, message) = acquire_error(&full);
            fatal(&mut pump.client, &mut pump.cout, &code, &message).await;
            return Some(Ended::Error);
        }
        // No transaction of its own is measured or counted from here on.
        (pump.attached_at, pump.traffic) = (None, None);
        pump.tracker.holds_on = true;
    } else {
        pump.tracker.holds_on = false;
    }
    pump.tracker.unsure = false;
    None
}

/// Waits for a question to Postgres on the connection of `busy` for [`LOOK_FOR`], then calls it
/// off. `Err`: the connection is unusable.
async fn in_time<T>(busy: &CancelTarget, asking: impl Future<Output = Result<T, ()>>) -> Result<T, ()> {
    tokio::pin!(asking);
    match tokio::time::timeout(LOOK_FOR, &mut asking).await {
        Ok(said) => said,
        Err(_) => {
            // The step that runs is called off, and it begins no other one.
            let _ = busy.send().await;
            tokio::time::timeout(RESET_TIMEOUT, asking).await.map_err(|_| ())?
        }
    }
}

impl DefinitionStore {
    /// `bytes` of what stays, if they are free.
    fn share(&self, bytes: usize) -> Option<Share> {
        self.budget.try_take(bytes, self.source, &self.database, true)
    }

    /// The database's copy of a statement of a session's own. `None`: no memory for it.
    pub(super) fn definition(&self, query: &[u8], param_types: &[u8], search_path: &[u8]) -> Option<Arc<StmtDef>> {
        let id = statement_id(query, param_types, search_path);
        if let Some(def) = self.definitions.get(&id) {
            return Some(def);
        }
        let share = self.share(StmtDef::cost(query, param_types))?;
        Some(self.definitions.intern(StmtDef::with_id(id, query, param_types, Some(share))))
    }
}

/// What [`LOOK`] says of the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Rests,
    /// It keeps its server connection for now.
    Stays,
    Never,
}

/// What the session leaves, as [`LOOK`] finds it.
#[derive(Default)]
struct Left {
    verdict: Option<Verdict>,
    settings: Vec<(String, String)>,
    statements: Vec<Kept>,
    bytes: usize,
}

impl Left {
    /// A row of [`LOOK`]. One that says something unexpected, or that there is no memory for, lets
    /// the session keep its connection.
    fn row(&mut self, body: &[u8], store: &DefinitionStore) {
        self.bytes += body.len();
        if self.bytes > LONGEST_ANSWER || self.take(body, store).is_none() {
            self.verdict = Some(Verdict::Stays);
        }
    }

    fn take(&mut self, body: &[u8], store: &DefinitionStore) -> Option<()> {
        let [kind, name, value, types] = cells(body)?;
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).ok();
        match kind {
            b"session" => {
                let verdict = verdict(body)?;
                self.verdict.get_or_insert(verdict);
            }
            b"setting" => self.settings.push((text(name)?, text(value)?)),
            b"statement" => {
                let def = store.definition(value, &param_types(types).ok()?, b"")?;
                self.statements.push(Kept { name: name.into(), def, shape: 0 });
            }
            _ => return None,
        }
        Some(())
    }
}

/// The four cells of a row of [`LOOK`]; an empty one for `NULL`.
fn cells(body: &[u8]) -> Option<[&[u8]; 4]> {
    let mut r = Reader::new(body);
    if r.i16() != Ok(4) {
        return None;
    }
    let mut cells = [&b""[..]; 4];
    for cell in &mut cells {
        let len = r.i32().ok()?;
        if len >= 0 {
            *cell = r.bytes(len as usize).ok()?;
        }
    }
    Some(cells)
}

/// The verdict, if that is what a row has.
fn verdict(body: &[u8]) -> Option<Verdict> {
    match cells(body)? {
        [b"session", b"rests", ..] => Some(Verdict::Rests),
        [b"session", b"stays", ..] => Some(Verdict::Stays),
        [b"session", b"never", ..] => Some(Verdict::Never),
        _ => None,
    }
}

/// The types of a statement's parameters (`23 25`) as a `Parse` has them.
fn param_types(numbers: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    const BAD: ProtocolError = ProtocolError("invalid parameter types");
    let numbers = std::str::from_utf8(numbers).map_err(|_| BAD)?;
    let types: Vec<u32> =
        numbers.split_ascii_whitespace().map(str::parse).collect::<Result<_, _>>().map_err(|_| BAD)?;
    let mut out = Vec::with_capacity(2 + 4 * types.len());
    out.extend_from_slice(&u16::try_from(types.len()).map_err(|_| BAD)?.to_be_bytes());
    for t in types {
        out.extend_from_slice(&t.to_be_bytes());
    }
    Ok(out)
}

/// What the answers of a statement look like, from what a `Describe` says: the columns' names and
/// types. Which table a column comes from does not count, as for Postgres.
fn shape(tag: u8, description: &[u8]) -> Result<u64, ProtocolError> {
    let mut hash = DefaultHasher::new();
    hash.write_u8(tag);
    if tag == backend::ROW_DESCRIPTION {
        let mut r = Reader::new(description);
        for _ in 0..r.i16()? {
            hash.write(r.cstr()?);
            hash.write_u8(0);
            r.bytes(6)?;
            hash.write(r.bytes(4)?);
            r.bytes(2)?;
            hash.write(r.bytes(4)?);
            r.bytes(2)?;
        }
    }
    Ok(hash.finish())
}

/// A statement of the router's own, up to its `Sync`: in the extended protocol, because a simple
/// query ends the client's statement without a name.
fn put_own(out: &mut BytesMut, sql: &str) {
    // One that failed half-way is still there.
    frontend::put_target(out, frontend::CLOSE, b'S', OWN);
    frontend::put_parse(out, OWN, sql.as_bytes(), &[0, 0]);
    put_message(out, frontend::BIND, |b| {
        put_cstr(b, b"");
        put_cstr(b, OWN);
        // No parameters, and text.
        b.put_slice(&[0; 6]);
    });
    put_message(out, frontend::EXECUTE, |b| {
        put_cstr(b, b"");
        b.put_u32(0);
    });
    frontend::put_target(out, frontend::CLOSE, b'S', OWN);
}

/// What Postgres answered up to its `ReadyForQuery`.
#[derive(Default)]
struct Said {
    /// Of each statement that was described ([`shape`]).
    shapes: Vec<u64>,
    /// What came after it was skipped.
    error: Option<ErrorFields>,
}

/// Sends `ask`, which ends with a `Sync`, and reads the answer; each row goes to `row`. What the
/// server tells the client meanwhile goes to `out`. `Err`: the connection is unusable.
async fn answers(
    conn: &mut ServerConn,
    ask: &[u8],
    out: &mut BytesMut,
    mut row: impl FnMut(&[u8]),
) -> Result<Said, ()> {
    conn.stream.write_all(ask).await.map_err(|_| ())?;
    let mut said = Said::default();
    loop {
        let header = loop {
            match proto::read_header(&conn.rbuf, LONGEST_ANSWER) {
                Ok(Some(h)) if conn.rbuf.len() >= h.total_len() => break h,
                Ok(_) => conn.read_more().await.map_err(|_| ())?,
                Err(_) => return Err(()),
            }
        };
        let msg = conn.rbuf.split_to(header.total_len());
        let body = &msg[5..];
        match header.tag {
            backend::DATA_ROW => row(body),
            tag @ (backend::ROW_DESCRIPTION | backend::NO_DATA) => {
                said.shapes.push(shape(tag, body).map_err(|_| ())?);
            }
            backend::ERROR_RESPONSE => {
                let e = backend::parse_error(body).map_err(|_| ())?;
                if e.is_fatal() {
                    return Err(());
                }
                said.error = Some(e);
            }
            backend::READY_FOR_QUERY => {
                return if backend::parse_ready(body) == Ok(b'I') { Ok(said) } else { Err(()) };
            }
            backend::PARAMETER_STATUS => {
                let (k, v) = backend::parse_parameter_status(body).map_err(|_| ())?;
                conn.state.params.set(&String::from_utf8_lossy(k), &String::from_utf8_lossy(v));
                out.extend_from_slice(&msg);
            }
            backend::NOTIFICATION_RESPONSE => out.extend_from_slice(&msg),
            backend::PARSE_COMPLETE
            | backend::BIND_COMPLETE
            | backend::CLOSE_COMPLETE
            | backend::COMMAND_COMPLETE
            | backend::PARAMETER_DESCRIPTION
            | backend::NOTICE_RESPONSE => {}
            _ => return Err(()),
        }
    }
}

/// Sends what `put` makes of as many of `items` as go at once, the first in any case, and reads a
/// description of each. If one fails, those behind it are skipped.
async fn describe<T>(
    conn: &mut ServerConn,
    items: &[T],
    out: &mut BytesMut,
    put: impl Fn(&mut BytesMut, &T),
) -> Result<Said, ()> {
    let mut ask = BytesMut::new();
    put_own(&mut ask, LOCKED_FOR);
    let first = ask.len();
    for item in items {
        let before = ask.len();
        put(&mut ask, item);
        if ask.len() > AT_ONCE && before > first {
            ask.truncate(before);
            break;
        }
    }
    put_message(&mut ask, frontend::SYNC, |_| {});
    answers(conn, &ask, out, |_| {}).await
}

/// The session is quiet and was asked to rest: its server connection goes back to the pool, unless
/// it would leave something there that it cannot be given again. `Some`: the session is over.
pub(super) async fn rest<C: ClientIo>(
    pool: &DbPool,
    pump: &mut Pump<C>,
    cancel: &ClientCancel,
    ctl: &SessionCtl,
) -> Option<Ended> {
    let mut rest = pump.rest.take()?;
    let ended = give_back(pool, pump, &mut rest, cancel, ctl).await;
    pump.rest = Some(rest);
    ended
}

async fn give_back<C: ClientIo>(
    pool: &DbPool,
    pump: &mut Pump<C>,
    rest: &mut Rest,
    cancel: &ClientCancel,
    ctl: &SessionCtl,
) -> Option<Ended> {
    let since = Instant::now();
    // A cancel of the client's is for its own queries: from here on it reaches nobody.
    if let Some(target) = cancel.detach()
        && !target.quiesce(CANCEL_FENCE_TIMEOUT).await
    {
        cancel.attach(target);
        ctl.keeps_its_connection();
        return None;
    }
    let mut conn = pump.finish()?;
    let away = match rest.write_down(&mut conn, &mut pump.cout).await {
        Ok(Some(away)) => away,
        Ok(None) => {
            conn.shrink();
            cancel.attach(conn.cancel.clone());
            pump.attach(conn);
            ctl.keeps_its_connection();
            return None;
        }
        Err(()) => {
            // As when it closes under a session that is not using it.
            ctl.attached_gen.store(0, Ordering::Release);
            pool.release(conn, false);
            pool.stats.error();
            fatal(&mut pump.client, &mut pump.cout, "08006", "server connection lost").await;
            return Some(Ended::Server);
        }
    };
    let (statements, took_us) = (away.statements.len(), since.elapsed().as_micros() as u64);
    tracing::debug!(db_ref = %pool.db_ref, role = %conn.role, statements, took_us, "a session rests");
    rest.away = Some(Box::new(away));
    let clean = matches!(run_internal(&mut conn, "DISCARD ALL").await, Ok(Ok(())));
    ctl.attached_gen.store(0, Ordering::Release);
    pool.release(conn, clean);
    None
}

/// How often a session that wakes takes another server connection when one turns out to be closed.
const TRIES: usize = 3;

/// When it asks again after Postgres had no place for one.
const ASK_AGAIN: Duration = Duration::from_millis(100);

/// The client of a session that rests has sent something: it gets a server connection again, and
/// that one what the last one had. `Some`: the session is over; nothing of what the client sent has
/// run.
pub(super) async fn wake<C: ClientIo>(
    router: &Router,
    pool: &DbPool,
    role: &Arc<str>,
    pump: &mut Pump<C>,
    cancel: &ClientCancel,
    ctl: &SessionCtl,
) -> Option<Ended> {
    let since = Instant::now();
    let most = router.config.queue_timeout;
    let mut away = pump.rest.as_mut().and_then(|r| r.away.take()).unwrap_or_default();
    // A text, or a new statement without a name, ends the old one.
    let ends_unnamed = match pump.cin.first() {
        Some(&frontend::QUERY) => true,
        Some(&frontend::PARSE) => pump.cin.get(5) == Some(&0),
        _ => false,
    };
    if ends_unnamed {
        away.statements.retain(|s| !s.name.is_empty());
    }
    let mut tries = 1;
    let (conn, lost, code) = loop {
        let waiting = Box::pin(pool.acquire_session(router, role, most.saturating_sub(since.elapsed())));
        let mut conn = match unless_killed(ctl, waiting).await {
            Ok(conn) => conn,
            Err(AcquireError::Killed(reason)) => return Some(killed(pump, reason).await),
            Err(AcquireError::Upstream(e)) if e.code == NO_PLACE && since.elapsed() < most => {
                tokio::time::sleep(ASK_AGAIN).await;
                continue;
            }
            Err(e) => {
                pool.stats.error();
                let (code, message) = acquire_error(&e);
                fatal(&mut pump.client, &mut pump.cout, &code, &message).await;
                return Some(Ended::Error);
            }
        };
        ctl.attached_gen.store(conn.upstream_gen, Ordering::Release);
        if !pool.is_current(&conn) {
            // The instance was replaced just now, before the pool could know of this session.
            ctl.attached_gen.store(0, Ordering::Release);
            pool.release(conn, false);
            continue;
        }
        let code = pool.code_of(&conn);
        let made = match know_the_code(&mut conn, &code).await {
            Ok(()) => make_again(&mut conn, &away).await,
            Err(()) => Err(None),
        };
        let refused = match made {
            Ok(lost) => break (conn, lost, code),
            Err(refused) => refused,
        };
        ctl.attached_gen.store(0, Ordering::Release);
        pool.release(conn, false);
        match refused {
            // It had closed.
            None if tries < TRIES => tries += 1,
            None => {
                pool.stats.error();
                fatal(&mut pump.client, &mut pump.cout, "08006", "server connection lost").await;
                return Some(Ended::Server);
            }
            // A setting that Postgres no longer takes: better no session than another one.
            Some(e) => {
                pool.stats.error();
                fatal_fields(&mut pump.client, &mut pump.cout, &e).await;
                return Some(Ended::Error);
            }
        }
    };
    if let Some(rest) = pump.rest.as_mut() {
        rest.code = code;
        if ends_unnamed || lost.iter().any(|name| name.is_empty()) {
            rest.unnamed = Unnamed::None;
        }
        rest.lost.extend(lost);
    }
    pool.stats.queue_wait.record(since.elapsed());
    let (statements, took_us) = (away.statements.len(), since.elapsed().as_micros() as u64);
    tracing::debug!(db_ref = %pool.db_ref, %role, statements, took_us, "a session goes on");
    // What the client has not heard yet, such as the version after an update of the instance.
    for (k, v) in conn.state.params.iter().filter(|(k, v)| away.reported.get(k) != Some(v)) {
        backend::put_parameter_status(&mut pump.cout, k.as_bytes(), v.as_bytes());
    }
    // Only now: a cancel that came before reaches nobody.
    cancel.attach(conn.cancel.clone());
    pump.attach(conn);
    None
}

/// Makes `conn` what the session's last one was. The names of the statements that could not be made
/// again as they were. `Err`: it cannot be; with what Postgres says, or `None` if it has closed.
async fn make_again(conn: &mut ServerConn, away: &Away) -> Result<Vec<Box<[u8]>>, Option<ErrorFields>> {
    if let Some(sql) = &away.settings {
        run_internal(conn, sql).await.map_err(|()| None)?.map_err(Some)?;
    }
    match tokio::time::timeout(RESET_TIMEOUT, prepare_again(conn, &away.statements)).await {
        Ok(lost) => lost.map_err(|()| None),
        Err(_) => Err(Some(ErrorFields {
            severity: "FATAL".to_owned(),
            code: "57P03".to_owned(),
            message: "the database is busy, retry shortly".to_owned(),
        })),
    }
}

async fn prepare_again(conn: &mut ServerConn, statements: &[Kept]) -> Result<Vec<Box<[u8]>>, ()> {
    // The client hears of other parameters once all is done.
    let mut out = BytesMut::new();
    let mut lost: Vec<Box<[u8]>> = Vec::new();
    let mut done = 0;
    while let Some(todo) = statements.get(done..).filter(|s| !s.is_empty()) {
        let put = |b: &mut BytesMut, s: &Kept| {
            frontend::put_parse(b, &s.name, &s.def.query, &s.def.param_types);
            frontend::put_target(b, frontend::DESCRIBE, b'S', &s.name);
        };
        let said = describe(conn, todo, &mut out, put).await?;
        let changed = todo.iter().zip(&said.shapes).filter(|(s, shape)| s.shape != **shape);
        lost.extend(changed.map(|(s, _)| s.name.clone()));
        done += said.shapes.len();
        match statements.get(done) {
            Some(failed) if said.error.is_some() => {
                lost.push(failed.name.clone());
                done += 1;
            }
            Some(_) if said.shapes.is_empty() => return Err(()),
            _ => {}
        }
    }
    // Those are there with another result, or perhaps.
    for names in lost.chunks(100) {
        let mut ask = BytesMut::new();
        for name in names {
            frontend::put_target(&mut ask, frontend::CLOSE, b'S', name);
        }
        put_message(&mut ask, frontend::SYNC, |_| {});
        if answers(conn, &ask, &mut out, |_| {}).await?.error.is_some() {
            return Err(());
        }
    }
    Ok(lost)
}

// ---- the texts that pass ---------------------------------------------------------------------

/// The longest word that is looked for is `query_to_xml_and_xmlschema`.
const LONGEST: usize = 26;

/// What the hash of a word begins with (FNV-1a): the tag of `$$`.
const NO_WORD: u32 = 0x811c_9dc5;

/// What a byte of a text stands in.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Inside {
    #[default]
    Code,
    /// `'…'`
    Quotes,
    /// `"…"`
    Name,
    /// `-- …`
    Line,
    /// `/* … */`, and how deep.
    Comment(u32),
    /// Behind a `$` that may begin a `$tag$`.
    Tag,
    /// `$tag$ … $tag$`, with the hash of the tag.
    Dollars(u32),
}

/// What came last, where the next word or sign counts.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum After {
    #[default]
    Nothing,
    Set,
    /// The first part of the name behind `SET`.
    SetName,
    /// `EXECUTE` in code of PL/pgSQL.
    Execute,
    Alter,
}

/// What a statement is, as far as its strings may be code.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Statement {
    /// Its first word has not come yet.
    #[default]
    None,
    /// `CREATE`, up to the word that says what.
    Create,
    /// `CREATE FUNCTION` or `PROCEDURE`.
    Function,
    Do,
    Other,
}

/// What a text says.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Reading {
    /// It may leave in the session what no view shows.
    hides: bool,
    /// Code of the database may go or come with it.
    changes_code: bool,
    /// And what comes may leave in any session what no view shows.
    code_hides: bool,
    /// The next sessions may have other defaults (`ALTER ROLE … SET`, `ALTER DATABASE … SET`).
    defaults: bool,
}

/// Reads the texts a client sends, in as many parts as they come, for what no view shows
/// afterwards. It knows strings, names and comments: a word in a string counts only where that
/// string is code, but for a few that nobody writes for another reason.
#[derive(Debug, Default)]
struct Words {
    /// The word that has begun, in small letters, as much of it as is looked for.
    word: [u8; LONGEST],
    len: usize,
    hash: u32,
    inside: Inside,
    after: After,
    /// The byte before, 0 where that is a word's.
    last: u8,
    /// A backslash escapes in the last string.
    escapes: bool,
    /// One has just come there.
    escaped: bool,
    /// In `$tag$ … $tag$`: a `$` came, and since then at most a word.
    dollar: bool,
    statement: Statement,
    reading: Reading,
}

impl Words {
    /// Reads the next part of a text. `whole`: it is all of it.
    fn read(&mut self, text: &[u8], whole: bool, escapes: bool) {
        for (i, &b) in text.iter().enumerate() {
            if b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80 {
                if self.len == 0 {
                    self.hash = NO_WORD;
                }
                if let Some(place) = self.word.get_mut(self.len) {
                    *place = b.to_ascii_lowercase();
                }
                self.len += 1;
                self.hash = (self.hash ^ u32::from(b)).wrapping_mul(0x0100_0193);
                continue;
            }
            let word = (self.len > 0).then_some(self.hash);
            // `E'…'`
            let escapes = escapes || (self.len == 1 && self.word[0] == b'e');
            if word.is_some() {
                self.word_ends(whole.then_some(&text[i..]));
                self.last = 0;
                self.escaped = false;
            }
            self.sign_follows(b);
            self.step(b, word, escapes);
        }
    }

    /// The text is over: what it said.
    fn end(&mut self) -> Reading {
        if self.len > 0 {
            self.word_ends(None);
        }
        if self.after == After::Execute {
            self.executes();
        }
        std::mem::take(self).reading
    }

    /// Something that no view shows.
    fn found(&mut self) {
        self.reading.hides = true;
        self.reading.code_hides = true;
    }

    /// A word is over. `rest`: what follows it, if all of the text is here.
    fn word_ends(&mut self, rest: Option<&[u8]>) {
        let len = std::mem::take(&mut self.len);
        let word = self.word;
        let word = word.get(..len).unwrap_or_default();
        let first = self.inside == Inside::Code && self.statement == Statement::None;
        let is_code = match self.inside {
            Inside::Line | Inside::Comment(_) | Inside::Tag => return,
            Inside::Name => false,
            Inside::Quotes | Inside::Dollars(_) => matches!(self.statement, Statement::Do | Statement::Function),
            Inside::Code => {
                self.statement = match (self.statement, word) {
                    (Statement::None, b"do") => Statement::Do,
                    (Statement::None, b"create") => Statement::Create,
                    (Statement::Create, b"or" | b"replace") => Statement::Create,
                    (Statement::Create, b"function" | b"procedure") => Statement::Function,
                    (Statement::None | Statement::Create, _) => Statement::Other,
                    (statement, _) => statement,
                };
                true
            }
        };
        match word {
            b"setseed" | b"currval" | b"lastval" | b"pg_backend_pid" => self.found(),
            // They run a text, and that may be the value of a parameter.
            b"query_to_xml"
            | b"query_to_xmlschema"
            | b"query_to_xml_and_xmlschema"
            | b"ts_stat"
            | b"ts_rewrite"
            | b"crosstab"
            | b"crosstab2"
            | b"crosstab3"
            | b"crosstab4"
            | b"connectby" => self.found(),
            b"set_config" if self.inside != Inside::Code || !rest.is_some_and(shows_or_ends) => self.found(),
            _ => {}
        }
        if !is_code {
            return;
        }
        if matches!(word, b"create" | b"alter" | b"drop") && (first || self.inside != Inside::Code) {
            self.reading.changes_code = true;
            // In a function it runs when nobody can see it; what a `DO` does passes here.
            self.reading.code_hides |= !first && self.statement == Statement::Function;
        }
        self.after = match (self.after, word) {
            (After::Alter, b"role" | b"user" | b"database") => {
                self.reading.defaults = true;
                After::Nothing
            }
            // `CREATE TRIGGER … EXECUTE FUNCTION`, `GRANT EXECUTE ON`: nothing runs.
            (After::Execute, b"function" | b"procedure" | b"on") => After::Nothing,
            (After::Execute, _) => self.executes(),
            (After::Set, b"seed") => {
                self.found();
                After::Nothing
            }
            // It ends with the transaction.
            (After::Set, b"local") => After::Nothing,
            (After::Set, b"session") | (_, b"set") => After::Set,
            (After::Set, _) => After::SetName,
            (_, b"execute") if matches!(self.statement, Statement::Do | Statement::Function) => After::Execute,
            (_, b"alter") => After::Alter,
            _ => After::Nothing,
        };
    }

    /// A text that nobody knows runs: in this session (`DO`), or whenever the function is called.
    fn executes(&mut self) -> After {
        self.reading.hides = true;
        self.reading.code_hides |= self.statement == Statement::Function;
        After::Nothing
    }

    /// Something that is no word follows `SET`, the name behind it, `EXECUTE` or `ALTER`.
    fn sign_follows(&mut self, b: u8) {
        if self.after == After::Nothing || b.is_ascii_whitespace() {
            return;
        }
        self.after = match (self.after, b, self.inside) {
            // `SET "app.tenant"`
            (After::Set, b'"', Inside::Name) => After::SetName,
            (After::Set, b'"', _) => After::Set,
            (After::Set, _, Inside::Name) if b != b'.' => After::Set,
            // `SET app.tenant`, `EXECUTE 'SET app.tenant …'`, and a comment behind `SET`.
            (After::Execute, _, _) => self.executes(),
            (After::Set, b'.' | b'/' | b'-', _) | (After::SetName, b'.', _) => {
                self.found();
                After::Nothing
            }
            // A comment.
            (After::Alter, b'/' | b'-', _) => {
                self.reading.defaults = true;
                After::Nothing
            }
            _ => After::Nothing,
        };
    }

    /// Where the text goes on behind `b`. `word`: the hash of the word right before it;
    /// `escapes`: a backslash does in a string that begins here.
    fn step(&mut self, b: u8, word: Option<u32>, escapes: bool) {
        let before = std::mem::replace(&mut self.last, b);
        match self.inside {
            Inside::Tag if b == b'$' => self.inside = Inside::Dollars(word.unwrap_or(NO_WORD)),
            Inside::Code | Inside::Tag => {
                self.inside = match (before, b) {
                    (_, b'\'') => {
                        // `''` in a string: it goes on as it began.
                        if before != b'\'' {
                            self.escapes = escapes;
                        }
                        Inside::Quotes
                    }
                    (_, b'"') => Inside::Name,
                    // Not that of `a$b`.
                    (_, b'$') if word.is_none() => Inside::Tag,
                    (b'-', b'-') => Inside::Line,
                    (b'/', b'*') => {
                        self.last = 0;
                        Inside::Comment(1)
                    }
                    _ => Inside::Code,
                };
                if b == b';' {
                    self.statement = Statement::None;
                }
            }
            Inside::Quotes => {
                if b == b'\\' && self.escapes {
                    self.escaped = !self.escaped;
                    return;
                }
                if b == b'\'' && !self.escaped {
                    self.inside = Inside::Code;
                }
            }
            Inside::Name if b == b'"' => self.inside = Inside::Code,
            Inside::Line if matches!(b, b'\n' | b'\r') => self.inside = Inside::Code,
            Inside::Comment(deep) => match (before, b) {
                (b'/', b'*') => {
                    self.last = 0;
                    self.inside = Inside::Comment(deep.saturating_add(1));
                }
                (b'*', b'/') => {
                    self.last = 0;
                    self.inside = if deep > 1 { Inside::Comment(deep - 1) } else { Inside::Code };
                }
                _ => {}
            },
            Inside::Dollars(tag) => {
                if b == b'$' && self.dollar && word.unwrap_or(NO_WORD) == tag {
                    self.inside = Inside::Code;
                    self.dollar = false;
                } else {
                    self.dollar = b == b'$';
                }
            }
            Inside::Name | Inside::Line => {}
        }
        self.escaped = false;
    }
}

/// Whether what a `set_config` with these arguments sets can be seen afterwards, or is over with
/// the transaction: the name is written out and has no dot, or the last argument is `true`.
fn shows_or_ends(text: &[u8]) -> bool {
    let Some(args) = arguments(text) else { return false };
    let [name, _, local] = args.as_slice() else { return false };
    let plain = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    let shows = name
        .strip_prefix(b"'")
        .and_then(|n| n.strip_suffix(b"'").or_else(|| n.strip_suffix(b"'::text")))
        .is_some_and(|n| !n.is_empty() && n.iter().all(plain) && !n.eq_ignore_ascii_case(b"seed"));
    shows || [&b"true"[..], b"'t'", b"'true'", b"true::boolean"].iter().any(|t| local.eq_ignore_ascii_case(t))
}

/// The arguments of a call, from its `(` on, without the spaces around them. `None` where it is
/// not plain what they are.
fn arguments(text: &[u8]) -> Option<Vec<&[u8]>> {
    let text = text.trim_ascii_start().strip_prefix(b"(")?;
    let (mut args, mut start, mut deep) = (Vec::new(), 0, 0u32);
    let mut quote = None;
    for (i, &b) in text.iter().enumerate() {
        match (quote, b) {
            // Its strings may be written in more ways than are read here.
            (_, b'\\') => return None,
            (Some(q), _) => {
                if b == q {
                    quote = None;
                }
            }
            (None, b'\'' | b'"') => quote = Some(b),
            (None, b'$') if !text.get(i + 1).is_some_and(u8::is_ascii_digit) => return None,
            (None, b'(' | b'[') => deep += 1,
            (None, b')') if deep == 0 => {
                args.push(text[start..i].trim_ascii());
                return Some(args);
            }
            (None, b')' | b']') => deep = deep.checked_sub(1)?,
            (None, b',') if deep == 0 => {
                args.push(text[start..i].trim_ascii());
                start = i + 1;
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn whole(text: &str, escapes: bool) -> Reading {
        let mut words = Words::default();
        words.read(text.as_bytes(), true, escapes);
        words.end()
    }

    fn in_parts(text: &str, size: usize, escapes: bool) -> Reading {
        let mut words = Words::default();
        for part in text.as_bytes().chunks(size) {
            words.read(part, false, escapes);
        }
        words.end()
    }

    /// What a text says, whole and in parts of every length.
    fn read(text: &str, escapes: bool) -> Reading {
        let said = whole(text, escapes);
        for size in 1..=text.len().min(40) {
            // In parts the arguments of a `set_config` are not read: it counts then.
            let hides = text.to_ascii_lowercase().contains("set_config");
            let want = Reading { hides: said.hides || hides, code_hides: said.code_hides || hides, ..said };
            assert_eq!(in_parts(text, size, escapes), want, "in parts of {size}: {text}");
        }
        said
    }

    fn hides_with(text: &str, escapes: bool) -> bool {
        read(text, escapes).hides
    }

    fn hides(text: &str) -> bool {
        hides_with(text, false)
    }

    #[test]
    fn what_nobody_can_see_afterwards_keeps_the_connection() {
        for text in [
            "SET app.tenant = '5'",
            "set session app.tenant to 5",
            "SET \"app.tenant\" = '5'",
            "SET \"app\" . \"tenant\" = '5'",
            "SET\n\tapp . tenant = '5'",
            "BEGIN; SET app.tenant = '5'; COMMIT",
            "SELECT 'a'; SET app.tenant = 5",
            "SELECT 'it''s'; SET app.tenant = 5",
            "SELECT E'it\\'s'; SET app.tenant = 5",
            "SELECT E'it''s \\' not'; SET app.tenant = 5",
            "SELECT $$it's$$; SET app.tenant = 5",
            "SELECT $a$ $b$ ' $a$; SET app.tenant = 5",
            "SELECT $a$ $ $a $$ $a$; SET app.tenant = 5",
            "SELECT $1; SET app.tenant = 5",
            "SELECT a$b, 'x$'; SET app.tenant = 5",
            "/* it's /* a */ comment */ SET app.tenant = 5",
            "-- it's a comment\nSET app.tenant = 5",
            "SELECT \"it's\"\"\"; SET app.tenant = 5",
            "SET /* here */ app.tenant = 5",
            "SELECT set_config('app.tenant', '5', false)",
            "SELECT pg_catalog.set_config('app.tenant', $1, false)",
            "SELECT SET_CONFIG($1, $2, $3)",
            "SELECT set_config($1, $2, false)",
            "SELECT set_config('app.' || $1, '5', false)",
            "SELECT set_config('work_mem' || '', '5', false)",
            "SELECT set_config('seed', '0.5', false)",
            "SELECT query_to_xml('SELECT set_config(''app.tenant'', ''5'', false)', true, true, '')",
            "SELECT query_to_xml($1, true, true, '')",
            "SELECT Query_To_XML_and_XMLSchema($1, $2, $3, $4)",
            "SELECT word FROM ts_stat($1)",
            "SELECT * FROM crosstab($1) AS ct (id int, a text, b text)",
            "CREATE FUNCTION f(q text) RETURNS xml LANGUAGE sql AS $$ SELECT query_to_xml(q, true, true, 'n') $$",
            "SELECT setseed(0.5), random()",
            "SET seed = 0.5",
            "SET SESSION seed TO 0.5",
            "SELECT currval('t_id_seq')",
            "SELECT LASTVAL()",
            "SELECT pg_backend_pid()",
            "DO $$ BEGIN PERFORM set_config('app.tenant', '5', false); END $$",
            "DO $$ BEGIN SET app.tenant = 5; END $$",
            "DO $$ BEGIN SET \"app.tenant\" = 5; END $$",
            "DO $$ BEGIN EXECUTE 'SET app' || '.tenant = 5'; END $$",
            "do language plpgsql $x$ begin execute format('SET %I = 5', 'app.tenant'); end $x$",
            "DO 'BEGIN EXECUTE a; END'",
            "SELECT 1; DO $$ BEGIN EXECUTE a; END $$",
            "CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $$ BEGIN EXECUTE a; END $$",
            "CREATE OR REPLACE FUNCTION f() RETURNS void LANGUAGE sql AS 'SET app.b = 1'",
            "CREATE FUNCTION f() RETURNS void LANGUAGE sql BEGIN ATOMIC SELECT setseed(0.5); END",
            "CREATE VIEW v AS SELECT set_config('app.tenant', '5', false)",
            "SELECT \"pg_catalog\".\"set_config\"('app.tenant', '5', false)",
        ] {
            assert!(hides(text), "{text}");
        }
    }

    #[test]
    fn what_shows_or_ends_does_not() {
        for text in [
            "",
            "SELECT 1",
            "SET work_mem = '64MB'",
            "SET \"work_mem\" = 5.5",
            "SET search_path TO app, public",
            "SET TIME ZONE 'UTC'",
            "SET NAMES 'utf8'",
            "SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL SERIALIZABLE",
            "SET LOCAL app.tenant = '5'",
            "BEGIN; SET LOCAL app.tenant = '5'; SELECT 1; COMMIT",
            "SELECT set_config('app.tenant', $1, true)",
            "SELECT set_config('app.tenant', (SELECT max(x) FROM t WHERE y IN (1, 2)), TRUE)",
            "SELECT set_config( 'app.tenant' , '5,6)' , true ), 1",
            "SELECT pg_catalog.set_config('search_path', '', false)",
            "SELECT set_config('work_mem'::text, $1, $2)",
            "SELECT current_setting('app.tenant')",
            "UPDATE t SET a = b.c, d = 1 WHERE e.f = 2",
            "UPDATE a.t SET a=b.c",
            "UPDATE t SET (a, b) = (1, 2)",
            "INSERT INTO t VALUES (1) ON CONFLICT (id) DO UPDATE SET a = excluded.a",
            "ALTER TABLE a.b ALTER c SET DEFAULT 1.5, ALTER d SET NOT NULL",
            "CREATE TRIGGER t BEFORE UPDATE ON a FOR EACH ROW EXECUTE FUNCTION f()",
            "GRANT EXECUTE ON FUNCTION f() TO b",
            "CREATE TABLE t (a text DEFAULT 'set'); INSERT INTO t VALUES ('execute')",
            "CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.a = b.c; RETURN NEW; END $$",
            "EXECUTE s1 (5)",
            "DEALLOCATE s1",
            "INSERT INTO mails VALUES ('please execute this', 'set app.tenant = 5', 'do it')",
            "INSERT INTO mails VALUES (E'it\\'s', 'set app.tenant = 5')",
            "SELECT 1 /* controller='users',action='set a.b' */",
            "SELECT 1 -- set app.tenant = 5",
            "SELECT \"set a.b\" FROM \"execute\"",
            "DO $$ BEGIN CREATE TRIGGER t BEFORE UPDATE ON a FOR EACH ROW EXECUTE PROCEDURE f(); END $$",
            "DO $$ BEGIN UPDATE t SET a = b.c; END $$",
            "SELECT nextval('t_id_seq')",
            "SELECT cursor_to_xml('c', 10, true, true, '')",
            "SELECT query_to_xml_and_xmlschema2, ts_stats FROM crosstabs",
            "SELECT preset, subset_of FROM offset_x",
        ] {
            assert!(!hides(text), "{text}");
        }
    }

    #[test]
    fn a_word_is_a_whole_one() {
        let text = "SELECT reset_config, my_setseed, currval2 FROM pg_backend_pids";
        assert!(!whole(text, false).hides && !in_parts(text, 3, false).hides);
    }

    #[test]
    fn a_text_says_whether_code_changes_and_whether_nobody_would_see_that() {
        for (text, changes_code, code_hides) in [
            ("CREATE TABLE t (a int)", true, false),
            ("alter table t add b int", true, false),
            ("SELECT 1; DROP FUNCTION f()", true, false),
            ("CREATE TYPE action AS ENUM ('create', 'alter', 'drop')", true, false),
            ("DO $$ BEGIN CREATE TYPE a AS ENUM ('b'); EXCEPTION WHEN duplicate_object THEN NULL; END $$", true, false),
            ("DO $$ BEGIN ALTER TABLE t ADD CONSTRAINT c CHECK (a > 0); END $$", true, false),
            ("DO $$ BEGIN PERFORM 1; END $$", false, false),
            ("DO $$ BEGIN EXECUTE 'ALTER TABLE t ADD ' || a; END $$", true, false),
            ("DO $$ BEGIN CREATE FUNCTION f() RETURNS void LANGUAGE sql AS 'SELECT setseed(1)'; END $$", true, true),
            ("CREATE FUNCTION f() RETURNS int LANGUAGE sql AS 'SELECT 1'", true, false),
            ("CREATE FUNCTION f() RETURNS void LANGUAGE sql AS 'DROP FUNCTION g()'", true, true),
            ("CREATE OR REPLACE PROCEDURE f() LANGUAGE plpgsql AS $x$ BEGIN CREATE TABLE t (); END $x$", true, true),
            ("BEGIN; CREATE VIEW v AS SELECT setseed(0.5); COMMIT", true, true),
            ("INSERT INTO log VALUES ('create')", false, false),
            ("SELECT 'alter' AS drop -- create", false, false),
            ("SELECT \"create\" FROM t", false, false),
        ] {
            let said = read(text, false);
            assert_eq!((said.changes_code, said.changes_code && said.code_hides), (changes_code, code_hides), "{text}");
        }
    }

    #[test]
    fn a_text_says_whether_the_next_session_begins_with_something_else() {
        for text in [
            "ALTER DATABASE \"a_1\" SET search_path TO a, public",
            "alter role current_user set work_mem = '7MB'",
            "BEGIN; ALTER USER a SET timezone = 'UTC'; COMMIT",
            "ALTER /* its */ ROLE a RESET ALL",
            "DO $$ BEGIN EXECUTE 'ALTER DATABASE ' || current_database() || ' SET search_path = a'; END $$",
            "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET search_path = a', current_database()); END $$",
        ] {
            assert!(read(text, false).defaults, "{text}");
        }
        for text in
            ["ALTER TABLE role ADD database int", "SELECT 'alter database a'", "SELECT 1 -- alter role", "SET ROLE a"]
        {
            assert!(!read(text, false).defaults, "{text}");
        }
        // One that never rests is read for it as well.
        let mut r = Rest::new(store(0), Arc::default(), true);
        r.saw(frontend::QUERY, b"SELECT 1\0", false);
        assert!(!r.defaults);
        r.saw(frontend::QUERY, b"ALTER ROLE a SET work_mem = '7MB'\0", false);
        r.saw(frontend::QUERY, b"COMMIT\0", false);
        assert!(r.defaults);
    }

    #[test]
    fn what_becomes_of_the_code_is_said_to_all_sessions() {
        let code: Arc<Code> = Arc::default();
        code.said(Some(true));
        let with = |stays| Rest::new(store(0), code.clone(), stays);
        let (mut one, other, mut stays) = (with(false), with(false), with(true));
        one.saw(frontend::QUERY, b"CREATE TABLE t (a int); DROP FUNCTION f()\0", false);
        assert!(!one.stays() && !other.stays() && stays.stays());
        // One that keeps its connection is read as well.
        stays.saw(frontend::PARSE, &parse("s1", "CREATE FUNCTION f() RETURNS void AS 'SELECT setseed(1)'"), false);
        assert!(one.stays() && other.stays());
        // Nobody has asked Postgres yet: it may have been such a function.
        let code: Arc<Code> = Arc::default();
        let mut one = Rest::new(store(0), code.clone(), false);
        one.saw(frontend::QUERY, b"SELECT 1\0", false);
        assert!(!one.stays());
        one.saw(frontend::QUERY, b"DROP FUNCTION f()\0", false);
        assert!(one.stays() && code.hides());
    }

    #[test]
    fn a_backslash_escapes_where_postgres_says_so() {
        // `'\'` is a whole string with standard_conforming_strings on.
        let on = "SELECT a LIKE b ESCAPE '\\'; SET app.tenant = 5";
        assert!(hides(on));
        assert!(!hides_with(on, true), "off: the string goes on");
        assert!(hides_with("SELECT 'it\\'s'; SET app.tenant = 5", true));
        assert!(hides_with("SELECT 'a\\\\'; SET app.tenant = 5", true));
    }

    #[test]
    fn a_setting_of_the_startup_can_be_one_that_no_view_shows() {
        let with = |name: &str| hidden(&[("work_mem".into(), "1MB".into()), (name.into(), "5".into())]);
        assert!(with("app.tenant") && with("Seed"));
        assert!(!with("statement_timeout") && !hidden(&[]));
    }

    fn store(bytes: usize) -> DefinitionStore {
        DefinitionStore {
            definitions: Arc::default(),
            budget: crate::budget::Budget::without_reserve(bytes),
            database: "a".into(),
            source: None,
        }
    }

    fn session(bytes: usize) -> Rest {
        Rest::new(store(bytes), Arc::default(), false)
    }

    /// The body of a `Parse` with one parameter, an integer.
    fn parse(name: &str, query: &str) -> Vec<u8> {
        let mut b = BytesMut::new();
        frontend::put_parse(&mut b, name.as_bytes(), query.as_bytes(), &[0, 1, 0, 0, 0, 23]);
        b[5..].to_vec()
    }

    #[test]
    fn the_statement_without_a_name_is_kept_or_asked_for() {
        let mut r = session(200 << 10);
        assert_eq!(r.unnamed, Unnamed::None);
        r.saw(frontend::QUERY, b"SELECT 1\0", false);
        assert_eq!(r.unnamed, Unnamed::None);
        r.saw(frontend::PARSE, &parse("", "SELECT $1"), false);
        assert_eq!((&r.unnamed, &r.kept[..]), (&Unnamed::Text(9), &b"SELECT $1\0\x01\0\0\0\x17"[..]));
        r.saw(frontend::PARSE, &parse("s1", "SELECT $1 + 1"), false);
        assert_eq!(r.unnamed, Unnamed::Text(9), "another statement");
        r.saw(frontend::CLOSE, b"Ss1\0", false);
        assert_eq!(r.unnamed, Unnamed::Text(9));
        r.saw(frontend::QUERY, b"SELECT 1\0", false);
        assert_eq!(r.unnamed, Unnamed::Unsure, "ended, unless Postgres skipped the text");
        r.saw(frontend::PARSE, &parse("", "SELECT $1"), false);
        r.failed(b"SERROR\0C22012\0Mdivision by zero\0\0");
        assert_eq!(r.unnamed, Unnamed::Unsure, "the last one may have been skipped");

        let budget = r.store.budget.clone();
        let long = "x".repeat(KEPT_FREE);
        r.saw(frontend::PARSE, &parse("", &long), false);
        assert_eq!((&r.unnamed, budget.used()), (&Unnamed::Text(KEPT_FREE), 4 << 10));
        r.saw(frontend::PARSE, &parse("", &"x".repeat(KEPT_AT_MOST)), false);
        assert_eq!((&r.unnamed, budget.used(), r.kept.capacity()), (&Unnamed::Unsure, 0, 0), "too long");
        assert!(r.unnamed_definition().is_none());
        r.saw(frontend::PARSE, &parse("", &long), false);
        let def = r.unnamed_definition().unwrap();
        assert_eq!((&*def.query, &*def.param_types), (long.as_bytes(), &[0, 1, 0, 0, 0, 23][..]));
        assert_eq!(budget.used(), StmtDef::cost(&def.query, &def.param_types), "instead of the copy");
        assert_eq!(r.unnamed_definition(), Some(def), "as often as it is asked for");

        let mut r = session(4 << 10);
        r.saw(frontend::PARSE, &parse("", &long), false);
        assert_eq!(r.unnamed, Unnamed::Unsure, "no memory for it");
    }

    #[test]
    fn a_function_is_called_by_its_number_too() {
        let mut r = session(0);
        r.saw(frontend::FUNCTION_CALL, &[0, 0, 0x03, 0xbb, 0, 0], false);
        assert!(!r.stays(), "955 is lowrite");
        r.saw(frontend::FUNCTION_CALL, &[0, 0, 0x08, 0x1e, 0, 0], false);
        assert!(r.stays(), "2078 is set_config");
        let mut r = session(0);
        r.streams(frontend::FUNCTION_CALL);
        r.passes(&[0, 0, 0x03, 0xbb, 0, 0], false);
        r.passes(&[0, 0, 0x08, 0x1e, 0, 0], false);
        assert!(!r.stays(), "only its beginning has the number");
    }

    #[test]
    fn a_text_that_streams_is_read_in_its_parts() {
        let harmless = b"s1\0INSERT INTO t VALUES ('set app.tenant = 5'); \0\0\0".to_vec();
        let mut other = harmless[..harmless.len() - 3].to_vec();
        other.extend_from_slice(b"SET app.tenant = 5\0\0\0");
        for size in [1, 2, 7, 30, 1000] {
            for (body, stays) in [(&harmless, false), (&other, true)] {
                let mut r = session(0);
                r.streams(frontend::PARSE);
                for part in body.chunks(size) {
                    r.passes(part, false);
                }
                assert_eq!((r.stays(), r.streaming), (stays, Streaming::No), "in parts of {size}");
                assert_eq!(r.unnamed, if stays { Unnamed::Unsure } else { Unnamed::None });
            }
        }
        let mut r = session(0);
        r.streams(frontend::PARSE);
        r.passes(b"\0SELECT 1", false);
        assert_eq!(r.unnamed, Unnamed::Unsure);
        // The next message comes, and the text had no end.
        r.passes(b"; SET app.tenant = 5", false);
        assert!(!r.stays());
        r.saw(frontend::SYNC, b"", false);
        assert!(r.stays());
        // Not what is no text.
        let mut r = session(0);
        r.streams(frontend::COPY_DATA);
        r.passes(b"SET app.tenant = 5\0", false);
        assert!(!r.stays());
    }

    #[test]
    fn a_statement_that_is_gone_is_said_to_have_changed() {
        let missing =
            |name: &str| format!("SERROR\0C26000\0Mprepared statement \"{name}\" does not exist\0\0").into_bytes();
        let mut r = session(0);
        assert!(r.failed(&missing("s1")).is_none(), "the client's own mistake");
        r.lost = vec![b"s1"[..].into(), b""[..].into()];
        assert!(r.failed(&missing("s2")).is_none());
        assert!(r.failed(b"SERROR\0C23505\0Mduplicate key \"s1\"\0\0").is_none());
        let said = r.failed(&missing("s1")).unwrap();
        let header = proto::read_header(&said, 1000).unwrap().unwrap();
        assert_eq!((header.tag, header.total_len()), (backend::ERROR_RESPONSE, said.len()));
        let e = backend::parse_error(&said[5..]).unwrap();
        assert_eq!((&*e.code, &*e.message), ("0A000", "cached plan must not change result type"));
        assert!(r.failed(b"SERROR\0C26000\0Munnamed prepared statement does not exist\0\0").is_some());
        // The driver prepares it again.
        r.saw(frontend::PARSE, &parse("s1", "SELECT $1"), false);
        assert!(r.failed(&missing("s1")).is_none());
    }

    /// A `DataRow`'s body.
    fn row(cells: &[Option<&str>]) -> Vec<u8> {
        let mut b = (cells.len() as i16).to_be_bytes().to_vec();
        for c in cells {
            b.extend_from_slice(&c.map_or(-1, |c| c.len() as i32).to_be_bytes());
            b.extend_from_slice(c.unwrap_or_default().as_bytes());
        }
        b
    }

    #[test]
    fn a_look_is_taken_row_by_row() {
        let store = store(100 << 10);
        let mut left = Left::default();
        left.row(&row(&[Some("session"), Some("rests"), None, None]), &store);
        left.row(&row(&[Some("setting"), Some("work_mem"), Some("65536"), None]), &store);
        left.row(&row(&[Some("statement"), Some("s1"), Some("SELECT $1"), Some("23")]), &store);
        left.row(&row(&[Some("statement"), Some("s2"), Some("SELECT 1"), Some("")]), &store);
        assert_eq!(left.verdict, Some(Verdict::Rests));
        assert_eq!(left.settings, [("work_mem".to_owned(), "65536".to_owned())]);
        let statements: Vec<_> =
            left.statements.iter().map(|s| (&*s.name, &*s.def.query, &*s.def.param_types)).collect();
        let want: [(&[u8], &[u8], &[u8]); 2] =
            [(b"s1", b"SELECT $1", &[0, 1, 0, 0, 0, 23]), (b"s2", b"SELECT 1", &[0, 0])];
        assert_eq!(statements, want);
        let mut left = Left::default();
        left.row(&row(&[Some("session"), Some("never"), None, None]), &store);
        assert_eq!(left.verdict, Some(Verdict::Never));
        for odd in [
            row(&[Some("session"), Some("stays"), None, None]),
            row(&[Some("session"), None, None, None]),
            row(&[Some("other"), None, None, None]),
            row(&[Some("session"), Some("rests")]),
            row(&[Some("statement"), Some("s1"), Some("SELECT $1"), Some("x")]),
            row(&[Some("statement"), Some("s1"), Some(&"x".repeat(200 << 10)), None]),
            b"\0\x04\0\0".to_vec(),
            Vec::new(),
        ] {
            let mut left = Left::default();
            left.row(&odd, &store);
            assert_eq!(left.verdict, Some(Verdict::Stays), "{odd:?}");
            left.row(&row(&[Some("session"), Some("rests"), None, None]), &store);
            assert_eq!(left.verdict, Some(Verdict::Stays), "it stays so");
        }
    }

    #[test]
    fn a_shape_is_the_names_and_types_of_the_columns() {
        let columns = |of: &[(&str, u32, u32)]| {
            let mut b = (of.len() as i16).to_be_bytes().to_vec();
            for (name, table, kind) in of {
                b.extend_from_slice(name.as_bytes());
                b.push(0);
                b.extend_from_slice(&table.to_be_bytes());
                b.extend_from_slice(&[0, 1]);
                b.extend_from_slice(&kind.to_be_bytes());
                b.extend_from_slice(&[0, 4, 0xff, 0xff, 0xff, 0xff, 0, 0]);
            }
            shape(backend::ROW_DESCRIPTION, &b).unwrap()
        };
        let one = columns(&[("id", 5, 23)]);
        assert_eq!(one, columns(&[("id", 6, 23)]), "the table was made anew");
        let others = [
            columns(&[("id", 5, 25)]),
            columns(&[("no", 5, 23)]),
            columns(&[("id", 5, 23), ("name", 5, 25)]),
            columns(&[]),
            shape(backend::NO_DATA, b"").unwrap(),
        ];
        for (i, other) in others.iter().enumerate() {
            assert!(!others[..i].contains(other) && *other != one, "{i}");
        }
        assert!(shape(backend::ROW_DESCRIPTION, b"\0\x01id\0").is_err());
    }

    #[test]
    fn the_routers_own_statement_is_whole() {
        let mut b = BytesMut::new();
        put_own(&mut b, LOOK);
        let mut tags = Vec::new();
        while let Some(h) = proto::read_header(&b, 1 << 20).unwrap() {
            let msg = b.split_to(h.total_len());
            match h.tag {
                frontend::PARSE => assert_eq!(frontend::parse_parse(&msg[5..]).unwrap().name, OWN),
                frontend::BIND => assert_eq!(frontend::parse_bind_head(&msg[5..]).unwrap().statement, OWN),
                frontend::CLOSE => assert_eq!(frontend::parse_target(&msg[5..]).unwrap().name, OWN),
                _ => {}
            }
            tags.push(h.tag);
        }
        assert_eq!(tags, b"CPBEC");
        assert!(LOOK.contains(&format!("name <> '{}'", String::from_utf8_lossy(OWN))), "it does not see itself");
        for function in HIDING {
            let number = format!("':funcid {function} '");
            assert!(LOOK.contains(&number) && CODE.contains(&number), "{function}");
        }
    }

    #[test]
    fn types_as_a_parse_has_them() {
        assert_eq!(param_types(b"").unwrap(), [0, 0]);
        assert_eq!(param_types(b"23 25").unwrap(), [0, 2, 0, 0, 0, 23, 0, 0, 0, 25]);
        assert!(param_types(b"x").is_err());
    }

    proptest::proptest! {
        /// Whatever a client sends, whole or in parts: nothing breaks, and the parts say the same.
        #[test]
        fn any_text_is_read(text in "[-a-e'\"$*/.;\\\\ \nSETset(),1]{0,60}", size in 1usize..9) {
            proptest::prop_assert_eq!(in_parts(&text, size, false), whole(&text, false));
            let _ = shows_or_ends(text.as_bytes());
        }
    }
}
