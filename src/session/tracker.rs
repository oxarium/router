//! Per-attachment protocol tracking.
//!
//! The tracker sees every message between a client and the server
//! connection it is attached to. It keeps a FIFO of the responses the server
//! owes ([`Expect`]), in the order the requests were sent, which gives the
//! router three abilities:
//!
//! * **knowing when the server is idle** (no response owed, not inside an
//!   extended-protocol batch, transaction status `I`), so transaction mode
//!   can release it, and knowing when its state is unknown, so it is never
//!   returned to the pool dirty;
//! * **injecting requests** (re-preparing a statement, evicting one,
//!   synchronising parameters) and swallowing exactly their responses;
//! * **answering requests itself** (`ParseComplete` for a statement the
//!   server already has, `CloseComplete` for a client-side close) at the
//!   right position in the response stream.
//!
//! Error handling follows the extended protocol: after an `ErrorResponse`
//! the server skips every message up to the next `Sync`, so the owed
//! responses up to that `Sync` are dropped and their side effects (statement
//! registrations) are undone in reverse order.

use std::collections::VecDeque;
use std::sync::Arc;

use bytes::{BufMut, BytesMut};

use crate::params::{ParamMap, tracked_name};
use crate::prepared::{ClientStatements, Locks, StmtDef, StmtId, Unnamed, UnnamedId, server_name};
use crate::protocol::backend::{self, ErrorFields};
use crate::protocol::frontend::{self, parse_bind_head, parse_parse, parse_target, put_parse, put_target};
use crate::protocol::{ProtocolError, put_cstr, put_message};
use crate::server::ServerState;

/// A response the server owes, or one the router will produce.
#[derive(Debug)]
enum Expect {
    /// `ParseComplete`. `swallow` for router-injected parses.
    Parse {
        swallow: bool,
        server_undo: Option<StmtId>,
        client_undo: Option<ClientUndo>,
    },
    /// `ParseComplete` for the client's statement without a name (transaction mode). `swallow`: the
    /// router made it again.
    Unnamed {
        swallow: bool,
        id: UnnamedId,
    },
    Bind,
    /// `ParameterDescription`? then `RowDescription` or `NoData`.
    Describe,
    /// Rows, then `CommandComplete`, `EmptyQueryResponse` or `PortalSuspended`.
    Execute,
    /// `CloseComplete`. `evicted`: a router eviction to undo on error.
    Close {
        swallow: bool,
        evicted: Option<StmtId>,
    },
    Sync,
    /// A simple query or function call: everything up to `ReadyForQuery`.
    Query,
    /// A router-injected simple query: swallowed up to `ReadyForQuery`.
    Internal {
        forward_status: bool,
    },
    /// A response the router produces when this entry reaches the front.
    Synthetic {
        tag: u8,
        client_undo: Option<ClientUndo>,
    },
}

/// How to undo a change to the client's statement map.
#[derive(Debug)]
struct ClientUndo {
    name: Box<[u8]>,
    previous: Option<Arc<StmtDef>>,
}

/// What a client's connection carries from one attachment to the next.
#[derive(Debug)]
pub struct ClientState {
    pub statements: ClientStatements,
    /// Transaction mode: its statement without a name.
    pub unnamed: Unnamed,
    /// The client's tracked parameter values.
    pub wanted: ParamMap,
    /// Transaction mode: rename named statements per server connection.
    pub rewrite: bool,
    pub max_statements: usize,
    pub max_server_statements: usize,
}

/// The bytes of a statement name Postgres keeps (NAMEDATALEN - 1): it cuts longer names without
/// an error, so names equal up to here are one statement there. The router cuts them where it
/// reads them (a name of 64 KiB would otherwise be kept for every owed `Parse` and `Close`).
pub const NAME_BYTES: usize = 63;

/// A statement name as Postgres keeps it.
pub fn statement_name(name: &[u8]) -> &[u8] {
    &name[..name.len().min(NAME_BYTES)]
}

/// What a client's tracked parameters may take together (`SET search_path` to a few MiB would
/// otherwise be kept and sent to every server connection it uses).
pub const MAX_TRACKED_BYTES: usize = 8 << 10;

impl ClientState {
    pub fn search_path(&self) -> &[u8] {
        self.wanted.get("search_path").unwrap_or("").as_bytes()
    }
}

/// A violation that ends the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrackError {
    /// The client broke the protocol (answered with `08P01`).
    Client(ProtocolError),
    /// The server sent something the tracker did not expect; the
    /// connection's state is unknown.
    Server(&'static str),
    /// The client holds too many named statements (answered with `54000`).
    TooManyStatements,
    /// The client's tracked parameters are over [`MAX_TRACKED_BYTES`] (answered with `54000`).
    ParamsTooLarge,
}

impl From<ProtocolError> for TrackError {
    fn from(e: ProtocolError) -> Self {
        Self::Client(e)
    }
}

/// The memory of a [`Tracker`]'s queue, without anything in it: it stays with the server
/// connection from one transaction to the next.
#[derive(Debug, Default)]
pub struct EmptyQueue(VecDeque<Expect>);

/// A longer queue is not kept.
const KEPT_QUEUE: usize = 32;

#[derive(Debug)]
pub struct Tracker {
    fifo: VecDeque<Expect>,
    /// Transaction status from the last `ReadyForQuery`.
    pub txn_status: u8,
    /// Inside an extended-protocol batch (a message after the last `Sync`).
    pub in_extended: bool,
    /// The server is skipping messages until the next `Sync`.
    skip_until_sync: bool,
    copy_in: bool,
    copy_out: bool,
    /// The client's statement without a name is not bound yet, and the router has no copy of it.
    only_here: bool,
    /// Transaction mode: the client holds a lock of its session or listens to a channel, and
    /// keeps the server connection that both belong to.
    pub holds_on: bool,
    /// Whether it does may have changed: Postgres is asked before the connection is given back.
    pub unsure: bool,
    /// The first error of an internal query, if any.
    pub internal_error: Option<ErrorFields>,
}

impl Default for Tracker {
    fn default() -> Self {
        Self::new()
    }
}

/// The head of a `Bind` whose body goes on with `rest` bytes that the caller streams.
fn put_bind_head(out: &mut BytesMut, portal: &[u8], statement: &[u8], rest: usize) {
    out.put_u8(frontend::BIND);
    out.put_u32((4 + portal.len() + 1 + statement.len() + 1 + rest) as u32);
    put_cstr(out, portal);
    put_cstr(out, statement);
}

fn desync() -> TrackError {
    TrackError::Server("unexpected message from the server")
}

impl Tracker {
    pub fn new() -> Self {
        Self::with_queue(EmptyQueue::default())
    }

    pub fn with_queue(queue: EmptyQueue) -> Self {
        Self {
            fifo: queue.0,
            txn_status: b'I',
            in_extended: false,
            skip_until_sync: false,
            copy_in: false,
            copy_out: false,
            only_here: false,
            holds_on: false,
            unsure: false,
            internal_error: None,
        }
    }

    /// Its queue for the next transaction on the server connection, once nothing is owed.
    pub fn take_queue(&mut self) -> EmptyQueue {
        if self.fifo.is_empty() && self.fifo.capacity() <= KEPT_QUEUE {
            EmptyQueue(std::mem::take(&mut self.fifo))
        } else {
            EmptyQueue::default()
        }
    }

    /// No response owed, no batch open, no transaction, no COPY, and no statement that would be
    /// lost: the server connection may serve another client.
    pub fn is_idle(&self) -> bool {
        self.fifo.is_empty()
            && !self.in_extended
            && self.txn_status == b'I'
            && !self.copy_in
            && !self.copy_out
            && !self.only_here
    }

    /// The statement without a name that the client has just made waits for its `Bind`, and there
    /// is no memory for a copy: the server connection stays until then, as in a transaction.
    pub fn stays_until_bound(&mut self) {
        self.only_here = !self.skip_until_sync;
    }

    /// No response owed and no COPY: the connection's state is known and a
    /// reset (`Sync`, `ROLLBACK`, `DISCARD ALL`) will bring it back.
    pub fn is_quiescent(&self) -> bool {
        self.fifo.is_empty() && !self.copy_in && !self.copy_out
    }

    pub fn owes_responses(&self) -> bool {
        !self.fifo.is_empty()
    }

    /// The responses owed (and synthetic answers queued behind them).
    pub fn owed(&self) -> usize {
        self.fifo.len()
    }

    /// The bytes of the `Parse` that a `Bind` or `Describe` (`body`) would inject first because
    /// its statement is not on the server connection yet, if they can be more than `above`; else 0.
    pub fn injection(&self, above: usize, tag: u8, body: &[u8], cs: &ClientState, srv: &ServerState) -> usize {
        if cs.statements.longest() <= above || self.skip_until_sync || !cs.rewrite {
            return 0;
        }
        let name = match tag {
            frontend::BIND => match parse_bind_head(body) {
                Ok(head) => statement_name(head.statement),
                Err(_) => return 0,
            },
            frontend::DESCRIBE => match parse_target(body) {
                Ok(t) if t.kind == b'S' => statement_name(t.name),
                _ => return 0,
            },
            _ => return 0,
        };
        match cs.statements.get(name) {
            Some(def) if !name.is_empty() && !srv.statements.contains(&def.id) => def.parse_len(),
            _ => 0,
        }
    }

    /// Queues a router-injected simple query (already written to the
    /// server's buffer by the caller).
    pub fn push_internal(&mut self, forward_status: bool) {
        self.fifo.push_back(Expect::Internal { forward_status });
    }

    fn push_synthetic(&mut self, tag: u8, client_undo: Option<ClientUndo>, out: &mut BytesMut) {
        if self.fifo.is_empty() {
            put_message(out, tag, |_| {});
        } else {
            self.fifo.push_back(Expect::Synthetic { tag, client_undo });
        }
    }

    fn flush_synthetic(&mut self, out: &mut BytesMut) {
        while let Some(Expect::Synthetic { tag, .. }) = self.fifo.front() {
            put_message(out, *tag, |_| {});
            self.fifo.pop_front();
        }
    }

    fn maybe_evict(&mut self, srv: &mut ServerState, cap: usize) {
        if let Some(victim) = srv.statements.eviction_candidate(cap) {
            srv.statements.remove(&victim);
            put_target(&mut srv.wbuf, frontend::CLOSE, b'S', &server_name(&victim));
            self.fifo.push_back(Expect::Close { swallow: true, evicted: Some(victim) });
        }
    }

    /// Makes sure `def` exists on the server, injecting a `Parse` if not.
    fn ensure_prepared(&mut self, def: &StmtDef, srv: &mut ServerState, cap: usize) {
        if srv.statements.touch_present(&def.id) {
            return;
        }
        self.maybe_evict(srv, cap);
        srv.statements.touch(def.id);
        put_parse(&mut srv.wbuf, &def.server_name(), &def.query, &def.param_types);
        self.fifo.push_back(Expect::Parse { swallow: true, server_undo: Some(def.id), client_undo: None });
    }

    /// Makes sure that the statement without a name on the server is the client's own. Where the
    /// client has none, the server has none either, and says so.
    fn ensure_unnamed(&mut self, cs: &ClientState, srv: &mut ServerState) {
        let id = cs.unnamed.id();
        if id.is_some() && srv.unnamed == id {
            return;
        }
        match (id, cs.unnamed.copy()) {
            (Some(id), Some(def)) => {
                put_parse(&mut srv.wbuf, b"", &def.query, &def.param_types);
                self.fifo.push_back(Expect::Unnamed { swallow: true, id });
                srv.unnamed = Some(id);
            }
            _ => {
                put_target(&mut srv.wbuf, frontend::CLOSE, b'S', b"");
                self.fifo.push_back(Expect::Close { swallow: true, evicted: None });
                srv.unnamed = None;
            }
        }
    }

    fn binds_unnamed(&mut self, cs: &ClientState, srv: &mut ServerState) {
        self.ensure_unnamed(cs, srv);
        self.only_here = false;
        self.locks(cs.unnamed.locks());
    }

    /// What the client runs takes or gives back locks of its session.
    fn locks(&mut self, locks: Locks) {
        self.unsure |= locks == Locks::Takes || (self.holds_on && locks == Locks::GivesBack);
    }

    /// A text or a `Close` ends the client's statement without a name.
    fn unnamed_ends(&mut self, cs: &mut ClientState, srv: &mut ServerState) {
        cs.unnamed.ends();
        srv.unnamed = None;
        self.only_here = false;
    }

    /// Handles one complete client message (`msg` includes the header).
    pub fn on_client(
        &mut self,
        tag: u8,
        msg: &[u8],
        cs: &mut ClientState,
        srv: &mut ServerState,
        out: &mut BytesMut,
    ) -> Result<(), TrackError> {
        self.on_client_with(tag, msg, None, cs, srv, out)
    }

    /// [`Self::on_client`], with the database's copy of the definition a named `Parse` makes in
    /// transaction mode (crate::prepared::Definitions); without one it gets its own. For a `Parse`
    /// without a name it is the copy for another server connection, if it needs one.
    pub fn on_client_with(
        &mut self,
        tag: u8,
        msg: &[u8],
        def: Option<Arc<StmtDef>>,
        cs: &mut ClientState,
        srv: &mut ServerState,
        out: &mut BytesMut,
    ) -> Result<(), TrackError> {
        let body = &msg[5..];
        if self.skip_until_sync && tag != frontend::SYNC {
            // The server ignores everything until Sync: forward untouched,
            // owe nothing, change nothing.
            srv.wbuf.extend_from_slice(msg);
            return Ok(());
        }
        match tag {
            frontend::QUERY | frontend::FUNCTION_CALL => {
                srv.wbuf.extend_from_slice(msg);
                self.fifo.push_back(Expect::Query);
                srv.statements.new_batch();
                if tag == frontend::QUERY {
                    self.unnamed_ends(cs, srv);
                    if cs.rewrite {
                        self.locks(Locks::of(body));
                    }
                }
            }
            frontend::SYNC => {
                srv.wbuf.extend_from_slice(msg);
                self.fifo.push_back(Expect::Sync);
                self.in_extended = false;
                self.skip_until_sync = false;
                srv.statements.new_batch();
            }
            frontend::PARSE => self.client_parse(msg, body, def, cs, srv, out)?,
            frontend::BIND => {
                let head = parse_bind_head(body)?;
                self.in_extended = true;
                let def = if cs.rewrite && !head.statement.is_empty() {
                    cs.statements.get(statement_name(head.statement))
                } else {
                    None
                };
                match def {
                    Some(def) => {
                        self.ensure_prepared(def, srv, cs.max_server_statements);
                        self.locks(def.locks);
                        let name = def.server_name();
                        put_message(&mut srv.wbuf, frontend::BIND, |b| {
                            put_cstr(b, head.portal);
                            put_cstr(b, &name);
                            b.put_slice(&body[head.rest_at..]);
                        });
                    }
                    // Unnamed, session mode, or unknown to the router (the
                    // server answers "prepared statement does not exist").
                    None => {
                        if cs.rewrite && head.statement.is_empty() {
                            self.binds_unnamed(cs, srv);
                        }
                        srv.wbuf.extend_from_slice(msg);
                    }
                }
                self.fifo.push_back(Expect::Bind);
            }
            frontend::DESCRIBE => {
                let t = parse_target(body)?;
                self.in_extended = true;
                let def = if cs.rewrite && t.kind == b'S' && !t.name.is_empty() {
                    cs.statements.get(statement_name(t.name))
                } else {
                    None
                };
                match def {
                    Some(def) => {
                        self.ensure_prepared(def, srv, cs.max_server_statements);
                        put_target(&mut srv.wbuf, frontend::DESCRIBE, b'S', &def.server_name());
                    }
                    None => {
                        if cs.rewrite && t.kind == b'S' && t.name.is_empty() {
                            self.ensure_unnamed(cs, srv);
                        }
                        srv.wbuf.extend_from_slice(msg);
                    }
                }
                self.fifo.push_back(Expect::Describe);
            }
            frontend::CLOSE => {
                let t = parse_target(body)?;
                self.in_extended = true;
                if cs.rewrite && t.kind == b'S' && !t.name.is_empty() {
                    // Server-side statements are shared; only the client's
                    // name goes away.
                    let name = statement_name(t.name);
                    let previous = cs.statements.remove(name);
                    self.push_synthetic(backend::CLOSE_COMPLETE, Some(ClientUndo { name: name.into(), previous }), out);
                } else {
                    if cs.rewrite && t.kind == b'S' {
                        self.unnamed_ends(cs, srv);
                    }
                    srv.wbuf.extend_from_slice(msg);
                    self.fifo.push_back(Expect::Close { swallow: false, evicted: None });
                }
            }
            frontend::EXECUTE => {
                srv.wbuf.extend_from_slice(msg);
                self.in_extended = true;
                self.fifo.push_back(Expect::Execute);
            }
            frontend::FLUSH | frontend::COPY_DATA | frontend::COPY_DONE | frontend::COPY_FAIL => {
                srv.wbuf.extend_from_slice(msg);
            }
            _ => return Err(TrackError::Client(ProtocolError("unexpected frontend message type"))),
        }
        Ok(())
    }

    /// Whether the server ignores everything up to the next `Sync` (an error in the batch):
    /// messages then pass untouched.
    pub fn skipping(&self) -> bool {
        self.skip_until_sync
    }

    /// A `Bind` too large to hold (fleet-protocol.md "The routers bound themselves"): its head,
    /// the portal and statement names in `names` (the body up to them), is rewritten as
    /// [`Self::on_client`] does and written with the new length; the caller streams the rest
    /// of the body (`body_len - names.len()` bytes) untouched.
    pub fn on_client_bind_head(
        &mut self,
        names: &[u8],
        body_len: usize,
        cs: &mut ClientState,
        srv: &mut ServerState,
    ) -> Result<(), TrackError> {
        let head = parse_bind_head(names)?;
        self.in_extended = true;
        let def = if cs.rewrite && !head.statement.is_empty() {
            cs.statements.get(statement_name(head.statement))
        } else {
            None
        };
        let rest = body_len - head.rest_at;
        match def {
            Some(def) => {
                self.ensure_prepared(def, srv, cs.max_server_statements);
                self.locks(def.locks);
                let name = def.server_name();
                put_bind_head(&mut srv.wbuf, head.portal, &name, rest);
            }
            None => {
                if cs.rewrite && head.statement.is_empty() {
                    self.binds_unnamed(cs, srv);
                }
                put_bind_head(&mut srv.wbuf, head.portal, head.statement, rest);
            }
        }
        self.fifo.push_back(Expect::Bind);
        Ok(())
    }

    /// Accounts for a client message that is being streamed (only its
    /// header has been seen). Only types that need no rewriting stream.
    pub fn on_client_streamed(
        &mut self,
        tag: u8,
        cs: &mut ClientState,
        srv: &mut ServerState,
    ) -> Result<(), TrackError> {
        if self.skip_until_sync {
            return Ok(());
        }
        match tag {
            frontend::QUERY | frontend::FUNCTION_CALL => {
                self.fifo.push_back(Expect::Query);
                if tag == frontend::QUERY {
                    self.unnamed_ends(cs, srv);
                }
            }
            frontend::PARSE => {
                self.in_extended = true;
                self.fifo.push_back(Expect::Parse { swallow: false, server_undo: None, client_undo: None });
            }
            frontend::BIND => {
                self.in_extended = true;
                self.fifo.push_back(Expect::Bind);
            }
            frontend::COPY_DATA | frontend::COPY_FAIL => {}
            _ => return Err(TrackError::Client(ProtocolError("unexpected frontend message type"))),
        }
        Ok(())
    }

    fn client_parse(
        &mut self,
        msg: &[u8],
        body: &[u8],
        def: Option<Arc<StmtDef>>,
        cs: &mut ClientState,
        srv: &mut ServerState,
        out: &mut BytesMut,
    ) -> Result<(), TrackError> {
        let p = parse_parse(body)?;
        self.in_extended = true;
        if !cs.rewrite {
            srv.wbuf.extend_from_slice(msg);
            self.fifo.push_back(Expect::Parse { swallow: false, server_undo: None, client_undo: None });
            return Ok(());
        }
        if p.name.is_empty() {
            let id = cs.unnamed.new_one(def, Locks::of(p.query));
            srv.wbuf.extend_from_slice(msg);
            self.fifo.push_back(Expect::Unnamed { swallow: false, id });
            srv.unnamed = Some(id);
            self.only_here = false;
            return Ok(());
        }
        let name = statement_name(p.name);
        if cs.statements.len() >= cs.max_statements && cs.statements.get(name).is_none() {
            return Err(TrackError::TooManyStatements);
        }
        let def = def.unwrap_or_else(|| Arc::new(StmtDef::new(p.query, p.param_types, cs.search_path())));
        let previous = cs.statements.insert(name, def.clone());
        let client_undo = Some(ClientUndo { name: name.into(), previous });
        if srv.statements.touch_present(&def.id) {
            self.push_synthetic(backend::PARSE_COMPLETE, client_undo, out);
        } else {
            self.maybe_evict(srv, cs.max_server_statements);
            srv.statements.touch(def.id);
            put_parse(&mut srv.wbuf, &def.server_name(), &def.query, &def.param_types);
            self.fifo.push_back(Expect::Parse { swallow: false, server_undo: Some(def.id), client_undo });
        }
        Ok(())
    }

    /// Drops owed responses up to (not including) the next `Sync` after an
    /// error, undoing their side effects in reverse order.
    fn pop_until_sync(&mut self, cs: &mut ClientState, srv: &mut ServerState) {
        let mut dropped = Vec::new();
        while let Some(front) = self.fifo.front() {
            if matches!(front, Expect::Sync) {
                break;
            }
            if let Some(e) = self.fifo.pop_front() {
                dropped.push(e);
            }
        }
        if self.fifo.is_empty() {
            self.skip_until_sync = true;
        }
        for e in dropped.into_iter().rev() {
            match e {
                Expect::Parse { server_undo, client_undo, .. } => {
                    if let Some(id) = server_undo {
                        srv.statements.remove(&id);
                    }
                    if let Some(u) = client_undo {
                        cs.statements.restore(&u.name, u.previous);
                    }
                }
                // Refused, or skipped: then the one before it is still there, and may be another
                // client's. A newer one, of the next batch, stays.
                Expect::Unnamed { swallow, id } => {
                    if srv.unnamed == Some(id) {
                        srv.unnamed = None;
                    }
                    if !swallow && cs.unnamed.id() == Some(id) {
                        cs.unnamed.ends();
                        self.only_here = false;
                    }
                }
                Expect::Synthetic { client_undo: Some(u), .. } => cs.statements.restore(&u.name, u.previous),
                Expect::Close { evicted: Some(id), .. } => srv.statements.touch(id),
                _ => {}
            }
        }
    }

    /// Handles one complete server message (or the header of a streamed
    /// one: `DataRow`/`CopyData`, see [`Self::stream_disposition`]).
    pub fn on_server(
        &mut self,
        tag: u8,
        msg: &[u8],
        cs: &mut ClientState,
        srv: &mut ServerState,
        out: &mut BytesMut,
    ) -> Result<(), TrackError> {
        let body = &msg[5..];
        let internal = matches!(self.fifo.front(), Some(Expect::Internal { .. }));
        let p = |e: ProtocolError| TrackError::Server(e.0);
        match tag {
            backend::PARAMETER_STATUS => {
                let (k, v) = backend::parse_parameter_status(body).map_err(p)?;
                let (k, v) = (String::from_utf8_lossy(k), String::from_utf8_lossy(v));
                srv.params.set(&k, &v);
                let forward = match self.fifo.front() {
                    Some(Expect::Internal { forward_status }) => *forward_status,
                    _ => true,
                };
                if forward {
                    if let Some(name) = tracked_name(&k) {
                        cs.wanted.set(name, &v);
                        if cs.wanted.bytes() > MAX_TRACKED_BYTES {
                            return Err(TrackError::ParamsTooLarge);
                        }
                    }
                    out.extend_from_slice(msg);
                }
            }
            backend::NOTICE_RESPONSE => {
                if !internal {
                    out.extend_from_slice(msg);
                }
            }
            backend::NOTIFICATION_RESPONSE => out.extend_from_slice(msg),
            backend::ERROR_RESPONSE => {
                self.copy_in = false;
                self.copy_out = false;
                match self.fifo.front() {
                    Some(Expect::Query) | None => out.extend_from_slice(msg),
                    Some(Expect::Internal { .. }) => {
                        if self.internal_error.is_none() {
                            self.internal_error = Some(backend::parse_error(body).map_err(p)?);
                        }
                    }
                    Some(_) => {
                        out.extend_from_slice(msg);
                        self.pop_until_sync(cs, srv);
                    }
                }
            }
            backend::READY_FOR_QUERY => {
                let status = backend::parse_ready(body).map_err(p)?;
                match self.fifo.pop_front() {
                    Some(Expect::Sync | Expect::Query) => out.extend_from_slice(msg),
                    Some(Expect::Internal { .. }) => {}
                    _ => return Err(desync()),
                }
                self.txn_status = status;
                self.copy_in = false;
                self.copy_out = false;
            }
            backend::PARSE_COMPLETE => match self.fifo.pop_front() {
                Some(Expect::Parse { swallow, .. } | Expect::Unnamed { swallow, .. }) => {
                    if !swallow {
                        out.extend_from_slice(msg);
                    }
                }
                _ => return Err(desync()),
            },
            backend::BIND_COMPLETE => match self.fifo.pop_front() {
                Some(Expect::Bind) => out.extend_from_slice(msg),
                _ => return Err(desync()),
            },
            backend::CLOSE_COMPLETE => match self.fifo.pop_front() {
                Some(Expect::Close { swallow, .. }) => {
                    if !swallow {
                        out.extend_from_slice(msg);
                    }
                }
                _ => return Err(desync()),
            },
            backend::PARAMETER_DESCRIPTION => match self.fifo.front() {
                Some(Expect::Describe) => out.extend_from_slice(msg),
                _ => return Err(desync()),
            },
            backend::ROW_DESCRIPTION | backend::NO_DATA => match self.fifo.front() {
                Some(Expect::Describe) => {
                    self.fifo.pop_front();
                    out.extend_from_slice(msg);
                }
                Some(Expect::Query) if tag == backend::ROW_DESCRIPTION => out.extend_from_slice(msg),
                Some(Expect::Internal { .. }) if tag == backend::ROW_DESCRIPTION => {}
                _ => return Err(desync()),
            },
            backend::DATA_ROW => match self.fifo.front() {
                Some(Expect::Execute | Expect::Query) => out.extend_from_slice(msg),
                Some(Expect::Internal { .. }) => {}
                _ => return Err(desync()),
            },
            backend::COMMAND_COMPLETE | backend::EMPTY_QUERY_RESPONSE => {
                self.copy_in = false;
                self.copy_out = false;
                if tag == backend::COMMAND_COMPLETE {
                    let cmd = backend::parse_command_tag(body).map_err(p)?;
                    if cmd == b"DEALLOCATE ALL" || cmd == b"DISCARD ALL" {
                        srv.statements.clear();
                        if !internal {
                            cs.statements.clear();
                        }
                    }
                    // A client's `SET`/`RESET` (or `SET LOCAL`, which has the
                    // same tag) may leave a session setting behind: the
                    // connection is reset before it serves another client.
                    if !internal && (cmd == b"SET" || cmd == b"RESET") {
                        srv.session_dirty = true;
                    }
                    if cmd == b"DISCARD ALL" {
                        srv.session_dirty = false;
                    }
                    if !internal && cs.rewrite {
                        let ends = cmd == b"UNLISTEN" || cmd == b"DISCARD ALL";
                        self.unsure |= cmd == b"LISTEN" || (self.holds_on && ends);
                    }
                }
                match self.fifo.front() {
                    Some(Expect::Execute) => {
                        self.fifo.pop_front();
                        out.extend_from_slice(msg);
                    }
                    Some(Expect::Query) => out.extend_from_slice(msg),
                    Some(Expect::Internal { .. }) => {}
                    _ => return Err(desync()),
                }
            }
            backend::PORTAL_SUSPENDED => match self.fifo.pop_front() {
                Some(Expect::Execute) => out.extend_from_slice(msg),
                _ => return Err(desync()),
            },
            backend::COPY_IN_RESPONSE | backend::COPY_OUT_RESPONSE | backend::COPY_BOTH_RESPONSE => {
                match self.fifo.front() {
                    Some(Expect::Execute | Expect::Query) => {}
                    _ => return Err(desync()),
                }
                if tag != backend::COPY_OUT_RESPONSE {
                    self.copy_in = true;
                }
                if tag != backend::COPY_IN_RESPONSE {
                    self.copy_out = true;
                }
                out.extend_from_slice(msg);
            }
            backend::COPY_DATA => {
                if !self.copy_out {
                    return Err(desync());
                }
                out.extend_from_slice(msg);
            }
            backend::COPY_DONE => {
                self.copy_out = false;
                out.extend_from_slice(msg);
            }
            backend::FUNCTION_CALL_RESPONSE => match self.fifo.front() {
                Some(Expect::Query) => out.extend_from_slice(msg),
                _ => return Err(desync()),
            },
            _ => return Err(TrackError::Server("unknown message type from the server")),
        }
        self.flush_synthetic(out);
        Ok(())
    }

    /// Whether rows go to the client as they are: they answer a query or an `Execute` of its own.
    pub fn rows_pass(&self) -> bool {
        matches!(self.fifo.front(), Some(Expect::Execute | Expect::Query))
    }

    /// For a server message too large to hold whole: whether its bytes go
    /// to the client. Only row and COPY data may stream.
    pub fn stream_disposition(&self, tag: u8) -> Result<bool, TrackError> {
        match (tag, self.fifo.front()) {
            (backend::DATA_ROW, Some(Expect::Execute | Expect::Query)) => Ok(true),
            (backend::DATA_ROW, Some(Expect::Internal { .. })) => Ok(false),
            (backend::COPY_DATA, _) if self.copy_out => Ok(true),
            (backend::FUNCTION_CALL_RESPONSE, Some(Expect::Query)) => Ok(true),
            _ => Err(TrackError::Server("oversized message from the server")),
        }
    }
}

#[cfg(test)]
mod tests;
