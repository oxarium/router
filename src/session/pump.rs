//! The data path of one client: a single poll loop that moves bytes both
//! ways between the client and its attached server connection.
//!
//! Both directions are polled in the same loop with bounded output buffers,
//! so a peer that stops reading only stalls its own direction (no deadlock
//! when both sides write at once). Messages that need inspection are held
//! whole; large row and COPY data stream through. An idle client holds no
//! read buffer: the loop waits for socket readiness first.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::Sleep;
use tokio_util::io::poll_read_buf;

use super::rest::Rest;
use super::tracker::{ClientState, MAX_TRACKED_BYTES, TrackError, Tracker};
use crate::budget::{Budget, Share, Source};
use crate::pool::{KillReason, SessionCtl};
use crate::prepared::{Definitions, StmtDef, statement_id};
use crate::protocol::backend::{self, ErrorFields};
use crate::protocol::frontend::{self, parse_bind_head, parse_parse, parse_target};
use crate::protocol::{ProtocolError, read_header};
use crate::routes::PoolMode;
use crate::server::{Conn, READ_BUFFER, ServerState};

/// A client transport. TCP clients can wait for readability without a
/// buffer; other transports (TLS) are simply read.
pub trait ClientIo: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    fn poll_read_ready(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// The TCP socket underneath (socket options under pressure).
    fn tcp(&self) -> &TcpStream;

    /// The TCP socket itself, where nothing lies between it and the client ([`crate::farewell`]).
    fn into_tcp(self) -> Option<TcpStream>;
}

impl ClientIo for TcpStream {
    fn poll_read_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        TcpStream::poll_read_ready(self, cx)
    }

    fn tcp(&self) -> &TcpStream {
        self
    }

    fn into_tcp(self) -> Option<TcpStream> {
        Some(self)
    }
}

impl ClientIo for tokio_rustls::server::TlsStream<TcpStream> {
    fn tcp(&self) -> &TcpStream {
        self.get_ref().0
    }

    fn into_tcp(self) -> Option<TcpStream> {
        None
    }
}

const CLIENT_READ_CHUNK: usize = 8 * 1024;
/// The client's output starts with this much at least: a small answer in one allocation.
const FIRST_OUTPUT: usize = 1024;
/// Stop reading a side while this much is queued for the other. What an attached session can
/// hold for a slow reader, per direction (the kernel's socket buffers do the rest).
const HIGH_WATER: usize = 64 * 1024;
/// Larger messages of pass-through types stream instead of being held.
pub const STREAM_THRESHOLD: usize = 64 * 1024;
/// What a client may make the router hold without a share, each way, while it has no server
/// connection: a message that is not whole after this much takes a share (or streams), and the
/// router's own answers stop the client here. A server connection is released only once what
/// waits for the client is below it.
pub const FREE: usize = 8 << 10;
/// A client's statement names take budget in pieces of this size. Small: a name costs about a
/// hundred bytes, and one piece per client of 600 clients of one database must fit in the
/// database's share (16 KiB pieces were 9.6 MiB of its 8 MiB at the default limit).
pub const STATEMENT_CHUNK: usize = 2 << 10;
/// The portal and statement names of a `Bind` are found within this much of its body
/// (Postgres keeps 63 bytes of each).
const MAX_BIND_NAMES: usize = FREE;

/// The length of a `Bind`'s two names (with their NULs) at the start of `body`, once both
/// have arrived.
fn bind_names_len(body: &[u8]) -> Option<usize> {
    let first = body.iter().position(|&b| b == 0)?;
    let second = body[first + 1..].iter().position(|&b| b == 0)?;
    Some(first + 1 + second + 1)
}

/// The longest statement without a name of which the router keeps a copy (transaction mode).
const COPIED_AT_MOST: usize = 16 << 10;

/// Whether the statement without a name that a `Parse` has just made is bound in the same batch, as
/// far as that has come (`behind`).
fn bound_in_its_batch(mut behind: &[u8]) -> bool {
    while let [tag, a, b, c, d, body @ ..] = behind {
        match *tag {
            frontend::BIND => {
                if bind_names_len(body)
                    .and_then(|names| parse_bind_head(&body[..names]).ok())
                    .is_none_or(|head| head.statement.is_empty())
                {
                    return true;
                }
            }
            frontend::SYNC | frontend::QUERY | frontend::PARSE => return false,
            _ => {}
        }
        let body_len = (u32::from_be_bytes([*a, *b, *c, *d]) as usize).saturating_sub(4);
        let Some(next) = body.get(body_len..) else { return false };
        behind = next;
    }
    false
}

/// Responses a client may have owed to it at once: past this the router stops processing what
/// it sends (as Postgres does when its output is not read) after a `Flush` to the server, so
/// that the server sends what it keeps for a `Sync` (no deadlock).
pub const MAX_OWED: usize = 4096;

/// Where a database keeps its statement definitions, and what they are charged to.
pub struct DefinitionStore {
    pub definitions: Arc<Definitions>,
    pub budget: Arc<Budget>,
    pub database: Arc<str>,
    /// The client's address: a definition counts against the address that made it first, so
    /// that two databases of one address cannot take what stays for everybody.
    pub source: Option<Source>,
}

/// Frontend messages that are always small (`Describe`, `Close`, `Execute`,
/// `Sync`, `Flush`, `Terminate`, `CopyDone`, `CopyFail`).
const SMALL_MESSAGE: usize = 64 * 1024;
/// Largest server message at all (Postgres' own limit is 1 GiB).
const MAX_SERVER_MESSAGE: usize = 1 << 30;

/// Why the loop stopped.
#[derive(Debug)]
pub enum Event {
    /// The client sent a message and no server is attached.
    NeedServer,
    /// Transaction mode: the attached server finished the transaction.
    Release,
    /// An app's session is quiet and was asked to give its server connection back.
    Rest,
    /// It may have changed what the app's next sessions begin with.
    Defaults,
    /// A client message must be held whole and needs this much budget.
    NeedBudget(usize),
    /// A server message must be held whole and needs this much budget.
    NeedServerBudget(usize),
    /// A client message that holds budget did not arrive in time.
    Stalled,
    /// The client's statement names need this many more [`STATEMENT_CHUNK`]s of budget.
    NeedStatementBudget(usize),
    /// A new statement definition of the database needs this much of what stays.
    NeedDefinitionBudget(usize),
    /// The router is about to write this much of its own to the server (a definition prepared
    /// again for a `Bind`) and needs budget for it until it is written.
    NeedWriteBudget(usize),
    /// The client closed the connection or sent `Terminate`.
    ClientGone,
    /// The server connection failed.
    ServerGone,
    /// The router ended the session.
    Killed(KillReason),
    /// A router-injected query failed (e.g. an invalid parameter value).
    InternalFailed(ErrorFields),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PumpError {
    Client(ProtocolError),
    Server(&'static str),
    TooManyStatements,
    /// A client message that must be held whole is larger than the router holds.
    TooLarge,
    /// The client's tracked parameters are too large.
    ParamsTooLarge,
}

impl From<TrackError> for PumpError {
    fn from(e: TrackError) -> Self {
        match e {
            TrackError::Client(p) => Self::Client(p),
            TrackError::Server(m) => Self::Server(m),
            TrackError::TooManyStatements => Self::TooManyStatements,
            TrackError::ParamsTooLarge => Self::ParamsTooLarge,
        }
    }
}

fn allowed_frontend(tag: u8) -> bool {
    matches!(
        tag,
        frontend::BIND
            | frontend::CLOSE
            | frontend::COPY_DATA
            | frontend::COPY_DONE
            | frontend::COPY_FAIL
            | frontend::DESCRIBE
            | frontend::EXECUTE
            | frontend::FLUSH
            | frontend::FUNCTION_CALL
            | frontend::PARSE
            | frontend::QUERY
            | frontend::SYNC
            | frontend::TERMINATE
    )
}

pub struct Pump<C> {
    pub client: C,
    pub cin: BytesMut,
    pub cout: BytesMut,
    pub server: Option<Conn>,
    pub tracker: Tracker,
    pub cs: ClientState,
    pub mode: PoolMode,
    /// The budget of the client message being received whole, and until when it must be in.
    pub budget: Option<Share>,
    hold_timer: Option<Pin<Box<Sleep>>>,
    /// The length of the client message being received whole with [`Self::budget`].
    held_total: usize,
    /// The budget of the server message being received whole.
    pub server_budget: Option<Share>,
    /// The budget of the client's statement names (transaction mode), in chunks.
    pub statements_budget: Vec<Share>,
    /// The database's statement definitions (transaction mode).
    pub definitions: Option<Box<DefinitionStore>>,
    /// A share for the next new definition, taken while the pump waited.
    pub definition_share: Option<Share>,
    /// A share for what the router writes of its own for the next message.
    pub write_budget: Option<Share>,
    /// Shares of what is in the server's write buffer, kept until it is below [`HIGH_WATER`].
    writing: Vec<Share>,
    /// A `Flush` was sent because [`MAX_OWED`] was reached.
    owed_flush: bool,
    max_message: usize,
    max_held: usize,
    /// Bytes of the current client message still to pass through.
    pub c_stream_left: usize,
    /// Bytes of the current server message still to pass through.
    pub s_stream_left: usize,
    s_stream_forward: bool,
    client_flush_pending: bool,
    progress: bool,
    ctl: Arc<SessionCtl>,
    /// Bytes written to the client since the pool's counter last took them.
    pub written: u64,
    /// When the attached server connection was taken (transaction latency).
    pub attached_at: Option<std::time::Instant>,
    /// The traffic class slot of the current transaction (#37).
    pub traffic: Option<crate::traffic::Slot>,
    /// A refused extended-protocol batch: messages are dropped up to its
    /// `Sync`, answered with `ReadyForQuery` (#37).
    pub discard_until_sync: bool,
    discard_left: usize,
    /// The pressure level the sockets were last set for.
    applied: crate::pressure::Level,
    /// A Data API session: it keeps its server connection, and may leave with it attached when
    /// nothing is owed on it and no transaction is open ([`KillReason::Leaving`]).
    pub leave_attached: bool,
    /// An app's session, which gives its server connection back while it is quiet.
    pub rest: Option<Box<Rest>>,
}

/// Whether a backslash escapes in every string that the client sends now.
fn escapes(server: &ServerState) -> bool {
    server.params.get("standard_conforming_strings") == Some("off")
}

impl<C: ClientIo> Pump<C> {
    pub fn new(
        client: C,
        cin: BytesMut,
        cs: ClientState,
        mode: PoolMode,
        max_message: usize,
        max_held: usize,
        ctl: Arc<SessionCtl>,
    ) -> Self {
        Self {
            client,
            cin,
            cout: BytesMut::new(),
            server: None,
            tracker: Tracker::new(),
            cs,
            mode,
            budget: None,
            hold_timer: None,
            held_total: 0,
            server_budget: None,
            statements_budget: Vec::new(),
            definitions: None,
            definition_share: None,
            write_budget: None,
            writing: Vec::new(),
            owed_flush: false,
            max_message,
            max_held,
            c_stream_left: 0,
            s_stream_left: 0,
            s_stream_forward: false,
            client_flush_pending: false,
            progress: false,
            ctl,
            written: 0,
            attached_at: None,
            traffic: None,
            discard_until_sync: false,
            discard_left: 0,
            applied: crate::pressure::Level::Calm,
            leave_attached: false,
            rest: None,
        }
    }

    /// Attaches a server connection with a fresh tracker.
    pub fn attach(&mut self, mut conn: Conn) {
        self.tracker = Tracker::with_queue(std::mem::take(&mut conn.state.queue));
        self.s_stream_left = 0;
        if self.applied >= crate::pressure::Level::Tight && !conn.tightened {
            crate::sockopt::tighten_server(&conn.stream);
            conn.tightened = true;
        }
        self.ctl.server_inode.store(conn.inode, Ordering::Relaxed);
        self.server = Some(conn);
    }

    pub fn detach(&mut self) -> Option<Conn> {
        self.ctl.server_inode.store(0, Ordering::Relaxed);
        self.server.take()
    }

    /// [`Self::detach`] after [`Event::Release`]: nothing is owed, and what the tracker used goes
    /// with the connection.
    pub fn finish(&mut self) -> Option<Conn> {
        let mut conn = self.detach()?;
        conn.state.queue = self.tracker.take_queue();
        Some(conn)
    }

    /// Whether the attached server's state is fully known (no response
    /// owed, nothing half-sent or half-received).
    pub fn server_quiescent(&self) -> bool {
        self.c_stream_left == 0
            && self.s_stream_left == 0
            && self.tracker.is_quiescent()
            && self.server.as_ref().is_some_and(|s| s.rbuf.is_empty() && s.state.wbuf.is_empty())
    }

    /// The budget for a client message of `bytes`: it must then arrive at 1 MiB/s at least,
    /// after 10 s of grace, or the session ends (nothing keeps a share without progress).
    pub fn hold(&mut self, share: Share, bytes: usize) {
        let within = Duration::from_secs(10) + Duration::from_millis((bytes >> 10) as u64);
        self.budget = Some(share);
        self.held_total = bytes;
        self.hold_timer = Some(Box::pin(tokio::time::sleep(within)));
    }

    /// How much may wait for the client before it is no longer read: [`HIGH_WATER`] with a
    /// server connection (there are few of them), [`FREE`] without.
    fn cout_limit(&self) -> usize {
        if self.server.is_some() { HIGH_WATER } else { FREE }
    }

    /// How much of the client's input may wait in `cin`: a message held whole with its share,
    /// otherwise a small message (or a `Bind`'s names); what streams passes [`HIGH_WATER`] at
    /// a time, so a server that reads slowly does not make `cin` grow.
    fn cin_limit(&self) -> usize {
        let small = MAX_BIND_NAMES + 6;
        if self.budget.is_some() { self.held_total.max(small) } else { small }
    }

    /// The chunks of budget the statement definitions need beyond those they have; gives back
    /// what they no longer need (keeping one chunk of slack).
    fn statement_chunks_needed(&mut self) -> Option<usize> {
        let need = self.cs.statements.bytes();
        let have = self.statements_budget.len() * STATEMENT_CHUNK;
        if need > have {
            return Some((need - have).div_ceil(STATEMENT_CHUNK));
        }
        while self.statements_budget.len() * STATEMENT_CHUNK >= need + 2 * STATEMENT_CHUNK {
            self.statements_budget.pop();
        }
        None
    }

    /// The socket options of a pressure level that changed: under pressure a low lowat for the
    /// client and a bounded receive buffer for the attached server (for its life); in calm the
    /// client's lowat is the kernel's again.
    fn apply_level(&mut self) {
        let level = self.ctl.level();
        if level == self.applied {
            return;
        }
        let tight = level >= crate::pressure::Level::Tight;
        if tight != (self.applied >= crate::pressure::Level::Tight) {
            crate::sockopt::client_lowat(self.client.tcp(), tight);
        }
        if tight
            && let Some(s) = self.server.as_mut()
            && !s.tightened
        {
            crate::sockopt::tighten_server(&s.stream);
            s.tightened = true;
        }
        self.applied = level;
    }

    /// What the router queues for this session, and that it moved (crate::pressure).
    fn note(&self, moved: bool) {
        let server = self.server.as_ref().map_or(0, |s| s.rbuf.len() + s.state.wbuf.len());
        self.ctl.queued.store(self.cin.len() + self.cout.len() + server, Ordering::Relaxed);
        if moved {
            self.ctl.moved();
        }
    }

    /// Nothing of this session is in flight: no server connection (or, for a Data API session,
    /// one that owes nothing, holds nothing and has no transaction open), nothing of the client's
    /// unanswered or half read, nothing waiting to be written ([`KillReason::Leaving`]).
    fn quiet(&self) -> bool {
        (self.server.is_none() || self.leave_attached) && self.idle()
    }

    /// Nothing is under way: nothing of the client's unanswered or half read, nothing waiting to be
    /// written to it, and a server connection owes nothing, holds nothing and has no transaction
    /// open.
    fn idle(&self) -> bool {
        self.cin.is_empty()
            && self.cout.is_empty()
            && !self.client_flush_pending
            && self.c_stream_left == 0
            && self.budget.is_none()
            && self.server.as_ref().is_none_or(|s| {
                self.s_stream_left == 0 && self.tracker.is_idle() && s.rbuf.is_empty() && s.state.wbuf.is_empty()
            })
    }

    /// Whether the session was asked to rest and does so now. One that is in the middle of
    /// something is asked again when it has gone on.
    fn rests(&self) -> bool {
        let Some(rest) = &self.rest else { return false };
        if !self.ctl.asked_to_rest() {
            return false;
        }
        if rest.stays() {
            self.ctl.may_rest(false);
            return false;
        }
        let rests = self.idle();
        if !rests {
            self.ctl.keeps_its_connection();
        }
        rests
    }

    /// Whether a text of the client's may have changed the defaults of its role or its database,
    /// and its transaction is over. Once for each.
    fn changed_defaults(&mut self) -> bool {
        let changed = self.rest.as_ref().is_some_and(|r| r.defaults) && self.idle();
        if changed && let Some(rest) = &mut self.rest {
            rest.defaults = false;
        }
        changed
    }

    /// Whether `reason` ends the session now: a session told to leave goes when it is quiet.
    fn ends(&self, reason: KillReason) -> bool {
        reason != KillReason::Leaving || self.quiet()
    }

    pub fn poll_run(&mut self, cx: &mut Context<'_>) -> Poll<Result<Event, PumpError>> {
        // One registration per poll: whatever ends the session after it wakes the task again.
        let killed = self.ctl.poll_killed(cx);
        if let Some(reason) = killed
            && self.ends(reason)
        {
            return Poll::Ready(Ok(Event::Killed(reason)));
        }
        self.apply_level();
        let mut moved = false;
        let result = self.poll_inner(cx, &mut moved, killed.is_some());
        self.note(moved);
        result
    }

    /// `told`: the session was told to end when this poll began (only then is a quiet moment
    /// looked for when nothing moves).
    fn poll_inner(&mut self, cx: &mut Context<'_>, moved: &mut bool, told: bool) -> Poll<Result<Event, PumpError>> {
        loop {
            if let Some(reason) = self.ctl.killed()
                && self.ends(reason)
            {
                return Poll::Ready(Ok(Event::Killed(reason)));
            }
            if let Some(timer) = self.hold_timer.as_mut()
                && timer.as_mut().poll(cx).is_ready()
            {
                return Poll::Ready(Ok(Event::Stalled));
            }
            self.progress = false;

            // 1. Bytes for the client.
            if !self.cout.is_empty() {
                match Pin::new(&mut self.client).poll_write(cx, &self.cout) {
                    Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return Poll::Ready(Ok(Event::ClientGone)),
                    Poll::Ready(Ok(n)) => {
                        self.cout.advance(n);
                        self.written += n as u64;
                        self.client_flush_pending = true;
                        self.progress = true;
                    }
                    Poll::Pending => {}
                }
            }
            if self.client_flush_pending && self.cout.is_empty() {
                match Pin::new(&mut self.client).poll_flush(cx) {
                    Poll::Ready(Ok(())) => self.client_flush_pending = false,
                    Poll::Ready(Err(_)) => return Poll::Ready(Ok(Event::ClientGone)),
                    Poll::Pending => {}
                }
            }

            // 2. Bytes for the server.
            if let Some(s) = self.server.as_mut()
                && !s.state.wbuf.is_empty()
            {
                match Pin::new(&mut s.stream).poll_write(cx, &s.state.wbuf) {
                    Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return Poll::Ready(Ok(Event::ServerGone)),
                    Poll::Ready(Ok(n)) => {
                        s.state.wbuf.advance(n);
                        self.progress = true;
                    }
                    Poll::Pending => {}
                }
            }
            if !self.writing.is_empty() && self.server.as_ref().is_none_or(|s| s.state.wbuf.len() < HIGH_WATER) {
                self.writing.clear();
            }

            // 3. Bytes from the server.
            if self.cout.len() < HIGH_WATER
                && let Some(s) = self.server.as_mut()
            {
                if s.rbuf.capacity() - s.rbuf.len() < 4096 {
                    // The start of a message at the end of the buffer moves to its start; only one
                    // that fills more than half of it needs a larger buffer.
                    let part = s.rbuf.len();
                    s.rbuf.reserve(if part <= READ_BUFFER / 2 { READ_BUFFER - part } else { READ_BUFFER });
                }
                match poll_read_buf(Pin::new(&mut s.stream), cx, &mut s.rbuf) {
                    Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return Poll::Ready(Ok(Event::ServerGone)),
                    Poll::Ready(Ok(n)) => {
                        s.received += n;
                        self.progress = true;
                    }
                    Poll::Pending => {}
                }
            }
            match self.process_server() {
                Ok(Some(ev)) => return Poll::Ready(Ok(ev)),
                Ok(None) => {}
                Err(e) => return Poll::Ready(Err(e)),
            }

            // 4. Bytes from the client.
            // Not while the client does not read what it is owed (the router's answers go to
            // `cout` too), nor past MAX_OWED.
            let server_room = self.server.as_ref().is_none_or(|s| s.state.wbuf.len() < HIGH_WATER);
            let client_room = self.cout.len() < self.cout_limit() && self.tracker.owed() < MAX_OWED;
            if server_room && client_room && self.cin.len() < self.cin_limit() {
                let ready = if self.cin.capacity() == 0 {
                    match self.client.poll_read_ready(cx) {
                        Poll::Ready(Ok(())) => true,
                        Poll::Ready(Err(_)) => return Poll::Ready(Ok(Event::ClientGone)),
                        Poll::Pending => false,
                    }
                } else {
                    true
                };
                if ready {
                    if self.cin.capacity() - self.cin.len() < 1024 {
                        self.cin.reserve(CLIENT_READ_CHUNK);
                    }
                    match poll_read_buf(Pin::new(&mut self.client), cx, &mut self.cin) {
                        Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return Poll::Ready(Ok(Event::ClientGone)),
                        Poll::Ready(Ok(_)) => self.progress = true,
                        Poll::Pending => {}
                    }
                }
            }
            match self.process_client() {
                Ok(Some(ev)) => return Poll::Ready(Ok(ev)),
                Ok(None) => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            if let Some(chunks) = self.statement_chunks_needed() {
                return Poll::Ready(Ok(Event::NeedStatementBudget(chunks)));
            }
            if self.should_release() {
                return Poll::Ready(Ok(Event::Release));
            }

            if !self.progress {
                // Told to leave, and this pass made the session quiet without moving more (the
                // last flush): it goes now, not at the client's next message.
                if told && self.quiet() {
                    return Poll::Ready(Ok(Event::Killed(KillReason::Leaving)));
                }
                if self.changed_defaults() {
                    return Poll::Ready(Ok(Event::Defaults));
                }
                if self.rests() {
                    return Poll::Ready(Ok(Event::Rest));
                }
                self.shrink_idle();
                return Poll::Pending;
            }
            *moved = true;
        }
    }

    /// The database's copy of the definition a named `Parse` in transaction mode makes:
    /// `Ok(None)` when it makes none or there is no store, `Err(bytes)` when a new one needs
    /// this much of what stays first.
    fn definition(
        store: Option<&DefinitionStore>,
        server: bool,
        spare: &mut Option<Share>,
        cs: &ClientState,
        skipping: bool,
        tag: u8,
        body: &[u8],
    ) -> Result<Result<Option<Arc<StmtDef>>, usize>, PumpError> {
        if tag != frontend::PARSE || !cs.rewrite || skipping {
            return Ok(Ok(None));
        }
        let Some(store) = store else { return Ok(Ok(None)) };
        let p = parse_parse(body).map_err(PumpError::Client)?;
        if p.name.is_empty() {
            return Ok(Ok(None));
        }
        let id = statement_id(p.query, p.param_types, cs.search_path());
        if let Some(def) = store.definitions.get(&id) {
            *spare = None;
            return Ok(Ok(Some(def)));
        }
        let bytes = StmtDef::cost(p.query, p.param_types);
        let share = match spare.take() {
            Some(share) if share.bytes() >= bytes => share,
            _ => match store.budget.try_take(bytes, store.source, &store.database, server) {
                Some(share) => share,
                None => return Ok(Err(bytes)),
            },
        };
        Ok(Ok(Some(store.definitions.intern(StmtDef::with_id(id, p.query, p.param_types, Some(share))))))
    }

    /// Frees buffers an idle client does not need.
    fn shrink_idle(&mut self) {
        if self.server.is_none() {
            if self.cin.is_empty() && self.cin.capacity() > 0 {
                self.cin = BytesMut::new();
            }
            if self.cout.is_empty() && self.cout.capacity() > 0 {
                self.cout = BytesMut::new();
            }
        }
    }

    /// Whether a large message of this type passes without being held: a `Bind` is rewritten
    /// from its head (crate::session::tracker::Tracker::on_client_bind_head), a `Parse` in
    /// transaction mode is held whole (its statement is remembered).
    fn can_stream(&self, tag: u8) -> bool {
        match tag {
            frontend::QUERY | frontend::FUNCTION_CALL | frontend::COPY_DATA | frontend::BIND => true,
            frontend::PARSE => !self.cs.rewrite,
            _ => false,
        }
    }

    /// Whether this `Parse` makes a statement without a name that its batch does not bind. In
    /// transaction mode the client's next batch may then run where another one is.
    fn unnamed_alone(&self, tag: u8, total: usize) -> bool {
        tag == frontend::PARSE
            && self.cs.rewrite
            && self.cin.get(5) == Some(&0)
            && !self.tracker.skipping()
            && !bound_in_its_batch(&self.cin[total..])
    }

    /// A copy of that statement, for another server connection: `None` when it is too long, or
    /// there is no memory for it.
    fn copy_of_unnamed(&self, body: &[u8]) -> Result<Option<Arc<StmtDef>>, PumpError> {
        let p = parse_parse(body).map_err(PumpError::Client)?;
        let fits = p.query.len() + p.param_types.len() <= COPIED_AT_MOST;
        let store = self.definitions.as_deref().filter(|_| fits);
        Ok(store.and_then(|s| s.definition(p.query, p.param_types, self.cs.search_path())))
    }

    fn process_client(&mut self) -> Result<Option<Event>, PumpError> {
        loop {
            if self.c_stream_left > 0 {
                let Some(s) = self.server.as_mut() else {
                    return Err(PumpError::Server("streaming without a server"));
                };
                let room = HIGH_WATER.saturating_sub(s.state.wbuf.len());
                let n = self.cin.len().min(self.c_stream_left).min(room);
                if n == 0 {
                    return Ok(None);
                }
                s.state.wbuf.extend_from_slice(&self.cin[..n]);
                if let Some(rest) = self.rest.as_mut() {
                    rest.passes(&self.cin[..n], escapes(&s.state));
                }
                self.cin.advance(n);
                self.c_stream_left -= n;
                self.progress = true;
                continue;
            }
            if self.discard_left > 0 {
                let n = self.cin.len().min(self.discard_left);
                if n == 0 {
                    return Ok(None);
                }
                self.cin.advance(n);
                self.discard_left -= n;
                self.progress = true;
                continue;
            }
            if self.cout.len() >= self.cout_limit() {
                return Ok(None);
            }
            if self.tracker.owed() >= MAX_OWED {
                if !self.owed_flush
                    && let Some(s) = self.server.as_mut()
                {
                    s.state.wbuf.extend_from_slice(&[frontend::FLUSH, 0, 0, 0, 4]);
                    self.owed_flush = true;
                    self.progress = true;
                }
                return Ok(None);
            }
            self.owed_flush = false;
            let Some(h) = read_header(&self.cin, self.max_message).map_err(PumpError::Client)? else {
                return Ok(None);
            };
            if !allowed_frontend(h.tag) {
                return Err(PumpError::Client(ProtocolError("invalid frontend message type")));
            }
            let small_only = matches!(
                h.tag,
                frontend::DESCRIBE
                    | frontend::CLOSE
                    | frontend::EXECUTE
                    | frontend::SYNC
                    | frontend::FLUSH
                    | frontend::TERMINATE
                    | frontend::COPY_DONE
                    | frontend::COPY_FAIL
            );
            if small_only && h.body_len > SMALL_MESSAGE {
                return Err(PumpError::Client(ProtocolError("message too large")));
            }
            if h.tag == frontend::TERMINATE {
                return Ok(Some(Event::ClientGone));
            }
            let total = h.total_len();
            let whole = self.cin.len() >= total;
            if whole {
                // In: only waiting for a server now (which has its own time limit).
                self.hold_timer = None;
            }
            if self.discard_until_sync && self.server.is_none() {
                if !whole {
                    self.discard_left = total - self.cin.len();
                    self.cin.clear();
                    self.progress = true;
                    continue;
                }
                self.cin.advance(total);
                if h.tag == frontend::SYNC {
                    self.discard_until_sync = false;
                    backend::put_ready(&mut self.cout, b'I');
                }
                self.progress = true;
                continue;
            }
            if !self.can_stream(h.tag) && total > self.max_held {
                return Err(PumpError::TooLarge);
            }

            if self.server.is_none() {
                if !whole {
                    if self.can_stream(h.tag) && total > STREAM_THRESHOLD {
                        return Ok(Some(Event::NeedServer));
                    }
                    if total > FREE && self.budget.is_none() {
                        return Ok(Some(Event::NeedBudget(total)));
                    }
                    self.cin.reserve(total - self.cin.len());
                    return Ok(None);
                }
                // Answered without a server: nothing is pending, so the
                // transaction status is idle.
                match h.tag {
                    frontend::SYNC => {
                        self.cin.advance(total);
                        backend::put_ready(&mut self.cout, b'I');
                        self.progress = true;
                        continue;
                    }
                    frontend::FLUSH => {
                        self.cin.advance(total);
                        self.progress = true;
                        continue;
                    }
                    frontend::CLOSE if self.cs.rewrite => {
                        let t = parse_target(&self.cin[5..total]).map_err(PumpError::Client)?;
                        if t.kind != b'S' {
                            return Ok(Some(Event::NeedServer));
                        }
                        if t.name.is_empty() {
                            self.cs.unnamed.ends();
                        } else {
                            let name = super::tracker::statement_name(t.name).to_vec();
                            self.cs.statements.remove(&name);
                        }
                        self.cin.advance(total);
                        backend::put_close_complete(&mut self.cout);
                        self.progress = true;
                        continue;
                    }
                    _ => return Ok(Some(Event::NeedServer)),
                }
            }

            let streamable = self.can_stream(h.tag);
            let Some(s) = self.server.as_mut() else { return Ok(None) };
            if s.state.wbuf.len() >= HIGH_WATER {
                return Ok(None);
            }
            if !whole {
                if streamable && total > STREAM_THRESHOLD && h.tag == frontend::BIND && !self.tracker.skipping() {
                    // Rewritten from its head (the two names), the rest streams.
                    let Some(names) = bind_names_len(&self.cin[5..]) else {
                        if self.cin.len() - 5 > MAX_BIND_NAMES {
                            return Err(PumpError::Client(ProtocolError("invalid Bind")));
                        }
                        return Ok(None);
                    };
                    let inject =
                        self.tracker.injection(STREAM_THRESHOLD, h.tag, &self.cin[5..5 + names], &self.cs, &s.state);
                    if inject > STREAM_THRESHOLD && self.write_budget.is_none() {
                        return Ok(Some(Event::NeedWriteBudget(inject)));
                    }
                    self.tracker.on_client_bind_head(
                        &self.cin[5..5 + names],
                        h.body_len,
                        &mut self.cs,
                        &mut s.state,
                    )?;
                    self.writing.extend(self.write_budget.take());
                    self.cin.advance(5 + names);
                    self.c_stream_left = h.body_len - names;
                    self.progress = true;
                    continue;
                }
                if streamable && total > STREAM_THRESHOLD {
                    if let Some(rest) = self.rest.as_mut().filter(|_| !self.tracker.skipping()) {
                        rest.streams(h.tag);
                        rest.passes(&self.cin[5..], escapes(&s.state));
                    }
                    self.tracker.on_client_streamed(h.tag, &mut self.cs, &mut s.state)?;
                    let n = self.cin.len();
                    s.state.wbuf.extend_from_slice(&self.cin);
                    self.cin.clear();
                    self.c_stream_left = total - n;
                    self.progress = true;
                    continue;
                }
                if total > FREE && self.budget.is_none() {
                    return Ok(Some(Event::NeedBudget(total)));
                }
                self.cin.reserve(total - self.cin.len());
                return Ok(None);
            }
            let inject = self.tracker.injection(STREAM_THRESHOLD, h.tag, &self.cin[5..total], &self.cs, &s.state);
            if inject > STREAM_THRESHOLD && self.write_budget.is_none() {
                return Ok(Some(Event::NeedWriteBudget(inject)));
            }
            let def = match Self::definition(
                self.definitions.as_deref(),
                self.server.is_some(),
                &mut self.definition_share,
                &self.cs,
                self.tracker.skipping(),
                h.tag,
                &self.cin[5..total],
            )? {
                Ok(def) => def,
                Err(bytes) => return Ok(Some(Event::NeedDefinitionBudget(bytes))),
            };
            let alone = self.unnamed_alone(h.tag, total);
            let def = if alone { self.copy_of_unnamed(&self.cin[5..total])? } else { def };
            let copied = def.is_some();
            let Some(s) = self.server.as_mut() else { return Ok(None) };
            // What the server skips leaves nothing there.
            if let Some(rest) = self.rest.as_mut().filter(|_| !self.tracker.skipping()) {
                rest.saw(h.tag, &self.cin[5..total], escapes(&s.state));
            }
            // Read where it is: taking it out of the buffer would make both share a counted one.
            self.tracker.on_client_with(h.tag, &self.cin[..total], def, &mut self.cs, &mut s.state, &mut self.cout)?;
            if alone && !copied {
                self.tracker.stays_until_bound();
            }
            self.cin.advance(total);
            // The message's share stays until what it became is written out (or dropped): the
            // definition has its own by now.
            self.hold_timer = None;
            self.held_total = 0;
            self.writing.extend(self.budget.take());
            self.writing.extend(self.write_budget.take());
            self.progress = true;
        }
    }

    fn process_server(&mut self) -> Result<Option<Event>, PumpError> {
        let Some(s) = self.server.as_mut() else { return Ok(None) };
        if self.cout.capacity() == 0 && !s.rbuf.is_empty() {
            self.cout.reserve(s.rbuf.len().max(FIRST_OUTPUT));
        }
        loop {
            if self.s_stream_left > 0 {
                let n = s.rbuf.len().min(self.s_stream_left);
                if n == 0 {
                    break;
                }
                if self.s_stream_forward {
                    self.cout.extend_from_slice(&s.rbuf[..n]);
                }
                s.rbuf.advance(n);
                self.s_stream_left -= n;
                self.progress = true;
                continue;
            }
            if self.cout.len() >= HIGH_WATER {
                break;
            }
            let Some(h) = read_header(&s.rbuf, MAX_SERVER_MESSAGE).map_err(|e| PumpError::Server(e.0))? else {
                break;
            };
            let total = h.total_len();
            // A setting the client made too large (`SET search_path` to a few MiB): not held.
            if h.tag == backend::PARAMETER_STATUS && total > MAX_TRACKED_BYTES + 5 {
                return Err(PumpError::ParamsTooLarge);
            }
            if s.rbuf.len() < total {
                if total > STREAM_THRESHOLD
                    && matches!(h.tag, backend::DATA_ROW | backend::COPY_DATA | backend::FUNCTION_CALL_RESPONSE)
                {
                    let forward = self.tracker.stream_disposition(h.tag)?;
                    let n = s.rbuf.len();
                    if forward {
                        self.cout.extend_from_slice(&s.rbuf);
                    }
                    s.rbuf.clear();
                    self.s_stream_left = total - n;
                    self.s_stream_forward = forward;
                    self.progress = true;
                    continue;
                }
                if total > self.max_held {
                    return Err(PumpError::Server("server message too large"));
                }
                if total > STREAM_THRESHOLD && self.server_budget.is_none() {
                    return Ok(Some(Event::NeedServerBudget(total)));
                }
                s.rbuf.reserve(total - s.rbuf.len());
                break;
            }
            if h.tag == backend::DATA_ROW && self.tracker.rows_pass() {
                // All rows that are here whole, in one piece.
                let mut end = total;
                while self.cout.len() + end < HIGH_WATER
                    && let Ok(Some(next)) = read_header(&s.rbuf[end..], MAX_SERVER_MESSAGE)
                    && next.tag == backend::DATA_ROW
                    && s.rbuf.len() - end >= next.total_len()
                {
                    end += next.total_len();
                }
                self.cout.extend_from_slice(&s.rbuf[..end]);
                s.rbuf.advance(end);
                self.server_budget = None;
                self.progress = true;
                continue;
            }
            let instead = match self.rest.as_mut() {
                Some(rest) if h.tag == backend::ERROR_RESPONSE => rest.failed(&s.rbuf[5..total]),
                _ => None,
            };
            let msg = instead.as_deref().unwrap_or(&s.rbuf[..total]);
            self.tracker.on_server(h.tag, msg, &mut self.cs, &mut s.state, &mut self.cout)?;
            s.rbuf.advance(total);
            self.server_budget = None;
            self.progress = true;
        }
        if let Some(e) = self.tracker.internal_error.take() {
            return Ok(Some(Event::InternalFailed(e)));
        }
        Ok(None)
    }

    /// Transaction mode: the attached server finished its work (checked
    /// after the client's pending input was processed, so a server attached
    /// for a message is not released before the message is sent).
    fn should_release(&self) -> bool {
        self.mode == PoolMode::Transaction
            && (!self.tracker.holds_on || self.tracker.unsure)
            && self.s_stream_left == 0
            && self.c_stream_left == 0
            && self.tracker.is_idle()
            // Whoever reads slowly keeps a server connection of its own database (no more than
            // FREE stays behind without one).
            && self.cout.len() < FREE
            && self.server.as_ref().is_some_and(|s| s.rbuf.is_empty() && s.state.wbuf.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::bound_in_its_batch;
    use crate::protocol::{frontend, put_cstr, put_message};
    use bytes::{BufMut, BytesMut};

    #[test]
    fn a_batch_binds_its_statement_or_does_not() {
        let put = |all: &mut BytesMut, tag: u8| match tag {
            frontend::DESCRIBE => frontend::put_target(all, tag, b'S', b""),
            frontend::PARSE => frontend::put_parse(all, b"", b"select 1", &[0, 0]),
            frontend::BIND => put_message(all, tag, |b| {
                put_cstr(b, b"");
                put_cstr(b, b"");
                b.put_slice(&[0; 6]);
            }),
            // One of another name.
            b'b' => put_message(all, frontend::BIND, |b| {
                put_cstr(b, b"");
                put_cstr(b, b"s1");
                b.put_slice(&[0; 6]);
            }),
            _ => put_message(all, tag, |_| {}),
        };
        for (behind, bound) in [
            ("", false),
            ("B", true),
            ("DBES", true),
            ("DS", false),
            ("DSB", false),
            ("bB", true),
            ("bS", false),
            ("P", false),
        ] {
            let mut all = BytesMut::new();
            behind.bytes().for_each(|tag| put(&mut all, tag));
            assert_eq!(bound_in_its_batch(&all), bound, "{behind:?}");
        }
        // As far as it has come.
        let mut all = BytesMut::new();
        put(&mut all, frontend::DESCRIBE);
        put(&mut all, frontend::BIND);
        let (describe, bind) = all.split_at(7);
        assert!(!bound_in_its_batch(describe) && !bound_in_its_batch(&all[..5]));
        assert!(bound_in_its_batch(&[describe, &bind[..7]].concat()));
    }
}
