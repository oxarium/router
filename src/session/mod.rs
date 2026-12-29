//! One client connection, from the first byte to cleanup.
//!
//! 1. **Handshake** (bounded by the auth timeout): encryption requests are
//!    declined, a `CancelRequest` is forwarded, the startup message is
//!    validated, and the client authenticates (SCRAM, or the control
//!    plane's trusted preamble). In between, a client whose user names no
//!    database is looked up by its address ([`crate::apps`]).
//! 2. **Login**: per-database client cap, startup parameters, the cancel key,
//!    and in session mode the client's server connection.
//! 3. **Data path**: [`pump::Pump`], attaching and releasing server
//!    connections in transaction mode; an app's session gives its own back
//!    while it is quiet (`rest`).
//! 4. **Cleanup**: a server connection goes back to the pool only in a
//!    known-clean state (rolled back, `DISCARD ALL` in session mode);
//!    otherwise its query is cancelled and it is closed. The client's own
//!    connection ends as [`crate::farewell`] says.

pub mod pump;
mod rest;
pub mod tracker;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::apps::{self, App, Visitor};
use crate::budget::Source;
use crate::cancel::Scope;
use crate::params::{self, ParamMap};
use crate::pool::{AcquireError, Asked, DbPool, KillReason, Outside, SESSION_WAIT, SessionCtl};
use crate::prepared::{ClientStatements, Unnamed};
use crate::protocol::backend::{self, ErrorFields, Severity};
use crate::protocol::frontend;
use crate::protocol::startup::{self, Startup, StartupPacket};
use crate::protocol::{self as proto, MAX_AUTH_MESSAGE_LEN};
use crate::router::Router;
use crate::routes::{self, DbRoute, Login, PoolMode};
use crate::scram;
use crate::server::{Conn, ServerConn};
use pump::{ClientIo, Event, Pump, PumpError};
use tracker::ClientState;

/// How the client reached the router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    /// The `pg` listener: SCRAM, any login.
    Pg,
    /// `control` listener, `relay` preamble: SCRAM, session logins of this
    /// database only.
    Relay { db_ref: String },
    /// `control` listener, `trusted` preamble: no client authentication.
    Trusted { db_ref: String, role: String },
    /// `data` listener (`oxa-data`): no client authentication; upstream as one of the Data API's
    /// two logins, for a database with the API on.
    Data { db_ref: String, login: String },
}

impl Entry {
    /// Where the client's cancel key is honoured.
    fn scope(&self) -> Scope {
        match self {
            Self::Data { .. } => Scope::Data,
            Self::Pg | Self::Relay { .. } | Self::Trusted { .. } => Scope::Fleet,
        }
    }
}

/// The handshake ended without a session (error sent, cancel handled,
/// connection closed).
struct End;

struct LoggedIn {
    route: Arc<DbRoute>,
    login: Option<Arc<Login>>,
    /// The `StoredKey` the client proved (a login's current keys or, during a rotation, its old
    /// ones): the connection ends when these leave the routes.
    stored_key: Option<scram::Key>,
    role: Arc<str>,
    mode: PoolMode,
    startup: Startup,
}

/// Brings a transaction-mode server connection back to its login defaults
/// after a client changed a session setting (`RESET ALL` leaves the role
/// alone, hence the first statement). Tracked parameters are applied again
/// at the next attach as usual.
const RESET_SESSION: &str = "SET SESSION AUTHORIZATION DEFAULT; RESET ALL";

const FINAL_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const RESET_TIMEOUT: Duration = Duration::from_secs(5);
const CANCEL_FENCE_TIMEOUT: Duration = Duration::from_secs(5);

async fn flush<C: ClientIo>(io: &mut C, out: &mut BytesMut) -> std::io::Result<()> {
    io.write_all(out).await?;
    out.clear();
    io.flush().await
}

/// Sends a FATAL error (best effort, bounded) and gives up on the client.
/// (Boxed: the timer would otherwise enlarge every idle session's future.)
async fn fatal<C: ClientIo>(io: &mut C, out: &mut BytesMut, code: &str, message: &str) {
    backend::put_error(out, Severity::Fatal, code, message);
    let _ = Box::pin(tokio::time::timeout(FINAL_WRITE_TIMEOUT, flush(io, out))).await;
}

async fn fatal_fields<C: ClientIo>(io: &mut C, out: &mut BytesMut, e: &ErrorFields) {
    fatal(io, out, &e.code, &e.message).await;
}

/// Reads until `cin` holds `n` bytes.
async fn fill<C: ClientIo>(io: &mut C, cin: &mut BytesMut, n: usize) -> Result<(), End> {
    while cin.len() < n {
        // Read what is buffered (up to 1 KiB more than needed), so data
        // sent early is seen by the checks below.
        cin.reserve((n - cin.len()).max(1024));
        match io.read_buf(cin).await {
            Ok(0) | Err(_) => return Err(End),
            Ok(_) => {}
        }
    }
    Ok(())
}

async fn read_startup<C: ClientIo>(io: &mut C, cin: &mut BytesMut, out: &mut BytesMut) -> Result<StartupPacket, End> {
    fill(io, cin, 4).await?;
    let len = match startup::read_startup_len(cin) {
        Ok(Some(len)) => len,
        Ok(None) => return Err(End),
        Err(e) => {
            fatal(io, out, "08P01", e.0).await;
            return Err(End);
        }
    };
    fill(io, cin, len).await?;
    let packet = cin.split_to(len);
    match startup::parse_startup(&packet[4..]) {
        Ok(p) => Ok(p),
        Err(e) => {
            fatal(io, out, "08P01", e.0).await;
            Err(End)
        }
    }
}

/// Reads one authentication message (`p`), at most 8 KiB.
async fn read_auth<C: ClientIo>(io: &mut C, cin: &mut BytesMut, out: &mut BytesMut) -> Result<BytesMut, End> {
    fill(io, cin, 5).await?;
    let header = match proto::read_header(cin, MAX_AUTH_MESSAGE_LEN) {
        Ok(Some(h)) if h.tag == frontend::PASSWORD => h,
        Ok(Some(_)) => {
            fatal(io, out, "08P01", "expected an authentication response").await;
            return Err(End);
        }
        Ok(None) => return Err(End),
        Err(e) => {
            fatal(io, out, "08P01", e.0).await;
            return Err(End);
        }
    };
    fill(io, cin, header.total_len()).await?;
    let mut msg = cin.split_to(header.total_len());
    msg.advance(5);
    Ok(msg)
}

/// A user name safe to echo in an error (or nothing).
fn shown_user(user: &str) -> String {
    if !user.is_empty() && user.len() <= 128 && user.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) {
        format!(" for user \"{user}\"")
    } else {
        String::new()
    }
}

/// `<login>.<ref>` → (login, ref), validated.
fn split_user(user: &str) -> Option<(&str, &str)> {
    let (login, db_ref) = user.rsplit_once('.')?;
    (routes::valid_name(login) && routes::valid_ref(db_ref)).then_some((login, db_ref))
}

/// The first half of the handshake: what the client asks for, and as which user.
async fn read_hello<C: ClientIo>(
    router: &Router,
    io: &mut C,
    cin: &mut BytesMut,
    out: &mut BytesMut,
    entry: &Entry,
) -> Result<(Startup, String), End> {
    let mut negotiations = 0;
    let startup = loop {
        match read_startup(io, cin, out).await? {
            StartupPacket::SslRequest | StartupPacket::GssEncRequest => {
                negotiations += 1;
                if negotiations > 2 {
                    fatal(io, out, "08P01", "too many encryption requests").await;
                    return Err(End);
                }
                // CVE-2021-23214: nothing may arrive before the answer.
                if !cin.is_empty() {
                    fatal(io, out, "08P01", "received unencrypted data after SSL request").await;
                    return Err(End);
                }
                // The `pg` listener runs over WireGuard; `control` is
                // already TLS. Neither offers in-band encryption.
                if io.write_all(b"N").await.is_err() || io.flush().await.is_err() {
                    return Err(End);
                }
            }
            StartupPacket::Cancel(key) => {
                router.cancels.cancel(key.pid, &key.secret, entry.scope()).await;
                return Err(End);
            }
            StartupPacket::Startup(s) => break s,
        }
    };

    // Protocol negotiation: the router speaks 3.0 and no `_pq_` options.
    let unrecognized: Vec<&str> =
        startup.params.iter().filter(|(k, _)| k.starts_with("_pq_.")).map(|(k, _)| k.as_str()).collect();
    if startup.minor_version > 0 || !unrecognized.is_empty() {
        backend::put_negotiate_protocol(out, 0, &unrecognized);
    }
    if startup.get("replication").is_some_and(|v| !matches!(v, "false" | "off" | "0" | "no")) {
        fatal(io, out, "0A000", "replication connections are not supported").await;
        return Err(End);
    }
    let Some(user) = startup.get("user").map(str::to_owned) else {
        fatal(io, out, "28000", "no PostgreSQL user name specified in startup packet").await;
        return Err(End);
    };
    Ok((startup, user))
}

/// The second half: who it is. `app`: the client is an instance of this app, by its address.
async fn authenticate<C: ClientIo>(
    router: &Router,
    io: &mut C,
    cin: &mut BytesMut,
    out: &mut BytesMut,
    entry: &Entry,
    (startup, user): (Startup, String),
    app: Option<Arc<App>>,
) -> Result<LoggedIn, End> {
    if let Entry::Trusted { db_ref, role } = entry {
        let Some(route) = router.routes.get(db_ref) else {
            fatal(io, out, "3D000", "database does not exist").await;
            return Err(End);
        };
        if !route.roles.contains_key(role) {
            fatal(io, out, "28000", "no credentials for the requested role").await;
            return Err(End);
        }
        backend::put_auth_ok(out);
        return Ok(LoggedIn {
            route,
            login: None,
            stored_key: None,
            role: role.as_str().into(),
            mode: PoolMode::Session,
            startup,
        });
    }

    if let Entry::Data { db_ref, login } = entry {
        // An unknown ref and one without the API answer the same.
        let Some(route) = router.routes.get(db_ref).filter(|r| r.serves_data(login)) else {
            fatal(io, out, "28000", "the Data API is not on for this database").await;
            return Err(End);
        };
        backend::put_auth_ok(out);
        return Ok(LoggedIn {
            route,
            login: None,
            stored_key: None,
            role: login.as_str().into(),
            mode: PoolMode::Session,
            startup,
        });
    }

    let database = startup.get("database").unwrap_or(&user);
    let shown = if database.len() <= 63 && database.bytes().all(|b| b.is_ascii_graphic()) { database } else { "?" };
    let no_such_database = format!("database \"{shown}\" does not exist");
    // Said before the exchange where it tells nothing: no login has a database of such a name.
    if split_user(&user).is_some() && database != routes::MAIN && !routes::is_app_role(database) {
        fatal(io, out, "3D000", &no_such_database).await;
        return Err(End);
    }

    // Look the login up. Unknown, expired or not-allowed-here logins run the
    // same exchange against a fake verifier and fail the same way.
    let snapshot = router.routes.snapshot();
    let now = std::time::SystemTime::now();
    let by_ref = || {
        let (login, db_ref) = split_user(&user)?;
        let route = snapshot.databases.get(db_ref)?;
        let l = route.logins.get(login)?;
        // The snapshot parser already refuses such logins; `platform` is
        // reachable only through a trusted preamble.
        if l.expired(now) || l.role == routes::PLATFORM_ROLE {
            return None;
        }
        // An app's login works at the app's address only: its neighbours in the instance see its
        // name, and its password is the one of a compose file.
        if routes::is_app_role(&l.role) && !l.is_session_login() {
            return None;
        }
        if let Entry::Relay { db_ref: allowed } = entry
            && (allowed != db_ref || !l.is_session_login())
        {
            return None;
        }
        Some((route.clone(), l.clone(), routes::database_of(&l.role) == database))
    };
    let of_app = |app: &App| {
        let meant = app.find(&user, database)?;
        let route = snapshot.databases.get(&meant.db_ref)?;
        let l = route.logins.get(&meant.login)?;
        (routes::is_app_role(&l.role) && !l.expired(now))
            .then(|| (route.clone(), l.clone(), meant.database == database))
    };
    let found = match &app {
        Some(app) => of_app(app),
        None => by_ref(),
    };
    let fake_verifier;
    let (verifier, fake) = match &found {
        Some((_, l, _)) => (&l.verifier, false),
        None => {
            fake_verifier = scram::fake_verifier(&router.mock_secret(&snapshot), &user);
            (&fake_verifier, true)
        }
    };
    // During a rotation the old password is accepted in the same exchange until its end; the
    // router reads the clock itself (database.md "During a rotation").
    let previous = found
        .as_ref()
        .and_then(|(_, l, _)| l.living_previous(now))
        .map(|p| scram::PreviousKeys { stored_key: &p.stored_key, server_key: &p.server_key });

    backend::put_auth_sasl(out);
    if flush(io, out).await.is_err() {
        return Err(End);
    }
    let first = read_auth(io, cin, out).await?;
    let init = match frontend::parse_sasl_initial(&first) {
        Ok(i) if i.mechanism == backend::SCRAM_SHA_256.as_bytes() => i,
        Ok(_) => {
            fatal(io, out, "08P01", "client selected an invalid SASL authentication mechanism").await;
            return Err(End);
        }
        Err(e) => {
            fatal(io, out, "08P01", e.0).await;
            return Err(End);
        }
    };
    let (exchange, server_first) = match scram::server_first(init.data, verifier, &scram::new_nonce()) {
        Ok(x) => x,
        Err(_) => {
            fatal(io, out, "08P01", "malformed SCRAM message").await;
            return Err(End);
        }
    };
    backend::put_auth_sasl_continue(out, server_first.as_bytes());
    if flush(io, out).await.is_err() {
        return Err(End);
    }
    let last = read_auth(io, cin, out).await?;
    match scram::server_final_with(&exchange, verifier, previous, fake, &last) {
        Ok((server_final, stored_key)) => {
            let Some((route, login, has_database)) = found else {
                // Unreachable: a fake verifier never succeeds.
                fatal(io, out, "28P01", "password authentication failed").await;
                return Err(End);
            };
            backend::put_auth_sasl_final(out, server_final.as_bytes());
            backend::put_auth_ok(out);
            if !has_database {
                fatal(io, out, "3D000", &no_such_database).await;
                return Err(End);
            }
            let role: Arc<str> = login.role.as_str().into();
            let mode = login.mode;
            Ok(LoggedIn { route, login: Some(login), stored_key: Some(stored_key), role, mode, startup })
        }
        Err(scram::ScramError::InvalidProof) => {
            if let Some(pool) = found.as_ref().and_then(|(r, _, _)| router.pools.get_or_create(router, &r.db_ref)) {
                pool.stats.error();
            }
            tracing::debug!(db_ref = split_user(&user).map(|(_, r)| r).unwrap_or("<none>"), "authentication failed");
            fatal(io, out, "28P01", &format!("password authentication failed{}", shown_user(&user))).await;
            Err(End)
        }
        Err(scram::ScramError::Malformed(_)) => {
            fatal(io, out, "08P01", "malformed SCRAM message").await;
            Err(End)
        }
    }
}

/// The client's startup parameters, split by how the router handles them.
struct ClientParams {
    /// Tracked parameters (canonical names).
    tracked: ParamMap,
    /// Other settings, applied with `set_config` (session mode only).
    extra: Vec<(String, String)>,
}

fn classify_params(startup: &Startup, mode: PoolMode) -> Result<ClientParams, (&'static str, String)> {
    let mut tracked = ParamMap::default();
    let mut extra = Vec::new();
    for (name, value) in &startup.params {
        let name = name.as_str();
        if matches!(name, "user" | "database" | "replication")
            || name.starts_with("_pq_.")
            || params::ignored_startup(name)
        {
            continue;
        }
        if let Some(canonical) = params::tracked_name(name) {
            tracked.set(canonical, value);
            continue;
        }
        if name == "options" {
            let parsed = params::parse_options(value).map_err(|e| ("08P01", e))?;
            for (k, v) in parsed {
                if let Some(canonical) = params::tracked_name(&k) {
                    tracked.set(canonical, &v);
                } else if mode == PoolMode::Session {
                    extra.push((k, v));
                } else {
                    return Err((
                        "08P01",
                        format!("unsupported startup option \"{}\" in transaction pooling mode", k.escape_default()),
                    ));
                }
            }
            continue;
        }
        if mode == PoolMode::Session {
            extra.push((name.to_owned(), value.clone()));
        } else {
            return Err((
                "08P01",
                format!("unsupported startup parameter \"{}\" in transaction pooling mode", name.escape_default()),
            ));
        }
    }
    Ok(ClientParams { tracked, extra })
}

/// Runs a router query on a server connection outside the data path.
/// `Ok(Err(e))`: the query failed but the connection is clean;
/// `Err(())`: the connection is unusable.
async fn run_internal(conn: &mut ServerConn, sql: &str) -> Result<Result<(), ErrorFields>, ()> {
    let mut out = BytesMut::new();
    frontend::put_query(&mut out, sql);
    conn.state.unnamed = None;
    let fut = async {
        conn.stream.write_all(&out).await.map_err(|_| ())?;
        let mut first_error = None;
        loop {
            let header = loop {
                match proto::read_header(&conn.rbuf, 1 << 24) {
                    Ok(Some(h)) if conn.rbuf.len() >= h.total_len() => break h,
                    Ok(_) => conn.read_more().await.map_err(|_| ())?,
                    Err(_) => return Err(()),
                }
            };
            let msg = conn.rbuf.split_to(header.total_len());
            let body = &msg[5..];
            match header.tag {
                backend::ERROR_RESPONSE => {
                    if first_error.is_none() {
                        first_error = Some(backend::parse_error(body).map_err(|_| ())?);
                    }
                }
                backend::PARAMETER_STATUS => {
                    let (k, v) = backend::parse_parameter_status(body).map_err(|_| ())?;
                    conn.state.params.set(&String::from_utf8_lossy(k), &String::from_utf8_lossy(v));
                }
                backend::COMMAND_COMPLETE => {
                    let tag = backend::parse_command_tag(body).map_err(|_| ())?;
                    if tag == b"DISCARD ALL" || tag == b"DEALLOCATE ALL" {
                        conn.state.statements.clear();
                    }
                    if tag == b"DISCARD ALL" {
                        conn.state.session_dirty = false;
                    }
                }
                backend::READY_FOR_QUERY => {
                    let status = backend::parse_ready(body).map_err(|_| ())?;
                    if status != b'I' || !conn.rbuf.is_empty() {
                        return Err(());
                    }
                    return Ok(match first_error {
                        Some(e) => Err(e),
                        None => Ok(()),
                    });
                }
                backend::ROW_DESCRIPTION
                | backend::DATA_ROW
                | backend::NOTICE_RESPONSE
                | backend::EMPTY_QUERY_RESPONSE => {}
                _ => return Err(()),
            }
        }
    };
    tokio::time::timeout(RESET_TIMEOUT, fut).await.map_err(|_| ())?
}

/// Resets a connection a client left with a changed session setting.
/// `false`: the connection is unusable.
async fn reset_session(conn: &mut ServerConn) -> bool {
    let ok = matches!(run_internal(conn, RESET_SESSION).await, Ok(Ok(())));
    if ok {
        conn.state.session_dirty = false;
    }
    ok
}

fn acquire_error(e: &AcquireError) -> (String, String) {
    match e {
        AcquireError::QueueTimeout => ("53300".to_owned(), "timed out waiting for a database connection".to_owned()),
        AcquireError::Unavailable(_) | AcquireError::Gone => {
            ("57P03".to_owned(), "the database is starting or unavailable, retry shortly".to_owned())
        }
        AcquireError::Upstream(f) => (f.code.clone(), f.message.clone()),
        AcquireError::SessionLimit => ("53300".to_owned(), "too many session connections for this database".to_owned()),
        AcquireError::Killed(reason) => {
            let (code, message) = reason.error();
            (code.to_owned(), message.to_owned())
        }
    }
}

/// Decrements a counter when dropped.
/// One client counted against its database's `max_clients`.
struct ClientSlot(Arc<DbPool>);

impl Drop for ClientSlot {
    fn drop(&mut self) {
        self.0.stats.clients.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Unregisters a session from its pool when dropped.
struct Registered {
    pool: Arc<DbPool>,
    id: u64,
}

impl Drop for Registered {
    fn drop(&mut self) {
        self.pool.unregister_session(self.id);
    }
}

/// Serves one client connection. `cin` holds bytes already read (after a
/// control preamble).
pub async fn serve<C: ClientIo>(router: Arc<Router>, io: C, peer: SocketAddr, entry: Entry, cin: BytesMut) {
    // Authentication and setup run in their own (boxed, short-lived) future,
    // so an idle client keeps only `Session` and the data-path future.
    let Some(mut s) = Box::pin(setup(&router, io, peer, entry, cin)).await else {
        return;
    };
    let reason = run(&router, &s.pool, &s.role, &mut s.pump, &s.cancel.key, &s.ctl, s.source).await;
    // Done, with nothing under way to the client nor to come for it.
    let settled = reason == Ended::Client && s.pump.cout.is_empty() && !s.pump.tracker.owes_responses();
    Box::pin(cleanup(&router, &s.pool, &mut s.pump, &s.cancel.key, reason)).await;
    s.pool.stats.bytes_to_client.fetch_add(std::mem::take(&mut s.pump.written), Ordering::Relaxed);
    let label = s.login.as_ref().map(|l| l.user.as_str()).unwrap_or("console");
    tracing::debug!(db_ref = %s.pool.db_ref, login = label, ?reason, "client disconnected");
    if settled && let (Some(stream), pool) = s.into_socket() {
        Box::pin(async move { pool.farewells.end(stream).await }).await;
    }
}

/// The `data` listener's `{"mode":"cancel"}`: one `CancelRequest`, for a key that listener
/// gave, and nothing else.
pub async fn serve_cancel<C: ClientIo>(router: &Router, mut io: C, mut cin: BytesMut) {
    let mut out = BytesMut::new();
    let read = Box::pin(tokio::time::timeout(router.config.auth_timeout, read_startup(&mut io, &mut cin, &mut out)));
    match read.await {
        Ok(Ok(StartupPacket::Cancel(key))) => {
            router.cancels.cancel(key.pid, &key.secret, Scope::Data).await;
        }
        Ok(Ok(_)) => fatal(&mut io, &mut out, "08P01", "cancel mode takes a CancelRequest only").await,
        Ok(Err(End)) | Err(_) => {}
    }
}

/// What a connected client keeps for the data path. Dropping it unregisters
/// the session and releases its client slot.
struct Session<C> {
    pump: Pump<C>,
    cancel: crate::cancel::Registration,
    ctl: Arc<SessionCtl>,
    role: Arc<str>,
    login: Option<Arc<Login>>,
    _registered: Registered,
    /// Counted against `max_clients` (not a Data API session: those have `pool.data` and the
    /// `data` listener's cap).
    _slot: Option<ClientSlot>,
    pool: Arc<DbPool>,
    /// The client's address as the budget counts it (`None`: the control plane's console).
    source: Option<Source>,
}

impl<C: ClientIo> Session<C> {
    /// The client's socket and its database; everything else of the session is given back.
    fn into_socket(self) -> (Option<tokio::net::TcpStream>, Arc<DbPool>) {
        (self.pump.client.into_tcp(), self.pool)
    }
}

async fn timed_out<C: ClientIo, T>(io: &mut C, out: &mut BytesMut, peer: SocketAddr) -> Option<T> {
    tracing::debug!(%peer, "authentication timed out");
    fatal(io, out, "08P01", "canceling authentication due to timeout").await;
    None
}

async fn setup<C: ClientIo>(
    router: &Arc<Router>,
    mut io: C,
    peer: SocketAddr,
    entry: Entry,
    mut cin: BytesMut,
) -> Option<Session<C>> {
    let router = router.clone();
    let source = matches!(entry, Entry::Pg).then(|| Source::of(peer.ip()));
    let scope = entry.scope();
    let mut out = BytesMut::new();
    let mut deadline = tokio::time::Instant::now() + router.config.auth_timeout;
    // Large, short-lived futures are boxed so that the session future, which every idle client
    // keeps, stays small.
    let hello = Box::pin(read_hello(&router, &mut io, &mut cin, &mut out, &entry));
    let hello = match tokio::time::timeout_at(deadline, hello).await {
        Ok(Ok(h)) => h,
        Ok(Err(End)) => return None,
        Err(_) => return timed_out(&mut io, &mut out, peer).await,
    };
    let mut app = None;
    if entry == Entry::Pg && split_user(&hello.1).is_none() {
        let asked = tokio::time::Instant::now();
        match Box::pin(apps::visitor(&router, peer.ip())).await {
            Visitor::App(a) => app = Some(a),
            Visitor::Unknown => {}
            Visitor::Unconfirmed => {
                fatal(&mut io, &mut out, "57P03", "the database is starting or unavailable, retry shortly").await;
                return None;
            }
        }
        // The router's time, not the client's.
        deadline += asked.elapsed();
    }
    let login = Box::pin(authenticate(&router, &mut io, &mut cin, &mut out, &entry, hello, app));
    let logged = match tokio::time::timeout_at(deadline, login).await {
        Ok(Ok(l)) => l,
        Ok(Err(End)) => return None,
        Err(_) => return timed_out(&mut io, &mut out, peer).await,
    };
    let LoggedIn { route, login, stored_key, role, mode, startup } = logged;
    let Some(pool) = router.pools.get_or_create(&router, &route.db_ref) else {
        fatal(&mut io, &mut out, "57P03", "the database is starting or unavailable, retry shortly").await;
        return None;
    };
    let slot = if scope == Scope::Data {
        None
    } else {
        let n = pool.stats.clients.fetch_add(1, Ordering::AcqRel) + 1;
        let guard = ClientSlot(pool.clone());
        if n > pool.max_clients() {
            pool.stats.error();
            fatal(&mut io, &mut out, "53300", "too many clients for this database").await;
            return None;
        }
        Some(guard)
    };
    let client_params = match classify_params(&startup, mode) {
        Ok(p) => p,
        Err((code, message)) => {
            fatal(&mut io, &mut out, code, &message).await;
            return None;
        }
    };
    let ctl = Arc::new(SessionCtl::new(router.pressure.looks.clone()));
    ctl.client_inode.store(crate::sockopt::inode(io.tcp()), std::sync::atomic::Ordering::Relaxed);
    let session_id = router.next_session_id();
    let verdict = pool.register_session(session_id, login.clone(), role.clone(), stored_key, mode, ctl.clone());
    // After it is registered: a level the watcher sets meanwhile reaches it either way.
    ctl.set_level(router.pressure.level());
    let registered = Registered { pool: pool.clone(), id: session_id };
    // The routes changed during the handshake (a revocation, an expiry, an old password that
    // ended): no server connection, not one query.
    if let Some(reason) = verdict {
        let (code, message) = reason.error();
        fatal(&mut io, &mut out, code, message).await;
        return None;
    }
    if routes::is_app_role(&role) && pool.sessions_of(&role) > routes::APP_SESSIONS {
        pool.stats.error();
        fatal(&mut io, &mut out, "53300", &format!("too many connections for role \"{role}\"")).await;
        return None;
    }
    let cancel = router.cancels.register(scope);
    let label = login.as_ref().map(|l| l.user.as_str()).unwrap_or("console");
    tracing::debug!(db_ref = %pool.db_ref, login = label, role = %role, ?mode, %peer, "client connected");

    let mut cs = ClientState {
        statements: ClientStatements::default(),
        unnamed: Unnamed::of(session_id),
        wanted: ParamMap::default(),
        rewrite: mode == PoolMode::Transaction,
        max_statements: router.config.prepared_per_client,
        max_server_statements: router.config.prepared_per_server,
    };
    let mut attached: Option<Conn> = None;
    // What is known of the code in an app's database, if its sessions may rest.
    let mut code = None;
    match mode {
        PoolMode::Transaction => {
            let welcome = match pool.welcome(&role) {
                Some(w) => w,
                None => match Box::pin(pool.acquire(&router, &role)).await {
                    Ok(conn) => {
                        pool.release(conn, true);
                        pool.welcome(&role).unwrap_or_default()
                    }
                    Err(e) => {
                        pool.stats.error();
                        let (code, message) = acquire_error(&e);
                        fatal(&mut io, &mut out, &code, &message).await;
                        return None;
                    }
                },
            };
            let mut reported = (*welcome).clone();
            for (k, v) in client_params.tracked.iter() {
                reported.set(k, v);
            }
            for (k, v) in reported.iter() {
                if params::tracked_name(k).is_some() {
                    cs.wanted.set(k, v);
                }
                backend::put_parameter_status(&mut out, k.as_bytes(), v.as_bytes());
            }
        }
        PoolMode::Session => {
            let acquired = if &*role == routes::PLATFORM_ROLE {
                Box::pin(pool.acquire_outside(&router, &role, Outside::Platform)).await
            } else if routes::is_data_role(&role) {
                Box::pin(pool.acquire_outside(&router, &role, Outside::Data)).await
            } else {
                Box::pin(pool.acquire_session(&router, &role, SESSION_WAIT)).await
            };
            let mut conn = match acquired {
                Ok(c) => c,
                Err(e) => {
                    pool.stats.error();
                    let (code, message) = acquire_error(&e);
                    fatal(&mut io, &mut out, &code, &message).await;
                    return None;
                }
            };
            ctl.outside.store(conn.outside.is_some(), Ordering::Relaxed);
            ctl.attached_gen.store(conn.upstream_gen, Ordering::Release);
            cancel.key.attach(conn.cancel.clone());
            let mut statements: Vec<String> = Vec::new();
            if let Some(sql) = params::sync_statement(&client_params.tracked, &conn.state.params) {
                statements.push(sql);
            }
            match params::set_statement(&client_params.extra) {
                Ok(Some(sql)) => statements.push(sql),
                Ok(None) => {}
                Err(message) => {
                    cancel.key.detach();
                    pool.release(conn, true);
                    fatal(&mut io, &mut out, "08P01", &message).await;
                    return None;
                }
            }
            for sql in statements {
                match Box::pin(run_internal(&mut conn, &sql)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        cancel.key.detach();
                        pool.release(conn, true);
                        fatal_fields(&mut io, &mut out, &e).await;
                        return None;
                    }
                    Err(()) => {
                        cancel.key.detach();
                        pool.release(conn, false);
                        fatal(&mut io, &mut out, "57P03", "the database is starting or unavailable, retry shortly")
                            .await;
                        return None;
                    }
                }
            }
            if routes::is_app_role(&role) && !router.config.app_rest_after.is_zero() {
                let known = pool.code_of(&conn);
                if Box::pin(rest::know_the_code(&mut conn, &known)).await.is_err() {
                    cancel.key.detach();
                    pool.release(conn, false);
                    fatal(&mut io, &mut out, "57P03", "the database is starting or unavailable, retry shortly").await;
                    return None;
                }
                code = Some(known);
            }
            for (k, v) in conn.state.params.iter() {
                backend::put_parameter_status(&mut out, k.as_bytes(), v.as_bytes());
            }
            attached = Some(conn);
        }
    }
    backend::put_backend_key(&mut out, cancel.key.pid, cancel.key.secret);
    backend::put_ready(&mut out, b'I');

    let mut pump =
        Pump::new(io, cin, cs, mode, router.config.max_message_bytes, router.config.max_held_message, ctl.clone());
    pump.leave_attached = routes::is_data_role(&role);
    let store = || pump::DefinitionStore {
        definitions: pool.definitions.clone(),
        budget: router.stays.clone(),
        database: pool.db_ref.clone(),
        source,
    };
    pump.definitions = Some(Box::new(store()));
    if let Some(code) = code {
        let stays = rest::hidden(&client_params.extra);
        pump.rest = Some(Box::new(rest::Rest::new(store(), code, stays)));
        ctl.may_rest(!stays);
    }
    pump.cout = out;
    if let Some(conn) = attached {
        pump.attach(conn);
    }
    Some(Session { pump, cancel, ctl, role, login, _registered: registered, _slot: slot, pool, source })
}

/// Why the data path ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    Client,
    Server,
    Killed,
    Error,
}

/// A server connection, or [`AcquireError::Killed`] if the session is killed while it waits (it
/// is not polled otherwise). One level of `Result`: the value of the `match` over it lives across
/// the awaits in its arms, in every idle session.
async fn unless_killed(
    ctl: &SessionCtl,
    mut waiting: std::pin::Pin<Box<impl Future<Output = Result<Conn, AcquireError>>>>,
) -> Result<Conn, AcquireError> {
    std::future::poll_fn(|cx| {
        // The connection first: a kill that came with it ends the session at its next step, with
        // the connection given back as clean as it is.
        if let std::task::Poll::Ready(got) = waiting.as_mut().poll(cx) {
            return std::task::Poll::Ready(got);
        }
        match ctl.poll_killed(cx) {
            // A session that waits for a connection has a message to answer: it is not quiet, and
            // one told to leave goes after its transaction.
            Some(KillReason::Leaving) | None => std::task::Poll::Pending,
            Some(reason) => std::task::Poll::Ready(Err(AcquireError::Killed(reason))),
        }
    })
    .await
}

/// Ends a killed session. Under memory pressure without a last word: what it holds goes at once,
/// and a client that does not read would not read it.
async fn killed<C: ClientIo>(pump: &mut Pump<C>, reason: KillReason) -> Ended {
    if reason != KillReason::Pressure {
        let (code, message) = reason.error();
        fatal(&mut pump.client, &mut pump.cout, code, message).await;
    }
    if reason == KillReason::Leaving {
        Box::pin(linger(pump)).await;
    }
    Ended::Killed
}

/// How long a session that leaves waits for the client's close after its last word, and how much
/// of what the client still sends it reads meanwhile (and throws away: nothing after the decision
/// is passed on).
const LEAVE_LINGER: Duration = Duration::from_millis(500);
const LEAVE_DRAIN: usize = 64 << 10;

/// After the last word of a session told to leave: the router closes its side and reads what the
/// client sent meanwhile up to the client's close, within [`LEAVE_LINGER`] and [`LEAVE_DRAIN`].
/// A close with unread bytes is a reset, and a reset can take the last word with it before the
/// client read it; a client that wrote just as the router decided would then not know that its
/// request did not run.
async fn linger<C: ClientIo>(pump: &mut Pump<C>) {
    let (client, sink) = (&mut pump.client, &mut pump.cin);
    let _ = tokio::time::timeout(LEAVE_LINGER, async move {
        let _ = client.shutdown().await;
        let mut read = 0;
        while read < LEAVE_DRAIN {
            sink.clear();
            sink.reserve(4096);
            match client.read_buf(sink).await {
                Ok(0) | Err(_) => break,
                Ok(n) => read += n,
            }
        }
        sink.clear();
    })
    .await;
}

async fn run<C: ClientIo>(
    router: &Router,
    pool: &DbPool,
    role: &Arc<str>,
    pump: &mut Pump<C>,
    cancel: &crate::cancel::ClientCancel,
    ctl: &SessionCtl,
    source: Option<Source>,
) -> Ended {
    // How long the message that needs a server connection next waited for its share of the
    // memory. It counts in the queue for a connection: without that a large message would stand
    // in two queues, and every transaction that begins with a small one would pass it.
    let mut waited = Duration::ZERO;
    loop {
        let event = std::future::poll_fn(|cx| pump.poll_run(cx)).await;
        let now = std::time::Instant::now();
        if pump.written > 0 {
            pool.stats.bytes_to_client.fetch_add(std::mem::take(&mut pump.written), Ordering::Relaxed);
        }
        match event {
            Ok(Event::NeedServer) if pump.mode == PoolMode::Transaction && traffic_refused(pool, pump) => {
                waited = Duration::ZERO;
            }
            Ok(Event::NeedServer) if pump.mode == PoolMode::Session => {
                if let Some(ended) = Box::pin(rest::wake(router, pool, role, pump, cancel, ctl)).await {
                    return ended;
                }
            }
            Ok(Event::Defaults) => pool.defaults_changed(role),
            Ok(Event::Rest) => {
                if let Some(ended) = Box::pin(rest::rest(pool, pump, cancel, ctl)).await {
                    return ended;
                }
            }
            Ok(Event::NeedServer) => {
                let since = now.checked_sub(std::mem::take(&mut waited)).unwrap_or(now);
                // An idle connection is taken at once; only a session that has to wait makes a future.
                let got = match pool.ask(role, now, since) {
                    Asked::Got(conn) => Ok((conn, now)),
                    asked => {
                        let waiting = Box::pin(pool.follow(asked, router, role, since));
                        unless_killed(ctl, waiting).await.map(|c| (c, std::time::Instant::now()))
                    }
                };
                match got {
                    Err(AcquireError::Killed(reason)) => return Box::pin(killed(pump, reason)).await,
                    Ok((mut conn, at)) => {
                        pool.stats.queue_wait.record(at.saturating_duration_since(since));
                        pump.attached_at = Some(at);
                        if let Some(sql) = params::sync_statement(&pump.cs.wanted, &conn.state.params) {
                            frontend::put_query(&mut conn.state.wbuf, &sql);
                            conn.state.unnamed = None;
                            ctl.attached_gen.store(conn.upstream_gen, Ordering::Release);
                            cancel.attach(conn.cancel.clone());
                            pump.attach(conn);
                            pump.tracker.push_internal(true);
                        } else {
                            ctl.attached_gen.store(conn.upstream_gen, Ordering::Release);
                            cancel.attach(conn.cancel.clone());
                            pump.attach(conn);
                        }
                        if let Some(s) = pump.server.as_mut() {
                            s.state.statements.new_batch();
                        }
                    }
                    Err(e) => {
                        pool.stats.error();
                        let (code, message) = acquire_error(&e);
                        fatal(&mut pump.client, &mut pump.cout, &code, &message).await;
                        return Ended::Error;
                    }
                }
            }
            Ok(Event::Release) if pump.tracker.unsure => {
                if let Some(ended) = Box::pin(rest::holds_on(pool, pump)).await {
                    return ended;
                }
            }
            Ok(Event::Release) => {
                let Some(conn) = pump.finish() else { continue };
                pump.traffic = None;
                if let Some(at) = pump.attached_at.take() {
                    pool.stats.transactions.record(now.saturating_duration_since(at));
                }
                ctl.attached_gen.store(0, Ordering::Release);
                let target = cancel.detach();
                let quiet = match target {
                    Some(t) if !t.is_quiet() => Box::pin(t.quiesce(CANCEL_FENCE_TIMEOUT)).await,
                    _ => true,
                };
                let mut conn = conn;
                let clean = quiet && (!conn.state.session_dirty || Box::pin(reset_session(&mut conn)).await);
                pool.release_at(conn, clean, now);
            }
            Ok(Event::NeedBudget(bytes)) => {
                let serving = pump.server.is_some();
                match Box::pin(router.budget.take(bytes, source, &pool.db_ref, serving, router.config.queue_timeout))
                    .await
                {
                    Some(share) => {
                        pump.hold(share, bytes);
                        if !serving {
                            waited = now.elapsed();
                        }
                    }
                    None => {
                        out_of_budget(pool, bytes);
                        fatal(&mut pump.client, &mut pump.cout, "53200", OUT_OF_BUDGET).await;
                        return Ended::Error;
                    }
                }
            }
            Ok(Event::NeedServerBudget(bytes)) => {
                match Box::pin(router.budget.take(
                    bytes,
                    source,
                    &pool.db_ref,
                    pump.server.is_some(),
                    router.config.queue_timeout,
                ))
                .await
                {
                    Some(share) => pump.server_budget = Some(share),
                    None => {
                        out_of_budget(pool, bytes);
                        fatal(&mut pump.client, &mut pump.cout, "53200", OUT_OF_BUDGET).await;
                        return Ended::Error;
                    }
                }
            }
            Ok(Event::NeedDefinitionBudget(bytes)) => {
                match Box::pin(router.stays.take(
                    bytes,
                    source,
                    &pool.db_ref,
                    pump.server.is_some(),
                    stay_wait(router, pump),
                ))
                .await
                {
                    Some(share) => pump.definition_share = Some(share),
                    None => {
                        out_of_budget(pool, bytes);
                        fatal(&mut pump.client, &mut pump.cout, "53200", OUT_OF_STATEMENTS).await;
                        return Ended::Error;
                    }
                }
            }
            Ok(Event::NeedWriteBudget(bytes)) => {
                match Box::pin(router.budget.take(
                    bytes,
                    source,
                    &pool.db_ref,
                    pump.server.is_some(),
                    router.config.queue_timeout,
                ))
                .await
                {
                    Some(share) => pump.write_budget = Some(share),
                    None => {
                        out_of_budget(pool, bytes);
                        fatal(&mut pump.client, &mut pump.cout, "53200", OUT_OF_BUDGET).await;
                        return Ended::Error;
                    }
                }
            }
            Ok(Event::NeedStatementBudget(chunks)) => {
                for _ in 0..chunks {
                    match Box::pin(router.stays.take(
                        pump::STATEMENT_CHUNK,
                        source,
                        &pool.db_ref,
                        pump.server.is_some(),
                        stay_wait(router, pump),
                    ))
                    .await
                    {
                        Some(share) => pump.statements_budget.push(share),
                        None => {
                            out_of_budget(pool, chunks * pump::STATEMENT_CHUNK);
                            fatal(&mut pump.client, &mut pump.cout, "53200", OUT_OF_STATEMENTS).await;
                            return Ended::Error;
                        }
                    }
                }
            }
            Ok(Event::Stalled) => {
                fatal(&mut pump.client, &mut pump.cout, "08P01", "a large message did not arrive in time").await;
                return Ended::Error;
            }
            Ok(Event::ClientGone) => return Ended::Client,
            Ok(Event::ServerGone) => {
                pool.stats.error();
                fatal(&mut pump.client, &mut pump.cout, "08006", "server connection lost").await;
                return Ended::Server;
            }
            Ok(Event::Killed(reason)) => return Box::pin(killed(pump, reason)).await,
            Ok(Event::InternalFailed(e)) => {
                fatal_fields(&mut pump.client, &mut pump.cout, &e).await;
                return Ended::Error;
            }
            Err(PumpError::Client(e)) => {
                fatal(&mut pump.client, &mut pump.cout, "08P01", e.0).await;
                return Ended::Error;
            }
            Err(PumpError::TooLarge) => {
                let message = format!(
                    "message too large: the router holds at most {} MiB of a Parse",
                    router.config.max_held_message >> 20
                );
                fatal(&mut pump.client, &mut pump.cout, "54000", &message).await;
                return Ended::Error;
            }
            Err(PumpError::ParamsTooLarge) => {
                let message = format!(
                    "parameters too large: the router keeps at most {} KiB of a client's settings",
                    tracker::MAX_TRACKED_BYTES >> 10
                );
                fatal(&mut pump.client, &mut pump.cout, "54000", &message).await;
                // The server connection keeps the setting: it is not given to anybody else.
                return Ended::Server;
            }
            Err(PumpError::TooManyStatements) => {
                fatal(&mut pump.client, &mut pump.cout, "54000", "too many prepared statements").await;
                return Ended::Error;
            }
            Err(PumpError::Server(m)) => {
                tracing::warn!(db_ref = %pool.db_ref, error = m, "server protocol error");
                pool.stats.error();
                fatal(&mut pump.client, &mut pump.cout, "08006", "server protocol error").await;
                return Ended::Server;
            }
        }
    }
}

const OUT_OF_BUDGET: &str = "out of memory for large messages, retry shortly";
/// How long a session waits for budget for what stays: not at all while it holds a server
/// connection, which the pool's other clients wait for meanwhile (a database's share full of
/// names must end the one that asks, not stop the pool for the queue timeout).
fn stay_wait<C: ClientIo>(router: &Router, pump: &Pump<C>) -> Duration {
    if pump.server.is_some() { Duration::ZERO } else { router.config.queue_timeout }
}

const OUT_OF_STATEMENTS: &str = "out of memory for prepared statements, close some (DEALLOCATE)";

fn out_of_budget(pool: &DbPool, bytes: usize) {
    pool.stats.error();
    tracing::warn!(db_ref = %pool.db_ref, bytes, "no budget for a large message within the queue timeout");
}

/// Traffic control at the start of a transaction (#37, database.md
/// "Traffic control"): `true` when the transaction was refused and answered
/// (`53000`); otherwise it goes on, counted in its class (with a `NOTICE`
/// when over budget in `warn` mode).
fn traffic_refused<C: ClientIo>(pool: &DbPool, pump: &mut Pump<C>) -> bool {
    use crate::traffic::{self, Verdict};
    let Some(rules) = pool.traffic() else { return false };
    let Ok(Some(h)) = proto::read_header(&pump.cin, usize::MAX) else { return false };
    let total = h.total_len();
    let end = pump.cin.len().min(total);
    let text = traffic::statement_text(h.tag, pump.cin.get(5..end).unwrap_or_default());
    let verdict = traffic::check(&rules, pump.cs.wanted.get("application_name"), text);
    // Answerable without a server: a whole simple query, or an extended
    // batch (dropped up to its `Sync`).
    let extended =
        matches!(h.tag, frontend::PARSE | frontend::BIND | frontend::DESCRIBE | frontend::EXECUTE | frontend::CLOSE);
    let refusable = pump.cin.len() >= total && (h.tag == frontend::QUERY || extended);
    let refuse = |pump: &mut Pump<C>, message: &str| {
        backend::put_error(&mut pump.cout, Severity::Error, "53000", message);
        pump.cin.advance(total);
        if extended {
            pump.discard_until_sync = true;
        } else {
            backend::put_ready(&mut pump.cout, b'I');
        }
    };
    match verdict {
        Verdict::Pass => false,
        Verdict::Deny if refusable => {
            pool.stats.traffic_denied.fetch_add(1, Ordering::Relaxed);
            refuse(pump, "statement blocked by a deny rule");
            true
        }
        Verdict::Deny => false,
        Verdict::Class(class) => {
            let (slot, within) = traffic::take(&pool.stats.traffic_active, &class);
            if within {
                pump.traffic = Some(slot);
                return false;
            }
            let message = format!("traffic class {} is at its limit ({} active)", class.name, class.max_active);
            if rules.enforce && refusable {
                drop(slot);
                pool.stats.traffic_rejected.fetch_add(1, Ordering::Relaxed);
                refuse(pump, &message);
                return true;
            }
            pool.stats.traffic_warned.fetch_add(1, Ordering::Relaxed);
            backend::put_warning(&mut pump.cout, "53000", &message);
            pump.traffic = Some(slot);
            false
        }
    }
}

/// Returns the attached server connection to the pool if its state can be
/// made clean, or cancels its work and closes it.
async fn cleanup<C: ClientIo>(
    _router: &Router,
    pool: &DbPool,
    pump: &mut Pump<C>,
    cancel: &crate::cancel::ClientCancel,
    ended: Ended,
) {
    let quiescent = pump.server_quiescent();
    let Some(mut conn) = pump.detach() else { return };
    let target = cancel.detach();
    let fenced = match &target {
        Some(t) if !t.is_quiet() => t.quiesce(CANCEL_FENCE_TIMEOUT).await,
        _ => true,
    };
    if ended == Ended::Server || !fenced {
        pool.release(conn, false);
        return;
    }
    if !quiescent {
        // A query is running or a message is half-sent: stop the query so
        // it does not run on, then drop the connection.
        if pump.tracker.owes_responses() {
            let t = conn.cancel.clone();
            tokio::spawn(async move {
                let _ = t.send().await;
            });
        }
        pool.release(conn, false);
        return;
    }
    let mut steps: Vec<&str> = Vec::new();
    let needs_sync = pump.tracker.in_extended;
    if pump.tracker.txn_status != b'I' || needs_sync {
        steps.push("ROLLBACK");
    }
    if pump.mode == PoolMode::Session || pump.tracker.holds_on || pump.tracker.unsure {
        steps.push("DISCARD ALL");
    } else if conn.state.session_dirty {
        steps.push(RESET_SESSION);
    }
    if needs_sync {
        // Close the open extended-protocol batch first.
        let mut sync = BytesMut::new();
        proto::put_message(&mut sync, frontend::SYNC, |_| {});
        let ok = async {
            conn.stream.write_all(&sync).await.ok()?;
            loop {
                let h = match proto::read_header(&conn.rbuf, 1 << 24) {
                    Ok(Some(h)) if conn.rbuf.len() >= h.total_len() => h,
                    Ok(_) => {
                        conn.read_more().await.ok()?;
                        continue;
                    }
                    Err(_) => return None,
                };
                let msg = conn.rbuf.split_to(h.total_len());
                if h.tag == backend::READY_FOR_QUERY {
                    return Some(msg.len() == 6);
                }
            }
        };
        if !matches!(tokio::time::timeout(RESET_TIMEOUT, ok).await, Ok(Some(true))) {
            pool.release(conn, false);
            return;
        }
    }
    for sql in steps {
        if !matches!(run_internal(&mut conn, sql).await, Ok(Ok(()))) {
            pool.release(conn, false);
            return;
        }
    }
    conn.state.session_dirty = false;
    pool.release(conn, true);
}

#[cfg(test)]
mod tests {
    /// Every idle client keeps its session future: guard its size.
    #[tokio::test]
    async fn idle_session_future_stays_small() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s = tokio::net::TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let env: std::collections::HashMap<String, String> = [
            ("OXARIUM_CONTROL_PLANE_URL", "https://127.0.0.1:1"),
            ("OXARIUM_ROUTER_PG_LISTEN", "127.0.0.1:0"),
            ("OXARIUM_ROUTER_CONTROL_LISTEN", "127.0.0.1:0"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        let router = crate::router::Router::new(crate::config::Config::from_env(&env).unwrap());
        let fut = super::serve(router, s, "127.0.0.1:1".parse().unwrap(), super::Entry::Pg, bytes::BytesMut::new());
        let size = std::mem::size_of_val(&fut);
        // Every idle client keeps this future: 2 560 bytes are 1.6 MiB at 650 clients (a 1 GB server's cap).
        assert!(size <= 2560, "session future is {size} bytes");
    }
}
