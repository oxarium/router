//! Upstream server connections: connect, authenticate with the role's
//! ClientKey (SCRAM-SHA-256 only), collect parameters and the cancel key.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::cancel::CancelTarget;
use crate::params::ParamMap;
use crate::prepared::{ServerStatements, UnnamedId};
use crate::protocol::backend::{self, Auth, ErrorFields};
use crate::protocol::{self, frontend, startup};
use crate::routes::RoleCreds;
use crate::scram;
use crate::session::tracker::EmptyQueue;

/// Largest message accepted during upstream startup.
const MAX_STARTUP_MESSAGE: usize = 64 * 1024;

/// Why an upstream connection could not be opened.
#[derive(Debug)]
pub enum ConnectError {
    /// TCP connect refused, unreachable or timed out: the database may be
    /// asleep.
    Unreachable(std::io::Error),
    /// Postgres answered `57P03` (starting up, shutting down, recovering).
    Starting,
    /// Postgres refused with an error the client should see as is
    /// (e.g. `53300` too many connections).
    Server(ErrorFields),
    /// Upstream authentication failed or used a method the router refuses.
    Auth(&'static str),
    /// Postgres refused the role's key (`28P01`, `28000`): during a rotation it may not have the
    /// new verifier yet, or no longer the old one.
    Refused,
    Protocol(&'static str),
    Io(std::io::Error),
    Timeout,
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable(e) => write!(f, "upstream unreachable: {e}"),
            Self::Starting => f.write_str("upstream is starting up"),
            Self::Server(e) => write!(f, "upstream error {}", e.code),
            Self::Auth(m) => write!(f, "upstream authentication failed: {m}"),
            Self::Refused => f.write_str("upstream refused the role's credentials"),
            Self::Protocol(m) => write!(f, "upstream protocol error: {m}"),
            Self::Io(e) => write!(f, "upstream I/O error: {e}"),
            Self::Timeout => f.write_str("upstream startup timed out"),
        }
    }
}

impl std::error::Error for ConnectError {}

/// What the protocol tracker needs of a server connection.
#[derive(Debug, Default)]
pub struct ServerState {
    /// Every parameter the server has reported.
    pub params: ParamMap,
    pub statements: ServerStatements,
    /// Write buffer (empty whenever the connection is idle in the pool).
    pub wbuf: BytesMut,
    /// For the tracker of the next transaction.
    pub queue: EmptyQueue,
    /// A client changed a session setting (`SET`/`RESET` outside the
    /// tracked parameters' bookkeeping): the connection must be reset
    /// before another client uses it.
    pub session_dirty: bool,
    /// Transaction mode: whose statement without a name is on it. `None`: nobody's that the router knows of.
    pub unnamed: Option<UnnamedId>,
}

/// An authenticated server connection.
pub struct ServerConn {
    pub stream: TcpStream,
    pub role: Arc<str>,
    pub addr: SocketAddr,
    /// The pool's upstream generation when this connection was opened.
    pub upstream_gen: u64,
    /// When it began to open. It keeps the defaults that its role and its database had then.
    pub opened_at: Instant,
    pub cancel: Arc<CancelTarget>,
    pub state: ServerState,
    pub last_used: Instant,
    /// Read buffer (empty whenever the connection is idle in the pool).
    pub rbuf: BytesMut,
    /// Bytes read into it since the connection left the pool: at most this much of it was ever
    /// written to ([`ServerConn::shrink`]).
    pub received: usize,
    /// Held by a session-mode client (counted against the pool's session
    /// cap until released).
    pub session: bool,
    /// Opened outside the pool's size (for `platform` or a Data API login); closed on
    /// release and its slot returned to that share of [`crate::pool::DbPool`].
    pub outside: Option<crate::pool::Outside>,
    /// Its receive buffer was bounded under pressure, for the socket's life
    /// (crate::sockopt::SERVER_RECEIVE_BUFFER): replaced in calm.
    pub tightened: bool,
    /// The socket's inode (crate::pressure).
    pub inode: u64,
}

/// What a read buffer for a server is made with.
pub const READ_BUFFER: usize = 32 * 1024;

/// A server connection as the pool, a waiter and a session hand it on, several times per
/// transaction: a pointer moves, not the 400 bytes behind it.
pub type Conn = Box<ServerConn>;

impl fmt::Debug for ServerConn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConn").field("role", &self.role).field("addr", &self.addr).finish_non_exhaustive()
    }
}

impl ServerConn {
    /// Whether the idle connection is still usable: no EOF and no unsolicited
    /// data (such as a FATAL sent before the server closed it).
    pub fn is_alive(&self) -> bool {
        let mut probe = [0u8; 1];
        matches!(self.stream.try_read(&mut probe), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
    }

    /// Reads more of an answer outside the data path (an error once the server closed).
    pub async fn read_more(&mut self) -> std::io::Result<()> {
        self.rbuf.reserve(4096);
        match self.stream.read_buf(&mut self.rbuf).await? {
            0 => Err(std::io::ErrorKind::UnexpectedEof.into()),
            n => {
                self.received += n;
                Ok(())
            }
        }
    }

    /// Releases buffer memory before the connection goes idle.
    pub fn shrink(&mut self) {
        // Small write buffers are kept for the next transaction, and so is a read buffer of which
        // little was written to: what was never written to takes no memory. Others are freed, so
        // idle connections hold almost none.
        const KEEP: usize = 8 * 1024;
        if self.rbuf.is_empty() && (self.received > KEEP || !self.rbuf.try_reclaim(READ_BUFFER)) {
            self.rbuf = BytesMut::new();
        }
        self.received = 0;
        if self.state.wbuf.is_empty() && self.state.wbuf.capacity() > KEEP {
            self.state.wbuf = BytesMut::new();
        }
    }

    /// Sends `Terminate` (best effort) and closes.
    pub async fn terminate(mut self) {
        let mut out = BytesMut::new();
        frontend::put_terminate(&mut out);
        let _ = tokio::time::timeout(Duration::from_secs(1), self.stream.write_all(&out)).await;
    }
}

fn is_unreachable(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    matches!(
        e.kind(),
        ConnectionRefused
            | ConnectionReset
            | ConnectionAborted
            | HostUnreachable
            | NetworkUnreachable
            | TimedOut
            | NotConnected
            | AddrNotAvailable
    )
}

async fn read_message(stream: &mut TcpStream, buf: &mut BytesMut) -> Result<(u8, BytesMut), ConnectError> {
    loop {
        if let Some(h) = protocol::read_header(buf, MAX_STARTUP_MESSAGE).map_err(|e| ConnectError::Protocol(e.0))?
            && buf.len() >= h.total_len()
        {
            let mut msg = buf.split_to(h.total_len());
            msg.advance(5);
            return Ok((h.tag, msg));
        }
        buf.reserve(4096);
        let n = stream.read_buf(buf).await.map_err(ConnectError::Io)?;
        if n == 0 {
            return Err(ConnectError::Io(std::io::ErrorKind::UnexpectedEof.into()));
        }
    }
}

/// Opens and authenticates a server connection as `role` on its database
/// ([`crate::routes::database_of`]).
#[allow(clippy::too_many_arguments)]
pub async fn connect(
    addr: SocketAddr,
    role: &Arc<str>,
    creds: &RoleCreds,
    upstream_gen: u64,
    connect_timeout: Duration,
    startup_timeout: Duration,
    tight: bool,
) -> Result<Conn, ConnectError> {
    let opened_at = Instant::now();
    let stream = match tokio::time::timeout(connect_timeout, crate::sockopt::connect_server(addr, tight)).await {
        Err(_) => return Err(ConnectError::Unreachable(std::io::ErrorKind::TimedOut.into())),
        Ok(Err(e)) if is_unreachable(&e) => return Err(ConnectError::Unreachable(e)),
        Ok(Err(e)) => return Err(ConnectError::Io(e)),
        Ok(Ok(s)) => s,
    };
    let _ = stream.set_nodelay(true);
    crate::sockopt::server(&stream);
    match tokio::time::timeout(startup_timeout, startup(stream, addr, role, creds, upstream_gen)).await {
        Ok(Ok(mut conn)) => {
            conn.opened_at = opened_at;
            conn.tightened = tight;
            conn.inode = crate::sockopt::inode(&conn.stream);
            Ok(conn)
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err(ConnectError::Timeout),
    }
}

async fn startup(
    mut stream: TcpStream,
    addr: SocketAddr,
    role: &Arc<str>,
    creds: &RoleCreds,
    upstream_gen: u64,
) -> Result<Conn, ConnectError> {
    let packet = startup::build_startup(&[("user", role), ("database", crate::routes::database_of(role))]);
    match stream.write_all(&packet).await {
        Ok(()) => {}
        Err(e) if is_unreachable(&e) || e.kind() == std::io::ErrorKind::BrokenPipe => {
            return Err(ConnectError::Unreachable(e));
        }
        Err(e) => return Err(ConnectError::Io(e)),
    }
    let mut buf = BytesMut::with_capacity(1024);
    let mut out = BytesMut::new();
    let mut scram_client: Option<scram::ClientExchange> = None;
    let mut scram_final: Option<scram::ClientFinal> = None;
    let mut authenticated = false;
    let mut params = ParamMap::default();
    let mut key: Option<(u32, u32)> = None;
    loop {
        let (tag, body) = match read_message(&mut stream, &mut buf).await {
            Ok(m) => m,
            // A server (or a port forwarder in front of a stopped one) that
            // resets or closes the connection before answering is not
            // accepting connections.
            Err(ConnectError::Io(e))
                if !authenticated && (is_unreachable(&e) || e.kind() == std::io::ErrorKind::UnexpectedEof) =>
            {
                return Err(ConnectError::Unreachable(e));
            }
            Err(e) => return Err(e),
        };
        match tag {
            backend::AUTHENTICATION => match backend::parse_auth(&body).map_err(|e| ConnectError::Protocol(e.0))? {
                Auth::Sasl { mechanisms } => {
                    if scram_client.is_some() || !mechanisms.contains(&backend::SCRAM_SHA_256.as_bytes()) {
                        return Err(ConnectError::Auth("server does not offer SCRAM-SHA-256"));
                    }
                    let (ex, first) = scram::client_first(&scram::new_nonce());
                    frontend::put_sasl_initial(&mut out, backend::SCRAM_SHA_256, first.as_bytes());
                    stream.write_all(&out).await.map_err(ConnectError::Io)?;
                    out.clear();
                    scram_client = Some(ex);
                }
                Auth::SaslContinue(data) => {
                    let ex = scram_client.as_ref().ok_or(ConnectError::Protocol("unexpected SASL continue"))?;
                    if scram_final.is_some() {
                        return Err(ConnectError::Protocol("unexpected SASL continue"));
                    }
                    let cf = scram::client_final(ex, data, &creds.client_key)
                        .map_err(|_| ConnectError::Auth("invalid server-first message"))?;
                    frontend::put_sasl_response(&mut out, cf.message.as_bytes());
                    stream.write_all(&out).await.map_err(ConnectError::Io)?;
                    out.clear();
                    scram_final = Some(cf);
                }
                Auth::SaslFinal(data) => {
                    let cf = scram_final.as_ref().ok_or(ConnectError::Protocol("unexpected SASL final"))?;
                    let server_key = creds.server_key.as_deref();
                    scram::verify_server_final(cf, server_key, data)
                        .map_err(|_| ConnectError::Auth("the server's SCRAM signature does not match"))?;
                    authenticated = true;
                }
                Auth::Ok => {
                    // Only after a completed SCRAM exchange: a server that
                    // skips authentication is refused (trust, misconfigured
                    // pg_hba, or not the expected server).
                    if !authenticated {
                        return Err(ConnectError::Auth("server did not authenticate with SCRAM"));
                    }
                }
                Auth::Other(code) => {
                    return Err(ConnectError::Auth(match code {
                        backend::AUTH_CLEARTEXT => "server asked for a cleartext password",
                        backend::AUTH_MD5 => "server asked for MD5",
                        _ => "server asked for an unsupported authentication method",
                    }));
                }
            },
            backend::ERROR_RESPONSE => {
                let fields = backend::parse_error(&body).map_err(|e| ConnectError::Protocol(e.0))?;
                return Err(match fields.code.as_str() {
                    "57P03" => ConnectError::Starting,
                    "28P01" | "28000" => ConnectError::Refused,
                    _ => ConnectError::Server(fields),
                });
            }
            backend::PARAMETER_STATUS => {
                let (k, v) = backend::parse_parameter_status(&body).map_err(|e| ConnectError::Protocol(e.0))?;
                params.set(&String::from_utf8_lossy(k), &String::from_utf8_lossy(v));
            }
            backend::BACKEND_KEY_DATA => {
                key = Some(backend::parse_backend_key(&body).map_err(|e| ConnectError::Protocol(e.0))?);
            }
            backend::NOTICE_RESPONSE | backend::NEGOTIATE_PROTOCOL_VERSION => {}
            backend::READY_FOR_QUERY => {
                if !authenticated {
                    return Err(ConnectError::Protocol("ready before authentication"));
                }
                if !buf.is_empty() {
                    return Err(ConnectError::Protocol("unexpected data after ReadyForQuery"));
                }
                let (pid, secret) = key.ok_or(ConnectError::Protocol("no BackendKeyData"))?;
                return Ok(Box::new(ServerConn {
                    stream,
                    role: role.clone(),
                    addr,
                    upstream_gen,
                    opened_at: Instant::now(),
                    cancel: Arc::new(CancelTarget::new(addr, pid, secret)),
                    state: ServerState {
                        params,
                        statements: ServerStatements::default(),
                        wbuf: BytesMut::new(),
                        queue: EmptyQueue::default(),
                        session_dirty: false,
                        unnamed: None,
                    },
                    last_used: Instant::now(),
                    rbuf: BytesMut::new(),
                    received: 0,
                    session: false,
                    outside: None,
                    tightened: false,
                    inode: 0,
                }));
            }
            _ => return Err(ConnectError::Protocol("unexpected message during startup")),
        }
    }
}
