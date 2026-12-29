//! The `data` listener (fleet-protocol.md "Data API service"): `oxa-data` certificates only, the
//! Data API's two logins only there, `pool.data` beside `pool.size`, cancel, and its own cap.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_postgres::NoTls;

use crate::harness::{
    Env, RouterHandle, TestResult, control_connect, data_connect, db_message, ensure, err, read_messages, sqlstate,
    user,
};
use oxarium_router_testkit::pki::{Eku, Leaf, TestPki};
use oxarium_router_testkit::routes::{DbSpec, Keys, new_password};

const LOGINS: [&str; 2] = ["authenticator", "oxa_service"];
const DATA_URI: &str = "urn:oxarium:service:data:0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";

pub async fn connect_raw<S>(
    stream: S,
    user: &str,
    password: Option<&str>,
) -> Result<tokio_postgres::Client, tokio_postgres::Error>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut config = tokio_postgres::Config::new();
    config.user(user).dbname("main");
    if let Some(p) = password {
        config.password(p);
    }
    let (client, conn) = config.connect_raw(stream, NoTls).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(client)
}

/// The two logins in Postgres: (name, keys, password).
async fn data_logins(env: &Env) -> Result<Vec<(String, Keys, String)>, String> {
    let mut out = Vec::new();
    for login in LOGINS {
        let pw = new_password();
        let keys = Keys::derive(&pw, 4096);
        env.pg.create_role(login, &keys, "").await?;
        out.push((login.to_owned(), keys, pw));
    }
    Ok(out)
}

/// The route of a database with the logins' keys; `pool.data` 0 is the API off.
fn with_api(mut db: DbSpec, logins: &[(String, Keys, String)], data_pool: u32) -> DbSpec {
    for (name, keys, _) in logins {
        db.roles.push((name.clone(), keys.clone()));
    }
    db.data_pool = data_pool;
    db
}

fn data_leaf(pki: &TestPki) -> Leaf {
    pki.leaf("oxa-data", &[DATA_URI], &[], &[], &[Eku::Client])
}

fn session(db_ref: &str, login: &str) -> String {
    format!(r#"{{"mode":"data","ref":"{db_ref}","login":"{login}"}}"#)
}

/// Whether a TLS connection with `cert` is refused (TLS 1.3: on the first read at the latest).
async fn refused(h: &RouterHandle, pki: &TestPki, cert: Option<&Leaf>, preamble: &str, control: bool) -> bool {
    let tls = if control {
        control_connect(h, pki, cert, preamble).await
    } else {
        data_connect(h, pki, cert, preamble).await
    };
    match tls {
        Err(_) => true,
        Ok(mut tls) => {
            let startup = oxarium_router::protocol::startup::build_startup(&[("user", "x"), ("database", "main")]);
            let _ = tls.write_all(&startup).await;
            read_messages(&mut tls, Duration::from_secs(3)).await.is_empty()
        }
    }
}

/// Only `oxa-data` certificates; on it only the two logins and only where the API is on; they are
/// unknown users on `pg` and `control`, and nothing tells the difference; `pool.data` connections
/// of their own beside a full `pool.size`; switching the API off ends the sessions.
pub async fn two_logins_on_the_data_listener_only(env: Arc<Env>) -> TestResult {
    let logins = data_logins(&env).await?;
    let (db, _) = env.database(2);
    let db = with_api(db, &logins, 4);
    let (off, _) = env.database(2);
    let off = with_api(off, &logins, 0);
    let (small, _) = env.database(1);
    let small = with_api(small, &logins, 2);
    env.cp.add(db.clone());
    env.cp.add(off.clone());
    env.cp.add(small.clone());
    let h = env.router(&[]).await?;
    let leaf = data_leaf(&env.pki);

    for login in LOGINS {
        let tls = data_connect(&h, &env.pki, Some(&leaf), &session(&db.db_ref, login)).await.map_err(err("tls"))?;
        let c = connect_raw(tls, "ignored", None).await.map_err(err("data login"))?;
        let who: String = c.query_one("SELECT current_user::text", &[]).await.map_err(err("query"))?.get(0);
        ensure(who == login, format!("logged in as {who}, want {login}"))?;
    }

    // A ref without the API and an unknown ref: refused alike.
    let mut answers = Vec::new();
    for r in [off.db_ref.as_str(), "zzzzzzzzzzzzzz"] {
        let tls = data_connect(&h, &env.pki, Some(&leaf), &session(r, "authenticator")).await.map_err(err("tls"))?;
        let e = connect_raw(tls, "ignored", None).await.err().ok_or(format!("{r} accepted"))?;
        answers.push((sqlstate(&e), db_message(&e)));
    }
    ensure(answers[0] == answers[1] && answers[0].0 == "28000", format!("{answers:?}"))?;

    // A login that is not one of the two: the preamble is refused.
    for login in ["app", "postgres", "platform", "readonly", "Authenticator"] {
        let tls = data_connect(&h, &env.pki, Some(&leaf), &session(&db.db_ref, login)).await.map_err(err("tls"))?;
        let e = connect_raw(tls, "ignored", None).await.err().ok_or(format!("login {login} accepted"))?;
        ensure(sqlstate(&e) == "08P01", format!("login {login}: {}", sqlstate(&e)))?;
    }

    // `pg`, with the logins' real passwords: what a user that does not exist gets.
    let unknown = h.connect(&user("nobody", &db), "x").await.err().ok_or("an unknown user got in")?;
    for (login, _, pw) in &logins {
        let e = h.connect(&user(login, &db), pw).await.err().ok_or(format!("{login} on the pg listener"))?;
        ensure(
            sqlstate(&e) == sqlstate(&unknown)
                && db_message(&e).replace(login.as_str(), "nobody") == db_message(&unknown),
            format!("{login}: {} / {}", db_message(&e), db_message(&unknown)),
        )?;
    }
    // `control`: as a trusted role, what an unknown role gets; over relay, what an unknown login gets.
    let cp = env.pki.control_plane();
    let mut said = Vec::new();
    for role in ["authenticator", "oxa_service", "nobody"] {
        let preamble = format!(r#"{{"mode":"trusted","ref":"{}","role":"{role}"}}"#, db.db_ref);
        let tls = control_connect(&h, &env.pki, Some(&cp), &preamble).await.map_err(err("tls"))?;
        let e = connect_raw(tls, "console", None).await.err().ok_or(format!("trusted {role} accepted"))?;
        said.push((sqlstate(&e), db_message(&e)));
    }
    ensure(said.iter().all(|s| *s == said[2]), format!("trusted: {said:?}"))?;
    let relay = format!(r#"{{"mode":"relay","ref":"{}"}}"#, db.db_ref);
    for (login, _, pw) in &logins {
        let tls = control_connect(&h, &env.pki, Some(&cp), &relay).await.map_err(err("tls"))?;
        let e = connect_raw(tls, &user(login, &db), Some(pw)).await.err().ok_or(format!("{login} over relay"))?;
        ensure(sqlstate(&e) == "28P01", format!("relay {login}: {}", sqlstate(&e)))?;
    }

    // Certificates: an `oxa-data` one from the fleet CA only; and it opens nothing on `control`.
    let other = TestPki::with_name("other");
    let foreign = data_leaf(&other);
    let node = env.pki.node("node-1");
    let analytics = env.pki.leaf("oxa-analytics", &["urn:oxarium:service:analytics:0193"], &[], &[], &[Eku::Client]);
    let cases: [(&str, Option<&Leaf>); 6] = [
        ("no client certificate", None),
        ("the control plane's", Some(&cp)),
        ("a router's", Some(&h.service)),
        ("a node's", Some(&node)),
        ("another service's", Some(&analytics)),
        ("the data SAN from another CA", Some(&foreign)),
    ];
    for (what, cert) in cases {
        ensure(
            refused(&h, &env.pki, cert, &session(&db.db_ref, "authenticator"), false).await,
            format!("{what}: accepted"),
        )?;
    }
    let trusted = format!(r#"{{"mode":"trusted","ref":"{}","role":"readonly"}}"#, db.db_ref);
    ensure(refused(&h, &env.pki, Some(&leaf), &trusted, true).await, "a data certificate on control")?;

    // `pool.data`: with the tenant's only connection held, two data sessions still get in; a
    // third waits 2 s and is refused; a freed one is handed on (closed and opened anew).
    let readonly = format!(r#"{{"mode":"trusted","ref":"{}","role":"readonly"}}"#, small.db_ref);
    let tls = control_connect(&h, &env.pki, Some(&cp), &readonly).await.map_err(err("tls"))?;
    let tenant = connect_raw(tls, "console", None).await.map_err(err("tenant session"))?;
    let mut held = Vec::new();
    for login in LOGINS {
        let tls = data_connect(&h, &env.pki, Some(&leaf), &session(&small.db_ref, login)).await.map_err(err("tls"))?;
        let c = connect_raw(tls, "ignored", None).await.map_err(err("data beside a full pool"))?;
        let pid: i32 = c.query_one("SELECT pg_backend_pid()", &[]).await.map_err(err("pid"))?.get(0);
        held.push((c, pid));
    }
    let started = Instant::now();
    let tls =
        data_connect(&h, &env.pki, Some(&leaf), &session(&small.db_ref, "authenticator")).await.map_err(err("tls"))?;
    let e = connect_raw(tls, "ignored", None).await.err().ok_or("a third data connection was opened")?;
    ensure(sqlstate(&e) == "53300", sqlstate(&e))?;
    let waited = started.elapsed();
    ensure(waited >= Duration::from_millis(1900), format!("refused after {waited:?}, want ~2 s"))?;
    let (_, freed_pid) = held.pop().ok_or("held")?;
    let tls =
        data_connect(&h, &env.pki, Some(&leaf), &session(&small.db_ref, "authenticator")).await.map_err(err("tls"))?;
    let c = connect_raw(tls, "ignored", None).await.map_err(err("data after one was freed"))?;
    let pid: i32 = c.query_one("SELECT pg_backend_pid()", &[]).await.map_err(err("pid"))?.get(0);
    ensure(pid != freed_pid, "a data connection was handed on to the next client")?;
    tenant.simple_query("SELECT 1").await.map_err(err("tenant query"))?;

    // The API goes off: its sessions end.
    let generation = env.cp.modify(&small.db_ref, |d| d.data_pool = 0);
    h.wait_generation(generation).await?;
    let deadline = Instant::now() + Duration::from_secs(3);
    while c.simple_query("SELECT 1").await.is_ok() {
        ensure(Instant::now() < deadline, "a data session outlived the API")?;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tenant.simple_query("SELECT 1").await.map_err(err("tenant after the API went off"))?;
    h.stop().await;
    Ok(())
}

/// A data session's key cancels on the `data` listener (`{"mode":"cancel"}`) and not on `pg`; a
/// preamble that never ends is closed with the login timeout; past its own cap the `data`
/// listener closes connections while `pg` serves on.
pub async fn data_cancel_timeouts_and_cap(env: Arc<Env>) -> TestResult {
    let logins = data_logins(&env).await?;
    let (db, pw) = env.database(2);
    let db = with_api(db, &logins, 4);
    env.cp.add(db.clone());
    let h = env
        .router(&[("OXARIUM_ROUTER_AUTH_TIMEOUT_MS", "1000"), ("OXARIUM_ROUTER_MAX_DATA_CONNECTIONS", "20")])
        .await?;
    let leaf = data_leaf(&env.pki);

    let tls =
        data_connect(&h, &env.pki, Some(&leaf), &session(&db.db_ref, "authenticator")).await.map_err(err("tls"))?;
    let c = connect_raw(tls, "ignored", None).await.map_err(err("data login"))?;
    let token = c.cancel_token();
    let sleeping =
        tokio::spawn(async move { c.simple_query("SELECT pg_sleep(20)").await.map(|_| ()).map_err(|e| sqlstate(&e)) });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let tcp = TcpStream::connect(h.pg).await.map_err(err("pg"))?;
    token.cancel_query_raw(tcp, NoTls).await.map_err(err("cancel on pg"))?;
    tokio::time::sleep(Duration::from_millis(700)).await;
    ensure(!sleeping.is_finished(), "a data session's key cancelled from the pg listener")?;
    let tls = data_connect(&h, &env.pki, Some(&leaf), r#"{"mode":"cancel"}"#).await.map_err(err("tls"))?;
    token.cancel_query_raw(tls, NoTls).await.map_err(err("cancel on data"))?;
    let r = tokio::time::timeout(Duration::from_secs(5), sleeping)
        .await
        .map_err(err("not cancelled"))?
        .map_err(err("join"))?;
    ensure(r == Err("57014".to_owned()), format!("after the cancel: {r:?}"))?;

    // A preamble that never ends, and a connection that never starts TLS: closed at the timeout.
    let started = Instant::now();
    let mut tls = TcpStream::connect(h.data).await.map_err(err("tcp"))?;
    let mut sink = [0u8; 64];
    let _ =
        tokio::time::timeout(Duration::from_secs(5), tls.read(&mut sink)).await.map_err(err("no TLS: still open"))?;
    let name = rustls::pki_types::ServerName::try_from(oxarium_router_testkit::pki::ROUTER_DNS).map_err(err("name"))?;
    let tcp = TcpStream::connect(h.data).await.map_err(err("tcp"))?;
    let mut tls = crate::harness::control_tls(&env.pki, Some(&leaf)).connect(name, tcp).await.map_err(err("tls"))?;
    tls.write_all(br#"{"mode":"data","ref":""#).await.map_err(err("write"))?;
    let _ = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut sink))
        .await
        .map_err(err("endless preamble: still open"))?;
    ensure(started.elapsed() < Duration::from_secs(4), format!("closed after {:?}", started.elapsed()))?;

    // Its own cap: 60 connections that do nothing, of which 20 are kept; `pg` serves beside them.
    let mut idle = Vec::new();
    for _ in 0..60 {
        idle.push(TcpStream::connect(h.data).await.map_err(err("tcp"))?);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut closed = 0;
    for s in &mut idle {
        let mut b = [0u8; 1];
        if matches!(tokio::time::timeout(Duration::from_millis(50), s.read(&mut b)).await, Ok(Ok(0) | Err(_))) {
            closed += 1;
        }
    }
    ensure(closed >= 40, format!("{closed} of 60 closed, want 40 past the cap of 20"))?;
    let kept = h.router.data_connections.load(std::sync::atomic::Ordering::Relaxed);
    ensure(kept <= 20, format!("{kept} data connections kept"))?;
    let app = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("pg beside a full data listener"))?;
    app.simple_query("SELECT 1").await.map_err(err("pg query"))?;
    h.stop().await;
    Ok(())
}

/// What one request of a [`Raw`] session got.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Got {
    Answer,
    /// The last word of a session told to leave, before any answer, then the end: nothing ran.
    Farewell,
    /// Anything else: an end without that last word, another error, an answer cut off.
    Cut(String),
}

/// A Data API session spoken by hand as `oxa-data` speaks it: one prepared `INSERT`, then
/// `Bind`/`Execute`/`Sync` for each request, and every message of the answer seen.
struct Raw {
    tls: tokio_rustls::client::TlsStream<TcpStream>,
    buf: Vec<u8>,
}

fn message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![tag];
    m.extend_from_slice(&(body.len() as u32 + 4).to_be_bytes());
    m.extend_from_slice(body);
    m
}

const MARKER_SQL: &str = "INSERT INTO router_t (tag, x) VALUES ($1, $2::int)";

impl Raw {
    async fn open(addr: std::net::SocketAddr, tls: &tokio_rustls::TlsConnector, db_ref: &str) -> Result<Self, String> {
        let tcp = TcpStream::connect(addr).await.map_err(err("connect"))?;
        let name =
            rustls::pki_types::ServerName::try_from(oxarium_router_testkit::pki::ROUTER_DNS).map_err(err("name"))?;
        let tls = tls.connect(name, tcp).await.map_err(err("tls"))?;
        let mut raw = Self { tls, buf: Vec::new() };
        let mut first = session(db_ref, "authenticator").into_bytes();
        first.push(b'\n');
        first.extend_from_slice(&oxarium_router::protocol::startup::build_startup(&[
            ("user", "ignored"),
            ("database", "main"),
        ]));
        raw.tls.write_all(&first).await.map_err(err("startup"))?;
        raw.ready("login").await?;
        let mut parse = b"m\0".to_vec();
        parse.extend_from_slice(MARKER_SQL.as_bytes());
        parse.extend_from_slice(&[0, 0, 0]);
        let mut out = message(b'P', &parse);
        out.extend_from_slice(&message(b'S', &[]));
        raw.tls.write_all(&out).await.map_err(err("parse"))?;
        raw.ready("parse").await?;
        Ok(raw)
    }

    /// Reads up to the next `ReadyForQuery`.
    async fn ready(&mut self, what: &str) -> Result<(), String> {
        loop {
            match self.next().await? {
                Some((b'Z', _)) => return Ok(()),
                Some((b'E', body)) => return Err(format!("{what}: {}", crate::harness::error_code(&body))),
                Some(_) => {}
                None => return Err(format!("{what}: ended")),
            }
        }
    }

    /// The next backend message; `None` at the end of the stream.
    async fn next(&mut self) -> Result<Option<(u8, Vec<u8>)>, String> {
        loop {
            if self.buf.len() >= 5 {
                let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
                if len < 4 {
                    return Err(format!("message length {len}"));
                }
                if self.buf.len() > len {
                    let tag = self.buf[0];
                    let body = self.buf[5..1 + len].to_vec();
                    self.buf.drain(..1 + len);
                    return Ok(Some((tag, body)));
                }
            }
            let mut chunk = [0u8; 4096];
            match self.tls.read(&mut chunk).await {
                Ok(0) => return Ok(None),
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e) => return Err(format!("read: {e}")),
            }
        }
    }

    /// Whether the session still lives, looked at without waiting: a pool's look before it reuses
    /// an idle connection (a farewell or an end that came while it was idle means it is gone).
    async fn alive(&mut self) -> bool {
        tokio::time::timeout(Duration::ZERO, self.next()).await.is_err()
    }

    /// One request: the marker row `(tag, id)`.
    async fn insert(&mut self, tag: &str, id: i64) -> Got {
        let id = id.to_string();
        let mut bind = b"\0m\0\0\0\0\x02".to_vec();
        for p in [tag.as_bytes(), id.as_bytes()] {
            bind.extend_from_slice(&(p.len() as u32).to_be_bytes());
            bind.extend_from_slice(p);
        }
        bind.extend_from_slice(&[0, 0]);
        let mut out = message(b'B', &bind);
        out.extend_from_slice(&message(b'E', &[0, 0, 0, 0, 0]));
        out.extend_from_slice(&message(b'S', &[]));
        if let Err(e) = self.tls.write_all(&out).await {
            return Got::Cut(format!("write: {e}"));
        }
        let mut seen = 0;
        let mut done = false;
        loop {
            match self.next().await {
                Ok(Some((b'Z', _))) if done => return Got::Answer,
                Ok(Some((b'C', _))) => done = true,
                Ok(Some((b'E', body))) => {
                    let e = oxarium_router::protocol::backend::parse_error(&body).unwrap_or_default();
                    let farewell = seen == 0 && e.code == "57P01" && e.message == oxarium_router::pool::LEAVING_MESSAGE;
                    return match self.next().await {
                        Ok(None) if farewell => Got::Farewell,
                        end => Got::Cut(format!("{} {:?} after {seen} messages, then {end:?}", e.code, e.message)),
                    };
                }
                Ok(Some((b'N' | b'S', _))) => continue,
                Ok(Some((tag, _))) => {
                    if tag == b'Z' {
                        return Got::Cut(format!("ready without CommandComplete after {seen} messages"));
                    }
                }
                Ok(None) => return Got::Cut(format!("ended without a last word after {seen} messages")),
                Err(e) => return Got::Cut(format!("{e} after {seen} messages")),
            }
            seen += 1;
        }
    }
}

/// The marker rows of `tag` in the database.
async fn markers(env: &Env, tag: &str) -> Result<std::collections::BTreeSet<i64>, String> {
    let out = env.pg.psql(&format!("SELECT x FROM router_t WHERE tag = '{tag}'")).await?;
    out.lines().filter(|l| !l.is_empty()).map(|l| l.trim().parse::<i64>().map_err(err("marker"))).collect()
}

async fn data_marker_grants(env: &Env) -> TestResult {
    env.pg
        .psql(
            "GRANT INSERT, SELECT ON router_t TO authenticator; \
             GRANT USAGE ON SEQUENCE router_t_id_seq TO authenticator;",
        )
        .await
        .map(|_| ())
}

/// What the requests of a run got, by id.
#[derive(Default)]
struct Outcomes {
    answered: Vec<i64>,
    farewells: Vec<i64>,
    cut: Vec<(i64, String)>,
}

impl Outcomes {
    fn add(&mut self, id: i64, got: Got) {
        match got {
            Got::Answer => self.answered.push(id),
            Got::Farewell => self.farewells.push(id),
            Got::Cut(why) => self.cut.push((id, why)),
        }
    }

    /// Every answered request ran once, and no request that got the farewell ran.
    fn check(&self, rows: &std::collections::BTreeSet<i64>) -> TestResult {
        let answered: std::collections::BTreeSet<i64> = self.answered.iter().copied().collect();
        let ran_after_farewell: Vec<&i64> = self.farewells.iter().filter(|id| rows.contains(id)).collect();
        let lost: Vec<&i64> = answered.difference(rows).collect();
        let cut_ran = self.cut.iter().filter(|(id, _)| rows.contains(id)).count();
        let unanswered = rows.iter().filter(|id| !answered.contains(id)).count();
        ensure(
            self.cut.is_empty() && ran_after_farewell.is_empty() && lost.is_empty() && unanswered == cut_ran,
            format!(
                "{} cut ({cut_ran} of them ran; first: {:?}), {} ran after the farewell ({:?}), {} answered \
                 without a row",
                self.cut.len(),
                self.cut.first(),
                ran_after_farewell.len(),
                ran_after_farewell.first(),
                lost.len(),
            ),
        )
    }
}

/// A session told to leave goes at a byte-quiet moment, and nothing the client sends after that
/// is passed on: of requests written as the router decides, each is answered, or gets the
/// farewell and did not run (its marker row is not there). Eight stops of 40 sessions that write
/// in a tight loop with a random pause of a few polls.
pub async fn a_data_write_as_the_router_decides_is_answered_or_never_ran(env: Arc<Env>) -> TestResult {
    const ROUNDS: usize = 8;
    const SESSIONS: usize = 40;
    let logins = data_logins(&env).await?;
    data_marker_grants(&env).await?;
    let leaf = data_leaf(&env.pki);
    let connector = crate::harness::control_tls(&env.pki, Some(&leaf));
    let mut all = Outcomes::default();
    let mut raced = 0;
    for round in 0..ROUNDS {
        let (db, _) = env.database(2);
        let db = with_api(db, &logins, SESSIONS as u32 + 2);
        env.cp.add(db.clone());
        let h = env.router(&[("OXARIUM_ROUTER_SHUTDOWN_GRACE_MS", "1000")]).await?;
        let tag = format!("decide-{}", db.db_ref);
        let next = Arc::new(std::sync::atomic::AtomicI64::new(1));
        let mut tasks = Vec::new();
        for i in 0..SESSIONS {
            let mut raw = Raw::open(h.data, &connector, &db.db_ref).await?;
            let (tag, next) = (tag.clone(), next.clone());
            tasks.push(tokio::spawn(async move {
                let mut got = Vec::new();
                let mut r = ((round * SESSIONS + i) as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                loop {
                    let id = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let g = raw.insert(&tag, id).await;
                    let end = g != Got::Answer;
                    got.push((id, g));
                    if end || got.len() > 1_000_000 {
                        return got;
                    }
                    r ^= r << 13;
                    r ^= r >> 7;
                    r ^= r << 17;
                    for _ in 0..r % 8 {
                        tokio::task::yield_now().await;
                    }
                }
            }));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        h.stop().await;
        let mut round_out = Outcomes::default();
        for t in tasks {
            for (id, g) in t.await.map_err(err("session"))? {
                round_out.add(id, g);
            }
        }
        raced += round_out.farewells.len();
        round_out.check(&markers(&env, &tag).await?).map_err(|e| format!("round {round}: {e}"))?;
        all.answered.extend(round_out.answered);
        all.farewells.extend(round_out.farewells);
    }
    eprintln!(
        "a write as the router decides: {ROUNDS} stops of {SESSIONS} sessions, {} answered, {raced} got the \
         farewell instead of an answer and did not run, 0 cut",
        all.answered.len()
    );
    ensure(
        raced == ROUNDS * SESSIONS,
        format!("{raced} farewells, want one for each of {} sessions", ROUNDS * SESSIONS),
    )
}

/// A router replaced while `oxa-data`'s pool of 8 Data API sessions serves 10, 60 and 600
/// requests at a time (grace 2 s; [`data_replacement_table`] has 6 s): no request is cut. A
/// request that gets the farewell is sent again on another session (nothing ran); before it
/// reuses an idle session the pool looks whether it still lives.
pub async fn replacing_a_router_cuts_no_data_request(env: Arc<Env>) -> TestResult {
    replace_data(&env, &[10, 60, 600], 2000, 1500, 1000).await
}

/// [`replacing_a_router_cuts_no_data_request`] with the grace of a real stop (6 s).
pub async fn data_replacement_table(env: Arc<Env>) -> TestResult {
    replace_data(&env, &[10, 60, 600], 6000, 3000, 2000).await
}

async fn replace_data(env: &Arc<Env>, loads: &[usize], grace_ms: u64, before: u64, after: u64) -> TestResult {
    const SESSIONS: usize = 8;
    let logins = data_logins(env).await?;
    data_marker_grants(env).await?;
    let leaf = data_leaf(&env.pki);
    let connector = crate::harness::control_tls(&env.pki, Some(&leaf));
    let grace = grace_ms.to_string();
    let mut failed = Vec::new();
    for &clients in loads {
        let (db, _) = env.database(2);
        let db = with_api(db, &logins, SESSIONS as u32 + 2);
        env.cp.add(db.clone());
        let old = env.router(&[("OXARIUM_ROUTER_SHUTDOWN_GRACE_MS", grace.as_str())]).await?;
        let addr = old.data;
        let tag = format!("replace-data-{}", db.db_ref);
        let idle: Arc<tokio::sync::Mutex<Vec<Raw>>> = Arc::default();
        let slots = Arc::new(tokio::sync::Semaphore::new(SESSIONS));
        let next = Arc::new(std::sync::atomic::AtomicI64::new(1));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let t0 = Instant::now();
        let mut tasks = Vec::new();
        for _ in 0..clients {
            let (idle, slots, next, stop, tag, connector, db_ref) = (
                idle.clone(),
                slots.clone(),
                next.clone(),
                stop.clone(),
                tag.clone(),
                connector.clone(),
                db.db_ref.clone(),
            );
            tasks.push(tokio::spawn(async move {
                // (outcomes, sessions found gone when looked at, (start since t0, latency) in µs)
                let (mut out, mut gone, mut took) = (Outcomes::default(), 0u64, Vec::new());
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let Ok(_slot) = slots.acquire().await else { break };
                    let pooled = idle.lock().await.pop();
                    let living = match pooled {
                        Some(mut raw) => {
                            if raw.alive().await {
                                Some(raw)
                            } else {
                                gone += 1;
                                None
                            }
                        }
                        None => None,
                    };
                    let mut raw = match living {
                        Some(raw) => raw,
                        None => match Raw::open(addr, &connector, &db_ref).await {
                            Ok(raw) => raw,
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(20)).await;
                                continue;
                            }
                        },
                    };
                    let id = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let started = Instant::now();
                    let got = raw.insert(&tag, id).await;
                    if got == Got::Answer {
                        took.push((
                            started.duration_since(t0).as_micros() as u64,
                            started.elapsed().as_micros() as u64,
                        ));
                        idle.lock().await.push(raw);
                    }
                    out.add(id, got);
                }
                (out, gone, took)
            }));
        }
        tokio::time::sleep(Duration::from_millis(before)).await;
        let new = env.router(&[("OXARIUM_ROUTER_DATA_LISTEN", addr.to_string().as_str())]).await?;
        let replaced_at = Instant::now();
        oxarium_router::shutdown(&old.router).await;
        let replaced_in = replaced_at.elapsed();
        tokio::time::sleep(Duration::from_millis(after)).await;
        let ended = t0.elapsed().as_micros() as u64;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let (mut all, mut gone, mut took) = (Outcomes::default(), 0, Vec::new());
        for task in tasks {
            let (o, g, t) = task.await.map_err(err("client"))?;
            all.answered.extend(o.answered);
            all.farewells.extend(o.farewells);
            all.cut.extend(o.cut);
            gone += g;
            took.extend(t);
        }
        // Idle sessions are closed before the rows are counted: none has a request under way.
        idle.lock().await.clear();
        new.stop().await;
        let from = replaced_at.duration_since(t0).as_micros() as u64;
        let to = from + replaced_in.as_micros() as u64;
        let mut phases = String::new();
        for (phase, a, b) in [("before", 500_000, from), ("during", from, to), ("after", to, ended)] {
            let mut l: Vec<u64> = took.iter().filter(|(s, _)| (a..b).contains(s)).map(|(_, l)| *l).collect();
            l.sort_unstable();
            let p = |q: f64| l.get(((l.len().max(1) - 1) as f64 * q) as usize).copied().unwrap_or(0);
            let rate = l.len() as f64 / ((b - a).max(1) as f64 / 1e6);
            phases.push_str(&format!("; {phase}: {rate:.0}/s p50 {} µs p99 {} µs max {} µs", p(0.5), p(0.99), p(1.0)));
        }
        eprintln!(
            "data replacement, {clients} requests at a time on {SESSIONS} sessions: {} answered, {} farewells \
             (sent again), {gone} sessions found gone when looked at, {} cut, old router gone after \
             {replaced_in:?}{phases}",
            all.answered.len(),
            all.farewells.len(),
            all.cut.len(),
        );
        if let Err(e) = markers(env, &tag).await.and_then(|rows| all.check(&rows)) {
            failed.push(format!("{clients} at a time: {e}"));
        } else if all.answered.is_empty() {
            failed.push(format!("{clients} at a time: nothing answered"));
        }
    }
    ensure(failed.is_empty(), failed.join("; "))
}
