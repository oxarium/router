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

async fn connect_raw<S>(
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
