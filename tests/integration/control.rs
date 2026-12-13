//! The `control` listener: mTLS, trusted console sessions, relay tunnels.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio_postgres::NoTls;

use crate::harness::{Env, TestResult, control_connect, ensure, err, read_messages, sqlstate, user};
use oxarium_router_testkit::pki::TestPki;
use oxarium_router_testkit::routes::{Keys, LoginSpec, new_password};

async fn connect_raw(
    stream: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    user: &str,
    password: Option<&str>,
) -> Result<tokio_postgres::Client, tokio_postgres::Error> {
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

pub async fn trusted_console(env: Arc<Env>) -> TestResult {
    let (db, _) = env.database(2);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let cp_cert = env.pki.control_plane();
    for role in ["readonly", "migration"] {
        let preamble = format!(r#"{{"mode":"trusted","ref":"{}","role":"{role}"}}"#, db.db_ref);
        let tls = control_connect(&h, &env.pki, Some(&cp_cert), &preamble).await.map_err(err("tls"))?;
        let c = connect_raw(tls, "console", None).await.map_err(err("console login"))?;
        let who: String = c.query_one("SELECT current_user::text", &[]).await.map_err(err("query"))?.get(0);
        ensure(who == role, format!("logged in as {who}, want {role}"))?;
        // Session mode: SET persists.
        c.batch_execute("SET statement_timeout = '7s'").await.map_err(err("set"))?;
        let st: String = c.query_one("SHOW statement_timeout", &[]).await.map_err(err("show"))?.get(0);
        ensure(st == "7s", st)?;
    }
    // Invalid preambles are refused.
    for bad in [
        format!(r#"{{"mode":"trusted","ref":"{}","role":"app"}}"#, db.db_ref),
        r#"{"mode":"trusted","ref":"zzzzzzzzzzzzzz","role":"readonly"}"#.to_owned(),
        "not json".to_owned(),
    ] {
        let tls = control_connect(&h, &env.pki, Some(&cp_cert), &bad).await.map_err(err("tls"))?;
        let r = connect_raw(tls, "console", None).await;
        ensure(r.is_err(), format!("preamble {bad} accepted"))?;
    }
    h.stop().await;
    Ok(())
}

pub async fn relay_tunnel(env: Arc<Env>) -> TestResult {
    let (mut db, pw) = env.database(2);
    let s_pw = new_password();
    db.logins.push(LoginSpec {
        user: "s_k2v8w3qp".into(),
        role: "readonly".into(),
        mode: "session",
        keys: Keys::derive(&s_pw, 4096),
        expires_at: Some(time::OffsetDateTime::now_utc() + time::Duration::hours(1)),
    });
    let (other, _) = env.database(1);
    env.cp.add(other.clone());
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let cp_cert = env.pki.control_plane();
    let relay = |r: &str| format!(r#"{{"mode":"relay","ref":"{r}"}}"#);
    let tls = control_connect(&h, &env.pki, Some(&cp_cert), &relay(&db.db_ref)).await.map_err(err("tls"))?;
    let c = connect_raw(tls, &user("s_k2v8w3qp", &db), Some(&s_pw)).await.map_err(err("relay login"))?;
    let who: String = c.query_one("SELECT current_user::text", &[]).await.map_err(err("query"))?.get(0);
    ensure(who == "readonly", who)?;
    // Only session logins, only of the preamble's database.
    let tls = control_connect(&h, &env.pki, Some(&cp_cert), &relay(&db.db_ref)).await.map_err(err("tls"))?;
    let e = connect_raw(tls, &user("app", &db), Some(&pw["app"])).await.err().ok_or("app login over relay")?;
    ensure(sqlstate(&e) == "28P01", sqlstate(&e))?;
    let tls = control_connect(&h, &env.pki, Some(&cp_cert), &relay(&other.db_ref)).await.map_err(err("tls"))?;
    let e = connect_raw(tls, &user("s_k2v8w3qp", &db), Some(&s_pw)).await.err().ok_or("login of another ref")?;
    ensure(sqlstate(&e) == "28P01", sqlstate(&e))?;
    // The same session login is accepted on the `pg` listener too.
    let c = h.connect(&user("s_k2v8w3qp", &db), &s_pw).await.map_err(err("pg listener"))?;
    c.simple_query("SELECT 1").await.map_err(err("query"))?;
    h.stop().await;
    Ok(())
}

pub async fn refused_client_certificates(env: Arc<Env>) -> TestResult {
    let (db, _) = env.database(1);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let preamble = format!(r#"{{"mode":"trusted","ref":"{}","role":"readonly"}}"#, db.db_ref);
    let other_ca = TestPki::with_name("Another CA");
    let foreign_cp = other_ca.control_plane();
    let node = env.pki.node("node-1");
    let cases: [(&str, Option<&oxarium_router_testkit::pki::Leaf>); 4] = [
        ("no client certificate", None),
        ("node certificate", Some(&node)),
        ("router service certificate", Some(&h.service)),
        ("control-plane SAN from another CA", Some(&foreign_cp)),
    ];
    for (what, cert) in cases {
        // TLS 1.3: the client learns about the refusal on its first read.
        let refused = match control_connect(&h, &env.pki, cert, &preamble).await {
            Err(_) => true,
            Ok(mut tls) => {
                let startup = oxarium_router::protocol::startup::build_startup(&[("user", "x"), ("database", "main")]);
                let _ = tls.write_all(&startup).await;
                let msgs = read_messages(&mut tls, Duration::from_secs(3)).await;
                msgs.is_empty()
            }
        };
        ensure(refused, format!("{what}: accepted"))?;
    }
    h.stop().await;
    Ok(())
}

/// Writes an `SSLRequest` or `GSSENCRequest` and expects a single `N`.
async fn decline<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(s: &mut S, code: u32) -> TestResult {
    use tokio::io::AsyncReadExt;
    let mut req = Vec::new();
    req.extend_from_slice(&8u32.to_be_bytes());
    req.extend_from_slice(&code.to_be_bytes());
    s.write_all(&req).await.map_err(err("write"))?;
    s.flush().await.map_err(err("flush"))?;
    let mut b = [0u8; 1];
    tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut b))
        .await
        .map_err(err("timeout"))?
        .map_err(err("read"))?;
    ensure(b[0] == b'N', format!("answer {:?} to {code}", b[0] as char))
}

const SSL_REQUEST: u32 = 80877103;
const GSSENC_REQUEST: u32 = 80877104;

/// Inside the TLS of the `control` listener (relay and trusted modes),
/// encryption requests are answered `N`, and what follows is read as a
/// fresh startup packet, never as a TLS handshake.
pub async fn relay_encryption_requests_are_declined(env: Arc<Env>) -> TestResult {
    let (mut db, _) = env.database(2);
    let s_pw = new_password();
    db.logins.push(LoginSpec {
        user: "s_r4m9x2kd".into(),
        role: "readonly".into(),
        mode: "session",
        keys: Keys::derive(&s_pw, 4096),
        expires_at: Some(time::OffsetDateTime::now_utc() + time::Duration::hours(1)),
    });
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let cp_cert = env.pki.control_plane();
    let relay = format!(r#"{{"mode":"relay","ref":"{}"}}"#, db.db_ref);

    // SSLRequest, then GSSENCRequest, then a normal SCRAM login.
    let mut tls = control_connect(&h, &env.pki, Some(&cp_cert), &relay).await.map_err(err("tls"))?;
    decline(&mut tls, SSL_REQUEST).await?;
    decline(&mut tls, GSSENC_REQUEST).await?;
    let c = connect_raw(tls, &user("s_r4m9x2kd", &db), Some(&s_pw)).await.map_err(err("login after N"))?;
    let who: String = c.query_one("SELECT current_user::text", &[]).await.map_err(err("query"))?.get(0);
    ensure(who == "readonly", who)?;

    // The trusted console behaves the same.
    let trusted = format!(r#"{{"mode":"trusted","ref":"{}","role":"readonly"}}"#, db.db_ref);
    let mut tls = control_connect(&h, &env.pki, Some(&cp_cert), &trusted).await.map_err(err("tls"))?;
    decline(&mut tls, SSL_REQUEST).await?;
    let c = connect_raw(tls, "console", None).await.map_err(err("console after N"))?;
    c.simple_query("SELECT 1").await.map_err(err("console query"))?;

    // After `N`, a TLS ClientHello is just an invalid startup packet.
    let mut tls = control_connect(&h, &env.pki, Some(&cp_cert), &relay).await.map_err(err("tls"))?;
    decline(&mut tls, SSL_REQUEST).await?;
    tls.write_all(&[0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03]).await.map_err(err("write"))?;
    let msgs = read_messages(&mut tls, Duration::from_secs(3)).await;
    ensure(
        msgs.len() == 1 && msgs[0].0 == b'E' && crate::harness::error_code(&msgs[0].1) == "08P01",
        format!("after a ClientHello: {msgs:?}"),
    )?;

    // A third request, or data pipelined behind the request, is refused.
    let mut tls = control_connect(&h, &env.pki, Some(&cp_cert), &relay).await.map_err(err("tls"))?;
    decline(&mut tls, SSL_REQUEST).await?;
    decline(&mut tls, GSSENC_REQUEST).await?;
    let mut req = Vec::new();
    req.extend_from_slice(&8u32.to_be_bytes());
    req.extend_from_slice(&SSL_REQUEST.to_be_bytes());
    tls.write_all(&req).await.map_err(err("write"))?;
    let msgs = read_messages(&mut tls, Duration::from_secs(3)).await;
    ensure(
        msgs.first().is_some_and(|(t, b)| *t == b'E' && crate::harness::error_code(b) == "08P01"),
        format!("third request: {msgs:?}"),
    )?;
    let mut tls = control_connect(&h, &env.pki, Some(&cp_cert), &relay).await.map_err(err("tls"))?;
    let mut req = Vec::new();
    req.extend_from_slice(&8u32.to_be_bytes());
    req.extend_from_slice(&SSL_REQUEST.to_be_bytes());
    req.extend_from_slice(&oxarium_router::protocol::startup::build_startup(&[
        ("user", &user("s_r4m9x2kd", &db)),
        ("database", "main"),
    ]));
    tls.write_all(&req).await.map_err(err("write"))?;
    let msgs = read_messages(&mut tls, Duration::from_secs(3)).await;
    ensure(
        msgs.first().is_some_and(|(t, b)| *t == b'E' && crate::harness::error_code(b) == "08P01"),
        format!("pipelined startup: {msgs:?}"),
    )?;
    h.stop().await;
    Ok(())
}

/// Unified Auth: `platform` is reachable through a trusted preamble on the
/// `control` listener only, and only where the snapshot has its keys.
pub async fn platform_role_trusted_only(env: Arc<Env>) -> TestResult {
    let platform_pw = new_password();
    let platform_keys = Keys::derive(&platform_pw, 4096);
    env.pg.create_role("platform", &platform_keys, "").await?;
    let (mut db, _) = env.database(2);
    db.roles.push(("platform".into(), platform_keys.clone()));
    let (without, _) = env.database(1);
    env.cp.add(db.clone());
    env.cp.add(without.clone());
    // pool_size 1, for the check that `platform` has connections of its own.
    let (mut small, _) = env.database(1);
    small.roles.push(("platform".into(), platform_keys));
    env.cp.add(small.clone());
    let h = env.router(&[]).await?;
    let cp_cert = env.pki.control_plane();
    let trusted = |r: &str| format!(r#"{{"mode":"trusted","ref":"{r}","role":"platform"}}"#);

    // Accepted: logged in upstream with the snapshot's `platform` keys.
    let tls = control_connect(&h, &env.pki, Some(&cp_cert), &trusted(&db.db_ref)).await.map_err(err("tls"))?;
    let c = connect_raw(tls, "ignored", None).await.map_err(err("platform login"))?;
    let who: String = c.query_one("SELECT current_user::text", &[]).await.map_err(err("query"))?.get(0);
    ensure(who == "platform", format!("logged in as {who}"))?;
    drop(c);

    // A database whose snapshot has no `platform` entry: refused.
    let tls = control_connect(&h, &env.pki, Some(&cp_cert), &trusted(&without.db_ref)).await.map_err(err("tls"))?;
    let e = connect_raw(tls, "ignored", None).await.err().ok_or("platform without keys accepted")?;
    ensure(sqlstate(&e) == "28000", sqlstate(&e))?;

    // `pg` listener, even with the role's real password: no such login.
    let e = h.connect(&user("platform", &db), &platform_pw).await.err().ok_or("platform on the pg listener")?;
    ensure(sqlstate(&e) == "28P01", sqlstate(&e))?;

    // Relay mode: neither as a login nor as a preamble role.
    let relay = format!(r#"{{"mode":"relay","ref":"{}"}}"#, db.db_ref);
    let tls = control_connect(&h, &env.pki, Some(&cp_cert), &relay).await.map_err(err("tls"))?;
    let e = connect_raw(tls, &user("platform", &db), Some(&platform_pw)).await.err().ok_or("platform over relay")?;
    ensure(sqlstate(&e) == "28P01", sqlstate(&e))?;
    let relay_role = format!(r#"{{"mode":"relay","ref":"{}","role":"platform"}}"#, db.db_ref);
    let tls = control_connect(&h, &env.pki, Some(&cp_cert), &relay_role).await.map_err(err("tls"))?;
    ensure(connect_raw(tls, "ignored", None).await.is_err(), "relay preamble with role platform accepted")?;

    // Its own connections: with the tenant's only connection held, two
    // `platform` sessions still get in; a third waits 2 s and is refused;
    // a freed one is handed on.
    let readonly = format!(r#"{{"mode":"trusted","ref":"{}","role":"readonly"}}"#, small.db_ref);
    let tls = control_connect(&h, &env.pki, Some(&cp_cert), &readonly).await.map_err(err("tls"))?;
    let tenant = connect_raw(tls, "console", None).await.map_err(err("tenant session"))?;
    let mut held = Vec::new();
    for _ in 0..2 {
        let tls = control_connect(&h, &env.pki, Some(&cp_cert), &trusted(&small.db_ref)).await.map_err(err("tls"))?;
        let c = connect_raw(tls, "ignored", None).await.map_err(err("platform beside a full pool"))?;
        c.simple_query("SELECT 1").await.map_err(err("platform query"))?;
        held.push(c);
    }
    let started = std::time::Instant::now();
    let tls = control_connect(&h, &env.pki, Some(&cp_cert), &trusted(&small.db_ref)).await.map_err(err("tls"))?;
    let e = connect_raw(tls, "ignored", None).await.err().ok_or("a third platform connection was opened")?;
    ensure(sqlstate(&e) == "53300", sqlstate(&e))?;
    let waited = started.elapsed();
    ensure(waited >= Duration::from_millis(1900), format!("refused after {waited:?}, want ~2 s"))?;
    held.pop();
    let tls = control_connect(&h, &env.pki, Some(&cp_cert), &trusted(&small.db_ref)).await.map_err(err("tls"))?;
    let c = connect_raw(tls, "ignored", None).await.map_err(err("platform after one was freed"))?;
    c.simple_query("SELECT 1").await.map_err(err("platform query"))?;
    tenant.simple_query("SELECT 1").await.map_err(err("tenant query"))?;
    h.stop().await;
    Ok(())
}
