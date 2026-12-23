//! The router bounds its own memory (fleet-protocol.md "The routers bound themselves"): a large
//! `Bind` streams, a `Parse` is held up to a cap, one address gets half alone and a quarter of what is free
//! and of the budget, nobody waits for a share for ever and nobody keeps one without progress.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxarium_router_testkit::pgraw;
use oxarium_router_testkit::routes::{DbSpec, Keys};
use tokio::io::AsyncWriteExt;
use tokio_postgres::NoTls;

use crate::harness::{Env, RouterHandle, TestResult, ensure, err, sqlstate, user};

const MIB: usize = 1 << 20;

fn from(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, last))
}

fn app_keys(db: &DbSpec) -> Result<Keys, String> {
    db.logins.iter().find(|l| l.user == "app").map(|l| l.keys.clone()).ok_or_else(|| "app login".to_owned())
}

/// A normal client from another address: logs in and runs a query with a 512 KiB `Parse` (held
/// whole, so it needs a share; a fifth address gets a quarter of what is free).
async fn served_from(h: &RouterHandle, last: u8, db: &DbSpec, pw: &str) -> TestResult {
    let s = pgraw::connect_from(from(last), h.pg).await.map_err(err("connect"))?;
    let mut c = tokio_postgres::Config::new();
    c.user(user("app", db)).password(pw).dbname("main");
    let (client, conn) = c.connect_raw(s, NoTls).await.map_err(err("login"))?;
    tokio::spawn(conn);
    let q = format!("SELECT length('{}')", "x".repeat(MIB / 2));
    client.query_one(q.as_str(), &[]).await.map_err(err("512 KiB Parse"))?;
    Ok(())
}

/// The first error code a connection gets within `wait`.
async fn first_error(s: &mut tokio::net::TcpStream, wait: Duration) -> Result<String, String> {
    tokio::time::timeout(wait, async {
        loop {
            match pgraw::read_message(s).await? {
                (b'E', body) => return Ok(pgraw::error_code(&body)),
                _ => continue,
            }
        }
    })
    .await
    .map_err(|_| format!("no error within {} s", wait.as_secs()))?
}

pub async fn a_large_bind_streams_and_a_large_parse_is_refused(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(2);
    env.cp.add(db.clone());
    // 64 MiB: 8 MiB for held messages, 2 MiB per address, so a Parse of 2 MiB at most.
    let h = env.router(&[("OXARIUM_ROUTER_MEMORY_BYTES", "67108864")]).await?;
    let c = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("connect"))?;
    // A named statement (rewritten in transaction mode) bound to 20 MiB: more than the whole budget.
    let stmt = c.prepare("SELECT length($1::bytea)").await.map_err(err("prepare"))?;
    let value = vec![7u8; 20 * MIB];
    let n: i32 = c.query_one(&stmt, &[&value]).await.map_err(err("20 MiB Bind"))?.get(0);
    ensure(usize::try_from(n).ok() == Some(20 * MIB), format!("length {n}"))?;
    // Twice at once, on two clients.
    let d = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("second client"))?;
    let stmt_d = d.prepare("SELECT length($1::bytea)").await.map_err(err("prepare"))?;
    let params: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[&value];
    let (a, b) = tokio::join!(c.query_one(&stmt, params), d.query_one(&stmt_d, params));
    a.map_err(err("Bind a"))?;
    b.map_err(err("Bind b"))?;
    // A Parse is held whole: 1 MiB is, 3 MiB is more than the router holds.
    let q = format!("SELECT length('{}')", "x".repeat(MIB));
    c.query_one(q.as_str(), &[]).await.map_err(err("1 MiB Parse"))?;
    let q = format!("SELECT length('{}')", "x".repeat(3 * MIB));
    let e = c.query_one(q.as_str(), &[]).await.err().ok_or("a 3 MiB Parse was held")?;
    ensure(sqlstate(&e) == "54000", format!("3 MiB Parse: {e}"))?;
    d.simple_query("SELECT 1").await.map_err(err("the other client goes on"))?;
    h.stop().await;
    Ok(())
}

pub async fn one_address_gets_half_then_a_quarter_of_what_is_free(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(2);
    env.cp.add(db.clone());
    let h = env.router(&[("OXARIUM_ROUTER_MAX_CLIENT_CONNECTIONS", "8")]).await?;
    // Alone, one address gets half (4), connections that never authenticate included.
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(pgraw::connect_from(from(1), h.pg).await.map_err(err("connect"))?);
    }
    // With half in use, a quarter of what is free (1), which it has already.
    let mut fifth = pgraw::connect_from(from(1), h.pg).await.map_err(err("connect"))?;
    let code = first_error(&mut fifth, Duration::from_secs(3)).await?;
    ensure(code == "53300", format!("a fifth connection of the address: {code}"))?;
    // Another address is served.
    served_from(&h, 3, &db, &pw["app"]).await?;
    // Its slots come back when its connections end.
    drop(held);
    tokio::time::sleep(Duration::from_millis(300)).await;
    served_from(&h, 1, &db, &pw["app"]).await?;
    h.stop().await;
    Ok(())
}

pub async fn a_held_message_needs_progress_and_nobody_waits_for_ever(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(4);
    env.cp.add(db.clone());
    // A database gets half of the budget: the second Parse goes to another one.
    let (other, _) = env.database(2);
    env.cp.add(other.clone());
    let h =
        env.router(&[("OXARIUM_ROUTER_MEMORY_BYTES", "67108864"), ("OXARIUM_ROUTER_QUEUE_TIMEOUT_MS", "500")]).await?;
    let (keys, login) = (app_keys(&db)?, user("app", &db));
    // One address announces two Parses of the largest held (2 MiB), its whole share alone (half
    // of 8 MiB), and sends nothing more.
    let mut a = pgraw::connect_from(from(1), h.pg).await.map_err(err("connect a"))?;
    pgraw::login(&mut a, &login, &keys).await?;
    a.write_all(&pgraw::announce(b'P', 2 * MIB - 16)).await.map_err(err("announce a"))?;
    let announced = Instant::now();
    let mut a2 = pgraw::connect_from(from(1), h.pg).await.map_err(err("connect a2"))?;
    pgraw::login(&mut a2, &user("app", &other), &app_keys(&other)?).await?;
    a2.write_all(&pgraw::announce(b'P', 2 * MIB - 16)).await.map_err(err("announce a2"))?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    // A third large message of the address waits 500 ms for a share, then 53200.
    let mut b = pgraw::connect_from(from(1), h.pg).await.map_err(err("connect b"))?;
    pgraw::login(&mut b, &login, &keys).await?;
    b.write_all(&pgraw::announce(b'P', MIB)).await.map_err(err("announce b"))?;
    let asked = Instant::now();
    let code = first_error(&mut b, Duration::from_secs(5)).await?;
    ensure(code == "53200", format!("waiting for a share: {code}"))?;
    ensure(asked.elapsed() >= Duration::from_millis(400), format!("refused after {:?}", asked.elapsed()))?;
    // Another address is not held up by it.
    served_from(&h, 4, &db, &pw["app"]).await?;
    // The share without progress ends: 10 s of grace and 1 ms per KiB announced.
    let code = first_error(&mut a, Duration::from_secs(20)).await?;
    ensure(code == "08P01", format!("a stalled message: {code}"))?;
    ensure(announced.elapsed() >= Duration::from_secs(10), format!("ended after {:?}", announced.elapsed()))?;
    // Its share is back.
    served_from(&h, 1, &db, &pw["app"]).await?;
    h.stop().await;
    Ok(())
}

/// A statement name Postgres cuts after 63 bytes (NAMEDATALEN - 1) without an error; the router
/// cuts it where it reads it, so a name of 64 KiB is not kept for every owed message.
pub async fn statement_names_are_cut_where_postgres_cuts_them(env: Arc<Env>) -> TestResult {
    let (db, _) = env.database(2);
    let (mut session_db, _) = env.database(2);
    for login in &mut session_db.logins {
        login.mode = "session";
    }
    env.cp.add(db.clone());
    env.cp.add(session_db.clone());
    let h = env.router(&[]).await?;
    let prefix = "n".repeat(63);
    let bind = |name: &str| {
        let mut body = vec![0u8];
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0]);
        let mut m = pgraw::message(b'B', &body);
        m.extend_from_slice(&pgraw::execute_sync());
        m
    };
    // Session mode: what Postgres does; transaction mode: what the router does.
    for (spec, what) in [(&session_db, "Postgres"), (&db, "the router")] {
        let mut s = pgraw::connect_from(from(1), h.pg).await.map_err(err("connect"))?;
        pgraw::login(&mut s, &user("app", spec), &app_keys(spec)?).await?;
        let w = |e: std::io::Error| format!("write: {e}");
        s.write_all(&pgraw::parse(&format!("{prefix}a"), "SELECT 1")).await.map_err(w)?;
        s.write_all(&pgraw::message(b'S', &[])).await.map_err(w)?;
        let parsed = pgraw::until_ready(&mut s, Duration::from_secs(5)).await?;
        ensure(parsed.is_none(), format!("{what}: Parse of a 64-byte name: {parsed:?}"))?;
        // Equal in the first 63 bytes: the same statement.
        s.write_all(&bind(&format!("{prefix}b-and-more-after-byte-63"))).await.map_err(w)?;
        let same = pgraw::until_ready(&mut s, Duration::from_secs(5)).await?;
        ensure(same.is_none(), format!("{what}: a name equal in its first 63 bytes: {same:?}"))?;
        // Different within them: another one, which does not exist.
        s.write_all(&bind(&format!("{}xa", "n".repeat(61)))).await.map_err(w)?;
        let other = pgraw::until_ready(&mut s, Duration::from_secs(5)).await?;
        ensure(other.as_deref() == Some("26000"), format!("{what}: a name different within 63 bytes: {other:?}"))?;
    }
    h.stop().await;
    Ok(())
}
