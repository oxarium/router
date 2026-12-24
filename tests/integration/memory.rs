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
    // One address announces a Parse of the largest held (2 MiB) and one of 1 MiB, all it may hold
    // without a server connection (three quarters of its half of 8 MiB), and sends nothing more.
    let mut a = pgraw::connect_from(from(1), h.pg).await.map_err(err("connect a"))?;
    pgraw::login(&mut a, &login, &keys).await?;
    a.write_all(&pgraw::announce(b'P', 2 * MIB - 16)).await.map_err(err("announce a"))?;
    let announced = Instant::now();
    let mut a2 = pgraw::connect_from(from(1), h.pg).await.map_err(err("connect a2"))?;
    pgraw::login(&mut a2, &user("app", &other), &app_keys(&other)?).await?;
    a2.write_all(&pgraw::announce(b'P', MIB - 16)).await.map_err(err("announce a2"))?;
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

/// A session that holds a server connection does not wait for budget for statement names or
/// definitions: the pool's other clients would wait for that connection meanwhile (a database's
/// share full of names stopped 600 prepared pgbench clients for the queue timeout). It ends at
/// once, and the next client gets the connection.
pub async fn a_full_statement_share_ends_the_one_that_asks_without_stopping_the_pool(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(1);
    env.cp.add(db.clone());
    // What stays: 256 KiB (the least), 128 KiB of it for one database; names take it 2 KiB at a
    // time.
    let h = env
        .router(&[("OXARIUM_ROUTER_STATEMENT_BUDGET_BYTES", "262144"), ("OXARIUM_ROUTER_QUEUE_TIMEOUT_MS", "3000")])
        .await?;
    let connect = |last: u8| {
        let (h, db, pw) = (h.pg, db.clone(), pw["app"].clone());
        async move {
            let s = pgraw::connect_from(from(last), h).await.map_err(err("connect"))?;
            let mut c = tokio_postgres::Config::new();
            c.user(user("app", &db)).password(pw).dbname("main");
            let (client, conn) = c.connect_raw(s, NoTls).await.map_err(err("login"))?;
            tokio::spawn(conn);
            Ok::<_, String>(client)
        }
    };
    // A keeps a definition of about 125 KiB (its text and an eighth) and its names' 2 KiB: the
    // database's share less what B's definition, but not B's names, needs.
    let a = connect(1).await?;
    let long = format!("SELECT 1 /* {} */", "x".repeat(113_400));
    let _kept = a.prepare(long.as_str()).await.map_err(err("a's statement"))?;
    // B asks for names inside a transaction, holding the pool's only server connection.
    let b = connect(2).await?;
    b.batch_execute("BEGIN").await.map_err(err("begin"))?;
    let asked = Instant::now();
    let code = match b.prepare("SELECT 2").await {
        Err(e) => sqlstate(&e),
        Ok(_) => "prepared".to_owned(),
    };
    ensure(code == "53200", format!("names over the share: {code}"))?;
    ensure(asked.elapsed() < Duration::from_secs(1), format!("refused after {:?}", asked.elapsed()))?;
    // The connection B held serves the next client at once.
    let c = connect(3).await?;
    let started = Instant::now();
    c.simple_query("SELECT 3").await.map_err(err("the next client"))?;
    ensure(started.elapsed() < Duration::from_secs(1), format!("served after {:?}", started.elapsed()))?;
    h.stop().await;
    Ok(())
}

/// A statement of 60 KiB waits for its share of the memory and then for a connection, one that
/// begins small for a connection only. They are served in the order in which they came all the same.
pub async fn a_large_message_keeps_its_place_while_it_waits_for_its_share(env: Arc<Env>) -> TestResult {
    const LARGE: usize = 14;
    let (db, pw) = env.database(1);
    env.cp.add(db.clone());
    // Three eighths of 2 MiB for the sessions of a database that hold no connection: 12 of them.
    let h = env.router(&[("OXARIUM_ROUTER_BUFFER_BUDGET_BYTES", "2097152")]).await?;
    let holder = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("connect"))?;
    holder.batch_execute("BEGIN").await.map_err(err("begin"))?;
    let line = format!("line{}", env.next_id());
    let mut inserts = Vec::new();
    let mut came = Vec::new();
    for i in 0..=LARGE {
        let c = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("connect"))?;
        let who = format!("{line}-{i}");
        let body = "x".repeat(if i < LARGE { 60 << 10 } else { 1 });
        let sql = format!("INSERT INTO router_t (tag) VALUES ('{who} {body}')");
        inserts.push(tokio::spawn(async move { c.batch_execute(&sql).await.map_err(err("insert")) }));
        came.push(who);
        // The next one comes after this one stands in the queue.
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    holder.batch_execute("COMMIT").await.map_err(err("commit"))?;
    for insert in inserts {
        insert.await.map_err(err("join"))??;
    }
    let served = format!("SELECT split_part(tag, ' ', 1) FROM router_t WHERE tag LIKE '{line}-%' ORDER BY id");
    let served: Vec<String> =
        holder.query(served.as_str(), &[]).await.map_err(err("the order"))?.iter().map(|r| r.get(0)).collect();
    ensure(served == came, format!("served in the order {served:?}"))?;
    h.stop().await;
    Ok(())
}

/// 600 clients of one address at 128 MiB, half of them single `INSERT`s of 60 KiB (held whole:
/// below what streams), half transactions with two: the sessions that wait for a connection with
/// their message in hand never stop those that hold one (fleet-protocol.md "The routers bound
/// themselves"). Each first keeps 100 named statements, as drivers do (about 5 MiB of names for
/// one database). Nobody is refused, nobody waits longer than the pool's queue explains.
pub async fn large_inserts_of_600_clients_never_stop_the_pool(env: Arc<Env>) -> TestResult {
    const CLIENTS: usize = 600;
    const ROUNDS: usize = 3;
    const NAMES: usize = 100;
    let (mut db, pw) = env.database(15);
    // A paid database's clients.
    db.max_clients = 1000;
    env.cp.add(db.clone());
    let h = env.router(&[("OXARIUM_ROUTER_MEMORY_BYTES", "134217728")]).await?;
    let (pg, password) = (h.pg, pw["app"].clone());
    let login = user("app", &db);
    let mut clients = Vec::with_capacity(CLIENTS);
    for batch in 0..CLIENTS / 50 {
        let logins: Vec<_> = (0..50)
            .map(|_| {
                let (login, password) = (login.clone(), password.clone());
                tokio::spawn(async move {
                    let s = pgraw::connect_from(from(1), pg).await.map_err(err("connect"))?;
                    let mut c = tokio_postgres::Config::new();
                    c.user(login).password(password).dbname("main");
                    let (client, conn) =
                        c.connect_raw(s, NoTls).await.map_err(|e| format!("login: {}", sqlstate(&e)))?;
                    tokio::spawn(conn);
                    Ok::<_, String>(client)
                })
            })
            .collect();
        for c in logins {
            clients.push(c.await.map_err(err("login task"))?.map_err(|e| format!("batch {batch}: {e}"))?);
        }
    }
    let started = Instant::now();
    let work: Vec<_> = clients
        .into_iter()
        .enumerate()
        .map(|(i, c)| {
            tokio::spawn(async move {
                let body = format!("doc-{i}-{}", "x".repeat(60 << 10));
                let mut names = Vec::with_capacity(NAMES);
                for k in 0..NAMES {
                    let s = c.prepare(&format!("SELECT $1::int + {k}")).await;
                    names.push(s.map_err(|e| format!("client {i}, name {k}: {}", sqlstate(&e)))?);
                }
                let mut waits = Vec::with_capacity(ROUNDS);
                for _ in 0..ROUNDS {
                    let t = Instant::now();
                    let done = if i % 2 == 0 {
                        c.execute("INSERT INTO router_t (tag) VALUES ($1)", &[&body]).await.map(|_| ())
                    } else {
                        async {
                            c.batch_execute("BEGIN").await?;
                            c.execute("INSERT INTO router_t (tag) VALUES ($1)", &[&body]).await?;
                            c.execute("INSERT INTO router_t (tag) VALUES ($1)", &[&body]).await?;
                            c.batch_execute("COMMIT").await
                        }
                        .await
                    };
                    done.map_err(|e| format!("client {i}: {}", sqlstate(&e)))?;
                    waits.push(t.elapsed());
                }
                let n: i32 = c.query_one(&names[i % NAMES], &[&1i32]).await.map_err(|e| sqlstate(&e))?.get(0);
                if usize::try_from(n).ok() != Some(1 + i % NAMES) {
                    return Err(format!("client {i}: a kept statement answered {n}"));
                }
                Ok::<_, String>(waits)
            })
        })
        .collect();
    let mut waits = Vec::with_capacity(CLIENTS * ROUNDS);
    for w in work {
        waits.extend(w.await.map_err(err("client task"))??);
    }
    let total = started.elapsed();
    waits.sort();
    let at = |q: f64| waits[((waits.len() - 1) as f64 * q) as usize];
    eprintln!(
        "{CLIENTS} clients, {ROUNDS} rounds of 60 KiB inserts in {total:?}: p50 {:?}, p99 {:?}, longest {:?}",
        at(0.5),
        at(0.99),
        at(1.0)
    );
    // The queue timeout is 10 s: a stall waits for it, a queue of 600 for 15 connections does not.
    ensure(at(1.0) < Duration::from_secs(5), format!("one waited {:?}", at(1.0)))?;
    let c = h.connect(&login, &password).await.map_err(err("connect"))?;
    c.batch_execute("DELETE FROM router_t WHERE tag LIKE 'doc-%'").await.map_err(err("clean up"))?;
    h.stop().await;
    Ok(())
}
