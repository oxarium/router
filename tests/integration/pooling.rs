//! Transaction and session pooling, prepared statements, parameters, cancel.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxarium_router_testkit::pgraw;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_postgres::{Client, NoTls};

use crate::harness::{Env, RouterHandle, TestResult, backend_pid, connect_config, ensure, err, sqlstate, user};
use crate::rest::unnamed;

pub async fn transaction_pooling_many_clients(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(3);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let mut tasks = Vec::new();
    for i in 0..40 {
        let config = h.config(&user("app", &db), &pw["app"]);
        tasks.push(tokio::spawn(async move {
            let mut c = connect_config(&config).await.map_err(|e| format!("connect {i}: {e}"))?;
            let mut pids = HashSet::new();
            for j in 0..15 {
                let tx = c.transaction().await.map_err(|e| format!("begin: {e}"))?;
                let name = format!("c{i}-{j}");
                tx.execute("SELECT set_config('application_name', $1, true)", &[&name])
                    .await
                    .map_err(|e| e.to_string())?;
                let row = tx
                    .query_one("SELECT current_setting('application_name'), pg_backend_pid()", &[])
                    .await
                    .map_err(|e| e.to_string())?;
                let seen: String = row.get(0);
                if seen != name {
                    return Err(format!("client {i} saw application_name {seen}"));
                }
                pids.insert(row.get::<_, i32>(1));
                tx.commit().await.map_err(|e| format!("commit: {e}"))?;
            }
            Ok::<_, String>(pids)
        }));
    }
    let mut all = HashSet::new();
    for t in tasks {
        all.extend(t.await.map_err(|e| e.to_string())??);
    }
    ensure(all.len() <= 3, format!("{} server connections used, pool size 3", all.len()))?;
    let (servers, _) = h.router.pools.get_or_create(&h.router, &db.db_ref).ok_or("no pool")?.gauges();
    ensure(servers <= 3, format!("{servers} server connections open"))?;
    h.stop().await;
    Ok(())
}

pub async fn tracked_parameters_follow_the_client(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(1);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let mut ca = h.config(&user("app", &db), &pw["app"]);
    ca.application_name("alpha");
    let mut cb = h.config(&user("app", &db), &pw["app"]);
    cb.application_name("beta");
    let a = connect_config(&ca).await.map_err(err("a"))?;
    let b = connect_config(&cb).await.map_err(err("b"))?;
    a.simple_query("SET TimeZone = 'Asia/Jakarta'").await.map_err(err("set"))?;
    for _ in 0..3 {
        for (c, want_app, want_tz) in [(&a, "alpha", "Asia/Jakarta"), (&b, "beta", "UTC")] {
            let row = c
                .query_one("SELECT current_setting('application_name'), current_setting('TimeZone')", &[])
                .await
                .map_err(err("q"))?;
            let (app, tz): (String, String) = (row.get(0), row.get(1));
            ensure(app == want_app, format!("application_name {app}, want {want_app}"))?;
            if want_app == "alpha" {
                ensure(tz == want_tz, format!("TimeZone {tz}, want {want_tz}"))?;
            }
        }
    }
    // Both ran on the single server connection.
    ensure(backend_pid(&a).await? == backend_pid(&b).await?, "pool size 1 but two backends")?;
    h.stop().await;
    Ok(())
}

/// A session-level `SET` of an untracked setting in transaction mode must
/// not follow the server connection to another client (a poisoned pool:
/// random `25006`, or timeouts silently gone).
pub async fn untracked_set_does_not_leak(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(1);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let a = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("a"))?;
    let b = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("b"))?;
    a.simple_query("SET default_transaction_read_only = on").await.map_err(err("set"))?;
    a.simple_query("SET statement_timeout = '1234ms'").await.map_err(err("set"))?;
    ensure(backend_pid(&a).await? == backend_pid(&b).await?, "pool size 1 but two backends")?;
    let row = b
        .query_one("SELECT current_setting('default_transaction_read_only'), current_setting('statement_timeout')", &[])
        .await
        .map_err(err("b inspect"))?;
    let (ro, st): (String, String) = (row.get(0), row.get(1));
    ensure(ro == "off", format!("default_transaction_read_only leaked to another client: {ro}"))?;
    ensure(st != "1234ms", "statement_timeout leaked to another client")?;
    // A tracked setting still follows its client after the reset.
    a.simple_query("SET TimeZone = 'Asia/Jakarta'").await.map_err(err("set tz"))?;
    let tz: String = a.query_one("SELECT current_setting('TimeZone')", &[]).await.map_err(err("tz"))?.get(0);
    ensure(tz == "Asia/Jakarta", format!("TimeZone {tz}"))?;
    let tz: String = b.query_one("SELECT current_setting('TimeZone')", &[]).await.map_err(err("tz b"))?.get(0);
    ensure(tz != "Asia/Jakarta", format!("a's TimeZone leaked to b: {tz}"))?;
    h.stop().await;
    Ok(())
}

/// Session-mode clients hold at most `pool_size - 2` connections; the next
/// one gets `53300` at once and transaction-mode clients keep working.
pub async fn session_clients_are_capped(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(4);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let m1 = h.connect(&user("migration", &db), &pw["migration"]).await.map_err(err("m1"))?;
    let m2 = h.connect(&user("readonly", &db), &pw["readonly"]).await.map_err(err("m2"))?;
    let started = Instant::now();
    let e = h.connect(&user("migration", &db), &pw["migration"]).await.err().ok_or("third session admitted")?;
    ensure(sqlstate(&e) == "53300", format!("third session: {}", sqlstate(&e)))?;
    ensure(started.elapsed() < Duration::from_secs(5), "the session cap must not queue")?;
    let a = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("app"))?;
    let b = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("app 2"))?;
    a.simple_query("BEGIN").await.map_err(err("begin"))?;
    a.simple_query("SELECT 1").await.map_err(err("a in transaction"))?;
    b.simple_query("SELECT 1").await.map_err(err("b next to two sessions and a transaction"))?;
    a.simple_query("COMMIT").await.map_err(err("commit"))?;
    // A session that ends frees its share.
    drop(m1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let m3 = h.connect(&user("migration", &db), &pw["migration"]).await.map_err(err("m3 after m1 left"))?;
    m3.simple_query("SELECT 1").await.map_err(err("m3"))?;
    m2.simple_query("SELECT 1").await.map_err(err("m2"))?;
    h.stop().await;
    Ok(())
}

pub async fn prepared_statements_reprepared_on_another_server(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(2);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let a = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("a"))?;
    let mut b = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("b"))?;
    let stmt = a.prepare("SELECT $1::int + 1, pg_backend_pid()").await.map_err(err("prepare"))?;
    let row = a.query_one(&stmt, &[&41i32]).await.map_err(err("execute"))?;
    let (v, pid1): (i32, i32) = (row.get(0), row.get(1));
    ensure(v == 42, format!("got {v}"))?;
    // b holds the connection a just used (LIFO), so a gets another one.
    let tx = b.transaction().await.map_err(err("begin"))?;
    let held = backend_pid_tx(&tx).await?;
    ensure(held == pid1, format!("b got {held}, a used {pid1}"))?;
    let row = a.query_one(&stmt, &[&1i32]).await.map_err(err("execute on another server"))?;
    let (v, pid2): (i32, i32) = (row.get(0), row.get(1));
    ensure(v == 2, format!("got {v}"))?;
    ensure(pid2 != pid1, "expected another server connection")?;
    tx.commit().await.map_err(err("commit"))?;
    // Many executions across both servers.
    for i in 0..50 {
        let row = a.query_one(&stmt, &[&i]).await.map_err(err("loop"))?;
        ensure(row.get::<_, i32>(0) == i + 1, "wrong result")?;
    }
    // Closing the statement then preparing again works.
    drop(stmt);
    let stmt = a.prepare("SELECT $1::text || '!'").await.map_err(err("prepare 2"))?;
    let s: String = a.query_one(&stmt, &[&"hi"]).await.map_err(err("exec 2"))?.get(0);
    ensure(s == "hi!", s)?;
    h.stop().await;
    Ok(())
}

async fn backend_pid_tx(tx: &tokio_postgres::Transaction<'_>) -> Result<i32, String> {
    tx.query_one("SELECT pg_backend_pid()", &[]).await.map(|r| r.get(0)).map_err(|e| e.to_string())
}

/// tokio-postgres names statements `s0`, `s1`, … in every connection; the
/// router keeps clients' statements apart on shared servers.
pub async fn statement_names_do_not_collide(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(1);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let a = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("a"))?;
    let b = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("b"))?;
    let sa = a.prepare("SELECT 1::int").await.map_err(err("prepare a"))?;
    let sb = b.prepare("SELECT 'b'::text, 2::int").await.map_err(err("prepare b"))?;
    for _ in 0..5 {
        let x: i32 = a.query_one(&sa, &[]).await.map_err(err("a"))?.get(0);
        ensure(x == 1, "a")?;
        let y: String = b.query_one(&sb, &[]).await.map_err(err("b"))?.get(0);
        ensure(y == "b", "b")?;
    }
    // A failing statement in a pipeline does not leak or desync.
    let bad = a.prepare("SELECT 1/0").await.map_err(err("prepare bad"))?;
    let e = a.query(&bad, &[]).await.err().ok_or("division by zero succeeded")?;
    ensure(sqlstate(&e) == "22012", sqlstate(&e))?;
    let x: i32 = a.query_one(&sa, &[]).await.map_err(err("after error"))?.get(0);
    ensure(x == 1, "after error")?;
    let e = a.prepare("SELEC nonsense").await.err().ok_or("bad syntax prepared")?;
    ensure(sqlstate(&e) == "42601", sqlstate(&e))?;
    let y: String = b.query_one(&sb, &[]).await.map_err(err("b after a's errors"))?.get(0);
    ensure(y == "b", "b after errors")?;
    h.stop().await;
    Ok(())
}

/// A client that speaks the protocol by hand.
async fn by_hand(h: &RouterHandle, db: &oxarium_router_testkit::routes::DbSpec) -> Result<TcpStream, String> {
    let keys = &db.logins.iter().find(|l| l.user == "app").ok_or("app login")?.keys;
    let mut raw = TcpStream::connect(h.pg).await.map_err(err("connect"))?;
    raw.set_nodelay(true).map_err(err("nodelay"))?;
    pgraw::login(&mut raw, &user("app", db), keys).await?;
    Ok(raw)
}

/// Makes a statement without a name and ends the batch, to learn the types first.
async fn prepare_unnamed(raw: &mut TcpStream, query: &str) -> TestResult {
    let ask = [pgraw::parse("", query), pgraw::message(b'D', b"S\0"), pgraw::message(b'S', &[])];
    raw.write_all(&ask.concat()).await.map_err(err("write"))?;
    match pgraw::until_ready(raw, Duration::from_secs(5)).await? {
        None => Ok(()),
        Some(code) => Err(format!("prepare: {code}")),
    }
}

/// lib/pq, pg8000 and others prepare without a name, end the batch to learn the types, and bind in
/// the next one. What another client does on the server connection meanwhile is not theirs.
pub async fn a_statement_without_a_name_is_never_another_clients(env: Arc<Env>) -> TestResult {
    let ((db, _), (busy, _)) = (env.database(1), env.database(3));
    env.cp.add(db.clone());
    env.cp.add(busy.clone());
    let h = env.router(&[]).await?;
    let (mut a, mut b) = (by_hand(&h, &db).await?, by_hand(&h, &db).await?);
    for _ in 0..3 {
        prepare_unnamed(&mut a, "SELECT 100 + $1::int").await?;
        prepare_unnamed(&mut b, "SELECT 200 + $1::int").await?;
        for n in 1..3 {
            let said = (unnamed(&mut a, n).await?, unnamed(&mut b, n).await?);
            ensure(said == ((100 + n).to_string(), (200 + n).to_string()), format!("{n}: {said:?}"))?;
        }
    }
    // A text ends the client's own. It does not get the other one's instead.
    a.write_all(&pgraw::message(b'Q', b"SELECT 1\0")).await.map_err(err("write"))?;
    ensure(pgraw::until_ready(&mut a, Duration::from_secs(5)).await?.is_none(), "a text")?;
    prepare_unnamed(&mut b, "SELECT 300 + $1::int").await?;
    let said = unnamed(&mut a, 1).await?;
    ensure(said == "26000", format!("ended by a text, and yet: {said}"))?;
    ensure(unnamed(&mut b, 1).await? == "301", "the other client's own")?;

    // One too long for a copy keeps the only connection until it is bound.
    prepare_unnamed(&mut a, &format!("SELECT 400 + $1::int /* {} */", "x".repeat(20 << 10))).await?;
    let ((), said) = tokio::try_join!(prepare_unnamed(&mut b, "SELECT 500 + $1::int"), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        unnamed(&mut a, 1).await
    })?;
    ensure(said == "401" && unnamed(&mut b, 1).await? == "501", format!("a long one: {said}"))?;
    drop((a, b));

    // Many at once on three connections.
    let mut tasks = Vec::new();
    for client in 0..12 {
        let mut raw = by_hand(&h, &busy).await?;
        tasks.push(tokio::spawn(async move {
            for round in 0..100 {
                let base = client * 1000 + round;
                prepare_unnamed(&mut raw, &format!("SELECT {base} + $1::int")).await?;
                let said = unnamed(&mut raw, 1).await?;
                ensure(said == (base + 1).to_string(), format!("client {client}, round {round}: {said}"))?;
            }
            Ok::<_, String>(())
        }));
    }
    for t in tasks {
        t.await.map_err(|e| e.to_string())??;
    }
    h.stop().await;
    Ok(())
}

/// The answer to a question with yes or no.
async fn yes(c: &Client, sql: &'static str) -> Result<bool, String> {
    c.query_one(sql, &[]).await.map(|row| row.get(0)).map_err(err(sql))
}

/// A migration holds a lock of its session while others use the app (Prisma, golang-migrate, sqlx).
/// It outlives its transaction, so its client keeps the server connection, and counts as a session.
pub async fn a_client_that_holds_a_lock_keeps_its_connection(env: Arc<Env>) -> TestResult {
    const TRY: &str = "SELECT pg_try_advisory_lock(7)";
    const UNLOCK: &str = "SELECT pg_advisory_unlock(7)";
    // One of three may be kept.
    let (db, pw) = env.database(3);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let mut clients = Vec::new();
    for _ in 0..3 {
        clients.push(h.connect(&user("app", &db), &pw["app"]).await.map_err(err("connect"))?);
    }
    let [a, b, c] = clients.try_into().map_err(|_| "three clients")?;
    for round in 0..3 {
        // Prepared under a name: the text is not in the batch that runs it.
        let lock = a.prepare("SELECT pg_try_advisory_lock($1::int8)").await.map_err(err("prepare"))?;
        let got: bool = a.query_one(&lock, &[&7i64]).await.map(|row| row.get(0)).map_err(err("lock"))?;
        ensure(got, format!("round {round}: the lock is still somebody's"))?;
        let pid = backend_pid(&a).await?;
        for _ in 0..5 {
            let (one, two) = tokio::try_join!(yes(&b, TRY), yes(&c, TRY))?;
            ensure(!one && !two, "another client has the lock too")?;
            ensure(backend_pid(&a).await? == pid, "it lost its connection")?;
        }
        // Not with the transaction that asks, but with the lock.
        a.batch_execute("BEGIN; SELECT pg_advisory_xact_lock(8); COMMIT").await.map_err(err("transaction"))?;
        ensure(!yes(&b, TRY).await?, "given back with a transaction")?;
        ensure(yes(&a, UNLOCK).await?, "the lock was on another connection")?;
        // Then the place is free as well, for whoever is next.
        ensure(yes(&b, TRY).await? && yes(&b, UNLOCK).await?, "somebody still has it")?;
    }

    // A second one that would keep a connection hears that there is no place, and its lock goes.
    ensure(yes(&a, TRY).await?, "the first")?;
    let _ = b.simple_query("SELECT pg_advisory_lock(9)").await;
    ensure(b.simple_query("SELECT 1").await.is_err(), "more connections are kept than may be")?;
    let mut free = false;
    for _ in 0..40 {
        free = free || yes(&a, "SELECT pg_try_advisory_lock(9)").await?;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    ensure(free, "the lock of the one that was refused")?;

    // So do the locks of one that leaves, and what is kept is free again.
    drop(a);
    tokio::time::sleep(Duration::from_millis(300)).await;
    ensure(yes(&c, "SELECT pg_try_advisory_lock(7) AND pg_try_advisory_lock(9)").await?, "a lock survived its client")?;
    ensure(yes(&c, "SELECT count(*) = 2 FROM pg_locks WHERE locktype = 'advisory'").await?, "too many locks")?;
    h.stop().await;
    Ok(())
}

/// What is said on a channel comes to the client that listens, also while it is quiet.
pub async fn a_client_that_listens_hears_what_is_said(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(3);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let c = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("connect"))?;
    let mut raw = by_hand(&h, &db).await?;
    for (n, listen) in ["LISTEN news", "BEGIN; LISTEN news; COMMIT"].into_iter().enumerate() {
        raw.write_all(&pgraw::message(b'Q', format!("{listen}\0").as_bytes())).await.map_err(err("write"))?;
        ensure(pgraw::until_ready(&mut raw, Duration::from_secs(5)).await?.is_none(), listen)?;
        // The others use every connection that they can get meanwhile.
        for _ in 0..3 {
            let said = format!("NOTIFY news, 'number {n}'");
            c.batch_execute(&said).await.map_err(err("notify"))?;
            let heard = tokio::time::timeout(Duration::from_secs(5), pgraw::read_message(&mut raw)).await;
            let (tag, body) = heard.map_err(|_| "nothing was heard")??;
            ensure(tag == b'A' && body.ends_with(format!("news\0number {n}\0").as_bytes()), "something else came")?;
        }
        raw.write_all(&pgraw::message(b'Q', b"UNLISTEN *\0")).await.map_err(err("write"))?;
        ensure(pgraw::until_ready(&mut raw, Duration::from_secs(5)).await?.is_none(), "UNLISTEN")?;
    }
    // The place that it kept is free.
    ensure(yes(&c, "SELECT pg_try_advisory_lock(1)").await?, "a lock")?;
    ensure(yes(&c, "SELECT pg_advisory_unlock(1)").await?, "the place of the one that listened")?;
    h.stop().await;
    Ok(())
}

pub async fn session_mode_discard_all(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(1);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let c = h.connect(&user("migration", &db), &pw["migration"]).await.map_err(err("connect"))?;
    let pid1 = backend_pid(&c).await?;
    c.batch_execute(
        "SET work_mem = '7MB'; CREATE TEMP TABLE tt(x int); PREPARE p AS SELECT 1; LISTEN some_channel; \
         SELECT set_config('my.var', 'x', false);",
    )
    .await
    .map_err(err("dirty the session"))?;
    drop(c);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let c = h.connect(&user("migration", &db), &pw["migration"]).await.map_err(err("reconnect"))?;
    ensure(backend_pid(&c).await? == pid1, "server connection was not reused")?;
    let row = c
        .query_one(
            "SELECT current_setting('work_mem'), (SELECT count(*) FROM pg_prepared_statements WHERE name = 'p'), \
             to_regclass('pg_temp.tt') IS NULL, (SELECT count(*) FROM pg_listening_channels()), \
             current_setting('my.var', true)",
            &[],
        )
        .await
        .map_err(err("inspect"))?;
    let (wm, prepared, no_temp, listening): (String, i64, bool, i64) = (row.get(0), row.get(1), row.get(2), row.get(3));
    let var: Option<String> = row.get(4);
    ensure(wm == "4MB", format!("work_mem {wm}"))?;
    ensure(prepared == 0, "prepared statement survived")?;
    ensure(no_temp, "temp table survived")?;
    ensure(listening == 0, "LISTEN survived")?;
    ensure(var.as_deref().unwrap_or("").is_empty(), format!("custom variable survived: {var:?}"))?;
    h.stop().await;
    Ok(())
}

async fn cancel_check(env: &Env, login: &str) -> TestResult {
    let (db, pw) = env.database(2);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let c = h.connect(&user(login, &db), &pw[login]).await.map_err(err("connect"))?;
    let token = c.cancel_token();
    let started = Instant::now();
    let canceller = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(400)).await;
        token.cancel_query(NoTls).await
    });
    let e = c.simple_query("SELECT pg_sleep(20)").await.err().ok_or("pg_sleep was not cancelled")?;
    ensure(sqlstate(&e) == "57014", format!("{login}: {}", sqlstate(&e)))?;
    ensure(started.elapsed() < Duration::from_secs(5), format!("cancel took {:?}", started.elapsed()))?;
    canceller.await.map_err(|e| e.to_string())?.map_err(err("cancel request"))?;
    // The connection stays usable.
    let v: i32 = c.query_one("SELECT 7", &[]).await.map_err(err("after cancel"))?.get(0);
    ensure(v == 7, "after cancel")?;
    // Also in the middle of a transaction (transaction mode keeps the server).
    c.batch_execute("BEGIN").await.map_err(err("begin"))?;
    let token = c.cancel_token();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = token.cancel_query(NoTls).await;
    });
    let e = c.simple_query("SELECT pg_sleep(20)").await.err().ok_or("not cancelled in a transaction")?;
    ensure(sqlstate(&e) == "57014", sqlstate(&e))?;
    c.batch_execute("ROLLBACK").await.map_err(err("rollback"))?;
    h.stop().await;
    Ok(())
}

pub async fn cancel_in_transaction_mode(env: Arc<Env>) -> TestResult {
    cancel_check(&env, "app").await
}

pub async fn cancel_in_session_mode(env: Arc<Env>) -> TestResult {
    cancel_check(&env, "migration").await
}

/// A client's cancel key never cancels another client's query, even on the
/// server connection the first client used before.
pub async fn no_cross_client_cancel(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(1);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let a = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("a"))?;
    let b = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("b"))?;
    let pid_a = backend_pid(&a).await?;
    let token_a = a.cancel_token();
    let started = Instant::now();
    let canceller = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        token_a.cancel_query(NoTls).await
    });
    let rows = b.query_one("SELECT pg_sleep(1.5), pg_backend_pid()", &[]).await.map_err(err("b was cancelled"))?;
    ensure(rows.get::<_, i32>(1) == pid_a, "test setup: b on another server")?;
    ensure(started.elapsed() >= Duration::from_millis(1400), "b finished early")?;
    canceller.await.map_err(|e| e.to_string())?.map_err(err("cancel request"))?;
    // A forged key (wrong secret) does nothing either: send a raw request.
    let mut forged = tokio::net::TcpStream::connect(h.pg).await.map_err(err("connect"))?;
    tokio::io::AsyncWriteExt::write_all(&mut forged, &oxarium_router::protocol::startup::build_cancel(1, 2))
        .await
        .map_err(err("write"))?;
    let v: i32 = b.query_one("SELECT 3", &[]).await.map_err(err("b after forged cancel"))?.get(0);
    ensure(v == 3, "b")?;
    h.stop().await;
    Ok(())
}

pub async fn queue_timeout(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(1);
    env.cp.add(db.clone());
    let h = env.router(&[("OXARIUM_ROUTER_QUEUE_TIMEOUT_MS", "1000")]).await?;
    let mut a = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("a"))?;
    let b = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("b"))?;
    let tx = a.transaction().await.map_err(err("begin"))?;
    tx.query_one("SELECT 1", &[]).await.map_err(err("hold"))?;
    let started = Instant::now();
    let e = b.simple_query("SELECT 1").await.err().ok_or("b got a server while the pool was full")?;
    let waited = started.elapsed();
    ensure(sqlstate(&e) == "53300", sqlstate(&e))?;
    ensure((Duration::from_millis(900)..Duration::from_secs(4)).contains(&waited), format!("waited {waited:?}"))?;
    tx.commit().await.map_err(err("commit"))?;
    // Waiters that get a connection in time are served in order.
    let mut tasks = Vec::new();
    for _ in 0..5 {
        let config = h.config(&user("app", &db), &pw["app"]);
        tasks.push(tokio::spawn(async move {
            let c = connect_config(&config).await.map_err(|e| e.to_string())?;
            c.simple_query("SELECT pg_sleep(0.1)").await.map_err(|e| e.to_string())?;
            Ok::<_, String>(())
        }));
    }
    for t in tasks {
        t.await.map_err(|e| e.to_string())??;
    }
    h.stop().await;
    Ok(())
}

pub async fn idle_server_connections_close(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(3);
    env.cp.add(db.clone());
    let h = env.router(&[("OXARIUM_ROUTER_SERVER_IDLE_TIMEOUT_MS", "1000")]).await?;
    let c = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("connect"))?;
    c.simple_query("SELECT 1").await.map_err(err("query"))?;
    let pool = h.router.pools.get_or_create(&h.router, &db.db_ref).ok_or("no pool")?;
    ensure(pool.gauges().0 >= 1, "no server connection")?;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    ensure(pool.gauges().0 == 0, format!("{} server connections still open", pool.gauges().0))?;
    // The idle client still works.
    c.simple_query("SELECT 1").await.map_err(err("after reaping"))?;
    h.stop().await;
    Ok(())
}
