//! Disconnects, timeouts, limits, route changes, expiry, reports.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::harness::{
    Env, TestResult, backend_pid, connect_config, connect_with_task, ensure, err, error_code, read_messages, sqlstate,
    user,
};
use oxarium_router_testkit::pgraw;
use oxarium_router_testkit::routes::{Keys, LoginSpec, new_password};

pub async fn disconnect_mid_transaction_rolls_back(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(1);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let tag = format!("mid-txn-{}", db.db_ref);
    for login in ["app", "migration"] {
        let config = h.config(&user(login, &db), &pw[login]);
        let (a, task) = connect_with_task(&config).await.map_err(err("a"))?;
        a.batch_execute("BEGIN").await.map_err(err("begin"))?;
        a.execute("INSERT INTO router_t (tag, x) VALUES ($1, 1)", &[&tag]).await.map_err(err("insert"))?;
        let pid = backend_pid(&a).await?;
        // Drop the socket without Terminate.
        task.abort();
        drop(a);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let b = h.connect(&user(login, &db), &pw[login]).await.map_err(err("b"))?;
        // One simple query: a fresh implicit transaction has no xid yet.
        let rows = b
            .simple_query(&format!(
                "SELECT count(*), pg_backend_pid(), pg_current_xact_id_if_assigned() IS NULL FROM router_t WHERE tag = '{tag}'"
            ))
            .await
            .map_err(err("count"))?;
        let row = rows
            .iter()
            .find_map(|m| match m {
                tokio_postgres::SimpleQueryMessage::Row(r) => Some(r),
                _ => None,
            })
            .ok_or("no row")?;
        let n: i64 = row.get(0).unwrap_or("").parse().map_err(err("count"))?;
        let pid_b: i32 = row.get(1).unwrap_or("").parse().map_err(err("pid"))?;
        let fresh_txn = row.get(2) == Some("t");
        ensure(n == 0, format!("{login}: uncommitted row visible"))?;
        ensure(fresh_txn, format!("{login}: the server connection was still in the old transaction"))?;
        if login == "app" {
            ensure(pid_b == pid, format!("{login}: the clean server connection was not reused"))?;
        }
    }
    h.stop().await;
    Ok(())
}

/// A client that says goodbye and closes keeps nothing of the connection in its kernel (a sandbox pays
/// 20 KiB for each that stays); one that waits for the router to close is not kept waiting, and sees an
/// ordinary end.
pub async fn goodbye_leaves_nothing_with_the_client(env: Arc<Env>) -> TestResult {
    let (db, _) = env.database(1);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let login = user("app", &db);
    let keys = db.logins.iter().find(|l| l.user == "app").map(|l| l.keys.clone()).ok_or("app login")?;
    let session = async || -> Result<TcpStream, String> {
        let mut s = TcpStream::connect(h.pg).await.map_err(err("connect"))?;
        pgraw::login(&mut s, &login, &keys).await?;
        s.write_all(&pgraw::message(b'Q', b"SELECT 1\0")).await.map_err(err("query"))?;
        ensure(pgraw::until_ready(&mut s, Duration::from_secs(5)).await?.is_none(), "the query failed")?;
        s.write_all(&pgraw::message(b'X', &[])).await.map_err(err("goodbye"))?;
        Ok(s)
    };
    let mut ports = Vec::new();
    for _ in 0..30 {
        ports.push(format!(":{:04X}", session().await?.local_addr().map_err(err("port"))?.port()));
    }
    let left = || {
        let table = std::fs::read_to_string("/proc/net/tcp").unwrap_or_default();
        let locals = table.lines().skip(1).filter_map(|l| l.split_whitespace().nth(1));
        locals.filter(|a| ports.iter().any(|p| a.ends_with(p.as_str()))).count()
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    while left() > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The two ends may still cross on a busy machine: then that one stays.
    ensure(left() <= 3, format!("{} of 30 closed connections are still in the client's kernel", left()))?;

    let mut waited = Duration::ZERO;
    for _ in 0..30 {
        let mut s = session().await?;
        let said = Instant::now();
        let mut rest = Vec::new();
        s.read_to_end(&mut rest).await.map_err(err("the router's close"))?;
        ensure(rest.is_empty(), "something came after the goodbye")?;
        waited += said.elapsed();
    }
    ensure(waited < Duration::from_millis(300), format!("30 clients waited {waited:?} for the router's close"))?;
    h.stop().await;
    Ok(())
}

pub async fn disconnect_mid_query_discards(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(1);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let config = h.config(&user("app", &db), &pw["app"]);
    let (a, task) = connect_with_task(&config).await.map_err(err("a"))?;
    let pid = backend_pid(&a).await?;
    let query = tokio::spawn(async move { a.simple_query("SELECT pg_sleep(30)").await.map(|_| ()) });
    tokio::time::sleep(Duration::from_millis(300)).await;
    task.abort();
    query.abort();
    let started = Instant::now();
    let b = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("b"))?;
    let pid_b = backend_pid(&b).await?;
    ensure(started.elapsed() < Duration::from_secs(5), format!("b waited {:?}", started.elapsed()))?;
    ensure(pid_b != pid, "the busy server connection was handed out again")?;
    // The old backend's query was cancelled.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let busy = env
        .pg
        .psql(&format!("SELECT count(*) FROM pg_stat_activity WHERE pid = {pid} AND query LIKE '%pg_sleep(30)%' AND state = 'active'"))
        .await?;
    ensure(busy == "0", "the abandoned query is still running")?;
    h.stop().await;
    Ok(())
}

pub async fn slow_auth_timeout(env: Arc<Env>) -> TestResult {
    let h = env.router(&[("OXARIUM_ROUTER_AUTH_TIMEOUT_MS", "1000")]).await?;
    // Silent client.
    let started = Instant::now();
    let mut s = TcpStream::connect(h.pg).await.map_err(err("connect"))?;
    let msgs = read_messages(&mut s, Duration::from_secs(5)).await;
    let t = started.elapsed();
    ensure((Duration::from_millis(900)..Duration::from_secs(3)).contains(&t), format!("closed after {t:?}"))?;
    ensure(msgs.first().is_some_and(|(tag, b)| *tag == b'E' && error_code(b) == "08P01"), format!("{msgs:?}"))?;
    // A client that starts SCRAM and stalls.
    let (db, _) = env.database(1);
    env.cp.add(db.clone());
    h.wait_generation(env.cp.generation()).await?;
    let started = Instant::now();
    let mut s = TcpStream::connect(h.pg).await.map_err(err("connect"))?;
    let u = user("app", &db);
    s.write_all(&oxarium_router::protocol::startup::build_startup(&[("user", &u), ("database", "main")]))
        .await
        .map_err(err("startup"))?;
    let msgs = read_messages(&mut s, Duration::from_secs(5)).await;
    let t = started.elapsed();
    ensure(msgs.first().is_some_and(|(tag, _)| *tag == b'R'), "no SASL request")?;
    ensure(msgs.last().is_some_and(|(tag, b)| *tag == b'E' && error_code(b) == "08P01"), format!("{msgs:?}"))?;
    ensure(t < Duration::from_secs(3), format!("closed after {t:?}"))?;
    h.stop().await;
    Ok(())
}

pub async fn oversize_startup(env: Arc<Env>) -> TestResult {
    let h = env.router(&[]).await?;
    let mut s = TcpStream::connect(h.pg).await.map_err(err("connect"))?;
    let mut big = Vec::new();
    big.extend_from_slice(&20_000u32.to_be_bytes());
    big.extend_from_slice(&196608u32.to_be_bytes());
    s.write_all(&big).await.map_err(err("write"))?;
    let msgs = read_messages(&mut s, Duration::from_secs(3)).await;
    ensure(msgs.first().is_some_and(|(t, b)| *t == b'E' && error_code(b) == "08P01"), format!("{msgs:?}"))?;
    // Garbage length.
    let mut s = TcpStream::connect(h.pg).await.map_err(err("connect"))?;
    s.write_all(&[0xff, 0xff, 0xff, 0xff, 0, 3, 0, 0]).await.map_err(err("write"))?;
    let msgs = read_messages(&mut s, Duration::from_secs(3)).await;
    ensure(msgs.first().is_some_and(|(t, _)| *t == b'E'), format!("{msgs:?}"))?;
    h.stop().await;
    Ok(())
}

pub async fn oversize_message_and_large_streams(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(2);
    env.cp.add(db.clone());
    let h = env.router(&[("OXARIUM_ROUTER_MAX_MESSAGE_BYTES", "1048576")]).await?;
    let c = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("connect"))?;
    // 600 KiB query and 600 KiB bind parameter (both streamed through).
    let literal = "x".repeat(600 * 1024);
    let rows = c.simple_query(&format!("SELECT length('{literal}')")).await.map_err(err("large query"))?;
    let n = rows.iter().find_map(|m| match m {
        tokio_postgres::SimpleQueryMessage::Row(r) => r.get(0).map(str::to_owned),
        _ => None,
    });
    ensure(n.as_deref() == Some("614400"), format!("{n:?}"))?;
    let len: i32 = c.query_one("SELECT length($1::text)", &[&literal]).await.map_err(err("large bind"))?.get(0);
    ensure(len == 614_400, format!("{len}"))?;
    // Large result (streamed back).
    let big: String = c.query_one("SELECT repeat('y', 3000000)", &[]).await.map_err(err("large row"))?.get(0);
    ensure(big.len() == 3_000_000, "large row")?;
    // Over the limit: the router closes the connection.
    let huge = "z".repeat(1200 * 1024);
    let e = c.simple_query(&format!("SELECT '{huge}'")).await.err().ok_or("oversize message accepted")?;
    ensure(sqlstate(&e) == "08P01" || c.is_closed(), sqlstate(&e).to_string())?;
    // Others are unaffected.
    let d = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("second client"))?;
    d.simple_query("SELECT 1").await.map_err(err("second client query"))?;
    h.stop().await;
    Ok(())
}

pub async fn control_plane_down_keeps_snapshot(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(2);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    env.cp.set_down(true);
    // A change makes the held poll return 503.
    let (other, _) = env.database(1);
    env.cp.add(other.clone());
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let c = h.connect(&user("app", &db), &pw["app"]).await;
    env.cp.set_down(false);
    let c = c.map_err(err("connect while the control plane is down"))?;
    c.simple_query("SELECT 1").await.map_err(err("query"))?;
    // It catches up after the outage (backoff starts at 1 s).
    h.wait_generation(env.cp.generation()).await?;
    ensure(h.router.routes.get(&other.db_ref).is_some(), "new database missing after recovery")?;
    h.stop().await;
    Ok(())
}

pub async fn routes_update_while_connected(env: Arc<Env>) -> TestResult {
    let (mut db, pw) = env.database(2);
    let extra_pw = new_password();
    db.logins.push(LoginSpec {
        user: "extra".into(),
        role: "app".into(),
        mode: "transaction",
        keys: Keys::derive(&extra_pw, 4096),
        expires_at: None,
    });
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let a = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("app"))?;
    let x = h.connect(&user("extra", &db), &extra_pw).await.map_err(err("extra"))?;
    // New password for `app`, `extra` removed, pool resized.
    let new_pw = new_password();
    let generation = env.cp.modify(&db.db_ref, |d| {
        d.pool_size = 4;
        d.logins.retain(|l| l.user != "extra");
        if let Some(l) = d.logins.iter_mut().find(|l| l.user == "app") {
            l.keys = Keys::derive(&new_pw, 4096);
        }
    });
    h.wait_generation(generation).await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    // A new password without `previous` ends what the old one opened (a revocation).
    let e = a.simple_query("SELECT 1").await.err().ok_or("the old password's client still connected")?;
    ensure(sqlstate(&e) == "57P01" || a.is_closed(), sqlstate(&e))?;
    let e = x.simple_query("SELECT 1").await.err().ok_or("removed login still connected")?;
    ensure(sqlstate(&e) == "57P01" || x.is_closed(), sqlstate(&e))?;
    let e = h.connect(&user("app", &db), &pw["app"]).await.err().ok_or("old password accepted")?;
    ensure(sqlstate(&e) == "28P01", sqlstate(&e))?;
    let c = h.connect(&user("app", &db), &new_pw).await.map_err(err("new password"))?;
    c.simple_query("SELECT 1").await.map_err(err("query"))?;
    // Database removed: sessions end.
    let generation = env.cp.remove(&db.db_ref);
    h.wait_generation(generation).await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let e = c.simple_query("SELECT 1").await.err().ok_or("client of a removed database still connected")?;
    ensure(sqlstate(&e) == "57P01" || c.is_closed(), sqlstate(&e))?;
    h.stop().await;
    Ok(())
}

pub async fn session_expiry(env: Arc<Env>) -> TestResult {
    let (mut db, _) = env.database(2);
    let pw = new_password();
    let expires = time::OffsetDateTime::now_utc() + time::Duration::seconds(3);
    db.logins.push(LoginSpec {
        user: "s_7hq2m4xk".into(),
        role: "migration".into(),
        mode: "session",
        keys: Keys::derive(&pw, 4096),
        expires_at: Some(expires.replace_nanosecond(0).map_err(|e| e.to_string())?),
    });
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let c = h.connect(&user("s_7hq2m4xk", &db), &pw).await.map_err(err("connect before expiry"))?;
    let who: String = c.query_one("SELECT current_user::text", &[]).await.map_err(err("query"))?.get(0);
    ensure(who == "migration", who)?;
    tokio::time::sleep(Duration::from_millis(3500)).await;
    let e = c.simple_query("SELECT 1").await.err().ok_or("session survived its login's expiry")?;
    ensure(sqlstate(&e) == "57P01" || c.is_closed(), sqlstate(&e))?;
    let e = h.connect(&user("s_7hq2m4xk", &db), &pw).await.err().ok_or("expired login accepted")?;
    ensure(sqlstate(&e) == "28P01", sqlstate(&e))?;
    h.stop().await;
    Ok(())
}

/// A database moved to another instance: session clients on the old one
/// are ended, transaction clients continue on the new upstream.
pub async fn upstream_change_ends_session_clients(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(3);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let app = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("app"))?;
    let mig = h.connect(&user("migration", &db), &pw["migration"]).await.map_err(err("migration"))?;
    app.simple_query("SELECT 1").await.map_err(err("app"))?;
    let generation = env.cp.modify(&db.db_ref, |d| {
        if let Some(u) = d.upstream.as_mut() {
            u.instance_id = format!("{}-moved", u.instance_id);
        }
    });
    h.wait_generation(generation).await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let e = mig.simple_query("SELECT 1").await.err().ok_or("session client survived the move")?;
    ensure(sqlstate(&e) == "57P01" || mig.is_closed(), sqlstate(&e))?;
    app.simple_query("SELECT 1").await.map_err(err("transaction client after the move"))?;
    h.stop().await;
    Ok(())
}

pub async fn reports_and_health(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(2);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let c = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("connect"))?;
    c.simple_query("SELECT 1").await.map_err(err("query"))?;
    let _ = h.connect(&user("app", &db), "wrong").await;
    let deadline = Instant::now() + Duration::from_secs(5);
    let report = loop {
        let found = env.cp.reports().into_iter().rev().find_map(|r| {
            r["databases"].as_array()?.iter().find(|d| d["ref"] == db.db_ref.as_str() && d["clients"] == 1).cloned()
        });
        if let Some(r) = found {
            break r;
        }
        if Instant::now() > deadline {
            return Err("no report with the client".into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    ensure(report["server_connections"].as_u64().is_some_and(|n| n >= 1), format!("{report}"))?;
    ensure(report["wakes"]["count"].is_u64(), format!("{report}"))?;
    let all = env.cp.reports();
    ensure(all.iter().any(|r| r["pg_tls"] == true), "no report says that the port with TLS is open")?;
    ensure(all.iter().all(|r| r["router_version"].is_string()), "router_version missing")?;
    let errors: u64 = all
        .iter()
        .filter_map(|r| r["databases"].as_array())
        .flatten()
        .filter(|d| d["ref"] == db.db_ref.as_str())
        .filter_map(|d| d["errors"].as_u64())
        .sum();
    ensure(errors >= 1, "the failed login was not counted")?;
    // #42: transaction latency, queue wait and bytes to the client.
    let mine: Vec<&serde_json::Value> = all
        .iter()
        .filter_map(|r| r["databases"].as_array())
        .flatten()
        .filter(|d| d["ref"] == db.db_ref.as_str())
        .collect();
    let count = |key: &str| mine.iter().filter_map(|d| d[key]["count"].as_u64()).sum::<u64>();
    ensure(count("transactions") >= 1, format!("no transaction counted: {mine:?}"))?;
    ensure(count("queue_wait") >= 1, format!("no queue wait counted: {mine:?}"))?;
    let bytes: u64 = mine.iter().filter_map(|d| d["bytes_to_client"].as_u64()).sum();
    ensure(bytes > 0, format!("no bytes to the client: {mine:?}"))?;
    for t in mine.iter().map(|d| &d["transactions"]).filter(|t| t.is_object()) {
        let f = |k: &str| t[k].as_f64().unwrap_or(-1.0);
        ensure(
            0.0 <= f("p50_ms")
                && f("p50_ms") <= f("p99_ms")
                && f("p99_ms") <= f("p999_ms")
                && f("p999_ms") <= f("max_ms"),
            format!("{t}"),
        )?;
    }
    ensure(
        env.cp.client_uris().iter().any(|u| u.starts_with("urn:oxarium:service:db-router:")),
        "service cert not used",
    )?;
    // Health endpoint.
    let mut s = TcpStream::connect(h.health).await.map_err(err("health"))?;
    s.write_all(b"GET /healthz HTTP/1.1\r\nhost: x\r\n\r\n").await.map_err(err("write"))?;
    let mut body = String::new();
    s.read_to_string(&mut body).await.map_err(err("read"))?;
    ensure(body.starts_with("HTTP/1.1 200 ") && body.contains("\"routes_loaded\":true"), body)?;
    drop(c);
    h.stop().await;
    let _ = connect_config;
    Ok(())
}

/// #37: class budgets refuse at once with 53000 (the client stays usable),
/// warn mode lets through, deny rules block simple and extended queries.
pub async fn traffic_control(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(4);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let deny = oxarium_router::traffic::statement_hash(b"SELECT 42");
    let rules = |mode: &str| {
        serde_json::json!({
            "mode": mode,
            "classes": [{ "name": "reports", "application_name": "metabase", "max_active": 1 }],
            "deny": [deny],
        })
    };
    let generation = env.cp.modify(&db.db_ref, |d| d.traffic = Some(rules("enforce")));
    h.wait_generation(generation).await?;
    let metabase = || {
        let mut c = h.config(&user("app", &db), &pw["app"]);
        c.application_name("metabase");
        c
    };
    let a = connect_config(&metabase()).await.map_err(err("a"))?;
    let b = connect_config(&metabase()).await.map_err(err("b"))?;
    a.simple_query("BEGIN").await.map_err(err("begin"))?;
    a.simple_query("SELECT 1").await.map_err(err("a in its transaction"))?;
    let e = b.simple_query("SELECT 1").await.err().ok_or("over budget but served")?;
    ensure(sqlstate(&e) == "53000", sqlstate(&e))?;
    let e = b.query("SELECT $1::int", &[&1i32]).await.err().ok_or("extended over budget but served")?;
    ensure(sqlstate(&e) == "53000", sqlstate(&e))?;
    a.simple_query("COMMIT").await.map_err(err("commit"))?;
    b.simple_query("SELECT 1").await.map_err(err("b after the budget freed"))?;
    b.query("SELECT $1::int", &[&2i32]).await.map_err(err("b extended after"))?;

    // Deny: simple and extended, in any class; the client goes on.
    let other = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("other"))?;
    let e = other.simple_query("SELECT   42").await.err().ok_or("denied statement ran")?;
    ensure(sqlstate(&e) == "53000", sqlstate(&e))?;
    let e = other.query("/* route='x' */ SELECT 42", &[]).await.err().ok_or("denied prepared statement ran")?;
    ensure(sqlstate(&e) == "53000", sqlstate(&e))?;
    other.simple_query("SELECT 43").await.map_err(err("other after deny"))?;
    other.simple_query("CREATE TEMP TABLE IF NOT EXISTS t (x int)").await.map_err(err("ddl is exempt"))?;

    // Warn mode: over budget goes through.
    let generation = env.cp.modify(&db.db_ref, |d| d.traffic = Some(rules("warn")));
    h.wait_generation(generation).await?;
    a.simple_query("BEGIN").await.map_err(err("begin 2"))?;
    a.simple_query("SELECT 1").await.map_err(err("a again"))?;
    b.simple_query("SELECT 1").await.map_err(err("warn mode lets b through"))?;
    a.simple_query("COMMIT").await.map_err(err("commit 2"))?;

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let sum = |k: &str| -> u64 {
            env.cp
                .reports()
                .iter()
                .filter_map(|r| r["databases"].as_array())
                .flatten()
                .filter(|d| d["ref"] == db.db_ref.as_str())
                .filter_map(|d| d["traffic"][k].as_u64())
                .sum()
        };
        if sum("rejected") >= 2 && sum("denied") >= 2 && sum("warned") >= 1 {
            break;
        }
        if Instant::now() > deadline {
            return Err(format!("traffic counters: {} {} {}", sum("rejected"), sum("denied"), sum("warned")));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    h.stop().await;
    Ok(())
}

/// A router that stops cuts no transaction: a session in transaction mode leaves at its first quiet
/// moment (one still for over a second at once; one inside a transaction once its COMMIT is
/// answered), with the usual `57P01`; a session in session mode goes on to the end of the grace,
/// and the end of the grace ends one idle inside its transaction.
pub async fn stopping_cuts_no_transaction(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(4);
    env.cp.add(db.clone());
    let h = env.router(&[("OXARIUM_ROUTER_SHUTDOWN_GRACE_MS", "4000")]).await?;
    let tag = format!("leave-{}", db.db_ref);
    let app = user("app", &db);
    let idle = h.connect(&app, &pw["app"]).await.map_err(err("idle"))?;
    let busy = h.connect(&app, &pw["app"]).await.map_err(err("busy"))?;
    let session = h.connect(&user("migration", &db), &pw["migration"]).await.map_err(err("session"))?;
    let stuck = h.connect(&app, &pw["app"]).await.map_err(err("stuck"))?;
    stuck.batch_execute("BEGIN").await.map_err(err("stuck begin"))?;
    busy.batch_execute("BEGIN").await.map_err(err("begin"))?;
    busy.execute("INSERT INTO router_t (tag, x) VALUES ($1, 1)", &[&tag]).await.map_err(err("insert"))?;

    // Still for longer than a second: told at once; one just used is not, before half of the grace.
    let fresh = h.connect(&app, &pw["app"]).await.map_err(err("fresh"))?;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    fresh.simple_query("SELECT 1").await.map_err(err("fresh select"))?;
    let router = h.router.clone();
    let started = Instant::now();
    let stop = tokio::spawn(async move { oxarium_router::shutdown(&router).await });
    while !idle.is_closed() {
        ensure(started.elapsed() < Duration::from_millis(500), "the still session did not leave at once")?;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    ensure(!fresh.is_closed(), "a session just used was told to leave before half of the grace")?;
    // The one in its transaction is still there and finishes it.
    tokio::time::sleep(Duration::from_millis(200)).await;
    ensure(!busy.is_closed(), "the session in its transaction was cut")?;
    busy.execute("INSERT INTO router_t (tag, x) VALUES ($1, 2)", &[&tag]).await.map_err(err("insert 2"))?;
    busy.batch_execute("COMMIT").await.map_err(err("commit"))?;
    // Then it goes: the next statement finds it ended.
    let deadline = Instant::now() + Duration::from_secs(1);
    while !busy.is_closed() {
        ensure(Instant::now() < deadline, "the session did not leave after its COMMIT")?;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Session mode: still served before the grace ends.
    ensure(started.elapsed() < Duration::from_millis(3500), "too slow to tell session mode apart")?;
    session.simple_query("SELECT 1").await.map_err(err("session mode before the end of the grace"))?;
    ensure(!stuck.is_closed(), "the session idle in its transaction was cut before the end of the grace")?;
    // The one used just before the stop leaves once still (or at half of the grace at the latest).
    while !fresh.is_closed() {
        ensure(started.elapsed() < Duration::from_millis(2500), "the session used just before the stop did not leave")?;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.await.map_err(err("shutdown"))?;
    ensure(stuck.is_closed() || stuck.simple_query("SELECT 1").await.is_err(), "a transaction outlived the grace")?;
    ensure(session.is_closed() || session.simple_query("SELECT 1").await.is_err(), "session mode outlived the grace")?;
    Ok(())
}

/// A router replaced under 60 clients in constant use cuts no transaction (grace 2 s; the short
/// row of [`replacement_table`], on every push).
pub async fn replacing_a_router_cuts_no_transaction(env: Arc<Env>) -> TestResult {
    fn busy(_: usize, _: u64) -> u64 {
        0
    }
    replace(&env, &[("busy", 60, busy)], Timing { grace_ms: 2000, before: 1500, warm: 500, after: 1000 }).await
}

/// How long the old router's grace is, and how long the clients run before (the first `warm` ms of
/// it not counted: they log in) and after the replacement (ms).
struct Timing {
    grace_ms: u64,
    before: u64,
    warm: u64,
    after: u64,
}

/// Name, clients, the pause after a transaction in ms (client, random).
type Load = (&'static str, usize, fn(usize, u64) -> u64);

/// What clients' pools see when a router is replaced (a new one beside the old, then the old one
/// stops, grace 6 s): transactions cut (an error after BEGIN; must be 0), errors at BEGIN (the
/// connection had ended: what the application sees), and rate / p50 / p99 of a transaction before,
/// during and after the replacement. Each client is a pool of one connection that, like pgx's, looks
/// whether its connection still lives only when it was idle for a second, and reconnects when it
/// finds it ended. Loads: busy loops of 60 and 600; 60 that pause 50–500 ms after each transaction;
/// 60 of which a third pause 1.2–2 s and the rest 50–500 ms.
pub async fn replacement_table(env: Arc<Env>) -> TestResult {
    fn busy(_: usize, _: u64) -> u64 {
        0
    }
    fn short(_: usize, r: u64) -> u64 {
        50 + r % 451
    }
    fn mixed(i: usize, r: u64) -> u64 {
        if i.is_multiple_of(3) { 1200 + r % 801 } else { 50 + r % 451 }
    }
    let loads: [Load; 4] =
        [("busy", 60, busy), ("busy", 600, busy), ("pause 50-500 ms", 60, short), ("a third pause > 1 s", 60, mixed)];
    replace(&env, &loads, Timing { grace_ms: 6000, before: 3000, warm: 1000, after: 2000 }).await
}

/// Runs each load through a replacement and prints its line; fails when one cuts a transaction.
async fn replace(env: &Arc<Env>, loads: &[Load], timing: Timing) -> TestResult {
    // Every load runs, also when one cuts (the numbers are the point).
    let mut failed = Vec::new();
    let grace = timing.grace_ms.to_string();
    for &(name, clients, pause) in loads {
        let (db, pw) = env.database(20);
        env.cp.add(db.clone());
        let old = env.router(&[("OXARIUM_ROUTER_SHUTDOWN_GRACE_MS", grace.as_str())]).await?;
        let addr = old.pg.to_string();
        let tag = format!("replace-{}", db.db_ref);
        let config = old.config(&user("app", &db), &pw["app"]);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let t0 = Instant::now();
        let mut tasks = Vec::new();
        for i in 0..clients {
            let (config, stop, tag) = (config.clone(), stop.clone(), tag.clone());
            tasks.push(tokio::spawn(async move {
                // (done, cut, errors at BEGIN, (start since t0, latency) of each transaction in µs)
                let (mut done, mut cut, mut between, mut took) = (0u64, 0u64, 0u64, Vec::new());
                let mut r = (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                let mut client: Option<tokio_postgres::Client> = None;
                let mut used = Instant::now();
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let checked = used.elapsed() >= Duration::from_secs(1);
                    if client.as_ref().is_none_or(|c| checked && c.is_closed()) {
                        match connect_config(&config).await {
                            Ok(c) => client = Some(c),
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(20)).await;
                                continue;
                            }
                        }
                    }
                    let Some(c) = client.as_ref() else { continue };
                    let started = Instant::now();
                    // An error at BEGIN: the connection had ended before the transaction began.
                    if c.batch_execute("BEGIN").await.is_err() {
                        between += 1;
                        client = None;
                        continue;
                    }
                    // An error after it: the transaction was open, and is cut.
                    let insert = format!("INSERT INTO router_t (tag, x) VALUES ('{tag}', 1)");
                    match async {
                        c.batch_execute(&insert).await?;
                        c.batch_execute("COMMIT").await
                    }
                    .await
                    {
                        Ok(()) => {
                            done += 1;
                            took.push((
                                started.duration_since(t0).as_micros() as u64,
                                started.elapsed().as_micros() as u64,
                            ));
                        }
                        Err(_) => {
                            cut += 1;
                            client = None;
                        }
                    }
                    used = Instant::now();
                    r ^= r << 13;
                    r ^= r >> 7;
                    r ^= r << 17;
                    let ms = pause(i, r);
                    if ms > 0 {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                    }
                }
                (done, cut, between, took)
            }));
        }
        tokio::time::sleep(Duration::from_millis(timing.before)).await;
        // The new router beside the old one (SO_REUSEPORT), then the old one stops.
        let new = env.router(&[("OXARIUM_ROUTER_PG_LISTEN", addr.as_str())]).await?;
        let replaced_at = Instant::now();
        oxarium_router::shutdown(&old.router).await;
        let replaced_in = replaced_at.elapsed();
        tokio::time::sleep(Duration::from_millis(timing.after)).await;
        let ended = t0.elapsed().as_micros() as u64;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let (mut done, mut cut, mut between, mut took) = (0, 0, 0, Vec::new());
        for task in tasks {
            let (d, c, b, t) = task.await.map_err(err("client"))?;
            done += d;
            cut += c;
            between += b;
            took.extend(t);
        }
        let from = replaced_at.duration_since(t0).as_micros() as u64;
        let to = from + replaced_in.as_micros() as u64;
        let mut phases = String::new();
        // "before" leaves out the first `warm` ms (the clients log in).
        for (phase, a, b) in [("before", timing.warm * 1000, from), ("during", from, to), ("after", to, ended)] {
            let mut l: Vec<u64> = took.iter().filter(|(s, _)| (a..b).contains(s)).map(|(_, l)| *l).collect();
            l.sort_unstable();
            let p = |q: f64| l.get(((l.len().max(1) - 1) as f64 * q) as usize).copied().unwrap_or(0);
            let rate = l.len() as f64 / ((b - a).max(1) as f64 / 1e6);
            phases.push_str(&format!("; {phase}: {rate:.0}/s p50 {} µs p99 {} µs max {} µs", p(0.5), p(0.99), p(1.0)));
        }
        eprintln!(
            "replacement, {name}, {clients} clients: {done} transactions, {cut} cut, {between} errors at BEGIN, \
             old router gone after {replaced_in:?}{phases}"
        );
        new.stop().await;
        if cut > 0 || done == 0 {
            failed.push(format!("{name}, {clients} clients: {cut} transactions cut by the replacement ({done} done)"));
        }
    }
    ensure(failed.is_empty(), failed.join("; "))
}
