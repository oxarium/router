//! Authentication, enumeration resistance and startup handling.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::harness::{Env, TestResult, db_message, ensure, err, sqlstate, user};

pub async fn scram_success_and_failure(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(5);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    for login in ["app", "migration", "readonly"] {
        let c = h.connect(&user(login, &db), &pw[login]).await.map_err(err("connect"))?;
        let row =
            c.query_one("SELECT current_user::text, current_database()::text", &[]).await.map_err(err("query"))?;
        let (u, d): (String, String) = (row.get(0), row.get(1));
        ensure(u == login && d == "main", format!("{login}: logged in as {u} on {d}"))?;
    }
    let e = h.connect(&user("app", &db), "wrong").await.err().ok_or("wrong password accepted")?;
    ensure(sqlstate(&e) == "28P01", format!("wrong password: {}", sqlstate(&e)))?;
    ensure(db_message(&e) == format!("password authentication failed for user \"app.{}\"", db.db_ref), db_message(&e))?;
    h.stop().await;
    Ok(())
}

/// Unknown refs, unknown logins and wrong passwords fail identically and in
/// similar time.
pub async fn enumeration_resistance(env: Arc<Env>) -> TestResult {
    let (db, _pw) = env.database(5);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let cases = [
        ("wrong password", user("app", &db)),
        ("unknown login", user("nobody", &db)),
        ("unknown ref", "app.zzzzzzzzzzzzzz".to_owned()),
        ("session login of unknown ref", "s_abcdefgh.qqqqqqqqqqqqqq".to_owned()),
    ];
    let mut medians = Vec::new();
    for (what, u) in &cases {
        let mut times = Vec::new();
        for _ in 0..15 {
            let t = Instant::now();
            let e = h.connect(u, "not-the-password").await.err().ok_or(format!("{what}: accepted"))?;
            times.push(t.elapsed());
            ensure(sqlstate(&e) == "28P01", format!("{what}: {}", sqlstate(&e)))?;
            ensure(
                db_message(&e) == format!("password authentication failed for user \"{u}\""),
                format!("{what}: {}", db_message(&e)),
            )?;
        }
        times.sort();
        medians.push((what, times[times.len() / 2]));
    }
    let base = medians[0].1.as_secs_f64();
    for (what, m) in &medians {
        let ratio = m.as_secs_f64() / base;
        println!("    {what}: median {:.1} ms", m.as_secs_f64() * 1000.0);
        ensure(
            (0.6..1.6).contains(&ratio) || (m.as_secs_f64() - base).abs() < 0.005,
            format!("{what}: median {m:?} vs {base:.4}s"),
        )?;
    }
    // A malformed user name behaves the same.
    let e = h.connect("no-dot-here", "x").await.err().ok_or("accepted")?;
    ensure(sqlstate(&e) == "28P01", sqlstate(&e))?;
    h.stop().await;
    Ok(())
}

pub async fn unknown_database_and_options(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(5);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let mut c = h.config(&user("app", &db), &pw["app"]);
    c.dbname("other");
    let e = crate::harness::connect_config(&c).await.err().ok_or("database other accepted")?;
    ensure(sqlstate(&e) == "3D000", sqlstate(&e))?;

    // Transaction mode: tracked options are applied, others refused.
    let mut c = h.config(&user("app", &db), &pw["app"]);
    c.options("-c search_path=public,pg_catalog -c TimeZone=UTC");
    let client = crate::harness::connect_config(&c).await.map_err(err("connect with options"))?;
    let tz: String = client.query_one("SHOW TimeZone", &[]).await.map_err(err("show"))?.get(0);
    ensure(tz == "UTC", tz)?;
    let mut c = h.config(&user("app", &db), &pw["app"]);
    c.options("-c work_mem=8MB");
    let e = crate::harness::connect_config(&c).await.err().ok_or("work_mem option accepted in transaction mode")?;
    ensure(sqlstate(&e) == "08P01", sqlstate(&e))?;

    // Session mode: any setting is applied.
    let mut c = h.config(&user("migration", &db), &pw["migration"]);
    c.options("-c work_mem=8MB");
    let client = crate::harness::connect_config(&c).await.map_err(err("session options"))?;
    let wm: String = client.query_one("SHOW work_mem", &[]).await.map_err(err("show"))?.get(0);
    ensure(wm == "8MB", wm)?;
    h.stop().await;
    Ok(())
}

pub async fn ssl_and_gss_requests_are_declined(env: Arc<Env>) -> TestResult {
    let h = env.router(&[]).await?;
    let mut s = TcpStream::connect(h.pg).await.map_err(err("connect"))?;
    for code in [80877103u32, 80877104] {
        let mut req = Vec::new();
        req.extend_from_slice(&8u32.to_be_bytes());
        req.extend_from_slice(&code.to_be_bytes());
        s.write_all(&req).await.map_err(err("write"))?;
        let mut b = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut b))
            .await
            .map_err(err("timeout"))?
            .map_err(err("read"))?;
        ensure(b[0] == b'N', format!("answer {:?}", b[0] as char))?;
    }
    // Data sent together with SSLRequest is refused (CVE-2021-23214).
    let mut s = TcpStream::connect(h.pg).await.map_err(err("connect"))?;
    let mut req = Vec::new();
    req.extend_from_slice(&8u32.to_be_bytes());
    req.extend_from_slice(&80877103u32.to_be_bytes());
    req.extend_from_slice(&oxarium_router::protocol::startup::build_startup(&[("user", "x"), ("database", "main")]));
    s.write_all(&req).await.map_err(err("write"))?;
    let msgs = crate::harness::read_messages(&mut s, Duration::from_secs(2)).await;
    ensure(
        msgs.first().is_some_and(|(t, b)| *t == b'E' && crate::harness::error_code(b) == "08P01"),
        format!("{msgs:?}"),
    )?;
    h.stop().await;
    Ok(())
}

pub async fn per_database_client_cap(env: Arc<Env>) -> TestResult {
    let (mut db, pw) = env.database(5);
    db.max_clients = 2;
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let a = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("first"))?;
    let b = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("second"))?;
    let e = h.connect(&user("app", &db), &pw["app"]).await.err().ok_or("third client accepted")?;
    ensure(sqlstate(&e) == "53300", sqlstate(&e))?;
    drop(a);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let c = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("after a client left"))?;
    c.simple_query("SELECT 1").await.map_err(err("query"))?;
    drop((b, c));
    h.stop().await;
    Ok(())
}
