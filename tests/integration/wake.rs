//! Waking sleeping databases through the agent, and holding clients while a
//! database is restoring.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxarium_router_testkit::docker::PgContainer;
use oxarium_router_testkit::fakeagent::{FakeAgent, WakeFn, WakeReply};
use oxarium_router_testkit::routes::UpstreamSpec;

use crate::harness::{Env, TestResult, ensure, err, sqlstate, user};

/// A database whose container is stopped; the fake agent starts it on wake.
pub async fn wake_and_coalescing(env: Arc<Env>) -> TestResult {
    let pg = Arc::new(PgContainer::start(&[]).await?);
    for (role, keys) in &env.roles {
        pg.create_role(role, keys, "").await?;
    }
    let old_addr = pg.host_addr().await?;
    pg.stop().await?;
    let pg2 = pg.clone();
    let wake: WakeFn = Arc::new(move |_id| {
        let pg = pg2.clone();
        Box::pin(async move {
            if let Err(e) = pg.start_again().await {
                eprintln!("wake failed: {e}");
                return WakeReply::Error(503, "wake_timeout");
            }
            match pg.host_addr().await {
                Ok(addr) => WakeReply::Ready { addr, woke: true },
                Err(_) => WakeReply::Error(503, "wake_timeout"),
            }
        })
    });
    let agent = FakeAgent::start(&env.pki, "node-wake", wake).await;
    let (mut db, pw) = env.database(5);
    db.status = "sleeping";
    db.upstream = Some(UpstreamSpec {
        instance_id: "inst-wake".into(),
        node_id: agent.node_id.clone(),
        addr: old_addr,
        wake_url: Some(agent.wake_url("inst-wake")),
    });
    env.cp.add(db.clone());
    let h = env.router(&[("OXARIUM_ROUTER_WAKE_RETRY_MS", "60000"), ("OXARIUM_ROUTER_HOLD_MS", "60000")]).await?;
    let started = Instant::now();
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let config = h.config(&user("app", &db), &pw["app"]);
        tasks.push(tokio::spawn(async move {
            let t = Instant::now();
            let c = crate::harness::connect_config(&config).await.map_err(|e| format!("connect: {e}"))?;
            c.simple_query("SELECT 1").await.map_err(|e| format!("query: {e}"))?;
            Ok::<_, String>(t.elapsed())
        }));
    }
    let mut times = Vec::new();
    for t in tasks {
        times.push(t.await.map_err(|e| e.to_string())??);
    }
    times.sort();
    println!(
        "    20 clients woke a stopped container: p50 {:?}, max {:?} (docker start + Postgres recovery)",
        times[10], times[19]
    );
    ensure(agent.calls() == 1, format!("{} wake calls for one database", agent.calls()))?;
    ensure(agent.caller_uris().iter().all(|u| u.starts_with("urn:oxarium:service:db-router:")), "wrong client cert")?;
    let _ = started;
    // The wake is reported.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let reported = env.cp.reports().iter().any(|r| {
            r["databases"].as_array().is_some_and(|dbs| {
                dbs.iter().any(|d| d["ref"] == db.db_ref.as_str() && d["wakes"]["count"].as_u64().unwrap_or(0) >= 1)
            })
        });
        if reported {
            break;
        }
        if Instant::now() > deadline {
            return Err("wake not reported".into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    h.stop().await;
    drop(agent);
    if let Ok(pg) = Arc::try_unwrap(pg) {
        pg.remove().await;
    }
    Ok(())
}

/// Wake answers that are not `200`: `409 instance_not_wakeable` holds the
/// client until the routes change; a refusing upstream without a wake URL
/// fails with 57P03.
pub async fn wake_errors(env: Arc<Env>) -> TestResult {
    let dead: SocketAddr = "127.0.0.1:9".parse().map_err(err("addr"))?;
    let real = env.pg_addr;
    let wake: WakeFn = Arc::new(|_id| Box::pin(async { WakeReply::Error(409, "instance_not_wakeable") }));
    let agent = FakeAgent::start(&env.pki, "node-409", wake).await;
    let (mut db, pw) = env.database(2);
    db.upstream = Some(UpstreamSpec {
        instance_id: "inst-409".into(),
        node_id: agent.node_id.clone(),
        addr: dead,
        wake_url: Some(agent.wake_url("inst-409")),
    });
    env.cp.add(db.clone());
    let h = env.router(&[("OXARIUM_ROUTER_HOLD_MS", "8000"), ("OXARIUM_ROUTER_FAILED_HOLD_MS", "1000")]).await?;
    let config = h.config(&user("app", &db), &pw["app"]);
    let client = tokio::spawn(async move {
        let t = Instant::now();
        let c = crate::harness::connect_config(&config)
            .await
            .map_err(|e| format!("connect: {} {}", crate::harness::sqlstate(&e), crate::harness::db_message(&e)))?;
        c.simple_query("SELECT 1").await.map_err(|e| format!("query: {e}"))?;
        Ok::<_, String>(t.elapsed())
    });
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let r = db.db_ref.clone();
    env.cp.modify(&r, |d| {
        if let Some(u) = d.upstream.as_mut() {
            u.addr = real;
        }
    });
    let waited = client.await.map_err(|e| e.to_string())??;
    ensure(waited >= Duration::from_millis(900), format!("not held: {waited:?}"))?;
    ensure(agent.calls() >= 1, "agent not called")?;

    // No wake URL and nothing listening: 57P03 after the short hold.
    let (mut db2, pw2) = env.database(2);
    db2.upstream = Some(UpstreamSpec { instance_id: "inst-x".into(), node_id: "n".into(), addr: dead, wake_url: None });
    env.cp.add(db2.clone());
    h.wait_generation(env.cp.generation()).await?;
    let t = Instant::now();
    let e = h.connect(&user("app", &db2), &pw2["app"]).await.err().ok_or("connected to a dead upstream")?;
    ensure(sqlstate(&e) == "57P03", sqlstate(&e))?;
    ensure(
        crate::harness::db_message(&e) == "the database is starting or unavailable, retry shortly",
        crate::harness::db_message(&e),
    )?;
    ensure(t.elapsed() < Duration::from_secs(5), format!("{:?}", t.elapsed()))?;
    h.stop().await;
    Ok(())
}

pub async fn hold_during_restoring(env: Arc<Env>) -> TestResult {
    let (mut db, pw) = env.database(2);
    let upstream = db.upstream.take();
    db.status = "restoring";
    env.cp.add(db.clone());
    let h = env.router(&[("OXARIUM_ROUTER_HOLD_MS", "2000")]).await?;
    let config = h.config(&user("app", &db), &pw["app"]);
    let client = tokio::spawn(async move {
        let t = Instant::now();
        let c = crate::harness::connect_config(&config).await.map_err(|e| format!("connect: {e}"))?;
        c.simple_query("SELECT 1").await.map_err(|e| format!("query: {e}"))?;
        Ok::<_, String>(t.elapsed())
    });
    tokio::time::sleep(Duration::from_millis(800)).await;
    env.cp.modify(&db.db_ref, |d| {
        d.status = "ready";
        d.upstream = upstream.clone();
    });
    let waited = client.await.map_err(|e| e.to_string())??;
    ensure(waited >= Duration::from_millis(700), format!("not held: {waited:?}"))?;
    // Without a change the hold ends with 57P03.
    let (mut db2, pw2) = env.database(2);
    db2.upstream = None;
    db2.status = "moving";
    env.cp.add(db2.clone());
    h.wait_generation(env.cp.generation()).await?;
    let t = Instant::now();
    let e = h.connect(&user("app", &db2), &pw2["app"]).await.err().ok_or("connected while moving")?;
    ensure(sqlstate(&e) == "57P03", sqlstate(&e))?;
    let waited = t.elapsed();
    ensure((Duration::from_millis(1800)..Duration::from_secs(6)).contains(&waited), format!("{waited:?}"))?;
    h.stop().await;
    Ok(())
}

/// A client that connects while the control plane and the node agent
/// restart (demo.11): the router keeps asking the agent until it is back and
/// has taken the instance back, instead of refusing after 15 s.
pub async fn wake_outlasts_agent_restart(env: Arc<Env>) -> TestResult {
    let dead: SocketAddr = "127.0.0.1:9".parse().map_err(err("addr"))?;
    let real = env.pg_addr;
    let asleep: WakeFn = Arc::new(move |_id| Box::pin(async move { WakeReply::Ready { addr: real, woke: true } }));
    let agent = FakeAgent::start(&env.pki, "node-restart", asleep).await;
    let agent_addr = agent.addr;
    let (mut db, pw) = env.database(2);
    db.status = "sleeping";
    db.upstream = Some(UpstreamSpec {
        instance_id: "inst-restart".into(),
        node_id: agent.node_id.clone(),
        addr: dead,
        wake_url: Some(agent.wake_url("inst-restart")),
    });
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    h.wait_generation(env.cp.generation()).await?;

    // Both restart: no routes, and the agent's port refuses.
    env.cp.set_down(true);
    drop(agent);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let config = h.config(&user("app", &db), &pw["app"]);
    let client = tokio::spawn(async move {
        let t = Instant::now();
        let c = crate::harness::connect_config(&config)
            .await
            .map_err(|e| format!("connect: {} {}", crate::harness::sqlstate(&e), crate::harness::db_message(&e)))?;
        c.simple_query("SELECT 1").await.map_err(|e| format!("query: {e}"))?;
        Ok::<_, String>(t.elapsed())
    });

    // Back after 16 s, longer than the old 15 s window; `404` until it has
    // taken the instance back.
    tokio::time::sleep(Duration::from_secs(16)).await;
    let unknown = Arc::new(std::sync::Mutex::new(2u32));
    let restarted: WakeFn = Arc::new(move |_id| {
        let unknown = unknown.clone();
        Box::pin(async move {
            let fresh = {
                let mut left = unknown.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                let fresh = *left > 0;
                *left = left.saturating_sub(1);
                fresh
            };
            if fresh {
                WakeReply::Error(404, "instance_not_found")
            } else {
                WakeReply::Ready { addr: real, woke: true }
            }
        })
    });
    let agent = FakeAgent::start_on(&env.pki, "node-restart", agent_addr, restarted).await;
    let waited = client.await.map_err(|e| e.to_string())??;
    ensure(waited >= Duration::from_secs(16) && waited < Duration::from_secs(29), format!("served after {waited:?}"))?;
    ensure(agent.calls() == 3, format!("{} wake calls after the restart", agent.calls()))?;
    env.cp.set_down(false);
    h.stop().await;
    Ok(())
}
