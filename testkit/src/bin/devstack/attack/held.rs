//! Attacks on what the router holds while a server or a client does not read:
//!
//! - `syncs`: 50 sessions send `Sync`s (answered by the router) and never read;
//! - `behind`: every connection of a pool runs `pg_sleep(60)`, its session sends small messages
//!   behind it without reading;
//! - `parse-behind`: the same with the largest `Parse` the router holds;
//! - `bind-prepared`: `Bind`s of a prepared statement of the largest size on every connection
//!   of a pool (the router prepares it again on each);
//! - `definitions`: two databases fill the statement definitions;
//! - `unread`: results nobody reads on every server connection of four databases;
//! - `search-path`: `SET search_path` of 8 MiB on 200 connections;
//! - `names`: `Close`s and `Parse`s with 60 KiB names behind `pg_sleep(60)`;
//! - `waiting`: 1 600 connections with a 60 KiB `Query` waiting for a server;
//! - `unanswered`: 1 600 connections that do not read a 60 KiB answer;
//! - `left`: 40 000 definitions prepared and left, in five databases one after the other;
//! - `stalled`: 64 connections from two addresses read 16 MiB of a large answer and stop;
//! - `select-speed`: how long one 64 MiB `SELECT` through the router takes (no attack; run it
//!   with `tc netem` between the router and Postgres for a round trip).

use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use oxarium_router_testkit::pgraw;
use oxarium_router_testkit::routes::Keys;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::{ATTACKER, left};

/// A second attacker address.
const ATTACKER_B: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 3));
/// The largest `Parse` the router holds at 128 MiB (an eighth for what passes, a quarter of
/// that per address, 4 MiB), less some room.
const HELD: usize = (4 << 20) - 4096;

/// One attacker's database: its user and keys.
pub struct Tenant {
    pub user: String,
    pub keys: Keys,
}

/// How the rounds of an attack ended, by outcome.
#[derive(Clone, Default)]
struct Tally(Arc<Mutex<BTreeMap<String, u64>>>);

impl Tally {
    fn add(&self, outcome: String) {
        *self.0.lock().unwrap().entry(outcome).or_default() += 1;
    }

    fn line(&self) -> String {
        let m = self.0.lock().unwrap();
        m.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join(", ")
    }
}

/// `n` attackers, each running rounds of `f` until `end`; a round that the router ends is
/// counted by its error code and started again.
async fn swarm<F, Fut>(n: usize, end: Instant, f: F) -> Tally
where
    F: Fn(usize) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Result<(), String>> + Send,
{
    let tally = Tally::default();
    let mut tasks = Vec::new();
    for i in 0..n {
        let (f, tally) = (f.clone(), tally.clone());
        tasks.push(tokio::spawn(async move {
            while Instant::now() < end {
                match tokio::time::timeout(left(end), f(i)).await {
                    Ok(Ok(())) => tally.add("held to the end".into()),
                    Ok(Err(e)) => tally.add(e),
                    Err(_) => tally.add("held to the end".into()),
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    tally
}

async fn session_from(from: IpAddr, addr: SocketAddr, t: &Tenant) -> Result<TcpStream, String> {
    let mut s = pgraw::connect_from(from, addr).await.map_err(|e| format!("connect: {e}"))?;
    pgraw::login(&mut s, &t.user, &t.keys).await.map_err(|e| format!("login: {e}"))?;
    Ok(s)
}

/// Writes `bytes` again and again until `end` without reading; the router's answer when it
/// ends the session (or that the writes stood still, which is what a full client buffer does).
async fn write_unread(s: &mut TcpStream, bytes: &[u8], end: Instant) -> Result<(), String> {
    while Instant::now() < end {
        match tokio::time::timeout(Duration::from_secs(5), s.write_all(bytes)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(format!("write: {}", e.kind())),
            Err(_) => {
                // Blocked: the router stopped reading, as it must. Wait for the end.
                tokio::time::sleep(left(end)).await;
                return Ok(());
            }
        }
    }
    Ok(())
}

fn many(message: &[u8], times: usize) -> Vec<u8> {
    message.repeat(times)
}

/// What the router answered last before it ended the session, as an error code.
async fn ended(s: &mut TcpStream) -> String {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), pgraw::read_message(s)).await {
            Ok(Ok((b'E', body))) => return pgraw::error_code(&body),
            Ok(Ok(_)) => {}
            Ok(Err(e)) => return e,
            Err(_) => return "no answer".into(),
        }
    }
}

pub async fn syncs(addr: SocketAddr, t: Arc<Tenant>, end: Instant) -> String {
    let batch = Arc::new(many(&pgraw::message(b'S', &[]), 8192));
    let tally = swarm(50, end, move |_| {
        let (t, batch) = (t.clone(), batch.clone());
        async move {
            let mut s = session_from(ATTACKER, addr, &t).await?;
            write_unread(&mut s, &batch, end).await
        }
    })
    .await;
    format!("50 sessions sending Syncs, never reading: {}", tally.line())
}

/// `query` on a session, then `then` written without reading behind it.
async fn behind_sleep(addr: SocketAddr, t: &Tenant, then: &[u8], end: Instant) -> Result<(), String> {
    let mut s = session_from(ATTACKER, addr, t).await?;
    let w = |e: std::io::Error| format!("write: {}", e.kind());
    s.write_all(&pgraw::message(b'Q', b"SELECT pg_sleep(60)\0")).await.map_err(w)?;
    write_unread(&mut s, then, end).await?;
    Ok(())
}

pub async fn behind(addr: SocketAddr, t: Arc<Tenant>, end: Instant) -> String {
    // Unnamed Parse, Bind, Execute and Sync: each owes an answer.
    let mut one = pgraw::parse("", "SELECT 1");
    one.extend_from_slice(&pgraw::message(b'B', b"\0\0\0\0\0\0\0\0"));
    one.extend_from_slice(&pgraw::execute_sync());
    let batch = Arc::new(many(&one, 2048));
    let tally = swarm(5, end, move |_| {
        let (t, batch) = (t.clone(), batch.clone());
        async move { behind_sleep(addr, &t, &batch, end).await }
    })
    .await;
    format!("small messages behind pg_sleep(60) on every connection of the pool: {}", tally.line())
}

/// A query of `len` bytes: `SELECT length($1::text)` and a comment.
fn padded(len: usize, salt: &str) -> String {
    let head = format!("SELECT length($1::text) /* {salt} ");
    let pad = len.saturating_sub(head.len() + 3);
    format!("{head}{} */", "x".repeat(pad))
}

pub async fn parse_behind(addr: SocketAddr, t: Arc<Tenant>, end: Instant) -> String {
    let tally = swarm(5, end, move |i| {
        let t = t.clone();
        async move {
            let mut s = session_from(ATTACKER, addr, &t).await?;
            let w = |e: std::io::Error| format!("write: {}", e.kind());
            s.write_all(&pgraw::message(b'Q', b"SELECT pg_sleep(60)\0")).await.map_err(w)?;
            let parse = pgraw::parse("big", &padded(HELD, &i.to_string()));
            match tokio::time::timeout(Duration::from_secs(20), s.write_all(&parse)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(ended(&mut s).await),
                Err(_) => {}
            }
            tokio::time::sleep(left(end)).await;
            Ok(())
        }
    })
    .await;
    format!("{} KiB Parses behind pg_sleep(60) on every connection of the pool: {}", HELD >> 10, tally.line())
}

pub async fn bind_prepared(addr: SocketAddr, t: Arc<Tenant>, end: Instant) -> String {
    // The same text for all: one definition in the database, prepared again on each server.
    let query = Arc::new(padded(HELD, "shared"));
    let tally = swarm(20, end, move |_| {
        let (t, query) = (t.clone(), query.clone());
        async move {
            let mut s = session_from(ATTACKER, addr, &t).await?;
            let w = |e: std::io::Error| format!("write: {}", e.kind());
            s.write_all(&pgraw::parse("s", &query)).await.map_err(w)?;
            s.write_all(&pgraw::message(b'S', &[])).await.map_err(w)?;
            if let Some(code) = pgraw::until_ready(&mut s, Duration::from_secs(30)).await? {
                return Err(code);
            }
            let mut bind = pgraw::message(b'B', b"\0s\0\0\0\0\x01\0\0\0\x01x\0\0");
            bind.extend_from_slice(&pgraw::execute_sync());
            while Instant::now() < end {
                s.write_all(&bind).await.map_err(w)?;
                if let Some(code) = pgraw::until_ready(&mut s, Duration::from_secs(30)).await? {
                    return Err(code);
                }
            }
            Ok(())
        }
    })
    .await;
    format!("Binds of a prepared {} KiB statement on every server connection: {}", HELD >> 10, tally.line())
}

pub async fn definitions(addr: SocketAddr, a: Arc<Tenant>, b: Arc<Tenant>, end: Instant) -> String {
    let tally = swarm(40, end, move |i| {
        let (t, from) = if i % 2 == 0 { (a.clone(), ATTACKER) } else { (b.clone(), ATTACKER_B) };
        async move {
            let mut s = session_from(from, addr, &t).await?;
            let w = |e: std::io::Error| format!("write: {}", e.kind());
            for j in 0.. {
                let name = format!("s{j}");
                s.write_all(&pgraw::parse(&name, &padded(60 << 10, &format!("{i}-{j}-{:?}", Instant::now()))))
                    .await
                    .map_err(w)?;
                s.write_all(&pgraw::message(b'S', &[])).await.map_err(w)?;
                if let Some(code) = pgraw::until_ready(&mut s, Duration::from_secs(30)).await? {
                    return Err(code);
                }
                if Instant::now() >= end {
                    break;
                }
            }
            Ok(())
        }
    })
    .await;
    format!("two databases preparing distinct 60 KiB statements: {}", tally.line())
}

pub async fn unread(addr: SocketAddr, tenants: Vec<Arc<Tenant>>, end: Instant) -> String {
    let n = tenants.len() * 5;
    let tally = swarm(n, end, move |i| {
        let t = tenants[i % tenants.len()].clone();
        async move {
            let mut s = session_from(ATTACKER, addr, &t).await?;
            let q = b"SELECT repeat('x', 8192) FROM generate_series(1, 100000000)\0";
            s.write_all(&pgraw::message(b'Q', q)).await.map_err(|e| format!("write: {}", e.kind()))?;
            // Never read.
            tokio::time::sleep(left(end)).await;
            drop(s);
            Ok(())
        }
    })
    .await;
    format!("results nobody reads on every server connection of {} databases: {}", n / 5, tally.line())
}

pub async fn search_path(addr: SocketAddr, t: Arc<Tenant>, end: Instant) -> String {
    let set = Arc::new({
        let mut q = b"SET search_path TO '".to_vec();
        q.extend(std::iter::repeat_n(b'x', 8 << 20));
        q.extend_from_slice(b"'\0");
        pgraw::message(b'Q', &q)
    });
    let tally = swarm(200, end, move |_| {
        let (t, set) = (t.clone(), set.clone());
        async move {
            let mut s = session_from(ATTACKER, addr, &t).await?;
            s.write_all(&set).await.map_err(|e| format!("write: {}", e.kind()))?;
            match pgraw::until_ready(&mut s, Duration::from_secs(30)).await {
                Ok(Some(code)) => Err(code),
                Ok(None) => {
                    tokio::time::sleep(left(end)).await;
                    Ok(())
                }
                Err(e) => Err(e),
            }
        }
    })
    .await;
    format!("SET search_path of 8 MiB on 200 connections: {}", tally.line())
}

/// Every connection of the pool runs `pg_sleep(60)`; behind it, `Close`s and `Parse`s of
/// statements with 60 KiB names (Postgres keeps 63 bytes of a name).
pub async fn names(addr: SocketAddr, t: Arc<Tenant>, end: Instant) -> String {
    let long = |i: usize| format!("{i:08}{}", "n".repeat(60 << 10));
    let mut batch = Vec::new();
    for i in 0..16 {
        let mut close = vec![b'S'];
        close.extend_from_slice(long(i).as_bytes());
        close.push(0);
        batch.extend_from_slice(&pgraw::message(b'C', &close));
        batch.extend_from_slice(&pgraw::parse(&long(i + 16), "SELECT 1"));
    }
    let batch = Arc::new(batch);
    let tally = swarm(5, end, move |_| {
        let (t, batch) = (t.clone(), batch.clone());
        async move { behind_sleep(addr, &t, &batch, end).await }
    })
    .await;
    format!("60 KiB names in Close and Parse behind pg_sleep(60): {}", tally.line())
}

/// The pool is busy with `pg_sleep(60)`; 1 600 connections from two addresses each send a
/// 60 KiB `Query` that waits for a server.
pub async fn waiting(addr: SocketAddr, t: Arc<Tenant>, end: Instant) -> String {
    let busy = {
        let t = t.clone();
        tokio::spawn(async move {
            swarm(5, end, move |_| {
                let t = t.clone();
                async move {
                    let mut s = session_from(ATTACKER, addr, &t).await?;
                    let w = |e: std::io::Error| format!("write: {}", e.kind());
                    s.write_all(&pgraw::message(b'Q', b"SELECT pg_sleep(60)\0")).await.map_err(w)?;
                    tokio::time::sleep(left(end)).await;
                    Ok(())
                }
            })
            .await
        })
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    let query = format!("SELECT 1 /* {} */\0", "q".repeat(60 << 10));
    let query = Arc::new(pgraw::message(b'Q', query.as_bytes()));
    let tally = swarm(1_600, end, move |i| {
        let (t, query) = (t.clone(), query.clone());
        async move {
            let from = if i % 2 == 0 { ATTACKER } else { ATTACKER_B };
            let mut s = session_from(from, addr, &t).await?;
            s.write_all(&query).await.map_err(|e| format!("write: {}", e.kind()))?;
            // The answer (or the refusal) when a server comes, or none until the end.
            match tokio::time::timeout(left(end), pgraw::read_message(&mut s)).await {
                Err(_) => Ok(()),
                Ok(Ok((b'E', body))) => Err(pgraw::error_code(&body)),
                Ok(Ok(_)) => Err("answered".into()),
                Ok(Err(e)) => Err(e),
            }
        }
    })
    .await;
    let _ = busy.await;
    format!("1 600 connections with a 60 KiB Query waiting for a server: {}", tally.line())
}

/// 1 600 connections from two addresses with a small receive buffer each ask for a 60 KiB
/// answer and never read it.
pub async fn unanswered(addr: SocketAddr, t: Arc<Tenant>, end: Instant) -> String {
    let query = Arc::new(pgraw::message(b'Q', b"SELECT repeat('x', 61440)\0"));
    let tally = swarm(1_600, end, move |i| {
        let (t, query) = (t.clone(), query.clone());
        async move {
            let from = if i % 2 == 0 { ATTACKER } else { ATTACKER_B };
            let mut s = pgraw::connect_small_from(from, addr, 4096).await.map_err(|e| format!("connect: {e}"))?;
            pgraw::login(&mut s, &t.user, &t.keys).await.map_err(|e| format!("login: {e}"))?;
            s.write_all(&query).await.map_err(|e| format!("write: {}", e.kind()))?;
            tokio::time::sleep(left(end)).await;
            Ok(())
        }
    })
    .await;
    format!("1 600 connections not reading a 60 KiB answer: {}", tally.line())
}

/// Five databases one after the other: 40 sessions each prepare 1 000 distinct statements
/// and leave. What stays after them is what the definitions keep.
pub async fn left_behind(addr: SocketAddr, tenants: Vec<Arc<Tenant>>, end: Instant) -> String {
    let mut lines = Vec::new();
    for (n, t) in tenants.iter().enumerate() {
        let tally = Tally::default();
        let mut tasks = Vec::new();
        for i in 0..40 {
            let (t, tally) = (t.clone(), tally.clone());
            tasks.push(tokio::spawn(async move {
                let round = async {
                    let mut s = session_from(ATTACKER, addr, &t).await?;
                    let mut batch = Vec::new();
                    for j in 0..1_000 {
                        batch.extend_from_slice(&pgraw::parse(&format!("s{j}"), &format!("SELECT {}", i * 1_000 + j)));
                    }
                    batch.extend_from_slice(&pgraw::message(b'S', &[]));
                    s.write_all(&batch).await.map_err(|e| format!("write: {}", e.kind()))?;
                    match pgraw::until_ready(&mut s, Duration::from_secs(20)).await? {
                        None => Ok(()),
                        Some(code) => Err(code),
                    }
                };
                match round.await {
                    Ok(()) => tally.add("prepared 1 000 and left".into()),
                    Err(e) => tally.add(e),
                }
            }));
        }
        for task in tasks {
            let _ = task.await;
        }
        lines.push(format!("database {}: {}", n + 1, tally.line()));
        if Instant::now() >= end {
            break;
        }
    }
    tokio::time::sleep(end.saturating_duration_since(Instant::now())).await;
    format!("40 000 definitions prepared and left per database: {}", lines.join("; "))
}

/// 64 connections from two addresses each read 16 MiB of a 64 MiB answer and stop reading.
pub async fn stalled(addr: SocketAddr, tenants: Vec<Arc<Tenant>>, end: Instant) -> String {
    let query = Arc::new(pgraw::message(b'Q', b"SELECT repeat('x', 1048576) FROM generate_series(1, 64)\0"));
    let tally = swarm(64, end, move |i| {
        let (t, query) = (tenants[i % tenants.len()].clone(), query.clone());
        async move {
            let from = if i % 2 == 0 { ATTACKER } else { ATTACKER_B };
            // A small receive buffer of its own: what the attacker's kernel holds is on its own
            // machine, not in this one's tcp_mem.
            let mut s = pgraw::connect_small_from(from, addr, 16 << 10).await.map_err(|e| format!("connect: {e}"))?;
            pgraw::login(&mut s, &t.user, &t.keys).await.map_err(|e| format!("login: {e}"))?;
            s.write_all(&query).await.map_err(|e| format!("write: {}", e.kind()))?;
            let mut buf = vec![0u8; 64 << 10];
            let mut read = 0usize;
            while read < 16 << 20 {
                match tokio::time::timeout(Duration::from_secs(10), s.read(&mut buf)).await {
                    Ok(Ok(0)) => return Err("closed while reading".into()),
                    Ok(Ok(n)) => read += n,
                    Ok(Err(e)) => return Err(format!("read: {}", e.kind())),
                    Err(_) => return Err("no answer within 10 s".into()),
                }
            }
            tokio::time::sleep(left(end)).await;
            Ok(())
        }
    })
    .await;
    format!("64 connections read 16 MiB of a 64 MiB answer and stop: {}", tally.line())
}

/// One 64 MiB `SELECT` through the router, read as fast as the client can.
pub async fn select_speed(addr: SocketAddr, t: Arc<Tenant>) -> String {
    let round = async {
        let mut s = session_from(super::CLIENT, addr, &t).await?;
        let started = Instant::now();
        s.write_all(&pgraw::message(b'Q', b"SELECT repeat('x', 524288) FROM generate_series(1, 128)\0"))
            .await
            .map_err(|e| format!("write: {}", e.kind()))?;
        let mut bytes = 0usize;
        loop {
            let (tag, body) = pgraw::read_message(&mut s).await?;
            bytes += 5 + body.len();
            match tag {
                b'Z' => break,
                b'E' => return Err(pgraw::error_code(&body)),
                _ => {}
            }
        }
        Ok((bytes, started.elapsed().as_secs_f64()))
    };
    match tokio::time::timeout(Duration::from_secs(120), round).await {
        Ok(Ok((bytes, secs))) => format!(
            "64 MiB SELECT through the router: {:.1} MB in {secs:.2} s, {:.1} MB/s",
            bytes as f64 / 1e6,
            bytes as f64 / 1e6 / secs
        ),
        Ok(Err(e)) => format!("64 MiB SELECT through the router failed: {e}"),
        Err(_) => "64 MiB SELECT through the router: no end within 120 s".to_owned(),
    }
}
