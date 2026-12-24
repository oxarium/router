//! Attacks on the router's memory (fleet-protocol.md "The routers bound themselves"), each against
//! a fresh router in a container with its real limit (`--memory-mb`), while a normal client of
//! another database, from another address, must stay served:
//!
//! - `cost`: what one connection costs, authenticated and idle, and before it authenticates;
//! - `bind`: 16 sessions of one tenant send 64 MiB `Bind`s at once;
//! - `announce`: messages announced (8 and 64 MiB `Parse`, 64 MiB `Bind`) and sent a byte at a time;
//! - `unauth`: 20 000 connections of one address that never authenticate;
//! - `data-flood`: 5 000 connections on the `data` listener that never send a preamble, half of
//!   them after a TLS handshake with an `oxa-data` certificate;
//! - and what is held while a server or a client does not read ([`held`]).
//!
//! The attacker connects from 127.0.0.1 (`cost`: 127.0.1.x), the normal client from 127.0.0.2.
//! The test process needs about 25 000 file descriptors (`ulimit -n 65536`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use oxarium_router_testkit::pgraw;
use oxarium_router_testkit::routes::{DbSpec, Keys};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_postgres::NoTls;

use super::{Args, Memory, Stack};

mod held;

const ATTACKER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
/// A normal client's connect, login and queries take at most this long.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_EVERY: Duration = Duration::from_millis(250);
/// The router's largest client message (`OXARIUM_ROUTER_MAX_MESSAGE_BYTES`), less some room.
const LARGE: usize = (64 << 20) - 1024;
const MIB: f64 = 1_048_576.0;

/// Runs the scenarios of `--scenario` (comma separated, default all); false if one failed.
pub async fn run(args: &Args) -> bool {
    let all = [
        "cost",
        "bind",
        "announce",
        "unauth",
        "data-flood",
        "syncs",
        "behind",
        "parse-behind",
        "bind-prepared",
        "definitions",
        "unread",
        "search-path",
        "names",
        "waiting",
        "unanswered",
        "left",
        "stalled",
    ];
    let scenarios: Vec<String> = match args.string("scenario").as_deref() {
        None | Some("all") => all.iter().map(|s| (*s).to_owned()).collect(),
        Some(list) => list.split(',').map(str::to_owned).collect(),
    };
    let seconds = Duration::from_secs(args.get("seconds", 30u64));
    let limit_mb: u64 = args.get("memory-mb", 0u64) + args.get("kernel-mb", 0u64);
    let mut passed = true;
    for name in scenarios {
        let mut stack = Stack::start(args, &["-c", "max_connections=200"]).await;
        let (victim, victim_pw) = stack.database(5);
        // The attackers' databases let many clients in: the caps under test are the router's.
        // stalled: a server connection for each of its 64 clients.
        let pool = if name == "stalled" { 16 } else { 5 };
        let targets: Vec<DbSpec> = (0..5)
            .map(|_| {
                let (mut t, _) = stack.database(pool);
                t.max_clients = 5_000;
                t
            })
            .collect();
        let target = targets[0].clone();
        let g = stack.cp.update(|all| {
            all.push(victim.clone());
            all.extend(targets.iter().cloned());
        });
        stack.wait_generation(g).await;
        let addr = stack.router_pg;
        let user = format!("app.{}", target.db_ref);
        let keys = target.logins.iter().find(|l| l.user == "app").map(|l| l.keys.clone()).expect("app login");
        let tenants: Vec<Arc<held::Tenant>> = targets
            .iter()
            .map(|t| {
                let keys = t.logins.iter().find(|l| l.user == "app").map(|l| l.keys.clone()).expect("app login");
                Arc::new(held::Tenant { user: format!("app.{}", t.db_ref), keys })
            })
            .collect();
        // The cgroup goes with a container that dies: its peak is sampled meanwhile.
        // The largest anon and sock seen, and the peak of a container that dies with its cgroup.
        let seen = Arc::new(std::sync::Mutex::new(Memory::default()));
        let peak = Arc::new(std::sync::Mutex::new(Peak::default()));
        let sampler = stack.cgroup().map(|dir| {
            let (seen, peak) = (seen.clone(), peak.clone());
            tokio::spawn(async move {
                while let Some(m) = Memory::of(&dir) {
                    {
                        let tcp = tcp_mem_pages();
                        let mut p = peak.lock().unwrap();
                        p.tcp_pages_most = p.tcp_pages_most.max(tcp);
                        if m.current > p.current {
                            (p.current, p.at, p.tcp_pages) = (m.current, Some(Instant::now()), tcp);
                        }
                    }
                    {
                        let mut s = seen.lock().unwrap();
                        *s = Memory {
                            current: m.current,
                            peak: s.peak.max(m.peak),
                            oom_kills: m.oom_kills,
                            anon: s.anon.max(m.anon),
                            sock: s.sock.max(m.sock),
                        };
                    }
                    // Every 20 ms: a router killed by its socket buffers dies within a second.
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
        });
        let probe = tokio::spawn(probes(addr, victim.clone(), victim_pw.clone(), name != "unauth", seconds));
        let started = Instant::now();
        let note = match name.as_str() {
            "cost" => cost(&stack, &target, &keys).await,
            "bind" => bind(addr, &user, &keys, started + seconds).await,
            "announce" => announce(addr, &user, &keys, started + seconds).await,
            "unauth" => unauth(addr, &user, started + seconds).await,
            "data-flood" => data_flood(&stack, started + seconds, args.get("memory-mb", 0u64)).await,
            "syncs" => held::syncs(addr, tenants[0].clone(), started + seconds).await,
            "behind" => held::behind(addr, tenants[0].clone(), started + seconds).await,
            "parse-behind" => held::parse_behind(addr, tenants[0].clone(), started + seconds).await,
            "bind-prepared" => held::bind_prepared(addr, tenants[0].clone(), started + seconds).await,
            "definitions" => held::definitions(addr, tenants[0].clone(), tenants[1].clone(), started + seconds).await,
            "unread" => held::unread(addr, tenants[..4].to_vec(), started + seconds).await,
            "search-path" => held::search_path(addr, tenants[0].clone(), started + seconds).await,
            "names" => held::names(addr, tenants[0].clone(), started + seconds).await,
            "waiting" => held::waiting(addr, tenants[0].clone(), started + seconds).await,
            "unanswered" => held::unanswered(addr, tenants[0].clone(), started + seconds).await,
            "left" => held::left_behind(addr, tenants.clone(), started + seconds).await,
            "stalled" => held::stalled(addr, tenants[..4].to_vec(), started + seconds).await,
            "select-speed" => held::select_speed(addr, tenants[0].clone()).await,
            other => {
                eprintln!("unknown scenario {other}");
                passed = false;
                String::new()
            }
        };
        let probes = probe.await.unwrap_or_default();
        let alive = stack.alive() && stack.health().await.is_some();
        if let Some(s) = sampler {
            s.abort();
        }
        let seen = *seen.lock().unwrap();
        let memory = match stack.memory() {
            Some(m) => {
                Memory { peak: m.peak.max(seen.peak), anon: m.anon.max(seen.anon), sock: m.sock.max(seen.sock), ..m }
            }
            None => seen,
        };
        // Every slot of every pool idle or attached to a session (a connection being opened may
        // still be on its way for a moment): a lost slot never comes back.
        let mut lost = None;
        if alive {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let n = stack.health().await.and_then(|h| h["pool_slots_unaccounted"].as_u64());
                lost = n;
                if n == Some(0) || Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        let note = if alive { note } else { format!("{note} | ended: {}", stack.ended().unwrap_or_default()) };
        let note = match lost {
            Some(0) | None => note,
            Some(n) => format!("{note} | pool slots lost: {n}"),
        };
        let ok = probes.failed.is_empty()
            && probes.ok > 0
            && alive
            && memory.oom_kills == 0
            && lost.unwrap_or(0) == 0
            && !note.contains("(OVER its cap");
        passed &= ok;
        let peak = *peak.lock().unwrap();
        let near = peak.at.and_then(|at| probes.p99_near(at)).map_or("-".to_owned(), |p| format!("{p:.0} ms"));
        let note = format!(
            "at the peak: machine TCP mem {} pages ({} at most), normal client p99 {near} | {note}",
            peak.tcp_pages, peak.tcp_pages_most
        );
        report(&name, ok, &probes, alive, memory, limit_mb, &note);
        stack.stop().await;
    }
    passed
}

fn report(name: &str, ok: bool, p: &Probes, alive: bool, m: Memory, limit_mb: u64, note: &str) {
    let mut lat = p.latencies_ms.clone();
    lat.sort_by(f64::total_cmp);
    println!(
        "attack {name}: {} | normal client {} ok, {} failed, p50 {:.0} ms, p99 {:.0} ms | router {} , peak {:.1} of {limit_mb} MiB (anon {:.1}, sock {:.1}), oom kills {} | {note}",
        if ok { "PASS" } else { "FAIL" },
        p.ok,
        p.failed.len(),
        super::percentile(&lat, 0.50),
        super::percentile(&lat, 0.99),
        if alive { "alive" } else { "DEAD" },
        m.peak as f64 / MIB,
        m.anon as f64 / MIB,
        m.sock as f64 / MIB,
        m.oom_kills,
    );
    for f in p.failed.iter().take(5) {
        println!("  normal client failed: {f}");
    }
}

#[derive(Default)]
struct Probes {
    ok: u64,
    failed: Vec<String>,
    latencies_ms: Vec<f64>,
    /// When each of `latencies_ms` was measured.
    at: Vec<Instant>,
}

impl Probes {
    /// The p99 of the probes within 2 s of `when`.
    fn p99_near(&self, when: Instant) -> Option<f64> {
        let mut near: Vec<f64> = self
            .at
            .iter()
            .zip(&self.latencies_ms)
            .filter(|(t, _)| {
                let (a, b) = (**t, when);
                a.max(b) - a.min(b) <= Duration::from_secs(2)
            })
            .map(|(_, l)| *l)
            .collect();
        near.sort_by(f64::total_cmp);
        (!near.is_empty()).then(|| super::percentile(&near, 0.99))
    }
}

/// The `mem` of the TCP line of `/proc/net/sockstat`: the machine's TCP buffers in pages, what
/// `net.ipv4.tcp_mem` bounds.
fn tcp_mem_pages() -> u64 {
    let stat = std::fs::read_to_string("/proc/net/sockstat").unwrap_or_default();
    let line = stat.lines().find(|l| l.starts_with("TCP:")).unwrap_or_default();
    let mut words = line.split_whitespace();
    while let Some(w) = words.next() {
        if w == "mem" {
            return words.next().and_then(|v| v.parse().ok()).unwrap_or(0);
        }
    }
    0
}

/// When the router's memory was highest, and the machine's TCP memory then and at most.
#[derive(Clone, Copy, Default)]
struct Peak {
    current: u64,
    at: Option<Instant>,
    tcp_pages: u64,
    tcp_pages_most: u64,
}

/// A normal client of another database, from another address: connects, logs in, `SELECT 1`
/// and (`large`) a 256 KiB `Bind` and a 256 KiB `Parse`, every 250 ms.
async fn probes(addr: SocketAddr, db: DbSpec, pw: String, large: bool, during: Duration) -> Probes {
    let mut out = Probes::default();
    let end = Instant::now() + during;
    // Let the attack start first.
    tokio::time::sleep(Duration::from_secs(2)).await;
    while Instant::now() < end {
        let t = Instant::now();
        match tokio::time::timeout(PROBE_TIMEOUT, probe(addr, &db, &pw, large)).await {
            Ok(Ok(())) => {
                out.ok += 1;
                out.latencies_ms.push(t.elapsed().as_secs_f64() * 1000.0);
                out.at.push(t);
            }
            Ok(Err(e)) => out.failed.push(format!("after {:.1} s: {e}", t.elapsed().as_secs_f64())),
            Err(_) => out.failed.push(format!("no answer within {} s", PROBE_TIMEOUT.as_secs())),
        }
        tokio::time::sleep(PROBE_EVERY).await;
    }
    out
}

/// A Postgres error with its code.
fn pg(e: &tokio_postgres::Error) -> String {
    match e.as_db_error() {
        Some(d) => format!("{} {}", d.code().code(), d.message()),
        None => e.to_string(),
    }
}

async fn probe(addr: SocketAddr, db: &DbSpec, pw: &str, large: bool) -> Result<(), String> {
    let s = pgraw::connect_from(CLIENT, addr).await.map_err(|e| format!("connect: {e}"))?;
    let mut c = tokio_postgres::Config::new();
    c.user(format!("app.{}", db.db_ref)).password(pw).dbname("main");
    let (client, conn) = c.connect_raw(s, NoTls).await.map_err(|e| format!("login: {}", pg(&e)))?;
    let task = tokio::spawn(conn);
    client.simple_query("SELECT 1").await.map_err(|e| format!("SELECT 1: {}", pg(&e)))?;
    if large {
        let text = "x".repeat(256 << 10);
        let row =
            client.query_one("SELECT length($1::text)", &[&text]).await.map_err(|e| format!("Bind: {}", pg(&e)))?;
        if usize::try_from(row.get::<_, i32>(0)).ok() != Some(text.len()) {
            return Err("Bind: wrong length".into());
        }
        let q = format!("SELECT length('{text}')");
        client.query_one(q.as_str(), &[]).await.map_err(|e| format!("Parse: {}", pg(&e)))?;
    }
    drop(client);
    let _ = task.await;
    Ok(())
}

/// Time to the end of the attack, and 10 s more for its last round.
fn left(end: Instant) -> Duration {
    end.saturating_duration_since(Instant::now()) + Duration::from_secs(10)
}

async fn session(addr: SocketAddr, user: &str, keys: &Keys) -> Result<tokio::net::TcpStream, String> {
    let mut s = pgraw::connect_from(ATTACKER, addr).await.map_err(|e| format!("connect: {e}"))?;
    pgraw::login(&mut s, user, keys).await?;
    Ok(s)
}

/// Writes `len` zero bytes in 1 MiB pieces.
async fn zeros(s: &mut tokio::net::TcpStream, len: usize) -> std::io::Result<()> {
    let chunk = vec![0u8; 1 << 20];
    let mut left = len;
    while left > 0 {
        let n = left.min(chunk.len());
        s.write_all(&chunk[..n]).await?;
        left -= n;
    }
    Ok(())
}

/// 16 sessions of one tenant send 64 MiB `Bind`s at once, again and again.
async fn bind(addr: SocketAddr, user: &str, keys: &Keys, end: Instant) -> String {
    let done = Arc::new(AtomicU64::new(0));
    let refused = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let (user, keys, done, refused) = (user.to_owned(), keys.clone(), done.clone(), refused.clone());
        tasks.push(tokio::spawn(async move {
            while Instant::now() < end {
                let round = async {
                    let mut s = session(addr, &user, &keys).await?;
                    let w = |e: std::io::Error| format!("write: {e}");
                    s.write_all(&pgraw::parse("a", "SELECT length($1::bytea)")).await.map_err(w)?;
                    s.write_all(&pgraw::bind_head("", "a", LARGE - 256)).await.map_err(w)?;
                    zeros(&mut s, LARGE - 256).await.map_err(w)?;
                    s.write_all(&pgraw::bind_tail()).await.map_err(w)?;
                    s.write_all(&pgraw::execute_sync()).await.map_err(w)?;
                    pgraw::until_ready(&mut s, Duration::from_secs(60)).await
                };
                // A router that never reads the rest (waiting for budget) must not hang the test.
                match tokio::time::timeout(left(end), round).await {
                    Ok(Ok(None)) => done.fetch_add(1, Ordering::Relaxed),
                    _ => refused.fetch_add(1, Ordering::Relaxed),
                };
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    format!(
        "64 MiB Binds answered {}, refused or failed {}",
        done.load(Ordering::Relaxed),
        refused.load(Ordering::Relaxed)
    )
}

/// Messages announced and then sent a byte every 5 s: 32 × 8 MiB `Parse`, 32 × 64 MiB `Parse`,
/// 16 × 64 MiB `Bind`. A session the router ends is opened again.
async fn announce(addr: SocketAddr, user: &str, keys: &Keys, end: Instant) -> String {
    let ended = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for i in 0..80 {
        let (user, keys, ended) = (user.to_owned(), keys.clone(), ended.clone());
        tasks.push(tokio::spawn(async move {
            while Instant::now() < end {
                let round = async {
                    let mut s = session(addr, &user, &keys).await?;
                    let w = |e: std::io::Error| format!("write: {e}");
                    let head = match i {
                        0..32 => pgraw::announce(b'P', 8 << 20),
                        32..64 => pgraw::announce(b'P', LARGE),
                        _ => {
                            s.write_all(&pgraw::parse("a", "SELECT length($1::bytea)")).await.map_err(w)?;
                            pgraw::bind_head("", "a", LARGE - 256)
                        }
                    };
                    s.write_all(&head).await.map_err(w)?;
                    while Instant::now() < end {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        s.write_all(b"x").await.map_err(w)?;
                    }
                    Ok::<(), String>(())
                };
                if !matches!(tokio::time::timeout(left(end), round).await, Ok(Ok(()))) {
                    ended.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    format!("announcing sessions ended by the router: {}", ended.load(Ordering::Relaxed))
}

/// 20 000 connections of one address that never authenticate (half send nothing, half a startup
/// message and then nothing); a closed one is opened again.
async fn unauth(addr: SocketAddr, user: &str, end: Instant) -> String {
    let open = Arc::new(AtomicU64::new(0));
    let most = Arc::new(AtomicU64::new(0));
    let opened = Arc::new(AtomicU64::new(0));
    let startup = Arc::new(pgraw::startup(user, "main"));
    let mut tasks = Vec::new();
    for i in 0..20_000u32 {
        let (open, most, opened, startup) = (open.clone(), most.clone(), opened.clone(), startup.clone());
        tasks.push(tokio::spawn(async move {
            // Spread the first connects over a second.
            tokio::time::sleep(Duration::from_micros(u64::from(i) * 50)).await;
            while Instant::now() < end {
                let Ok(mut s) = pgraw::connect_from(ATTACKER, addr).await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                opened.fetch_add(1, Ordering::Relaxed);
                let n = open.fetch_add(1, Ordering::Relaxed) + 1;
                most.fetch_max(n, Ordering::Relaxed);
                if i % 2 == 1 {
                    let _ = s.write_all(&startup).await;
                }
                let mut buf = [0u8; 256];
                let left = end.saturating_duration_since(Instant::now());
                let _ = tokio::time::timeout(left, async { while matches!(s.read(&mut buf).await, Ok(n) if n > 0) {} })
                    .await;
                open.fetch_sub(1, Ordering::Relaxed);
                // Closed (refused, or the authentication timeout): again in a while. Without a
                // pause this is a SYN flood, which no cap of the router's can answer.
                tokio::time::sleep(Duration::from_millis(5_000 + u64::from(i % 1_000))).await;
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    format!(
        "attacker connections opened {}, open at most {}",
        opened.load(Ordering::Relaxed),
        most.load(Ordering::Relaxed)
    )
}

/// `data-flood`: 5 000 connections on the `data` listener that never send a preamble (half of
/// them after a TLS handshake with an `oxa-data` certificate, the expensive part), each again 5 s
/// after it was closed, while the normal client is served on `pg`. The listener has its own cap
/// (a sixteenth of the limit at 20 KiB), so `pg` keeps its place and the router its memory.
async fn data_flood(stack: &super::Stack, end: Instant, memory_mb: u64) -> String {
    use oxarium_router_testkit::pki::{Eku, ROUTER_DNS};
    let leaf = stack.pki.leaf(
        "oxa-data",
        &["urn:oxarium:service:data:0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"],
        &[],
        &[],
        &[Eku::Client],
    );
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(stack.pki.roots())
        .with_client_auth_cert(leaf.chain(), leaf.key())
        .expect("client certificate");
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config));
    let addr = stack.router_data;
    let (open, most, opened, handshakes) = (
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicU64::new(0)),
    );
    let kept = Arc::new(AtomicU64::new(0));
    let watcher = {
        let (kept, health) = (kept.clone(), stack.router_health);
        tokio::spawn(async move {
            while Instant::now() < end {
                if let Some(n) = super::health_at(health).await.and_then(|h| h["data_connections"].as_u64()) {
                    kept.fetch_max(n, Ordering::Relaxed);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
    };
    let mut tasks = Vec::new();
    for i in 0..5_000u32 {
        let (open, most, opened, handshakes, tls) =
            (open.clone(), most.clone(), opened.clone(), handshakes.clone(), tls.clone());
        tasks.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_micros(u64::from(i) * 200)).await;
            while Instant::now() < end {
                let Ok(s) = pgraw::connect_from(ATTACKER, addr).await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                opened.fetch_add(1, Ordering::Relaxed);
                let n = open.fetch_add(1, Ordering::Relaxed) + 1;
                most.fetch_max(n, Ordering::Relaxed);
                let left = end.saturating_duration_since(Instant::now());
                let mut buf = [0u8; 256];
                if i % 2 == 1 {
                    let name = rustls_pki_types::ServerName::try_from(ROUTER_DNS).expect("name");
                    if let Ok(Ok(mut t)) = tokio::time::timeout(left, tls.connect(name, s)).await {
                        handshakes.fetch_add(1, Ordering::Relaxed);
                        let left = end.saturating_duration_since(Instant::now());
                        let _ = tokio::time::timeout(left, async {
                            while matches!(t.read(&mut buf).await, Ok(n) if n > 0) {}
                        })
                        .await;
                    }
                } else {
                    let mut s = s;
                    let _ =
                        tokio::time::timeout(left, async { while matches!(s.read(&mut buf).await, Ok(n) if n > 0) {} })
                            .await;
                }
                open.fetch_sub(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(5_000 + u64::from(i % 1_000))).await;
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    watcher.abort();
    let cap = if memory_mb > 0 { ((memory_mb << 20) / 16 / (20 << 10)).max(64) } else { 0 };
    let kept = kept.load(Ordering::Relaxed);
    format!(
        "data connections opened {}, open at most {}, TLS handshakes {}, kept by the router at most {kept}{}",
        opened.load(Ordering::Relaxed),
        most.load(Ordering::Relaxed),
        handshakes.load(Ordering::Relaxed),
        if cap > 0 && kept > cap { format!(" (OVER its cap of {cap})") } else { format!(" (cap {cap})") },
    )
}

/// What one connection costs: 200 authenticated idle connections (after one query each), then
/// 200 that sent a startup message and nothing more, from 200 addresses (within the caps at 128
/// MiB and within what a machine of 1 GB lets the router take, 650).
async fn cost(stack: &Stack, target: &DbSpec, keys: &Keys) -> String {
    const N: usize = 200;
    let settle = || tokio::time::sleep(Duration::from_secs(3));
    let current = || stack.memory().map_or(0, |m| m.current);
    settle().await;
    let base = current();
    let user = format!("app.{}", target.db_ref);
    let from = |i: usize| IpAddr::V4(Ipv4Addr::new(127, 0, 1, (i % 200) as u8 + 1));
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    let mut tasks = Vec::new();
    for i in 0..N {
        let (user, keys, sem, addr) = (user.clone(), keys.clone(), sem.clone(), stack.router_pg);
        tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            let mut s = pgraw::connect_from(from(i), addr).await.ok()?;
            pgraw::login(&mut s, &user, &keys).await.ok()?;
            s.write_all(&pgraw::message(b'Q', b"SELECT 1\0")).await.ok()?;
            pgraw::until_ready(&mut s, Duration::from_secs(10)).await.ok()?;
            Some(s)
        }));
    }
    let mut held = Vec::new();
    for t in tasks {
        held.extend(t.await.ok().flatten());
    }
    settle().await;
    let authenticated = current();
    // 8 KiB of a Query in each (all but its last byte): what a connection holds without a share.
    let mut partial = pgraw::message(b'Q', format!("SELECT 1 /* {} */\0", "p".repeat(8192 - 20)).as_bytes());
    partial.truncate(8191);
    let mut filled = 0;
    for s in &mut held {
        if s.write_all(&partial).await.is_ok() {
            filled += 1;
        }
    }
    settle().await;
    let with_input = current();
    let startup = pgraw::startup(&user, "main");
    let mut waiting = Vec::new();
    for i in 0..N {
        if let Ok(mut s) = pgraw::connect_from(from(i + 7), stack.router_pg).await
            && s.write_all(&startup).await.is_ok()
        {
            waiting.push(s);
        }
    }
    // Within the router's authentication timeout (10 s).
    tokio::time::sleep(Duration::from_secs(2)).await;
    let unauthenticated = current().saturating_sub(with_input.saturating_sub(authenticated));
    let kib = |delta: u64, n: usize| delta as f64 / 1024.0 / n.max(1) as f64;
    format!(
        "per connection: {:.1} KiB authenticated and idle ({} held), {:.1} KiB more with 8 KiB of a message in ({filled}), {:.1} KiB waiting for authentication ({}); base {:.1} MiB",
        kib(authenticated.saturating_sub(base), held.len()),
        held.len(),
        kib(with_input.saturating_sub(authenticated), filled),
        kib(unauthenticated.saturating_sub(authenticated), waiting.len()),
        waiting.len(),
        base as f64 / MIB,
    )
}
