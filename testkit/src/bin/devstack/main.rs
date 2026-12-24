//! A local stack for benchmarks and client-compatibility scripts: a
//! Postgres 18 container, the test PKI, a fake control plane and the
//! `oxarium-router` binary as a child process.
//!
//! ```text
//! devstack serve   --router-bin PATH [--env-file FILE]   # run until Ctrl-C
//! devstack pgbench --router-bin PATH [--seconds 10] [--clients 10,60,600] [--pool-size 5] [--direct 1] [--jobs 4] [--scripts select,tpcb,insert16,insert60] [--modes simple,prepared] [--connect 1] [--pgbouncer PATH] [--router 1] [--scale 10] [--pg-in-memory 0] [--profile DIR] [--pg-cpus 0,1] [--bench-cpus 2,3] [--out DIR]
//! devstack idle    --router-bin PATH [--clients 5000] [--databases 100]
//! devstack wake    --router-bin PATH [--rounds 10] [--clients 20] [--delay-ms 400]
//! devstack attack  --router-bin PATH --memory-mb 128 [--kernel-mb 91] [--scenario all] [--seconds 30]
//! ```
//!
//! With `--memory-mb` the router runs in a container with that memory limit (no swap), as the
//! agent runs it; the binary must then be static (the release build). `--kernel-mb` is added to
//! the container's limit, not to the router's: the kernel's socket buffers are charged to the
//! container, and the node agent gives it the top of `net.ipv4.tcp_mem` for them.
//!
//! Everything it creates is named `oxarium-router-test-*` and removed on exit.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use oxarium_router_testkit::docker::{self, PG_IMAGE, PgContainer};
use oxarium_router_testkit::fakeagent::{FakeAgent, WakeFn, WakeReply};
use oxarium_router_testkit::fakecp::FakeCp;
use oxarium_router_testkit::pki::TestPki;
use oxarium_router_testkit::routes::{DbSpec, Keys, LoginSpec, UpstreamSpec, new_password, new_ref};
use tokio::process::{Child, Command};
use tokio_postgres::NoTls;

struct Args {
    cmd: String,
    flags: HashMap<String, String>,
}

impl Args {
    fn parse() -> Self {
        let mut it = std::env::args().skip(1);
        let cmd = it.next().unwrap_or_else(|| "serve".into());
        let mut flags = HashMap::new();
        while let Some(a) = it.next() {
            if let Some(name) = a.strip_prefix("--") {
                flags.insert(name.to_owned(), it.next().unwrap_or_default());
            }
        }
        Self { cmd, flags }
    }

    fn get<T: std::str::FromStr>(&self, name: &str, default: T) -> T {
        self.flags.get(name).and_then(|v| v.parse().ok()).unwrap_or(default)
    }

    fn string(&self, name: &str) -> Option<String> {
        self.flags.get(name).cloned()
    }
}

struct Stack {
    pg: PgContainer,
    pg_bridge: SocketAddr,
    pki: TestPki,
    cp: FakeCp,
    roles: Vec<(String, Keys)>,
    router: Child,
    /// The router's container (`--memory-mb`), else a child process.
    container: Option<String>,
    router_pg: SocketAddr,
    router_health: SocketAddr,
    router_control: SocketAddr,
    /// The `data` listener (`oxa-data`).
    router_data: SocketAddr,
    dir: PathBuf,
}

/// Waits until the router answers `/healthz`; false if it exits or takes
/// longer than 15 s.
async fn wait_health(router: &mut Child, addr: SocketAddr) -> bool {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if health_at(addr).await.is_some() {
            return true;
        }
        if !matches!(router.try_wait(), Ok(None)) {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

async fn health_at(addr: SocketAddr) -> Option<serde_json::Value> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.ok()?;
    s.write_all(b"GET /healthz HTTP/1.1\r\nhost: x\r\n\r\n").await.ok()?;
    let mut buf = String::new();
    s.read_to_string(&mut buf).await.ok()?;
    let body = buf.split("\r\n\r\n").nth(1)?;
    serde_json::from_str(body).ok()
}

/// The router child, killed on Ctrl-C and on panic (the release profile
/// aborts on panic, so `kill_on_drop` would not run).
static ROUTER_PID: AtomicU32 = AtomicU32::new(0);

fn kill_router() {
    let pid = ROUTER_PID.swap(0, Ordering::SeqCst);
    if pid != 0 {
        let _ = std::process::Command::new("kill").arg(pid.to_string()).status();
    }
}

/// utime + stime of a process, in clock ticks.
fn proc_ticks(pid: u32) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let after = stat.rsplit_once(')').map(|(_, a)| a).unwrap_or("");
    let f: Vec<&str> = after.split_whitespace().collect();
    f.get(11).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)
        + f.get(12).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)
}

fn free_port() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

impl Stack {
    async fn start(args: &Args, pg_args: &[&str]) -> Self {
        let router_bin = args.string("router-bin").expect("--router-bin PATH");
        eprintln!("starting Postgres 18…");
        // `--pg-in-memory 1`: its files in a tmpfs, so that two runs differ by the router and not
        // by what the disk was doing.
        let files: &[&str] =
            if args.get("pg-in-memory", 0u32) == 1 { &["--tmpfs", "/var/lib/postgresql:rw,size=6g"] } else { &[] };
        let pg = PgContainer::start_with(files, pg_args).await.unwrap();
        let pg_bridge = pg.bridge_addr().await.unwrap();
        let mut roles = Vec::new();
        for r in ["app", "migration", "readonly"] {
            let keys = Keys::derive(&new_password(), 4096);
            pg.create_role(r, &keys, "").await.unwrap();
            roles.push((r.to_owned(), keys));
        }
        pg.psql("GRANT CREATE, USAGE ON SCHEMA public TO app, migration").await.unwrap();
        let pki = TestPki::new();
        let cp = FakeCp::start(&pki).await;
        let dir = std::env::temp_dir().join(format!("oxarium-router-devstack-{}", std::process::id()));
        pki.write_identity(&dir.join("identity"), &pki.service("devstack-router"));
        // Free ports are picked before the router binds them, so another
        // process may take one in between: retry with new ports.
        let memory_mb: Option<u64> = args.string("memory-mb").and_then(|m| m.parse().ok());
        let kernel_mb: u64 = args.get("kernel-mb", 0u64);
        let container = memory_mb.map(|_| format!("{}{}-router", docker::NAME_PREFIX, std::process::id()));
        let mut attempt = 0;
        let (router, router_pg, router_control, router_data, router_health) = loop {
            attempt += 1;
            let (router_pg, router_control, router_data, router_health) =
                (free_port(), free_port(), free_port(), free_port());
            let mut env: Vec<(String, String)> = vec![
                ("OXARIUM_NODE_ID".into(), "node-1".into()),
                ("OXARIUM_INSTANCE_ID".into(), "devstack-router".into()),
                ("OXARIUM_CONTROL_PLANE_URL".into(), cp.url()),
                ("OXARIUM_IDENTITY_DIR".into(), dir.join("identity").display().to_string()),
                ("OXARIUM_ROUTER_PG_LISTEN".into(), router_pg.to_string()),
                ("OXARIUM_ROUTER_CONTROL_LISTEN".into(), router_control.to_string()),
                ("OXARIUM_ROUTER_DATA_LISTEN".into(), router_data.to_string()),
                ("OXARIUM_ROUTER_HEALTH_LISTEN".into(), router_health.to_string()),
                ("OXARIUM_ROUTER_LOG".into(), args.string("router-log").unwrap_or_else(|| "warn".into())),
                ("OXARIUM_ROUTER_LOG_FORMAT".into(), "text".into()),
            ];
            env.extend(args.string("router-threads").map(|t| ("OXARIUM_ROUTER_WORKER_THREADS".into(), t)));
            // As the control plane tells it (router_spec): the limit it must stay under.
            env.extend(memory_mb.map(|m| ("OXARIUM_ROUTER_MEMORY_BYTES".into(), (m << 20).to_string())));
            let mut command = match (&container, memory_mb) {
                (Some(name), Some(mb)) => {
                    let _ = docker::docker(&["rm", "-f", name]).await;
                    let bin = std::fs::canonicalize(&router_bin).unwrap().display().to_string();
                    let d = dir.display().to_string();
                    let mut c = Command::new("docker");
                    // Not --rm: how it ended is read after it ended (stop removes it).
                    c.args(["run", "--name", name, "--network", "host", "--label", "oxarium-router-test=1"])
                        .args([
                            "--memory",
                            &format!("{}m", mb + kernel_mb),
                            "--memory-swap",
                            &format!("{}m", mb + kernel_mb),
                        ])
                        .args(["--ulimit", "nofile=65536:65536", "--user", &format!("{}:{}", host_uid(), host_gid())])
                        .args(["-v", &format!("{bin}:/oxarium-router:ro"), "-v", &format!("{d}:{d}:ro")])
                        .args(["--entrypoint", "/oxarium-router"]);
                    for (k, v) in &env {
                        c.args(["-e", &format!("{k}={v}")]);
                    }
                    c.args([PG_IMAGE, "serve"]);
                    c
                }
                _ => {
                    let mut c = Command::new(&router_bin);
                    c.arg("serve").env_clear().envs(env);
                    c
                }
            };
            let mut router = command.stdin(Stdio::null()).kill_on_drop(true).spawn().unwrap();
            ROUTER_PID.store(router.id().unwrap_or(0), Ordering::SeqCst);
            if wait_health(&mut router, router_health).await {
                break (router, router_pg, router_control, router_data, router_health);
            }
            ROUTER_PID.store(0, Ordering::SeqCst);
            let _ = router.kill().await;
            assert!(attempt < 5, "router did not become healthy");
            eprintln!("router did not start (attempt {attempt}); retrying with other ports");
        };
        Self {
            pg,
            pg_bridge,
            pki,
            cp,
            roles,
            router,
            container,
            router_pg,
            router_health,
            router_control,
            router_data,
            dir,
        }
    }

    async fn health(&self) -> Option<serde_json::Value> {
        health_at(self.router_health).await
    }

    /// Waits until the router serves routes generation `g`.
    async fn wait_generation(&self, g: u64) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if self.health().await.and_then(|h| h["routes_generation"].as_u64()).is_some_and(|x| x >= g) {
                return;
            }
            assert!(Instant::now() < deadline, "router did not apply generation {g}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn database(&self, pool_size: u32) -> (DbSpec, String) {
        let pw = new_password();
        let logins = vec![
            LoginSpec {
                user: "app".into(),
                role: "app".into(),
                mode: "transaction",
                keys: Keys::derive(&pw, 4096),
                expires_at: None,
            },
            LoginSpec {
                user: "migration".into(),
                role: "migration".into(),
                mode: "session",
                keys: Keys::derive(&pw, 4096),
                expires_at: None,
            },
        ];
        let spec = DbSpec {
            db_ref: new_ref(),
            status: "ready",
            upstream: Some(UpstreamSpec {
                instance_id: format!("inst-{}", new_ref()),
                node_id: "node-1".into(),
                addr: self.pg_bridge,
                wake_url: None,
            }),
            pool_size,
            max_clients: 200,
            data_pool: 0,
            roles: self.roles.clone(),
            logins,
            role_server_keys: true,
            traffic: None,
            previous_roles: Vec::new(),
            previous_logins: Vec::new(),
        };
        (spec, pw)
    }

    fn rss_kb(&self) -> u64 {
        if self.container.is_some() {
            return self.memory().map_or(0, |m| m.current >> 10);
        }
        let pid = self.router.id().unwrap_or(0);
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        status
            .lines()
            .find_map(|l| l.strip_prefix("VmRSS:"))
            .and_then(|v| v.split_whitespace().next()?.parse().ok())
            .unwrap_or(0)
    }

    /// utime + stime of the router, in clock ticks.
    fn cpu_ticks(&self) -> u64 {
        proc_ticks(self.router.id().unwrap_or(0))
    }

    /// The memory of the router's container (cgroup v2, systemd or cgroupfs driver).
    fn memory(&self) -> Option<Memory> {
        Memory::of(&self.cgroup()?)
    }

    /// The cgroup directory of the router's container.
    fn cgroup(&self) -> Option<String> {
        let name = self.container.as_ref()?;
        let out = std::process::Command::new("docker").args(["inspect", "-f", "{{.Id}}", name]).output().ok()?;
        let id = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        let dirs = [format!("/sys/fs/cgroup/system.slice/docker-{id}.scope"), format!("/sys/fs/cgroup/docker/{id}")];
        dirs.into_iter().find(|d| std::path::Path::new(d).join("memory.current").exists())
    }

    /// How the router's container ended (`docker inspect`).
    fn ended(&self) -> Option<String> {
        let name = self.container.as_ref()?;
        let out = std::process::Command::new("docker")
            .args(["inspect", "-f", "exit code {{.State.ExitCode}}, OOM-killed {{.State.OOMKilled}}", name])
            .output()
            .ok()?;
        Some(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    /// Whether the router process (or its container) still runs.
    fn alive(&mut self) -> bool {
        matches!(self.router.try_wait(), Ok(None))
    }

    async fn stop(mut self) {
        ROUTER_PID.store(0, Ordering::SeqCst);
        if let Some(name) = &self.container {
            let _ = docker::docker(&["rm", "-f", name]).await;
        }
        let _ = self.router.kill().await;
        let _ = std::fs::remove_dir_all(&self.dir);
        self.pg.remove().await;
    }
}

/// A container's memory, in bytes.
#[derive(Clone, Copy, Debug, Default)]
struct Memory {
    current: u64,
    peak: u64,
    oom_kills: u64,
    /// `anon` and `sock` of `memory.stat`: the process's own memory and the kernel's socket
    /// buffers charged to the container (in a sample of the peaks: the largest seen).
    anon: u64,
    sock: u64,
}

impl Memory {
    fn of(dir: &str) -> Option<Self> {
        let read = |f: &str| std::fs::read_to_string(format!("{dir}/{f}")).ok();
        let number = |f: &str| read(f).and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(0);
        let oom_kills = read("memory.events")?
            .lines()
            .find_map(|l| l.strip_prefix("oom_kill "))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        let stat = read("memory.stat").unwrap_or_default();
        let field = |name: &str| {
            stat.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(' ')?.trim().parse().ok()).unwrap_or(0)
        };
        Some(Self {
            current: number("memory.current"),
            peak: number("memory.peak"),
            oom_kills,
            anon: field("anon"),
            sock: field("sock"),
        })
    }
}

mod attack;

#[tokio::main]
async fn main() {
    oxarium_router_testkit::init_crypto();
    let args = Args::parse();
    let prefix = format!("{}{}-", docker::NAME_PREFIX, std::process::id());
    let p = prefix.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            kill_router();
            docker::remove_leftovers_sync(&p);
            std::process::exit(130);
        }
    });
    let p = prefix.clone();
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        kill_router();
        docker::remove_leftovers_sync(&p);
    }));
    match args.cmd.as_str() {
        "serve" => serve(&args).await,
        "pgbench" => pgbench(&args).await,
        "idle" => idle(&args).await,
        "wake" => wake(&args).await,
        "attack" => {
            if !attack::run(&args).await {
                docker::remove_leftovers_sync(&prefix);
                std::process::exit(1);
            }
        }
        other => eprintln!("unknown command {other}"),
    }
    docker::remove_leftovers_sync(&prefix);
}

/// Runs the stack until Ctrl-C and writes connection details as shell
/// variables to `--env-file`.
async fn serve(args: &Args) {
    let stack = Stack::start(args, &["-c", "max_connections=300"]).await;
    let (db, pw) = stack.database(args.get("pool-size", 5));
    stack.wait_generation(stack.cp.add(db.clone())).await;
    let vars = format!(
        "ROUTER_HOST=127.0.0.1\nROUTER_PORT={}\nDB_REF={}\nAPP_USER=app.{}\nMIGRATION_USER=migration.{}\nPASSWORD={}\nPG_BRIDGE={}\nPG_CONTAINER={}\nROUTER_PID={}\n",
        stack.router_pg.port(),
        db.db_ref,
        db.db_ref,
        db.db_ref,
        pw,
        stack.pg_bridge,
        stack.pg.name,
        stack.router.id().unwrap_or(0)
    );
    if let Some(file) = args.string("env-file") {
        std::fs::write(&file, &vars).unwrap();
    }
    print!("{vars}");
    let _ = (stack.router_control, stack.router_data, &stack.pki);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).unwrap();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    stack.stop().await;
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let i = ((p * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len()) - 1;
    sorted[i]
}

struct BenchResult {
    tps: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    failed: u64,
    /// Router CPU per transaction (router runs only).
    router_cpu_us: f64,
    /// CPUs pgbench itself kept busy (its container's CPU time over the run's time): near its
    /// share of the machine, pgbench is what limits the number.
    pgbench_cores: f64,
    /// CPUs Postgres kept busy during the run.
    pg_cores: f64,
}

/// Runs pgbench in the Postgres image on the host network; per-transaction
/// latencies come from `--log`.
#[allow(clippy::too_many_arguments)]
async fn run_pgbench(
    out: &std::path::Path,
    label: &str,
    conn: &str,
    extra: &[&str],
    seconds: u32,
    clients: u32,
    jobs: u32,
    opts: &BenchOpts,
) -> BenchResult {
    let dir = out.join(label);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let name = format!("{}{}-pgbench-{label}", docker::NAME_PREFIX, std::process::id());
    let mount = format!("{}:/out", dir.display());
    // The scripts of the insert workloads (written by `pgbench`).
    let scripts = format!("{}:/scripts:ro", out.join("scripts").display());
    let user = format!("{}:{}", host_uid(), host_gid());
    let t = seconds.to_string();
    let c = clients.to_string();
    let j = jobs.to_string();
    let mut a = vec![
        "run",
        "--rm",
        "--name",
        &name,
        "--network",
        "host",
        "--user",
        &user,
        "-v",
        &mount,
        "-v",
        &scripts,
        "-w",
        "/out",
    ];
    if let Some(cpus) = &opts.bench_cpus {
        a.extend(["--cpuset-cpus", cpus]);
    }
    // Its own CPU time from its container's cgroup, printed after the run.
    a.extend([
        PG_IMAGE,
        "sh",
        "-c",
        "pgbench \"$@\"; s=$?; grep usage_usec /sys/fs/cgroup/cpu.stat; exit $s",
        "pgbench",
        "-n",
        "-T",
        &t,
        "-c",
        &c,
        "-j",
        &j,
        "-l",
        "--log-prefix=/out/tx",
    ]);
    a.extend_from_slice(extra);
    a.push(conn);
    let pg_before = opts.pg_cpu_us().await;
    let started = Instant::now();
    // A run with aborted clients still counts: its summary is read, the aborted clients count as
    // failed, and the first distinct errors are shown.
    let run = Command::new("docker")
        .args(&a)
        .stdin(Stdio::null())
        .output()
        .await
        .unwrap_or_else(|e| panic!("pgbench {label}: docker: {e}"));
    let output = String::from_utf8_lossy(&run.stdout).into_owned();
    let errors = String::from_utf8_lossy(&run.stderr).into_owned();
    let aborted = errors.lines().filter(|l| l.contains("aborted in command")).count() as u64;
    if !run.status.success() {
        let mut seen: Vec<&str> = Vec::new();
        for l in errors.lines().filter(|l| l.contains("error:") && !l.contains("aborted in command")) {
            if seen.len() < 3 && !seen.contains(&l) {
                seen.push(l);
            }
        }
        eprintln!("pgbench {label}: exit {}, {aborted} clients aborted: {}", run.status, seen.join(" | "));
    }
    std::fs::write(dir.join("pgbench.err"), &errors).unwrap();
    let wall_us = started.elapsed().as_micros().max(1) as f64;
    let pg_cores = opts.pg_cpu_us().await.saturating_sub(pg_before) as f64 / wall_us;
    let pgbench_cores = output
        .lines()
        .find_map(|l| l.strip_prefix("usage_usec ")?.trim().parse::<f64>().ok())
        .map_or(0.0, |us| us / wall_us);
    std::fs::write(dir.join("pgbench.txt"), &output).unwrap();
    let tps = output
        .lines()
        .find(|l| l.starts_with("tps = "))
        .and_then(|l| l.trim_start_matches("tps = ").split_whitespace().next()?.parse().ok())
        .unwrap_or(0.0);
    let failed = output
        .lines()
        .find(|l| l.starts_with("number of failed transactions"))
        .and_then(|l| l.split(':').nth(1)?.split_whitespace().next()?.parse().ok())
        .unwrap_or(0);
    let mut lat = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap().flatten() {
        if entry.file_name().to_string_lossy().starts_with("tx") {
            for line in std::fs::read_to_string(entry.path()).unwrap_or_default().lines() {
                if let Some(us) = line.split_whitespace().nth(2).and_then(|v| v.parse::<f64>().ok()) {
                    lat.push(us / 1000.0);
                }
            }
        }
    }
    lat.sort_by(|a, b| a.partial_cmp(b).unwrap());
    BenchResult {
        tps,
        p50_ms: percentile(&lat, 0.50),
        p95_ms: percentile(&lat, 0.95),
        p99_ms: percentile(&lat, 0.99),
        failed: failed + aborted,
        router_cpu_us: 0.0,
        pgbench_cores,
        pg_cores,
    }
}

/// Where pgbench and Postgres run, and pgbench's threads.
struct BenchOpts {
    /// `--jobs`: pgbench's threads, at most one per client. `-M prepared` with the default
    /// script gets one per client always: pgbench prepares with `PQprepare`, which blocks its
    /// thread while that thread's other clients hold server connections in their transactions,
    /// and through a pool that waits until the pool's queue timeout.
    jobs: u32,
    /// `--bench-cpus`: pgbench's CPUs (`docker run --cpuset-cpus`).
    bench_cpus: Option<String>,
    /// The Postgres container, for its CPU time.
    pg: String,
}

impl BenchOpts {
    /// Postgres's CPU time so far (its container's `cpu.stat`), in µs.
    async fn pg_cpu_us(&self) -> u64 {
        docker::docker(&["exec", &self.pg, "grep", "usage_usec", "/sys/fs/cgroup/cpu.stat"])
            .await
            .ok()
            .and_then(|o| o.split_whitespace().nth(1)?.parse().ok())
            .unwrap_or(0)
    }
}

fn host_uid() -> String {
    std::env::var("UID_GID").ok().and_then(|v| v.split(':').next().map(str::to_owned)).unwrap_or_else(|| "1000".into())
}

fn host_gid() -> String {
    std::env::var("UID_GID").ok().and_then(|v| v.split(':').nth(1).map(str::to_owned)).unwrap_or_else(|| "1000".into())
}

/// pgbench against Postgres directly and through the router: the select-only and the default
/// (TPC-B-like) script, `-M simple` and `-M prepared`, for each of `--clients` (a list), and new
/// connections (`-C`, 10 clients). One run of each; the workflow alternates commits and takes
/// medians. Every result is one `bench` line: target, script, mode, clients, tps, p50, p95, p99
/// (ms), failed (transactions, and clients that aborted), router CPU per transaction (µs), CPUs busy with pgbench, CPUs busy with Postgres.
/// `--direct 0` leaves the direct runs out, `--router 0` those through the router; `--pg-cpus`,
/// `--bench-cpus` and `--jobs` place them.
async fn pgbench(args: &Args) {
    let seconds = args.get("seconds", 10u32);
    let clients: Vec<u32> = args
        .string("clients")
        .unwrap_or_else(|| "10,60,600".into())
        .split(',')
        .filter_map(|c| c.trim().parse().ok())
        .collect();
    let with_direct = args.get("direct", 1u32) == 1;
    let with_router = args.get("router", 1u32) == 1;
    let scale = args.get("scale", 10u32).to_string();
    let out = PathBuf::from(args.string("out").unwrap_or_else(|| "bench/out".into()));
    // Docker bind mounts need an absolute path.
    std::fs::create_dir_all(&out).unwrap();
    let out = std::fs::canonicalize(&out).unwrap();
    let most = clients.iter().copied().max().unwrap_or(10);
    let max_connections = format!("max_connections={}", most + 100);
    let stack = Stack::start(args, &["-c", &max_connections, "-c", "shared_buffers=128MB"]).await;
    // `--pg-cpus`: Postgres on these CPUs only, to size a pool for a machine of that many.
    if let Some(cpus) = args.string("pg-cpus") {
        docker::docker(&["update", "--cpuset-cpus", &cpus, &stack.pg.name]).await.unwrap();
    }
    let opts =
        BenchOpts { jobs: args.get("jobs", 4u32), bench_cpus: args.string("bench-cpus"), pg: stack.pg.name.clone() };
    let (mut db, pw) = stack.database(args.get("pool-size", 5));
    // The router's caps are under test here, not a database's number of clients.
    db.max_clients = most + 100;
    stack.wait_generation(stack.cp.add(db.clone())).await;
    let pg_pw = &stack.pg.superuser_password;
    let direct = format!("postgresql://postgres:{pg_pw}@{}/main", stack.pg_bridge);
    let routed = format!("postgresql://app.{}:{pw}@127.0.0.1:{}/main", db.db_ref, stack.router_pg.port());
    eprintln!("initialising pgbench (scale {scale})…");
    let init_name = format!("{}{}-pgbench-init", docker::NAME_PREFIX, std::process::id());
    docker::docker(&[
        "run",
        "--rm",
        "--name",
        &init_name,
        "--network",
        "host",
        PG_IMAGE,
        "pgbench",
        "-i",
        "-s",
        &scale,
        "-q",
        &direct,
    ])
    .await
    .unwrap();
    stack
        .pg
        .psql(
            "GRANT SELECT, INSERT, UPDATE ON pgbench_accounts, pgbench_branches, pgbench_tellers, pgbench_history TO app; \
             CREATE UNLOGGED TABLE IF NOT EXISTS bench_docs (body text); GRANT INSERT ON bench_docs TO app",
        )
        .await
        .unwrap();
    println!(
        "pgbench, {seconds} s per run, -j {} (one per client for -M prepared but select), scale {scale}, pool size {}, transaction mode; Postgres on CPUs {}, pgbench on {}",
        opts.jobs,
        db.pool_size,
        args.string("pg-cpus").unwrap_or_else(|| "all".into()),
        opts.bench_cpus.as_deref().unwrap_or("all")
    );
    let list = |name: &str, all: &str| -> Vec<String> {
        args.string(name).unwrap_or_else(|| all.into()).split(',').map(|s| s.trim().to_owned()).collect()
    };
    let scripts = list("scripts", "select,tpcb");
    let modes = list("modes", "simple,prepared");
    // Documents an app stores: half of the transactions one INSERT, half two in a transaction,
    // of 16 or 60 KiB each (both held whole by the router: above what passes without a share,
    // below what streams). The value is a pgbench variable: a literal in the simple protocol, a
    // parameter of a Bind in the extended one.
    let script_dir = out.join("scripts");
    std::fs::create_dir_all(&script_dir).unwrap();
    std::fs::write(script_dir.join("single.sql"), "INSERT INTO bench_docs (body) VALUES (:body);\n").unwrap();
    std::fs::write(
        script_dir.join("pair.sql"),
        "BEGIN;\nINSERT INTO bench_docs (body) VALUES (:body);\nINSERT INTO bench_docs (body) VALUES (:body);\nEND;\n",
    )
    .unwrap();
    let body = |kib: usize| format!("body='{}'", "x".repeat((kib << 10) - 2));
    let inserts = ["-f", "/scripts/single.sql@1", "-f", "/scripts/pair.sql@1", "-D"].map(String::from);
    let workloads: [(&str, Vec<String>); 4] = [
        ("select", vec!["-S".into()]),
        ("tpcb", vec![]),
        ("insert16", inserts.iter().cloned().chain([body(16)]).collect()),
        ("insert60", inserts.iter().cloned().chain([body(60)]).collect()),
    ];
    let mut runs: Vec<(&str, Vec<String>, u32)> = Vec::new();
    for &c in &clients {
        for (script, flags) in &workloads {
            for mode in ["simple", "prepared"] {
                if scripts.iter().any(|s| s == script) && modes.iter().any(|m| m == mode) {
                    let mut extra = flags.clone();
                    extra.extend(["-M".into(), mode.into()]);
                    runs.push((*script, extra, c));
                }
            }
        }
    }
    if args.get("connect", 1u32) == 1 {
        runs.push(("connect", ["-S", "-C", "-M", "simple"].map(String::from).to_vec(), 10));
    }
    // `--pgbouncer PATH`: PgBouncer as a third target, transaction mode, the same pool size.
    let bouncer = match args.string("pgbouncer") {
        Some(bin) => Some(Bouncer::start(&bin, &out, &stack, db.pool_size, most + 100).await),
        None => None,
    };
    let profile = args.string("profile").map(PathBuf::from);
    for (script, extra, c) in &runs {
        let extra: Vec<&str> = extra.iter().map(String::as_str).collect();
        let extra = &extra;
        let mode = extra.iter().skip_while(|a| **a != "-M").nth(1).copied().unwrap_or("simple");
        let label = format!("{script}-{mode}-{c}");
        // pgbench's PQprepare blocks its thread while a connection waits for the pool: one
        // thread per client for scripts with more than one statement or a transaction.
        let jobs = if *script != "select" && mode == "prepared" { *c } else { opts.jobs.min(*c) };
        if with_direct {
            let d = run_pgbench(&out, &format!("direct-{label}"), &direct, extra, seconds, *c, jobs, &opts).await;
            print_bench("direct", script, mode, *c, &d);
        }
        if let Some(b) = &bouncer {
            let ticks = proc_ticks(b.pid);
            let mut r = run_pgbench(&out, &format!("pgbouncer-{label}"), &b.url, extra, seconds, *c, jobs, &opts).await;
            let transactions = r.tps * f64::from(seconds);
            if transactions > 0.0 {
                r.router_cpu_us = (proc_ticks(b.pid) - ticks) as f64 * 10_000.0 / transactions;
            }
            print_bench("pgbouncer", script, mode, *c, &r);
        }
        if !with_router {
            continue;
        }
        let ticks = stack.cpu_ticks();
        let perf = profile.as_ref().map(|dir| {
            let pid = stack.router.id().unwrap_or(0).to_string();
            let data = dir.join("perf.data").display().to_string();
            let secs = seconds.saturating_sub(2).max(1).to_string();
            Command::new("perf")
                .args(["record", "-g", "-F", "999", "-p", &pid, "-o", &data, "--", "sleep", &secs])
                .stdout(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .expect("perf")
        });
        let mut rt = run_pgbench(&out, &format!("router-{label}"), &routed, extra, seconds, *c, jobs, &opts).await;
        // Router CPU (user + system, 10 ms ticks) per transaction.
        let transactions = rt.tps * f64::from(seconds);
        if transactions > 0.0 {
            rt.router_cpu_us = (stack.cpu_ticks() - ticks) as f64 * 10_000.0 / transactions;
        }
        print_bench("router", script, mode, *c, &rt);
        if let (Some(mut perf), Some(dir)) = (perf, &profile) {
            let _ = perf.wait().await;
            strace_run(&out, dir, &stack, &routed, extra, seconds, *c, jobs, &opts, &label).await;
        }
    }
    if let Some(mut b) = bouncer {
        let _ = b.child.kill().await;
    }
    println!("router RSS after the runs: {} KiB", stack.rss_kb());
    stack.stop().await;
}

/// System calls of the router per transaction: `strace -c -f` attached for 3 s in the middle of
/// a second run, against the transactions pgbench logged in that window.
#[allow(clippy::too_many_arguments)]
async fn strace_run(
    out: &std::path::Path,
    dir: &std::path::Path,
    stack: &Stack,
    routed: &str,
    extra: &[&str],
    seconds: u32,
    clients: u32,
    jobs: u32,
    opts: &BenchOpts,
    label: &str,
) {
    let pid = stack.router.id().unwrap_or(0).to_string();
    let file = dir.join("strace.txt");
    let file_arg = file.display().to_string();
    let trace = async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let from = std::time::SystemTime::now();
        let _ = Command::new("timeout")
            .args(["-s", "INT", "3", "strace", "-c", "-f", "-p", &pid, "-o", &file_arg])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
        (from, std::time::SystemTime::now())
    };
    let strace_label = format!("strace-{label}");
    let ((from, to), _) =
        tokio::join!(trace, run_pgbench(out, &strace_label, routed, extra, seconds, clients, jobs, opts));
    let epoch = |t: std::time::SystemTime| t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs_f64();
    let (from, to) = (epoch(from), epoch(to));
    // pgbench -l: client, transaction, latency µs, script, epoch s, µs.
    let mut transactions = 0u64;
    for entry in std::fs::read_dir(out.join(&strace_label)).unwrap().flatten() {
        if entry.file_name().to_string_lossy().starts_with("tx") {
            for line in std::fs::read_to_string(entry.path()).unwrap_or_default().lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                let at = f.get(4).and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0)
                    + f.get(5).and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0) / 1e6;
                if at >= from && at <= to {
                    transactions += 1;
                }
            }
        }
    }
    let table = std::fs::read_to_string(&file).unwrap_or_default();
    let calls = |l: &str| -> Option<(String, u64)> {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 5 || f[0].parse::<f64>().is_err() {
            return None;
        }
        Some((f.last()?.to_string(), f[3].parse().ok()?))
    };
    let rows: Vec<(String, u64)> = table.lines().filter_map(calls).collect();
    let total = rows.iter().find(|(n, _)| n == "total").map_or(0, |r| r.1);
    let per = |n: u64| if transactions > 0 { n as f64 / transactions as f64 } else { 0.0 };
    println!(
        "strace router {label}: {total} system calls for {transactions} transactions in {:.1} s, {:.2} per transaction",
        to - from,
        per(total)
    );
    for (name, n) in rows.iter().filter(|(n, _)| n != "total").take(12) {
        println!("strace   {name:<20} {:>8.3} per transaction", per(*n));
    }
}

/// PgBouncer as a target beside the router: transaction mode, the router's pool size, prepared
/// statements kept for up to 200 per connection, as the `postgres` user to `main`.
struct Bouncer {
    child: Child,
    pid: u32,
    url: String,
}

impl Bouncer {
    async fn start(bin: &str, out: &std::path::Path, stack: &Stack, pool: u32, clients: u32) -> Self {
        let dir = out.join("pgbouncer");
        std::fs::create_dir_all(&dir).unwrap();
        let port = free_port().port();
        let pw = &stack.pg.superuser_password;
        std::fs::write(dir.join("userlist.txt"), format!("\"postgres\" \"{pw}\"\n")).unwrap();
        let ini = format!(
            "[databases]\nmain = host={} port={} dbname=main\n\n[pgbouncer]\nlisten_addr = 127.0.0.1\n\
             listen_port = {port}\nunix_socket_dir =\nauth_type = scram-sha-256\nauth_file = {}\n\
             pool_mode = transaction\ndefault_pool_size = {pool}\nmax_client_conn = {clients}\n\
             max_db_connections = {pool}\nmax_prepared_statements = 200\nlogfile = {}\n",
            stack.pg_bridge.ip(),
            stack.pg_bridge.port(),
            dir.join("userlist.txt").display(),
            dir.join("pgbouncer.log").display()
        );
        let path = dir.join("pgbouncer.ini");
        std::fs::write(&path, ini).unwrap();
        let child = Command::new(bin).arg(&path).stdout(Stdio::null()).kill_on_drop(true).spawn().expect("pgbouncer");
        let pid = child.id().unwrap_or(0);
        let deadline = Instant::now() + Duration::from_secs(10);
        while tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_err() {
            assert!(Instant::now() < deadline, "pgbouncer did not listen");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        println!("pgbouncer {bin} on port {port}, pool {pool}");
        Self { child, pid, url: format!("postgresql://postgres:{pw}@127.0.0.1:{port}/main") }
    }
}

fn print_bench(target: &str, script: &str, mode: &str, clients: u32, r: &BenchResult) {
    println!(
        "bench {target} {script} {mode} {clients} {:.0} {:.3} {:.3} {:.3} {} {:.1} {:.2} {:.2}",
        r.tps, r.p50_ms, r.p95_ms, r.p99_ms, r.failed, r.router_cpu_us, r.pgbench_cores, r.pg_cores
    );
}

/// Opens `--clients` idle client connections spread over `--databases`
/// databases and measures the router's RSS and CPU.
async fn idle(args: &Args) {
    let clients = args.get("clients", 5000usize);
    let databases = args.get("databases", 100usize);
    let stack = Stack::start(args, &["-c", "max_connections=400"]).await;
    let mut dbs = Vec::new();
    for _ in 0..databases {
        let (db, pw) = stack.database(5);
        dbs.push((db.clone(), pw));
    }
    let g = stack.cp.update(|all| all.extend(dbs.iter().map(|(d, _)| d.clone())));
    stack.wait_generation(g).await;
    let rss_start = stack.rss_kb();
    eprintln!("router RSS at start with {databases} databases: {rss_start} KiB; connecting {clients} clients…");
    let started = Instant::now();
    let sem = Arc::new(tokio::sync::Semaphore::new(64));
    let mut tasks = Vec::new();
    for i in 0..clients {
        let (db, pw) = dbs[i % databases].clone();
        let port = stack.router_pg.port();
        let sem = sem.clone();
        tasks.push(tokio::spawn(async move {
            let permit = sem.acquire_owned().await.unwrap();
            let mut c = tokio_postgres::Config::new();
            c.user(format!("app.{}", db.db_ref)).password(pw).dbname("main");
            // From 200 addresses, as many instances would: one address gets a quarter of the
            // router's connections.
            let from = std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 2, (i % 200) as u8 + 1));
            let socket = oxarium_router_testkit::pgraw::connect_from(from, SocketAddr::from(([127, 0, 0, 1], port)))
                .await
                .unwrap();
            let (client, conn) = c.connect_raw(socket, NoTls).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            client.simple_query("SELECT 1").await.unwrap();
            drop(permit);
            client
        }));
    }
    let mut held = Vec::new();
    for t in tasks {
        held.push(t.await.unwrap());
    }
    eprintln!("{clients} clients connected in {:.1} s", started.elapsed().as_secs_f64());
    tokio::time::sleep(Duration::from_secs(5)).await;
    let ticks0 = stack.cpu_ticks();
    let t0 = Instant::now();
    tokio::time::sleep(Duration::from_secs(20)).await;
    let ticks = stack.cpu_ticks() - ticks0;
    let hz = 100.0;
    let cpu = ticks as f64 / hz / t0.elapsed().as_secs_f64() * 100.0;
    let rss = stack.rss_kb();
    println!("idle clients: {clients} across {databases} databases (each authenticated with SCRAM and ran one query)");
    println!(
        "router RSS: {:.1} MiB at start, {:.1} MiB with all clients idle",
        rss_start as f64 / 1024.0,
        rss as f64 / 1024.0
    );
    println!("router CPU while idle: {cpu:.2}% of one core over {:.0} s", t0.elapsed().as_secs_f64());
    // Everything still works.
    for c in held.iter().step_by(clients / 10).take(10) {
        c.simple_query("SELECT 1").await.unwrap();
    }
    drop(held);
    stack.stop().await;
}

/// The wake path with a fake agent that takes `--delay-ms` and points the
/// router at an already running Postgres.
async fn wake(args: &Args) {
    let rounds = args.get("rounds", 10usize);
    let clients = args.get("clients", 20usize);
    let delay = Duration::from_millis(args.get("delay-ms", 400u64));
    let stack = Stack::start(args, &["-c", "max_connections=300"]).await;
    let target = stack.pg_bridge;
    let wake: WakeFn = Arc::new(move |_id| {
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            WakeReply::Ready { addr: target, woke: true }
        })
    });
    let agent = FakeAgent::start(&stack.pki, "node-wake", wake).await;
    let (db, pw) = stack.database(5);
    stack.wait_generation(stack.cp.add(db.clone())).await;
    let mut all = Vec::new();
    let mut calls = Vec::new();
    for round in 0..rounds {
        // The database "falls asleep": a new sleeping instance, an address
        // where nothing listens.
        let g = stack.cp.modify(&db.db_ref, |d| {
            d.status = "sleeping";
            d.upstream = Some(UpstreamSpec {
                instance_id: format!("inst-sleep-{round}"),
                node_id: agent.node_id.clone(),
                addr: "127.0.0.1:9".parse().unwrap(),
                wake_url: Some(agent.wake_url(&format!("inst-sleep-{round}"))),
            });
        });
        stack.wait_generation(g).await;
        agent.reset_calls();
        let mut tasks = Vec::new();
        for _ in 0..clients {
            let mut c = tokio_postgres::Config::new();
            c.host("127.0.0.1")
                .port(stack.router_pg.port())
                .user(format!("app.{}", db.db_ref))
                .password(pw.clone())
                .dbname("main");
            tasks.push(tokio::spawn(async move {
                let t = Instant::now();
                let (client, conn) = c.connect(NoTls).await.map_err(|e| e.to_string())?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                client.simple_query("SELECT 1").await.map_err(|e| e.to_string())?;
                Ok::<_, String>(t.elapsed().as_secs_f64() * 1000.0)
            }));
        }
        let mut failures = 0;
        for t in tasks {
            match t.await.unwrap() {
                Ok(ms) => all.push(ms),
                Err(e) => {
                    failures += 1;
                    eprintln!("round {round}: client failed: {e}");
                }
            }
        }
        calls.push(agent.calls());
        assert_eq!(failures, 0, "clients failed during a wake");
    }
    all.sort_by(|a, b| a.partial_cmp(b).unwrap());
    println!(
        "wake: {rounds} rounds x {clients} concurrent clients, fake agent delay {} ms, every client connected on its first attempt",
        delay.as_millis()
    );
    println!("wake calls per round: {calls:?}");
    println!(
        "end-to-end connect+SELECT 1 during a wake: p50 {:.0} ms, p95 {:.0} ms, max {:.0} ms",
        percentile(&all, 0.5),
        percentile(&all, 0.95),
        percentile(&all, 1.0)
    );
    drop(agent);
    stack.stop().await;
}
