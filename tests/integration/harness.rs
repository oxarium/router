//! Shared fixtures: one Postgres 18 container, the test PKI, a fake control
//! plane, and routers started in-process on loopback ports.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use oxarium_router::config::Config;
use oxarium_router::router::Router;
use oxarium_router_testkit::docker::PgContainer;
use oxarium_router_testkit::fakecp::FakeCp;
use oxarium_router_testkit::pki::{Leaf, ROUTER_DNS, TestPki};
use oxarium_router_testkit::routes::{DbSpec, Keys, LoginSpec, UpstreamSpec, new_password, new_ref};
use tokio::net::TcpStream;
use tokio_postgres::{Client, NoTls};

pub type TestResult = Result<(), String>;

pub struct Env {
    pub pki: TestPki,
    pub cp: FakeCp,
    pub pg: PgContainer,
    pub pg_addr: SocketAddr,
    /// Upstream role keys (app, migration, readonly), set in the container.
    pub roles: Vec<(String, Keys)>,
    pub tmp: PathBuf,
    counter: AtomicUsize,
}

pub const ROLES: [&str; 3] = ["app", "migration", "readonly"];

impl Env {
    pub async fn setup() -> Result<Arc<Self>, String> {
        let pg = PgContainer::start(&["-c", "max_connections=400"]).await?;
        let pg_addr = pg.host_addr().await?;
        let mut roles = Vec::new();
        for r in ROLES {
            let keys = Keys::derive(&new_password(), 4096);
            pg.create_role(r, &keys, "").await?;
            roles.push((r.to_owned(), keys));
        }
        setup_schema(&pg).await?;
        let pki = TestPki::new();
        let cp = FakeCp::start(&pki).await;
        let tmp = std::env::temp_dir().join(format!("oxarium-router-it-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
        Ok(Arc::new(Self { pki, cp, pg, pg_addr, roles, tmp, counter: AtomicUsize::new(0) }))
    }

    pub fn role_keys(&self) -> Vec<(String, Keys)> {
        self.roles.clone()
    }

    /// A database routed to the shared container with logins `app`
    /// (transaction), `migration` and `readonly` (session). Returns the
    /// spec and the login passwords.
    pub fn database(&self, pool_size: u32) -> (DbSpec, HashMap<String, String>) {
        let mut passwords = HashMap::new();
        let mut logins = Vec::new();
        for (user, role, mode) in
            [("app", "app", "transaction"), ("migration", "migration", "session"), ("readonly", "readonly", "session")]
        {
            let pw = new_password();
            logins.push(LoginSpec {
                user: user.into(),
                role: role.into(),
                mode,
                keys: Keys::derive(&pw, 4096),
                expires_at: None,
            });
            passwords.insert(user.to_owned(), pw);
        }
        let spec = DbSpec {
            db_ref: new_ref(),
            status: "ready",
            upstream: Some(UpstreamSpec {
                instance_id: format!("inst-{}", new_ref()),
                node_id: "node-1".into(),
                addr: self.pg_addr,
                wake_url: None,
            }),
            pool_size,
            max_clients: 200,
            data_pool: 0,
            roles: self.role_keys(),
            logins,
            role_server_keys: true,
            traffic: None,
            previous_roles: Vec::new(),
            previous_logins: Vec::new(),
        };
        (spec, passwords)
    }

    pub fn next_id(&self) -> usize {
        self.counter.fetch_add(1, Ordering::SeqCst)
    }

    /// Starts a router in this process (loopback listeners on random ports).
    pub async fn router(&self, overrides: &[(&str, &str)]) -> Result<RouterHandle, String> {
        let n = self.next_id();
        let instance_id = format!("router-{n}");
        let dir = self.tmp.join(format!("identity-{n}"));
        let service = self.pki.service(&instance_id);
        self.pki.write_identity(&dir, &service);
        let mut env: HashMap<String, String> = HashMap::new();
        for (k, v) in [
            ("OXARIUM_NODE_ID", "node-1"),
            ("OXARIUM_INSTANCE_ID", instance_id.as_str()),
            ("OXARIUM_CONTROL_PLANE_URL", self.cp.url().as_str()),
            ("OXARIUM_IDENTITY_DIR", &dir.to_string_lossy()),
            ("OXARIUM_ROUTER_PG_LISTEN", "127.0.0.1:0"),
            ("OXARIUM_ROUTER_PG_TLS_LISTEN", "127.0.0.1:0"),
            ("OXARIUM_ROUTER_CONTROL_LISTEN", "127.0.0.1:0"),
            ("OXARIUM_ROUTER_DATA_LISTEN", "127.0.0.1:0"),
            ("OXARIUM_ROUTER_HEALTH_LISTEN", "127.0.0.1:0"),
            ("OXARIUM_ROUTER_REPORT_INTERVAL_MS", "500"),
            ("OXARIUM_ROUTER_ROUTES_WAIT_S", "30"),
            ("OXARIUM_ROUTER_SHUTDOWN_GRACE_MS", "100"),
        ] {
            env.insert(k.to_owned(), v.to_owned());
        }
        for (k, v) in overrides {
            env.insert((*k).to_owned(), (*v).to_owned());
        }
        let config = Config::from_env(&env).map_err(|e| e.to_string())?;
        let listeners = oxarium_router::Listeners::bind(&config).await.map_err(|e| e.to_string())?;
        let pg = listeners.pg.local_addr().map_err(|e| e.to_string())?;
        let pg_tls = match listeners.pg_tls.as_ref().ok_or("no pg-tls listener")? {
            Ok(listener) => listener.local_addr().map_err(|e| e.to_string())?,
            Err(held) => *held,
        };
        let control = listeners.control.local_addr().map_err(|e| e.to_string())?;
        let data = listeners.data.as_ref().ok_or("no data listener")?.local_addr().map_err(|e| e.to_string())?;
        let health = listeners.health_addr().map_err(|e| e.to_string())?;
        let router = oxarium_router::start(config, listeners);
        let handle = RouterHandle { router, pg, pg_tls, control, data, health, service };
        handle.wait_generation(self.cp.generation()).await?;
        Ok(handle)
    }
}

async fn setup_schema(pg: &PgContainer) -> Result<(), String> {
    pg.psql(
        "CREATE TABLE IF NOT EXISTS router_t (id bigserial PRIMARY KEY, tag text NOT NULL, x int); \
         GRANT ALL ON router_t TO app, migration; GRANT USAGE ON SEQUENCE router_t_id_seq TO app, migration; \
         GRANT SELECT ON router_t TO readonly; GRANT pg_signal_backend TO postgres;",
    )
    .await
    .map(|_| ())
}

pub struct RouterHandle {
    pub router: Arc<Router>,
    pub pg: SocketAddr,
    pub pg_tls: SocketAddr,
    pub control: SocketAddr,
    pub data: SocketAddr,
    pub health: SocketAddr,
    pub service: Leaf,
}

impl RouterHandle {
    /// Waits until the router has applied routes generation `generation`.
    pub async fn wait_generation(&self, generation: u64) -> TestResult {
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.router.routes.snapshot().generation < generation {
            if Instant::now() > deadline {
                return Err(format!(
                    "router stuck at generation {} (want {generation})",
                    self.router.routes.snapshot().generation
                ));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(())
    }

    pub fn config(&self, user: &str, password: &str) -> tokio_postgres::Config {
        let mut c = tokio_postgres::Config::new();
        c.host("127.0.0.1")
            .port(self.pg.port())
            .user(user)
            .password(password)
            .dbname("main")
            .connect_timeout(Duration::from_secs(40));
        c
    }

    pub async fn connect(&self, user: &str, password: &str) -> Result<Client, tokio_postgres::Error> {
        connect_config(&self.config(user, password)).await
    }

    pub async fn stop(self) {
        oxarium_router::shutdown(&self.router).await;
    }
}

pub async fn connect_config(config: &tokio_postgres::Config) -> Result<Client, tokio_postgres::Error> {
    let (client, conn) = config.connect(NoTls).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(client)
}

/// Connects and returns the connection task's handle too (abort it to
/// drop the socket without `Terminate`).
pub async fn connect_with_task(
    config: &tokio_postgres::Config,
) -> Result<(Client, tokio::task::JoinHandle<()>), tokio_postgres::Error> {
    let (client, conn) = config.connect(NoTls).await?;
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok((client, task))
}

/// The SQLSTATE of a tokio-postgres error.
pub fn sqlstate(e: &tokio_postgres::Error) -> String {
    e.as_db_error().map(|d| d.code().code().to_owned()).unwrap_or_else(|| format!("<no sqlstate: {e}>"))
}

pub fn db_message(e: &tokio_postgres::Error) -> String {
    e.as_db_error().map(|d| d.message().to_owned()).unwrap_or_else(|| e.to_string())
}

pub fn user(login: &str, db: &DbSpec) -> String {
    format!("{login}.{}", db.db_ref)
}

pub async fn backend_pid(c: &Client) -> Result<i32, String> {
    c.query_one("SELECT pg_backend_pid()", &[]).await.map(|r| r.get(0)).map_err(|e| e.to_string())
}

pub fn ensure(cond: bool, what: impl Into<String>) -> TestResult {
    if cond { Ok(()) } else { Err(what.into()) }
}

pub fn err<E: std::fmt::Display>(context: &'static str) -> impl FnOnce(E) -> String {
    move |e| format!("{context}: {e}")
}

/// A TLS client towards a router's `control` listener.
pub fn control_tls(pki: &TestPki, client: Option<&Leaf>) -> tokio_rustls::TlsConnector {
    let builder = rustls::ClientConfig::builder_with_provider(oxarium_router::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap_or_else(|e| panic!("{e}"))
        .with_root_certificates(pki.roots());
    let config = match client {
        Some(leaf) => builder.with_client_auth_cert(leaf.chain(), leaf.key()).unwrap_or_else(|e| panic!("{e}")),
        None => builder.with_no_client_auth(),
    };
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

pub async fn control_connect(
    h: &RouterHandle,
    pki: &TestPki,
    client: Option<&Leaf>,
    preamble: &str,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    use tokio::io::AsyncWriteExt;
    let tcp = TcpStream::connect(h.control).await?;
    let name = rustls::pki_types::ServerName::try_from(ROUTER_DNS).map_err(std::io::Error::other)?;
    let mut tls = control_tls(pki, client).connect(name, tcp).await?;
    tls.write_all(preamble.as_bytes()).await?;
    tls.write_all(b"\n").await?;
    Ok(tls)
}

/// A TLS connection to a router's `data` listener, its preamble written.
pub async fn data_connect(
    h: &RouterHandle,
    pki: &TestPki,
    client: Option<&Leaf>,
    preamble: &str,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    use tokio::io::AsyncWriteExt;
    let tcp = TcpStream::connect(h.data).await?;
    let name = rustls::pki_types::ServerName::try_from(ROUTER_DNS).map_err(std::io::Error::other)?;
    let mut tls = control_tls(pki, client).connect(name, tcp).await?;
    tls.write_all(preamble.as_bytes()).await?;
    tls.write_all(b"\n").await?;
    Ok(tls)
}

/// Reads backend messages until EOF or `limit`; returns (tag, body) pairs.
pub async fn read_messages<S: tokio::io::AsyncRead + Unpin>(s: &mut S, timeout: Duration) -> Vec<(u8, Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(timeout, async {
        let mut chunk = [0u8; 4096];
        loop {
            match s.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    })
    .await;
    let mut out = Vec::new();
    let mut i = 0;
    while i + 5 <= buf.len() {
        let tag = buf[i];
        let len = u32::from_be_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]) as usize;
        if len < 4 || i + 1 + len > buf.len() {
            break;
        }
        out.push((tag, buf[i + 5..i + 1 + len].to_vec()));
        i += 1 + len;
    }
    out
}

/// The SQLSTATE in an ErrorResponse body.
pub fn error_code(body: &[u8]) -> String {
    oxarium_router::protocol::backend::parse_error(body).map(|e| e.code).unwrap_or_default()
}
