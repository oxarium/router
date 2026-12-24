//! Postgres 18 containers for tests (official image pinned by digest).
//!
//! Containers are named `oxarium-router-test-<pid>-<n>`, publish 5432 on a
//! random loopback port, and are removed when dropped (and by
//! [`remove_leftovers`] for runs that were killed).

use std::net::{IpAddr, SocketAddr};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::process::Command;

use crate::routes::Keys;

/// `postgres:18` (18.x, Debian), pinned.
pub const PG_IMAGE: &str = "postgres@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328";
/// `node:22-bookworm-slim`, pinned (client compatibility tests).
pub const NODE_IMAGE: &str = "node@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070";

pub const NAME_PREFIX: &str = "oxarium-router-test-";

static COUNTER: AtomicUsize = AtomicUsize::new(0);

pub async fn docker(args: &[&str]) -> Result<String, String> {
    let out =
        Command::new("docker").args(args).stdin(Stdio::null()).output().await.map_err(|e| format!("docker: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    } else {
        Err(format!("docker {}: {}", args.first().unwrap_or(&""), String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// Removes containers of earlier runs of this process id prefix that were
/// not cleaned up (all `oxarium-router-test-*` when `all`).
pub fn remove_leftovers_sync(prefix: &str) {
    let out = std::process::Command::new("docker").args(["ps", "-aq", "--filter", &format!("name=^{prefix}")]).output();
    if let Ok(out) = out {
        let ids: Vec<String> = String::from_utf8_lossy(&out.stdout).split_whitespace().map(str::to_owned).collect();
        if !ids.is_empty() {
            let mut args = vec!["rm".to_owned(), "-f".to_owned(), "-v".to_owned()];
            args.extend(ids);
            let _ =
                std::process::Command::new("docker").args(&args).stdout(Stdio::null()).stderr(Stdio::null()).status();
        }
    }
}

pub struct PgContainer {
    pub name: String,
    pub superuser_password: String,
    removed: bool,
}

impl Drop for PgContainer {
    fn drop(&mut self) {
        if !self.removed {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", "-v", &self.name])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

impl PgContainer {
    /// Starts a container and waits until it accepts TCP connections.
    /// `postgres_args` go to the server (`-c max_connections=…`).
    pub async fn start(postgres_args: &[&str]) -> Result<Self, String> {
        Self::start_with(&[], postgres_args).await
    }

    /// [`Self::start`] with more options for `docker run`.
    pub async fn start_with(docker_args: &[&str], postgres_args: &[&str]) -> Result<Self, String> {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let name = format!("{NAME_PREFIX}{}-{n}", std::process::id());
        let password = crate::routes::new_password();
        let pw_env = format!("POSTGRES_PASSWORD={password}");
        let mut args = vec![
            "run",
            "-d",
            "--name",
            &name,
            "--label",
            "oxarium-router-test=1",
            "-p",
            "127.0.0.1::5432",
            "-e",
            &pw_env,
            "-e",
            "POSTGRES_DB=main",
            "-e",
            "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=trust",
            "--shm-size=256m",
        ];
        args.extend_from_slice(docker_args);
        args.extend([PG_IMAGE, "postgres"]);
        args.extend_from_slice(postgres_args);
        docker(&args).await?;
        let c = Self { name, superuser_password: password, removed: false };
        c.wait_ready(Duration::from_secs(90)).await?;
        Ok(c)
    }

    pub async fn wait_ready(&self, timeout: Duration) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        loop {
            let ok =
                docker(&["exec", &self.name, "pg_isready", "-q", "-h", "127.0.0.1", "-p", "5432", "-U", "postgres"])
                    .await
                    .is_ok();
            if ok {
                // The image's init phase runs a temporary server on the Unix
                // socket only; TCP readiness means the final server is up.
                if self.host_addr().await.is_ok() {
                    return Ok(());
                }
            }
            if Instant::now() > deadline {
                let logs = docker(&["logs", "--tail", "30", &self.name]).await.unwrap_or_default();
                return Err(format!("{} not ready: {logs}", self.name));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// The published loopback address (changes after a restart).
    pub async fn host_addr(&self) -> Result<SocketAddr, String> {
        let out = docker(&["port", &self.name, "5432/tcp"]).await?;
        out.lines()
            .find_map(|l| l.trim().parse::<SocketAddr>().ok().filter(|a| a.is_ipv4()))
            .ok_or_else(|| format!("no published port: {out}"))
    }

    /// The container's address on the default bridge.
    pub async fn bridge_addr(&self) -> Result<SocketAddr, String> {
        let out =
            docker(&["inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", &self.name]).await?;
        let ip: IpAddr =
            out.split_whitespace().next().and_then(|s| s.parse().ok()).ok_or_else(|| format!("no address: {out}"))?;
        Ok(SocketAddr::new(ip, 5432))
    }

    /// Runs SQL as the superuser over the Unix socket; returns unaligned
    /// tuples-only output.
    pub async fn psql(&self, sql: &str) -> Result<String, String> {
        docker(&[
            "exec",
            &self.name,
            "psql",
            "-X",
            "-q",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "postgres",
            "-d",
            "main",
            "-At",
            "-c",
            sql,
        ])
        .await
    }

    /// Creates (or updates) a login role with a SCRAM verifier.
    pub async fn create_role(&self, role: &str, keys: &Keys, extra: &str) -> Result<(), String> {
        let verifier = keys.pg_verifier();
        let sql = format!(
            "DO $$BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN \
             CREATE ROLE {role} LOGIN; END IF; END$$; ALTER ROLE {role} LOGIN PASSWORD '{verifier}' {extra};"
        );
        self.psql(&sql).await.map(|_| ())
    }

    pub async fn stop(&self) -> Result<(), String> {
        docker(&["stop", "-t", "5", &self.name]).await.map(|_| ())
    }

    pub async fn start_again(&self) -> Result<(), String> {
        docker(&["start", &self.name]).await?;
        self.wait_ready(Duration::from_secs(60)).await
    }

    pub async fn remove(mut self) {
        let _ = docker(&["rm", "-f", "-v", &self.name]).await;
        self.removed = true;
    }
}
