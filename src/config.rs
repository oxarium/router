//! Configuration from the environment.
//!
//! The node agent injects `OXARIUM_*` for every service instance (see
//! `fleet-protocol.md`, "Iteration 3 additions"). Everything else has a
//! default from `database.md` and an `OXARIUM_ROUTER_*` override, documented
//! in README.md.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use http::Uri;

#[derive(Debug, Clone)]
pub struct Config {
    pub node_id: String,
    pub instance_id: String,
    pub control_plane_url: Uri,
    pub identity_dir: PathBuf,

    /// `pg` listener (Postgres wire, applications on the fleet).
    pub pg_listen: SocketAddr,
    /// `control` listener (TLS 1.3 mTLS, the control plane only).
    pub control_listen: SocketAddr,
    /// Health endpoint (loopback).
    pub health_listen: SocketAddr,
    /// Source networks allowed on the `pg` listener (empty: any; the agent's
    /// nftables rules are the primary filter).
    pub pg_allow: Vec<Cidr>,

    /// All client connections, authenticated or not.
    pub max_client_connections: usize,
    /// Largest frontend message after authentication.
    pub max_message_bytes: usize,
    /// Memory budget for messages that must be held whole (large `Parse` or
    /// `Bind` in transaction mode), shared by all clients.
    pub buffer_budget_bytes: usize,
    pub auth_timeout: Duration,
    pub queue_timeout: Duration,
    pub server_idle_timeout: Duration,
    pub upstream_connect_timeout: Duration,
    pub wake_retry_window: Duration,
    pub hold_timeout: Duration,
    pub failed_hold_timeout: Duration,
    pub report_interval: Duration,
    pub routes_wait_s: u32,
    pub prepared_per_server: usize,
    pub prepared_per_client: usize,
    pub shutdown_grace: Duration,
    pub worker_threads: Option<usize>,
    pub log_json: bool,
    pub log_level: tracing::Level,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// An IPv4/IPv6 network in CIDR notation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
            v4 => v4,
        };
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = if self.prefix == 0 { 0 } else { u32::MAX << (32 - self.prefix) };
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = if self.prefix == 0 { 0 } else { u128::MAX << (128 - self.prefix) };
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || ConfigError(format!("invalid CIDR `{s}`"));
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a.parse::<IpAddr>().map_err(|_| bad())?, Some(p.parse::<u8>().map_err(|_| bad())?)),
            None => (s.parse::<IpAddr>().map_err(|_| bad())?, None),
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return Err(bad());
        }
        Ok(Self { addr, prefix })
    }
}

/// Source of variables (the process environment, or a map in tests).
pub trait Env {
    fn var(&self, name: &str) -> Option<String>;
}

pub struct ProcessEnv;

impl Env for ProcessEnv {
    fn var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.is_empty())
    }
}

impl<const N: usize> Env for [(&str, &str); N] {
    fn var(&self, name: &str) -> Option<String> {
        self.iter().find(|(k, _)| *k == name).map(|(_, v)| (*v).to_owned())
    }
}

impl Env for std::collections::HashMap<String, String> {
    fn var(&self, name: &str) -> Option<String> {
        self.get(name).filter(|v| !v.is_empty()).cloned()
    }
}

fn parse<T: FromStr>(env: &dyn Env, name: &str) -> Result<Option<T>, ConfigError> {
    match env.var(name) {
        None => Ok(None),
        Some(v) => v.trim().parse::<T>().map(Some).map_err(|_| ConfigError(format!("{name}: invalid value `{v}`"))),
    }
}

fn millis(env: &dyn Env, name: &str, default_ms: u64) -> Result<Duration, ConfigError> {
    Ok(Duration::from_millis(parse::<u64>(env, name)?.unwrap_or(default_ms)))
}

fn required(env: &dyn Env, name: &str) -> Result<String, ConfigError> {
    env.var(name).ok_or_else(|| ConfigError(format!("{name} is required")))
}

impl Config {
    pub fn from_env(env: &dyn Env) -> Result<Self, ConfigError> {
        let control_plane_url: Uri = required(env, "OXARIUM_CONTROL_PLANE_URL")?
            .parse()
            .map_err(|_| ConfigError("OXARIUM_CONTROL_PLANE_URL: invalid URL".to_owned()))?;
        if control_plane_url.scheme_str() != Some("https") || control_plane_url.host().is_none() {
            return Err(ConfigError("OXARIUM_CONTROL_PLANE_URL must be an https:// URL".to_owned()));
        }
        let identity_dir =
            PathBuf::from(env.var("OXARIUM_IDENTITY_DIR").unwrap_or_else(|| "/run/oxarium/identity".to_owned()));

        let overlay: Option<IpAddr> = parse(env, "OXARIUM_OVERLAY_ADDRESS")?;
        let advertise: Option<IpAddr> = parse(env, "OXARIUM_ADVERTISE_ADDRESS")?;
        let pg_listen = match parse::<SocketAddr>(env, "OXARIUM_ROUTER_PG_LISTEN")? {
            Some(a) => a,
            None => SocketAddr::new(
                overlay.ok_or_else(|| {
                    ConfigError("OXARIUM_OVERLAY_ADDRESS (or OXARIUM_ROUTER_PG_LISTEN) is required".to_owned())
                })?,
                5432,
            ),
        };
        let control_listen = match parse::<SocketAddr>(env, "OXARIUM_ROUTER_CONTROL_LISTEN")? {
            Some(a) => a,
            None => SocketAddr::new(
                advertise.ok_or_else(|| {
                    ConfigError("OXARIUM_ADVERTISE_ADDRESS (or OXARIUM_ROUTER_CONTROL_LISTEN) is required".to_owned())
                })?,
                7432,
            ),
        };
        let health_listen = parse::<SocketAddr>(env, "OXARIUM_ROUTER_HEALTH_LISTEN")?
            .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 9432)));
        let pg_allow = match env.var("OXARIUM_ROUTER_PG_ALLOW") {
            None => Vec::new(),
            Some(list) => list
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(Cidr::from_str)
                .collect::<Result<Vec<_>, _>>()?,
        };

        let log_level = match env.var("OXARIUM_ROUTER_LOG").as_deref().unwrap_or("info") {
            "error" => tracing::Level::ERROR,
            "warn" => tracing::Level::WARN,
            "info" => tracing::Level::INFO,
            "debug" => tracing::Level::DEBUG,
            "trace" => tracing::Level::TRACE,
            other => return Err(ConfigError(format!("OXARIUM_ROUTER_LOG: unknown level `{other}`"))),
        };
        let log_json = match env.var("OXARIUM_ROUTER_LOG_FORMAT").as_deref().unwrap_or("json") {
            "json" => true,
            "text" => false,
            other => return Err(ConfigError(format!("OXARIUM_ROUTER_LOG_FORMAT: unknown format `{other}`"))),
        };

        let config = Self {
            node_id: env.var("OXARIUM_NODE_ID").unwrap_or_default(),
            instance_id: env.var("OXARIUM_INSTANCE_ID").unwrap_or_default(),
            control_plane_url,
            identity_dir,
            pg_listen,
            control_listen,
            health_listen,
            pg_allow,
            max_client_connections: parse(env, "OXARIUM_ROUTER_MAX_CLIENT_CONNECTIONS")?.unwrap_or(20_000),
            max_message_bytes: parse(env, "OXARIUM_ROUTER_MAX_MESSAGE_BYTES")?.unwrap_or(64 << 20),
            buffer_budget_bytes: parse(env, "OXARIUM_ROUTER_BUFFER_BUDGET_BYTES")?.unwrap_or(256 << 20),
            auth_timeout: millis(env, "OXARIUM_ROUTER_AUTH_TIMEOUT_MS", 10_000)?,
            queue_timeout: millis(env, "OXARIUM_ROUTER_QUEUE_TIMEOUT_MS", 10_000)?,
            server_idle_timeout: millis(env, "OXARIUM_ROUTER_SERVER_IDLE_TIMEOUT_MS", 60_000)?,
            upstream_connect_timeout: millis(env, "OXARIUM_ROUTER_UPSTREAM_CONNECT_TIMEOUT_MS", 2_000)?,
            wake_retry_window: millis(env, "OXARIUM_ROUTER_WAKE_RETRY_MS", 15_000)?,
            hold_timeout: millis(env, "OXARIUM_ROUTER_HOLD_MS", 30_000)?,
            failed_hold_timeout: millis(env, "OXARIUM_ROUTER_FAILED_HOLD_MS", 5_000)?,
            report_interval: millis(env, "OXARIUM_ROUTER_REPORT_INTERVAL_MS", 10_000)?,
            routes_wait_s: parse(env, "OXARIUM_ROUTER_ROUTES_WAIT_S")?.unwrap_or(55),
            prepared_per_server: parse(env, "OXARIUM_ROUTER_PREPARED_PER_SERVER")?.unwrap_or(500),
            prepared_per_client: parse(env, "OXARIUM_ROUTER_PREPARED_PER_CLIENT")?.unwrap_or(5_000),
            shutdown_grace: millis(env, "OXARIUM_ROUTER_SHUTDOWN_GRACE_MS", 10_000)?,
            worker_threads: parse(env, "OXARIUM_ROUTER_WORKER_THREADS")?,
            log_json,
            log_level,
        };
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let positive = [
            ("OXARIUM_ROUTER_MAX_CLIENT_CONNECTIONS", self.max_client_connections),
            ("OXARIUM_ROUTER_PREPARED_PER_SERVER", self.prepared_per_server),
            ("OXARIUM_ROUTER_PREPARED_PER_CLIENT", self.prepared_per_client),
        ];
        for (name, v) in positive {
            if v == 0 {
                return Err(ConfigError(format!("{name} must be positive")));
            }
        }
        if self.max_message_bytes < 64 * 1024 || self.max_message_bytes > (1 << 30) {
            return Err(ConfigError("OXARIUM_ROUTER_MAX_MESSAGE_BYTES must be between 64 KiB and 1 GiB".to_owned()));
        }
        if self.buffer_budget_bytes < self.max_message_bytes {
            return Err(ConfigError(
                "OXARIUM_ROUTER_BUFFER_BUDGET_BYTES must be at least OXARIUM_ROUTER_MAX_MESSAGE_BYTES".to_owned(),
            ));
        }
        if self.routes_wait_s > 60 {
            return Err(ConfigError("OXARIUM_ROUTER_ROUTES_WAIT_S must be at most 60".to_owned()));
        }
        if self.worker_threads == Some(0) {
            return Err(ConfigError("OXARIUM_ROUTER_WORKER_THREADS must be positive".to_owned()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_follow_the_contract() {
        let env = [
            ("OXARIUM_CONTROL_PLANE_URL", "https://cp.internal:8443"),
            ("OXARIUM_OVERLAY_ADDRESS", "10.90.0.7"),
            ("OXARIUM_ADVERTISE_ADDRESS", "10.0.1.23"),
        ];
        let c = Config::from_env(&env).unwrap();
        assert_eq!(c.pg_listen, "10.90.0.7:5432".parse().unwrap());
        assert_eq!(c.control_listen, "10.0.1.23:7432".parse().unwrap());
        assert_eq!(c.health_listen, "127.0.0.1:9432".parse().unwrap());
        assert_eq!(c.auth_timeout, Duration::from_secs(10));
        assert_eq!(c.queue_timeout, Duration::from_secs(10));
        assert_eq!(c.server_idle_timeout, Duration::from_secs(60));
        assert_eq!(c.wake_retry_window, Duration::from_secs(15));
        assert_eq!(c.hold_timeout, Duration::from_secs(30));
        assert_eq!(c.report_interval, Duration::from_secs(10));
        assert_eq!(c.max_message_bytes, 64 << 20);
        assert_eq!(c.identity_dir, PathBuf::from("/run/oxarium/identity"));
    }

    #[test]
    fn requires_control_plane_and_addresses() {
        assert!(Config::from_env(&[("OXARIUM_OVERLAY_ADDRESS", "10.90.0.7")]).is_err());
        assert!(Config::from_env(&[("OXARIUM_CONTROL_PLANE_URL", "https://cp:8443")]).is_err());
        assert!(
            Config::from_env(&[
                ("OXARIUM_CONTROL_PLANE_URL", "http://cp:8443"),
                ("OXARIUM_ROUTER_PG_LISTEN", "127.0.0.1:1"),
                ("OXARIUM_ROUTER_CONTROL_LISTEN", "127.0.0.1:2"),
            ])
            .is_err()
        );
    }

    #[test]
    fn overrides_and_validation() {
        let env = [
            ("OXARIUM_CONTROL_PLANE_URL", "https://127.0.0.1:1"),
            ("OXARIUM_ROUTER_PG_LISTEN", "127.0.0.1:6432"),
            ("OXARIUM_ROUTER_CONTROL_LISTEN", "127.0.0.1:7432"),
            ("OXARIUM_ROUTER_PG_ALLOW", "10.96.0.0/12, 10.90.0.0/16"),
            ("OXARIUM_ROUTER_AUTH_TIMEOUT_MS", "500"),
        ];
        let c = Config::from_env(&env).unwrap();
        assert_eq!(c.auth_timeout, Duration::from_millis(500));
        assert!(c.pg_allow[0].contains("10.96.7.12".parse().unwrap()));
        assert!(!c.pg_allow[0].contains("10.112.0.1".parse().unwrap()));
        assert!(c.pg_allow[1].contains("::ffff:10.90.1.1".parse().unwrap()));
        let bad = [
            ("OXARIUM_CONTROL_PLANE_URL", "https://127.0.0.1:1"),
            ("OXARIUM_ROUTER_PG_LISTEN", "127.0.0.1:6432"),
            ("OXARIUM_ROUTER_CONTROL_LISTEN", "127.0.0.1:7432"),
            ("OXARIUM_ROUTER_MAX_MESSAGE_BYTES", "10"),
        ];
        assert!(Config::from_env(&bad).is_err());
    }

    #[test]
    fn cidr_parsing() {
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert!("nonsense".parse::<Cidr>().is_err());
        let any: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(any.contains("1.2.3.4".parse().unwrap()));
        let host: Cidr = "127.0.0.1".parse().unwrap();
        assert!(host.contains("127.0.0.1".parse().unwrap()));
        assert!(!host.contains("127.0.0.2".parse().unwrap()));
        let v6: Cidr = "fd00::/8".parse().unwrap();
        assert!(v6.contains("fd12::1".parse().unwrap()));
        assert!(!v6.contains("10.0.0.1".parse().unwrap()));
    }
}
