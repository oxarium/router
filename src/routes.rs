//! The routes snapshot (`GET /agent/v1/router/routes`, `database.md`).
//!
//! The JSON is parsed into validated, immutable [`Snapshot`]s. Secrets
//! (ClientKeys, SCRAM keys) are decoded into wiped-on-drop buffers and the
//! encoded strings are wiped as soon as they are decoded. A database entry
//! that fails validation is skipped (and logged by ref); the rest of the
//! snapshot still applies.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use data_encoding::BASE64;
use http::Uri;
use serde::Deserialize;
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::apps::Apps;
use crate::scram::{KEY_LEN, Key, Verifier};

/// How a login's clients share server connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PoolMode {
    Transaction,
    Session,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbStatus {
    Provisioning,
    Ready,
    Sleeping,
    Restoring,
    Moving,
    Failed,
    Deleting,
    /// A status this router version does not know: treated as unavailable.
    Unknown,
}

impl DbStatus {
    fn parse(s: &str) -> Self {
        match s {
            "provisioning" => Self::Provisioning,
            "ready" => Self::Ready,
            "sleeping" => Self::Sleeping,
            "restoring" => Self::Restoring,
            "moving" => Self::Moving,
            "failed" => Self::Failed,
            "deleting" => Self::Deleting,
            _ => Self::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Provisioning => "provisioning",
            Self::Ready => "ready",
            Self::Sleeping => "sleeping",
            Self::Restoring => "restoring",
            Self::Moving => "moving",
            Self::Failed => "failed",
            Self::Deleting => "deleting",
            Self::Unknown => "unknown",
        }
    }
}

/// Where a database runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub instance_id: String,
    pub node_id: String,
    pub addr: SocketAddr,
    pub wake: Option<WakeTarget>,
}

/// An endpoint of a node's agent for one instance: its wake, or where it is ([`crate::apps`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WakeTarget {
    pub host: IpAddr,
    pub port: u16,
    pub path: String,
}

/// Upstream credentials of one role: its ClientKey (and, if the control
/// plane provides it, its ServerKey to authenticate the server). During a
/// rotation also the old ones, for a Postgres that has not got the new
/// verifier yet (database.md "During a rotation").
pub struct RoleCreds {
    pub client_key: Key,
    pub server_key: Option<Key>,
    pub previous: Option<Box<RoleCreds>>,
}

/// A login's old keys during a rotation, accepted until `until`.
pub struct PreviousVerifier {
    pub stored_key: Key,
    pub server_key: Key,
    pub until: SystemTime,
}

impl std::fmt::Debug for PreviousVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreviousVerifier").field("until", &self.until).finish_non_exhaustive()
    }
}

/// A login clients may use: `<user>.<ref>`, or an app's own user at its own address when the role
/// is an app's ([`crate::apps`]).
#[derive(Debug)]
pub struct Login {
    pub user: String,
    pub role: String,
    pub mode: PoolMode,
    pub verifier: Verifier,
    pub expires_at: Option<SystemTime>,
    pub previous: Option<PreviousVerifier>,
}

impl Login {
    pub fn is_session_login(&self) -> bool {
        self.user.starts_with("s_")
    }

    pub fn expired(&self, now: SystemTime) -> bool {
        self.expires_at.is_some_and(|t| t <= now)
    }

    /// The old keys while they are accepted.
    pub fn living_previous(&self, now: SystemTime) -> Option<&PreviousVerifier> {
        self.previous.as_ref().filter(|p| p.until > now)
    }

    /// Whether a connection that logged in with `stored_key` may stay: the current keys, or old
    /// ones that have not ended.
    pub fn accepts(&self, stored_key: &[u8; crate::scram::KEY_LEN], now: SystemTime) -> bool {
        use subtle::ConstantTimeEq;
        bool::from(stored_key.ct_eq(self.verifier.stored_key.as_ref()))
            || self.living_previous(now).is_some_and(|p| bool::from(stored_key.ct_eq(p.stored_key.as_ref())))
    }
}

pub struct DbRoute {
    pub db_ref: String,
    pub database_id: String,
    pub status: DbStatus,
    pub upstream: Option<Upstream>,
    pub pool_size: usize,
    pub max_clients: usize,
    /// Session-mode connections of the `platform` role, outside `pool_size`
    /// (`pool.platform`; [`DEFAULT_PLATFORM`] when the route leaves it out).
    pub platform_size: usize,
    /// Session-mode connections of the Data API's two logins together, outside `pool_size`
    /// (`pool.data`); 0: the API is off, and the `data` listener refuses the database.
    pub data_size: usize,
    pub roles: HashMap<String, RoleCreds>,
    pub logins: HashMap<String, Arc<Login>>,
    /// Traffic-control rules (#37); `None`: no control.
    pub traffic: Option<Arc<crate::traffic::Rules>>,
}

impl std::fmt::Debug for DbRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbRoute")
            .field("ref", &self.db_ref)
            .field("status", &self.status)
            .field("upstream", &self.upstream)
            .field("pool_size", &self.pool_size)
            .field("max_clients", &self.max_clients)
            .field("platform_size", &self.platform_size)
            .field("data_size", &self.data_size)
            .field("roles", &self.roles.keys().collect::<Vec<_>>())
            .field("logins", &self.logins.keys().collect::<Vec<_>>())
            .field("traffic", &self.traffic)
            .finish()
    }
}

#[derive(Debug, Default)]
pub struct Snapshot {
    pub generation: u64,
    pub databases: HashMap<String, Arc<DbRoute>>,
    /// The apps that share a database.
    pub apps: Apps,
    /// Shared secret for fake-verifier salts, if the control plane sends one
    /// (see SECURITY.md, "Enumeration").
    pub mock_secret: Option<Zeroizing<[u8; KEY_LEN]>>,
}

impl Snapshot {
    /// The earliest `expires_at` of any login, or end of its old keys, for the expiry timer.
    pub fn next_expiry(&self) -> Option<SystemTime> {
        self.databases
            .values()
            .flat_map(|d| d.logins.values())
            .flat_map(|l| [l.expires_at, l.previous.as_ref().map(|p| p.until)])
            .flatten()
            .min()
    }
}

// ---- wire format -------------------------------------------------------------

#[derive(Deserialize)]
struct RawSnapshot {
    generation: u64,
    databases: Vec<serde_json::Value>,
    #[serde(default)]
    apps: Vec<serde_json::Value>,
    #[serde(default)]
    scram_mock_secret: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
struct RawDatabase {
    #[serde(rename = "ref")]
    db_ref: String,
    #[serde(default)]
    database_id: String,
    status: String,
    upstream: Option<RawUpstream>,
    pool: RawPool,
    #[serde(default)]
    roles: HashMap<String, RawRole>,
    #[serde(default)]
    logins: Vec<RawLogin>,
    /// Read leniently: a bad block is ignored, never the database (#37).
    #[serde(default)]
    traffic: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct RawUpstream {
    #[serde(default)]
    instance_id: String,
    #[serde(default)]
    node_id: String,
    address: String,
    port: u16,
    #[serde(default)]
    wake_url: Option<String>,
}

/// `platform` connections per database when a route has no `pool.platform`
/// (a control plane from before it was sent; database.md).
pub const DEFAULT_PLATFORM: u32 = 2;

#[derive(Deserialize)]
struct RawPool {
    size: u32,
    max_clients: u32,
    #[serde(default = "default_platform")]
    platform: u32,
    /// Only for databases with the Data API on.
    #[serde(default)]
    data: u32,
}

fn default_platform() -> u32 {
    DEFAULT_PLATFORM
}

#[derive(Deserialize)]
struct RawRole {
    client_key: Zeroizing<String>,
    #[serde(default)]
    server_key: Option<Zeroizing<String>>,
    #[serde(default)]
    previous: Option<RawPreviousRole>,
}

#[derive(Deserialize)]
struct RawPreviousRole {
    client_key: Zeroizing<String>,
    #[serde(default)]
    server_key: Option<Zeroizing<String>>,
}

#[derive(Deserialize)]
struct RawLogin {
    user: String,
    role: String,
    /// [`MAIN`] when it is left out.
    #[serde(default)]
    database: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    scram: RawScram,
    #[serde(default)]
    expires_at: Option<String>,
}

#[derive(Deserialize)]
struct RawScram {
    iterations: u32,
    salt: String,
    stored_key: Zeroizing<String>,
    server_key: Zeroizing<String>,
    #[serde(default)]
    previous: Option<RawPreviousScram>,
}

#[derive(Deserialize)]
struct RawPreviousScram {
    stored_key: Zeroizing<String>,
    server_key: Zeroizing<String>,
    until: String,
}

fn parse_time(field: &str, t: &str) -> Result<SystemTime, RouteError> {
    let t = time::OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339)
        .map_err(|_| err(format!("{field}: invalid RFC 3339 time")))?;
    Ok(SystemTime::from(t))
}

/// Why a snapshot (or one database in it) was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteError(pub String);

impl std::fmt::Display for RouteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RouteError {}

fn err(msg: impl Into<String>) -> RouteError {
    RouteError(msg.into())
}

/// `ref`: 14 characters `[a-z0-9]`, starting with a letter.
pub fn valid_ref(r: &str) -> bool {
    r.len() == 14
        && r.as_bytes()[0].is_ascii_lowercase()
        && r.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Login and role names: `[a-z0-9_]`, 1–63 bytes, starting with a letter.
pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 63
        && n.as_bytes()[0].is_ascii_lowercase()
        && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// The control plane's own role in a Workspace DB (Unified Auth). It has
/// upstream credentials in `roles` and never a login: only the `control`
/// listener's trusted mode may use it.
pub const PLATFORM_ROLE: &str = "platform";

/// The database of every role but an app's.
pub const MAIN: &str = "main";

/// An app's role in the instance that the apps of a workspace share: `a_` and 8 random characters.
/// Its database has the same name.
pub fn is_app_role(r: &str) -> bool {
    r.strip_prefix("a_")
        .is_some_and(|name| name.len() == 8 && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
}

/// Sessions of one app at most, with those that rest (crate::session): as many as Postgres lets
/// its role have connections, so an app that forgets to close its own hears of it as it would
/// from Postgres.
pub const APP_SESSIONS: usize = 100;

/// The one database that `role` opens.
pub fn database_of(role: &str) -> &str {
    if is_app_role(role) { role } else { MAIN }
}

/// Roles a login (and so a tenant) may use: the database's own, an app's, a
/// project's role in a Workspace DB, and that project's preview login.
fn valid_role(r: &str) -> bool {
    matches!(r, "app" | "migration" | "readonly")
        || is_app_role(r)
        || r.strip_prefix("project_").is_some_and(|p| valid_ref(p) || p.strip_suffix("_preview").is_some_and(valid_ref))
}

/// The Data API's two logins (fleet-protocol.md "Data API service"). Like `platform` they have
/// upstream credentials in `roles` and never a login: only the `data` listener may use them.
pub const DATA_ROLES: [&str; 2] = ["authenticator", "oxa_service"];

pub fn is_data_role(r: &str) -> bool {
    DATA_ROLES.contains(&r)
}

/// Roles the router may log in upstream as: the tenant roles, `platform` and the Data API's.
fn valid_upstream_role(r: &str) -> bool {
    valid_role(r) || r == PLATFORM_ROLE || is_data_role(r)
}

impl DbRoute {
    /// The `data` listener may open `login` for this database: the API is on (`pool.data`) and
    /// the route carries the login's keys.
    pub fn serves_data(&self, login: &str) -> bool {
        is_data_role(login) && self.data_size > 0 && self.roles.contains_key(login)
    }
}

fn decode_key(field: &str, b64: &str) -> Result<Key, RouteError> {
    let raw = Zeroizing::new(BASE64.decode(b64.as_bytes()).map_err(|_| err(format!("{field}: invalid base64")))?);
    if raw.len() != KEY_LEN {
        return Err(err(format!("{field}: expected {KEY_LEN} bytes")));
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&raw);
    Ok(key)
}

/// The URL of an agent's endpoint, in the routes' field `field`.
pub fn parse_agent_url(field: &str, url: &str) -> Result<WakeTarget, RouteError> {
    let bad = |what: &str| err(format!("{field}: {what}"));
    let uri: Uri = url.parse().map_err(|_| bad("invalid URL"))?;
    if uri.scheme_str() != Some("https") {
        return Err(bad("must be https"));
    }
    let host = uri.host().ok_or_else(|| bad("missing host"))?;
    let host: IpAddr =
        host.trim_start_matches('[').trim_end_matches(']').parse().map_err(|_| bad("host must be an IP address"))?;
    let port = uri.port_u16().unwrap_or(443);
    let path = uri.path_and_query().map(|p| p.as_str().to_owned()).unwrap_or_else(|| "/".to_owned());
    Ok(WakeTarget { host, port, path })
}

fn default_mode(user: &str, role: &str) -> PoolMode {
    if user.starts_with("s_") || role == "migration" || role == "readonly" || is_app_role(role) {
        PoolMode::Session
    } else {
        PoolMode::Transaction
    }
}

fn parse_database(raw: RawDatabase) -> Result<DbRoute, RouteError> {
    if !valid_ref(&raw.db_ref) {
        return Err(err("invalid ref"));
    }
    let upstream = match raw.upstream {
        None => None,
        Some(u) => {
            let ip: IpAddr = u.address.parse().map_err(|_| err("upstream.address must be an IP address"))?;
            if u.port == 0 {
                return Err(err("upstream.port must be positive"));
            }
            let wake = u.wake_url.as_deref().map(|url| parse_agent_url("wake_url", url)).transpose()?;
            Some(Upstream { instance_id: u.instance_id, node_id: u.node_id, addr: SocketAddr::new(ip, u.port), wake })
        }
    };
    if raw.pool.size == 0
        || raw.pool.size > 1000
        || raw.pool.max_clients == 0
        || raw.pool.max_clients > 100_000
        || raw.pool.platform == 0
        || raw.pool.platform > 100
        || raw.pool.data > 100
    {
        return Err(err("pool sizes out of range"));
    }
    let mut roles = HashMap::with_capacity(raw.roles.len());
    for (name, r) in raw.roles {
        if !valid_upstream_role(&name) {
            return Err(err("invalid role name"));
        }
        let client_key = decode_key("client_key", &r.client_key)?;
        let server_key = r.server_key.as_deref().map(|k| decode_key("server_key", k)).transpose()?;
        let previous = match r.previous {
            None => None,
            Some(p) => Some(Box::new(RoleCreds {
                client_key: decode_key("previous.client_key", &p.client_key)?,
                server_key: p.server_key.as_deref().map(|k| decode_key("previous.server_key", k)).transpose()?,
                previous: None,
            })),
        };
        roles.insert(name, RoleCreds { client_key, server_key, previous });
    }
    let mut logins = HashMap::with_capacity(raw.logins.len());
    for l in raw.logins {
        // `platform` and the Data API's logins are never logins here: neither as the role nor as
        // the user name a client would type.
        if !valid_name(&l.user) || l.user == PLATFORM_ROLE || is_data_role(&l.user) || !valid_role(&l.role) {
            return Err(err("invalid login or role name"));
        }
        if l.database.as_deref().unwrap_or(MAIN) != database_of(&l.role) {
            return Err(err("a login's database must be its role's"));
        }
        let mode = match l.mode.as_deref() {
            Some("transaction") => PoolMode::Transaction,
            Some("session") => PoolMode::Session,
            Some(_) | None => default_mode(&l.user, &l.role),
        };
        if l.scram.iterations == 0 {
            return Err(err("scram.iterations must be positive"));
        }
        let salt = BASE64.decode(l.scram.salt.as_bytes()).map_err(|_| err("scram.salt: invalid base64"))?;
        if salt.is_empty() || salt.len() > 64 {
            return Err(err("scram.salt: invalid length"));
        }
        let verifier = Verifier {
            iterations: l.scram.iterations,
            salt,
            stored_key: decode_key("stored_key", &l.scram.stored_key)?,
            server_key: decode_key("server_key", &l.scram.server_key)?,
        };
        let expires_at = l.expires_at.as_deref().map(|t| parse_time("expires_at", t)).transpose()?;
        let previous = match l.scram.previous {
            None => None,
            Some(p) => Some(PreviousVerifier {
                stored_key: decode_key("previous.stored_key", &p.stored_key)?,
                server_key: decode_key("previous.server_key", &p.server_key)?,
                until: parse_time("previous.until", &p.until)?,
            }),
        };
        let login = Login { user: l.user.clone(), role: l.role, mode, verifier, expires_at, previous };
        logins.insert(l.user, Arc::new(login));
    }
    let traffic = match raw.traffic.as_ref().filter(|v| !v.is_null()).map(crate::traffic::parse) {
        Some(Ok(rules)) => Some(Arc::new(rules)),
        Some(Err(e)) => {
            tracing::warn!(db_ref = %raw.db_ref, error = %e, "traffic rules ignored");
            None
        }
        None => None,
    };
    Ok(DbRoute {
        db_ref: raw.db_ref,
        database_id: raw.database_id,
        status: DbStatus::parse(&raw.status),
        upstream,
        pool_size: raw.pool.size as usize,
        max_clients: raw.pool.max_clients as usize,
        platform_size: raw.pool.platform as usize,
        data_size: raw.pool.data as usize,
        roles,
        logins,
        traffic,
    })
}

/// Parses a snapshot. Returns it with the refs of skipped (invalid)
/// databases.
pub fn parse_snapshot(body: &[u8]) -> Result<(Snapshot, Vec<String>), RouteError> {
    let raw: RawSnapshot = serde_json::from_slice(body).map_err(|e| err(format!("invalid routes JSON: {e}")))?;
    let mut databases = HashMap::with_capacity(raw.databases.len());
    let mut skipped = Vec::new();
    for value in raw.databases {
        let label = value
            .get("ref")
            .and_then(|r| r.as_str())
            .filter(|r| valid_ref(r))
            .map(str::to_owned)
            .unwrap_or_else(|| "<invalid>".to_owned());
        let db = serde_json::from_value::<RawDatabase>(value).map_err(|e| err(e.to_string())).and_then(parse_database);
        match db {
            Ok(db) => {
                if databases.contains_key(&db.db_ref) {
                    skipped.push(db.db_ref.clone());
                    continue;
                }
                databases.insert(db.db_ref.clone(), Arc::new(db));
            }
            Err(e) => {
                tracing::warn!(db_ref = %label, error = %e, "skipping an invalid database in the routes snapshot");
                skipped.push(label);
            }
        }
    }
    let mock_secret = match raw.scram_mock_secret {
        None => None,
        Some(s) => {
            let raw =
                Zeroizing::new(BASE64.decode(s.as_bytes()).map_err(|_| err("scram_mock_secret: invalid base64"))?);
            if raw.len() < 16 {
                return Err(err("scram_mock_secret: too short"));
            }
            Some(Zeroizing::new(crate::scram::sha256(&raw)))
        }
    };
    Ok((Snapshot { generation: raw.generation, databases, apps: Apps::parse(raw.apps), mock_secret }, skipped))
}

// ---- the store -------------------------------------------------------------------

/// The current snapshot, shared by every session, and a change signal.
pub struct RouteStore {
    current: RwLock<Arc<Snapshot>>,
    changed: watch::Sender<u64>,
    received: std::sync::atomic::AtomicBool,
}

impl Default for RouteStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteStore {
    pub fn new() -> Self {
        let (changed, _) = watch::channel(0);
        Self {
            current: RwLock::new(Arc::new(Snapshot::default())),
            changed,
            received: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        match self.current.read() {
            Ok(g) => g.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    pub fn get(&self, db_ref: &str) -> Option<Arc<DbRoute>> {
        self.snapshot().databases.get(db_ref).cloned()
    }

    /// Whether any snapshot has been received since start.
    pub fn has_snapshot(&self) -> bool {
        self.received.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Waits until the first snapshot is installed, at most `within`; whether
    /// there is one.
    pub async fn first_snapshot(&self, within: std::time::Duration) -> bool {
        let mut changed = self.changed.subscribe();
        if self.has_snapshot() {
            return true;
        }
        let wait = async {
            while !self.has_snapshot() {
                if changed.changed().await.is_err() {
                    break;
                }
            }
        };
        let _ = tokio::time::timeout(within, wait).await;
        self.has_snapshot()
    }

    /// Replaces the snapshot and wakes every waiter. Returns the previous one.
    pub fn replace(&self, snapshot: Snapshot) -> Arc<Snapshot> {
        self.replace_then(snapshot, |_| {})
    }

    /// Replaces the snapshot, runs `apply` with it (the pools take their
    /// new routes), and only then wakes waiters, so a woken waiter sees the
    /// change everywhere.
    pub fn replace_then(&self, snapshot: Snapshot, apply: impl FnOnce(&Arc<Snapshot>)) -> Arc<Snapshot> {
        let generation = snapshot.generation;
        let next = Arc::new(snapshot);
        let prev = match self.current.write() {
            Ok(mut g) => std::mem::replace(&mut *g, next.clone()),
            Err(poisoned) => std::mem::replace(&mut *poisoned.into_inner(), next.clone()),
        };
        self.received.store(true, std::sync::atomic::Ordering::Release);
        apply(&next);
        self.changed.send_modify(|g| *g = generation.max(g.wrapping_add(1)));
        prev
    }

    /// A receiver that resolves on every replacement.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn first_snapshot_waits_for_the_first_install_or_gives_up() {
        let store = std::sync::Arc::new(RouteStore::new());
        assert!(!store.first_snapshot(std::time::Duration::from_millis(100)).await);
        let later = store.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            later.replace(Snapshot::default());
        });
        assert!(store.first_snapshot(std::time::Duration::from_secs(10)).await);
    }

    fn key_b64(b: u8) -> String {
        BASE64.encode(&[b; 32])
    }

    fn sample() -> String {
        serde_json::json!({
            "generation": 118,
            "databases": [{
                "ref": "k3x9p2m7q4r8tz",
                "database_id": "0193",
                "status": "ready",
                "upstream": { "instance_id": "i1", "node_id": "n1", "address": "10.96.7.12", "port": 5432,
                              "wake_url": "https://10.90.0.7:8491/node/v1/instances/i1/wake" },
                "pool": { "size": 5, "max_clients": 200, "platform": 4 },
                "roles": { "app": { "client_key": key_b64(1) }, "migration": { "client_key": key_b64(2) },
                           "readonly": { "client_key": key_b64(3) } },
                "logins": [
                    { "user": "app", "role": "app", "mode": "transaction",
                      "scram": { "iterations": 4096, "salt": BASE64.encode(b"0123456789abcdef"),
                                 "stored_key": key_b64(4), "server_key": key_b64(5) }, "expires_at": null },
                    { "user": "s_7hq2m4xk", "role": "migration", "mode": "session",
                      "scram": { "iterations": 4096, "salt": BASE64.encode(b"0123456789abcdef"),
                                 "stored_key": key_b64(6), "server_key": key_b64(7) },
                      "expires_at": "2020-01-01T00:00:00Z" }
                ]
            }, {
                "ref": "bad ref",
                "status": "ready", "upstream": null, "pool": { "size": 5, "max_clients": 200 }
            }, {
                "ref": "aaaaaaaaaaaaaa", "status": "restoring", "upstream": null,
                "pool": { "size": 15, "max_clients": 200 }, "roles": {}, "logins": []
            }]
        })
        .to_string()
    }

    #[test]
    fn parses_the_contract_example() {
        let (snap, skipped) = parse_snapshot(sample().as_bytes()).unwrap();
        assert_eq!(snap.generation, 118);
        assert_eq!(skipped, vec!["<invalid>".to_owned()]);
        let db = snap.databases.get("k3x9p2m7q4r8tz").unwrap();
        assert_eq!(db.status, DbStatus::Ready);
        let up = db.upstream.as_ref().unwrap();
        assert_eq!(up.addr, "10.96.7.12:5432".parse().unwrap());
        let wake = up.wake.as_ref().unwrap();
        assert_eq!(wake.host, "10.90.0.7".parse::<IpAddr>().unwrap());
        assert_eq!(wake.port, 8491);
        assert_eq!(wake.path, "/node/v1/instances/i1/wake");
        assert_eq!(db.pool_size, 5);
        assert_eq!(db.platform_size, 4);
        assert_eq!(*db.roles["app"].client_key, [1u8; 32]);
        let app = &db.logins["app"];
        assert_eq!(app.mode, PoolMode::Transaction);
        assert!(app.expires_at.is_none());
        let s = &db.logins["s_7hq2m4xk"];
        assert!(s.is_session_login());
        assert_eq!(s.mode, PoolMode::Session);
        assert!(s.expired(SystemTime::now()));
        assert_eq!(snap.next_expiry(), s.expires_at);
        let restoring = snap.databases.get("aaaaaaaaaaaaaa").unwrap();
        assert_eq!(restoring.status, DbStatus::Restoring);
        assert!(restoring.upstream.is_none());
        assert_eq!(
            restoring.platform_size, DEFAULT_PLATFORM as usize,
            "an older control plane sends no platform share"
        );
    }

    #[test]
    fn a_rotation_carries_the_old_keys_until_their_end() {
        let body = serde_json::json!({
            "generation": 2,
            "databases": [{
                "ref": "k3x9p2m7q4r8tz", "status": "ready", "upstream": null,
                "pool": { "size": 5, "max_clients": 200 },
                "roles": { "app": { "client_key": key_b64(1),
                                    "previous": { "client_key": key_b64(8), "until": "2999-01-01T00:00:00Z" } } },
                "logins": [{ "user": "app", "role": "app",
                    "scram": { "iterations": 4096, "salt": BASE64.encode(b"0123456789abcdef"),
                               "stored_key": key_b64(4), "server_key": key_b64(5),
                               "previous": { "stored_key": key_b64(9), "server_key": key_b64(10),
                                             "until": "2999-01-01T00:00:00Z" } } }]
            }]
        });
        let (snap, skipped) = parse_snapshot(body.to_string().as_bytes()).unwrap();
        assert!(skipped.is_empty());
        let db = &snap.databases["k3x9p2m7q4r8tz"];
        assert_eq!(*db.roles["app"].previous.as_ref().unwrap().client_key, [8u8; 32]);
        let app = &db.logins["app"];
        let now = SystemTime::now();
        assert!(app.accepts(&[4u8; 32], now), "the new password");
        assert!(app.accepts(&[9u8; 32], now), "the old one until its end");
        assert!(!app.accepts(&[7u8; 32], now));
        let until = app.previous.as_ref().unwrap().until;
        assert!(!app.accepts(&[9u8; 32], until), "not at its end");
        assert!(app.accepts(&[4u8; 32], until));
        assert_eq!(snap.next_expiry(), Some(until), "the expiry timer wakes at the end");
        // A previous with a bad key or time refuses the database, as any bad key.
        let bad = body.to_string().replace("2999-01-01T00:00:00Z", "soon");
        let (snap, skipped) = parse_snapshot(bad.as_bytes()).unwrap();
        assert!(snap.databases.is_empty() && skipped.len() == 1);
    }

    #[test]
    fn a_platform_share_out_of_range_is_skipped() {
        for platform in [0, 101] {
            let route = serde_json::json!({
                "generation": 1,
                "databases": [{ "ref": "k3x9p2m7q4r8tz", "status": "ready", "upstream": null,
                    "pool": { "size": 5, "max_clients": 200, "platform": platform } }]
            });
            let (snap, skipped) = parse_snapshot(route.to_string().as_bytes()).unwrap();
            assert!(snap.databases.is_empty(), "platform {platform}");
            assert_eq!(skipped, vec!["k3x9p2m7q4r8tz".to_owned()]);
        }
    }

    #[test]
    fn rejects_invalid_entries() {
        let bad_key = serde_json::json!({
            "generation": 1,
            "databases": [{ "ref": "k3x9p2m7q4r8tz", "status": "ready", "upstream": null,
                "pool": { "size": 5, "max_clients": 200 }, "roles": { "app": { "client_key": "AAAA" } } }]
        });
        let (snap, skipped) = parse_snapshot(bad_key.to_string().as_bytes()).unwrap();
        assert!(snap.databases.is_empty());
        assert_eq!(skipped, vec!["k3x9p2m7q4r8tz".to_owned()]);

        let hostname = serde_json::json!({
            "generation": 1,
            "databases": [{ "ref": "k3x9p2m7q4r8tz", "status": "ready",
                "upstream": { "address": "db.example.com", "port": 5432 },
                "pool": { "size": 5, "max_clients": 200 } }]
        });
        let (snap, _) = parse_snapshot(hostname.to_string().as_bytes()).unwrap();
        assert!(snap.databases.is_empty());
        assert!(parse_snapshot(b"{").is_err());
        assert!(parse_snapshot(b"{\"generation\": 1}").is_err());
    }

    #[test]
    fn platform_role_is_upstream_only() {
        let snapshot = |logins: serde_json::Value| {
            serde_json::json!({
                "generation": 1,
                "databases": [{ "ref": "k3x9p2m7q4r8tz", "status": "ready", "upstream": null,
                    "pool": { "size": 5, "max_clients": 200 },
                    "roles": { "app": { "client_key": key_b64(1) },
                               "platform": { "client_key": key_b64(2), "server_key": key_b64(3) } },
                    "logins": logins }]
            })
            .to_string()
        };
        let scram = serde_json::json!({ "iterations": 4096, "salt": BASE64.encode(b"0123456789abcdef"),
                                         "stored_key": key_b64(4), "server_key": key_b64(5) });
        let (snap, skipped) = parse_snapshot(snapshot(serde_json::json!([])).as_bytes()).unwrap();
        assert!(skipped.is_empty());
        let db = snap.databases.get("k3x9p2m7q4r8tz").unwrap();
        assert_eq!(*db.roles[PLATFORM_ROLE].client_key, [2u8; 32]);
        assert!(db.roles[PLATFORM_ROLE].server_key.is_some());
        assert!(db.logins.is_empty());

        // A login may neither use the role nor be named after it.
        for login in [
            serde_json::json!({ "user": "s_7hq2m4xk", "role": "platform", "scram": scram }),
            serde_json::json!({ "user": "platform", "role": "platform", "scram": scram }),
            serde_json::json!({ "user": "platform", "role": "app", "scram": scram }),
        ] {
            let (snap, skipped) = parse_snapshot(snapshot(serde_json::json!([login])).as_bytes()).unwrap();
            assert!(snap.databases.is_empty(), "{login}");
            assert_eq!(skipped, vec!["k3x9p2m7q4r8tz".to_owned()]);
        }
    }

    #[test]
    fn an_apps_login_has_its_roles_database_and_no_other() {
        let snapshot = |user: &str, role: &str, database: Option<&str>| {
            let scram = serde_json::json!({ "iterations": 4096, "salt": BASE64.encode(b"0123456789abcdef"),
                                             "stored_key": key_b64(4), "server_key": key_b64(5) });
            let mut login = serde_json::json!({ "user": user, "role": role, "scram": scram });
            if let Some(d) = database {
                login["database"] = d.into();
            }
            let route = serde_json::json!({
                "generation": 1,
                "databases": [{ "ref": "k3x9p2m7q4r8tz", "status": "ready", "upstream": null,
                    "pool": { "size": 5, "max_clients": 200 }, "logins": [login] }],
                "apps": [{ "databases": [{ "user": "umami", "database": "umami", "ref": "k3x9p2m7q4r8tz",
                                           "login": "a_7hq2m4xk" }] }]
            });
            parse_snapshot(route.to_string().as_bytes()).unwrap().0
        };
        let snap = snapshot("a_7hq2m4xk", "a_7hq2m4xk", Some("a_7hq2m4xk"));
        assert_eq!(snap.databases["k3x9p2m7q4r8tz"].logins["a_7hq2m4xk"].mode, PoolMode::Session);
        assert!(!snap.apps.is_empty());
        assert_eq!(snapshot("app", "app", None).databases.len(), 1);
        assert_eq!(snapshot("app", "app", Some("main")).databases.len(), 1);
        for (role, database) in [
            ("a_7hq2m4xk", None),
            ("a_7hq2m4xk", Some("main")),
            ("a_7hq2m4xk", Some("a_00000001")),
            ("app", Some("a_7hq2m4xk")),
        ] {
            assert!(snapshot(role, role, database).databases.is_empty(), "{role} on {database:?}");
        }
    }

    #[test]
    fn data_logins_are_upstream_only_and_need_pool_data() {
        let snapshot = |pool: serde_json::Value, logins: serde_json::Value| {
            serde_json::json!({
                "generation": 1,
                "databases": [{ "ref": "k3x9p2m7q4r8tz", "status": "ready", "upstream": null,
                    "pool": pool,
                    "roles": { "app": { "client_key": key_b64(1) },
                               "authenticator": { "client_key": key_b64(2), "server_key": key_b64(3) },
                               "oxa_service": { "client_key": key_b64(4), "server_key": key_b64(5) } },
                    "logins": logins }]
            })
            .to_string()
        };
        let on = serde_json::json!({ "size": 5, "max_clients": 200, "data": 8 });
        let (snap, skipped) = parse_snapshot(snapshot(on.clone(), serde_json::json!([])).as_bytes()).unwrap();
        assert!(skipped.is_empty());
        let db = snap.databases.get("k3x9p2m7q4r8tz").unwrap();
        assert_eq!(db.data_size, 8);
        assert!(db.serves_data("authenticator") && db.serves_data("oxa_service"));
        assert!(!db.serves_data("app") && !db.serves_data("platform"), "only the two");

        // Without `pool.data` (the API is off): the keys are there, the listener refuses.
        let off = serde_json::json!({ "size": 5, "max_clients": 200 });
        let (snap, _) = parse_snapshot(snapshot(off, serde_json::json!([])).as_bytes()).unwrap();
        let db = snap.databases.get("k3x9p2m7q4r8tz").unwrap();
        assert_eq!(db.data_size, 0);
        assert!(!db.serves_data("authenticator"));

        let too_many = serde_json::json!({ "size": 5, "max_clients": 200, "data": 101 });
        let (snap, _) = parse_snapshot(snapshot(too_many, serde_json::json!([])).as_bytes()).unwrap();
        assert!(snap.databases.is_empty());

        // A login may neither use the roles nor be named after them.
        let scram = serde_json::json!({ "iterations": 4096, "salt": BASE64.encode(b"0123456789abcdef"),
                                         "stored_key": key_b64(6), "server_key": key_b64(7) });
        for login in [
            serde_json::json!({ "user": "s_7hq2m4xk", "role": "authenticator", "scram": scram }),
            serde_json::json!({ "user": "authenticator", "role": "app", "scram": scram }),
            serde_json::json!({ "user": "oxa_service", "role": "app", "scram": scram }),
            serde_json::json!({ "user": "app", "role": "oxa_service", "scram": scram }),
        ] {
            let (snap, skipped) = parse_snapshot(snapshot(on.clone(), serde_json::json!([login])).as_bytes()).unwrap();
            assert!(snap.databases.is_empty(), "{login}");
            assert_eq!(skipped, vec!["k3x9p2m7q4r8tz".to_owned()]);
        }
    }

    #[test]
    fn names() {
        assert!(valid_ref("k3x9p2m7q4r8tz"));
        assert!(!valid_ref("3x9p2m7q4r8tzk"));
        assert!(!valid_ref("k3x9p2m7q4r8t"));
        assert!(!valid_ref("K3X9P2M7Q4R8TZ"));
        assert!(valid_role("project_k3x9p2m7q4r8tz"));
        assert!(valid_role("project_k3x9p2m7q4r8tz_preview"));
        assert!(!valid_role("project_k3x9p2m7q4r8tz_preview_preview"));
        assert!(!valid_role("project__preview"));
        assert!(!valid_role("project_k3x9p2m7q4r8tz_other"));
        assert!(!valid_role("postgres"));
        assert!(!valid_role("platform"));
        assert!(valid_role("a_7hq2m4xk"));
        for other in ["a_7hq2m4x", "a_7hq2m4xkk", "a_7hq2m4xK", "a_7hq2_4xk", "b_7hq2m4xk", "a_"] {
            assert!(!valid_role(other), "{other}");
        }
        assert_eq!((database_of("a_7hq2m4xk"), database_of("app")), ("a_7hq2m4xk", "main"));
        assert!(valid_upstream_role("platform"));
        assert!(!valid_upstream_role("postgres"));
        assert!(valid_name("s_7hq2m4xk"));
        assert!(!valid_name("a.b"));
        assert_eq!(default_mode("s_x", "app"), PoolMode::Session);
        assert_eq!(default_mode("a_7hq2m4xk", "a_7hq2m4xk"), PoolMode::Session);
        assert_eq!(default_mode("app", "app"), PoolMode::Transaction);
        assert_eq!(default_mode("project_k3x9p2m7q4r8tz", "project_k3x9p2m7q4r8tz"), PoolMode::Transaction);
        assert_eq!(
            default_mode("project_k3x9p2m7q4r8tz_preview", "project_k3x9p2m7q4r8tz_preview"),
            PoolMode::Transaction
        );
    }

    #[test]
    fn store_notifies() {
        let store = RouteStore::new();
        let mut rx = store.subscribe();
        assert!(!store.has_snapshot());
        let (snap, _) = parse_snapshot(sample().as_bytes()).unwrap();
        store.replace(snap);
        assert!(rx.has_changed().unwrap());
        rx.borrow_and_update();
        assert!(store.has_snapshot());
        assert!(store.get("k3x9p2m7q4r8tz").is_some());
    }
}
