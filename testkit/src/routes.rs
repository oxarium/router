//! SCRAM key material and routes snapshots in the contract's JSON shape.

use std::net::SocketAddr;

use data_encoding::BASE64;
use ring::{digest, hmac, pbkdf2};
use serde_json::{Value, json};

/// SCRAM-SHA-256 keys derived from a password.
#[derive(Clone, Debug)]
pub struct Keys {
    pub iterations: u32,
    pub salt: Vec<u8>,
    pub client_key: [u8; 32],
    pub stored_key: [u8; 32],
    pub server_key: [u8; 32],
}

fn hmac256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut out = [0u8; 32];
    out.copy_from_slice(hmac::sign(&k, data).as_ref());
    out
}

impl Keys {
    /// Derives keys like Postgres does for `password`.
    pub fn derive(password: &str, iterations: u32) -> Self {
        let mut salt = vec![0u8; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut salt).unwrap();
        Self::derive_with(password, &salt, iterations)
    }

    pub fn derive_with(password: &str, salt: &[u8], iterations: u32) -> Self {
        let mut salted = [0u8; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            std::num::NonZeroU32::new(iterations).unwrap(),
            salt,
            password.as_bytes(),
            &mut salted,
        );
        let client_key = hmac256(&salted, b"Client Key");
        let server_key = hmac256(&salted, b"Server Key");
        let mut stored_key = [0u8; 32];
        stored_key.copy_from_slice(digest::digest(&digest::SHA256, &client_key).as_ref());
        Self { iterations, salt: salt.to_vec(), client_key, stored_key, server_key }
    }

    /// The `rolpassword` value Postgres accepts in `ALTER ROLE … PASSWORD`.
    pub fn pg_verifier(&self) -> String {
        format!(
            "SCRAM-SHA-256${}:{}${}:{}",
            self.iterations,
            BASE64.encode(&self.salt),
            BASE64.encode(&self.stored_key),
            BASE64.encode(&self.server_key)
        )
    }

    pub fn scram_json(&self) -> Value {
        json!({
            "iterations": self.iterations,
            "salt": BASE64.encode(&self.salt),
            "stored_key": BASE64.encode(&self.stored_key),
            "server_key": BASE64.encode(&self.server_key),
        })
    }
}

#[derive(Clone, Debug)]
pub struct LoginSpec {
    pub user: String,
    pub role: String,
    pub mode: &'static str,
    pub keys: Keys,
    pub expires_at: Option<time::OffsetDateTime>,
}

#[derive(Clone, Debug)]
pub struct UpstreamSpec {
    pub instance_id: String,
    pub node_id: String,
    pub addr: SocketAddr,
    pub wake_url: Option<String>,
}

/// One database entry of a routes snapshot.
#[derive(Clone, Debug)]
pub struct DbSpec {
    pub db_ref: String,
    pub status: &'static str,
    pub upstream: Option<UpstreamSpec>,
    pub pool_size: u32,
    pub max_clients: u32,
    /// `pool.data` (the Data API on); 0: left out.
    pub data_pool: u32,
    /// Role name → keys of the upstream role.
    pub roles: Vec<(String, Keys)>,
    pub logins: Vec<LoginSpec>,
    /// Include `server_key` in `roles` (an extension the contract lacks).
    pub role_server_keys: bool,
    /// The `traffic` block (database.md "Traffic control").
    pub traffic: Option<Value>,
    /// During a rotation: a role's old keys (`roles.*.previous`) and until when.
    pub previous_roles: Vec<(String, Keys, time::OffsetDateTime)>,
    /// During a rotation: a login's old keys (`logins[].scram.previous`) and until when.
    pub previous_logins: Vec<(String, Keys, time::OffsetDateTime)>,
}

fn rfc3339(t: time::OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339).unwrap()
}

impl DbSpec {
    pub fn to_json(&self) -> Value {
        let mut roles = serde_json::Map::new();
        for (name, k) in &self.roles {
            let mut r = json!({ "client_key": BASE64.encode(&k.client_key) });
            if self.role_server_keys {
                r["server_key"] = json!(BASE64.encode(&k.server_key));
            }
            if let Some((_, old, until)) = self.previous_roles.iter().find(|(n, _, _)| n == name) {
                r["previous"] = json!({ "client_key": BASE64.encode(&old.client_key), "until": rfc3339(*until) });
                if self.role_server_keys {
                    r["previous"]["server_key"] = json!(BASE64.encode(&old.server_key));
                }
            }
            roles.insert(name.clone(), r);
        }
        let logins: Vec<Value> = self
            .logins
            .iter()
            .map(|l| {
                let mut scram = l.keys.scram_json();
                if let Some((_, old, until)) = self.previous_logins.iter().find(|(u, _, _)| *u == l.user) {
                    scram["previous"] = json!({
                        "stored_key": BASE64.encode(&old.stored_key),
                        "server_key": BASE64.encode(&old.server_key),
                        "until": rfc3339(*until),
                    });
                }
                let mut login = json!({
                    "user": l.user,
                    "role": l.role,
                    "mode": l.mode,
                    "scram": scram,
                    "expires_at": l.expires_at.map(rfc3339),
                });
                // An app's role has a database of its own, every other one `main`.
                if l.role.starts_with("a_") {
                    login["database"] = json!(l.role);
                }
                login
            })
            .collect();
        let upstream = self.upstream.as_ref().map(|u| {
            json!({
                "instance_id": u.instance_id,
                "node_id": u.node_id,
                "address": u.addr.ip().to_string(),
                "port": u.addr.port(),
                "wake_url": u.wake_url,
            })
        });
        json!({
            "ref": self.db_ref,
            "database_id": format!("db-{}", self.db_ref),
            "status": self.status,
            "upstream": upstream,
            "pool": if self.data_pool > 0 {
                json!({ "size": self.pool_size, "max_clients": self.max_clients, "data": self.data_pool })
            } else {
                json!({ "size": self.pool_size, "max_clients": self.max_clients })
            },
            "roles": Value::Object(roles),
            "logins": logins,
            "traffic": self.traffic,
        })
    }
}

/// A fresh random database ref (14 chars, `[a-z0-9]`, starting with a letter).
pub fn new_ref() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = [0u8; 14];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).unwrap();
    bytes
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let n = if i == 0 { 26 } else { ALPHABET.len() };
            ALPHABET[(*b as usize) % n] as char
        })
        .collect()
}

/// A random password.
pub fn new_password() -> String {
    let mut bytes = [0u8; 18];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).unwrap();
    data_encoding::BASE64URL_NOPAD.encode(&bytes)
}
