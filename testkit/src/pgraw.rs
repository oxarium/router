//! A raw Postgres protocol client for attack tests: it logs in with SCRAM like any client, then
//! sends whatever bytes a test wants (announced and never sent messages, large `Bind`s).

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use data_encoding::BASE64;
use ring::hmac;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

use crate::routes::Keys;

/// Largest backend message this client reads.
const MAX_READ: usize = 1 << 20;

/// Connects to `addr` from `local` (another loopback address stands for another client).
pub async fn connect_from(local: IpAddr, addr: SocketAddr) -> std::io::Result<TcpStream> {
    let socket = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    socket.bind(SocketAddr::new(local, 0))?;
    socket.connect(addr).await
}

/// [`connect_from`] with a small receive buffer of the client's own (the kernel's at least
/// doubles it): what the router sends is then held by the router, not by this socket.
pub async fn connect_small_from(local: IpAddr, addr: SocketAddr, receive_buffer: u32) -> std::io::Result<TcpStream> {
    let socket = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    socket.set_recv_buffer_size(receive_buffer)?;
    socket.bind(SocketAddr::new(local, 0))?;
    socket.connect(addr).await
}

/// The startup message (protocol 3.0).
pub fn startup(user: &str, database: &str) -> Vec<u8> {
    let mut body = 196_608u32.to_be_bytes().to_vec();
    for (k, v) in [("user", user), ("database", database)] {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut out = ((body.len() + 4) as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

/// A frontend message.
pub fn message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// The head of a frontend message of `body_len` bytes whose body follows later (or never).
pub fn announce(tag: u8, body_len: usize) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&((body_len + 4) as u32).to_be_bytes());
    out
}

/// `Parse` of a named statement without parameter types.
pub fn parse(name: &str, query: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(name.as_bytes());
    body.push(0);
    body.extend_from_slice(query.as_bytes());
    body.push(0);
    body.extend_from_slice(&0u16.to_be_bytes());
    message(b'P', &body)
}

/// The part of a `Bind` before its only parameter's value (binary), for a value of `len` bytes;
/// [`bind_tail`] follows the value.
pub fn bind_head(portal: &str, statement: &str, len: usize) -> Vec<u8> {
    let mut rest = Vec::new();
    rest.extend_from_slice(portal.as_bytes());
    rest.push(0);
    rest.extend_from_slice(statement.as_bytes());
    rest.push(0);
    rest.extend_from_slice(&1u16.to_be_bytes());
    rest.extend_from_slice(&1u16.to_be_bytes());
    rest.extend_from_slice(&1u16.to_be_bytes());
    rest.extend_from_slice(&(len as u32).to_be_bytes());
    let body_len = rest.len() + len + bind_tail().len();
    let mut out = announce(b'B', body_len);
    out.extend_from_slice(&rest);
    out
}

/// Result formats of a `Bind`: none (text).
pub fn bind_tail() -> Vec<u8> {
    0u16.to_be_bytes().to_vec()
}

/// `Execute` of the unnamed portal, then `Sync`.
pub fn execute_sync() -> Vec<u8> {
    let mut out = message(b'E', &[0, 0, 0, 0, 0]);
    out.extend_from_slice(&message(b'S', &[]));
    out
}

/// Reads one backend message.
pub async fn read_message(s: &mut TcpStream) -> Result<(u8, Vec<u8>), String> {
    let mut head = [0u8; 5];
    s.read_exact(&mut head).await.map_err(|e| format!("read: {e}"))?;
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if !(4..=MAX_READ).contains(&len) {
        return Err(format!("message of {len} bytes"));
    }
    let mut body = vec![0u8; len - 4];
    s.read_exact(&mut body).await.map_err(|e| format!("read: {e}"))?;
    Ok((head[0], body))
}

/// The SQLSTATE of an `ErrorResponse` body.
pub fn error_code(body: &[u8]) -> String {
    body.split(|b| *b == 0)
        .find_map(|f| f.strip_prefix(b"C"))
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .unwrap_or_default()
}

/// Reads until `ReadyForQuery`; the error code of the first error, if any.
pub async fn until_ready(s: &mut TcpStream, timeout: Duration) -> Result<Option<String>, String> {
    tokio::time::timeout(timeout, async {
        let mut error = None;
        loop {
            match read_message(s).await? {
                (b'Z', _) => return Ok(error),
                (b'E', body) => {
                    let code = error_code(&body);
                    if code.starts_with("57") || code.starts_with("08") || code == "53300" {
                        return Err(format!("ended: {code}"));
                    }
                    error.get_or_insert(code);
                }
                _ => {}
            }
        }
    })
    .await
    .map_err(|_| "no ReadyForQuery in time".to_owned())?
}

fn hmac256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut out = [0u8; 32];
    out.copy_from_slice(hmac::sign(&k, data).as_ref());
    out
}

fn auth_code(body: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(body.get(..4)?.try_into().ok()?))
}

/// Logs in as `user` to `main` with the login's keys and reads up to the first
/// `ReadyForQuery`.
pub async fn login(s: &mut TcpStream, user: &str, keys: &Keys) -> Result<(), String> {
    login_to(s, user, "main", keys).await
}

/// [`login`] to another database.
pub async fn login_to(s: &mut TcpStream, user: &str, database: &str, keys: &Keys) -> Result<(), String> {
    let w = |e: std::io::Error| format!("write: {e}");
    s.write_all(&startup(user, database)).await.map_err(w)?;
    let (tag, body) = read_message(s).await?;
    if tag != b'R' || auth_code(&body) != Some(10) {
        return Err(format!("no SASL request: {}", if tag == b'E' { error_code(&body) } else { (tag as char).into() }));
    }
    let mut nonce = [0u8; 18];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce).map_err(|_| "rand")?;
    let nonce = BASE64.encode(&nonce);
    let first_bare = format!("n=,r={nonce}");
    let first = format!("n,,{first_bare}");
    let mut body = b"SCRAM-SHA-256\0".to_vec();
    body.extend_from_slice(&(first.len() as u32).to_be_bytes());
    body.extend_from_slice(first.as_bytes());
    s.write_all(&message(b'p', &body)).await.map_err(w)?;
    let (tag, body) = read_message(s).await?;
    if tag != b'R' || auth_code(&body) != Some(11) {
        return Err("no server-first".into());
    }
    let server_first = String::from_utf8_lossy(&body[4..]).into_owned();
    let server_nonce = server_first
        .split(',')
        .find_map(|a| a.strip_prefix("r="))
        .filter(|r| r.starts_with(&nonce))
        .ok_or("server-first without our nonce")?;
    let without_proof = format!("c=biws,r={server_nonce}");
    let auth_message = format!("{first_bare},{server_first},{without_proof}");
    let signature = hmac256(&keys.stored_key, auth_message.as_bytes());
    let proof: Vec<u8> = keys.client_key.iter().zip(signature).map(|(k, s)| k ^ s).collect();
    let last = format!("{without_proof},p={}", BASE64.encode(&proof));
    s.write_all(&message(b'p', last.as_bytes())).await.map_err(w)?;
    loop {
        match read_message(s).await? {
            (b'Z', _) => return Ok(()),
            (b'E', body) => return Err(format!("login refused: {}", error_code(&body))),
            _ => {}
        }
    }
}
