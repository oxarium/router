//! SCRAM-SHA-256 (RFC 5802, RFC 7677) without channel binding.
//!
//! * **Server side** (clients → router): verifies a client proof against a
//!   verifier (`StoredKey`, `ServerKey`, salt, iterations). The router never
//!   sees passwords. Unknown users run the same exchange against a
//!   deterministic fake verifier and fail the same way.
//! * **Client side** (router → Postgres): logs in with the role's
//!   `ClientKey`, which is enough to build a proof without the password.
//!
//! Comparisons of secrets are constant-time; key material is wiped on drop.

use std::fmt;

use data_encoding::BASE64;
use ring::{digest, hmac};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub const KEY_LEN: usize = 32;
/// A 32-byte SCRAM key (`ClientKey`, `StoredKey`, `ServerKey`), wiped on drop.
pub type Key = Zeroizing<[u8; KEY_LEN]>;

/// Iterations used for fake verifiers; matches the control plane's verifiers.
pub const FAKE_ITERATIONS: u32 = 4096;
/// Longest client nonce accepted.
const MAX_NONCE_LEN: usize = 512;

/// The server-side secret for one login.
pub struct Verifier {
    pub iterations: u32,
    pub salt: Vec<u8>,
    pub stored_key: Key,
    pub server_key: Key,
}

impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier").field("iterations", &self.iterations).finish_non_exhaustive()
    }
}

/// Why an exchange failed. Never carries peer or secret data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScramError {
    /// The peer sent something that is not a valid SCRAM message.
    Malformed(&'static str),
    /// The proof (or the server signature) does not match.
    InvalidProof,
}

impl fmt::Display for ScramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(m) => write!(f, "malformed SCRAM message: {m}"),
            Self::InvalidProof => f.write_str("invalid SCRAM proof"),
        }
    }
}

impl std::error::Error for ScramError {}

pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; KEY_LEN] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let mut ctx = hmac::Context::with_key(&key);
    for p in parts {
        ctx.update(p);
    }
    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(ctx.sign().as_ref());
    out
}

pub fn sha256(data: &[u8]) -> [u8; KEY_LEN] {
    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(digest::digest(&digest::SHA256, data).as_ref());
    out
}

/// A printable nonce (base64 of 18 random bytes; never contains `,`).
pub fn new_nonce() -> String {
    let mut raw = [0u8; 18];
    crate::rand::fill(&mut raw);
    BASE64.encode(&raw)
}

/// A fake verifier for `user`, derived from `secret`: the same user always
/// gets the same salt, so repeated attempts can't tell it apart from a real
/// login. Its proof check always fails.
pub fn fake_verifier(secret: &[u8; KEY_LEN], user: &str) -> Verifier {
    let salt = hmac_sha256(secret, &[b"oxarium-router fake salt\0", user.as_bytes()]);
    Verifier {
        iterations: FAKE_ITERATIONS,
        salt: salt[..16].to_vec(),
        stored_key: Zeroizing::new(hmac_sha256(secret, &[b"oxarium-router fake stored\0", user.as_bytes()])),
        server_key: Zeroizing::new(hmac_sha256(secret, &[b"oxarium-router fake server\0", user.as_bytes()])),
    }
}

fn valid_nonce(n: &str) -> bool {
    !n.is_empty() && n.len() <= MAX_NONCE_LEN && n.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b',')
}

// ---- server side -----------------------------------------------------------

/// State after the server-first message.
#[derive(Debug)]
pub struct ServerExchange {
    client_first_bare: String,
    server_first: String,
    nonce: String,
    /// Expected `c=` value: base64 of the GS2 header.
    cbind: &'static str,
}

/// Parses the client-first message and builds the server-first message.
pub fn server_first(
    client_first: &[u8],
    verifier: &Verifier,
    server_nonce: &str,
) -> Result<(ServerExchange, String), ScramError> {
    let msg = std::str::from_utf8(client_first).map_err(|_| ScramError::Malformed("not UTF-8"))?;
    // gs2-header: cbind-flag "," [authzid] ","
    let (cbind, rest) = if let Some(rest) = msg.strip_prefix("n,") {
        ("biws", rest)
    } else if let Some(rest) = msg.strip_prefix("y,") {
        // The client supports channel binding but believes the server does
        // not. The router never offers SCRAM-SHA-256-PLUS, so this is fine.
        ("eSws", rest)
    } else if msg.starts_with("p=") {
        return Err(ScramError::Malformed("channel binding is not supported"));
    } else {
        return Err(ScramError::Malformed("invalid GS2 header"));
    };
    let bare = rest.strip_prefix(',').ok_or(ScramError::Malformed("authorization identity is not supported"))?;
    let mut attrs = bare.split(',');
    // The user name in SCRAM is ignored: Postgres uses the startup user.
    match attrs.next() {
        Some(a) if a.starts_with("n=") => {}
        _ => return Err(ScramError::Malformed("missing user name attribute")),
    }
    let client_nonce = match attrs.next() {
        Some(a) => a.strip_prefix("r=").ok_or(ScramError::Malformed("missing nonce"))?,
        None => return Err(ScramError::Malformed("missing nonce")),
    };
    if !valid_nonce(client_nonce) {
        return Err(ScramError::Malformed("invalid nonce"));
    }
    // Optional extensions must be well-formed `x=value` attributes; the
    // reserved mandatory extension `m=` is refused (RFC 5802 §5.1).
    for a in attrs {
        let b = a.as_bytes();
        if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b'=' {
            return Err(ScramError::Malformed("invalid attribute"));
        }
        if b[0] == b'm' {
            return Err(ScramError::Malformed("mandatory extensions are not supported"));
        }
    }
    let nonce = format!("{client_nonce}{server_nonce}");
    let server_first = format!("r={nonce},s={},i={}", BASE64.encode(&verifier.salt), verifier.iterations);
    Ok((
        ServerExchange { client_first_bare: bare.to_owned(), server_first: server_first.clone(), nonce, cbind },
        server_first,
    ))
}

/// Verifies the client-final message. On success returns the server-final
/// message (`v=<signature>`). `fake` forces failure after doing the same work.
pub fn server_final(
    ex: &ServerExchange,
    verifier: &Verifier,
    fake: bool,
    client_final: &[u8],
) -> Result<String, ScramError> {
    server_final_with(ex, verifier, None, fake, client_final).map(|(message, _)| message)
}

/// The old keys of a login during a rotation: its `StoredKey` and `ServerKey`, with the salt and
/// iterations of the current ones.
pub struct PreviousKeys<'a> {
    pub stored_key: &'a Key,
    pub server_key: &'a Key,
}

/// [`server_final`] against the current keys and then `previous` (one exchange: the salt and the
/// iterations are shared). Returns the server-final message, made with the `ServerKey` of the
/// keys that matched, and their `StoredKey`. A proof that matches neither fails exactly as with
/// one verifier.
pub fn server_final_with(
    ex: &ServerExchange,
    verifier: &Verifier,
    previous: Option<PreviousKeys<'_>>,
    fake: bool,
    client_final: &[u8],
) -> Result<(String, Key), ScramError> {
    let msg = std::str::from_utf8(client_final).map_err(|_| ScramError::Malformed("not UTF-8"))?;
    let proof_at = msg.rfind(",p=").ok_or(ScramError::Malformed("missing proof"))?;
    let without_proof = &msg[..proof_at];
    let proof_b64 = &msg[proof_at + 3..];
    let mut attrs = without_proof.split(',');
    match attrs.next() {
        Some(c) if c.strip_prefix("c=") == Some(ex.cbind) => {}
        Some(c) if c.starts_with("c=") => return Err(ScramError::Malformed("channel binding mismatch")),
        _ => return Err(ScramError::Malformed("missing channel binding")),
    }
    match attrs.next() {
        Some(r) if r.strip_prefix("r=").is_some_and(|n| n.as_bytes().ct_eq(ex.nonce.as_bytes()).into()) => {}
        _ => return Err(ScramError::Malformed("nonce mismatch")),
    }
    let mut proof = Zeroizing::new([0u8; KEY_LEN]);
    let decoded = BASE64.decode(proof_b64.as_bytes()).map_err(|_| ScramError::Malformed("invalid proof encoding"))?;
    if decoded.len() != KEY_LEN {
        return Err(ScramError::Malformed("invalid proof length"));
    }
    proof.copy_from_slice(&decoded);

    let auth_message =
        [ex.client_first_bare.as_bytes(), b",", ex.server_first.as_bytes(), b",", without_proof.as_bytes()];
    let current = (&verifier.stored_key, &verifier.server_key);
    let candidates = std::iter::once(current).chain(previous.map(|p| (p.stored_key, p.server_key)));
    for (stored_key, server_key) in candidates {
        if !fake && proof_matches(&proof, stored_key, &auth_message) {
            let server_signature = hmac_sha256(server_key.as_ref(), &auth_message);
            return Ok((format!("v={}", BASE64.encode(&server_signature)), stored_key.clone()));
        }
    }
    if fake {
        // The same work as a real login with a wrong password.
        let _ = proof_matches(&proof, &verifier.stored_key, &auth_message);
    }
    Err(ScramError::InvalidProof)
}

/// Whether `proof` was made with the `ClientKey` whose hash is `stored_key`.
fn proof_matches(proof: &[u8; KEY_LEN], stored_key: &Key, auth_message: &[&[u8]]) -> bool {
    let mut signature = hmac_sha256(stored_key.as_ref(), auth_message);
    let mut client_key = Zeroizing::new([0u8; KEY_LEN]);
    for i in 0..KEY_LEN {
        client_key[i] = proof[i] ^ signature[i];
    }
    signature.zeroize();
    let mut stored = sha256(client_key.as_ref());
    let matches = bool::from(stored.ct_eq(stored_key.as_ref()));
    stored.zeroize();
    matches
}

// ---- client side -----------------------------------------------------------

/// State after the client-first message.
#[derive(Debug)]
pub struct ClientExchange {
    client_nonce: String,
    client_first_bare: String,
}

/// Builds the client-first message (no channel binding, empty user name:
/// Postgres takes the user from the startup message).
pub fn client_first(client_nonce: &str) -> (ClientExchange, String) {
    let bare = format!("n=,r={client_nonce}");
    let msg = format!("n,,{bare}");
    (ClientExchange { client_nonce: client_nonce.to_owned(), client_first_bare: bare }, msg)
}

/// The client-final message and what is needed to check the server's answer.
pub struct ClientFinal {
    pub message: String,
    pub salt: Vec<u8>,
    pub iterations: u32,
    auth_message: Vec<u8>,
}

impl fmt::Debug for ClientFinal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientFinal").field("iterations", &self.iterations).finish_non_exhaustive()
    }
}

/// Parses the server-first message and builds the client-final message with
/// the proof derived from `client_key`.
pub fn client_final(
    ex: &ClientExchange,
    server_first: &[u8],
    client_key: &[u8; KEY_LEN],
) -> Result<ClientFinal, ScramError> {
    let msg = std::str::from_utf8(server_first).map_err(|_| ScramError::Malformed("not UTF-8"))?;
    let mut nonce = None;
    let mut salt = None;
    let mut iterations = None;
    for (i, attr) in msg.split(',').enumerate() {
        match (i, attr.get(..2)) {
            (0, Some("r=")) => nonce = Some(&attr[2..]),
            (1, Some("s=")) => salt = Some(&attr[2..]),
            (2, Some("i=")) => iterations = Some(&attr[2..]),
            (_, Some("m=")) => return Err(ScramError::Malformed("mandatory extensions are not supported")),
            (i, _) if i < 3 => return Err(ScramError::Malformed("unexpected server-first attribute")),
            _ => {}
        }
    }
    let nonce = nonce.ok_or(ScramError::Malformed("missing nonce"))?;
    if !nonce.starts_with(&ex.client_nonce) || nonce.len() == ex.client_nonce.len() || !valid_nonce(nonce) {
        return Err(ScramError::Malformed("server nonce does not extend the client nonce"));
    }
    let salt = BASE64
        .decode(salt.ok_or(ScramError::Malformed("missing salt"))?.as_bytes())
        .map_err(|_| ScramError::Malformed("invalid salt"))?;
    let iterations: u32 = iterations
        .ok_or(ScramError::Malformed("missing iteration count"))?
        .parse()
        .map_err(|_| ScramError::Malformed("invalid iteration count"))?;
    if iterations == 0 {
        return Err(ScramError::Malformed("invalid iteration count"));
    }
    let without_proof = format!("c=biws,r={nonce}");
    let mut auth_message = Vec::with_capacity(ex.client_first_bare.len() + msg.len() + without_proof.len() + 2);
    auth_message.extend_from_slice(ex.client_first_bare.as_bytes());
    auth_message.push(b',');
    auth_message.extend_from_slice(msg.as_bytes());
    auth_message.push(b',');
    auth_message.extend_from_slice(without_proof.as_bytes());

    let mut stored = Zeroizing::new(sha256(client_key));
    let mut signature = hmac_sha256(stored.as_ref(), &[&auth_message]);
    stored.zeroize();
    let mut proof = Zeroizing::new([0u8; KEY_LEN]);
    for i in 0..KEY_LEN {
        proof[i] = client_key[i] ^ signature[i];
    }
    signature.zeroize();
    let message = format!("{without_proof},p={}", BASE64.encode(proof.as_ref()));
    Ok(ClientFinal { message, salt, iterations, auth_message })
}

/// Checks the server-final message. With `server_key` the signature must
/// match; without it only the format is checked (see SECURITY.md).
pub fn verify_server_final(
    cf: &ClientFinal,
    server_key: Option<&[u8; KEY_LEN]>,
    data: &[u8],
) -> Result<(), ScramError> {
    let msg = std::str::from_utf8(data).map_err(|_| ScramError::Malformed("not UTF-8"))?;
    if msg.starts_with("e=") {
        return Err(ScramError::InvalidProof);
    }
    let sig_b64 =
        msg.split(',').next().and_then(|a| a.strip_prefix("v=")).ok_or(ScramError::Malformed("missing verifier"))?;
    let sig = BASE64.decode(sig_b64.as_bytes()).map_err(|_| ScramError::Malformed("invalid verifier encoding"))?;
    if sig.len() != KEY_LEN {
        return Err(ScramError::Malformed("invalid verifier length"));
    }
    if let Some(key) = server_key {
        let expected = hmac_sha256(key, &[&cf.auth_message]);
        if !bool::from(expected.ct_eq(sig.as_slice())) {
            return Err(ScramError::InvalidProof);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PBKDF2-HMAC-SHA-256 (`Hi()` in RFC 5802), test-only.
    fn keys(password: &str, salt: &[u8], iterations: u32) -> ([u8; 32], [u8; 32], [u8; 32]) {
        let mut salted = [0u8; 32];
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            std::num::NonZeroU32::new(iterations).unwrap(),
            salt,
            password.as_bytes(),
            &mut salted,
        );
        let client_key = hmac_sha256(&salted, &[b"Client Key"]);
        let server_key = hmac_sha256(&salted, &[b"Server Key"]);
        (client_key, sha256(&client_key), server_key)
    }

    // RFC 7677, section 3.
    const SALT: &str = "W22ZaJ0SNY7soEsUEjb6gQ==";
    const CLIENT_NONCE: &str = "rOprNGfwEbeRWgbNEkqO";
    const SERVER_NONCE: &str = "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
    const CLIENT_FIRST: &str = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO";
    const SERVER_FIRST: &str = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    const CLIENT_FINAL: &str =
        "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    const SERVER_FINAL: &str = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

    fn rfc_verifier() -> (Verifier, [u8; 32]) {
        let salt = BASE64.decode(SALT.as_bytes()).unwrap();
        let (client_key, stored, server) = keys("pencil", &salt, 4096);
        (
            Verifier { iterations: 4096, salt, stored_key: Zeroizing::new(stored), server_key: Zeroizing::new(server) },
            client_key,
        )
    }

    #[test]
    fn rfc7677_server_side() {
        let (v, _) = rfc_verifier();
        let (ex, first) = server_first(CLIENT_FIRST.as_bytes(), &v, SERVER_NONCE).unwrap();
        assert_eq!(first, SERVER_FIRST);
        assert_eq!(server_final(&ex, &v, false, CLIENT_FINAL.as_bytes()).unwrap(), SERVER_FINAL);
        // The same proof against a fake-flagged verifier fails.
        assert_eq!(server_final(&ex, &v, true, CLIENT_FINAL.as_bytes()), Err(ScramError::InvalidProof));
    }

    #[test]
    fn a_rotation_accepts_both_passwords_in_one_exchange() {
        // The RFC's password "pencil" is now the old one; the new one shares its salt.
        let (old, _) = rfc_verifier();
        let salt = BASE64.decode(SALT.as_bytes()).unwrap();
        let (_, stored, server) = keys("new password", &salt, 4096);
        let current =
            Verifier { iterations: 4096, salt, stored_key: Zeroizing::new(stored), server_key: Zeroizing::new(server) };
        let previous = || Some(PreviousKeys { stored_key: &old.stored_key, server_key: &old.server_key });
        let (ex, first) = server_first(CLIENT_FIRST.as_bytes(), &current, SERVER_NONCE).unwrap();
        assert_eq!(first, SERVER_FIRST, "the same salt and iterations: one exchange fits both");
        // The old password: accepted, signed with the old ServerKey, its StoredKey named.
        let (message, matched) = server_final_with(&ex, &current, previous(), false, CLIENT_FINAL.as_bytes()).unwrap();
        assert_eq!(message, SERVER_FINAL);
        assert_eq!(*matched, *old.stored_key);
        // Without `previous` (or once it ended) the old password fails as any wrong one.
        assert_eq!(
            server_final_with(&ex, &current, None, false, CLIENT_FINAL.as_bytes()),
            Err(ScramError::InvalidProof)
        );
        assert_eq!(
            server_final_with(&ex, &current, previous(), true, CLIENT_FINAL.as_bytes()),
            Err(ScramError::InvalidProof)
        );
        // A wrong password fails with `previous` too.
        let bad = CLIENT_FINAL.replace("p=dHzb", "p=dHzc");
        assert_eq!(server_final_with(&ex, &current, previous(), false, bad.as_bytes()), Err(ScramError::InvalidProof));
    }

    #[test]
    fn rfc7677_client_side_with_client_key() {
        let (v, client_key) = rfc_verifier();
        // Our client-first omits the user name (Postgres style), so rebuild
        // the RFC exchange with the RFC's bare message to compare bytes.
        let ex = ClientExchange {
            client_nonce: CLIENT_NONCE.to_owned(),
            client_first_bare: "n=user,r=rOprNGfwEbeRWgbNEkqO".to_owned(),
        };
        let cf = client_final(&ex, SERVER_FIRST.as_bytes(), &client_key).unwrap();
        assert_eq!(cf.message, CLIENT_FINAL);
        assert_eq!(cf.iterations, 4096);
        verify_server_final(&cf, Some(&v.server_key), SERVER_FINAL.as_bytes()).unwrap();
        verify_server_final(&cf, None, SERVER_FINAL.as_bytes()).unwrap();
        let wrong = [7u8; 32];
        assert_eq!(verify_server_final(&cf, Some(&wrong), SERVER_FINAL.as_bytes()), Err(ScramError::InvalidProof));
        assert_eq!(verify_server_final(&cf, None, b"e=invalid-proof"), Err(ScramError::InvalidProof));
    }

    #[test]
    fn client_and_server_interoperate() {
        let (v, client_key) = rfc_verifier();
        let (cx, first) = client_first(&new_nonce());
        let (sx, sfirst) = server_first(first.as_bytes(), &v, &new_nonce()).unwrap();
        let cf = client_final(&cx, sfirst.as_bytes(), &client_key).unwrap();
        let sfinal = server_final(&sx, &v, false, cf.message.as_bytes()).unwrap();
        verify_server_final(&cf, Some(&v.server_key), sfinal.as_bytes()).unwrap();
    }

    #[test]
    fn wrong_password_fails() {
        let (v, _) = rfc_verifier();
        let salt = BASE64.decode(SALT.as_bytes()).unwrap();
        let (wrong_key, _, _) = keys("not-pencil", &salt, 4096);
        let (cx, first) = client_first(&new_nonce());
        let (sx, sfirst) = server_first(first.as_bytes(), &v, &new_nonce()).unwrap();
        let cf = client_final(&cx, sfirst.as_bytes(), &wrong_key).unwrap();
        assert_eq!(server_final(&sx, &v, false, cf.message.as_bytes()), Err(ScramError::InvalidProof));
    }

    #[test]
    fn fake_verifier_is_deterministic_per_user() {
        let secret = [9u8; 32];
        let a = fake_verifier(&secret, "app.k3x9p2m7q4r8tz");
        let b = fake_verifier(&secret, "app.k3x9p2m7q4r8tz");
        let c = fake_verifier(&secret, "app.aaaaaaaaaaaaaa");
        assert_eq!(a.salt, b.salt);
        assert_ne!(a.salt, c.salt);
        assert_eq!(a.salt.len(), 16);
        assert_eq!(a.iterations, 4096);
    }

    #[test]
    fn rejects_malformed_client_messages() {
        let (v, _) = rfc_verifier();
        for bad in [
            "",
            "p=tls-server-end-point,,n=,r=abc",
            "n,a=admin,n=,r=abc",
            "n,,r=abc",
            "n,,n=,r=",
            "n,,n=,r=a,b",
            "x,,n=,r=abc",
            "n,,n=,r=abc,m=ext",
        ] {
            assert!(server_first(bad.as_bytes(), &v, "srv").is_err(), "{bad}");
        }
        let (ex, _) = server_first(b"n,,n=,r=abc", &v, "srv").unwrap();
        for bad in [
            "c=biws,r=abcsrv",
            // No nonce at all (cf. PgBouncer CVE-2026-19888).
            "c=biws,p=AAAA",
            "p=AAAA",
            "c=eSws,r=abcsrv,p=AAAA",
            "c=biws,r=abcXXX,p=AAAA",
            "c=biws,r=abcsrv,p=!!",
            "c=biws,r=abcsrv,p=AAAA",
        ] {
            assert!(server_final(&ex, &v, false, bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_malformed_server_first() {
        let (cx, _) = client_first("abc");
        for bad in [
            "r=xyz,s=AAAA,i=1",
            "r=abc,s=AAAA,i=1",
            "r=abcd,s=!!,i=1",
            "r=abcd,s=AAAA,i=0",
            "r=abcd,s=AAAA,i=x",
            "s=AAAA,r=abcd,i=1",
            "r=abcd,s=AAAA,i=1,m=x",
        ] {
            assert!(client_final(&cx, bad.as_bytes(), &[1; 32]).is_err(), "{bad}");
        }
    }
}
