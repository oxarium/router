//! The `control` listener's preamble: one JSON line (at most 1 KiB including
//! the newline) sent by the control plane after the TLS handshake.
//!
//! * `{"mode":"trusted","ref":"…","role":"readonly"|"migration"}`: the
//!   console; no client authentication.
//! * `{"mode":"trusted","ref":"…","role":"platform"}`: the auth runtime
//!   (Unified Auth) on a Workspace DB; upstream as the snapshot's
//!   `platform` role. This line is the only way to reach that role: the `pg`
//!   listener and relay mode authenticate against `logins`, which never
//!   carry it.
//! * `{"mode":"relay","ref":"…"}`: a CLI tunnel; SCRAM with session logins of
//!   that database only.
//!
//! Unknown fields and values are refused: the line grants trust, so anything
//! the router does not understand must not be silently ignored.

use serde::Deserialize;

use crate::routes::{PLATFORM_ROLE, valid_ref};
use crate::session::Entry;

/// Largest preamble line, newline included.
pub const MAX_PREAMBLE: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreambleError(pub &'static str);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    mode: String,
    #[serde(rename = "ref")]
    db_ref: String,
    role: Option<String>,
}

/// Looks for the end of the preamble in `buf`. `Ok(Some(n))`: the line is
/// `buf[..n]` (newline included); `Ok(None)`: read more.
pub fn find_line(buf: &[u8]) -> Result<Option<usize>, PreambleError> {
    match buf.iter().take(MAX_PREAMBLE).position(|&b| b == b'\n') {
        Some(i) => Ok(Some(i + 1)),
        None if buf.len() >= MAX_PREAMBLE => Err(PreambleError("preamble too long")),
        None => Ok(None),
    }
}

/// Parses one preamble line (with or without its newline).
pub fn parse(line: &[u8]) -> Result<Entry, PreambleError> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.len() >= MAX_PREAMBLE {
        return Err(PreambleError("preamble too long"));
    }
    let raw: Raw = serde_json::from_slice(line).map_err(|_| PreambleError("invalid preamble"))?;
    if !valid_ref(&raw.db_ref) {
        return Err(PreambleError("invalid database ref"));
    }
    match (raw.mode.as_str(), raw.role) {
        ("trusted", Some(role)) if role == "readonly" || role == "migration" || role == PLATFORM_ROLE => {
            Ok(Entry::Trusted { db_ref: raw.db_ref, role })
        }
        ("trusted", _) => Err(PreambleError("trusted mode needs role readonly, migration or platform")),
        ("relay", None) => Ok(Entry::Relay { db_ref: raw.db_ref }),
        ("relay", Some(_)) => Err(PreambleError("relay mode takes no role")),
        _ => Err(PreambleError("unknown preamble mode")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_and_relay() {
        assert_eq!(
            parse(br#"{"mode":"trusted","ref":"abcdefghij0123","role":"readonly"}"#).unwrap(),
            Entry::Trusted { db_ref: "abcdefghij0123".into(), role: "readonly".into() }
        );
        assert_eq!(
            parse(b"{\"mode\":\"trusted\",\"ref\":\"abcdefghij0123\",\"role\":\"migration\"}\n").unwrap(),
            Entry::Trusted { db_ref: "abcdefghij0123".into(), role: "migration".into() }
        );
        assert_eq!(
            parse(br#"{"mode":"trusted","ref":"abcdefghij0123","role":"platform"}"#).unwrap(),
            Entry::Trusted { db_ref: "abcdefghij0123".into(), role: "platform".into() }
        );
        assert_eq!(
            parse(b"{\"ref\":\"abcdefghij0123\",\"mode\":\"relay\"}\r\n").unwrap(),
            Entry::Relay { db_ref: "abcdefghij0123".into() }
        );
    }

    #[test]
    fn refused() {
        let cases: [&[u8]; 14] = [
            br#"{"mode":"trusted","ref":"abcdefghij0123","role":"app"}"#,
            br#"{"mode":"relay","ref":"abcdefghij0123","role":"platform"}"#,
            br#"{"mode":"trusted","ref":"abcdefghij0123","role":"Platform"}"#,
            br#"{"mode":"trusted","ref":"abcdefghij0123","role":"platform "}"#,
            br#"{"mode":"trusted","ref":"abcdefghij0123"}"#,
            br#"{"mode":"relay","ref":"abcdefghij0123","role":"readonly"}"#,
            br#"{"mode":"admin","ref":"abcdefghij0123"}"#,
            br#"{"mode":"relay","ref":"ABC"}"#,
            br#"{"mode":"relay","ref":"abcdefghij0123","extra":1}"#,
            br#"{"mode":"relay"}"#,
            br#"["relay"]"#,
            b"",
            b"\xff\xfe",
            br#"{"mode":"relay","ref":"abcdefghij0123"} trailing"#,
        ];
        for c in cases {
            assert!(parse(c).is_err(), "{:?}", String::from_utf8_lossy(c));
        }
        let long = format!(r#"{{"mode":"relay","ref":"abcdefghij0123","x":"{}"}}"#, "a".repeat(1100));
        assert_eq!(parse(long.as_bytes()), Err(PreambleError("preamble too long")));
    }

    #[test]
    fn line_framing() {
        assert_eq!(find_line(b"{}"), Ok(None));
        assert_eq!(find_line(b"{}\nrest"), Ok(Some(3)));
        assert_eq!(find_line(&[b'a'; 1023]), Ok(None));
        assert_eq!(find_line(&[b'a'; 1024]), Err(PreambleError("preamble too long")));
        let mut ok = vec![b'a'; 1023];
        ok.push(b'\n');
        assert_eq!(find_line(&ok), Ok(Some(1024)));
        let mut too_long = vec![b'a'; 1024];
        too_long.push(b'\n');
        assert!(find_line(&too_long).is_err());
    }
}
