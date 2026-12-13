//! Backend (server → client) messages the router inspects or builds.

use bytes::{BufMut, BytesMut};

use super::{ProtocolError, Reader, put_cstr, put_message};

pub const AUTHENTICATION: u8 = b'R';
pub const BACKEND_KEY_DATA: u8 = b'K';
pub const BIND_COMPLETE: u8 = b'2';
pub const CLOSE_COMPLETE: u8 = b'3';
pub const COMMAND_COMPLETE: u8 = b'C';
pub const COPY_BOTH_RESPONSE: u8 = b'W';
pub const COPY_DATA: u8 = b'd';
pub const COPY_DONE: u8 = b'c';
pub const COPY_IN_RESPONSE: u8 = b'G';
pub const COPY_OUT_RESPONSE: u8 = b'H';
pub const DATA_ROW: u8 = b'D';
pub const EMPTY_QUERY_RESPONSE: u8 = b'I';
pub const ERROR_RESPONSE: u8 = b'E';
pub const FUNCTION_CALL_RESPONSE: u8 = b'V';
pub const NEGOTIATE_PROTOCOL_VERSION: u8 = b'v';
pub const NO_DATA: u8 = b'n';
pub const NOTICE_RESPONSE: u8 = b'N';
pub const NOTIFICATION_RESPONSE: u8 = b'A';
pub const PARAMETER_DESCRIPTION: u8 = b't';
pub const PARAMETER_STATUS: u8 = b'S';
pub const PARSE_COMPLETE: u8 = b'1';
pub const PORTAL_SUSPENDED: u8 = b's';
pub const READY_FOR_QUERY: u8 = b'Z';
pub const ROW_DESCRIPTION: u8 = b'T';

/// Authentication request codes.
pub const AUTH_OK: i32 = 0;
pub const AUTH_CLEARTEXT: i32 = 3;
pub const AUTH_MD5: i32 = 5;
pub const AUTH_SASL: i32 = 10;
pub const AUTH_SASL_CONTINUE: i32 = 11;
pub const AUTH_SASL_FINAL: i32 = 12;

pub const SCRAM_SHA_256: &str = "SCRAM-SHA-256";

/// An `Authentication*` message from a server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Auth<'a> {
    Ok,
    Sasl {
        mechanisms: Vec<&'a [u8]>,
    },
    SaslContinue(&'a [u8]),
    SaslFinal(&'a [u8]),
    /// Anything else (cleartext, MD5, GSS, SSPI): refused by the router.
    Other(i32),
}

pub fn parse_auth(body: &[u8]) -> Result<Auth<'_>, ProtocolError> {
    let mut r = Reader::new(body);
    match r.i32()? {
        AUTH_OK => Ok(Auth::Ok),
        AUTH_SASL => {
            let mut mechanisms = Vec::new();
            loop {
                let m = r.cstr()?;
                if m.is_empty() {
                    break;
                }
                if mechanisms.len() >= 16 {
                    return Err(ProtocolError("too many SASL mechanisms"));
                }
                mechanisms.push(m);
            }
            Ok(Auth::Sasl { mechanisms })
        }
        AUTH_SASL_CONTINUE => Ok(Auth::SaslContinue(r.remaining())),
        AUTH_SASL_FINAL => Ok(Auth::SaslFinal(r.remaining())),
        other => Ok(Auth::Other(other)),
    }
}

/// Fields of an `ErrorResponse` / `NoticeResponse` the router uses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ErrorFields {
    /// `V` (non-localized severity), falling back to `S`.
    pub severity: String,
    pub code: String,
    pub message: String,
}

impl ErrorFields {
    pub fn is_fatal(&self) -> bool {
        self.severity == "FATAL" || self.severity == "PANIC"
    }
}

pub fn parse_error(body: &[u8]) -> Result<ErrorFields, ProtocolError> {
    let mut r = Reader::new(body);
    let mut out = ErrorFields::default();
    let mut localized = String::new();
    loop {
        let field = r.u8()?;
        if field == 0 {
            break;
        }
        let value = String::from_utf8_lossy(r.cstr()?);
        match field {
            b'V' => out.severity = value.into_owned(),
            b'S' => localized = value.into_owned(),
            b'C' => out.code = value.into_owned(),
            b'M' => out.message = value.into_owned(),
            _ => {}
        }
    }
    if out.severity.is_empty() {
        out.severity = localized;
    }
    // A response without SQLSTATE (seen from broken or hostile servers,
    // cf. PgBouncer CVE-2026-6666) gets the generic internal-error code.
    if out.code.is_empty() {
        out.code = "XX000".to_owned();
    }
    Ok(out)
}

/// A `ParameterStatus`: name and value.
pub fn parse_parameter_status(body: &[u8]) -> Result<(&[u8], &[u8]), ProtocolError> {
    let mut r = Reader::new(body);
    let name = r.cstr()?;
    let value = r.cstr()?;
    Ok((name, value))
}

/// `BackendKeyData`: process id and secret key (4 bytes in protocol 3.0).
pub fn parse_backend_key(body: &[u8]) -> Result<(u32, u32), ProtocolError> {
    let mut r = Reader::new(body);
    let pid = r.u32()?;
    let secret = r.u32()?;
    if !r.is_empty() {
        return Err(ProtocolError("unexpected BackendKeyData length"));
    }
    Ok((pid, secret))
}

/// `ReadyForQuery` transaction status: `I`, `T` or `E`.
pub fn parse_ready(body: &[u8]) -> Result<u8, ProtocolError> {
    match body {
        [s @ (b'I' | b'T' | b'E')] => Ok(*s),
        _ => Err(ProtocolError("invalid ReadyForQuery")),
    }
}

/// The command tag of a `CommandComplete`.
pub fn parse_command_tag(body: &[u8]) -> Result<&[u8], ProtocolError> {
    Reader::new(body).cstr()
}

// ---- builders (router → client) ------------------------------------------

pub fn put_auth_ok(out: &mut BytesMut) {
    put_message(out, AUTHENTICATION, |b| b.put_i32(AUTH_OK));
}

pub fn put_auth_sasl(out: &mut BytesMut) {
    put_message(out, AUTHENTICATION, |b| {
        b.put_i32(AUTH_SASL);
        put_cstr(b, SCRAM_SHA_256.as_bytes());
        b.put_u8(0);
    });
}

pub fn put_auth_sasl_continue(out: &mut BytesMut, data: &[u8]) {
    put_message(out, AUTHENTICATION, |b| {
        b.put_i32(AUTH_SASL_CONTINUE);
        b.put_slice(data);
    });
}

pub fn put_auth_sasl_final(out: &mut BytesMut, data: &[u8]) {
    put_message(out, AUTHENTICATION, |b| {
        b.put_i32(AUTH_SASL_FINAL);
        b.put_slice(data);
    });
}

pub fn put_parameter_status(out: &mut BytesMut, name: &[u8], value: &[u8]) {
    put_message(out, PARAMETER_STATUS, |b| {
        put_cstr(b, name);
        put_cstr(b, value);
    });
}

pub fn put_backend_key(out: &mut BytesMut, pid: u32, secret: u32) {
    put_message(out, BACKEND_KEY_DATA, |b| {
        b.put_u32(pid);
        b.put_u32(secret);
    });
}

pub fn put_ready(out: &mut BytesMut, status: u8) {
    put_message(out, READY_FOR_QUERY, |b| b.put_u8(status));
}

pub fn put_parse_complete(out: &mut BytesMut) {
    put_message(out, PARSE_COMPLETE, |_| {});
}

pub fn put_close_complete(out: &mut BytesMut) {
    put_message(out, CLOSE_COMPLETE, |_| {});
}

/// `NegotiateProtocolVersion`: newest supported minor version and the
/// protocol options (`_pq_.*`) the router does not recognise.
pub fn put_negotiate_protocol(out: &mut BytesMut, minor: u32, unrecognized: &[&str]) {
    put_message(out, NEGOTIATE_PROTOCOL_VERSION, |b| {
        b.put_u32(minor);
        b.put_u32(unrecognized.len() as u32);
        for o in unrecognized {
            put_cstr(b, o.as_bytes());
        }
    });
}

/// Severity of an error the router generates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Fatal,
}

impl Severity {
    fn as_str(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Fatal => "FATAL",
        }
    }
}

/// Builds a `NoticeResponse` (severity `WARNING`) generated by the router.
pub fn put_warning(out: &mut BytesMut, code: &str, message: &str) {
    put_message(out, NOTICE_RESPONSE, |b| {
        for (field, value) in [(b'S', "WARNING"), (b'V', "WARNING"), (b'C', code), (b'M', message)] {
            b.put_u8(field);
            put_cstr(b, value.as_bytes());
        }
        b.put_u8(0);
    });
}

/// Builds an `ErrorResponse` generated by the router.
pub fn put_error(out: &mut BytesMut, severity: Severity, code: &str, message: &str) {
    put_message(out, ERROR_RESPONSE, |b| {
        b.put_u8(b'S');
        put_cstr(b, severity.as_str().as_bytes());
        b.put_u8(b'V');
        put_cstr(b, severity.as_str().as_bytes());
        b.put_u8(b'C');
        put_cstr(b, code.as_bytes());
        b.put_u8(b'M');
        put_cstr(b, message.as_bytes());
        b.put_u8(0);
    });
}
