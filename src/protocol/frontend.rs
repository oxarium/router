//! Frontend (client → server) messages the router inspects or builds.

use bytes::{BufMut, BytesMut};

use super::{ProtocolError, Reader, put_cstr, put_message};

pub const BIND: u8 = b'B';
pub const CLOSE: u8 = b'C';
pub const COPY_DATA: u8 = b'd';
pub const COPY_DONE: u8 = b'c';
pub const COPY_FAIL: u8 = b'f';
pub const DESCRIBE: u8 = b'D';
pub const EXECUTE: u8 = b'E';
pub const FLUSH: u8 = b'H';
pub const FUNCTION_CALL: u8 = b'F';
pub const PARSE: u8 = b'P';
/// `PasswordMessage`, `SASLInitialResponse` and `SASLResponse` share `p`.
pub const PASSWORD: u8 = b'p';
pub const QUERY: u8 = b'Q';
pub const SYNC: u8 = b'S';
pub const TERMINATE: u8 = b'X';

/// `Parse`: statement name, query, parameter type OIDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parse<'a> {
    pub name: &'a [u8],
    pub query: &'a [u8],
    /// Raw parameter-type block (count word + OIDs), kept as sent.
    pub param_types: &'a [u8],
}

pub fn parse_parse(body: &[u8]) -> Result<Parse<'_>, ProtocolError> {
    let mut r = Reader::new(body);
    let name = r.cstr()?;
    let query = r.cstr()?;
    let start = r.position();
    let n = r.i16()?;
    if n < 0 {
        return Err(ProtocolError("invalid parameter count"));
    }
    r.bytes(n as usize * 4)?;
    if !r.is_empty() {
        return Err(ProtocolError("trailing data in Parse"));
    }
    Ok(Parse { name, query, param_types: &body[start..] })
}

/// Builds a `Parse` message.
pub fn put_parse(out: &mut BytesMut, name: &[u8], query: &[u8], param_types: &[u8]) {
    put_message(out, PARSE, |b| {
        put_cstr(b, name);
        put_cstr(b, query);
        b.put_slice(param_types);
    });
}

/// The two names at the start of a `Bind`, and where the rest begins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindHead<'a> {
    pub portal: &'a [u8],
    pub statement: &'a [u8],
    /// Offset of the first byte after the statement name.
    pub rest_at: usize,
}

pub fn parse_bind_head(body: &[u8]) -> Result<BindHead<'_>, ProtocolError> {
    let mut r = Reader::new(body);
    let portal = r.cstr()?;
    let statement = r.cstr()?;
    Ok(BindHead { portal, statement, rest_at: r.position() })
}

/// `Describe` or `Close`: target kind (`S` statement, `P` portal) and name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target<'a> {
    pub kind: u8,
    pub name: &'a [u8],
}

pub fn parse_target(body: &[u8]) -> Result<Target<'_>, ProtocolError> {
    let mut r = Reader::new(body);
    let kind = r.u8()?;
    if kind != b'S' && kind != b'P' {
        return Err(ProtocolError("invalid Describe/Close target"));
    }
    let name = r.cstr()?;
    if !r.is_empty() {
        return Err(ProtocolError("trailing data in Describe/Close"));
    }
    Ok(Target { kind, name })
}

pub fn put_target(out: &mut BytesMut, tag: u8, kind: u8, name: &[u8]) {
    put_message(out, tag, |b| {
        b.put_u8(kind);
        put_cstr(b, name);
    });
}

/// `SASLInitialResponse`: mechanism and initial client response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaslInitial<'a> {
    pub mechanism: &'a [u8],
    pub data: &'a [u8],
}

pub fn parse_sasl_initial(body: &[u8]) -> Result<SaslInitial<'_>, ProtocolError> {
    let mut r = Reader::new(body);
    let mechanism = r.cstr()?;
    let len = r.i32()?;
    if len < 0 {
        return Err(ProtocolError("missing SASL initial response"));
    }
    let data = r.bytes(len as usize)?;
    if !r.is_empty() {
        return Err(ProtocolError("trailing data in SASLInitialResponse"));
    }
    Ok(SaslInitial { mechanism, data })
}

pub fn put_sasl_initial(out: &mut BytesMut, mechanism: &str, data: &[u8]) {
    put_message(out, PASSWORD, |b| {
        put_cstr(b, mechanism.as_bytes());
        b.put_i32(data.len() as i32);
        b.put_slice(data);
    });
}

pub fn put_sasl_response(out: &mut BytesMut, data: &[u8]) {
    put_message(out, PASSWORD, |b| b.put_slice(data));
}

/// Builds a simple `Query`.
pub fn put_query(out: &mut BytesMut, sql: &str) {
    put_message(out, QUERY, |b| put_cstr(b, sql.as_bytes()));
}

pub fn put_terminate(out: &mut BytesMut) {
    put_message(out, TERMINATE, |_| {});
}
