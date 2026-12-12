//! The first packet of a connection: `StartupMessage`, `SSLRequest`,
//! `GSSENCRequest` or `CancelRequest`. These have no type byte.

use super::{
    CANCEL_REQUEST_CODE, GSSENC_REQUEST_CODE, MAX_STARTUP_LEN, PROTOCOL_V3, ProtocolError, Reader, SSL_REQUEST_CODE,
};

/// Most parameters a startup message may carry.
const MAX_PARAMS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupPacket {
    Startup(Startup),
    SslRequest,
    GssEncRequest,
    Cancel(CancelKey),
}

/// A `StartupMessage` for protocol 3.x.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Startup {
    /// Requested minor version (0 for 3.0; 3.2 is Postgres 18's newest).
    pub minor_version: u16,
    /// Parameters in the order sent. Names and values are UTF-8.
    pub params: Vec<(String, String)>,
}

impl Startup {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.params.iter().rev().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

/// The key of a `CancelRequest`. Protocol 3.0 keys are 4 bytes; 3.2 allows
/// up to 256. The router only issues 4-byte keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelKey {
    pub pid: u32,
    pub secret: Vec<u8>,
}

/// Reads the length word of a startup packet (first 4 bytes). The length
/// counts itself; anything outside `8..=MAX_STARTUP_LEN` is rejected before
/// any body byte is read.
pub fn read_startup_len(buf: &[u8]) -> Result<Option<usize>, ProtocolError> {
    let Some(head) = buf.get(..4) else {
        return Ok(None);
    };
    let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
    if !(8..=MAX_STARTUP_LEN).contains(&len) {
        return Err(ProtocolError("invalid startup packet length"));
    }
    Ok(Some(len))
}

/// Parses a complete startup packet body (everything after the length word).
pub fn parse_startup(body: &[u8]) -> Result<StartupPacket, ProtocolError> {
    let mut r = Reader::new(body);
    let code = r.u32()?;
    match code {
        SSL_REQUEST_CODE if r.is_empty() => Ok(StartupPacket::SslRequest),
        GSSENC_REQUEST_CODE if r.is_empty() => Ok(StartupPacket::GssEncRequest),
        SSL_REQUEST_CODE | GSSENC_REQUEST_CODE => Err(ProtocolError("invalid encryption request")),
        CANCEL_REQUEST_CODE => {
            let pid = r.u32()?;
            let secret = r.remaining();
            if secret.len() < 4 || secret.len() > 256 {
                return Err(ProtocolError("invalid cancel request"));
            }
            Ok(StartupPacket::Cancel(CancelKey { pid, secret: secret.to_vec() }))
        }
        v if v >> 16 == PROTOCOL_V3 >> 16 => {
            let minor_version = (v & 0xffff) as u16;
            let mut params: Vec<(String, String)> = Vec::new();
            loop {
                let name = r.cstr()?;
                if name.is_empty() {
                    break;
                }
                let value = r.cstr()?;
                if params.len() >= MAX_PARAMS {
                    return Err(ProtocolError("too many startup parameters"));
                }
                let name = std::str::from_utf8(name).map_err(|_| ProtocolError("startup parameter is not UTF-8"))?;
                let value = std::str::from_utf8(value).map_err(|_| ProtocolError("startup parameter is not UTF-8"))?;
                params.push((name.to_owned(), value.to_owned()));
            }
            if !r.is_empty() {
                return Err(ProtocolError("trailing data after startup parameters"));
            }
            Ok(StartupPacket::Startup(Startup { minor_version, params }))
        }
        _ => Err(ProtocolError("unsupported frontend protocol")),
    }
}

/// Builds a `StartupMessage` (protocol 3.0) for an upstream connection.
pub fn build_startup(params: &[(&str, &str)]) -> Vec<u8> {
    let mut body = Vec::with_capacity(64);
    body.extend_from_slice(&PROTOCOL_V3.to_be_bytes());
    for (k, v) in params {
        body.extend_from_slice(k.as_bytes());
        body.push(0);
        body.extend_from_slice(v.as_bytes());
        body.push(0);
    }
    body.push(0);
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&((body.len() + 4) as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Builds a `CancelRequest` with a 4-byte key (protocol 3.0).
pub fn build_cancel(pid: u32, secret: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&16u32.to_be_bytes());
    out[4..8].copy_from_slice(&CANCEL_REQUEST_CODE.to_be_bytes());
    out[8..12].copy_from_slice(&pid.to_be_bytes());
    out[12..16].copy_from_slice(&secret.to_be_bytes());
    out
}
