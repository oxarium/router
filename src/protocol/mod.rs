//! Postgres wire protocol (v3.0): parsing of what clients and servers send,
//! and builders for what the router sends.
//!
//! Every parser works on untrusted bytes: lengths are checked before use,
//! limits are enforced, nothing panics or allocates more than the input
//! justifies. Property tests in [`tests`] feed random input to all of them.

pub mod backend;
pub mod frontend;
pub mod startup;

use std::fmt;

/// Protocol version 3.0 (`3 << 16`).
pub const PROTOCOL_V3: u32 = 196_608;
/// `CancelRequest` code.
pub const CANCEL_REQUEST_CODE: u32 = 80_877_102;
/// `SSLRequest` code.
pub const SSL_REQUEST_CODE: u32 = 80_877_103;
/// `GSSENCRequest` code.
pub const GSSENC_REQUEST_CODE: u32 = 80_877_104;

/// Largest startup packet accepted (length word included): 10 KiB.
pub const MAX_STARTUP_LEN: usize = 10 * 1024;
/// Largest message accepted while authenticating (SASL messages).
pub const MAX_AUTH_MESSAGE_LEN: usize = 8 * 1024;

/// A protocol violation by the peer. The message is safe to log and to send
/// back to the client (it never contains peer data).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError(pub &'static str);

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ProtocolError {}

/// A message header: type byte and the length word (which counts itself but
/// not the type byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub tag: u8,
    /// Body length (length word minus 4).
    pub body_len: usize,
}

impl Header {
    /// Total message size on the wire.
    pub fn total_len(&self) -> usize {
        self.body_len + 5
    }
}

/// Reads a message header from the start of `buf`, if 5 bytes are there.
/// Rejects length words below 4 and bodies above `max_body`.
pub fn read_header(buf: &[u8], max_body: usize) -> Result<Option<Header>, ProtocolError> {
    let Some(head) = buf.get(..5) else {
        return Ok(None);
    };
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if len < 4 {
        return Err(ProtocolError("invalid message length"));
    }
    let body_len = len - 4;
    if body_len > max_body {
        return Err(ProtocolError("message too large"));
    }
    Ok(Some(Header { tag: head[0], body_len }))
}

/// Cursor over a message body.
#[derive(Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> &'a [u8] {
        self.buf.get(self.pos..).unwrap_or(&[])
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    /// A NUL-terminated string, without the terminator.
    pub fn cstr(&mut self) -> Result<&'a [u8], ProtocolError> {
        let rest = self.remaining();
        let end = rest.iter().position(|&b| b == 0).ok_or(ProtocolError("unterminated string"))?;
        self.pos += end + 1;
        Ok(&rest[..end])
    }

    pub fn u8(&mut self) -> Result<u8, ProtocolError> {
        let b = *self.remaining().first().ok_or(ProtocolError("truncated message"))?;
        self.pos += 1;
        Ok(b)
    }

    pub fn i16(&mut self) -> Result<i16, ProtocolError> {
        let b = self.bytes(2)?;
        Ok(i16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Result<u32, ProtocolError> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn i32(&mut self) -> Result<i32, ProtocolError> {
        Ok(self.u32()? as i32)
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], ProtocolError> {
        let rest = self.remaining();
        let out = rest.get(..n).ok_or(ProtocolError("truncated message"))?;
        self.pos += n;
        Ok(out)
    }
}

/// Appends a complete message: tag, length word, body built by `f`.
pub fn put_message(out: &mut bytes::BytesMut, tag: u8, f: impl FnOnce(&mut bytes::BytesMut)) {
    use bytes::BufMut;
    out.put_u8(tag);
    let len_at = out.len();
    out.put_u32(0);
    f(out);
    let len = (out.len() - len_at) as u32;
    out[len_at..len_at + 4].copy_from_slice(&len.to_be_bytes());
}

/// Appends `s` and a NUL terminator.
pub fn put_cstr(out: &mut bytes::BytesMut, s: &[u8]) {
    use bytes::BufMut;
    out.put_slice(s);
    out.put_u8(0);
}

#[cfg(test)]
mod tests;
