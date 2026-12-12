//! Randomness from the operating system (via ring's `SystemRandom`).

use ring::rand::{SecureRandom, SystemRandom};

/// Fills `buf` with random bytes. If the system generator fails the process
/// aborts: every caller needs unpredictable bytes (nonces, cancel keys) and
/// there is no safe fallback.
pub fn fill(buf: &mut [u8]) {
    if SystemRandom::new().fill(buf).is_err() {
        tracing::error!("the system random number generator failed; aborting");
        std::process::abort();
    }
}

pub fn u32() -> u32 {
    let mut b = [0u8; 4];
    fill(&mut b);
    u32::from_be_bytes(b)
}

pub fn u64() -> u64 {
    let mut b = [0u8; 8];
    fill(&mut b);
    u64::from_be_bytes(b)
}

/// A uniformly random duration in `[0, max_ms]` milliseconds (for jitter).
pub fn jitter_ms(max_ms: u64) -> u64 {
    if max_ms == 0 { 0 } else { u64() % (max_ms + 1) }
}
