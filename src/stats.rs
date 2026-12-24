//! Lock-free latency histograms for the 10 s report (YouTube #42, blog #16).
//!
//! Log-linear buckets over microseconds: values under 16 µs are exact, then
//! 16 buckets per power of two, so a bucket's upper bound is within 6.25 % of
//! any value in it. The maximum is kept exactly. Recording is two relaxed
//! atomic adds and one `fetch_max`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const SUB: u32 = 16;
const SUB_BITS: u32 = 4;
/// Powers of two up to 2^43 µs (about 100 days), then clamped.
const BUCKETS: usize = (SUB + (44 - SUB_BITS) * SUB) as usize;

fn index(us: u64) -> usize {
    if us < u64::from(SUB) {
        return us as usize;
    }
    let e = 63 - us.leading_zeros();
    let sub = ((us >> (e - SUB_BITS)) & u64::from(SUB - 1)) as u32;
    ((SUB + (e - SUB_BITS) * SUB + sub) as usize).min(BUCKETS - 1)
}

/// The largest value a bucket holds.
fn upper(i: usize) -> u64 {
    let i = i as u32;
    if i < SUB {
        return u64::from(i);
    }
    let e = (i - SUB) / SUB + SUB_BITS;
    let sub = u64::from((i - SUB) % SUB);
    ((u64::from(SUB) + sub + 1) << (e - SUB_BITS)) - 1
}

pub struct Histogram {
    buckets: Box<[AtomicU64]>,
    max_us: AtomicU64,
}

impl Default for Histogram {
    fn default() -> Self {
        Self { buckets: (0..BUCKETS).map(|_| AtomicU64::new(0)).collect(), max_us: AtomicU64::new(0) }
    }
}

impl std::fmt::Debug for Histogram {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Histogram").field("max_us", &self.max_us.load(Ordering::Relaxed)).finish_non_exhaustive()
    }
}

impl Histogram {
    pub fn record(&self, d: Duration) {
        let us = u64::try_from(d.as_micros()).unwrap_or(u64::MAX);
        self.buckets[index(us)].fetch_add(1, Ordering::Relaxed);
        // Written only when it grows: a transaction's record is made on every CPU.
        if us > self.max_us.load(Ordering::Relaxed) {
            self.max_us.fetch_max(us, Ordering::Relaxed);
        }
    }

    /// Takes the counts recorded so far (the histogram starts over).
    pub fn take(&self) -> Snapshot {
        let counts: Vec<u64> = self.buckets.iter().map(|b| b.swap(0, Ordering::Relaxed)).collect();
        Snapshot { count: counts.iter().sum(), counts, max_us: self.max_us.swap(0, Ordering::Relaxed) }
    }

    /// Puts a snapshot back after a failed report.
    pub fn restore(&self, s: &Snapshot) {
        for (b, n) in self.buckets.iter().zip(&s.counts) {
            if *n > 0 {
                b.fetch_add(*n, Ordering::Relaxed);
            }
        }
        self.max_us.fetch_max(s.max_us, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    counts: Vec<u64>,
    pub count: u64,
    pub max_us: u64,
}

impl Snapshot {
    /// Nearest-rank percentile in µs (a bucket's upper bound, at most the
    /// maximum); 0 when empty.
    pub fn percentile(&self, p: f64) -> u64 {
        if self.count == 0 {
            return 0;
        }
        let rank = ((p * self.count as f64).ceil() as u64).clamp(1, self.count);
        let mut seen = 0;
        for (i, n) in self.counts.iter().enumerate() {
            seen += n;
            if seen >= rank {
                return upper(i).min(self.max_us);
            }
        }
        self.max_us
    }
}

/// Microseconds as milliseconds with three decimals.
pub fn ms(us: u64) -> f64 {
    (us as f64 / 1000.0 * 1000.0).round() / 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_cover_every_value_within_a_sixteenth() {
        for us in (0..5000).chain([65_535, 1_000_000, 123_456_789, u64::from(u32::MAX)]) {
            let i = index(us);
            assert!(upper(i) >= us, "{us} above its bucket {i}");
            assert!(i == 0 || upper(i - 1) < us, "{us} belongs lower than {i}");
            assert!((upper(i) - us) as f64 <= us as f64 / 16.0 + 1.0, "{us} → {}", upper(i));
        }
        assert_eq!(index(u64::MAX), BUCKETS - 1);
    }

    #[test]
    fn percentiles_and_the_exact_maximum() {
        let h = Histogram::default();
        assert_eq!(h.take().percentile(0.5), 0);
        for ms in 1..=1000u64 {
            h.record(Duration::from_millis(ms));
        }
        h.record(Duration::from_micros(2_345_678));
        let s = h.take();
        assert_eq!(s.count, 1001);
        assert_eq!(s.max_us, 2_345_678);
        let near = |got: u64, want: u64| (got as f64 - want as f64).abs() <= want as f64 / 16.0;
        assert!(near(s.percentile(0.5), 501_000), "{}", s.percentile(0.5));
        assert!(near(s.percentile(0.99), 991_000), "{}", s.percentile(0.99));
        assert!(near(s.percentile(0.999), 1_000_000), "{}", s.percentile(0.999));
        assert_eq!(s.percentile(1.0), 2_345_678);
        assert_eq!(h.take().count, 0, "taken");
        h.restore(&s);
        assert_eq!(h.take().count, 1001, "restored after a failed report");
        assert_eq!(ms(1234), 1.234);
    }
}
