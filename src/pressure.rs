//! What memory is really used, and one level everything else reads (fleet-protocol.md "The
//! routers bound themselves").
//!
//! Normal traffic pays nothing for the protection against clients that make the router or the
//! kernel hold memory: while the router's container and the machine's TCP memory are under
//! half, the kernel sizes every buffer as it likes. A watcher reads both every [`TICK`] while
//! there are client connections (nothing when there are none) and sets the level:
//!
//! * [`Level::Calm`], both under half: no restriction at all.
//! * [`Level::Tight`], from half of either on: new server connections ask for a small receive
//!   buffer before `connect`, attached ones get it set (it stops growing), and client sockets get
//!   a low `TCP_NOTSENT_LOWAT` (crate::sockopt).
//! * [`Level::Over`], from three quarters on: the sessions that have moved nothing for
//!   [`STILL_FOR`] and hold the most (what the router queues and what the kernel holds for their
//!   sockets) are ended, largest first, until it would be under half again. A session that still
//!   moves is never ended for it.
//!
//! The level goes down only after [`DOWN_AFTER`] under the lower mark, so that it does not
//! flap.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// How often the watcher looks while there are client connections.
pub const TICK: Duration = Duration::from_millis(50);
/// A level goes down only after this long under its lower mark.
pub const DOWN_AFTER: Duration = Duration::from_secs(2);
/// A session that moved nothing for this long may be ended at [`Level::Over`].
pub const STILL_FOR: Duration = Duration::from_secs(1);
/// A session that holds less is never ended for pressure: an idle client costs little, and ending
/// many of them would not help.
pub const MIN_HOLD: u64 = 32 << 10;
/// From this share of the container's limit or of the machine's TCP memory on: [`Level::Tight`].
pub const TIGHT_AT: f64 = 0.5;
/// From this share on: [`Level::Over`].
pub const OVER_AT: f64 = 0.75;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    #[default]
    Calm = 0,
    Tight = 1,
    Over = 2,
}

impl Level {
    pub fn from_u8(v: u8) -> Self {
        match v {
            2 => Self::Over,
            1 => Self::Tight,
            _ => Self::Calm,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Calm => "calm",
            Self::Tight => "tight",
            Self::Over => "over",
        }
    }
}

/// The watcher's looks so far. Sessions note their progress by it ([`crate::pool::SessionCtl`]):
/// reading a counter that changes every [`TICK`] costs less than the clock at every step, and a
/// watcher that comes late makes a session look livelier than it is, never stiller.
#[derive(Clone, Debug, Default)]
pub struct Looks(Arc<AtomicU64>);

impl Looks {
    pub fn count(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    /// The watcher looks again.
    pub fn look(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    /// The time since the count was `then`, at least: looks are [`TICK`] apart or more, and the
    /// first of them may have come right after.
    pub fn since(&self, then: u64) -> Duration {
        let looks = self.count().saturating_sub(then).saturating_sub(1);
        TICK.saturating_mul(u32::try_from(looks).unwrap_or(u32::MAX))
    }
}

/// The level of this moment.
#[derive(Debug, Default)]
pub struct Pressure {
    level: AtomicU8,
    active: tokio::sync::Notify,
    pub looks: Looks,
}

impl Pressure {
    pub fn level(&self) -> Level {
        Level::from_u8(self.level.load(Ordering::Acquire))
    }

    /// At [`Level::Tight`] or above.
    pub fn tight(&self) -> bool {
        self.level() >= Level::Tight
    }

    pub fn set(&self, level: Level) {
        self.level.store(level as u8, Ordering::Release);
    }

    /// The first client connection after none: the watcher looks again.
    pub fn wake(&self) {
        self.active.notify_one();
    }

    /// Until [`Self::wake`].
    pub async fn woken(&self) {
        self.active.notified().await;
    }
}

/// The level a share of a limit asks for.
pub fn wanted(ratio: f64) -> Level {
    if ratio >= OVER_AT {
        Level::Over
    } else if ratio >= TIGHT_AT {
        Level::Tight
    } else {
        Level::Calm
    }
}

/// Up at once, down only after [`DOWN_AFTER`] below the current level.
#[derive(Debug, Default)]
pub struct Hysteresis {
    level: Level,
    lower_since: Option<Instant>,
}

impl Hysteresis {
    pub fn level(&self) -> Level {
        self.level
    }

    pub fn step(&mut self, wanted: Level, now: Instant) -> Level {
        if wanted >= self.level {
            self.level = wanted;
            self.lower_since = None;
        } else {
            let since = *self.lower_since.get_or_insert(now);
            if now.saturating_duration_since(since) >= DOWN_AFTER {
                self.level = wanted;
                self.lower_since = None;
            }
        }
        self.level
    }
}

/// One look at what is used.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Reading {
    /// The container's memory, sockets included (`memory.current`), and its limit.
    pub container: Option<(u64, u64)>,
    /// The machine's TCP memory in pages (`/proc/net/sockstat`) and where the kernel starts to
    /// press (the middle value of `net.ipv4.tcp_mem`).
    pub tcp: Option<(u64, u64)>,
    pub page: u64,
}

impl Reading {
    pub fn ratio(&self) -> f64 {
        self.ratio_without(0)
    }

    /// The share it would be with `bytes` given back (by the kernel and the router).
    pub fn ratio_without(&self, bytes: u64) -> f64 {
        let share = |used: u64, limit: u64| if limit == 0 { 0.0 } else { used as f64 / limit as f64 };
        let container = self.container.map_or(0.0, |(used, limit)| share(used.saturating_sub(bytes), limit));
        let tcp = self.tcp.map_or(0.0, |(pages, middle)| share(pages.saturating_sub(bytes / self.page.max(1)), middle));
        container.max(tcp)
    }
}

/// Where the watcher reads.
#[derive(Debug, Clone)]
pub struct Sources {
    cgroup: Option<PathBuf>,
    limit: Option<u64>,
    tcp_middle: Option<u64>,
    page: u64,
}

impl Sources {
    /// The router's own cgroup (inside its container that is the container's) and its limit;
    /// the machine's `tcp_mem` (the router is on the host network). What cannot be read is left
    /// out, and so is a cgroup without a limit (`max`: a process outside a container shares its
    /// cgroup with others, whose memory is not the router's).
    pub fn discover() -> Self {
        let cgroup = std::fs::read_to_string("/proc/self/cgroup")
            .ok()
            .and_then(|text| {
                cgroup_path(&text).map(|path| PathBuf::from("/sys/fs/cgroup").join(path.trim_start_matches('/')))
            })
            .filter(|dir| dir.join("memory.current").exists());
        let limit = cgroup
            .as_ref()
            .and_then(|dir| std::fs::read_to_string(dir.join("memory.max")).ok())
            .and_then(|text| text.trim().parse::<u64>().ok());
        let tcp_middle = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_mem")
            .ok()
            .and_then(|text| text.split_whitespace().nth(1)?.parse().ok());
        Self { cgroup, limit, tcp_middle, page: rustix::param::page_size() as u64 }
    }

    pub fn read(&self) -> Reading {
        let container = self.cgroup.as_ref().zip(self.limit).and_then(|(dir, limit)| {
            let used = std::fs::read_to_string(dir.join("memory.current")).ok()?.trim().parse().ok()?;
            Some((used, limit))
        });
        let tcp = self.tcp_middle.and_then(|middle| {
            let pages = sockstat_tcp_pages(&std::fs::read_to_string("/proc/net/sockstat").ok()?)?;
            Some((pages, middle))
        });
        Reading { container, tcp, page: self.page }
    }
}

/// The path of the unified hierarchy in `/proc/self/cgroup` (`0::/path`).
pub fn cgroup_path(text: &str) -> Option<&str> {
    text.lines().find_map(|line| line.strip_prefix("0::"))
}

/// The `mem` of the `TCP:` line of `/proc/net/sockstat`, in pages.
pub fn sockstat_tcp_pages(text: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.starts_with("TCP:"))?;
    let mut words = line.split_whitespace();
    while let Some(w) = words.next() {
        if w == "mem" {
            return words.next()?.parse().ok();
        }
    }
    None
}

/// What the kernel queues for the sockets of `inodes`, from `/proc/net/tcp` or `tcp6`:
/// `tx_queue` (sent and not yet acknowledged or not yet sent, what `SIOCOUTQ` gives) plus
/// `rx_queue` (received and not yet read, `FIONREAD`), by inode. Read line by line through one
/// buffer: a line per socket of the whole machine (3 MB at 20 000), never the whole file.
pub fn queued_by_inode(file: impl std::io::BufRead, inodes: &HashSet<u64>, out: &mut HashMap<u64, u64>) {
    let mut file = file;
    let mut line = String::with_capacity(256);
    let mut first = true;
    loop {
        line.clear();
        match file.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if std::mem::take(&mut first) {
            continue;
        }
        let mut fields = line.split_whitespace();
        let (Some(queues), Some(inode)) = (fields.nth(4), fields.nth(4)) else { continue };
        let Ok(inode) = inode.parse::<u64>() else { continue };
        if !inodes.contains(&inode) {
            continue;
        }
        let Some((tx, rx)) = queues.split_once(':') else { continue };
        let hex = |v: &str| u64::from_str_radix(v, 16).unwrap_or(0);
        *out.entry(inode).or_insert(0) += hex(tx) + hex(rx);
    }
}

/// [`queued_by_inode`] for the machine's IPv4 and IPv6 sockets.
pub fn machine_queues(inodes: &HashSet<u64>) -> HashMap<u64, u64> {
    let mut out = HashMap::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(file) = std::fs::File::open(path) {
            queued_by_inode(std::io::BufReader::with_capacity(16 << 10, file), inodes, &mut out);
        }
    }
    out
}

/// A session that may be ended at [`Level::Over`]: what it holds and how long it has not moved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub holds: u64,
    pub still: Duration,
}

/// The candidates to end, largest first, until what is used would be under [`TIGHT_AT`]: only
/// those that have not moved for [`STILL_FOR`] and hold at least [`MIN_HOLD`]. `given_back` is
/// what sessions already being ended will give back.
pub fn pick(candidates: &[Candidate], reading: &Reading, given_back: u64) -> Vec<usize> {
    let mut order: Vec<usize> = (0..candidates.len()).filter(|&i| candidates[i].still >= STILL_FOR).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(candidates[i].holds));
    let mut freed = given_back;
    let mut out = Vec::new();
    for i in order {
        if reading.ratio_without(freed) < TIGHT_AT {
            break;
        }
        if candidates[i].holds < MIN_HOLD {
            break;
        }
        freed += candidates[i].holds;
        out.push(i);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_from_half_and_three_quarters() {
        assert_eq!(wanted(0.49), Level::Calm);
        assert_eq!(wanted(0.5), Level::Tight);
        assert_eq!(wanted(0.74), Level::Tight);
        assert_eq!(wanted(0.75), Level::Over);
    }

    #[test]
    fn a_session_is_never_taken_for_stiller_than_it_is() {
        let looks = Looks::default();
        let noted = looks.count();
        assert_eq!(looks.since(noted), Duration::ZERO);
        // The next look may come right after the note.
        looks.look();
        assert_eq!(looks.since(noted), Duration::ZERO);
        for _ in 0..19 {
            looks.look();
        }
        assert!(looks.since(noted) < STILL_FOR);
        looks.look();
        assert_eq!(looks.since(noted), STILL_FOR);
    }

    #[test]
    fn up_at_once_down_after_two_seconds_below() {
        let t = Instant::now();
        let mut h = Hysteresis::default();
        assert_eq!(h.step(Level::Over, t), Level::Over);
        assert_eq!(h.step(Level::Calm, t + Duration::from_millis(100)), Level::Over);
        // Up again in between: the two seconds start anew.
        assert_eq!(h.step(Level::Over, t + Duration::from_millis(1500)), Level::Over);
        assert_eq!(h.step(Level::Calm, t + Duration::from_millis(1600)), Level::Over);
        assert_eq!(h.step(Level::Tight, t + Duration::from_millis(3500)), Level::Over);
        assert_eq!(h.step(Level::Calm, t + Duration::from_millis(3600)), Level::Calm);
    }

    #[test]
    fn the_larger_share_counts() {
        let r = Reading { container: Some((60, 100)), tcp: Some((10, 100)), page: 1 };
        assert!((r.ratio() - 0.6).abs() < 1e-9);
        let r = Reading { container: Some((10, 100)), tcp: Some((80, 100)), page: 4096 };
        assert!((r.ratio() - 0.8).abs() < 1e-9);
        // 40 pages given back.
        assert!((r.ratio_without(40 * 4096) - 0.4).abs() < 1e-9);
        assert_eq!(Reading::default().ratio(), 0.0, "nothing readable: calm");
    }

    #[test]
    fn the_still_and_largest_are_ended_until_under_half() {
        const K: u64 = 1 << 20;
        let r = Reading { container: Some((79 * K, 100 * K)), tcp: None, page: 4096 };
        let c = |holds, ms| Candidate { holds, still: Duration::from_millis(ms) };
        // A large one that moves is never picked, nor one that holds little.
        let list = [c(25 * K, 0), c(10 * K, 1500), c(20 * K, 1000), c(5 * K, 3000), c(1 << 10, 5000)];
        assert_eq!(pick(&list, &r, 0), vec![2, 1]);
        // What is already being given back counts.
        assert_eq!(pick(&list, &r, 25 * K), vec![2]);
        assert_eq!(pick(&list, &r, 40 * K), Vec::<usize>::new());
        // Only small ones left: none is ended, though it stays over half.
        assert_eq!(pick(&[c(MIN_HOLD - 1, 9000)], &r, 0), Vec::<usize>::new());
    }

    #[test]
    fn proc_files_are_read() {
        let stat = "sockets: used 290\nTCP: inuse 18 orphan 0 tw 4 alloc 22 mem 1708\nUDP: inuse 3 mem 2\n";
        assert_eq!(sockstat_tcp_pages(stat), Some(1708));
        assert_eq!(cgroup_path("0::/system.slice/x.scope\n"), Some("/system.slice/x.scope"));
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1920 0100007F:D2F0 01 00010000:00000200 00:00000000 00000000  1000        0 4242 1 0000000000000000 20 4 30 10 -1\n   1: 0100007F:1921 0100007F:D2F1 01 00000010:00000000 00:00000000 00000000  1000        0 99 1 0000000000000000 20 4 30 10 -1\n";
        let mut out = HashMap::new();
        queued_by_inode(tcp.as_bytes(), &HashSet::from([4242]), &mut out);
        assert_eq!(out, HashMap::from([(4242, 0x10000 + 0x200)]));
    }
}
