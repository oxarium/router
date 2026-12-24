//! How the connection of a client that is done ends.
//!
//! TCP keeps a connection for a minute with the side that closed it first (`TIME_WAIT`): with
//! nearly every driver that is the app. A kernel spends a few hundred bytes on it; a gVisor
//! sandbox keeps the whole endpoint, about 20 KiB of the app's own memory, so an app that opens
//! a connection for each of its requests fills its limit in minutes. Answered with a reset
//! instead of a close, the app's side is gone at once.
//!
//! The reset only goes to a client that has closed its own side and is owed nothing: no byte can
//! be lost, and who has closed a socket does not see how the other side took it. One that waits
//! for the router to close first gets an ordinary close, and `TIME_WAIT` is the router's kernel's.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use rustix::net::RecvFlags;
use tokio::net::TcpStream;

/// How long a client's own close may come after its `Terminate`: they are two packets.
const GRACE: Duration = Duration::from_millis(1);
/// Some drivers (asyncpg) wait for the router's close, which [`GRACE`] would only delay: after
/// this many clients of a database in a row that did not close within it, no more are waited for …
const PATIENCE: u32 = 4;
/// … but every so many-th, in case the clients are others by now.
const AGAIN: u32 = 64;

/// The ends of one database's clients.
#[derive(Debug, Default)]
pub struct Farewells {
    /// Clients in a row that had not closed their side when it was looked at.
    open: AtomicU32,
}

impl Farewells {
    /// Ends the connection of a client that said goodbye or closed it, and is owed nothing.
    pub async fn end(&self, stream: TcpStream) {
        let closed =
            is_closed(&stream) || (self.waits() && tokio::time::timeout(GRACE, closes(&stream)).await.unwrap_or(false));
        if closed {
            self.open.store(0, Ordering::Relaxed);
            // Dropped below: with nothing to linger for, the kernel sends a reset.
            if let Err(e) = stream.set_zero_linger() {
                tracing::debug!(error = %e, "cannot reset a client connection that is over");
            }
        }
    }

    /// Whether to wait for the close of a client whose side is still open.
    fn waits(&self) -> bool {
        let before = self.open.fetch_add(1, Ordering::Relaxed);
        before < PATIENCE || before.is_multiple_of(AGAIN)
    }
}

/// Whether the client has closed its side, with nothing left to read from it.
fn is_closed(stream: &TcpStream) -> bool {
    matches!(rustix::net::recv(stream, &mut [0u8; 1], RecvFlags::PEEK | RecvFlags::DONTWAIT), Ok((_, 0)))
}

/// Waits until the client closes its side; `false` when it sends something instead.
async fn closes(stream: &TcpStream) -> bool {
    loop {
        if stream.readable().await.is_err() {
            return false;
        }
        match stream.try_read(&mut [0u8; 1]) {
            Ok(n) => return n == 0,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    /// Whether the kernel still has the client's side of a connection from port `port`, in
    /// whatever state (`/proc/net/tcp`: `sl local_address rem_address st …`).
    fn remains(port: u16) -> bool {
        let table = std::fs::read_to_string("/proc/net/tcp").unwrap();
        let local = format!(":{port:04X}");
        table.lines().skip(1).filter_map(|l| l.split_whitespace().nth(1)).any(|a| a.ends_with(&local))
    }

    /// Looks for up to a second: the end of a connection is the kernel's work.
    async fn is_gone(port: u16) -> bool {
        for _ in 0..100 {
            if !remains(port) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    #[tokio::test]
    async fn a_client_that_closed_keeps_nothing() {
        let farewells = Farewells::default();
        // Closed before the router looks, and while it waits.
        for late in [false, true] {
            let (client, server) = pair().await;
            let port = client.local_addr().unwrap().port();
            if late {
                tokio::join!(farewells.end(server), async { drop(client) });
            } else {
                drop(client);
                tokio::time::sleep(Duration::from_millis(20)).await;
                farewells.end(server).await;
            }
            assert!(is_gone(port).await, "the client's kernel still has the connection (late: {late})");
            assert_eq!(farewells.open.load(Ordering::Relaxed), 0);
        }
        // What the test measures: ended by an ordinary close, it stays.
        let (client, server) = pair().await;
        let port = client.local_addr().unwrap().port();
        drop(client);
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(server);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(remains(port), "TIME_WAIT after an ordinary close");
    }

    #[tokio::test]
    async fn a_client_that_waits_for_the_close_gets_one_and_soon_without_a_wait() {
        let farewells = Farewells::default();
        for n in 1..=AGAIN {
            let (mut client, server) = pair().await;
            farewells.end(server).await;
            let mut rest = Vec::new();
            assert_eq!(client.read_to_end(&mut rest).await.unwrap(), 0, "an ordinary end of the stream");
            assert_eq!(farewells.open.load(Ordering::Relaxed), n);
        }
        let waited = (0..AGAIN).filter(|_| farewells.waits()).count();
        assert_eq!(waited, 1, "one in {AGAIN} is still waited for");
    }

    #[tokio::test]
    async fn a_client_that_goes_on_sending_is_no_goodbye() {
        let farewells = Farewells::default();
        let (mut client, server) = pair().await;
        client.write_all(b"more").await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!is_closed(&server));
        assert!(!closes(&server).await);
        farewells.end(server).await;
        assert_eq!(farewells.open.load(Ordering::Relaxed), 1);
    }
}
