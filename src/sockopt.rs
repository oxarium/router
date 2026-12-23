//! TCP keepalive on client and server sockets, a user timeout on server sockets, and what the
//! kernel keeps unsent for a client.
//!
//! Without them a client that vanished behind a NAT, or an upstream whose
//! host froze, holds its slot (one of a database's 200 clients, or one of
//! its few server connections) until the kernel's 2 h keepalive default.
//! With idle 60 s, interval 10 s and 6 probes a dead peer is found in about
//! 2 minutes; on server sockets `TCP_USER_TIMEOUT` also bounds how long sent
//! data may stay unacknowledged (30 s), so a half-dead upstream fails fast.
//! Never on client sockets: a client that is alive and keeps its window shut
//! (one that works on every row of a `SELECT` or a `COPY … TO STDOUT` as it
//! comes) is a normal one, and Postgres waits for it for ever. What it holds is
//! within its share; a vanished one is found by the keepalive (nothing under
//! way) or by the kernel's resends (about 15 minutes).

use std::os::fd::AsFd;
use std::time::Duration;

use rustix::net::sockopt;

pub const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
pub const KEEPALIVE_COUNT: u32 = 6;
/// Upstream sockets: a half-dead upstream fails fast.
pub const SERVER_USER_TIMEOUT_MS: u32 = 30_000;
/// What the kernel keeps unsent for a client (`TCP_NOTSENT_LOWAT`). Without it the send buffer of
/// a client that read fast and then stopped grows to `tcp_wmem`'s 4 MiB, charged to the router's
/// container where no budget of its own sees it; what is under way is not bounded by it.
pub const CLIENT_NOTSENT_LOWAT: u32 = 32 << 10;
/// The receive buffer the router asks for on its sockets to Postgres (the kernel doubles it, to
/// 256 KiB; it stops it from growing to `tcp_rmem`'s 6 MiB). The router stops reading a server
/// whose client does not read: without it each such server socket holds megabytes of the answer
/// in the kernel, charged to the router's container. 64 KiB lost 91 % of a 64 MiB `SELECT` at
/// 1 ms between the router and Postgres (848 to 76 MB/s). Never on client sockets: a small
/// window slows uploads from far away.
pub const SERVER_RECEIVE_BUFFER: u32 = 128 << 10;

fn keepalive(fd: impl AsFd) -> rustix::io::Result<()> {
    sockopt::set_socket_keepalive(&fd, true)?;
    sockopt::set_tcp_keepidle(&fd, KEEPALIVE_IDLE)?;
    sockopt::set_tcp_keepintvl(&fd, KEEPALIVE_INTERVAL)?;
    sockopt::set_tcp_keepcnt(&fd, KEEPALIVE_COUNT)
}

/// A client socket (best effort: a failure only loses the early detection).
pub fn client(stream: &tokio::net::TcpStream) {
    if let Err(e) = keepalive(stream) {
        tracing::debug!(error = %e, "cannot set TCP keepalive on a client socket");
    }
    if let Err(e) = socket2::SockRef::from(stream).set_tcp_notsent_lowat(CLIENT_NOTSENT_LOWAT) {
        tracing::warn!(error = %e, "cannot bound what the kernel keeps unsent for a client");
    }
}

/// Connects to a server with [`SERVER_RECEIVE_BUFFER`], set before `connect` so that the window
/// scale fits it.
pub async fn connect_server(addr: std::net::SocketAddr) -> std::io::Result<tokio::net::TcpStream> {
    let socket = if addr.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
    socket.set_recv_buffer_size(SERVER_RECEIVE_BUFFER)?;
    socket.connect(addr).await
}

/// An upstream socket.
pub fn server(stream: &tokio::net::TcpStream) {
    let set = keepalive(stream).and_then(|()| sockopt::set_tcp_user_timeout(stream, SERVER_USER_TIMEOUT_MS));
    if let Err(e) = set {
        tracing::debug!(error = %e, "cannot set TCP keepalive on a server socket");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sockets_get_keepalive_and_user_timeout() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s = tokio::net::TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (c, _) = l.accept().await.unwrap();
        client(&c);
        server(&s);
        for fd in [&c, &s] {
            assert!(sockopt::socket_keepalive(fd).unwrap());
            assert_eq!(sockopt::tcp_keepidle(fd).unwrap(), KEEPALIVE_IDLE);
            assert_eq!(sockopt::tcp_keepintvl(fd).unwrap(), KEEPALIVE_INTERVAL);
            assert_eq!(sockopt::tcp_keepcnt(fd).unwrap(), KEEPALIVE_COUNT);
        }
        assert_eq!(sockopt::tcp_user_timeout(&s).unwrap(), SERVER_USER_TIMEOUT_MS);
        assert_eq!(sockopt::tcp_user_timeout(&c).unwrap(), 0, "the kernel's default on a client socket");
        assert_eq!(socket2::SockRef::from(&c).tcp_notsent_lowat().unwrap(), CLIENT_NOTSENT_LOWAT);
        // The kernel doubles what is asked for.
        let bounded = connect_server(l.local_addr().unwrap()).await.unwrap();
        let size = socket2::SockRef::from(&bounded).recv_buffer_size().unwrap();
        assert_eq!(size, 2 * SERVER_RECEIVE_BUFFER as usize);
    }

    /// A client that reads nothing for longer than the keepalive would take to find a dead one
    /// (its values lowered here to 1 s, 1 s and 2 probes) is alive: it gets all of its answer.
    #[tokio::test]
    async fn a_client_that_does_not_read_for_a_while_gets_the_rest() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const ANSWER: usize = 8 << 20;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut reader = tokio::net::TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (mut c, _) = l.accept().await.unwrap();
        client(&c);
        sockopt::set_tcp_keepidle(&c, Duration::from_secs(1)).unwrap();
        sockopt::set_tcp_keepintvl(&c, Duration::from_secs(1)).unwrap();
        sockopt::set_tcp_keepcnt(&c, 2).unwrap();
        let writer = tokio::spawn(async move {
            c.write_all(&vec![b'x'; ANSWER]).await?;
            c.shutdown().await
        });
        tokio::time::sleep(Duration::from_secs(6)).await;
        let mut got = Vec::new();
        reader.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), ANSWER);
        writer.await.unwrap().unwrap();
    }
}
