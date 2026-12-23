//! TCP keepalive and user timeout on client and server sockets, and what the kernel keeps
//! unsent for a client.
//!
//! Without them a client that vanished behind a NAT, or an upstream whose
//! host froze, holds its slot (one of a database's 200 clients, or one of
//! its few server connections) until the kernel's 2 h keepalive default.
//! With idle 60 s, interval 10 s and 6 probes a dead peer is found in about
//! 2 minutes; on server sockets `TCP_USER_TIMEOUT` also bounds how long sent
//! data may stay unacknowledged (30 s), so a half-dead upstream fails fast.

use std::os::fd::AsFd;
use std::time::Duration;

use rustix::net::sockopt;

pub const KEEPALIVE_IDLE: Duration = Duration::from_secs(60);
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
pub const KEEPALIVE_COUNT: u32 = 6;
/// Upstream sockets only: a client may legitimately be slow to read.
pub const SERVER_USER_TIMEOUT_MS: u32 = 30_000;
/// What the kernel keeps unsent for a client (`TCP_NOTSENT_LOWAT`). Without it the send buffer of
/// a client that read fast and then stopped grows to `tcp_wmem`'s 4 MiB, charged to the router's
/// container where no budget of its own sees it; what is under way is not bounded by it.
pub const CLIENT_NOTSENT_LOWAT: u32 = 32 << 10;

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
        assert_eq!(sockopt::tcp_user_timeout(&c).unwrap(), 0);
        assert_eq!(socket2::SockRef::from(&c).tcp_notsent_lowat().unwrap(), CLIENT_NOTSENT_LOWAT);
    }
}
