//! Query cancellation.
//!
//! Each client gets a synthetic `BackendKeyData` (random pid and secret).
//! A `CancelRequest` with that key is forwarded to the server connection
//! *currently* serving the client, with that connection's real key. In
//! transaction mode the serving connection changes all the time, so:
//!
//! * the client's current target is read and pinned (`inflight += 1`) under
//!   the client's lock, and the session clears the target under the same
//!   lock before it releases a server connection;
//! * a release waits until no cancel for that connection is in flight (the
//!   upstream has closed the cancel connection, i.e. Postgres has signalled
//!   its backend). A server connection whose cancel does not finish in time
//!   is discarded instead of being returned to the pool.
//!
//! Postgres ignores a cancel that reaches an idle backend, and an idle
//! backend handles a pending signal before it reads the next query, so a
//! cancel can never hit another client's later query.
//!
//! A key works only where it was given ([`Scope`]): one of a Data API session
//! cancels nothing on the `pg` or `control` listener, and the reverse.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

use crate::protocol::startup::build_cancel;

const CANCEL_TIMEOUT: Duration = Duration::from_secs(5);

/// The upstream key of one server connection.
#[derive(Debug)]
pub struct CancelTarget {
    pub addr: SocketAddr,
    pub pid: u32,
    pub secret: u32,
    inflight: AtomicUsize,
    done: Notify,
}

impl CancelTarget {
    pub fn new(addr: SocketAddr, pid: u32, secret: u32) -> Self {
        Self { addr, pid, secret, inflight: AtomicUsize::new(0), done: Notify::new() }
    }

    /// Sends a `CancelRequest` upstream and waits until the server closes
    /// the connection (it has acted on it).
    pub async fn send(&self) -> std::io::Result<()> {
        let fut = async {
            let mut s = TcpStream::connect(self.addr).await?;
            s.write_all(&build_cancel(self.pid, self.secret)).await?;
            let mut sink = [0u8; 64];
            while s.read(&mut sink).await? > 0 {}
            Ok(())
        };
        tokio::time::timeout(CANCEL_TIMEOUT, fut).await.map_err(|_| std::io::ErrorKind::TimedOut)?
    }

    /// Waits until no cancel is in flight. `false` on timeout.
    pub async fn quiesce(&self, timeout: Duration) -> bool {
        let wait = async {
            loop {
                let notified = self.done.notified();
                if self.inflight.load(Ordering::Acquire) == 0 {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(timeout, wait).await.is_ok()
    }

    pub fn is_quiet(&self) -> bool {
        self.inflight.load(Ordering::Acquire) == 0
    }

    fn finish(&self) {
        self.inflight.fetch_sub(1, Ordering::AcqRel);
        self.done.notify_waiters();
    }
}

/// Where a client connected, and so where its cancel key is honoured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// The `pg` and `control` listeners.
    Fleet,
    /// The `data` listener (`oxa-data`).
    Data,
}

/// One client's synthetic key and current target.
#[derive(Debug)]
pub struct ClientCancel {
    pub pid: u32,
    pub secret: u32,
    scope: Scope,
    target: Mutex<Option<Arc<CancelTarget>>>,
}

impl ClientCancel {
    /// Points cancels at `target` (the client attached a server).
    pub fn attach(&self, target: Arc<CancelTarget>) {
        *self.target.lock().unwrap_or_else(|p| p.into_inner()) = Some(target);
    }

    /// Stops cancels from reaching the current target; returns it so the
    /// caller can wait for in-flight cancels before releasing the server.
    pub fn detach(&self) -> Option<Arc<CancelTarget>> {
        self.target.lock().unwrap_or_else(|p| p.into_inner()).take()
    }

    fn pin(&self) -> Option<Arc<CancelTarget>> {
        let guard = self.target.lock().unwrap_or_else(|p| p.into_inner());
        let t = guard.as_ref()?;
        t.inflight.fetch_add(1, Ordering::AcqRel);
        Some(t.clone())
    }
}

/// All clients' keys.
#[derive(Debug, Default)]
pub struct CancelRegistry {
    map: Mutex<HashMap<u32, Arc<ClientCancel>>>,
}

/// Removes the client's key when the session ends.
pub struct Registration {
    registry: Arc<CancelRegistry>,
    pub key: Arc<ClientCancel>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut map = self.registry.map.lock().unwrap_or_else(|p| p.into_inner());
        if map.get(&self.key.pid).is_some_and(|k| Arc::ptr_eq(k, &self.key)) {
            map.remove(&self.key.pid);
        }
    }
}

impl CancelRegistry {
    /// Issues a fresh random key for a new client of `scope`.
    pub fn register(self: &Arc<Self>, scope: Scope) -> Registration {
        let mut map = self.map.lock().unwrap_or_else(|p| p.into_inner());
        let pid = loop {
            // Keep pids positive as i32: some clients parse them as signed.
            let pid = crate::rand::u32() & 0x7fff_ffff;
            if pid != 0 && !map.contains_key(&pid) {
                break pid;
            }
        };
        let key = Arc::new(ClientCancel { pid, secret: crate::rand::u32(), scope, target: Mutex::new(None) });
        map.insert(pid, key.clone());
        Registration { registry: self.clone(), key }
    }

    pub fn len(&self) -> usize {
        self.map.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Handles a `CancelRequest` that came in on a listener of `scope`. Unknown keys, wrong
    /// secrets and keys of the other scope are ignored silently, as Postgres does. Returns
    /// whether a cancel was sent.
    pub async fn cancel(&self, pid: u32, secret: &[u8], scope: Scope) -> bool {
        let client = self.map.lock().unwrap_or_else(|p| p.into_inner()).get(&pid).cloned();
        let Some(client) = client else { return false };
        let right = secret.len() == 4 && bool::from(secret.ct_eq(&client.secret.to_be_bytes()));
        if !right || client.scope != scope {
            return false;
        }
        let Some(target) = client.pin() else { return false };
        let result = target.send().await;
        target.finish();
        if let Err(e) = result {
            tracing::warn!(error = %e, "forwarding a cancel request failed");
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn keys_are_unique_and_removed_on_drop() {
        let reg = Arc::new(CancelRegistry::default());
        let a = reg.register(Scope::Fleet);
        let b = reg.register(Scope::Fleet);
        assert_ne!(a.key.pid, b.key.pid);
        assert_eq!(reg.len(), 2);
        drop(a);
        assert_eq!(reg.len(), 1);
    }

    #[tokio::test]
    async fn wrong_secret_or_idle_client_does_nothing() {
        let reg = Arc::new(CancelRegistry::default());
        let a = reg.register(Scope::Fleet);
        assert!(!reg.cancel(a.key.pid, &(a.key.secret ^ 1).to_be_bytes(), Scope::Fleet).await);
        // Right secret but no server attached: nothing to cancel.
        assert!(!reg.cancel(a.key.pid, &a.key.secret.to_be_bytes(), Scope::Fleet).await);
        assert!(!reg.cancel(a.key.pid.wrapping_add(1), &a.key.secret.to_be_bytes(), Scope::Fleet).await);
    }

    /// A key cancels only from the listener it was given on.
    #[tokio::test]
    async fn a_key_works_only_in_its_scope() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut got = 0;
            while let Ok(Ok((mut s, _))) = tokio::time::timeout(Duration::from_millis(500), listener.accept()).await {
                let mut buf = [0u8; 16];
                s.read_exact(&mut buf).await.unwrap();
                got += 1;
            }
            got
        });
        let reg = Arc::new(CancelRegistry::default());
        let data = reg.register(Scope::Data);
        let fleet = reg.register(Scope::Fleet);
        data.key.attach(Arc::new(CancelTarget::new(addr, 1, 1)));
        fleet.key.attach(Arc::new(CancelTarget::new(addr, 2, 2)));
        assert!(!reg.cancel(data.key.pid, &data.key.secret.to_be_bytes(), Scope::Fleet).await);
        assert!(!reg.cancel(fleet.key.pid, &fleet.key.secret.to_be_bytes(), Scope::Data).await);
        assert!(reg.cancel(data.key.pid, &data.key.secret.to_be_bytes(), Scope::Data).await);
        assert!(reg.cancel(fleet.key.pid, &fleet.key.secret.to_be_bytes(), Scope::Fleet).await);
        assert_eq!(server.await.unwrap(), 2, "only the two in their scope reached the server");
    }

    #[tokio::test]
    async fn release_waits_for_inflight_cancel() {
        // A fake upstream that holds the cancel connection open briefly.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 16];
            s.read_exact(&mut buf).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            buf
        });
        let reg = Arc::new(CancelRegistry::default());
        let a = reg.register(Scope::Fleet);
        let target = Arc::new(CancelTarget::new(addr, 42, 7));
        a.key.attach(target.clone());
        let reg2 = reg.clone();
        let (pid, secret) = (a.key.pid, a.key.secret);
        let cancel = tokio::spawn(async move { reg2.cancel(pid, &secret.to_be_bytes(), Scope::Fleet).await });
        tokio::time::sleep(Duration::from_millis(50)).await;
        let detached = a.key.detach().unwrap();
        assert!(!detached.is_quiet());
        let started = std::time::Instant::now();
        assert!(detached.quiesce(Duration::from_secs(2)).await);
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert!(cancel.await.unwrap());
        assert_eq!(server.await.unwrap(), build_cancel(42, 7));
        // After detach, a cancel finds no target.
        assert!(!reg.cancel(pid, &secret.to_be_bytes(), Scope::Fleet).await);
    }
}
