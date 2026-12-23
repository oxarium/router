//! Test fixtures for `oxarium-router`: a throwaway fleet PKI, a fake control
//! plane (routes long-poll and reports), a fake agent wake endpoint, routes
//! snapshots and Postgres 18 containers.

pub mod docker;
pub mod fakeagent;
pub mod fakecp;
pub mod httpsrv;
pub mod pgraw;
pub mod pki;
pub mod routes;

/// Installs the *ring* provider as the process default (rustls needs one
/// when several are compiled in).
pub fn init_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
