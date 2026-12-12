# Security notes: oxarium-router

The router faces untrusted clients and holds secrets for every routed
database: SCRAM verifiers of the logins and the ClientKeys of the upstream
roles. This document covers its threat model, how the implementation
answers it, a review of published vulnerabilities in comparable software,
and the dependency audit. To report a vulnerability, contact the
maintainers privately. Do not open a public issue.

## Assets and trust boundaries

| Party | Trusted for | Reaches the router via |
| --- | --- | --- |
| Applications and users | nothing; they authenticate per connection | `pg` listener (overlay `:5432`) |
| Control plane | routes, trusted console sessions | agent listener (routes, mTLS), `control` listener (`:7432`, mTLS, SAN `urn:oxarium:control-plane`) |
| CLI tunnel users | nothing; their bytes come through the control plane | `control` listener, `relay` preamble |
| Node agents | waking the instance they run | wake API (mTLS, node certificate) |
| Postgres instances | answering queries for the role the router logged in as | upstream TCP over the overlay or instance bridge |

Secrets held in memory: login verifiers (StoredKey, ServerKey), upstream
ClientKeys, the service key. They come only from the control plane over mTLS
and are never written to disk or logged. The routes body is wiped after
parsing. Keys are held in `Zeroizing` buffers and wiped when a snapshot is
replaced. Logs carry refs, login names, roles, counts and error codes, never
passwords, keys, verifiers, startup option values or query text.

## Threat model

### Malicious client, before authentication

* **Resource exhaustion.** The startup packet is capped at 10 KiB and 64
  parameters, and authentication messages at 8 KiB. The whole handshake
  (encryption negotiation, startup, SCRAM) must finish within 10 s. There
  is a global connection cap (`OXARIUM_ROUTER_MAX_CLIENT_CONNECTIONS`). An
  unauthenticated connection never causes an upstream connection, a wake or
  a control-plane call. Idle client sockets hold no read buffer.
* **Parser bugs.** All parsing is bounds-checked safe Rust
  (`unsafe_code = "forbid"`, no `unwrap`/`expect` outside tests). Property
  tests feed arbitrary bytes and mutations to every parser and check the
  limits.
* **Protocol confusion.** `SSLRequest` and `GSSENCRequest` are answered `N`
  on both listeners, also inside the `control` listener's TLS (relay and
  trusted modes). At most two requests are allowed, and what follows `N` is
  read only as a fresh startup packet. Bytes that arrive together with a
  request are refused (CVE-2021-23214 class).
  `CancelRequest` is the only other pre-startup packet. Replication
  connections and protocol options (`_pq_.*`) are refused or negotiated
  away. Only the database `main` exists.
* **Authentication.** SCRAM-SHA-256 only. There is no cleartext, MD5 or
  trust mode, and no channel binding (`-PLUS`) is offered, because the
  overlay is already encrypted. Proofs are compared in constant time.
  Malformed SCRAM messages are rejected before any lookup result can leak.

### Enumeration

Unknown refs, unknown logins, expired session logins, and relay logins that
are not allowed run the full SCRAM exchange against a deterministic fake
verifier. Its salt is derived with HMAC from a secret and the user name, so
the same user always gets the same salt, and it uses the same iteration
count as real logins. All of these fail with the same `28P01` "password
authentication failed for user …" as a wrong password, after the same
server-side work. The integration suite checks the error and the timing.

The fake secret is per process unless the routes carry
`scram_mock_secret` (see the contract gaps). With several router replicas
and no shared secret, an attacker who compares the salts two replicas return
for one user could tell fake users from real ones.

### Compromised application (authenticated client)

* **Isolation between clients sharing a server connection.**
  * Named prepared statements are renamed per definition: the server-side
    name is a hash of the query, parameter types and `search_path`. One
    client can neither call nor replace another client's statements.
  * Statement and parameter state is tracked from the response stream.
  * A server connection is reused only when its state is known to be clean:
    transaction status idle, no response owed, no COPY, no batch open.
    Otherwise it is reset (`ROLLBACK`, or `DISCARD ALL` in session mode) or
    closed. Session-level state that cannot be tracked (`SET` of untracked
    settings, advisory locks, `LISTEN`, temp tables) is documented as
    unsupported in transaction mode, as in every transaction pooler. It
    stays within the same role on the same database.
* **Cancel.** Clients get synthetic `BackendKeyData`. A cancel key cancels
  only the query of the client it was issued to, and only while that client
  is attached to a server. Keys are compared in constant time. Releasing a
  server waits for an in-flight cancel, so a late cancel cannot hit the
  next client.
* **Resource abuse.**
  * Frontend messages are capped at 64 MiB.
  * Messages the router must hold whole (`Parse`, `Bind` in transaction
    mode) draw on a shared 256 MiB budget. Large queries, `COPY` data and
    result rows stream through without buffering (PgCat 1.2.0 had an
    unbounded allocation here).
  * Each client may hold at most 5,000 named statements, and each server
    connection at most 500 (LRU eviction).
  * Clients per database are capped (`max_clients`), and so are pool size
    and queue wait (`53300`).
* **Escaping.** Tracked startup parameters are applied with
  `pg_catalog.set_config` and dollar-quoted literals. These need no escape
  processing, so they are unaffected by `standard_conforming_strings`, and
  `$` is never part of a multibyte character in any client encoding.
  Parameter names are validated, and values with NUL are refused.

### Malicious or compromised node

* A compromised Postgres instance can answer anything. The router:
  * logs in with the role's ClientKey, which grants nothing beyond that
    role;
  * refuses trust, cleartext and MD5 upstream, so it never sends a password;
  * verifies the server's SCRAM signature when the routes carry the role's
    `server_key`;
  * bounds server messages: 16 MiB for one it must hold whole, 1 GiB for
    one it streams;
  * treats any message out of sequence as a desync and closes the
    connection;
  * never computes PBKDF2 for a server-chosen iteration count, because it
    has the ClientKey (cf. PgBouncer CVE-2026-6669).
* A wake endpoint must present a certificate from the fleet CA whose SAN URI
  is exactly `urn:oxarium:node:<node_id>` of the node in the routes. A
  compromised agent can still return a wrong address for its own instance.
  The router then logs in there with the role's ClientKey and the
  connection fails unless the impostor knows the role's StoredKey. The
  ClientKey itself is never revealed, because the SCRAM proof does not
  expose it.
* Wake responses are size-limited and parsed strictly. Only IP addresses
  are accepted.

### Stolen service certificate

The service certificate (24 h, renewed at 2/3) lets its holder:

* read the routes, with every verifier and ClientKey;
* post reports;
* call wake endpoints;
* serve a fake `control` listener to the control plane.

This is equivalent to compromising the router itself. Mitigations live
outside the router:

* the agent mounts the key `0600` and read-only;
* certificates are short-lived;
* the control plane accepts the certificate only on `/agent/v1/router/*`.

Inside the router, the key never leaves memory and identity files are
reloaded atomically. A renewal that changes files while they are read is
retried, and a key that does not match its certificate is refused.

### The `control` listener

* TLS 1.3 only. The client certificate must chain to the fleet CA **and**
  carry the SAN URI `urn:oxarium:control-plane`. Certificates from another
  CA, node certificates and service certificates are refused (tested).
* The preamble is one line of at most 1 KiB, strictly parsed: unknown fields
  and values are refused. `trusted` allows only the `readonly` and
  `migration` roles. `relay` still requires SCRAM, and only `s_…` logins of
  the preamble's database are accepted.

## Review of published vulnerabilities

Comparable software, and how the router addresses each class. The PgBouncer
CVEs are from its changelog; the PgCat issue is from its public advisories.

| Advisory | Issue | oxarium-router |
| --- | --- | --- |
| CVE-2021-23214 (PostgreSQL), CVE-2021-3935 (PgBouncer) | Bytes injected by a man in the middle after `SSLRequest` are processed as part of the session | No in-band TLS upgrade (always `N`); data pipelined with `SSLRequest` or `GSSENCRequest` is refused (tested) |
| CVE-2021-23222, CVE-2024-10977 (libpq) | Client processes unencrypted server bytes or messages after an SSL response | Upstream connections use no in-band TLS; error text from a server is relayed only after login |
| CVE-2025-1094 (libpq quoting) | Invalid multibyte sequences break escaping | Dollar quoting, UTF-8-validated values, NUL refused |
| CVE-2025-2291 (PgBouncer) | Password `VALID UNTIL` ignored | `expires_at` is checked at login, and running sessions of expired `s_` logins are terminated (tested) |
| CVE-2025-12819 (PgBouncer) | `search_path` from the startup packet used by an auth query | No auth queries; startup parameters are applied only after authentication, on the client's own role |
| CVE-2026-107350 (PgBouncer) | Second `StartupMessage` during SCRAM accepted | During SCRAM only `p` messages are accepted; anything else is a protocol error |
| CVE-2026-107349 (PgBouncer) | `options` with an empty name (`-c=`) loops forever | Parser always advances; empty names are refused (unit and property tests) |
| CVE-2026-107348, CVE-2026-6668, CVE-2026-6664 (PgBouncer) | Integer overflows in packet length / buffer growth | Lengths checked against limits before allocation, `usize` arithmetic on 64-bit, no manual buffer growth |
| CVE-2026-19888 (PgBouncer) | SCRAM client-final without nonce crashes | Rejected as malformed (tested) |
| CVE-2026-6665 (PgBouncer) | Long nonce from a server overflows a buffer | Nonce validated (printable, extends ours), message size bounded; no fixed buffers |
| CVE-2026-6666 (PgBouncer) | `ErrorResponse` without SQLSTATE crashes | Missing SQLSTATE becomes `XX000` |
| CVE-2026-6669 (PgBouncer) | Unbounded server-chosen SCRAM iteration count | The router authenticates with the ClientKey, so it does no PBKDF2 upstream |
| CVE-2015-6817 (PgBouncer) | Unknown user logs in as `auth_user` | No fallback user; unknown users always fail against a fake verifier |
| CVE-2012-4575, 1.5.5 NULL deref (PgBouncer) | Long names or packets out of order crash | Startup capped at 10 KiB, database must be `main`, packets out of order are refused |
| PgCat ≤ 1.2.0 `read_message` | Unbounded allocation from a length header (authenticated) | 64 MiB per-message cap, shared 256 MiB budget for held messages, streaming for the rest |
| CVE-2026-6667 (PgBouncer) | Admin console `KILL_CLIENT` without authorization | No admin console; the router is managed only through routes |

## Dependencies

* Crypto: rustls 0.23 (TLS 1.3 only) with the *ring* provider, ring (HMAC,
  SHA-256, CSPRNG), rustls-webpki, subtle (constant-time comparison),
  zeroize. *ring* is used, rather than aws-lc-rs, for static musl builds
  without cmake. rustls marks it deprecated because it lacks post-quantum
  key exchange; on this internal mTLS link that is a known, accepted
  limitation, the same as in the agent.
* There is no OpenSSL, native-tls, chrono, h2 or HTTP server stack;
  `cargo deny` enforces this.
* Licences are permissive only; `cargo deny` enforces this.
  * The shipped binary's 84 crates are Apache-2.0, MIT, ISC, BSD-3-Clause
    or Unicode-3.0.
  * One dev-only crate, `r-efi` (pulled in through tokio-postgres), offers
    LGPL as one of three licences. It is used under MIT and is not in the
    binary.
* RustSec: `cargo audit` reports no vulnerabilities, no unmaintained and no
  yanked crates in the 170 crates of `Cargo.lock` (advisory database of
  2026-12-11). `cargo deny check`: advisories, bans, licences and sources
  ok.
* Clean-room implementation: PgBouncer, PgCat and PgDog designs were
  studied, but no code was copied.

## Known limitations

* The contract gives the router no ServerKey for upstream roles, so
  without the `server_key` extension the upstream server is not
  authenticated cryptographically. The overlay and the instance bridge
  provide network-level assurance.
* A fake-verifier secret is not shared across replicas unless the routes
  carry `scram_mock_secret`.
* Routes are kept only in memory. A router restarted while the control
  plane is unreachable serves nothing until it can fetch the routes again.
