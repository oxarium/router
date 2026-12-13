# oxarium-router

The Postgres router of Oxarium. Clients connect to `<login>.<ref>`
(database `main`) on a node's overlay address. The router:

* authenticates them with SCRAM-SHA-256 against verifiers from the control
  plane;
* pools upstream connections per database and role (transaction or session
  mode);
* wakes sleeping instances through the node agent, and holds clients while
  a database is restored or moved;
* serves the control plane's console and CLI tunnels on an mTLS listener.

It implements the router sections of `contract/database.md` and the
"Iteration 3 additions" of `contract/fleet-protocol.md`. The output is a
single static binary (Rust 2024, tokio, rustls). It needs no OpenSSL and
writes no files.

## Running

The node agent runs the router as a service instance and provides:

| Variable | Meaning |
| --- | --- |
| `OXARIUM_NODE_ID`, `OXARIUM_INSTANCE_ID` | Identity, reported to the control plane |
| `OXARIUM_OVERLAY_ADDRESS` | `pg` listener: `<overlay>:5432` |
| `OXARIUM_ADVERTISE_ADDRESS` | `control` listener: `<advertise>:7432` |
| `OXARIUM_CONTROL_PLANE_URL` | `https://…` base URL for `/agent/v1/router/*` |
| `OXARIUM_IDENTITY_DIR` | `ca.pem`, `cert.pem`, `key.pem` of the service certificate (default `/run/oxarium/identity`; reloaded when renewed) |

Overrides (all optional) are mostly used by tests:

| Variable | Default |
| --- | --- |
| `OXARIUM_ROUTER_PG_LISTEN`, `OXARIUM_ROUTER_CONTROL_LISTEN` | derived from the addresses above |
| `OXARIUM_ROUTER_HEALTH_LISTEN` | `127.0.0.1:9432` |
| `OXARIUM_ROUTER_PG_ALLOW` | all sources; comma-separated CIDRs |
| `OXARIUM_ROUTER_MAX_CLIENT_CONNECTIONS` | 20000 (all listeners) |
| `OXARIUM_ROUTER_MAX_MESSAGE_BYTES` | 64 MiB per frontend message |
| `OXARIUM_ROUTER_BUFFER_BUDGET_BYTES` | 256 MiB for messages held whole |
| `OXARIUM_ROUTER_AUTH_TIMEOUT_MS` | 10000 |
| `OXARIUM_ROUTER_QUEUE_TIMEOUT_MS` | 10000 (then `53300`) |
| `OXARIUM_ROUTER_SERVER_IDLE_TIMEOUT_MS` | 60000 |
| `OXARIUM_ROUTER_UPSTREAM_CONNECT_TIMEOUT_MS` | 2000 |
| `OXARIUM_ROUTER_WAKE_RETRY_MS` | 15000 |
| `OXARIUM_ROUTER_HOLD_MS` / `OXARIUM_ROUTER_FAILED_HOLD_MS` | 30000 / 5000 |
| `OXARIUM_ROUTER_REPORT_INTERVAL_MS` | 10000 |
| `OXARIUM_ROUTER_ROUTES_WAIT_S` | 55 (long-poll `wait`) |
| `OXARIUM_ROUTER_PREPARED_PER_CLIENT` / `_PER_SERVER` | 5000 / 500 |
| `OXARIUM_ROUTER_SHUTDOWN_GRACE_MS` | 10000 |
| `OXARIUM_ROUTER_WORKER_THREADS` | number of CPUs |
| `OXARIUM_ROUTER_LOG` / `OXARIUM_ROUTER_LOG_FORMAT` | `info` / `json` (`text`) |

Subcommands: `oxarium-router serve` (default), `oxarium-router healthcheck`
(used by the image's `HEALTHCHECK`), `oxarium-router version`.

On SIGTERM the router stops accepting connections and lets clients finish
for the grace period. It then ends the remaining sessions with `57P01` and
closes its server connections.

## Listeners

* **pg** (overlay `:5432`). `SSLRequest` and `GSSENCRequest` are answered
  `N`, because the overlay is already encrypted. Clients authenticate with
  SCRAM-SHA-256 only. Unknown refs and logins fail exactly like a wrong
  password (`28P01`), after a full exchange against a fake verifier.
* **control** (advertise `:7432`, TLS 1.3). The client certificate must
  chain to the fleet CA and carry the SAN URI `urn:oxarium:control-plane`.
  A JSON preamble line (≤ 1 KiB) selects one of two modes:
  * `trusted`: the console, as role `readonly` or `migration`, in session
    mode, with no client authentication. `"role":"platform"` (Unified
    Auth, iteration 5) is the auth runtime on a Workspace DB: the router
    logs in upstream with the `platform` entry of the database's `roles` in
    the routes snapshot (`28000` when there is none), in session mode like
    the console;
  * `relay`: a CLI tunnel; the client still authenticates with SCRAM as an
    `s_…` login of that database.

  `platform` is reachable this way only. It is never a login: the
  snapshot parser refuses a database whose `logins` use the role or the
  name, so the `pg` listener and relay mode answer `platform.<ref>` like
  any unknown user (`28P01`), and a relay preamble with a role is refused.

  **Compatibility.** A router older than this one refuses a snapshot
  database whose `roles` carry `platform` (unknown role) and stops routing
  that Workspace DB. Upgrade the routers before the control plane sends
  the entry. A new router with an old control plane behaves as before:
  there is no `platform` entry, and trusted `platform` is refused.

  Inside the TLS, `SSLRequest` and `GSSENCRequest` are also answered `N`,
  and the next packet must be a fresh startup.
* **health** (`127.0.0.1:9432`). `GET /healthz` returns `200` with
  `{status, version, routes_loaded, routes_generation, databases,
  connections}`, and `503` while stopping.

## Pooling

* `app` and `project_*` logins use **transaction mode**. A server connection
  is attached for one transaction (or one extended-protocol batch outside a
  transaction) and released when it is idle. It is released only when its
  state is known to be clean.
  * Named prepared statements work. The router renames them per definition
    (`oxr_<hash>`) and re-prepares them on whichever server the client gets.
    `Close` is answered locally.
  * The parameters that Postgres reports follow the client from server to
    server, whether set at startup or with `SET`: `application_name`,
    `client_encoding`, `DateStyle`, `TimeZone`, `IntervalStyle`,
    `standard_conforming_strings`, `search_path`.
  * Other startup parameters are refused with `08P01`.
  * As with any transaction pooler, session state outside a transaction is
    not kept: other `SET`s, advisory locks, `LISTEN`, temporary tables,
    `WITH HOLD` cursors.
* `migration`, `readonly` and `s_…` logins (and the console) use **session
  mode**. A client keeps one server connection; on release the router runs
  `DISCARD ALL` (`ROLLBACK` first if needed). All startup parameters are
  applied.
* `pool_size` from the routes caps server connections per database, shared
  by its roles. Idle connections of another role are evicted when needed.
  Each database admits at most `pool.max_clients` clients (200 in the
  contract's default). A client
  waits at most 10 s for a connection, then gets `53300`. Server connections
  idle for 60 s are closed.
* **Cancel** keys are synthetic. A cancel reaches the server only while that
  client's query runs there. A connection is not reused until an in-flight
  cancel has finished.
* **Wake.** A sleeping database is woken on the first connection.
  Concurrent connections share one wake call. The router retries for up to
  15 s. Clients are held for up to 30 s while a database is restoring or
  moving or has no upstream yet, then get `57P03` ("the database is starting
  or unavailable, retry shortly").
* **Routes** come from the control plane by long-poll (`GET
  /agent/v1/router/routes?since=…&wait=…`). The last snapshot is kept
  in memory while the control plane is unreachable. When routes change:
  * a removed login or database ends its sessions (`57P01`);
  * an upstream change ends the session-mode clients on the old upstream;
  * transaction-mode clients move over at their next transaction.

  Traffic control (when the database has rules): each transaction of a
  transaction-mode client is classed by `application_name` and a SQLCommenter
  tag; a class over its `max_active` is refused at once with `53000` (or let
  through with a `NOTICE` in warn mode), and statements on the deny list are
  refused. DDL and session-mode clients are exempt.

  A report with client counts, errors, wake latencies, transaction latency
  and queue wait (p50, p99, p99.9 and max) and bytes sent to clients goes to
  the control plane every 10 s.

## Development

```sh
cargo test --lib                     # unit and property tests (codec, SCRAM RFC 7677, tracker, preamble, …)
cargo test --test integration        # against Postgres 18 in Docker, fake control plane and agent
cargo test --test integration -- wake   # filter by name
scripts/check.sh                     # fmt, clippy -D warnings, tests, cargo audit, cargo deny
scripts/compat.sh                    # psql, pgbench, node-postgres, postgres.js, sqlx, Prisma 6
scripts/bench.sh [pgbench|idle|wake] # benchmarks of the static release binary
docker build -t oxarium-router .     # static musl binary on scratch, non-root (65532)
```

The integration suite uses only random ports on 127.0.0.1 and containers
named `oxarium-router-test-*`, which it removes on exit. It pins Postgres 18
by digest. `testkit/` holds the test PKI (rcgen), the fake control plane,
the fake node agent and Docker helpers. `testkit/src/bin/devstack.rs` runs
a router, Postgres and a fake control plane for compatibility runs and
benchmarks.

## Measured

These numbers come from the static binary built by the Dockerfile, with
Postgres 18 in Docker, on a shared 4-CPU x86_64 host. Other work kept the
load average at 9–25 during the runs, so the latencies are pessimistic and
noisy. Raw output is in `bench/out/` after `scripts/bench.sh`.

* **Image**: 4.95 MB (scratch, static-pie musl binary 3.3 MB, user
  65532).
* **pgbench -S** (10 clients, `-j 2`, 15 s, scale 10, pool size 5, best of
  2), router in transaction mode vs. direct:

  | mode | direct tps | router tps | ratio | added p50 | added p99 | errors | router CPU/txn |
  | --- | --- | --- | --- | --- | --- | --- | --- |
  | simple | 6853 | 4943 | 72% | +0.65 ms | −0.72 ms | 0 | 89 µs |
  | prepared | 15330 | 11388 | 74% | +0.30 ms | +0.12 ms | 0 | 69 µs |
  | extended | 12083 | 8363 | 69% | +0.43 ms | −0.74 ms | 0 | 78 µs |

* **5,000 idle clients over 100 databases**: each authenticated with SCRAM
  and ran one query.
  * RSS: 4.9 MiB at start, 20.7 MiB with all clients idle.
  * CPU while idle: 0.05% of one core.
* **Wake** with a fake agent taking 400 ms (10 rounds × 20 concurrent
  clients):
  * one wake call per round;
  * every client connected on its first attempt;
  * connect + `SELECT 1`: p50 557 ms, p95 581 ms, max 717 ms.
* **Compatibility** (`scripts/compat.sh`), all passing through the router:
  * psql 18: simple and extended protocol, `\parse`/`\bind_named`, COPY in
    and out, errors;
  * psql in session mode;
  * pgbench simple, extended and prepared;
  * node-postgres 8.23 (named prepared statements);
  * postgres.js 4.3 (prepared statements, pipelining, 500 concurrent
    queries);
  * Prisma 6.19 (query engine, interactive transactions, without
    `pgbouncer=true`);
  * sqlx 0.9 (statement cache);
  * tokio-postgres (the integration suite).

## Security

See [SECURITY.md](SECURITY.md) for the threat model, the review of
PgBouncer, PgCat and Postgres protocol CVEs, and the dependency audit.
