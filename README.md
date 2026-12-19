# oxarium-router

[![ci](https://github.com/oxarium/router/actions/workflows/ci.yml/badge.svg)](https://github.com/oxarium/router/actions/workflows/ci.yml)

The Postgres router of Oxarium. Apps connect to their database through it: it authenticates
clients with SCRAM-SHA-256, pools upstream connections (transaction or session mode), wakes
sleeping databases through the node agent, holds clients while a database is restored, and
serves the console and CLI tunnels. The node agent runs it.

**Status:** early development, version 0.1, with no release yet. APIs, configuration and the
self-host layout may still change before 1.0.

Using Oxarium? Start at **[oxarium/oxarium](https://github.com/oxarium/oxarium)**: installation, documentation and issues.

## Build and test

```sh
cargo test --lib                   # unit and property tests
cargo test --test integration      # against Postgres 18 in Docker with a fake control plane and agent
scripts/check.sh                   # fmt, clippy -D warnings, tests, cargo audit, cargo deny
scripts/compat.sh                  # psql, pgbench, node-postgres, postgres.js, sqlx, Prisma
docker build -t oxarium-router .   # static binary on scratch, non-root
```

The integration suite uses random local ports and removes its containers on exit.

## Licence

[GNU Affero General Public License v3.0 only](LICENSE) (`AGPL-3.0-only`). If you run a modified
version as a network service, its users must be able to get its source. Contributions: see
[CONTRIBUTING.md](CONTRIBUTING.md).
