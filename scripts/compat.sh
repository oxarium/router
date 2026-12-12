#!/usr/bin/env bash
# Real-client compatibility through the router (transaction mode unless
# noted): psql, pgbench, node-postgres, postgres.js, sqlx and Prisma 6.
# Re-runnable; everything it creates is named oxarium-router-test-* and
# removed on exit. Needs Docker and network access for npm/crates.io.
#
#   scripts/compat.sh [ROUTER_BIN]     (default: target/release/oxarium-router)
set -euo pipefail
cd "$(dirname "$0")/.."
ROUTER_BIN=${1:-target/release/oxarium-router}
PG_IMAGE=postgres@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328
NODE_IMAGE=node@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070
OUT=bench/out/compat
mkdir -p "$OUT"
[ -x "$ROUTER_BIN" ] || cargo build --release --bin oxarium-router
cargo build --release -p oxarium-router-testkit --bin devstack

rm -f "$OUT/stack.env"
target/release/devstack serve --router-bin "$ROUTER_BIN" --env-file "$OUT/stack.env" >"$OUT/devstack.log" 2>&1 &
STACK=$!
cleanup() {
  kill -INT "$STACK" 2>/dev/null || true
  wait "$STACK" 2>/dev/null || true
  # Containers devstack was still creating when it was interrupted.
  docker ps -aq --filter "name=^oxarium-router-test-$STACK-" --filter "name=^oxarium-router-test-compat-" \
    | xargs -r docker rm -f >/dev/null
}
trap cleanup EXIT
# Starting Postgres can take minutes on a busy Docker host.
for _ in $(seq 1 1200); do [ -s "$OUT/stack.env" ] && break; kill -0 "$STACK" 2>/dev/null || break; sleep 1; done
[ -s "$OUT/stack.env" ] || { cat "$OUT/devstack.log"; exit 1; }
# shellcheck disable=SC1091
. "$OUT/stack.env"
export ROUTER_HOST ROUTER_PORT APP_USER MIGRATION_USER PASSWORD
URL="postgresql://$APP_USER:$PASSWORD@$ROUTER_HOST:$ROUTER_PORT/main"
MURL="postgresql://$MIGRATION_USER:$PASSWORD@$ROUTER_HOST:$ROUTER_PORT/main"
pass=() fail=()
run() { # name, command...
  local name=$1; shift
  if "$@" >"$OUT/$name.log" 2>&1; then pass+=("$name"); echo "ok    $name"; else fail+=("$name"); echo "FAIL  $name (see $OUT/$name.log)"; tail -20 "$OUT/$name.log"; fi
}

# psql 18: simple and extended protocol (\parse / \bind_named), COPY, errors.
cat >"$OUT/psql.sql" <<'SQL'
\set ON_ERROR_STOP 1
SELECT current_user, current_database(), version() ~ 'PostgreSQL 18' AS pg18;
CREATE TABLE IF NOT EXISTS compat_psql (id int PRIMARY KEY, v text);
TRUNCATE compat_psql;
COPY compat_psql FROM STDIN WITH (FORMAT csv);
1,one
2,two
\.
SELECT $1::int + 1 AS v \parse add_one
\bind_named add_one 41 \g
\bind_named add_one 1 \g
\close_prepared add_one
SELECT count(*) AS rows FROM compat_psql \bind \g
COPY (SELECT * FROM compat_psql ORDER BY id) TO STDOUT WITH (FORMAT csv);
BEGIN;
INSERT INTO compat_psql VALUES (3, 'three');
ROLLBACK;
SELECT count(*) = 2 AS rolled_back FROM compat_psql;
\set ON_ERROR_STOP 0
SELECT 1/0;
\set ON_ERROR_STOP 1
SELECT 'still connected' AS status;
SQL
run psql docker run --rm --name oxarium-router-test-compat-psql --network host -v "$PWD/$OUT:/w" "$PG_IMAGE" \
  psql -X "$URL" -f /w/psql.sql
run psql-session docker run --rm --name oxarium-router-test-compat-psql2 --network host "$PG_IMAGE" \
  psql -X "$MURL" -c "SET work_mem='8MB'" -c "SHOW work_mem" -c "PREPARE p AS SELECT 1; EXECUTE p;"

# pgbench (simple, extended and prepared protocol).
PGRUN=(docker run --rm --name oxarium-router-test-compat-setup --network host "$PG_IMAGE")
"${PGRUN[@]}" psql -X "$MURL" -c "DROP TABLE IF EXISTS pgbench_accounts, pgbench_branches, pgbench_tellers, pgbench_history" >/dev/null
"${PGRUN[@]}" pgbench -i -s 1 -q "$MURL" >"$OUT/pgbench-init.log" 2>&1
"${PGRUN[@]}" psql -X "$MURL" -c "GRANT ALL ON pgbench_accounts, pgbench_branches, pgbench_tellers, pgbench_history TO app" >/dev/null
for m in simple extended prepared; do
  run "pgbench-$m" docker run --rm --name "oxarium-router-test-compat-pgbench-$m" --network host "$PG_IMAGE" \
    pgbench -n -T 5 -c 8 -j 2 -M "$m" "$URL"
done

# node-postgres and postgres.js (Node 22).
run node docker run --rm --name oxarium-router-test-compat-node --network host \
  -e ROUTER_HOST -e ROUTER_PORT -e APP_USER -e PASSWORD -v "$PWD/compat/node:/src:ro" "$NODE_IMAGE" \
  sh -c 'cp -r /src /app && cd /app && npm install --no-audit --no-fund --loglevel=error && node test.mjs'

# Prisma 6 (Rust query engine, named prepared statements, no pgbouncer=true).
run prisma docker run --rm --name oxarium-router-test-compat-prisma --network host \
  -e DATABASE_URL="$URL" -v "$PWD/compat/prisma:/src:ro" "$NODE_IMAGE" \
  sh -c 'apt-get update -qq >/dev/null && apt-get install -y -qq openssl >/dev/null && cp -r /src /app && cd /app \
    && npm install --no-audit --no-fund --loglevel=error && npx prisma generate >/dev/null && node test.mjs'

# sqlx (Rust).
run sqlx env DATABASE_URL="$URL" cargo run --quiet --release --manifest-path compat/rust-sqlx/Cargo.toml

echo
echo "passed: ${pass[*]:-none}"
echo "failed: ${fail[*]:-none}"
[ ${#fail[@]} -eq 0 ]
