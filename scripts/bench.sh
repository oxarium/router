#!/usr/bin/env bash
# Benchmarks of the static release binary (built in Docker, as shipped):
#   1. pgbench -S (simple, extended, prepared) through the router in
#      transaction mode vs. directly to Postgres;
#   2. 5,000 idle clients across 100 databases: router RSS and CPU;
#   3. wake with a fake agent taking 400 ms: end-to-end latency.
# Results go to bench/out/. Everything it creates is named
# oxarium-router-test-* (containers) or oxarium-router-build (image).
#
#   scripts/bench.sh [pgbench|idle|wake|all]
set -euo pipefail
cd "$(dirname "$0")/.."
WHAT=${1:-all}
mkdir -p bench/out
if [ -z "${ROUTER_BIN:-}" ]; then
  docker build -q -t oxarium-router-build:local . >/dev/null
  id=$(docker create oxarium-router-build:local)
  docker cp "$id:/oxarium-router" bench/out/oxarium-router >/dev/null
  docker rm "$id" >/dev/null
  ROUTER_BIN=bench/out/oxarium-router
fi
cargo build --release -p oxarium-router-testkit --bin devstack
export UID_GID="$(id -u):$(id -g)"
DEV=target/release/devstack
{
  echo "# $(date -u +%FT%TZ) $(uname -m), $(nproc) CPUs, load: $(cut -d' ' -f1-3 /proc/loadavg)"
  case $WHAT in pgbench|all) $DEV pgbench --router-bin "$ROUTER_BIN" --out bench/out --seconds "${SECONDS_PER_RUN:-15}" --clients "${CLIENTS:-10}" ;; esac
  case $WHAT in idle|all) $DEV idle --router-bin "$ROUTER_BIN" --clients 5000 --databases 100 ;; esac
  case $WHAT in wake|all) $DEV wake --router-bin "$ROUTER_BIN" --rounds 10 --clients 20 --delay-ms 400 ;; esac
} | tee "bench/out/results-$WHAT.txt"
