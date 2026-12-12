// node-postgres and postgres.js through the router in transaction mode:
// named prepared statements, pools, transactions, errors, pipelining.
import assert from 'node:assert/strict';
import pg from 'pg';
import postgres from 'postgres';

const { ROUTER_HOST, ROUTER_PORT, APP_USER, PASSWORD } = process.env;
const conn = { host: ROUTER_HOST, port: Number(ROUTER_PORT), user: APP_USER, password: PASSWORD, database: 'main' };

async function nodePostgres() {
  const pool = new pg.Pool({ ...conn, max: 10 });
  // Named prepared statements (pg prepares once per connection by name).
  await Promise.all(
    Array.from({ length: 10 }, async (_, t) => {
      for (let i = 0; i < 100; i++) {
        const r = await pool.query({ name: 'add', text: 'SELECT $1::int + $2::int AS v', values: [i, t] });
        assert.equal(r.rows[0].v, i + t);
      }
    }),
  );
  // Transactions on a checked-out client.
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    await c.query('CREATE TEMP TABLE IF NOT EXISTS t_node (x int) ON COMMIT DROP');
    await c.query('INSERT INTO t_node VALUES ($1), ($2)', [1, 2]);
    const r = await c.query('SELECT sum(x)::int AS s FROM t_node');
    assert.equal(r.rows[0].s, 3);
    await c.query('COMMIT');
  } finally {
    c.release();
  }
  // Errors and recovery.
  await assert.rejects(pool.query('SELECT 1/0'), /division by zero/);
  await assert.rejects(pool.query({ name: 'bad', text: 'SELEC 1' }), /syntax error/);
  const r = await pool.query({ name: 'add', text: 'SELECT $1::int + $2::int AS v', values: [40, 2] });
  assert.equal(r.rows[0].v, 42);
  // Large result.
  const big = await pool.query('SELECT repeat($1, 1000000) AS s', ['x']);
  assert.equal(big.rows[0].s.length, 1000000);
  await pool.end();
  console.log('node-postgres: ok (1000 named prepared executions over 10 connections, transaction, errors)');
}

async function postgresJs() {
  const sql = postgres({ ...conn, username: conn.user, max: 10, prepare: true });
  const results = await Promise.all(
    Array.from({ length: 500 }, (_, i) => sql`SELECT ${i}::int * 2 AS v, ${'s' + i}::text AS s`),
  );
  results.forEach((r, i) => {
    assert.equal(r[0].v, i * 2);
    assert.equal(r[0].s, 's' + i);
  });
  const [{ n }] = await sql.begin(async (tx) => {
    await tx`CREATE TEMP TABLE IF NOT EXISTS t_js (x int) ON COMMIT DROP`;
    await tx`INSERT INTO t_js ${tx([{ x: 1 }, { x: 2 }, { x: 3 }])}`;
    return tx`SELECT count(*)::int AS n FROM t_js`;
  });
  assert.equal(n, 3);
  await assert.rejects(sql`SELECT 1/0`, /division by zero/);
  const rows = await sql`SELECT generate_series(1, 10000) AS g`;
  assert.equal(rows.length, 10000);
  // Pipelined queries on one connection.
  const one = postgres({ ...conn, username: conn.user, max: 1, prepare: true });
  const piped = await Promise.all(Array.from({ length: 100 }, (_, i) => one`SELECT ${i}::int AS i`));
  piped.forEach((r, i) => assert.equal(r[0].i, i));
  await one.end();
  await sql.end();
  console.log('postgres.js: ok (500 concurrent prepared queries, transaction, errors, 100 pipelined queries)');
}

await nodePostgres();
await postgresJs();
