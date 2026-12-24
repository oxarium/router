// The two lines of the docs, as written there.
import pg from "pg";
const pool = new pg.Pool({ connectionString: process.env.DSN });
pool.on("error", (err) => console.error("idle connection ended:", err.code, err.message));

const pid = (await pool.query("SELECT pg_backend_pid() AS p")).rows[0].p;
const admin = new pg.Client({ connectionString: process.env.DSN });
await admin.connect();
await admin.query("SELECT pg_terminate_backend($1)", [pid]);
await admin.end();
await new Promise((r) => setTimeout(r, 100));
const r = await pool.query("SELECT 1 AS one");
console.log(`node-postgres docs lines: process alive, next query ok=${r.rows[0].one === 1}`);
await pool.end();
