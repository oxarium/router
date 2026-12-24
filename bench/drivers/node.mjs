import pg from "pg";
const dsn = process.env.DSN;
const one = async (pool) => { try { await pool.query("SELECT 1"); return "ok"; } catch (e) { return `error: ${e.code ?? ""} ${e.message}`; } };
for (const wait of [100, 1000]) {
  for (const handler of [true, false]) {
    const pool = new pg.Pool({ connectionString: dsn, max: 1 });
    let emitted = "none";
    if (handler) pool.on("error", (e) => { emitted = `${e.code ?? ""} ${e.message}`; });
    const crash = (e) => { emitted = `uncaught: ${e.code ?? ""} ${e.message}`; };
    process.on("uncaughtException", crash);
    const pid = (await pool.query("SELECT pg_backend_pid() AS p")).rows[0].p;
    const admin = new pg.Client({ connectionString: dsn });
    await admin.connect();
    await admin.query("SELECT pg_terminate_backend($1)", [pid]);
    await admin.end();
    await new Promise((r) => setTimeout(r, wait));
    const first = await one(pool);
    const second = await one(pool);
    process.off("uncaughtException", crash);
    console.log(`node-postgres 8.13 handler=${handler} wait=${wait} pool-error-event=${emitted} first=${first} second=${second}`);
    await pool.end().catch(() => {});
  }
}
