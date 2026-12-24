import asyncio, os
import asyncpg

async def one(pool):
    try:
        await pool.fetchval("SELECT 1")
        return "ok"
    except Exception as e:  # what the application would see
        return f"error: {type(e).__name__} {e}"

async def main():
    dsn = os.environ["DSN"]
    for wait in (0.1, 1.0):
        pool = await asyncpg.create_pool(dsn, min_size=1, max_size=1)
        pid = await pool.fetchval("SELECT pg_backend_pid()")
        admin = await asyncpg.connect(dsn)
        await admin.execute("SELECT pg_terminate_backend($1)", pid)
        await admin.close()
        await asyncio.sleep(wait)
        first = await one(pool)
        second = await one(pool)
        print(f"asyncpg {asyncpg.__version__} wait={int(wait*1000)} first={first} second={second}", flush=True)
        await pool.close()

asyncio.run(main())
