import os, time
import psycopg
from psycopg_pool import ConnectionPool

def one(pool):
    try:
        with pool.connection() as c:
            c.execute("SELECT 1")
        return "ok"
    except Exception as e:
        return f"error: {type(e).__name__} {e}".replace("\n", " ")

dsn = os.environ["DSN"]
for check in (False, True):
    for wait in (0.1, 1.0):
        kwargs = {"check": ConnectionPool.check_connection} if check else {}
        with ConnectionPool(dsn, min_size=1, max_size=1, open=True, **kwargs) as pool:
            with pool.connection() as c:
                pid = c.execute("SELECT pg_backend_pid()").fetchone()[0]
            with psycopg.connect(dsn, autocommit=True) as admin:
                admin.execute("SELECT pg_terminate_backend(%s)", (pid,))
            time.sleep(wait)
            first = one(pool)
            second = one(pool)
            print(f"psycopg {psycopg.__version__} pool check={check} wait={int(wait*1000)} first={first} second={second}", flush=True)
