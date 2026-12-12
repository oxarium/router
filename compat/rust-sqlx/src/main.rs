//! sqlx through the router (transaction mode): cached named prepared
//! statements, a pool, transactions, errors. Exit status 0 on success.

use sqlx::Row;
use sqlx::postgres::PgPoolOptions;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::var("DATABASE_URL")?;
    let pool = PgPoolOptions::new().max_connections(8).connect(&url).await?;

    // Cached prepared statements, many executions, concurrently.
    let mut tasks = Vec::new();
    for t in 0..8 {
        let pool = pool.clone();
        tasks.push(tokio::spawn(async move {
            for i in 0..200i32 {
                let row = sqlx::query("SELECT $1::int4 + $2::int4 AS v, pg_backend_pid() AS pid")
                    .bind(i)
                    .bind(t)
                    .fetch_one(&pool)
                    .await?;
                let v: i32 = row.try_get("v")?;
                assert_eq!(v, i + t);
            }
            Ok::<_, sqlx::Error>(())
        }));
    }
    for t in tasks {
        t.await??;
    }

    // A transaction with a temp-free round trip.
    let mut tx = pool.begin().await?;
    sqlx::query("CREATE TABLE IF NOT EXISTS compat_sqlx (id int PRIMARY KEY, v text)").execute(&mut *tx).await?;
    sqlx::query("INSERT INTO compat_sqlx VALUES ($1, $2) ON CONFLICT (id) DO UPDATE SET v = EXCLUDED.v")
        .bind(1)
        .bind("one")
        .execute(&mut *tx)
        .await?;
    let v: String = sqlx::query_scalar("SELECT v FROM compat_sqlx WHERE id = $1").bind(1).fetch_one(&mut *tx).await?;
    assert_eq!(v, "one");
    tx.rollback().await?;

    // Errors leave the pool healthy.
    let err = sqlx::query("SELECT 1 / $1::int4").bind(0).fetch_one(&pool).await.unwrap_err();
    assert!(err.to_string().contains("division by zero"), "{err}");
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM generate_series(1, $1::int4)").bind(1000).fetch_one(&pool).await?;
    assert_eq!(n, 1000);

    // Non-persistent (unnamed) statements too.
    let s: String = sqlx::query_scalar("SELECT $1::text || '!'").bind("hi").persistent(false).fetch_one(&pool).await?;
    assert_eq!(s, "hi!");

    pool.close().await;
    println!("sqlx: ok (1600 cached prepared executions over 8 connections, transaction, errors)");
    Ok(())
}
