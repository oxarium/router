package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func one(ctx context.Context, pool *pgxpool.Pool) string {
	if _, err := pool.Exec(ctx, "SELECT 1"); err != nil {
		return "error: " + err.Error()
	}
	return "ok"
}

func main() {
	ctx := context.Background()
	dsn := os.Getenv("DSN")
	for _, wait := range []time.Duration{100 * time.Millisecond, time.Second} {
		cfg, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			panic(err)
		}
		cfg.MaxConns = 1
		cfg.MinConns = 1
		pool, err := pgxpool.NewWithConfig(ctx, cfg)
		if err != nil {
			panic(err)
		}
		var pid int32
		if err := pool.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
			panic(err)
		}
		admin, err := pgx.Connect(ctx, dsn)
		if err != nil {
			panic(err)
		}
		if _, err := admin.Exec(ctx, "SELECT pg_terminate_backend($1)", pid); err != nil {
			panic(err)
		}
		admin.Close(ctx)
		time.Sleep(wait)
		first := one(ctx, pool)
		second := one(ctx, pool)
		fmt.Printf("pgx v5 pool wait=%d first=%s second=%s\n", wait.Milliseconds(), first, second)
		pool.Close()
	}
}
