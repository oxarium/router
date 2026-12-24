# What a driver's pool does with a connection that ends while idle

A router that stops tells every idle client connection goodbye the way Postgres does
(`ErrorResponse` FATAL `57P01`, then it closes the socket). Each script here opens a pool of one
connection, uses it, has the server end it while it is idle (`pg_terminate_backend`, the same
bytes), waits, and uses the pool again twice, printing one line per step:
`<driver> wait=<ms> first=<ok|error: …> second=<ok|error: …>`.

Run by `.github/workflows/drivers.yml` against Postgres 18; `DSN` names the database.
