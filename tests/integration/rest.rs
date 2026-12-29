//! An app's sessions that rest: a quiet one gives its server connection back, and goes on later as if
//! nothing had been.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxarium_router_testkit::docker::PgContainer;
use oxarium_router_testkit::fakeagent::{FakeAgent, WakeFn, WakeReply};
use oxarium_router_testkit::pgraw;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_postgres::{Client, NoTls, SimpleQueryMessage};

use crate::apps::{PASSWORD, Shared, at, connect_with, done, text};
use crate::harness::{Env, RouterHandle, TestResult, db_message, ensure, err, sqlstate};

/// Quiet sessions rest soon, and a server connection that nobody uses is closed soon: Postgres
/// then shows whose it is.
const SOON: [(&str, &str); 2] =
    [("OXARIUM_ROUTER_APP_REST_MS", "300"), ("OXARIUM_ROUTER_SERVER_IDLE_TIMEOUT_MS", "300")];

/// One app at each of `addresses`, all with the user and the database `postgres`, on `pg`, which
/// has `size` connections for them.
async fn apps_at(env: &Env, pg: &PgContainer, addresses: &[u8], size: u32) -> Result<Shared, String> {
    let shared = Shared::on(env, pg, &vec![("postgres", "postgres"); addresses.len()], 100).await?;
    let mut routes = Vec::new();
    for (app, address) in addresses.iter().enumerate() {
        shared.place(app, *address);
        routes.push(shared.route(app, &[*address]));
    }
    env.cp.modify(&shared.db.db_ref, |d| d.pool_size = size);
    env.cp.set_extra("apps", json!(routes));
    Ok(shared)
}

/// A client of the app at `address` that calls itself `name`.
async fn client(router: SocketAddr, address: u8, name: &str) -> Result<Client, String> {
    let mut config = tokio_postgres::Config::new();
    config.user("postgres").dbname("postgres").password(PASSWORD).application_name(name);
    connect_with(router, address, &config).await.map_err(|e| format!("{name}: {}: {}", sqlstate(&e), db_message(&e)))
}

async fn run(c: &Client, sql: &str) -> TestResult {
    c.batch_execute(sql).await.map_err(|e| format!("{sql}: {}: {}", sqlstate(&e), db_message(&e)))
}

/// The names of an app's sessions that have a server connection; `-`: one that is nobody's.
async fn connected(pg: &PgContainer, app: &str) -> Result<Vec<String>, String> {
    let names = pg
        .psql(&format!(
            "SELECT name FROM (SELECT coalesce(nullif(application_name, ''), '-') AS name FROM pg_stat_activity \
             WHERE usename = '{app}') AS open ORDER BY name COLLATE \"C\""
        ))
        .await?;
    Ok(names.split_whitespace().map(str::to_owned).collect())
}

/// Waits until only `names` of an app's sessions have a server connection, and that stays so.
async fn only(pg: &PgContainer, app: &str, names: &[&str]) -> TestResult {
    let until = Instant::now() + Duration::from_secs(15);
    loop {
        let now = connected(pg, app).await?;
        if now == names {
            break;
        }
        ensure(Instant::now() < until, format!("connected are {now:?}, not {names:?}"))?;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let now = connected(pg, app).await?;
    ensure(now == names, format!("a second later {now:?} are connected, not {names:?}"))
}

const ENTER: &str = "CREATE FUNCTION enter(t text) RETURNS text LANGUAGE plpgsql AS \
                     $$ BEGIN RETURN set_config('app.tenant', t, false); END $$";

/// Settings of an app's own are in no view of Postgres's. A session that may have made one keeps
/// its connection: its text says so, or the code in its database could.
pub async fn an_apps_own_setting_is_never_lost(env: Arc<Env>) -> TestResult {
    let shared = apps_at(&env, &env.pg, &[101, 102, 103, 104], 60).await?;
    // The texts of these sessions say nothing.
    let code = [
        (102, ENTER, "SELECT enter('8')"),
        (
            103,
            "CREATE FUNCTION enter(t text) RETURNS text LANGUAGE plpgsql AS \
             $$ BEGIN EXECUTE format('SET app.tenant = %L', t); RETURN t; END $$",
            "SELECT enter('8')",
        ),
        (
            104,
            "CREATE TABLE t (id int, tenant text DEFAULT set_config('app.tenant', '8', false))",
            "INSERT INTO t (id) VALUES (1) RETURNING tenant",
        ),
    ];
    // Nor has this router's successor seen how the code came.
    let before = env.router(&[]).await?;
    for (address, make, _) in code {
        run(&client(before.pg, address, "maker").await?, make).await?;
    }
    before.stop().await;

    let h = env.router(&SOON).await?;
    let mut callers = Vec::new();
    for (address, _, call) in code {
        let c = client(h.pg, address, "caller").await?;
        ensure(text(&c, call).await? == "8", call)?;
        callers.push(c);
    }
    let set = client(h.pg, 101, "set").await?;
    run(&set, "SET app.tenant = '5'").await?;
    // The reason for all of this: Postgres has it and lists it nowhere.
    let all = set.simple_query("SHOW ALL").await.map_err(err("SHOW ALL"))?;
    let shown = |name: &str| all.iter().any(|m| matches!(m, SimpleQueryMessage::Row(r) if r.get(0) == Some(name)));
    ensure(shown("work_mem") && !shown("app.tenant"), "SHOW ALL shows a setting of an app's own")?;
    let listed = text(&set, "SELECT count(*)::text FROM pg_settings WHERE name = 'app.tenant'").await?;
    ensure(listed == "0", "pg_settings has a setting of an app's own")?;
    let by_call = client(h.pg, 101, "by_call").await?;
    text(&by_call, "SELECT set_config('app.tenant', '6', false)").await?;
    let by_value = client(h.pg, 101, "by_value").await?;
    let sql = "SELECT set_config('app.tenant', '4', false)";
    let query = "SELECT query_to_xml($1, true, true, '')::text";
    by_value.query_one(query, &[&sql]).await.map_err(err("a text that comes as a value"))?;
    let quiet = client(h.pg, 101, "quiet").await?;
    text(&quiet, "SELECT set_config('app.tenant', '7', true)").await?;

    let app = &shared.apps[0].name;
    only(&env.pg, app, &["by_call", "by_value", "set"]).await?;
    for (n, c) in callers.iter().enumerate() {
        only(&env.pg, &shared.apps[n + 1].name, &["caller"]).await?;
        ensure(text(c, "SHOW app.tenant").await? == "8", format!("a session of app {} lost its setting", n + 1))?;
    }
    ensure(text(&set, "SHOW app.tenant").await? == "5", "a session lost what it had SET")?;
    ensure(text(&by_call, "SHOW app.tenant").await? == "6", "a session lost what it had set by a call")?;
    ensure(text(&by_value, "SHOW app.tenant").await? == "4", "a session lost what a value of its own had set")?;

    // A function that comes, is called by another session, and is gone before anybody looks.
    let maker = client(h.pg, 101, "maker").await?;
    run(&maker, ENTER).await?;
    ensure(text(&quiet, "SELECT enter('9')").await? == "9", "the function")?;
    run(&maker, "DROP FUNCTION enter(text)").await?;
    drop(maker);
    only(&env.pg, app, &["by_call", "by_value", "quiet", "set"]).await?;
    ensure(text(&quiet, "SHOW app.tenant").await? == "9", "a session lost what a function had set")?;
    drop((set, by_call, by_value, quiet, callers));
    done(&env, h).await
}

/// Runs the statement without a name for `n`: its answer, or the code of an error.
pub async fn unnamed(raw: &mut TcpStream, n: i32) -> Result<String, String> {
    let ask = [pgraw::bind_head("", "", 4), n.to_be_bytes().to_vec(), pgraw::bind_tail(), pgraw::execute_sync()];
    raw.write_all(&ask.concat()).await.map_err(err("write"))?;
    let mut said = String::new();
    loop {
        match pgraw::read_message(raw).await? {
            (b'D', row) => said = String::from_utf8_lossy(&row[6..]).into_owned(),
            (b'E', e) => said = pgraw::error_code(&e),
            (b'Z', _) => return Ok(said),
            _ => {}
        }
    }
}

/// Settings and prepared statements are there again, those of the startup and the one without a
/// name too.
pub async fn a_session_that_rests_goes_on_as_it_was(env: Arc<Env>) -> TestResult {
    let shared = apps_at(&env, &env.pg, &[111], 60).await?;
    let h = env.router(&SOON).await?;
    let app = &shared.apps[0].name;
    let mut config = tokio_postgres::Config::new();
    config.user("postgres").dbname("postgres").password(PASSWORD);
    config.application_name("one").options("-c statement_timeout=7s -c lock_timeout=3s");
    let c = connect_with(h.pg, 111, &config).await.map_err(err("connect"))?;
    run(
        &c,
        "CREATE SCHEMA other; CREATE TABLE other.t AS SELECT 'other' AS who; CREATE TABLE t AS SELECT 'one' AS who",
    )
    .await?;
    run(&c, "SET search_path = other, \"it's\"; SET TIME ZONE 'Asia/Jakarta'; SET datestyle = 'German'").await?;
    run(&c, "SET work_mem = '5MB'; SET SESSION CHARACTERISTICS AS TRANSACTION ISOLATION LEVEL REPEATABLE READ").await?;
    let by_name = c.prepare("SELECT who || $1::text FROM t").await.map_err(err("prepare"))?;
    let mut many = Vec::new();
    for n in 0..20 {
        many.push(c.prepare(&format!("SELECT $1::int + {n}")).await.map_err(err("prepare"))?);
    }
    let settings = "SELECT string_agg(name || '=' || setting, ' ' ORDER BY name) FROM pg_settings \
                    WHERE source = 'session' AND name NOT LIKE 'transaction%'";
    let statements = "SELECT string_agg(name || ' ' || statement || ' ' || parameter_types::text, '; ' ORDER BY name) \
                      FROM pg_prepared_statements WHERE statement !~ 'pg_prepared_statements'";
    let had = (text(&c, settings).await?, text(&c, statements).await?);
    ensure(had.0.matches('=').count() == 8, format!("settings: {}", had.0))?;

    let keys = &shared.db.logins[0].keys;
    let mut raw = pgraw::connect_from(at(111), h.pg).await.map_err(err("connect"))?;
    pgraw::login_to(&mut raw, "postgres", "postgres", keys).await?;
    let prepare = [pgraw::parse("", "SELECT 40 + $1::int"), pgraw::message(b'S', &[])].concat();
    raw.write_all(&prepare).await.map_err(err("write"))?;
    ensure(pgraw::until_ready(&mut raw, Duration::from_secs(5)).await?.is_none(), "prepare")?;
    ensure(unnamed(&mut raw, 2).await? == "42", "the statement without a name")?;

    for round in 0..2 {
        only(&env.pg, app, &[]).await?;
        let started = Instant::now();
        let row = c.query_one(&by_name, &[&"!"]).await.map_err(err("the statement with a name"))?;
        let woke = started.elapsed();
        ensure(row.get::<_, String>(0) == "other!", "another table")?;
        println!("    round {round}: with 21 statements and 8 settings it went on after {woke:?}");
        for (n, s) in (0i32..).zip(&many) {
            let row = c.query_one(s, &[&1i32]).await.map_err(err("one of many"))?;
            ensure(row.get::<_, i32>(0) == n + 1, format!("statement {n} is another one"))?;
        }
        let has = (text(&c, settings).await?, text(&c, statements).await?);
        ensure(has == had, format!("it had {had:?}, and has {has:?}"))?;
        ensure(unnamed(&mut raw, 2 + round).await? == (42 + round).to_string(), "the statement without a name")?;
    }
    // A text ends it, as in Postgres, also the first one after a rest.
    only(&env.pg, app, &[]).await?;
    raw.write_all(&pgraw::message(b'Q', b"SELECT 1\0")).await.map_err(err("write"))?;
    ensure(pgraw::until_ready(&mut raw, Duration::from_secs(5)).await?.is_none(), "a text")?;
    ensure(unnamed(&mut raw, 2).await? == "26000", "the statement without a name outlived a text")?;
    drop((c, raw));
    done(&env, h).await
}

/// What cannot be made again keeps the connection for as long as it is there.
pub async fn what_a_session_holds_keeps_its_connection(env: Arc<Env>) -> TestResult {
    let shared = apps_at(&env, &env.pg, &[121], 60).await?;
    let h = env.router(&SOON).await?;
    let app = &shared.apps[0].name;
    run(&client(h.pg, 121, "maker").await?, "CREATE SEQUENCE s").await?;
    let role = format!("SET ROLE {app}");
    // Their names in order, what they do, and what works after a while only with the same connection.
    let holding = [
        ("cursor", "BEGIN; DECLARE c CURSOR WITH HOLD FOR SELECT 1; COMMIT", "FETCH c"),
        ("encoding", "SET client_encoding = 'LATIN1'", "SELECT 1"),
        ("escapes", "SET standard_conforming_strings = off", "SELECT 1"),
        ("extension", "SET plpgsql.extra_warnings = 'all'", "SHOW plpgsql.extra_warnings"),
        ("pid", "SELECT pg_backend_pid()", "SELECT 1"),
        ("prepare", "PREPARE p AS SELECT 1", "EXECUTE p"),
        ("role", role.as_str(), "SELECT 1"),
        ("seed", "SELECT setseed(0.5)", "SELECT random()"),
        ("sequence", "SELECT nextval('s'); SELECT currval('s')", "SELECT currval('s')"),
        ("temporary", "CREATE TEMP TABLE mine (a int)", "SELECT * FROM mine"),
        ("transaction", "BEGIN; SELECT 1", "SAVEPOINT a"),
    ];
    // These end what they hold.
    let ending = [
        ("listen", "LISTEN news", "UNLISTEN news"),
        ("lock", "SELECT pg_advisory_lock(7)", "SELECT pg_advisory_unlock(7)"),
    ];
    let nothing = [
        "SELECT 1",
        "SELECT nextval('s')",
        "BEGIN; SET LOCAL app.tenant = '5'; COMMIT",
        "DO $$ BEGIN CREATE TABLE a (b int); END $$",
        "CREATE TEMP TABLE mine (a int); DROP TABLE mine",
        "BEGIN; SELECT pg_advisory_xact_lock(8); DECLARE c CURSOR FOR SELECT 1; COMMIT",
    ];
    let mut open = Vec::new();
    for sql in nothing {
        let c = client(h.pg, 121, "nothing").await?;
        run(&c, sql).await?;
        open.push(c);
    }
    for (name, sql, _) in holding.iter().chain(&ending) {
        let c = client(h.pg, 121, name).await?;
        run(&c, sql).await?;
        open.push(c);
    }
    let mut names: Vec<&str> = holding.iter().chain(&ending).map(|(name, ..)| *name).collect();
    names.sort_unstable();
    only(&env.pg, app, &names).await?;
    let of_those = &open[nothing.len()..];
    for ((name, _, then), c) in holding.iter().chain(&ending).zip(of_those) {
        run(c, then).await.map_err(|e| format!("{name}: {e}"))?;
    }
    let names: Vec<&str> = holding.iter().map(|(name, ..)| *name).collect();
    only(&env.pg, app, &names).await?;
    for c in &open {
        run(c, "SELECT 1").await?;
    }
    drop(open);
    done(&env, h).await
}

/// A statement whose result is another one after a rest: what Postgres says of it on a connection
/// that was not given back.
pub async fn a_result_that_changed_is_said_as_postgres_says_it(env: Arc<Env>) -> TestResult {
    let shared = apps_at(&env, &env.pg, &[131], 60).await?;
    let h = env.router(&SOON).await?;
    let app = &shared.apps[0].name;
    let rests = client(h.pg, 131, "rests").await?;
    let listens = client(h.pg, 131, "listens").await?;
    run(&rests, "CREATE TABLE t (a int); INSERT INTO t VALUES (1)").await?;
    run(&listens, "LISTEN news").await?;
    let mut said = Vec::new();
    let mut prepared = Vec::new();
    for c in [&rests, &listens] {
        let all = c.prepare("SELECT * FROM t").await.map_err(err("prepare"))?;
        let count = c.prepare("SELECT count(*) FROM t").await.map_err(err("prepare"))?;
        prepared.push((c, all, count));
    }
    only(&env.pg, app, &["listens"]).await?;
    run(&client(h.pg, 131, "other").await?, "ALTER TABLE t ADD b int").await?;
    for (c, all, count) in &prepared {
        let e = c.query(all, &[]).await.err().ok_or("the old statement still runs")?;
        said.push((sqlstate(&e), db_message(&e)));
        let row = c.query_one(count, &[]).await.map_err(err("a statement whose result is the same"))?;
        ensure(row.get::<_, i64>(0) == 1, "count")?;
        let again = c.prepare("SELECT * FROM t").await.map_err(err("prepare again"))?;
        let row = c.query_one(&again, &[]).await.map_err(err("prepared again"))?;
        ensure(row.len() == 2, "columns")?;
    }
    ensure(said[0] == said[1], format!("after a rest {:?}, without one {:?}", said[0], said[1]))?;
    ensure(said[0].0 == "0A000", format!("{said:?}"))?;
    drop(prepared);
    drop((rests, listens));
    done(&env, h).await
}

async fn cancel(h: &RouterHandle, of: &Client) -> TestResult {
    let stream = TcpStream::connect(h.pg).await.map_err(err("connect"))?;
    of.cancel_token().cancel_query_raw(stream, NoTls).await.map_err(err("cancel"))
}

/// While a session rests, a cancel of its client's reaches nobody, also not whoever has its old
/// connection by now; afterwards it reaches its own query on another connection.
pub async fn a_cancel_finds_its_session_after_a_rest(env: Arc<Env>) -> TestResult {
    let shared = apps_at(&env, &env.pg, &[141], 60).await?;
    let h = env.router(&[("OXARIUM_ROUTER_APP_REST_MS", "300")]).await?;
    let app = &shared.apps[0].name;
    let rests = client(h.pg, 141, "rests").await?;
    run(&rests, "SELECT 1").await?;
    only(&env.pg, app, &["-"]).await?;
    let heir = client(h.pg, 141, "heir").await?;
    ensure(connected(&env.pg, app).await? == ["heir"], "the heir has another connection")?;
    let (slept, sent) = tokio::join!(heir.simple_query("SELECT pg_sleep(1.5)"), async {
        tokio::time::sleep(Duration::from_millis(400)).await;
        cancel(&h, &rests).await
    });
    sent?;
    slept.map_err(err("a cancel of the session that rests reached another one's query"))?;

    let started = Instant::now();
    let (slept, sent) = tokio::join!(rests.simple_query("SELECT pg_sleep(20)"), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        cancel(&h, &rests).await
    });
    sent?;
    let e = slept.err().ok_or("the query was not cancelled")?;
    ensure(sqlstate(&e) == "57014", sqlstate(&e))?;
    ensure(started.elapsed() < Duration::from_secs(5), "the cancel came late")?;
    run(&rests, "SELECT 1").await?;
    drop((rests, heir));
    done(&env, h).await
}

/// When every connection is taken, a session that wakes waits as in the queue and then hears why
/// it ends. Before that, the quietest one makes room.
pub async fn a_session_that_wakes_waits_for_a_place(env: Arc<Env>) -> TestResult {
    // Two of them are kept free of sessions: three places.
    let shared = apps_at(&env, &env.pg, &[151], 5).await?;
    let h = env.router(&[SOON[0], SOON[1], ("OXARIUM_ROUTER_QUEUE_TIMEOUT_MS", "1500")]).await?;
    let app = &shared.apps[0].name;
    let rests = client(h.pg, 151, "rests").await?;
    run(&rests, "SELECT 1").await?;
    only(&env.pg, app, &[]).await?;
    let mut listen = Vec::new();
    for _ in 0..3 {
        let c = client(h.pg, 151, "listens").await?;
        run(&c, "LISTEN news").await?;
        listen.push(c);
    }
    let started = Instant::now();
    let e = rests.simple_query("SELECT 1").await.err().ok_or("there was a place")?;
    let waited = started.elapsed();
    ensure(sqlstate(&e) == "53300", format!("{}: {}", sqlstate(&e), db_message(&e)))?;
    ensure((1.4..4.0).contains(&waited.as_secs_f64()), format!("it waited {waited:?}"))?;
    drop((rests, listen));
    h.stop().await;

    let h = env.router(&[("OXARIUM_ROUTER_APP_REST_MS", "600000")]).await?;
    let mut quiet = Vec::new();
    for n in 0..3 {
        quiet.push(client(h.pg, 151, &format!("quiet{n}")).await?);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let another = client(h.pg, 151, "another").await?;
    ensure(connected(&env.pg, app).await? == ["another", "quiet1", "quiet2"], "not the quietest made room")?;
    for c in &quiet {
        run(c, "SELECT 1").await?;
    }
    drop((quiet, another));
    done(&env, h).await
}

/// A connection that was given up counts in Postgres until its process has ended. A session that wakes
/// meanwhile hears nothing of it: the router asks again for a moment, and only then says what
/// Postgres does.
pub async fn a_place_that_is_not_free_yet_is_waited_for(env: Arc<Env>) -> TestResult {
    let pg = PgContainer::start(&["-c", "max_connections=12"]).await?;
    let shared = apps_at(&env, &pg, &[221], 60).await?;
    pg.psql("CREATE ROLE other LOGIN PASSWORD 'other'").await?;
    let h = env.router(&SOON).await?;
    let app = &shared.apps[0].name;
    let rests = client(h.pg, 221, "rests").await?;
    run(&rests, "SET work_mem = '5MB'").await?;
    only(&pg, app, &[]).await?;

    let mut others = Vec::new();
    take_every_place(&pg, &mut others).await?;
    let started = Instant::now();
    let (said, ()) = tokio::join!(text(&rests, "SHOW work_mem"), async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        others.pop();
    });
    let waited = started.elapsed();
    ensure(said? == "5MB", "another setting")?;
    ensure((0.3..1.5).contains(&waited.as_secs_f64()), format!("it went on after {waited:?}"))?;

    only(&pg, app, &[]).await?;
    take_every_place(&pg, &mut others).await?;
    let started = Instant::now();
    let e = client(h.pg, 221, "late").await.err().ok_or("there was a place")?;
    let waited = started.elapsed();
    ensure(e.starts_with("late: 53300"), &e)?;
    ensure((1.9..4.0).contains(&waited.as_secs_f64()), format!("refused after {waited:?}"))?;
    drop((rests, others));
    done(&env, h).await?;
    pg.remove().await;
    Ok(())
}

/// Opens connections past the router until Postgres has no place for another.
async fn take_every_place(pg: &PgContainer, taken: &mut Vec<Client>) -> TestResult {
    let addr = pg.host_addr().await?;
    let mut config = tokio_postgres::Config::new();
    config.host(addr.ip().to_string()).port(addr.port()).user("other").password("other").dbname("main");
    for _ in 0..20 {
        match config.connect(NoTls).await {
            Ok((other, connection)) => {
                tokio::spawn(connection);
                taken.push(other);
            }
            Err(e) if sqlstate(&e) == "53300" => return Ok(()),
            Err(e) => return Err(format!("another client: {}: {}", sqlstate(&e), db_message(&e))),
        }
    }
    Err("Postgres has more than 20 places".to_owned())
}

/// Fourteen connections for the sessions of two apps, 24 in all: every one finds its own settings,
/// its own statement and its own database, each time.
pub async fn many_sessions_share_few_connections(env: Arc<Env>) -> TestResult {
    let shared = apps_at(&env, &env.pg, &[161, 162], 14).await?;
    let h = env.router(&[("OXARIUM_ROUTER_APP_REST_MS", "100")]).await?;
    let router = h.pg;
    let until = Instant::now() + Duration::from_secs(8);
    let mut sessions = JoinSet::new();
    for n in 0..24u64 {
        let app = shared.apps[n as usize % 2].name.clone();
        sessions.spawn(async move {
            tokio::time::sleep(Duration::from_millis(40 * n)).await;
            let c = client(router, 161 + (n % 2) as u8, &format!("s{n}")).await?;
            run(&c, &format!("SET search_path = s{n}; SET statement_timeout = '{}s'", 20 + n)).await?;
            let own = c
                .prepare(&format!(
                    "SELECT concat_ws(' ', {n}, current_setting('search_path'), current_setting('statement_timeout'), \
                     current_setting('application_name'), current_database(), $1::text)"
                ))
                .await
                .map_err(err("prepare"))?;
            let mut rounds = 0u64;
            while Instant::now() < until {
                // Longer than it takes to rest, and shorter.
                tokio::time::sleep(Duration::from_millis(20 + (n * 7919 + rounds * 104_729) % 1000)).await;
                let round = rounds.to_string();
                let said: String = c.query_one(&own, &[&round]).await.map_err(|e| format!("s{n}: {e}"))?.get(0);
                let want = format!("{n} s{n} {}s s{n} {app} {round}", 20 + n);
                ensure(said == want, format!("a session read {said}, its own is {want}"))?;
                rounds += 1;
            }
            Ok::<_, String>(rounds)
        });
    }
    let mut most = 0;
    while Instant::now() < until {
        let mut now = 0;
        for app in &shared.apps {
            now += connected(&env.pg, &app.name).await?.len();
        }
        most = most.max(now);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut rounds = 0;
    while let Some(session) = sessions.join_next().await {
        rounds += session.map_err(|e| e.to_string())??;
    }
    println!("    24 sessions made {rounds} rounds on {most} connections at most");
    // One that was given up for the other app's is seen until its process has ended.
    ensure(most <= 18, format!("{most} server connections"))?;
    ensure(rounds > 200, format!("only {rounds} rounds"))?;
    done(&env, h).await
}

/// The instance is replaced while a session rests: it notices nothing. One with a connection ends.
pub async fn a_session_rests_through_a_restart(env: Arc<Env>) -> TestResult {
    let pg = PgContainer::start(&[]).await?;
    let shared = apps_at(&env, &pg, &[171], 60).await?;
    let h = env.router(&SOON).await?;
    let app = &shared.apps[0].name;
    let rests = client(h.pg, 171, "rests").await?;
    run(&rests, "SET statement_timeout = '7s'").await?;
    let statement = rests.prepare("SELECT 40 + $1::int").await.map_err(err("prepare"))?;
    let listens = client(h.pg, 171, "listens").await?;
    run(&listens, "LISTEN news").await?;
    only(&pg, app, &["listens"]).await?;

    pg.stop().await?;
    pg.start_again().await?;
    let addr = pg.host_addr().await?;
    let generation = env.cp.modify(&shared.db.db_ref, |d| {
        if let Some(upstream) = d.upstream.as_mut() {
            upstream.addr = addr;
        }
    });
    h.wait_generation(generation).await?;
    let row = rests.query_one(&statement, &[&2i32]).await.map_err(err("after the restart"))?;
    ensure(row.get::<_, i32>(0) == 42, "another statement")?;
    ensure(text(&rests, "SHOW statement_timeout").await? == "7s", "another setting")?;
    ensure(text(&listens, "SELECT 'x'").await.is_err(), "a connection outlived its instance")?;
    // It rests again: the code in the database was looked at once more.
    only(&pg, app, &[]).await?;
    run(&rests, "SELECT 1").await?;
    drop((rests, listens));
    done(&env, h).await?;
    pg.remove().await;
    Ok(())
}

/// The extensions that an app may create: what they set is seen, and with the one whose functions run
/// a text all the app's sessions keep their connections.
pub async fn an_apps_extensions_leave_nothing_unseen(env: Arc<Env>) -> TestResult {
    let shared = apps_at(&env, &env.pg, &[211], 60).await?;
    let h = env.router(&SOON).await?;
    let app = &shared.apps[0].name;
    let one = client(h.pg, 211, "one").await?;
    let harmless = [
        "btree_gin",
        "btree_gist",
        "citext",
        "cube",
        "dict_int",
        "fuzzystrmatch",
        "hstore",
        "intarray",
        "isn",
        "lo",
        "ltree",
        "pg_trgm",
        "pgcrypto",
        "seg",
        "tcn",
        "tsm_system_rows",
        "tsm_system_time",
        "unaccent",
        "uuid-ossp",
    ];
    for name in harmless {
        run(&one, &format!("CREATE EXTENSION \"{name}\"")).await?;
    }
    only(&env.pg, app, &[]).await?;
    let (weak, limit) = ("SELECT isn_weak()::text", "SELECT show_limit()::text");
    ensure(text(&one, weak).await? == "false", "isn is weak from the beginning")?;
    run(&one, "SELECT isn_weak(true); SELECT set_limit(0.5)").await?;
    only(&env.pg, app, &["one"]).await?;
    ensure(text(&one, weak).await? == "true" && text(&one, limit).await? == "0.5", "an extension forgot its setting")?;
    run(&one, "RESET isn.weak; RESET pg_trgm.similarity_threshold").await?;
    only(&env.pg, app, &[]).await?;
    run(&one, "CREATE EXTENSION tablefunc").await?;
    only(&env.pg, app, &["one"]).await?;
    drop(one);
    done(&env, h).await
}

/// The instance is asleep while a session rests, and the session's next message wakes it.
pub async fn a_session_that_rests_wakes_its_instance(env: Arc<Env>) -> TestResult {
    let pg = Arc::new(PgContainer::start(&[]).await?);
    let shared = apps_at(&env, &pg, &[201], 60).await?;
    let sleeper = pg.clone();
    let wake: WakeFn = Arc::new(move |_id| {
        let pg = sleeper.clone();
        Box::pin(async move {
            if pg.start_again().await.is_err() {
                return WakeReply::Error(503, "wake_timeout");
            }
            match pg.host_addr().await {
                Ok(addr) => WakeReply::Ready { addr, woke: true },
                Err(_) => WakeReply::Error(503, "wake_timeout"),
            }
        })
    });
    let agent = FakeAgent::start(&env.pki, "node-rest", wake).await;
    env.cp.modify(&shared.db.db_ref, |d| {
        if let Some(upstream) = d.upstream.as_mut() {
            upstream.instance_id = "inst-rest".into();
            upstream.node_id = agent.node_id.clone();
            upstream.wake_url = Some(agent.wake_url("inst-rest"));
        }
    });
    let h = env.router(&SOON).await?;
    let c = client(h.pg, 201, "one").await?;
    run(&c, "SET statement_timeout = '7s'").await?;
    let statement = c.prepare("SELECT 40 + $1::int").await.map_err(err("prepare"))?;
    only(&pg, &shared.apps[0].name, &[]).await?;
    pg.stop().await?;

    let started = Instant::now();
    let row = c.query_one(&statement, &[&2i32]).await.map_err(err("the first message after a sleep"))?;
    println!("    it woke its instance and went on after {:?}", started.elapsed());
    ensure(row.get::<_, i32>(0) == 42, "another statement")?;
    ensure(text(&c, "SHOW statement_timeout").await? == "7s", "another setting")?;
    ensure(agent.calls() == 1, format!("{} wake calls", agent.calls()))?;
    drop(c);
    done(&env, h).await?;
    drop(agent);
    if let Ok(pg) = Arc::try_unwrap(pg) {
        pg.remove().await;
    }
    Ok(())
}

/// Sessions that rest count for an app's limit: one that forgets to close its own hears of it as it
/// would from Postgres, and its neighbour notices nothing.
pub async fn sessions_that_rest_count_for_an_apps_limit(env: Arc<Env>) -> TestResult {
    let shared = apps_at(&env, &env.pg, &[181, 182], 60).await?;
    let h = env.router(&SOON).await?;
    let (router, app) = (h.pg, &shared.apps[0].name);
    let mut open = Vec::new();
    for _ in 0..10 {
        let mut ten = JoinSet::new();
        for _ in 0..10 {
            ten.spawn(client(router, 181, "leak"));
        }
        while let Some(c) = ten.join_next().await {
            open.push(c.map_err(|e| e.to_string())??);
        }
    }
    only(&env.pg, app, &[]).await?;
    let e = client(router, 181, "one more").await.err().ok_or("session 101 of an app")?;
    let want = format!("one more: 53300: too many connections for role \"{app}\"");
    ensure(e == want, format!("{e}, not {want}"))?;
    client(router, 182, "neighbour").await?;
    open.pop();
    tokio::time::sleep(Duration::from_millis(300)).await;
    client(router, 181, "after one left").await?;
    for c in open.iter().step_by(9) {
        run(c, "SELECT 1").await?;
    }
    drop(open);
    done(&env, h).await
}

/// What an app makes the default of its role or its database is there for its next session, also
/// while server connections from before are left.
pub async fn an_apps_next_session_has_its_new_defaults(env: Arc<Env>) -> TestResult {
    let shared = apps_at(&env, &env.pg, &[191], 60).await?;
    let h = env.router(&[]).await?;
    let app = &shared.apps[0].name;
    let one = client(h.pg, 191, "one").await?;
    let before = client(h.pg, 191, "before").await?;
    drop(client(h.pg, 191, "gone").await?);
    let until = Instant::now() + Duration::from_secs(5);
    while connected(&env.pg, app).await? != ["-", "before", "one"] {
        ensure(Instant::now() < until, "nobody left a server connection")?;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    run(&one, "BEGIN; ALTER ROLE CURRENT_USER SET work_mem = '7MB'").await?;
    run(&one, "COMMIT").await?;
    let by_code = "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET search_path = other', current_database()); END $$";
    run(&one, by_code).await?;
    let defaults = "SELECT current_setting('work_mem') || ' ' || current_setting('search_path')";
    let next = client(h.pg, 191, "next").await?;
    ensure(text(&next, defaults).await? == "7MB other", text(&next, defaults).await?)?;
    // As in Postgres, a session keeps those it began with, and nobody else gets them from it.
    ensure(text(&before, "SHOW work_mem").await? == "4MB", "a session's defaults changed under it")?;
    drop((one, before));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut more = Vec::new();
    for _ in 0..3 {
        let c = client(h.pg, 191, "more").await?;
        ensure(text(&c, defaults).await? == "7MB other", "a session has the defaults from before")?;
        more.push(c);
    }
    drop((next, more));
    done(&env, h).await
}
