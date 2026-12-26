//! Apps that share one database instance: known by their address, each in its own database.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxarium_router_testkit::docker::PgContainer;
use oxarium_router_testkit::fakeagent::{FakeAgent, WakeFn, WakeReply};
use oxarium_router_testkit::routes::{DbSpec, Keys, LoginSpec, new_ref};
use serde_json::{Value, json};
use tokio::net::TcpSocket;
use tokio_postgres::{Client, NoTls};

use crate::harness::{Env, RouterHandle, TestResult, db_message, ensure, err, sqlstate, user};

/// The address of an app's instance, as the router sees it.
pub fn at(n: u8) -> IpAddr {
    IpAddr::from([127, 0, 0, n])
}

/// One app's database and role in the shared instance.
pub struct AppDb {
    pub name: String,
    /// What the app's compose file says.
    user: &'static str,
    database: &'static str,
}

/// The shared instance and a node that knows where the apps' instances are.
pub struct Shared {
    pub db: DbSpec,
    pub apps: Vec<AppDb>,
    agent: FakeAgent,
}

fn no_wake() -> WakeFn {
    Arc::new(|_| Box::pin(async { WakeReply::Error(404, "instance_not_found") }))
}

pub const PASSWORD: &str = "postgres";

impl Shared {
    /// One database for each of `names` (user and database of a compose file), all with the same
    /// password, `limit` connections at most.
    async fn new(env: &Env, names: &[(&'static str, &'static str)], limit: u32) -> Result<Self, String> {
        Self::on(env, &env.pg, names, limit).await
    }

    /// The same in an instance of its own.
    pub async fn on(
        env: &Env,
        pg: &PgContainer,
        names: &[(&'static str, &'static str)],
        limit: u32,
    ) -> Result<Self, String> {
        let (mut db, _) = env.database(60);
        if let Some(upstream) = db.upstream.as_mut() {
            upstream.addr = pg.host_addr().await?;
        }
        db.roles.clear();
        db.logins.clear();
        let mut apps = Vec::new();
        for &(user, database) in names {
            let name = format!("a_{}", &new_ref()[..8]);
            // The router's key for Postgres is not the password of the compose file.
            let upstream = Keys::derive(&new_ref(), 4096);
            pg.create_role(&name, &upstream, &format!("CONNECTION LIMIT {limit}")).await?;
            pg.psql(&format!("CREATE DATABASE {name} OWNER {name}")).await?;
            pg.psql(&format!("REVOKE ALL ON DATABASE {name} FROM PUBLIC")).await?;
            db.roles.push((name.clone(), upstream));
            db.logins.push(LoginSpec {
                user: name.clone(),
                role: name.clone(),
                mode: "session",
                keys: Keys::derive(PASSWORD, 4096),
                expires_at: None,
            });
            apps.push(AppDb { name, user, database });
        }
        env.cp.add(db.clone());
        let agent = FakeAgent::start(&env.pki, "node-apps", no_wake()).await;
        Ok(Self { db, apps, agent })
    }

    /// The routes' entry of app `n`, with an instance `i<n>-<address>` at each address.
    pub fn route(&self, n: usize, addresses: &[u8]) -> Value {
        let app = &self.apps[n];
        json!({
            "instances": addresses.iter().map(|a| json!({
                "address": at(*a).to_string(),
                "node_id": self.agent.node_id,
                "url": self.agent.instance_url(&format!("i{n}-{a}")),
            })).collect::<Vec<_>>(),
            "databases": [
                { "user": app.user, "database": app.database, "ref": self.db.db_ref, "login": app.name }
            ],
        })
    }

    /// Puts an instance of app `n` at an address, as its node sees it.
    pub fn place(&self, n: usize, address: u8) {
        self.agent.place(&format!("i{n}-{address}"), Some(at(address)));
    }

    fn leaves(&self, n: usize, address: u8) {
        self.agent.place(&format!("i{n}-{address}"), None);
    }
}

/// The end of a test: later ones find no app in the routes.
pub async fn done(env: &Env, h: RouterHandle) -> TestResult {
    env.cp.set_extra("apps", json!([]));
    h.stop().await;
    Ok(())
}

async fn connect_from(
    router: SocketAddr,
    from: u8,
    user: &str,
    database: Option<&str>,
    password: &str,
) -> Result<Client, tokio_postgres::Error> {
    let mut config = tokio_postgres::Config::new();
    config.user(user).password(password);
    if let Some(d) = database {
        config.dbname(d);
    }
    connect_with(router, from, &config).await
}

pub async fn connect_with(
    router: SocketAddr,
    from: u8,
    config: &tokio_postgres::Config,
) -> Result<Client, tokio_postgres::Error> {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(SocketAddr::new(at(from), 0)).unwrap();
    let stream = socket.connect(router).await.unwrap();
    let (client, conn) = config.connect_raw(stream, NoTls).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(client)
}

async fn postgres_from(router: SocketAddr, from: u8) -> Result<Client, tokio_postgres::Error> {
    connect_from(router, from, "postgres", Some("postgres"), PASSWORD).await
}

pub async fn text(c: &Client, sql: &str) -> Result<String, String> {
    c.query_one(sql, &[]).await.map(|r| r.get(0)).map_err(|e| format!("{sql}: {e}"))
}

/// Two compose files with the user, the password and the database `postgres`, on one instance: each
/// app finds its own database, however many of their clients come at the same time.
pub async fn two_apps_with_the_same_names_never_meet(env: Arc<Env>) -> TestResult {
    let shared = Shared::new(&env, &[("postgres", "postgres"), ("postgres", "postgres")], 40).await?;
    // The second app has two instances.
    for (app, address) in [(0, 11), (1, 12), (1, 13)] {
        shared.place(app, address);
    }
    env.cp.set_extra("apps", json!([shared.route(0, &[11]), shared.route(1, &[12, 13])]));
    let h = env.router(&[]).await?;

    for (app, address) in [(0, 11), (1, 12)] {
        let c = postgres_from(h.pg, address).await.map_err(err("connect"))?;
        let name = &shared.apps[app].name;
        ensure(text(&c, "SELECT current_user::text").await? == *name, "another role")?;
        ensure(text(&c, "SELECT current_database()::text").await? == *name, "another database")?;
        c.batch_execute(&format!("CREATE TABLE mine (who text); INSERT INTO mine VALUES ('{name}')"))
            .await
            .map_err(err("create"))?;
    }

    // Clients of both apps at once, some on connections that the pool had already.
    let mut tasks = Vec::new();
    for n in 0..48 {
        let (address, app) = [(11, 0), (12, 1), (13, 1)][n % 3];
        let (router, want) = (h.pg, shared.apps[app].name.clone());
        tasks.push(tokio::spawn(async move {
            // The database is the user's name when a client does not say one.
            let database = (n % 2 == 0).then_some("postgres");
            let c = connect_from(router, address, "postgres", database, PASSWORD).await.map_err(err("connect"))?;
            let who = text(&c, "SELECT string_agg(who, ',') FROM mine").await?;
            ensure(who == want, format!("an app at {address} read {who}, its own is {want}"))
        }));
    }
    for t in tasks {
        t.await.map_err(|e| e.to_string())??;
    }
    // One question for each address, however many clients.
    ensure(shared.agent.questions() == 3, format!("the node was asked {} times", shared.agent.questions()))?;

    // The other one's database cannot be opened by its name either.
    let c = postgres_from(h.pg, 11).await.map_err(err("connect"))?;
    let other = &shared.apps[1].name;
    let can = format!("SELECT has_database_privilege('{other}', 'CONNECT')::text");
    ensure(text(&c, &can).await? == "false", "an app may connect to its neighbour's database")?;
    let e = connect_from(h.pg, 11, "postgres", Some(other), PASSWORD).await.err().ok_or("the neighbour's database")?;
    ensure(sqlstate(&e) == "3D000", sqlstate(&e))?;
    drop(c);
    done(&env, h).await
}

/// An address goes from one app to another one while the router's routes are old: the node says that
/// the instance has left, so the client waits for the new routes and never sees the old app's data.
pub async fn an_address_that_changed_hands_waits_for_its_routes(env: Arc<Env>) -> TestResult {
    let shared = Shared::new(&env, &[("postgres", "postgres"), ("postgres", "postgres")], 30).await?;
    shared.place(0, 21);
    env.cp.set_extra("apps", json!([shared.route(0, &[21])]));
    let h = env.router(&[("OXARIUM_ROUTER_APP_HOLD_MS", "3000")]).await?;

    // Nobody was asked yet when the address changes hands.
    shared.leaves(0, 21);
    shared.place(1, 21);
    let started = Instant::now();
    let e = postgres_from(h.pg, 21).await.err().ok_or("the old app's database was opened")?;
    ensure(sqlstate(&e) == "57P03", format!("{}: {}", sqlstate(&e), db_message(&e)))?;
    let waited = started.elapsed();
    ensure((2.9..4.0).contains(&waited.as_secs_f64()), format!("waited {waited:?}"))?;
    let questions = shared.agent.questions();
    ensure((2..=14).contains(&questions), format!("{questions} questions in three seconds"))?;

    // The new routes come while a client waits. They still list the old instance: the node decides.
    let new_routes = json!([shared.route(0, &[21]), shared.route(1, &[21])]);
    let connecting = postgres_from(h.pg, 21);
    let routes = async {
        tokio::time::sleep(Duration::from_millis(700)).await;
        env.cp.set_extra("apps", new_routes);
    };
    let (c, ()) = tokio::join!(connecting, routes);
    let c = c.map_err(err("after the new routes"))?;
    ensure(text(&c, "SELECT current_database()::text").await? == shared.apps[1].name, "the old app's database")?;
    drop(c);
    done(&env, h).await
}

/// An app connects before the routes know its address: it waits and gets through. An address that
/// stays unknown is refused like a wrong password. Without any app nobody waits.
pub async fn an_app_may_be_faster_than_its_route(env: Arc<Env>) -> TestResult {
    let h = env.router(&[("OXARIUM_ROUTER_APP_HOLD_MS", "3000")]).await?;
    let started = Instant::now();
    let e = postgres_from(h.pg, 31).await.err().ok_or("an unknown address")?;
    ensure(sqlstate(&e) == "28P01", sqlstate(&e))?;
    ensure(started.elapsed() < Duration::from_secs(1), "it waited although there is no app")?;

    let shared = Shared::new(&env, &[("umami", "umami")], 30).await?;
    // The app is known, its instance is not yet.
    let generation = env.cp.set_extra("apps", json!([shared.route(0, &[])]));
    h.wait_generation(generation).await?;
    shared.place(0, 31);
    let started = Instant::now();
    let connecting = connect_from(h.pg, 31, "umami", None, PASSWORD);
    let routes = async {
        tokio::time::sleep(Duration::from_millis(900)).await;
        env.cp.set_extra("apps", json!([shared.route(0, &[31])]));
    };
    let (c, ()) = tokio::join!(connecting, routes);
    let c = c.map_err(err("the app was faster than its route"))?;
    ensure(started.elapsed() >= Duration::from_millis(900), "connected before its route")?;
    ensure(text(&c, "SELECT current_database()::text").await? == shared.apps[0].name, "database")?;

    let started = Instant::now();
    let e = connect_from(h.pg, 32, "umami", None, PASSWORD).await.err().ok_or("an unknown address")?;
    ensure(sqlstate(&e) == "28P01", sqlstate(&e))?;
    ensure(db_message(&e) == "password authentication failed for user \"umami\"", db_message(&e))?;
    let waited = started.elapsed();
    ensure((2.9..4.0).contains(&waited.as_secs_f64()), format!("waited {waited:?}"))?;
    drop(c);
    done(&env, h).await
}

/// The neighbours in the instance see an app's role name: it opens nothing, from nowhere.
pub async fn an_apps_login_works_at_its_own_address_only(env: Arc<Env>) -> TestResult {
    let shared = Shared::new(&env, &[("postgres", "postgres"), ("umami", "umami")], 30).await?;
    shared.place(0, 41);
    shared.place(1, 42);
    env.cp.set_extra("apps", json!([shared.route(0, &[41]), shared.route(1, &[42])]));
    let h = env.router(&[("OXARIUM_ROUTER_APP_HOLD_MS", "500")]).await?;
    let login = user(&shared.apps[1].name, &shared.db);
    for from in [1, 41, 42] {
        for database in ["main", &shared.apps[1].name] {
            let e =
                connect_from(h.pg, from, &login, Some(database), PASSWORD).await.err().ok_or("opened by its name")?;
            ensure(sqlstate(&e) == "28P01", format!("from {from} to {database}: {}", sqlstate(&e)))?;
        }
    }
    // Neither the name alone, nor the neighbour's user from another app's address.
    for name in [shared.apps[1].name.as_str(), "umami"] {
        let e = connect_from(h.pg, 41, name, None, PASSWORD).await.err().ok_or("the neighbour's user")?;
        ensure(sqlstate(&e) == "28P01", format!("{name}: {}", sqlstate(&e)))?;
    }
    let c = connect_from(h.pg, 42, "umami", None, PASSWORD).await.map_err(err("its own address"))?;
    drop(c);
    done(&env, h).await
}

/// As from Postgres: a wrong password is refused whatever the database is called; with the right
/// one a database that is not there is said to be missing.
pub async fn another_database_and_a_wrong_password(env: Arc<Env>) -> TestResult {
    let shared = Shared::new(&env, &[("umami", "umami")], 30).await?;
    shared.place(0, 51);
    env.cp.set_extra("apps", json!([shared.route(0, &[51])]));
    let h = env.router(&[]).await?;
    for (database, password, want) in [
        ("umami", "wrong", "28P01"),
        ("other", "wrong", "28P01"),
        ("other", PASSWORD, "3D000"),
        ("main", PASSWORD, "3D000"),
    ] {
        let e = connect_from(h.pg, 51, "umami", Some(database), password).await.err().ok_or("accepted")?;
        ensure(sqlstate(&e) == want, format!("{database} with {password}: {}", sqlstate(&e)))?;
    }
    let e = connect_from(h.pg, 51, "umami", Some("other"), PASSWORD).await.err().ok_or("accepted")?;
    ensure(db_message(&e) == "database \"other\" does not exist", db_message(&e))?;
    done(&env, h).await
}

pub async fn a_cancel_reaches_its_own_query_only(env: Arc<Env>) -> TestResult {
    let shared = Shared::new(&env, &[("postgres", "postgres"), ("postgres", "postgres")], 30).await?;
    shared.place(0, 61);
    shared.place(1, 62);
    env.cp.set_extra("apps", json!([shared.route(0, &[61]), shared.route(1, &[62])]));
    let h = env.router(&[]).await?;
    let a = postgres_from(h.pg, 61).await.map_err(err("a"))?;
    let b = postgres_from(h.pg, 62).await.map_err(err("b"))?;
    let cancel = a.cancel_token();
    let addr = h.pg;
    let canceller = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        // A key works from any address, as in Postgres.
        let stream = tokio::net::TcpStream::connect(addr).await.map_err(err("connect"))?;
        cancel.cancel_query_raw(stream, NoTls).await.map_err(err("cancel"))
    });
    let (of_a, of_b) = tokio::join!(a.simple_query("SELECT pg_sleep(20)"), b.simple_query("SELECT pg_sleep(1.5)"));
    canceller.await.map_err(|e| e.to_string())??;
    let e = of_a.err().ok_or("the query was not cancelled")?;
    ensure(sqlstate(&e) == "57014", sqlstate(&e))?;
    of_b.map_err(err("the other app's query was cancelled"))?;
    text(&a, "SELECT 'goes on'").await?;
    drop((a, b));
    done(&env, h).await
}

/// A new password: the old one works until the rotation is through. An app that leaves the routes
/// loses its connections at once.
pub async fn a_rotation_and_a_removed_app(env: Arc<Env>) -> TestResult {
    let shared = Shared::new(&env, &[("umami", "umami")], 30).await?;
    shared.place(0, 71);
    env.cp.set_extra("apps", json!([shared.route(0, &[71])]));
    let h = env.router(&[]).await?;
    let old = connect_from(h.pg, 71, "umami", None, PASSWORD).await.map_err(err("connect"))?;

    let before = shared.db.logins[0].keys.clone();
    let until = time::OffsetDateTime::now_utc() + time::Duration::hours(1);
    let name = shared.apps[0].name.clone();
    let generation = env.cp.modify(&shared.db.db_ref, |d| {
        d.logins[0].keys = Keys::derive_with("the new one", &before.salt, before.iterations);
        d.previous_logins = vec![(name, before, until)];
    });
    h.wait_generation(generation).await?;
    text(&old, "SELECT 'stays'").await?;
    for password in ["the new one", PASSWORD] {
        connect_from(h.pg, 71, "umami", None, password).await.map_err(err("during the rotation"))?;
    }
    let generation = env.cp.modify(&shared.db.db_ref, |d| d.previous_logins.clear());
    h.wait_generation(generation).await?;
    let e = connect_from(h.pg, 71, "umami", None, PASSWORD).await.err().ok_or("the old password")?;
    ensure(sqlstate(&e) == "28P01", sqlstate(&e))?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    ensure(text(&old, "SELECT 1::text").await.is_err(), "a connection of the old password stays")?;

    let new = connect_from(h.pg, 71, "umami", None, "the new one").await.map_err(err("the new password"))?;
    let generation = env.cp.modify(&shared.db.db_ref, |d| d.logins.clear());
    h.wait_generation(generation).await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    ensure(text(&new, "SELECT 1::text").await.is_err(), "a removed app keeps its connection")?;
    done(&env, h).await
}

/// One app at its limit takes nothing from its neighbour, and its next client hears why.
pub async fn an_app_has_no_more_connections_than_its_role(env: Arc<Env>) -> TestResult {
    let shared = Shared::new(&env, &[("a", "a"), ("b", "b")], 4).await?;
    shared.place(0, 81);
    shared.place(1, 82);
    env.cp.set_extra("apps", json!([shared.route(0, &[81]), shared.route(1, &[82])]));
    let h = env.router(&[]).await?;
    let mut open = Vec::new();
    for _ in 0..4 {
        open.push(connect_from(h.pg, 81, "a", None, PASSWORD).await.map_err(err("within the limit"))?);
    }
    let e = connect_from(h.pg, 81, "a", None, PASSWORD).await.err().ok_or("a fifth connection")?;
    ensure(sqlstate(&e) == "53300", format!("{}: {}", sqlstate(&e), db_message(&e)))?;
    connect_from(h.pg, 82, "b", None, PASSWORD).await.map_err(err("the neighbour"))?;
    // One leaves: its connection serves the next client.
    open.pop();
    tokio::time::sleep(Duration::from_millis(300)).await;
    connect_from(h.pg, 81, "a", None, PASSWORD).await.map_err(err("after one left"))?;
    drop(open);
    done(&env, h).await
}

/// While the node's agent is being replaced, an address it has just confirmed still counts; one
/// that nobody has confirmed waits for it to come back.
pub async fn the_agent_may_be_away_for_a_moment(env: Arc<Env>) -> TestResult {
    let mut shared = Shared::new(&env, &[("umami", "umami")], 30).await?;
    shared.place(0, 91);
    env.cp.set_extra("apps", json!([shared.route(0, &[91, 92])]));
    let h = env.router(&[("OXARIUM_ROUTER_APP_HOLD_MS", "6000")]).await?;
    connect_from(h.pg, 91, "umami", None, PASSWORD).await.map_err(err("connect"))?;

    let (address, node) = (shared.agent.addr, shared.agent.node_id.clone());
    let elsewhere = FakeAgent::start(&env.pki, "node-elsewhere", no_wake()).await;
    drop(std::mem::replace(&mut shared.agent, elsewhere));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = Instant::now();
    connect_from(h.pg, 91, "umami", None, PASSWORD).await.map_err(err("a confirmed address"))?;
    ensure(started.elapsed() < Duration::from_secs(1), "it waited for the agent")?;

    let connecting = connect_from(h.pg, 92, "umami", None, PASSWORD);
    let back = async {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let agent = FakeAgent::start_on(&env.pki, &node, address, no_wake()).await;
        agent.place("i0-92", Some(at(92)));
        agent
    };
    let (c, agent) = tokio::join!(connecting, back);
    c.map_err(err("after the agent came back"))?;
    ensure(started.elapsed() >= Duration::from_millis(1500), "nobody confirmed the address")?;
    drop(agent);
    done(&env, h).await
}
