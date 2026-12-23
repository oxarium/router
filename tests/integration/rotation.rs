//! A password rotation that does not interrupt the app (database.md "A rotation does not
//! interrupt the app", "During a rotation").

use std::sync::Arc;
use std::time::{Duration, Instant};

use oxarium_router_testkit::routes::{Keys, LoginSpec, new_password, new_ref};

use bytes::BytesMut;
use oxarium_router::protocol::{frontend, startup::build_startup};
use oxarium_router::scram;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::harness::{Env, RouterHandle, TestResult, ensure, err, error_code, read_messages, sqlstate, user};

fn until(seconds: i64) -> Result<time::OffsetDateTime, String> {
    (time::OffsetDateTime::now_utc() + time::Duration::seconds(seconds))
        .replace_nanosecond(0)
        .map_err(|e| e.to_string())
}

/// New keys for `password` with the salt and iterations of `old`: one SCRAM exchange fits both.
fn rotated(old: &Keys, password: &str) -> Keys {
    Keys::derive_with(password, &old.salt, old.iterations)
}

/// Whether a connection was ended by the router (`57P01`) or is closed.
async fn ended(c: &tokio_postgres::Client) -> bool {
    match c.simple_query("SELECT 1").await {
        Ok(_) => false,
        Err(e) => sqlstate(&e) == "57P01" || c.is_closed(),
    }
}

/// Clients keep logging in with the old password while the routes change to the new one with the
/// old as `previous`: not one fails. Its open connections stay until the old keys leave the routes,
/// then they end at once, and the old password is refused.
pub async fn the_old_password_works_until_the_restart_is_through(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(5);
    let old = db.logins.iter().find(|l| l.user == "app").map(|l| l.keys.clone()).ok_or("app login")?;
    let new_pw = new_password();
    let new = rotated(&old, &new_pw);
    let ends = until(3600)?;
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let open = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("connect with the old password"))?;

    // The rotation, while a loop of connects with the old password runs.
    let login = user("app", &db);
    let config = h.config(&login, &pw["app"]);
    let looping = tokio::spawn(async move {
        let mut errors = Vec::new();
        let mut done = 0;
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(2) {
            match crate::harness::connect_config(&config).await {
                Ok(c) => {
                    if let Err(e) = c.simple_query("SELECT 1").await {
                        errors.push(sqlstate(&e));
                    }
                    done += 1;
                }
                Err(e) => errors.push(sqlstate(&e)),
            }
        }
        (done, errors)
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let generation = env.cp.modify(&db.db_ref, |d| {
        if let Some(l) = d.logins.iter_mut().find(|l| l.user == "app") {
            l.keys = new.clone();
        }
        d.previous_logins = vec![("app".into(), old.clone(), ends)];
    });
    h.wait_generation(generation).await?;
    let (done, errors) = looping.await.map_err(err("connect loop"))?;
    ensure(errors.is_empty() && done > 10, format!("{done} connects, errors {errors:?}"))?;
    ensure(!ended(&open).await, "an open connection of the old password ended during the rotation")?;
    h.connect(&user("app", &db), &new_pw).await.map_err(err("the new password"))?;
    h.connect(&user("app", &db), &pw["app"]).await.map_err(err("the old password during the rotation"))?;

    // The restart is through: the old keys leave the routes.
    let generation = env.cp.modify(&db.db_ref, |d| d.previous_logins.clear());
    h.wait_generation(generation).await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    ensure(ended(&open).await, "the old password's connection outlived the rotation")?;
    let e =
        h.connect(&user("app", &db), &pw["app"]).await.err().ok_or("the old password accepted after the rotation")?;
    ensure(sqlstate(&e) == "28P01", sqlstate(&e))?;
    h.connect(&user("app", &db), &new_pw).await.map_err(err("the new password after the rotation"))?;
    h.stop().await;
    Ok(())
}

/// `immediately`: no `previous`. An open connection of the old password ends within a second and
/// new ones are refused; a connection of another login is not touched.
pub async fn an_immediate_rotation_ends_the_old_connections(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(5);
    let old = db.logins.iter().find(|l| l.user == "app").map(|l| l.keys.clone()).ok_or("app login")?;
    let new_pw = new_password();
    let new = rotated(&old, &new_pw);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let open = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("connect"))?;
    let other = h.connect(&user("migration", &db), &pw["migration"]).await.map_err(err("migration"))?;
    // A transaction that runs ends too: this is a revocation.
    open.simple_query("BEGIN").await.map_err(err("begin"))?;
    let started = Instant::now();
    let generation = env.cp.modify(&db.db_ref, |d| {
        if let Some(l) = d.logins.iter_mut().find(|l| l.user == "app") {
            l.keys = new.clone();
        }
    });
    h.wait_generation(generation).await?;
    ensure(ended(&open).await, "the leaked password's connection stayed")?;
    ensure(started.elapsed() < Duration::from_secs(1), format!("ended after {:?}", started.elapsed()))?;
    ensure(!ended(&other).await, "another login's connection ended")?;
    let e = h.connect(&user("app", &db), &pw["app"]).await.err().ok_or("the leaked password accepted")?;
    ensure(sqlstate(&e) == "28P01", sqlstate(&e))?;
    h.connect(&user("app", &db), &new_pw).await.map_err(err("the new password"))?;
    h.stop().await;
    Ok(())
}

/// `until` passes while the control plane cannot be reached: the router reads the clock itself.
pub async fn the_old_password_ends_on_time_without_the_control_plane(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(5);
    let old = db.logins.iter().find(|l| l.user == "app").map(|l| l.keys.clone()).ok_or("app login")?;
    let new_pw = new_password();
    let new = rotated(&old, &new_pw);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let ends = until(3)?;
    let generation = env.cp.modify(&db.db_ref, |d| {
        if let Some(l) = d.logins.iter_mut().find(|l| l.user == "app") {
            l.keys = new.clone();
        }
        d.previous_logins = vec![("app".into(), old.clone(), ends)];
    });
    h.wait_generation(generation).await?;
    let open = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("the old password before its end"))?;
    env.cp.set_down(true);
    let wait = (ends - time::OffsetDateTime::now_utc()).unsigned_abs() + Duration::from_millis(600);
    tokio::time::sleep(wait).await;
    let result = async {
        ensure(ended(&open).await, "the old password's connection outlived its end")?;
        let e =
            h.connect(&user("app", &db), &pw["app"]).await.err().ok_or("the old password accepted after its end")?;
        ensure(sqlstate(&e) == "28P01", sqlstate(&e))?;
        h.connect(&user("app", &db), &new_pw).await.map_err(err("the new password"))?;
        Ok(())
    }
    .await;
    env.cp.set_down(false);
    h.stop().await;
    result
}

/// Postgres gets the new verifier a moment before or after the router gets the new ClientKey;
/// neither order fails a new server connection. A key Postgres refuses with nothing else to try
/// fails after one wait for new routes, without a loop.
pub async fn the_upstream_key_changes_in_either_order(env: Arc<Env>) -> TestResult {
    let role = format!("project_{}", new_ref());
    let k1 = Keys::derive(&new_password(), 4096);
    env.pg.create_role(&role, &k1, "").await?;
    let (mut db, _) = env.database(10);
    let login_pw = new_password();
    db.roles.push((role.clone(), k1.clone()));
    db.logins.push(LoginSpec {
        user: role.clone(),
        role: role.clone(),
        mode: "session",
        keys: Keys::derive(&login_pw, 4096),
        expires_at: None,
    });
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    // Every client stays connected, so each new one needs a new server connection.
    let mut held = Vec::new();
    let connect = |what: &'static str| {
        let config = h.config(&user(&role, &db), &login_pw);
        async move {
            let c = crate::harness::connect_config(&config).await.map_err(err(what))?;
            c.simple_query("SELECT 1").await.map_err(err(what))?;
            Ok::<_, String>(c)
        }
    };
    held.push(connect("before the rotation").await?);

    // The router first: the new ClientKey, the old one as previous; Postgres still has the old.
    let k2 = Keys::derive(&new_password(), 4096);
    let set_role = |keys: Keys, previous: Option<Keys>| {
        let role = role.clone();
        move |d: &mut oxarium_router_testkit::routes::DbSpec| {
            if let Some(r) = d.roles.iter_mut().find(|(n, _)| *n == role) {
                r.1 = keys;
            }
            d.previous_roles = previous
                .map(|p| (role.clone(), p, time::OffsetDateTime::now_utc() + time::Duration::hours(1)))
                .into_iter()
                .collect();
        }
    };
    h.wait_generation(env.cp.modify(&db.db_ref, set_role(k2.clone(), Some(k1.clone())))).await?;
    held.push(connect("routes first, Postgres still old").await?);
    env.pg.create_role(&role, &k2, "").await?;
    held.push(connect("both new").await?);

    // Postgres first: the routes still have only k2 when Postgres takes k3.
    h.wait_generation(env.cp.modify(&db.db_ref, set_role(k2.clone(), None))).await?;
    let k3 = Keys::derive(&new_password(), 4096);
    env.pg.create_role(&role, &k3, "").await?;
    let started = Instant::now();
    let waiting = connect("Postgres first");
    let routes = async {
        tokio::time::sleep(Duration::from_millis(800)).await;
        h.wait_generation(env.cp.modify(&db.db_ref, set_role(k3.clone(), None))).await
    };
    let (client, routed) = tokio::join!(waiting, routes);
    routed?;
    held.push(client?);
    ensure(started.elapsed() < Duration::from_secs(5), format!("held {:?}", started.elapsed()))?;

    // A key Postgres refuses, with nothing else to try: one wait, then an error.
    h.wait_generation(env.cp.modify(&db.db_ref, set_role(Keys::derive(&new_password(), 4096), None))).await?;
    let started = Instant::now();
    let refused = connect("a wrong key").await;
    let took = started.elapsed();
    ensure(refused.is_err(), "a wrong upstream key logged in")?;
    ensure(took >= Duration::from_secs(4) && took < Duration::from_secs(12), format!("refused after {took:?}"))?;
    drop(held);
    h.stop().await;
    env.pg.psql(&format!("DROP ROLE IF EXISTS {role}")).await?;
    Ok(())
}

/// One backend message: its tag and body.
async fn read_one(s: &mut TcpStream) -> Result<(u8, Vec<u8>), String> {
    let mut head = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut head))
        .await
        .map_err(err("wait"))?
        .map_err(err("read"))?;
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    s.read_exact(&mut body).await.map_err(err("read"))?;
    Ok((head[0], body))
}

/// A client that got the server-first message and holds its last step.
struct HeldHandshake {
    s: TcpStream,
    client_final: String,
}

async fn hold_handshake(h: &RouterHandle, login: &str, client_key: &[u8; 32]) -> Result<HeldHandshake, String> {
    let mut s = TcpStream::connect(h.pg).await.map_err(err("connect"))?;
    s.write_all(&build_startup(&[("user", login), ("database", "main")])).await.map_err(err("startup"))?;
    let (tag, body) = read_one(&mut s).await?;
    ensure(tag == b'R' && body.get(..4) == Some(&10u32.to_be_bytes()[..]), "no SASL request")?;
    let (exchange, first) = scram::client_first(&scram::new_nonce());
    let mut out = BytesMut::new();
    frontend::put_sasl_initial(&mut out, "SCRAM-SHA-256", first.as_bytes());
    s.write_all(&out).await.map_err(err("client-first"))?;
    let (tag, body) = read_one(&mut s).await?;
    ensure(tag == b'R' && body.get(..4) == Some(&11u32.to_be_bytes()[..]), "no server-first")?;
    let client_final =
        scram::client_final(&exchange, &body[4..], client_key).map_err(|e| format!("client-final: {e:?}"))?.message;
    Ok(HeldHandshake { s, client_final })
}

impl HeldHandshake {
    /// Sends the client-final and one query: whether the query was answered, and the error codes.
    async fn finish(mut self) -> Result<(bool, Vec<String>), String> {
        let mut out = BytesMut::new();
        frontend::put_sasl_response(&mut out, self.client_final.as_bytes());
        frontend::put_query(&mut out, "SELECT 1");
        self.s.write_all(&out).await.map_err(err("client-final"))?;
        let msgs = read_messages(&mut self.s, Duration::from_secs(3)).await;
        let answered = msgs.iter().any(|(tag, _)| *tag == b'D' || *tag == b'C');
        let errors = msgs.iter().filter(|(tag, _)| *tag == b'E').map(|(_, b)| error_code(b)).collect();
        Ok((answered, errors))
    }
}

/// A handshake held open across a change of the routes: it finishes with the keys of the old
/// snapshot, after the change ended the sessions, and must not get a query answered: refused
/// (`28P01`) or ended (`57P01`). (a) an
/// `immediately` rotation, (b) a removed session login, (c) the end of a previous password.
pub async fn a_held_handshake_does_not_outlive_a_revocation(env: Arc<Env>) -> TestResult {
    let (mut db, _) = env.database(4);
    let old = db.logins.iter().find(|l| l.user == "app").map(|l| l.keys.clone()).ok_or("app login")?;
    let access_keys = Keys::derive(&new_password(), 4096);
    let s_login = "s_4vq7m2xk";
    db.logins.push(LoginSpec {
        user: s_login.into(),
        role: "readonly".into(),
        mode: "session",
        keys: access_keys.clone(),
        expires_at: Some(until(3600)?),
    });
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let app = user("app", &db);

    // Nothing changes: the held handshake goes through (the test itself works).
    let held = hold_handshake(&h, &app, &old.client_key).await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (answered, errors) = held.finish().await?;
    ensure(answered && errors.is_empty(), format!("unchanged: answered {answered}, {errors:?}"))?;

    // (b) The session login is revoked while its handshake waits.
    let held = hold_handshake(&h, &user(s_login, &db), &access_keys.client_key).await?;
    h.wait_generation(env.cp.modify(&db.db_ref, |d| d.logins.retain(|l| l.user != s_login))).await?;
    let (answered, errors) = held.finish().await?;
    ensure(
        !answered && errors.iter().any(|c| c == "57P01" || c == "28P01"),
        format!("revoked login: answered {answered}, {errors:?}"),
    )?;

    // (c) The old password ends (`until`) while its handshake waits.
    let new = rotated(&old, &new_password());
    let ends = until(2)?;
    h.wait_generation(env.cp.modify(&db.db_ref, |d| {
        if let Some(l) = d.logins.iter_mut().find(|l| l.user == "app") {
            l.keys = new.clone();
        }
        d.previous_logins = vec![("app".into(), old.clone(), ends)];
    }))
    .await?;
    let held = hold_handshake(&h, &app, &old.client_key).await?;
    let wait = (ends - time::OffsetDateTime::now_utc()).unsigned_abs() + Duration::from_millis(500);
    tokio::time::sleep(wait).await;
    let (answered, errors) = held.finish().await?;
    ensure(
        !answered && errors.iter().any(|c| c == "57P01" || c == "28P01"),
        format!("ended password: answered {answered}, {errors:?}"),
    )?;

    // (a) An `immediately` rotation while a handshake with the current password waits.
    let held = hold_handshake(&h, &app, &new.client_key).await?;
    let newest = rotated(&old, &new_password());
    h.wait_generation(env.cp.modify(&db.db_ref, |d| {
        if let Some(l) = d.logins.iter_mut().find(|l| l.user == "app") {
            l.keys = newest.clone();
        }
        d.previous_logins.clear();
    }))
    .await?;
    let (answered, errors) = held.finish().await?;
    ensure(
        !answered && errors.iter().any(|c| c == "57P01" || c == "28P01"),
        format!("leaked password: answered {answered}, {errors:?}"),
    )?;
    h.stop().await;
    Ok(())
}
