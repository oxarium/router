//! A password rotation that does not interrupt the app (database.md "A rotation does not
//! interrupt the app", "During a rotation").

use std::sync::Arc;
use std::time::{Duration, Instant};

use oxarium_router_testkit::routes::{Keys, LoginSpec, new_password, new_ref};

use crate::harness::{Env, TestResult, ensure, err, sqlstate, user};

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
