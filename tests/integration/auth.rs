//! Authentication, enumeration resistance and startup handling.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_postgres::NoTls;
use tokio_rustls::client::TlsStream;

use crate::data::connect_raw;
use crate::harness::{Env, TestResult, connect_config, db_message, ensure, err, sqlstate, user};

pub async fn scram_success_and_failure(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(5);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    for login in ["app", "migration", "readonly"] {
        let c = h.connect(&user(login, &db), &pw[login]).await.map_err(err("connect"))?;
        let row =
            c.query_one("SELECT current_user::text, current_database()::text", &[]).await.map_err(err("query"))?;
        let (u, d): (String, String) = (row.get(0), row.get(1));
        ensure(u == login && d == "main", format!("{login}: logged in as {u} on {d}"))?;
    }
    let e = h.connect(&user("app", &db), "wrong").await.err().ok_or("wrong password accepted")?;
    ensure(sqlstate(&e) == "28P01", format!("wrong password: {}", sqlstate(&e)))?;
    ensure(db_message(&e) == format!("password authentication failed for user \"app.{}\"", db.db_ref), db_message(&e))?;
    h.stop().await;
    Ok(())
}

/// Unknown refs, unknown logins and wrong passwords fail identically and in
/// similar time.
pub async fn enumeration_resistance(env: Arc<Env>) -> TestResult {
    let (db, _pw) = env.database(5);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let cases = [
        ("wrong password", user("app", &db)),
        ("unknown login", user("nobody", &db)),
        ("unknown ref", "app.zzzzzzzzzzzzzz".to_owned()),
        ("session login of unknown ref", "s_abcdefgh.qqqqqqqqqqqqqq".to_owned()),
    ];
    let mut medians = Vec::new();
    for (what, u) in &cases {
        let mut times = Vec::new();
        for _ in 0..15 {
            let t = Instant::now();
            let e = h.connect(u, "not-the-password").await.err().ok_or(format!("{what}: accepted"))?;
            times.push(t.elapsed());
            ensure(sqlstate(&e) == "28P01", format!("{what}: {}", sqlstate(&e)))?;
            ensure(
                db_message(&e) == format!("password authentication failed for user \"{u}\""),
                format!("{what}: {}", db_message(&e)),
            )?;
        }
        times.sort();
        medians.push((what, times[times.len() / 2]));
    }
    let base = medians[0].1.as_secs_f64();
    for (what, m) in &medians {
        let ratio = m.as_secs_f64() / base;
        println!("    {what}: median {:.1} ms", m.as_secs_f64() * 1000.0);
        ensure(
            (0.6..1.6).contains(&ratio) || (m.as_secs_f64() - base).abs() < 0.005,
            format!("{what}: median {m:?} vs {base:.4}s"),
        )?;
    }
    // A malformed user name behaves the same.
    let e = h.connect("no-dot-here", "x").await.err().ok_or("accepted")?;
    ensure(sqlstate(&e) == "28P01", sqlstate(&e))?;
    h.stop().await;
    Ok(())
}

pub async fn unknown_database_and_options(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(5);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let mut c = h.config(&user("app", &db), &pw["app"]);
    c.dbname("other");
    let e = crate::harness::connect_config(&c).await.err().ok_or("database other accepted")?;
    ensure(sqlstate(&e) == "3D000", sqlstate(&e))?;

    // Transaction mode: tracked options are applied, others refused.
    let mut c = h.config(&user("app", &db), &pw["app"]);
    c.options("-c search_path=public,pg_catalog -c TimeZone=UTC");
    let client = crate::harness::connect_config(&c).await.map_err(err("connect with options"))?;
    let tz: String = client.query_one("SHOW TimeZone", &[]).await.map_err(err("show"))?.get(0);
    ensure(tz == "UTC", tz)?;
    let mut c = h.config(&user("app", &db), &pw["app"]);
    c.options("-c work_mem=8MB");
    let e = crate::harness::connect_config(&c).await.err().ok_or("work_mem option accepted in transaction mode")?;
    ensure(sqlstate(&e) == "08P01", sqlstate(&e))?;

    // Session mode: any setting is applied.
    let mut c = h.config(&user("migration", &db), &pw["migration"]);
    c.options("-c work_mem=8MB");
    let client = crate::harness::connect_config(&c).await.map_err(err("session options"))?;
    let wm: String = client.query_one("SHOW work_mem", &[]).await.map_err(err("show"))?.get(0);
    ensure(wm == "8MB", wm)?;
    h.stop().await;
    Ok(())
}

pub async fn ssl_and_gss_requests_are_declined(env: Arc<Env>) -> TestResult {
    let h = env.router(&[]).await?;
    let mut s = TcpStream::connect(h.pg).await.map_err(err("connect"))?;
    for code in [80877103u32, 80877104] {
        let mut req = Vec::new();
        req.extend_from_slice(&8u32.to_be_bytes());
        req.extend_from_slice(&code.to_be_bytes());
        s.write_all(&req).await.map_err(err("write"))?;
        let mut b = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(2), s.read_exact(&mut b))
            .await
            .map_err(err("timeout"))?
            .map_err(err("read"))?;
        ensure(b[0] == b'N', format!("answer {:?}", b[0] as char))?;
    }
    // Data sent together with SSLRequest is refused (CVE-2021-23214).
    let mut s = TcpStream::connect(h.pg).await.map_err(err("connect"))?;
    let mut req = Vec::new();
    req.extend_from_slice(&8u32.to_be_bytes());
    req.extend_from_slice(&80877103u32.to_be_bytes());
    req.extend_from_slice(&oxarium_router::protocol::startup::build_startup(&[("user", "x"), ("database", "main")]));
    s.write_all(&req).await.map_err(err("write"))?;
    let msgs = crate::harness::read_messages(&mut s, Duration::from_secs(2)).await;
    ensure(
        msgs.first().is_some_and(|(t, b)| *t == b'E' && crate::harness::error_code(b) == "08P01"),
        format!("{msgs:?}"),
    )?;
    h.stop().await;
    Ok(())
}

/// Takes any certificate whose key the other side has, like `rejectUnauthorized: false` and `sslmode=require`.
#[derive(Debug)]
struct Whoever(Arc<CryptoProvider>);

impl ServerCertVerifier for Whoever {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 only".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn question(code: u32) -> [u8; 8] {
    let mut packet = [0u8; 8];
    packet[..4].copy_from_slice(&8u32.to_be_bytes());
    packet[4..].copy_from_slice(&code.to_be_bytes());
    packet
}

/// Asks as given, each question answered with one byte.
async fn answers(s: &mut TcpStream, codes: &[u32]) -> Result<String, String> {
    let mut said = String::new();
    for code in codes {
        s.write_all(&question(*code)).await.map_err(err("ask"))?;
        let answer = tokio::time::timeout(Duration::from_secs(5), s.read_u8()).await.map_err(err("no answer"))?;
        said.push(char::from(answer.map_err(err("answer"))?));
    }
    Ok(said)
}

async fn encrypt(s: TcpStream, speaks: &[u8]) -> Result<TlsStream<TcpStream>, String> {
    let provider = oxarium_router::tls::provider();
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(err("versions"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Whoever(provider)))
        .with_no_client_auth();
    config.alpn_protocols = vec![speaks.to_vec()];
    let name = ServerName::try_from("db.oxarium.internal").map_err(err("name"))?;
    tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, s).await.map_err(err("handshake"))
}

/// The port with TLS: whoever insists on it gets it, whoever does not is served all the same, and all else
/// is as on the `pg` listener.
pub async fn code_that_insists_on_tls(env: Arc<Env>) -> TestResult {
    const TLS: u32 = 80_877_103;
    const GSSAPI: u32 = 80_877_104;
    let (db, pw) = env.database(5);
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let app = user("app", &db);
    let to = || async { TcpStream::connect(h.pg_tls).await.map_err(err("connect")) };

    // Asked for as libpq and the others do, after GSSAPI too, and without a question.
    let mut s = to().await?;
    ensure(answers(&mut s, &[TLS]).await? == "S", "TLS is offered")?;
    let one = connect_raw(encrypt(s, b"postgresql").await?, &app, Some(&pw["app"])).await.map_err(err("asked"))?;
    let mut s = to().await?;
    ensure(answers(&mut s, &[GSSAPI, TLS]).await? == "NS", "GSSAPI is not, TLS is")?;
    let two = connect_raw(encrypt(s, b"postgresql").await?, &app, Some(&pw["app"])).await.map_err(err("after"))?;
    let three = encrypt(to().await?, b"postgresql").await?;
    let three = connect_raw(three, &app, Some(&pw["app"])).await.map_err(err("directly"))?;
    // Without: the port is that of a whole database, also for what does not insist.
    let mut plain = tokio_postgres::Config::new();
    plain.host("127.0.0.1").port(h.pg_tls.port()).user(&app).password(&pw["app"]).dbname("main");
    let four = connect_config(&plain).await.map_err(err("without"))?;
    for (c, how) in [(&one, "asked"), (&two, "after GSSAPI"), (&three, "directly"), (&four, "without")] {
        // More than the 32 KiB of ciphertext that a connection keeps, both ways.
        let long = "x".repeat(3 << 20);
        let row = c.query_one("SELECT current_user::text, $1::text", &[&long]).await.map_err(err("query"))?;
        let (login, back): (String, String) = (row.get(0), row.get(1));
        ensure(login == "app" && back == long, format!("{how}: {login}, {} bytes", back.len()))?;
    }

    // A wrong password is told as always.
    let mut s = to().await?;
    answers(&mut s, &[TLS]).await?;
    let e = connect_raw(encrypt(s, b"postgresql").await?, &app, Some("wrong")).await.err().ok_or("wrong password")?;
    ensure(sqlstate(&e) == "28P01", sqlstate(&e))?;

    // A query that runs over TLS is ended by a request that comes without.
    let cancel = one.cancel_token();
    let runs = tokio::spawn(async move { one.simple_query("SELECT pg_sleep(30)").await.err() });
    tokio::time::sleep(Duration::from_millis(300)).await;
    cancel.cancel_query_raw(to().await?, NoTls).await.map_err(err("cancel"))?;
    let e = tokio::time::timeout(Duration::from_secs(5), runs).await.map_err(err("not ended"))?.map_err(err("join"))?;
    ensure(e.is_some_and(|e| sqlstate(&e) == "57014"), "the query is ended")?;

    // What somebody puts behind the question is not taken for the client's word (CVE-2021-23214).
    let mut s = to().await?;
    let startup = oxarium_router::protocol::startup::build_startup(&[("user", "x"), ("database", "main")]);
    s.write_all(&[&question(TLS)[..], &startup].concat()).await.map_err(err("write"))?;
    let mut said = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut said)).await.map_err(err("stays open"))?;
    ensure(said.first() == Some(&b'S') && said.get(1).is_none_or(|b| *b == 0x15), format!("{said:?}"))?;
    // Neither is there an end of questions, nor another protocol than Postgres's.
    let mut s = to().await?;
    ensure(answers(&mut s, &[GSSAPI, GSSAPI]).await? == "NN", "GSSAPI twice")?;
    ensure(answers(&mut s, &[TLS]).await.is_err(), "a third question is not answered")?;
    ensure(encrypt(to().await?, b"http/1.1").await.is_err(), "HTTP is refused")?;

    // The other port still says no: who only prefers TLS does without it there.
    let mut s = TcpStream::connect(h.pg).await.map_err(err("connect"))?;
    ensure(answers(&mut s, &[TLS]).await? == "N", "the port without TLS")?;
    h.stop().await;
    Ok(())
}

/// Something else on the server has the port: the router runs all the same, says so in its reports, and takes
/// the port when it is free.
pub async fn tls_waits_until_its_port_is_free(env: Arc<Env>) -> TestResult {
    let (db, pw) = env.database(5);
    env.cp.add(db.clone());
    let other = std::net::TcpListener::bind("127.0.0.1:0").map_err(err("bind"))?;
    let held = other.local_addr().map_err(err("address"))?.to_string();
    env.cp.clear_reports();
    let h = env.router(&[("OXARIUM_ROUTER_PG_TLS_LISTEN", held.as_str())]).await?;
    h.connect(&user("app", &db), &pw["app"]).await.map_err(err("the other port"))?;
    ensure(!h.router.pg_tls_open.load(std::sync::atomic::Ordering::Relaxed), "it is not open")?;
    drop(other);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !h.router.pg_tls_open.load(std::sync::atomic::Ordering::Relaxed) {
        ensure(Instant::now() < deadline, "the port was not taken")?;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut s = TcpStream::connect(h.pg_tls).await.map_err(err("connect"))?;
    ensure(answers(&mut s, &[80_877_103]).await? == "S", "TLS is offered")?;
    connect_raw(encrypt(s, b"postgresql").await?, &user("app", &db), Some(&pw["app"])).await.map_err(err("TLS"))?;
    h.stop().await;
    Ok(())
}

pub async fn per_database_client_cap(env: Arc<Env>) -> TestResult {
    let (mut db, pw) = env.database(5);
    db.max_clients = 2;
    env.cp.add(db.clone());
    let h = env.router(&[]).await?;
    let a = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("first"))?;
    let b = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("second"))?;
    let e = h.connect(&user("app", &db), &pw["app"]).await.err().ok_or("third client accepted")?;
    ensure(sqlstate(&e) == "53300", sqlstate(&e))?;
    drop(a);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let c = h.connect(&user("app", &db), &pw["app"]).await.map_err(err("after a client left"))?;
    c.simple_query("SELECT 1").await.map_err(err("query"))?;
    drop((b, c));
    h.stop().await;
    Ok(())
}
