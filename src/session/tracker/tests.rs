use bytes::{BufMut, BytesMut};

use super::*;
use crate::prepared::StmtDef;
use crate::protocol::{backend, frontend, put_message};

fn state(rewrite: bool) -> ClientState {
    ClientState {
        statements: ClientStatements::default(),
        unnamed: Unnamed::default(),
        wanted: ParamMap::default(),
        rewrite,
        max_statements: 100,
        max_server_statements: 100,
    }
}

fn msg(tag: u8, f: impl FnOnce(&mut BytesMut)) -> BytesMut {
    let mut b = BytesMut::new();
    put_message(&mut b, tag, f);
    b
}

fn parse_msg(name: &str, query: &str) -> BytesMut {
    let mut b = BytesMut::new();
    put_parse(&mut b, name.as_bytes(), query.as_bytes(), &[0, 0]);
    b
}

fn bind_msg(stmt: &str) -> BytesMut {
    msg(frontend::BIND, |b| {
        put_cstr(b, b"");
        put_cstr(b, stmt.as_bytes());
        b.put_slice(&[0, 0, 0, 0, 0, 0]);
    })
}

fn target_msg(tag: u8, kind: u8, name: &str) -> BytesMut {
    let mut b = BytesMut::new();
    put_target(&mut b, tag, kind, name.as_bytes());
    b
}

fn empty(tag: u8) -> BytesMut {
    msg(tag, |_| {})
}

fn ready(status: u8) -> BytesMut {
    msg(backend::READY_FOR_QUERY, |b| b.put_u8(status))
}

fn command(tag: &str) -> BytesMut {
    msg(backend::COMMAND_COMPLETE, |b| put_cstr(b, tag.as_bytes()))
}

fn error() -> BytesMut {
    let mut b = BytesMut::new();
    backend::put_error(&mut b, backend::Severity::Error, "42601", "syntax error");
    b
}

fn query(sql: &str) -> BytesMut {
    let mut b = BytesMut::new();
    frontend::put_query(&mut b, sql);
    b
}

/// Splits a buffer into message tags.
fn tags(buf: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 5 <= buf.len() {
        let len = u32::from_be_bytes([buf[at + 1], buf[at + 2], buf[at + 3], buf[at + 4]]) as usize;
        out.push(buf[at]);
        at += 1 + len;
    }
    out
}

/// Statement names in the Parse/Bind/Describe/Close messages of a buffer.
fn names(buf: &[u8]) -> Vec<(u8, String)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 5 <= buf.len() {
        let len = u32::from_be_bytes([buf[at + 1], buf[at + 2], buf[at + 3], buf[at + 4]]) as usize;
        let tag = buf[at];
        let body = &buf[at + 5..at + 1 + len];
        let name = match tag {
            frontend::PARSE => parse_parse(body).unwrap().name.to_vec(),
            frontend::BIND => parse_bind_head(body).unwrap().statement.to_vec(),
            frontend::DESCRIBE | frontend::CLOSE => parse_target(body).unwrap().name.to_vec(),
            _ => Vec::new(),
        };
        out.push((tag, String::from_utf8(name).unwrap()));
        at += 1 + len;
    }
    out
}

struct Harness {
    t: Tracker,
    cs: ClientState,
    srv: ServerState,
    out: BytesMut,
}

impl Harness {
    fn new(rewrite: bool) -> Self {
        Self { t: Tracker::new(), cs: state(rewrite), srv: ServerState::default(), out: BytesMut::new() }
    }

    fn client(&mut self, m: &[u8]) {
        self.t.on_client(m[0], m, &mut self.cs, &mut self.srv, &mut self.out).unwrap();
    }

    fn server(&mut self, m: &[u8]) {
        self.t.on_server(m[0], m, &mut self.cs, &mut self.srv, &mut self.out).unwrap();
    }

    fn take_wire(&mut self) -> BytesMut {
        self.srv.wbuf.split()
    }

    fn take_out(&mut self) -> BytesMut {
        self.out.split()
    }

    /// Moves to a fresh server connection, as transaction mode does.
    fn reattach(&mut self) {
        self.t = Tracker::new();
        self.srv = ServerState::default();
    }
}

#[test]
fn simple_query_lifecycle() {
    let mut h = Harness::new(true);
    h.client(&query("select 1"));
    assert!(!h.t.is_idle());
    assert_eq!(tags(&h.take_wire()), vec![b'Q']);
    h.server(&msg(backend::ROW_DESCRIPTION, |b| b.put_i16(0)));
    h.server(&msg(backend::DATA_ROW, |b| b.put_i16(0)));
    h.server(&command("SELECT 1"));
    assert!(!h.t.is_idle());
    h.server(&ready(b'I'));
    assert!(h.t.is_idle());
    assert_eq!(tags(&h.take_out()), vec![b'T', b'D', b'C', b'Z']);
}

#[test]
fn transaction_blocks_keep_the_server() {
    let mut h = Harness::new(true);
    h.client(&query("begin"));
    h.server(&command("BEGIN"));
    h.server(&ready(b'T'));
    assert!(!h.t.is_idle());
    assert!(h.t.is_quiescent());
    h.client(&query("commit"));
    h.server(&command("COMMIT"));
    h.server(&ready(b'I'));
    assert!(h.t.is_idle());
}

#[test]
fn pipelined_queries_release_after_the_last() {
    let mut h = Harness::new(true);
    h.client(&query("select 1"));
    h.client(&query("select 2"));
    h.server(&command("SELECT 1"));
    h.server(&ready(b'I'));
    assert!(!h.t.is_idle());
    h.server(&command("SELECT 1"));
    h.server(&ready(b'I'));
    assert!(h.t.is_idle());
}

#[test]
fn named_parse_is_renamed() {
    let mut h = Harness::new(true);
    h.client(&parse_msg("s1", "select $1"));
    h.client(&empty(frontend::SYNC));
    let wire = h.take_wire();
    let def = StmtDef::new(b"select $1", &[0, 0], b"");
    let server = String::from_utf8(def.server_name().to_vec()).unwrap();
    assert_eq!(names(&wire), vec![(b'P', server.clone()), (b'S', String::new())]);
    assert!(!h.t.in_extended);
    h.server(&empty(backend::PARSE_COMPLETE));
    h.server(&ready(b'I'));
    assert!(h.t.is_idle());
    assert_eq!(tags(&h.take_out()), vec![b'1', b'Z']);
    assert!(h.cs.statements.get(b"s1").is_some());
    assert!(h.srv.statements.contains(&def.id));

    // Bind/Execute on the same server: no re-prepare.
    h.client(&bind_msg("s1"));
    h.client(&target_msg(frontend::DESCRIBE, b'P', ""));
    h.client(&msg(frontend::EXECUTE, |b| {
        put_cstr(b, b"");
        b.put_i32(0)
    }));
    h.client(&empty(frontend::SYNC));
    assert_eq!(
        names(&h.take_wire()),
        vec![(b'B', server), (b'D', String::new()), (b'E', String::new()), (b'S', String::new())]
    );
}

#[test]
fn statement_is_reprepared_on_another_server() {
    let mut h = Harness::new(true);
    h.client(&parse_msg("s1", "select 1"));
    h.client(&empty(frontend::SYNC));
    h.server(&empty(backend::PARSE_COMPLETE));
    h.server(&ready(b'I'));
    h.take_out();
    h.take_wire();

    h.reattach();
    h.client(&bind_msg("s1"));
    h.client(&msg(frontend::EXECUTE, |b| {
        put_cstr(b, b"");
        b.put_i32(0)
    }));
    h.client(&empty(frontend::SYNC));
    let server = String::from_utf8(StmtDef::new(b"select 1", &[0, 0], b"").server_name().to_vec()).unwrap();
    assert_eq!(
        names(&h.take_wire()),
        vec![(b'P', server.clone()), (b'B', server), (b'E', String::new()), (b'S', String::new())]
    );
    // The injected ParseComplete is swallowed.
    h.server(&empty(backend::PARSE_COMPLETE));
    h.server(&empty(backend::BIND_COMPLETE));
    h.server(&command("SELECT 1"));
    h.server(&ready(b'I'));
    assert_eq!(tags(&h.take_out()), vec![b'2', b'C', b'Z']);
    assert!(h.t.is_idle());
}

#[test]
fn shared_statement_gets_a_synthetic_parse_complete_in_order() {
    let mut h = Harness::new(true);
    h.client(&parse_msg("a", "select 1"));
    h.client(&empty(frontend::SYNC));
    h.server(&empty(backend::PARSE_COMPLETE));
    h.server(&ready(b'I'));
    h.take_out();
    h.take_wire();

    // Bind+Execute of `a`, then Parse `b` with the same text (already on
    // the server: not sent), then Sync.
    h.client(&bind_msg("a"));
    h.client(&msg(frontend::EXECUTE, |b| {
        put_cstr(b, b"");
        b.put_i32(0)
    }));
    h.client(&parse_msg("b", "select 1"));
    h.client(&empty(frontend::SYNC));
    assert_eq!(tags(&h.take_wire()), vec![b'B', b'E', b'S']);
    assert!(h.take_out().is_empty(), "the synthetic reply must wait for earlier responses");
    h.server(&empty(backend::BIND_COMPLETE));
    h.server(&command("SELECT 1"));
    h.server(&ready(b'I'));
    assert_eq!(tags(&h.take_out()), vec![b'2', b'C', b'1', b'Z']);

    // With nothing owed, the reply is immediate.
    h.client(&parse_msg("c", "select 1"));
    assert_eq!(tags(&h.take_out()), vec![b'1']);
}

#[test]
fn error_drops_owed_responses_and_undoes_registrations() {
    let mut h = Harness::new(true);
    h.client(&parse_msg("bad", "selec 1"));
    h.client(&bind_msg("bad"));
    h.client(&msg(frontend::EXECUTE, |b| {
        put_cstr(b, b"");
        b.put_i32(0)
    }));
    h.client(&empty(frontend::SYNC));
    h.server(&error());
    assert!(h.cs.statements.get(b"bad").is_none(), "a failed Parse defines nothing");
    assert!(h.srv.statements.is_empty());
    h.server(&ready(b'I'));
    assert_eq!(tags(&h.take_out()), vec![b'E', b'Z']);
    assert!(h.t.is_idle());
}

#[test]
fn error_restores_a_replaced_definition() {
    let mut h = Harness::new(true);
    h.client(&parse_msg("s", "select 1"));
    h.client(&empty(frontend::SYNC));
    h.server(&empty(backend::PARSE_COMPLETE));
    h.server(&ready(b'I'));
    let original = h.cs.statements.get(b"s").cloned().unwrap();
    h.client(&parse_msg("s", "selec 2"));
    h.client(&empty(frontend::SYNC));
    h.server(&error());
    h.server(&ready(b'I'));
    assert_eq!(h.cs.statements.get(b"s"), Some(&original));
}

#[test]
fn error_before_sync_skips_until_sync() {
    let mut h = Harness::new(true);
    h.client(&parse_msg("", "select 1/0"));
    h.client(&bind_msg(""));
    h.server(&empty(backend::PARSE_COMPLETE));
    h.server(&error());
    assert!(!h.t.is_idle());
    // The server now ignores everything until Sync: forwarded untouched.
    h.client(&parse_msg("x", "select 1"));
    h.client(&target_msg(frontend::CLOSE, b'S', "x"));
    assert!(h.cs.statements.is_empty());
    let sent = [(b'P', ""), (b'B', ""), (b'P', "x"), (b'C', "x")];
    assert_eq!(names(&h.take_wire()), sent.map(|(tag, name)| (tag, name.to_owned())));
    h.client(&empty(frontend::SYNC));
    h.server(&ready(b'I'));
    assert!(h.t.is_idle());
    assert_eq!(tags(&h.take_out()), vec![b'1', b'E', b'Z']);
}

#[test]
fn close_statement_is_answered_locally_and_undone_on_error() {
    let mut h = Harness::new(true);
    h.client(&parse_msg("s", "select 1"));
    h.client(&empty(frontend::SYNC));
    h.server(&empty(backend::PARSE_COMPLETE));
    h.server(&ready(b'I'));
    h.take_out();
    h.take_wire();
    // Close after a failing Bind: the server skips it, so the name stays.
    h.client(&bind_msg("nope"));
    h.client(&target_msg(frontend::CLOSE, b'S', "s"));
    h.client(&empty(frontend::SYNC));
    assert_eq!(tags(&h.take_wire()), vec![b'B', b'S']);
    h.server(&error());
    h.server(&ready(b'I'));
    assert!(h.cs.statements.get(b"s").is_some());
    assert_eq!(tags(&h.take_out()), vec![b'E', b'Z']);
    // A plain Close is answered in order.
    h.client(&target_msg(frontend::CLOSE, b'S', "s"));
    h.client(&empty(frontend::SYNC));
    h.server(&ready(b'I'));
    assert_eq!(tags(&h.take_out()), vec![b'3', b'Z']);
    assert!(h.cs.statements.get(b"s").is_none());
}

#[test]
fn session_set_marks_the_server_dirty() {
    let mut h = Harness::new(true);
    h.client(&query("select 1"));
    h.server(&command("SELECT 1"));
    h.server(&ready(b'I'));
    assert!(!h.srv.session_dirty);
    h.client(&query("set statement_timeout = 0"));
    h.server(&command("SET"));
    h.server(&ready(b'I'));
    assert!(h.srv.session_dirty);
    h.srv.session_dirty = false;
    h.client(&query("reset work_mem"));
    h.server(&command("RESET"));
    h.server(&ready(b'I'));
    assert!(h.srv.session_dirty);
    h.client(&query("discard all"));
    h.server(&command("DISCARD ALL"));
    h.server(&ready(b'I'));
    assert!(!h.srv.session_dirty);
    // The router's own set_config (tracked parameters) is not a SET.
    h.srv.wbuf.extend_from_slice(&query("SET search_path = x"));
    h.t.push_internal(true);
    h.server(&command("SET"));
    h.server(&ready(b'I'));
    assert!(!h.srv.session_dirty);
}

#[test]
fn deallocate_all_clears_both_sides() {
    let mut h = Harness::new(true);
    h.client(&parse_msg("s", "select 1"));
    h.client(&empty(frontend::SYNC));
    h.server(&empty(backend::PARSE_COMPLETE));
    h.server(&ready(b'I'));
    h.client(&query("deallocate all"));
    h.server(&command("DEALLOCATE ALL"));
    h.server(&ready(b'I'));
    assert!(h.cs.statements.is_empty());
    assert!(h.srv.statements.is_empty());
}

#[test]
fn eviction_injects_a_swallowed_close() {
    let mut h = Harness::new(true);
    h.cs.max_server_statements = 2;
    for (i, q) in ["select 1", "select 2", "select 3"].iter().enumerate() {
        h.client(&parse_msg(&format!("s{i}"), q));
        h.client(&empty(frontend::SYNC));
        let wire = h.take_wire();
        if i < 2 {
            assert_eq!(tags(&wire), vec![b'P', b'S']);
            h.server(&empty(backend::PARSE_COMPLETE));
        } else {
            let first = String::from_utf8(StmtDef::new(b"select 1", &[0, 0], b"").server_name().to_vec()).unwrap();
            assert_eq!(names(&wire)[0], (b'C', first));
            h.server(&empty(backend::CLOSE_COMPLETE));
            h.server(&empty(backend::PARSE_COMPLETE));
        }
        h.server(&ready(b'I'));
    }
    assert_eq!(h.srv.statements.len(), 2);
    assert_eq!(tags(&h.take_out()), vec![b'1', b'Z', b'1', b'Z', b'1', b'Z']);
}

#[test]
fn internal_query_is_swallowed_but_reports_parameters() {
    let mut h = Harness::new(true);
    h.srv.wbuf.extend_from_slice(&query("SELECT pg_catalog.set_config('TimeZone', E'UTC', false)"));
    h.t.push_internal(true);
    h.client(&query("select now()"));
    h.server(&msg(backend::ROW_DESCRIPTION, |b| b.put_i16(0)));
    h.server(&msg(backend::DATA_ROW, |b| b.put_i16(0)));
    h.server(&command("SELECT 1"));
    let mut ps = BytesMut::new();
    backend::put_parameter_status(&mut ps, b"TimeZone", b"Etc/UTC");
    h.server(&ps);
    h.server(&ready(b'I'));
    assert_eq!(h.cs.wanted.get("TimeZone"), Some("Etc/UTC"));
    assert_eq!(h.srv.params.get("TimeZone"), Some("Etc/UTC"));
    assert_eq!(tags(&h.take_out()), vec![b'S']);
    h.server(&command("SELECT 1"));
    h.server(&ready(b'I'));
    assert_eq!(tags(&h.take_out()), vec![b'C', b'Z']);
    assert!(h.t.is_idle());
}

#[test]
fn internal_errors_are_recorded() {
    let mut h = Harness::new(true);
    h.t.push_internal(false);
    h.server(&error());
    h.server(&ready(b'I'));
    assert_eq!(h.t.internal_error.as_ref().unwrap().code, "42601");
    assert!(h.take_out().is_empty());
}

#[test]
fn copy_in_and_out() {
    let mut h = Harness::new(true);
    h.client(&query("copy t from stdin"));
    h.server(&msg(backend::COPY_IN_RESPONSE, |b| {
        b.put_u8(0);
        b.put_i16(0)
    }));
    assert!(!h.t.is_quiescent());
    h.client(&msg(frontend::COPY_DATA, |b| b.put_slice(b"1\n")));
    h.client(&empty(frontend::COPY_DONE));
    h.server(&command("COPY 1"));
    h.server(&ready(b'I'));
    assert!(h.t.is_idle());

    h.client(&query("copy t to stdout"));
    h.server(&msg(backend::COPY_OUT_RESPONSE, |b| {
        b.put_u8(0);
        b.put_i16(0)
    }));
    assert_eq!(h.t.stream_disposition(backend::COPY_DATA), Ok(true));
    h.server(&msg(backend::COPY_DATA, |b| b.put_slice(b"1\n")));
    h.server(&empty(backend::COPY_DONE));
    h.server(&command("COPY 1"));
    h.server(&ready(b'I'));
    assert!(h.t.is_idle());
}

#[test]
fn unexpected_server_messages_are_desyncs() {
    let mut h = Harness::new(true);
    let r = h.t.on_server(b'2', &empty(backend::BIND_COMPLETE), &mut h.cs, &mut h.srv, &mut h.out);
    assert!(matches!(r, Err(TrackError::Server(_))));
    let r = h.t.on_server(b'Z', &ready(b'I'), &mut h.cs, &mut h.srv, &mut h.out);
    assert!(matches!(r, Err(TrackError::Server(_))));
    let r = h.t.on_server(b'K', &msg(b'K', |b| b.put_u64(0)), &mut h.cs, &mut h.srv, &mut h.out);
    assert!(matches!(r, Err(TrackError::Server(_))));
    assert!(h.t.stream_disposition(backend::ROW_DESCRIPTION).is_err());
}

#[test]
fn client_limits() {
    let mut h = Harness::new(true);
    h.cs.max_statements = 1;
    h.client(&parse_msg("a", "select 1"));
    let r = h.t.on_client(b'P', &parse_msg("b", "select 2"), &mut h.cs, &mut h.srv, &mut h.out);
    assert_eq!(r, Err(TrackError::TooManyStatements));
    // Redefining an existing name is not an extra statement.
    h.client(&parse_msg("a", "select 3"));
    let r = h.t.on_client(b'p', &msg(b'p', |_| {}), &mut h.cs, &mut h.srv, &mut h.out);
    assert!(matches!(r, Err(TrackError::Client(_))));
}

#[test]
fn session_mode_passes_names_through() {
    let mut h = Harness::new(false);
    h.client(&parse_msg("s1", "select 1"));
    h.client(&bind_msg("s1"));
    h.client(&target_msg(frontend::CLOSE, b'S', "s1"));
    h.client(&empty(frontend::SYNC));
    assert_eq!(
        names(&h.take_wire()),
        vec![(b'P', "s1".to_owned()), (b'B', "s1".to_owned()), (b'C', "s1".to_owned()), (b'S', String::new())]
    );
    h.server(&empty(backend::PARSE_COMPLETE));
    h.server(&empty(backend::BIND_COMPLETE));
    h.server(&empty(backend::CLOSE_COMPLETE));
    h.server(&ready(b'I'));
    assert_eq!(tags(&h.take_out()), vec![b'1', b'2', b'3', b'Z']);
}

#[test]
fn search_path_changes_the_server_name() {
    let mut h = Harness::new(true);
    h.cs.wanted.set("search_path", "tenant_a");
    h.client(&parse_msg("s", "select * from t"));
    let a = names(&h.take_wire())[0].1.clone();
    h.cs.wanted.set("search_path", "tenant_b");
    h.client(&parse_msg("s", "select * from t"));
    let b = names(&h.take_wire())[0].1.clone();
    assert_ne!(a, b);
}

#[test]
fn a_streamed_bind_is_rewritten_like_a_held_one() {
    let big = |stmt: &str| {
        msg(frontend::BIND, |b| {
            put_cstr(b, b"p1");
            put_cstr(b, stmt.as_bytes());
            b.put_slice(&[0, 1, 0, 1, 0, 1]);
            b.put_u32(100_000);
            b.put_slice(&[7u8; 100_000]);
            b.put_slice(&[0, 0]);
        })
    };
    for (rewrite, stmt) in [(true, "s1"), (true, "unknown"), (true, ""), (false, "s1")] {
        let held = {
            let mut h = Harness::new(rewrite);
            h.client(&parse_msg("s1", "select length($1)"));
            h.take_wire();
            h.reattach();
            h.client(&big(stmt));
            h.take_wire()
        };
        let mut h = Harness::new(rewrite);
        h.client(&parse_msg("s1", "select length($1)"));
        h.take_wire();
        h.reattach();
        let m = big(stmt);
        let body_len = m.len() - 5;
        let names_end = 5 + 3 + stmt.len() + 1;
        h.t.on_client_bind_head(&m[5..names_end], body_len, &mut h.cs, &mut h.srv).unwrap();
        let mut streamed = h.take_wire();
        streamed.extend_from_slice(&m[names_end..]);
        assert_eq!(streamed, held, "rewrite {rewrite}, statement {stmt:?}");
        assert!(h.t.in_extended && h.t.owes_responses());
    }
}

impl Harness {
    /// The client of session `n`.
    fn session(n: u64) -> Self {
        let mut h = Self::new(true);
        h.cs.unnamed = Unnamed::of(n);
        h
    }

    /// Makes a statement without a name and ends the batch, as a driver does that asks for its types
    /// first. `copy`: the router keeps one, as there is memory.
    fn makes_unnamed(&mut self, query: &str, copy: bool) {
        let def = copy.then(|| Arc::new(StmtDef::new(query.as_bytes(), &[0, 0], b"")));
        let m = parse_msg("", query);
        self.t.on_client_with(m[0], &m, def, &mut self.cs, &mut self.srv, &mut self.out).unwrap();
        self.client(&target_msg(frontend::DESCRIBE, b'S', ""));
        self.client(&empty(frontend::SYNC));
        assert_eq!(tags(&self.take_wire()), vec![b'P', b'D', b'S']);
        self.server(&empty(backend::PARSE_COMPLETE));
        self.server(&msg(backend::PARAMETER_DESCRIPTION, |b| b.put_i16(0)));
        self.server(&empty(backend::NO_DATA));
        self.server(&ready(b'I'));
        assert_eq!(tags(&self.take_out()), vec![b'1', b't', b'n', b'Z']);
    }

    /// The server connection goes from one client to another.
    fn takes_over(&mut self, from: &mut Self) {
        std::mem::swap(&mut self.srv, &mut from.srv);
        self.t = Tracker::new();
    }

    /// Binds the statement without a name: what the server gets for it.
    fn binds_unnamed(&mut self) -> Vec<u8> {
        self.client(&bind_msg(""));
        self.client(&empty(frontend::SYNC));
        self.take_wire().to_vec()
    }
}

#[test]
fn a_statement_without_a_name_is_made_again_where_another_client_was() {
    let (mut a, mut b) = (Harness::session(1), Harness::session(2));
    a.makes_unnamed("insert into t values ($1)", true);
    assert!(a.t.is_idle(), "the connection may serve another client");
    b.takes_over(&mut a);
    b.makes_unnamed("select count(*) from t where x = $1", true);

    a.takes_over(&mut b);
    let wire = a.binds_unnamed();
    assert_eq!(tags(&wire), vec![b'P', b'B', b'S']);
    let len = u32::from_be_bytes([wire[1], wire[2], wire[3], wire[4]]) as usize;
    assert_eq!(parse_parse(&wire[5..1 + len]).unwrap().query, b"insert into t values ($1)");
    a.server(&empty(backend::PARSE_COMPLETE));
    a.server(&empty(backend::BIND_COMPLETE));
    a.server(&ready(b'I'));
    assert_eq!(tags(&a.take_out()), vec![b'2', b'Z'], "the client made it once");

    // Nobody was there in between: it still is.
    a.t = Tracker::new();
    assert_eq!(tags(&a.binds_unnamed()), vec![b'B', b'S']);
}

#[test]
fn a_statement_without_a_name_that_nobody_has_is_no_one_elses() {
    let (mut a, mut b) = (Harness::session(1), Harness::session(2));
    // Bound in its own batch, so there is no copy.
    a.client(&parse_msg("", "delete from t where x = $1"));
    a.client(&bind_msg(""));
    a.client(&empty(frontend::SYNC));
    assert_eq!(tags(&a.take_wire()), vec![b'P', b'B', b'S']);
    a.server(&empty(backend::PARSE_COMPLETE));
    a.server(&empty(backend::BIND_COMPLETE));
    a.server(&ready(b'I'));
    for (what, wire) in [
        ("another client's", {
            b.takes_over(&mut a);
            b.binds_unnamed()
        }),
        ("its own, ended by a text", {
            let mut c = Harness::session(3);
            c.makes_unnamed("select $1", true);
            c.client(&query("select 1"));
            c.take_wire();
            c.binds_unnamed()
        }),
        ("its own, closed", {
            let mut c = Harness::session(3);
            c.makes_unnamed("select $1", true);
            c.client(&target_msg(frontend::CLOSE, b'S', ""));
            c.take_wire();
            c.binds_unnamed()
        }),
    ] {
        assert_eq!(names(&wire)[..2], [(b'C', String::new()), (b'B', String::new())], "{what}");
    }
    // The server then says that there is none, in the order of things.
    b.server(&empty(backend::CLOSE_COMPLETE));
    b.server(&error());
    b.server(&ready(b'I'));
    assert_eq!(tags(&b.take_out()), vec![b'E', b'Z']);
    assert!(b.t.is_idle());
}

#[test]
fn a_refused_statement_without_a_name_leaves_none() {
    let mut a = Harness::session(1);
    a.makes_unnamed("select $1", true);
    a.client(&parse_msg("", "selec"));
    a.client(&bind_msg(""));
    a.client(&empty(frontend::SYNC));
    // The next batch has gone before the answer is here: its statement is not touched by it.
    let next = Arc::new(StmtDef::new(b"select 2", &[0, 0], b""));
    let m = parse_msg("", "select 2");
    a.t.on_client_with(m[0], &m, Some(next), &mut a.cs, &mut a.srv, &mut a.out).unwrap();
    a.server(&error());
    a.server(&ready(b'I'));
    a.take_wire();
    assert_eq!(tags(&a.binds_unnamed()), vec![b'B', b'S']);

    let mut c = Harness::session(2);
    c.client(&parse_msg("", "selec"));
    c.client(&empty(frontend::SYNC));
    c.server(&error());
    c.server(&ready(b'I'));
    c.take_wire();
    assert_eq!(tags(&c.binds_unnamed()), vec![b'C', b'B', b'S']);
}

#[test]
fn a_statement_without_a_name_and_without_a_copy_keeps_the_connection() {
    let mut a = Harness::session(1);
    a.client(&parse_msg("", "select $1"));
    a.t.stays_until_bound();
    a.client(&empty(frontend::SYNC));
    a.server(&empty(backend::PARSE_COMPLETE));
    a.server(&ready(b'I'));
    assert!(!a.t.is_idle());
    assert!(a.t.is_quiescent(), "nothing is under way");
    a.take_wire();
    assert_eq!(tags(&a.binds_unnamed()), vec![b'B', b'S']);
    a.server(&empty(backend::BIND_COMPLETE));
    a.server(&ready(b'I'));
    assert!(a.t.is_idle());
}

#[test]
fn what_outlives_a_transaction_is_asked_about() {
    let mut h = Harness::new(true);
    let unsure = |h: &mut Harness, sql: &str, tag: &str| {
        h.client(&query(sql));
        h.server(&command(tag));
        h.server(&ready(b'I'));
        std::mem::take(&mut h.t.unsure)
    };
    assert!(unsure(&mut h, "select pg_advisory_lock(1)", "SELECT 1"));
    assert!(unsure(&mut h, "begin; listen news; commit", "LISTEN"));
    // Without one there is nothing to give back: some drivers send these after every use.
    for (sql, tag) in
        [("select pg_advisory_unlock_all()", "SELECT 1"), ("unlisten *", "UNLISTEN"), ("select 1", "SELECT 1")]
    {
        assert!(!unsure(&mut h, sql, tag), "{sql}");
        h.t.holds_on = true;
        assert_eq!(unsure(&mut h, sql, tag), sql != "select 1", "{sql}");
        h.t.holds_on = false;
    }

    // A statement takes the lock when it is bound, not when it is made.
    for name in ["s", ""] {
        h.client(&parse_msg(name, "select pg_advisory_lock($1)"));
        h.client(&empty(frontend::SYNC));
        assert!(!h.t.unsure);
        h.client(&bind_msg(name));
        assert!(std::mem::take(&mut h.t.unsure), "{name:?}");
    }

    // In session mode the connection is the client's anyway.
    let mut h = Harness::new(false);
    assert!(!unsure(&mut h, "select pg_advisory_lock(1)", "SELECT 1"));
    assert!(!unsure(&mut h, "listen news", "LISTEN"));
}
