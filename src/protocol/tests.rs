use bytes::BytesMut;
use proptest::prelude::*;

use super::backend::*;
use super::frontend::*;
use super::startup::*;
use super::*;

fn startup_body(minor: u16, params: &[(&str, &str)]) -> Vec<u8> {
    let full = build_startup(params);
    let mut body = full[4..].to_vec();
    body[2..4].copy_from_slice(&minor.to_be_bytes());
    body
}

#[test]
fn parses_startup_message() {
    let body = startup_body(0, &[("user", "app.k3x9p2m7q4r8tz"), ("database", "main"), ("application_name", "psql")]);
    let StartupPacket::Startup(s) = parse_startup(&body).unwrap() else { panic!("not a startup") };
    assert_eq!(s.minor_version, 0);
    assert_eq!(s.get("user"), Some("app.k3x9p2m7q4r8tz"));
    assert_eq!(s.get("database"), Some("main"));
    assert_eq!(s.get("missing"), None);
}

#[test]
fn parses_protocol_3_2_request() {
    let body = startup_body(2, &[("user", "u")]);
    let StartupPacket::Startup(s) = parse_startup(&body).unwrap() else { panic!("not a startup") };
    assert_eq!(s.minor_version, 2);
}

#[test]
fn parses_ssl_gss_and_cancel() {
    assert_eq!(parse_startup(&SSL_REQUEST_CODE.to_be_bytes()).unwrap(), StartupPacket::SslRequest);
    assert_eq!(parse_startup(&GSSENC_REQUEST_CODE.to_be_bytes()).unwrap(), StartupPacket::GssEncRequest);
    let cancel = build_cancel(7, 9);
    assert_eq!(read_startup_len(&cancel).unwrap(), Some(16));
    assert_eq!(
        parse_startup(&cancel[4..]).unwrap(),
        StartupPacket::Cancel(CancelKey { pid: 7, secret: 9u32.to_be_bytes().to_vec() })
    );
}

#[test]
fn rejects_bad_startup_packets() {
    // Unknown protocol, trailing data, missing terminators, oversize lengths.
    assert!(parse_startup(&(2u32 << 16).to_be_bytes()).is_err());
    let mut body = startup_body(0, &[("user", "u")]);
    body.push(b'x');
    assert!(parse_startup(&body).is_err());
    let body = [0u8, 3, 0, 0, b'u', b's'];
    assert!(parse_startup(&body).is_err());
    let mut ssl = SSL_REQUEST_CODE.to_be_bytes().to_vec();
    ssl.push(0);
    assert!(parse_startup(&ssl).is_err());
    assert!(read_startup_len(&((MAX_STARTUP_LEN + 1) as u32).to_be_bytes()).is_err());
    assert!(read_startup_len(&7u32.to_be_bytes()).is_err());
    assert_eq!(read_startup_len(&[0, 0]).unwrap(), None);
}

#[test]
fn rejects_too_many_parameters() {
    let params: Vec<(String, String)> = (0..65).map(|i| (format!("p{i}"), "v".to_owned())).collect();
    let refs: Vec<(&str, &str)> = params.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let body = startup_body(0, &refs);
    assert_eq!(parse_startup(&body), Err(ProtocolError("too many startup parameters")));
}

#[test]
fn header_limits() {
    assert_eq!(read_header(b"Q\0\0", 100).unwrap(), None);
    assert_eq!(read_header(b"Q\0\0\0\x08abcd", 100).unwrap(), Some(Header { tag: b'Q', body_len: 4 }));
    assert!(read_header(b"Q\0\0\0\x03", 100).is_err());
    assert!(read_header(b"Q\0\0\x10\x00", 100).is_err());
}

#[test]
fn parse_and_bind_round_trip() {
    let mut out = BytesMut::new();
    put_parse(&mut out, b"s1", b"select $1", &[0, 1, 0, 0, 0, 23]);
    let h = read_header(&out, 1 << 20).unwrap().unwrap();
    assert_eq!(h.tag, PARSE);
    let p = parse_parse(&out[5..]).unwrap();
    assert_eq!(p.name, b"s1");
    assert_eq!(p.query, b"select $1");
    assert_eq!(p.param_types, &[0, 1, 0, 0, 0, 23]);

    let bind = b"portal\0stmt\0\0\0\0\0\0\0";
    let head = parse_bind_head(bind).unwrap();
    assert_eq!(head.portal, b"portal");
    assert_eq!(head.statement, b"stmt");
    assert_eq!(&bind[head.rest_at..], b"\0\0\0\0\0\0");
}

#[test]
fn parse_rejects_inconsistent_types() {
    assert!(parse_parse(b"s\0q\0\0\x02\0\0\0\x17").is_err());
    assert!(parse_parse(b"s\0q\0\xff\xff").is_err());
    assert!(parse_parse(b"s\0q\0\0\0x").is_err());
}

#[test]
fn describe_close_targets() {
    assert_eq!(parse_target(b"Sname\0").unwrap(), Target { kind: b'S', name: b"name" });
    assert_eq!(parse_target(b"P\0").unwrap(), Target { kind: b'P', name: b"" });
    assert!(parse_target(b"Xname\0").is_err());
    assert!(parse_target(b"Sname\0x").is_err());
}

#[test]
fn sasl_initial_response() {
    let mut out = BytesMut::new();
    put_sasl_initial(&mut out, SCRAM_SHA_256, b"n,,n=,r=abc");
    let i = parse_sasl_initial(&out[5..]).unwrap();
    assert_eq!(i.mechanism, SCRAM_SHA_256.as_bytes());
    assert_eq!(i.data, b"n,,n=,r=abc");
    assert!(parse_sasl_initial(b"SCRAM-SHA-256\0\xff\xff\xff\xff").is_err());
    assert!(parse_sasl_initial(b"SCRAM-SHA-256\0\0\0\0\x09abc").is_err());
}

#[test]
fn error_response_round_trip() {
    let mut out = BytesMut::new();
    put_error(&mut out, Severity::Fatal, "28P01", "password authentication failed");
    let e = parse_error(&out[5..]).unwrap();
    assert_eq!(e.code, "28P01");
    assert_eq!(e.severity, "FATAL");
    assert!(e.is_fatal());
    assert_eq!(e.message, "password authentication failed");
}

#[test]
fn auth_messages() {
    assert_eq!(parse_auth(&0i32.to_be_bytes()).unwrap(), Auth::Ok);
    let mut out = BytesMut::new();
    put_auth_sasl(&mut out);
    assert_eq!(parse_auth(&out[5..]).unwrap(), Auth::Sasl { mechanisms: vec![SCRAM_SHA_256.as_bytes()] });
    assert_eq!(parse_auth(&5i32.to_be_bytes()).unwrap(), Auth::Other(5));
    assert!(parse_auth(&[0, 0]).is_err());
}

#[test]
fn small_backend_messages() {
    assert_eq!(parse_ready(b"I").unwrap(), b'I');
    assert!(parse_ready(b"X").is_err());
    assert!(parse_ready(b"II").is_err());
    assert_eq!(parse_backend_key(&[0, 0, 0, 1, 0, 0, 0, 2]).unwrap(), (1, 2));
    assert!(parse_backend_key(&[0, 0, 0, 1, 0, 0, 0, 2, 3]).is_err());
    assert_eq!(parse_parameter_status(b"TimeZone\0UTC\0").unwrap(), (&b"TimeZone"[..], &b"UTC"[..]));
    assert_eq!(parse_command_tag(b"DISCARD ALL\0").unwrap(), b"DISCARD ALL");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    /// No parser panics on arbitrary input.
    #[test]
    fn parsers_never_panic(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = read_startup_len(&data);
        let _ = parse_startup(&data);
        let _ = read_header(&data, 1 << 20);
        let _ = parse_parse(&data);
        let _ = parse_bind_head(&data);
        let _ = parse_target(&data);
        let _ = parse_sasl_initial(&data);
        let _ = parse_auth(&data);
        let _ = parse_error(&data);
        let _ = parse_parameter_status(&data);
        let _ = parse_backend_key(&data);
        let _ = parse_ready(&data);
        let _ = parse_command_tag(&data);
    }

    /// Declared lengths are enforced: anything above the limit is refused
    /// from the header alone, whatever follows.
    #[test]
    fn header_limit_enforced(tag in any::<u8>(), len in any::<u32>(), max in 0usize..(1 << 26)) {
        let mut buf = vec![tag];
        buf.extend_from_slice(&len.to_be_bytes());
        match read_header(&buf, max) {
            Ok(Some(h)) => {
                prop_assert!(len >= 4);
                prop_assert!(h.body_len <= max);
                prop_assert_eq!(h.body_len, len as usize - 4);
            }
            Ok(None) => prop_assert!(false, "five bytes always form a header"),
            Err(_) => prop_assert!(len < 4 || (len as usize - 4) > max),
        }
    }

    #[test]
    fn startup_length_enforced(len in any::<u32>()) {
        let ok = read_startup_len(&len.to_be_bytes());
        let in_range = (8..=MAX_STARTUP_LEN as u32).contains(&len);
        prop_assert_eq!(ok.is_ok(), in_range);
    }

    /// Startup messages built from arbitrary (NUL-free) parameters round-trip.
    #[test]
    fn startup_round_trip(params in proptest::collection::vec(("[a-zA-Z_]{1,20}", "[^\0]{0,40}"), 0..20)) {
        let refs: Vec<(&str, &str)> = params.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        let full = build_startup(&refs);
        prop_assert_eq!(read_startup_len(&full).unwrap(), Some(full.len()));
        let StartupPacket::Startup(s) = parse_startup(&full[4..]).unwrap() else {
            return Err(TestCaseError::fail("not a startup"));
        };
        prop_assert_eq!(s.params.len(), params.len());
    }

    /// Random mutations of a valid Parse never panic and never yield a
    /// statement whose fields point outside the input.
    #[test]
    fn parse_mutations(name in "[a-z0-9_]{0,10}", query in "[^\0]{0,64}", flip in any::<usize>(), byte in any::<u8>()) {
        let mut out = BytesMut::new();
        put_parse(&mut out, name.as_bytes(), query.as_bytes(), &[0, 0]);
        let mut body = out[5..].to_vec();
        let at = flip % body.len().max(1);
        if let Some(b) = body.get_mut(at) { *b = byte; }
        if let Ok(p) = parse_parse(&body) {
            prop_assert!(p.name.len() + p.query.len() + p.param_types.len() <= body.len());
        }
    }
}
