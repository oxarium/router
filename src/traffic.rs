//! Traffic control, phase 1 (YouTube #37, blog #13; database.md "Traffic
//! control"): a concurrency budget per class of traffic and a deny list of
//! statement hashes, checked when a transaction-mode client starts a
//! transaction. SQL is never parsed: classes come from `application_name`
//! and a SQLCommenter comment in the first or last [`SCAN`] bytes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::Deserialize;

/// Bytes scanned at each end of a statement for a comment.
pub const SCAN: usize = 256;
const MAX_CLASSES: usize = 16;
const MAX_DENY: usize = 32;
pub const DEFAULT_CLASS: &str = "default";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Class {
    pub name: Arc<str>,
    pub application_name: Option<String>,
    pub tag: Option<(String, String)>,
    pub max_active: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    pub enforce: bool,
    pub classes: Vec<Class>,
    pub default: Option<Class>,
    /// Statement hashes, 16 lower-case hex characters.
    pub deny: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRules {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    classes: Vec<RawClass>,
    #[serde(default)]
    default: Option<RawDefault>,
    #[serde(default)]
    deny: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClass {
    name: String,
    #[serde(default)]
    application_name: Option<String>,
    #[serde(default)]
    tag: Option<RawTag>,
    max_active: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTag {
    key: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDefault {
    max_active: u32,
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 32
        && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
}

fn valid_hash(h: &str) -> bool {
    h.len() == 16 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The `traffic` block of a database's route; an error leaves the database
/// without traffic control (it is never refused for it).
pub fn parse(v: &serde_json::Value) -> Result<Rules, String> {
    let raw: RawRules = serde_json::from_value(v.clone()).map_err(|e| e.to_string())?;
    let enforce = match raw.mode.as_deref() {
        None | Some("warn") => false,
        Some("enforce") => true,
        Some(_) => return Err("mode must be warn or enforce".into()),
    };
    if raw.classes.len() > MAX_CLASSES || raw.deny.len() > MAX_DENY {
        return Err("too many classes or deny entries".into());
    }
    let budget =
        |n: u32| if (1..=1000).contains(&n) { Ok(n as usize) } else { Err("max_active out of range".to_owned()) };
    let mut classes = Vec::with_capacity(raw.classes.len());
    for c in raw.classes {
        if !valid_name(&c.name) || c.name == DEFAULT_CLASS {
            return Err("invalid class name".into());
        }
        if c.application_name.is_none() && c.tag.is_none() {
            return Err("a class needs application_name or tag".into());
        }
        let tag = match c.tag {
            Some(t) if t.key.is_empty() || t.key.len() > 64 || t.value.len() > 64 => {
                return Err("invalid tag".into());
            }
            Some(t) => Some((t.key, t.value)),
            None => None,
        };
        if c.application_name.as_ref().is_some_and(|a| a.len() > 64) {
            return Err("application_name too long".into());
        }
        classes.push(Class {
            name: c.name.into(),
            application_name: c.application_name,
            tag,
            max_active: budget(c.max_active)?,
        });
    }
    let default = match raw.default {
        Some(d) => Some(Class {
            name: DEFAULT_CLASS.into(),
            application_name: None,
            tag: None,
            max_active: budget(d.max_active)?,
        }),
        None => None,
    };
    if !raw.deny.iter().all(|h| valid_hash(h)) {
        return Err("deny entries must be 16 hex characters".into());
    }
    Ok(Rules { enforce, classes, default, deny: raw.deny })
}

/// The text of a `Query` or `Parse` body (as far as it is buffered).
pub fn statement_text(tag: u8, body: &[u8]) -> Option<&[u8]> {
    let cstr = |b: &[u8]| -> (usize, bool) {
        match b.iter().position(|&c| c == 0) {
            Some(i) => (i, true),
            None => (b.len(), false),
        }
    };
    match tag {
        crate::protocol::frontend::QUERY => Some(&body[..cstr(body).0]),
        crate::protocol::frontend::PARSE => {
            let (name, done) = cstr(body);
            if !done {
                return None;
            }
            let rest = &body[name + 1..];
            Some(&rest[..cstr(rest).0])
        }
        _ => None,
    }
}

fn trim_start(t: &[u8]) -> &[u8] {
    let i = t.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(t.len());
    &t[i..]
}

fn trim_end(t: &[u8]) -> &[u8] {
    let i = t.iter().rposition(|b| !b.is_ascii_whitespace() && *b != b';').map_or(0, |i| i + 1);
    &t[..i]
}

/// The leading and trailing `/* … */` comments within [`SCAN`] bytes: their
/// insides, and the text between them.
fn comments(text: &[u8]) -> (Option<&[u8]>, Option<&[u8]>, &[u8]) {
    let mut body = trim_start(text);
    let mut lead = None;
    if body.starts_with(b"/*")
        && let Some(end) = body[..body.len().min(SCAN)].windows(2).position(|w| w == b"*/")
        && end >= 2
    {
        lead = Some(&body[2..end]);
        body = trim_start(&body[end + 2..]);
    }
    let mut trail = None;
    let t = trim_end(body);
    if t.ends_with(b"*/") && t.len() >= 4 {
        let from = t.len().saturating_sub(SCAN);
        if let Some(start) = t[from..t.len() - 2].windows(2).rposition(|w| w == b"/*") {
            let start = from + start;
            trail = Some(&t[start + 2..t.len() - 2]);
            body = &t[..start];
        }
    }
    (lead, trail, body)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// SQLCommenter pairs (`key='value'`, comma-separated, URL-encoded).
fn pairs(comment: &[u8]) -> Vec<(String, String)> {
    let Ok(s) = std::str::from_utf8(comment) else { return Vec::new() };
    s.split(',')
        .filter_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            let v = v.trim().strip_prefix('\'')?.strip_suffix('\'')?;
            Some((percent_decode(k.trim()), percent_decode(v)))
        })
        .collect()
}

/// The SQLCommenter tags of a statement.
pub fn tags(text: &[u8]) -> Vec<(String, String)> {
    let (lead, trail, _) = comments(text);
    lead.into_iter().chain(trail).flat_map(pairs).collect()
}

/// Whether the first keyword is DDL or maintenance (exempt).
pub fn is_ddl(text: &[u8]) -> bool {
    let mut t = trim_start(text);
    loop {
        if t.starts_with(b"/*") {
            match t.windows(2).position(|w| w == b"*/") {
                Some(end) => t = trim_start(&t[end + 2..]),
                None => return false,
            }
        } else if t.starts_with(b"--") {
            match t.iter().position(|&b| b == b'\n') {
                Some(end) => t = trim_start(&t[end + 1..]),
                None => return false,
            }
        } else {
            break;
        }
    }
    let word: Vec<u8> = t.iter().take_while(|b| b.is_ascii_alphabetic()).take(10).map(u8::to_ascii_uppercase).collect();
    matches!(
        word.as_slice(),
        b"CREATE"
            | b"ALTER"
            | b"DROP"
            | b"TRUNCATE"
            | b"COMMENT"
            | b"GRANT"
            | b"REVOKE"
            | b"REINDEX"
            | b"VACUUM"
            | b"ANALYZE"
    )
}

/// The deny-rule hash: SHA-256 of the text without its leading and
/// trailing comments, runs of whitespace made one space, trimmed; the first
/// 16 hex characters.
pub fn statement_hash(text: &[u8]) -> String {
    let (_, _, body) = comments(text);
    let mut norm = Vec::with_capacity(body.len());
    let mut space = false;
    for &b in body {
        if b.is_ascii_whitespace() {
            space = true;
        } else {
            if space && !norm.is_empty() {
                norm.push(b' ');
            }
            space = false;
            norm.push(b);
        }
    }
    let d = ring::digest::digest(&ring::digest::SHA256, &norm);
    data_encoding::HEXLOWER.encode(&d.as_ref()[..8])
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// No rule applies.
    Pass,
    Deny,
    /// Counted in this class.
    Class(Class),
}

/// What applies to a transaction that starts with `text` (`None`: not a
/// `Query` or `Parse`, or not buffered).
pub fn check(rules: &Rules, application_name: Option<&str>, text: Option<&[u8]>) -> Verdict {
    if text.is_some_and(is_ddl) {
        return Verdict::Pass;
    }
    if let Some(t) = text
        && !rules.deny.is_empty()
        && rules.deny.contains(&statement_hash(t))
    {
        return Verdict::Deny;
    }
    let tags = text.map(tags).unwrap_or_default();
    let matched = rules.classes.iter().find(|c| {
        c.application_name.as_deref().is_none_or(|a| Some(a) == application_name)
            && c.tag.as_ref().is_none_or(|(k, v)| tags.iter().any(|(tk, tv)| tk == k && tv == v))
    });
    match matched.or(rules.default.as_ref()) {
        Some(c) => Verdict::Class(c.clone()),
        None => Verdict::Pass,
    }
}

/// Active transactions per class on this router.
pub type Active = Arc<Mutex<HashMap<Arc<str>, usize>>>;

/// One active transaction of a class; dropping it ends it.
pub struct Slot {
    active: Active,
    name: Arc<str>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut m = self.active.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = m.get_mut(&self.name) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.name);
            }
        }
    }
}

/// Takes a slot of `class`; `false` with it when the class was already at
/// its budget (the caller refuses or warns).
pub fn take(active: &Active, class: &Class) -> (Slot, bool) {
    let mut m = active.lock().unwrap_or_else(|p| p.into_inner());
    let n = m.entry(class.name.clone()).or_insert(0);
    let within = *n < class.max_active;
    *n += 1;
    (Slot { active: active.clone(), name: class.name.clone() }, within)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn rules() -> Rules {
        parse(&json!({
            "mode": "enforce",
            "classes": [
                { "name": "reports", "application_name": "metabase", "max_active": 2 },
                { "name": "export", "tag": { "key": "route", "value": "/export" }, "max_active": 1 },
            ],
            "default": { "max_active": 3 },
            "deny": [statement_hash(b"SELECT * FROM events ORDER BY random()")],
        }))
        .unwrap()
    }

    #[test]
    fn sqlcommenter_tags_at_either_end() {
        let q = b"/* route='%2Fexport',controller='users' */ SELECT 1";
        assert_eq!(tags(q), vec![("route".into(), "/export".into()), ("controller".into(), "users".into())]);
        assert_eq!(tags(b"SELECT 1 /*route='%2Fexport'*/;\n"), vec![("route".into(), "/export".into())]);
        assert!(tags(b"SELECT '/*x=''y''*/' AS a").is_empty(), "inside a literal: not at the end");
        assert!(tags(b"SELECT 1").is_empty());
    }

    #[test]
    fn ddl_is_found_by_its_first_keyword() {
        assert!(is_ddl(b"  /* m */ -- c\nalter table t add column x int"));
        assert!(is_ddl(b"CREATE INDEX CONCURRENTLY i ON t (x)"));
        assert!(!is_ddl(b"SELECT 'CREATE'"));
        assert!(!is_ddl(b"WITH x AS (SELECT 1) SELECT * FROM x"));
    }

    #[test]
    fn hashes_ignore_comments_and_spacing() {
        let h = statement_hash(b"SELECT * FROM events ORDER BY random()");
        assert_eq!(h.len(), 16);
        assert_eq!(statement_hash(b"/* route='x' */  SELECT *\n  FROM events ORDER BY random() /*a='b'*/"), h);
        assert_ne!(statement_hash(b"SELECT * FROM events ORDER BY id"), h);
        // The control plane computes the same value (backend tests use it).
        assert_eq!(statement_hash(b"SELECT 1"), "e004ebd5b5532a4b");
    }

    #[test]
    fn classes_deny_default_and_exemptions() {
        let r = rules();
        let class = |app: Option<&str>, q: &[u8]| match check(&r, app, Some(q)) {
            Verdict::Class(c) => c.name.to_string(),
            other => format!("{other:?}"),
        };
        assert_eq!(class(Some("metabase"), b"SELECT 1"), "reports");
        assert_eq!(class(Some("web"), b"SELECT 1 /*route='%2Fexport'*/"), "export");
        assert_eq!(class(Some("web"), b"SELECT 1"), "default");
        assert_ne!(
            check(&r, None, Some(b"select *  from events order by random()".as_slice())),
            Verdict::Deny,
            "case matters"
        );
        assert_eq!(check(&r, None, Some(b"SELECT * FROM events  ORDER BY random()".as_slice())), Verdict::Deny);
        assert_eq!(check(&r, Some("metabase"), Some(b"DROP TABLE t".as_slice())), Verdict::Pass);
        assert_eq!(class(Some("metabase"), b""), "reports");
        assert_eq!(check(&Rules { default: None, ..r.clone() }, Some("web"), None), Verdict::Pass);
    }

    #[test]
    fn budgets_count_active_transactions() {
        let active = Active::default();
        let r = rules();
        let export = r.classes[1].clone();
        let (first, ok) = take(&active, &export);
        assert!(ok);
        let (second, ok) = take(&active, &export);
        assert!(!ok, "max_active 1");
        drop(second);
        drop(first);
        assert!(active.lock().unwrap().is_empty());
        assert!(take(&active, &export).1);
    }

    #[test]
    fn bad_blocks_are_refused() {
        for bad in [
            json!({ "mode": "strict" }),
            json!({ "classes": [{ "name": "Bad Name", "application_name": "x", "max_active": 1 }] }),
            json!({ "classes": [{ "name": "x", "max_active": 1 }] }),
            json!({ "classes": [{ "name": "x", "application_name": "a", "max_active": 0 }] }),
            json!({ "deny": ["not-a-hash"] }),
            json!({ "extra": 1 }),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
        assert!(parse(&json!({})).is_ok());
    }
}
