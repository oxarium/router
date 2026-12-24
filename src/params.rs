//! Session parameters.
//!
//! In transaction mode a client's connection-level settings must follow it
//! from one server connection to the next. The tracked set is fixed by
//! `database.md`. A client's wanted values start as the role's defaults
//! (from a fresh server connection) overlaid with its startup parameters,
//! and follow every `ParameterStatus` the server reports while the client
//! is attached. When a client attaches to a server connection whose values
//! differ, one `SELECT pg_catalog.set_config(...)` statement fixes them.

/// Canonical names of the tracked parameters.
pub const TRACKED: [&str; 7] = [
    "application_name",
    "client_encoding",
    "DateStyle",
    "TimeZone",
    "IntervalStyle",
    "standard_conforming_strings",
    "search_path",
];

/// Canonical name of a tracked parameter (GUC names are case-insensitive).
pub fn tracked_name(name: &str) -> Option<&'static str> {
    TRACKED.iter().copied().find(|t| t.eq_ignore_ascii_case(name))
}

/// Startup parameters that are accepted and ignored in every mode.
/// `extra_float_digits`: drivers (JDBC, sqlx) send it to get exact floats,
/// which Postgres 12+ always produces for any positive value.
pub fn ignored_startup(name: &str) -> bool {
    name.eq_ignore_ascii_case("extra_float_digits")
}

/// A small name → value map (Postgres reports ~16 parameters). The tracked ones have a place each:
/// they are compared at every transaction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParamMap {
    /// In the order of [`TRACKED`].
    tracked: Box<[Option<Box<str>>; TRACKED.len()]>,
    others: Vec<(Box<str>, Box<str>)>,
}

/// The place of a tracked parameter, by its canonical name.
fn place(name: &str) -> Option<usize> {
    TRACKED.iter().position(|t| *t == name)
}

impl ParamMap {
    pub fn get(&self, name: &str) -> Option<&str> {
        match place(name) {
            Some(i) => self.tracked[i].as_deref(),
            None => self.others.iter().find(|(k, _)| &**k == name).map(|(_, v)| &**v),
        }
    }

    pub fn set(&mut self, name: &str, value: &str) {
        if self.get(name) == Some(value) {
            return;
        }
        match place(name) {
            Some(i) => self.tracked[i] = Some(value.into()),
            None => match self.others.iter_mut().find(|(k, _)| &**k == name) {
                Some((_, v)) => *v = value.into(),
                None => self.others.push((name.into(), value.into())),
            },
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        let tracked = TRACKED.iter().zip(self.tracked.iter()).filter_map(|(k, v)| Some((*k, v.as_deref()?)));
        tracked.chain(self.others.iter().map(|(k, v)| (&**k, &**v)))
    }

    pub fn len(&self) -> usize {
        self.iter().count()
    }

    /// What the names and values take.
    pub fn bytes(&self) -> usize {
        self.iter().map(|(k, v)| k.len() + v.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Quotes `value` as a dollar-quoted literal (`$oxr$...$oxr$`). There is no
/// escape processing, so it reads the same whatever
/// `standard_conforming_strings` is, and `$` is never part of a multibyte
/// character in any client encoding (unlike `\` in SJIS or BIG5). The tag
/// is chosen so that its first occurrence after the value is the closing
/// one. `None` if the value contains NUL.
pub fn quote_literal(value: &str) -> Option<String> {
    if value.contains('\0') {
        return None;
    }
    let mut n = 0u32;
    loop {
        let tag = if n == 0 { "$oxr$".to_owned() } else { format!("$oxr{n}$") };
        let mut out = String::with_capacity(value.len() + 2 * tag.len());
        out.push_str(&tag);
        out.push_str(value);
        let closing_at = out.len();
        out.push_str(&tag);
        if out[tag.len()..].find(&tag) == Some(closing_at - tag.len()) {
            return Some(out);
        }
        n += 1;
    }
}

/// Builds the statement that makes a server connection's tracked values
/// (`server`) match the client's (`wanted`). `None` when nothing differs.
pub fn sync_statement(wanted: &ParamMap, server: &ParamMap) -> Option<String> {
    let mut calls = Vec::new();
    for (i, name) in TRACKED.iter().enumerate() {
        let Some(want) = &wanted.tracked[i] else { continue };
        if server.tracked[i].as_ref() == Some(want) {
            continue;
        }
        if let Some(lit) = quote_literal(want) {
            calls.push(format!("pg_catalog.set_config('{name}', {lit}, false)"));
        }
    }
    if calls.is_empty() { None } else { Some(format!("SELECT {}", calls.join(", "))) }
}

/// Builds a `set_config` statement for arbitrary startup parameters
/// (session mode). Names must look like GUC names.
pub fn set_statement(params: &[(String, String)]) -> Result<Option<String>, String> {
    let mut calls = Vec::new();
    for (name, value) in params {
        let valid = !name.is_empty()
            && name.len() <= 63
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
            && !name.as_bytes()[0].is_ascii_digit();
        if !valid {
            return Err(format!("invalid startup parameter name \"{}\"", name.escape_default()));
        }
        let lit = quote_literal(value).ok_or_else(|| "startup parameter value contains NUL".to_owned())?;
        // The name was validated above: plain quotes are safe.
        calls.push(format!("pg_catalog.set_config('{name}', {lit}, false)"));
    }
    Ok(if calls.is_empty() { None } else { Some(format!("SELECT {}", calls.join(", "))) })
}

/// Splits a startup `options` string (`-c name=value`, `--name=value`;
/// backslash escapes a space) into parameters.
pub fn parse_options(options: &str) -> Result<Vec<(String, String)>, String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut chars = options.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    word.push(n);
                }
            }
            c if c.is_ascii_whitespace() => {
                if !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
            }
            c => word.push(c),
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    let mut out = Vec::new();
    let mut it = words.into_iter();
    while let Some(w) = it.next() {
        let setting = if w == "-c" {
            it.next().ok_or_else(|| "options: -c needs a setting".to_owned())?
        } else if let Some(rest) = w.strip_prefix("-c") {
            rest.to_owned()
        } else if let Some(rest) = w.strip_prefix("--") {
            rest.to_owned()
        } else {
            return Err("options: only -c name=value and --name=value are supported".to_owned());
        };
        let (name, value) = setting.split_once('=').ok_or_else(|| "options: expected name=value".to_owned())?;
        out.push((name.replace('-', "_"), value.to_owned()));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracked_names_are_case_insensitive() {
        assert_eq!(tracked_name("timezone"), Some("TimeZone"));
        assert_eq!(tracked_name("DATESTYLE"), Some("DateStyle"));
        assert_eq!(tracked_name("work_mem"), None);
    }

    #[test]
    fn quoting() {
        assert_eq!(quote_literal("plain").unwrap(), "$oxr$plain$oxr$");
        assert_eq!(quote_literal("it's").unwrap(), "$oxr$it's$oxr$");
        assert_eq!(quote_literal("a\\b").unwrap(), "$oxr$a\\b$oxr$");
        assert_eq!(quote_literal("x'); DROP TABLE t; --").unwrap(), "$oxr$x'); DROP TABLE t; --$oxr$");
        // Values that contain or end in a prefix of the tag get another tag.
        assert_eq!(quote_literal("a$oxr$b").unwrap(), "$oxr1$a$oxr$b$oxr1$");
        assert_eq!(quote_literal("a$oxr").unwrap(), "$oxr1$a$oxr$oxr1$");
        assert_eq!(quote_literal("$").unwrap(), "$oxr$$$oxr$");
        assert_eq!(quote_literal("").unwrap(), "$oxr$$oxr$");
        assert!(quote_literal("a\0b").is_none());
    }

    proptest::proptest! {
        /// The literal always closes exactly at its end.
        #[test]
        fn dollar_quoting_closes_at_the_end(value in "[a-z$0-9'\\\\]{0,24}") {
            let lit = quote_literal(&value).unwrap();
            let tag_len = lit[1..].find('$').unwrap() + 2;
            let tag = &lit[..tag_len];
            proptest::prop_assert_eq!(&lit[tag_len..lit.len() - tag_len], value.as_str());
            proptest::prop_assert_eq!(lit[tag_len..].find(tag), Some(lit.len() - 2 * tag_len));
        }
    }

    #[test]
    fn sync_only_what_differs() {
        let mut wanted = ParamMap::default();
        wanted.set("application_name", "psql");
        wanted.set("TimeZone", "UTC");
        wanted.set("search_path", "\"$user\", public");
        let mut server = ParamMap::default();
        server.set("application_name", "");
        server.set("TimeZone", "UTC");
        server.set("server_version", "18.1");
        let sql = sync_statement(&wanted, &server).unwrap();
        assert_eq!(
            sql,
            "SELECT pg_catalog.set_config('application_name', $oxr$psql$oxr$, false), \
             pg_catalog.set_config('search_path', $oxr$\"$user\", public$oxr$, false)"
        );
        server.set("application_name", "psql");
        server.set("search_path", "\"$user\", public");
        assert_eq!(sync_statement(&wanted, &server), None);
    }

    #[test]
    fn options_parsing() {
        assert_eq!(
            parse_options("-c search_path=app -c statement_timeout=5s --lock-timeout=1s").unwrap(),
            vec![
                ("search_path".to_owned(), "app".to_owned()),
                ("statement_timeout".to_owned(), "5s".to_owned()),
                ("lock_timeout".to_owned(), "1s".to_owned()),
            ]
        );
        assert_eq!(
            parse_options("-capplication_name=a\\ b").unwrap(),
            vec![("application_name".to_owned(), "a b".to_owned())]
        );
        assert!(parse_options("-c").is_err());
        assert!(parse_options("-B 100").is_err());
        assert!(parse_options("-c novalue").is_err());
        assert!(parse_options("").unwrap().is_empty());
        // Empty names parse (and are refused later), never loop
        // (cf. PgBouncer CVE-2026-107349).
        assert_eq!(parse_options("-c=").unwrap(), vec![(String::new(), String::new())]);
        assert!(set_statement(&parse_options("-c= --=x").unwrap()).is_err());
    }

    proptest::proptest! {
        #[test]
        fn options_parser_terminates(s in "[-c= a-z\\\\]{0,40}") {
            let _ = parse_options(&s);
        }
    }

    #[test]
    fn set_statement_validates_names() {
        assert!(set_statement(&[("x; drop".to_owned(), "1".to_owned())]).is_err());
        assert_eq!(
            set_statement(&[("statement_timeout".to_owned(), "5s".to_owned())]).unwrap().unwrap(),
            "SELECT pg_catalog.set_config('statement_timeout', $oxr$5s$oxr$, false)"
        );
        assert_eq!(set_statement(&[]).unwrap(), None);
    }

    #[test]
    fn param_map() {
        let mut m = ParamMap::default();
        m.set("a", "1");
        m.set("a", "2");
        m.set("b", "3");
        assert_eq!(m.get("a"), Some("2"));
        assert_eq!(m.len(), 2);
        assert_eq!(m.iter().count(), 2);
    }
}
