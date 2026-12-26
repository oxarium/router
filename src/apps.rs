//! The apps that share one database instance (apps.md "Database router").
//!
//! A client of such an app says the user, the password and the database of its compose file, so
//! two apps may both be `postgres` with the password `postgres`. What tells them apart is the
//! address they connect from, and an address says who is there only while nobody else can have
//! it. The routes may be older than the last change on a node, so before an address is trusted
//! that node's agent is asked whether the instance still has it. After an instance has left an
//! address the agent gives it to no other one for 60 s: an answer is used for less than that.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use http::Method;
use serde::Deserialize;
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::router::Router;
use crate::routes::{self, RouteError, WakeTarget};

/// How long an agent's yes counts without asking again.
const FRESH: Duration = Duration::from_secs(30);
/// How long it counts when the agent cannot be asked, because it is being replaced: still less
/// than an address rests.
const AGENT_AWAY: Duration = Duration::from_secs(50);
/// The agent answers from memory.
const ANSWER_WITHIN: Duration = Duration::from_secs(2);
/// Between two questions about one instance, however many of its clients wait.
const ASK_AGAIN: Duration = Duration::from_millis(250);

/// What the clients of one app say, and the login each of it stands for.
#[derive(Debug)]
pub struct App {
    databases: Vec<AppDatabase>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AppDatabase {
    pub user: String,
    pub database: String,
    #[serde(rename = "ref")]
    pub db_ref: String,
    pub login: String,
}

impl App {
    fn new(all: Vec<AppDatabase>) -> Self {
        // A user and a database that are there twice: nobody can tell which login is meant.
        let once = |d: &AppDatabase| all.iter().filter(|o| o.user == d.user && o.database == d.database).count() == 1;
        Self { databases: all.iter().filter(|d| once(d)).cloned().collect() }
    }

    /// What a client means that says `user` and `database`. A user without this database gets
    /// one that it has: it logs in and only then hears that its database does not exist, as from
    /// Postgres.
    pub fn find(&self, user: &str, database: &str) -> Option<&AppDatabase> {
        let of_user = || self.databases.iter().filter(|d| d.user == user);
        of_user().find(|d| d.database == database).or_else(|| of_user().next())
    }
}

/// An instance of an app, at the address under which [`Apps`] keeps it.
#[derive(Debug)]
pub struct Instance {
    pub app: Arc<App>,
    pub node_id: String,
    /// Where its node's agent says which address it has.
    pub agent: WakeTarget,
    known: Mutex<Known>,
}

/// What the agent said about an instance's address.
#[derive(Debug, Default)]
struct Known {
    /// When the question was sent that got the last yes.
    yes: Option<Instant>,
    /// When the last one ended that got none.
    no: Option<Instant>,
}

impl Known {
    /// What is known without asking; `None`: ask.
    fn answer(&self, now: Instant) -> Option<bool> {
        if self.yes.is_some_and(|t| now.duration_since(t) < FRESH) {
            return Some(true);
        }
        let just_asked = self.no.is_some_and(|t| now.duration_since(t) < ASK_AGAIN);
        just_asked.then(|| self.still(now))
    }

    fn still(&self, now: Instant) -> bool {
        self.yes.is_some_and(|t| now.duration_since(t) < AGENT_AWAY)
    }

    /// Takes the answer to a question sent at `asked` (an error: there was none).
    fn learn(&mut self, asked: Instant, now: Instant, answer: &Result<bool, String>) -> bool {
        match answer {
            Ok(true) => *self = Self { yes: Some(asked), no: None },
            Ok(false) => *self = Self { yes: None, no: Some(now) },
            Err(_) => self.no = Some(now),
        }
        self.still(now)
    }
}

#[derive(Deserialize)]
struct Answer {
    address: IpAddr,
}

impl Instance {
    /// Whether this instance has `address` now. Clients that want to know it at the same time
    /// share one question.
    async fn has(&self, router: &Router, address: IpAddr) -> bool {
        let mut known = self.known.lock().await;
        let asked = Instant::now();
        if let Some(answer) = known.answer(asked) {
            return answer;
        }
        let answer = self.ask(router, address).await;
        if let Err(e) = &answer {
            tracing::debug!(node_id = %self.node_id, error = %e, "the agent did not say which address an instance has");
        }
        known.learn(asked, Instant::now(), &answer)
    }

    async fn ask(&self, router: &Router, address: IpAddr) -> Result<bool, String> {
        let agent = &self.agent;
        let r =
            crate::wake::ask_agent(&router.identity, &self.node_id, agent, Method::GET, None, ANSWER_WITHIN).await?;
        match r.status {
            200 => {
                let answer: Answer = serde_json::from_slice(&r.body).map_err(|_| "invalid answer".to_owned())?;
                Ok(answer.address.to_canonical() == address)
            }
            404 => Ok(false),
            status => Err(format!("HTTP {status}")),
        }
    }
}

/// The apps of a routes snapshot.
#[derive(Debug, Default)]
pub struct Apps {
    /// All of them, also those that have no instance yet.
    count: usize,
    /// Several at one address: the routes still list one that has left it.
    by_address: HashMap<IpAddr, Vec<Arc<Instance>>>,
}

#[derive(Deserialize)]
struct RawApp {
    #[serde(default)]
    instances: Vec<RawInstance>,
    databases: Vec<AppDatabase>,
}

#[derive(Deserialize)]
struct RawInstance {
    address: IpAddr,
    node_id: String,
    url: String,
}

fn parse_app(value: serde_json::Value) -> Result<(App, Vec<RawInstance>), RouteError> {
    let raw: RawApp = serde_json::from_value(value).map_err(|e| RouteError(e.to_string()))?;
    for d in &raw.databases {
        if d.user.is_empty() || d.database.is_empty() || !routes::valid_ref(&d.db_ref) || !routes::is_app_role(&d.login)
        {
            return Err(RouteError("invalid database".to_owned()));
        }
    }
    Ok((App::new(raw.databases), raw.instances))
}

impl Apps {
    /// Reads `apps[]` of the routes. An app, or an instance, that is not valid is left out.
    pub fn parse(values: Vec<serde_json::Value>) -> Self {
        let mut apps = Self::default();
        for value in values {
            let (app, instances) = match parse_app(value) {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!(error = %e, "skipping an invalid app in the routes snapshot");
                    continue;
                }
            };
            apps.count += 1;
            let app = Arc::new(app);
            for i in instances {
                let agent = match routes::parse_agent_url("url", &i.url) {
                    Ok(agent) => agent,
                    Err(e) => {
                        tracing::warn!(error = %e, "skipping an invalid instance of an app in the routes snapshot");
                        continue;
                    }
                };
                let instance = Instance { app: app.clone(), node_id: i.node_id, agent, known: Mutex::default() };
                apps.by_address.entry(i.address.to_canonical()).or_default().push(Arc::new(instance));
            }
        }
        apps
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn at(&self, address: IpAddr) -> &[Arc<Instance>] {
        self.by_address.get(&address).map_or(&[], Vec::as_slice)
    }
}

/// Who connects from an address.
pub enum Visitor {
    /// An instance of this app, and its node says so.
    App(Arc<App>),
    /// No app's, as far as the routes know.
    Unknown,
    /// An app's instance in the routes, but its node says no, or nothing.
    Unconfirmed,
}

/// Finds out who connects from `address`. An app may be faster than its route, and an agent may
/// be on its way back: the client waits for up to `app_hold` for new routes and asks again
/// meanwhile. Without any app in the routes nobody waits.
pub async fn visitor(router: &Router, address: IpAddr) -> Visitor {
    let address = address.to_canonical();
    let deadline = Instant::now() + router.config.app_hold;
    let mut listed = false;
    let search = async {
        let mut changed = router.routes.subscribe();
        loop {
            let snapshot = router.routes.snapshot();
            if snapshot.apps.is_empty() {
                return Visitor::Unknown;
            }
            let here = snapshot.apps.at(address);
            listed = !here.is_empty();
            for instance in here {
                if instance.has(router, address).await {
                    return Visitor::App(instance.app.clone());
                }
            }
            if listed {
                let _ = tokio::time::timeout(ASK_AGAIN, changed.changed()).await;
            } else if changed.changed().await.is_err() {
                return Visitor::Unknown;
            }
        }
    };
    match tokio::time::timeout_at(deadline, search).await {
        Ok(visitor) => visitor,
        Err(_) if listed => {
            tracing::info!(%address, "an app's address was not confirmed by its node");
            Visitor::Unconfirmed
        }
        Err(_) => Visitor::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> serde_json::Value {
        serde_json::json!({
            "instances": [
                { "address": "10.96.7.31", "node_id": "n1", "url": "https://10.90.0.7:8491/node/v1/instances/i1" },
                { "address": "10.96.8.4", "node_id": "n2", "url": "https://10.90.0.8:8491/node/v1/instances/i2" }
            ],
            "databases": [
                { "user": "umami", "database": "umami", "ref": "k3x9p2m7q4r8tz", "login": "a_7hq2m4xk" },
                { "user": "umami", "database": "stats", "ref": "k3x9p2m7q4r8tz", "login": "a_00000001" }
            ]
        })
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn reads_the_contracts_example() {
        let apps = Apps::parse(vec![sample()]);
        assert!(!apps.is_empty());
        let here = apps.at(ip("10.96.7.31"));
        assert_eq!(here.len(), 1);
        assert_eq!((here[0].node_id.as_str(), here[0].agent.path.as_str()), ("n1", "/node/v1/instances/i1"));
        assert_eq!((here[0].agent.host, here[0].agent.port), (ip("10.90.0.7"), 8491));
        assert!(Arc::ptr_eq(&here[0].app, &apps.at(ip("10.96.8.4"))[0].app), "two instances of one app");
        assert!(apps.at(ip("10.96.7.32")).is_empty());

        let app = &here[0].app;
        assert_eq!(app.find("umami", "stats").unwrap().login, "a_00000001");
        assert_eq!(app.find("umami", "umami").unwrap().login, "a_7hq2m4xk");
        assert_eq!(app.find("umami", "other").unwrap().database, "umami", "it logs in, then hears that there is none");
        assert_eq!(app.find("postgres", "umami"), None);
    }

    #[test]
    fn an_app_counts_before_it_has_an_instance() {
        assert!(Apps::parse(Vec::new()).is_empty());
        let mut app = sample();
        app["instances"] = serde_json::json!([]);
        assert!(!Apps::parse(vec![app]).is_empty());
    }

    #[test]
    fn what_is_not_valid_is_left_out_alone() {
        let with = |change: fn(&mut serde_json::Value)| {
            let mut app = sample();
            change(&mut app);
            app
        };
        for bad in [
            // Only an app's own login, never a project's or the platform's.
            with(|a| a["databases"][0]["login"] = "app".into()),
            with(|a| a["databases"][0]["login"] = "platform".into()),
            with(|a| a["databases"][0]["ref"] = "other".into()),
            with(|a| a["databases"][0]["user"] = "".into()),
            with(|a| a["instances"][0]["address"] = "db.example.com".into()),
            serde_json::json!("app"),
        ] {
            let mut good = sample();
            good["instances"][0]["address"] = "10.96.9.9".into();
            let apps = Apps::parse(vec![bad.clone(), good]);
            assert!(apps.at(ip("10.96.7.31")).is_empty(), "{bad}");
            assert_eq!(apps.at(ip("10.96.9.9")).len(), 1, "the next app stays");
        }
        for url in ["http://10.90.0.7:8491/x", "https://node.example.com/x", ""] {
            let mut app = sample();
            app["instances"][0]["url"] = url.into();
            let apps = Apps::parse(vec![app]);
            assert!(apps.at(ip("10.96.7.31")).is_empty(), "{url}");
            assert_eq!(apps.at(ip("10.96.8.4")).len(), 1, "the other instance stays");
        }
    }

    #[test]
    fn a_pair_that_is_there_twice_is_nobodys() {
        let mut app = sample();
        app["databases"][1]["database"] = "umami".into();
        let apps = Apps::parse(vec![app]);
        assert_eq!(apps.at(ip("10.96.7.31"))[0].app.find("umami", "umami"), None);
    }

    #[test]
    fn an_address_in_two_apps_leads_to_both_and_the_node_decides() {
        let apps = Apps::parse(vec![sample(), sample()]);
        assert_eq!(apps.at(ip("10.96.7.31")).len(), 2);
    }

    #[test]
    fn a_yes_counts_for_less_than_an_address_rests() {
        let start = Instant::now();
        let at = |s: f64| start + Duration::from_secs_f64(s);
        let away = || Err("connect: refused".to_owned());
        let mut known = Known::default();
        assert_eq!(known.answer(at(0.0)), None, "nothing is known: ask");
        // The question went out at 0 and the answer took two seconds.
        assert!(known.learn(at(0.0), at(2.0), &Ok(true)));
        assert_eq!(known.answer(at(29.9)), Some(true));
        assert_eq!(known.answer(at(30.0)), None, "30 s after the question, not after the answer");
        // The agent is being replaced: the last yes counts a while longer, and it is asked again
        // four times a second, not for each client.
        assert!(known.learn(at(30.0), at(30.1), &away()));
        assert_eq!(known.answer(at(30.2)), Some(true));
        assert_eq!(known.answer(at(30.4)), None);
        assert!(known.learn(at(49.8), at(49.9), &away()));
        assert!(!known.learn(at(49.9), at(50.0), &away()), "50 s after the last yes nobody is trusted");
        assert_eq!(known.answer(at(50.1)), Some(false));
        assert_eq!(known.answer(at(50.3)), None);
    }

    #[test]
    fn a_no_ends_the_last_yes_at_once() {
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        let mut known = Known::default();
        assert!(known.learn(at(0), at(0), &Ok(true)));
        assert!(!known.learn(at(31), at(31), &Ok(false)));
        assert_eq!(known.answer(at(31)), Some(false));
        assert!(!known.learn(at(32), at(32), &Err("timed out".to_owned())), "the old yes does not come back");
    }
}
