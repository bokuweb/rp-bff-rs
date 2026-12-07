//! A stateful model test of the login flow, through the public router and
//! the fake OP of `tests/common`.
//!
//! Random sequences of operations run against two honest browsers and one
//! attacker browser, in both storage modes. A small model says what must
//! happen after each operation: which status the callback answers with, which
//! login cookies each jar holds, and whose `sub` a protected route sees. The
//! model knows nothing of cookies, stores or sealing; it knows the rules a
//! user can see:
//!
//! - a login finishes once, in the browser that started it, and logs that
//!   browser in as the account that authenticated at the OP;
//! - a browser keeps at most three unfinished logins; starting a fourth drops
//!   the oldest;
//! - a callback URL opened anywhere else, or replayed, or with a login cookie
//!   copied from another login, finishes nothing and changes nothing;
//! - a cookie planted under a lookalike name (what a sibling subdomain can
//!   set) is not a cookie the RP reads;
//! - a login that asked for `prompt=login` or a `max_age` finishes only if the
//!   OP's `auth_time` shows the user authenticated as asked, and never if it is
//!   in the future; a refused callback ends that login for good (the code is
//!   spent, a retry gets the same 400) but leaves its cookie where it was;
//! - a cross-origin logout does nothing; a same-origin one ends that
//!   browser's session. A copy of a session cookie, taken when the login
//!   finished and tried after every operation, dies with its session in store
//!   mode (by logout, or by that browser logging in again); in cookie mode it
//!   works until it expires (docs/sessions.md).

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::*;
use proptest::{prelude::*, test_runner::FileFailurePersistence};

const ACCOUNTS: [&str; 3] = ["victim-0", "victim-1", "attacker"];

/// (what the query says, where the model says the browser lands). Hostile
/// targets land on `/`; plain paths land where they say, non-ASCII bytes
/// percent-encoded.
const RETURN_TOS: &[(Option<&str>, &str)] = &[
    (None, "/"),
    (Some("/dash"), "/dash"),
    (Some("/a/b?x=1&y=2#frag"), "/a/b?x=1&y=2#frag"),
    (Some("/記事/1?q=あ"), "/%E8%A8%98%E4%BA%8B/1?q=%E3%81%82"),
    (Some("/%0d%0aSet-Cookie:x=1"), "/%0d%0aSet-Cookie:x=1"),
    (Some("//evil.example"), "/"),
    (Some("/\\evil.example"), "/"),
    (Some("https://evil.example/x"), "/"),
    (Some("javascript:alert(1)"), "/"),
    (Some("evil.example"), "/"),
];

/// What a login asks for, as `/auth/login`'s query, and what the model makes
/// of it. The model reads the parameters the way the docs say: each counts
/// when given once and valid, and is dropped alone when not.
struct Ask {
    query: &'static [(&'static str, &'static str)],
    /// `prompt=login` was asked for and counted.
    prompt_login: bool,
    /// A `max_age` was asked for and counted, in seconds.
    max_age: Option<u64>,
}

const ASKS: &[Ask] = &[
    Ask {
        query: &[],
        prompt_login: false,
        max_age: None,
    },
    Ask {
        query: &[("prompt", "consent")],
        prompt_login: false,
        max_age: None,
    },
    Ask {
        query: &[("prompt", "login")],
        prompt_login: true,
        max_age: None,
    },
    Ask {
        query: &[("prompt", "login"), ("max_age", "3600")],
        prompt_login: true,
        max_age: Some(3600),
    },
    Ask {
        query: &[("max_age", "0")],
        prompt_login: false,
        max_age: Some(0),
    },
    Ask {
        query: &[("max_age", "60")],
        prompt_login: false,
        max_age: Some(60),
    },
    Ask {
        query: &[("max_age", "86400")],
        prompt_login: false,
        max_age: Some(86_400),
    },
    // Dropped, each alone: a login that asks for nothing.
    Ask {
        query: &[("prompt", "none")],
        prompt_login: false,
        max_age: None,
    },
    Ask {
        query: &[("max_age", "-1")],
        prompt_login: false,
        max_age: None,
    },
    Ask {
        query: &[("max_age", "99999999999")],
        prompt_login: false,
        max_age: None,
    },
    Ask {
        query: &[("prompt", "login"), ("prompt", "consent")],
        prompt_login: false,
        max_age: None,
    },
    Ask {
        query: &[("max_age", "5"), ("max_age", "6")],
        prompt_login: false,
        max_age: None,
    },
    // One is dropped, the other kept.
    Ask {
        query: &[("prompt", "none"), ("max_age", "60")],
        prompt_login: false,
        max_age: Some(60),
    },
    Ask {
        query: &[("prompt", "login"), ("max_age", "1e3")],
        prompt_login: true,
        max_age: None,
    },
];

/// How long ago the OP says the user authenticated, in seconds: not at all,
/// long enough ago to fail a `max_age` of a minute but not of an hour, past a
/// day, and in the future. `None` is no `auth_time` at all. The values keep
/// minutes between them and the 30 s the callback allows, so a slow machine
/// does not move one across a limit.
const AUTH_AGES: &[Option<i64>] = &[None, Some(0), Some(120), Some(100_000), Some(-300)];
/// What `finish` uses when the op does not say.
const FRESH: usize = 1;

impl Ask {
    /// Whether the callback finishes the login, given the `auth_time` the OP
    /// reports (seconds ago, negative for the future).
    fn accepts(&self, ago: Option<i64>) -> bool {
        const SKEW: i64 = 30;
        if ago.is_some_and(|a| a < -SKEW) {
            return false;
        }
        if !self.prompt_login && self.max_age.is_none() {
            return true;
        }
        let Some(ago) = ago else { return false };
        // The user must have authenticated after the login began, to within
        // the skew: a login here takes far less than the 90 s between.
        let after_start = ago <= SKEW;
        let within_age = self
            .max_age
            .is_none_or(|age| ago <= i64::try_from(age).unwrap() + SKEW);
        (!self.prompt_login || after_start) && within_age
    }
}

/// Headers a browser sends with a logout that is not from the app's own
/// origin (or, for the last, that says nothing about where it is from).
const FOREIGN_LOGOUTS: &[&[(&str, &str)]] = &[
    &[
        ("origin", "https://evil.app.example"),
        ("sec-fetch-site", "same-site"),
    ],
    &[
        ("origin", "https://evil.example"),
        ("sec-fetch-site", "cross-site"),
    ],
    &[("origin", "https://evil.app.example")],
    &[("origin", "null")],
    &[],
];

#[derive(Clone, Debug)]
enum Op {
    /// A browser opens `/auth/login` and follows to the OP.
    Start {
        who: usize,
        return_to: usize,
        ask: usize,
    },
    /// The owner's browser finishes a login that the model says is open, the
    /// OP reporting `AUTH_AGES[auth]`.
    Finish { pick: usize, big: bool, auth: usize },
    /// The owner's browser opens any callback URL it was ever given.
    FinishAny { pick: usize },
    /// A finished login's callback is replayed with the cookies the browser
    /// held before it finished (a response that was lost, a back button).
    Replay { pick: usize },
    /// Another browser opens the callback URL. With `plant`, the owner's
    /// login cookie is first planted in it under lookalike names.
    Misdeliver { pick: usize, to: usize, plant: bool },
    /// A browser with no cookies of its own holds a forged login cookie
    /// under the exact name of a login, and opens its callback.
    Forge {
        pick: usize,
        other: usize,
        kind: usize,
    },
    /// The session cookies of one browser, planted in another under
    /// lookalike names.
    PlantSession { from: usize, to: usize },
    /// `variant` 0 is the app's own page; the rest are not.
    Logout { who: usize, variant: usize },
    /// Four logins in a row from one browser, which has room for three.
    Burst { who: usize, return_to: usize },
}

fn ask() -> impl Strategy<Value = usize> {
    // Most logins ask for nothing, as most do.
    prop_oneof![3 => Just(0), 4 => 1..ASKS.len()]
}

fn op() -> impl Strategy<Value = Op> {
    let who = 0..3usize;
    prop_oneof![
        4 => (who.clone(), 0..RETURN_TOS.len(), ask())
            .prop_map(|(who, return_to, ask)| Op::Start { who, return_to, ask }),
        2 => (who.clone(), 0..RETURN_TOS.len()).prop_map(|(who, return_to)| Op::Burst { who, return_to }),
        5 => (any::<usize>(), any::<bool>(), 0..AUTH_AGES.len())
            .prop_map(|(pick, big, auth)| Op::Finish { pick, big, auth }),
        1 => any::<usize>().prop_map(|pick| Op::FinishAny { pick }),
        1 => any::<usize>().prop_map(|pick| Op::Replay { pick }),
        2 => (any::<usize>(), 1..3usize, any::<bool>()).prop_map(|(pick, to, plant)| Op::Misdeliver { pick, to, plant }),
        1 => (any::<usize>(), any::<usize>(), 0..3usize).prop_map(|(pick, other, kind)| Op::Forge { pick, other, kind }),
        1 => (who.clone(), who.clone()).prop_map(|(from, to)| Op::PlantSession { from, to }),
        3 => (who.clone(), 0..=FOREIGN_LOGOUTS.len()).prop_map(|(who, variant)| Op::Logout { who, variant }),
    ]
}

struct Login {
    owner: usize,
    callback: String,
    cookie: (String, String),
    lands_at: &'static str,
    finished: bool,
    /// What it asked for: an index into `ASKS`.
    ask: usize,
    /// A callback refused it. Its cookie is still in the jar, but the code is
    /// spent and the login is gone.
    refused: bool,
    /// The owner's browser as it was just before the login finished.
    before_finish: Option<Browser>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
struct Session {
    account: usize,
    /// Which login made it; two sessions of one account are not one.
    id: usize,
}

/// A copy of a browser's session cookies, taken when its login finished.
struct Stolen {
    cookies: Vec<(String, String)>,
    session: Session,
}

struct World {
    rp: Rp,
    mode: Mode,
    browsers: Vec<Browser>,
    logins: Vec<Login>,
    /// Per browser, the unfinished logins whose cookie it holds, oldest first.
    held: Vec<Vec<usize>>,
    session: Vec<Option<Session>>,
    stolen: Vec<Stolen>,
    /// A browser with no cookies of its own, for copies and forgeries.
    /// Building a client is slow; its jar is cleared for each use instead.
    stranger: Browser,
}

fn pick<T>(items: &[T], at: usize) -> Option<&T> {
    (!items.is_empty()).then(|| &items[at % items.len()])
}

impl World {
    async fn new(mode: Mode) -> Self {
        Self {
            rp: Rp::start(Opts {
                session_ttl: Some(Duration::from_secs(3600)),
                ..Opts::mode(mode)
            })
            .await,
            mode,
            browsers: (0..3).map(|_| Browser::new()).collect(),
            logins: vec![],
            held: vec![vec![]; 3],
            session: vec![None; 3],
            stolen: vec![],
            stranger: Browser::new(),
        }
    }

    fn stranger(&self) -> Browser {
        let mut b = self.stranger.clone();
        b.jar.clear();
        b
    }

    fn open_logins(&self) -> Vec<usize> {
        (0..self.logins.len())
            .filter(|&i| {
                let l = &self.logins[i];
                !l.finished && !l.refused && self.held[l.owner].contains(&i)
            })
            .collect()
    }

    async fn run(&mut self, op: &Op) {
        let rp = &self.rp;
        match *op {
            Op::Start {
                who,
                return_to,
                ask,
            } => self.start(who, return_to, ask).await,
            Op::Burst { who, return_to } => {
                for _ in 0..4 {
                    self.start(who, return_to, 0).await;
                }
            }
            Op::Finish {
                pick: at,
                big,
                auth,
            } => {
                let open = self.open_logins();
                if let Some(&id) = pick(&open, at) {
                    self.finish(id, big, auth).await;
                }
            }
            Op::FinishAny { pick: at } => {
                if !self.logins.is_empty() {
                    self.finish(at % self.logins.len(), false, FRESH).await;
                }
            }
            Op::Replay { pick: at } => {
                let done: Vec<_> = (0..self.logins.len())
                    .filter(|&i| self.logins[i].finished)
                    .collect();
                if let Some(&id) = pick(&done, at) {
                    let login = &self.logins[id];
                    let mut old = login.before_finish.clone().unwrap();
                    let resp = old.get(&login.callback).await;
                    assert_generic_400(&resp);
                }
            }
            Op::Misdeliver {
                pick: at,
                to,
                plant,
            } => {
                if let Some(login) = pick(&self.logins, at) {
                    let to = (login.owner + to) % 3;
                    if plant {
                        let (name, value) = &login.cookie;
                        for twin in encoded_twins(name) {
                            self.browsers[to].set_cookie(&rp.base, &twin, value);
                        }
                    }
                    let resp = self.browsers[to].get(&login.callback).await;
                    assert_generic_400(&resp);
                }
            }
            Op::Forge {
                pick: at,
                other,
                kind,
            } => {
                if let Some(login) = pick(&self.logins, at) {
                    let state = query(&login.callback)["state"].clone();
                    let value = match (kind, pick(&self.logins, other)) {
                        // Another login's own cookie, under this login's name.
                        (0, Some(o)) if o.cookie != login.cookie => o.cookie.1.clone(),
                        // Only what the callback URL tells.
                        (1, _) => state.clone(),
                        _ => format!("{state}.{}.{}", "A".repeat(43), u64::MAX),
                    };
                    let mut forger = self.stranger();
                    forger.set_cookie(&rp.base, &login.cookie.0, &value);
                    assert_generic_400(&forger.get(&login.callback).await);
                    assert_eq!(
                        forger.get(&rp.url("/me")).await.status,
                        StatusCode::UNAUTHORIZED
                    );
                }
            }
            Op::PlantSession { from, to } => {
                let cookies = self.session_cookies(from);
                for (name, value) in cookies {
                    for twin in encoded_twins(&name) {
                        self.browsers[to].set_cookie(&rp.base, &twin, &value);
                    }
                }
            }
            Op::Logout { who, variant } => {
                let url = rp.url("/auth/logout");
                match FOREIGN_LOGOUTS.get(variant) {
                    None => {
                        let resp = self.browsers[who].submit(&url).await;
                        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
                        assert!(
                            resp.location().starts_with(&rp.op.issuer),
                            "{}",
                            resp.location()
                        );
                        self.session[who] = None;
                    }
                    Some(headers) => {
                        let resp = self.browsers[who].post_with(&url, headers).await;
                        assert_eq!(resp.status, StatusCode::FORBIDDEN, "{headers:?}");
                        assert_eq!(resp.set_cookies(), Vec::<String>::new(), "{headers:?}");
                        assert_eq!(resp.headers["cache-control"], "no-store");
                    }
                }
            }
        }
    }

    async fn start(&mut self, who: usize, return_to: usize, ask: usize) {
        let (query, lands_at) = RETURN_TOS[return_to];
        let mut params: Vec<(&str, &str)> = query.map(|r| ("return_to", r)).into_iter().collect();
        params.extend(ASKS[ask].query);
        let url = self.rp.login_url_with(&params);
        let (login, callback) = self.rp.begin_at(&mut self.browsers[who], &url).await;
        let id = self.logins.len();
        self.logins.push(Login {
            owner: who,
            callback,
            cookie: login_cookie(&login),
            lands_at,
            finished: false,
            ask,
            refused: false,
            before_finish: None,
        });
        // A new login keeps the two newest of the browser's open ones.
        let held = &mut self.held[who];
        if held.len() >= 3 {
            held.drain(..held.len() - 2);
        }
        held.push(id);
    }

    /// The exact-name session cookies a browser holds.
    fn session_cookies(&self, who: usize) -> Vec<(String, String)> {
        self.browsers[who]
            .cookies(&self.rp.base)
            .into_iter()
            .filter(|(name, _)| name.starts_with(SESSION_COOKIE_PREFIX))
            .collect()
    }

    async fn finish(&mut self, id: usize, big: bool, auth: usize) {
        let login = &self.logins[id];
        let owner = login.owner;
        let open = !login.finished && !login.refused && self.held[owner].contains(&id);
        let ago = AUTH_AGES[auth];
        self.rp.op.set(|b| {
            b.sub = ACCOUNTS[owner].to_owned();
            b.id_token_padding = if big { 3000 } else { 0 };
            b.auth_time = ago.map_or(AuthTime::Omit, AuthTime::SecondsAgo);
        });
        let before = self.browsers[owner].clone();
        let resp = self.browsers[owner].get(&login.callback).await;
        if !open {
            assert_generic_400(&resp);
            return;
        }
        if !ASKS[login.ask].accepts(ago) {
            // Refused after the exchange: the same 400, no session, and the
            // cookie is not touched (nothing was set on the way).
            assert_generic_400(&resp);
            assert_eq!(
                resp.set_cookies(),
                Vec::<String>::new(),
                "{ago:?} for {:?}",
                ASKS[login.ask].query
            );
            self.logins[id].refused = true;
            return;
        }
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
        assert_eq!(resp.location(), login.lands_at);
        self.held[owner].retain(|&l| l != id);
        let session = Session { account: owner, id };
        self.session[owner] = Some(session);
        let cookies = self.session_cookies(owner);
        self.stolen.push(Stolen { cookies, session });
        let login = &mut self.logins[id];
        login.finished = true;
        login.before_finish = Some(before);
    }

    async fn expect_me(&self, b: &mut Browser, expected: Option<Session>, what: &str) {
        let resp = b.get(&self.rp.url("/me")).await;
        match expected {
            Some(s) => {
                assert_eq!(resp.status, StatusCode::OK, "{what}: {}", resp.body);
                assert_eq!(
                    resp.body,
                    format!("hello {}", ACCOUNTS[s.account]),
                    "{what}"
                );
            }
            None => assert_eq!(
                resp.status,
                StatusCode::UNAUTHORIZED,
                "{what}: {}",
                resp.body
            ),
        }
    }

    /// After every operation: each browser is logged in as the model says,
    /// holds the login cookies the model says, and every copy of a session
    /// works exactly as long as the model says.
    async fn check(&mut self) {
        for (i, copy) in self.stolen.iter().enumerate() {
            let mut thief = self.stranger();
            for (name, value) in &copy.cookies {
                thief.set_cookie(&self.rp.base, name, value);
            }
            let alive = match self.mode {
                // Ended by logout, or by a later login of that browser.
                Mode::Store => self.session.contains(&Some(copy.session)),
                // Stateless: good until it expires.
                Mode::Cookie => true,
            };
            let expected = alive.then_some(copy.session);
            self.expect_me(
                &mut thief,
                expected,
                &format!("copy {i} of {:?}", copy.session),
            )
            .await;
        }
        for who in 0..3 {
            let expected = self.session[who];
            let mut b = self.browsers[who].clone();
            self.expect_me(&mut b, expected, &format!("browser {who}"))
                .await;

            let mut held: Vec<_> = self.held[who]
                .iter()
                .map(|&l| self.logins[l].cookie.0.clone())
                .collect();
            held.sort();
            let in_jar: Vec<_> = self.browsers[who]
                .cookies(&self.rp.base)
                .into_iter()
                .filter(|(name, _)| name.starts_with(LOGIN_COOKIE_PREFIX))
                .map(|(name, _)| name)
                .collect();
            // Finished logins' cookies are gone; a login nobody can finish
            // any more (dropped by a newer login) is gone too.
            assert_eq!(in_jar, held, "login cookies of browser {who}");
            if expected.is_none() {
                assert_eq!(
                    self.session_cookies(who),
                    vec![],
                    "session cookies of browser {who}"
                );
            }
        }
    }
}

async fn play(mode: Mode, ops: &[Op]) {
    let mut world = World::new(mode).await;
    for op in ops {
        world.run(op).await;
        world.check().await;
    }
}

fn run_case(mode: Mode, ops: Vec<Op>) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(play(mode, &ops));
}

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|c| c.parse().ok())
            .unwrap_or(150),
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(
            "tests/flow_model.proptest-regressions",
        ))),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn store_mode_follows_the_model(ops in proptest::collection::vec(op(), 1..=12)) {
        run_case(Mode::Store, ops);
    }

    #[test]
    fn cookie_mode_follows_the_model(ops in proptest::collection::vec(op(), 1..=12)) {
        run_case(Mode::Cookie, ops);
    }
}
