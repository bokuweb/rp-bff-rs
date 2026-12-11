//! Pure pieces of the crate, for the property tests, the fuzz targets and the
//! Lean differential test. Behind the `internals` feature; not a stable API.
//! Each function forwards to the code the crate runs, so what these tools
//! check is that code, not a copy.

use crate::{
    CookieKeys,
    cookie::{self, CookieChange, LoginTicket, Presented},
    flow,
    reauth::{MaxAge, Reauth},
    session::{LoginSecret, LoginState, ReturnTo, UnixMillis},
};

pub const CHUNK_BYTES: usize = cookie::CHUNK_BYTES;
pub const MAX_CHUNKS: usize = cookie::MAX_CHUNKS;
pub const MAX_LOGINS: usize = cookie::MAX_LOGINS;
pub const SESSION_AAD: &str = cookie::SESSION_AAD;
pub const SESSION_COOKIE: &str = cookie::SESSION_COOKIE;
/// `max_age` is refused above this many seconds.
pub const MAX_AGE_CAP_SECS: u32 = MaxAge::CAP_SECS;
/// How far the OP's clock may be from ours, in milliseconds.
pub const AUTH_TIME_SKEW_MS: u64 = flow::AUTH_TIME_SKEW.as_millis() as u64;

/// The HTTP client for every request to the OP, for the TLS probe.
pub fn op_http_client() -> Result<reqwest::Client, reqwest::Error> {
    crate::provider::http_client(&[])
}

/// A cookie change: `Some(value)` sets the cookie, `None` removes it.
pub type Change = (String, Option<String>);

fn changes(changes: Vec<CookieChange>) -> Vec<Change> {
    changes
        .into_iter()
        .map(|c| match c {
            CookieChange::Set { name, value } => (name, Some(value)),
            CookieChange::Remove(name) => (name, None),
        })
        .collect()
}

fn presented(pairs: &[(String, String)]) -> Presented {
    Presented::new(pairs.iter().cloned())
}

/// `ReturnTo::parse`: where a login sends the browser back to.
pub fn return_to(s: &str) -> String {
    ReturnTo::parse(s).into()
}

/// The (name, value) pairs one `Cookie` header value holds, as the axum layer
/// reads them.
pub fn cookie_pairs(header: &[u8]) -> Vec<(String, String)> {
    crate::axum::cookie_pairs(header).collect()
}

/// The login cookie's name for a `state` from a callback query.
pub fn login_cookie_name(state: &str) -> Option<String> {
    cookie::login_cookie_name(state)
}

/// A fresh store-mode login cookie value, as `start_login` makes one.
pub fn new_login_ticket(expires_at: u64) -> String {
    LoginTicket {
        state: LoginState::generate(),
        secret: LoginSecret::generate(),
        expires_at: UnixMillis(expires_at),
    }
    .encode()
}

/// A store-mode login cookie value read back: (state, secret, expires_at).
pub fn parse_login_ticket(value: &str) -> Option<(String, String, u64)> {
    LoginTicket::parse(value).map(|t| {
        (
            t.state.as_str().to_owned(),
            t.secret.as_str().to_owned(),
            t.expires_at.0,
        )
    })
}

/// The AAD a cookie called `name` is sealed under.
pub fn aad(issuer: &str, client_id: &str, name: &str) -> String {
    cookie::aad(issuer, client_id, name)
}

pub fn seal(keys: &CookieKeys, aad: &str, value: &serde_json::Value) -> Option<String> {
    cookie::seal(keys, aad, value).ok()
}

pub fn open(keys: &CookieKeys, aad: &str, sealed: &str) -> Option<serde_json::Value> {
    cookie::open(keys, aad, sealed)
}

/// The chunk cookies for a sealed session, given the cookies the browser
/// sent. `None` when the session needs more than `MAX_CHUNKS` chunks.
pub fn set_session(sealed: &str, sent: &[(String, String)]) -> Option<Vec<Change>> {
    cookie::set_session(sealed, &presented(sent))
        .ok()
        .map(changes)
}

/// The sealed session put back together from the chunk cookies sent.
pub fn join_session(sent: &[(String, String)]) -> Option<String> {
    cookie::join_session(&presented(sent))
}

/// The chunk cookies a logout removes.
pub fn clear_session(sent: &[(String, String)]) -> Vec<Change> {
    changes(cookie::clear_session(&presented(sent)))
}

/// The login cookies a new login removes. `expires_at(name, value)` reads one
/// sent login cookie; `None` means unreadable.
pub fn stale_logins(
    sent: &[(String, String)],
    expires_at: impl Fn(&str, &str) -> Option<u64>,
) -> Vec<Change> {
    changes(cookie::stale_logins(&presented(sent), |name, value| {
        expires_at(name, value).map(UnixMillis)
    }))
}

/// What `/auth/login` makes of its query string: the `return_to` it will
/// send the browser back to, the `prompt` it forwards and the `max_age` in
/// seconds. Read the way the router reads it (`Query<Vec<(String, String)>>`,
/// then `login_params`); a query that does not parse is the same as none.
pub fn login_query(raw_query: &str) -> (String, Option<&'static str>, Option<u32>) {
    use axum::{extract::Query, http::Uri};
    let pairs = format!("/auth/login?{raw_query}")
        .parse::<Uri>()
        .ok()
        .and_then(|uri| Query::<Vec<(String, String)>>::try_from_uri(&uri).ok())
        .map(|Query(pairs)| pairs);
    let (return_to, reauth) = match pairs {
        Some(pairs) => crate::axum::login_params(&pairs),
        None => (ReturnTo::root(), Reauth::default()),
    };
    (
        return_to.into(),
        reauth.prompt.map(|p| p.as_str()),
        reauth.max_age.map(MaxAge::secs),
    )
}

/// The callback's `auth_time` check for a login that asked for `prompt` and
/// `max_age` (parsed as `/auth/login` parses them). `Err` carries the
/// reason the callback logs. Times are milliseconds since the epoch.
pub fn check_auth_time(
    prompt: Option<&str>,
    max_age: Option<&str>,
    auth_time: Option<u64>,
    started_at: u64,
    now: u64,
) -> Result<(), String> {
    flow::check_auth_time(
        &Reauth::parse(prompt, max_age),
        auth_time.map(UnixMillis),
        UnixMillis(started_at),
        UnixMillis(now),
    )
    .map_err(|r| format!("{r:?}"))
}

/// The rules a Back-Channel Logout token's header `typ` and claims must meet
/// (§2.6, after the signature), for `issuer` and `client_id`, at `now`
/// (milliseconds since the epoch). `Ok` is the markers the token writes, each
/// `(kind, value)`: `("sid", sid)`, followed by `("sub without sid", sub)`
/// when it names the user too, or `("sub", sub)` alone; `Err` is the reason
/// the RP logs.
pub fn check_logout_token(
    typ: Option<&str>,
    claims: &serde_json::Value,
    issuer: &str,
    client_id: &str,
    now: u64,
) -> Result<Vec<(&'static str, String)>, String> {
    flow::check_logout_token(typ, claims, issuer, client_id, UnixMillis(now))
        .map(|target| match target {
            flow::LogoutTarget::Sid { sid, sub } => [("sid", sid)]
                .into_iter()
                .chain(sub.map(|sub| ("sub without sid", sub)))
                .collect(),
            flow::LogoutTarget::Sub(sub) => vec![("sub", sub)],
        })
        .map_err(|why| why.to_string())
}
