//! The axum layer: routes, cookies and redirects. Decisions live in `flow`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::{
    Json, Router,
    extract::{FromRef, FromRequestParts, Query, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header, request::Parts},
    response::{AppendHeaders, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use cookie::{Cookie, SameSite};
use tracing::{error, warn};

use crate::{
    Bff, CallbackError,
    config::{LOGIN_PATH, LOGOUT_PATH, SESSION_PATH},
    cookie::{CookieChange, Presented},
    flow::{self, CallbackQuery},
    reauth::Reauth,
    session::{ReturnTo, Session, UnixMillis},
};

/// The cookies the request carries, under their names exactly as sent.
/// A browser applies the `__Host-` rules only to a name that starts with
/// those bytes, so any other spelling that would read as one here is a
/// cookie a sibling subdomain or a plain-http response can plant:
/// - nothing is percent-decoded (`__%48ost-bff-session`);
/// - only SP and HTAB are trimmed, as browsers do (RFC 6265 §5.2), never
///   other Unicode whitespace (`\u{a0}__Host-bff-session`);
/// - a name must be an ASCII token, and every name rp-bff reads is one.
///
/// Read pair by pair from the bytes: a pair that fails these rules is
/// skipped alone. Anything on the site can set such a cookie (`lang=日本語`),
/// and dropping the whole header for it would log the user out and make
/// logout clear nothing.
fn presented(headers: &HeaderMap) -> Presented {
    Presented::new(
        headers
            .get_all(header::COOKIE)
            .iter()
            .flat_map(|v| cookie_pairs(v.as_bytes())),
    )
}

/// The pairs one `Cookie` header value holds, under the rules above.
pub(crate) fn cookie_pairs(value: &[u8]) -> impl Iterator<Item = (String, String)> + '_ {
    value.split(|&b| b == b';').filter_map(cookie_pair)
}

fn cookie_pair(pair: &[u8]) -> Option<(String, String)> {
    let eq = pair.iter().position(|&b| b == b'=')?;
    let name = strip_wsp(&pair[..eq]);
    let value = strip_wsp(&pair[eq + 1..]);
    let is_token = !name.is_empty()
        && name
            .iter()
            .all(|&b| b.is_ascii_graphic() && !SEPARATORS.contains(&b));
    if !is_token {
        return None;
    }
    Some((
        String::from_utf8(name.to_vec()).ok()?,
        String::from_utf8(value.to_vec()).ok()?,
    ))
}

/// RFC 2616 §2.2 separators, which a cookie name (a token) cannot hold.
const SEPARATORS: &[u8] = b"()<>@,;:\\\"/[]?={} \t";

/// Strips SP and HTAB only (RFC 6265 §5.2), not every ASCII whitespace.
fn strip_wsp(b: &[u8]) -> &[u8] {
    let wsp = |c: &u8| *c == b' ' || *c == b'\t';
    let start = b.iter().position(|c| !wsp(c)).unwrap_or(b.len());
    let end = b.iter().rposition(|c| !wsp(c)).map_or(start, |i| i + 1);
    &b[start..end]
}

/// The `Set-Cookie` lines for the changes. A removal sends `Max-Age=0`.
fn set_cookies(
    changes: Vec<CookieChange>,
) -> AppendHeaders<impl IntoIterator<Item = (HeaderName, String)>> {
    AppendHeaders(changes.into_iter().map(|change| {
        let line = match change {
            CookieChange::Set { name, value } => cookie(name, value),
            CookieChange::Remove(name) => {
                let mut removal = cookie(name, "");
                removal.make_removal();
                removal
            }
        };
        (header::SET_COOKIE, line.to_string())
    }))
}

impl Bff {
    /// `GET /auth/login`, `GET <redirect_uri path>`, `POST /auth/logout` and
    /// `GET /auth/session`. Merge it into the app's router.
    pub fn router<S: Clone + Send + Sync + 'static>(&self) -> Router<S> {
        Router::new()
            .route(LOGIN_PATH, get(login))
            .route(self.inner.config.callback_path(), get(callback))
            .route(LOGOUT_PATH, post(logout))
            .route(SESSION_PATH, get(session))
            .with_state(self.clone())
    }
}

/// Extractor for handlers that need a logged-in user. Responds 401 when the
/// browser has no live session.
///
/// The access token is reachable only through [`AuthSession::access_token`],
/// which hides it once it has expired; the session itself is not handed out.
///
/// ```compile_fail
/// fn raw(auth: &rp_bff::AuthSession) -> &str {
///     &auth.session().access_token
/// }
/// ```
#[derive(Debug)]
pub struct AuthSession {
    session: Session,
}

impl AuthSession {
    pub fn sub(&self) -> &str {
        &self.session.sub
    }

    /// The verified ID token claims.
    pub fn claims(&self) -> &serde_json::Value {
        &self.session.claims
    }

    /// When the user last authenticated at the OP (the ID token's
    /// `auth_time`), if the OP said. The OP only has to say when the login
    /// asked for `max_age`, or for `prompt=login` (which this crate sends with
    /// `max_age=0`).
    ///
    /// A handler that needs a recent login before a sensitive action checks
    /// it here, and sends the browser to
    /// `/auth/login?prompt=login&return_to=<this page>` when it is `None` or
    /// too old. Do not count on the redirect alone: the query string is the
    /// browser's, and the callback enforces only what the login that was
    /// started asked for.
    ///
    /// The time is the OP's word. Every login refuses an `auth_time` more
    /// than 30 s after the callback's clock, so it is never far in the
    /// future, but it can be slightly ahead when the OP's clock is. Measure
    /// its age with `SystemTime::now().duration_since(t).unwrap_or_default()`,
    /// not `t.elapsed()`, which fails for a time ahead of the clock and would
    /// make a fresh login look stale.
    pub fn auth_time(&self) -> Option<SystemTime> {
        let millis = self.session.auth_time?.0;
        UNIX_EPOCH.checked_add(Duration::from_millis(millis))
    }

    /// The access token, or `None` once it has expired. The session can
    /// outlive it (there is no refresh); a handler that needs a token then
    /// sends the browser to `/auth/login` again.
    pub fn access_token(&self) -> Option<&str> {
        let s = &self.session;
        let live = s
            .access_token_expires_at
            .is_none_or(|at| !at.has_passed(UnixMillis::now()));
        live.then_some(s.access_token.as_str())
    }
}

pub enum AuthRejection {
    Unauthenticated,
    Internal,
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        no_store(match self {
            Self::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated").into_response(),
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        })
    }
}

impl<S> FromRequestParts<S> for AuthSession
where
    Bff: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = AuthRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let bff = Bff::from_ref(state);
        match bff.session(&presented(&parts.headers)).await {
            Ok(Some(session)) => Ok(AuthSession { session }),
            Ok(None) => Err(AuthRejection::Unauthenticated),
            Err(e) => {
                error!(error = %e, "reading the session failed");
                Err(AuthRejection::Internal)
            }
        }
    }
}

fn cookie(name: impl Into<String>, value: impl Into<String>) -> Cookie<'static> {
    Cookie::build((name.into(), value.into()))
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Lax)
        .build()
}

fn login_cookie(name: &str, value: String, ttl: Duration) -> Cookie<'static> {
    let mut cookie = cookie(name, value);
    cookie.set_max_age(time::Duration::seconds(
        i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX),
    ));
    cookie
}

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// What `/auth/login`'s query string asks for: `return_to`, `prompt` and
/// `max_age`. Each parameter counts only when it appears exactly once and
/// parses; one that does not (a repeat, a `prompt=none`, a `max_age` of `-1`)
/// is dropped by itself, as a `return_to` that is not a local path becomes
/// `/`. Anything else in the query is ignored.
pub(crate) fn login_params(pairs: &[(String, String)]) -> (ReturnTo, Reauth) {
    let once = |name: &str| {
        let mut found = pairs.iter().filter(|(k, _)| k == name).map(|(_, v)| v);
        match (found.next(), found.next()) {
            (Some(v), None) => Some(v.as_str()),
            _ => None,
        }
    };
    (
        once("return_to").map_or_else(ReturnTo::root, ReturnTo::parse),
        Reauth::parse(once("prompt"), once("max_age")),
    )
}

async fn login(
    State(bff): State<Bff>,
    headers: HeaderMap,
    query: Result<Query<Vec<(String, String)>>, QueryRejection>,
) -> Response {
    // A query that does not parse is the same as none.
    let (return_to, reauth) = query
        .map(|Query(pairs)| login_params(&pairs))
        .unwrap_or_else(|_| (ReturnTo::root(), Reauth::default()));
    match bff
        .start_login(&presented(&headers), return_to, reauth)
        .await
    {
        Ok((url, started)) => {
            let cookie = login_cookie(&started.cookie_name, started.cookie_value, bff.login_ttl());
            // The removals first: should one share the new cookie's name, the
            // new cookie is the line the browser applies last.
            no_store(
                (
                    set_cookies(started.stale),
                    AppendHeaders([(header::SET_COOKIE, cookie.to_string())]),
                    Redirect::to(url.as_str()),
                )
                    .into_response(),
            )
        }
        Err(e) => {
            error!(error = %e, "starting a login failed");
            no_store(StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
    }
}

async fn callback(
    State(bff): State<Bff>,
    headers: HeaderMap,
    query: Result<Query<CallbackQuery>, QueryRejection>,
) -> Response {
    // Same generic 400 as every other callback failure, not axum's message.
    let Ok(Query(query)) = query else {
        warn!("login callback rejected: the query string did not parse");
        return no_store((StatusCode::BAD_REQUEST, "login failed").into_response());
    };
    match bff.finish_login(&presented(&headers), &query).await {
        Ok(done) => no_store(
            (
                set_cookies(done.cookies),
                Redirect::to(done.return_to.as_str()),
            )
                .into_response(),
        ),
        Err(CallbackError::Rejected(reason)) => {
            warn!(%reason, "login callback rejected");
            no_store((StatusCode::BAD_REQUEST, "login failed").into_response())
        }
        Err(CallbackError::Failed(e)) => {
            error!(error = %e, "finishing a login failed");
            no_store(StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
    }
}

async fn logout(State(bff): State<Bff>, headers: HeaderMap) -> Response {
    let header = |name| headers.get(name).map(HeaderValue::as_bytes);
    if !flow::logout_allowed(header("sec-fetch-site"), header("origin"), bff.origin()) {
        warn!("logout refused: the request is not from the app's own origin");
        return no_store((StatusCode::FORBIDDEN, "cross-origin logout refused").into_response());
    }
    let presented = presented(&headers);
    let cookies = set_cookies(bff.logout_cookies(&presented));
    match bff.logout(&presented).await {
        Ok(target) => no_store((cookies, Redirect::to(&target)).into_response()),
        Err(e) => {
            error!(error = %e, "logout failed");
            no_store((cookies, StatusCode::INTERNAL_SERVER_ERROR).into_response())
        }
    }
}

async fn session(auth: AuthSession) -> Response {
    no_store(
        Json(serde_json::json!({ "sub": auth.sub(), "claims": auth.claims() })).into_response(),
    )
}

#[cfg(test)]
mod tests {
    use super::{cookie_pair, login_params};
    use crate::reauth::{MaxAge, Prompt};

    fn params(pairs: &[(&str, &str)]) -> (String, Option<Prompt>, Option<u32>) {
        let pairs: Vec<_> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let (return_to, reauth) = login_params(&pairs);
        (
            return_to.as_str().to_owned(),
            reauth.prompt,
            reauth.max_age.map(MaxAge::secs),
        )
    }

    #[test]
    fn each_login_parameter_stands_or_falls_alone() {
        let all = params(&[("return_to", "/x"), ("prompt", "login"), ("max_age", "60")]);
        assert_eq!(all, ("/x".into(), Some(Prompt::Login), Some(60)));
        assert_eq!(params(&[]), ("/".into(), None, None));
        // A repeat drops that parameter only.
        assert_eq!(
            params(&[
                ("return_to", "/a"),
                ("return_to", "/b"),
                ("prompt", "consent")
            ]),
            ("/".into(), Some(Prompt::Consent), None)
        );
        assert_eq!(
            params(&[
                ("return_to", "/a"),
                ("prompt", "login"),
                ("prompt", "login")
            ]),
            ("/a".into(), None, None)
        );
        assert_eq!(
            params(&[("max_age", "1"), ("max_age", "2"), ("return_to", "/a")]),
            ("/a".into(), None, None)
        );
        // A bad value drops that parameter only.
        assert_eq!(
            params(&[
                ("return_to", "//evil"),
                ("prompt", "none"),
                ("max_age", "5")
            ]),
            ("/".into(), None, Some(5))
        );
        // Names are exact, and strangers are ignored.
        assert_eq!(
            params(&[("Prompt", "login"), ("max-age", "5"), ("x", "y")]),
            ("/".into(), None, None)
        );
    }

    fn pair(raw: &str) -> Option<(String, String)> {
        cookie_pair(raw.as_bytes())
    }

    #[test]
    fn names_are_read_as_a_browser_stores_them() {
        let host = |v: &str| Some(("__Host-bff-session".to_owned(), v.to_owned()));
        // A browser trims SP and HTAB, so these are the real cookie.
        assert_eq!(pair(" \t__Host-bff-session = id \t"), host("id"));
        // Anything else a browser keeps in the name is another cookie,
        // one that a sibling subdomain can set.
        for twin in [
            "\u{a0}__Host-bff-session=id",
            "\u{3000}__Host-bff-session=id",
            "__%48ost-bff-session=id",
            "\u{b}__Host-bff-session=id",
        ] {
            let name = pair(twin).map(|(name, _)| name);
            assert_ne!(name.as_deref(), Some("__Host-bff-session"), "{twin:?}");
        }
        assert_eq!(
            pair("lang=日本語"),
            Some(("lang".to_owned(), "日本語".to_owned()))
        );
        assert_eq!(pair("noequals"), None);
        assert_eq!(pair("=value"), None);
    }
}
