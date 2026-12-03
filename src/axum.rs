//! The axum layer: routes, cookies and redirects. Decisions live in `flow`.

use std::time::Duration;

use axum::{
    Json, Router,
    extract::{FromRef, FromRequestParts, Query, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header, request::Parts},
    response::{AppendHeaders, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use cookie::{Cookie, SameSite};
use serde::Deserialize;
use tracing::{error, warn};

use crate::{
    Bff, CallbackError,
    config::{LOGIN_PATH, LOGOUT_PATH, SESSION_PATH},
    cookie::{CookieChange, Presented},
    flow::{self, CallbackQuery},
    session::{ReturnTo, Session, UnixMillis},
};

/// The cookies the request carries, under their names exactly as sent.
/// Nothing is percent-decoded: a browser stores `__%48ost-bff-session`
/// without the `__Host-` rules (a sibling subdomain or a plain-http response
/// can set it), so it must never read as `__Host-bff-session`.
///
/// Read pair by pair from the bytes: a pair that is not UTF-8 or does not
/// parse is skipped alone. Anything on the site can set such a cookie
/// (`lang=日本語`), and dropping the whole header for it would log the user
/// out and make logout clear nothing.
fn presented(headers: &HeaderMap) -> Presented {
    Presented::new(
        headers
            .get_all(header::COOKIE)
            .iter()
            .flat_map(|v| v.as_bytes().split(|&b| b == b';'))
            .filter_map(|pair| std::str::from_utf8(pair).ok())
            .filter_map(|pair| Cookie::parse(pair.trim()).ok())
            .map(|c| (c.name().to_owned(), c.value().to_owned())),
    )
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

#[derive(Deserialize)]
struct LoginQuery {
    return_to: Option<String>,
}

async fn login(
    State(bff): State<Bff>,
    headers: HeaderMap,
    query: Result<Query<LoginQuery>, QueryRejection>,
) -> Response {
    // A query that does not parse (a repeated `return_to`, say) is the same as none.
    let return_to = query
        .ok()
        .and_then(|Query(q)| q.return_to)
        .map_or_else(ReturnTo::root, |r| ReturnTo::parse(&r));
    match bff.start_login(&presented(&headers), return_to).await {
        Ok((url, started)) => {
            let cookie = login_cookie(started.cookie_name, started.cookie_value, bff.login_ttl());
            no_store(
                (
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
