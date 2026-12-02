//! The axum layer: routes, cookies and redirects. Decisions live in `flow`.

use std::time::Duration;

use axum::{
    Json, Router,
    extract::{FromRef, FromRequestParts, Query, State, rejection::QueryRejection},
    http::{HeaderValue, StatusCode, header, request::Parts},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use serde::Deserialize;
use tracing::{error, warn};

use crate::{
    Bff, CallbackError,
    config::{LOGIN_PATH, LOGOUT_PATH, SESSION_PATH},
    cookie::{CookieChange, Presented, login_cookie_name},
    flow::CallbackQuery,
    session::{ReturnTo, Session, UnixMillis},
};

fn presented(jar: &CookieJar) -> Presented {
    Presented::new(
        jar.iter()
            .map(|c| (c.name().to_owned(), c.value().to_owned())),
    )
}

/// The jar after the changes. A removal sends `Max-Age=0` for that name.
fn apply(jar: CookieJar, changes: Vec<CookieChange>) -> CookieJar {
    changes.into_iter().fold(jar, |jar, change| match change {
        CookieChange::Set { name, value } => jar.add(cookie(name, value)),
        CookieChange::Remove(name) => jar.remove(cookie(name, "")),
    })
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
#[derive(Debug)]
pub struct AuthSession {
    session: Session,
}

impl AuthSession {
    pub fn session(&self) -> &Session {
        &self.session
    }

    pub fn sub(&self) -> &str {
        &self.session.sub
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
        let jar = CookieJar::from_headers(&parts.headers);
        match bff.session(&presented(&jar)).await {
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

fn login_cookie(state: &str, value: String, ttl: Duration) -> Cookie<'static> {
    let name = login_cookie_name(state).expect("a generated state is token-shaped");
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
    jar: CookieJar,
    query: Result<Query<LoginQuery>, QueryRejection>,
) -> Response {
    // A query that does not parse (a repeated `return_to`, say) is the same as none.
    let return_to = query
        .ok()
        .and_then(|Query(q)| q.return_to)
        .map_or_else(ReturnTo::root, |r| ReturnTo::parse(&r));
    match bff.start_login(return_to).await {
        Ok((url, started)) => no_store(
            (
                jar.add(login_cookie(
                    started.state.as_str(),
                    started.cookie_value,
                    bff.login_ttl(),
                )),
                Redirect::to(url.as_str()),
            )
                .into_response(),
        ),
        Err(e) => {
            error!(error = %e, "starting a login failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn callback(
    State(bff): State<Bff>,
    jar: CookieJar,
    query: Result<Query<CallbackQuery>, QueryRejection>,
) -> Response {
    // Same generic 400 as every other callback failure, not axum's message.
    let Ok(Query(query)) = query else {
        warn!("login callback rejected: the query string did not parse");
        return no_store((StatusCode::BAD_REQUEST, "login failed").into_response());
    };
    match bff.finish_login(&presented(&jar), &query).await {
        Ok(done) => no_store(
            (
                apply(jar, done.cookies),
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
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn logout(State(bff): State<Bff>, jar: CookieJar) -> Response {
    let presented = presented(&jar);
    let jar = apply(jar, bff.logout_cookies(&presented));
    match bff.logout(&presented).await {
        Ok(target) => no_store((jar, Redirect::to(&target)).into_response()),
        Err(e) => {
            error!(error = %e, "logout failed");
            (jar, StatusCode::INTERNAL_SERVER_ERROR).into_response()
        }
    }
}

async fn session(auth: AuthSession) -> Response {
    let s = auth.session();
    no_store(Json(serde_json::json!({ "sub": s.sub, "claims": s.claims })).into_response())
}
