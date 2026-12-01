//! The axum layer: routes, cookies and redirects. Decisions live in `flow`.

use axum::{
    Json, Router,
    extract::{FromRef, FromRequestParts, Query, State},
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
    flow::CallbackQuery,
    session::{ReturnTo, Session, SessionId},
};

const SESSION_COOKIE: &str = "__Host-bff-session";
const LOGIN_COOKIE: &str = "__Host-bff-login";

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
}

pub enum AuthRejection {
    Unauthenticated,
    Internal,
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        match self {
            Self::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated").into_response(),
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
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
        let id = CookieJar::from_headers(&parts.headers)
            .get(SESSION_COOKIE)
            .and_then(|c| SessionId::parse(c.value()))
            .ok_or(AuthRejection::Unauthenticated)?;
        match bff.session(&id).await {
            Ok(Some(session)) => Ok(AuthSession { session }),
            Ok(None) => Err(AuthRejection::Unauthenticated),
            Err(e) => {
                error!(error = %e, "reading the session failed");
                Err(AuthRejection::Internal)
            }
        }
    }
}

fn cookie(name: &'static str, value: impl Into<String>) -> Cookie<'static> {
    Cookie::build((name, value.into()))
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Lax)
        .build()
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

async fn login(State(bff): State<Bff>, jar: CookieJar, Query(q): Query<LoginQuery>) -> Response {
    let return_to = ReturnTo::parse(q.return_to.as_deref().unwrap_or("/"));
    match bff.start_login(return_to).await {
        Ok((url, state)) => no_store(
            (
                jar.add(cookie(LOGIN_COOKIE, state.as_str())),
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
    Query(query): Query<CallbackQuery>,
) -> Response {
    let login_cookie = jar.get(LOGIN_COOKIE).map(|c| c.value().to_owned());
    let previous = jar
        .get(SESSION_COOKIE)
        .and_then(|c| SessionId::parse(c.value()));
    match bff
        .finish_login(login_cookie.as_deref(), &query, previous.as_ref())
        .await
    {
        Ok((id, return_to)) => no_store(
            (
                jar.add(cookie(SESSION_COOKIE, id.as_str()))
                    .remove(cookie(LOGIN_COOKIE, "")),
                Redirect::to(return_to.as_str()),
            )
                .into_response(),
        ),
        Err(CallbackError::Rejected(reason)) => {
            warn!(%reason, "login callback rejected");
            no_store((StatusCode::BAD_REQUEST, "login failed").into_response())
        }
        Err(CallbackError::Store(e)) => {
            error!(error = %e, "finishing a login failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn logout(State(bff): State<Bff>, jar: CookieJar) -> Response {
    let id = jar
        .get(SESSION_COOKIE)
        .and_then(|c| SessionId::parse(c.value()));
    let jar = jar.remove(cookie(SESSION_COOKIE, ""));
    match bff.logout(id.as_ref()).await {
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
