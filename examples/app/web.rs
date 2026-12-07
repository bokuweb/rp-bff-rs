//! The app's own routes. Everything under `/auth/*` comes from `Bff::router`.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use axum::{
    Form, Json, Router,
    extract::{FromRef, FromRequestParts, State},
    http::{HeaderMap, StatusCode, header, request::Parts},
    response::{Html, IntoResponse, Redirect, Response},
    routing::get,
};
use rp_bff::{AuthRejection, AuthSession, Bff};
use serde::Deserialize;
use serde_json::{Value, json};

const MAX_NOTE_CHARS: usize = 500;
const MAX_NOTES_PER_USER: usize = 100;

/// How recent a login `/sensitive` asks for.
const RECENT_LOGIN: Duration = Duration::from_secs(5 * 60);

/// App data. Notes are keyed by the user's `sub` and kept in memory, so they
/// are per instance. Real app data would go in the app's own database; it has
/// nothing to do with the session store.
#[derive(Clone)]
pub struct AppState {
    pub bff: Bff,
    pub notes: Arc<Mutex<HashMap<String, Vec<String>>>>,
    /// `scheme://host[:port]` of this app, taken from `REDIRECT_URI`.
    pub origin: Arc<str>,
}

impl FromRef<AppState> for Bff {
    fn from_ref(state: &AppState) -> Self {
        state.bff.clone()
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/me", get(me))
        .route("/api/notes", get(list_notes).post(add_note))
        .route(SENSITIVE_PATH, get(sensitive))
        .merge(state.bff.router())
        .with_state(state)
}

const SENSITIVE_PATH: &str = "/sensitive";

/// A page that wants a login from the last `RECENT_LOGIN`, as a step before
/// something sensitive would. The session says when the user authenticated
/// (`AuthSession::auth_time`); if that is missing or old, or there is no
/// session, the browser goes to `/auth/login?prompt=login`, and the callback
/// refuses any ID token that does not show a login after that request began.
///
/// The check lives here, not in the redirect: the query string is the
/// browser's, so a request that skips the redirect gets the same answer.
async fn sensitive(auth: Result<AuthSession, AuthRejection>) -> Response {
    let recent = match &auth {
        Ok(auth) => auth
            .auth_time()
            // An auth_time slightly ahead of this clock (the crate refuses
            // more than 30 s) counts as now; `elapsed()` would call it an
            // error and send a fresh login straight back to the OP.
            .map(|at| SystemTime::now().duration_since(at).unwrap_or_default())
            .is_some_and(|age| age <= RECENT_LOGIN),
        Err(_) => false,
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    match auth {
        Ok(auth) if recent => {
            let page = layout(&format!(
                "<p>Recent login confirmed for {}.</p>",
                escape(auth.sub())
            ));
            (headers, Html(page)).into_response()
        }
        Err(rejection @ AuthRejection::Internal) => rejection.into_response(),
        _ => (
            headers,
            Redirect::to(&format!(
                "/auth/login?prompt=login&return_to={SENSITIVE_PATH}"
            )),
        )
            .into_response(),
    }
}

/// CSRF guard for state-changing routes. The session cookie is SameSite=Lax,
/// which the crate cannot strengthen for the app's own routes.
///
/// Browsers that send `Sec-Fetch-Site` are decided by it. Others fall back to
/// `Origin`. A request with neither header is refused, because a browser form
/// post always carries `Origin`.
pub struct SameOrigin;

impl FromRequestParts<AppState> for SameOrigin {
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let header_str = |name| parts.headers.get(name).and_then(|v| v.to_str().ok());
        let ok = match header_str("sec-fetch-site") {
            Some(site) => site == "same-origin",
            None => header_str("origin") == Some(&*state.origin),
        };
        if ok {
            Ok(SameOrigin)
        } else {
            Err((StatusCode::FORBIDDEN, "cross-site request refused"))
        }
    }
}

async fn me(auth: AuthSession) -> Json<Value> {
    Json(json!({ "sub": auth.sub(), "claims": auth.claims() }))
}

async fn list_notes(State(state): State<AppState>, auth: AuthSession) -> Json<Vec<String>> {
    Json(notes_of(&state, auth.sub()))
}

/// Body: `application/x-www-form-urlencoded` with `text=...`, the same thing
/// the HTML form sends. Redirects back to `/` (303).
#[derive(Deserialize)]
struct NewNote {
    text: String,
}

async fn add_note(
    _: SameOrigin,
    State(state): State<AppState>,
    auth: AuthSession,
    Form(NewNote { text }): Form<NewNote>,
) -> Response {
    let text = text.trim();
    if text.is_empty() || text.chars().count() > MAX_NOTE_CHARS {
        return (
            StatusCode::BAD_REQUEST,
            format!("text must be 1 to {MAX_NOTE_CHARS} characters"),
        )
            .into_response();
    }
    {
        let mut notes = state.notes.lock().expect("notes lock poisoned");
        let mine = notes.entry(auth.sub().to_owned()).or_default();
        if mine.len() >= MAX_NOTES_PER_USER {
            return (StatusCode::BAD_REQUEST, "too many notes").into_response();
        }
        mine.push(text.to_owned());
    }
    Redirect::to("/").into_response()
}

fn notes_of(state: &AppState, sub: &str) -> Vec<String> {
    let notes = state.notes.lock().expect("notes lock poisoned");
    notes.get(sub).cloned().unwrap_or_default()
}

/// `AuthSession` does not implement `OptionalFromRequestParts`, so
/// `Option<AuthSession>` does not compile. `Result<AuthSession, AuthRejection>`
/// does, and lets the page tell "logged out" from "the store failed".
async fn index(
    State(state): State<AppState>,
    auth: Result<AuthSession, AuthRejection>,
) -> Response {
    let body = match auth {
        Ok(auth) => {
            let notes = notes_of(&state, auth.sub());
            logged_in_page(&auth, &notes)
        }
        Err(AuthRejection::Unauthenticated) => logged_out_page(),
        Err(rejection @ AuthRejection::Internal) => return rejection.into_response(),
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    (headers, Html(body)).into_response()
}

fn logged_out_page() -> String {
    layout(r#"<p><a href="/auth/login?return_to=/">Log in</a></p>"#)
}

fn logged_in_page(auth: &AuthSession, notes: &[String]) -> String {
    let email = auth
        .claims()
        .get("email")
        .and_then(Value::as_str)
        .map(|e| format!("<p>email: {}</p>", escape(e)))
        .unwrap_or_default();
    let items: String = notes
        .iter()
        .map(|n| format!("<li>{}</li>", escape(n)))
        .collect();
    layout(&format!(
        r#"<p>sub: {sub}</p>
{email}
<h2>Notes</h2>
<ul>{items}</ul>
<form method="post" action="/api/notes">
  <input name="text" maxlength="{MAX_NOTE_CHARS}" required>
  <button>Add</button>
</form>
<form method="post" action="/auth/logout"><button>Log out</button></form>"#,
        sub = escape(auth.sub()),
    ))
}

fn layout(body: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>rp-bff example</title></head>
<body><h1>rp-bff example</h1>
{body}
</body></html>
"#
    )
}

/// Escapes text for HTML element content and quoted attribute values.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}
