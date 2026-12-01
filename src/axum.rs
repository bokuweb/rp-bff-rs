//! Placeholder, replaced by the axum layer commit.
use axum::{Router, extract::FromRequestParts, http::StatusCode, http::request::Parts};

use crate::Bff;

impl Bff {
    pub fn router<S: Clone + Send + Sync + 'static>(&self) -> Router<S> {
        Router::new()
    }
}

pub struct AuthSession;

impl AuthSession {
    pub fn sub(&self) -> &str {
        ""
    }
}

impl<S: Send + Sync> FromRequestParts<S> for AuthSession {
    type Rejection = StatusCode;

    async fn from_request_parts(_: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Err(StatusCode::UNAUTHORIZED)
    }
}
