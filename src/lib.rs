//! OIDC relying party for axum, in the BFF pattern.

mod axum;
mod config;
mod flow;
mod provider;
mod session;
mod store;

use std::sync::Arc;

pub use axum::AuthSession;
pub use config::{ClientAuth, Config, ConfigError};
pub use session::{LoginState, PendingLogin, ReturnTo, Session, SessionId, UnixMillis};
pub use store::{MemoryStore, SessionStore, StoreError};

#[derive(Clone)]
pub struct Bff;

#[derive(Debug, thiserror::Error)]
#[error("placeholder")]
pub struct Error;

impl Bff {
    pub async fn discover(_: Config, _: Arc<dyn SessionStore>) -> Result<Bff, Error> {
        Ok(Bff)
    }
}
