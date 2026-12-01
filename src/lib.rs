//! OIDC relying party for axum, in the BFF pattern.

mod axum;
mod config;
mod store;

use std::sync::Arc;

pub use axum::AuthSession;
pub use config::{ClientAuth, Config, ConfigError};
pub use store::{MemoryStore, SessionStore};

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
