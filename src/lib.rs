//! OIDC relying party for axum, in the BFF pattern.
//!
//! The browser holds one `__Host-` cookie with a session id. Tokens stay in a
//! [`SessionStore`]. Login is authorization code with `nonce` and PKCE
//! (S256), and the callback checks the RFC 9207 `iss` parameter.
//!
//! ```no_run
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! use std::sync::Arc;
//! use rp_bff::{AuthSession, Bff, Config, MemoryStore};
//!
//! let config = Config::new(
//!     "https://op.example", "client-id", "client-secret",
//!     "https://app.example/auth/callback",
//! )?;
//! let bff = Bff::discover(config, Arc::new(MemoryStore::new())).await?;
//! let app: axum::Router = axum::Router::<Bff>::new()
//!     .route("/me", axum::routing::get(|auth: AuthSession| async move { auth.sub().to_owned() }))
//!     .merge(bff.router())
//!     .with_state(bff);
//! # let _ = app; Ok(()) }
//! ```

mod axum;
mod config;
#[allow(dead_code)] // wired in by the commit that implements Storage::Cookie
mod cookie;
mod flow;
mod provider;
mod session;
mod store;

use std::sync::Arc;

use tracing::warn;
use url::Url;

pub use axum::{AuthRejection, AuthSession};
pub use config::{ClientAuth, Config, ConfigError};
pub use cookie::{CookieKeys, KeyError};
pub use provider::ProviderError;
pub use session::{LoginState, PendingLogin, ReturnTo, Session, SessionId, UnixMillis};
pub use store::{MemoryStore, SessionStore, StoreError};

use flow::{CallbackQuery, Rejection};
use provider::Provider;

/// Where the session lives.
#[derive(Clone)]
pub enum Storage {
    /// On the server. The cookie holds only a random session id.
    Store(Arc<dyn SessionStore>),
    /// In the cookie itself, sealed with these keys.
    Cookie(CookieKeys),
}

impl<T: SessionStore + 'static> From<Arc<T>> for Storage {
    fn from(store: Arc<T>) -> Self {
        Self::Store(store)
    }
}

impl From<Arc<dyn SessionStore>> for Storage {
    fn from(store: Arc<dyn SessionStore>) -> Self {
        Self::Store(store)
    }
}

impl From<CookieKeys> for Storage {
    fn from(keys: CookieKeys) -> Self {
        Self::Cookie(keys)
    }
}

/// The relying party. Cheap to clone; clones share everything.
#[derive(Clone)]
pub struct Bff {
    inner: Arc<Inner>,
}

struct Inner {
    config: Config,
    provider: Provider,
    store: Arc<dyn SessionStore>,
}

pub(crate) enum CallbackError {
    Rejected(Rejection),
    Store(StoreError),
}

impl From<Rejection> for CallbackError {
    fn from(r: Rejection) -> Self {
        Self::Rejected(r)
    }
}

impl From<StoreError> for CallbackError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl Bff {
    /// Fetches the OP's discovery document and JWKS.
    pub async fn discover(
        config: Config,
        storage: impl Into<Storage>,
    ) -> Result<Self, ProviderError> {
        // Placeholder until `Storage::Cookie` is implemented: it runs on an
        // in-memory store.
        let store = match storage.into() {
            Storage::Store(store) => store,
            Storage::Cookie(_) => Arc::new(MemoryStore::new()),
        };
        let provider = Provider::discover(&config).await?;
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                provider,
                store,
            }),
        })
    }

    /// The authorize URL, and the `state` for the login cookie.
    pub(crate) async fn start_login(
        &self,
        return_to: ReturnTo,
    ) -> Result<(Url, LoginState), StoreError> {
        let Inner {
            config,
            provider,
            store,
        } = &*self.inner;
        let state = LoginState::generate();
        let auth = provider.authorize(&state);
        let login = PendingLogin {
            nonce: auth.nonce,
            pkce_verifier: auth.pkce_verifier,
            return_to,
            expires_at: UnixMillis::now().after(config.login_ttl),
        };
        store.put_login(&state, login).await?;
        Ok((auth.url, state))
    }

    /// Finishes a login. `previous` is the
    /// session the browser already had; it is dropped once the new one exists.
    pub(crate) async fn finish_login(
        &self,
        login_cookie: Option<&str>,
        query: &CallbackQuery,
        previous: Option<&SessionId>,
    ) -> Result<(SessionId, ReturnTo), CallbackError> {
        let Inner {
            config,
            provider,
            store,
        } = &*self.inner;

        let state = flow::match_state(login_cookie, query.state.as_deref())?;
        let login = flow::accept_login(store.take_login(&state).await?, UnixMillis::now())?;
        let code = flow::check_response(query, provider.issuer(), provider.iss_param_supported())?;

        let tokens = provider
            .exchange(code, &login.pkce_verifier)
            .await
            .map_err(|e| Rejection::TokenExchange(e.to_string()))?;
        let claims = provider
            .verify(&tokens.id_token, &login.nonce)
            .await
            .map_err(|e| Rejection::IdToken(e.to_string()))?;

        let claims_json = serde_json::to_value(&claims)
            .map_err(|e| Rejection::IdToken(format!("claims are not JSON: {e}")))?;
        let session = Session {
            sub: claims.subject().as_str().to_owned(),
            claims: claims_json,
            id_token: tokens.id_token.to_string(),
            access_token: tokens.access_token,
            access_token_expires_at: tokens.access_token_expires_at,
            expires_at: UnixMillis::now().after(config.session_ttl),
        };
        // A fresh id for every login, so an id planted before login is useless.
        let id = SessionId::generate();
        store.put_session(&id, session).await?;
        if let Some(previous) = previous
            && let Err(e) = store.delete_session(previous).await
        {
            warn!(error = %e, "could not delete the session replaced by a new login");
        }
        Ok((id, login.return_to))
    }

    pub(crate) fn login_ttl(&self) -> std::time::Duration {
        self.inner.config.login_ttl
    }

    /// The session behind `id`, if it exists and has not expired.
    pub(crate) async fn session(&self, id: &SessionId) -> Result<Option<Session>, StoreError> {
        let stored = self.inner.store.get_session(id).await?;
        let live = flow::live_session(stored.clone(), UnixMillis::now());
        if stored.is_some()
            && live.is_none()
            && let Err(e) = self.inner.store.delete_session(id).await
        {
            warn!(error = %e, "could not delete an expired session");
        }
        Ok(live)
    }

    /// Deletes the session and returns where to send the browser next.
    pub(crate) async fn logout(&self, id: Option<&SessionId>) -> Result<String, StoreError> {
        let Inner {
            config,
            provider,
            store,
        } = &*self.inner;
        let mut id_token_hint = None;
        if let Some(id) = id {
            id_token_hint = store.get_session(id).await?.map(|s| s.id_token);
            store.delete_session(id).await?;
        }
        let post_logout = config.post_logout_redirect_uri.as_ref();
        let Some(endpoint) = provider.end_session_endpoint() else {
            return Ok(post_logout.map_or_else(|| "/".to_owned(), Url::to_string));
        };
        let mut url = endpoint.clone();
        {
            let mut q = url.query_pairs_mut();
            if let Some(hint) = &id_token_hint {
                q.append_pair("id_token_hint", hint);
            }
            q.append_pair("client_id", &config.client_id);
            if let Some(uri) = post_logout {
                q.append_pair("post_logout_redirect_uri", uri.as_str());
            }
        }
        Ok(url.into())
    }
}
