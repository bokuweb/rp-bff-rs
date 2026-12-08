//! OIDC relying party for axum, in the BFF pattern.
//!
//! The session lives in a [`SessionStore`] (the cookie holds only an id), or,
//! with [`Storage::Cookie`], sealed in the cookie itself. Login is authorization code with `nonce` and PKCE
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
mod cookie;
mod flow;
#[cfg(feature = "internals")]
#[doc(hidden)]
pub mod internals;
mod provider;
mod reauth;
mod session;
mod store;

use std::sync::Arc;

use tracing::warn;
use url::Url;

pub use axum::{AuthRejection, AuthSession};
pub use config::{ClientAuth, Config, ConfigError};
pub use cookie::{CookieKeys, KeyError};
pub use provider::ProviderError;
pub use reauth::{MaxAge, Prompt, Reauth};
pub use session::{
    Deployment, LoginKey, LoginState, LogoutKey, LogoutKind, LogoutMarker, PendingLogin, ReturnTo,
    Session, SessionId, UnixMillis,
};
#[cfg(feature = "dynamodb")]
pub use store::DynamoStore;
#[cfg(feature = "postgres")]
pub use store::PostgresStore;
pub use store::{MemoryStore, SessionStore, StoreError};

use cookie::{CookieChange, LoginTicket, Presented, SealError, SealedLogin};
use flow::{CallbackQuery, Rejection};
use provider::Provider;
use session::LoginSecret;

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
    storage: Storage,
    /// Put in every login and session this deployment makes. In store mode a
    /// record with another one is treated as absent (cookie mode binds the
    /// same through the AAD).
    deployment: Deployment,
    /// The app's origin, from `redirect_uri`, as a browser serializes it in
    /// `Origin`.
    origin: String,
    /// Back-Channel Logout, when it is on: the store that holds the markers a
    /// logout token writes and a session read checks. Always the store of
    /// `storage`; `discover` refuses it with `Storage::Cookie`, and with a
    /// store that keeps no markers.
    backchannel_logout: Option<Arc<dyn SessionStore>>,
}

/// Why reading or writing a session failed. Never the browser's fault.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Failure {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Seal(#[from] SealError),
}

/// Why a Back-Channel Logout request ended in no marker.
pub(crate) enum BackchannelError {
    /// The OP gets a 400. The reason is for the log and holds nothing the
    /// sender chose.
    Rejected(String),
    Failed(Failure),
}

pub(crate) enum CallbackError {
    Rejected(Rejection),
    Failed(Failure),
}

impl From<Rejection> for CallbackError {
    fn from(r: Rejection) -> Self {
        Self::Rejected(r)
    }
}

impl<E: Into<Failure>> From<E> for CallbackError {
    fn from(e: E) -> Self {
        Self::Failed(e.into())
    }
}

/// A login that has started: its cookie, and the older login cookies to
/// remove.
pub(crate) struct StartedLogin {
    pub cookie_name: String,
    pub cookie_value: String,
    pub stale: Vec<CookieChange>,
}

/// A login that has finished: the cookies to change, and where to go next.
pub(crate) struct FinishedLogin {
    pub cookies: Vec<CookieChange>,
    pub return_to: ReturnTo,
}

impl Bff {
    /// Fetches the OP's discovery document and JWKS. `storage` is a
    /// [`Storage`], or anything that converts into one: an `Arc` of a
    /// [`SessionStore`], or [`CookieKeys`].
    pub async fn discover(
        config: Config,
        storage: impl Into<Storage>,
    ) -> Result<Self, ProviderError> {
        let storage = storage.into();
        let backchannel_logout = match (&storage, config.backchannel_logout) {
            (Storage::Store(store), true) if store.keeps_logout_markers() => Some(store.clone()),
            (Storage::Store(_), true) => {
                return Err(ConfigError::BackchannelLogoutNeedsMarkers.into());
            }
            (Storage::Cookie(_), true) => {
                return Err(ConfigError::BackchannelLogoutNeedsStore.into());
            }
            (_, false) => None,
        };
        let provider = Provider::discover(&config).await?;
        if backchannel_logout.is_some() && !provider.backchannel_logout_supported() {
            warn!(
                "back-channel logout is on, but the OP's discovery document does not advertise backchannel_logout_supported"
            );
        }
        let deployment = Deployment {
            issuer: config.issuer.clone(),
            client_id: config.client_id.clone(),
        };
        let origin = config.redirect_uri.origin().ascii_serialization();
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                provider,
                storage,
                deployment,
                origin,
                backchannel_logout,
            }),
        })
    }

    /// The authorize URL, and the `state` with the value of its login cookie.
    pub(crate) async fn start_login(
        &self,
        presented: &Presented,
        return_to: ReturnTo,
        reauth: Reauth,
    ) -> Result<(Url, StartedLogin), Failure> {
        let Inner {
            config,
            provider,
            storage,
            deployment,
            ..
        } = &*self.inner;
        let state = LoginState::generate();
        let auth = provider.authorize(&state, &reauth);
        let started_at = UnixMillis::now();
        let login = PendingLogin {
            deployment: deployment.clone(),
            nonce: auth.nonce,
            pkce_verifier: auth.pkce_verifier,
            return_to,
            expires_at: started_at.after(config.login_ttl),
            reauth,
            started_at,
        };
        let cookie_name =
            cookie::login_cookie_name(state.as_str()).expect("a generated state is state-like");
        let (cookie_value, stale) = match storage {
            Storage::Store(store) => {
                let ticket = LoginTicket {
                    state,
                    secret: LoginSecret::generate(),
                    expires_at: login.expires_at,
                };
                store
                    .put_login(&LoginKey::of(&ticket.secret), login)
                    .await?;
                let stale = cookie::stale_logins(presented, |name, value| {
                    LoginTicket::parse(value)
                        .filter(|t| {
                            cookie::login_cookie_name(t.state.as_str()).as_deref() == Some(name)
                        })
                        .map(|t| t.expires_at)
                });
                (ticket.encode(), stale)
            }
            Storage::Cookie(keys) => {
                let aad = |name: &str| cookie::aad(&config.issuer, &config.client_id, name);
                let state = state.as_str().to_owned();
                let sealed = cookie::seal(keys, &aad(&cookie_name), &SealedLogin { state, login })?;
                let stale = cookie::stale_logins(presented, |name, value| {
                    cookie::open::<SealedLogin>(keys, &aad(name), value).map(|s| s.login.expires_at)
                });
                (sealed, stale)
            }
        };
        Ok((
            auth.url,
            StartedLogin {
                cookie_name,
                cookie_value,
                stale,
            },
        ))
    }

    /// Finishes a login. The returned cookie changes drop this login's cookie
    /// and put the new session in place of the one the browser had.
    pub(crate) async fn finish_login(
        &self,
        presented: &Presented,
        query: &CallbackQuery,
    ) -> Result<FinishedLogin, CallbackError> {
        let Inner {
            config,
            provider,
            storage,
            deployment,
            ..
        } = &*self.inner;

        let now = UnixMillis::now();
        let login_cookie_name = query.state.as_deref().and_then(cookie::login_cookie_name);
        let login_cookie = login_cookie_name
            .as_deref()
            .and_then(|name| Some((name, presented.get(name)?)));
        let login = match storage {
            Storage::Store(store) => {
                let ticket = flow::match_login(
                    login_cookie.map(|(_, value)| LoginTicket::parse(value)),
                    |t| t.state.as_str(),
                    query.state.as_deref(),
                )?;
                let key = LoginKey::of(&ticket.secret);
                let login = match store.take_login(&key).await? {
                    // Another deployment's login, in a shared store: it goes
                    // back for that deployment to finish.
                    Some(login) if login.deployment != *deployment => {
                        store.put_login(&key, login).await?;
                        None
                    }
                    login => login,
                };
                flow::accept_login(login, now)?
            }
            Storage::Cookie(keys) => {
                let sealed = flow::match_login(
                    login_cookie.map(|(name, value)| {
                        let aad = cookie::aad(&config.issuer, &config.client_id, name);
                        cookie::open::<SealedLogin>(keys, &aad, value)
                    }),
                    |s| s.state.as_str(),
                    query.state.as_deref(),
                )?;
                flow::accept_login(Some(sealed.login), now)?
            }
        };
        let code = flow::check_response(query, provider.issuer(), provider.iss_param_supported())?;

        let tokens = provider
            .exchange(code, &login.pkce_verifier)
            .await
            .map_err(|e| Rejection::TokenExchange(e.to_string()))?;
        let claims = provider
            .verify(&tokens.id_token, &login.nonce)
            .await
            .map_err(|e| Rejection::IdToken(e.to_string()))?;

        let auth_time = claims.auth_time().map(|t| {
            // Before 1970 is not a time anyone authenticated; it reads as the
            // oldest there is, and fails any freshness check.
            UnixMillis(u64::try_from(t.timestamp_millis()).unwrap_or(0))
        });
        flow::check_auth_time(
            &login.reauth,
            auth_time,
            login.started_at,
            UnixMillis::now(),
        )?;

        let claims_json = serde_json::to_value(&claims)
            .map_err(|e| Rejection::IdToken(format!("claims are not JSON: {e}")))?;
        let session = Session {
            deployment: deployment.clone(),
            sub: claims.subject().as_str().to_owned(),
            claims: claims_json,
            id_token: tokens.id_token.to_string(),
            access_token: tokens.access_token,
            access_token_expires_at: tokens.access_token_expires_at,
            expires_at: UnixMillis::now().after(config.session_ttl),
            auth_time,
            op_sid: provider::id_token_sid(&tokens.id_token),
            // The OP can issue the code only after the login started, so a
            // logout it reports after this instant came after the ID token.
            created_at: login.started_at,
        };
        let mut cookies = match storage {
            Storage::Store(store) => {
                // A fresh id for every login, so an id planted before login is useless.
                let id = SessionId::generate();
                store.put_session(&id, session).await?;
                let previous = presented
                    .get(cookie::SESSION_COOKIE)
                    .and_then(SessionId::parse);
                if let Some(previous) = previous {
                    let deleted = match store.get_session(&previous).await {
                        Ok(Some(s)) if s.deployment == *deployment => {
                            store.delete_session(&previous).await
                        }
                        Ok(_) => Ok(()),
                        Err(e) => Err(e),
                    };
                    if let Err(e) = deleted {
                        warn!(error = %e, "could not delete the session replaced by a new login");
                    }
                }
                vec![CookieChange::Set {
                    name: cookie::SESSION_COOKIE.to_owned(),
                    value: id.as_str().to_owned(),
                }]
            }
            Storage::Cookie(keys) => {
                let aad = cookie::aad(&config.issuer, &config.client_id, cookie::SESSION_AAD);
                let sealed = cookie::seal(keys, &aad, &session)?;
                cookie::set_session(&sealed, presented)?
            }
        };
        // Only this login's cookie goes; other logins in flight keep theirs.
        cookies.extend(login_cookie_name.map(CookieChange::Remove));
        Ok(FinishedLogin {
            cookies,
            return_to: login.return_to,
        })
    }

    pub(crate) fn origin(&self) -> &str {
        &self.inner.origin
    }

    pub(crate) fn login_ttl(&self) -> std::time::Duration {
        self.inner.config.login_ttl
    }

    /// The session the browser's cookies hold, if there is one and it has not
    /// expired.
    pub(crate) async fn session(&self, presented: &Presented) -> Result<Option<Session>, Failure> {
        match &self.inner.storage {
            Storage::Store(store) => {
                let Some(id) = presented
                    .get(cookie::SESSION_COOKIE)
                    .and_then(SessionId::parse)
                else {
                    return Ok(None);
                };
                Ok(self.live_stored_session(store.as_ref(), &id).await?)
            }
            Storage::Cookie(keys) => {
                let aad = cookie::aad(
                    &self.inner.config.issuer,
                    &self.inner.config.client_id,
                    cookie::SESSION_AAD,
                );
                let opened = cookie::join_session(presented)
                    .and_then(|sealed| cookie::open(keys, &aad, &sealed));
                Ok(flow::live_session(
                    opened,
                    UnixMillis::now(),
                    self.inner.config.session_ttl,
                ))
            }
        }
    }

    /// This deployment's session under `id`, if it has not expired and the OP
    /// has not ended it. One that has is deleted, and is `None`.
    async fn live_stored_session(
        &self,
        store: &dyn SessionStore,
        id: &SessionId,
    ) -> Result<Option<Session>, StoreError> {
        let stored = store
            .get_session(id)
            .await?
            .filter(|s| s.deployment == self.inner.deployment);
        let now = UnixMillis::now();
        let mut live = flow::live_session(stored.clone(), now, self.inner.config.session_ttl);
        // A session the OP has ended is a missing one, whatever its own
        // expiry says. A store that cannot answer fails the request, never
        // reads as "not ended".
        if let (Some(session), Some(markers)) = (&live, &self.inner.backchannel_logout)
            && self.ended_by_op(markers.as_ref(), session, now).await?
        {
            live = None;
        }
        if stored.is_some()
            && live.is_none()
            && let Err(e) = store.delete_session(id).await
        {
            warn!(error = %e, "could not delete an expired or ended session");
        }
        Ok(live)
    }

    /// Whether a logout token has ended `session` (Back-Channel Logout §2.7).
    async fn ended_by_op(
        &self,
        markers: &dyn SessionStore,
        session: &Session,
        now: UnixMillis,
    ) -> Result<bool, StoreError> {
        let found = markers.get_logouts(&flow::marker_keys(session)).await?;
        let markers = flow::SessionMarkers::from_found(session, &found).ok_or_else(|| {
            StoreError("get_logouts answered with another number of entries than keys".into())
        })?;
        Ok(flow::session_ended(session, &markers, now))
    }

    /// Back-Channel Logout 1.0 §2.6 and §2.7: checks a logout token and
    /// records that the OP ended the sessions it names. The sessions are not
    /// found and deleted; a marker is written, and every session read after it
    /// checks the markers (see `session`). So it works the same on any
    /// instance and whatever the number of sessions, and a repeat of a token
    /// only writes the marker again: it can log the user out once more, which
    /// is what the token said.
    pub(crate) async fn end_sessions(&self, logout_token: &str) -> Result<(), BackchannelError> {
        let Inner {
            config,
            provider,
            deployment,
            backchannel_logout,
            ..
        } = &*self.inner;
        let Some(store) = backchannel_logout else {
            return Err(BackchannelError::Rejected(
                "back-channel logout is off".to_owned(),
            ));
        };
        let reject = |e: &dyn std::fmt::Display| BackchannelError::Rejected(e.to_string());
        let verified = provider
            .verify_logout_token(logout_token)
            .await
            .map_err(|e| reject(&e))?;
        let now = UnixMillis::now();
        let target = flow::check_logout_token(
            verified.typ.as_deref(),
            &verified.claims,
            provider.issuer(),
            &config.client_id,
            now,
        )
        .map_err(|e| reject(&e))?;
        // The marker matters until every session made before it has expired.
        let marker = LogoutMarker {
            logged_out_at: now,
            expires_at: now.after(config.session_ttl),
        };
        // A token with a sid and a sub writes two markers. If either fails, the
        // OP gets a 500; a token it sends again rewrites both.
        for key in target.keys(deployment) {
            store
                .put_logout(&key, marker)
                .await
                .map_err(|e| BackchannelError::Failed(e.into()))?;
        }
        Ok(())
    }

    /// The cookie changes that end the session in the browser.
    pub(crate) fn logout_cookies(&self, presented: &Presented) -> Vec<CookieChange> {
        match &self.inner.storage {
            // Only a cookie the browser sent: a cross-site POST carries none,
            // and clearing one anyway would be a forced logout.
            Storage::Store(_) => presented
                .get(cookie::SESSION_COOKIE)
                .map(|_| CookieChange::Remove(cookie::SESSION_COOKIE.to_owned()))
                .into_iter()
                .collect(),
            Storage::Cookie(_) => cookie::clear_session(presented),
        }
    }

    /// Deletes the session (in store mode) and returns where to send the
    /// browser next.
    pub(crate) async fn logout(&self, presented: &Presented) -> Result<String, Failure> {
        let Inner {
            config,
            provider,
            storage,
            ..
        } = &*self.inner;
        let id_token_hint = match storage {
            Storage::Store(store) => {
                let id = presented
                    .get(cookie::SESSION_COOKIE)
                    .and_then(SessionId::parse);
                match id {
                    // Absent, another deployment's, expired or ended by the
                    // OP: nothing to end here, and no hint for a session the
                    // OP no longer holds.
                    Some(id) => match self.live_stored_session(store.as_ref(), &id).await? {
                        Some(s) => {
                            store.delete_session(&id).await?;
                            Some(s.id_token)
                        }
                        None => None,
                    },
                    None => None,
                }
            }
            // Expired or not, the hint is still the token the OP issued.
            Storage::Cookie(keys) => {
                let aad = cookie::aad(&config.issuer, &config.client_id, cookie::SESSION_AAD);
                cookie::join_session(presented)
                    .and_then(|sealed| cookie::open::<Session>(keys, &aad, &sealed))
                    .map(|s| s.id_token)
            }
        };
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
