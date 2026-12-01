//! Where pending logins and sessions live.

use std::{collections::HashMap, sync::Mutex};

use async_trait::async_trait;

use crate::session::{LoginState, PendingLogin, Session, SessionId, UnixMillis};

#[derive(Debug, thiserror::Error)]
#[error("session store: {0}")]
pub struct StoreError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Storage for the BFF. The core checks `expires_at` itself, so a store may
/// use its own TTL only to clean up, which can lag behind (DynamoDB's does).
#[async_trait]
pub trait SessionStore: Send + Sync {
    async fn put_login(&self, state: &LoginState, login: PendingLogin) -> Result<(), StoreError>;

    /// Get and delete in one atomic step, so a callback can be used once.
    async fn take_login(&self, state: &LoginState) -> Result<Option<PendingLogin>, StoreError>;

    async fn put_session(&self, id: &SessionId, session: Session) -> Result<(), StoreError>;

    async fn get_session(&self, id: &SessionId) -> Result<Option<Session>, StoreError>;

    async fn delete_session(&self, id: &SessionId) -> Result<(), StoreError>;
}

/// In-process store. Sessions are lost on restart and not shared between
/// instances, so use it for development and tests, or a single instance.
const SWEEP_MIN: usize = 1024;

#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<Inner>,
}

struct Inner {
    logins: HashMap<String, PendingLogin>,
    /// Sweep expired logins once the map reaches this size. Doubling it after
    /// each sweep keeps `put_login` amortized O(1) under a flood.
    login_sweep_at: usize,
    sessions: HashMap<String, Session>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            logins: HashMap::new(),
            login_sweep_at: SWEEP_MIN,
            sessions: HashMap::new(),
        }
    }
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // Nothing in here can leave the maps half-updated, so a poisoned
        // lock is still usable.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait]
impl SessionStore for MemoryStore {
    async fn put_login(&self, state: &LoginState, login: PendingLogin) -> Result<(), StoreError> {
        let now = UnixMillis::now();
        let mut inner = self.lock();
        if inner.logins.len() >= inner.login_sweep_at {
            inner.logins.retain(|_, l| !l.expires_at.has_passed(now));
            inner.login_sweep_at = (inner.logins.len() * 2).max(SWEEP_MIN);
        }
        inner.logins.insert(state.as_str().to_owned(), login);
        Ok(())
    }

    async fn take_login(&self, state: &LoginState) -> Result<Option<PendingLogin>, StoreError> {
        Ok(self.lock().logins.remove(state.as_str()))
    }

    async fn put_session(&self, id: &SessionId, session: Session) -> Result<(), StoreError> {
        let now = UnixMillis::now();
        let mut inner = self.lock();
        inner.sessions.retain(|_, s| !s.expires_at.has_passed(now));
        inner.sessions.insert(id.as_str().to_owned(), session);
        Ok(())
    }

    async fn get_session(&self, id: &SessionId) -> Result<Option<Session>, StoreError> {
        Ok(self.lock().sessions.get(id.as_str()).cloned())
    }

    async fn delete_session(&self, id: &SessionId) -> Result<(), StoreError> {
        self.lock().sessions.remove(id.as_str());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::session::ReturnTo;

    fn login() -> PendingLogin {
        PendingLogin {
            nonce: "n".into(),
            pkce_verifier: "v".into(),
            return_to: ReturnTo::root(),
            expires_at: UnixMillis::now().after(Duration::from_secs(60)),
        }
    }

    fn expired_login() -> PendingLogin {
        PendingLogin {
            expires_at: UnixMillis(1),
            ..login()
        }
    }

    #[tokio::test]
    async fn put_login_does_not_sweep_below_the_threshold() {
        let store = MemoryStore::new();
        for _ in 0..10 {
            store
                .put_login(&LoginState::generate(), expired_login())
                .await
                .unwrap();
        }
        assert_eq!(store.lock().logins.len(), 10);
    }

    #[tokio::test]
    async fn expired_logins_are_swept_once_the_map_grows_past_the_threshold() {
        let store = MemoryStore::new();
        for _ in 0..SWEEP_MIN {
            store
                .put_login(&LoginState::generate(), expired_login())
                .await
                .unwrap();
        }
        store
            .put_login(&LoginState::generate(), login())
            .await
            .unwrap();
        assert_eq!(store.lock().logins.len(), 1);
    }

    #[tokio::test]
    async fn the_threshold_doubles_when_a_sweep_frees_little() {
        let store = MemoryStore::new();
        for _ in 0..SWEEP_MIN {
            store
                .put_login(&LoginState::generate(), login())
                .await
                .unwrap();
        }
        // The sweep found nothing to remove, so the next one waits.
        store
            .put_login(&LoginState::generate(), login())
            .await
            .unwrap();
        for _ in 0..SWEEP_MIN / 2 {
            store
                .put_login(&LoginState::generate(), expired_login())
                .await
                .unwrap();
        }
        assert_eq!(store.lock().logins.len(), SWEEP_MIN + 1 + SWEEP_MIN / 2);
    }

    #[tokio::test]
    async fn take_login_returns_it_once() {
        let store = MemoryStore::new();
        let state = LoginState::generate();
        store.put_login(&state, login()).await.unwrap();
        assert!(store.take_login(&state).await.unwrap().is_some());
        assert!(store.take_login(&state).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn sessions_are_put_got_and_deleted() {
        let store = MemoryStore::new();
        let id = SessionId::generate();
        let session = Session {
            sub: "u".into(),
            claims: serde_json::json!({}),
            id_token: "t".into(),
            access_token: "a".into(),
            access_token_expires_at: None,
            expires_at: UnixMillis::now().after(Duration::from_secs(60)),
        };
        store.put_session(&id, session).await.unwrap();
        assert_eq!(store.get_session(&id).await.unwrap().unwrap().sub, "u");
        store.delete_session(&id).await.unwrap();
        assert!(store.get_session(&id).await.unwrap().is_none());
    }
}
