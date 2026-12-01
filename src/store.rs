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
#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    logins: HashMap<String, PendingLogin>,
    sessions: HashMap<String, Session>,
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
        inner.logins.retain(|_, l| !l.expires_at.has_passed(now));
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
