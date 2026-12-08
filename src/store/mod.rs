//! Where pending logins and sessions live.

use std::{collections::HashMap, sync::Mutex};

use async_trait::async_trait;

#[cfg(feature = "dynamodb")]
mod dynamodb;
#[cfg(feature = "postgres")]
mod postgres;

#[cfg(feature = "dynamodb")]
pub use dynamodb::DynamoStore;
#[cfg(feature = "postgres")]
pub use postgres::PostgresStore;

use crate::session::{
    LoginKey, LogoutKey, LogoutMarker, PendingLogin, Session, SessionId, UnixMillis,
};

#[derive(Debug, thiserror::Error)]
#[error("session store: {0}")]
pub struct StoreError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Storage for the BFF. The core checks `expires_at` itself, so a store may
/// use its own TTL only to clean up, which can lag behind.
#[async_trait]
pub trait SessionStore: Send + Sync {
    async fn put_login(&self, key: &LoginKey, login: PendingLogin) -> Result<(), StoreError>;

    /// Get and delete in one atomic step, so a callback can be used once.
    async fn take_login(&self, key: &LoginKey) -> Result<Option<PendingLogin>, StoreError>;

    async fn put_session(&self, id: &SessionId, session: Session) -> Result<(), StoreError>;

    async fn get_session(&self, id: &SessionId) -> Result<Option<Session>, StoreError>;

    async fn delete_session(&self, id: &SessionId) -> Result<(), StoreError>;

    /// Whether this store keeps logout markers: true only when it implements
    /// `put_logout` and `get_logouts`. Back-Channel Logout needs them, and
    /// [`Bff::discover`](crate::Bff::discover) refuses to turn it on with a
    /// store that says false.
    fn keeps_logout_markers(&self) -> bool {
        false
    }

    /// Records that the OP ended the sessions `key` names (Back-Channel
    /// Logout). Writing a key again replaces its marker. The marker is kept
    /// until `expires_at`. Implement it, with `get_logouts` and
    /// `keeps_logout_markers`, to use the store with Back-Channel Logout.
    async fn put_logout(&self, key: &LogoutKey, marker: LogoutMarker) -> Result<(), StoreError> {
        let _ = (key, marker);
        Err(no_logout_markers())
    }

    /// The markers for `keys`, one entry per key in the same order, `None` for
    /// a key with no marker. One round trip, however many keys, and it must
    /// see every `put_logout` that has returned, on any instance: a stale read
    /// would let an ended session live on.
    async fn get_logouts(
        &self,
        keys: &[LogoutKey],
    ) -> Result<Vec<Option<LogoutMarker>>, StoreError> {
        let _ = keys;
        Err(no_logout_markers())
    }
}

fn no_logout_markers() -> StoreError {
    StoreError("this store does not keep logout markers".into())
}

const SWEEP_MIN: usize = 1024;

/// Things with a deadline the in-memory maps can sweep by.
trait Expires {
    fn expires_at(&self) -> UnixMillis;
}

impl Expires for PendingLogin {
    fn expires_at(&self) -> UnixMillis {
        self.expires_at
    }
}

impl Expires for Session {
    fn expires_at(&self) -> UnixMillis {
        self.expires_at
    }
}

impl Expires for LogoutMarker {
    fn expires_at(&self) -> UnixMillis {
        self.expires_at
    }
}

/// A map that drops expired entries once it reaches `sweep_at` entries.
/// Doubling `sweep_at` after each sweep keeps inserts amortized O(1) under a
/// flood.
struct Expiring<V> {
    map: HashMap<String, V>,
    sweep_at: usize,
}

impl<V> Default for Expiring<V> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            sweep_at: SWEEP_MIN,
        }
    }
}

impl<V: Expires> Expiring<V> {
    fn insert(&mut self, key: &str, value: V, now: UnixMillis) {
        if self.map.len() >= self.sweep_at {
            self.map.retain(|_, v| !v.expires_at().has_passed(now));
            self.sweep_at = (self.map.len() * 2).max(SWEEP_MIN);
        }
        self.map.insert(key.to_owned(), value);
    }
}

#[derive(Default)]
struct Inner {
    logins: Expiring<PendingLogin>,
    sessions: Expiring<Session>,
    logouts: Expiring<LogoutMarker>,
}

/// In-process store. Sessions are lost on restart and not shared between
/// instances, so use it for development and tests, or a single instance.
#[derive(Default)]
pub struct MemoryStore {
    inner: Mutex<Inner>,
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
    fn keeps_logout_markers(&self) -> bool {
        true
    }

    async fn put_login(&self, key: &LoginKey, login: PendingLogin) -> Result<(), StoreError> {
        self.lock()
            .logins
            .insert(key.as_str(), login, UnixMillis::now());
        Ok(())
    }

    async fn take_login(&self, key: &LoginKey) -> Result<Option<PendingLogin>, StoreError> {
        Ok(self.lock().logins.map.remove(key.as_str()))
    }

    async fn put_session(&self, id: &SessionId, session: Session) -> Result<(), StoreError> {
        self.lock()
            .sessions
            .insert(id.as_str(), session, UnixMillis::now());
        Ok(())
    }

    async fn get_session(&self, id: &SessionId) -> Result<Option<Session>, StoreError> {
        Ok(self.lock().sessions.map.get(id.as_str()).cloned())
    }

    async fn delete_session(&self, id: &SessionId) -> Result<(), StoreError> {
        self.lock().sessions.map.remove(id.as_str());
        Ok(())
    }

    async fn put_logout(&self, key: &LogoutKey, marker: LogoutMarker) -> Result<(), StoreError> {
        self.lock()
            .logouts
            .insert(key.as_str(), marker, UnixMillis::now());
        Ok(())
    }

    async fn get_logouts(
        &self,
        keys: &[LogoutKey],
    ) -> Result<Vec<Option<LogoutMarker>>, StoreError> {
        let inner = self.lock();
        Ok(keys
            .iter()
            .map(|key| inner.logouts.map.get(key.as_str()).copied())
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::session::{Deployment, ReturnTo};

    fn deployment() -> Deployment {
        Deployment {
            issuer: "https://op.example".into(),
            client_id: "client".into(),
        }
    }

    fn login() -> PendingLogin {
        PendingLogin {
            deployment: deployment(),
            nonce: "n".into(),
            pkce_verifier: "v".into(),
            return_to: ReturnTo::root(),
            expires_at: UnixMillis::now().after(Duration::from_secs(60)),
            reauth: Default::default(),
            started_at: UnixMillis(0),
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
                .put_login(&LoginKey::generate(), expired_login())
                .await
                .unwrap();
        }
        assert_eq!(store.lock().logins.map.len(), 10);
    }

    #[tokio::test]
    async fn expired_logins_are_swept_once_the_map_grows_past_the_threshold() {
        let store = MemoryStore::new();
        for _ in 0..SWEEP_MIN {
            store
                .put_login(&LoginKey::generate(), expired_login())
                .await
                .unwrap();
        }
        store
            .put_login(&LoginKey::generate(), login())
            .await
            .unwrap();
        assert_eq!(store.lock().logins.map.len(), 1);
    }

    #[tokio::test]
    async fn the_threshold_doubles_when_a_sweep_frees_little() {
        let store = MemoryStore::new();
        for _ in 0..SWEEP_MIN {
            store
                .put_login(&LoginKey::generate(), login())
                .await
                .unwrap();
        }
        // The sweep found nothing to remove, so the next one waits.
        store
            .put_login(&LoginKey::generate(), login())
            .await
            .unwrap();
        for _ in 0..SWEEP_MIN / 2 {
            store
                .put_login(&LoginKey::generate(), expired_login())
                .await
                .unwrap();
        }
        assert_eq!(store.lock().logins.map.len(), SWEEP_MIN + 1 + SWEEP_MIN / 2);
    }

    fn marker(expires_at: UnixMillis) -> LogoutMarker {
        LogoutMarker {
            logged_out_at: UnixMillis(5),
            expires_at,
        }
    }

    #[tokio::test]
    async fn expired_logout_markers_are_swept_once_the_map_grows_past_the_threshold() {
        let store = MemoryStore::new();
        let key = |i: usize| LogoutKey::of(&deployment(), crate::LogoutKind::Sub, &i.to_string());
        for i in 0..SWEEP_MIN {
            store
                .put_logout(&key(i), marker(UnixMillis(1)))
                .await
                .unwrap();
        }
        let live = marker(UnixMillis::now().after(Duration::from_secs(60)));
        store.put_logout(&key(SWEEP_MIN), live).await.unwrap();
        assert_eq!(store.lock().logouts.map.len(), 1);
        assert_eq!(
            store.get_logouts(&[key(SWEEP_MIN)]).await.unwrap(),
            [Some(live)]
        );
    }

    #[tokio::test]
    async fn take_login_returns_it_once() {
        let store = MemoryStore::new();
        let key = LoginKey::generate();
        store.put_login(&key, login()).await.unwrap();
        assert!(store.take_login(&key).await.unwrap().is_some());
        assert!(store.take_login(&key).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn sessions_are_put_got_and_deleted() {
        let store = MemoryStore::new();
        let id = SessionId::generate();
        let session = Session {
            deployment: deployment(),
            sub: "u".into(),
            claims: serde_json::json!({}),
            id_token: "t".into(),
            access_token: "a".into(),
            access_token_expires_at: None,
            expires_at: UnixMillis::now().after(Duration::from_secs(60)),
            auth_time: None,
            op_sid: None,
            created_at: UnixMillis(0),
        };
        store.put_session(&id, session).await.unwrap();
        assert_eq!(store.get_session(&id).await.unwrap().unwrap().sub, "u");
        store.delete_session(&id).await.unwrap();
        assert!(store.get_session(&id).await.unwrap().is_none());
    }
}
