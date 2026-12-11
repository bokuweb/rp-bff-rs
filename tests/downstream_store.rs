//! A `SessionStore` written for 0.1.0, which had five methods, as the README
//! invites ("to use another database, implement SessionStore"). It still
//! compiles, and works while Back-Channel Logout is off.

#[macro_use]
mod common;

use std::sync::Arc;

use async_trait::async_trait;
use axum::http::StatusCode;
use common::*;
use rp_bff::{
    Bff, ClientAuth, Config, ConfigError, LoginKey, MemoryStore, PendingLogin, ProviderError,
    Session, SessionId, SessionStore, StoreError,
};

/// Exactly the methods 0.1.0 asked for, kept in a `MemoryStore`.
#[derive(Default)]
struct StoreFor010(MemoryStore);

#[async_trait]
impl SessionStore for StoreFor010 {
    async fn put_login(&self, key: &LoginKey, login: PendingLogin) -> Result<(), StoreError> {
        self.0.put_login(key, login).await
    }
    async fn take_login(&self, key: &LoginKey) -> Result<Option<PendingLogin>, StoreError> {
        self.0.take_login(key).await
    }
    async fn put_session(&self, id: &SessionId, session: Session) -> Result<(), StoreError> {
        self.0.put_session(id, session).await
    }
    async fn get_session(&self, id: &SessionId) -> Result<Option<Session>, StoreError> {
        self.0.get_session(id).await
    }
    async fn delete_session(&self, id: &SessionId) -> Result<(), StoreError> {
        self.0.delete_session(id).await
    }
}

#[tokio::test]
async fn a_store_written_for_0_1_0_works_while_backchannel_logout_is_off() {
    let store: Arc<dyn SessionStore> = Arc::new(StoreFor010::default());
    assert!(!store.keeps_logout_markers());
    let rp = Rp::start(Opts {
        store: Some(store),
        ..Opts::default()
    })
    .await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::OK);
    assert_eq!(
        b.submit(&rp.url("/auth/logout")).await.status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn backchannel_with_a_store_that_keeps_no_logout_markers_is_a_configuration_error() {
    let op = FakeOp::start(ClientAuth::Basic, true).await;
    let config = Config::new(
        &op.issuer,
        CLIENT_ID,
        CLIENT_SECRET,
        "http://127.0.0.1:1/auth/callback",
    )
    .unwrap()
    .backchannel_logout(true);
    let result = Bff::discover(config, Arc::new(StoreFor010::default())).await;
    assert!(
        matches!(
            result,
            Err(ProviderError::Config(
                ConfigError::BackchannelLogoutNeedsMarkers
            ))
        ),
        "{:?}",
        result.err()
    );
    assert_eq!(
        op.jwks_hits(),
        0,
        "refused before the OP was asked anything"
    );
}
