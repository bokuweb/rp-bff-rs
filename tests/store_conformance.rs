//! One set of behavior tests for every `SessionStore`, written against
//! `&dyn SessionStore`. To check your own store, call `conformance` with it.
//!
//! `MemoryStore` always runs. DynamoDB runs with the `dynamodb` feature and
//! `RP_BFF_TEST_DYNAMODB_ENDPOINT` (DynamoDB Local; use dummy AWS credentials).
//! Postgres runs with the `postgres` feature and `RP_BFF_TEST_DATABASE_URL`.
//! Without the variable a backend prints a skip line and passes.

use std::{sync::Arc, time::Duration};

use rp_bff::{
    Deployment, LoginKey, LogoutKey, LogoutKind, LogoutMarker, MemoryStore, PendingLogin, Reauth,
    ReturnTo, Session, SessionId, SessionStore, UnixMillis,
};

fn deployment() -> Deployment {
    Deployment {
        issuer: "https://op.example".into(),
        client_id: "client".into(),
    }
}

fn login(nonce: &str) -> PendingLogin {
    PendingLogin {
        deployment: deployment(),
        nonce: nonce.into(),
        pkce_verifier: "verifier".into(),
        return_to: ReturnTo::parse("/back"),
        expires_at: UnixMillis::now().after(Duration::from_secs(60)),
        reauth: Reauth::parse(Some("login"), Some("300")),
        started_at: UnixMillis(1_700_000_000_000),
    }
}

fn session(sub: &str) -> Session {
    Session {
        deployment: deployment(),
        sub: sub.into(),
        claims: serde_json::json!({"sub": sub, "groups": ["a", "b"]}),
        id_token: "id".into(),
        access_token: "access".into(),
        access_token_expires_at: Some(UnixMillis::now().after(Duration::from_secs(30))),
        expires_at: UnixMillis::now().after(Duration::from_secs(60)),
        auth_time: Some(UnixMillis(1_700_000_000_000)),
        op_sid: Some("op-sid".into()),
        created_at: UnixMillis(1_700_000_000_123),
    }
}

/// A fresh name per run, usable as a DynamoDB or Postgres table name (Postgres
/// takes at most 48 bytes).
#[cfg(any(feature = "dynamodb", feature = "postgres"))]
fn fresh_table(prefix: &str) -> String {
    let id = SessionId::generate().as_str().replace('-', "x");
    format!("{prefix}_{}", &id[..30])
}

async fn conformance(store: Arc<dyn SessionStore>) {
    session_put_get_overwrite_delete(&*store).await;
    claims_with_a_nul_character_round_trip(&*store).await;
    take_login_returns_once(&*store).await;
    concurrent_take_login_returns_exactly_one(store.clone()).await;
    login_and_session_with_the_same_key_do_not_collide(&*store).await;
    unknown_keys_are_none(&*store).await;
    logout_markers_round_trip_in_the_order_asked(&*store).await;
    writing_a_logout_marker_again_replaces_it(&*store).await;
    logout_markers_of_other_deployments_and_kinds_are_not_found(&*store).await;
    logout_markers_do_not_collide_with_sessions_and_logins(&*store).await;
}

fn marker(logged_out_at: u64) -> LogoutMarker {
    LogoutMarker {
        logged_out_at: UnixMillis(logged_out_at),
        expires_at: UnixMillis::now().after(Duration::from_secs(60)),
    }
}

/// A value no earlier run of the same table used.
fn fresh_value() -> String {
    SessionId::generate().as_str().to_owned()
}

async fn logout_markers_round_trip_in_the_order_asked(store: &dyn SessionStore) {
    let value = fresh_value();
    let sid = LogoutKey::of(&deployment(), LogoutKind::Sid, &value);
    let sub = LogoutKey::of(&deployment(), LogoutKind::Sub, &value);
    let absent = LogoutKey::of(&deployment(), LogoutKind::Sub, &fresh_value());
    let (m_sid, m_sub) = (marker(1_700_000_000_111), marker(1_700_000_000_222));
    store.put_logout(&sid, m_sid).await.unwrap();
    store.put_logout(&sub, m_sub).await.unwrap();

    let got = store
        .get_logouts(&[sub.clone(), absent.clone(), sid.clone()])
        .await
        .unwrap();
    assert_eq!(got, [Some(m_sub), None, Some(m_sid)]);
    // The same key twice is asked twice, and answered twice.
    let got = store
        .get_logouts(&[sid.clone(), sid.clone()])
        .await
        .unwrap();
    assert_eq!(got, [Some(m_sid), Some(m_sid)]);
    assert_eq!(store.get_logouts(&[absent]).await.unwrap(), [None]);
    assert_eq!(store.get_logouts(&[]).await.unwrap(), []);
}

async fn writing_a_logout_marker_again_replaces_it(store: &dyn SessionStore) {
    let key = LogoutKey::of(&deployment(), LogoutKind::Sub, &fresh_value());
    store.put_logout(&key, marker(1_000)).await.unwrap();
    let later = marker(2_000);
    store.put_logout(&key, later).await.unwrap();
    assert_eq!(store.get_logouts(&[key]).await.unwrap(), [Some(later)]);
}

/// A marker is found by the deployment, kind and value it was written for,
/// and by nothing else. The deployment is part of the key, so RPs of other
/// issuers or client ids that share the store do not see each other's.
async fn logout_markers_of_other_deployments_and_kinds_are_not_found(store: &dyn SessionStore) {
    let value = fresh_value();
    let other_client = Deployment {
        client_id: "another-client".into(),
        ..deployment()
    };
    let other_issuer = Deployment {
        issuer: "https://other-op.example".into(),
        ..deployment()
    };
    let written = LogoutKey::of(&deployment(), LogoutKind::Sub, &value);
    let m = marker(5_000);
    store.put_logout(&written, m).await.unwrap();

    let others = [
        LogoutKey::of(&other_client, LogoutKind::Sub, &value),
        LogoutKey::of(&other_issuer, LogoutKind::Sub, &value),
        LogoutKey::of(&deployment(), LogoutKind::Sid, &value),
        LogoutKey::of(&deployment(), LogoutKind::SubWithoutSid, &value),
        LogoutKey::of(&deployment(), LogoutKind::Sub, &format!("{value}x")),
    ];
    assert_eq!(
        store.get_logouts(&others).await.unwrap(),
        [None, None, None, None, None]
    );
    // Writing another deployment's marker leaves this one's alone.
    store.put_logout(&others[0], marker(9_000)).await.unwrap();
    assert_eq!(store.get_logouts(&[written]).await.unwrap(), [Some(m)]);
}

/// A marker key is shaped like a session id and a login key. The three live
/// apart, whatever string they share.
async fn logout_markers_do_not_collide_with_sessions_and_logins(store: &dyn SessionStore) {
    let key = LogoutKey::of(&deployment(), LogoutKind::Sid, &fresh_value());
    let id = SessionId::parse(key.as_str()).unwrap();
    let login_key = LoginKey::parse(key.as_str()).unwrap();
    let m = marker(7_000);
    store.put_logout(&key, m).await.unwrap();
    assert!(store.get_session(&id).await.unwrap().is_none());
    assert!(store.take_login(&login_key).await.unwrap().is_none());

    store
        .put_session(&id, session("same-string"))
        .await
        .unwrap();
    store
        .put_login(&login_key, login("same-string"))
        .await
        .unwrap();
    assert_eq!(
        store.get_logouts(std::slice::from_ref(&key)).await.unwrap(),
        [Some(m)]
    );
    store.delete_session(&id).await.unwrap();
    assert!(store.take_login(&login_key).await.unwrap().is_some());
    assert_eq!(store.get_logouts(&[key]).await.unwrap(), [Some(m)]);
}

async fn session_put_get_overwrite_delete(store: &dyn SessionStore) {
    let id = SessionId::generate();
    store.put_session(&id, session("first")).await.unwrap();
    let got = store.get_session(&id).await.unwrap().unwrap();
    assert_eq!(got.sub, "first");
    assert_eq!(got.claims["groups"][1], "b");
    assert_eq!(got.id_token, "id");
    assert!(got.access_token_expires_at.is_some());
    assert_eq!(got.auth_time, Some(UnixMillis(1_700_000_000_000)));

    store.put_session(&id, session("second")).await.unwrap();
    assert_eq!(store.get_session(&id).await.unwrap().unwrap().sub, "second");

    store.delete_session(&id).await.unwrap();
    assert!(store.get_session(&id).await.unwrap().is_none());
    // Deleting what is gone is not an error.
    store.delete_session(&id).await.unwrap();
}

/// JSON allows `\u0000` in a string, and Postgres `jsonb` does not.
async fn claims_with_a_nul_character_round_trip(store: &dyn SessionStore) {
    let id = SessionId::generate();
    let mut s = session("nul");
    s.claims = serde_json::json!({"name": "a\u{0000}b", "nested": ["\u{0000}"]});
    store.put_session(&id, s).await.unwrap();
    let got = store.get_session(&id).await.unwrap().unwrap();
    assert_eq!(got.claims["name"], "a\u{0000}b");
    assert_eq!(got.claims["nested"][0], "\u{0000}");
}

async fn take_login_returns_once(store: &dyn SessionStore) {
    let state = LoginKey::generate();
    store.put_login(&state, login("n1")).await.unwrap();
    let taken = store.take_login(&state).await.unwrap().unwrap();
    assert_eq!(taken.nonce, "n1");
    assert_eq!(taken.return_to.as_str(), "/back");
    assert_eq!(taken.reauth, Reauth::parse(Some("login"), Some("300")));
    assert_eq!(taken.started_at, UnixMillis(1_700_000_000_000));
    assert!(store.take_login(&state).await.unwrap().is_none());
}

async fn concurrent_take_login_returns_exactly_one(store: Arc<dyn SessionStore>) {
    let state = LoginKey::generate();
    store.put_login(&state, login("race")).await.unwrap();
    let tasks: Vec<_> = (0..32)
        .map(|_| {
            let (store, state) = (store.clone(), state.clone());
            tokio::spawn(async move { store.take_login(&state).await.unwrap() })
        })
        .collect();
    let mut winners = 0;
    for task in tasks {
        winners += usize::from(task.await.unwrap().is_some());
    }
    assert_eq!(winners, 1);
}

async fn login_and_session_with_the_same_key_do_not_collide(store: &dyn SessionStore) {
    let state = LoginKey::generate();
    let id = SessionId::parse(state.as_str()).unwrap();

    store.put_login(&state, login("shared")).await.unwrap();
    assert!(store.get_session(&id).await.unwrap().is_none());

    store.put_session(&id, session("shared")).await.unwrap();
    // Taking the login must not remove the session, nor the reverse.
    assert!(store.take_login(&state).await.unwrap().is_some());
    assert_eq!(store.get_session(&id).await.unwrap().unwrap().sub, "shared");

    store.put_login(&state, login("again")).await.unwrap();
    store.delete_session(&id).await.unwrap();
    assert_eq!(
        store.take_login(&state).await.unwrap().unwrap().nonce,
        "again"
    );
}

async fn unknown_keys_are_none(store: &dyn SessionStore) {
    assert!(
        store
            .get_session(&SessionId::generate())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .take_login(&LoginKey::generate())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn memory_store_conforms() {
    conformance(Arc::new(MemoryStore::new())).await;
}

#[cfg(feature = "dynamodb")]
mod dynamodb {
    use aws_sdk_dynamodb::{
        Client,
        config::Credentials,
        types::{
            AttributeDefinition, BillingMode, KeySchemaElement, KeyType, ScalarAttributeType,
            TimeToLiveStatus,
        },
    };
    use rp_bff::DynamoStore;

    use super::*;

    async fn client() -> Option<Client> {
        let Ok(endpoint) = std::env::var("RP_BFF_TEST_DYNAMODB_ENDPOINT") else {
            eprintln!("skip: RP_BFF_TEST_DYNAMODB_ENDPOINT is not set");
            return None;
        };
        let aws = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .endpoint_url(endpoint)
            .region("us-east-1")
            .credentials_provider(Credentials::new("x", "x", None, None, "test"))
            .load()
            .await;
        Some(Client::new(&aws))
    }

    async fn delete_table(client: &Client, table: &str) {
        client
            .delete_table()
            .table_name(table)
            .send()
            .await
            .unwrap();
    }

    async fn ttl_attribute(client: &Client, table: &str) -> Option<String> {
        let out = client
            .describe_time_to_live()
            .table_name(table)
            .send()
            .await
            .unwrap();
        let ttl = out.time_to_live_description()?;
        matches!(
            ttl.time_to_live_status(),
            Some(TimeToLiveStatus::Enabled | TimeToLiveStatus::Enabling)
        )
        .then(|| ttl.attribute_name().unwrap_or_default().to_owned())
    }

    #[tokio::test]
    async fn dynamo_store_conforms() {
        let Some(client) = client().await else { return };
        let table = fresh_table("rp_bff_test");
        let store = DynamoStore::new(client.clone(), &table);
        store.create_table_if_missing().await.unwrap();
        // Creating it twice is fine.
        store.create_table_if_missing().await.unwrap();

        conformance(Arc::new(store)).await;

        delete_table(&client, &table).await;
    }

    /// DynamoDB's own TTL feature cleans up logout markers too.
    #[tokio::test]
    async fn a_logout_marker_carries_the_ttl_attribute() {
        let Some(client) = client().await else { return };
        let table = fresh_table("rp_bff_test");
        let store = DynamoStore::new(client.clone(), &table);
        store.create_table_if_missing().await.unwrap();
        let key = LogoutKey::of(&deployment(), LogoutKind::Sid, "s");
        let m = LogoutMarker {
            logged_out_at: UnixMillis(5_000),
            expires_at: UnixMillis(1_900_000_123_456),
        };
        store.put_logout(&key, m).await.unwrap();

        let item = client
            .get_item()
            .table_name(&table)
            .key(
                "pk",
                aws_sdk_dynamodb::types::AttributeValue::S(format!("logout#{}", key.as_str())),
            )
            .consistent_read(true)
            .send()
            .await
            .unwrap();
        let ttl = item.item().unwrap()["ttl"].as_n().unwrap();
        assert_eq!(ttl, "1900000123");
        delete_table(&client, &table).await;
    }

    /// More keys than one batch holds, and keys that repeat.
    #[tokio::test]
    async fn many_logout_markers_are_read_in_one_call() {
        let Some(client) = client().await else { return };
        let table = fresh_table("rp_bff_test");
        let store = DynamoStore::new(client.clone(), &table);
        store.create_table_if_missing().await.unwrap();
        let keys: Vec<_> = (0..100)
            .map(|i| LogoutKey::of(&deployment(), LogoutKind::Sub, &format!("user-{i}")))
            .collect();
        for (i, key) in keys.iter().enumerate().filter(|(i, _)| i % 2 == 0) {
            store.put_logout(key, marker(i as u64)).await.unwrap();
        }
        let got = store.get_logouts(&keys).await.unwrap();
        for (i, got) in got.iter().enumerate() {
            let expected = (i % 2 == 0).then(|| marker(i as u64).logged_out_at);
            assert_eq!(got.map(|m| m.logged_out_at), expected, "user-{i}");
        }
        delete_table(&client, &table).await;
    }

    #[tokio::test]
    async fn instances_creating_the_table_together_all_succeed_with_ttl_on() {
        let Some(client) = client().await else { return };
        let table = fresh_table("rp_bff_test");
        let runs: Vec<_> = (0..4)
            .map(|_| {
                let store = DynamoStore::new(client.clone(), &table);
                tokio::spawn(async move { store.create_table_if_missing().await })
            })
            .collect();
        for run in runs {
            run.await
                .unwrap()
                .expect("a concurrent create_table_if_missing failed");
        }
        assert_eq!(ttl_attribute(&client, &table).await.as_deref(), Some("ttl"));
        delete_table(&client, &table).await;
    }

    /// A process that died between CreateTable and UpdateTimeToLive.
    #[tokio::test]
    async fn a_table_without_ttl_gets_it_on_the_next_call() {
        let Some(client) = client().await else { return };
        let table = fresh_table("rp_bff_test");
        client
            .create_table()
            .table_name(&table)
            .billing_mode(BillingMode::PayPerRequest)
            .attribute_definitions(
                AttributeDefinition::builder()
                    .attribute_name("pk")
                    .attribute_type(ScalarAttributeType::S)
                    .build()
                    .unwrap(),
            )
            .key_schema(
                KeySchemaElement::builder()
                    .attribute_name("pk")
                    .key_type(KeyType::Hash)
                    .build()
                    .unwrap(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(ttl_attribute(&client, &table).await, None);

        let store = DynamoStore::new(client.clone(), &table);
        store.create_table_if_missing().await.unwrap();
        assert_eq!(ttl_attribute(&client, &table).await.as_deref(), Some("ttl"));
        // And once it is on, calling again is still fine.
        store.create_table_if_missing().await.unwrap();

        delete_table(&client, &table).await;
    }
}

#[cfg(feature = "postgres")]
mod postgres {
    use rp_bff::PostgresStore;
    use sqlx::postgres::{PgPool, PgPoolOptions};

    use super::*;

    async fn pool() -> Option<PgPool> {
        let Ok(url) = std::env::var("RP_BFF_TEST_DATABASE_URL") else {
            eprintln!("skip: RP_BFF_TEST_DATABASE_URL is not set");
            return None;
        };
        Some(
            PgPoolOptions::new()
                .max_connections(40)
                .connect(&url)
                .await
                .unwrap(),
        )
    }

    async fn drop_table(pool: &PgPool, table: &str) {
        sqlx::query(&format!("DROP TABLE \"{table}\""))
            .execute(pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn postgres_store_conforms() {
        let Some(pool) = pool().await else { return };
        let table = fresh_table("rp_bff_test");
        let store = PostgresStore::new(pool.clone(), &table).unwrap();
        store.migrate().await.unwrap();
        // Migrating twice is fine.
        store.migrate().await.unwrap();

        conformance(Arc::new(store)).await;

        drop_table(&pool, &table).await;
    }

    #[tokio::test]
    async fn a_reserved_word_is_a_usable_table_name() {
        let Some(pool) = pool().await else { return };
        let store = PostgresStore::new(pool.clone(), "user").unwrap();
        store.migrate().await.unwrap();
        conformance(Arc::new(store)).await;
        drop_table(&pool, "user").await;
    }

    /// The longest name keeps its `expires_at` index under its own name.
    #[tokio::test]
    async fn the_longest_table_name_still_gets_its_index() {
        let Some(pool) = pool().await else { return };
        let table = format!("{:z<48}", fresh_table("rp_bff_long").to_lowercase());
        assert_eq!(table.len(), 48);
        let store = PostgresStore::new(pool.clone(), &table).unwrap();
        store.migrate().await.unwrap();
        let indexes: Vec<(String,)> =
            sqlx::query_as("SELECT indexname::text FROM pg_indexes WHERE tablename = $1")
                .bind(&table)
                .fetch_all(&pool)
                .await
                .unwrap();
        let indexes: Vec<_> = indexes.into_iter().map(|(n,)| n).collect();
        assert!(
            indexes.contains(&format!("{table}_expires_at_idx")),
            "{indexes:?}"
        );
        drop_table(&pool, &table).await;
    }

    #[tokio::test]
    async fn instances_starting_together_can_all_migrate() {
        let Some(pool) = pool().await else { return };
        let table = fresh_table("rp_bff_test");
        let runs: Vec<_> = (0..8)
            .map(|_| {
                let store = PostgresStore::new(pool.clone(), &table).unwrap();
                tokio::spawn(async move { store.migrate().await })
            })
            .collect();
        for run in runs {
            run.await.unwrap().expect("a concurrent migrate failed");
        }
        drop_table(&pool, &table).await;
    }

    #[tokio::test]
    async fn delete_expired_removes_only_rows_past_their_deadline() {
        let Some(pool) = pool().await else { return };
        let table = fresh_table("rp_bff_test");
        let store = PostgresStore::new(pool.clone(), &table).unwrap();
        store.migrate().await.unwrap();

        let past = UnixMillis(1);
        let (old_state, live_state) = (LoginKey::generate(), LoginKey::generate());
        let (old_id, live_id) = (SessionId::generate(), SessionId::generate());
        store
            .put_login(
                &old_state,
                PendingLogin {
                    expires_at: past,
                    ..login("old")
                },
            )
            .await
            .unwrap();
        store.put_login(&live_state, login("live")).await.unwrap();
        store
            .put_session(
                &old_id,
                Session {
                    expires_at: past,
                    ..session("old")
                },
            )
            .await
            .unwrap();
        store.put_session(&live_id, session("live")).await.unwrap();
        let (old_mark, live_mark) = (
            LogoutKey::of(&deployment(), LogoutKind::Sub, "old"),
            LogoutKey::of(&deployment(), LogoutKind::Sub, "live"),
        );
        store
            .put_logout(
                &old_mark,
                LogoutMarker {
                    expires_at: past,
                    ..marker(1)
                },
            )
            .await
            .unwrap();
        store.put_logout(&live_mark, marker(2)).await.unwrap();

        assert_eq!(store.delete_expired().await.unwrap(), 3);
        assert_eq!(store.delete_expired().await.unwrap(), 0);
        assert_eq!(
            store
                .get_logouts(&[old_mark, live_mark])
                .await
                .unwrap()
                .iter()
                .map(Option::is_some)
                .collect::<Vec<_>>(),
            [false, true]
        );

        assert!(store.take_login(&old_state).await.unwrap().is_none());
        assert!(store.get_session(&old_id).await.unwrap().is_none());
        assert!(store.take_login(&live_state).await.unwrap().is_some());
        assert!(store.get_session(&live_id).await.unwrap().is_some());

        drop_table(&pool, &table).await;
    }

    #[tokio::test]
    async fn table_names_must_be_plain_identifiers() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://u@localhost/db")
            .unwrap();
        let longest = "a".repeat(48);
        for ok in ["rp_bff", "_t", "T1", "user", longest.as_str()] {
            assert!(PostgresStore::new(pool.clone(), ok).is_ok(), "{ok}");
        }
        let too_long = "a".repeat(49);
        for bad in [
            too_long.as_str(),
            "",
            "1a",
            "a-b",
            "a b",
            "a;drop table x",
            "a.b",
            "\"a\"",
            "é",
        ] {
            assert!(PostgresStore::new(pool.clone(), bad).is_err(), "{bad}");
        }
    }
}
