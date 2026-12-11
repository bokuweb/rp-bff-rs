//! `SessionStore` on DynamoDB: one table, string partition key `pk`.
//!
//! | pk | data | ttl |
//! |---|---|---|
//! | `login#<key>` | JSON of `PendingLogin` | epoch seconds of `expires_at` |
//! | `session#<id>` | JSON of `Session` | epoch seconds of `expires_at` |
//! | `logout#<key>` | JSON of `LogoutMarker` | epoch seconds of `expires_at` |
//!
//! `ttl` exists only so DynamoDB's TTL feature can clean up. The crate checks
//! `expires_at` itself, so a row that outlives its TTL is still rejected.

use std::{collections::HashMap, time::Duration};

use super::{SessionStore, StoreError};
use crate::session::{
    LoginKey, LogoutKey, LogoutMarker, PendingLogin, Session, SessionId, UnixMillis,
};
use async_trait::async_trait;
use aws_sdk_dynamodb::{
    Client,
    error::{DisplayErrorContext, ProvideErrorMetadata},
    types::{
        AttributeDefinition, AttributeValue, BillingMode, KeySchemaElement, KeyType,
        KeysAndAttributes, ReturnValue, ScalarAttributeType, TableStatus, TimeToLiveSpecification,
        TimeToLiveStatus,
    },
};
use serde::{Serialize, de::DeserializeOwned};

const PK: &str = "pk";
const DATA: &str = "data";
const TTL: &str = "ttl";

/// Use [`DynamoStore::new`] with a configured `aws_sdk_dynamodb::Client`.
pub struct DynamoStore {
    client: Client,
    table: String,
}

impl DynamoStore {
    pub fn new(client: Client, table: impl Into<String>) -> Self {
        Self {
            client,
            table: table.into(),
        }
    }

    /// Creates the table (on-demand billing) if it does not exist, and makes
    /// sure TTL is on. For DynamoDB Local; in AWS, create the table with IaC.
    ///
    /// Safe to call from several instances at once, and again after a process
    /// died between creating the table and turning on TTL: TTL is checked on
    /// every call, not only for a table this call created.
    pub async fn create_table_if_missing(&self) -> Result<(), StoreError> {
        match self
            .client
            .describe_table()
            .table_name(&self.table)
            .send()
            .await
        {
            Ok(_) => {}
            Err(e)
                if e.as_service_error()
                    .is_some_and(|s| s.is_resource_not_found_exception()) =>
            {
                self.create_table().await?;
            }
            Err(e) => return Err(store_error(e)),
        }
        self.wait_until_active().await?;
        self.ensure_ttl().await
    }

    async fn create_table(&self) -> Result<(), StoreError> {
        let created = self
            .client
            .create_table()
            .table_name(&self.table)
            .billing_mode(BillingMode::PayPerRequest)
            .attribute_definitions(
                AttributeDefinition::builder()
                    .attribute_name(PK)
                    .attribute_type(ScalarAttributeType::S)
                    .build()
                    .map_err(store_error)?,
            )
            .key_schema(
                KeySchemaElement::builder()
                    .attribute_name(PK)
                    .key_type(KeyType::Hash)
                    .build()
                    .map_err(store_error)?,
            )
            .send()
            .await;
        // Another instance may have created it between our check and now.
        match created {
            Err(e)
                if !e
                    .as_service_error()
                    .is_some_and(|s| s.is_resource_in_use_exception()) =>
            {
                Err(store_error(e))
            }
            _ => Ok(()),
        }
    }

    async fn wait_until_active(&self) -> Result<(), StoreError> {
        loop {
            let out = self
                .client
                .describe_table()
                .table_name(&self.table)
                .send()
                .await
                .map_err(store_error)?;
            if out.table().and_then(|t| t.table_status()) == Some(&TableStatus::Active) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    async fn ensure_ttl(&self) -> Result<(), StoreError> {
        let described = self
            .client
            .describe_time_to_live()
            .table_name(&self.table)
            .send()
            .await
            .map_err(store_error)?;
        let on = described.time_to_live_description().is_some_and(|d| {
            matches!(
                d.time_to_live_status(),
                Some(TimeToLiveStatus::Enabled | TimeToLiveStatus::Enabling)
            ) && d.attribute_name() == Some(TTL)
        });
        if on {
            return Ok(());
        }
        let updated = self
            .client
            .update_time_to_live()
            .table_name(&self.table)
            .time_to_live_specification(
                TimeToLiveSpecification::builder()
                    .enabled(true)
                    .attribute_name(TTL)
                    .build()
                    .map_err(store_error)?,
            )
            .send()
            .await;
        match updated {
            Ok(_) => Ok(()),
            // Another instance turned it on between our check and now. The
            // SDK has no typed error for this one.
            Err(e)
                if e.code() == Some("ValidationException")
                    && e.message().is_some_and(|m| m.contains("already enabled")) =>
            {
                Ok(())
            }
            Err(e) => Err(store_error(e)),
        }
    }

    async fn put<T: Serialize>(
        &self,
        pk: String,
        value: &T,
        expires_at: UnixMillis,
    ) -> Result<(), StoreError> {
        let data = serde_json::to_string(value).map_err(store_error)?;
        self.client
            .put_item()
            .table_name(&self.table)
            .item(PK, AttributeValue::S(pk))
            .item(DATA, AttributeValue::S(data))
            .item(TTL, AttributeValue::N((expires_at.0 / 1000).to_string()))
            .send()
            .await
            .map_err(store_error)?;
        Ok(())
    }
}

fn login_key(key: &LoginKey) -> String {
    format!("login#{}", key.as_str())
}

fn session_key(id: &SessionId) -> String {
    format!("session#{}", id.as_str())
}

fn logout_pk(key: &LogoutKey) -> String {
    format!("logout#{}", key.as_str())
}

/// `BatchGetItem` may leave keys unprocessed (throttling, a size limit). They
/// are asked for again this many times before the read fails: a marker that
/// was not read is a session that was not ended, so a short read is an error.
const BATCH_GET_ATTEMPTS: u32 = 5;

fn decode<T: DeserializeOwned>(item: &HashMap<String, AttributeValue>) -> Result<T, StoreError> {
    let data = item
        .get(DATA)
        .and_then(|v| v.as_s().ok())
        .ok_or_else(|| StoreError("item has no string `data` attribute".into()))?;
    serde_json::from_str(data).map_err(store_error)
}

/// The SDK's own `Display` for a failed call is just "service error". This
/// shows the whole chain (`DisplayErrorContext`) and still exposes the
/// original error as `source`, so callers can downcast to it.
#[derive(Debug)]
struct SdkFailure {
    context: String,
    source: Box<dyn std::error::Error + Send + Sync>,
}

impl std::fmt::Display for SdkFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.context)
    }
}

impl std::error::Error for SdkFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.source)
    }
}

fn store_error<E: std::error::Error + Send + Sync + 'static>(e: E) -> StoreError {
    let context = DisplayErrorContext(&e).to_string();
    StoreError(Box::new(SdkFailure {
        context,
        source: Box::new(e),
    }))
}

#[async_trait]
impl SessionStore for DynamoStore {
    fn keeps_logout_markers(&self) -> bool {
        true
    }

    async fn put_login(&self, key: &LoginKey, login: PendingLogin) -> Result<(), StoreError> {
        self.put(login_key(key), &login, login.expires_at).await
    }

    /// One `DeleteItem` that returns the old item. Of two concurrent callbacks
    /// for the same login, DynamoDB hands the item to only one. The condition
    /// makes the loser fail instead of deleting nothing, which DynamoDB Local
    /// needs to stay exclusive under concurrency.
    async fn take_login(&self, key: &LoginKey) -> Result<Option<PendingLogin>, StoreError> {
        let out = self
            .client
            .delete_item()
            .table_name(&self.table)
            .key(PK, AttributeValue::S(login_key(key)))
            .condition_expression("attribute_exists(#pk)")
            .expression_attribute_names("#pk", PK)
            .return_values(ReturnValue::AllOld)
            .send()
            .await;
        match out {
            Ok(out) => out.attributes().map(decode).transpose(),
            Err(e)
                if e.as_service_error()
                    .is_some_and(|s| s.is_conditional_check_failed_exception()) =>
            {
                Ok(None)
            }
            Err(e) => Err(store_error(e)),
        }
    }

    async fn put_session(&self, id: &SessionId, session: Session) -> Result<(), StoreError> {
        self.put(session_key(id), &session, session.expires_at)
            .await
    }

    /// Strongly consistent, so a logout on one instance is seen by the next
    /// request on another.
    async fn get_session(&self, id: &SessionId) -> Result<Option<Session>, StoreError> {
        let out = self
            .client
            .get_item()
            .table_name(&self.table)
            .key(PK, AttributeValue::S(session_key(id)))
            .consistent_read(true)
            .send()
            .await
            .map_err(store_error)?;
        out.item().map(decode).transpose()
    }

    async fn delete_session(&self, id: &SessionId) -> Result<(), StoreError> {
        self.client
            .delete_item()
            .table_name(&self.table)
            .key(PK, AttributeValue::S(session_key(id)))
            .send()
            .await
            .map_err(store_error)?;
        Ok(())
    }

    async fn put_logout(&self, key: &LogoutKey, marker: LogoutMarker) -> Result<(), StoreError> {
        self.put(logout_pk(key), &marker, marker.expires_at).await
    }

    /// One strongly consistent `BatchGetItem`, so a marker written through one
    /// instance is seen by the next request on another.
    async fn get_logouts(
        &self,
        keys: &[LogoutKey],
    ) -> Result<Vec<Option<LogoutMarker>>, StoreError> {
        // DynamoDB refuses an empty request and a request that repeats a key.
        let mut wanted: Vec<String> = keys.iter().map(logout_pk).collect();
        wanted.sort();
        wanted.dedup();
        if wanted.is_empty() {
            return Ok(Vec::new());
        }
        let mut found: HashMap<String, LogoutMarker> = HashMap::new();
        let mut request = KeysAndAttributes::builder().consistent_read(true);
        for pk in &wanted {
            request = request.keys(HashMap::from([(
                PK.to_owned(),
                AttributeValue::S(pk.clone()),
            )]));
        }
        let mut pending =
            HashMap::from([(self.table.clone(), request.build().map_err(store_error)?)]);
        for attempt in 0..BATCH_GET_ATTEMPTS {
            let out = self
                .client
                .batch_get_item()
                .set_request_items(Some(pending))
                .send()
                .await
                .map_err(store_error)?;
            for item in out
                .responses()
                .and_then(|r| r.get(&self.table))
                .into_iter()
                .flatten()
            {
                let pk = item
                    .get(PK)
                    .and_then(|v| v.as_s().ok())
                    .ok_or_else(|| StoreError("item has no string `pk` attribute".into()))?;
                found.insert(pk.clone(), decode(item)?);
            }
            pending = out
                .unprocessed_keys()
                .filter(|u| u.values().any(|k| !k.keys().is_empty()))
                .cloned()
                .unwrap_or_default();
            if pending.is_empty() {
                return Ok(keys
                    .iter()
                    .map(|k| found.get(&logout_pk(k)).copied())
                    .collect());
            }
            tokio::time::sleep(Duration::from_millis(25 << attempt)).await;
        }
        Err(StoreError(
            "BatchGetItem left keys unprocessed after several attempts".into(),
        ))
    }
}
