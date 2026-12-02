//! `SessionStore` on DynamoDB: one table, string partition key `pk`.
//!
//! | pk | data | ttl |
//! |---|---|---|
//! | `login#<state>` | JSON of `PendingLogin` | epoch seconds of `expires_at` |
//! | `session#<id>` | JSON of `Session` | epoch seconds of `expires_at` |
//!
//! `ttl` exists only so DynamoDB's TTL feature can clean up. The crate checks
//! `expires_at` itself, so a row that outlives its TTL is still rejected.

use std::{collections::HashMap, time::Duration};

use super::{SessionStore, StoreError};
use crate::session::{LoginState, PendingLogin, Session, SessionId, UnixMillis};
use async_trait::async_trait;
use aws_sdk_dynamodb::{
    Client,
    error::DisplayErrorContext,
    types::{
        AttributeDefinition, AttributeValue, BillingMode, KeySchemaElement, KeyType, ReturnValue,
        ScalarAttributeType, TableStatus, TimeToLiveSpecification,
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

    /// Creates the table (on-demand billing) and turns on TTL when the table
    /// does not exist. For DynamoDB Local; in AWS, create the table with IaC.
    pub async fn create_table_if_missing(&self) -> Result<(), StoreError> {
        match self
            .client
            .describe_table()
            .table_name(&self.table)
            .send()
            .await
        {
            Ok(_) => return Ok(()),
            Err(e)
                if e.as_service_error()
                    .is_some_and(|s| s.is_resource_not_found_exception()) => {}
            Err(e) => return Err(store_error(e)),
        }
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
        if let Err(e) = created
            && !e
                .as_service_error()
                .is_some_and(|s| s.is_resource_in_use_exception())
        {
            return Err(store_error(e));
        }
        loop {
            let out = self
                .client
                .describe_table()
                .table_name(&self.table)
                .send()
                .await
                .map_err(store_error)?;
            if out.table().and_then(|t| t.table_status()) == Some(&TableStatus::Active) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        self.client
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
            .await
            .map_err(store_error)?;
        Ok(())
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

fn login_key(state: &LoginState) -> String {
    format!("login#{}", state.as_str())
}

fn session_key(id: &SessionId) -> String {
    format!("session#{}", id.as_str())
}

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
    async fn put_login(&self, state: &LoginState, login: PendingLogin) -> Result<(), StoreError> {
        self.put(login_key(state), &login, login.expires_at).await
    }

    /// One `DeleteItem` that returns the old item. Of two concurrent callbacks
    /// for the same state, DynamoDB hands the item to only one. The condition
    /// makes the loser fail instead of deleting nothing, which DynamoDB Local
    /// needs to stay exclusive under concurrency.
    async fn take_login(&self, state: &LoginState) -> Result<Option<PendingLogin>, StoreError> {
        let out = self
            .client
            .delete_item()
            .table_name(&self.table)
            .key(PK, AttributeValue::S(login_key(state)))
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
}
