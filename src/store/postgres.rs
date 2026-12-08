//! `SessionStore` on Postgres: one table, primary key `(kind, key)`.
//!
//! | kind | key | data | expires_at |
//! |---|---|---|---|
//! | `login` | `<key>` | JSON text of `PendingLogin` | `expires_at` in epoch milliseconds |
//! | `session` | `<id>` | JSON text of `Session` | `expires_at` in epoch milliseconds |
//! | `logout` | `<key>` | JSON text of `LogoutMarker` | `expires_at` in epoch milliseconds |
//!
//! `data` is `text`, not `jsonb`: `jsonb` rejects `\u0000`, which JSON allows
//! in a claim.
//!
//! Nothing deletes expired rows by itself. Call [`PostgresStore::delete_expired`]
//! on a timer. The crate checks `expires_at` itself, so a row that is still
//! there after it expired is rejected anyway.

use async_trait::async_trait;
use serde::{Serialize, de::DeserializeOwned};
use sqlx::PgPool;

use super::{SessionStore, StoreError};
use crate::session::{
    LoginKey, LogoutKey, LogoutMarker, PendingLogin, Session, SessionId, UnixMillis,
};

const LOGIN: &str = "login";
const SESSION: &str = "session";
const LOGOUT: &str = "logout";

/// The index is called `<table>_expires_at_idx`, 15 bytes more, and Postgres
/// cuts identifiers at 63 bytes. A longer table name would get its index name
/// cut, and two such tables could then collide on one index name.
const MAX_TABLE_BYTES: usize = 48;

pub struct PostgresStore {
    pool: PgPool,
    table: String,
}

#[derive(Debug, thiserror::Error)]
#[error(
    "{0:?} is not a usable table name (ASCII letters, digits and `_`, not starting with a digit, at most 48 bytes)"
)]
struct InvalidTableName(String);

impl PostgresStore {
    /// `table` is spliced into SQL (always double-quoted, so reserved words
    /// such as `user` work, and the case is kept), so it must be a plain
    /// identifier: ASCII letters, digits and `_`, not starting with a digit,
    /// at most 48 bytes.
    pub fn new(pool: PgPool, table: impl Into<String>) -> Result<Self, StoreError> {
        let table = table.into();
        let plain = !table.is_empty()
            && table.len() <= MAX_TABLE_BYTES
            && !table.starts_with(|c: char| c.is_ascii_digit())
            && table
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !plain {
            return Err(StoreError(Box::new(InvalidTableName(table))));
        }
        Ok(Self { pool, table })
    }

    /// Creates the table and the index on `expires_at` if they are missing.
    /// Safe to run on every start.
    pub async fn migrate(&self) -> Result<(), StoreError> {
        let t = &self.table;
        let q = self.quoted();
        let mut tx = self.pool.begin().await.map_err(store_error)?;
        // `CREATE … IF NOT EXISTS` is not safe when several instances start
        // at once; the lock makes them take turns.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(format!("rp_bff_migrate:{t}"))
            .execute(&mut *tx)
            .await
            .map_err(store_error)?;
        sqlx::query(&format!(
            "CREATE TABLE IF NOT EXISTS {q} (\
                kind text NOT NULL, \
                key text NOT NULL, \
                data text NOT NULL, \
                expires_at bigint NOT NULL, \
                PRIMARY KEY (kind, key))"
        ))
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
        sqlx::query(&format!(
            "CREATE INDEX IF NOT EXISTS \"{t}_expires_at_idx\" ON {q} (expires_at)"
        ))
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
        tx.commit().await.map_err(store_error)
    }

    /// The table name as a quoted identifier. `new` allows no `"` in it.
    fn quoted(&self) -> String {
        format!("\"{}\"", self.table)
    }

    /// Deletes every row whose `expires_at` has passed and returns how many.
    pub async fn delete_expired(&self) -> Result<u64, StoreError> {
        let done = sqlx::query(&format!(
            "DELETE FROM {} WHERE expires_at <= $1",
            self.quoted()
        ))
        .bind(millis(UnixMillis::now()))
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(done.rows_affected())
    }

    async fn put<T: Serialize + Sync>(
        &self,
        kind: &str,
        key: &str,
        value: &T,
        expires_at: UnixMillis,
    ) -> Result<(), StoreError> {
        let data = serde_json::to_string(value).map_err(store_error)?;
        sqlx::query(&format!(
            "INSERT INTO {} (kind, key, data, expires_at) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (kind, key) DO UPDATE \
             SET data = EXCLUDED.data, expires_at = EXCLUDED.expires_at",
            self.quoted()
        ))
        .bind(kind)
        .bind(key)
        .bind(data)
        .bind(millis(expires_at))
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
    }
}

/// Postgres has no unsigned `bigint`. Every real timestamp fits.
fn millis(t: UnixMillis) -> i64 {
    i64::try_from(t.0).unwrap_or(i64::MAX)
}

fn store_error<E: std::error::Error + Send + Sync + 'static>(e: E) -> StoreError {
    StoreError(Box::new(e))
}

fn decode<T: DeserializeOwned>(row: Option<(String,)>) -> Result<Option<T>, StoreError> {
    row.map(|(data,)| serde_json::from_str(&data).map_err(store_error))
        .transpose()
}

#[async_trait]
impl SessionStore for PostgresStore {
    fn keeps_logout_markers(&self) -> bool {
        true
    }

    async fn put_login(&self, key: &LoginKey, login: PendingLogin) -> Result<(), StoreError> {
        self.put(LOGIN, key.as_str(), &login, login.expires_at)
            .await
    }

    /// One `DELETE … RETURNING`. Of two concurrent callbacks for the same
    /// login, Postgres hands the row to only one.
    async fn take_login(&self, key: &LoginKey) -> Result<Option<PendingLogin>, StoreError> {
        let row = sqlx::query_as(&format!(
            "DELETE FROM {} WHERE kind = '{LOGIN}' AND key = $1 RETURNING data",
            self.quoted()
        ))
        .bind(key.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        decode(row)
    }

    async fn put_session(&self, id: &SessionId, session: Session) -> Result<(), StoreError> {
        self.put(SESSION, id.as_str(), &session, session.expires_at)
            .await
    }

    async fn get_session(&self, id: &SessionId) -> Result<Option<Session>, StoreError> {
        let row = sqlx::query_as(&format!(
            "SELECT data FROM {} WHERE kind = '{SESSION}' AND key = $1",
            self.quoted()
        ))
        .bind(id.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(store_error)?;
        decode(row)
    }

    async fn delete_session(&self, id: &SessionId) -> Result<(), StoreError> {
        sqlx::query(&format!(
            "DELETE FROM {} WHERE kind = '{SESSION}' AND key = $1",
            self.quoted()
        ))
        .bind(id.as_str())
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
    }

    async fn put_logout(&self, key: &LogoutKey, marker: LogoutMarker) -> Result<(), StoreError> {
        self.put(LOGOUT, key.as_str(), &marker, marker.expires_at)
            .await
    }

    /// One `SELECT … key = ANY($1)`. A single statement reads the committed
    /// state as of its start, so a marker written through any instance is seen.
    async fn get_logouts(
        &self,
        keys: &[LogoutKey],
    ) -> Result<Vec<Option<LogoutMarker>>, StoreError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let wanted: Vec<&str> = keys.iter().map(LogoutKey::as_str).collect();
        let rows: Vec<(String, String)> = sqlx::query_as(&format!(
            "SELECT key, data FROM {} WHERE kind = '{LOGOUT}' AND key = ANY($1)",
            self.quoted()
        ))
        .bind(&wanted)
        .fetch_all(&self.pool)
        .await
        .map_err(store_error)?;
        let mut found = std::collections::HashMap::new();
        for (key, data) in rows {
            let marker: LogoutMarker = serde_json::from_str(&data).map_err(store_error)?;
            found.insert(key, marker);
        }
        Ok(keys
            .iter()
            .map(|k| found.get(k.as_str()).copied())
            .collect())
    }
}
