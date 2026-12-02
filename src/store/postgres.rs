//! `SessionStore` on Postgres: one table, primary key `(kind, key)`.
//!
//! | kind | key | data | expires_at |
//! |---|---|---|---|
//! | `login` | `<state>` | JSON text of `PendingLogin` | `expires_at` in epoch milliseconds |
//! | `session` | `<id>` | JSON text of `Session` | `expires_at` in epoch milliseconds |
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
use crate::session::{LoginState, PendingLogin, Session, SessionId, UnixMillis};

const LOGIN: &str = "login";
const SESSION: &str = "session";

pub struct PostgresStore {
    pool: PgPool,
    table: String,
}

#[derive(Debug, thiserror::Error)]
#[error(
    "{0:?} is not a plain table name (ASCII letters, digits and `_`, not starting with a digit, at most 63 bytes)"
)]
struct InvalidTableName(String);

impl PostgresStore {
    /// `table` is spliced into SQL, so it must be a plain identifier:
    /// ASCII letters, digits and `_`, not starting with a digit.
    pub fn new(pool: PgPool, table: impl Into<String>) -> Result<Self, StoreError> {
        let table = table.into();
        let plain = !table.is_empty()
            && table.len() <= 63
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
        let mut tx = self.pool.begin().await.map_err(store_error)?;
        // `CREATE … IF NOT EXISTS` is not safe when several instances start
        // at once; the lock makes them take turns.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(format!("rp_bff_migrate:{t}"))
            .execute(&mut *tx)
            .await
            .map_err(store_error)?;
        sqlx::query(&format!(
            "CREATE TABLE IF NOT EXISTS {t} (\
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
            "CREATE INDEX IF NOT EXISTS {t}_expires_at_idx ON {t} (expires_at)"
        ))
        .execute(&mut *tx)
        .await
        .map_err(store_error)?;
        tx.commit().await.map_err(store_error)
    }

    /// Deletes every row whose `expires_at` has passed and returns how many.
    pub async fn delete_expired(&self) -> Result<u64, StoreError> {
        let done = sqlx::query(&format!(
            "DELETE FROM {} WHERE expires_at <= $1",
            self.table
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
            self.table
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
    async fn put_login(&self, state: &LoginState, login: PendingLogin) -> Result<(), StoreError> {
        self.put(LOGIN, state.as_str(), &login, login.expires_at)
            .await
    }

    /// One `DELETE … RETURNING`. Of two concurrent callbacks for the same
    /// state, Postgres hands the row to only one.
    async fn take_login(&self, state: &LoginState) -> Result<Option<PendingLogin>, StoreError> {
        let row = sqlx::query_as(&format!(
            "DELETE FROM {} WHERE kind = '{LOGIN}' AND key = $1 RETURNING data",
            self.table
        ))
        .bind(state.as_str())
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
            self.table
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
            self.table
        ))
        .bind(id.as_str())
        .execute(&self.pool)
        .await
        .map_err(store_error)?;
        Ok(())
    }
}
