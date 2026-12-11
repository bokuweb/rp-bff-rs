//! A realistic app embedding `rp-bff`: the BFF routes, an app-owned state
//! (per-user notes), a CSRF guard, and a choice of session store.
//!
//! Routes: `GET /` (HTML), `GET /api/me`, `GET|POST /api/notes`,
//! `GET /sensitive` (wants a login from the last five minutes; see
//! `AuthSession::auth_time`), and the crate's `/auth/login`, `/auth/callback`, `POST /auth/logout`, `/auth/session`.
//!
//! # Do I need a database?
//!
//! One instance: no. `MemoryStore` (the default here) is enough, and sessions
//! only disappear when the process restarts. Several instances: yes. A login
//! started on one instance must finish on another, and a session made on one
//! must be seen by all. Use a shared store: the crate ships `DynamoStore`
//! (feature `dynamodb`) and `PostgresStore` (feature `postgres`).
//!
//! The example needs both features (`required-features` in Cargo.toml), so
//! every command below passes `--features dynamodb,postgres`.
//!
//! # Run with the memory store
//!
//! ```sh
//! ISSUER=http://localhost:3000 CLIENT_ID=app CLIENT_SECRET=secret \
//! REDIRECT_URI=http://localhost:8080/auth/callback PORT=8080 \
//!   cargo run --features dynamodb,postgres --example app
//! ```
//!
//! Open `http://localhost:8080/`. Optional: `POST_LOGOUT_REDIRECT_URI`,
//! `CLIENT_AUTH=post` (default `basic`), `SCOPES="profile email"` (`openid` is
//! always sent), `BACKCHANNEL_LOGOUT=1` (serve `POST /auth/backchannel-logout`;
//! register it at the OP, and not with `STORE=cookie`), `RUST_LOG`.
//!
//! # Run two instances on DynamoDB Local
//!
//! ```sh
//! docker run -p 8000:8000 amazon/dynamodb-local
//!
//! export STORE=dynamodb DYNAMODB_CREATE_TABLE=1 \
//!   AWS_ENDPOINT_URL=http://localhost:8000 AWS_REGION=us-east-1 \
//!   AWS_ACCESS_KEY_ID=dummy AWS_SECRET_ACCESS_KEY=dummy \
//!   ISSUER=http://localhost:3000 CLIENT_ID=app CLIENT_SECRET=secret
//! PORT=8080 REDIRECT_URI=http://localhost:8080/auth/callback cargo run --features dynamodb,postgres --example app
//! PORT=8081 REDIRECT_URI=http://localhost:8081/auth/callback cargo run --features dynamodb,postgres --example app
//! ```
//!
//! Both instances share the table `DYNAMODB_TABLE` (default `rp-bff-sessions`).
//! Log in on :8080, then open `http://localhost:8081/`: browsers do not scope
//! cookies by port, so the same session cookie reaches the other instance, and
//! it is found in DynamoDB. In AWS, create the table with your IaC (string key
//! `pk`, TTL attribute `ttl`) and leave `DYNAMODB_CREATE_TABLE` unset.
//!
//! # Run two instances on Postgres
//!
//! ```sh
//! docker run -p 5432:5432 -e POSTGRES_PASSWORD=pw postgres:17
//!
//! export STORE=postgres DATABASE_URL=postgres://postgres:pw@localhost:5432/postgres \
//!   ISSUER=http://localhost:3000 CLIENT_ID=app CLIENT_SECRET=secret
//! ```
//!
//! Then start the two instances as above. The table is `POSTGRES_TABLE`
//! (default `rp_bff`) and the example creates it with `migrate()` at start.
//! Expired rows stay until `delete_expired()` runs; call it on a timer.
//!
//! # Run without a database: the session in an encrypted cookie
//!
//! ```sh
//! export STORE=cookie COOKIE_KEY="$(head -c 32 /dev/urandom | base64)"
//! ```
//!
//! Every instance given the same `COOKIE_KEY` reads the same sessions. To
//! rotate, set the new key in `COOKIE_KEY` and the old one in
//! `COOKIE_PREVIOUS_KEYS` (comma separated) until `session_ttl` has passed.
//! Logout only clears the browser's cookie; see docs/sessions.md.
//!
//! The notes are in memory in each instance and are not shared.

mod config;
mod web;

use std::{
    collections::HashMap,
    process::ExitCode,
    sync::{Arc, Mutex},
};

use rp_bff::{
    Bff, ClientAuth, Config, CookieKeys, DynamoStore, MemoryStore, PostgresStore, Storage,
};
use tracing_subscriber::EnvFilter;

use config::{AppConfig, StoreKind};
use web::AppState;

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,rp_bff=debug".into()),
        )
        .init();

    let app_config = match AppConfig::from_env() {
        Ok(c) => c,
        Err(problems) => {
            eprintln!("invalid configuration:\n{problems}");
            return ExitCode::FAILURE;
        }
    };
    match run(app_config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(app: AppConfig) -> Result<(), Box<dyn std::error::Error>> {
    let mut config = Config::new(
        &app.issuer,
        &app.client_id,
        &app.client_secret,
        &app.redirect_uri,
    )?;
    if app.client_auth_post {
        config = config.client_auth(ClientAuth::Post);
    }
    if let Some(scopes) = &app.scopes {
        config = config.scopes(scopes);
    }
    if let Some(uri) = &app.post_logout_redirect_uri {
        config = config.post_logout_redirect_uri(uri)?;
    }
    // Register `<origin>/auth/backchannel-logout` at the OP as the client's
    // `backchannel_logout_uri`. Not with `STORE=cookie`: `Bff::discover` refuses.
    config = config.backchannel_logout(app.backchannel_logout);

    let storage: Storage = match app.store {
        StoreKind::Memory => Arc::new(MemoryStore::new()).into(),
        StoreKind::DynamoDb {
            table,
            create_table,
        } => {
            let aws = aws_config::defaults(aws_config::BehaviorVersion::latest())
                .load()
                .await;
            let store = DynamoStore::new(aws_sdk_dynamodb::Client::new(&aws), table);
            if create_table {
                store.create_table_if_missing().await?;
            }
            Arc::new(store).into()
        }
        StoreKind::Postgres { url, table } => {
            let pool = sqlx::PgPool::connect(&url).await?;
            let store = PostgresStore::new(pool, table)?;
            store.migrate().await?;
            Arc::new(store).into()
        }
        StoreKind::Cookie { key, previous } => {
            CookieKeys::from_base64(&key, previous.iter().map(String::as_str))?.into()
        }
    };

    let origin = url::Url::parse(&app.redirect_uri)?
        .origin()
        .ascii_serialization();
    let state = AppState {
        bff: Bff::discover(config, storage).await?,
        notes: Arc::new(Mutex::new(HashMap::new())),
        origin: origin.into(),
    };

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", app.port)).await?;
    tracing::info!("listening on {}", listener.local_addr()?);
    axum::serve(listener, web::router(state)).await?;
    Ok(())
}
