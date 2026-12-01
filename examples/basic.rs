//! A minimal app: the BFF routes plus a protected `GET /me`.
//!
//! ```sh
//! ISSUER=http://localhost:3000 CLIENT_ID=app CLIENT_SECRET=secret \
//! REDIRECT_URI=http://localhost:8080/auth/callback PORT=8080 \
//!   cargo run --example basic
//! ```
//!
//! Optional: `CLIENT_AUTH=post` (default `basic`), `SCOPES="profile email"` (`openid` is always sent),
//! `POST_LOGOUT_REDIRECT_URI`.
//!
//! Then open `http://localhost:8080/auth/login?return_to=/me`.

use std::{env, sync::Arc};

use axum::{Json, Router, routing::get};
use rp_bff::{AuthSession, Bff, ClientAuth, Config, MemoryStore};
use serde_json::{Value, json};

fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("set {name}"))
}

async fn me(auth: AuthSession) -> Json<Value> {
    Json(json!({ "sub": auth.sub(), "claims": auth.session().claims }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,rp_bff=debug".into()),
        )
        .init();

    let mut config = Config::new(
        &var("ISSUER"),
        &var("CLIENT_ID"),
        &var("CLIENT_SECRET"),
        &var("REDIRECT_URI"),
    )?;
    if env::var("CLIENT_AUTH").is_ok_and(|v| v == "post") {
        config = config.client_auth(ClientAuth::Post);
    }
    if let Ok(scopes) = env::var("SCOPES") {
        config = config.scopes(scopes.split_whitespace());
    }
    if let Ok(uri) = env::var("POST_LOGOUT_REDIRECT_URI") {
        config = config.post_logout_redirect_uri(&uri)?;
    }

    let bff = Bff::discover(config, Arc::new(MemoryStore::new())).await?;
    let app = Router::<Bff>::new()
        .route("/me", get(me))
        .merge(bff.router())
        .with_state(bff);

    let addr = format!(
        "0.0.0.0:{}",
        env::var("PORT").unwrap_or_else(|_| "8080".into())
    );
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("listening on http://{addr}");
    axum::serve(listener, app).await?;
    Ok(())
}
