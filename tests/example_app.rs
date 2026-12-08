//! The example app's router (examples/app/web.rs) in front of the fake OP.
#![allow(dead_code)]

mod common;
#[path = "../examples/app/web.rs"]
mod web;

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::http::StatusCode;
use common::*;
use rp_bff::{Bff, Config, MemoryStore, Storage};
use tokio::net::TcpListener;

/// The example app's router (examples/app/web.rs, unchanged) in front of the fake OP.
async fn example_app(op: &FakeOp) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let config = Config::new(
        &op.issuer,
        CLIENT_ID,
        CLIENT_SECRET,
        &format!("{base}/auth/callback"),
    )
    .unwrap();
    let bff = Bff::discover(config, Storage::Store(Arc::new(MemoryStore::new())))
        .await
        .unwrap();
    let app = web::router(web::AppState {
        bff,
        notes: Arc::new(Mutex::new(HashMap::new())),
        origin: base.clone().into(),
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    base
}

/// The OP's clock runs 10 s ahead of the RP's. The callback accepts that (the
/// skew allowance is 30 s), so `/sensitive` must take the fresh login as
/// recent and not send the browser back to `prompt=login` forever.
#[tokio::test]
async fn the_sensitive_page_renders_when_the_op_clock_is_a_little_ahead() {
    let op = FakeOp::start(rp_bff::ClientAuth::Basic, true).await;
    op.set(|o| o.auth_time = AuthTime::SecondsAgo(-10));
    let base = example_app(&op).await;
    let mut b = Browser::new();
    let mut url = format!("{base}/sensitive");
    let mut trail = Vec::new();
    for _ in 0..12 {
        let r = b.get(&url).await;
        trail.push(format!("{} {}", r.status.as_u16(), url.replace(&base, "")));
        if r.status == StatusCode::OK {
            assert!(r.body.contains("Recent login confirmed"), "{}", r.body);
            return;
        }
        assert!(r.status.is_redirection(), "{}: {}", r.status, r.body);
        let next = r.location();
        url = if next.starts_with('/') {
            format!("{base}{next}")
        } else {
            next
        };
    }
    panic!(
        "/sensitive never rendered; the browser went round:\n{}",
        trail
            .iter()
            .map(|l| l.split('?').next().unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// With the OP's clock in step, the same walk ends on the page.
#[tokio::test]
async fn the_sensitive_page_renders_after_a_fresh_login() {
    let op = FakeOp::start(rp_bff::ClientAuth::Basic, true).await;
    op.set(|o| o.auth_time = AuthTime::SecondsAgo(0));
    let base = example_app(&op).await;
    let mut b = Browser::new();
    let mut url = format!("{base}/sensitive");
    for _ in 0..12 {
        let r = b.get(&url).await;
        if r.status == StatusCode::OK {
            assert!(r.body.contains("Recent login confirmed"), "{}", r.body);
            return;
        }
        let next = r.location();
        url = if next.starts_with('/') {
            format!("{base}{next}")
        } else {
            next
        };
    }
    panic!("control did not reach the page");
}
