#[macro_use]
mod common;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::http::StatusCode;
use common::*;
use rp_bff::{
    Bff, ClientAuth, Config, ConfigError, CookieKeys, Deployment, LoginKey, LogoutKey, LogoutKind,
    LogoutMarker, MemoryStore, PendingLogin, ProviderError, Session, SessionId, SessionStore,
    StoreError, UnixMillis,
};
use serde_json::json;

both_modes! {
async fn happy_path(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();

    let login = b.get(&rp.login_url(Some("/dashboard"))).await;
    assert_eq!(login.status, StatusCode::SEE_OTHER);
    let authorize_url = login.location();
    assert!(authorize_url.starts_with(&format!("{}/authorize?", rp.op.issuer)));
    let q = query(&authorize_url);
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], CLIENT_ID);
    assert_eq!(q["redirect_uri"], rp.url("/auth/callback"));
    assert_eq!(q["scope"], "openid");
    assert!(!q["state"].is_empty());
    assert!(!q["nonce"].is_empty());
    assert_eq!(q["code_challenge_method"], "S256");
    assert!(!q["code_challenge"].is_empty());

    let (login_cookie_name, _) = login_cookie(&login);
    assert_eq!(
        login_cookie_name,
        format!("{LOGIN_COOKIE_PREFIX}{}", &q["state"][..8]),
        "one cookie per login, named after its state"
    );
    let login_cookie = login.set_cookie(&login_cookie_name).expect("login cookie");
    match mode {
        Mode::Store => {
            // `<state>.<secret>.<expires_at>`, and the secret is in no URL.
            let value = login_cookie.split(';').next().unwrap();
            let rest = value
                .strip_prefix(&format!("{login_cookie_name}={}.", q["state"]))
                .unwrap_or_else(|| panic!("{login_cookie}"));
            let (secret, expires_at) = rest.split_once('.').unwrap();
            assert_eq!(secret.len(), 43, "{login_cookie}");
            assert!(!authorize_url.contains(secret), "{authorize_url}");
            assert!(expires_at.parse::<u64>().is_ok(), "{login_cookie}");
        }
        Mode::Cookie => assert!(
            login_cookie.starts_with(&format!("{login_cookie_name}="))
                && !login_cookie.contains(&q["state"]),
            "the login cookie is sealed, not the bare state: {login_cookie}"
        ),
    }
    assert!(login_cookie.contains("Max-Age=600"), "{login_cookie}");
    assert_cookie_attrs(&login_cookie);

    let callback_url = b.get(&authorize_url).await.location();
    assert_eq!(query(&callback_url)["iss"], rp.op.issuer);
    let callback = b.get(&callback_url).await;
    assert_eq!(callback.status, StatusCode::SEE_OTHER);
    assert_eq!(callback.location(), "/dashboard");
    let session_cookie = callback
        .set_cookie(mode.session_cookie())
        .expect("session cookie");
    assert_cookie_attrs(&session_cookie);
    assert!(
        callback
            .set_cookie(&login_cookie_name)
            .unwrap()
            .contains("Max-Age=0"),
        "login cookie is cleared"
    );

    let session = b.get(&rp.url("/auth/session")).await;
    assert_eq!(session.status, StatusCode::OK);
    assert_eq!(session.json()["sub"], SUB);
    assert_eq!(session.json()["claims"]["email"], "user@example.com");
    assert_eq!(session.headers["cache-control"], "no-store");
    assert!(
        !session.body.contains("access-token-1"),
        "tokens stay server-side"
    );

    let tokens = rp.op.token_requests();
    assert_eq!(tokens.len(), 1);
    assert!(
        tokens[0].pkce_verified,
        "the OP verified the S256 code_verifier"
    );
    assert!(
        tokens[0]
            .authorization
            .as_deref()
            .unwrap()
            .starts_with("Basic ")
    );
    assert_eq!(tokens[0].form["grant_type"], "authorization_code");
}

async fn client_secret_post_sends_credentials_in_the_body(mode) {
    let rp = Rp::start(Opts {
        client_auth: ClientAuth::Post,
        ..Opts::mode(mode)
    })
    .await;
    let mut b = Browser::new();
    let callback = rp.login(&mut b, None).await;
    assert_eq!(callback.status, StatusCode::SEE_OTHER);
    assert_eq!(callback.location(), "/");

    let tokens = rp.op.token_requests();
    assert_eq!(tokens[0].authorization, None);
    assert_eq!(tokens[0].form["client_id"], CLIENT_ID);
    assert_eq!(tokens[0].form["client_secret"], CLIENT_SECRET);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::OK);
}

async fn callback_without_login_cookie_is_rejected(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut victim = Browser::new();
    let (_, callback_url) = rp.begin(&mut victim, None).await;

    let mut other = Browser::new();
    let resp = other.get(&callback_url).await;
    assert_generic_400(&resp);
    assert_eq!(
        session_status(&rp, &mut other).await,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        rp.op.token_requests().is_empty(),
        "no code exchange happened"
    );
}

async fn state_in_query_must_match_login_cookie(mode) {
    // Login CSRF: the attacker finishes the authorize step in their own
    // browser and hands the callback URL (a valid code and a valid pending
    // state) to the victim, whose browser holds a different login cookie.
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut victim = Browser::new();
    let (victim_login, _) = rp.begin(&mut victim, None).await;
    let mut attacker = Browser::new();
    let (attacker_login, attacker_callback) = rp.begin(&mut attacker, None).await;

    let resp = victim.get(&attacker_callback).await;
    assert_generic_400(&resp);

    // A cookie under the attacker's login's name but holding the victim's
    // login is refused too.
    let (attacker_name, _) = login_cookie(&attacker_login);
    let (_, victim_value) = login_cookie(&victim_login);
    victim.set_cookie(&rp.base, &attacker_name, &victim_value);
    assert_generic_400(&victim.get(&attacker_callback).await);
    assert_eq!(
        session_status(&rp, &mut victim).await,
        StatusCode::UNAUTHORIZED
    );
    assert!(rp.op.token_requests().is_empty());

    // The refusal did not consume the attacker's pending login.
    assert_eq!(
        attacker.get(&attacker_callback).await.status,
        StatusCode::SEE_OTHER
    );
}

async fn two_logins_in_one_browser_both_complete(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let (_, first) = rp.begin(&mut b, Some("/one")).await;
    let (_, second) = rp.begin(&mut b, Some("/two")).await;

    let resp = b.get(&first).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "body: {}", resp.body);
    assert_eq!(resp.location(), "/one");
    let resp = b.get(&second).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "body: {}", resp.body);
    assert_eq!(resp.location(), "/two");
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::OK);
}

async fn two_logins_started_at_once_both_complete(mode) {
    // Two tabs restored together: both requests leave with the same cookies,
    // before either response comes back.
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let (mut tab1, mut tab2) = (b.clone(), b.clone());
    let (u1, u2) = (rp.login_url(Some("/one")), rp.login_url(Some("/two")));
    let (l1, l2) = tokio::join!(tab1.get(&u1), tab2.get(&u2));
    b.apply(&rp.base, &l1);
    b.apply(&rp.base, &l2);
    let first = b.get(&l1.location()).await.location();
    let second = b.get(&l2.location()).await.location();

    let resp = b.get(&first).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "body: {}", resp.body);
    assert_eq!(resp.location(), "/one");
    let resp = b.get(&second).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "body: {}", resp.body);
    assert_eq!(resp.location(), "/two");
}

async fn finishing_one_login_clears_only_its_own_cookie(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let (first_login, first) = rp.begin(&mut b, None).await;
    let (second_login, _) = rp.begin(&mut b, None).await;
    let (first_name, _) = login_cookie(&first_login);
    let (second_name, _) = login_cookie(&second_login);
    assert_ne!(first_name, second_name);

    let resp = b.get(&first).await;
    assert!(resp.set_cookie(&first_name).unwrap().contains("Max-Age=0"));
    assert!(resp.set_cookie(&second_name).is_none());
    assert!(b.cookie(&rp.base, &second_name).is_some());
}

async fn iss_mismatch_is_rejected(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    rp.op.set(|b| b.iss_param = IssParam::Wrong);
    let mut b = Browser::new();
    let resp = rp.login(&mut b, None).await;
    assert_generic_400(&resp);
    assert!(
        rp.op.token_requests().is_empty(),
        "rejected before the code exchange"
    );
}

async fn missing_iss_is_rejected_when_the_op_advertises_support(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    rp.op.set(|b| b.iss_param = IssParam::Omit);
    let mut b = Browser::new();
    assert_generic_400(&rp.login(&mut b, None).await);
}

async fn missing_iss_is_accepted_when_the_op_does_not_advertise_support(mode) {
    let rp = Rp::start(Opts {
        advertise_iss: false,
        ..Opts::mode(mode)
    })
    .await;
    rp.op.set(|b| b.iss_param = IssParam::Omit);
    let mut b = Browser::new();
    assert_eq!(rp.login(&mut b, None).await.status, StatusCode::SEE_OTHER);
}

async fn id_token_with_wrong_nonce_is_rejected(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    rp.op
        .set(|b| b.nonce_override = Some("not-the-nonce".into()));
    let mut b = Browser::new();
    let resp = rp.login(&mut b, None).await;
    assert_generic_400(&resp);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

async fn error_from_the_op_is_rejected(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    rp.op.set(|b| b.error = Some("access_denied".into()));
    let mut b = Browser::new();
    assert_generic_400(&rp.login(&mut b, None).await);
    assert!(rp.op.token_requests().is_empty());

    // An error wins even when the OP also sends a code that would work.
    rp.op.set(|b| b.code_with_error = true);
    let mut b = Browser::new();
    assert_generic_400(&rp.login(&mut b, None).await);
    assert!(
        rp.op.token_requests().is_empty(),
        "the code must not be exchanged"
    );
}

async fn return_to_outside_the_site_falls_back_to_root(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    for evil in [
        "//evil.example",
        "https://evil.example",
        "/\\evil.example",
        "dashboard",
    ] {
        let mut b = Browser::new();
        let resp = rp.login(&mut b, Some(evil)).await;
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{evil}");
        assert_eq!(resp.location(), "/", "return_to={evil}");
    }
}

async fn logout_ends_the_session_and_redirects_to_the_op(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    assert_eq!(rp.login(&mut b, None).await.status, StatusCode::SEE_OTHER);
    let mut stolen = b.clone();
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::OK);

    let get = b.get(&rp.url("/auth/logout")).await;
    assert_eq!(
        get.status,
        StatusCode::METHOD_NOT_ALLOWED,
        "logout is POST only"
    );
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::OK);

    let out = b.submit(&rp.url("/auth/logout")).await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    assert!(
        out.set_cookie(mode.session_cookie())
            .unwrap()
            .contains("Max-Age=0")
    );
    let location = out.location();
    assert!(
        location.starts_with(&format!("{}/logout?", rp.op.issuer)),
        "{location}"
    );
    let q = query(&location);
    assert_eq!(q["id_token_hint"], rp.op.last_id_token());
    assert_eq!(q["client_id"], CLIENT_ID);
    assert_eq!(q["post_logout_redirect_uri"], rp.url("/"));

    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
    match mode {
        Mode::Store => assert_eq!(
            session_status(&rp, &mut stolen).await,
            StatusCode::UNAUTHORIZED,
            "the session is gone server-side, not just in the browser"
        ),
        // Nothing server-side to delete: a copied cookie lives to its expiry.
        Mode::Cookie => assert_eq!(session_status(&rp, &mut stolen).await, StatusCode::OK),
    }
}

async fn login_survives_key_rotation(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    assert_eq!(rp.op.jwks_hits(), 1, "discovery fetched the JWKS");
    rp.op.set(|b| {
        b.signing_key = 1;
        b.jwks_keys = vec![1];
    });
    let mut b = Browser::new();
    assert_eq!(rp.login(&mut b, None).await.status, StatusCode::SEE_OTHER);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::OK);
    assert_eq!(rp.op.jwks_hits(), 2, "refetched once");
}

async fn expired_session_is_rejected(mode) {
    let rp = Rp::start(Opts {
        session_ttl: Some(Duration::from_millis(600)),
        ..Opts::mode(mode)
    })
    .await;
    let mut b = Browser::new();
    assert_eq!(rp.login(&mut b, None).await.status, StatusCode::SEE_OTHER);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
    assert_eq!(b.get(&rp.url("/me")).await.status, StatusCode::UNAUTHORIZED);
}

async fn expired_login_is_rejected(mode) {
    let rp = Rp::start(Opts {
        login_ttl: Some(Duration::from_millis(300)),
        ..Opts::mode(mode)
    })
    .await;
    let mut b = Browser::new();
    let (_, callback_url) = rp.begin(&mut b, None).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_generic_400(&b.get(&callback_url).await);
    assert!(rp.op.token_requests().is_empty());
}

async fn auth_session_extractor_guards_app_routes(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    assert_eq!(b.get(&rp.url("/me")).await.status, StatusCode::UNAUTHORIZED);

    rp.login(&mut b, None).await;
    let me = b.get(&rp.url("/me")).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body, format!("hello {SUB}"));

    b.set_cookie(&rp.base, mode.session_cookie(), "garbage");
    assert_eq!(b.get(&rp.url("/me")).await.status, StatusCode::UNAUTHORIZED);
}

async fn an_expired_access_token_is_not_handed_out(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    rp.op.set(|b| b.access_token_ttl = 1);
    let mut b = Browser::new();
    rp.login(&mut b, None).await;
    assert_eq!(b.get(&rp.url("/token")).await.body, "access-token-1");

    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(b.get(&rp.url("/token")).await.body, "none");
    // The login itself still stands; only the token is stale.
    assert_eq!(b.get(&rp.url("/me")).await.status, StatusCode::OK);
}

async fn a_huge_expires_in_does_not_expire_the_access_token(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    // 2^61 seconds is 125 * 2^64 milliseconds: truncated to u64, exactly now.
    rp.op.set(|b| b.access_token_ttl = 1 << 61);
    let mut b = Browser::new();
    rp.login(&mut b, None).await;
    assert_eq!(b.get(&rp.url("/token")).await.body, "access-token-1");
}

async fn a_session_cookie_under_an_encoded_name_is_not_a_session(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut attacker = Browser::new();
    rp.login(&mut attacker, None).await;
    for twin in 0..2 {
        // Session fixation: the attacker's session, tossed into the victim's browser.
        let mut victim = Browser::new();
        for (name, value) in attacker.cookies(&rp.base) {
            victim.set_cookie(&rp.base, &encoded_twins(&name)[twin], &value);
        }
        let me = victim.get(&rp.url("/me")).await;
        assert_eq!(me.status, StatusCode::UNAUTHORIZED, "{}", encoded_twins(mode.session_cookie())[twin]);
        assert_eq!(session_status(&rp, &mut victim).await, StatusCode::UNAUTHORIZED);
    }
}

async fn a_login_cookie_under_an_encoded_name_does_not_finish_a_login(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    for twin in 0..2 {
        // Login CSRF: the attacker's login, finished in the victim's browser.
        let mut attacker = Browser::new();
        let (login, callback) = rp.begin(&mut attacker, Some("/dashboard")).await;
        let (name, value) = login_cookie(&login);
        let mut victim = Browser::new();
        victim.set_cookie(&rp.base, &encoded_twins(&name)[twin], &value);
        assert_generic_400(&victim.get(&callback).await);
        assert_eq!(session_status(&rp, &mut victim).await, StatusCode::UNAUTHORIZED);
    }
}

async fn an_encoded_twin_does_not_override_the_real_session_cookie(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut victim = Browser::new();
    rp.login(&mut victim, None).await;
    rp.op.set(|b| b.sub = "attacker".into());
    let mut attacker = Browser::new();
    rp.login(&mut attacker, None).await;
    for twin in 0..2 {
        // The tossed cookie comes last: browsers order equal-path cookies by
        // creation time, and it was set after the victim logged in.
        let header = victim
            .cookies(&rp.base)
            .into_iter()
            .chain(
                attacker
                    .cookies(&rp.base)
                    .into_iter()
                    .map(|(name, value)| (encoded_twins(&name)[twin].clone(), value)),
            )
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ");
        let me = victim.get_with_cookie_header(&rp.url("/me"), &header).await;
        assert_eq!(me.body, format!("hello {SUB}"));
    }
}

async fn repeated_logins_keep_only_the_newest_three_login_cookies(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    // A cross-site page can drive `/auth/login` as often as it likes. `"`
    // doubles under JSON escaping, so this is the biggest login cookie.
    let return_to = format!("/{}", "\"".repeat(511));
    let mut callbacks = Vec::new();
    for _ in 0..10 {
        callbacks.push(rp.begin(&mut b, Some(&return_to)).await.1);
    }
    let cookies = b.cookies(&rp.base);
    let logins = cookies
        .iter()
        .filter(|(name, _)| name.starts_with(LOGIN_COOKIE_PREFIX))
        .count();
    assert!(logins <= 3, "{logins} login cookies");
    let header: usize = cookies.iter().map(|(n, v)| n.len() + v.len() + 3).sum();
    assert!(header <= 3 * 4096, "a {header} byte Cookie header");

    for callback in callbacks[7..].iter().rev() {
        let done = b.get(callback).await;
        assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    }
    assert_generic_400(&b.get(&callbacks[6]).await);
}

async fn starting_a_login_removes_unreadable_login_cookies(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let (login, callback) = rp.begin(&mut b, None).await;
    let (_, value) = login_cookie(&login);
    // Junk, and a real login's cookie under a name that is not its own.
    let junk = format!("{LOGIN_COOKIE_PREFIX}junkjunk");
    let moved = format!("{LOGIN_COOKIE_PREFIX}movedmvd");
    b.set_cookie(&rp.base, &junk, "junk");
    b.set_cookie(&rp.base, &moved, &value);
    let next = b.get(&rp.login_url(None)).await;
    assert_eq!(next.status, StatusCode::SEE_OTHER);
    for name in [&junk, &moved] {
        assert!(
            next.set_cookie(name).is_some_and(|c| c.contains("Max-Age=0")),
            "{name}: {:?}",
            next.set_cookies()
        );
    }
    assert_eq!(b.get(&callback).await.status, StatusCode::SEE_OTHER);
}

async fn a_logout_without_a_session_cookie_touches_no_cookie(mode) {
    // A logout that carries no session cookie (the browser dropped it, or
    // never had one) must not clear one either.
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let out = b.submit(&rp.url("/auth/logout")).await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    assert_eq!(
        out.set_cookies(),
        Vec::<String>::new(),
        "logout without a session cookie set cookies"
    );
}

async fn malformed_callback_query_gets_the_uniform_400(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let (_, callback_url) = rp.begin(&mut b, None).await;

    let resp = b.get(&format!("{callback_url}&state=x")).await;
    assert_generic_400(&resp);
    assert_eq!(resp.body, "login failed");
    assert_eq!(resp.headers["cache-control"], "no-store");
    assert!(rp.op.token_requests().is_empty());
}

async fn malformed_login_query_falls_back_to_root(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let login = b
        .get(&rp.url("/auth/login?return_to=/a&return_to=/b"))
        .await;
    assert_eq!(login.status, StatusCode::SEE_OTHER, "body: {}", login.body);
    let callback_url = b.get(&login.location()).await.location();
    assert_eq!(b.get(&callback_url).await.location(), "/");
}

async fn unauthenticated_responses_are_not_cached(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let resp = b.get(&rp.url("/auth/session")).await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    assert_eq!(resp.headers["cache-control"], "no-store");
}
}

/// Two deployments sharing one store, as `(a, b)`: `b` has another client id
/// at the same OP.
async fn two_clients_sharing_a_store() -> (Rp, Rp) {
    let store: Arc<dyn SessionStore> = Arc::new(MemoryStore::new());
    let a = Rp::start(Opts {
        store: Some(store.clone()),
        ..Opts::default()
    })
    .await;
    let b = Rp::start_on(
        a.op.clone(),
        Opts {
            client_id: "another-client",
            store: Some(store),
            ..Opts::default()
        },
    )
    .await;
    (a, b)
}

#[tokio::test]
async fn store_mode_a_session_is_not_accepted_by_another_client_sharing_the_store() {
    let (a, b) = two_clients_sharing_a_store().await;
    let mut browser = Browser::new();
    a.login(&mut browser, None).await;
    let sid = browser.cookie(&a.base, "__Host-bff-session").unwrap();

    // Same host, other port: a real browser sends the same cookie (cookies
    // are not scoped by port). The harness jar is per host:port, so copy it.
    browser.set_cookie(&b.base, "__Host-bff-session", &sid);
    let me = browser.get(&b.url("/me")).await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED, "{}", me.body);
    assert_eq!(b.op.token_requests().len(), 1);

    // Nor does the other client delete it.
    browser.submit(&b.url("/auth/logout")).await;
    assert_eq!(session_status(&a, &mut browser).await, StatusCode::OK);
}

#[tokio::test]
async fn store_mode_a_session_is_not_accepted_or_deleted_under_another_issuer() {
    let store: Arc<dyn SessionStore> = Arc::new(MemoryStore::new());
    let opts = Opts {
        store: Some(store),
        ..Opts::default()
    };
    let a = Rp::start(opts.clone()).await;
    let b = Rp::start(opts).await;
    let mut browser = Browser::new();
    a.login(&mut browser, None).await;
    let sid = browser.cookie(&a.base, "__Host-bff-session").unwrap();

    browser.set_cookie(&b.base, "__Host-bff-session", &sid);
    assert_eq!(
        session_status(&b, &mut browser).await,
        StatusCode::UNAUTHORIZED
    );
    // A login at `b` replaces the session the browser had only if it was b's.
    assert_eq!(
        b.login(&mut browser, None).await.status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(session_status(&a, &mut browser).await, StatusCode::OK);
}

#[tokio::test]
async fn store_mode_a_pending_login_is_not_finished_by_another_client_sharing_the_store() {
    let (a, b) = two_clients_sharing_a_store().await;
    let mut browser = Browser::new();
    let (login, callback) = a.begin(&mut browser, Some("/here")).await;
    let (name, value) = login_cookie(&login);

    browser.set_cookie(&b.base, &name, &value);
    let at_b = callback.replacen(&a.base, &b.base, 1);
    assert_generic_400(&browser.get(&at_b).await);
    assert!(
        a.op.token_requests().is_empty(),
        "the login must be refused before the code is exchanged"
    );
    // The refusal did not consume a's pending login.
    let done = browser.get(&callback).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    assert_eq!(done.location(), "/here");
}

#[tokio::test]
async fn replaying_a_callback_is_rejected() {
    let rp = Rp::start(Opts::default()).await;
    let mut b = Browser::new();
    let (_, callback_url) = rp.begin(&mut b, None).await;
    let mut replayer = b.clone();

    assert_eq!(b.get(&callback_url).await.status, StatusCode::SEE_OTHER);
    let replay = replayer.get(&callback_url).await;
    assert_generic_400(&replay);
    assert_eq!(
        rp.op.token_requests().len(),
        1,
        "the code is exchanged once"
    );
}

// Cookie mode only: the session is in the cookie itself.

const CHUNK_PREFIX: &str = "__Host-bff-sess.";

fn session_chunks(b: &Browser, rp: &Rp) -> Vec<(String, String)> {
    b.cookies(&rp.base)
        .into_iter()
        .filter(|(name, _)| name.starts_with(CHUNK_PREFIX))
        .collect()
}

fn cookie_opts() -> Opts {
    Opts::mode(Mode::Cookie)
}

/// An ID token big enough that the sealed session needs several chunks.
const BIG: usize = 6000;

#[tokio::test]
async fn cookie_mode_session_cookie_does_not_hold_the_session_in_clear() {
    let rp = Rp::start(cookie_opts()).await;
    let mut b = Browser::new();
    let callback = rp.login(&mut b, None).await;
    assert_eq!(callback.status, StatusCode::SEE_OTHER);

    let id_token = rp.op.last_id_token();
    let payload = id_token.split('.').nth(1).unwrap();
    let lines: Vec<_> = callback
        .set_cookies()
        .into_iter()
        .filter(|c| c.starts_with(CHUNK_PREFIX))
        .collect();
    assert!(
        !lines.is_empty(),
        "no {CHUNK_PREFIX}N cookie in {:?}",
        callback.set_cookies()
    );
    for line in &lines {
        assert_cookie_attrs(line);
        for secret in [
            SUB,
            id_token.as_str(),
            payload,
            "access-token-1",
            "user@example.com",
        ] {
            assert!(!line.contains(secret), "{secret} is in clear in {line}");
        }
    }
}

#[tokio::test]
async fn cookie_mode_tampered_session_cookie_is_rejected() {
    let rp = Rp::start(cookie_opts()).await;
    let mut b = Browser::new();
    rp.login(&mut b, None).await;
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::OK);

    let chunks = session_chunks(&b, &rp);
    assert!(!chunks.is_empty(), "no {CHUNK_PREFIX}N cookie after login");
    let (name, value) = chunks[0].clone();
    let middle = value.len() / 2;
    let flipped = if value.as_bytes()[middle] == b'A' {
        "B"
    } else {
        "A"
    };
    let tampered = format!("{}{flipped}{}", &value[..middle], &value[middle + 1..]);
    b.set_cookie(&rp.base, &name, &tampered);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
    assert_eq!(b.get(&rp.url("/me")).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn cookie_mode_login_cookie_pasted_as_the_session_is_rejected() {
    let rp = Rp::start(cookie_opts()).await;
    let mut b = Browser::new();
    rp.login(&mut b, None).await;
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::OK);

    // A second login in flight leaves a sealed login cookie in the browser.
    let (login, _) = rp.begin(&mut b, None).await;
    let (_, login_value) = login_cookie(&login);
    b.set_cookie(&rp.base, &format!("{CHUNK_PREFIX}0"), &login_value);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn cookie_mode_key_rotation_keeps_old_cookies_until_the_old_key_is_dropped() {
    let rp_a = Rp::start(cookie_opts()).await;
    let mut b = Browser::new();
    rp_a.login(&mut b, None).await;
    let cookies = session_chunks(&b, &rp_a);
    assert!(!cookies.is_empty(), "no {CHUNK_PREFIX}N cookie after login");

    let carry = |to: &Rp| {
        let mut moved = Browser::new();
        for (name, value) in &cookies {
            moved.set_cookie(&to.base, name, value);
        }
        moved
    };

    let rotated = Opts {
        keys: Some(CookieKeys::new(KEY_B, [KEY_A])),
        ..cookie_opts()
    };
    let rp_ba = Rp::start_on(rp_a.op.clone(), rotated).await;
    assert_eq!(
        session_status(&rp_ba, &mut carry(&rp_ba)).await,
        StatusCode::OK,
        "the old cookie opens with the previous key"
    );

    let only_b = Opts {
        keys: Some(CookieKeys::new(KEY_B, [])),
        ..cookie_opts()
    };
    let rp_b = Rp::start_on(rp_a.op.clone(), only_b).await;
    assert_eq!(
        session_status(&rp_b, &mut carry(&rp_b)).await,
        StatusCode::UNAUTHORIZED,
        "once the old key is dropped, the old cookie is refused"
    );

    // A login on the rotated RP seals with the new key alone.
    let mut fresh = Browser::new();
    rp_ba.login(&mut fresh, None).await;
    let fresh_cookies = session_chunks(&fresh, &rp_ba);
    let mut moved = Browser::new();
    for (name, value) in &fresh_cookies {
        moved.set_cookie(&rp_b.base, name, value);
    }
    assert_eq!(session_status(&rp_b, &mut moved).await, StatusCode::OK);
}

#[tokio::test]
async fn cookie_mode_big_session_is_chunked_and_a_smaller_one_drops_the_stale_chunks() {
    let rp = Rp::start(cookie_opts()).await;
    rp.op.set(|b| b.id_token_padding = BIG);
    let mut b = Browser::new();
    assert_eq!(rp.login(&mut b, None).await.status, StatusCode::SEE_OTHER);

    let chunks = session_chunks(&b, &rp);
    assert!(
        chunks.len() >= 2,
        "expected several chunks, got {}",
        chunks.len()
    );
    for (name, value) in &chunks {
        assert!(value.len() <= 3800, "{name} is {} bytes", value.len());
    }
    let session = b.get(&rp.url("/auth/session")).await;
    assert_eq!(session.status, StatusCode::OK);
    assert_eq!(session.json()["sub"], SUB);

    // The next login is small: its one chunk replaces the first, and the
    // browser is told to drop the rest.
    rp.op.set(|b| b.id_token_padding = 0);
    let callback = rp.login(&mut b, None).await;
    assert_eq!(callback.status, StatusCode::SEE_OTHER);
    for (name, _) in chunks.iter().skip(1) {
        assert!(
            callback
                .set_cookie(name)
                .is_some_and(|c| c.contains("Max-Age=0")),
            "{name} was not removed: {:?}",
            callback.set_cookies()
        );
    }
    let left: Vec<_> = session_chunks(&b, &rp)
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    assert_eq!(left, [format!("{CHUNK_PREFIX}0")]);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::OK);
}

#[tokio::test]
async fn cookie_mode_a_missing_chunk_is_not_a_session() {
    let rp = Rp::start(cookie_opts()).await;
    rp.op.set(|b| b.id_token_padding = BIG);
    let mut b = Browser::new();
    rp.login(&mut b, None).await;
    assert!(session_chunks(&b, &rp).len() >= 3);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::OK);

    b.jar
        .values_mut()
        .for_each(|jar| jar.remove(&format!("{CHUNK_PREFIX}1")));
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn cookie_mode_logout_clears_every_chunk_and_sends_the_id_token_hint() {
    let rp = Rp::start(cookie_opts()).await;
    rp.op.set(|b| b.id_token_padding = BIG);
    let mut b = Browser::new();
    rp.login(&mut b, None).await;
    let chunks = session_chunks(&b, &rp);
    assert!(chunks.len() >= 2, "expected several chunks");

    let out = b.submit(&rp.url("/auth/logout")).await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    for (name, _) in &chunks {
        assert!(
            out.set_cookie(name)
                .is_some_and(|c| c.contains("Max-Age=0")),
            "{name} was not removed: {:?}",
            out.set_cookies()
        );
    }
    assert_eq!(
        query(&out.location())["id_token_hint"],
        rp.op.last_id_token()
    );
    assert!(session_chunks(&b, &rp).is_empty());
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn cookie_mode_a_callback_cannot_be_replayed_once_the_login_cookie_is_gone() {
    let rp = Rp::start(cookie_opts()).await;
    let mut b = Browser::new();
    let (_, callback_url) = rp.begin(&mut b, None).await;

    assert_eq!(b.get(&callback_url).await.status, StatusCode::SEE_OTHER);
    assert_generic_400(&b.get(&callback_url).await);
    assert_eq!(
        rp.op.token_requests().len(),
        1,
        "the code is exchanged once"
    );
}

#[tokio::test]
async fn cookie_mode_concurrent_callbacks_do_not_leave_a_mixed_chunk_set() {
    let rp = Rp::start(cookie_opts()).await;
    let mut b = Browser::new();
    let (_, callback_a) = rp.begin(&mut b, None).await;
    let (_, callback_b) = rp.begin(&mut b, None).await;
    // B's request leaves the browser before A's response arrives, so it does
    // not present any of A's chunks.
    let mut tab_b = b.clone();

    rp.op.set(|x| x.id_token_padding = BIG);
    let a = b.get(&callback_a).await;
    assert_eq!(a.status, StatusCode::SEE_OTHER);
    assert_eq!(session_chunks(&b, &rp).len(), 4, "A is a 4-chunk session");

    rp.op.set(|x| x.id_token_padding = 0);
    let resp_b = tab_b.get(&callback_b).await;
    assert_eq!(resp_b.status, StatusCode::SEE_OTHER);
    assert!(
        resp_b
            .set_cookies()
            .iter()
            .all(|c| !c.starts_with(&format!("{CHUNK_PREFIX}1="))),
        "B's request never saw chunk 1, so it cannot remove it"
    );
    // The browser applies B's response on top of A's cookies.
    b.apply(&rp.base, &resp_b);
    assert!(
        session_chunks(&b, &rp).len() > 1,
        "A's higher chunks are still there"
    );

    let session = b.get(&rp.url("/auth/session")).await;
    assert_eq!(session.status, StatusCode::OK);
    assert_eq!(session.json()["sub"], SUB);
    let out = b.submit(&rp.url("/auth/logout")).await;
    assert!(
        query(&out.location()).contains_key("id_token_hint"),
        "{}",
        out.location()
    );
}

#[tokio::test]
async fn cookie_mode_the_login_cookie_fits_for_every_return_to_the_login_takes() {
    let rp = Rp::start(cookie_opts()).await;
    // `"` doubles under JSON escaping: the worst byte for the cookie's size.
    let quotes = |n| format!("/{}", "\"".repeat(n));
    for (return_to, kept) in [
        (quotes(511), true),
        (quotes(2047), false),
        (quotes(512), false),
    ] {
        let mut b = Browser::new();
        let (login, callback) = rp.begin(&mut b, Some(&return_to)).await;
        let (name, _) = login_cookie(&login);
        let line = login.set_cookie(&name).unwrap();
        let name_value = line.split(';').next().unwrap();
        assert!(
            name_value.len() <= 4096,
            "a browser drops a {} byte cookie ({} byte return_to)",
            name_value.len(),
            return_to.len()
        );
        let done = b.get(&callback).await;
        let expected = if kept { return_to.as_str() } else { "/" };
        assert_eq!(
            done.location(),
            expected,
            "{} byte return_to",
            return_to.len()
        );
    }
}

#[tokio::test]
async fn cookie_mode_session_cookies_do_not_open_under_another_client_id() {
    let rp_a = Rp::start(cookie_opts()).await;
    let other = Opts {
        client_id: "another-client",
        ..cookie_opts()
    };
    let rp_b = Rp::start_on(rp_a.op.clone(), other).await;

    let mut b = Browser::new();
    rp_a.login(&mut b, None).await;
    assert_eq!(session_status(&rp_a, &mut b).await, StatusCode::OK);
    let mut moved = Browser::new();
    for (name, value) in session_chunks(&b, &rp_a) {
        moved.set_cookie(&rp_b.base, &name, &value);
    }
    assert_eq!(
        session_status(&rp_b, &mut moved).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn cookie_mode_login_cookies_do_not_open_under_another_client_id() {
    let rp_a = Rp::start(cookie_opts()).await;
    let other = Opts {
        client_id: "another-client",
        ..cookie_opts()
    };
    let rp_b = Rp::start_on(rp_a.op.clone(), other).await;

    let mut b = Browser::new();
    let (login, callback) = rp_a.begin(&mut b, None).await;
    let (name, value) = login_cookie(&login);
    let mut moved = Browser::new();
    moved.set_cookie(&rp_b.base, &name, &value);
    let to_b = callback.replacen(&rp_a.base, &rp_b.base, 1);
    assert_generic_400(&moved.get(&to_b).await);
    assert!(
        rp_a.op.token_requests().is_empty(),
        "the login cookie must be refused before the code is exchanged"
    );
}

// `prompt` and `max_age` on /auth/login, and the `auth_time` checks of the callback.

/// The authorize request of the only login this RP has seen.
fn authorize_request(rp: &Rp) -> std::collections::HashMap<String, String> {
    let mut requests = rp.op.authorize_requests();
    assert_eq!(requests.len(), 1);
    requests.remove(0)
}

both_modes! {
async fn prompt_and_max_age_reach_the_authorize_request(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    for (prompt, max_age) in [
        ("consent", "300"),
        ("select_account", "0"),
        ("consent", "31536000"),
    ] {
        let mut b = Browser::new();
        let url = rp.login_url_with(&[
            ("return_to", "/x"),
            ("prompt", prompt),
            ("max_age", max_age),
        ]);
        let login = b.get(&url).await;
        assert_eq!(login.status, StatusCode::SEE_OTHER, "{}", login.body);
        let q = query(&login.location());
        assert_eq!(q["prompt"], prompt);
        assert_eq!(q["max_age"], max_age);
    }
}

async fn prompt_login_is_sent_with_max_age_zero(mode) {
    // OIDC Core 3.1.2.1: max_age=0 is equivalent to prompt=login, and an OP
    // must then return auth_time (Core 2). Some OPs add auth_time only for a
    // max_age request, so both go out.
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let login = b
        .get(&rp.login_url_with(&[("prompt", "login")]))
        .await;
    let q = query(&login.location());
    assert_eq!(q["prompt"], "login");
    assert_eq!(q["max_age"], "0");
}

async fn an_explicit_max_age_is_kept_when_prompt_is_not_login(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let login = b
        .get(&rp.login_url_with(&[("max_age", "60")]))
        .await;
    let q = query(&login.location());
    assert_eq!(q["max_age"], "60");
    assert!(!q.contains_key("prompt"));
}

async fn a_plain_login_sends_neither_prompt_nor_max_age(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let login = b.get(&rp.login_url(Some("/x"))).await;
    let q = query(&login.location());
    assert!(!q.contains_key("prompt") && !q.contains_key("max_age"), "{q:?}");
}

async fn prompt_and_max_age_outside_the_allowlist_are_dropped(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    for prompt in [
        "none",
        "login consent",
        "login+consent",
        "login,consent",
        "Login",
        "LOGIN",
        "login ",
        " login",
        "",
        "login\r\nSet-Cookie: x=y",
        "login&prompt=none",
        "unknown",
    ] {
        let mut b = Browser::new();
        let login = b
            .get(&rp.login_url_with(&[("return_to", "/x"), ("prompt", prompt)]))
            .await;
        assert_eq!(login.status, StatusCode::SEE_OTHER, "{prompt:?}: {}", login.body);
        let q = query(&login.location());
        assert!(!q.contains_key("prompt"), "{prompt:?} was sent: {q:?}");
        assert!(!q.contains_key("max_age"), "{prompt:?} implied max_age: {q:?}");
    }
    for max_age in [
        "-1",
        "+5",
        "5.5",
        "1e3",
        "0x10",
        " 5",
        "5 ",
        "",
        "abc",
        "31536001",
        "4294967296",
        "99999999999999999999999999",
        "٣",
        "５",
    ] {
        let mut b = Browser::new();
        let login = b
            .get(&rp.login_url_with(&[("return_to", "/x"), ("max_age", max_age)]))
            .await;
        assert_eq!(login.status, StatusCode::SEE_OTHER, "{max_age:?}: {}", login.body);
        let q = query(&login.location());
        assert!(!q.contains_key("max_age"), "{max_age:?} was sent: {q:?}");
    }
}

async fn a_repeated_prompt_or_max_age_is_dropped_and_the_rest_of_the_query_kept(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let url = rp.login_url_with(&[
        ("return_to", "/kept"),
        ("prompt", "login"),
        ("prompt", "consent"),
        ("max_age", "5"),
        ("max_age", "6"),
    ]);
    let (_, callback) = rp.begin_at(&mut b, &url).await;
    let q = rp.op.authorize_requests().remove(0);
    assert!(!q.contains_key("prompt") && !q.contains_key("max_age"), "{q:?}");
    // Nothing was asked for, so no auth_time is needed.
    assert_eq!(b.get(&callback).await.location(), "/kept");
}

async fn dropped_parameters_ask_nothing_of_the_callback(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let url = rp.login_url_with(&[("prompt", "none"), ("max_age", "-1")]);
    let callback = rp.login_at(&mut b, &url).await;
    assert_eq!(callback.status, StatusCode::SEE_OTHER, "{}", callback.body);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::OK);
}

async fn a_login_that_asks_for_nothing_needs_no_auth_time(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let callback = rp.login(&mut b, None).await;
    assert_eq!(callback.status, StatusCode::SEE_OTHER);
    let seen = b.get(&rp.url("/auth-time")).await;
    assert_eq!(seen.body, "none");
}

async fn an_auth_time_nobody_asked_for_is_kept_for_the_app(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    rp.op.set(|o| o.auth_time = AuthTime::SecondsAgo(120));
    let mut b = Browser::new();
    let callback = rp.login(&mut b, None).await;
    assert_eq!(callback.status, StatusCode::SEE_OTHER);
    let seen: u64 = b.get(&rp.url("/auth-time")).await.body.parse().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!((115..=125).contains(&(now - seen)), "auth_time is {} s ago", now - seen);
}

async fn a_fresh_auth_time_satisfies_max_age(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    rp.op.set(|o| o.auth_time = AuthTime::SecondsAgo(10));
    let mut b = Browser::new();
    let url = rp.login_url_with(&[("return_to", "/x"), ("max_age", "300")]);
    let callback = rp.login_at(&mut b, &url).await;
    assert_eq!(callback.status, StatusCode::SEE_OTHER, "{}", callback.body);
    assert_eq!(callback.location(), "/x");
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::OK);
    assert_ne!(b.get(&rp.url("/auth-time")).await.body, "none");
}

async fn max_age_without_auth_time_is_rejected(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let url = rp.login_url_with(&[("max_age", "300")]);
    let callback = rp.login_at(&mut b, &url).await;
    assert_generic_400(&callback);
    assert_eq!(rp.op.token_requests().len(), 1, "refused after the exchange");
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

async fn a_login_older_than_max_age_is_rejected(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    rp.op.set(|o| o.auth_time = AuthTime::SecondsAgo(400));
    let mut b = Browser::new();
    let url = rp.login_url_with(&[("max_age", "300")]);
    let callback = rp.login_at(&mut b, &url).await;
    assert_generic_400(&callback);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

async fn an_old_auth_time_passes_when_max_age_was_not_asked_for(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    rp.op.set(|o| o.auth_time = AuthTime::SecondsAgo(86_400));
    let mut b = Browser::new();
    let callback = rp.login_at(&mut b, &rp.login_url_with(&[("prompt", "consent")])).await;
    assert_eq!(callback.status, StatusCode::SEE_OTHER);
}

async fn prompt_login_with_a_fresh_auth_time_is_accepted(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    rp.op.set(|o| o.auth_time = AuthTime::SecondsAgo(0));
    let mut b = Browser::new();
    let url = rp.login_url_with(&[("return_to", "/x"), ("prompt", "login")]);
    let callback = rp.login_at(&mut b, &url).await;
    assert_eq!(callback.status, StatusCode::SEE_OTHER, "{}", callback.body);
    assert_eq!(callback.location(), "/x");
    let q = authorize_request(&rp);
    assert_eq!(q["prompt"], "login");
}

async fn prompt_login_without_auth_time_is_rejected(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let callback = rp.login_at(&mut b, &rp.login_url_with(&[("prompt", "login")])).await;
    assert_generic_400(&callback);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

async fn prompt_login_with_an_auth_time_from_before_the_login_began_is_rejected(mode) {
    // An OP that ignored prompt=login and answered from its SSO session.
    let rp = Rp::start(Opts::mode(mode)).await;
    rp.op.set(|o| o.auth_time = AuthTime::SecondsAgo(120));
    let mut b = Browser::new();
    let callback = rp.login_at(&mut b, &rp.login_url_with(&[("prompt", "login")])).await;
    assert_generic_400(&callback);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

async fn consent_and_select_account_need_no_auth_time(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    for prompt in ["consent", "select_account"] {
        let mut b = Browser::new();
        let callback = rp.login_at(&mut b, &rp.login_url_with(&[("prompt", prompt)])).await;
        assert_eq!(callback.status, StatusCode::SEE_OTHER, "{prompt}: {}", callback.body);
    }
}
}

#[tokio::test]
async fn cookie_mode_the_login_cookie_fits_with_the_largest_prompt_and_max_age() {
    let rp = Rp::start(cookie_opts()).await;
    rp.op.set(|o| o.auth_time = AuthTime::SecondsAgo(0));
    let return_to = format!("/{}", "\"".repeat(511));
    let mut b = Browser::new();
    let url = rp.login_url_with(&[
        ("return_to", &return_to),
        ("prompt", "select_account"),
        ("max_age", "31536000"),
    ]);
    let (login, callback) = rp.begin_at(&mut b, &url).await;
    let (name, _) = login_cookie(&login);
    let line = login.set_cookie(&name).unwrap();
    let name_value = line.split(';').next().unwrap();
    assert!(name_value.len() <= 4096, "{} bytes", name_value.len());
    let done = b.get(&callback).await;
    assert_eq!(done.location(), return_to);
}

// Back-Channel Logout 1.0, the RP side: the OP ends sessions this RP holds.

/// A `MemoryStore` that counts marker reads and can fail or shorten them.
#[derive(Default)]
struct Markers {
    inner: MemoryStore,
    reads: AtomicUsize,
    fail_reads: AtomicBool,
    fail_writes: AtomicBool,
    short_answer: AtomicBool,
}

#[async_trait]
impl SessionStore for Markers {
    fn keeps_logout_markers(&self) -> bool {
        self.inner.keeps_logout_markers()
    }
    async fn put_login(&self, key: &LoginKey, login: PendingLogin) -> Result<(), StoreError> {
        self.inner.put_login(key, login).await
    }
    async fn take_login(&self, key: &LoginKey) -> Result<Option<PendingLogin>, StoreError> {
        self.inner.take_login(key).await
    }
    async fn put_session(&self, id: &SessionId, session: Session) -> Result<(), StoreError> {
        self.inner.put_session(id, session).await
    }
    async fn get_session(&self, id: &SessionId) -> Result<Option<Session>, StoreError> {
        self.inner.get_session(id).await
    }
    async fn delete_session(&self, id: &SessionId) -> Result<(), StoreError> {
        self.inner.delete_session(id).await
    }
    async fn put_logout(&self, key: &LogoutKey, marker: LogoutMarker) -> Result<(), StoreError> {
        if self.fail_writes.load(Ordering::SeqCst) {
            return Err(StoreError("the store is down".into()));
        }
        self.inner.put_logout(key, marker).await
    }
    async fn get_logouts(
        &self,
        keys: &[LogoutKey],
    ) -> Result<Vec<Option<LogoutMarker>>, StoreError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.fail_reads.load(Ordering::SeqCst) {
            return Err(StoreError("the store is down".into()));
        }
        if self.short_answer.load(Ordering::SeqCst) {
            return Ok(Vec::new());
        }
        self.inner.get_logouts(keys).await
    }
}

fn markers_opts(store: &Arc<Markers>) -> Opts {
    Opts {
        store: Some(store.clone()),
        backchannel_logout: true,
        ..Opts::default()
    }
}

async fn alive(rp: &Rp, b: &mut Browser) -> bool {
    match session_status(rp, b).await {
        StatusCode::OK => true,
        StatusCode::UNAUTHORIZED => false,
        other => panic!("/auth/session answered {other}"),
    }
}

fn no_store(resp: &Resp) -> bool {
    resp.headers
        .get("cache-control")
        .map(|v| v.to_str().unwrap())
        == Some("no-store")
}

#[tokio::test]
async fn backchannel_a_sid_ends_only_the_session_it_names() {
    let rp = Rp::start(Opts::backchannel()).await;
    let (mut first, mut second) = (Browser::new(), Browser::new());
    rp.login_as(&mut first, SUB, Some("sid-1")).await;
    rp.login_as(&mut second, SUB, Some("sid-2")).await;
    assert!(alive(&rp, &mut first).await && alive(&rp, &mut second).await);

    // The token has a sub as well, and still ends one session: the sid names it.
    let out = rp
        .logout_with(&LogoutSpec::claims(json!({"sid": "sid-1"})))
        .await;
    assert_eq!(out.status, StatusCode::OK, "{}", out.body);
    assert!(no_store(&out));
    assert!(
        !alive(&rp, &mut first).await,
        "the session of sid-1 is over"
    );
    assert!(
        alive(&rp, &mut second).await,
        "another session of the same user"
    );

    // And a token with only a sid does the same.
    let out = rp
        .logout_with(&LogoutSpec::claims(json!({"sid": "sid-2", "sub": null})))
        .await;
    assert_eq!(out.status, StatusCode::OK, "{}", out.body);
    assert!(!alive(&rp, &mut second).await);
}

#[tokio::test]
async fn backchannel_a_sub_ends_every_session_of_that_user_in_this_deployment_only() {
    let store: Arc<dyn SessionStore> = Arc::new(MemoryStore::new());
    let opts = Opts {
        store: Some(store),
        backchannel_logout: true,
        ..Opts::default()
    };
    // Two deployments in one store: another issuer, the same client id.
    let (here, elsewhere) = (Rp::start(opts.clone()).await, Rp::start(opts).await);
    let (mut a1, mut a2, mut other_user, mut b1) = (
        Browser::new(),
        Browser::new(),
        Browser::new(),
        Browser::new(),
    );
    here.login_as(&mut a1, SUB, Some("sid-1")).await;
    here.login_as(&mut a2, SUB, Some("sid-2")).await;
    here.login_as(&mut other_user, "user-456", Some("sid-3"))
        .await;
    elsewhere.login_as(&mut b1, SUB, Some("sid-1")).await;

    let out = here
        .logout_with(&LogoutSpec::claims(json!({"sub": SUB})))
        .await;
    assert_eq!(out.status, StatusCode::OK, "{}", out.body);
    assert!(!alive(&here, &mut a1).await && !alive(&here, &mut a2).await);
    assert!(alive(&here, &mut other_user).await, "another user");
    assert!(
        alive(&elsewhere, &mut b1).await,
        "the same sub and sid under another issuer"
    );

    // Likewise the other deployment's logout of user-456 leaves this
    // deployment's session of user-456 alone.
    let out = elsewhere
        .logout_with(&LogoutSpec::claims(json!({"sub": "user-456"})))
        .await;
    assert_eq!(out.status, StatusCode::OK);
    assert!(alive(&here, &mut other_user).await);
}

#[tokio::test]
async fn backchannel_a_login_after_the_logout_survives_it() {
    let rp = Rp::start(Opts::backchannel()).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    let out = rp
        .logout_with(&LogoutSpec::claims(json!({"sub": SUB})))
        .await;
    assert_eq!(out.status, StatusCode::OK);
    assert!(!alive(&rp, &mut b).await);

    // The user signs in again. The marker is older than this session.
    tokio::time::sleep(Duration::from_millis(5)).await;
    rp.login_as(&mut b, SUB, Some("sid-9")).await;
    for _ in 0..3 {
        assert!(alive(&rp, &mut b).await);
    }
}

#[tokio::test]
async fn backchannel_a_session_the_op_gave_no_sid_ends_by_a_token_that_names_its_user() {
    let rp = Rp::start(Opts::backchannel()).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, None).await;
    // A token with only a sid names nobody this session can be matched to.
    let out = rp
        .logout_with(&LogoutSpec::claims(json!({"sid": "sid-1", "sub": null})))
        .await;
    assert_eq!(out.status, StatusCode::OK);
    assert!(alive(&rp, &mut b).await);
    let out = rp
        .logout_with(&LogoutSpec::claims(json!({"sub": SUB})))
        .await;
    assert_eq!(out.status, StatusCode::OK);
    assert!(!alive(&rp, &mut b).await);
}

#[tokio::test]
async fn backchannel_2_7_a_user_already_logged_out_is_a_success() {
    let rp = Rp::start(Opts::backchannel()).await;
    for claims in [
        json!({"sub": "nobody-here"}),
        json!({"sid": "no-such-session", "sub": null}),
    ] {
        let out = rp.logout_with(&LogoutSpec::claims(claims.clone())).await;
        assert_eq!(out.status, StatusCode::OK, "{claims}: {}", out.body);
        assert!(no_store(&out));
    }
    // A user whose session the RP itself ended is just as done.
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    assert_eq!(
        b.submit(&rp.url("/auth/logout")).await.status,
        StatusCode::SEE_OTHER
    );
    let out = rp
        .logout_with(&LogoutSpec::claims(json!({"sid": "sid-1"})))
        .await;
    assert_eq!(out.status, StatusCode::OK);
}

#[tokio::test]
async fn backchannel_a_replayed_token_only_logs_out_again() {
    let rp = Rp::start(Opts::backchannel()).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;

    // A sid names one OP session, and a new login is another: replaying the
    // token cannot touch it.
    let by_sid = rp
        .op
        .logout_token(&LogoutSpec::claims(json!({"sid": "sid-1", "sub": null})));
    assert_eq!(rp.backchannel_logout(&by_sid).await.status, StatusCode::OK);
    assert!(!alive(&rp, &mut b).await);
    tokio::time::sleep(Duration::from_millis(5)).await;
    rp.login_as(&mut b, SUB, Some("sid-2")).await;
    assert_eq!(rp.backchannel_logout(&by_sid).await.status, StatusCode::OK);
    assert!(
        alive(&rp, &mut b).await,
        "a replayed sid token left a newer session alone"
    );

    // A sub names the user, and there is no jti store (the check is optional
    // in §2.6): until it expires, a captured token logs the user out again.
    // That is the whole of what a replay does.
    let by_sub = rp.op.logout_token(&LogoutSpec::claims(json!({"sub": SUB})));
    assert_eq!(rp.backchannel_logout(&by_sub).await.status, StatusCode::OK);
    assert!(!alive(&rp, &mut b).await);
    tokio::time::sleep(Duration::from_millis(5)).await;
    rp.login_as(&mut b, SUB, Some("sid-3")).await;
    assert_eq!(rp.backchannel_logout(&by_sub).await.status, StatusCode::OK);
    assert!(!alive(&rp, &mut b).await);
}

#[tokio::test]
async fn backchannel_off_mounts_no_route_and_reads_no_markers() {
    let store = Arc::new(Markers::default());
    let rp = Rp::start(Opts {
        store: Some(store.clone()),
        ..Opts::default()
    })
    .await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    for _ in 0..3 {
        assert!(alive(&rp, &mut b).await);
        assert_eq!(b.get(&rp.url("/me")).await.status, StatusCode::OK);
    }
    let out = rp.logout_with(&LogoutSpec::default()).await;
    assert_eq!(out.status, StatusCode::NOT_FOUND);
    assert!(alive(&rp, &mut b).await);
    assert_eq!(store.reads.load(Ordering::SeqCst), 0, "no marker was read");
    assert_eq!(rp.op.jwks_hits(), 1, "and the OP's keys were not touched");
}

#[tokio::test]
async fn backchannel_on_reads_the_markers_once_per_session_read() {
    let store = Arc::new(Markers::default());
    let rp = Rp::start(markers_opts(&store)).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    assert_eq!(store.reads.load(Ordering::SeqCst), 0, "a login reads none");
    for n in 1..=3 {
        assert!(alive(&rp, &mut b).await);
        assert_eq!(
            store.reads.load(Ordering::SeqCst),
            n,
            "one call, for sid and sub together"
        );
    }
    // Nobody logged in, nothing to look up.
    let mut anonymous = Browser::new();
    assert!(!alive(&rp, &mut anonymous).await);
    assert_eq!(store.reads.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn backchannel_with_a_session_in_a_cookie_is_a_configuration_error() {
    let op = FakeOp::start(ClientAuth::Basic, true).await;
    let config = Config::new(
        &op.issuer,
        CLIENT_ID,
        CLIENT_SECRET,
        "http://127.0.0.1:1/auth/callback",
    )
    .unwrap()
    .backchannel_logout(true);
    let result = Bff::discover(config.clone(), CookieKeys::new(KEY_A, [])).await;
    assert!(
        matches!(
            result,
            Err(ProviderError::Config(
                ConfigError::BackchannelLogoutNeedsStore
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
    // With a store, the same config is fine.
    assert!(
        Bff::discover(config, Arc::new(MemoryStore::new()))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn backchannel_an_op_that_does_not_advertise_it_is_not_refused() {
    let op = FakeOp::start(ClientAuth::Basic, true).await;
    op.set(|b| b.discovery_patch = json!({"backchannel_logout_supported": null}));
    let rp = Rp::start_on(op, Opts::backchannel()).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    let out = rp
        .logout_with(&LogoutSpec::claims(json!({"sid": "sid-1"})))
        .await;
    assert_eq!(out.status, StatusCode::OK);
    assert!(!alive(&rp, &mut b).await);
}

#[tokio::test]
async fn backchannel_a_store_that_cannot_be_read_never_reads_as_not_ended() {
    let store = Arc::new(Markers::default());
    let rp = Rp::start(markers_opts(&store)).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    for (what, on) in [
        ("fails", &store.fail_reads),
        ("answers short", &store.short_answer),
    ] {
        on.store(true, Ordering::SeqCst);
        let out = b.get(&rp.url("/auth/session")).await;
        assert_eq!(
            out.status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "the store {what}"
        );
        assert!(no_store(&out));
        assert_eq!(
            b.get(&rp.url("/me")).await.status,
            StatusCode::INTERNAL_SERVER_ERROR
        );
        on.store(false, Ordering::SeqCst);
    }
    assert!(alive(&rp, &mut b).await);
}

#[tokio::test]
async fn backchannel_a_marker_that_could_not_be_written_is_not_a_success() {
    let store = Arc::new(Markers::default());
    let rp = Rp::start(markers_opts(&store)).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    let token = rp
        .op
        .logout_token(&LogoutSpec::claims(json!({"sid": "sid-1"})));

    store.fail_writes.store(true, Ordering::SeqCst);
    let out = rp.backchannel_logout(&token).await;
    assert_eq!(out.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(no_store(&out));
    assert!(alive(&rp, &mut b).await, "nothing was ended");

    // The OP tries again, and this time it takes.
    store.fail_writes.store(false, Ordering::SeqCst);
    assert_eq!(rp.backchannel_logout(&token).await.status, StatusCode::OK);
    assert!(!alive(&rp, &mut b).await);
}

#[tokio::test]
async fn backchannel_ending_a_session_does_not_log_the_user_out_of_the_op() {
    // The RP ends its own sessions and nothing else: no call back to the OP.
    let rp = Rp::start(Opts::backchannel()).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    let before = (
        rp.op.token_requests().len(),
        rp.op.authorize_requests().len(),
    );
    rp.logout_with(&LogoutSpec::claims(json!({"sid": "sid-1"})))
        .await;
    assert!(!alive(&rp, &mut b).await);
    assert_eq!(
        (
            rp.op.token_requests().len(),
            rp.op.authorize_requests().len()
        ),
        before
    );
}

#[tokio::test]
async fn backchannel_a_marker_of_another_client_of_the_same_op_ends_nothing_here() {
    // Two RPs of one OP (two client ids) in one store: the key holds the
    // client id, so a marker written for the other one is not found here.
    let store = Arc::new(Markers::default());
    let rp = Rp::start(markers_opts(&store)).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    let marker = LogoutMarker {
        logged_out_at: UnixMillis::now().after(Duration::from_secs(60)),
        expires_at: UnixMillis::now().after(Duration::from_secs(3600)),
    };
    let deployment = |client_id: &str| Deployment {
        issuer: rp.op.issuer.clone(),
        client_id: client_id.to_owned(),
    };
    for kind_and_value in [(LogoutKind::Sub, SUB), (LogoutKind::Sid, "sid-1")] {
        let (kind, value) = kind_and_value;
        let other = LogoutKey::of(&deployment("another-client"), kind, value);
        store.put_logout(&other, marker).await.unwrap();
    }
    assert!(alive(&rp, &mut b).await);

    // The same markers under this client's id end it: the check is live.
    let ours = LogoutKey::of(&deployment(CLIENT_ID), LogoutKind::Sub, SUB);
    store.put_logout(&ours, marker).await.unwrap();
    assert!(!alive(&rp, &mut b).await);
}

// Findings of the adversarial review, each a way an OP-ended session stayed
// alive.

#[tokio::test]
async fn backchannel_a_login_in_flight_when_the_op_ends_the_users_sessions_is_ended() {
    let rp = Rp::start(Opts::backchannel()).await;
    let mut b = Browser::new();
    rp.op.set(|op| {
        op.sub = SUB.to_owned();
        op.claims_patch = json!({ "sid": null });
    });
    // The user authenticated at the OP, and the code is on its way back...
    let (_, callback) = rp.begin(&mut b, None).await;
    // ...when the OP ends every session of the user.
    let out = rp
        .logout_with(&LogoutSpec::claims(json!({"sub": SUB, "sid": null})))
        .await;
    assert_eq!(out.status, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(5)).await;
    // The callback lands after the logout. The login began before it, so
    // the session it makes is one the OP ended.
    let done = b.get(&callback).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.body);
    assert!(!alive(&rp, &mut b).await);
}

#[tokio::test]
async fn backchannel_once_every_instance_runs_a_shorter_session_ttl_an_ended_session_stays_ended() {
    // A rolling deploy that shortens session_ttl: the session was made by an
    // instance on the old, longer lifetime, the marker is written by one on
    // the new, shorter one and expires with it.
    let store: Arc<dyn SessionStore> = Arc::new(MemoryStore::new());
    let long = Opts {
        store: Some(store.clone()),
        backchannel_logout: true,
        session_ttl: Some(Duration::from_secs(3600)),
        ..Opts::default()
    };
    let short = Opts {
        session_ttl: Some(Duration::from_secs(1)),
        ..long.clone()
    };
    let old = Rp::start(long).await;
    let new = Rp::start_on(old.op.clone(), short).await;
    let mut b = Browser::new();
    old.login_as(&mut b, SUB, Some("sid-1")).await;
    let out = new
        .logout_with(&LogoutSpec::claims(json!({"sub": SUB})))
        .await;
    assert_eq!(out.status, StatusCode::OK);
    // No read in between (a read of an ended session deletes it), until the
    // marker has expired.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    // The rollout is over: the instance reading it runs the shorter lifetime.
    let id = b
        .cookie(&old.url("/"), Mode::Store.session_cookie())
        .unwrap();
    b.set_cookie(&new.url("/"), Mode::Store.session_cookie(), &id);
    assert!(
        !alive(&new, &mut b).await,
        "the session came back once the marker expired"
    );
}

#[tokio::test]
async fn backchannel_a_session_without_an_op_sid_is_ended_by_a_token_with_a_sid_and_its_sub() {
    let rp = Rp::start(Opts::backchannel()).await;
    let (mut no_sid, mut other_sid) = (Browser::new(), Browser::new());
    rp.login_as(&mut no_sid, SUB, None).await;
    rp.login_as(&mut other_sid, SUB, Some("sid-2")).await;
    // The OP ended one of the user's sessions. Which OP session the one
    // without an op_sid belongs to is unknown, so it may be this one.
    let out = rp
        .logout_with(&LogoutSpec::claims(json!({"sid": "sid-9", "sub": SUB})))
        .await;
    assert_eq!(out.status, StatusCode::OK);
    assert!(!alive(&rp, &mut no_sid).await);
    assert!(
        alive(&rp, &mut other_sid).await,
        "a session the OP named with another sid is still on"
    );
}

#[tokio::test]
async fn backchannel_a_session_stored_before_the_upgrade_is_ended_by_a_token_with_a_sid_and_its_sub()
 {
    let store: Arc<dyn SessionStore> = Arc::new(MemoryStore::new());
    let rp = Rp::start(Opts {
        store: Some(store.clone()),
        backchannel_logout: true,
        ..Opts::default()
    })
    .await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    // Rewrite it as 0.1.0 stored it: no op_sid and no created_at.
    let id = b
        .cookie(&rp.url("/"), Mode::Store.session_cookie())
        .unwrap();
    let id = SessionId::parse(&id).unwrap();
    let mut json = serde_json::to_value(store.get_session(&id).await.unwrap().unwrap()).unwrap();
    for field in ["op_sid", "created_at"] {
        json.as_object_mut().unwrap().remove(field);
    }
    store
        .put_session(&id, serde_json::from_value(json).unwrap())
        .await
        .unwrap();
    assert!(alive(&rp, &mut b).await);

    // The token as oidc-provider and Keycloak send it: a sid and a sub.
    let out = rp
        .logout_with(&LogoutSpec::claims(json!({"sid": "sid-1", "sub": SUB})))
        .await;
    assert_eq!(out.status, StatusCode::OK);
    assert!(!alive(&rp, &mut b).await);
}

#[tokio::test]
async fn backchannel_logout_of_a_session_the_op_ended_sends_no_id_token_hint() {
    let rp = Rp::start(Opts::backchannel()).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    let out = rp
        .logout_with(&LogoutSpec::claims(json!({"sid": "sid-1"})))
        .await;
    assert_eq!(out.status, StatusCode::OK);
    let out = b.submit(&rp.url("/auth/logout")).await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    assert!(
        !query(&out.location()).contains_key("id_token_hint"),
        "{}",
        out.location()
    );
}
