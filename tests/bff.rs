mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::*;
use rp_bff::ClientAuth;
use url::Url;

const LOGIN_COOKIE_PREFIX: &str = "__Host-bff-login-";
const SESSION_COOKIE: &str = "__Host-bff-session";

fn query(url: &str) -> std::collections::HashMap<String, String> {
    Url::parse(url)
        .unwrap()
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn login_cookie_name(state: &str) -> String {
    format!("{LOGIN_COOKIE_PREFIX}{}", &state[..8])
}

fn assert_cookie_attrs(line: &str) {
    for attr in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(line.split("; ").any(|a| a == attr), "{line} lacks {attr}");
    }
    assert!(!line.to_ascii_lowercase().contains("domain"), "{line}");
}

fn assert_generic_400(resp: &Resp) {
    assert_eq!(resp.status, StatusCode::BAD_REQUEST, "body: {}", resp.body);
    assert!(
        resp.set_cookie(SESSION_COOKIE)
            .is_none_or(|c| c.contains("Max-Age=0")),
        "a failed callback must not create a session: {:?}",
        resp.set_cookies()
    );
}

async fn session_status(rp: &Rp, b: &mut Browser) -> StatusCode {
    b.get(&rp.url("/auth/session")).await.status
}

#[tokio::test]
async fn happy_path() {
    let rp = Rp::start(Opts::default()).await;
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

    let login_cookie_name = login_cookie_name(&q["state"]);
    let login_cookie = login.set_cookie(&login_cookie_name).expect("login cookie");
    assert!(login_cookie.starts_with(&format!("{login_cookie_name}={}", q["state"])));
    assert!(login_cookie.contains("Max-Age=600"), "{login_cookie}");
    assert_cookie_attrs(&login_cookie);

    let callback_url = b.get(&authorize_url).await.location();
    assert_eq!(query(&callback_url)["iss"], rp.op.issuer);
    let callback = b.get(&callback_url).await;
    assert_eq!(callback.status, StatusCode::SEE_OTHER);
    assert_eq!(callback.location(), "/dashboard");
    let session_cookie = callback.set_cookie(SESSION_COOKIE).expect("session cookie");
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

#[tokio::test]
async fn client_secret_post_sends_credentials_in_the_body() {
    let rp = Rp::start(Opts {
        client_auth: ClientAuth::Post,
        ..Opts::default()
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

#[tokio::test]
async fn callback_without_login_cookie_is_rejected() {
    let rp = Rp::start(Opts::default()).await;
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

#[tokio::test]
async fn state_in_query_must_match_login_cookie() {
    // Login CSRF: the attacker finishes the authorize step in their own
    // browser and hands the callback URL (a valid code and a valid pending
    // state) to the victim, whose browser holds a different login cookie.
    let rp = Rp::start(Opts::default()).await;
    let mut victim = Browser::new();
    let (victim_login, _) = rp.begin(&mut victim, None).await;
    let mut attacker = Browser::new();
    let (attacker_login, attacker_callback) = rp.begin(&mut attacker, None).await;

    let resp = victim.get(&attacker_callback).await;
    assert_generic_400(&resp);

    // A cookie under the attacker's login's name but holding another value
    // is refused too.
    let victim_state = query(&victim_login.location())["state"].clone();
    let attacker_state = query(&attacker_login.location())["state"].clone();
    victim.set_cookie(&rp.base, &login_cookie_name(&attacker_state), &victim_state);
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

#[tokio::test]
async fn two_logins_in_one_browser_both_complete() {
    let rp = Rp::start(Opts::default()).await;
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

#[tokio::test]
async fn finishing_one_login_clears_only_its_own_cookie() {
    let rp = Rp::start(Opts::default()).await;
    let mut b = Browser::new();
    let (first_login, first) = rp.begin(&mut b, None).await;
    let (second_login, _) = rp.begin(&mut b, None).await;
    let first_name = login_cookie_name(&query(&first_login.location())["state"]);
    let second_name = login_cookie_name(&query(&second_login.location())["state"]);

    let resp = b.get(&first).await;
    assert!(resp.set_cookie(&first_name).unwrap().contains("Max-Age=0"));
    assert!(resp.set_cookie(&second_name).is_none());
    assert!(b.cookie(&rp.base, &second_name).is_some());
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

#[tokio::test]
async fn iss_mismatch_is_rejected() {
    let rp = Rp::start(Opts::default()).await;
    rp.op.set(|b| b.iss_param = IssParam::Wrong);
    let mut b = Browser::new();
    let resp = rp.login(&mut b, None).await;
    assert_generic_400(&resp);
    assert!(
        rp.op.token_requests().is_empty(),
        "rejected before the code exchange"
    );
}

#[tokio::test]
async fn missing_iss_is_rejected_when_the_op_advertises_support() {
    let rp = Rp::start(Opts::default()).await;
    rp.op.set(|b| b.iss_param = IssParam::Omit);
    let mut b = Browser::new();
    assert_generic_400(&rp.login(&mut b, None).await);
}

#[tokio::test]
async fn missing_iss_is_accepted_when_the_op_does_not_advertise_support() {
    let rp = Rp::start(Opts {
        advertise_iss: false,
        ..Opts::default()
    })
    .await;
    rp.op.set(|b| b.iss_param = IssParam::Omit);
    let mut b = Browser::new();
    assert_eq!(rp.login(&mut b, None).await.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn id_token_with_wrong_nonce_is_rejected() {
    let rp = Rp::start(Opts::default()).await;
    rp.op
        .set(|b| b.nonce_override = Some("not-the-nonce".into()));
    let mut b = Browser::new();
    let resp = rp.login(&mut b, None).await;
    assert_generic_400(&resp);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn error_from_the_op_is_rejected() {
    let rp = Rp::start(Opts::default()).await;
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

#[tokio::test]
async fn return_to_outside_the_site_falls_back_to_root() {
    let rp = Rp::start(Opts::default()).await;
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

#[tokio::test]
async fn logout_ends_the_session_and_redirects_to_the_op() {
    let rp = Rp::start(Opts::default()).await;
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

    let out = b.post(&rp.url("/auth/logout")).await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    assert!(
        out.set_cookie(SESSION_COOKIE)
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
    assert_eq!(
        session_status(&rp, &mut stolen).await,
        StatusCode::UNAUTHORIZED,
        "the session is gone server-side, not just in the browser"
    );
}

#[tokio::test]
async fn login_survives_key_rotation() {
    let rp = Rp::start(Opts::default()).await;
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

#[tokio::test]
async fn expired_session_is_rejected() {
    let rp = Rp::start(Opts {
        session_ttl: Duration::from_millis(600),
        ..Opts::default()
    })
    .await;
    let mut b = Browser::new();
    assert_eq!(rp.login(&mut b, None).await.status, StatusCode::SEE_OTHER);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
    assert_eq!(b.get(&rp.url("/me")).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn expired_login_is_rejected() {
    let rp = Rp::start(Opts {
        login_ttl: Duration::from_millis(300),
        ..Opts::default()
    })
    .await;
    let mut b = Browser::new();
    let (_, callback_url) = rp.begin(&mut b, None).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_generic_400(&b.get(&callback_url).await);
    assert!(rp.op.token_requests().is_empty());
}

#[tokio::test]
async fn auth_session_extractor_guards_app_routes() {
    let rp = Rp::start(Opts::default()).await;
    let mut b = Browser::new();
    assert_eq!(b.get(&rp.url("/me")).await.status, StatusCode::UNAUTHORIZED);

    rp.login(&mut b, None).await;
    let me = b.get(&rp.url("/me")).await;
    assert_eq!(me.status, StatusCode::OK);
    assert_eq!(me.body, format!("hello {SUB}"));

    b.set_cookie(&rp.base, SESSION_COOKIE, "garbage");
    assert_eq!(b.get(&rp.url("/me")).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn malformed_callback_query_gets_the_uniform_400() {
    let rp = Rp::start(Opts::default()).await;
    let mut b = Browser::new();
    let (_, callback_url) = rp.begin(&mut b, None).await;

    let resp = b.get(&format!("{callback_url}&state=x")).await;
    assert_generic_400(&resp);
    assert_eq!(resp.body, "login failed");
    assert_eq!(resp.headers["cache-control"], "no-store");
    assert!(rp.op.token_requests().is_empty());
}

#[tokio::test]
async fn malformed_login_query_falls_back_to_root() {
    let rp = Rp::start(Opts::default()).await;
    let mut b = Browser::new();
    let login = b
        .get(&rp.url("/auth/login?return_to=/a&return_to=/b"))
        .await;
    assert_eq!(login.status, StatusCode::SEE_OTHER, "body: {}", login.body);
    let callback_url = b.get(&login.location()).await.location();
    assert_eq!(b.get(&callback_url).await.location(), "/");
}

#[tokio::test]
async fn unauthenticated_responses_are_not_cached() {
    let rp = Rp::start(Opts::default()).await;
    let mut b = Browser::new();
    let resp = b.get(&rp.url("/auth/session")).await;
    assert_eq!(resp.status, StatusCode::UNAUTHORIZED);
    assert_eq!(resp.headers["cache-control"], "no-store");
}
