//! One test per spec requirement that had none, so each row of
//! `docs/security.md` cites a test that runs. A test marked
//! `#[ignore = "finding: …"]` asserts a requirement rp-bff does not meet yet.

#[macro_use]
mod common;

use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use axum::http::StatusCode;
use common::*;
use rp_bff::{
    Bff, ClientAuth, Config, Deployment, LoginKey, LoginState, LogoutKey, LogoutMarker,
    MemoryStore, PendingLogin, ProviderError, ReturnTo, Session, SessionId, SessionStore,
    StoreError, UnixMillis,
};
use serde_json::json;
use tokio::net::TcpListener;
use tokio_rustls::rustls::{
    self,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use url::Url;

/// Logs in once with the OP behaving as `f` says, and expects the RP to
/// refuse the ID token: the code was exchanged, the callback is the generic
/// 400, and no session exists.
async fn id_token_is_rejected(rp: &Rp, f: impl FnOnce(&mut Behavior)) {
    rp.op.set(f);
    let mut b = Browser::new();
    let resp = rp.login(&mut b, None).await;
    assert_generic_400(&resp);
    assert_eq!(
        rp.op.token_requests().len(),
        1,
        "refused after the code exchange, at the ID token"
    );
    assert_eq!(session_status(rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

/// `callback` with its `code` replaced.
fn with_code(callback: &str, code: &str) -> String {
    let mut url = Url::parse(callback).unwrap();
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| {
            let v = if k == "code" {
                code.into()
            } else {
                v.into_owned()
            };
            (k.into_owned(), v)
        })
        .collect();
    url.query_pairs_mut().clear().extend_pairs(pairs);
    url.into()
}

fn is_pkce_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~".contains(&b)
}

both_modes! {
async fn each_login_uses_a_fresh_state_nonce_and_pkce_verifier(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let (_, first) = rp.begin(&mut b, None).await;
    let (_, second) = rp.begin(&mut b, None).await;
    let auth = rp.op.authorize_requests();
    assert_eq!(auth.len(), 2);
    for key in ["state", "nonce", "code_challenge"] {
        assert_ne!(auth[0][key], auth[1][key], "{key} repeats across logins");
    }
    for a in &auth {
        // 32 random bytes in base64url for the state, 16 for the nonce.
        assert!(a["state"].len() >= 43, "state {:?}", a["state"]);
        assert!(a["nonce"].len() >= 22, "nonce {:?}", a["nonce"]);
        assert_eq!(a["code_challenge_method"], "S256");
    }

    assert_eq!(b.get(&first).await.status, StatusCode::SEE_OTHER);
    assert_eq!(b.get(&second).await.status, StatusCode::SEE_OTHER);
    let tokens = rp.op.token_requests();
    assert_eq!(tokens.len(), 2);
    for t in &tokens {
        let v = &t.form["code_verifier"];
        assert!((43..=128).contains(&v.len()), "verifier length {}", v.len());
        assert!(v.bytes().all(is_pkce_unreserved), "verifier {v:?}");
        assert!(t.pkce_verified, "S256(verifier) is the challenge sent");
    }
    assert_ne!(tokens[0].form["code_verifier"], tokens[1].form["code_verifier"]);
}

async fn the_token_request_repeats_the_redirect_uri(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    assert_eq!(rp.login(&mut b, None).await.status, StatusCode::SEE_OTHER);
    let sent = &rp.op.authorize_requests()[0]["redirect_uri"];
    let form = &rp.op.token_requests()[0].form;
    assert_eq!(sent, &rp.url("/auth/callback"));
    assert_eq!(&form["redirect_uri"], sent);
    assert_eq!(form["grant_type"], "authorization_code");
}

async fn an_injected_code_fails_the_pkce_check(mode) {
    // The attacker's own code, pasted into the victim's callback with the
    // victim's state: the state check passes, PKCE must not.
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut attacker = Browser::new();
    let (_, attacker_callback) = rp.begin(&mut attacker, None).await;
    let mut victim = Browser::new();
    let (_, victim_callback) = rp.begin(&mut victim, None).await;

    let stolen = query(&attacker_callback)["code"].clone();
    let resp = victim.get(&with_code(&victim_callback, &stolen)).await;
    assert_generic_400(&resp);
    let tokens = rp.op.token_requests();
    assert_eq!(tokens.len(), 1);
    assert!(!tokens[0].pkce_verified, "the victim's verifier was sent");
    assert_eq!(session_status(&rp, &mut victim).await, StatusCode::UNAUTHORIZED);
}

async fn login_callback_and_logout_responses_are_bare_and_not_cached(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let (login, callback_url) = rp.begin(&mut b, None).await;
    let callback = b.get(&callback_url).await;
    let logout = b.submit(&rp.url("/auth/logout")).await;
    for (what, resp) in [("login", &login), ("callback", &callback), ("logout", &logout)] {
        assert_eq!(resp.status, StatusCode::SEE_OTHER, "{what}");
        assert_eq!(resp.headers["cache-control"], "no-store", "{what}");
        // A redirect loads no document, so nothing third-party sees the
        // callback URL and its code.
        assert!(resp.body.is_empty(), "{what} body: {}", resp.body);
    }
}

async fn every_set_cookie_line_keeps_the_host_prefix_rules_and_names_each_cookie_once(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    // A junk login cookie and a big then small session make the responses
    // carry removals too.
    b.set_cookie(&rp.base, &format!("{LOGIN_COOKIE_PREFIX}junkjunk"), "junk");
    rp.op.set(|x| x.id_token_padding = 6000);
    let (login, callback_url) = rp.begin(&mut b, None).await;
    let callback = b.get(&callback_url).await;
    rp.op.set(|x| x.id_token_padding = 0);
    let relogin = rp.login(&mut b, None).await;
    let logout = b.submit(&rp.url("/auth/logout")).await;

    for (what, resp) in [
        ("login", &login),
        ("callback", &callback),
        ("second callback", &relogin),
        ("logout", &logout),
    ] {
        let lines = resp.set_cookies();
        assert!(!lines.is_empty(), "{what} set no cookie");
        let mut names = HashSet::new();
        for line in &lines {
            // A removal breaking the `__Host-` rules would be dropped by the
            // browser, and the cookie would stay.
            assert!(line.starts_with("__Host-"), "{what}: {line}");
            assert_cookie_attrs(line);
            let name = line.split('=').next().unwrap();
            assert!(names.insert(name.to_owned()), "{what} sets {name} twice: {lines:?}");
        }
    }
    assert!(
        logout.set_cookies().iter().all(|l| l.contains("Max-Age=0")),
        "{:?}",
        logout.set_cookies()
    );
}

async fn tokens_and_session_ids_never_appear_in_a_url(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let (login, callback_url) = rp.begin(&mut b, Some("/after")).await;
    let callback = b.get(&callback_url).await;
    let session_values: Vec<String> = b
        .cookies(&rp.base)
        .into_iter()
        .filter(|(n, _)| n.starts_with(SESSION_COOKIE_PREFIX))
        .map(|(_, v)| v)
        .collect();
    assert!(!session_values.is_empty());
    let me = b.get(&rp.url("/auth/session")).await;
    let logout = b.submit(&rp.url("/auth/logout")).await;

    let urls = [login.location(), callback_url, callback.location(), logout.location()];
    for url in &urls {
        assert!(!url.contains("access-token-1"), "{url}");
        for value in &session_values {
            assert!(!url.contains(value.as_str()), "a session cookie value is in {url}");
        }
    }
    assert!(!me.body.contains("access-token-1"));
}

async fn the_logout_target_cannot_be_steered_by_the_request(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    rp.login(&mut b, None).await;
    let evil = "https://evil.example/";
    let steer = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("post_logout_redirect_uri", evil)
        .append_pair("return_to", evil)
        .finish();
    let out = b.submit(&rp.url(&format!("/auth/logout?{steer}"))).await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    let location = out.location();
    assert!(location.starts_with(&format!("{}/logout?", rp.op.issuer)), "{location}");
    assert!(!location.contains("evil.example"), "{location}");
    assert_eq!(query(&location)["post_logout_redirect_uri"], rp.url("/"));
}

async fn a_token_endpoint_error_is_rejected(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    rp.op.set(|b| b.token_error = Some("invalid_grant".into()));
    let mut b = Browser::new();
    assert_generic_400(&rp.login(&mut b, None).await);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

async fn a_token_response_without_an_id_token_is_rejected(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    rp.op.set(|b| b.omit_id_token = true);
    let mut b = Browser::new();
    assert_generic_400(&rp.login(&mut b, None).await);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

async fn an_iss_from_an_op_that_does_not_advertise_support_must_still_match(mode) {
    let rp = Rp::start(Opts {
        advertise_iss: false,
        ..Opts::mode(mode)
    })
    .await;
    rp.op.set(|b| b.iss_param = IssParam::Wrong);
    let mut b = Browser::new();
    assert_generic_400(&rp.login(&mut b, None).await);
    assert!(rp.op.token_requests().is_empty());

    // The local policy RFC 9207 2.4 leaves open: a matching one is accepted.
    rp.op.set(|b| b.iss_param = IssParam::Correct);
    let mut b = Browser::new();
    assert_eq!(rp.login(&mut b, None).await.status, StatusCode::SEE_OTHER);
}

async fn library_responses_carry_a_content_type_and_grant_no_cors(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let origin = [("origin", "https://evil.example")];
    let mut b = Browser::new();
    let unauthenticated = b.get_with(&rp.url("/auth/session"), &origin).await;
    let (_, callback_url) = rp.begin(&mut b, None).await;
    let failed = b.get_with(&format!("{callback_url}&state=x"), &origin).await;
    rp.login(&mut b, None).await;
    let session = b.get_with(&rp.url("/auth/session"), &origin).await;

    for (resp, content_type) in [
        (&unauthenticated, "text/plain; charset=utf-8"),
        (&failed, "text/plain; charset=utf-8"),
        (&session, "application/json"),
    ] {
        assert_eq!(resp.headers["content-type"], content_type, "{}", resp.status);
        let cors: Vec<_> = resp
            .headers
            .keys()
            .filter(|k| k.as_str().starts_with("access-control-"))
            .collect();
        assert!(cors.is_empty(), "{cors:?}");
    }
}
}

// The ID token (OIDC Core 3.1.3.7, RFC 8725). The checks do not depend on the
// storage mode, so these run in the default one.

#[tokio::test]
async fn an_id_token_from_another_issuer_is_rejected() {
    let rp = Rp::start(Opts::default()).await;
    id_token_is_rejected(&rp, |b| {
        b.claims_patch = json!({"iss": "http://evil.example"})
    })
    .await;
    let rp = Rp::start(Opts::default()).await;
    let trailing = format!("{}/", rp.op.issuer);
    id_token_is_rejected(&rp, |b| b.claims_patch = json!({ "iss": trailing })).await;
    let rp = Rp::start(Opts::default()).await;
    id_token_is_rejected(&rp, |b| b.claims_patch = json!({"iss": null})).await;
}

#[tokio::test]
async fn an_id_token_for_another_audience_is_rejected() {
    let rp = Rp::start(Opts::default()).await;
    id_token_is_rejected(&rp, |b| b.claims_patch = json!({"aud": "another-client"})).await;
    let rp = Rp::start(Opts::default()).await;
    id_token_is_rejected(&rp, |b| b.claims_patch = json!({"aud": null})).await;
}

#[tokio::test]
async fn an_id_token_with_an_untrusted_extra_audience_is_rejected() {
    let rp = Rp::start(Opts::default()).await;
    id_token_is_rejected(&rp, |b| {
        b.claims_patch = json!({"aud": [CLIENT_ID, "another-client"]})
    })
    .await;
}

#[tokio::test]
async fn an_id_token_authorized_for_another_party_is_rejected() {
    let rp = Rp::start(Opts::default()).await;
    id_token_is_rejected(&rp, |b| b.claims_patch = json!({"azp": "another-client"})).await;
    // Several audiences need an azp, even when they are all this client.
    let rp = Rp::start(Opts::default()).await;
    id_token_is_rejected(&rp, |b| {
        b.claims_patch = json!({"aud": [CLIENT_ID, CLIENT_ID]})
    })
    .await;

    for claims in [
        json!({"azp": CLIENT_ID}),
        json!({"aud": [CLIENT_ID, CLIENT_ID], "azp": CLIENT_ID}),
    ] {
        let rp = Rp::start(Opts::default()).await;
        rp.op.set(|b| b.claims_patch = claims.clone());
        let mut b = Browser::new();
        assert_eq!(
            rp.login(&mut b, None).await.status,
            StatusCode::SEE_OTHER,
            "{claims}"
        );
    }
}

#[tokio::test]
async fn an_expired_id_token_is_rejected() {
    let rp = Rp::start(Opts::default()).await;
    id_token_is_rejected(&rp, |b| b.claims_patch = json!({"exp": 1_000_000_000})).await;
    let rp = Rp::start(Opts::default()).await;
    id_token_is_rejected(&rp, |b| b.claims_patch = json!({"exp": null})).await;
}

#[tokio::test]
async fn an_id_token_without_a_nonce_is_rejected() {
    let rp = Rp::start(Opts::default()).await;
    id_token_is_rejected(&rp, |b| b.claims_patch = json!({"nonce": null})).await;
}

#[tokio::test]
async fn an_unsigned_id_token_is_rejected() {
    let rp = Rp::start(Opts::default()).await;
    id_token_is_rejected(&rp, |b| b.signer = Signer::Unsigned).await;
}

#[tokio::test]
async fn an_id_token_signed_with_the_client_secret_is_rejected() {
    let rp = Rp::start(Opts::default()).await;
    id_token_is_rejected(&rp, |b| b.signer = Signer::ClientSecret).await;
}

#[tokio::test]
async fn an_id_token_with_a_bad_signature_is_rejected() {
    // Claims to be signed by the published key, is signed by another.
    let rp = Rp::start(Opts::default()).await;
    id_token_is_rejected(&rp, |b| {
        b.signing_key = 1;
        b.header_patch = json!({"kid": "k1"});
    })
    .await;
}

#[tokio::test]
async fn an_id_token_signed_by_an_unknown_key_is_rejected_after_one_refetch() {
    let rp = Rp::start(Opts::default()).await;
    id_token_is_rejected(&rp, |b| b.signing_key = 1).await;
    assert_eq!(rp.op.jwks_hits(), 2, "discovery, then one refetch");
}

#[tokio::test]
async fn an_id_token_does_not_choose_its_own_key() {
    // Signed by key 1, which the OP's JWKS does not hold, with headers that
    // point at it: `jku` (a URL) and `jwk` (the key itself).
    let rp = Rp::start(Opts::default()).await;
    let jku = format!("{}/attacker-jwks", rp.op.issuer);
    let jwk = rp.op.jwk(1);
    id_token_is_rejected(&rp, |b| {
        b.signing_key = 1;
        b.header_patch = json!({ "jku": jku, "jwk": jwk });
    })
    .await;
    assert_eq!(rp.op.attacker_jwks_hits(), 0, "the jku URL was fetched");
}

#[tokio::test]
async fn an_id_token_whose_claims_are_not_utf8_is_rejected() {
    let rp = Rp::start(Opts::default()).await;
    id_token_is_rejected(&rp, |b| {
        b.payload_bytes = Some((SUB.as_bytes().to_vec(), b"user-\xff".to_vec()))
    })
    .await;
}

#[tokio::test]
async fn a_token_type_other_than_bearer_is_rejected() {
    for token_type in ["DPoP", "mac", "", "Bearer "] {
        let rp = Rp::start(Opts::default()).await;
        id_token_is_rejected(&rp, |b| b.token_type = token_type.into()).await;
    }
    // RFC 6749 5.1: the value is case insensitive.
    for token_type in ["bearer", "BEARER"] {
        let rp = Rp::start(Opts::default()).await;
        rp.op.set(|b| b.token_type = token_type.into());
        let mut b = Browser::new();
        assert_eq!(
            rp.login(&mut b, None).await.status,
            StatusCode::SEE_OTHER,
            "{token_type}"
        );
    }
}

// Discovery and configuration.

async fn discover_with(
    patch: impl FnOnce(&str) -> serde_json::Value,
) -> Result<Bff, ProviderError> {
    let op = FakeOp::start(ClientAuth::Basic, true).await;
    let patch = patch(&op.issuer);
    op.set(|b| b.discovery_patch = patch);
    let config = Config::new(
        &op.issuer,
        CLIENT_ID,
        CLIENT_SECRET,
        "http://127.0.0.1:1/auth/callback",
    )
    .unwrap();
    Bff::discover(config, Arc::new(MemoryStore::new())).await
}

#[tokio::test]
async fn discovery_naming_another_issuer_is_refused() {
    assert!(
        discover_with(|_| json!({})).await.is_ok(),
        "the control case"
    );
    let result = discover_with(|i| json!({ "issuer": format!("{i}/other") })).await;
    assert!(result.is_err());
    let result = discover_with(|i| json!({ "issuer": format!("{i}/") })).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn discovery_with_a_plain_http_endpoint_is_refused() {
    for endpoint in [
        "token_endpoint",
        "authorization_endpoint",
        "userinfo_endpoint",
        "end_session_endpoint",
    ] {
        let result = discover_with(|_| json!({ endpoint: "http://op.example/x" })).await;
        assert!(
            matches!(result, Err(ProviderError::InsecureEndpoint(e)) if e == endpoint),
            "{endpoint}: {:?}",
            result.err()
        );
        // https anywhere, and http on loopback, are fine.
        let ok = discover_with(|_| json!({ endpoint: "https://op.example/x" })).await;
        assert!(ok.is_ok(), "{endpoint}: {:?}", ok.err());
        let ok = discover_with(|_| json!({ endpoint: "http://127.0.0.1:1/x" })).await;
        assert!(ok.is_ok(), "{endpoint}: {:?}", ok.err());
    }
    // The JWKS is fetched during discovery, so a plain-http one that answers
    // must be refused after the fetch.
    let result = discover_with(|i| {
        let port = Url::parse(i).unwrap().port().unwrap();
        json!({ "jwks_uri": format!("http://localhost.:{port}/jwks") })
    })
    .await;
    assert!(
        matches!(result, Err(ProviderError::InsecureEndpoint("jwks_uri"))),
        "{:?}",
        result.err()
    );
}

#[tokio::test]
async fn discovery_offering_only_plain_pkce_does_not_downgrade() {
    let op = FakeOp::start(ClientAuth::Basic, true).await;
    op.set(|b| b.discovery_patch = json!({"code_challenge_methods_supported": ["plain"]}));
    let rp = Rp::start_on(op, Opts::default()).await;
    let mut b = Browser::new();
    let (login, _) = rp.begin(&mut b, None).await;
    assert_eq!(query(&login.location())["code_challenge_method"], "S256");
}

#[tokio::test]
async fn logout_without_an_end_session_endpoint_goes_to_the_post_logout_uri() {
    let op = FakeOp::start(ClientAuth::Basic, true).await;
    op.set(|b| b.discovery_patch = json!({"end_session_endpoint": null}));
    let rp = Rp::start_on(op, Opts::default()).await;
    let mut b = Browser::new();
    rp.login(&mut b, None).await;
    let out = b.submit(&rp.url("/auth/logout")).await;
    assert_eq!(out.status, StatusCode::SEE_OTHER);
    assert_eq!(out.location(), rp.url("/"));
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn discovery_over_tls_refuses_an_untrusted_certificate() {
    let certs = CertificateDer::pem_slice_iter(include_bytes!("fixtures/tls-cert.pem"))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(include_bytes!("fixtures/tls-key.pem")).unwrap();
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handshake = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        acceptor
            .accept(tcp)
            .await
            .map(drop)
            .map_err(|e| e.to_string())
    });

    // Self-signed for `localhost`: right name, untrusted issuer.
    let config = Config::new(
        &format!("https://localhost:{port}"),
        CLIENT_ID,
        CLIENT_SECRET,
        "https://app.example/auth/callback",
    )
    .unwrap();
    assert!(
        Bff::discover(config, Arc::new(MemoryStore::new()))
            .await
            .is_err()
    );
    let server_side = tokio::time::timeout(Duration::from_secs(5), handshake)
        .await
        .expect("the client never connected")
        .unwrap();
    let err = server_side
        .expect_err("the client completed a TLS handshake with an untrusted certificate");
    assert!(
        err.contains("alert"),
        "the client did not refuse the certificate: {err}"
    );
}

#[test]
fn config_requires_https_except_for_loopback() {
    let new = |issuer: &str, redirect: &str| Config::new(issuer, "c", "s", redirect);
    let https = "https://app.example/auth/callback";
    assert!(new("http://op.example", https).is_err());
    assert!(new("https://op.example", "http://app.example/auth/callback").is_err());
    assert!(new("https://op.example", "ftp://app.example/auth/callback").is_err());
    for loopback in [
        "http://localhost:8080/auth/callback",
        "http://127.0.0.1/auth/callback",
        "http://[::1]/auth/callback",
    ] {
        assert!(new("https://op.example", loopback).is_ok(), "{loopback}");
        assert!(
            new(&loopback.replace("/auth/callback", ""), https).is_ok(),
            "{loopback}"
        );
    }
    let config = new("https://op.example", https).unwrap();
    assert!(
        config
            .clone()
            .post_logout_redirect_uri("http://app.example/")
            .is_err()
    );
    assert!(
        config
            .post_logout_redirect_uri("https://app.example/")
            .is_ok()
    );
}

#[test]
fn a_redirect_uri_with_a_query_or_fragment_is_refused() {
    for redirect in [
        "https://app.example/auth/callback?x=1",
        "https://app.example/auth/callback#x",
    ] {
        assert!(
            Config::new("https://op.example", "c", "s", redirect).is_err(),
            "{redirect}"
        );
    }
}

#[test]
fn debug_output_of_logins_and_sessions_holds_no_secret() {
    let deployment = Deployment {
        issuer: "https://op.example".into(),
        client_id: CLIENT_ID.into(),
    };
    let login = PendingLogin {
        deployment: deployment.clone(),
        nonce: "NONCE-SECRET".into(),
        pkce_verifier: "VERIFIER-SECRET".into(),
        return_to: ReturnTo::root(),
        expires_at: UnixMillis(0),
        reauth: Default::default(),
        started_at: UnixMillis(0),
    };
    let session = Session {
        deployment,
        sub: SUB.into(),
        claims: json!({"email": "user@example.com"}),
        id_token: "ID-TOKEN-SECRET".into(),
        access_token: "ACCESS-TOKEN-SECRET".into(),
        access_token_expires_at: None,
        expires_at: UnixMillis(0),
        auth_time: None,
        op_sid: None,
        created_at: UnixMillis(0),
    };
    let id = SessionId::generate();
    let state = LoginState::generate();
    let key = LoginKey::generate();
    let shown = format!("{login:?} {session:?} {id:?} {state:?} {key:?}");
    for secret in [
        "NONCE-SECRET",
        "VERIFIER-SECRET",
        "ID-TOKEN-SECRET",
        "ACCESS-TOKEN-SECRET",
        id.as_str(),
        state.as_str(),
        key.as_str(),
    ] {
        assert!(!shown.contains(secret), "{secret} in {shown}");
    }
}

// Sessions (store mode: the id is what the browser holds).

#[tokio::test]
async fn store_mode_every_login_mints_a_new_session_id_and_ends_the_old_one() {
    let rp = Rp::start(Opts::default()).await;
    let sid = |b: &Browser| b.cookie(&rp.base, "__Host-bff-session").unwrap();

    let mut attacker = Browser::new();
    rp.login(&mut attacker, None).await;
    let planted = sid(&attacker);
    assert_eq!(planted.len(), 43, "32 random bytes in base64url");
    assert!(
        planted
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    );

    // Fixation: the attacker's id, planted in the victim's browser.
    let mut victim = Browser::new();
    victim.set_cookie(&rp.base, "__Host-bff-session", &planted);
    rp.login(&mut victim, None).await;
    let first = sid(&victim);
    assert_ne!(first, planted);

    rp.login(&mut victim, None).await;
    let second = sid(&victim);
    assert_ne!(second, first);
    let mut old = Browser::new();
    old.set_cookie(&rp.base, "__Host-bff-session", &first);
    assert_eq!(
        session_status(&rp, &mut old).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(session_status(&rp, &mut victim).await, StatusCode::OK);
}

/// A `MemoryStore` that remembers the deadlines it was given.
#[derive(Default)]
struct Recording {
    inner: MemoryStore,
    logins: Mutex<Vec<UnixMillis>>,
    sessions: Mutex<Vec<UnixMillis>>,
}

#[async_trait]
impl SessionStore for Recording {
    fn keeps_logout_markers(&self) -> bool {
        self.inner.keeps_logout_markers()
    }
    async fn put_login(&self, key: &LoginKey, login: PendingLogin) -> Result<(), StoreError> {
        self.logins.lock().unwrap().push(login.expires_at);
        self.inner.put_login(key, login).await
    }
    async fn take_login(&self, key: &LoginKey) -> Result<Option<PendingLogin>, StoreError> {
        self.inner.take_login(key).await
    }
    async fn put_session(&self, id: &SessionId, session: Session) -> Result<(), StoreError> {
        self.sessions.lock().unwrap().push(session.expires_at);
        self.inner.put_session(id, session).await
    }
    async fn get_session(&self, id: &SessionId) -> Result<Option<Session>, StoreError> {
        self.inner.get_session(id).await
    }
    async fn delete_session(&self, id: &SessionId) -> Result<(), StoreError> {
        self.inner.delete_session(id).await
    }
    async fn put_logout(&self, key: &LogoutKey, marker: LogoutMarker) -> Result<(), StoreError> {
        self.inner.put_logout(key, marker).await
    }
    async fn get_logouts(
        &self,
        keys: &[LogoutKey],
    ) -> Result<Vec<Option<LogoutMarker>>, StoreError> {
        self.inner.get_logouts(keys).await
    }
}

#[tokio::test]
async fn store_mode_default_lifetimes_are_10_minutes_and_8_hours() {
    let store = Arc::new(Recording::default());
    let rp = Rp::start(Opts {
        store: Some(store.clone()),
        login_ttl: None,
        session_ttl: None,
        ..Opts::default()
    })
    .await;
    let before = UnixMillis::now();
    rp.login(&mut Browser::new(), None).await;
    let after = UnixMillis::now();
    let within = |at: UnixMillis, ttl: Duration| before.after(ttl) <= at && at <= after.after(ttl);

    let login = store.logins.lock().unwrap()[0];
    assert!(within(login, Duration::from_secs(10 * 60)), "{login:?}");
    let session = store.sessions.lock().unwrap()[0];
    let eight_hours = Duration::from_secs(8 * 60 * 60);
    assert!(within(session, eight_hours), "{session:?}");
    // ASVS 4.0.3 V3.3.2 (L2): re-authentication at least every 12 hours.
    assert!(session <= after.after(Duration::from_secs(12 * 60 * 60)));
}

#[tokio::test]
async fn logout_from_another_origin_does_not_end_the_session() {
    for mode in [Mode::Store, Mode::Cookie] {
        let rp = Rp::start(Opts::mode(mode)).await;
        let mut b = Browser::new();
        rp.login(&mut b, None).await;
        let sibling = "https://evil.app.example";
        for headers in [
            // A sibling subdomain: same site, so the Lax cookie comes along.
            vec![("origin", sibling), ("sec-fetch-site", "same-site")],
            vec![
                ("origin", rp.base.as_str()),
                ("sec-fetch-site", "same-site"),
            ],
            vec![
                ("origin", rp.base.as_str()),
                ("sec-fetch-site", "cross-site"),
            ],
            // A browser that sends no Sec-Fetch-Site still sends Origin.
            vec![("origin", sibling)],
            vec![("origin", "null")],
            vec![],
        ] {
            let out = b.post_with(&rp.url("/auth/logout"), &headers).await;
            assert_eq!(out.status, StatusCode::FORBIDDEN, "{mode:?} {headers:?}");
            assert_eq!(
                out.set_cookies(),
                Vec::<String>::new(),
                "{mode:?} {headers:?}"
            );
            assert_eq!(out.headers["cache-control"], "no-store");
            assert_eq!(
                session_status(&rp, &mut b).await,
                StatusCode::OK,
                "{mode:?} {headers:?}"
            );
        }
        // Only Origin, when it is the app's own.
        let out = b
            .post_with(&rp.url("/auth/logout"), &[("origin", &rp.base)])
            .await;
        assert_eq!(out.status, StatusCode::SEE_OTHER, "{mode:?}");
        assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
    }
}

// The Cookie header (RFC 6265bis 5.6.4): one pair the RP cannot read hides
// that pair only.

both_modes! {
async fn a_cookie_that_is_not_ascii_hides_no_other_cookie(mode) {
    // `lang=日本語` is what the app's own script, or a sibling subdomain with
    // `Domain=`, can set; `\xff` is not UTF-8 at all.
    for neighbour in ["lang=日本語".as_bytes(), b"junk=\xff".as_slice()] {
        let rp = Rp::start(Opts::mode(mode)).await;
        let with = |b: &Browser| [b.cookie_header(&rp.base).as_bytes(), b"; ", neighbour].concat();

        let mut b = Browser::new();
        rp.login(&mut b, None).await;
        let me = raw_request(reqwest::Method::GET, &rp.url("/me"), &with(&b), &[]).await;
        assert_eq!(me.status, StatusCode::OK, "{mode:?} /me: {}", me.body);

        let mut other = Browser::new();
        let (_, callback) = rp.begin(&mut other, None).await;
        let done = raw_request(reqwest::Method::GET, &callback, &with(&other), &[]).await;
        assert_eq!(done.status, StatusCode::SEE_OTHER, "{mode:?} callback: {}", done.body);

        let same_origin = [("origin", rp.base.as_str()), ("sec-fetch-site", "same-origin")];
        let out = raw_request(reqwest::Method::POST, &rp.url("/auth/logout"), &with(&b), &same_origin).await;
        assert_eq!(out.status, StatusCode::SEE_OTHER, "{mode:?} logout");
        let session = out.set_cookie(mode.session_cookie());
        assert!(
            session.is_some_and(|c| c.contains("Max-Age=0")),
            "{mode:?}: logout did not clear the session: {:?}",
            out.set_cookies()
        );
        if mode == Mode::Store {
            assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
        }
    }
}
}

// return_to and the responses that end a login.

both_modes! {
async fn a_return_to_outside_ascii_is_kept_percent_encoded(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let done = rp.login(&mut b, Some("/記事/1?q=あ")).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{mode:?}: {}", done.body);
    assert_eq!(done.location(), "/%E8%A8%98%E4%BA%8B/1?q=%E3%81%82");
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::OK);
}
}

/// Every return_to a page can send, one character at a time: the login ends
/// in a redirect, and a browser resolving its `Location` stays on the site.
#[tokio::test]
async fn no_return_to_ends_a_login_in_an_error_or_off_site() {
    let rp = Arc::new(Rp::start(Opts::default()).await);
    let mut candidates = Vec::new();
    for c in (0u32..0x100)
        .chain([0x2028, 0x3000, 0xfeff, 0xff0f])
        .filter_map(char::from_u32)
    {
        candidates.push(format!("/{c}/evil.example"));
        candidates.push(format!("/{c}\\evil.example"));
        candidates.push(format!("{c}//evil.example"));
        candidates.push(format!("/x{c}y"));
    }
    for chunk in candidates.chunks(64) {
        let mut runs = tokio::task::JoinSet::new();
        for return_to in chunk {
            let (rp, return_to) = (rp.clone(), return_to.clone());
            runs.spawn(async move {
                let site = Url::parse(&rp.base).unwrap();
                let mut b = Browser::new();
                let done = rp.login(&mut b, Some(&return_to)).await;
                assert_eq!(
                    done.status,
                    StatusCode::SEE_OTHER,
                    "{return_to:?}: {}",
                    done.body
                );
                // What a browser's URL parser does first: drop tab and
                // newlines, trim C0 controls and spaces.
                let location: String = done
                    .location()
                    .chars()
                    .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
                    .collect();
                let resolved = site
                    .join(location.trim_matches(|c: char| c <= ' '))
                    .unwrap();
                assert_eq!(
                    resolved.origin(),
                    site.origin(),
                    "{return_to:?} -> {resolved}"
                );
            });
        }
        while let Some(run) = runs.join_next().await {
            run.unwrap();
        }
    }
}

/// A store that fails every call once `fail` is set.
#[derive(Default)]
struct Failing {
    inner: MemoryStore,
    fail: std::sync::atomic::AtomicBool,
}

impl Failing {
    fn check(&self) -> Result<(), StoreError> {
        if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
            Err(StoreError("the store is down".into()))
        } else {
            Ok(())
        }
    }
}

#[async_trait]
impl SessionStore for Failing {
    fn keeps_logout_markers(&self) -> bool {
        self.inner.keeps_logout_markers()
    }
    async fn put_login(&self, key: &LoginKey, login: PendingLogin) -> Result<(), StoreError> {
        self.check()?;
        self.inner.put_login(key, login).await
    }
    async fn take_login(&self, key: &LoginKey) -> Result<Option<PendingLogin>, StoreError> {
        self.check()?;
        self.inner.take_login(key).await
    }
    async fn put_session(&self, id: &SessionId, session: Session) -> Result<(), StoreError> {
        self.check()?;
        self.inner.put_session(id, session).await
    }
    async fn get_session(&self, id: &SessionId) -> Result<Option<Session>, StoreError> {
        self.check()?;
        self.inner.get_session(id).await
    }
    async fn delete_session(&self, id: &SessionId) -> Result<(), StoreError> {
        self.check()?;
        self.inner.delete_session(id).await
    }
    async fn put_logout(&self, key: &LogoutKey, marker: LogoutMarker) -> Result<(), StoreError> {
        self.check()?;
        self.inner.put_logout(key, marker).await
    }
    async fn get_logouts(
        &self,
        keys: &[LogoutKey],
    ) -> Result<Vec<Option<LogoutMarker>>, StoreError> {
        self.check()?;
        self.inner.get_logouts(keys).await
    }
}

#[tokio::test]
async fn store_mode_a_failing_store_gets_a_500_that_is_not_cached() {
    let store = Arc::new(Failing::default());
    let rp = Rp::start(Opts {
        store: Some(store.clone()),
        ..Opts::default()
    })
    .await;
    let fail = |on| store.fail.store(on, std::sync::atomic::Ordering::SeqCst);
    let mut b = Browser::new();

    fail(true);
    let login = b.get(&rp.login_url(None)).await;
    fail(false);
    let (_, callback) = rp.begin(&mut b, None).await;
    fail(true);
    let finish = b.get(&callback).await;
    fail(false);
    rp.login(&mut b, None).await;
    fail(true);
    let session = b.get(&rp.url("/auth/session")).await;
    let logout = b.submit(&rp.url("/auth/logout")).await;

    for (what, resp) in [
        ("login", &login),
        ("callback", &finish),
        ("logout", &logout),
        ("session", &session),
    ] {
        assert_eq!(resp.status, StatusCode::INTERNAL_SERVER_ERROR, "{what}");
        assert_eq!(
            resp.headers
                .get("cache-control")
                .map(|v| v.to_str().unwrap()),
            Some("no-store"),
            "{what}"
        );
    }
}

// The login cookie binds the login to the browser that started it.

both_modes! {
async fn an_intercepted_callback_url_is_not_redeemed_by_another_browser(mode) {
    // The authorization response (code, state and iss) leaks before the
    // victim's browser uses it: a log, a proxy, a referrer. Whatever the
    // URL tells, a cookie built from it must not finish the login.
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut victim = Browser::new();
    let (login, callback) = rp.begin(&mut victim, Some("/victim")).await;
    let (name, _) = login_cookie(&login);
    let q = query(&callback);
    let state = &q["state"];
    let forged = [
        state.clone(),
        format!("{state}.{}", LoginState::generate().as_str()),
        format!("{state}.{}.{}", LoginState::generate().as_str(), u64::MAX),
    ];
    for value in &forged {
        let mut attacker = Browser::new();
        attacker.set_cookie(&rp.base, &name, value);
        assert_generic_400(&attacker.get(&callback).await);
        assert_eq!(
            attacker.get(&rp.url("/me")).await.status,
            StatusCode::UNAUTHORIZED,
            "{mode:?}: {value}"
        );
    }
    assert!(rp.op.token_requests().is_empty(), "{mode:?}: the code was exchanged");

    // The attempts did not use up the victim's login.
    let done = victim.get(&callback).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{mode:?}: {}", done.body);
    assert_eq!(done.location(), "/victim");
}
}

both_modes! {
async fn concurrent_logins_each_keep_their_cookie_until_the_next_login(mode) {
    // The bound of three is kept when a login starts, from the cookies its
    // request carries. Logins started at once (two tabs restored together)
    // each see the same cookies, so each keeps its own and all can finish.
    // Accepted: starting them at once takes a same-origin script, which can
    // set cookies itself. The next login brings the browser back to three.
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let mut runs = tokio::task::JoinSet::new();
    for i in 0..5 {
        let (mut sent, url) = (b.clone(), rp.login_url(Some(&format!("/{i}"))));
        runs.spawn(async move { sent.get(&url).await });
    }
    let logins = runs.join_all().await;
    for login in &logins {
        b.apply(&rp.base, login);
    }
    let count = |b: &Browser| {
        b.cookies(&rp.base)
            .iter()
            .filter(|(name, _)| name.starts_with(LOGIN_COOKIE_PREFIX))
            .count()
    };
    assert_eq!(count(&b), 5, "{mode:?}");

    let mut finished = b.clone();
    let mut landed = HashSet::new();
    for login in &logins {
        let callback = finished.get(&login.location()).await.location();
        let done = finished.get(&callback).await;
        assert_eq!(done.status, StatusCode::SEE_OTHER, "{mode:?}: {}", done.body);
        landed.insert(done.location());
    }
    assert_eq!(landed.len(), 5, "{mode:?}: {landed:?}");

    rp.begin(&mut b, None).await;
    assert_eq!(count(&b), 3, "{mode:?}");
}
}

both_modes! {
async fn an_app_reads_the_claims_and_only_a_live_access_token(mode) {
    // `AuthSession` hands out `sub`, the claims and `access_token()`, which
    // hides an expired token; nothing hands out the raw session (its
    // compile_fail doctest in src/axum.rs).
    let rp = Rp::start(Opts::mode(mode)).await;
    rp.op.set(|b| b.access_token_ttl = 0);
    let mut b = Browser::new();
    rp.login(&mut b, None).await;
    assert_eq!(b.get(&rp.url("/email")).await.body, "user@example.com");
    assert_eq!(b.get(&rp.url("/me")).await.body, format!("hello {SUB}"));
    assert_eq!(b.get(&rp.url("/token")).await.body, "none");
}
}

// A name led by Unicode whitespace is no `__Host-` cookie to a browser, so a
// sibling subdomain can set it; the RP must not read it as one either.
async fn get_with_raw_cookie_header(url: &str, cookie: &str) -> (StatusCode, String, Vec<String>) {
    let client = client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let res = client
        .get(url)
        .header(
            "cookie",
            reqwest::header::HeaderValue::from_bytes(cookie.as_bytes()).unwrap(),
        )
        .send()
        .await
        .unwrap();
    let status = res.status();
    let set: Vec<String> = res
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    (status, res.text().await.unwrap(), set)
}

/// Whitespace a browser keeps in a cookie name (only SP and HTAB are trimmed),
/// so a name starting with one of these is not a `__Host-` cookie to it.
const UNICODE_WHITESPACE: [(&str, &str); 4] = [
    ("U+00A0", "\u{a0}"),
    ("U+3000", "\u{3000}"),
    ("U+2003", "\u{2003}"),
    ("U+0085", "\u{85}"),
];

both_modes! {
async fn a_whitespace_prefixed_twin_of_the_session_cookie_is_not_a_session(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut attacker = Browser::new();
    assert_eq!(rp.login(&mut attacker, None).await.status, StatusCode::SEE_OTHER);
    for (label, ws) in UNICODE_WHITESPACE {
        // The victim's browser holds only the twins the attacker planted.
        let header = attacker
            .cookies(&rp.base)
            .into_iter()
            .map(|(n, v)| format!("{ws}{n}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        let (status, body, _) = get_with_raw_cookie_header(&rp.url("/auth/session"), &header).await;
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{label}: {body}");
    }
}

async fn a_whitespace_prefixed_twin_of_the_login_cookie_finishes_no_login(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    for (label, ws) in UNICODE_WHITESPACE {
        // The attacker starts a login as themselves and keeps the callback unused.
        let mut attacker = Browser::new();
        let (login, callback) = rp.begin(&mut attacker, None).await;
        let (name, value) = login_cookie(&login);
        // The victim's browser has no __Host- cookie at all, only the twin.
        let (status, _, set) = get_with_raw_cookie_header(&callback, &format!("{ws}{name}={value}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: victim was logged in as the attacker: {set:?}");
    }
}
}

// OIDC Core 1.0: `prompt`, `max_age` and `auth_time`.

/// The login through `login_url`, with the OP issuing `auth_time` as `auth_time`
/// says, expecting the RP to refuse it after the code exchange.
async fn auth_time_is_refused(rp: &Rp, login_url: &str, auth_time: AuthTime) {
    rp.op.set(|o| o.auth_time = auth_time);
    let exchanged = rp.op.token_requests().len();
    let mut b = Browser::new();
    let resp = rp.login_at(&mut b, login_url).await;
    assert_generic_400(&resp);
    assert_eq!(
        rp.op.token_requests().len(),
        exchanged + 1,
        "refused after the code exchange, at the ID token"
    );
    assert_eq!(session_status(rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

async fn auth_time_is_accepted(rp: &Rp, login_url: &str, auth_time: AuthTime) {
    rp.op.set(|o| o.auth_time = auth_time);
    let mut b = Browser::new();
    let resp = rp.login_at(&mut b, login_url).await;
    assert_eq!(resp.status, StatusCode::SEE_OTHER, "{}", resp.body);
    assert_eq!(session_status(rp, &mut b).await, StatusCode::OK);
}

both_modes! {
// OIDC Core 3.1.2.1: prompt=none ends in a `login_required` error response
// that the callback cannot continue from, so it is not forwarded.
async fn oidc_core_3_1_2_1_prompt_none_is_never_sent(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let login = b.get(&rp.login_url_with(&[("prompt", "none")])).await;
    assert_eq!(login.status, StatusCode::SEE_OTHER);
    assert!(!query(&login.location()).contains_key("prompt"));
}

// OIDC Core 3.1.2.1: max_age=0 is equivalent to prompt=login; with it the OP
// must return auth_time (Core 2), which the check below needs.
async fn oidc_core_3_1_2_1_prompt_login_goes_out_with_max_age_zero(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    let login = b.get(&rp.login_url_with(&[("prompt", "login")])).await;
    let q = query(&login.location());
    assert_eq!((q["prompt"].as_str(), q["max_age"].as_str()), ("login", "0"));
}

// OIDC Core 2: auth_time is required when max_age was requested, so a token
// without it cannot show the user authenticated recently enough.
async fn oidc_core_2_auth_time_is_required_when_max_age_was_requested(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let url = rp.login_url_with(&[("max_age", "300")]);
    auth_time_is_refused(&rp, &url, AuthTime::Omit).await;
}

// OIDC Core 3.1.3.7 step 13: the RP checks auth_time against max_age.
async fn oidc_core_3_1_3_7_13_a_login_older_than_max_age_is_rejected(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let url = rp.login_url_with(&[("max_age", "300")]);
    auth_time_is_refused(&rp, &url, AuthTime::SecondsAgo(400)).await;
    auth_time_is_refused(&rp, &url, AuthTime::SecondsAgo(86_400 * 365 * 5)).await;
    // A few seconds of clock difference between the OP and the RP is fine.
    auth_time_is_accepted(&rp, &url, AuthTime::SecondsAgo(310)).await;
    auth_time_is_accepted(&rp, &url, AuthTime::SecondsAgo(0)).await;
}

// OIDC Core 3.1.2.1 and 3.1.3.7 step 13: after prompt=login the user must
// have authenticated once the login began. An OP that answered from its SSO
// session shows an auth_time from before.
async fn oidc_core_3_1_3_7_13_prompt_login_needs_an_authentication_after_the_login_began(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let url = rp.login_url_with(&[("prompt", "login")]);
    auth_time_is_refused(&rp, &url, AuthTime::Omit).await;
    auth_time_is_refused(&rp, &url, AuthTime::SecondsAgo(120)).await;
    auth_time_is_refused(&rp, &url, AuthTime::SecondsAgo(86_400)).await;
    auth_time_is_accepted(&rp, &url, AuthTime::SecondsAgo(0)).await;
    auth_time_is_accepted(&rp, &url, AuthTime::SecondsAgo(5)).await;
}

// A claim that says the user authenticated in the future proves nothing
// about freshness, and u64::MAX would otherwise pass every `>=` check. A
// plain login refuses it too: the app reads `auth_time` from the session to
// decide whether a login is recent, and a future one would look brand new.
async fn an_auth_time_in_the_future_is_rejected_whatever_the_login_asked(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    for url in [
        rp.login_url_with(&[]),
        rp.login_url_with(&[("max_age", "300")]),
        rp.login_url_with(&[("prompt", "login")]),
    ] {
        auth_time_is_refused(&rp, &url, AuthTime::SecondsAgo(-3600)).await;
    }
}

// What the login asked for is fixed when it starts. The callback URL is the
// browser's, so a parameter added to it must not relax the check.
async fn the_callback_query_cannot_relax_what_the_login_asked_for(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    rp.op.set(|o| o.auth_time = AuthTime::SecondsAgo(400));
    let mut b = Browser::new();
    let (_, callback) = rp
        .begin_at(&mut b, &rp.login_url_with(&[("max_age", "300")]))
        .await;
    let relaxed = format!("{callback}&max_age=999999999&prompt=consent");
    assert_generic_400(&b.get(&relaxed).await);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

// The requirement is not a login-time-only check: the app asks the session.
async fn the_session_reports_the_auth_time_the_op_asserted(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    rp.op.set(|o| o.auth_time = AuthTime::SecondsAgo(100));
    let mut b = Browser::new();
    assert_eq!(rp.login(&mut b, None).await.status, StatusCode::SEE_OTHER);
    let seen: u64 = b.get(&rp.url("/auth-time")).await.body.parse().unwrap();
    let claim = rp.op.last_id_token_claims()["auth_time"].as_u64().unwrap();
    assert_eq!(seen, claim);
}

async fn a_malformed_auth_time_is_rejected_whatever_the_login_asked(mode) {
    for bad in [
        json!("yesterday"),
        json!(true),
        json!([1]),
        json!({"a": 1}),
        json!(1e30),
        json!(-1e30),
    ] {
        let rp = Rp::start(Opts::mode(mode)).await;
        id_token_is_rejected(&rp, |b| b.claims_patch = json!({"auth_time": bad})).await;
    }
}
}

// Back-Channel Logout 1.0, RP side (§2.4 to §2.8, §4). The tests named
// `backchannel_<section>_` are the rows of docs/security.md.

/// A fresh RP with Back-Channel Logout on and `SUB` logged in under `sid-1`,
/// sent the token `spec` describes. Gives the RP's answer and whether the
/// session lives. The default token is a valid one for `SUB`.
async fn logout_outcome(spec: LogoutSpec) -> (Resp, bool) {
    logout_outcome_by(|_| spec).await
}

/// Like `logout_outcome`, with a spec that needs to know the RP (its issuer,
/// say).
async fn logout_outcome_by(spec: impl FnOnce(&Rp) -> LogoutSpec) -> (Resp, bool) {
    let rp = Rp::start(Opts::backchannel()).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    let out = rp.logout_with(&spec(&rp)).await;
    let survived = session_status(&rp, &mut b).await == StatusCode::OK;
    (out, survived)
}

/// The OP is told 400 and nothing more, and no session ended.
fn assert_refused(out: &Resp, survived: bool, what: &dyn std::fmt::Display) {
    assert_eq!(out.status, StatusCode::BAD_REQUEST, "{what}: {}", out.body);
    assert_eq!(out.json(), json!({"error": "invalid_request"}), "{what}");
    assert!(survived, "{what}: a refused token ended a session");
}

async fn refused(spec: LogoutSpec, what: impl std::fmt::Display) {
    let (out, survived) = logout_outcome(spec).await;
    assert_refused(&out, survived, &what);
}

async fn accepted(spec: LogoutSpec, what: impl std::fmt::Display) {
    let (out, survived) = logout_outcome(spec).await;
    assert_eq!(out.status, StatusCode::OK, "{what}: {}", out.body);
    assert!(!survived, "{what}: the session lives");
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
async fn backchannel_2_5_the_token_comes_from_a_form_post_with_one_logout_token() {
    let rp = Rp::start(Opts::backchannel()).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    let url = rp.url("/auth/backchannel-logout");
    let token = rp.op.logout_token(&LogoutSpec::default());
    let form = "application/x-www-form-urlencoded";
    let post = |ct: Option<&'static str>, body: String| {
        let url = url.clone();
        async move { post_body(&url, ct, &body).await }
    };

    for (what, ct, body) in [
        ("no content type", None, format!("logout_token={token}")),
        (
            "a form body labelled text/plain",
            Some("text/plain"),
            format!("logout_token={token}"),
        ),
        (
            "a form body labelled JSON",
            Some("application/json"),
            format!("logout_token={token}"),
        ),
        (
            "a JSON body",
            Some("application/json"),
            json!({"logout_token": token}).to_string(),
        ),
        ("the token alone", Some("application/jwt"), token.clone()),
        (
            "multipart",
            Some("multipart/form-data; boundary=x"),
            format!(
                "--x\r\nContent-Disposition: form-data; name=\"logout_token\"\r\n\r\n{token}\r\n--x--\r\n"
            ),
        ),
        ("no parameter", Some(form), String::new()),
        ("another parameter", Some(form), format!("token={token}")),
        ("an empty token", Some(form), "logout_token=".to_owned()),
        (
            "the token twice",
            Some(form),
            format!("logout_token={token}&logout_token={token}"),
        ),
        (
            "two tokens",
            Some(form),
            format!("logout_token={token}&logout_token=x"),
        ),
        (
            "a token past the size limit",
            Some(form),
            format!("logout_token={token}&pad={}", "x".repeat(70_000)),
        ),
    ] {
        let out = post(ct, body).await;
        assert_refused(&out, alive_after(&rp, &mut b).await, &what);
    }
    // The query string is not the body.
    let out = post_body(&format!("{url}?logout_token={token}"), Some(form), "").await;
    assert_refused(
        &out,
        alive_after(&rp, &mut b).await,
        &"the token in the query",
    );

    // Other parameters beside the token are ignored, and the content type may
    // carry a charset.
    let out = post(
        Some("application/x-www-form-urlencoded; charset=UTF-8"),
        format!("x=1&logout_token={token}&y=2"),
    )
    .await;
    assert_eq!(out.status, StatusCode::OK, "{}", out.body);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::UNAUTHORIZED);
}

async fn alive_after(rp: &Rp, b: &mut Browser) -> bool {
    session_status(rp, b).await == StatusCode::OK
}

#[tokio::test]
async fn backchannel_2_5_only_post_is_served() {
    let rp = Rp::start(Opts::backchannel()).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    let token = rp.op.logout_token(&LogoutSpec::default());
    let url = format!(
        "{}?logout_token={token}",
        rp.url("/auth/backchannel-logout")
    );
    for method in [
        reqwest::Method::GET,
        reqwest::Method::PUT,
        reqwest::Method::DELETE,
        reqwest::Method::PATCH,
    ] {
        let out = send_body(
            method.clone(),
            &url,
            Some("application/x-www-form-urlencoded"),
            &format!("logout_token={token}"),
        )
        .await;
        assert_eq!(out.status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
    }
    assert!(alive_after(&rp, &mut b).await);
}

#[tokio::test]
async fn backchannel_2_6_a_token_the_op_did_not_sign_is_refused() {
    // Signed by a key the OP never published, claiming the published kid.
    refused(
        LogoutSpec {
            signing_key: 1,
            header: json!({"kid": "k1"}),
            ..LogoutSpec::default()
        },
        "a bad signature",
    )
    .await;
    // The alg-confusion forgery: HS256 keyed with the client secret.
    refused(
        LogoutSpec {
            signer: Signer::ClientSecret,
            ..LogoutSpec::default()
        },
        "HS256 with the client secret",
    )
    .await;
    // Claims that are not UTF-8, signed properly.
    refused(
        LogoutSpec {
            payload_bytes: Some((SUB.as_bytes().to_vec(), b"user-\xff".to_vec())),
            ..LogoutSpec::default()
        },
        "a payload that is not UTF-8",
    )
    .await;
    // §4: only the signature keeps anyone from logging a user out. A payload
    // swapped under a signature made for another one.
    let rp = Rp::start(Opts::backchannel()).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    let harmless = rp
        .op
        .logout_token(&LogoutSpec::claims(json!({"sub": "someone-else"})));
    let forged_payload = rp
        .op
        .logout_token(&LogoutSpec::claims(json!({"sid": "sid-1"})));
    let [header, _, signature] = harmless.split('.').collect::<Vec<_>>()[..] else {
        panic!()
    };
    let swapped = format!(
        "{header}.{}.{signature}",
        forged_payload.split('.').nth(1).unwrap()
    );
    let out = rp.backchannel_logout(&swapped).await;
    assert_refused(&out, alive_after(&rp, &mut b).await, &"a swapped payload");
    // A token that is not a compact JWS at all.
    for junk in [
        "".to_owned(),
        "a".to_owned(),
        "a.b".to_owned(),
        "a.b.c".to_owned(),
        "a.b.c.d".to_owned(),
        "..".to_owned(),
        format!("{harmless}."),
        format!(".{harmless}"),
        format!("{harmless}="),
        harmless.replacen('.', "=.", 1),
        harmless.replace('.', ".."),
        format!("Bearer {harmless}"),
        format!("{harmless} "),
    ] {
        let out = rp.backchannel_logout(&junk).await;
        assert_refused(
            &out,
            alive_after(&rp, &mut b).await,
            &format!("junk {junk:.30?}"),
        );
    }
}

#[tokio::test]
async fn backchannel_2_6_alg_none_is_never_accepted() {
    refused(
        LogoutSpec {
            signer: Signer::Unsigned,
            ..LogoutSpec::default()
        },
        "an unsigned token",
    )
    .await;
    // `none` in any spelling, over a signature that would verify.
    for alg in ["none", "None", "NONE", "nOnE", ""] {
        refused(
            LogoutSpec::header(json!({ "alg": alg })),
            format!("alg {alg:?}"),
        )
        .await;
    }
    // Missing, or not a string.
    for alg in [json!(null), json!(0), json!(["RS256"]), json!({})] {
        refused(
            LogoutSpec::header(json!({ "alg": alg })),
            format!("alg {alg}"),
        )
        .await;
    }
}

#[tokio::test]
async fn backchannel_2_6_only_rs256_is_accepted_as_for_id_tokens() {
    for alg in [
        "RS384", "RS512", "PS256", "ES256", "EdDSA", "HS256", "HS512", "rs256", "RS256 ",
    ] {
        refused(
            LogoutSpec::header(json!({ "alg": alg })),
            format!("alg {alg:?}"),
        )
        .await;
    }
    accepted(LogoutSpec::default(), "RS256").await;
}

#[tokio::test]
async fn backchannel_2_6_a_token_does_not_choose_its_own_key() {
    // Signed by key 1, which the OP's JWKS does not hold, with headers that
    // point at it.
    let rp = Rp::start(Opts::backchannel()).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    let jku = format!("{}/attacker-jwks", rp.op.issuer);
    let spec = LogoutSpec {
        signing_key: 1,
        header: json!({ "jku": jku, "jwk": rp.op.jwk(1), "x5u": jku, "kid": null }),
        ..LogoutSpec::default()
    };
    let out = rp.logout_with(&spec).await;
    assert_refused(&out, alive_after(&rp, &mut b).await, &"jku, jwk and x5u");
    assert_eq!(rp.op.attacker_jwks_hits(), 0, "the jku URL was fetched");
}

#[tokio::test]
async fn backchannel_2_6_a_critical_extension_or_a_content_type_is_refused() {
    for header in [
        json!({"crit": ["exp"]}),
        json!({"crit": []}),
        json!({"crit": ["b64"], "b64": false}),
        json!({"cty": "JWT"}),
        json!({"cty": "logout+jwt"}),
    ] {
        refused(LogoutSpec::header(header.clone()), format!("{header}")).await;
    }
}

#[tokio::test]
async fn backchannel_2_6_a_token_signed_by_a_key_the_op_just_published_is_found_with_one_refetch() {
    let rp = Rp::start(Opts::backchannel()).await;
    let mut browsers: Vec<Browser> = (0..6).map(|_| Browser::new()).collect();
    for (i, b) in browsers.iter_mut().enumerate() {
        rp.login_as(b, &format!("user-{i}"), Some(&format!("sid-{i}")))
            .await;
    }
    assert_eq!(rp.op.jwks_hits(), 1);

    // The OP rotates to key 1 (kid k2), and tells every session's RP at once.
    rp.op.set(|b| b.jwks_keys = vec![1]);
    let tokens: Vec<String> = (0..6)
        .map(|i| {
            rp.op.logout_token(&LogoutSpec {
                claims: json!({ "sub": format!("user-{i}") }),
                signing_key: 1,
                ..LogoutSpec::default()
            })
        })
        .collect();
    let url = rp.url("/auth/backchannel-logout");
    let mut sends = tokio::task::JoinSet::new();
    for token in tokens {
        let url = url.clone();
        sends.spawn(async move {
            let body = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("logout_token", &token)
                .finish();
            post_body(&url, Some("application/x-www-form-urlencoded"), &body)
                .await
                .status
        });
    }
    while let Some(status) = sends.join_next().await {
        assert_eq!(status.unwrap(), StatusCode::OK);
    }
    assert_eq!(
        rp.op.jwks_hits(),
        2,
        "discovery, then one refetch for all six"
    );
    for b in &mut browsers {
        assert!(!alive_after(&rp, b).await);
    }
}

#[tokio::test]
async fn backchannel_2_6_a_stream_of_unknown_keys_makes_the_rp_fetch_the_jwks_once_a_minute() {
    let rp = Rp::start(Opts::backchannel()).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    assert_eq!(rp.op.jwks_hits(), 1);
    for i in 0..30 {
        let out = rp
            .logout_with(&LogoutSpec::header(json!({ "kid": format!("junk-{i}") })))
            .await;
        assert_refused(&out, alive_after(&rp, &mut b).await, &format!("junk-{i}"));
    }
    assert_eq!(
        rp.op.jwks_hits(),
        2,
        "discovery, then one refetch for thirty tokens"
    );

    // The price of the limit: a key the OP publishes in the next minute is
    // not looked for until the minute is over. (The token is refused, so the
    // OP can send it again.) ID tokens are not held back by it.
    rp.op.set(|b| b.jwks_keys = vec![0, 1]);
    let out = rp
        .logout_with(&LogoutSpec {
            signing_key: 1,
            ..LogoutSpec::default()
        })
        .await;
    assert_refused(
        &out,
        alive_after(&rp, &mut b).await,
        &"a new key inside the minute",
    );
    assert_eq!(rp.op.jwks_hits(), 2);
    let mut again = Browser::new();
    rp.login_as(&mut again, "user-2", None).await;
}

#[tokio::test]
async fn backchannel_2_6_iss_aud_iat_and_exp_are_validated_as_in_an_id_token() {
    let now = unix_secs();
    let (out, survived) =
        logout_outcome_by(|rp| LogoutSpec::claims(json!({ "iss": format!("{}/", rp.op.issuer) })))
            .await;
    assert_refused(&out, survived, &"a trailing slash on iss");
    let (out, survived) =
        logout_outcome_by(|rp| LogoutSpec::claims(json!({ "iss": rp.op.issuer.to_uppercase() })))
            .await;
    assert_refused(&out, survived, &"iss in another case");
    for (what, claims) in [
        ("another issuer", json!({"iss": "http://evil.example"})),
        ("no iss", json!({"iss": null})),
        ("another audience", json!({"aud": "another-client"})),
        ("no aud", json!({"aud": null})),
        (
            "an untrusted extra audience",
            json!({"aud": [CLIENT_ID, "another-client"]}),
        ),
        (
            "several audiences and no azp",
            json!({"aud": [CLIENT_ID, CLIENT_ID]}),
        ),
        (
            "an azp that is another client",
            json!({"azp": "another-client"}),
        ),
        ("no iat", json!({"iat": null})),
        ("an iat that is a string", json!({"iat": "now"})),
        ("no exp", json!({"exp": null})),
        ("an exp that is a string", json!({"exp": "soon"})),
        ("an exp long past", json!({"exp": 1_000_000_000})),
        ("an exp that is now", json!({"exp": now})),
    ] {
        refused(LogoutSpec::claims(claims), what).await;
    }
    for (what, claims) in [
        (
            "several audiences with a matching azp",
            json!({"aud": [CLIENT_ID, CLIENT_ID], "azp": CLIENT_ID}),
        ),
        ("an exp an hour ahead", json!({"exp": now + 3600})),
        ("an iat in the past", json!({"iat": 1_700_000_000})),
    ] {
        accepted(LogoutSpec::claims(claims), what).await;
    }
}

#[tokio::test]
async fn backchannel_2_6_a_token_needs_a_sub_or_a_sid_and_each_must_be_a_string() {
    refused(
        LogoutSpec::claims(json!({"sub": null})),
        "neither sub nor sid",
    )
    .await;
    for bad in [json!(""), json!(5), json!(["u"]), json!(true)] {
        refused(
            LogoutSpec::claims(json!({"sub": bad})),
            format!("sub {bad}"),
        )
        .await;
        refused(
            LogoutSpec::claims(json!({"sid": bad, "sub": null})),
            format!("sid {bad}"),
        )
        .await;
        refused(
            LogoutSpec::claims(json!({"sid": bad})),
            format!("sid {bad} beside a good sub"),
        )
        .await;
    }
    accepted(
        LogoutSpec::claims(json!({"sub": null, "sid": "sid-1"})),
        "a sid alone",
    )
    .await;
    accepted(LogoutSpec::claims(json!({"sub": SUB})), "a sub alone").await;
}

#[tokio::test]
async fn backchannel_2_6_a_token_needs_the_backchannel_logout_event() {
    for (what, events) in [
        ("no events", json!(null)),
        ("events that is a list", json!([BACKCHANNEL_LOGOUT_EVENT])),
        ("events that is a string", json!(BACKCHANNEL_LOGOUT_EVENT)),
        ("an empty events", json!({})),
        ("another event", json!({"http://schemas.example/other": {}})),
        ("a null event", json!({ BACKCHANNEL_LOGOUT_EVENT: null })),
        ("a true event", json!({ BACKCHANNEL_LOGOUT_EVENT: true })),
        ("a list event", json!({ BACKCHANNEL_LOGOUT_EVENT: [] })),
    ] {
        refused(LogoutSpec::claims(json!({ "events": events })), what).await;
    }
}

#[tokio::test]
async fn backchannel_2_6_a_token_with_a_nonce_is_refused() {
    // (A `null` nonce is covered by `src/flow.rs`: the harness drops a `null`.)
    for nonce in [json!("n"), json!(""), json!(0), json!(false)] {
        refused(
            LogoutSpec::claims(json!({ "nonce": nonce })),
            format!("nonce {nonce}"),
        )
        .await;
    }
}

#[tokio::test]
async fn backchannel_2_6_the_jose_typ_is_checked_but_not_required() {
    for typ in [
        "logout+jwt",
        "application/logout+jwt",
        "Logout+JWT",
        "JWT",
        "jwt",
    ] {
        accepted(
            LogoutSpec::header(json!({ "typ": typ })),
            format!("typ {typ}"),
        )
        .await;
    }
    accepted(LogoutSpec::header(json!({ "typ": null })), "no typ").await;
    for typ in ["at+jwt", "secevent+jwt", "JOSE", "", "logout+jwt;x=1"] {
        refused(
            LogoutSpec::header(json!({ "typ": typ })),
            format!("typ {typ:?}"),
        )
        .await;
    }
    for typ in [json!(5), json!(["JWT"])] {
        refused(
            LogoutSpec::header(json!({ "typ": typ })),
            format!("typ {typ}"),
        )
        .await;
    }
}

#[tokio::test]
async fn backchannel_2_4_a_claim_the_rp_does_not_know_is_ignored() {
    accepted(
        LogoutSpec::claims(json!({
            "x-unknown": {"deep": [1, null, "x"]},
            "jti": null,
            "events": { BACKCHANNEL_LOGOUT_EVENT: {"extra": 1}, "http://schemas.example/other": [] },
        })),
        "unknown claims and events",
    )
    .await;
}

#[tokio::test]
async fn backchannel_2_6_an_id_token_is_not_a_logout_token() {
    // The real artifact: the ID token the OP issued for this very session.
    let rp = Rp::start(Opts::backchannel()).await;
    let mut b = Browser::new();
    rp.login_as(&mut b, SUB, Some("sid-1")).await;
    let id_token = rp.op.last_id_token();
    let out = rp.backchannel_logout(&id_token).await;
    assert_refused(&out, alive_after(&rp, &mut b).await, &"an ID token");
}

#[tokio::test]
async fn backchannel_2_8_a_refusal_is_a_bare_400_that_says_nothing_of_why() {
    let (out, survived) = logout_outcome(LogoutSpec::claims(json!({"exp": 1_000_000_000}))).await;
    assert_refused(&out, survived, &"an expired token");
    assert_eq!(out.body, r#"{"error":"invalid_request"}"#);
    let header = |name: &str| {
        out.headers
            .get(name)
            .map(|v| v.to_str().unwrap().to_owned())
    };
    assert_eq!(header("cache-control").as_deref(), Some("no-store"));
    assert!(header("content-type").is_some_and(|ct| ct.starts_with("application/json")));
    assert!(out.set_cookies().is_empty(), "no cookie in the OP's way");
    // Every refusal reads the same, whatever the reason.
    let (other, _) = logout_outcome(LogoutSpec {
        signer: Signer::Unsigned,
        ..LogoutSpec::default()
    })
    .await;
    assert_eq!(other.body, out.body);
}

#[tokio::test]
async fn backchannel_2_8_success_is_200_with_no_store_and_no_cookie() {
    let rp = Rp::start(Opts::backchannel()).await;
    let out = rp.logout_with(&LogoutSpec::default()).await;
    assert_eq!(out.status, StatusCode::OK);
    assert_eq!(
        out.headers
            .get("cache-control")
            .map(|v| v.to_str().unwrap()),
        Some("no-store")
    );
    assert!(out.set_cookies().is_empty());
}

#[tokio::test]
async fn backchannel_2_4_a_logout_token_is_not_accepted_as_an_id_token() {
    // The OP's logout token, shaped as far as it can be like an ID token (it
    // has no `nonce`, and cannot have one): a login finished with it fails.
    for patch in [
        json!({"nonce": null, "events": { BACKCHANNEL_LOGOUT_EVENT: {} }, "sid": "sid-1"}),
        json!({"nonce": null, "events": { BACKCHANNEL_LOGOUT_EVENT: {} }, "jti": "j"}),
    ] {
        let rp = Rp::start(Opts::backchannel()).await;
        id_token_is_rejected(&rp, |b| b.claims_patch = patch).await;
    }
}

/// What `tracing` logs on this thread, kept for a test to read. The tests run
/// on a current-thread runtime, so the RP's tasks log here too.
#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;
    fn make_writer(&'a self) -> LogBuf {
        self.clone()
    }
}

impl LogBuf {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

fn capture_logs() -> (LogBuf, tracing::subscriber::DefaultGuard) {
    let logs = LogBuf::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_ansi(false)
        .finish();
    (logs, tracing::subscriber::set_default(subscriber))
}

#[tokio::test]
async fn backchannel_2_2_an_op_that_does_not_advertise_support_only_gets_a_warning() {
    let (logs, _guard) = capture_logs();
    let advertising = Rp::start(Opts::backchannel()).await;
    assert!(
        !logs.text().contains("backchannel_logout_supported"),
        "{}",
        logs.text()
    );

    let op = FakeOp::start(ClientAuth::Basic, true).await;
    op.set(|b| b.discovery_patch = json!({"backchannel_logout_supported": null}));
    let silent = Rp::start_on(op, Opts::backchannel()).await;
    assert!(
        logs.text().contains("backchannel_logout_supported"),
        "no warning in {:?}",
        logs.text()
    );
    // Both serve the route.
    for rp in [&advertising, &silent] {
        let out = rp.logout_with(&LogoutSpec::default()).await;
        assert_eq!(out.status, StatusCode::OK);
    }
}

#[tokio::test]
async fn backchannel_2_6_the_reason_for_a_refusal_goes_to_the_log_and_nothing_the_sender_chose() {
    let (logs, _guard) = capture_logs();
    let rp = Rp::start(Opts::backchannel()).await;
    let out = rp
        .logout_with(&LogoutSpec::claims(json!({"exp": 1_000_000_000})))
        .await;
    assert_eq!(out.status, StatusCode::BAD_REQUEST);
    assert!(
        logs.text().contains("the token has expired"),
        "{}",
        logs.text()
    );
    assert!(!out.body.contains("expired"), "{}", out.body);

    // A `typ` and an `iss` that try to start a log line of their own.
    let evil = "x\n2026-12-01 INFO forged line";
    let out = rp
        .logout_with(&LogoutSpec {
            claims: json!({"iss": evil}),
            header: json!({"typ": evil}),
            ..LogoutSpec::default()
        })
        .await;
    assert_eq!(out.status, StatusCode::BAD_REQUEST);
    let logged = logs.text();
    assert!(logged.contains("back-channel logout refused"), "{logged}");
    assert!(!logged.contains("forged line"), "{logged}");
}

both_modes! {
async fn backchannel_2_2_without_the_option_there_is_no_endpoint_in_either_mode(mode) {
    let rp = Rp::start(Opts::mode(mode)).await;
    let mut b = Browser::new();
    assert_eq!(rp.login(&mut b, None).await.status, StatusCode::SEE_OTHER);
    let out = rp.logout_with(&LogoutSpec::default()).await;
    assert_eq!(out.status, StatusCode::NOT_FOUND);
    assert_eq!(session_status(&rp, &mut b).await, StatusCode::OK);
}
}
