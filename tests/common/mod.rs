//! Test harness: a fake OP, a cookie-aware "browser", and the RP under test.
#![allow(dead_code)]

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Form, Json, Router,
    extract::{FromRef, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey};
use rp_bff::{
    AuthSession, Bff, ClientAuth, Config, CookieKeys, MemoryStore, SessionStore, Storage,
};
use rsa::{RsaPrivateKey, pkcs8::DecodePrivateKey, traits::PublicKeyParts};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use url::Url;

pub const CLIENT_ID: &str = "test-client";
pub const CLIENT_SECRET: &str = "test-secret";
pub const SUB: &str = "user-123";

struct TestKey {
    kid: &'static str,
    encoding: EncodingKey,
    n: String,
    e: String,
}

impl TestKey {
    fn load(kid: &'static str, pem: &str) -> Self {
        let private = RsaPrivateKey::from_pkcs8_pem(pem).unwrap();
        Self {
            kid,
            encoding: EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
            n: URL_SAFE_NO_PAD.encode(private.n().to_bytes_be()),
            e: URL_SAFE_NO_PAD.encode(private.e().to_bytes_be()),
        }
    }

    fn jwk(&self) -> serde_json::Value {
        json!({"kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.kid, "n": self.n, "e": self.e})
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum IssParam {
    Correct,
    Wrong,
    Omit,
}

/// How the fake OP signs the ID token.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Signer {
    /// RS256 with `Behavior::signing_key`.
    Rsa,
    /// HS256 keyed with the client secret: the alg-confusion forgery.
    ClientSecret,
    /// `alg: none` and an empty signature.
    Unsigned,
}

/// The `auth_time` claim the fake OP puts in the ID token.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AuthTime {
    /// No `auth_time` claim.
    Omit,
    /// The user authenticated this many seconds before the token was issued.
    /// Negative: in the future.
    SecondsAgo(i64),
}

#[derive(Clone)]
pub struct Behavior {
    /// What the authorize endpoint puts in the `iss` parameter.
    pub iss_param: IssParam,
    /// Answer the authorize request with this `error` instead of a code.
    pub error: Option<String>,
    /// With `error`, also send a valid code (a misbehaving OP).
    pub code_with_error: bool,
    /// Put this nonce in the ID token instead of the one the RP sent.
    pub nonce_override: Option<String>,
    /// Index into the key list that signs ID tokens.
    pub signing_key: usize,
    /// Indexes of the keys the JWKS endpoint serves.
    pub jwks_keys: Vec<usize>,
    /// Add a claim this many bytes long to the ID token, to make it big.
    pub id_token_padding: usize,
    /// `expires_in` of the access token, in seconds.
    pub access_token_ttl: u64,
    /// The `sub` of the ID token.
    pub sub: String,
    /// The `auth_time` of the ID token. `claims_patch` can still override it.
    pub auth_time: AuthTime,
    /// Merged into the discovery document; a `null` removes the key.
    pub discovery_patch: serde_json::Value,
    /// Merged into the ID token's claims; a `null` removes the claim.
    pub claims_patch: serde_json::Value,
    /// Merged into the ID token's JOSE header; a `null` removes the field.
    pub header_patch: serde_json::Value,
    pub signer: Signer,
    /// Replaces these bytes of the serialized claims before signing, to
    /// make a payload that is not UTF-8.
    pub payload_bytes: Option<(Vec<u8>, Vec<u8>)>,
    /// `token_type` of the token response.
    pub token_type: String,
    /// Leave `id_token` out of the token response.
    pub omit_id_token: bool,
    /// Answer the token request with this `error`.
    pub token_error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct TokenRequest {
    pub authorization: Option<String>,
    pub form: HashMap<String, String>,
    pub pkce_verified: bool,
}

struct CodeEntry {
    nonce: String,
    challenge: String,
    redirect_uri: String,
}

struct OpState {
    issuer: String,
    expect_auth: ClientAuth,
    advertise_iss: bool,
    keys: Vec<TestKey>,
    behavior: Mutex<Behavior>,
    authorize_requests: Mutex<Vec<HashMap<String, String>>>,
    token_requests: Mutex<Vec<TokenRequest>>,
    issued_id_tokens: Mutex<Vec<String>>,
    codes: Mutex<HashMap<String, CodeEntry>>,
    next_code: AtomicUsize,
    jwks_hits: AtomicUsize,
    attacker_jwks_hits: AtomicUsize,
}

#[derive(Clone)]
pub struct FakeOp {
    pub issuer: String,
    state: Arc<OpState>,
}

impl FakeOp {
    pub async fn start(expect_auth: ClientAuth, advertise_iss: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(OpState {
            issuer: issuer.clone(),
            expect_auth,
            advertise_iss,
            keys: vec![
                TestKey::load("k1", include_str!("../fixtures/key1.pem")),
                TestKey::load("k2", include_str!("../fixtures/key2.pem")),
            ],
            behavior: Mutex::new(Behavior {
                iss_param: IssParam::Correct,
                error: None,
                code_with_error: false,
                nonce_override: None,
                signing_key: 0,
                jwks_keys: vec![0],
                id_token_padding: 0,
                access_token_ttl: 3600,
                sub: SUB.to_owned(),
                auth_time: AuthTime::Omit,
                discovery_patch: json!({}),
                claims_patch: json!({}),
                header_patch: json!({}),
                signer: Signer::Rsa,
                payload_bytes: None,
                token_type: "Bearer".to_owned(),
                omit_id_token: false,
                token_error: None,
            }),
            authorize_requests: Mutex::default(),
            token_requests: Mutex::default(),
            issued_id_tokens: Mutex::default(),
            codes: Mutex::default(),
            next_code: AtomicUsize::new(1),
            jwks_hits: AtomicUsize::new(0),
            attacker_jwks_hits: AtomicUsize::new(0),
        });
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/attacker-jwks", get(attacker_jwks))
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .route("/logout", get(|| async { "bye" }))
            .with_state(state.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { issuer, state }
    }

    pub fn set(&self, f: impl FnOnce(&mut Behavior)) {
        f(&mut self.state.behavior.lock().unwrap());
    }

    pub fn authorize_requests(&self) -> Vec<HashMap<String, String>> {
        self.state.authorize_requests.lock().unwrap().clone()
    }

    pub fn token_requests(&self) -> Vec<TokenRequest> {
        self.state.token_requests.lock().unwrap().clone()
    }

    pub fn last_id_token(&self) -> String {
        self.state
            .issued_id_tokens
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap()
    }

    /// The claims of the last ID token issued.
    pub fn last_id_token_claims(&self) -> serde_json::Value {
        let token = self.last_id_token();
        let payload = token.split('.').nth(1).unwrap();
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
    }

    pub fn jwks_hits(&self) -> usize {
        self.state.jwks_hits.load(Ordering::SeqCst)
    }

    /// Requests for the JWKS that only a forged `jku` header points to.
    pub fn attacker_jwks_hits(&self) -> usize {
        self.state.attacker_jwks_hits.load(Ordering::SeqCst)
    }

    /// A Back-Channel Logout token the way the OP would send it.
    pub fn logout_token(&self, spec: &LogoutSpec) -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut claims = json!({
            "iss": self.issuer,
            "aud": CLIENT_ID,
            "iat": now,
            "exp": now + 120,
            "jti": format!("jti-{}", self.state.next_code.fetch_add(1, Ordering::SeqCst)),
            "sub": SUB,
            "events": { BACKCHANNEL_LOGOUT_EVENT: {} },
        });
        merge(&mut claims, &spec.claims);
        let mut payload = serde_json::to_vec(&claims).unwrap();
        if let Some((from, to)) = &spec.payload_bytes {
            let at = payload
                .windows(from.len())
                .position(|w| w == from.as_slice())
                .expect("payload_bytes: the bytes to replace are not in the claims");
            payload.splice(at..at + from.len(), to.iter().copied());
        }
        let key = &self.state.keys[spec.signing_key];
        sign_compact(key, spec.signer, "logout+jwt", &spec.header, &payload)
    }

    /// The JWK of key `i` (0 is the one the JWKS serves by default).
    pub fn jwk(&self, i: usize) -> serde_json::Value {
        self.state.keys[i].jwk()
    }
}

/// Sets each key of `patch` on `target`, or removes it where the value is `null`.
fn merge(target: &mut serde_json::Value, patch: &serde_json::Value) {
    let (Some(target), Some(patch)) = (target.as_object_mut(), patch.as_object()) else {
        return;
    };
    for (k, v) in patch {
        if v.is_null() {
            target.remove(k);
        } else {
            target.insert(k.clone(), v.clone());
        }
    }
}

async fn discovery(State(op): State<Arc<OpState>>) -> Json<serde_json::Value> {
    let i = &op.issuer;
    let patch = op.behavior.lock().unwrap().discovery_patch.clone();
    let mut doc = json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/authorize"),
        "token_endpoint": format!("{i}/token"),
        "jwks_uri": format!("{i}/jwks"),
        "end_session_endpoint": format!("{i}/logout"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "authorization_response_iss_parameter_supported": op.advertise_iss,
        "backchannel_logout_supported": true,
        "backchannel_logout_session_supported": true,
    });
    merge(&mut doc, &patch);
    Json(doc)
}

/// Key 1, served where no discovery document points.
async fn attacker_jwks(State(op): State<Arc<OpState>>) -> Json<serde_json::Value> {
    op.attacker_jwks_hits.fetch_add(1, Ordering::SeqCst);
    Json(json!({ "keys": [op.keys[1].jwk()] }))
}

async fn jwks(State(op): State<Arc<OpState>>) -> Json<serde_json::Value> {
    op.jwks_hits.fetch_add(1, Ordering::SeqCst);
    let behavior = op.behavior.lock().unwrap().clone();
    let keys: Vec<_> = behavior
        .jwks_keys
        .iter()
        .map(|&i| op.keys[i].jwk())
        .collect();
    Json(json!({ "keys": keys }))
}

async fn authorize(
    State(op): State<Arc<OpState>>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    op.authorize_requests.lock().unwrap().push(q.clone());
    let behavior = op.behavior.lock().unwrap().clone();
    let mut target = Url::parse(&q["redirect_uri"]).unwrap();
    {
        let mut pairs = target.query_pairs_mut();
        if let Some(error) = &behavior.error {
            pairs.append_pair("error", error);
        }
        if behavior.error.is_none() || behavior.code_with_error {
            let code = format!("code-{}", op.next_code.fetch_add(1, Ordering::SeqCst));
            op.codes.lock().unwrap().insert(
                code.clone(),
                CodeEntry {
                    nonce: q["nonce"].clone(),
                    challenge: q["code_challenge"].clone(),
                    redirect_uri: q["redirect_uri"].clone(),
                },
            );
            pairs.append_pair("code", &code);
        }
        pairs.append_pair("state", &q["state"]);
        match behavior.iss_param {
            IssParam::Correct => {
                pairs.append_pair("iss", &op.issuer);
            }
            IssParam::Wrong => {
                pairs.append_pair("iss", "http://evil.example");
            }
            IssParam::Omit => {}
        }
    }
    Redirect::to(target.as_str()).into_response()
}

async fn token(
    State(op): State<Arc<OpState>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let authorization = headers
        .get(header::AUTHORIZATION)
        .map(|v| v.to_str().unwrap().to_owned());
    let invalid = |why: &str| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant", "error_description": why})),
        )
            .into_response()
    };

    let client_ok = match op.expect_auth {
        ClientAuth::Basic => {
            let expected = format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD
                    .encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
            );
            authorization.as_deref() == Some(&expected) && !form.contains_key("client_secret")
        }
        ClientAuth::Post => {
            authorization.is_none()
                && form.get("client_id").map(String::as_str) == Some(CLIENT_ID)
                && form.get("client_secret").map(String::as_str) == Some(CLIENT_SECRET)
        }
    };

    let entry = form
        .get("code")
        .and_then(|code| op.codes.lock().unwrap().remove(code));
    let pkce_verified = match (&entry, form.get("code_verifier")) {
        (Some(e), Some(v)) => URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes())) == e.challenge,
        _ => false,
    };
    op.token_requests.lock().unwrap().push(TokenRequest {
        authorization,
        form: form.clone(),
        pkce_verified,
    });

    if !client_ok {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid_client"})),
        )
            .into_response();
    }
    let Some(entry) = entry else {
        return invalid("unknown or used code");
    };
    if form.get("grant_type").map(String::as_str) != Some("authorization_code") {
        return invalid("grant_type");
    }
    if form.get("redirect_uri") != Some(&entry.redirect_uri) {
        return invalid("redirect_uri");
    }
    if !pkce_verified {
        return invalid("code_verifier");
    }

    let behavior = op.behavior.lock().unwrap().clone();
    if let Some(error) = &behavior.token_error {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response();
    }
    let key = &op.keys[behavior.signing_key];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut claims = json!({
        "iss": op.issuer,
        "sub": behavior.sub,
        "aud": CLIENT_ID,
        "iat": now,
        "exp": now + 300,
        "nonce": behavior.nonce_override.clone().unwrap_or(entry.nonce),
        "email": "user@example.com",
    });
    if let AuthTime::SecondsAgo(ago) = behavior.auth_time {
        claims["auth_time"] = (i64::try_from(now).unwrap() - ago).into();
    }
    if behavior.id_token_padding > 0 {
        // Only the size matters: cookies are not compressed.
        claims["pad"] = "x".repeat(behavior.id_token_padding).into();
    }
    merge(&mut claims, &behavior.claims_patch);
    let id_token = sign_id_token(key, &behavior, &claims);
    op.issued_id_tokens.lock().unwrap().push(id_token.clone());
    let mut response = json!({
        "access_token": "access-token-1",
        "token_type": behavior.token_type,
        "expires_in": behavior.access_token_ttl,
        "id_token": id_token,
    });
    if behavior.omit_id_token {
        response.as_object_mut().unwrap().remove("id_token");
    }
    Json(response).into_response()
}

/// A compact JWS built by hand, so the header and the payload bytes can be
/// anything a forger would send.
fn sign_id_token(key: &TestKey, behavior: &Behavior, claims: &serde_json::Value) -> String {
    let mut payload = serde_json::to_vec(claims).unwrap();
    if let Some((from, to)) = &behavior.payload_bytes {
        let at = payload
            .windows(from.len())
            .position(|w| w == from.as_slice())
            .expect("payload_bytes: the bytes to replace are not in the claims");
        payload.splice(at..at + from.len(), to.iter().copied());
    }
    sign_compact(
        key,
        behavior.signer,
        "JWT",
        &behavior.header_patch,
        &payload,
    )
}

fn sign_compact(
    key: &TestKey,
    signer: Signer,
    typ: &str,
    header_patch: &serde_json::Value,
    payload: &[u8],
) -> String {
    let alg = match signer {
        Signer::Rsa => "RS256",
        Signer::ClientSecret => "HS256",
        Signer::Unsigned => "none",
    };
    let mut header = json!({"alg": alg, "typ": typ, "kid": key.kid});
    merge(&mut header, header_patch);
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
        URL_SAFE_NO_PAD.encode(payload)
    );
    let signature = match signer {
        Signer::Rsa => {
            jsonwebtoken::crypto::sign(signing_input.as_bytes(), &key.encoding, Algorithm::RS256)
                .unwrap()
        }
        Signer::ClientSecret => jsonwebtoken::crypto::sign(
            signing_input.as_bytes(),
            &EncodingKey::from_secret(CLIENT_SECRET.as_bytes()),
            Algorithm::HS256,
        )
        .unwrap(),
        Signer::Unsigned => String::new(),
    };
    format!("{signing_input}.{signature}")
}

/// What the fake OP puts in a Back-Channel Logout token, over a valid one for
/// `SUB` (no `sid`) that expires in two minutes.
#[derive(Clone)]
pub struct LogoutSpec {
    /// Merged into the claims; a `null` removes the claim.
    pub claims: serde_json::Value,
    /// Merged into the JOSE header (it starts as `RS256`, `logout+jwt`, `kid`);
    /// a `null` removes the field.
    pub header: serde_json::Value,
    pub signer: Signer,
    /// Index into the key list that signs it.
    pub signing_key: usize,
    /// Replaces these bytes of the serialized claims before signing.
    pub payload_bytes: Option<(Vec<u8>, Vec<u8>)>,
}

impl Default for LogoutSpec {
    fn default() -> Self {
        Self {
            claims: json!({}),
            header: json!({}),
            signer: Signer::Rsa,
            signing_key: 0,
            payload_bytes: None,
        }
    }
}

impl LogoutSpec {
    pub fn claims(claims: serde_json::Value) -> Self {
        Self {
            claims,
            ..Self::default()
        }
    }

    pub fn header(header: serde_json::Value) -> Self {
        Self {
            header,
            ..Self::default()
        }
    }
}

pub const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: String,
}

impl Resp {
    pub fn location(&self) -> String {
        self.headers
            .get(header::LOCATION)
            .unwrap_or_else(|| panic!("no Location in {} response", self.status))
            .to_str()
            .unwrap()
            .to_owned()
    }

    pub fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect()
    }

    /// The `Set-Cookie` line for `name`, if any.
    pub fn set_cookie(&self, name: &str) -> Option<String> {
        self.set_cookies()
            .into_iter()
            .find(|c| c.starts_with(&format!("{name}=")))
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap()
    }
}

/// One authority's cookies in creation order, which is the order a browser
/// sends cookies of equal path in (RFC 6265, 5.4). Replacing a cookie keeps
/// its creation time.
#[derive(Clone, Default)]
pub struct Jar(Vec<(String, String)>);

impl Jar {
    fn get(&self, name: &str) -> Option<&String> {
        self.0.iter().find(|(n, _)| n == name).map(|(_, v)| v)
    }

    fn insert(&mut self, name: &str, value: &str) {
        match self.0.iter_mut().find(|(n, _)| n == name) {
            Some((_, v)) => *v = value.to_owned(),
            None => self.0.push((name.to_owned(), value.to_owned())),
        }
    }

    pub fn remove(&mut self, name: &str) {
        self.0.retain(|(n, _)| n != name);
    }
}

/// A cookie jar per authority that ignores `Secure` (the tests run on http).
#[derive(Clone)]
pub struct Browser {
    client: reqwest::Client,
    pub jar: HashMap<String, Jar>,
}

impl Browser {
    pub fn new() -> Self {
        Self {
            client: client_builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            jar: HashMap::new(),
        }
    }

    pub async fn get(&mut self, url: &str) -> Resp {
        self.send(self.client.get(url), url).await
    }

    pub async fn post(&mut self, url: &str) -> Resp {
        self.send(self.client.post(url), url).await
    }

    /// A GET from the jar, with these extra request headers.
    pub async fn get_with(&mut self, url: &str, headers: &[(&str, &str)]) -> Resp {
        let mut req = self.client.get(url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        self.send(req, url).await
    }

    /// A form POST from a page of `url`'s own origin, with the
    /// `Origin` and `Sec-Fetch-Site` a browser sends with it.
    pub async fn submit(&mut self, url: &str) -> Resp {
        let origin = Url::parse(url).unwrap().origin().ascii_serialization();
        self.post_with(
            url,
            &[("origin", &origin), ("sec-fetch-site", "same-origin")],
        )
        .await
    }

    /// A POST from the jar, with these extra request headers.
    pub async fn post_with(&mut self, url: &str, headers: &[(&str, &str)]) -> Resp {
        let mut req = self.client.post(url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        self.send(req, url).await
    }

    /// A GET with exactly this `Cookie` header, in this order, instead of the
    /// jar's.
    pub async fn get_with_cookie_header(&self, url: &str, cookie: &str) -> Resp {
        let res = self
            .client
            .get(url)
            .header(header::COOKIE, cookie)
            .send()
            .await
            .unwrap();
        Resp {
            status: res.status(),
            headers: res.headers().clone(),
            body: res.text().await.unwrap(),
        }
    }

    /// The `Cookie` header this browser sends to `url`, in jar order.
    pub fn cookie_header(&self, url: &str) -> String {
        self.jar
            .get(&authority(url))
            .map(|c| {
                c.0.iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("; ")
            })
            .unwrap_or_default()
    }

    pub fn cookie(&self, url: &str, name: &str) -> Option<String> {
        self.jar.get(&authority(url))?.get(name).cloned()
    }

    /// Every cookie the browser holds for `url`, sorted by name.
    pub fn cookies(&self, url: &str) -> Vec<(String, String)> {
        let mut all: Vec<_> = self
            .jar
            .get(&authority(url))
            .map(|c| c.0.clone())
            .unwrap_or_default();
        all.sort();
        all
    }

    pub fn set_cookie(&mut self, url: &str, name: &str, value: &str) {
        self.jar
            .entry(authority(url))
            .or_default()
            .insert(name, value);
    }

    /// Applies a response's `Set-Cookie` lines, as a browser does when the
    /// response arrives (possibly after later requests were already sent).
    pub fn apply(&mut self, url: &str, resp: &Resp) {
        let jar = self.jar.entry(authority(url)).or_default();
        for line in resp.set_cookies() {
            let mut parts = line.split(';').map(str::trim);
            let (name, value) = parts.next().unwrap().split_once('=').unwrap();
            let removed = parts.any(|p| p.eq_ignore_ascii_case("max-age=0"));
            if removed {
                jar.remove(name);
            } else {
                jar.insert(name, value);
            }
        }
    }

    async fn send(&mut self, req: reqwest::RequestBuilder, url: &str) -> Resp {
        let authority = authority(url);
        let mut req = req;
        if let Some(cookies) = self.jar.get(&authority).filter(|c| !c.0.is_empty()) {
            let line = cookies
                .0
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            req = req.header(header::COOKIE, line);
        }
        let res = req.send().await.unwrap();
        let resp = Resp {
            status: res.status(),
            headers: res.headers().clone(),
            body: res.text().await.unwrap(),
        };
        self.apply(url, &resp);
        resp
    }
}

/// A POST with this body and `Content-Type`, and nothing else.
pub async fn post_body(url: &str, content_type: Option<&str>, body: &str) -> Resp {
    send_body(reqwest::Method::POST, url, content_type, body).await
}

pub async fn send_body(
    method: reqwest::Method,
    url: &str,
    content_type: Option<&str>,
    body: &str,
) -> Resp {
    let client = client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut req = client.request(method, url).body(body.to_owned());
    if let Some(content_type) = content_type {
        req = req.header(header::CONTENT_TYPE, content_type);
    }
    let res = req.send().await.unwrap();
    Resp {
        status: res.status(),
        headers: res.headers().clone(),
        body: res.text().await.unwrap(),
    }
}

/// A request whose `Cookie` header is exactly these bytes, which may hold
/// any byte a browser sends (obs-text, or bytes that are not UTF-8).
pub async fn raw_request(
    method: reqwest::Method,
    url: &str,
    cookie: &[u8],
    headers: &[(&str, &str)],
) -> Resp {
    let client = client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let mut req = client.request(method, url).header(
        header::COOKIE,
        header::HeaderValue::from_bytes(cookie).unwrap(),
    );
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let res = req.send().await.unwrap();
    Resp {
        status: res.status(),
        headers: res.headers().clone(),
        body: res.text().await.unwrap(),
    }
}

fn authority(url: &str) -> String {
    let u = Url::parse(url).unwrap();
    format!(
        "{}:{}",
        u.host_str().unwrap(),
        u.port_or_known_default().unwrap()
    )
}

/// Where the RP keeps the session. The store-agnostic tests run in both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Store,
    Cookie,
}

pub const KEY_A: [u8; 32] = [0xa1; 32];
pub const KEY_B: [u8; 32] = [0xb2; 32];

impl Mode {
    /// The cookie the session is in (the first chunk, in cookie mode).
    pub fn session_cookie(self) -> &'static str {
        match self {
            Mode::Store => "__Host-bff-session",
            Mode::Cookie => "__Host-bff-sess.0",
        }
    }
}

#[derive(Clone)]
pub struct Opts {
    pub mode: Mode,
    /// Cookie mode only; `KEY_A` alone when `None`.
    pub keys: Option<CookieKeys>,
    pub client_auth: ClientAuth,
    pub client_id: &'static str,
    pub advertise_iss: bool,
    /// The crate's default when `None`.
    pub login_ttl: Option<Duration>,
    /// The crate's default when `None`.
    pub session_ttl: Option<Duration>,
    /// Store mode only; a fresh `MemoryStore` when `None`.
    pub store: Option<Arc<dyn SessionStore>>,
    /// Back-Channel Logout: the route, and the marker check on every session.
    pub backchannel_logout: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            mode: Mode::Store,
            keys: None,
            client_auth: ClientAuth::Basic,
            client_id: CLIENT_ID,
            advertise_iss: true,
            login_ttl: None,
            session_ttl: Some(Duration::from_secs(3600)),
            store: None,
            backchannel_logout: false,
        }
    }
}

impl Opts {
    pub fn mode(mode: Mode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }

    /// Store mode with Back-Channel Logout on.
    pub fn backchannel() -> Self {
        Self {
            backchannel_logout: true,
            ..Self::default()
        }
    }
}

pub struct Rp {
    pub base: String,
    pub op: FakeOp,
    pub mode: Mode,
}

impl Rp {
    pub async fn start(opts: Opts) -> Self {
        let op = FakeOp::start(opts.client_auth, opts.advertise_iss).await;
        Self::start_on(op, opts).await
    }

    /// A new RP in front of an OP that is already running.
    pub async fn start_on(op: FakeOp, opts: Opts) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut config = Config::new(
            &op.issuer,
            opts.client_id,
            CLIENT_SECRET,
            &format!("{base}/auth/callback"),
        )
        .unwrap()
        .client_auth(opts.client_auth)
        .post_logout_redirect_uri(&format!("{base}/"))
        .unwrap();
        if let Some(ttl) = opts.login_ttl {
            config = config.login_ttl(ttl);
        }
        if let Some(ttl) = opts.session_ttl {
            config = config.session_ttl(ttl);
        }
        config = config.backchannel_logout(opts.backchannel_logout);
        let storage = match opts.mode {
            Mode::Store => {
                Storage::Store(opts.store.unwrap_or_else(|| Arc::new(MemoryStore::new())))
            }
            Mode::Cookie => {
                Storage::Cookie(opts.keys.unwrap_or_else(|| CookieKeys::new(KEY_A, [])))
            }
        };
        let bff = Bff::discover(config, storage)
            .await
            .expect("discovery against the fake OP");
        let state = AppState {
            bff: bff.clone(),
            greeting: "hello",
        };
        let app = Router::new()
            .route("/me", get(me))
            .route("/token", get(current_access_token))
            .route("/email", get(email))
            .route("/auth-time", get(auth_time))
            .merge(bff.router())
            .with_state(state);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            base,
            op,
            mode: opts.mode,
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// The OP's `POST` of a logout token: a form body, no cookies.
    pub async fn backchannel_logout(&self, token: &str) -> Resp {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("logout_token", token)
            .finish();
        post_body(
            &self.url("/auth/backchannel-logout"),
            Some("application/x-www-form-urlencoded"),
            &body,
        )
        .await
    }

    /// The OP's logout token for `spec`, sent.
    pub async fn logout_with(&self, spec: &LogoutSpec) -> Resp {
        self.backchannel_logout(&self.op.logout_token(spec)).await
    }

    /// Logs in with the OP's ID token saying `sid` and `sub`. The next login
    /// is the same unless the OP is told otherwise.
    pub async fn login_as(&self, b: &mut Browser, sub: &str, sid: Option<&str>) {
        self.op.set(|op| {
            op.sub = sub.to_owned();
            op.claims_patch = json!({ "sid": sid });
        });
        let done = self.login(b, None).await;
        assert_eq!(done.status, StatusCode::SEE_OTHER, "login: {}", done.body);
    }

    pub fn login_url(&self, return_to: Option<&str>) -> String {
        match return_to {
            Some(r) => {
                let q = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("return_to", r)
                    .finish();
                self.url(&format!("/auth/login?{q}"))
            }
            None => self.url("/auth/login"),
        }
    }

    /// `/auth/login` with these query parameters, in this order, as given
    /// (repeats and all).
    pub fn login_url_with(&self, params: &[(&str, &str)]) -> String {
        let q = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params)
            .finish();
        self.url(&format!("/auth/login?{q}"))
    }

    /// `GET /auth/login`, then the browser follows to the OP's authorize
    /// endpoint. Returns the RP's login response and the callback URL the OP
    /// redirected to.
    pub async fn begin(&self, b: &mut Browser, return_to: Option<&str>) -> (Resp, String) {
        self.begin_at(b, &self.login_url(return_to)).await
    }

    /// Like `begin`, from this login URL.
    pub async fn begin_at(&self, b: &mut Browser, login_url: &str) -> (Resp, String) {
        let login = b.get(login_url).await;
        assert_eq!(login.status, StatusCode::SEE_OTHER, "login: {}", login.body);
        let authorized = b.get(&login.location()).await;
        assert!(
            authorized.status.is_redirection(),
            "authorize: {}",
            authorized.status
        );
        let callback = authorized.location();
        (login, callback)
    }

    /// The whole login. Returns the callback response.
    pub async fn login(&self, b: &mut Browser, return_to: Option<&str>) -> Resp {
        let (_, callback) = self.begin(b, return_to).await;
        b.get(&callback).await
    }

    /// The whole login, from this login URL.
    pub async fn login_at(&self, b: &mut Browser, login_url: &str) -> Resp {
        let (_, callback) = self.begin_at(b, login_url).await;
        b.get(&callback).await
    }
}

/// An app with state of its own, as real apps have; the BFF reaches its part
/// through `FromRef`.
#[derive(Clone)]
struct AppState {
    bff: Bff,
    greeting: &'static str,
}

impl FromRef<AppState> for Bff {
    fn from_ref(state: &AppState) -> Self {
        state.bff.clone()
    }
}

async fn me(State(state): State<AppState>, auth: AuthSession) -> String {
    format!("{} {}", state.greeting, auth.sub())
}

async fn email(auth: AuthSession) -> String {
    auth.claims()["email"].as_str().unwrap_or("none").to_owned()
}

/// `AuthSession::auth_time` as whole seconds since the epoch, or `none`.
async fn auth_time(auth: AuthSession) -> String {
    auth.auth_time().map_or_else(
        || "none".to_owned(),
        |t| {
            t.duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                .to_string()
        },
    )
}

async fn current_access_token(auth: AuthSession) -> String {
    auth.access_token().unwrap_or("none").to_owned()
}

pub const LOGIN_COOKIE_PREFIX: &str = "__Host-bff-login-";
/// Every session cookie name, both modes: `__Host-bff-session`, `__Host-bff-sess.N`.
pub const SESSION_COOKIE_PREFIX: &str = "__Host-bff-sess";

pub fn query(url: &str) -> std::collections::HashMap<String, String> {
    Url::parse(url)
        .unwrap()
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// The login cookie a `/auth/login` response sets, as (name, value).
pub fn login_cookie(login: &Resp) -> (String, String) {
    login
        .set_cookies()
        .into_iter()
        .filter(|l| l.starts_with(LOGIN_COOKIE_PREFIX) && !l.contains("Max-Age=0"))
        .map(|l| {
            let (name, value) = l.split(';').next().unwrap().split_once('=').unwrap();
            (name.to_owned(), value.to_owned())
        })
        .next()
        .unwrap_or_else(|| panic!("no login cookie in {:?}", login.set_cookies()))
}

pub fn assert_cookie_attrs(line: &str) {
    for attr in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(line.split("; ").any(|a| a == attr), "{line} lacks {attr}");
    }
    assert!(!line.to_ascii_lowercase().contains("domain"), "{line}");
}

pub fn assert_generic_400(resp: &Resp) {
    assert_eq!(resp.status, StatusCode::BAD_REQUEST, "body: {}", resp.body);
    assert!(
        resp.set_cookies()
            .iter()
            .filter(|c| c.starts_with(SESSION_COOKIE_PREFIX))
            .all(|c| c.contains("Max-Age=0")),
        "a failed callback must not create a session: {:?}",
        resp.set_cookies()
    );
}

/// Names that a browser does not treat as `__Host-` (so a sibling subdomain or
/// a plain-http response can set them) but that percent-decode to `name`.
pub fn encoded_twins(name: &str) -> [String; 2] {
    [
        name.replacen("__Host", "__%48ost", 1),
        name.replacen("__", "%5F%5F", 1),
    ]
}

pub async fn session_status(rp: &Rp, b: &mut Browser) -> StatusCode {
    b.get(&rp.url("/auth/session")).await.status
}

/// Runs each test once per storage mode, as `<name>::store` and
/// `<name>::cookie`, so a failure names the mode.
#[allow(unused_macros)]
macro_rules! both_modes {
    ($(async fn $name:ident($mode:ident) $body:block)*) => {$(
        mod $name {
            use super::*;

            async fn run($mode: Mode) $body

            #[tokio::test]
            async fn store() {
                run(Mode::Store).await
            }

            #[tokio::test]
            async fn cookie() {
                run(Mode::Cookie).await
            }
        }
    )*};
}

/// A reqwest builder for talking to the test servers. They speak plain http, so
/// the client needs a TLS config only because reqwest builds one.
pub fn client_builder() -> reqwest::ClientBuilder {
    let tls = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    reqwest::Client::builder().use_preconfigured_tls(tls)
}
