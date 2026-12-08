//! The OP: discovery, authorize URL, code exchange, ID token verification.

use std::{
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use openidconnect::{
    AdditionalProviderMetadata, AuthType, AuthenticationFlow, AuthorizationCode,
    ClaimsVerificationError, ClientId, ClientSecret, CsrfToken, IssuerUrl, JsonWebKey,
    JsonWebKeyAlgorithm, JsonWebKeySetUrl, JsonWebKeyUse, JwsSigningAlgorithm, Nonce,
    OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, ProviderMetadata, RedirectUrl, Scope,
    SignatureVerificationError, TokenResponse,
    core::{
        CoreAuthDisplay, CoreAuthPrompt, CoreClaimName, CoreClaimType, CoreClient,
        CoreClientAuthMethod, CoreGrantType, CoreIdToken, CoreIdTokenClaims, CoreJsonWebKey,
        CoreJsonWebKeySet, CoreJweContentEncryptionAlgorithm, CoreJweKeyManagementAlgorithm,
        CoreJwsSigningAlgorithm, CoreResponseMode, CoreResponseType, CoreSubjectIdentifierType,
        CoreTokenType,
    },
    reqwest,
};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    config::{ClientAuth, Config, is_secure},
    flow,
    reauth::{Prompt, Reauth},
    session::{LoginState, UnixMillis},
};

/// Metadata that standard OIDC discovery defines but `openidconnect` does not
/// model: RFC 9207, RP-Initiated Logout and Back-Channel Logout.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct OpExtras {
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
    end_session_endpoint: Option<Url>,
    #[serde(default)]
    backchannel_logout_supported: bool,
}

impl AdditionalProviderMetadata for OpExtras {}

type OpMetadata = ProviderMetadata<
    OpExtras,
    CoreAuthDisplay,
    CoreClientAuthMethod,
    CoreClaimName,
    CoreClaimType,
    CoreGrantType,
    CoreJweContentEncryptionAlgorithm,
    CoreJweKeyManagementAlgorithm,
    CoreJsonWebKey,
    CoreResponseMode,
    CoreResponseType,
    CoreSubjectIdentifierType,
>;

type OpClient = CoreClient<
    openidconnect::EndpointSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointNotSet,
    openidconnect::EndpointMaybeSet,
    openidconnect::EndpointMaybeSet,
>;

/// Why talking to the OP, or the configuration checked before it, failed.
/// More reasons may be added in a minor version.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProviderError {
    #[error("building the HTTP client: {0}")]
    Http(#[source] reqwest::Error),
    #[error("discovery: {0}")]
    Discovery(String),
    #[error("the OP advertises no token endpoint")]
    NoTokenEndpoint,
    #[error("the OP advertises a {0} that is not https (http is allowed only for loopback hosts)")]
    InsecureEndpoint(&'static str),
    #[error("token request: {0}")]
    Token(String),
    #[error("the token response has no ID token")]
    NoIdToken,
    #[error("the token response has token_type {0:?}, not Bearer")]
    TokenType(String),
    #[error("ID token: {0}")]
    IdToken(#[source] ClaimsVerificationError),
    #[error(
        "ID token: azp is {0:?}, but it must be this client when present, and present when there are several audiences"
    )]
    Azp(Option<String>),
    #[error("fetching the JWKS: {0}")]
    Jwks(String),
    #[error(transparent)]
    Config(#[from] crate::config::ConfigError),
}

/// Why a logout token was not accepted as signed by the OP. Holds nothing the
/// sender chose, so it can go in a log line.
#[derive(Debug, thiserror::Error)]
pub(crate) enum LogoutTokenError {
    #[error("not a compact JWS with a JSON header and payload: {0}")]
    Malformed(&'static str),
    #[error("the JOSE header carries `{0}`, which is not supported")]
    Unsupported(&'static str),
    #[error("alg is not RS256")]
    Alg,
    #[error("no key in the JWKS matches the token's kid")]
    UnknownKey,
    #[error("the JWKS holds several keys that could have signed the token")]
    AmbiguousKey,
    #[error(
        "the token's kid is not in the JWKS, and the JWKS was fetched for a logout token less than a minute ago"
    )]
    RefetchLimited,
    #[error("fetching the JWKS: {0}")]
    Jwks(String),
    #[error("the signature does not verify: {0}")]
    Signature(#[source] SignatureVerificationError),
}

/// A logout token the OP signed: its JOSE `typ` and its claims. Nothing else
/// about it has been checked.
pub(crate) struct VerifiedLogoutToken {
    pub typ: Option<String>,
    pub claims: serde_json::Value,
}

/// How often a logout token may make the RP fetch the OP's JWKS. The endpoint
/// takes unauthenticated requests, and a token with a `kid` the RP does not
/// know would otherwise send the RP to the OP once per request.
pub(crate) const LOGOUT_JWKS_REFETCH_INTERVAL: Duration = Duration::from_secs(60);

/// At most one start per `interval`. A start that is refused does not move the
/// window, so a stream of requests cannot hold it shut.
pub(crate) struct RefetchLimiter {
    last: Option<Instant>,
    interval: Duration,
}

impl RefetchLimiter {
    pub fn new(interval: Duration) -> Self {
        Self {
            last: None,
            interval,
        }
    }

    pub fn try_start(&mut self, now: Instant) -> bool {
        let due = self
            .last
            .is_none_or(|last| now.saturating_duration_since(last) >= self.interval);
        if due {
            self.last = Some(now);
        }
        due
    }
}

pub(crate) struct Provider {
    client: OpClient,
    http: reqwest::Client,
    issuer: IssuerUrl,
    client_id: ClientId,
    jwks_url: JsonWebKeySetUrl,
    jwks: RwLock<CoreJsonWebKeySet>,
    scopes: Vec<Scope>,
    end_session_endpoint: Option<Url>,
    iss_param_supported: bool,
    backchannel_logout_supported: bool,
    /// Held across a JWKS fetch made for a logout token, so the requests that
    /// arrive meanwhile wait for it and then read what it fetched.
    logout_refetch: tokio::sync::Mutex<RefetchLimiter>,
}

pub(crate) struct Authorization {
    pub url: Url,
    pub nonce: String,
    pub pkce_verifier: String,
}

pub(crate) struct Tokens {
    pub id_token: CoreIdToken,
    pub access_token: String,
    pub access_token_expires_at: Option<UnixMillis>,
}

/// The TLS settings for every request to the OP. They use the aws-lc-rs
/// provider, whose key exchange groups put the hybrid X25519MLKEM768 first, so
/// the client secret, codes and tokens are not exposed to harvest-now,
/// decrypt-later capture. The provider is passed in, not installed as the
/// process default: a library must not set process-wide state.
fn tls_config(extra_roots: &[CertificateDer<'static>]) -> rustls::ClientConfig {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for root in extra_roots {
        roots.add(root.clone()).expect("a valid test root");
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("aws-lc-rs supports the default protocol versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    // reqwest sets ALPN itself only on a config it builds. Without the `http2`
    // feature, it asks for HTTP/1.1, so this one does too.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// The client for every request to the OP. `extra_roots` is for tests.
pub(crate) fn http_client(
    extra_roots: &[CertificateDer<'static>],
) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::ClientBuilder::new()
        .use_preconfigured_tls(tls_config(extra_roots))
        // Following redirects would let the OP's endpoints bounce us anywhere.
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
}

impl Provider {
    pub async fn discover(config: &Config) -> Result<Self, ProviderError> {
        let http = http_client(&[]).map_err(ProviderError::Http)?;

        let issuer = IssuerUrl::new(config.issuer.clone())
            .map_err(|e| ProviderError::Discovery(e.to_string()))?;
        let metadata = OpMetadata::discover_async(issuer.clone(), &http)
            .await
            .map_err(|e| ProviderError::Discovery(e.to_string()))?;

        let extras = metadata.additional_metadata().clone();
        // The client secret and the code go to these. The JWKS was already
        // fetched by now, but nothing has used it.
        let endpoints = [
            (
                "authorization_endpoint",
                Some(metadata.authorization_endpoint().url()),
            ),
            ("token_endpoint", metadata.token_endpoint().map(|u| u.url())),
            ("jwks_uri", Some(metadata.jwks_uri().url())),
            (
                "userinfo_endpoint",
                metadata.userinfo_endpoint().map(|u| u.url()),
            ),
            ("end_session_endpoint", extras.end_session_endpoint.as_ref()),
        ];
        for (field, url) in endpoints {
            if url.is_some_and(|url| !is_secure(url)) {
                return Err(ProviderError::InsecureEndpoint(field));
            }
        }
        let jwks_url = metadata.jwks_uri().clone();
        let jwks = metadata.jwks().clone();

        let client_id = ClientId::new(config.client_id.clone());
        let auth_type = match config.client_auth {
            ClientAuth::Basic => AuthType::BasicAuth,
            ClientAuth::Post => AuthType::RequestBody,
        };
        let client = CoreClient::from_provider_metadata(
            metadata,
            client_id.clone(),
            Some(ClientSecret::new(config.client_secret.clone())),
        )
        .set_auth_type(auth_type)
        .set_redirect_uri(RedirectUrl::from_url(config.redirect_uri.clone()));
        if client.token_uri().is_none() {
            return Err(ProviderError::NoTokenEndpoint);
        }

        Ok(Self {
            client,
            http,
            issuer,
            client_id,
            jwks_url,
            jwks: RwLock::new(jwks),
            scopes: config.scopes.iter().cloned().map(Scope::new).collect(),
            end_session_endpoint: extras.end_session_endpoint,
            iss_param_supported: extras.authorization_response_iss_parameter_supported,
            backchannel_logout_supported: extras.backchannel_logout_supported,
            logout_refetch: tokio::sync::Mutex::new(RefetchLimiter::new(
                LOGOUT_JWKS_REFETCH_INTERVAL,
            )),
        })
    }

    pub fn issuer(&self) -> &str {
        self.issuer.as_str()
    }

    pub fn iss_param_supported(&self) -> bool {
        self.iss_param_supported
    }

    pub fn end_session_endpoint(&self) -> Option<&Url> {
        self.end_session_endpoint.as_ref()
    }

    pub fn backchannel_logout_supported(&self) -> bool {
        self.backchannel_logout_supported
    }

    pub fn authorize(&self, state: &LoginState, reauth: &Reauth) -> Authorization {
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let state = CsrfToken::new(state.as_str().to_owned());
        let mut request = self
            .client
            .authorize_url(
                AuthenticationFlow::<CoreResponseType>::AuthorizationCode,
                || state,
                Nonce::new_random,
            )
            .add_scopes(self.scopes.iter().cloned())
            .set_pkce_challenge(challenge);
        if let Some(prompt) = reauth.prompt {
            request = request.add_prompt(match prompt {
                Prompt::Login => CoreAuthPrompt::Login,
                Prompt::Consent => CoreAuthPrompt::Consent,
                Prompt::SelectAccount => CoreAuthPrompt::SelectAccount,
            });
        }
        if let Some(max_age) = reauth.wire_max_age() {
            request = request.set_max_age(Duration::from_secs(max_age.secs().into()));
        }
        let (url, _, nonce) = request.url();
        Authorization {
            url,
            nonce: nonce.secret().clone(),
            pkce_verifier: verifier.secret().clone(),
        }
    }

    pub async fn exchange(&self, code: &str, pkce_verifier: &str) -> Result<Tokens, ProviderError> {
        let response = self
            .client
            .exchange_code(AuthorizationCode::new(code.to_owned()))
            .map_err(|_| ProviderError::NoTokenEndpoint)?
            .set_pkce_verifier(PkceCodeVerifier::new(pkce_verifier.to_owned()))
            .request_async(&self.http)
            .await
            .map_err(|e| ProviderError::Token(e.to_string()))?;
        // An access token of a type the app would not know to use, such as a
        // DPoP-bound one, is not handed to it (RFC 6749 7.1). The type is
        // lowercased before it gets here.
        if *response.token_type() != CoreTokenType::Bearer {
            return Err(ProviderError::TokenType(
                response.token_type().as_ref().to_owned(),
            ));
        }
        let id_token = response.id_token().ok_or(ProviderError::NoIdToken)?.clone();
        Ok(Tokens {
            id_token,
            access_token: response.access_token().secret().clone(),
            access_token_expires_at: response
                .expires_in()
                .map(|ttl| UnixMillis::now().after(ttl)),
        })
    }

    /// Checks signature, `iss`, `aud`, `azp`, `exp` and `nonce`. When the signing key
    /// is not in the cached JWKS the OP may have rotated it, so the JWKS is
    /// fetched once more and the check repeated.
    pub async fn verify(
        &self,
        id_token: &CoreIdToken,
        nonce: &str,
    ) -> Result<CoreIdTokenClaims, ProviderError> {
        let nonce = Nonce::new(nonce.to_owned());
        let claims = match self.verify_once(id_token, &nonce) {
            Err(ClaimsVerificationError::SignatureVerification(
                SignatureVerificationError::NoMatchingKey,
            )) => {
                let fresh = CoreJsonWebKeySet::fetch_async(&self.jwks_url, &self.http)
                    .await
                    .map_err(|e| ProviderError::Jwks(e.to_string()))?;
                *self.jwks.write().unwrap_or_else(|e| e.into_inner()) = fresh;
                self.verify_once(id_token, &nonce)
            }
            result => result,
        }
        .map_err(ProviderError::IdToken)?;
        let audiences: Vec<&str> = claims.audiences().iter().map(|a| a.as_str()).collect();
        let azp = claims.authorized_party().map(|c| c.as_str());
        check_azp(&audiences, azp, self.client_id.as_str())?;
        Ok(claims)
    }

    /// Back-Channel Logout §2.6: checks that the OP signed `token`, the way an
    /// ID token's signature is checked: RS256 only (`none` and the HMAC
    /// algorithms are not), a key from the OP's JWKS and no other (`jku`,
    /// `jwk` and `x5u` are never followed), `crit` and `cty` refused. The
    /// claims are not looked at here.
    ///
    /// A `kid` the cached JWKS lacks makes the RP fetch the JWKS again, as for
    /// an ID token, but at most once a minute for logout tokens, which anyone
    /// can send.
    pub async fn verify_logout_token(
        &self,
        token: &str,
    ) -> Result<VerifiedLogoutToken, LogoutTokenError> {
        let jws = CompactJws::parse(token)?;
        match self.verify_logout_once(&jws) {
            Err(LogoutTokenError::UnknownKey) => {
                let fetched = self.refetch_jwks_for_logout().await;
                // A request that was held up by the one fetching finds the
                // new keys here, whether or not it fetched itself.
                match (self.verify_logout_once(&jws), fetched) {
                    (Err(LogoutTokenError::UnknownKey), Err(why)) => Err(why),
                    (result, _) => result,
                }
            }
            result => result,
        }
    }

    async fn refetch_jwks_for_logout(&self) -> Result<(), LogoutTokenError> {
        let mut limiter = self.logout_refetch.lock().await;
        if !limiter.try_start(Instant::now()) {
            return Err(LogoutTokenError::RefetchLimited);
        }
        let fresh = CoreJsonWebKeySet::fetch_async(&self.jwks_url, &self.http)
            .await
            .map_err(|e| LogoutTokenError::Jwks(e.to_string()))?;
        *self.jwks.write().unwrap_or_else(|e| e.into_inner()) = fresh;
        Ok(())
    }

    fn verify_logout_once(
        &self,
        jws: &CompactJws,
    ) -> Result<VerifiedLogoutToken, LogoutTokenError> {
        let jwks = self.jwks.read().unwrap_or_else(|e| e.into_inner()).clone();
        let key = signing_key(&jwks, jws.kid.as_deref())?;
        key.verify_signature(&RS256, jws.signing_input.as_bytes(), &jws.signature)
            .map_err(LogoutTokenError::Signature)?;
        let claims = serde_json::from_slice(&jws.payload)
            .map_err(|_| LogoutTokenError::Malformed("the payload is not JSON"))?;
        Ok(VerifiedLogoutToken {
            typ: jws.typ.clone(),
            claims,
        })
    }

    fn verify_once(
        &self,
        id_token: &CoreIdToken,
        nonce: &Nonce,
    ) -> Result<CoreIdTokenClaims, ClaimsVerificationError> {
        let jwks = self.jwks.read().unwrap_or_else(|e| e.into_inner()).clone();
        // A public-client verifier never accepts HMAC, which would otherwise
        // be checked against the client secret.
        let verifier = openidconnect::IdTokenVerifier::new_public_client(
            self.client_id.clone(),
            self.issuer.clone(),
            jwks,
        )
        .set_allowed_algs([CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256]);
        id_token.claims(&verifier, nonce).cloned()
    }
}

const RS256: CoreJwsSigningAlgorithm = CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256;

/// A compact JWS taken apart, its header read and nothing trusted yet.
struct CompactJws {
    typ: Option<String>,
    kid: Option<String>,
    /// `<header>.<payload>` as sent: what the signature covers.
    signing_input: String,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

impl CompactJws {
    fn parse(token: &str) -> Result<Self, LogoutTokenError> {
        use LogoutTokenError::{Alg, Malformed, Unsupported};
        let mut parts = token.split('.');
        let (Some(header), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Malformed("not three parts"));
        };
        let decode = |part: &str| {
            URL_SAFE_NO_PAD
                .decode(part)
                .map_err(|_| Malformed("a part is not base64url"))
        };
        let header_json: serde_json::Value = serde_json::from_slice(&decode(header)?)
            .map_err(|_| Malformed("the header is not JSON"))?;
        let header_json = header_json
            .as_object()
            .ok_or(Malformed("the header is not an object"))?;
        // RFC 7515 4.1.11: a critical extension this code does not understand
        // means the token must be refused, and it understands none.
        if header_json.contains_key("crit") {
            return Err(Unsupported("crit"));
        }
        if header_json.contains_key("cty") {
            return Err(Unsupported("cty"));
        }
        if header_json.get("alg").and_then(serde_json::Value::as_str) != Some("RS256") {
            return Err(Alg);
        }
        let text = |name| match header_json.get(name) {
            None => Ok(None),
            Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(Malformed("typ or kid is not a string")),
        };
        Ok(Self {
            typ: text("typ")?,
            kid: text("kid")?,
            signing_input: format!("{header}.{payload}"),
            payload: decode(payload)?,
            signature: decode(signature)?,
        })
    }
}

/// The key that may have signed a token with this `kid`: the same choice the
/// ID token verifier makes. A key with the `kid` (any key, when the token has
/// none) that can sign RS256 (`use` allows signatures, the key type is RSA,
/// `alg` is unset or RS256). None is `UnknownKey`, and several are ambiguous.
fn signing_key<'a>(
    jwks: &'a CoreJsonWebKeySet,
    kid: Option<&str>,
) -> Result<&'a CoreJsonWebKey, LogoutTokenError> {
    let mut found = jwks.keys().iter().filter(|key| {
        kid.is_none_or(|kid| key.key_id().is_some_and(|id| id.as_str() == kid))
            && key.key_use().is_none_or(|u| u.allows_signature())
            && RS256.key_type().as_ref() == Some(key.key_type())
            && match key.signing_alg() {
                JsonWebKeyAlgorithm::Unspecified => true,
                JsonWebKeyAlgorithm::Unsupported => false,
                JsonWebKeyAlgorithm::Algorithm(alg) => *alg == RS256,
            }
    });
    match (found.next(), found.next()) {
        (Some(key), None) => Ok(key),
        (None, _) => Err(LogoutTokenError::UnknownKey),
        _ => Err(LogoutTokenError::AmbiguousKey),
    }
}

/// The `sid` an ID token carries, if it is a string. Read from the token's
/// payload by hand: `openidconnect` keeps only the claims it models. The token
/// has been verified, so what it says is the OP's.
pub(crate) fn id_token_sid(id_token: &CoreIdToken) -> Option<String> {
    let token = id_token.to_string();
    let payload = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    claims.get("sid")?.as_str().map(str::to_owned)
}

fn check_azp(audiences: &[&str], azp: Option<&str>, client_id: &str) -> Result<(), ProviderError> {
    if flow::azp_ok(audiences, azp, client_id) {
        Ok(())
    } else {
        Err(ProviderError::Azp(azp.map(str::to_owned)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_jwks_is_fetched_for_a_logout_token_at_most_once_a_minute() {
        let start = Instant::now();
        let at = |secs_ms: u64| start + Duration::from_millis(secs_ms);
        let mut limiter = RefetchLimiter::new(Duration::from_secs(60));
        assert!(limiter.try_start(at(0)), "the first one goes ahead");
        assert!(!limiter.try_start(at(0)));
        assert!(!limiter.try_start(at(59_999)));
        // A refused attempt does not push the window out.
        assert!(limiter.try_start(at(60_000)));
        assert!(!limiter.try_start(at(119_999)));
        assert!(limiter.try_start(at(120_000)));
    }

    #[test]
    fn azp_must_be_this_client_and_present_for_several_audiences() {
        let ok = |aud: &[&str], azp| check_azp(aud, azp, "me").is_ok();
        assert!(ok(&["me"], None));
        assert!(ok(&["me"], Some("me")));
        assert!(ok(&["me", "me"], Some("me")));
        assert!(!ok(&["me"], Some("other")));
        assert!(!ok(&["me"], Some("")));
        assert!(!ok(&["me", "me"], None));
        assert!(!ok(&["me", "other"], Some("other")));
    }

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::rustls::{
        self,
        crypto::{CryptoProvider, aws_lc_rs},
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };

    // A test CA and a `localhost` certificate it signed (the key is test-only).
    const CA: &[u8] = include_bytes!("../tests/fixtures/tls-test-ca.pem");
    const LEAF: &[u8] = include_bytes!("../tests/fixtures/tls-test-leaf.pem");
    const KEY: &[u8] = include_bytes!("../tests/fixtures/tls-test-leaf-key.pem");

    /// What the server saw of a handshake.
    struct Handshake {
        group: rustls::NamedGroup,
        alpn: Option<Vec<u8>>,
    }

    /// Serves one HTTPS response from a `localhost` server that offers only
    /// `groups` and speaks HTTP/1.1 over ALPN, and returns the URL and what
    /// the handshake chose.
    async fn serve_once(
        groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    ) -> (String, tokio::task::JoinHandle<Handshake>) {
        let provider = CryptoProvider {
            kx_groups: groups,
            ..aws_lc_rs::default_provider()
        };
        let certs = CertificateDer::pem_slice_iter(LEAF)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(KEY).unwrap();
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "https://localhost:{}/",
            listener.local_addr().unwrap().port()
        );
        let served = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor
                .accept(tcp)
                .await
                .expect("the TLS handshake failed");
            let connection = tls.get_ref().1;
            let handshake = Handshake {
                group: connection.negotiated_key_exchange_group().unwrap().name(),
                alpn: connection.alpn_protocol().map(<[u8]>::to_vec),
            };
            let mut request = [0u8; 1024];
            let _ = tls.read(&mut request).await.unwrap();
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            tls.shutdown().await.unwrap();
            handshake
        });
        (url, served)
    }

    fn test_root() -> Vec<CertificateDer<'static>> {
        CertificateDer::pem_slice_iter(CA)
            .map(|c| c.unwrap())
            .collect()
    }

    async fn get(url: &str) -> Result<String, reqwest::Error> {
        http_client(&test_root())?
            .get(url)
            .send()
            .await?
            .text()
            .await
    }

    #[test]
    fn the_op_client_offers_ml_kem_first() {
        let config = tls_config(&[]);
        let offered: Vec<_> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(offered[0], rustls::NamedGroup::X25519MLKEM768);
    }

    #[tokio::test]
    async fn the_op_client_completes_a_handshake_with_a_server_that_requires_ml_kem() {
        let (url, served) = serve_once(vec![aws_lc_rs::kx_group::X25519MLKEM768]).await;
        assert_eq!(get(&url).await.expect("the request failed"), "ok");
        assert_eq!(
            served.await.unwrap().group,
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[tokio::test]
    async fn the_op_client_prefers_ml_kem_when_the_server_allows_a_classical_group_too() {
        let (url, served) = serve_once(vec![
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::X25519MLKEM768,
        ])
        .await;
        assert_eq!(get(&url).await.expect("the request failed"), "ok");
        assert_eq!(
            served.await.unwrap().group,
            rustls::NamedGroup::X25519MLKEM768
        );
    }

    #[tokio::test]
    async fn the_op_client_asks_for_http_1_1_over_alpn_as_before() {
        let (url, served) = serve_once(vec![aws_lc_rs::kx_group::X25519MLKEM768]).await;
        assert_eq!(get(&url).await.expect("the request failed"), "ok");
        assert_eq!(
            served.await.unwrap().alpn.as_deref(),
            Some(&b"http/1.1"[..])
        );
    }
}
