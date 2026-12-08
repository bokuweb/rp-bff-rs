//! The OP: discovery, authorize URL, code exchange, ID token verification.

use std::{sync::RwLock, time::Duration};

use openidconnect::{
    AdditionalProviderMetadata, AuthType, AuthenticationFlow, AuthorizationCode,
    ClaimsVerificationError, ClientId, ClientSecret, CsrfToken, IssuerUrl, JsonWebKeySetUrl, Nonce,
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
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    config::{ClientAuth, Config, is_secure},
    reauth::{Prompt, Reauth},
    session::{LoginState, UnixMillis},
};

/// Metadata that standard OIDC discovery defines but `openidconnect` does not
/// model: RFC 9207 and RP-Initiated Logout.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct OpExtras {
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
    end_session_endpoint: Option<Url>,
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

#[derive(Debug, thiserror::Error)]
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

impl Provider {
    pub async fn discover(config: &Config) -> Result<Self, ProviderError> {
        let http = reqwest::ClientBuilder::new()
            // Following redirects would let the OP's endpoints bounce us anywhere.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(ProviderError::Http)?;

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

/// OIDC Core 3.1.3.7 steps 4 and 5, which openidconnect leaves out: `azp`,
/// when present, must be this client, and must be present when `aud` has
/// several values. Extra audiences are refused before this (none is trusted).
fn check_azp(audiences: &[&str], azp: Option<&str>, client_id: &str) -> Result<(), ProviderError> {
    match azp {
        Some(azp) if azp == client_id => Ok(()),
        None if audiences.len() <= 1 => Ok(()),
        other => Err(ProviderError::Azp(other.map(str::to_owned))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
