use std::time::Duration;

use url::{Host, Url};

pub const LOGIN_PATH: &str = "/auth/login";
pub const LOGOUT_PATH: &str = "/auth/logout";
pub const SESSION_PATH: &str = "/auth/session";
/// The Back-Channel Logout endpoint (`backchannel_logout_uri` at the OP),
/// mounted only when [`Config::backchannel_logout`] is on.
pub const BACKCHANNEL_LOGOUT_PATH: &str = "/auth/backchannel-logout";

/// How the client authenticates at the token endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuth {
    /// `client_secret_basic`
    Basic,
    /// `client_secret_post`
    Post,
}

/// Why a configuration was refused. More reasons may be added in a minor
/// version.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    #[error("{field} is not a valid URL: {source}")]
    InvalidUrl {
        field: &'static str,
        source: url::ParseError,
    },
    #[error("{field} must use https (http is allowed only for loopback hosts)")]
    InsecureUrl { field: &'static str },
    #[error("redirect_uri must not carry a query or fragment")]
    RedirectUriHasQueryOrFragment,
    #[error("redirect_uri path {0} collides with a fixed route")]
    RedirectUriCollides(String),
    #[error("{0} must not be empty")]
    Empty(&'static str),
    #[error(
        "back-channel logout needs a session store: a session sealed in a cookie cannot be ended from the server"
    )]
    BackchannelLogoutNeedsStore,
    #[error(
        "back-channel logout needs a session store that keeps logout markers (SessionStore::keeps_logout_markers)"
    )]
    BackchannelLogoutNeedsMarkers,
}

/// Settings of the relying party, checked once at construction.
#[derive(Clone)]
pub struct Config {
    /// Exactly as configured: the `iss` check is a string comparison.
    pub(crate) issuer: String,
    pub(crate) client_id: String,
    pub(crate) client_secret: String,
    pub(crate) redirect_uri: Url,
    pub(crate) client_auth: ClientAuth,
    pub(crate) scopes: Vec<String>,
    pub(crate) post_logout_redirect_uri: Option<Url>,
    pub(crate) login_ttl: Duration,
    pub(crate) session_ttl: Duration,
    pub(crate) backchannel_logout: bool,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[redacted]")
            .field("redirect_uri", &self.redirect_uri)
            .field("client_auth", &self.client_auth)
            .field("scopes", &self.scopes)
            .field("post_logout_redirect_uri", &self.post_logout_redirect_uri)
            .field("login_ttl", &self.login_ttl)
            .field("session_ttl", &self.session_ttl)
            .field("backchannel_logout", &self.backchannel_logout)
            .finish()
    }
}

impl Config {
    pub fn new(
        issuer: &str,
        client_id: &str,
        client_secret: &str,
        redirect_uri: &str,
    ) -> Result<Self, ConfigError> {
        if client_id.is_empty() {
            return Err(ConfigError::Empty("client_id"));
        }
        if client_secret.is_empty() {
            return Err(ConfigError::Empty("client_secret"));
        }
        parse_url("issuer", issuer)?;
        let redirect_uri = parse_url("redirect_uri", redirect_uri)?;
        if redirect_uri.query().is_some() || redirect_uri.fragment().is_some() {
            return Err(ConfigError::RedirectUriHasQueryOrFragment);
        }
        if [
            LOGIN_PATH,
            LOGOUT_PATH,
            SESSION_PATH,
            BACKCHANNEL_LOGOUT_PATH,
        ]
        .contains(&redirect_uri.path())
        {
            return Err(ConfigError::RedirectUriCollides(
                redirect_uri.path().to_owned(),
            ));
        }
        Ok(Self {
            issuer: issuer.to_owned(),
            client_id: client_id.to_owned(),
            client_secret: client_secret.to_owned(),
            redirect_uri,
            client_auth: ClientAuth::Basic,
            scopes: Vec::new(),
            post_logout_redirect_uri: None,
            login_ttl: Duration::from_secs(10 * 60),
            session_ttl: Duration::from_secs(8 * 60 * 60),
            backchannel_logout: false,
        })
    }

    pub fn client_auth(mut self, client_auth: ClientAuth) -> Self {
        self.client_auth = client_auth;
        self
    }

    /// Scopes to request besides `openid`, which is always sent.
    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = Vec::new();
        for scope in scopes.into_iter().map(Into::into) {
            if scope != "openid" && !self.scopes.contains(&scope) {
                self.scopes.push(scope);
            }
        }
        self
    }

    pub fn post_logout_redirect_uri(mut self, uri: &str) -> Result<Self, ConfigError> {
        self.post_logout_redirect_uri = Some(parse_url("post_logout_redirect_uri", uri)?);
        Ok(self)
    }

    pub fn login_ttl(mut self, ttl: Duration) -> Self {
        self.login_ttl = ttl;
        self
    }

    pub fn session_ttl(mut self, ttl: Duration) -> Self {
        self.session_ttl = ttl;
        self
    }

    /// OpenID Connect Back-Channel Logout 1.0, RP side. Off by default. On, the
    /// router also serves `POST /auth/backchannel-logout`: register
    /// `<origin>/auth/backchannel-logout` at the OP as the client's
    /// `backchannel_logout_uri`, and a logout at the OP ends this RP's
    /// sessions too. It needs a session store: [`Bff::discover`] refuses
    /// `Storage::Cookie`, whose sessions the server cannot end.
    ///
    /// [`Bff::discover`]: crate::Bff::discover
    pub fn backchannel_logout(mut self, on: bool) -> Self {
        self.backchannel_logout = on;
        self
    }

    /// Path the callback route is mounted on.
    pub fn callback_path(&self) -> &str {
        self.redirect_uri.path()
    }
}

fn parse_url(field: &'static str, value: &str) -> Result<Url, ConfigError> {
    let url = Url::parse(value).map_err(|source| ConfigError::InvalidUrl { field, source })?;
    if is_secure(&url) {
        Ok(url)
    } else {
        Err(ConfigError::InsecureUrl { field })
    }
}

/// https, or http to a loopback host.
pub(crate) fn is_secure(url: &Url) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => is_loopback(url),
        _ => false,
    }
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(d)) => d == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_does_not_print_the_client_secret() {
        let config = Config::new(
            "https://op.example",
            "id",
            "SUPER-SECRET",
            "https://app.example/cb",
        )
        .unwrap();
        let shown = format!("{config:?}");
        assert!(!shown.contains("SUPER-SECRET"), "{shown}");
        assert!(shown.contains("client_id"), "{shown}");
    }
}
