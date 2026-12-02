//! Data the BFF keeps per login attempt and per session.

use std::{
    fmt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use serde::{Deserialize, Serialize};

/// Milliseconds since the Unix epoch. Expiry is compared against this by the
/// core, never delegated to the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UnixMillis(pub u64);

impl UnixMillis {
    pub fn now() -> Self {
        let since_epoch = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Self(saturating_millis(since_epoch))
    }

    /// Saturates at `u64::MAX`, so an absurd lifetime (an OP's `expires_in`,
    /// say) is far in the future, never wrapped into the past.
    pub fn after(self, ttl: Duration) -> Self {
        Self(self.0.saturating_add(saturating_millis(ttl)))
    }

    /// True once `now` has reached this instant.
    pub fn has_passed(self, now: UnixMillis) -> bool {
        now >= self
    }
}

fn saturating_millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

const TOKEN_BYTES: usize = 32;
const TOKEN_LEN: usize = (TOKEN_BYTES * 8).div_ceil(6);

fn random_token() -> String {
    let mut bytes = [0u8; TOKEN_BYTES];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn is_token(s: &str) -> bool {
    s.len() == TOKEN_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

macro_rules! token_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn generate() -> Self {
                Self(random_token())
            }

            /// Accepts only the shape `generate` produces, so junk from a
            /// cookie or query string never reaches the store.
            pub fn parse(s: &str) -> Option<Self> {
                is_token(s).then(|| Self(s.to_owned()))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(..)"))
            }
        }
    };
}

token_type!(
    /// Key of a [`Session`]; the value of the session cookie.
    SessionId
);
token_type!(
    /// The OAuth `state`; key of a [`PendingLogin`] and value of the login cookie.
    LoginState
);

/// Where to send the browser after login. Always a path on this site.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub struct ReturnTo(String);

impl ReturnTo {
    /// JSON escaping can double it (`"` and `\`), and a sealed login cookie
    /// with twice this still fits in the 4096 bytes a browser keeps.
    const MAX_LEN: usize = 512;

    pub fn root() -> Self {
        Self("/".to_owned())
    }

    /// Anything that is not a plain absolute path becomes `/`. Rejected:
    /// no leading `/`, a leading `//` or `/\` (both read as a different
    /// host), control characters, and more than `MAX_LEN` bytes.
    pub fn parse(s: &str) -> Self {
        let ok = s.len() <= Self::MAX_LEN
            && s.starts_with('/')
            && !s.starts_with("//")
            && !s.starts_with("/\\")
            && !s.chars().any(char::is_control);
        if ok { Self(s.to_owned()) } else { Self::root() }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for ReturnTo {
    fn from(s: String) -> Self {
        Self::parse(&s)
    }
}

impl From<ReturnTo> for String {
    fn from(r: ReturnTo) -> Self {
        r.0
    }
}

/// The OP and client a login or session was made for. Deployments that share
/// a store do not accept each other's records.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deployment {
    pub issuer: String,
    pub client_id: String,
}

/// A login that has been started and not yet completed. Single use.
#[derive(Clone, Serialize, Deserialize)]
pub struct PendingLogin {
    pub deployment: Deployment,
    pub nonce: String,
    pub pkce_verifier: String,
    pub return_to: ReturnTo,
    pub expires_at: UnixMillis,
}

impl fmt::Debug for PendingLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingLogin")
            .field("return_to", &self.return_to)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// An authenticated user. Tokens live here, never in the browser.
#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    pub deployment: Deployment,
    pub sub: String,
    /// The verified ID token claims.
    pub claims: serde_json::Value,
    /// The raw ID token, kept as `id_token_hint` for logout.
    pub id_token: String,
    pub access_token: String,
    pub access_token_expires_at: Option<UnixMillis>,
    pub expires_at: UnixMillis,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("sub", &self.sub)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_to_accepts_only_local_paths() {
        for ok in ["/", "/x", "/a/b?c=d#e", "/%2F"] {
            assert_eq!(ReturnTo::parse(ok).as_str(), ok);
        }
        for bad in [
            "",
            "x",
            "//evil.example",
            "/\\evil.example",
            "https://evil.example",
            "javascript:alert(1)",
            "/a\r\nSet-Cookie: x=y",
        ] {
            assert_eq!(ReturnTo::parse(bad).as_str(), "/", "{bad:?}");
        }
    }

    #[test]
    fn return_to_is_capped_at_512_bytes() {
        let at_cap = format!("/{}", "a".repeat(511));
        assert_eq!(ReturnTo::parse(&at_cap).as_str(), at_cap);
        let over = format!("/{}", "a".repeat(512));
        assert_eq!(ReturnTo::parse(&over).as_str(), "/");
    }

    #[test]
    fn return_to_is_revalidated_when_read_from_a_store() {
        let r: ReturnTo = serde_json::from_str("\"//evil.example\"").unwrap();
        assert_eq!(r.as_str(), "/");
    }

    #[test]
    fn tokens_round_trip_and_reject_junk() {
        let id = SessionId::generate();
        assert_eq!(SessionId::parse(id.as_str()), Some(id));
        assert_eq!(SessionId::parse("garbage"), None);
        assert_eq!(SessionId::parse(&"a b".repeat(15)), None);
    }

    #[test]
    fn a_huge_lifetime_saturates_instead_of_wrapping_into_the_past() {
        // 2^64 / 1000 + 1 seconds: its milliseconds are past u64::MAX.
        let ttl = Duration::from_secs(18_446_744_073_709_552);
        assert_eq!(UnixMillis(1000).after(ttl), UnixMillis(u64::MAX));
        assert_eq!(UnixMillis(1000).after(Duration::MAX), UnixMillis(u64::MAX));
    }

    #[test]
    fn expiry_is_inclusive_of_the_deadline() {
        let t = UnixMillis(1000);
        assert!(!t.has_passed(UnixMillis(999)));
        assert!(t.has_passed(UnixMillis(1000)));
    }
}
