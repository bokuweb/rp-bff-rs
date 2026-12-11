//! Data the BFF keeps per login attempt and per session.

use std::{
    fmt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::reauth::Reauth;

/// Milliseconds since the Unix epoch. Expiry is compared against this by the
/// core, never delegated to the store.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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

    /// Saturates at the epoch, as `after` does at the far end.
    pub fn before(self, d: Duration) -> Self {
        Self(self.0.saturating_sub(saturating_millis(d)))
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
    /// The OAuth `state`. It travels in URLs, so it only matches a response
    /// to its login; it never finishes one.
    LoginState
);
token_type!(
    /// What, besides the `state`, the store-mode login cookie holds. It
    /// never appears in a URL; whoever finishes the login must present it.
    LoginSecret
);
token_type!(
    /// Key of a [`PendingLogin`] in a store: the SHA-256 of the
    /// secret in the browser's login cookie. Neither the
    /// authorization response nor the store holds what finishes the login.
    LoginKey
);

impl LoginKey {
    pub(crate) fn of(secret: &LoginSecret) -> Self {
        Self(URL_SAFE_NO_PAD.encode(Sha256::digest(secret.as_str())))
    }
}

/// Which sessions a [`LogoutMarker`] ends: the one with an OP session id
/// (`sid`), every session of one user (`sub`), or the sessions of one user
/// that have no OP session id (`SubWithoutSid`, written for a token with both
/// a `sid` and a `sub`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogoutKind {
    Sid,
    Sub,
    SubWithoutSid,
}

impl LogoutKind {
    fn tag(self) -> &'static [u8] {
        match self {
            Self::Sid => b"sid",
            Self::Sub => b"sub",
            Self::SubWithoutSid => b"sub without sid",
        }
    }
}

/// Key of a [`LogoutMarker`] in a store. The SHA-256 of the deployment, the
/// kind and the value, each part length-prefixed, so a `sub` or `sid` the OP
/// chose cannot collide with another deployment's, with the other kind's, or
/// with a session or login key, and the store never holds the value itself.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct LogoutKey(String);

impl LogoutKey {
    pub fn of(deployment: &Deployment, kind: LogoutKind, value: &str) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"rp-bff logout marker v1");
        for part in [
            deployment.issuer.as_bytes(),
            deployment.client_id.as_bytes(),
            kind.tag(),
            value.as_bytes(),
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part);
        }
        Self(URL_SAFE_NO_PAD.encode(hash.finalize()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for LogoutKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LogoutKey(..)")
    }
}

/// The OP said, at `logged_out_at`, that the sessions a [`LogoutKey`] names
/// have ended. It matters until every session made before then has expired,
/// so `expires_at` is `logged_out_at` plus the session lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutMarker {
    pub logged_out_at: UnixMillis,
    pub expires_at: UnixMillis,
}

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
    /// host), and control characters. Bytes outside ASCII are
    /// percent-encoded, since `Location` carries ASCII only; the result
    /// becomes `/` if it is longer than `MAX_LEN` bytes.
    pub fn parse(s: &str) -> Self {
        let local = s.starts_with('/')
            && !s.starts_with("//")
            && !s.starts_with("/\\")
            && !s.chars().any(char::is_control);
        if !local {
            return Self::root();
        }
        let mut encoded = String::with_capacity(s.len());
        for b in s.bytes() {
            if b.is_ascii() {
                encoded.push(char::from(b));
            } else {
                encoded.push_str(&format!("%{b:02X}"));
            }
        }
        if encoded.len() <= Self::MAX_LEN {
            Self(encoded)
        } else {
            Self::root()
        }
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
    /// What the login asked the OP for, and so what the callback must find in
    /// the ID token. A login stored by a version without this field (a rolling
    /// deploy) asked for nothing.
    #[serde(default)]
    pub reauth: Reauth,
    /// When the login began, before the OP could issue a code for it.
    /// `prompt=login` needs an `auth_time` after it, and the session the login
    /// makes takes it as its `created_at`. Absent (the epoch) in a login stored
    /// by a version that did not keep it, which then asked for nothing.
    #[serde(default)]
    pub started_at: UnixMillis,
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
    /// When the user last authenticated at the OP (the ID token's
    /// `auth_time`), if it said. Absent in a session stored by a version
    /// that did not keep it.
    #[serde(default)]
    pub auth_time: Option<UnixMillis>,
    /// The OP's id for the session this login belongs to (the ID token's
    /// `sid`), if it sent one. A Back-Channel Logout token that names it ends
    /// this session. Absent in a session stored by a version that did not keep
    /// it, and in one the OP gave no `sid`.
    #[serde(default)]
    pub op_sid: Option<String>,
    /// When the login that made this session started (its
    /// [`PendingLogin::started_at`]), on the RP's clock. A logout marker for
    /// the user's `sub` ends the sessions whose login started no later than
    /// it, so a login the OP ended while its code was in flight is ended too.
    /// Absent (the epoch, older than any marker) in a session stored by a
    /// version that did not keep it.
    #[serde(default)]
    pub created_at: UnixMillis,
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
    fn return_to_percent_encodes_bytes_outside_ascii() {
        assert_eq!(
            ReturnTo::parse("/記事/1?q=あ").as_str(),
            "/%E8%A8%98%E4%BA%8B/1?q=%E3%81%82"
        );
        assert_eq!(ReturnTo::parse("/\u{a0}/x").as_str(), "/%C2%A0/x");
        // A C1 control is still a control.
        assert_eq!(ReturnTo::parse("/\u{85}x").as_str(), "/");
        let encoded = ReturnTo::parse("/あ");
        assert_eq!(ReturnTo::parse(encoded.as_str()), encoded);
    }

    #[test]
    fn the_512_byte_cap_applies_to_the_encoded_form() {
        // 1 + 57 * 9 = 514 bytes once encoded, 172 before.
        let over = format!("/{}", "あ".repeat(57));
        assert_eq!(ReturnTo::parse(&over).as_str(), "/");
        let at_cap = format!("/{}{}", "あ".repeat(56), "a".repeat(7));
        assert_eq!(ReturnTo::parse(&at_cap).as_str().len(), 512);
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
    fn a_login_stored_before_reauth_existed_reads_as_asking_for_nothing() {
        // What the previous version wrote, byte for byte in shape.
        let old = r#"{"deployment":{"issuer":"https://op.example","client_id":"c"},
            "nonce":"n","pkce_verifier":"v","return_to":"/x","expires_at":5}"#;
        let login: PendingLogin = serde_json::from_str(old).unwrap();
        assert_eq!(login.reauth, Reauth::default());
        assert!(!login.reauth.needs_auth_time());
        assert_eq!(login.started_at, UnixMillis(0));
    }

    #[test]
    fn a_session_stored_before_auth_time_was_kept_reads_without_one() {
        let old = r#"{"deployment":{"issuer":"https://op.example","client_id":"c"},
            "sub":"u","claims":{},"id_token":"t","access_token":"a",
            "access_token_expires_at":null,"expires_at":5}"#;
        let session: Session = serde_json::from_str(old).unwrap();
        assert_eq!(session.auth_time, None);
    }

    #[test]
    fn a_session_stored_before_logout_markers_reads_as_older_than_any_marker() {
        let old = r#"{"deployment":{"issuer":"https://op.example","client_id":"c"},
            "sub":"u","claims":{},"id_token":"t","access_token":"a",
            "access_token_expires_at":null,"expires_at":5,"auth_time":null}"#;
        let session: Session = serde_json::from_str(old).unwrap();
        assert_eq!(session.op_sid, None);
        assert_eq!(session.created_at, UnixMillis(0));
    }

    #[test]
    fn a_logout_key_depends_on_every_part_and_on_where_the_parts_end() {
        let dep = |issuer: &str, client_id: &str| Deployment {
            issuer: issuer.into(),
            client_id: client_id.into(),
        };
        let base = LogoutKey::of(&dep("https://op.example", "c"), LogoutKind::Sub, "u");
        assert_eq!(
            base,
            LogoutKey::of(&dep("https://op.example", "c"), LogoutKind::Sub, "u")
        );
        for other in [
            LogoutKey::of(&dep("https://op.example", "c"), LogoutKind::Sid, "u"),
            LogoutKey::of(
                &dep("https://op.example", "c"),
                LogoutKind::SubWithoutSid,
                "u",
            ),
            LogoutKey::of(&dep("https://op.example", "c"), LogoutKind::Sub, "v"),
            LogoutKey::of(&dep("https://op.example", "d"), LogoutKind::Sub, "u"),
            LogoutKey::of(&dep("https://op2.example", "c"), LogoutKind::Sub, "u"),
            // Moving a byte across a boundary is not the same key.
            LogoutKey::of(&dep("https://op.examplec", ""), LogoutKind::Sub, "u"),
            LogoutKey::of(&dep("https://op.example", "cs"), LogoutKind::Sub, "ub"),
            LogoutKey::of(&dep("https://op.example", "c"), LogoutKind::Sub, ""),
        ] {
            assert_ne!(base, other);
        }
        // Token-shaped, so a store can hold it under a key a session also
        // could have, and still keep the two apart.
        assert!(SessionId::parse(base.as_str()).is_some());
    }

    #[test]
    fn a_login_keeps_what_it_asked_for_through_its_record() {
        let login = PendingLogin {
            deployment: Deployment {
                issuer: "https://op.example".into(),
                client_id: "c".into(),
            },
            nonce: "n".into(),
            pkce_verifier: "v".into(),
            return_to: ReturnTo::root(),
            expires_at: UnixMillis(9),
            reauth: Reauth::parse(Some("login"), Some("60")),
            started_at: UnixMillis(7),
        };
        let back: PendingLogin =
            serde_json::from_str(&serde_json::to_string(&login).unwrap()).unwrap();
        assert_eq!(back.reauth, login.reauth);
        assert_eq!(back.started_at, UnixMillis(7));
    }

    #[test]
    fn before_saturates_at_the_epoch() {
        assert_eq!(
            UnixMillis(1000).before(Duration::from_millis(400)),
            UnixMillis(600)
        );
        assert_eq!(UnixMillis(10).before(Duration::MAX), UnixMillis(0));
    }

    #[test]
    fn expiry_is_inclusive_of_the_deadline() {
        let t = UnixMillis(1000);
        assert!(!t.has_passed(UnixMillis(999)));
        assert!(t.has_passed(UnixMillis(1000)));
    }
}
