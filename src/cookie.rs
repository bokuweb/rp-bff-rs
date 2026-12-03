//! Sealing and chunking for `Storage::Cookie`: no I/O, no framework.
//!
//! A value is sealed with AES-256-GCM under the current key, with the cookie's
//! name, the issuer and the client id as AAD (see [`aad`]), so a value copied
//! under another name, or to a deployment with another issuer or client id,
//! fails to open. The result is `base64url(nonce || ciphertext)`.

use std::sync::Arc;

use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload, generic_array::GenericArray},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::session::{LoginSecret, LoginState, PendingLogin, UnixMillis};

pub(crate) const SESSION_COOKIE: &str = "__Host-bff-session";
/// The names a login cookie can have. A login takes one of these slots, so a
/// browser never holds more than three login cookies, however many logins
/// start at once. Any page can send the browser to `/auth/login`, and
/// without a bound the cookies would grow the request header until proxies
/// refuse every request.
const LOGIN_SLOTS: [&str; 3] = [
    "__Host-bff-login-0",
    "__Host-bff-login-1",
    "__Host-bff-login-2",
];

/// The sealed session is one logical cookie split over `<this>.0`, `.1`, …
/// This is also the name part of its AAD, so every chunk set opens under one
/// name.
pub(crate) const SESSION_AAD: &str = "__Host-bff-sess";
const CHUNK_PREFIX: &str = "__Host-bff-sess.";
/// Bytes of value per chunk. With the name and attributes this stays under the
/// 4096 bytes browsers allow per cookie.
const CHUNK_BYTES: usize = 3800;
/// A sealed session needing more is refused rather than sent to a browser that
/// would drop it. 4 chunks are about 15 KB, and proxies commonly cap the whole
/// request header at 8 to 16 KB.
const MAX_CHUNKS: usize = 4;
// The chunk count is written as one digit in front of the sealed value.
const _: () = assert!(MAX_CHUNKS < 10);

const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("a cookie key is not valid base64")]
    Base64,
    #[error("a cookie key must be {KEY_LEN} bytes, got {0}")]
    Length(usize),
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum SealError {
    #[error("could not serialize the value: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("encryption failed")]
    Encrypt,
    #[error("the sealed session needs {0} cookies, more than the {MAX_CHUNKS} allowed")]
    TooLarge(usize),
}

/// Keys for `Storage::Cookie`. Sealing uses the current key only; opening
/// tries the current key, then each previous one, so a key can be rotated
/// without logging everyone out.
#[derive(Clone)]
pub struct CookieKeys(Arc<Ciphers>);

/// Behind an `Arc`: an expanded AES key is about a kilobyte, and the keys are
/// cloned with `Storage`.
struct Ciphers {
    current: Aes256Gcm,
    previous: Vec<Aes256Gcm>,
}

impl std::fmt::Debug for CookieKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CookieKeys")
            .field("keys", &"[redacted]")
            .field("previous", &self.0.previous.len())
            .finish()
    }
}

impl CookieKeys {
    pub fn new(current: [u8; KEY_LEN], previous: impl IntoIterator<Item = [u8; KEY_LEN]>) -> Self {
        Self(Arc::new(Ciphers {
            current: cipher(current),
            previous: previous.into_iter().map(cipher).collect(),
        }))
    }

    /// For keys kept in an environment variable or a secret store. Each key is
    /// 32 bytes in base64, standard or URL-safe, with or without padding.
    pub fn from_base64<'a>(
        current: &str,
        previous: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, KeyError> {
        Ok(Self::new(
            decode_key(current)?,
            previous
                .into_iter()
                .map(decode_key)
                .collect::<Result<Vec<_>, _>>()?,
        ))
    }

    fn all(&self) -> impl Iterator<Item = &Aes256Gcm> {
        std::iter::once(&self.0.current).chain(&self.0.previous)
    }
}

fn cipher(key: [u8; KEY_LEN]) -> Aes256Gcm {
    Aes256Gcm::new(&GenericArray::from(key))
}

fn decode_key(s: &str) -> Result<[u8; KEY_LEN], KeyError> {
    let url_safe: String = s
        .trim()
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect();
    let bytes = URL_SAFE_NO_PAD
        .decode(url_safe)
        .map_err(|_| KeyError::Base64)?;
    <[u8; KEY_LEN]>::try_from(bytes.as_slice()).map_err(|_| KeyError::Length(bytes.len()))
}

/// The AAD for a cookie called `name`. It binds the issuer and client id too,
/// so deployments that share a key cannot open each other's cookies. A JSON
/// array keeps the three parts from running into each other.
pub(crate) fn aad(issuer: &str, client_id: &str, name: &str) -> String {
    serde_json::to_string(&[name, issuer, client_id]).expect("strings serialize")
}

pub(crate) fn seal<T: Serialize>(
    keys: &CookieKeys,
    aad: &str,
    value: &T,
) -> Result<String, SealError> {
    let plain = serde_json::to_vec(value)?;
    let mut nonce = [0u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce);
    let sealed = keys
        .0
        .current
        .encrypt(
            &GenericArray::from(nonce),
            Payload {
                msg: &plain,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| SealError::Encrypt)?;
    let mut out = nonce.to_vec();
    out.extend(sealed);
    Ok(URL_SAFE_NO_PAD.encode(out))
}

/// `None` for anything that is not a value sealed under `aad` with one of the
/// keys: junk, tampering, a value from another cookie or deployment, a retired
/// key.
pub(crate) fn open<T: DeserializeOwned>(keys: &CookieKeys, aad: &str, sealed: &str) -> Option<T> {
    let bytes = URL_SAFE_NO_PAD.decode(sealed).ok()?;
    let (nonce, ciphertext) = bytes.split_at_checked(NONCE_LEN)?;
    let nonce = GenericArray::from_iter(nonce.iter().copied());
    let plain = keys.all().find_map(|key| {
        key.decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .ok()
    })?;
    serde_json::from_slice(&plain).ok()
}

/// What the login cookie holds in cookie mode. `state` is repeated inside so
/// the callback compares it with the query's, as store mode does with the
/// cookie's plain value.
#[derive(Serialize, Deserialize)]
pub(crate) struct SealedLogin {
    pub state: String,
    pub login: PendingLogin,
}

/// What the login cookie holds in store mode: `<state>.<secret>.<expires_at>`.
/// The state picks the login the response is for; the secret, which no URL
/// carries, is what the store keys it by (hashed), so a cookie built from an
/// intercepted callback URL finds nothing. `expires_at` only orders the
/// slots: a browser keeps a replaced cookie's creation time (RFC 6265 5.3),
/// so the order it sends them in is not their age.
pub(crate) struct LoginTicket {
    pub state: LoginState,
    pub secret: LoginSecret,
    pub expires_at: UnixMillis,
}

impl LoginTicket {
    pub fn encode(&self) -> String {
        format!(
            "{}.{}.{}",
            self.state.as_str(),
            self.secret.as_str(),
            self.expires_at.0
        )
    }

    pub fn parse(value: &str) -> Option<Self> {
        let mut parts = value.splitn(3, '.');
        Some(Self {
            state: LoginState::parse(parts.next()?)?,
            secret: LoginSecret::parse(parts.next()?)?,
            expires_at: UnixMillis(parts.next()?.parse().ok()?),
        })
    }
}

/// The slot a new login takes: the first one with no readable login cookie,
/// or else the one whose login expires first. `expires_at(slot, value)` reads
/// a presented cookie. A login still in flight in the slot taken is lost,
/// which is the price of the bound.
pub(crate) fn pick_login_slot(
    presented: &Presented,
    expires_at: impl Fn(&str, &str) -> Option<UnixMillis>,
) -> &'static str {
    let read = LOGIN_SLOTS.map(|slot| presented.get(slot).and_then(|v| expires_at(slot, v)));
    let slot = match read.iter().position(Option::is_none) {
        Some(free) => free,
        None => (0..LOGIN_SLOTS.len())
            .min_by_key(|&i| read[i])
            .expect("there are slots"),
    };
    LOGIN_SLOTS[slot]
}

/// The login cookies the browser sent, as (slot, value).
pub(crate) fn login_cookies(presented: &Presented) -> impl Iterator<Item = (&'static str, &str)> {
    LOGIN_SLOTS
        .into_iter()
        .filter_map(|slot| Some((slot, presented.get(slot)?)))
}

/// The cookies the browser sent.
pub(crate) struct Presented(Vec<(String, String)>);

impl Presented {
    pub fn new(cookies: impl IntoIterator<Item = (String, String)>) -> Self {
        Self(cookies.into_iter().collect())
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// The session chunks present, as (index, value).
    fn chunks(&self) -> Vec<(usize, &str)> {
        self.0
            .iter()
            .filter_map(|(n, v)| Some((chunk_index(n)?, v.as_str())))
            .collect()
    }
}

/// A change to make to the browser's cookies. The HTTP layer turns these into
/// `Set-Cookie` lines.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CookieChange {
    Set { name: String, value: String },
    Remove(String),
}

fn chunk_name(i: usize) -> String {
    format!("{CHUNK_PREFIX}{i}")
}

/// The index of a chunk cookie, in its one canonical spelling (`.1`, not
/// `.01` or `.+1`).
fn chunk_index(name: &str) -> Option<usize> {
    let suffix = name.strip_prefix(CHUNK_PREFIX)?;
    let i: usize = suffix.parse().ok()?;
    (chunk_name(i) == name).then_some(i)
}

/// Puts the sealed session in chunks, and removes the higher-numbered chunks
/// an earlier, longer session left in the browser.
///
/// The value starts with the number of chunks, `<n>.`, so a reader joins
/// exactly that many and ignores higher chunks left over from another session
/// (a concurrent login's response cannot remove chunks its request never
/// presented).
pub(crate) fn set_session(
    sealed: &str,
    presented: &Presented,
) -> Result<Vec<CookieChange>, SealError> {
    // One digit and a dot, because `MAX_CHUNKS < 10`.
    let count = (sealed.len() + 2).div_ceil(CHUNK_BYTES);
    if count > MAX_CHUNKS {
        return Err(SealError::TooLarge(count));
    }
    let value = format!("{count}.{sealed}");
    // base64url is ASCII, so any byte boundary is a char boundary.
    let chunks: Vec<&str> = value
        .as_bytes()
        .chunks(CHUNK_BYTES)
        .map(|c| std::str::from_utf8(c).expect("base64url is ASCII"))
        .collect();
    debug_assert_eq!(chunks.len(), count);
    let stale = presented
        .chunks()
        .into_iter()
        .map(|(i, _)| i)
        .filter(|&i| i >= chunks.len())
        .map(|i| CookieChange::Remove(chunk_name(i)));
    Ok(chunks
        .iter()
        .enumerate()
        .map(|(i, value)| CookieChange::Set {
            name: chunk_name(i),
            value: (*value).to_owned(),
        })
        .chain(stale)
        .collect())
}

/// Removes every chunk the browser sent. Which chunks a browser holds is
/// known only from what it sent.
pub(crate) fn clear_session(presented: &Presented) -> Vec<CookieChange> {
    let mut indexes: Vec<usize> = presented.chunks().into_iter().map(|(i, _)| i).collect();
    indexes.sort_unstable();
    indexes.dedup();
    indexes
        .into_iter()
        .map(|i| CookieChange::Remove(chunk_name(i)))
        .collect()
}

/// The sealed session put back together: the first `n` chunks, where `n` is
/// the count at the front of `.0`. `None` if `.0` has no valid count or one of
/// those chunks is missing. Chunks past `n` are ignored.
pub(crate) fn join_session(presented: &Presented) -> Option<String> {
    let first = presented.get(&chunk_name(0))?;
    let (count, head) = first.split_once('.')?;
    let count = match count.as_bytes() {
        [d @ b'1'..=b'9'] => usize::from(d - b'0'),
        _ => return None,
    };
    if count > MAX_CHUNKS {
        return None;
    }
    let mut sealed = head.to_owned();
    for i in 1..count {
        sealed.push_str(presented.get(&chunk_name(i))?);
    }
    Some(sealed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 32] = [1; 32];
    const B: [u8; 32] = [2; 32];

    fn presented(cookies: &[(&str, &str)]) -> Presented {
        Presented::new(cookies.iter().map(|(n, v)| ((*n).into(), (*v).into())))
    }

    fn removed(changes: &[CookieChange]) -> Vec<&str> {
        changes
            .iter()
            .filter_map(|c| match c {
                CookieChange::Remove(n) => Some(n.as_str()),
                CookieChange::Set { .. } => None,
            })
            .collect()
    }

    #[test]
    fn a_sealed_value_opens_under_its_name_only() {
        let keys = CookieKeys::new(A, []);
        let sealed = seal(&keys, "name", &"hello").unwrap();
        assert_eq!(open::<String>(&keys, "name", &sealed).unwrap(), "hello");
        assert_eq!(open::<String>(&keys, "other", &sealed), None);
        assert!(!sealed.contains("hello"));
    }

    #[test]
    fn aad_differs_by_name_issuer_and_client_id() {
        let base = aad("https://op", "client", "name");
        assert_ne!(base, aad("https://op", "client", "other"));
        assert_ne!(base, aad("https://other", "client", "name"));
        assert_ne!(base, aad("https://op", "other", "name"));
        assert_ne!(aad("a", "bc", "n"), aad("ab", "c", "n"));
    }

    #[test]
    fn each_seal_uses_a_fresh_nonce() {
        let keys = CookieKeys::new(A, []);
        assert_ne!(
            seal(&keys, "n", &"x").unwrap(),
            seal(&keys, "n", &"x").unwrap()
        );
    }

    #[test]
    fn any_flipped_byte_fails_to_open() {
        let keys = CookieKeys::new(A, []);
        let sealed = seal(&keys, "n", &"payload").unwrap();
        for i in 0..sealed.len() {
            let mut bytes = sealed.clone().into_bytes();
            bytes[i] = if bytes[i] == b'A' { b'B' } else { b'A' };
            let tampered = String::from_utf8(bytes).unwrap();
            assert_eq!(open::<String>(&keys, "n", &tampered), None, "byte {i}");
        }
        assert_eq!(open::<String>(&keys, "n", ""), None);
        assert_eq!(open::<String>(&keys, "n", "!!"), None);
    }

    #[test]
    fn rotation_seals_with_the_current_key_and_opens_with_any() {
        let old = seal(&CookieKeys::new(A, []), "n", &"x").unwrap();
        let rotated = CookieKeys::new(B, [A]);
        assert_eq!(open::<String>(&rotated, "n", &old).unwrap(), "x");
        assert_eq!(open::<String>(&CookieKeys::new(B, []), "n", &old), None);

        let fresh = seal(&rotated, "n", &"y").unwrap();
        assert_eq!(
            open::<String>(&CookieKeys::new(B, []), "n", &fresh).unwrap(),
            "y"
        );
        assert_eq!(open::<String>(&CookieKeys::new(A, []), "n", &fresh), None);
    }

    #[test]
    fn debug_does_not_print_keys() {
        let shown = format!("{:?}", CookieKeys::new([7; 32], [[9; 32]]));
        assert!(!shown.contains('7') && !shown.contains('9'), "{shown}");
    }

    #[test]
    fn keys_parse_from_base64_in_any_common_spelling() {
        let bytes: [u8; 32] = std::array::from_fn(|i| 0xfb ^ i as u8);
        for encoded in [
            base64::engine::general_purpose::STANDARD.encode(bytes),
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes),
            URL_SAFE_NO_PAD.encode(bytes),
        ] {
            let keys = CookieKeys::from_base64(&encoded, []).unwrap();
            let sealed = seal(&keys, "n", &1).unwrap();
            assert_eq!(
                open::<i32>(&CookieKeys::new(bytes, []), "n", &sealed),
                Some(1)
            );
        }
        assert!(matches!(
            CookieKeys::from_base64("AAAA", []),
            Err(KeyError::Length(3))
        ));
        assert!(matches!(
            CookieKeys::from_base64("***", []),
            Err(KeyError::Base64)
        ));
    }

    #[test]
    fn chunks_are_at_most_3800_bytes_and_join_back() {
        let sealed = "a".repeat(CHUNK_BYTES * 2 + 5);
        let changes = set_session(&sealed, &presented(&[])).unwrap();
        let sets: Vec<_> = changes
            .iter()
            .map(|c| match c {
                CookieChange::Set { name, value } => (name.clone(), value.clone()),
                CookieChange::Remove(_) => panic!("nothing to remove"),
            })
            .collect();
        assert_eq!(
            sets.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            [
                "__Host-bff-sess.0",
                "__Host-bff-sess.1",
                "__Host-bff-sess.2"
            ]
        );
        assert!(sets.iter().all(|(_, v)| v.len() <= CHUNK_BYTES));
        let back = presented(
            &sets
                .iter()
                .rev()
                .map(|(n, v)| (n.as_str(), v.as_str()))
                .collect::<Vec<_>>(),
        );
        assert_eq!(join_session(&back), Some(sealed));
    }

    #[test]
    fn a_gap_a_bad_count_or_a_non_canonical_name_is_not_a_session() {
        assert_eq!(join_session(&presented(&[])), None);
        assert_eq!(
            join_session(&presented(&[
                ("__Host-bff-sess.0", "3.a"),
                ("__Host-bff-sess.2", "c")
            ])),
            None
        );
        assert_eq!(
            join_session(&presented(&[("__Host-bff-sess.1", "b")])),
            None
        );
        assert_eq!(
            join_session(&presented(&[("__Host-bff-sess.00", "1.a")])),
            None
        );
        for bad in ["a", "0.a", "5.a", "+1.a", "01.a", "x.a", ".a", "10.a"] {
            assert_eq!(
                join_session(&presented(&[("__Host-bff-sess.0", bad)])),
                None,
                "{bad}"
            );
        }
        assert_eq!(
            join_session(&presented(&[
                ("__Host-bff-sess.0", "2.a"),
                ("__Host-bff-sess.1", "b")
            ])),
            Some("ab".into())
        );
    }

    #[test]
    fn higher_chunks_past_the_count_are_ignored() {
        assert_eq!(
            join_session(&presented(&[
                ("__Host-bff-sess.0", "1.a"),
                ("__Host-bff-sess.1", "left over"),
                ("__Host-bff-sess.3", "left over")
            ])),
            Some("a".into())
        );
    }

    #[test]
    fn writing_removes_the_stale_higher_chunks_only() {
        let browser = presented(&[
            ("__Host-bff-sess.0", "a"),
            ("__Host-bff-sess.1", "b"),
            ("__Host-bff-sess.2", "c"),
            ("unrelated", "x"),
        ]);
        let changes = set_session("short", &browser).unwrap();
        assert_eq!(
            removed(&changes),
            ["__Host-bff-sess.1", "__Host-bff-sess.2"]
        );
    }

    #[test]
    fn a_session_that_needs_too_many_cookies_is_refused() {
        // The `<n>.` prefix takes two bytes of the last chunk.
        let fits = "a".repeat(CHUNK_BYTES * MAX_CHUNKS - 2);
        assert_eq!(
            set_session(&fits, &presented(&[])).unwrap().len(),
            MAX_CHUNKS
        );
        let sealed = "a".repeat(CHUNK_BYTES * MAX_CHUNKS - 1);
        assert!(matches!(
            set_session(&sealed, &presented(&[])),
            Err(SealError::TooLarge(_))
        ));
    }

    #[test]
    fn clearing_removes_the_chunks_the_browser_sent() {
        let browser = presented(&[("__Host-bff-sess.1", "b"), ("__Host-bff-sess.3", "d")]);
        assert_eq!(
            removed(&clear_session(&browser)),
            ["__Host-bff-sess.1", "__Host-bff-sess.3"]
        );
        assert_eq!(removed(&clear_session(&presented(&[]))), Vec::<&str>::new());
    }

    #[test]
    fn a_new_login_takes_a_free_slot_else_the_one_expiring_first() {
        let expires = |_: &str, v: &str| v.parse::<u64>().ok().map(UnixMillis);
        let pick = |cookies: &[(&str, &str)]| pick_login_slot(&presented(cookies), expires);
        assert_eq!(pick(&[]), "__Host-bff-login-0");
        assert_eq!(
            pick(&[("__Host-bff-login-0", "5"), ("__Host-bff-login-2", "1")]),
            "__Host-bff-login-1"
        );
        // An unreadable cookie leaves its slot free.
        assert_eq!(
            pick(&[
                ("__Host-bff-login-0", "5"),
                ("__Host-bff-login-1", "junk"),
                ("__Host-bff-login-2", "1"),
            ]),
            "__Host-bff-login-1"
        );
        // Not the order sent: a replaced cookie keeps its place in it.
        assert_eq!(
            pick(&[
                ("__Host-bff-login-0", "9"),
                ("__Host-bff-login-1", "3"),
                ("__Host-bff-login-2", "7"),
            ]),
            "__Host-bff-login-1"
        );
        // Other names under the prefix are not slots.
        assert_eq!(
            pick(&[("__Host-bff-login-3", "1"), ("__Host-bff-login-00", "1")]),
            "__Host-bff-login-0"
        );
    }

    #[test]
    fn a_login_ticket_round_trips_and_needs_every_part() {
        let ticket = LoginTicket {
            state: LoginState::generate(),
            secret: LoginSecret::generate(),
            expires_at: UnixMillis(1234),
        };
        let back = LoginTicket::parse(&ticket.encode()).unwrap();
        assert_eq!(back.state, ticket.state);
        assert_eq!(back.secret, ticket.secret);
        assert_eq!(back.expires_at, ticket.expires_at);
        let (state, secret) = (ticket.state.as_str(), ticket.secret.as_str());
        for bad in [
            state.to_owned(),
            format!("{state}.{secret}"),
            format!("{state}.{secret}."),
            format!("{state}.x.1"),
            format!("{state}.{secret}.-1"),
            format!(".{state}.1"),
        ] {
            assert!(LoginTicket::parse(&bad).is_none(), "{bad}");
        }
    }
}
