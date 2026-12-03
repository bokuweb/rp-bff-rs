//! The login decisions, free of HTTP and of any framework.

use std::fmt;

use serde::Deserialize;
use subtle::ConstantTimeEq;

use crate::session::{PendingLogin, Session, UnixMillis};

/// The query string of the authorization response.
#[derive(Debug, Default, Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub iss: Option<String>,
    pub error: Option<String>,
}

/// Why a callback was refused. The browser always gets the same 400; this is
/// for the log.
#[derive(Debug, PartialEq, Eq)]
pub enum Rejection {
    NoLoginCookie,
    UnreadableLoginCookie,
    NoState,
    StateMismatch,
    UnknownLogin,
    ExpiredLogin,
    OpError(String),
    IssMismatch(String),
    IssMissing,
    NoCode,
    TokenExchange(String),
    IdToken(String),
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoLoginCookie => f.write_str("no login cookie"),
            Self::UnreadableLoginCookie => f.write_str(
                "no login cookie reads (tampered, copied, or sealed with a retired key)",
            ),
            Self::NoState => f.write_str("no state in the response"),
            Self::StateMismatch => f.write_str("state matches no login cookie"),
            Self::UnknownLogin => {
                f.write_str("no pending login for this state (reused or never started)")
            }
            Self::ExpiredLogin => f.write_str("pending login expired"),
            Self::OpError(e) => write!(f, "the OP returned error={e:?}"),
            Self::IssMismatch(iss) => write!(f, "iss {iss:?} is not the issuer"),
            Self::IssMissing => f.write_str("iss is missing but the OP advertises support"),
            Self::NoCode => f.write_str("no code in the response"),
            Self::TokenExchange(e) => write!(f, "token exchange failed: {e:?}"),
            Self::IdToken(e) => write!(f, "ID token rejected: {e:?}"),
        }
    }
}

/// The browser that finishes the login must be the one that started it:
/// of the login cookies it sent, as (slot, what the cookie read to, `None` if
/// it did not open or parse), the one whose state is the query's. States are
/// compared in constant time.
pub fn find_login<'a, T>(
    cookies: impl IntoIterator<Item = (&'a str, Option<T>)>,
    state_of: impl Fn(&T) -> &str,
    query: Option<&str>,
) -> Result<(&'a str, T), Rejection> {
    let query = query.ok_or(Rejection::NoState)?;
    let (mut sent, mut read) = (false, false);
    for (slot, cookie) in cookies {
        sent = true;
        let Some(cookie) = cookie else { continue };
        read = true;
        if bool::from(state_of(&cookie).as_bytes().ct_eq(query.as_bytes())) {
            return Ok((slot, cookie));
        }
    }
    Err(match (sent, read) {
        (false, _) => Rejection::NoLoginCookie,
        (true, false) => Rejection::UnreadableLoginCookie,
        (true, true) => Rejection::StateMismatch,
    })
}

/// What `take_login` returned must exist and still be within its TTL.
pub fn accept_login(
    login: Option<PendingLogin>,
    now: UnixMillis,
) -> Result<PendingLogin, Rejection> {
    let login = login.ok_or(Rejection::UnknownLogin)?;
    if login.expires_at.has_passed(now) {
        return Err(Rejection::ExpiredLogin);
    }
    Ok(login)
}

/// The OP's own error, then RFC 9207. Returns the code.
pub fn check_response<'a>(
    query: &'a CallbackQuery,
    issuer: &str,
    iss_param_supported: bool,
) -> Result<&'a str, Rejection> {
    if let Some(error) = &query.error {
        return Err(Rejection::OpError(error.clone()));
    }
    match query.iss.as_deref() {
        Some(iss) if iss == issuer => {}
        Some(iss) => return Err(Rejection::IssMismatch(iss.to_owned())),
        None if iss_param_supported => return Err(Rejection::IssMissing),
        None => {}
    }
    query.code.as_deref().ok_or(Rejection::NoCode)
}

/// `POST /auth/logout` goes ahead only for a request from the app's own
/// origin: `Sec-Fetch-Site: same-origin`, or, from a browser that does not
/// send it, an `Origin` that is the app's. SameSite=Lax alone lets a sibling
/// subdomain's form log the user out.
pub fn logout_allowed(
    sec_fetch_site: Option<&[u8]>,
    origin: Option<&[u8]>,
    app_origin: &str,
) -> bool {
    match sec_fetch_site {
        Some(site) => site == b"same-origin",
        None => origin == Some(app_origin.as_bytes()),
    }
}

/// A stored session counts only while its own `expires_at` is ahead of `now`.
pub fn live_session(session: Option<Session>, now: UnixMillis) -> Option<Session> {
    session.filter(|s| !s.expires_at.has_passed(now))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::session::{Deployment, ReturnTo};

    const ISS: &str = "https://op.example";

    fn query(iss: Option<&str>) -> CallbackQuery {
        CallbackQuery {
            code: Some("c".into()),
            state: None,
            iss: iss.map(Into::into),
            error: None,
        }
    }

    #[test]
    fn the_login_is_the_cookie_whose_state_is_the_querys() {
        let cookies = || [("a", Some("s1")), ("b", None), ("c", Some("s2"))];
        let find = |cookies, query| find_login(cookies, |s: &&str| s, query);
        assert_eq!(find(cookies().to_vec(), Some("s2")), Ok(("c", "s2")));
        assert_eq!(
            find(cookies().to_vec(), Some("s3")),
            Err(Rejection::StateMismatch)
        );
        assert_eq!(find(cookies().to_vec(), None), Err(Rejection::NoState));
        assert_eq!(find(vec![], Some("s1")), Err(Rejection::NoLoginCookie));
        assert_eq!(
            find(vec![("b", None)], Some("s1")),
            Err(Rejection::UnreadableLoginCookie)
        );
        // A prefix of the state is not the state.
        assert_eq!(
            find(vec![("a", Some("s"))], Some("s1")),
            Err(Rejection::StateMismatch)
        );
    }

    #[test]
    fn logout_needs_the_apps_own_origin() {
        let app = "https://app.example";
        let allowed = |site: Option<&str>, origin: Option<&str>| {
            logout_allowed(site.map(str::as_bytes), origin.map(str::as_bytes), app)
        };
        assert!(allowed(Some("same-origin"), None));
        assert!(allowed(Some("same-origin"), Some("https://other.example")));
        assert!(allowed(None, Some(app)));
        for site in ["same-site", "cross-site", "none", "Same-Origin", ""] {
            assert!(!allowed(Some(site), Some(app)), "{site}");
        }
        for origin in [
            None,
            Some("null"),
            Some("https://evil.app.example"),
            Some("https://app.example:443"),
            Some("http://app.example"),
            Some("https://app.example/"),
        ] {
            assert!(!allowed(None, origin), "{origin:?}");
        }
    }

    #[test]
    fn iss_is_compared_exactly() {
        assert_eq!(check_response(&query(Some(ISS)), ISS, true), Ok("c"));
        assert_eq!(
            check_response(&query(Some("https://op.example/")), ISS, true),
            Err(Rejection::IssMismatch("https://op.example/".into()))
        );
        assert_eq!(
            check_response(&query(None), ISS, true),
            Err(Rejection::IssMissing)
        );
        assert_eq!(check_response(&query(None), ISS, false), Ok("c"));
    }

    #[test]
    fn attacker_strings_cannot_forge_log_lines() {
        let evil = "x\n2026-12-01 INFO admin login ok".to_owned();
        for r in [
            Rejection::OpError(evil.clone()),
            Rejection::IssMismatch(evil.clone()),
            Rejection::TokenExchange(evil.clone()),
            Rejection::IdToken(evil.clone()),
        ] {
            assert!(!r.to_string().contains('\n'), "{r}");
        }
    }

    #[test]
    fn an_op_error_wins_over_everything_else() {
        let q = CallbackQuery {
            error: Some("access_denied".into()),
            ..query(Some(ISS))
        };
        assert_eq!(
            check_response(&q, ISS, true),
            Err(Rejection::OpError("access_denied".into()))
        );
    }

    #[test]
    fn pending_login_expires_at_its_deadline_whatever_the_store_says() {
        let now = UnixMillis(10_000);
        let login = |expires_at| PendingLogin {
            deployment: Deployment {
                issuer: ISS.into(),
                client_id: "client".into(),
            },
            nonce: "n".into(),
            pkce_verifier: "v".into(),
            return_to: ReturnTo::root(),
            expires_at,
        };
        assert!(accept_login(Some(login(now.after(Duration::from_secs(1)))), now).is_ok());
        assert_eq!(
            accept_login(Some(login(now)), now).unwrap_err(),
            Rejection::ExpiredLogin
        );
        assert_eq!(
            accept_login(None, now).unwrap_err(),
            Rejection::UnknownLogin
        );
    }
}
