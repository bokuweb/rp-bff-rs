//! The login decisions, free of HTTP and of any framework.

use std::{fmt, time::Duration};

use serde::Deserialize;
use subtle::ConstantTimeEq;

use crate::{
    reauth::{Prompt, Reauth},
    session::{PendingLogin, Session, UnixMillis},
};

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
    AuthTimeMissing,
    AuthTimeInTheFuture,
    AuthTimeBeforeLogin,
    AuthTimeTooOld,
}

impl fmt::Display for Rejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoLoginCookie => f.write_str("no login cookie"),
            Self::UnreadableLoginCookie => f.write_str(
                "the login cookie does not read (tampered, copied, or sealed with a retired key)",
            ),
            Self::NoState => f.write_str("no state in the response"),
            Self::StateMismatch => f.write_str("state does not match the login cookie"),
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
            Self::AuthTimeMissing => f.write_str(
                "the login asked for prompt=login or max_age, but the ID token has no auth_time",
            ),
            Self::AuthTimeInTheFuture => f.write_str("auth_time is in the future"),
            Self::AuthTimeBeforeLogin => {
                f.write_str("prompt=login was asked, but auth_time is from before the login began")
            }
            Self::AuthTimeTooOld => f.write_str("auth_time is older than the max_age asked for"),
        }
    }
}

/// The browser that finishes the login must be the one that started it: the
/// login cookie the query's state names, as what it read to (`None` if it did
/// not open or parse), must hold that state. Compared in constant time.
pub fn match_login<T>(
    cookie: Option<Option<T>>,
    state_of: impl Fn(&T) -> &str,
    query: Option<&str>,
) -> Result<T, Rejection> {
    let query = query.ok_or(Rejection::NoState)?;
    let cookie = cookie
        .ok_or(Rejection::NoLoginCookie)?
        .ok_or(Rejection::UnreadableLoginCookie)?;
    if !bool::from(state_of(&cookie).as_bytes().ct_eq(query.as_bytes())) {
        return Err(Rejection::StateMismatch);
    }
    Ok(cookie)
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

/// How far apart the OP's clock and ours may be before a login is refused
/// for it. Clocks kept by NTP differ by well under a second; a few seconds is
/// a misconfigured VM. 30 seconds covers both, and is also what the
/// `prompt=login` check gives away: an `auth_time` from at most this long
/// before the login began is taken as made after it. Small beside any
/// `max_age` worth asking for, and the app can still read `auth_time` from the
/// session and demand more.
pub const AUTH_TIME_SKEW: Duration = Duration::from_secs(30);

/// OIDC Core 3.1.3.7 step 13: when the login asked for `prompt=login` or a
/// `max_age`, the ID token must carry an `auth_time` that shows the user
/// authenticated as asked.
/// - Always: an `auth_time`, if present, is not after `now` by more than the
///   skew (a claim from the future proves nothing about freshness).
/// - Either asked for: `auth_time` is present.
/// - `prompt=login`: `auth_time >= started_at - skew`, the user authenticated
///   after this login began.
/// - `max_age`: `auth_time + max_age >= now - skew`. `now` is the callback's,
///   so the time the user spent at the OP after authenticating counts.
///
/// All arithmetic saturates, so an `auth_time` near `u64::MAX` is a
/// future claim, never a wrapped one.
pub fn check_auth_time(
    requested: &Reauth,
    auth_time: Option<UnixMillis>,
    started_at: UnixMillis,
    now: UnixMillis,
) -> Result<(), Rejection> {
    // Checked for every login: the app reads `auth_time` from the session
    // to judge how recent a login is, and a future one would look new.
    if auth_time.is_some_and(|t| t > now.after(AUTH_TIME_SKEW)) {
        return Err(Rejection::AuthTimeInTheFuture);
    }
    if !requested.needs_auth_time() {
        return Ok(());
    }
    let auth_time = auth_time.ok_or(Rejection::AuthTimeMissing)?;
    if requested.prompt == Some(Prompt::Login) && auth_time < started_at.before(AUTH_TIME_SKEW) {
        return Err(Rejection::AuthTimeBeforeLogin);
    }
    if let Some(max_age) = requested.max_age {
        let max_age = Duration::from_secs(max_age.secs().into());
        if auth_time.after(max_age) < now.before(AUTH_TIME_SKEW) {
            return Err(Rejection::AuthTimeTooOld);
        }
    }
    Ok(())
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
    fn the_login_cookie_must_hold_the_querys_state() {
        let check = |cookie, query| match_login(cookie, |s: &&str| s, query);
        assert_eq!(check(Some(Some("s1")), Some("s1")), Ok("s1"));
        assert_eq!(
            check(Some(Some("s2")), Some("s1")),
            Err(Rejection::StateMismatch)
        );
        assert_eq!(check(Some(Some("s1")), None), Err(Rejection::NoState));
        assert_eq!(check(None, Some("s1")), Err(Rejection::NoLoginCookie));
        assert_eq!(
            check(Some(None), Some("s1")),
            Err(Rejection::UnreadableLoginCookie)
        );
        // A prefix of the state is not the state.
        assert_eq!(
            check(Some(Some("s")), Some("s1")),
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
            reauth: Reauth::default(),
            started_at: UnixMillis(0),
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

    mod auth_time {
        use super::*;
        use crate::reauth::MaxAge;

        const SKEW_MS: u64 = 30_000;
        const NOW: u64 = 10_000_000_000;
        const STARTED: u64 = NOW - 5_000;

        fn ask(prompt: Option<&str>, max_age: Option<&str>) -> Reauth {
            Reauth::parse(prompt, max_age)
        }

        fn check(
            requested: &Reauth,
            auth_time: Option<u64>,
            started_at: u64,
            now: u64,
        ) -> Result<(), Rejection> {
            check_auth_time(
                requested,
                auth_time.map(UnixMillis),
                UnixMillis(started_at),
                UnixMillis(now),
            )
        }

        #[test]
        fn the_skew_is_the_documented_30_seconds() {
            assert_eq!(AUTH_TIME_SKEW.as_millis() as u64, SKEW_MS);
        }

        #[test]
        fn a_login_that_asked_for_nothing_accepts_any_past_auth_time_or_none() {
            let nothing = Reauth::default();
            for at in [None, Some(0), Some(NOW), Some(NOW + SKEW_MS)] {
                assert_eq!(check(&nothing, at, STARTED, NOW), Ok(()), "{at:?}");
            }
            assert_eq!(
                check(&nothing, Some(u64::MAX), STARTED, NOW),
                Err(Rejection::AuthTimeInTheFuture)
            );
            let consent = ask(Some("consent"), None);
            assert_eq!(check(&consent, None, STARTED, NOW), Ok(()));
            let select = ask(Some("select_account"), None);
            assert_eq!(check(&select, Some(0), STARTED, NOW), Ok(()));
        }

        #[test]
        fn max_age_or_prompt_login_without_auth_time_is_refused() {
            for r in [
                ask(None, Some("300")),
                ask(None, Some("0")),
                ask(Some("login"), None),
                ask(Some("consent"), Some("300")),
            ] {
                assert_eq!(
                    check(&r, None, STARTED, NOW),
                    Err(Rejection::AuthTimeMissing),
                    "{r:?}"
                );
            }
        }

        #[test]
        fn max_age_allows_exactly_max_age_plus_the_skew() {
            let r = ask(None, Some("300"));
            let edge = NOW - 300_000 - SKEW_MS;
            assert_eq!(check(&r, Some(edge), STARTED, NOW), Ok(()));
            assert_eq!(
                check(&r, Some(edge - 1), STARTED, NOW),
                Err(Rejection::AuthTimeTooOld)
            );
            assert_eq!(check(&r, Some(NOW), STARTED, NOW), Ok(()));
        }

        #[test]
        fn max_age_counts_from_the_callback_not_from_the_login_start() {
            let r = ask(None, Some("300"));
            // 10 minutes into the flow, authenticated at its start.
            let started = NOW - 600_000;
            assert_eq!(
                check(&r, Some(started), started, NOW),
                Err(Rejection::AuthTimeTooOld)
            );
        }

        #[test]
        fn max_age_zero_allows_only_the_skew() {
            let r = ask(None, Some("0"));
            assert_eq!(check(&r, Some(NOW - SKEW_MS), STARTED, NOW), Ok(()));
            assert_eq!(
                check(&r, Some(NOW - SKEW_MS - 1), STARTED, NOW),
                Err(Rejection::AuthTimeTooOld)
            );
        }

        #[test]
        fn prompt_login_allows_an_auth_time_at_most_the_skew_before_the_start() {
            let r = ask(Some("login"), None);
            let edge = STARTED - SKEW_MS;
            assert_eq!(check(&r, Some(edge), STARTED, NOW), Ok(()));
            assert_eq!(
                check(&r, Some(edge - 1), STARTED, NOW),
                Err(Rejection::AuthTimeBeforeLogin)
            );
            assert_eq!(check(&r, Some(STARTED), STARTED, NOW), Ok(()));
            assert_eq!(check(&r, Some(NOW), STARTED, NOW), Ok(()));
        }

        #[test]
        fn prompt_login_is_not_a_max_age_check() {
            // Authenticated after the start; the flow then took an hour.
            let r = ask(Some("login"), None);
            let now = STARTED + 3_600_000;
            assert_eq!(check(&r, Some(STARTED + 1), STARTED, now), Ok(()));
        }

        #[test]
        fn both_asked_for_both_must_hold() {
            let r = ask(Some("login"), Some("300"));
            let ok = NOW - 1_000;
            assert_eq!(check(&r, Some(ok), STARTED, NOW), Ok(()));
            // Fine for max_age, from before the login began.
            assert_eq!(
                check(&r, Some(STARTED - SKEW_MS - 1), STARTED, NOW),
                Err(Rejection::AuthTimeBeforeLogin)
            );
            // After the start, but the flow outlived max_age.
            let late = NOW + 400_000;
            assert_eq!(
                check(&r, Some(STARTED + 1), STARTED, late),
                Err(Rejection::AuthTimeTooOld)
            );
        }

        #[test]
        fn an_auth_time_from_the_future_is_refused_whatever_was_asked() {
            for r in [
                ask(None, None),
                ask(Some("consent"), None),
                ask(None, Some("300")),
                ask(Some("login"), None),
            ] {
                assert_eq!(check(&r, Some(NOW + SKEW_MS), STARTED, NOW), Ok(()));
                assert_eq!(
                    check(&r, Some(NOW + SKEW_MS + 1), STARTED, NOW),
                    Err(Rejection::AuthTimeInTheFuture)
                );
            }
        }

        #[test]
        fn nothing_wraps_at_the_ends_of_u64() {
            let cap = MaxAge::CAP_SECS.to_string();
            for r in [
                ask(None, Some(&cap)),
                ask(Some("login"), Some(&cap)),
                ask(Some("login"), None),
            ] {
                // From the end of time.
                assert_eq!(
                    check(&r, Some(u64::MAX), STARTED, NOW),
                    Err(Rejection::AuthTimeInTheFuture),
                    "{r:?}"
                );
                assert_eq!(
                    check(&r, Some(u64::MAX - 1), u64::MAX, u64::MAX),
                    Ok(()),
                    "{r:?}: the clocks themselves are near the end"
                );
                assert_eq!(
                    check(&r, Some(u64::MAX), u64::MAX, u64::MAX),
                    Ok(()),
                    "{r:?}"
                );
                // And from the start of it.
                let far = 2_000_000_000_000;
                assert!(check(&r, Some(0), far - 5_000, far).is_err(), "{r:?}");
                assert_eq!(check(&r, Some(0), 0, 0), Ok(()), "{r:?}");
            }
            // Clocks earlier than the skew do not underflow.
            let r = ask(None, Some("0"));
            assert_eq!(check(&r, Some(0), 0, 10), Ok(()));
            assert_eq!(check(&r, Some(0), 0, 0), Ok(()));
        }

        #[test]
        fn max_age_at_the_cap_still_rejects_a_login_older_than_it() {
            let cap_ms = u64::from(MaxAge::CAP_SECS) * 1000;
            let r = ask(None, Some(&MaxAge::CAP_SECS.to_string()));
            let now = cap_ms * 3;
            assert_eq!(check(&r, Some(now - cap_ms - SKEW_MS), now, now), Ok(()));
            assert_eq!(
                check(&r, Some(now - cap_ms - SKEW_MS - 1), now, now),
                Err(Rejection::AuthTimeTooOld)
            );
        }

        #[test]
        fn the_reasons_are_log_safe() {
            for r in [
                Rejection::AuthTimeMissing,
                Rejection::AuthTimeInTheFuture,
                Rejection::AuthTimeBeforeLogin,
                Rejection::AuthTimeTooOld,
            ] {
                assert!(!r.to_string().contains('\n'), "{r}");
            }
        }
    }
}
