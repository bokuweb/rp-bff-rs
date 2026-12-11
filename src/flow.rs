//! The login decisions, free of HTTP and of any framework.

use std::{fmt, time::Duration};

use serde::Deserialize;
use subtle::ConstantTimeEq;

use crate::{
    reauth::{Prompt, Reauth},
    session::{Deployment, LogoutKey, LogoutKind, LogoutMarker, PendingLogin, Session, UnixMillis},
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

/// OIDC Core 3.1.3.7 steps 4 and 5, which `openidconnect` leaves out: `azp`,
/// when present, must be this client, and must be present when `aud` has
/// several values. Extra audiences are refused before this (none is trusted).
pub fn azp_ok(audiences: &[&str], azp: Option<&str>, client_id: &str) -> bool {
    match azp {
        Some(azp) => azp == client_id,
        None => audiences.len() <= 1,
    }
}

/// The event a Back-Channel Logout token carries in `events`.
pub const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// What a Back-Channel Logout token asks to end.
/// - With a `sid`: the one OP session it names (§2.7 asks to locate "the
///   session(s) identified by the iss and sub Claims and/or the sid Claim").
///   The user's sessions with another `op_sid` stay: the OP still holds them.
///   When the token names the user too, that user's sessions with no `op_sid`
///   end as well: which OP session each belongs to is unknown, so it may be
///   this one.
/// - With only a `sub`: every session of that user.
#[derive(Debug, PartialEq, Eq)]
pub enum LogoutTarget {
    Sid { sid: String, sub: Option<String> },
    Sub(String),
}

impl LogoutTarget {
    /// The markers to write, one key each.
    pub fn keys(&self, deployment: &Deployment) -> Vec<LogoutKey> {
        match self {
            Self::Sid { sid, sub } => {
                let without_sid = sub
                    .as_deref()
                    .map(|sub| LogoutKey::of(deployment, LogoutKind::SubWithoutSid, sub));
                [LogoutKey::of(deployment, LogoutKind::Sid, sid)]
                    .into_iter()
                    .chain(without_sid)
                    .collect()
            }
            Self::Sub(sub) => vec![LogoutKey::of(deployment, LogoutKind::Sub, sub)],
        }
    }
}

/// Why a logout token was refused. The OP gets the same 400 whatever it was;
/// this is for the log, and holds nothing the sender chose.
#[derive(Debug, PartialEq, Eq)]
pub enum LogoutRejection {
    Typ,
    NotAnObject,
    Iss,
    Aud,
    Azp,
    Iat,
    Exp,
    Expired,
    Sub,
    Sid,
    NoSubOrSid,
    Events,
    Event,
    Nonce,
}

impl fmt::Display for LogoutRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Typ => "the JOSE typ is not a logout token's or a plain JWT's",
            Self::NotAnObject => "the claims are not a JSON object",
            Self::Iss => "iss is missing or is not the issuer",
            Self::Aud => "aud is missing, is not a string or strings, or names another audience",
            Self::Azp => "azp is not this client, or is missing while aud has several values",
            Self::Iat => "iat is missing or is not a time",
            Self::Exp => "exp is missing or is not a time",
            Self::Expired => "the token has expired",
            Self::Sub => "sub is present but is not a non-empty string",
            Self::Sid => "sid is present but is not a non-empty string",
            Self::NoSubOrSid => "the token has neither sub nor sid",
            Self::Events => "events is missing or is not an object",
            Self::Event => "events has no backchannel-logout member, or its value is not an object",
            Self::Nonce => "a logout token must not carry a nonce",
        })
    }
}

/// `typ` is optional, and a logout token should say `logout+jwt` (RFC 8725
/// 3.11), but §4.1 warns that requiring it breaks most deployments, so a plain
/// `JWT` passes too. A media type compares without regard to case and may leave
/// off `application/` (RFC 7515 4.1.9). Any other type is another kind of
/// token.
fn logout_typ_allowed(typ: &str) -> bool {
    let typ = typ.to_ascii_lowercase();
    matches!(
        typ.strip_prefix("application/").unwrap_or(&typ),
        "logout+jwt" | "jwt"
    )
}

/// A JWT `NumericDate` as milliseconds. Fractions are fine; a negative,
/// non-finite or non-number value is not a time.
fn numeric_date_millis(value: Option<&serde_json::Value>) -> Option<UnixMillis> {
    let secs = value?.as_f64()?;
    (secs.is_finite() && secs >= 0.0).then_some(UnixMillis((secs * 1000.0) as u64))
}

/// A claim that is absent or a non-empty string. `Err` when it is present and
/// anything else: the token is malformed, not merely lacking it.
fn optional_id<'a>(
    claims: &'a serde_json::Map<String, serde_json::Value>,
    name: &str,
) -> Result<Option<&'a str>, ()> {
    match claims.get(name) {
        None => Ok(None),
        Some(serde_json::Value::String(s)) if !s.is_empty() => Ok(Some(s)),
        Some(_) => Err(()),
    }
}

/// Back-Channel Logout 1.0 §2.6, after the signature: the rules on a token's
/// header `typ` and claims. `claims` is whatever JSON the signed payload held.
/// - `typ`: absent, or a logout token's or a plain JWT's.
/// - `iss`: exactly the issuer. `aud`: this client and nobody else (as for ID
///   tokens, no other audience is trusted), with `azp` as for ID tokens.
/// - `iat` and `exp`: present times, and `exp` not passed (the ID token rule:
///   expired from the instant it is reached).
/// - `sub` and/or `sid`: at least one, each a non-empty string when present.
/// - `events`: an object whose backchannel-logout member is an object.
/// - `nonce`: absent, even as `null`.
///
/// Claims it does not know are ignored (§2.4).
pub fn check_logout_token(
    typ: Option<&str>,
    claims: &serde_json::Value,
    issuer: &str,
    client_id: &str,
    now: UnixMillis,
) -> Result<LogoutTarget, LogoutRejection> {
    use LogoutRejection as R;
    use serde_json::Value;

    if typ.is_some_and(|typ| !logout_typ_allowed(typ)) {
        return Err(R::Typ);
    }
    let claims = claims.as_object().ok_or(R::NotAnObject)?;

    if claims.get("iss").and_then(Value::as_str) != Some(issuer) {
        return Err(R::Iss);
    }

    let audiences: Vec<&str> = match claims.get("aud") {
        Some(Value::String(aud)) => vec![aud],
        Some(Value::Array(list)) => list
            .iter()
            .map(Value::as_str)
            .collect::<Option<_>>()
            .ok_or(R::Aud)?,
        _ => return Err(R::Aud),
    };
    if audiences.is_empty() || audiences.iter().any(|aud| *aud != client_id) {
        return Err(R::Aud);
    }
    let azp = match claims.get("azp") {
        None => None,
        Some(Value::String(azp)) => Some(azp.as_str()),
        Some(_) => return Err(R::Azp),
    };
    if !azp_ok(&audiences, azp, client_id) {
        return Err(R::Azp);
    }

    numeric_date_millis(claims.get("iat")).ok_or(R::Iat)?;
    let exp = numeric_date_millis(claims.get("exp")).ok_or(R::Exp)?;
    if exp.has_passed(now) {
        return Err(R::Expired);
    }

    let sub = optional_id(claims, "sub").map_err(|()| R::Sub)?;
    let sid = optional_id(claims, "sid").map_err(|()| R::Sid)?;
    let target = match (sid, sub) {
        (Some(sid), sub) => LogoutTarget::Sid {
            sid: sid.to_owned(),
            sub: sub.map(str::to_owned),
        },
        (None, Some(sub)) => LogoutTarget::Sub(sub.to_owned()),
        (None, None) => return Err(R::NoSubOrSid),
    };

    let events = claims
        .get("events")
        .and_then(Value::as_object)
        .ok_or(R::Events)?;
    if !events
        .get(BACKCHANNEL_LOGOUT_EVENT)
        .is_some_and(Value::is_object)
    {
        return Err(R::Event);
    }
    if claims.contains_key("nonce") {
        return Err(R::Nonce);
    }
    Ok(target)
}

/// The markers that bear on one session, `None` for one that is not there:
/// the one for its `sub`, and either the one for its OP `sid` (when it has
/// one) or the one for its user's sessions without an `op_sid` (when not).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionMarkers {
    pub sid: Option<LogoutMarker>,
    pub sub: Option<LogoutMarker>,
    pub sub_without_sid: Option<LogoutMarker>,
}

/// The keys to read for a session: `[sid, sub]` when it has an `op_sid`,
/// `[sub, sub without sid]` when not. The order [`SessionMarkers::from_found`]
/// reads them back in.
pub fn marker_keys(session: &Session) -> Vec<LogoutKey> {
    let key = |kind, value: &str| LogoutKey::of(&session.deployment, kind, value);
    let sub = key(LogoutKind::Sub, &session.sub);
    match &session.op_sid {
        Some(sid) => vec![key(LogoutKind::Sid, sid), sub],
        None => vec![sub, key(LogoutKind::SubWithoutSid, &session.sub)],
    }
}

impl SessionMarkers {
    /// What `get_logouts` returned for [`marker_keys`] of `session`. `None`
    /// when the store answered with another number of entries than keys: a
    /// short answer is not "no markers".
    pub fn from_found(session: &Session, found: &[Option<LogoutMarker>]) -> Option<Self> {
        match (session.op_sid.is_some(), found) {
            (true, [sid, sub]) => Some(Self {
                sid: *sid,
                sub: *sub,
                sub_without_sid: None,
            }),
            (false, [sub, sub_without_sid]) => Some(Self {
                sid: None,
                sub: *sub,
                sub_without_sid: *sub_without_sid,
            }),
            _ => None,
        }
    }
}

/// Whether the OP has ended this session (Back-Channel Logout §2.7).
/// - A `sid` marker ends the session whose `op_sid` it names, whenever the
///   session was made.
/// - A `sub` marker ends the user's sessions whose login started no later than
///   it said. A login after the OP logged the user out starts a session it
///   does not touch. A session with no `created_at` (the epoch) is older than
///   any marker.
/// - A `sub` marker for sessions without a `sid` does the same, to the user's
///   sessions that have no `op_sid` only.
/// - A marker past its `expires_at` says nothing: every session it could end
///   has expired too.
pub fn session_ended(session: &Session, markers: &SessionMarkers, now: UnixMillis) -> bool {
    let current = |m: Option<LogoutMarker>| m.filter(|m| !m.expires_at.has_passed(now));
    let no_later =
        |m: Option<LogoutMarker>| current(m).is_some_and(|m| m.logged_out_at >= session.created_at);
    let (by_sid, by_sub_without_sid) = match session.op_sid {
        Some(_) => (current(markers.sid).is_some(), false),
        None => (false, no_later(markers.sub_without_sid)),
    };
    by_sid || no_later(markers.sub) || by_sub_without_sid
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

/// A stored session counts only while its own `expires_at` is ahead of `now`,
/// and while less than the reader's `session_ttl` has passed since its login
/// started (`created_at`). The second bound is what a logout marker relies on:
/// a marker lives `session_ttl` past the logout, so every session it ends must
/// be over by then, even one made by an instance with a longer `session_ttl`.
/// A session with no `created_at` (the epoch, stored by a version that did not
/// keep it) has only its own expiry.
pub fn live_session(
    session: Option<Session>,
    now: UnixMillis,
    session_ttl: Duration,
) -> Option<Session> {
    session.filter(|s| {
        let capped =
            s.created_at != UnixMillis(0) && s.created_at.after(session_ttl).has_passed(now);
        !s.expires_at.has_passed(now) && !capped
    })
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

    // Back-Channel Logout tokens. One test per rule of §2.6, each changing one
    // thing in a token that is otherwise accepted.

    const CLIENT: &str = "client";
    const NOW: UnixMillis = UnixMillis(1_700_000_000_000);

    fn logout_claims() -> serde_json::Value {
        serde_json::json!({
            "iss": ISS,
            "aud": CLIENT,
            "iat": 1_700_000_000,
            "exp": 1_700_000_120,
            "jti": "j1",
            "sub": "user-1",
            "sid": "sid-1",
            "events": { BACKCHANNEL_LOGOUT_EVENT: {} },
        })
    }

    /// The default claims with each `(name, value)` set, or removed for `null`.
    fn logout_with(changes: &[(&str, serde_json::Value)]) -> serde_json::Value {
        let mut claims = logout_claims();
        for (name, value) in changes {
            if value.is_null() {
                claims.as_object_mut().unwrap().remove(*name);
            } else {
                claims[*name] = value.clone();
            }
        }
        claims
    }

    fn check_logout(
        typ: Option<&str>,
        claims: &serde_json::Value,
    ) -> Result<LogoutTarget, LogoutRejection> {
        check_logout_token(typ, claims, ISS, CLIENT, NOW)
    }

    /// What the default claims ask to end: `sid-1`, and user-1's sessions
    /// without a sid.
    fn sid_1_of_user_1() -> LogoutTarget {
        LogoutTarget::Sid {
            sid: "sid-1".into(),
            sub: Some("user-1".into()),
        }
    }

    fn refuses(changes: &[(&str, serde_json::Value)], why: LogoutRejection) {
        assert_eq!(
            check_logout(None, &logout_with(changes)),
            Err(why),
            "{changes:?}"
        );
    }

    #[test]
    fn a_logout_token_that_meets_every_rule_is_accepted() {
        assert_eq!(
            check_logout(Some("logout+jwt"), &logout_claims()),
            Ok(sid_1_of_user_1())
        );
    }

    #[test]
    fn a_logout_token_with_only_a_sub_ends_that_users_sessions() {
        let claims = logout_with(&[("sid", serde_json::Value::Null)]);
        assert_eq!(
            check_logout(None, &claims),
            Ok(LogoutTarget::Sub("user-1".into()))
        );
    }

    #[test]
    fn a_logout_token_with_only_a_sid_ends_that_session() {
        let claims = logout_with(&[("sub", serde_json::Value::Null)]);
        assert_eq!(
            check_logout(None, &claims),
            Ok(LogoutTarget::Sid {
                sid: "sid-1".into(),
                sub: None
            })
        );
    }

    #[test]
    fn a_logout_token_with_a_sub_and_a_sid_ends_that_session_and_the_users_sessions_without_a_sid()
    {
        assert_eq!(check_logout(None, &logout_claims()), Ok(sid_1_of_user_1()));
        let dep = Deployment {
            issuer: ISS.into(),
            client_id: CLIENT.into(),
        };
        assert_eq!(
            sid_1_of_user_1().keys(&dep),
            [
                LogoutKey::of(&dep, LogoutKind::Sid, "sid-1"),
                LogoutKey::of(&dep, LogoutKind::SubWithoutSid, "user-1"),
            ]
        );
        assert_eq!(
            LogoutTarget::Sub("user-1".into()).keys(&dep),
            [LogoutKey::of(&dep, LogoutKind::Sub, "user-1")]
        );
    }

    #[test]
    fn a_logout_token_claim_it_does_not_know_is_ignored() {
        let claims = logout_with(&[
            ("jti", serde_json::Value::Null),
            ("x-extra", serde_json::json!({"deep": [1, null]})),
            (
                "events",
                serde_json::json!({
                    BACKCHANNEL_LOGOUT_EVENT: {"more": true},
                    "http://schemas.example/other": [],
                }),
            ),
        ]);
        assert_eq!(check_logout(None, &claims), Ok(sid_1_of_user_1()));
    }

    #[test]
    fn a_logout_token_typ_is_absent_or_a_logout_or_plain_jwt_type() {
        for typ in [
            None,
            Some("logout+jwt"),
            Some("LOGOUT+JWT"),
            Some("application/logout+jwt"),
            Some("Application/Logout+JWT"),
            Some("JWT"),
            Some("jwt"),
            Some("application/jwt"),
        ] {
            assert!(check_logout(typ, &logout_claims()).is_ok(), "{typ:?}");
        }
        for typ in [
            "at+jwt",
            "application/at+jwt",
            "secevent+jwt",
            "JOSE",
            "",
            " JWT",
            "JWT ",
            "logout+jwt;x=1",
            "application/application/jwt",
            "text/jwt",
        ] {
            assert_eq!(
                check_logout(Some(typ), &logout_claims()),
                Err(LogoutRejection::Typ),
                "{typ:?}"
            );
        }
    }

    #[test]
    fn a_logout_token_that_is_not_a_json_object_is_refused() {
        for claims in [
            serde_json::json!(null),
            serde_json::json!([]),
            serde_json::json!("x"),
            serde_json::json!(1),
        ] {
            assert_eq!(
                check_logout(None, &claims),
                Err(LogoutRejection::NotAnObject)
            );
        }
    }

    #[test]
    fn a_logout_token_iss_must_be_the_issuer_exactly() {
        use serde_json::{Value::Null, json};
        for iss in [
            json!("https://op.example/"),
            json!("https://OP.example"),
            json!("https://evil.example"),
            json!(""),
            json!(5),
            json!([ISS]),
            Null,
        ] {
            refuses(&[("iss", iss)], LogoutRejection::Iss);
        }
    }

    #[test]
    fn a_logout_token_aud_must_be_this_client_and_nobody_else() {
        use serde_json::{Value::Null, json};
        for aud in [
            json!("another-client"),
            json!([]),
            json!([CLIENT, "another-client"]),
            json!(["another-client"]),
            json!(5),
            json!([5]),
            Null,
        ] {
            refuses(&[("aud", aud)], LogoutRejection::Aud);
        }
        assert!(check_logout(None, &logout_with(&[("aud", serde_json::json!([CLIENT]))])).is_ok());
    }

    #[test]
    fn a_logout_token_azp_is_checked_as_for_an_id_token() {
        use serde_json::json;
        // Several audiences need an azp, even when they are all this client.
        refuses(&[("aud", json!([CLIENT, CLIENT]))], LogoutRejection::Azp);
        refuses(
            &[
                ("aud", json!([CLIENT, CLIENT])),
                ("azp", json!("another-client")),
            ],
            LogoutRejection::Azp,
        );
        // An azp that is not this client is wrong with one audience too,
        // whatever its type. A `null` is a claim that is present.
        for azp in [json!("another-client"), json!(""), json!(5), json!(null)] {
            let mut claims = logout_claims();
            claims["azp"] = azp.clone();
            assert_eq!(
                check_logout(None, &claims),
                Err(LogoutRejection::Azp),
                "{azp}"
            );
        }
        for claims in [
            logout_with(&[("azp", json!(CLIENT))]),
            logout_with(&[("aud", json!([CLIENT, CLIENT])), ("azp", json!(CLIENT))]),
        ] {
            assert!(check_logout(None, &claims).is_ok(), "{claims}");
        }
    }

    #[test]
    fn a_logout_token_needs_an_iat_that_is_a_time() {
        use serde_json::{Value::Null, json};
        for iat in [
            Null,
            json!("1700000000"),
            json!(-1),
            json!(true),
            json!([1]),
        ] {
            refuses(&[("iat", iat)], LogoutRejection::Iat);
        }
        for iat in [json!(0), json!(1_700_000_000.5), json!(4_000_000_000_u64)] {
            assert!(
                check_logout(None, &logout_with(&[("iat", iat.clone())])).is_ok(),
                "{iat}"
            );
        }
    }

    #[test]
    fn a_logout_token_needs_an_exp_that_is_a_time() {
        use serde_json::{Value::Null, json};
        for exp in [
            Null,
            json!("1700000120"),
            json!(-1),
            json!(false),
            json!({}),
        ] {
            refuses(&[("exp", exp)], LogoutRejection::Exp);
        }
    }

    #[test]
    fn a_logout_token_is_expired_from_the_instant_its_exp_is_reached() {
        use serde_json::json;
        // NOW is 1_700_000_000 s.
        refuses(&[("exp", json!(1_700_000_000))], LogoutRejection::Expired);
        refuses(&[("exp", json!(1_699_999_999))], LogoutRejection::Expired);
        refuses(&[("exp", json!(0))], LogoutRejection::Expired);
        for ok in [json!(1_700_000_001), json!(1_700_000_000.001)] {
            assert!(
                check_logout(None, &logout_with(&[("exp", ok.clone())])).is_ok(),
                "{ok}"
            );
        }
    }

    #[test]
    fn a_logout_token_needs_a_sub_or_a_sid() {
        use serde_json::Value::Null;
        refuses(&[("sub", Null), ("sid", Null)], LogoutRejection::NoSubOrSid);
    }

    #[test]
    fn a_sub_or_sid_that_is_present_must_be_a_non_empty_string() {
        use serde_json::{Value::Null, json};
        for bad in [json!(""), json!(5), json!(["u"]), json!({}), json!(true)] {
            refuses(&[("sub", bad.clone())], LogoutRejection::Sub);
            refuses(&[("sid", bad.clone())], LogoutRejection::Sid);
            // Not rescued by the other one being fine.
            refuses(
                &[("sub", bad.clone()), ("sid", json!("s"))],
                LogoutRejection::Sub,
            );
            refuses(&[("sid", bad), ("sub", Null)], LogoutRejection::Sid);
        }
    }

    #[test]
    fn a_logout_token_needs_the_backchannel_logout_event() {
        use serde_json::{Value::Null, json};
        for events in [Null, json!([]), json!("x"), json!(true), json!(5)] {
            refuses(&[("events", events)], LogoutRejection::Events);
        }
        for events in [
            json!({}),
            json!({"http://schemas.example/other": {}}),
            json!({"http://schemas.openid.net/event/backchannel-logout/": {}}),
            json!({BACKCHANNEL_LOGOUT_EVENT: null}),
            json!({BACKCHANNEL_LOGOUT_EVENT: true}),
            json!({BACKCHANNEL_LOGOUT_EVENT: []}),
            json!({BACKCHANNEL_LOGOUT_EVENT: "{}"}),
        ] {
            refuses(&[("events", events)], LogoutRejection::Event);
        }
    }

    #[test]
    fn a_logout_token_must_not_carry_a_nonce() {
        use serde_json::json;
        for nonce in [json!("n"), json!(""), json!(null), json!(1)] {
            let mut claims = logout_claims();
            claims["nonce"] = nonce.clone();
            assert_eq!(
                check_logout(None, &claims),
                Err(LogoutRejection::Nonce),
                "{nonce}"
            );
        }
    }

    #[test]
    fn rejection_reasons_hold_nothing_the_sender_chose() {
        let evil = "x\n2026-12-01 INFO admin login ok";
        let claims = logout_with(&[("iss", serde_json::json!(evil))]);
        let why = check_logout(Some(evil), &claims).unwrap_err().to_string();
        assert!(!why.contains(evil) && !why.contains('\n'), "{why}");
    }

    // Sessions and markers.

    fn session_at(created_at: u64, op_sid: Option<&str>) -> Session {
        Session {
            deployment: Deployment {
                issuer: ISS.into(),
                client_id: CLIENT.into(),
            },
            sub: "user-1".into(),
            claims: serde_json::json!({}),
            id_token: "t".into(),
            access_token: "a".into(),
            access_token_expires_at: None,
            expires_at: UnixMillis(u64::MAX),
            auth_time: None,
            op_sid: op_sid.map(Into::into),
            created_at: UnixMillis(created_at),
        }
    }

    fn marker_at(logged_out_at: u64, expires_at: u64) -> Option<LogoutMarker> {
        Some(LogoutMarker {
            logged_out_at: UnixMillis(logged_out_at),
            expires_at: UnixMillis(expires_at),
        })
    }

    const LATER: u64 = NOW.0 + 1_000_000;

    fn ended(session: &Session, sid: Option<LogoutMarker>, sub: Option<LogoutMarker>) -> bool {
        let markers = SessionMarkers {
            sid,
            sub,
            sub_without_sid: None,
        };
        session_ended(session, &markers, NOW)
    }

    fn ended_by_sub_without_sid(session: &Session, marker: Option<LogoutMarker>) -> bool {
        let markers = SessionMarkers {
            sub_without_sid: marker,
            ..SessionMarkers::default()
        };
        session_ended(session, &markers, NOW)
    }

    #[test]
    fn a_marker_for_sessions_without_a_sid_ends_those_made_no_later_than_it_says() {
        let marker = marker_at(1_000, LATER);
        assert!(ended_by_sub_without_sid(&session_at(999, None), marker));
        assert!(ended_by_sub_without_sid(&session_at(1_000, None), marker));
        assert!(!ended_by_sub_without_sid(&session_at(1_001, None), marker));
        assert!(ended_by_sub_without_sid(&session_at(0, None), marker));
        // A session with an op_sid is ended by its own sid only.
        assert!(!ended_by_sub_without_sid(
            &session_at(999, Some("s")),
            marker
        ));
        assert!(!ended_by_sub_without_sid(
            &session_at(999, None),
            marker_at(1_000, NOW.0)
        ));
    }

    #[test]
    fn a_sid_marker_ends_the_session_with_that_op_sid_whenever_it_was_made() {
        let marker = marker_at(1_000, LATER);
        assert!(ended(&session_at(500, Some("s")), marker, None));
        // Made after the marker: the sid is the OP session that ended.
        assert!(ended(&session_at(5_000, Some("s")), marker, None));
        // A session with no op_sid has nothing the marker could name.
        assert!(!ended(&session_at(500, None), marker, None));
    }

    #[test]
    fn a_sub_marker_ends_the_sessions_made_no_later_than_it_says() {
        let marker = marker_at(1_000, LATER);
        assert!(ended(&session_at(999, None), None, marker));
        assert!(ended(&session_at(1_000, None), None, marker));
        assert!(!ended(&session_at(1_001, None), None, marker));
        // The sid on the session makes no difference to a sub marker.
        assert!(ended(&session_at(999, Some("s")), None, marker));
        assert!(!ended(&session_at(1_001, Some("s")), None, marker));
    }

    #[test]
    fn a_session_stored_without_created_at_is_older_than_any_sub_marker() {
        assert!(ended(&session_at(0, None), None, marker_at(0, LATER)));
        assert!(ended(&session_at(0, None), None, marker_at(7, LATER)));
    }

    #[test]
    fn without_markers_a_session_is_not_ended() {
        assert!(!ended(&session_at(0, Some("s")), None, None));
    }

    #[test]
    fn a_marker_past_its_expiry_ends_nothing() {
        let expired = marker_at(1_000, NOW.0);
        assert!(!ended(&session_at(0, Some("s")), expired, expired));
        let live = marker_at(1_000, NOW.0 + 1);
        assert!(ended(&session_at(0, Some("s")), live, None));
        assert!(ended(&session_at(0, Some("s")), None, live));
    }

    #[test]
    fn a_session_lives_no_longer_than_the_readers_session_ttl_from_its_login() {
        const TTL: Duration = Duration::from_secs(10);
        // Its own expiry is far off: it was made with a longer session_ttl.
        let session = session_at(NOW.0, Some("s"));
        let live = |now: u64| live_session(Some(session.clone()), UnixMillis(now), TTL).is_some();
        assert!(live(NOW.0));
        assert!(live(NOW.0 + 9_999));
        assert!(!live(NOW.0 + 10_000));
        // And its own expiry still holds when it comes first.
        let shorter = Session {
            expires_at: UnixMillis(NOW.0 + 5_000),
            ..session.clone()
        };
        assert!(live_session(Some(shorter.clone()), UnixMillis(NOW.0 + 4_999), TTL).is_some());
        assert!(live_session(Some(shorter), UnixMillis(NOW.0 + 5_000), TTL).is_none());
    }

    #[test]
    fn a_session_stored_without_created_at_lives_until_its_own_expiry() {
        let session = Session {
            expires_at: UnixMillis(NOW.0),
            ..session_at(0, None)
        };
        let ttl = Duration::from_secs(1);
        assert!(live_session(Some(session.clone()), UnixMillis(NOW.0 - 1), ttl).is_some());
        assert!(live_session(Some(session), NOW, ttl).is_none());
    }

    #[test]
    fn markers_are_read_back_in_the_order_their_keys_were_asked_for() {
        let (sid, sub, other) = (
            marker_at(1, LATER),
            marker_at(2, LATER),
            marker_at(3, LATER),
        );
        let key = |kind, value| LogoutKey::of(&session_at(0, None).deployment, kind, value);
        let with_sid = session_at(0, Some("s"));
        assert_eq!(
            marker_keys(&with_sid),
            [key(LogoutKind::Sid, "s"), key(LogoutKind::Sub, "user-1")]
        );
        assert_eq!(
            SessionMarkers::from_found(&with_sid, &[sid, sub]),
            Some(SessionMarkers {
                sid,
                sub,
                sub_without_sid: None
            })
        );
        let without = session_at(0, None);
        assert_eq!(
            marker_keys(&without),
            [
                key(LogoutKind::Sub, "user-1"),
                key(LogoutKind::SubWithoutSid, "user-1")
            ]
        );
        assert_eq!(
            SessionMarkers::from_found(&without, &[sub, other]),
            Some(SessionMarkers {
                sid: None,
                sub,
                sub_without_sid: other
            })
        );
        // A store that answers with the wrong number of entries is not
        // answering "no markers".
        assert_eq!(SessionMarkers::from_found(&with_sid, &[sub]), None);
        assert_eq!(SessionMarkers::from_found(&without, &[sub]), None);
        assert_eq!(
            SessionMarkers::from_found(&without, &[sid, sub, other]),
            None
        );
        assert_eq!(SessionMarkers::from_found(&without, &[]), None);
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
