//! What `/auth/login` may ask the OP for beyond a plain login: `prompt` and
//! `max_age`. Parsed once, where the query string comes in; nothing past that
//! holds a string.

use serde::{Deserialize, Serialize};

/// The `prompt` values `/auth/login` forwards. `none` is not one of them: the
/// OP would answer a user it cannot show a page to with a `login_required`
/// error response, which the callback treats like any other OP error (the
/// generic 400), so a silent check would only ever fail. `prompt` also takes a
/// space-separated list; only a single value is accepted here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Prompt {
    Login,
    Consent,
    SelectAccount,
}

impl Prompt {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "login" => Some(Self::Login),
            "consent" => Some(Self::Consent),
            "select_account" => Some(Self::SelectAccount),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Consent => "consent",
            Self::SelectAccount => "select_account",
        }
    }
}

/// `max_age` in seconds, from 0 up to [`MaxAge::CAP_SECS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct MaxAge(u32);

impl MaxAge {
    /// One year. A session lives hours (`session_ttl` defaults to 8), so a
    /// login has no use for more. The bound also keeps `max_age` in
    /// milliseconds far from `u64::MAX`, where the callback adds it to an
    /// `auth_time` the OP chose.
    pub const CAP_SECS: u32 = 365 * 24 * 60 * 60;

    /// ASCII digits only, so no sign, space, fraction, exponent or non-ASCII
    /// digit; a value past the cap, or too long to parse, is `None`.
    pub fn parse(s: &str) -> Option<Self> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<u32>().ok()?.try_into().ok()
    }

    pub fn secs(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for MaxAge {
    type Error = &'static str;

    fn try_from(secs: u32) -> Result<Self, Self::Error> {
        if secs <= Self::CAP_SECS {
            Ok(Self(secs))
        } else {
            Err("max_age is past the cap")
        }
    }
}

impl From<MaxAge> for u32 {
    fn from(m: MaxAge) -> Self {
        m.0
    }
}

/// What a login asked the OP for, and so what the callback must find in the
/// ID token. `Reauth::default()` asks for nothing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reauth {
    pub prompt: Option<Prompt>,
    pub max_age: Option<MaxAge>,
}

impl Reauth {
    /// Each value is kept or dropped on its own, as a `return_to` that is not
    /// a local path becomes `/`.
    pub fn parse(prompt: Option<&str>, max_age: Option<&str>) -> Self {
        Self {
            prompt: prompt.and_then(Prompt::parse),
            max_age: max_age.and_then(MaxAge::parse),
        }
    }

    /// The `max_age` the authorize request carries. `prompt=login` goes out
    /// with `max_age=0` (OIDC Core 3.1.2.1 calls them equivalent): an OP must
    /// return `auth_time` for a `max_age` request (Core 2), but is free to
    /// leave it out for `prompt=login` alone, and the callback needs it.
    pub fn wire_max_age(&self) -> Option<MaxAge> {
        match self.prompt {
            Some(Prompt::Login) => Some(MaxAge(0)),
            _ => self.max_age,
        }
    }

    /// Whether the callback must find `auth_time` in the ID token.
    pub fn needs_auth_time(&self) -> bool {
        self.prompt == Some(Prompt::Login) || self.max_age.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_takes_exactly_login_consent_and_select_account() {
        assert_eq!(Prompt::parse("login"), Some(Prompt::Login));
        assert_eq!(Prompt::parse("consent"), Some(Prompt::Consent));
        assert_eq!(Prompt::parse("select_account"), Some(Prompt::SelectAccount));
        for bad in [
            "",
            "none",
            "Login",
            "LOGIN",
            " login",
            "login ",
            "login consent",
            "login,consent",
            "login\n",
            "select-account",
            "selectaccount",
            "\u{ff4c}ogin",
            "login\0",
        ] {
            assert_eq!(Prompt::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_prompt_goes_on_the_wire_as_it_came_in() {
        for p in ["login", "consent", "select_account"] {
            assert_eq!(Prompt::parse(p).unwrap().as_str(), p);
        }
    }

    #[test]
    fn max_age_is_decimal_digits_up_to_the_cap() {
        let cap = MaxAge::CAP_SECS.to_string();
        assert_eq!(MaxAge::CAP_SECS, 365 * 24 * 60 * 60);
        assert_eq!(MaxAge::parse("0").map(MaxAge::secs), Some(0));
        assert_eq!(MaxAge::parse("300").map(MaxAge::secs), Some(300));
        assert_eq!(MaxAge::parse("0300").map(MaxAge::secs), Some(300));
        assert_eq!(
            MaxAge::parse(&cap).map(MaxAge::secs),
            Some(MaxAge::CAP_SECS)
        );
        for bad in [
            "",
            "-1",
            "-0",
            "+1",
            "1.0",
            "1e3",
            "0x10",
            " 1",
            "1 ",
            "1\n",
            "abc",
            "31536001",
            "4294967295",
            "4294967296",
            "18446744073709551616",
            "99999999999999999999999999999999",
            "\u{663}",
            "\u{ff15}",
            "1_000",
        ] {
            assert_eq!(MaxAge::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_stored_max_age_beyond_the_cap_does_not_read() {
        assert!(serde_json::from_str::<MaxAge>("300").is_ok());
        assert!(serde_json::from_str::<MaxAge>("31536001").is_err());
        assert!(serde_json::from_str::<MaxAge>("-1").is_err());
        assert!(serde_json::from_str::<Prompt>("\"none\"").is_err());
    }

    #[test]
    fn reauth_keeps_what_parses_and_drops_the_rest_alone() {
        let r = Reauth::parse(Some("consent"), Some("nope"));
        assert_eq!((r.prompt, r.max_age), (Some(Prompt::Consent), None));
        let r = Reauth::parse(Some("none"), Some("60"));
        assert_eq!(r.prompt, None);
        assert_eq!(r.max_age.map(MaxAge::secs), Some(60));
        assert_eq!(Reauth::parse(None, None), Reauth::default());
    }

    #[test]
    fn prompt_login_goes_out_with_max_age_zero() {
        let wire = |p, m| Reauth::parse(p, m).wire_max_age().map(MaxAge::secs);
        assert_eq!(wire(Some("login"), None), Some(0));
        // prompt=login already means "now": the stricter value wins.
        assert_eq!(wire(Some("login"), Some("300")), Some(0));
        assert_eq!(wire(Some("consent"), Some("300")), Some(300));
        assert_eq!(wire(None, Some("0")), Some(0));
        assert_eq!(wire(None, None), None);
        assert_eq!(wire(Some("consent"), None), None);
    }

    #[test]
    fn only_login_and_max_age_need_an_auth_time() {
        let needs = |p, m| Reauth::parse(p, m).needs_auth_time();
        assert!(needs(Some("login"), None));
        assert!(needs(None, Some("0")));
        assert!(needs(Some("consent"), Some("5")));
        assert!(!needs(Some("consent"), None));
        assert!(!needs(Some("select_account"), None));
        assert!(!needs(None, None));
    }

    #[test]
    fn a_login_record_without_reauth_reads_as_asking_for_nothing() {
        let r: Reauth = serde_json::from_str("{}").unwrap();
        assert_eq!(r, Reauth::default());
    }
}
