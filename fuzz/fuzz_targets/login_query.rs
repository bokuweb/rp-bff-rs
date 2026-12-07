//! The query string of `/auth/login`, and the `auth_time` check its
//! `prompt` and `max_age` lead to. Any query text gives a local path, a listed
//! prompt and a capped `max_age`; parameters count once and alone; the
//! `auth_time` verdict matches the rules for any times and any `prompt` and
//! `max_age` text.
#![no_main]

#[path = "../../tests/invariants/mod.rs"]
mod invariants;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    raw: String,
    /// Names are mostly the three the route reads, so that the pairs that
    /// count are not lost among random ones.
    pairs: Vec<(Option<u8>, String, String)>,
    prompt: Option<Word>,
    max_age: Option<Number>,
    auth_time: Option<Time>,
    started_back: u32,
    now: u64,
}

/// A word, mostly one the route knows, so that the fuzzer need not guess it.
#[derive(Arbitrary, Debug)]
enum Word {
    Login,
    Consent,
    SelectAccount,
    Other(String),
}

#[derive(Arbitrary, Debug)]
enum Number {
    Secs(u32),
    Other(String),
}

/// A time given by where it stands against `now` or against the start of the
/// login, or by itself.
#[derive(Arbitrary, Debug)]
enum Time {
    Near(i32),
    NearStart(i32),
    Exactly(u64),
}

fuzz_target!(|input: Input| {
    let check = |r: Result<(), String>| {
        if let Err(why) = r {
            panic!("{why}");
        }
    };
    check(invariants::login_query_any(&input.raw));
    let pairs: Vec<(String, String)> = input
        .pairs
        .into_iter()
        .map(|(name, other, value)| {
            let name = match name {
                Some(0) => "return_to".to_owned(),
                Some(1) => "prompt".to_owned(),
                Some(2) => "max_age".to_owned(),
                _ => other,
            };
            (name, value)
        })
        .collect();
    check(invariants::login_query_pairs(&pairs));
    let prompt = input.prompt.map(|w| match w {
        Word::Login => "login".to_owned(),
        Word::Consent => "consent".to_owned(),
        Word::SelectAccount => "select_account".to_owned(),
        Word::Other(s) => s,
    });
    let max_age = input.max_age.map(|n| match n {
        Number::Secs(s) => s.to_string(),
        Number::Other(s) => s,
    });
    let started_at = input.now.saturating_sub(u64::from(input.started_back));
    let auth_time = input.auth_time.map(|t| match t {
        Time::Near(d) => input.now.saturating_add_signed(i64::from(d)),
        Time::NearStart(d) => started_at.saturating_add_signed(i64::from(d)),
        Time::Exactly(t) => t,
    });
    check(invariants::auth_time(
        prompt.as_deref(),
        max_age.as_deref(),
        auth_time,
        started_at,
        input.now,
    ));
});
