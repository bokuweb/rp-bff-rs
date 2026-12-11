//! A Back-Channel Logout token's `typ` and claims, from any JSON or from a
//! valid token with claims edited: the verdict follows the rules, in both
//! directions, and nothing panics.
#![no_main]

#[path = "../../tests/invariants/mod.rs"]
mod invariants;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

#[derive(Arbitrary, Debug)]
struct Input {
    typ: Option<String>,
    /// Any bytes: if they are JSON, they are the claims.
    raw: Vec<u8>,
    edits: Vec<(Field, Option<Val>)>,
    now_back: u16,
}

/// The claims the rules read, mostly, so that the fuzzer need not guess their
/// names.
#[derive(Arbitrary, Debug)]
enum Field {
    Iss,
    Aud,
    Azp,
    Iat,
    Exp,
    Sub,
    Sid,
    Events,
    Nonce,
    Other(String),
}

#[derive(Arbitrary, Debug)]
enum Val {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Issuer,
    Client,
    Strs(Vec<String>),
    Event(EventValue),
}

#[derive(Arbitrary, Debug)]
enum EventValue {
    Object,
    Null,
    List,
    Other,
}

impl Field {
    fn name(self) -> String {
        match self {
            Self::Iss => "iss",
            Self::Aud => "aud",
            Self::Azp => "azp",
            Self::Iat => "iat",
            Self::Exp => "exp",
            Self::Sub => "sub",
            Self::Sid => "sid",
            Self::Events => "events",
            Self::Nonce => "nonce",
            Self::Other(name) => return name,
        }
        .to_owned()
    }
}

impl Val {
    fn json(self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(b) => json!(b),
            Self::Int(n) => json!(n),
            Self::Float(f) => json!(f),
            Self::Str(s) => json!(s),
            Self::Issuer => json!(invariants::LOGOUT_ISSUER),
            Self::Client => json!(invariants::LOGOUT_CLIENT),
            Self::Strs(list) => json!(list),
            Self::Event(kind) => {
                let member = match kind {
                    EventValue::Object => json!({}),
                    EventValue::Null => Value::Null,
                    EventValue::List => json!([]),
                    EventValue::Other => json!("{}"),
                };
                json!({ invariants::LOGOUT_EVENT: member })
            }
        }
    }
}

const NOW: u64 = 1_700_000_000_000;

fuzz_target!(|input: Input| {
    let check = |r: Result<(), String>| {
        if let Err(why) = r {
            panic!("{why}");
        }
    };
    if let Ok(claims) = serde_json::from_slice::<Value>(&input.raw) {
        check(invariants::logout_token(input.typ.as_deref(), &claims, NOW));
    }
    let mut claims = invariants::logout_base(NOW);
    for (field, value) in input.edits {
        let name = field.name();
        match value {
            Some(value) => claims[name] = value.json(),
            None => {
                claims.as_object_mut().unwrap().remove(&name);
            }
        }
    }
    let now = NOW.saturating_sub(u64::from(input.now_back) * 10);
    check(invariants::logout_token(input.typ.as_deref(), &claims, now));
});
