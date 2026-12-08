//! Sealed cookie values under fixed keys. Arbitrary text never opens; a value
//! the crate sealed opens to what it sealed, and no edit, cut, extension,
//! other AAD or other key opens it; rotation opens old values only while the
//! old key is listed.
#![no_main]

#[path = "../../tests/invariants/mod.rs"]
mod invariants;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use rp_bff::CookieKeys;
use serde_json::{Value, json};

const KEY_A: [u8; 32] = [0x11; 32];
const KEY_B: [u8; 32] = [0x22; 32];
const KEY_C: [u8; 32] = [0x33; 32];

#[derive(Arbitrary, Debug)]
struct Input {
    aad: String,
    other_aad: String,
    junk: String,
    text: String,
    number: i64,
    at: usize,
    byte: u8,
    extra: Vec<u8>,
}

fuzz_target!(|input: Input| {
    let check = |r: Result<(), String>| {
        if let Err(why) = r {
            panic!("{why}");
        }
    };
    let keys = CookieKeys::new(KEY_A, []);
    check(invariants::open_junk(&keys, &input.aad, &input.junk));
    let value: Value = json!({ "text": input.text, "n": input.number, "list": [null, true] });
    check(invariants::sealed_value(
        &keys,
        &value,
        &input.aad,
        &input.other_aad,
        input.at,
        input.byte,
        &input.extra,
    ));
    check(invariants::rotation(KEY_A, KEY_B, KEY_C, &value));
});
