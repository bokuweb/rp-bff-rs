//! Writing, reading and clearing the chunked session cookie, against any jar
//! of cookies the browser could hold, including stale and non-canonical chunk
//! names, and sealed values around every chunk boundary.
#![no_main]

#[path = "../../tests/invariants/mod.rs"]
mod invariants;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
enum Name {
    /// `__Host-bff-sess.<n>`, written canonically.
    Chunk(u8),
    /// `__Host-bff-sess.` and anything after it.
    Suffix(String),
    Other(String),
}

#[derive(Arbitrary, Debug)]
struct Input {
    /// Sealed length, folded into 0..=one chunk past the limit.
    len: u16,
    seed: Vec<u8>,
    other_len: u16,
    jar: Vec<(Name, String)>,
}

const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// What `seal` makes: base64url text, here of the given length.
fn sealed(len: u16, seed: &[u8]) -> String {
    let len = usize::from(len) % (invariants::SESSION_LIMIT + invariants::SESSION_LIMIT / 4 + 8);
    (0..len)
        .map(|i| {
            let b = seed.get(i % seed.len().max(1)).copied().unwrap_or(0);
            char::from(BASE64URL[usize::from(b.wrapping_add(i as u8)) % 64])
        })
        .collect()
}

fuzz_target!(|input: Input| {
    let jar: Vec<(String, String)> = input
        .jar
        .into_iter()
        .map(|(name, value)| {
            let name = match name {
                Name::Chunk(n) => format!("{}{}", invariants::CHUNK_PREFIX, n % 12),
                Name::Suffix(s) => format!("{}{s}", invariants::CHUNK_PREFIX),
                Name::Other(s) => s,
            };
            (name, value)
        })
        // A browser holds one cookie of each name.
        .fold(Vec::new(), |mut jar, (n, v)| {
            if !jar.iter().any(|(m, _): &(String, String)| *m == n) {
                jar.push((n, v));
            }
            jar
        });
    let check = |r: Result<(), String>| {
        if let Err(why) = r {
            panic!("{why}");
        }
    };
    let long = sealed(input.len, &input.seed);
    let short = sealed(input.other_len, &input.seed);
    check(invariants::session_write(&long, &jar));
    check(invariants::session_shrinks(&long, &short));
    check(invariants::session_clear(&jar));
});
