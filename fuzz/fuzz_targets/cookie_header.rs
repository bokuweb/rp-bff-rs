//! Any `Cookie` header bytes: names are tokens, values are trimmed, a name of
//! ours appears only if its exact bytes stood there, a later pair is found.
#![no_main]

#[path = "../../tests/invariants/mod.rs"]
mod invariants;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|header: &[u8]| {
    if let Err(why) = invariants::cookie_header(header) {
        panic!("{why}");
    }
});
