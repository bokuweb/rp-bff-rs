//! Any string: the result is a local ASCII path, within 512 bytes, on the
//! app's own origin, and a second pass leaves it alone.
#![no_main]

#[path = "../../tests/invariants/mod.rs"]
mod invariants;

use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &str| {
    if let Err(why) = invariants::return_to(input) {
        panic!("{why}");
    }
});
