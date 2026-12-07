//! Login cookie values (store mode) and the state from a callback query.
//! Arbitrary text that reads as a ticket has the shape the crate makes; a
//! ticket the crate made, edited anywhere, either stops reading or keeps its
//! state and secret in place; the cookie name for any state is sane.
#![no_main]

#[path = "../../tests/invariants/mod.rs"]
mod invariants;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use rp_bff::internals;

#[derive(Arbitrary, Debug)]
struct Input {
    raw: String,
    expires_at: u64,
    edits: Vec<Edit>,
}

#[derive(Arbitrary, Debug)]
enum Edit {
    Replace(usize, u8),
    Insert(usize, u8),
    Delete(usize),
    Truncate(usize),
    Extend(Vec<u8>),
}

fuzz_target!(|input: Input| {
    let check = |r: Result<(), String>| {
        if let Err(why) = r {
            panic!("{why}");
        }
    };
    check(invariants::ticket_shape(&input.raw));
    check(invariants::login_cookie_name(&input.raw));
    check(invariants::ticket_round_trip(input.expires_at));

    let ticket = internals::new_login_ticket(input.expires_at);
    let mut bytes = ticket.clone().into_bytes();
    for edit in &input.edits {
        match *edit {
            Edit::Replace(at, b) if !bytes.is_empty() => {
                let at = at % bytes.len();
                bytes[at] = b;
            }
            Edit::Insert(at, b) => bytes.insert(at % (bytes.len() + 1), b),
            Edit::Delete(at) if !bytes.is_empty() => {
                bytes.remove(at % bytes.len());
            }
            Edit::Truncate(at) => bytes.truncate(at % (bytes.len() + 1)),
            Edit::Extend(ref more) => bytes.extend(more),
            _ => {}
        }
    }
    if let Ok(changed) = String::from_utf8(bytes) {
        if changed != ticket {
            check(invariants::ticket_changed(&ticket, &changed));
        }
    }
});
