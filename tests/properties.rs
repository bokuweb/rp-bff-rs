//! Property tests over the pure parts of the crate, through `rp_bff::internals`.
//!
//! This file says which inputs to try. What must hold of each is written once,
//! in `tests/invariants/mod.rs`, which the fuzz targets in `fuzz/` assert too.
//! Each invariant is something a user of the crate can observe: where a login
//! can send the browser, which cookies the RP believes the browser sent, what
//! a forged or damaged cookie can do.

mod invariants;

use proptest::{
    collection::{btree_map, vec},
    prelude::*,
    sample::select,
    test_runner::FileFailurePersistence,
};
use rp_bff::{
    CookieKeys,
    internals::{self, CHUNK_BYTES, MAX_CHUNKS, SESSION_AAD, SESSION_COOKIE},
};
use serde_json::{Value, json};

use invariants::{CHUNK_PREFIX, Jar, LOGIN_PREFIX, NAMES_THE_RP_READS, SESSION_LIMIT};

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 512,
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(
            "tests/properties.proptest-regressions",
        ))),
        ..ProptestConfig::default()
    }
}

/// Turns an invariant's `Err(why)` into a proptest failure.
fn holds(check: invariants::Check) -> Result<(), TestCaseError> {
    check.map_err(TestCaseError::fail)
}

// ---------------------------------------------------------------- return_to

/// Strings that lean on what a redirect target can get wrong: slashes in
/// every combination, backslashes, controls, percent signs, non-ASCII, and
/// lengths around the 512 byte cap.
fn return_to_input() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        Just("/".to_owned()),
        Just("//".to_owned()),
        Just("\\".to_owned()),
        Just("/\\".to_owned()),
        Just("%".to_owned()),
        Just("%2F".to_owned()),
        Just("..".to_owned()),
        Just("\u{0}".to_owned()),
        Just("\t".to_owned()),
        Just("\r\n".to_owned()),
        Just("\u{7f}".to_owned()),
        Just("\u{85}".to_owned()),
        Just("\u{2028}".to_owned()),
        Just("é".to_owned()),
        Just("日本語".to_owned()),
        Just("😀".to_owned()),
        Just("https://evil.example".to_owned()),
        "[a-z0-9._~?=&#-]{1,8}",
        any::<char>().prop_map(String::from),
    ];
    prop_oneof![
        any::<String>(),
        "/.*",
        vec(piece.clone(), 0..12).prop_map(|p| p.concat()),
        vec(piece, 0..12).prop_map(|p| format!("/{}", p.concat())),
        // Around the cap: ASCII, and 3-byte characters that triple in length.
        (500usize..530).prop_map(|n| format!("/{}", "a".repeat(n - 1))),
        (160usize..180).prop_map(|n| format!("/{}", "日".repeat(n))),
        (0usize..2000).prop_map(|n| format!("/{}", "x".repeat(n))),
    ]
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && b[i + 1].is_ascii_hexdigit()
            && b[i + 2].is_ascii_hexdigit()
        {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

proptest! {
    #![proptest_config(config())]

    // Open-redirect safety (RFC 9700 2.1): whatever the query says, the
    // `Location` the callback answers with is a path on this site.
    #[test]
    fn return_to_is_always_a_local_ascii_path_on_our_origin(input in return_to_input()) {
        holds(invariants::return_to(&input))?;
    }

    // A path an app really uses is not rewritten.
    #[test]
    fn a_plain_local_path_comes_back_unchanged(
        path in "/[A-Za-z0-9._~!$&'()*+,;=:@%/?#-]{0,100}"
            .prop_filter("a leading // is another host", |p| !p.starts_with("//"))
    ) {
        prop_assert_eq!(internals::return_to(&path), path);
    }

    // Non-ASCII is kept, percent-encoded, not dropped or replaced by `/`.
    #[test]
    fn non_ascii_is_percent_encoded_not_lost(tail in "[a-z]{0,10}[é日本語😀]{1,6}[a-z]{0,10}") {
        let input = format!("/{tail}");
        let out = internals::return_to(&input);
        prop_assert_ne!(&out, "/");
        prop_assert_eq!(percent_decode(&out), input);
    }
}

// -------------------------------------------------------------- cookie_pairs

/// A name the RP reads, damaged in one place the way a lookalike is made: a
/// byte inserted, replaced or deleted, or a Unicode space or `%48` in front.
fn lookalike_name() -> impl Strategy<Value = Vec<u8>> {
    (
        select(NAMES_THE_RP_READS.to_vec()),
        0usize..4,
        any::<usize>(),
        any::<u8>(),
        select(vec![
            "\u{a0}", "\u{3000}", "\u{b}", "\u{c}", "\u{feff}", "\u{200b}", "%48", "%5F",
        ]),
    )
        .prop_map(|(name, kind, at, byte, noise)| {
            let mut b = name.as_bytes().to_vec();
            let at = at % (b.len() + 1);
            match kind {
                0 => b.insert(at, byte),
                1 if at < b.len() => b[at] = byte,
                2 if at < b.len() => {
                    b.remove(at);
                }
                3 => {
                    let mut with = noise.as_bytes().to_vec();
                    with.extend(b);
                    b = with;
                }
                _ => {}
            }
            b
        })
}

fn piece() -> impl Strategy<Value = Vec<u8>> {
    let value = prop_oneof![
        vec(any::<u8>(), 0..20),
        "[ -~]{0,20}".prop_map(String::into_bytes),
        Just("日本語".as_bytes().to_vec()),
    ];
    let named = (
        prop_oneof![lookalike_name(), "[ -~]{0,12}".prop_map(String::into_bytes)],
        value,
    )
        .prop_map(|(mut name, value)| {
            name.push(b'=');
            name.extend(value);
            name
        });
    prop_oneof![named, vec(any::<u8>(), 0..30)]
}

fn neighbour() -> impl Strategy<Value = Vec<u8>> {
    piece().prop_map(|p| p.into_iter().filter(|&b| b != b';').collect())
}

fn header_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        vec(any::<u8>(), 0..300),
        vec(piece(), 0..8).prop_map(|p| p.join(&b';')),
    ]
}

proptest! {
    #![proptest_config(config())]

    // Whatever the browser (or a sibling subdomain) sends, the names the RP
    // sees are tokens, the values are what a browser stored, and a lookalike
    // of one of our names is another cookie.
    #[test]
    fn a_cookie_header_is_read_as_a_browser_stores_it(header in header_bytes()) {
        holds(invariants::cookie_header(&header))?;
    }

    // A pair that is unreadable hides itself and nothing else: the real
    // session cookie is found with its exact value among any neighbours.
    #[test]
    fn a_well_formed_pair_is_found_among_any_neighbours(
        before in vec(neighbour(), 0..5),
        after in vec(neighbour(), 0..5),
        lead in "[ \t]{0,3}",
        mid_l in "[ \t]{0,3}",
        mid_r in "[ \t]{0,3}",
        trail in "[ \t]{0,3}",
        value in "[!-:<-~é日本語]{0,40}",
    ) {
        let pair = format!("{lead}{SESSION_COOKIE}{mid_l}={mid_r}{value}{trail}");
        let mut parts = before;
        parts.push(pair.into_bytes());
        parts.extend(after);
        let header = parts.join(&b';');
        let pairs = internals::cookie_pairs(&header);
        prop_assert!(
            pairs.contains(&(SESSION_COOKIE.to_owned(), value.clone())),
            "{:?} not in {:?}", value, pairs
        );
    }

    // The login cookie name the RP chooses is a token that reads back.
    #[test]
    fn a_login_cookie_name_survives_the_header(state in ".{0,60}") {
        holds(invariants::login_cookie_name(&state))?;
    }
}

// ------------------------------------------------------------ login tickets

fn ticket_alphabet() -> impl Strategy<Value = u8> {
    select(b"AZaz09-_.+= ;\0\xff".to_vec())
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn a_login_ticket_reads_back_as_made(expires_at in any::<u64>()) {
        holds(invariants::ticket_round_trip(expires_at))?;
    }

    #[test]
    fn a_changed_ticket_that_still_reads_keeps_its_parts_in_place_or_differs(
        expires_at in any::<u64>(),
        edit in 0usize..5,
        at in any::<usize>(),
        byte in ticket_alphabet(),
        extra in vec(ticket_alphabet(), 1..6),
    ) {
        let ticket = internals::new_login_ticket(expires_at);
        let mut b = ticket.clone().into_bytes();
        let at = at % b.len();
        match edit {
            0 => b[at] = byte,
            1 => b.truncate(at),
            2 => b.extend(&extra),
            3 => {
                b.remove(at);
            }
            _ => b.insert(at, byte),
        }
        let Ok(changed) = String::from_utf8(b) else { return Ok(()) };
        prop_assume!(changed != ticket);
        holds(invariants::ticket_changed(&ticket, &changed))?;
    }

    #[test]
    fn a_ticket_that_reads_has_the_shape_the_crate_makes(value in "[A-Za-z0-9_.+ -]{0,120}") {
        holds(invariants::ticket_shape(&value))?;
    }
}

// ----------------------------------------------------------------- seal/open

fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        any::<u64>().prop_map(|n| json!(n)),
        any::<String>().prop_map(Value::String),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            vec(inner.clone(), 0..4).prop_map(Value::Array),
            btree_map(".{0,8}", inner, 0..4).prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

/// Small alphabet, so that two different (issuer, client_id, name) triples
/// collide when an AAD joins them badly.
fn aad_part() -> impl Strategy<Value = String> {
    "[ab\",\\\\\\[\\]]{0,4}"
}

fn aad_triple() -> impl Strategy<Value = (String, String, String)> {
    (aad_part(), aad_part(), aad_part())
}

/// Two triples that differ in exactly one of issuer, client id and name.
fn aad_triples_one_apart()
-> impl Strategy<Value = ((String, String, String), (String, String, String))> {
    (aad_triple(), 0usize..3, aad_part()).prop_filter_map("no change", |(a, which, to)| {
        let mut b = a.clone();
        let part = [&mut b.0, &mut b.1, &mut b.2].into_iter().nth(which)?;
        (*part != to).then(|| *part = to).map(|()| (a, b))
    })
}

/// Two triples whose parts, joined with nothing between, are the same text but
/// cut in other places: ("ab", "c", "") and ("a", "bc", "").
fn aad_triples_cut_elsewhere()
-> impl Strategy<Value = ((String, String, String), (String, String, String))> {
    fn cuts(len: usize) -> impl Strategy<Value = (usize, usize)> {
        (0..=len, 0..=len).prop_map(|(a, b)| (a.min(b), a.max(b)))
    }
    ("[ab\",\\\\\\[\\]]{1,8}")
        .prop_flat_map(|s| {
            let len = s.len();
            (Just(s), cuts(len), cuts(len))
        })
        .prop_filter_map("same cuts", |(s, (a1, b1), (a2, b2))| {
            ((a1, b1) != (a2, b2)).then(|| {
                let cut =
                    |a: usize, b: usize| (s[..a].to_owned(), s[a..b].to_owned(), s[b..].to_owned());
                (cut(a1, b1), cut(a2, b2))
            })
        })
}

fn aad_of((issuer, client, name): &(String, String, String)) -> String {
    internals::aad(issuer, client, name)
}

proptest! {
    #![proptest_config(config())]

    // A sealed value opens to what was sealed, and no flipped bit, changed
    // character, cut, extension or other AAD opens it.
    #[test]
    fn a_sealed_value_opens_to_what_was_sealed_and_to_nothing_damaged(
        key in any::<[u8; 32]>(), v in json_value(),
        a in aad_triple(), b in aad_triple(),
        at in any::<usize>(), byte in any::<u8>(), extra in vec(any::<u8>(), 0..8),
    ) {
        holds(invariants::sealed_value(
            &CookieKeys::new(key, []), &v, &aad_of(&a), &aad_of(&b), at, byte, &extra,
        ))?;
    }

    // Different (issuer, client_id, name) triples give different AADs, and a
    // value sealed for one does not open for the other. Two triples drawn
    // at random almost never differ in one part only, so these are made
    // to.
    #[test]
    fn the_aad_keeps_issuer_client_and_name_apart(
        key in any::<[u8; 32]>(), v in json_value(), (a, b) in aad_triples_one_apart(),
    ) {
        prop_assert_ne!(aad_of(&a), aad_of(&b));
        let keys = CookieKeys::new(key, []);
        let sealed = internals::seal(&keys, &aad_of(&a), &v).unwrap();
        prop_assert_eq!(internals::open(&keys, &aad_of(&b), &sealed), None);
        prop_assert_eq!(internals::open(&keys, &aad_of(&a), &sealed), Some(v));
    }

    // The same characters, cut into issuer, client id and name in other
    // places, are other AADs: ("ab", "c") is not ("a", "bc").
    #[test]
    fn the_aad_does_not_depend_on_where_the_parts_end(
        key in any::<[u8; 32]>(), v in json_value(), (a, b) in aad_triples_cut_elsewhere(),
    ) {
        prop_assert_ne!(aad_of(&a), aad_of(&b));
        let keys = CookieKeys::new(key, []);
        let sealed = internals::seal(&keys, &aad_of(&a), &v).unwrap();
        prop_assert_eq!(internals::open(&keys, &aad_of(&b), &sealed), None);
    }

    #[test]
    fn another_key_fails_to_open(k1 in any::<[u8; 32]>(), k2 in any::<[u8; 32]>(), v in json_value()) {
        prop_assume!(k1 != k2);
        let sealed = internals::seal(&CookieKeys::new(k1, []), "n", &v).unwrap();
        prop_assert_eq!(internals::open(&CookieKeys::new(k2, []), "n", &sealed), None);
    }

    // Rotation: sealing uses the new key only; the old key still opens what
    // it sealed while it is listed, and stops once it is removed.
    #[test]
    fn rotation_opens_old_values_until_the_old_key_is_removed(
        old in any::<[u8; 32]>(), new in any::<[u8; 32]>(), other in any::<[u8; 32]>(),
        v in json_value(),
    ) {
        holds(invariants::rotation(old, new, other, &v))?;
    }

    #[test]
    fn junk_does_not_open(key in any::<[u8; 32]>(), junk in "[ -~]{0,80}") {
        holds(invariants::open_junk(&CookieKeys::new(key, []), "n", &junk))?;
    }
}

// ----------------------------------------------------------- session chunks

/// A sealed session of a length around every chunk boundary, in the alphabet
/// `seal` writes.
fn sealed_session() -> impl Strategy<Value = String> {
    let len = prop_oneof![
        0usize..40,
        (1..=MAX_CHUNKS + 1)
            .prop_flat_map(|n| (n * CHUNK_BYTES).saturating_sub(6)..n * CHUNK_BYTES + 3),
        SESSION_LIMIT - 3..SESSION_LIMIT + 4,
    ];
    (len, "[A-Za-z0-9_-]{1,64}").prop_map(|(len, seed)| seed.chars().cycle().take(len).collect())
}

fn jar_name() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => (0usize..12).prop_map(|i| format!("{CHUNK_PREFIX}{i}")),
        3 => select(vec![
            "__Host-bff-sess.00", "__Host-bff-sess.01", "__Host-bff-sess.+1", "__Host-bff-sess.",
            "__Host-bff-sess.1.0", "__Host-bff-sess.-1", "__Host-bff-sess.4294967296",
            "__Host-bff-sess.18446744073709551616", "__Host-bff-sess.18446744073709551615",
            "__Host-bff-sess", "__Host-bff-session", "__Host-bff-sess.1 ", "__Host-bff-sess.0x1",
            "__%48ost-bff-sess.0", "unrelated", "__Host-bff-login-aaaaaaaa",
        ]).prop_map(String::from),
        1 => "__Host-bff-sess\\.[0-9a-z+ -]{0,3}",
    ]
}

/// What a browser holds: one cookie of each name.
fn jar() -> impl Strategy<Value = Jar> {
    btree_map(jar_name(), "[0-9]{0,2}\\.?[a-z0-9_-]{0,12}", 0..10)
        .prop_map(|m| m.into_iter().collect())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..config() })]

    // Writing a session: whatever stale chunks the browser held, reading it
    // back gives exactly what was written, and no canonical chunk beyond it
    // is left to confuse a later reader.
    #[test]
    fn a_written_session_reads_back_whatever_the_browser_held(sealed in sealed_session(), sent in jar()) {
        holds(invariants::session_write(&sealed, &sent))?;
    }

    // The count at the front of the value keeps the chunks of a longer,
    // older session (which a concurrent response could not remove) out.
    #[test]
    fn leftover_chunks_from_a_longer_session_are_not_joined(
        long in sealed_session(), short in "[A-Za-z0-9_-]{0,200}",
    ) {
        holds(invariants::session_shrinks(&long, &short))?;
    }

    #[test]
    fn logout_removes_every_chunk_that_was_sent_and_nothing_else(sent in jar()) {
        holds(invariants::session_clear(&sent))?;
    }

    // A first chunk that does not start with a one-digit count in
    // 1..=MAX_CHUNKS and a dot is no session.
    #[test]
    fn a_first_chunk_with_a_bad_count_is_no_session(
        value in prop_oneof![
            "[0-9a-z+.-]{0,20}",
            // A count, mostly one digit, then a dot: the shape that matters.
            ("[0-9a-z+-]{0,2}", "[a-z0-9]{0,8}").prop_map(|(c, h)| format!("{c}.{h}")),
            (0u8..=9, "[a-z0-9]{0,8}").prop_map(|(c, h)| format!("{c}.{h}")),
        ],
        rest in "[a-z]{0,10}",
    ) {
        let jar: Jar = (0..4)
            .map(|i| (format!("{CHUNK_PREFIX}{i}"), if i == 0 { value.clone() } else { rest.clone() }))
            .collect();
        let count = value.split_once('.').map_or("", |(c, _)| c);
        let valid = matches!(count, "1" | "2" | "3" | "4");
        prop_assert!(valid || internals::join_session(&jar).is_none(), "{value:?}");
        if let Some(joined) = internals::join_session(&jar) {
            prop_assert!(valid);
            prop_assert!(joined.len() >= value.len() - 2, "{value:?}");
        }
    }
}

#[test]
fn the_chunk_name_part_of_the_aad_is_the_one_the_chunks_use() {
    assert!(CHUNK_PREFIX.starts_with(SESSION_AAD));
    assert_eq!(CHUNK_PREFIX.len(), SESSION_AAD.len() + 1);
}

// ------------------------------------------------------------- stale_logins

fn login_cookie_jar() -> impl Strategy<Value = Jar> {
    let login_name = "[A-Za-z0-9_-]{8}".prop_map(|id| format!("{LOGIN_PREFIX}{id}"));
    let other_name = select(vec![
        "__Host-bff-session",
        "__Host-bff-sess.0",
        "lang",
        "__%48ost-bff-login-aaaaaaaa",
        "x",
    ])
    .prop_map(String::from);
    let login_value = prop_oneof![
        4 => (0u64..8).prop_map(|n| n.to_string()), // many ties
        2 => any::<u64>().prop_map(|n| n.to_string()),
        2 => "[a-z]{0,6}",                          // unreadable
        1 => Just("-1".to_owned()),
    ];
    btree_map(
        prop_oneof![3 => login_name, 1 => other_name],
        prop_oneof![login_value, "[0-9a-z]{0,4}"],
        0..10,
    )
    // The order the browser sends them in is part of the input.
    .prop_flat_map(|m| Just(m.into_iter().collect::<Vec<_>>()).prop_shuffle())
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn a_new_login_bounds_the_login_cookies_and_keeps_the_latest(sent in login_cookie_jar()) {
        holds(invariants::stale_logins(&sent))?;
    }
}

// -------------------------------------------------------------- login query

/// Names `/auth/login` reads, lookalikes of them, and others.
fn query_name() -> impl Strategy<Value = String> {
    prop_oneof![
        6 => select(vec!["return_to", "prompt", "max_age"]).prop_map(String::from),
        2 => select(vec![
            "Prompt", "MAX_AGE", "prompt ", " max_age", "return-to", "returnto", "prompt[]",
            "prompt\u{0}", "p\u{440}ompt", "unrelated", "",
        ]).prop_map(String::from),
        1 => any::<String>(),
    ]
}

fn query_value() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => select(vec!["login", "consent", "select_account"]).prop_map(String::from),
        2 => select(vec![
            "none", "Login", " login", "login ", "login consent", "login,consent", "select-account",
            "0", "1", "300", "0300", "31536000", "31536001", "4294967295", "4294967296",
            "18446744073709551616", "99999999999999999999999999999999999999999999",
            "-1", "+1", "1.0", "1e3", "0x10", "\u{663}", "\u{ff15}", "", "/", "/dash",
            "//evil.example", "https://evil.example", "/a?b=c&d=e#f", "/%0d%0a",
        ]).prop_map(String::from),
        2 => (0u32..=40_000_000).prop_map(|n| n.to_string()),
        2 => any::<String>(),
    ]
}

proptest! {
    #![proptest_config(config())]

    // Any query string, even one that is not a query at all.
    #[test]
    fn any_login_query_gives_a_local_path_a_listed_prompt_and_a_capped_max_age(raw in ".{0,200}") {
        holds(invariants::login_query_any(&raw))?;
    }

    // Each of `return_to`, `prompt` and `max_age` counts when it is given
    // once and valid; a repeat or a bad one drops that parameter alone.
    #[test]
    fn each_login_parameter_counts_once_and_alone(
        pairs in vec((query_name(), query_value()), 0..7),
    ) {
        holds(invariants::login_query_pairs(&pairs))?;
    }

    // The same, with the parameters present and valid, so the pairs that
    // count are not drowned out by a random one that does not.
    #[test]
    fn a_valid_prompt_and_max_age_are_forwarded(
        prompt in select(vec!["login", "consent", "select_account"]),
        max_age in 0u32..=31_536_000,
        to in "/[a-z][a-z/]{0,19}",
        swap in any::<bool>(),
    ) {
        let mut pairs = vec![
            ("prompt".to_owned(), prompt.to_owned()),
            ("max_age".to_owned(), max_age.to_string()),
            ("return_to".to_owned(), to.clone()),
        ];
        if swap { pairs.reverse(); }
        holds(invariants::login_query_pairs(&pairs))?;
        let raw = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(&pairs).finish();
        prop_assert_eq!(
            internals::login_query(&raw),
            (to, Some(prompt), Some(max_age))
        );
    }
}

// ---------------------------------------------------------------- auth_time

fn max_age_text() -> impl Strategy<Value = Option<String>> {
    prop_oneof![
        3 => Just(None),
        4 => (0u32..=31_536_000).prop_map(|n| Some(n.to_string())),
        1 => select(vec!["", "-1", "31536001", "4294967295", "99999999999999999999999", "5 ", "abc"])
            .prop_map(|s| Some(s.to_owned())),
        1 => (0u32..=60).prop_map(|n| Some(format!("{n}"))),
    ]
}

fn prompt_text() -> impl Strategy<Value = Option<&'static str>> {
    prop_oneof![
        3 => Just(None),
        3 => Just(Some("login")),
        1 => Just(Some("consent")),
        1 => Just(Some("select_account")),
        1 => Just(Some("none")),
        1 => Just(Some("LOGIN")),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 2048, ..config() })]

    // Any times at all, including those at the end of the u64 range: nothing
    // panics or wraps, and the answer is the one the rules give.
    #[test]
    fn auth_time_is_judged_by_the_rules_for_any_inputs(
        prompt in prompt_text(),
        max_age in max_age_text(),
        now in prop_oneof![Just(0u64), Just(u64::MAX), 1_000_000u64..2_000_000_000_000, any::<u64>()],
        started_back in prop_oneof![Just(0u64), 0u64..120_000, any::<u64>()],
        auth_pick in 0usize..4,
        auth_edge in any::<u64>(),
    ) {
        let started_at = now.saturating_sub(started_back);
        let auth_time = match auth_pick {
            0 => None,
            1 => Some(auth_edge),
            2 => Some(now.saturating_add_signed((auth_edge % 140_001) as i64 - 70_000)),
            _ => Some(started_at.saturating_add_signed((auth_edge % 140_001) as i64 - 70_000)),
        };
        holds(invariants::auth_time(prompt, max_age.as_deref(), auth_time, started_at, now))?;
    }

    // The edge of each rule, a millisecond either side: the last moment that
    // is not the future, the first that is not before the login began, the
    // last that is not too old.
    #[test]
    fn auth_time_limits_are_exact(
        prompt in prompt_text(),
        max_age in max_age_text(),
        now in 10_000_000u64..2_000_000_000_000,
        started_back in 0u64..120_000,
        edge in 0usize..3,
        d in -1i64..=1,
    ) {
        let skew = internals::AUTH_TIME_SKEW_MS;
        let started_at = now - started_back;
        let age_ms = max_age
            .as_deref()
            .and_then(|a| a.parse::<u64>().ok())
            .map_or(0, |s| s.min(31_536_000) * 1000);
        let auth_time = match edge {
            0 => now + skew,
            1 => started_at.saturating_sub(skew),
            _ => now.saturating_sub(skew + age_ms),
        }
        .saturating_add_signed(d);
        holds(invariants::auth_time(prompt, max_age.as_deref(), Some(auth_time), started_at, now))?;
    }
}

// ------------------------------------------------------------ logout tokens

/// Where the clock stands for the logout token tests, in milliseconds.
const LOGOUT_NOW: u64 = 1_700_000_000_000;

fn logout_typ() -> impl Strategy<Value = Option<String>> {
    prop_oneof![
        4 => Just(None),
        3 => select(vec![
            "logout+jwt", "LOGOUT+JWT", "application/logout+jwt", "Application/Logout+JWT",
            "JWT", "jwt", "application/jwt", "at+jwt", "application/at+jwt", "secevent+jwt",
            "application/application/jwt", " JWT", "JWT ", "",
        ]).prop_map(|t| Some(t.to_owned())),
        1 => any::<String>().prop_map(Some),
    ]
}

/// A value for one claim: mostly one that is right for some claim, so that
/// edits land on both sides of a rule.
fn logout_claim_value() -> impl Strategy<Value = Value> {
    prop_oneof![
        3 => select(vec![
            json!("https://op.example"), json!("https://op.example/"), json!("client"),
            json!("another-client"), json!(""), json!("user"), json!("session"),
        ]),
        2 => select(vec![
            json!(["client"]), json!(["client", "client"]), json!(["client", "another-client"]),
            json!([]), json!([1]), json!({"http://schemas.openid.net/event/backchannel-logout": {}}),
            json!({"http://schemas.openid.net/event/backchannel-logout": null}),
            json!({"http://schemas.openid.net/event/backchannel-logout": []}),
            json!({"http://schemas.openid.net/event/backchannel-logout": {"x": 1}}),
            json!({}), json!({"other": {}}),
        ]),
        2 => select(vec![
            json!(0), json!(-1), json!(1_700_000_000), json!(1_700_000_001),
            json!(1_699_999_999), json!(1_700_000_000.5), json!(1_700_000_120), json!(1e300),
            json!(null), json!(true), json!(false),
        ]),
        1 => json_value(),
    ]
}

fn logout_claim_name() -> impl Strategy<Value = String> {
    prop_oneof![
        8 => select(vec![
            "iss", "aud", "azp", "iat", "exp", "sub", "sid", "events", "nonce", "jti",
        ]).prop_map(str::to_owned),
        1 => ".{0,6}",
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4096, ..config() })]

    // Whatever JSON the signed payload holds.
    #[test]
    fn any_json_as_logout_claims_is_judged_by_the_rules(
        typ in logout_typ(),
        claims in json_value(),
        now in any::<u64>(),
    ) {
        holds(invariants::logout_token(typ.as_deref(), &claims, now))?;
    }

    // A token that meets every rule, with a few claims set to something else
    // or taken out, at a time around its expiry: the edit lands on a rule or
    // not, and the verdict follows.
    #[test]
    fn a_valid_logout_token_edited_in_a_few_places_is_judged_by_the_rules(
        typ in logout_typ(),
        edits in vec((logout_claim_name(), proptest::option::of(logout_claim_value())), 0..4),
        now_offset in prop_oneof![Just(0i64), -1000i64..1000, -200_000i64..200_000],
    ) {
        let now = LOGOUT_NOW.saturating_add_signed(now_offset);
        let mut claims = invariants::logout_base(LOGOUT_NOW);
        for (name, value) in edits {
            match value {
                Some(value) => { claims[name] = value; }
                None => { claims.as_object_mut().unwrap().remove(&name); }
            }
        }
        holds(invariants::logout_token(typ.as_deref(), &claims, now))?;
    }

    // The unedited token is accepted: the base the edits start from really
    // meets every rule, so a refusal above is the edit's doing.
    #[test]
    fn the_unedited_logout_token_is_accepted_until_its_expiry(
        typ in logout_typ(),
        now_offset in -200_000i64..200_000,
    ) {
        let now = LOGOUT_NOW.saturating_add_signed(now_offset);
        let claims = invariants::logout_base(LOGOUT_NOW);
        holds(invariants::logout_token(typ.as_deref(), &claims, now))?;
        let got = internals::check_logout_token(
            typ.as_deref(), &claims, invariants::LOGOUT_ISSUER, invariants::LOGOUT_CLIENT, now,
        );
        let typ_ok = typ.as_deref().is_none_or(|t| {
            let t = t.to_lowercase();
            matches!(t.strip_prefix("application/").unwrap_or(&t), "logout+jwt" | "jwt")
        });
        prop_assert_eq!(got.is_ok(), typ_ok && now < LOGOUT_NOW + 120_000);
    }
}
