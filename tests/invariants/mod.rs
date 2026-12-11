//! What must hold of the pure parts of the crate, written once.
//!
//! `tests/properties.rs` feeds these generated inputs and the fuzz targets in
//! `fuzz/` feed them whatever the fuzzer finds, so both assert the same
//! things. Every check reads like a statement a user of the crate could make
//! ("a lookalike name is not our cookie"), and where it needs a definition (an
//! RFC 2616 token, a canonical chunk name) the definition is written out here
//! from the spec, not taken from the code under test.
//!
//! Each check returns `Err(why)` instead of panicking, so proptest can shrink
//! and the fuzzer can abort with the message.
#![allow(dead_code)]

use std::collections::BTreeSet;

use rp_bff::{
    CookieKeys,
    internals::{
        self, CHUNK_BYTES, Change, MAX_CHUNKS, MAX_LOGINS, SESSION_COOKIE, cookie_pairs,
        join_session,
    },
};
use serde_json::Value;
use url::Url;

pub type Check = Result<(), String>;
pub type Jar = Vec<(String, String)>;

macro_rules! ensure {
    ($cond:expr, $($why:tt)+) => {
        if !$cond {
            return Err(format!($($why)+));
        }
    };
}

pub const LOGIN_PREFIX: &str = "__Host-bff-login-";
pub const CHUNK_PREFIX: &str = "__Host-bff-sess.";
/// Names the RP reads, one of each kind.
pub const NAMES_THE_RP_READS: [&str; 3] = [
    SESSION_COOKIE,
    "__Host-bff-sess.0",
    "__Host-bff-login-abcdefgh",
];

// ---------------------------------------------------------------- return_to

/// Whatever the input, the result is a path on this site (RFC 9700 2.1: the
/// client is no open redirector), and a second pass does not move it.
pub fn return_to(input: &str) -> Check {
    let out = internals::return_to(input);
    ensure!(out.starts_with('/'), "{out:?} is not absolute");
    ensure!(
        !out.starts_with("//") && !out.starts_with("/\\"),
        "{out:?} reads as another host"
    );
    ensure!(
        out.bytes().all(|b| b.is_ascii() && !b.is_ascii_control()),
        "{out:?} holds a byte a Location cannot"
    );
    ensure!(out.len() <= 512, "{} bytes", out.len());
    let app = Url::parse("https://app.example").unwrap();
    let resolved = app.join(&out).map_err(|e| format!("{out:?}: {e}"))?;
    ensure!(
        resolved.origin() == app.origin(),
        "{out:?} resolves to {resolved}"
    );
    let again = internals::return_to(&out);
    ensure!(again == out, "{out:?} became {again:?} on a second pass");
    Ok(())
}

// -------------------------------------------------------------- cookie_pairs

/// RFC 2616 2.2: a token is one or more CHARs that are not CTLs or separators.
pub fn is_rfc2616_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| (33..=126).contains(&b) && !b"()<>@,;:\\\"/[]?={}".contains(&b))
}

pub fn trim_sp_htab(b: &[u8]) -> &[u8] {
    let wsp = |c: &u8| *c == b' ' || *c == b'\t';
    let start = b.iter().position(|c| !wsp(c)).unwrap_or(b.len());
    let end = b.iter().rposition(|c| !wsp(c)).map_or(start, |i| i + 1);
    &b[start..end]
}

/// True when some `;`-separated piece of the header has exactly `name` in
/// front of its first `=`, after SP and HTAB trimming (RFC 6265 5.2).
pub fn header_has_pair_named(header: &[u8], name: &str) -> bool {
    header.split(|&b| b == b';').any(|piece| {
        piece
            .iter()
            .position(|&b| b == b'=')
            .is_some_and(|eq| trim_sp_htab(&piece[..eq]) == name.as_bytes())
    })
}

/// What the RP believes the browser sent, for any `Cookie` header bytes:
/// names are tokens, values are trimmed as a browser stores them, a name of
/// ours appears only if exactly those bytes stood in front of an `=`, and a
/// pair added after a `;` is found whatever came before it.
pub fn cookie_header(header: &[u8]) -> Check {
    for (name, value) in cookie_pairs(header) {
        ensure!(is_rfc2616_token(&name), "name {name:?} is not a token");
        ensure!(!value.contains(';'), "value {value:?} holds a `;`");
        ensure!(
            value.as_bytes() == trim_sp_htab(value.as_bytes()),
            "value {value:?} is untrimmed"
        );
        if NAMES_THE_RP_READS.contains(&name.as_str()) {
            ensure!(
                header_has_pair_named(header, &name),
                "{name:?} was read from {header:?}, where no such name stands"
            );
        }
    }
    let mut more = header.to_vec();
    more.extend(b";__Host-bff-session=zz");
    ensure!(
        cookie_pairs(&more).contains(&(SESSION_COOKIE.to_owned(), "zz".to_owned())),
        "a pair after `;` was not found in {header:?}"
    );
    Ok(())
}

/// The login cookie name for a callback's `state`: only ever a prefix plus 8
/// state-like bytes taken from the state, and it reads back from a header as
/// the same name.
pub fn login_cookie_name(state: &str) -> Check {
    let Some(name) = internals::login_cookie_name(state) else {
        return Ok(());
    };
    ensure!(is_rfc2616_token(&name), "{name:?} is not a token");
    let suffix = name
        .strip_prefix(LOGIN_PREFIX)
        .ok_or_else(|| format!("{name:?} lacks the prefix"))?;
    ensure!(suffix.len() == 8, "{name:?}");
    ensure!(
        suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "{name:?}"
    );
    ensure!(state.starts_with(suffix), "{name:?} is not from {state:?}");
    let header = format!("{name}=v");
    ensure!(
        cookie_pairs(header.as_bytes()) == [(name.clone(), "v".to_owned())],
        "{name:?} does not read back"
    );
    Ok(())
}

// ------------------------------------------------------------ login tickets

/// A ticket the crate made reads back as made.
pub fn ticket_round_trip(expires_at: u64) -> Check {
    let ticket = internals::new_login_ticket(expires_at);
    let (state, secret, at) = internals::parse_login_ticket(&ticket)
        .ok_or_else(|| format!("{ticket:?} does not parse"))?;
    ensure!(at == expires_at, "{at} != {expires_at}");
    ensure!(state != secret, "state and secret are equal");
    ensure!(
        ticket == format!("{state}.{secret}.{expires_at}"),
        "{ticket:?}"
    );
    let name = internals::login_cookie_name(&state).ok_or("a state makes no cookie name")?;
    ensure!(!name.contains(&secret), "the secret is in the cookie name");
    Ok(())
}

/// Anything that reads as a ticket has the shape the crate makes: two
/// 43-character tokens and a number, in front of which nothing else stands.
pub fn ticket_shape(value: &str) -> Check {
    let Some((state, secret, _)) = internals::parse_login_ticket(value) else {
        return Ok(());
    };
    for part in [&state, &secret] {
        ensure!(part.len() == 43, "{part:?} in {value:?}");
        ensure!(
            part.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "{part:?} in {value:?}"
        );
    }
    ensure!(
        value.starts_with(&format!("{state}.{secret}.")),
        "{value:?} does not start with its parts"
    );
    Ok(())
}

/// A changed ticket that still reads has other parts, or the same parts and
/// other expiry digits only. (The expiry orders old logins for dropping; the
/// secret is what finishes one. `tests/flow_model.rs` forges cookies end to
/// end.)
pub fn ticket_changed(original: &str, changed: &str) -> Check {
    ticket_shape(changed)?;
    let (Some((s1, k1, _)), Some((s2, k2, _))) = (
        internals::parse_login_ticket(original),
        internals::parse_login_ticket(changed),
    ) else {
        return Ok(());
    };
    if (s1.as_str(), k1.as_str()) == (s2.as_str(), k2.as_str()) {
        ensure!(
            changed.starts_with(&format!("{s1}.{k1}.")),
            "{changed:?} keeps the parts of {original:?} but not their place"
        );
    }
    Ok(())
}

// ----------------------------------------------------------------- seal/open

fn flip_bit(sealed: &str, at: usize, bit: u8) -> Option<String> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let mut bytes = URL_SAFE_NO_PAD.decode(sealed).ok()?;
    let at = at % bytes.len();
    bytes[at] ^= 1 << (bit % 8);
    Some(URL_SAFE_NO_PAD.encode(bytes))
}

/// Seals `value` under `aad`, then: it opens to `value` and nothing else; a
/// changed bit, a changed character, a cut, an extension, or another AAD
/// does not open.
pub fn sealed_value(
    keys: &CookieKeys,
    value: &Value,
    aad: &str,
    other_aad: &str,
    at: usize,
    byte: u8,
    extra: &[u8],
) -> Check {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let sealed = internals::seal(keys, aad, value).ok_or("did not seal")?;
    ensure!(
        sealed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "{sealed:?} is not cookie-safe"
    );
    ensure!(
        internals::open(keys, aad, &sealed).as_ref() == Some(value),
        "{value} did not come back"
    );
    if other_aad != aad {
        ensure!(
            internals::open(keys, other_aad, &sealed).is_none(),
            "opened under {other_aad:?}, sealed under {aad:?}"
        );
    }
    let bit = byte % 8;
    if let Some(flipped) = flip_bit(&sealed, at, bit) {
        ensure!(
            internals::open(keys, aad, &flipped).is_none(),
            "a flipped bit opened"
        );
    }
    let mut swapped = sealed.clone().into_bytes();
    let i = at % swapped.len();
    let to = b"AZaz09-_"[usize::from(byte) % 8];
    if swapped[i] != to {
        swapped[i] = to;
        let swapped = String::from_utf8(swapped).unwrap();
        ensure!(
            internals::open(keys, aad, &swapped).is_none(),
            "a changed character opened: {swapped}"
        );
    }
    ensure!(
        internals::open(keys, aad, &sealed[..at % sealed.len()]).is_none(),
        "a cut string opened"
    );
    let mut bytes = URL_SAFE_NO_PAD.decode(&sealed).unwrap();
    bytes.truncate(at % bytes.len());
    ensure!(
        internals::open(keys, aad, &URL_SAFE_NO_PAD.encode(&bytes)).is_none(),
        "a cut value opened"
    );
    let mut bytes = URL_SAFE_NO_PAD.decode(&sealed).unwrap();
    bytes.extend(extra.iter().chain(&[byte]));
    ensure!(
        internals::open(keys, aad, &URL_SAFE_NO_PAD.encode(&bytes)).is_none(),
        "an extended value opened"
    );
    Ok(())
}

/// Anything not made by `seal` under the key does not open.
pub fn open_junk(keys: &CookieKeys, aad: &str, junk: &str) -> Check {
    ensure!(
        internals::open(keys, aad, junk).is_none(),
        "{junk:?} opened"
    );
    Ok(())
}

/// Key rotation: the new key seals; old values open while the old key is
/// listed and stop when it is removed; the old key does not open new ones.
pub fn rotation(old: [u8; 32], new: [u8; 32], other: [u8; 32], value: &Value) -> Check {
    if old == new || old == other || new == other {
        return Ok(());
    }
    let keys = |k| CookieKeys::new(k, []);
    let sealed_old = internals::seal(&keys(old), "n", value).ok_or("did not seal")?;
    let rotated = CookieKeys::new(new, [other, old]);
    ensure!(
        internals::open(&rotated, "n", &sealed_old).as_ref() == Some(value),
        "the old value does not open while its key is listed"
    );
    ensure!(
        internals::open(&keys(new), "n", &sealed_old).is_none(),
        "the old value opened under the new key alone"
    );
    ensure!(
        internals::open(&CookieKeys::new(new, [other]), "n", &sealed_old).is_none(),
        "the old value opened after its key was removed"
    );
    let sealed_new = internals::seal(&rotated, "n", value).ok_or("did not seal")?;
    ensure!(
        internals::open(&keys(new), "n", &sealed_new).as_ref() == Some(value),
        "a new value is not sealed under the new key"
    );
    ensure!(
        internals::open(&keys(old), "n", &sealed_new).is_none()
            && internals::open(&keys(other), "n", &sealed_new).is_none(),
        "a new value opened under another key"
    );
    Ok(())
}

// ----------------------------------------------------------- session chunks

/// What a browser does with `Set-Cookie` lines: a set replaces the cookie of
/// that name, a removal drops it.
pub fn apply(jar: &[(String, String)], changes: &[Change]) -> Jar {
    let mut jar = jar.to_vec();
    for (name, value) in changes {
        jar.retain(|(n, _)| n != name);
        if let Some(value) = value {
            jar.push((name.clone(), value.clone()));
        }
    }
    jar
}

/// `<prefix><n>` where `n` is written the one way the RP writes it.
pub fn canonical_chunk(name: &str) -> Option<usize> {
    let n = name.strip_prefix(CHUNK_PREFIX)?;
    let i: usize = n.parse().ok()?;
    (i.to_string() == n).then_some(i)
}

/// The most sealed bytes that fit in `MAX_CHUNKS` chunks (two go to `<n>.`).
pub const SESSION_LIMIT: usize = CHUNK_BYTES * MAX_CHUNKS - 2;

/// Writing a session. Over the limit it is refused. Within it, whatever
/// stale chunks the browser held, reading back gives exactly what was written
/// and no canonical chunk beyond it is left; cookies that are not canonical
/// chunks are not touched. `sealed` must be ASCII, as `seal` makes it.
pub fn session_write(sealed: &str, sent: &Jar) -> Check {
    let changes = internals::set_session(sealed, sent);
    if sealed.len() > SESSION_LIMIT {
        ensure!(changes.is_none(), "{} bytes were accepted", sealed.len());
        return Ok(());
    }
    let changes = changes.ok_or_else(|| format!("{} bytes were refused", sealed.len()))?;
    let after = apply(sent, &changes);
    ensure!(
        join_session(&after).as_deref() == Some(sealed),
        "the session did not read back"
    );
    let names: Vec<_> = changes.iter().map(|(n, _)| n).collect();
    ensure!(
        names.len() == names.iter().collect::<BTreeSet<_>>().len(),
        "a cookie is named twice in {changes:?}"
    );
    let count = (sealed.len() + 2).div_ceil(CHUNK_BYTES);
    let chunks: BTreeSet<usize> = after
        .iter()
        .filter_map(|(n, _)| canonical_chunk(n))
        .collect();
    ensure!(
        chunks == (0..count).collect(),
        "chunks {chunks:?} remain, expected 0..{count}"
    );
    for (name, value) in changes.iter().filter_map(|(n, v)| Some((n, v.as_ref()?))) {
        ensure!(canonical_chunk(name).is_some(), "{name:?} is not a chunk");
        ensure!(
            value.len() <= CHUNK_BYTES,
            "{} bytes in {name}",
            value.len()
        );
    }
    for (n, v) in sent.iter().filter(|(n, _)| canonical_chunk(n).is_none()) {
        ensure!(
            after.contains(&(n.clone(), v.clone())),
            "{n} is not a chunk but changed"
        );
    }
    Ok(())
}

/// A shorter session written over a longer one's leftovers (by a response
/// that did not see them) reads as the shorter one.
pub fn session_shrinks(long: &str, short: &str) -> Check {
    if long.len() > SESSION_LIMIT || short.len() > SESSION_LIMIT {
        return Ok(());
    }
    let first = apply(
        &[],
        &internals::set_session(long, &[]).ok_or("the long session was refused")?,
    );
    let written = internals::set_session(short, &[]).ok_or("the short session was refused")?;
    let after = apply(&first, &written);
    ensure!(
        join_session(&after).as_deref() == Some(short),
        "the leftovers of a longer session were joined"
    );
    Ok(())
}

/// Logout removes every chunk the browser sent, and nothing else.
pub fn session_clear(sent: &Jar) -> Check {
    let changes = internals::clear_session(sent);
    for (name, value) in &changes {
        ensure!(value.is_none(), "{name} is set by a logout");
        ensure!(canonical_chunk(name).is_some(), "{name} is not a chunk");
        ensure!(sent.iter().any(|(n, _)| n == name), "{name} was not sent");
    }
    let after = apply(sent, &changes);
    ensure!(
        after.iter().all(|(n, _)| canonical_chunk(n).is_none()),
        "a chunk is left after logout"
    );
    ensure!(join_session(&after).is_none(), "a session is left");
    for (n, v) in sent.iter().filter(|(n, _)| canonical_chunk(n).is_none()) {
        ensure!(
            after.contains(&(n.clone(), v.clone())),
            "{n} is not a chunk but changed"
        );
    }
    Ok(())
}

// ------------------------------------------------------------- stale_logins

/// A new login adds one cookie; the browser then holds at most `MAX_LOGINS`
/// readable ones and no unreadable one, only login cookies were touched, and
/// what goes is what expires first (ties: sent first). Readable means the
/// value is a decimal number, which is its expiry.
pub fn stale_logins(sent: &Jar) -> Check {
    let expires = |_: &str, v: &str| v.parse::<u64>().ok();
    let removals = internals::stale_logins(sent, expires);
    let is_login = |n: &str| n.starts_with(LOGIN_PREFIX);

    let mut removed = BTreeSet::new();
    for (name, value) in &removals {
        ensure!(value.is_none(), "{name} is set");
        ensure!(is_login(name), "{name} is not a login cookie");
        ensure!(sent.iter().any(|(n, _)| n == name), "{name} was not sent");
        ensure!(removed.insert(name.clone()), "{name} removed twice");
    }
    let after = apply(sent, &removals);
    for (n, v) in sent.iter().filter(|(n, _)| !is_login(n)) {
        ensure!(
            after.contains(&(n.clone(), v.clone())),
            "{n} is not a login cookie but was removed"
        );
    }
    ensure!(
        after
            .iter()
            .all(|(n, v)| !is_login(n) || expires(n, v).is_some()),
        "an unreadable login stayed"
    );
    let before: Vec<(usize, &str, u64)> = sent
        .iter()
        .enumerate()
        .filter(|(_, (n, _))| is_login(n))
        .filter_map(|(i, (n, v))| Some((i, n.as_str(), expires(n, v)?)))
        .collect();
    let kept: Vec<_> = before
        .iter()
        .filter(|(_, n, _)| !removed.contains(*n))
        .collect();
    ensure!(
        kept.len() < MAX_LOGINS,
        "{} kept, with the new one over {MAX_LOGINS}",
        kept.len()
    );
    ensure!(
        kept.len() == before.len().min(MAX_LOGINS - 1),
        "{} kept of {}",
        kept.len(),
        before.len()
    );
    for (ri, rn, re) in before.iter().filter(|(_, n, _)| removed.contains(*n)) {
        for (ki, _, ke) in kept.iter().copied() {
            ensure!(
                (re, ri) < (ke, ki),
                "{rn} (expires {re}) went but a later one stayed"
            );
        }
    }
    Ok(())
}

// -------------------------------------------------------------- login query

const PROMPTS: [&str; 3] = ["login", "consent", "select_account"];

/// `max_age` as `/auth/login` documents it: ASCII digits, at most one year.
fn max_age_secs(v: &str) -> Option<u32> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = v.trim_start_matches('0');
    if digits.len() > 10 {
        return None;
    }
    let secs: u64 = if digits.is_empty() {
        0
    } else {
        digits.parse().ok()?
    };
    u32::try_from(secs)
        .ok()
        .filter(|&s| s <= internals::MAX_AGE_CAP_SECS)
}

fn login_query_shape(raw: &str) -> Check {
    let (to, prompt, max_age) = internals::login_query(raw);
    return_to(&to)?;
    ensure!(
        prompt.is_none_or(|p| PROMPTS.contains(&p)),
        "prompt {prompt:?} is not one /auth/login forwards"
    );
    ensure!(
        max_age.is_none_or(|s| s <= internals::MAX_AGE_CAP_SECS),
        "max_age {max_age:?} is past the cap"
    );
    Ok(())
}

/// Any text after the `?` of `/auth/login`: what comes out is a local path, a
/// prompt from the short list and a `max_age` within the cap.
pub fn login_query_any(raw: &str) -> Check {
    login_query_shape(raw)
}

/// A query made of `pairs`, in order. A parameter counts when it appears once
/// and parses; a repeat or a bad value drops that parameter and no other, and
/// parameters the route does not know change nothing.
pub fn login_query_pairs(pairs: &[(String, String)]) -> Check {
    let raw = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    login_query_shape(&raw)?;
    let once = |name: &str| {
        let mut it = pairs.iter().filter(|(k, _)| k == name).map(|(_, v)| v);
        match (it.next(), it.next()) {
            (Some(v), None) => Some(v.as_str()),
            _ => None,
        }
    };
    let (to, prompt, max_age) = internals::login_query(&raw);
    let want_to = once("return_to").map_or_else(|| "/".to_owned(), internals::return_to);
    ensure!(
        to == want_to,
        "return_to {to:?}, wanted {want_to:?} from {raw:?}"
    );
    let want_prompt = once("prompt").filter(|p| PROMPTS.contains(p));
    ensure!(
        prompt == want_prompt,
        "prompt {prompt:?}, wanted {want_prompt:?} from {raw:?}"
    );
    let want_age = once("max_age").and_then(max_age_secs);
    ensure!(
        max_age == want_age,
        "max_age {max_age:?}, wanted {want_age:?} from {raw:?}"
    );

    let mut more = raw.clone();
    more.push_str("&unrelated=1&prompt_=login&x[]=2");
    ensure!(
        internals::login_query(&more) == (to.clone(), prompt, max_age),
        "an unknown parameter changed the result of {raw:?}"
    );
    Ok(())
}

// ---------------------------------------------------------------- auth_time

/// The callback's `auth_time` check, against the rules in docs and OIDC Core
/// 3.1.3.7 step 13, in exact (wide) arithmetic: nothing wraps, and
/// - an `auth_time` more than the skew after `now` is refused, for any login;
/// - a login that asked for neither `prompt=login` nor `max_age` takes any
///   other `auth_time`, none included;
/// - otherwise `auth_time` must be there, and for `prompt=login` be no more
///   than the skew before the login began, and for `max_age` be within
///   `max_age` plus the skew of now.
///
/// Both ways: what the rules accept is accepted, what they refuse is refused.
pub fn auth_time(
    prompt: Option<&str>,
    max_age: Option<&str>,
    auth_time: Option<u64>,
    started_at: u64,
    now: u64,
) -> Check {
    let got = internals::check_auth_time(prompt, max_age, auth_time, started_at, now);
    let skew = u128::from(internals::AUTH_TIME_SKEW_MS);
    let (now, started) = (u128::from(now), u128::from(started_at));
    let login = prompt == Some("login");
    let age = max_age.and_then(max_age_secs).map(|s| u128::from(s) * 1000);

    let accepted = match auth_time.map(u128::from) {
        Some(t) if t > now + skew => false,
        _ if !login && age.is_none() => true,
        None => false,
        Some(t) => (!login || t + skew >= started) && age.is_none_or(|age| t + age + skew >= now),
    };
    ensure!(
        got.is_ok() == accepted,
        "prompt {prompt:?} max_age {max_age:?} auth_time {auth_time:?} started {started} now {now}: got {got:?}, the rules say {}",
        if accepted { "accept" } else { "refuse" }
    );
    Ok(())
}

// ------------------------------------------------------------ logout tokens

pub const LOGOUT_ISSUER: &str = "https://op.example";
pub const LOGOUT_CLIENT: &str = "client";
pub const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// A Back-Channel Logout token's claims that meet every rule at `now`
/// (milliseconds): the base that edits start from.
pub fn logout_base(now: u64) -> Value {
    let secs = now / 1000;
    serde_json::json!({
        "iss": LOGOUT_ISSUER,
        "aud": LOGOUT_CLIENT,
        "iat": secs,
        "exp": secs + 120,
        "jti": "j",
        "sub": "user",
        "sid": "session",
        "events": { LOGOUT_EVENT: {} },
    })
}

/// A JWT NumericDate, as a number of milliseconds: any JSON number that is
/// not negative (RFC 7519 2).
fn numeric_date(v: Option<&Value>) -> Option<f64> {
    v?.as_f64().filter(|secs| *secs >= 0.0).map(|s| s * 1000.0)
}

/// What Back-Channel Logout 1.0 §2.4 and §2.6 say about a token that has been
/// signed by the OP, written out again: `Some(markers)` when every rule
/// holds, each marker a `(kind, value)`. This crate also refuses an empty `sub` or `sid` and any audience
/// but its own, as for ID tokens (OIDC Core 3.1.3.7 step 3).
fn logout_spec(typ: Option<&str>, claims: &Value, now: u64) -> Option<Vec<(&'static str, String)>> {
    let claims = claims.as_object()?;
    let string = |name: &str| claims.get(name).and_then(Value::as_str);

    // `typ`: absent, or a logout token's or a plain JWT's, as a media type.
    if let Some(typ) = typ {
        let typ = typ.to_lowercase();
        let short = typ.strip_prefix("application/").unwrap_or(&typ);
        if short != "logout+jwt" && short != "jwt" {
            return None;
        }
    }
    // iss: exactly the issuer.
    if string("iss") != Some(LOGOUT_ISSUER) {
        return None;
    }
    // aud: this client, and no other. With several values, azp says so.
    let audiences: Vec<&str> = match claims.get("aud")? {
        Value::String(one) => vec![one],
        Value::Array(many) => many.iter().map(|v| v.as_str()).collect::<Option<_>>()?,
        _ => return None,
    };
    if audiences.is_empty() || audiences.iter().any(|a| *a != LOGOUT_CLIENT) {
        return None;
    }
    match claims.get("azp") {
        None if audiences.len() > 1 => return None,
        Some(azp) if azp.as_str() != Some(LOGOUT_CLIENT) => return None,
        _ => {}
    }
    // iat and exp: times; exp not reached.
    numeric_date(claims.get("iat"))?;
    if numeric_date(claims.get("exp"))? <= now as f64 {
        return None;
    }
    // events: an object with the member, an object.
    claims
        .get("events")?
        .as_object()?
        .get(LOGOUT_EVENT)?
        .as_object()?;
    // nonce: not there at all.
    if claims.contains_key("nonce") {
        return None;
    }
    // sub and sid: each a non-empty string if there; one at least. A sid
    // names the session; with a sub too, the user's sessions that have no sid
    // may be that session, so they end as well. A sub alone ends the user's.
    let id = |name: &str| match claims.get(name) {
        None => Some(None),
        Some(Value::String(s)) if !s.is_empty() => Some(Some(s.clone())),
        Some(_) => None,
    };
    match (id("sid")?, id("sub")?) {
        (Some(sid), None) => Some(vec![("sid", sid)]),
        (Some(sid), Some(sub)) => Some(vec![("sid", sid), ("sub without sid", sub)]),
        (None, Some(sub)) => Some(vec![("sub", sub)]),
        (None, None) => None,
    }
}

/// Any `typ` and any claims at all: the rules decide, in both directions. A
/// token is accepted only if every rule holds, and one that meets them all is
/// accepted; nothing panics. An accepted token writes the markers the rules
/// say: the one session its `sid` names (and, with a `sub`, that user's
/// sessions without a `sid`), or, with no `sid`, every session of its user.
pub fn logout_token(typ: Option<&str>, claims: &Value, now: u64) -> Check {
    let got = internals::check_logout_token(typ, claims, LOGOUT_ISSUER, LOGOUT_CLIENT, now);
    let want = logout_spec(typ, claims, now);
    ensure!(
        got.as_ref().ok() == want.as_ref(),
        "typ {typ:?} claims {claims} now {now}: got {got:?}, the rules say {want:?}"
    );
    if let Err(why) = &got {
        // What the RP logs holds nothing the sender chose.
        ensure!(
            !why.contains('\n') && !claims.to_string().contains(why.as_str()),
            "{why:?}"
        );
    }
    Ok(())
}
