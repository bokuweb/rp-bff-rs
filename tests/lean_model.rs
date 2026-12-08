//! Differential test: the Lean models in `formal/` against the Rust code.
//!
//! `rpbff-model` (built by `lake build` in `formal/`) answers the same questions as the
//! pure functions in `rp_bff::internals`: `ReturnTo::parse`, the `Cookie` header reader,
//! and the session chunk functions. Each test generates inputs with proptest, biased
//! toward the bytes the code branches on, sends them through one model process, and
//! asserts that the Rust answer equals the model's on every one. The theorems in `formal/`
//! are about the model, so this test is what ties them to the code.
//!
//! Set `RP_BFF_LEAN_MODEL` to the path of the `rpbff-model` binary. Without it each test
//! prints a skip line and passes, so a plain `cargo test --features internals` needs no
//! Lean. `RP_BFF_LEAN_CASES` sets the cases per function (default 12000).

use std::{
    collections::HashSet,
    env,
    io::{BufRead, BufReader, BufWriter, Write},
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    thread,
};

use proptest::{
    prelude::*,
    strategy::ValueTree,
    test_runner::{Config, RngAlgorithm, TestRng, TestRunner},
};
use rp_bff::internals::{self, Change};

const DEFAULT_CASES: usize = 12_000;

// ---------------------------------------------------------------------------
// The model process
// ---------------------------------------------------------------------------

struct Model {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl Model {
    fn start(binary: &PathBuf) -> Self {
        let mut child = Command::new(binary)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap_or_else(|e| panic!("could not start {}: {e}", binary.display()));
        let stdin = BufWriter::new(child.stdin.take().expect("piped"));
        let stdout = BufReader::new(child.stdout.take().expect("piped"));
        Self {
            child,
            stdin,
            stdout,
        }
    }

    /// One answer per request, in order. A writer thread feeds the model while this
    /// thread reads, so neither pipe can fill and stall the other.
    fn ask(&mut self, requests: &[String]) -> Vec<String> {
        let Self { stdin, stdout, .. } = self;
        thread::scope(|scope| {
            let writer = scope.spawn(move || {
                for request in requests {
                    stdin.write_all(request.as_bytes()).expect("write to model");
                    stdin.write_all(b"\n").expect("write to model");
                }
                stdin.flush().expect("flush to model");
            });
            let mut answers = Vec::with_capacity(requests.len());
            for _ in requests {
                let mut line = String::new();
                let read = stdout.read_line(&mut line).expect("read from model");
                assert!(
                    read > 0,
                    "the model exited before it answered every request"
                );
                answers.push(line.trim_end_matches('\n').to_owned());
            }
            writer.join().expect("writer thread");
            answers
        })
    }
}

impl Drop for Model {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn model_binary() -> Option<PathBuf> {
    match env::var_os("RP_BFF_LEAN_MODEL") {
        Some(path) => Some(PathBuf::from(path)),
        None => {
            println!(
                "lean_model: skipped, RP_BFF_LEAN_MODEL is not set \
                 (build the model with `cd formal && lake build rpbff-model`)"
            );
            None
        }
    }
}

fn case_count() -> usize {
    env::var("RP_BFF_LEAN_CASES")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(DEFAULT_CASES)
}

/// A fixed seed, so a failure reproduces; `RP_BFF_LEAN_SEED` picks another.
fn runner() -> TestRunner {
    let mut seed = [0u8; 32];
    let n: u64 = env::var("RP_BFF_LEAN_SEED")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0x1ea7_0001);
    seed[..8].copy_from_slice(&n.to_le_bytes());
    TestRunner::new_with_rng(
        Config {
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
    )
}

fn sample<S: Strategy>(strategy: &S, n: usize, runner: &mut TestRunner) -> Vec<S::Value> {
    (0..n)
        .map(|_| strategy.new_tree(runner).expect("generate").current())
        .collect()
}

/// Sends `request(input)` for every input to the model and compares its answer with
/// `rust(input)`. Reports the shortest disagreeing request.
fn differential<S: Strategy>(
    name: &str,
    strategy: S,
    request: impl Fn(&S::Value) -> String,
    rust: impl Fn(&S::Value) -> String,
) {
    let Some(binary) = model_binary() else {
        return;
    };
    let cases = case_count();
    let inputs = sample(&strategy, cases, &mut runner());
    let requests: Vec<String> = inputs.iter().map(&request).collect();
    let answers = Model::start(&binary).ask(&requests);
    assert_eq!(answers.len(), requests.len());

    let mut disagreements: Vec<(&String, String, &String)> = Vec::new();
    for ((input, request), answer) in inputs.iter().zip(&requests).zip(&answers) {
        let expected = rust(input);
        if expected != *answer {
            disagreements.push((request, expected, answer));
        }
    }
    if let Some((request, expected, answer)) = disagreements
        .iter()
        .min_by_key(|(request, _, _)| request.len())
    {
        panic!(
            "{name}: Rust and the Lean model disagree on {} of {cases} cases.\n\
             shortest request: {}\nrust:  {}\nmodel: {}",
            disagreements.len(),
            clip(request),
            clip(expected),
            clip(answer),
        );
    }
    let distinct: HashSet<&String> = answers.iter().collect();
    let interesting = answers
        .iter()
        .filter(|a| !matches!(a.as_str(), "-" | "none" | "2f"))
        .count();
    println!(
        "lean_model: {name}: Rust agrees with the model on {cases} cases \
         ({} distinct answers, {interesting} not the empty answer)",
        distinct.len()
    );
}

fn clip(s: &str) -> String {
    if s.len() <= 400 {
        s.to_owned()
    } else {
        format!("{}... ({} bytes)", &s[..400], s.len())
    }
}

// ---------------------------------------------------------------------------
// The wire format shared with formal/Model.lean
// ---------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

type Jar = Vec<(String, String)>;

fn pairs_wire(pairs: &[(String, String)]) -> String {
    if pairs.is_empty() {
        return "-".to_owned();
    }
    pairs
        .iter()
        .map(|(n, v)| format!("{}:{}", hex(n.as_bytes()), hex(v.as_bytes())))
        .collect::<Vec<_>>()
        .join(",")
}

fn changes_wire(changes: &[Change]) -> String {
    if changes.is_empty() {
        return "-".to_owned();
    }
    changes
        .iter()
        .map(|(name, value)| match value {
            Some(v) => format!("s:{}:{}", hex(name.as_bytes()), hex(v.as_bytes())),
            None => format!("r:{}", hex(name.as_bytes())),
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn join_answer(jar: &[(String, String)]) -> String {
    match internals::join_session(jar) {
        Some(sealed) => format!("some {}", hex(sealed.as_bytes())),
        None => "none".to_owned(),
    }
}

fn set_answer(sealed: &str, jar: &[(String, String)]) -> String {
    match internals::set_session(sealed, jar) {
        Some(changes) => format!("some {}", changes_wire(&changes)),
        None => "none".to_owned(),
    }
}

/// The browser applies each `Set-Cookie`: one cookie per name, a set replaces it, a
/// removal drops it. The same rule as `apply1` in formal/RpBff/SessionChunks.lean.
fn apply(jar: &[(String, String)], changes: &[Change]) -> Jar {
    let mut jar = jar.to_vec();
    for (name, value) in changes {
        jar.retain(|(n, _)| n != name);
        if let Some(value) = value {
            jar.insert(0, (name.clone(), value.clone()));
        }
    }
    jar
}

// ---------------------------------------------------------------------------
// Inputs, biased toward the bytes the code branches on
// ---------------------------------------------------------------------------

fn pick<T: Clone + std::fmt::Debug + 'static>(items: &[T]) -> BoxedStrategy<T> {
    prop::sample::select(items.to_vec()).boxed()
}

fn plain_char() -> impl Strategy<Value = char> {
    prop_oneof![
        8 => pick(&['/', '\\', '=', ';', ' ', '%', '?', '#', 'a', 'Z', '0', '.', '-', '"', '<']),
        4 => pick(&[
            '\u{a0}', '\u{a1}', '\u{ff}', '\u{100}', '\u{7ff}', '\u{800}', '\u{2028}', '\u{3000}',
            'あ', '記', '\u{ffff}', '\u{10000}', '😀', '\u{10ffff}',
        ]),
        1 => any::<char>().prop_filter("not a control character", |c| !c.is_control()),
    ]
}

fn return_to_char() -> impl Strategy<Value = char> {
    prop_oneof![
        10 => plain_char(),
        2 => pick(&['\0', '\t', '\n', '\r', '\u{1f}', '\u{7f}']),
        2 => pick(&['\u{80}', '\u{85}', '\u{9f}']),
        1 => any::<char>(),
    ]
}

fn return_to_input() -> impl Strategy<Value = String> {
    let prefix = pick(&[
        "", "/", "//", "/\\", "/a", "/ ", "/\u{85}", "\u{85}", "/\u{80}", "/\u{9f}", "/\u{a0}",
        "/\t",
    ]);
    // Paths whose encoded form sits around the 512 byte cap.
    let near_cap = pick(&[
        ('a', 505usize, 520usize),
        ('é', 80, 90),
        ('あ', 54, 58),
        ('😀', 40, 44),
    ])
    .prop_flat_map(|(c, lo, hi)| (Just(c), lo..hi, 0usize..6))
    .prop_map(|(c, n, pad)| format!("/{}{}", c.to_string().repeat(n), "a".repeat(pad)));
    prop_oneof![
        5 => (prefix, prop::collection::vec(return_to_char(), 0..24))
            .prop_map(|(p, cs)| format!("{p}{}", cs.into_iter().collect::<String>())),
        5 => prop::collection::vec(plain_char(), 0..30)
            .prop_map(|cs| format!("/{}", cs.into_iter().collect::<String>())),
        3 => near_cap,
        1 => any::<String>(),
        1 => any::<String>().prop_map(|s| format!("/{s}")),
    ]
}

fn header_byte() -> impl Strategy<Value = u8> {
    prop_oneof![
        10 => pick(b"=; \t%\"()<>@,:\\/[]?{}aZ0-_.!~"),
        3 => pick(&[0x00u8, 0x0b, 0x0c, b'\r', b'\n', 0x1f, 0x7f]),
        3 => 0x80u8..=0xff,
        2 => any::<u8>(),
    ]
}

fn cookie_piece() -> impl Strategy<Value = Vec<u8>> {
    let ws = prop_oneof![
        10 => pick(&[&b""[..], b" ", b"\t", b" \t "]),
        3 => pick(&[&b"\xc2\xa0"[..], b"\x0b", b"\xe3\x80\x80", b"\r"]),
    ]
    .boxed();
    let name = prop_oneof![
        6 => pick(&[
            &b"__Host-bff-session"[..],
            b"__Host-bff-sess.0",
            b"lang",
            b"a",
            b"__%48ost-bff-session",
            b"__host-bff-session",
            b"x y",
            b"",
            b"n\xc3\xa9",
            b"a=b",
            b"\xe2\x80\x8b__Host-bff-session",
        ])
        .prop_map(<[u8]>::to_vec),
        2 => prop::collection::vec(header_byte(), 0..8),
    ];
    // Valid and invalid UTF-8, around every boundary of the well-formed table.
    let value = prop_oneof![
        6 => pick(&[
            &b"id"[..],
            b"",
            b"\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e",
            b"\xf0\x9f\x98\x80",
            b"\xc0\x80",
            b"\xc1\xbf",
            b"\xc2\x80",
            b"\xdf\xbf",
            b"\xe0\x80\x80",
            b"\xe0\xa0\x80",
            b"\xed\x9f\xbf",
            b"\xed\xa0\x80",
            b"\xee\x80\x80",
            b"\xef\xbf\xbf",
            b"\xf0\x8f\xbf\xbf",
            b"\xf0\x90\x80\x80",
            b"\xf4\x8f\xbf\xbf",
            b"\xf4\x90\x80\x80",
            b"\xf5\x80\x80\x80",
            b"\xe3\x81",
            b"\xf0\x9f\x98",
            b"\xc2",
            b"\xff",
            b"\x80",
            b"\xbf",
        ])
        .prop_map(<[u8]>::to_vec),
        3 => prop::collection::vec(header_byte(), 0..8),
    ];
    (
        ws.clone(),
        name,
        ws.clone(),
        pick(&[&b"="[..], b"=", b"=", b"", b"=="]),
        ws.clone(),
        value,
        ws,
    )
        .prop_map(|(w1, name, w2, eq, w3, value, w4)| {
            [w1, &name[..], w2, eq, w3, &value[..], w4].concat()
        })
}

fn cookie_header() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        6 => (prop::collection::vec(cookie_piece(), 0..5), pick(&[&b";"[..], b"; ", b";\t", b";;"]))
            .prop_map(|(pieces, sep)| pieces.join(sep)),
        3 => prop::collection::vec(header_byte(), 0..40),
        1 => Just(Vec::new()),
    ]
}

fn chunk_name() -> impl Strategy<Value = String> {
    let noncanonical: Vec<String> = [
        ".00",
        ".01",
        ".+1",
        ".+0",
        ".1 ",
        ".-1",
        ".",
        "",
        ".\u{661}",
        ".1e1",
        ".4294967296",
        ".18446744073709551615",
        ".18446744073709551616",
        ".99999999999999999999999",
        ".0000000000000000000000001",
        ".\u{663}",
        ".1.",
        ".0x1",
        ".٠",
    ]
    .iter()
    .map(|s| format!("__Host-bff-sess{s}"))
    .collect();
    prop_oneof![
        8 => (0usize..7).prop_map(|i| format!("__Host-bff-sess.{i}")),
        5 => pick(&noncanonical),
        2 => pick(&[
            "__Host-bff-sess".to_owned(),
            "__Host-bff-sess0".to_owned(),
            "x".to_owned(),
            "__Host-bff-session".to_owned(),
            "_Host-bff-sess.0".to_owned(),
            "__Host-bff-login-aaaaaaaa".to_owned(),
            "__host-bff-sess.0".to_owned(),
        ]),
        1 => "\\PC{0,6}",
    ]
}

fn dotted_text(max: usize) -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            6 => pick(&['a', 'b', 'Z', '0', '-', '_', '=']),
            2 => Just('.'),
            1 => pick(&['é', 'あ', ' ']),
        ],
        0..max,
    )
    .prop_map(|cs| cs.into_iter().collect())
}

fn chunk_value() -> impl Strategy<Value = String> {
    let digit = pick(&[
        "0", "1", "2", "3", "4", "5", "9", "10", "+1", "01", "a", "", " 1", "\u{661}", "1 ", "00",
    ]);
    prop_oneof![
        6 => (digit, dotted_text(10)).prop_map(|(d, rest)| format!("{d}.{rest}")),
        2 => pick(&["", ".", "1", "1.", "x", "..", "5.", "9."]).prop_map(str::to_owned),
        2 => dotted_text(12),
    ]
}

/// A jar for `join`: mostly a session `set_session` could have written, then broken in
/// the ways a browser can: a chunk missing, one left over from another session, a name in
/// a spelling that is not canonical, the same name twice.
fn session_jar() -> impl Strategy<Value = Jar> {
    let session = (1usize..=5)
        .prop_flat_map(|m| {
            let count = prop_oneof![3 => Just(m), 1 => 0usize..=6];
            (count, prop::collection::vec(dotted_text(10), m))
        })
        .prop_map(|(count, parts)| {
            let mut jar = Vec::new();
            for (i, part) in parts.iter().enumerate() {
                let value = if i == 0 {
                    format!("{count}.{part}")
                } else {
                    part.clone()
                };
                jar.push((format!("__Host-bff-sess.{i}"), value));
            }
            jar
        });
    let extras = prop::collection::vec((chunk_name(), chunk_value()), 0..3).boxed();
    prop_oneof![
        5 => (session, extras.clone(), any::<bool>(), prop::option::of(0usize..6)).prop_map(
            |(mut jar, extras, reversed, dropped)| {
                if let Some(i) = dropped
                    && i < jar.len()
                {
                    jar.remove(i);
                }
                jar.extend(extras);
                if reversed {
                    jar.reverse();
                }
                jar
            }
        ),
        3 => prop::collection::vec((chunk_name(), chunk_value()), 0..8),
        1 => Just(Vec::new()),
    ]
}

/// The cookies a browser holds before a write: chunks of an older session, in any spelling.
fn prior_jar() -> impl Strategy<Value = Jar> {
    prop::collection::vec((chunk_name(), dotted_text(6)), 0..8)
}

/// A sealed session: base64url plus the characters that make `join` and `split_once`
/// interesting, with lengths at each chunk boundary (`<n>.` takes two bytes of the first).
fn sealed() -> impl Strategy<Value = String> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.=";
    let around_boundary = ((1usize..=5), (-3i64..=3)).prop_map(|(k, d)| {
        usize::try_from((3800 * k as i64 - 2 + d).max(0)).expect("non-negative")
    });
    prop_oneof![
        6 => prop::collection::vec(pick(alphabet), 0..40)
            .prop_map(|bs| bs.into_iter().map(char::from).collect::<String>()),
        2 => (around_boundary, prop::collection::vec(pick(alphabet), 1..9))
            .prop_map(|(n, pattern)| {
                pattern.iter().cycle().take(n).map(|&b| char::from(b)).collect::<String>()
            }),
        2 => (0usize..16_000, prop::collection::vec(pick(alphabet), 1..9))
            .prop_map(|(n, pattern)| {
                pattern.iter().cycle().take(n).map(|&b| char::from(b)).collect::<String>()
            }),
    ]
}

// ---------------------------------------------------------------------------
// The tests
// ---------------------------------------------------------------------------

#[test]
fn return_to_parse_agrees_with_the_model() {
    differential(
        "ReturnTo::parse",
        return_to_input(),
        |s| format!("returnTo {}", hex(s.as_bytes())),
        |s| hex(internals::return_to(s).as_bytes()),
    );
}

#[test]
fn the_cookie_header_reader_agrees_with_the_model() {
    differential(
        "cookie_pairs",
        cookie_header(),
        |h| format!("cookiePairs {}", hex(h)),
        |h| pairs_wire(&internals::cookie_pairs(h)),
    );
}

#[test]
fn join_session_agrees_with_the_model() {
    differential(
        "join_session",
        session_jar(),
        |jar| format!("join {}", pairs_wire(jar)),
        |jar| join_answer(jar),
    );
}

#[test]
fn set_session_agrees_with_the_model() {
    differential(
        "set_session",
        (sealed(), prior_jar()),
        |(sealed, jar)| format!("set {} {}", hex(sealed.as_bytes()), pairs_wire(jar)),
        |(sealed, jar)| set_answer(sealed, jar),
    );
}

#[test]
fn clear_session_agrees_with_the_model() {
    differential(
        "clear_session",
        prop_oneof![3 => prior_jar(), 2 => session_jar()],
        |jar| format!("clear {}", pairs_wire(jar)),
        |jar| changes_wire(&internals::clear_session(jar)),
    );
}

/// What the theorems say about the model, checked on the code: after `set_session`'s
/// changes are applied, `join_session` returns the sealed value (and the model agrees on
/// the resulting jar); after `clear_session`'s, it returns nothing.
#[test]
fn the_round_trip_theorems_hold_on_the_code() {
    let Some(binary) = model_binary() else {
        return;
    };
    let cases = case_count();
    let mut runner = runner();
    let sets = sample(&(sealed(), prior_jar()), cases, &mut runner);
    let clears = sample(
        &prop_oneof![3 => prior_jar(), 2 => session_jar()],
        cases,
        &mut runner,
    );

    let mut requests = Vec::new();
    let mut expected = Vec::new();
    let mut written = 0;
    for (sealed, jar) in &sets {
        let Some(changes) = internals::set_session(sealed, jar) else {
            assert!(sealed.len() > 15_198, "refused a session that fits");
            continue;
        };
        assert!(
            sealed.len() <= 15_198,
            "wrote a session that needs too many chunks"
        );
        let after = apply(jar, &changes);
        assert_eq!(
            internals::join_session(&after).as_deref(),
            Some(sealed.as_str()),
            "join_session did not read back what set_session wrote",
        );
        assert!(
            changes
                .iter()
                .all(|(_, v)| v.as_ref().is_none_or(|v| v.len() <= internals::CHUNK_BYTES)),
            "a chunk is over CHUNK_BYTES",
        );
        requests.push(format!("join {}", pairs_wire(&after)));
        expected.push(format!("some {}", hex(sealed.as_bytes())));
        written += 1;
    }
    for jar in &clears {
        let after = apply(jar, &internals::clear_session(jar));
        assert_eq!(
            internals::join_session(&after),
            None,
            "a session survived clear_session"
        );
        requests.push(format!("join {}", pairs_wire(&after)));
        expected.push("none".to_owned());
    }
    let answers = Model::start(&binary).ask(&requests);
    for ((request, expected), answer) in requests.iter().zip(&expected).zip(&answers) {
        assert_eq!(answer, expected, "the model on {}", clip(request));
    }
    println!(
        "lean_model: round trip: {written} written sessions read back, \
         {} cleared jars hold no session, on the code and on the model",
        clears.len()
    );
}
