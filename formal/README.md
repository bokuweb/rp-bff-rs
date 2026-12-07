# Lean 4 models and proofs

This directory holds machine-checked proofs of the security-critical pure logic of rp-bff,
and a differential test that ties the proofs to the Rust code.

A test checks the inputs someone wrote. A proof checks every input, but of a model, not of
the Rust code. To tie the two together, each model is a line-for-line transcription of one
Rust function, and `tests/lean_model.rs` runs the real function and the model on the same
generated inputs and fails on any difference. A theorem here is only as good as that match,
so read each model next to the Rust it cites before you trust it.

## What is covered

| Model | Rust code | What is proved (theorem in `RpBff/`) |
|---|---|---|
| M1 `ReturnTo.parse` (`ReturnTo.lean`) | `ReturnTo::parse`, src/session.rs:133 | The output always starts with `/` (`parse_head`). Its second byte is never `/` or `\`, so it is never read as `//host` or `/\host` (`parse_second`). Every byte is printable ASCII, 0x20 to 0x7E, so there is nothing a header line cannot carry (`parse_printable`). It is at most 512 bytes (`parse_length`). Parsing twice is parsing once (`parse_idempotent`). |
| M2 `CookiePair.cookiePair`, `cookiePairs` (`CookiePair.lean`) | `cookie_pairs`, `cookie_pair`, `strip_wsp`, src/axum.rs:47 to 77 | An accepted name is a nonempty token with no `=` (`cookiePair_name_token`, `cookiePair_name_no_eq`). The bytes before the first `=` are SP and HTAB, the name, SP and HTAB, with nothing decoded and nothing else trimmed (`cookiePair_name_framed`). So a pair is named `__Host-bff-session` only when the bytes before the `=` are exactly `(SP\|HTAB)* __Host-bff-session (SP\|HTAB)*` (`cookiePair_host`, `cookiePairs_host`). `%`-encoded, Unicode-space and control-character twins are never that cookie. |
| M3 `Session.setSession`, `joinSession`, `clearSession`, `chunkIndex` (`SessionChunks.lean`) | `set_session`, `join_session`, `clear_session`, `chunk_index`, src/cookie.rs:306 to 389 | For any jar and any sealed value that needs at most `MAX_CHUNKS` chunks, joining after applying the set changes returns the value (`join_set`). `set_session` refuses exactly the values over 15198 bytes (`setSession_refuses_iff`), writes no chunk over `CHUNK_BYTES` (`setSession_chunks_bounded`), removes only higher chunks the browser held (`setSession_removes_only_stale`), and leaves the browser none above the new session (`setSession_clears_stale`). `join_session` reads chunk 0 and then only chunks `1..n-1`, so a leftover chunk, a chunk named `.01` or any other cookie changes nothing (`join_ignores_other_cookies`). A chunk index has one spelling (`chunkIndex_canonical`, `chunkIndex_unique`, `chunkName_injective`). After a logout's removals are applied there is no session to read (`clear_then_no_session`), and a logout removes only chunk cookies the browser sent (`clear_removes_only_sent_chunks`). |
| M4 `Login` (`LoginRedemption.lean`) | A model of the design, not of code: `start_login` and `finish_login` in src/lib.rs, `take_login` in src/store/ | Under the assumptions below, each started login yields at most one session under any interleaving of callbacks (`at_most_one_session`). A callback redeems a login only for the browser that started it, so the `state` and `code` of an intercepted callback URL redeem nothing (`redeemed_only_by_the_starter`, `no_step_redeems_for_a_stranger`, `url_tokens_key_no_login`). With a get-then-delete in place of the atomic take, one login yields two sessions (`non_atomic_redeems_twice`, a concrete interleaving). That is why `take_login` must be atomic in every store. |

`Examples.lean` runs the cases of the Rust unit tests on the models when the library
builds. `Audit.lean` fails the build if a theorem depends on any axiom beyond Lean's own
`propext`, `Classical.choice` and `Quot.sound`, so a `sorry`, a `native_decide` or a new
`axiom` cannot slip in. The project sets `warningAsError`, so `sorry` also fails the build
as a warning.

## Assumptions and what is not covered

- **M1 to M3 read bytes.** The models work on `List UInt8`. `ReturnTo::parse` takes a
  `&str`, so M1 is about valid UTF-8 input: the model finds the C1 controls (U+0080 to U+009F)
  as the byte pair `C2 80` to `C2 9F`. The differential test feeds it strings only.
  `set_session` takes a base64url string and `expect`s that any byte boundary is a character
  boundary. The model does not need that, and the test feeds it ASCII only.
- **M3's jar.** The browser is modelled as a list of (name, value) pairs where a set replaces
  the cookies of that name and a removal drops them (`apply1`). The cookie attributes
  (`Secure`, `Path`, `SameSite`, expiry) are not modelled.
- **M4 is design-level.** It proves facts about a model of the protocol, under three
  assumptions it does not prove. **A1**: the store key is a collision-free image of the
  secret, and no other token hashes to a stored key (`hash` is injective). In the code this is
  SHA-256. **A2**: a login's secret reaches only the browser that started it, in its cookie,
  and no URL carries it. **A3**: `take_login` reads and deletes in one atomic step (a mutex,
  `DELETE ... RETURNING`, `DeleteItem` with `ALL_OLD`). `concurrent_take_login_returns_exactly_one` in
  `tests/store_conformance.rs` races 32 takes against each store, which is evidence for A3 and
  not a proof: nothing here proves it for Postgres or DynamoDB.
- **Not modelled at all.** Cryptography (AES-GCM sealing, SHA-256, RS256 verification), HTTP,
  TLS, the stores themselves, the OP's single-use authorization code, PKCE, `state` and
  `nonce` generation, cookie mode's login replay (the OP stops that), and everything in
  `flow.rs`, `provider.rs` and `lib.rs` other than the pure functions listed above.
- **The differential test samples.** Matching on about 12 000 biased cases per function is
  strong evidence the model equals the code on the branches the inputs reach. It is not a
  proof. A branch the generators never reach is not checked. If a model and the code ever
  differ, trust the code and fix the model.

## Run it

You need `elan`, Lean's version manager (https://github.com/leanprover/elan). It reads
`lean-toolchain` and downloads that Lean release on first use. There are no other
dependencies: core Lean 4 only, no Mathlib.

```sh
cd formal
lake build                  # checks every proof, runs the examples and the audit, builds rpbff-model
lake build rpbff-model      # only the model program: .lake/build/bin/rpbff-model
```

`lake build` fails if a proof does not check. `formal/check-proofs-fail.sh` shows it: it breaks the
models in six small ways (accept `/\host`, double the 512 byte cap, trim VT as well as SP and
HTAB, leave a stale chunk, change the count separator, keep a taken login in the store), one at
a time on a copy of this directory, and expects `lake build` to fail on each. A control build
of the unchanged copy has to pass first.

The differential test, from the repository root, after building the model:

```sh
RP_BFF_LEAN_MODEL="$PWD/formal/.lake/build/bin/rpbff-model" \
  cargo test --features internals --test lean_model -- --nocapture
```

Without `RP_BFF_LEAN_MODEL` the test prints a skip line and passes, so plain
`cargo test --features internals` needs no Lean. `RP_BFF_LEAN_CASES` sets the number of cases
per function (default 12000) and `RP_BFF_LEAN_SEED` the generator seed.

`formal/check-mutations.sh` does the same to the Rust: it breaks `ReturnTo::parse`, `strip_wsp`,
`chunk_index` and `set_session` one at a time, expects the differential test to fail on each,
and restores the files.

## The model program

`rpbff-model` reads one request per line on stdin and prints one answer per line. Bytes are
lower-case hex. A jar is `-` or `name:value,name:value` in hex. A change list is `-` or
`s:name:value` and `r:name` joined by `,`.

```
returnTo <hex>          -> <hex>
cookiePairs <hex>       -> jar
join <jar>              -> none | some <hex>
set <hex sealed> <jar>  -> none | some <changes>
clear <jar>             -> changes
```

## Keeping it in step with the code

The models describe the Rust at commit `b444d5c` (the commit that added `src/internals.rs`).
When one of these changes, rerun everything above, and update the model and the theorem
before the Rust, not after:

- src/session.rs: `ReturnTo::parse`, `ReturnTo::MAX_LEN`
- src/axum.rs: `cookie_pairs`, `cookie_pair`, `strip_wsp`, `SEPARATORS`
- src/cookie.rs: `set_session`, `join_session`, `clear_session`, `chunk_index`, `chunk_name`,
  `CHUNK_BYTES`, `MAX_CHUNKS`, `CHUNK_PREFIX`
- src/lib.rs `finish_login`, src/store/*: `take_login` (M4's atomicity assumption)

A failing differential test is either a model that drifted from the code or a bug in the
code. Decide which by reading the Rust the model cites, not by editing the model until it
passes.

## Layout

```
lean-toolchain, lakefile.toml    pinned Lean release, the library and the program
RpBff/Bytes.lean                 byte strings, split_once, split
RpBff/ReturnTo.lean              M1
RpBff/CookiePair.lean            M2
RpBff/SessionChunks.lean         M3
RpBff/LoginRedemption.lean       M4
RpBff/Examples.lean              the Rust unit tests' cases, run on the models
RpBff/Audit.lean                 the axiom audit
Model.lean                       the rpbff-model program
check-proofs-fail.sh             breaks the models on purpose, expects `lake build` to fail
check-mutations.sh               breaks the Rust on purpose, expects the test to notice
```
