# rp-bff-rs

This crate makes an axum app an OIDC RP (Relying Party). It works in the BFF (Backend for Frontend) pattern.

- The browser holds only a session ID in the `__Host-bff-session` cookie. Tokens stay in a server-side store.
- Login uses only the authorization code flow, and every login sends `nonce` and PKCE (S256).
- Each login gets its own login cookie (`__Host-bff-login-<first 8 characters of the state>`), so one browser can run several logins at the same time. Logins started at the same moment do not overwrite each other either. Starting a login keeps at most the 3 newest login cookies.
- The callback checks that the state matches the login cookie, that the login is used only once, the RFC 9207 `iss`, the ID token signature (RS256), and the ID token's `iss`, `aud`, `exp`, and `nonce`.
- When the OP rotates its keys, the crate fetches the JWKS once more and checks again.
- Opt in to OpenID Connect Back-Channel Logout 1.0 (RP side), and a logout at the OP, or at another RP, ends the sessions this app holds too ([below](#back-channel-logout)).

It was written to use fraim-auth directly as the OP, but it uses only standard OIDC. The design is in [docs/design.md](docs/design.md). The map from each spec requirement to the tests that show it is in [docs/security.md](docs/security.md), which also says where rp-bff stands on post-quantum cryptography (hybrid ML-KEM key exchange on every outbound TLS connection). rp-bff turns on the rustls `aws_lc_rs` provider. If your app also turns on rustls `ring`, install a process-wide provider at startup, as that section explains.

Upgrading from 0.1: `Session` has new public fields, `ProviderError` and `ConfigError` are `#[non_exhaustive]`, and `SessionStore` has new methods with default bodies. [CHANGELOG.md](CHANGELOG.md) lists what to change.

## Usage

```rust
use std::sync::Arc;
use rp_bff::{AuthSession, Bff, Config, MemoryStore};

let config = Config::new(
    "https://auth.example.com",              // issuer (must equal the discovery issuer exactly)
    "client-id",
    "client-secret",
    "https://app.example.com/auth/callback", // redirect_uri. The callback is served at this path.
)?
.post_logout_redirect_uri("https://app.example.com/")?;

let bff = Bff::discover(config, Arc::new(MemoryStore::new())).await?;
let app: axum::Router = axum::Router::<Bff>::new()
    .route("/me", axum::routing::get(|auth: AuthSession| async move { auth.sub().to_owned() }))
    .merge(bff.router())
    .with_state(bff);
```

`bff.router()` adds these routes:

| route | behavior |
|---|---|
| `GET /auth/login?return_to=/path&prompt=login&max_age=300` | 303 to the OP's authorize endpoint. `return_to` accepts only a path on this site of up to 512 bytes. Anything else becomes `/`. `prompt` is forwarded only as `login`, `consent` or `select_account`, and `max_age` only as whole seconds up to one year. Anything else is dropped, each parameter on its own. `prompt=login` is sent with `max_age=0`. If either was forwarded, the callback accepts only an ID token whose `auth_time` meets it (400 otherwise). |
| `GET <path of redirect_uri>` | Exchanges the code for tokens, creates a new session, and returns 303 to `return_to`. A failure gets a 400 that does not say why. The reason goes to `tracing`. |
| `POST /auth/logout` | Deletes the session and returns 303 to the OP's `end_session_endpoint` (RP-Initiated Logout 1.0). It accepts only a POST from the app's own origin (`Sec-Fetch-Site: same-origin`, or `Origin` when that header is missing). Anything else gets 403. |
| `GET /auth/session` | `{"sub": …, "claims": {…}}`. 401 when there is no session. |
| `POST /auth/backchannel-logout` | Only with `Config::backchannel_logout(true)`. The OP's logout token (Back-Channel Logout 1.0). 200 once the sessions it names are ended, 400 `{"error":"invalid_request"}` for a token that is not valid. |

If your app has its own state, let `FromRef` extract `Bff` from it.

```rust
#[derive(Clone)]
struct AppState { bff: Bff, db: Db }

impl axum::extract::FromRef<AppState> for Bff {
    fn from_ref(s: &AppState) -> Self { s.bff.clone() }
}

async fn me(State(s): State<AppState>, auth: AuthSession) -> String { /* … */ }

let app = Router::new()
    .route("/me", get(me))
    .merge(bff.router())
    .with_state(AppState { bff, db });
```

An app handler that takes `AuthSession` as an argument returns 401 when nobody is logged in. `AuthSession::sub()` and `AuthSession::claims()` give the ID token's `sub` and claims. `AuthSession::access_token()` gives the access token. After the access token expires it returns `None`, and the session stays. No API reads the access token regardless of its expiry.

For a sensitive action, check how recent the login is with `AuthSession::auth_time()` (the ID token's `auth_time`, or `None` if the OP did not send one). When it is `None` or too old, send the browser to `/auth/login?prompt=login&return_to=<this page>`. Check it in the handler itself: the query string belongs to the browser, so the redirect alone proves nothing. The example app's `/sensitive` page does this.

`POST /auth/logout` returns 403 for a request from another origin, sibling subdomains included, and changes neither the session nor any cookie. A call through `fetch` passes with the `Sec-Fetch-Site` and `Origin` headers the browser adds. Routes behind `AuthSession` rely on SameSite=Lax alone for CSRF protection, though. On a route that changes state, also check `Sec-Fetch-Site`, a custom header, or something similar.

Client authentication is `client_secret_basic` by default. `Config::client_auth(ClientAuth::Post)` switches it to `client_secret_post`.

## Back-Channel Logout

By default an RP session ends only when the browser logs out through `POST /auth/logout`, or when `session_ttl` runs out. When the user's session ends at the OP (a logout at the OP, a logout at another RP, an admin revoking it), the sessions here would keep working. [Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html) lets the OP tell the RP. It is off by default.

```rust
let config = Config::new(/* … */)?.backchannel_logout(true);
```

Register `https://app.example.com/auth/backchannel-logout` at the OP as the client's `backchannel_logout_uri`, and, if the OP offers it, turn on `backchannel_logout_session_required` so every ID token carries a `sid`. Register it only once every instance runs this version: an older instance answers the OP's POST with 404, so that logout is lost.

- It needs a session store that keeps logout markers (`SessionStore::keeps_logout_markers`; the three bundled stores do). `Bff::discover` refuses `Storage::Cookie`, because a session sealed in the browser's cookie cannot be ended from the server ([docs/sessions.md](docs/sessions.md)), and a store that keeps no markers.
- Every instance that shares the store must use the same `session_ttl`. A marker lives `session_ttl` past the logout, and a session lives at most `session_ttl` after its login started, as the instance reading it counts it.
- The token must be signed by the OP's key (RS256, from the discovery JWKS) and meet every rule of §2.6. Any failure is a bare 400 and the reason goes to `tracing`. A `kid` the cached JWKS lacks makes the RP fetch the JWKS, at most once a minute for this route, because anyone can post to it.
- A token with a `sid` ends the one session of the OP that `sid` names (the ID token's `sid` is kept in the session). With a `sub` too, it also ends that user's sessions that have no `sid` (the OP gave none, or they were stored by 0.1.0), since one of them may be the session that ended; the user's sessions with another `sid` stay. A token with only a `sub` ends every session of that user in this deployment (issuer and client id; deployments that share a store do not touch each other).
- Nothing is searched for or deleted. The token writes a marker in the store, and every read of a session checks its markers (one extra store call per request, made only when the feature is on). A `sub` marker ends only the sessions whose login started before it, so signing in again after the logout works, and a login whose code was in flight at the logout is ended. A dead session is a missing one: 401 from `AuthSession`.
- A repeated or replayed token writes the marker again and can only log the user out again; there is no `jti` store (§2.6 makes the check optional).

## Stores

The crate ships 3 stores.

| store | feature | fits |
|---|---|---|
| `MemoryStore` | default | development, tests, production with a single process (a restart loses the sessions) |
| `DynamoStore` | `dynamodb` | several instances on AWS. The TTL attribute `ttl` cleans up. |
| `PostgresStore` | `postgres` | you already run Postgres. Call `delete_expired()` on a schedule. |

```toml
rp-bff = { version = "0.2", features = ["dynamodb"] } # or "postgres"
```

Every store runs `take_login` as one atomic read-and-delete. Rejecting a reused code depends on this. With Back-Channel Logout on, the store must implement `put_logout`, `get_logouts` and `keeps_logout_markers` (a store written for 0.1.0 compiles without them, and works with the feature off), and `get_logouts` must see every `put_logout` that has returned, on any instance (DynamoDB reads with `ConsistentRead`, Postgres is one `SELECT`). The crate checks expiry itself through `expires_at`, so a store's TTL only needs to clean up. To use another database, implement `SessionStore`. The `conformance` test in `tests/store_conformance.rs` checks that your store behaves like the bundled ones. [docs/sessions.md](docs/sessions.md) explains how to choose.

## Sessions in cookies

A small app that does not want a database can encrypt the session into cookies. This is close to the next-auth JWT strategy. Pass `Storage::Cookie` to `Bff::discover`.

```rust
use rp_bff::{Bff, CookieKeys, Storage};

// A 32-byte key in base64. To rotate, put the new key first and the old keys after it.
let keys = CookieKeys::from_base64(&std::env::var("COOKIE_KEY")?, [])?;
let bff = Bff::discover(config, Storage::Cookie(keys)).await?;
```

[docs/sessions.md](docs/sessions.md) lists the tradeoffs. A stolen cookie keeps working until it expires, even after logout. A leaked key lets anyone create a session for any user. The cookies get large. Keep `session_ttl` short.

## Example

[examples/app](examples/app) shows the whole integration in one app. It has its own `AppState` (`FromRef<AppState> for Bff`), an HTML page (`/`) that changes with the login state, JSON APIs behind `AuthSession` (`/api/me`, `/api/notes`), and CSRF protection on the write route (it checks `Sec-Fetch-Site` and `Origin`).

```bash
ISSUER=https://auth.example.com CLIENT_ID=app CLIENT_SECRET=secret \
REDIRECT_URI=http://localhost:8080/auth/callback PORT=8080 \
  cargo run --features dynamodb,postgres --example app
```

Open `http://localhost:8080/` and log in. The issuer and the URIs must use https. Plain http is accepted only for a loopback host.

Whether you need a database depends on how many processes you run. With one process, `MemoryStore` is enough, and a restart only loses the sessions. With several processes, the process that starts a login may not be the one that finishes it, so you need a shared store. The example takes `STORE=memory` (the default), `dynamodb`, or `postgres`. The example needs both features, so run it with `--features dynamodb,postgres`. The top of [examples/app/main.rs](examples/app/main.rs) shows how to run 2 processes against DynamoDB Local or Postgres.

## Testing against a real OP

`e2e/run.sh basic` (or `post`) connects the example app to [oidc-provider](https://github.com/panva/node-oidc-provider), an OpenID Certified Node implementation. It runs a login, a protected route, the rejection of a replayed callback, and a logout. With a store (not `cookie`) it also ends a session at the OP's own end-session page and checks that the RP, and the second instance on a shared store, drop that session and keep the user's other one. It needs Node.

## Property tests and fuzzing

Property tests ([tests/properties.rs](tests/properties.rs)), a stateful model of the login flow ([tests/flow_model.rs](tests/flow_model.rs)) and cargo-fuzz targets ([fuzz/](fuzz/)) check the pure parts of the crate and the login flow. They call `rp_bff::internals` (cargo feature `internals`, off by default and not a stable API) and share the invariants in [tests/invariants/mod.rs](tests/invariants/mod.rs):

- `return_to` always names a path on this site.
- The `Cookie` header is read the way a browser stores it.
- A damaged, replayed or foreign sealed cookie never opens.
- The session chunks always read back what was written.
- `/auth/login` drops each bad or repeated parameter on its own, and the `auth_time` check matches its rules for every input.
- A login finishes only in the browser that started it, only once, and only if the OP's `auth_time` satisfies the `prompt=login` or `max_age` it asked for.
- A Back-Channel Logout token is accepted only when every rule of §2.6 holds, for any JSON claims, and ends the session its `sid` names (and, with a `sub`, that user's sessions without a `sid`) or, with no `sid`, its user's.

`cargo test --features internals` runs the properties and the flow model. `cargo +nightly fuzz run <target>` runs a fuzz target. CI runs each target for 60 seconds.

## Formal verification

The security-critical pure logic is modelled and proved in Lean 4 ([formal/](formal/)): `ReturnTo::parse` yields only a printable ASCII path on this site, the `Cookie` header reader names the session cookie only in its exact `__Host-` spelling, and a sealed session split over cookies reads back what was written. A design-level model shows that a login yields at most one session when `take_login` is atomic, and that it can yield two when it is not. `tests/lean_model.rs` runs the Rust functions and the models on the same generated inputs and fails on any difference. Run `cd formal && lake build` to check the proofs. [formal/README.md](formal/README.md) says what is and is not covered.
