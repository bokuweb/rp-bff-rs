# Design

## Purpose

This crate is the RP-side component that lets an app use fraim-auth (an OIDC OP) directly, with no downstream Cognito pool in between. It is option B under "Decisions to make" in fraim-auth's spike-results.md. You embed it in the app's Rust backend (axum), where it acts as a BFF (Backend for Frontend).

- By default, the browser never gets a token. The browser holds only a session ID in a `__Host-` cookie, and the tokens stay in a server-side store.
- For a small app that does not want a database, you can instead encrypt the session into cookies (`Storage::Cookie`). [sessions.md](sessions.md) compares the two.
- Login uses only the authorization code flow and always sends `nonce` and PKCE (S256).
- The crate checks the `iss` in the authorization response (RFC 9207).

The crate has no fraim-auth-specific code and uses only standard OIDC. It can therefore connect to other OPs too, such as Entra ID.

## Structure

```
Bff (Clone. Clones share the contents of an Arc.)
 ├─ Config            … settings, validated at startup
 ├─ Provider          … the discovery result and the JWKS. Fetches the JWKS again only when a key is missing.
 ├─ Storage           … where PendingLogin and Session live. Store(dyn SessionStore; MemoryStore is bundled) or Cookie(CookieKeys)
 ├─ backchannel_logout … Some(store) when Config::backchannel_logout is on (and Storage is a Store): where the logout markers live
 └─ router()          … GET /auth/login, GET <path of redirect_uri>, POST /auth/logout, GET /auth/session, and POST /auth/backchannel-logout when that is on
AuthSession           … the extractor for app handlers. 401 when there is no session.
```

The decisions of the core flow (matching the state, matching `iss`, expiry) live in functions that do not depend on axum. The axum layer only builds cookies and redirects.

### Data

The table below describes `Storage::Store`, the default. With `Storage::Cookie`, what would go in the store is encrypted into cookies instead (see "With `Storage::Cookie`" below).

| type | contents | where it lives and for how long |
|---|---|---|
| `PendingLogin` | `deployment` (issuer and client_id), `nonce`, `pkce_verifier`, `return_to`, `expires_at`, `reauth`, `started_at` (when the login began, on the RP's clock) | In the store, keyed by the SHA-256 of the login cookie's secret (`LoginKey`). 10 minutes by default. The callback takes it out and deletes it in the same step, so it works once. |
| `Session` | `deployment` (issuer and client_id), `sub`, the ID token claims, the raw ID token string (for the logout `id_token_hint`), the access token and its expiry, `expires_at`, `op_sid` (the ID token's `sid`, if it had one), `created_at` (the `started_at` of the login that made it) | In the store, keyed by `SessionId`. 8 hours by default (`session_ttl`): until `expires_at` (the callback's time plus `session_ttl`), and no longer than `session_ttl` after `created_at`, as the reading instance counts it. |
| `LogoutMarker` | `logged_out_at` (the RP's clock when the logout token arrived), `expires_at` | In the store (only with Back-Channel Logout on), keyed by `LogoutKey`: the SHA-256 of the deployment, the kind (`sid`, `sub`, or `sub without sid`) and the value, each part length-prefixed. A session read looks up two keys: its `op_sid`'s and its `sub`'s, or, for a session with no `op_sid`, its `sub`'s and its `sub without sid` one. `session_ttl` after `logged_out_at`, which is as long as any session that was made before it can live. |
| `SessionId` | 32 random bytes, base64url-encoded | The `__Host-bff-session` cookie |
| login cookie | `<state>.<secret>.<expires_at>`. The secret is 32 random bytes and never appears in a URL. If the callback URL (code, state, iss) leaks, a browser without the secret cannot look up the `PendingLogin` in the store and cannot use the PKCE verifier. | The `__Host-bff-login-<first 8 characters of the state>` cookie. Each login creates one, with `Max-Age` set to `login_ttl`, so an abandoned one expires. It ties the callback to the browser that started the login (login CSRF protection). Several logins in one browser, even ones started at the same moment, do not overwrite each other. Starting a login keeps at most 3 login cookies, the new one included, and drops the ones that expire first. Any page can send the browser to `/auth/login`, so with no cap the `Cookie` header would grow until a proxy rejects it. Age comes from the `expires_at` in the value (the sealed `expires_at` under `Storage::Cookie`), and ties go by the order the browser sent them. A login cookie that cannot be read, or whose `state` does not match its name, does not count toward the cap and is deleted. Logins started at the same moment all see the same cookies, and each adds its own, so the count can exceed 3 until the next login. This is accepted: only a script on the same origin can start logins at the same moment, and that script can set cookies itself. See the §6.1 row in docs/security.md. |
| `ReturnTo` | The path to return to after login. Only a path that starts with `/`, does not start with `//` or `/\`, and is at most 512 bytes. JSON doubles `"` and `\`, but even then the `Storage::Cookie` login cookie fits in 4096 bytes. | Inside `PendingLogin` |

Several RPs with different issuers or client_ids can share one store. The core treats a `PendingLogin` or `Session` whose `deployment` is not its own as missing (the callback returns 400, a protected route returns 401) and does not delete it. If it has already taken such a `PendingLogin` out, it puts it back into the store. Logout, and a login that replaces an earlier session, also leave other RPs' sessions alone. The browser sends the same cookies to an RP on another port of the same host, so without this the crate would hand out another client's access token.

The core checks expiry through `expires_at` and does not rely on the store's TTL. DynamoDB deletes expired items late, so the store's TTL is only for cleanup.

A logout marker is keyed by the deployment too, so the sessions of one RP are never ended by a token meant for another that shares the store. The key is a hash, so a `sub` or `sid` the OP chose cannot be read as a session or login key, and the store never holds the value.

Every cookie is `Path=/; Secure; HttpOnly; SameSite=Lax`.

The crate reads request cookie names exactly as sent and does not percent-decode them. To the browser, a name like `__%48ost-bff-session` does not start with `__Host-`, so another subdomain or a plain-http response can set it. Reading it as `__Host-bff-session` would allow session fixation and login CSRF, and would let it override the real cookie.

### With `Storage::Cookie`

The crate uses no store. It encrypts what would go in the store with AES-256-GCM and puts it in cookies. Each encryption uses a new random nonce. The AAD holds the cookie name, the issuer, and the client_id, so a cookie under another name, or a cookie from another environment that uses the same key, does not open. [sessions.md](sessions.md) covers how to choose and what to watch for.

| what | cookie |
|---|---|
| `{state, PendingLogin}` | The login cookie (same name). The AAD holds the login cookie's name. The callback opens it, compares its `state` with the query in constant time, checks `expires_at`, and then deletes that cookie. No store is used. |
| `Session` | `__Host-bff-sess.0`, `.1`, and so on. The encrypted value, prefixed with `<n>.`, is split into 3800-byte pieces (at most 4 cookies). A write deletes higher-numbered chunks that the browser still holds from before. A read joins only the `n` chunks named in `.0` and rejects the session if one is missing. It ignores chunks above those. The AAD is `__Host-bff-sess` without the chunk number, plus the issuer and the client_id. |
| logout | Uses the ID token of the opened session as `id_token_hint`, and deletes every chunk the browser sent. |

In this mode too, the core checks expiry through `expires_at`.

### Flow

1. `GET /auth/login?return_to=/x&prompt=login&max_age=300`: `prompt` (`login`, `consent`, `select_account` only) and `max_age` (digits, at most one year) are passed to the OP, and anything else is dropped. `prompt=none` is not passed: its `login_required` error response would end in the callback's generic 400, and silent authentication is not designed yet. `prompt=login` is sent with `max_age=0`. What the login asked for is stored in the `PendingLogin` with its start time, and the callback enforces OIDC Core §2 and §3.1.3.7 step 13 from that record (`auth_time` present and in range, else 400). Then: create `state`, `nonce`, and PKCE. Put a `PendingLogin` in the store (under `Storage::Cookie`, seal it into the login cookie). Set the login cookie for this login and return 303 to the OP's authorize endpoint.
2. `GET <callback>?code&state&iss`:
   1. Pick the login cookie by the first 8 characters of the query's `state`, and compare the `state` inside it with the query's `state` in constant time. If the cookie is missing or the values differ, return 400.
   2. Take the `PendingLogin` out of the store and delete it, keyed by the SHA-256 of the login cookie's secret. If it is missing or expired, return 400. This rejects reuse. A browser that does not know the secret also stops here, and other browsers' logins are not deleted. Under `Storage::Cookie`, open the login cookie to get the `PendingLogin`, and return 400 if it does not open. There, two things stop reuse: a successful callback deletes the browser's login cookie, and the OP's code works only once.
   3. If an `error` came back, return 400.
   4. If `iss` is present, require it to equal the issuer exactly. If it is missing and discovery advertises `authorization_response_iss_parameter_supported: true`, return 400.
   5. Exchange the code at the token endpoint with the `code_verifier`. Client authentication is `client_secret_basic` or `client_secret_post`.
   6. Check the ID token's signature (RS256), `iss`, `aud`, `exp`, and `nonce`. If the signing key is not in the JWKS, fetch the JWKS once more and check again, to follow the OP's key rotation.
   7. Create the session under a new `SessionId` (session fixation protection). If a cookie for an earlier session came in, delete that session. Delete only this login's login cookie, keep the cookies of other logins, and return 303 to `return_to`.
3. `POST /auth/logout`: without `Sec-Fetch-Site: same-origin`, or, when that header is missing, without the app's own `Origin` (the origin of `redirect_uri`), return 403 and change nothing. Otherwise delete the session and its cookies. If discovery has an `end_session_endpoint`, return 303 to it with `id_token_hint`, `client_id`, and `post_logout_redirect_uri` (RP-Initiated Logout 1.0). If it does not, return 303 to `post_logout_redirect_uri`, or to `/`. Logout is not a GET so that an `<img>` or similar cannot log a user out.
4. `GET /auth/session`: return `{"sub": …, "claims": {…}}`, or 401 when there is no session. `Cache-Control: no-store`.
5. `POST /auth/backchannel-logout` (only with `Config::backchannel_logout(true)`; the app registers `<origin>/auth/backchannel-logout` at the OP). Back-Channel Logout 1.0, RP side:
   1. The body must be `application/x-www-form-urlencoded` with exactly one `logout_token`, at most 64 KiB. Anything else is 400.
   2. `Provider::verify_logout_token` checks the signature the way an ID token's is checked: RS256 only, a key from the OP's JWKS, `crit` and `cty` refused, `jku`, `jwk` and `x5u` never followed. A `kid` the cached JWKS lacks makes the RP fetch the JWKS, at most once every 60 s for this route (the route is open to anyone, so a stream of unknown `kid`s must not turn into a stream of requests to the OP). Requests that arrive while one fetches wait for it and read what it fetched.
   3. `flow::check_logout_token` applies §2.6 to the `typ` and the claims, as a pure function: `typ` absent, `logout+jwt` or `JWT` (any other is another kind of token); `iss` exactly the issuer; `aud` this client and nobody else, with `azp` as for ID tokens; `iat` and `exp` present and `exp` not reached; `sub` and/or `sid` (non-empty strings); `events` with the backchannel-logout member, an object; no `nonce`. Unknown claims are ignored. A failure is a bare 400 `{"error":"invalid_request"}` and the reason goes to `tracing`.
   4. It writes the markers (`LogoutTarget::keys`). A token with a `sid` writes a `sid` marker: it names the session that ended, so the user's sessions with another `op_sid` stay (this is the crate's reading of §2.7 for a token with both). If the token also has a `sub`, it writes a `sub without sid` marker for that user as well: a session with no `op_sid` cannot be told apart from the one that ended, so it ends too. A token with only a `sub` writes a `sub` marker. Then 200 with `Cache-Control: no-store`, also when no session matches (§2.7: already logged out is a success). If a write fails, 500; the OP may send the token again, and that rewrites every marker.
   5. Every later read of a session (store mode, feature on) asks the store once for two markers: those of its `op_sid` and its `sub`, or, with no `op_sid`, those of its `sub` and its `sub without sid`. The session is over if its `sid` marker exists (a `sid` names one OP session and a later login at the OP has another, so the time does not matter, and a login whose ID token was issued before the logout but finished after it still ends), or a `sub` or `sub without sid` marker has `logged_out_at >= created_at`. `created_at` is when the login started, before the OP could issue the code, so a login whose code was in flight when the OP logged the user out ends as well. A session without `created_at` (stored before this version) counts as made at the epoch, so any of those markers ends it. An over session is treated as missing: 401 from `AuthSession`, and it is deleted on the spot. If the store cannot answer, the request fails with 500; it never reads as "not ended".

   Nothing is searched for or deleted when the token arrives, so it takes one write whatever the number of sessions and works on any instance. The marker is written again for a repeated token: a replay (there is no `jti` store, which §2.6 makes optional) can only log the user out again. The clock that matters is the RP's: `logged_out_at` and `created_at` are both read from it (instances of one deployment should keep time with NTP), so the OP's clock does not decide whether a new login survives.

   A marker lives `session_ttl` past the logout, as the instance that wrote it counts it. Every session it ends has to be over by then, so a session read also ends a session once the reading instance's `session_ttl` has passed since its `created_at`, whatever its own `expires_at` says. Instances that share a store must therefore run the same `session_ttl`. During a rolling change of it, an instance still on the longer value can honour a session that a newer instance's marker no longer covers; once every instance runs the new value, none can. Lowering `session_ttl` also shortens the sessions that exist.

   In store mode, `POST /auth/logout` reads the session the same way, so a session that has expired or that the OP ended sends no `id_token_hint`.

A failed callback gets a 400 that does not say why. The reason goes to `tracing`.

### Notes on CSRF

- `POST /auth/backchannel-logout` is called by the OP's server, not by a browser. It reads and sets no cookie, so a cross-site request has nothing to ride on, and what it needs is a token only the OP can sign.
- `POST /auth/logout` returns 403 for a request from another origin. A cross-site POST does not carry SameSite=Lax cookies, but a POST from another origin on the same site (a sibling subdomain) does, so SameSite alone would let that origin force a logout. The crate requires `Sec-Fetch-Site: same-origin`, and for browsers that do not send that header, it requires the app's own `Origin`. A plain `<form method="post" action="/auth/logout">` in the app passes.
- App routes behind `AuthSession` rely on SameSite=Lax alone for CSRF protection. On a route that changes state, also check `Sec-Fetch-Site`, a custom header, or something similar.

## Out of scope (v1)

| left out | why |
|---|---|
| renewal with a refresh token | fraim-auth is not currently designed to issue refresh tokens downstream. When the session ends, the user logs in again. If the OP's session is still alive, no login screen appears. A session can outlive its access token, so `AuthSession::access_token()` does not return an expired token (it returns `None`). `AuthSession` exposes only `sub()`, `claims()`, and `access_token()`, and never hands out the `Session` itself, so there is no other way to read an expired token. A handler that needs a token sends the user to `/auth/login` again at that point. |
| a proxy to APIs | The app's own backend is the BFF, so a handler can use the token from `AuthSession` directly. |
| implicit and hybrid flows, `client_secret_jwt`, and similar | fraim-auth does not offer them. |
| Front-Channel Logout, Session Management | Browser-driven and not reliable. Back-Channel Logout is the one that ends a session on the server. |
| Back-Channel Logout with `Storage::Cookie` | A session sealed in the browser's cookie cannot be ended from the server. `Bff::discover` refuses the combination. |
| a `jti` store for logout tokens | §2.6 makes it optional. A replayed token can only log the user out again, until its `exp`. |

## Open questions

- fraim-auth's `/logout` is designed in the Cognito shape (`client_id` and `logout_uri`). This crate sends the RP-Initiated Logout 1.0 shape, so fraim-auth needs to publish `end_session_endpoint` in discovery and accept that shape too.
