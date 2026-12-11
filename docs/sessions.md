# Session storage and stores

rp-bff offers two places to keep the session. If you keep it in a server-side store, you also choose the store implementation.

| | `Storage::Store` (server-side store) | `Storage::Cookie` (encrypted cookie) |
|---|---|---|
| cookie contents | a random session ID only | the session itself (ID token, access token, claims), encrypted with AES-256-GCM |
| database | needed (`MemoryStore` is enough for one process) | not needed |
| several instances | needs a shared store | works as is |
| logout and revocation | deleting from the store stops the session at once | only deletes the browser's cookie. A stolen cookie works until it expires. |
| ended by the OP (Back-Channel Logout 1.0) | yes, with `Config::backchannel_logout(true)`: a logout token writes a marker in the store that every session read checks | no: `Bff::discover` refuses it. The server holds nothing to end, and a cookie it cannot take back keeps working. |
| if the key leaks | there is no key. Impersonation needs access to the store. | anyone with the key can create a session for any user |
| where tokens live | the server only | the browser (encrypted, `HttpOnly`) |
| cookie size | small | large (several KB). Above 4 KB it is split across cookies. |
| similar implementation | fraim-auth's design.md (sessions in DynamoDB, the cookie holds only an ID) | next-auth's `session.strategy: "jwt"` (what marketplace uses) |

**The default is `Storage::Store`.** fraim-auth's design.md uses the same shape. `Storage::Cookie` is an option for small apps that do not want a database.

## When you choose `Storage::Cookie`

- Make `session_ttl` short, for example 1 hour. With the default of 8 hours, a stolen cookie or a revoked user keeps getting through for all that time.
- Before a high-privilege operation, have the app check the user's status (for example with Cognito's `AdminGetUser`).
- Make the key 32 random bytes and manage it in a secret store such as Secrets Manager. Rotate keys with `CookieKeys::new(new_key, [old_key])`. Encryption uses only the new key, and decryption tries both. Remove the old key after `session_ttl` has passed.
- The in-progress login data (`nonce`, the PKCE verifier, `return_to`) also goes into an encrypted login cookie. The callback deletes that cookie, so the same callback does not pass again. In place of the store's "use once", this mode relies on the OP's code working only once, and on PKCE.

The encryption puts the cookie name, the issuer, and the client_id in the AAD (additional authenticated data). If someone swaps the contents of a login cookie into the session cookie, decryption fails. A cookie from another environment that shares the key (a different issuer or client_id) does not open either. The split session cookies (`__Host-bff-sess.0`, `.1`, and so on) count as one cookie, and the name part of the AAD is `__Host-bff-sess` without the number.

A session can use at most 4 session cookies (about 15 KB). A larger session fails the login. Proxies often cut the whole request header at around 8 to 16 KB, so keep the session small: narrow the scopes and do not add claims. The head of `.0` holds the chunk count (`<n>.`), so a read joins only the first n chunks and ignores chunks above them. When two logins finish at the same time, stale higher chunks from one of them cannot get mixed in and make the session unreadable.

## Choosing a store (`Storage::Store`)

| store | feature | fits | cleaning up expired entries |
|---|---|---|---|
| `MemoryStore` | default | development, tests, production with a single process | cleans up on its own as it grows |
| `DynamoStore` | `dynamodb` | several instances on AWS (Lambda, App Runner, and similar) | DynamoDB TTL (the `ttl` attribute). Deletion runs late, but the crate checks expiry itself. |
| `PostgresStore` | `postgres` | you already run Postgres | call `delete_expired()` on a schedule |

RPs with different issuers or client_ids can share one store. Sessions and logins record the issuer and client_id of the RP that created them, and an RP treats the other RPs' entries as missing.

With Back-Channel Logout on (`Config::backchannel_logout(true)`) the store also keeps logout markers: `put_logout` writes one, and `get_logouts` reads the markers for the keys of one session in one call. A session read then costs one more store call, so the store must be quick. Its answer must be current: a marker written through one instance has to be seen by the next read on another, or an ended session lives on. DynamoDB reads with `ConsistentRead`, and Postgres reads the committed state in a single `SELECT`. A marker is kept for `session_ttl`, as long as a session made before it can live; DynamoDB's TTL removes it, and Postgres' `delete_expired()` does. That holds only when every instance sharing the store uses the same `session_ttl`: a session lives at most `session_ttl` after its login started, as the instance reading it counts it, so lowering `session_ttl` also shortens the sessions that exist, and while a change rolls out an instance still on the longer value can honour a session a newer instance's marker no longer covers.

Register the `backchannel_logout_uri` at the OP only after every instance runs a version with Back-Channel Logout. An older instance answers the OP's POST with 404, and the OP does not have to send that token again.

Every store runs `take_login` as one atomic read-and-delete (DynamoDB uses `DeleteItem` with `ReturnValues=ALL_OLD`, Postgres uses `DELETE … RETURNING`). This atomicity is what stops a callback from being reused. If you write your own store, keep this property.

To use another database, such as Redis, implement `SessionStore`. For Back-Channel Logout, implement `put_logout` and `get_logouts` too (a key that expires after `expires_at`, and a read of several keys that is not served from a stale replica), and return true from `keeps_logout_markers`; without them the store works with the feature off, and `Bff::discover` refuses to turn it on. Run the tests in `tests/store_conformance.rs` against your store to check that it behaves like the bundled ones.
