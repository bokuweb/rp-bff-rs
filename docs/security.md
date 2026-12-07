# Security requirements trace

This document lists, one by one, the requirements of the specs that rp-bff follows. For each one it gives how rp-bff meets it (file and line) and the tests that show it. No row stops at "the code looks right". Where a requirement had no test, a test was added to `tests/security.rs`.

How to read the tables:

- The evidence column holds test names. A test written with both_modes (such as `tests/bff.rs::happy_path`) stands for both `::store` and `::cookie`.
- `N/A:` marks a requirement that does not apply to a BFF-style RP library (an OP or RS requirement, a feature the crate does not use, or a deployment requirement).
- `Not supported:` marks a requirement that applies but that the design leaves out. There is no API for it, so there is no test either.
- `Accepted limit:` marks a row that meets the requirement in part and accepts the rest, with the reason. Its tests show the accepted behavior.
- `Gap:` marks a requirement whose test exists but fails. The test is kept out of the default `cargo test` with `#[ignore = "finding: …"]`, and `cargo test --test security -- --ignored` shows it fail.

`scripts/check-security-doc.sh` checks that every cited test exists, that only the tests in `Gap:` rows are `#[ignore]`, and that every `#[ignore]` test appears in a `Gap:` row.

Versions read: RFC 9700, RFC 9207, RFC 7636, RFC 8725, OpenID Connect Core 1.0 (incorporating errata set 2), OpenID Connect Discovery 1.0, OpenID Connect RP-Initiated Logout 1.0, draft-ietf-oauth-browser-based-apps-27, draft-ietf-httpbis-rfc6265bis-22, OWASP ASVS 4.0.3.

## Summary of gaps

There are no gaps now. No test runs under `cargo test --test security -- --ignored`.

## OAuth 2.0 Security BCP (RFC 9700)

| Requirement | How rp-bff meets it | Evidence |
|---|---|---|
| §2.1 MUST: prevent CSRF at the redirection endpoint | Picks the login cookie named after the first 8 characters of the query's `state`, and compares the `state` inside it with the query's `state` in constant time (src/flow.rs:63). 400 if the cookie is missing or the values differ. PKCE and nonce are also sent every time. | `tests/bff.rs::state_in_query_must_match_login_cookie`, `tests/bff.rs::callback_without_login_cookie_is_rejected`, `src/flow.rs::the_login_cookie_must_hold_the_querys_state` |
| §2.1, §4.1.3, §4.11.1 MUST NOT: the client must not become an open redirector | `return_to` is only a path on this site (src/session.rs:133), and it is checked again when read back from the store. Bytes outside ASCII are percent-encoded, so no value that cannot go in `Location` remains. The logout target depends only on the config and discovery (src/lib.rs:435). | `tests/bff.rs::return_to_outside_the_site_falls_back_to_root`, `tests/security.rs::no_return_to_ends_a_login_in_an_error_or_off_site`, `tests/security.rs::a_return_to_outside_ascii_is_kept_percent_encoded`, `src/session.rs::return_to_percent_encodes_bytes_outside_ascii`, `src/session.rs::the_512_byte_cap_applies_to_the_encoded_form`, `src/session.rs::return_to_accepts_only_local_paths`, `src/session.rs::return_to_is_revalidated_when_read_from_a_store`, `tests/security.rs::the_logout_target_cannot_be_steered_by_the_request` |
| §2.1 REQUIRED, SHOULD: a client that uses several ASes prevents mix-up (RFC 9207 `iss`) | One `Bff` has one issuer. It still checks `iss` (see the RFC 9207 table). | `tests/bff.rs::iss_mismatch_is_rejected`, `tests/bff.rs::store_mode_a_session_is_not_accepted_or_deleted_under_another_issuer` |
| §2.1 MUST (AS): exact redirect URI matching, no forwarding of credentials | N/A: an AS requirement | |
| §2.1.1 MUST: prevent code injection with PKCE or nonce | Each login creates an S256 PKCE and a nonce and stores them in `PendingLogin` (src/provider.rs:191, src/lib.rs:181). | `tests/security.rs::an_injected_code_fails_the_pkce_check`, `tests/bff.rs::id_token_with_wrong_nonce_is_rejected` |
| §2.1.1 RECOMMENDED: confidential clients also use PKCE | Always `code_challenge_method=S256` | `tests/bff.rs::happy_path` |
| §2.1.1 MUST: create the PKCE challenge and the nonce per transaction and bind them to the client and the browser | Created per transaction and stored in `PendingLogin`. Store mode: the key is the SHA-256 of a secret that exists only in the login cookie, so the URL's `state` cannot look it up (src/lib.rs:256). Cookie mode: sealed in that login's login cookie. In both modes, another browser that holds only the callback URL cannot use the verifier. | `tests/security.rs::each_login_uses_a_fresh_state_nonce_and_pkce_verifier`, `tests/security.rs::an_injected_code_fails_the_pkce_check`, `tests/security.rs::an_intercepted_callback_url_is_not_redeemed_by_another_browser`, `src/cookie.rs::a_login_ticket_round_trips_and_needs_every_part` |
| §2.1.1 SHOULD: use a method that does not leak the verifier (S256) | S256 only. Sends S256 even when discovery offers only `plain`. | `tests/bff.rs::happy_path`, `tests/security.rs::discovery_offering_only_plain_pkce_does_not_downgrade` |
| §2.1.1, §4.8.2 MUST (AS): enforce PKCE and prevent downgrade | N/A: an AS requirement | |
| §2.1.2 SHOULD NOT, §4.1.3 SHOULD: do not use implicit, use only code | `response_type=code` only (src/provider.rs:197) | `tests/bff.rs::happy_path` |
| §2.2, §2.3, §4.9, §4.10 SHOULD (AS and RS): sender-constrained, audience-restricted access tokens | N/A: AS and RS requirements. rp-bff does not create access tokens. It only receives them and hands them to the app. | |
| §2.2.2, §4.14 MUST: protect refresh tokens | N/A: refresh tokens are not used ([docs/design.md, "Out of scope (v1)"](design.md#out-of-scope-v1)) | |
| §2.4 MUST NOT: do not use the resource owner password credentials grant | The token request uses only the `authorization_code` grant (src/provider.rs:211). | `tests/bff.rs::happy_path` |
| §2.5 RECOMMENDED: client authentication with asymmetric keys (mTLS, `private_key_jwt`) | Not supported: `client_secret_basic` and `client_secret_post` only, because fraim-auth offers nothing else ([docs/design.md, "Out of scope (v1)"](design.md#out-of-scope-v1)). | |
| §2.6 RECOMMENDED: configure the client from AS metadata | Discovery (src/provider.rs:122) reads the endpoints, the JWKS, and `iss` support. | `tests/bff.rs::happy_path`, `tests/bff.rs::missing_iss_is_rejected_when_the_op_advertises_support` |
| §2.6 MUST NOT: do not let the authorization response travel over an unencrypted connection | `redirect_uri` is https only, except loopback http (src/config.rs:143). | `tests/security.rs::config_requires_https_except_for_loopback` |
| §2.6, §4.17 MUST: checks when passing the response inside the browser, such as with postMessage | N/A: the response is not passed around inside the browser | |
| §4.2.4 SHOULD NOT: no third-party resources or links on the callback page | The callback response is a 303 with no body and loads no document. | `tests/security.rs::login_callback_and_logout_responses_are_bare_and_not_cached` |
| §4.2.4 SHOULD: invalidate the state used at the redirection endpoint | Store mode: `take_login` reads and deletes (src/lib.rs:257, atomic in every store). Cookie mode: a successful callback deletes the login cookie, and the OP stops reuse of the same code (docs/sessions.md). | `tests/bff.rs::replaying_a_callback_is_rejected`, `tests/bff.rs::cookie_mode_a_callback_cannot_be_replayed_once_the_login_cookie_is_gone`, `tests/store_conformance.rs::memory_store_conforms`, `src/store/mod.rs::take_login_returns_it_once` |
| §4.3.2 MUST NOT: do not put access tokens in a URL query | Access tokens live only on the server (or in a sealed cookie). The only token that appears in a `Location` is the RP-Initiated Logout `id_token_hint`. | `tests/security.rs::tokens_and_session_ids_never_appear_in_a_url` |
| §4.4.2, §4.4.2.1 MUST: remember which issuer the request went to and compare it with the received `iss` | Each `Bff` has one issuer, also recorded in the `deployment` of `PendingLogin` and `Session` (src/lib.rs:181). Records of another issuer that shares the store are treated as missing. | `tests/bff.rs::iss_mismatch_is_rejected`, `tests/bff.rs::store_mode_a_session_is_not_accepted_or_deleted_under_another_issuer` |
| §4.4.2.2 MUST: use a separate redirect URI per issuer | N/A: the crate takes the `iss` comparison countermeasure (§4.4.2.1) instead. One `Bff` has one issuer. | |
| §4.5.3.2 MUST: check the nonce of an ID token from the token endpoint, and use no token until that check passes | `Session` is created only after ID token validation, nonce included, passes (src/lib.rs:286). | `tests/bff.rs::id_token_with_wrong_nonce_is_rejected`, `tests/security.rs::an_id_token_without_a_nonce_is_rejected` |
| §4.7.1 MUST: do not use PKCE as the only CSRF protection without checking that the AS supports PKCE | Does not rely on PKCE. Always matches `state` against the login cookie. | `tests/bff.rs::state_in_query_must_match_login_cookie` |
| §4.7.1 MUST: if the state carries app data, protect it from tampering | `state` is random only. `return_to` lives in the store or in a login cookie sealed with AES-GCM. | `tests/bff.rs::happy_path`, `tests/bff.rs::cookie_mode_login_cookies_do_not_open_under_another_client_id`, `src/cookie.rs::any_flipped_byte_fails_to_open` |
| §4.12, §4.15, §4.16 (AS): no 307, do not let the client influence claims, prevent clickjacking | N/A: AS requirements | |
| §4.13 MUST: a reverse proxy sanitizes security-relevant headers | N/A: a deployment requirement. rp-bff does not read `Host` or `X-Forwarded-*`, and `redirect_uri` comes from the config. | |

## Authorization Server Issuer Identification (RFC 9207)

| Requirement | How rp-bff meets it | Evidence |
|---|---|---|
| §2.4 MUST: if `iss` is present, extract it, form-urldecode it, and compare it with the issuer the request went to by simple string comparison | src/flow.rs:99. axum decodes the query, and the values are compared with `==` (a trailing `/` counts). The fake OP sends `iss` percent-encoded. | `tests/bff.rs::happy_path`, `tests/bff.rs::iss_mismatch_is_rejected`, `src/flow.rs::iss_is_compared_exactly` |
| §2.4 MUST: on a mismatch, reject the response and do not exchange the code | 400, rejected before the token request (src/lib.rs:280) | `tests/bff.rs::iss_mismatch_is_rejected` |
| §2.4 MUST NOT: do not assume an error response came from the AS the request went to | An error response gets a 400 that does not say why, and nothing else happens (src/flow.rs:96). | `tests/bff.rs::error_from_the_op_is_rejected`, `src/flow.rs::an_op_error_wins_over_everything_else` |
| §2.4 MUST: when using metadata, compare with its `issuer` | Compares with the discovery `issuer`, which was checked to equal the configured issuer. | `tests/security.rs::discovery_naming_another_issuer_is_refused`, `tests/bff.rs::iss_mismatch_is_rejected` |
| §2.4 MUST: reject a response without `iss` from an AS that advertises support | Requires `iss` when `authorization_response_iss_parameter_supported: true` (src/flow.rs:102). | `tests/bff.rs::missing_iss_is_rejected_when_the_op_advertises_support` |
| §2.4 SHOULD, MAY: discard an `iss` sent by an AS that does not advertise support. A response without `iss` is up to local policy. | Accepts the response when `iss` is missing. When `iss` is present, requires a match and accepts on a match. This differs from the SHOULD, but it is a choice within what §2.4 leaves to local policy (some OPs send `iss` without advertising support). | `tests/bff.rs::missing_iss_is_accepted_when_the_op_does_not_advertise_support`, `tests/security.rs::an_iss_from_an_op_that_does_not_advertise_support_must_still_match` |
| §2.4 MUST: a client that uses ASes with and without support remembers the support per AS | N/A: one `Bff` has one AS | |
| §2.4 MUST: when receiving an ID token from the authorization endpoint, make `iss` match the ID token's `iss` | N/A: code flow only. The ID token comes from the token endpoint. | |
| §2, §2.3 (AS): always send `iss`, and make it match the metadata `issuer` | N/A: an AS requirement | |

## PKCE (RFC 7636)

| Requirement | How rp-bff meets it | Evidence |
|---|---|---|
| §4.1, §7.1: create the verifier per request, 43 to 128 unreserved characters, preferably 32 random bytes (256 bits) | `PkceCodeChallenge::new_random_sha256` (src/provider.rs:192) base64url-encodes 32 random bytes. The test checks the length, the characters, and that the value differs each time (a test cannot show the quality of the randomness). | `tests/security.rs::each_login_uses_a_fresh_state_nonce_and_pkce_verifier` |
| §4.2 MUST, §7.2 SHOULD NOT: use S256 when it is available, and do not use plain | S256 only | `tests/bff.rs::happy_path`, `tests/security.rs::discovery_offering_only_plain_pkce_does_not_downgrade` |
| §4.2: the challenge is BASE64URL(SHA256(verifier)) | The fake OP recomputes the challenge from the verifier it receives and checks that they match. | `tests/bff.rs::happy_path`, `tests/security.rs::each_login_uses_a_fresh_state_nonce_and_pkce_verifier` |
| §4.3 REQUIRED, §4.5 REQUIRED: send `code_challenge` to authorize and `code_verifier` in the token request | src/provider.rs:201, src/provider.rs:216 | `tests/security.rs::each_login_uses_a_fresh_state_nonce_and_pkce_verifier` |
| §7.2 MUST NOT: do not fall back to plain when S256 is refused | Does not retry. A token endpoint failure is a 400 as is. | `tests/security.rs::a_token_endpoint_error_is_rejected`, `tests/security.rs::discovery_offering_only_plain_pkce_does_not_downgrade` |
| §4.4 to §4.6 (AS): bind the challenge to the code, check the verifier | N/A: AS requirements | |

## OpenID Connect Core 1.0

| Requirement | How rp-bff meets it | Evidence |
|---|---|---|
| §3.1.2.1 MUST, REQUIRED: send `openid` in `scope`, `response_type`, `client_id`, and `redirect_uri` | openidconnect's `authorize_url` (src/provider.rs:194). `Config::scopes` does not add `openid` twice (src/config.rs:108). | `tests/bff.rs::happy_path` |
| §3.1.2.1 MUST, SHOULD: `redirect_uri` exactly matches the registered one and uses https | Sends the configured URL as is. Only https or loopback http, with no query or fragment (src/config.rs:79). | `tests/bff.rs::happy_path`, `tests/security.rs::config_requires_https_except_for_loopback`, `tests/security.rs::a_redirect_uri_with_a_query_or_fragment_is_refused` |
| §3.1.2.1 RECOMMENDED, MUST, §15.5.2: send `state`, and make `nonce` unguessable | Per login, the state is 32 random bytes and the nonce is 16 random bytes. | `tests/security.rs::each_login_uses_a_fresh_state_nonce_and_pkce_verifier` |
| §3.1.2.7 MUST: validate the response per RFC 6749 §4.1.2 and §10.12 (state, error) | State matching (src/flow.rs:63). An error gets 400 (src/flow.rs:96). | `tests/bff.rs::state_in_query_must_match_login_cookie`, `tests/bff.rs::error_from_the_op_is_rejected`, `tests/bff.rs::malformed_callback_query_gets_the_uniform_400` |
| §3.1.3.1 MUST: authenticate the client with the registered method, and send the same `redirect_uri` as in authorize (RFC 6749 §4.1.3) | `client_secret_basic` or `client_secret_post` (src/provider.rs:151) | `tests/bff.rs::happy_path`, `tests/bff.rs::client_secret_post_sends_credentials_in_the_body`, `tests/security.rs::the_token_request_repeats_the_redirect_uri` |
| §3.1.3.3, §3.1.3.4: do not log in on a response without an ID token or on an error response | Rejects a response without an ID token (src/provider.rs:228). A failed exchange gets 400. | `tests/security.rs::a_token_response_without_an_id_token_is_rejected`, `tests/security.rs::a_token_endpoint_error_is_rejected` |
| §3.1.3.5 MUST (RFC 6749 §5.1, §7.1): validate the token response, and do not use an access token whose `token_type` the client does not understand | If `token_type` is not `Bearer` (case-insensitive), the callback gets a 400 that does not say why, and no session is created (src/provider.rs:223). | `tests/security.rs::a_token_type_other_than_bearer_is_rejected` |
| §3.1.3.7 step 1 SHOULD: decrypt an encrypted ID token | N/A: encryption is not negotiated (openidconnect rejects JWE) | |
| §3.1.3.7 step 2 MUST: `iss` exactly matches the issuer | openidconnect's `IdTokenVerifier` (src/provider.rs:274). An ID token without `iss` is rejected while the token response is parsed. | `tests/security.rs::an_id_token_from_another_issuer_is_rejected` |
| §3.1.3.7 step 3 MUST: `aud` contains the client_id and no other untrusted audience | Same as above. No function that trusts other audiences is configured. | `tests/security.rs::an_id_token_for_another_audience_is_rejected`, `tests/security.rs::an_id_token_with_an_untrusted_extra_audience_is_rejected` |
| §3.1.3.7 step 4 SHOULD: if an extension adds `azp`, validate it per that extension | N/A: no such extension is used | |
| §3.1.3.7 step 5 SHOULD: if `azp` is present, check that it is this client_id | openidconnect 4.1 does not check `azp` (steps 4 and 5 in `IdTokenVerifier::verify_claims` are commented out), so the crate checks it itself. If `azp` is present it must equal the client_id, and if `aud` has several values `azp` must be present (src/provider.rs:262). | `tests/security.rs::an_id_token_authorized_for_another_party_is_rejected`, `src/provider.rs::azp_must_be_this_client_and_present_for_several_audiences` |
| §3.1.3.7 step 6 MUST, MAY: check the signature with the issuer's key (TLS may replace this for a token endpoint response) | Does not use TLS in its place and checks with the JWKS. If the key is missing, fetches the JWKS once more (src/provider.rs:241). | `tests/security.rs::an_id_token_with_a_bad_signature_is_rejected`, `tests/security.rs::an_id_token_signed_by_an_unknown_key_is_rejected_after_one_refetch`, `tests/bff.rs::login_survives_key_rotation` |
| §3.1.3.7 step 7 SHOULD, step 8: `alg` is RS256 or the registered one. A MAC uses the client secret as its key. | Allows RS256 only (src/provider.rs:279). The verifier is the public-client kind, so it rejects HMAC instead of checking it with the client secret. | `tests/security.rs::an_id_token_signed_with_the_client_secret_is_rejected`, `tests/security.rs::an_unsigned_id_token_is_rejected` |
| §3.1.3.7 step 9 MUST: the current time is before `exp` | `IdTokenVerifier`. An ID token without `exp` is rejected while the token response is parsed. | `tests/security.rs::an_expired_id_token_is_rejected` |
| §3.1.3.7 step 10: may reject an `iat` too far from now (the client chooses the range) | N/A: not checked. The nonce comes from a use-once `PendingLogin`, so an ID token issued earlier cannot pass later. | |
| §3.1.3.7 step 11 MUST, SHOULD: `nonce` equals the value sent, and replay is prevented | `IdTokenVerifier` compares the SHA-256 of the values. The nonce comes from a use-once `PendingLogin`. | `tests/bff.rs::id_token_with_wrong_nonce_is_rejected`, `tests/security.rs::an_id_token_without_a_nonce_is_rejected`, `tests/bff.rs::replaying_a_callback_is_rejected` |
| §3.1.3.7 step 12, 13 SHOULD: check `acr` and `auth_time` | N/A: `acr_values`, `max_age`, and `claims` are not sent | |
| §3.1.3.8 MAY: validate the access token with `at_hash` | N/A: optional in the code flow. The access token comes straight from the token endpoint over TLS. | |
| §16.3, §16.6 SHOULD: prevent tampering with a signature | Same as step 6 | `tests/security.rs::an_id_token_with_a_bad_signature_is_rejected` |
| §16.4 MUST NOT: do not show the access token to parties without authority | Not given to the browser and not printed by `Debug`. | `tests/bff.rs::happy_path`, `tests/security.rs::tokens_and_session_ids_never_appear_in_a_url`, `tests/security.rs::debug_output_of_logins_and_sessions_holds_no_secret`, `tests/bff.rs::cookie_mode_session_cookie_does_not_hold_the_session_in_clear` |
| §16.11: do not use implicit | Code flow only | `tests/bff.rs::happy_path` |
| §16.12 SHOULD NOT: do not stop validation at the first error found (timing attacks) | N/A: signature and AEAD checks happen inside the crypto libraries (RustCrypto, ring). The state is compared in constant time (src/flow.rs:72), but a test cannot show the absence of a timing difference. | |
| §16.15 MUST: the discovery `issuer` matches the ID token's `iss` | Compares the discovery `issuer` with the configured issuer, and compares the ID token's `iss` with the same value. | `tests/security.rs::discovery_naming_another_issuer_is_refused`, `tests/security.rs::an_id_token_from_another_issuer_is_rejected` |
| §16.17 MUST: protect with TLS and validate the server certificate | reqwest and rustls (webpki-roots) validate the certificate. The issuer is https only, except loopback. Redirects from the OP are not followed (src/provider.rs:115). | `tests/security.rs::discovery_over_tls_refuses_an_untrusted_certificate`, `tests/security.rs::config_requires_https_except_for_loopback` |
| §16.17 MUST, RFC 9700 §2.6: also protect traffic to the endpoints discovery publishes with TLS | If any of `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `userinfo_endpoint`, or `end_session_endpoint` from discovery is not https (except loopback http), `Bff::discover` fails (src/provider.rs:129). The JWKS is fetched during discovery, but the crate stops before using it. | `tests/security.rs::discovery_with_a_plain_http_endpoint_is_refused` |
| §16.19 MUST: entropy of a client secret used for a MAC | N/A: HS256 and similar are not allowed | |
| §16.22 MUST NOT (OP): do not redirect to the redirect URI with 307 | N/A: an OP requirement | |

## OpenID Connect Discovery 1.0

| Requirement | How rp-bff meets it | Evidence |
|---|---|---|
| §4.3 MUST: the returned `issuer` equals the issuer that was requested. If not, do not use the information. | openidconnect's `discover_async` compares them, and `Bff::discover` fails (src/provider.rs:122). | `tests/security.rs::discovery_naming_another_issuer_is_refused` |

## OpenID Connect RP-Initiated Logout 1.0

| Requirement | How rp-bff meets it | Evidence |
|---|---|---|
| §2, §3 RECOMMENDED: send `id_token_hint` | Sends the ID token of the session being ended (src/lib.rs:443). | `tests/bff.rs::logout_ends_the_session_and_redirects_to_the_op`, `tests/bff.rs::cookie_mode_logout_clears_every_chunk_and_sends_the_id_token_hint` |
| §2 MUST, SHOULD: `post_logout_redirect_uri` is a registered value and uses https | Sends only the configured value, which a request cannot change. Only https or loopback http. | `tests/bff.rs::logout_ends_the_session_and_redirects_to_the_op`, `tests/security.rs::the_logout_target_cannot_be_steered_by_the_request`, `tests/security.rs::config_requires_https_except_for_loopback` |
| §2: end the RP session before sending the user to the OP | In store mode, deletes the session, then deletes the cookies, then returns 303 (src/lib.rs:418). | `tests/bff.rs::logout_ends_the_session_and_redirects_to_the_op` |
| §2.1: get `end_session_endpoint` from discovery | If it is missing, sends the user to `post_logout_redirect_uri` or `/` (src/lib.rs:436). | `tests/security.rs::logout_without_an_end_session_endpoint_goes_to_the_post_logout_uri` |
| §4 MUST: a third party can trigger a logout request, so do not rely on information that cannot be verified | POST only. Accepts only a POST with `Sec-Fetch-Site: same-origin`, or, when `Sec-Fetch-Site` is missing, with the app's own `Origin` (the origin of `redirect_uri`). Anything else gets 403 and changes neither the cookies nor the store (src/flow.rs:112). A POST that carries no cookie changes no cookie. | `tests/bff.rs::a_logout_without_a_session_cookie_touches_no_cookie`, `tests/bff.rs::logout_ends_the_session_and_redirects_to_the_op`, `tests/security.rs::logout_from_another_origin_does_not_end_the_session`, `src/flow.rs::logout_needs_the_apps_own_origin` |

## JWT BCP (RFC 8725)

| Requirement | How rp-bff meets it | Evidence |
|---|---|---|
| §2.8, §3.12 MUST: do not confuse a JWT with one of another kind or for another recipient | The only JWT accepted is the ID token from the token endpoint. `iss`, `aud`, and `nonce` let through only tokens meant for this client. | `tests/security.rs::an_id_token_for_another_audience_is_rejected`, `tests/bff.rs::id_token_with_wrong_nonce_is_rejected` |
| §3.1 MUST: restrict the allowed algs, and match the key to the alg | RS256 only (src/provider.rs:279) | `tests/security.rs::an_unsigned_id_token_is_rejected`, `tests/security.rs::an_id_token_signed_with_the_client_secret_is_rejected` |
| §3.2 MUST, SHOULD NOT: use only algs that are still secure, and do not accept `none` | Same as above | `tests/security.rs::an_unsigned_id_token_is_rejected` |
| §3.3 MUST: validate every cryptographic operation, and reject the whole JWT if any one fails | `Session` is created only when the signature and every claim check pass. | `tests/security.rs::an_id_token_with_a_bad_signature_is_rejected` |
| §3.4, §3.5, §3.6: ECDH-ES inputs, HMAC keys, compression before encryption | N/A: neither JWE nor HMAC is used | |
| §3.7 MUST: use UTF-8 only | Claims that are not UTF-8 are rejected while the token response is parsed. | `tests/security.rs::an_id_token_whose_claims_are_not_utf8_is_rejected` |
| §3.8 MUST: check that the key belongs to the issuer | The JWKS comes only from the discovery `jwks_uri`. The header's `jku` or `jwk` does not choose the key. | `tests/security.rs::an_id_token_does_not_choose_its_own_key`, `tests/security.rs::an_id_token_signed_by_an_unknown_key_is_rejected_after_one_refetch` |
| §3.9 MUST: validate `aud` | Same as OIDC Core §3.1.3.7 step 3 | `tests/security.rs::an_id_token_for_another_audience_is_rejected` |
| §3.10 SHOULD: prevent SSRF through `jku` or `x5u` | Does not fetch URLs from the header. | `tests/security.rs::an_id_token_does_not_choose_its_own_key` |
| §3.11 RECOMMENDED: state the kind explicitly with `typ` | N/A: OIDC Core does not define `typ` for ID tokens. The only JWT accepted is the ID token. | |

## BFF in OAuth 2.0 for Browser-Based Applications (draft-ietf-oauth-browser-based-apps-27)

| Requirement | How rp-bff meets it | Evidence |
|---|---|---|
| §6.1.3.1 MUST: the BFF is a confidential client and uses the authorization code grant | Authenticates with a client secret and uses only the code flow. | `tests/bff.rs::happy_path` |
| §6.1: do not give tokens to the browser | Store mode: the cookie holds only the session ID. Cookie mode: sealed with AES-256-GCM and HttpOnly. | `tests/bff.rs::happy_path`, `tests/bff.rs::cookie_mode_session_cookie_does_not_hold_the_session_in_clear`, `tests/security.rs::tokens_and_session_ids_never_appear_in_a_url` |
| §6.1.3.2 MUST, SHOULD: set Secure and HttpOnly, use Path=/, and set no Domain | Set on every cookie, including when deleting one (src/axum.rs:177). | `tests/bff.rs::happy_path`, `tests/security.rs::every_set_cookie_line_keeps_the_host_prefix_rules_and_names_each_cookie_once` |
| §6.1.3.2 SHOULD: SameSite=Strict | Not supported: the crate uses Lax. The callback is a cross-site top-level GET from the OP, so under Strict the login cookie would not arrive and login would fail. A Strict session cookie would make a user who arrives from an outside link look logged out. | |
| §6.1.3.2 SHOULD: a prefix that shows the cookie was set over HTTP (`__Host-Http-`) | Not supported: the crate uses `__Host-`. `__Host-Http-` comes from the layered cookies draft, and browser support is not yet wide. | |
| §6.1.3.2 SHOULD: encrypt cookies that hold tokens | Cookie mode uses AES-256-GCM, with the cookie name, the issuer, and the client_id in the AAD. | `tests/bff.rs::cookie_mode_session_cookie_does_not_hold_the_session_in_clear`, `tests/bff.rs::cookie_mode_tampered_session_cookie_is_rejected`, `src/cookie.rs::aad_differs_by_name_issuer_and_client_id` |
| §6.1.3.3 MUST: protect the app's routes from CSRF appropriately | Not supported: CSRF protection for app routes is left to the app, and the README and docs/design.md say so (examples/app checks `Sec-Fetch-Site` and `Origin`). | |
| §6.1.3.3 MUST: protect the library's own state-changing routes from CSRF | The state and the login cookie protect the login start and the callback. `POST /auth/logout` accepts only a POST with `Sec-Fetch-Site: same-origin`, or, when `Sec-Fetch-Site` is missing, with the app's own `Origin` (the origin of `redirect_uri`). Anything else gets 403 and changes neither the cookies nor the store. A POST from another origin on the same site (a sibling subdomain) carries SameSite=Lax cookies, so the crate does not rely on SameSite alone. | `tests/security.rs::logout_from_another_origin_does_not_end_the_session`, `src/flow.rs::logout_needs_the_apps_own_origin` |
| §6.1.3.6 MUST: restrict the destinations that get a forwarded token with an allowlist | N/A: there is no proxy to APIs ([docs/design.md, "Out of scope (v1)"](design.md#out-of-scope-v1)) | |
| §6.1.2.2: align the session lifetime with the refresh token | N/A: refresh tokens are not used | |
| §8.1 NOT RECOMMENDED: tokens in cookies that JS can read | HttpOnly | `tests/bff.rs::happy_path` |
| §6.1.3.3.1, §9.4: no other apps on the same site, one app per origin | N/A: a deployment requirement | |

## Cookies (draft-ietf-httpbis-rfc6265bis-22)

| Requirement | How rp-bff meets it | Evidence |
|---|---|---|
| §4.1.1: one response does not send two `Set-Cookie` lines for the same cookie name | All names differ. An old login cookie deleted at the start of a login has the same name as the new one only when the first 8 characters of the state match (1 in 64^8), and then the delete line goes first (src/axum.rs:219). | `tests/security.rs::every_set_cookie_line_keeps_the_host_prefix_rules_and_names_each_cookie_once` |
| §4.1.1 SHOULD: encode values with base64 or similar | base64url (src/session.rs:45, src/cookie.rs:164) | `tests/security.rs::store_mode_every_login_mints_a_new_session_id_and_ends_the_old_one` |
| §4.1.2.1 MUST NOT, §7.4: do not rely on a cookie disappearing at a set time | The server checks expiry through `expires_at`. | `tests/bff.rs::expired_session_is_rejected`, `tests/bff.rs::expired_login_is_rejected`, `src/flow.rs::pending_login_expires_at_its_deadline_whatever_the_store_says` |
| §4.1.3 SHOULD, §4.1.3.2: the `__Host-` prefix (Secure, Path=/, no Domain) | Every cookie name starts with `__Host-`, and the delete lines meet the requirements too. A percent-encoded name is not read as `__Host-`. | `tests/security.rs::every_set_cookie_line_keeps_the_host_prefix_rules_and_names_each_cookie_once`, `tests/bff.rs::a_session_cookie_under_an_encoded_name_is_not_a_session`, `tests/bff.rs::an_encoded_twin_does_not_override_the_real_session_cookie` |
| §5.6, §5.8.3: browsers store and send cookies with non-ASCII octets in the name or value (the app's JS, or a sibling subdomain with `Domain=`, can set them) | Splits the `Cookie` header on `;` as raw bytes, and skips only the pairs that are not UTF-8 or cannot be parsed (src/axum.rs:33). Names are compared as sent, without percent-decoding. | `tests/security.rs::a_cookie_that_is_not_ascii_hides_no_other_cookie` |
| §6.1 SHOULD: keep cookies few and small, and keep working when the browser drops a cookie | At the start of a login, deletes the login cookies the browser sent that cannot be read, plus those that expire first, so that at most 3 remain, the new one included (src/cookie.rs:245). Session chunks are capped at 4. A missing chunk means "no session". | `tests/bff.rs::repeated_logins_keep_only_the_newest_three_login_cookies`, `tests/bff.rs::starting_a_login_removes_unreadable_login_cookies`, `src/cookie.rs::a_new_login_keeps_the_two_expiring_last_and_drops_the_unreadable`, `src/cookie.rs::a_session_that_needs_too_many_cookies_is_refused`, `tests/bff.rs::cookie_mode_a_missing_chunk_is_not_a_session` |
| §6.1 SHOULD: keep cookies few (logins started at the same moment) | Accepted limit: the cap of 3 is applied to the cookies that the login-start request sent. Logins started at the same moment all see the same cookies, and each adds its own login cookie (src/cookie.rs:231). The next login brings the count back to 3. Letting every login started at the same moment finish (two tabs restored together) took priority over the cap. Only a script on the same origin can start logins at the same moment, and that script can set any number of cookies itself (cross-site navigation, `<img>`, and `<iframe>` do not add login cookies). | `tests/security.rs::concurrent_logins_each_keep_their_cookie_until_the_next_login`, `tests/bff.rs::two_logins_started_at_once_both_complete` |
| §8.3 SHOULD: encrypt and sign cookie contents, and set Secure | Store mode: the value is a random ID. Cookie mode: AES-256-GCM. | `tests/bff.rs::cookie_mode_tampered_session_cookie_is_rejected`, `tests/bff.rs::happy_path` |
| §8.4 SHOULD: prevent session fixation | Creates a new ID on every login. | `tests/security.rs::store_mode_every_login_mints_a_new_session_id_and_ends_the_old_one`, `tests/bff.rs::a_session_cookie_under_an_encoded_name_is_not_a_session` |
| §8.5, §8.6 SHOULD NOT: do not put services that do not trust each other on sibling domains or the same host | N/A: a deployment requirement | |
| §8.8.1: do not use SameSite as the only CSRF protection | Same as the browser-based-apps §6.1.3.3 row. Logout also checks `Sec-Fetch-Site` or `Origin`. | `tests/security.rs::logout_from_another_origin_does_not_end_the_session`, `src/flow.rs::logout_needs_the_apps_own_origin` |

## OWASP ASVS 4.0.3

| Requirement | How rp-bff meets it | Evidence |
|---|---|---|
| V3.1.1, V8.3.1, V13.1.3 L1: do not put session tokens or sensitive data in URLs | Cookies only | `tests/security.rs::tokens_and_session_ids_never_appear_in_a_url` |
| V3.2.1 L1: create a new session token on every authentication | Store mode: creates a new ID and deletes the earlier session. Cookie mode: seals again with a new nonce. | `tests/security.rs::store_mode_every_login_mints_a_new_session_id_and_ends_the_old_one`, `src/cookie.rs::each_seal_uses_a_fresh_nonce` |
| V3.2.2 L1, V3.2.4 L2: at least 64 bits of entropy, created with an approved cryptographic algorithm | 32 bytes from `rand::rng()` (ChaCha seeded from the OS random source) (src/session.rs:45). The tests check the format and that the value differs each time (a test cannot show the quality of the randomness). | `tests/security.rs::store_mode_every_login_mints_a_new_session_id_and_ends_the_old_one`, `src/session.rs::tokens_round_trip_and_reject_junk` |
| V3.2.3 L1: in the browser, store only in Secure cookies | Secure, HttpOnly | `tests/security.rs::every_set_cookie_line_keeps_the_host_prefix_rules_and_names_each_cookie_once` |
| V3.3.1 L1: invalidate the session on logout and on expiry (store mode) | Deletes it from the store (src/lib.rs:418). Expiry is checked through `expires_at`. | `tests/bff.rs::logout_ends_the_session_and_redirects_to_the_op`, `tests/bff.rs::expired_session_is_rejected` |
| V3.3.1 L1: invalidate the session on logout (cookie mode) | Not supported: logout only deletes the browser's cookie, and a copied cookie works until it expires. This is the tradeoff described in docs/sessions.md, which recommends a short `session_ttl`. | |
| V3.3.2 L1, L2: require re-authentication after a set time (L2: 12 hours, or 30 minutes of inactivity) | The default is an absolute lifetime of 8 hours (src/config.rs:98). There is no inactivity timeout. | `tests/security.rs::store_mode_default_lifetimes_are_10_minutes_and_8_hours`, `tests/bff.rs::expired_session_is_rejected` |
| V3.3.3, V3.3.4 L2: end other sessions, list sessions | N/A: app and OP features | |
| V3.4.1 to V3.4.5 L1: Secure, HttpOnly, SameSite, `__Host-`, Path | src/axum.rs:177 | `tests/bff.rs::happy_path`, `tests/security.rs::every_set_cookie_line_keeps_the_host_prefix_rules_and_names_each_cookie_once` |
| V3.5.1 L2: OAuth grants can be revoked | N/A: an OP feature | |
| V3.5.2 L2: use session tokens, not static API secrets | A cookie session | `tests/bff.rs::auth_session_extractor_guards_app_routes` |
| V3.5.3 L2: protect stateless tokens against tampering and key substitution | Cookie mode: AES-GCM, AAD, key rotation | `tests/bff.rs::cookie_mode_tampered_session_cookie_is_rejected`, `tests/bff.rs::cookie_mode_session_cookies_do_not_open_under_another_client_id`, `tests/bff.rs::cookie_mode_key_rotation_keeps_old_cookies_until_the_old_key_is_dropped`, `tests/bff.rs::cookie_mode_login_cookie_pasted_as_the_session_is_rejected` |
| V3.6.1, V3.6.2 L3: set a maximum authentication age, and receive the time of the last authentication | Not supported: `max_age` and `auth_time` are not handled (L3). | |
| V3.7.1 L1: re-authenticate before sensitive operations | N/A: the app's decision | |
| V8.1.1 L2, V8.2.1 L1: do not let sensitive data be cached | Library responses, 500s included, carry `Cache-Control: no-store` (src/axum.rs:194). | `tests/bff.rs::happy_path`, `tests/security.rs::store_mode_a_failing_store_gets_a_500_that_is_not_cached`, `tests/bff.rs::unauthenticated_responses_are_not_cached`, `tests/security.rs::login_callback_and_logout_responses_are_bare_and_not_cached`, `tests/bff.rs::malformed_callback_query_gets_the_uniform_400` |
| V8.2.2 L1: no sensitive data in browser storage | Store mode: only a random ID. Cookie mode: encrypted. | `tests/bff.rs::cookie_mode_session_cookie_does_not_hold_the_session_in_clear`, `tests/bff.rs::happy_path` |
| V8.2.3 L1: clear authenticated data on the client at the end of the session | N/A: the frontend's job | |
| V13.2.1, V14.5.1 L1: accept only the HTTP methods that fit the operation | Logout is POST only (GET gets 405). | `tests/bff.rs::logout_ends_the_session_and_redirects_to_the_op` |
| V13.2.3 L1: APIs that use cookies prevent CSRF | App routes are left to the app. The library's logout accepts only a POST with `Sec-Fetch-Site: same-origin`, or, when `Sec-Fetch-Site` is missing, with the app's own `Origin` (the origin of `redirect_uri`). Anything else gets 403 and changes neither the cookies nor the store. | `tests/security.rs::logout_from_another_origin_does_not_end_the_session`, `src/flow.rs::logout_needs_the_apps_own_origin` |
| V14.4.1 L1: set Content-Type and charset | `text/plain; charset=utf-8` and `application/json` | `tests/security.rs::library_responses_carry_a_content_type_and_grant_no_cors` |
| V14.4.2 L1: set `Content-Disposition` on API responses | N/A: `/auth/session` is JSON that the frontend reads with fetch, and the browser does not display it. This item is open to judgment. | |
| V14.4.3, V14.4.4, V14.4.5, V14.4.7 L1: CSP, `X-Content-Type-Options: nosniff`, HSTS, frame-ancestors | N/A: these belong on every response, set in the app or proxy layer. The library returns no HTML and sets a correct Content-Type. | |
| V14.4.6 L1: Referrer-Policy | Not set. The callback is a 303 that loads no document, so no document exists whose Referer could carry the URL with the code. | `tests/security.rs::login_callback_and_logout_responses_are_bare_and_not_cached` |
| V14.5.2 L1: do not base authentication or authorization on `Origin` | `Origin` plays no part in authentication or authorization. A request from another origin is decided only by whether a session exists. `Origin` is read only for logout CSRF protection (for browsers that do not send `Sec-Fetch-Site`), and it lets the request through only when it is the app's own origin. | `tests/security.rs::library_responses_carry_a_content_type_and_grant_no_cors`, `tests/security.rs::logout_from_another_origin_does_not_end_the_session` |
| V14.5.3 L1: CORS uses an allowlist and does not allow `null` | Sets no CORS headers. | `tests/security.rs::library_responses_carry_a_content_type_and_grant_no_cors` |
