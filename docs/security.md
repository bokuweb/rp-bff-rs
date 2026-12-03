# セキュリティ要件の追跡

rp-bff が従う仕様の要件を 1 つずつ挙げ、どう満たしているか（ファイルと行）と、それを示すテストを並べます。「コードを読む限り満たしている」で済ませた行はありません。テストが無かった要件には、`tests/security.rs` にテストを足しました。

表の読み方：

- 証拠の列はテストの名前です。both_modes で書いたテスト（`tests/bff.rs::happy_path` など）は、`::store` と `::cookie` の両方を指します
- `N/A:` は、BFF の形の RP のライブラリには当てはまらない要件です（OP や RS の要件、使っていない機能、配置の要件）
- `未対応:` は、当てはまるが設計で入れていない要件です。API が無いのでテストも書けません
- 「設計で受け入れた制限」は、要件を一部だけ満たし、残りを理由を付けて受け入れた行です。テストは受け入れた振る舞いを示します
- **未達** は、テストを書いたが落ちる要件です。テストは `#[ignore = "finding: …"]` で既定の `cargo test` から外してあり、`cargo test --test security -- --ignored` で落ちるのを見られます

`scripts/check-security-doc.sh` が、引いたテストが実在すること、未達の行のテストだけが `#[ignore]` であること、`#[ignore]` のテストがどれも未達の行に載っていることを確かめます。

読んだ版：RFC 9700、RFC 9207、RFC 7636、RFC 8725、OpenID Connect Core 1.0（errata set 2 を含む）、OpenID Connect Discovery 1.0、OpenID Connect RP-Initiated Logout 1.0、draft-ietf-oauth-browser-based-apps-27、draft-ietf-httpbis-rfc6265bis-22、OWASP ASVS 4.0.3。

## 未達のまとめ

今は未達の要件はありません。`cargo test --test security -- --ignored` で回るテストもありません。

## OAuth 2.0 Security BCP（RFC 9700）

| 要件 | rp-bff での満たし方 | 証拠 |
|---|---|---|
| §2.1 MUST：redirection endpoint での CSRF を防ぐ | query の `state` の先頭 8 文字を名前に持つ login Cookie を選び、中の `state` と query の `state` を定数時間で比べる（src/flow.rs:63）。無い・違うなら 400。PKCE と nonce も毎回付ける | `tests/bff.rs::state_in_query_must_match_login_cookie`、`tests/bff.rs::callback_without_login_cookie_is_rejected`、`src/flow.rs::the_login_cookie_must_hold_the_querys_state` |
| §2.1、§4.1.3、§4.11.1 MUST NOT：client が open redirector にならない | `return_to` はサイト内のパスだけ（src/session.rs:133）で、store から読み直すときも確かめる。ASCII でないバイトは percent-encode し、`Location` に置けない値を残さない。ログアウトの行き先は設定と discovery だけで決まる（src/lib.rs:435） | `tests/bff.rs::return_to_outside_the_site_falls_back_to_root`、`tests/security.rs::no_return_to_ends_a_login_in_an_error_or_off_site`、`tests/security.rs::a_return_to_outside_ascii_is_kept_percent_encoded`、`src/session.rs::return_to_percent_encodes_bytes_outside_ascii`、`src/session.rs::the_512_byte_cap_applies_to_the_encoded_form`、`src/session.rs::return_to_accepts_only_local_paths`、`src/session.rs::return_to_is_revalidated_when_read_from_a_store`、`tests/security.rs::the_logout_target_cannot_be_steered_by_the_request` |
| §2.1 REQUIRED、SHOULD：複数の AS を使う client は mix-up を防ぐ（RFC 9207 の `iss`） | 1 つの `Bff` は 1 つの issuer だけを持つ。それでも `iss` は確かめる（RFC 9207 の表） | `tests/bff.rs::iss_mismatch_is_rejected`、`tests/bff.rs::store_mode_a_session_is_not_accepted_or_deleted_under_another_issuer` |
| §2.1 MUST（AS）：redirect URI の完全一致、資格情報を転送しない | N/A: AS の要件 | |
| §2.1.1 MUST：code の injection を PKCE か nonce で防ぐ | ログインごとに S256 の PKCE と nonce を作り、`PendingLogin` に入れる（src/provider.rs:191、src/lib.rs:181） | `tests/security.rs::an_injected_code_fails_the_pkce_check`、`tests/bff.rs::id_token_with_wrong_nonce_is_rejected` |
| §2.1.1 RECOMMENDED：confidential client も PKCE を使う | 常に `code_challenge_method=S256` | `tests/bff.rs::happy_path` |
| §2.1.1 MUST：PKCE の challenge と nonce は取引ごとに作り、client とブラウザに結び付ける | 取引ごとに作り、`PendingLogin` に入れる。store：キーは login Cookie にだけある secret の SHA-256 で、URL の `state` からは引けない（src/lib.rs:256）。cookie：そのログインの login Cookie に封じる。どちらも、callback の URL だけを持つ別のブラウザは verifier を使えない | `tests/security.rs::each_login_uses_a_fresh_state_nonce_and_pkce_verifier`、`tests/security.rs::an_injected_code_fails_the_pkce_check`、`tests/security.rs::an_intercepted_callback_url_is_not_redeemed_by_another_browser`、`src/cookie.rs::a_login_ticket_round_trips_and_needs_every_part` |
| §2.1.1 SHOULD：verifier を漏らさない方式（S256）を使う | S256 だけ。discovery が `plain` しか出していなくても S256 で送る | `tests/bff.rs::happy_path`、`tests/security.rs::discovery_offering_only_plain_pkce_does_not_downgrade` |
| §2.1.1、§4.8.2 MUST（AS）：PKCE を強制し、downgrade を防ぐ | N/A: AS の要件 | |
| §2.1.2 SHOULD NOT、§4.1.3 SHOULD：implicit を使わず code だけを使う | `response_type=code` だけ（src/provider.rs:197） | `tests/bff.rs::happy_path` |
| §2.2、§2.3、§4.9、§4.10 SHOULD（AS と RS）：sender-constrained で audience を絞った access token | N/A: AS と RS の要件。rp-bff は access token を作らず、受け取ってアプリに渡すだけ | |
| §2.2.2、§4.14 MUST：refresh token を守る | N/A: refresh token を使わない（docs/design.md「入れないもの」） | |
| §2.4 MUST NOT：resource owner password credentials grant を使わない | token request は `authorization_code` の grant だけ（src/provider.rs:211） | `tests/bff.rs::happy_path` |
| §2.5 RECOMMENDED：非対称鍵での client 認証（mTLS、`private_key_jwt`） | 未対応: `client_secret_basic` と `client_secret_post` だけ。fraim-auth がそれ以外を出さないため（docs/design.md「入れないもの」） | |
| §2.6 RECOMMENDED：AS のメタデータで client を設定する | discovery（src/provider.rs:122）で endpoint、JWKS、`iss` への対応を読む | `tests/bff.rs::happy_path`、`tests/bff.rs::missing_iss_is_rejected_when_the_op_advertises_support` |
| §2.6 MUST NOT：authorization response を暗号化していない通信で送らせない | `redirect_uri` は https だけ（loopback の http を除く。src/config.rs:143） | `tests/security.rs::config_requires_https_except_for_loopback` |
| §2.6、§4.17 MUST：postMessage などでブラウザの中で応答を受け渡すときの確認 | N/A: ブラウザの中で応答を受け渡さない | |
| §4.2.4 SHOULD NOT：callback のページに第三者の資源やリンクを置かない | callback の応答は本文の無い 303 で、文書を読み込まない | `tests/security.rs::login_callback_and_logout_responses_are_bare_and_not_cached` |
| §4.2.4 SHOULD：redirection endpoint で使った state を無効にする | store：`take_login` で読んで消す（src/lib.rs:257。どの store も不可分）。cookie：成功した callback で login Cookie を消し、同じ code の使い回しは OP が止める（docs/sessions.md） | `tests/bff.rs::replaying_a_callback_is_rejected`、`tests/bff.rs::cookie_mode_a_callback_cannot_be_replayed_once_the_login_cookie_is_gone`、`tests/store_conformance.rs::memory_store_conforms`、`src/store/mod.rs::take_login_returns_it_once` |
| §4.3.2 MUST NOT：access token を URL の query に入れない | access token はサーバー側（または封じた Cookie）にだけ置く。Location に出る token は、RP-Initiated Logout の `id_token_hint` だけ | `tests/security.rs::tokens_and_session_ids_never_appear_in_a_url` |
| §4.4.2、§4.4.2.1 MUST：送った先の issuer を覚え、受け取った `iss` と比べる | issuer は `Bff` ごとに 1 つで、`PendingLogin` と `Session` の `deployment` にも入れる（src/lib.rs:181）。store を共有する別の issuer の記録は無いものとして扱う | `tests/bff.rs::iss_mismatch_is_rejected`、`tests/bff.rs::store_mode_a_session_is_not_accepted_or_deleted_under_another_issuer` |
| §4.4.2.2 MUST：issuer ごとに redirect URI を分ける | N/A: `iss` で比べる対策（§4.4.2.1）を取る。1 つの `Bff` は 1 つの issuer | |
| §4.5.3.2 MUST：token endpoint から来た ID token の nonce を確かめ、確かめ終わるまでどの token も使わない | nonce を含む ID token の検証が通ってから `Session` を作る（src/lib.rs:286） | `tests/bff.rs::id_token_with_wrong_nonce_is_rejected`、`tests/security.rs::an_id_token_without_a_nonce_is_rejected` |
| §4.7.1 MUST：AS の PKCE への対応を確かめずに、PKCE だけを CSRF 対策にしない | PKCE に頼らず、`state` と login Cookie の照合を常に行う | `tests/bff.rs::state_in_query_must_match_login_cookie` |
| §4.7.1 MUST：state にアプリのデータを入れるなら、改ざんを防ぐ | `state` は乱数だけ。`return_to` は store か、AES-GCM で封じた login Cookie に置く | `tests/bff.rs::happy_path`、`tests/bff.rs::cookie_mode_login_cookies_do_not_open_under_another_client_id`、`src/cookie.rs::any_flipped_byte_fails_to_open` |
| §4.12、§4.15、§4.16（AS）：307 を使わない、client に claims を左右させない、clickjacking を防ぐ | N/A: AS の要件 | |
| §4.13 MUST：reverse proxy がセキュリティに関わるヘッダーを整える | N/A: 配置の要件。rp-bff は `Host` や `X-Forwarded-*` を読まず、`redirect_uri` は設定の値を使う | |

## Authorization Server Issuer Identification（RFC 9207）

| 要件 | rp-bff での満たし方 | 証拠 |
|---|---|---|
| §2.4 MUST：`iss` があれば取り出し、form-urldecode して、送った先の issuer と単純な文字列比較をする | src/flow.rs:99。query は axum が decode し、`==` で比べる（末尾の `/` も区別する）。偽の OP は `iss` を percent-encode して送る | `tests/bff.rs::happy_path`、`tests/bff.rs::iss_mismatch_is_rejected`、`src/flow.rs::iss_is_compared_exactly` |
| §2.4 MUST：一致しなければ応答を拒み、code を交換しない | 400。token request の前に拒む（src/lib.rs:280） | `tests/bff.rs::iss_mismatch_is_rejected` |
| §2.4 MUST NOT：error の応答が送った先の AS から来たと決めつけない | error の応答は理由を区別しない 400 にし、ほかには何もしない（src/flow.rs:96） | `tests/bff.rs::error_from_the_op_is_rejected`、`src/flow.rs::an_op_error_wins_over_everything_else` |
| §2.4 MUST：メタデータを使うなら、その `issuer` と比べる | discovery の `issuer`（設定の issuer と一致を確かめたもの）と比べる | `tests/security.rs::discovery_naming_another_issuer_is_refused`、`tests/bff.rs::iss_mismatch_is_rejected` |
| §2.4 MUST：対応を出している AS からの、`iss` の無い応答を拒む | `authorization_response_iss_parameter_supported: true` なら `iss` を必須にする（src/flow.rs:102） | `tests/bff.rs::missing_iss_is_rejected_when_the_op_advertises_support` |
| §2.4 SHOULD、MAY：対応を出していない AS が `iss` を送ってきたら捨てる。`iss` の無い応答は local policy で決める | `iss` が無ければ受ける。あれば一致を求め、一致すれば受ける。SHOULD とは違うが、§2.4 が local policy に任せる範囲の選択（対応を出さずに `iss` を送る OP があるため） | `tests/bff.rs::missing_iss_is_accepted_when_the_op_does_not_advertise_support`、`tests/security.rs::an_iss_from_an_op_that_does_not_advertise_support_must_still_match` |
| §2.4 MUST：対応する AS としない AS を混ぜて使う client は、AS ごとに対応を覚える | N/A: 1 つの `Bff` は 1 つの AS | |
| §2.4 MUST：authorization endpoint から ID token を受けるなら、`iss` と ID token の `iss` を一致させる | N/A: code フローだけで、ID token は token endpoint から受ける | |
| §2、§2.3（AS）：`iss` を必ず送り、メタデータの `issuer` と一致させる | N/A: AS の要件 | |

## PKCE（RFC 7636）

| 要件 | rp-bff での満たし方 | 証拠 |
|---|---|---|
| §4.1、§7.1：verifier はリクエストごとに作り、43〜128 文字の unreserved 文字で、32 バイト（256 ビット）の乱数がよい | `PkceCodeChallenge::new_random_sha256`（src/provider.rs:192）が 32 バイトの乱数を base64url にする。テストは長さ、文字、毎回違うことを確かめる（乱数の質はテストで示せない） | `tests/security.rs::each_login_uses_a_fresh_state_nonce_and_pkce_verifier` |
| §4.2 MUST、§7.2 SHOULD NOT：S256 が使えるなら S256 を使い、plain を使わない | S256 だけ | `tests/bff.rs::happy_path`、`tests/security.rs::discovery_offering_only_plain_pkce_does_not_downgrade` |
| §4.2：challenge は BASE64URL(SHA256(verifier)) | 偽の OP が、受け取った verifier から challenge を計算し直して一致を確かめる | `tests/bff.rs::happy_path`、`tests/security.rs::each_login_uses_a_fresh_state_nonce_and_pkce_verifier` |
| §4.3 REQUIRED、§4.5 REQUIRED：authorize に `code_challenge`、token request に `code_verifier` を付ける | src/provider.rs:201、src/provider.rs:216 | `tests/security.rs::each_login_uses_a_fresh_state_nonce_and_pkce_verifier` |
| §7.2 MUST NOT：S256 を断られても plain に落とさない | 作り直さない。token endpoint の失敗はそのまま 400 | `tests/security.rs::a_token_endpoint_error_is_rejected`、`tests/security.rs::discovery_offering_only_plain_pkce_does_not_downgrade` |
| §4.4〜§4.6（AS）：challenge と code の結び付け、verifier の確認 | N/A: AS の要件 | |

## OpenID Connect Core 1.0

| 要件 | rp-bff での満たし方 | 証拠 |
|---|---|---|
| §3.1.2.1 MUST、REQUIRED：`scope` に `openid`、`response_type`、`client_id`、`redirect_uri` を付ける | openidconnect の `authorize_url`（src/provider.rs:194）。`Config::scopes` は `openid` を重ねない（src/config.rs:108） | `tests/bff.rs::happy_path` |
| §3.1.2.1 MUST、SHOULD：`redirect_uri` は登録したものと完全一致させ、https を使う | 設定の URL をそのまま送る。https か loopback の http だけで、query と fragment を持てない（src/config.rs:79） | `tests/bff.rs::happy_path`、`tests/security.rs::config_requires_https_except_for_loopback`、`tests/security.rs::a_redirect_uri_with_a_query_or_fragment_is_refused` |
| §3.1.2.1 RECOMMENDED、MUST、§15.5.2：`state` を付け、`nonce` は推測できない値にする | ログインごとに、state は 32 バイト、nonce は 16 バイトの乱数 | `tests/security.rs::each_login_uses_a_fresh_state_nonce_and_pkce_verifier` |
| §3.1.2.7 MUST：応答を RFC 6749 §4.1.2 と §10.12 に従って確かめる（state、error） | state の照合（src/flow.rs:63）、error は 400（src/flow.rs:96） | `tests/bff.rs::state_in_query_must_match_login_cookie`、`tests/bff.rs::error_from_the_op_is_rejected`、`tests/bff.rs::malformed_callback_query_gets_the_uniform_400` |
| §3.1.3.1 MUST：登録した方式で client 認証し、`redirect_uri` を authorize と同じ値で送る（RFC 6749 §4.1.3） | `client_secret_basic` か `client_secret_post`（src/provider.rs:151） | `tests/bff.rs::happy_path`、`tests/bff.rs::client_secret_post_sends_credentials_in_the_body`、`tests/security.rs::the_token_request_repeats_the_redirect_uri` |
| §3.1.3.3、§3.1.3.4：ID token の無い応答や error の応答でログインさせない | ID token が無ければ拒む（src/provider.rs:228）。交換の失敗は 400 | `tests/security.rs::a_token_response_without_an_id_token_is_rejected`、`tests/security.rs::a_token_endpoint_error_is_rejected` |
| §3.1.3.5 MUST（RFC 6749 §5.1、§7.1）：token response を確かめる。理解できない `token_type` の access token を使わない | `token_type` が `Bearer`（大文字小文字を区別しない）でなければ、callback は理由を区別しない 400 で、セッションを作らない（src/provider.rs:223） | `tests/security.rs::a_token_type_other_than_bearer_is_rejected` |
| §3.1.3.7 step 1 SHOULD：暗号化した ID token を復号する | N/A: 暗号化を取り決めない（JWE は openidconnect が拒む） | |
| §3.1.3.7 step 2 MUST：`iss` が issuer と完全一致 | openidconnect の `IdTokenVerifier`（src/provider.rs:274）。`iss` の無い ID token は token response を読む段階で拒まれる | `tests/security.rs::an_id_token_from_another_issuer_is_rejected` |
| §3.1.3.7 step 3 MUST：`aud` に client_id を含み、信頼しない別の audience を含まない | 同上。別の audience を信頼する関数は設定しない | `tests/security.rs::an_id_token_for_another_audience_is_rejected`、`tests/security.rs::an_id_token_with_an_untrusted_extra_audience_is_rejected` |
| §3.1.3.7 step 4 SHOULD：拡張で `azp` が付くなら、その拡張に従って確かめる | N/A: そうした拡張を使わない | |
| §3.1.3.7 step 5 SHOULD：`azp` があれば、自分の client_id であることを確かめる | openidconnect 4.1 は `azp` を確かめない（`IdTokenVerifier::verify_claims` の step 4〜5 はコメントアウトされている）ので、自分で確かめる。`azp` があれば client_id と一致しなければならず、`aud` が複数なら `azp` が無ければならない（src/provider.rs:262） | `tests/security.rs::an_id_token_authorized_for_another_party_is_rejected`、`src/provider.rs::azp_must_be_this_client_and_present_for_several_audiences` |
| §3.1.3.7 step 6 MUST、MAY：署名を issuer の鍵で確かめる（token endpoint から受けたなら TLS で代えてもよい） | 代えずに JWKS で確かめる。鍵が見つからなければ JWKS を 1 回だけ取り直す（src/provider.rs:241） | `tests/security.rs::an_id_token_with_a_bad_signature_is_rejected`、`tests/security.rs::an_id_token_signed_by_an_unknown_key_is_rejected_after_one_refetch`、`tests/bff.rs::login_survives_key_rotation` |
| §3.1.3.7 step 7 SHOULD、step 8：`alg` は RS256 か登録したもの。MAC は client secret を鍵にする | RS256 だけを許す（src/provider.rs:279）。public client の verifier なので、HMAC を client secret で確かめず拒む | `tests/security.rs::an_id_token_signed_with_the_client_secret_is_rejected`、`tests/security.rs::an_unsigned_id_token_is_rejected` |
| §3.1.3.7 step 9 MUST：今が `exp` より前 | `IdTokenVerifier`。`exp` の無い ID token は token response を読む段階で拒まれる | `tests/security.rs::an_expired_id_token_is_rejected` |
| §3.1.3.7 step 10：`iat` が今から離れすぎていれば拒んでよい（範囲は client が決める） | N/A: 確かめない。nonce は 1 回限りの `PendingLogin` から取るので、前に発行された ID token を後から通せない | |
| §3.1.3.7 step 11 MUST、SHOULD：`nonce` が送った値と一致し、replay を防ぐ | `IdTokenVerifier` が SHA-256 にして比べる。nonce は 1 回限りの `PendingLogin` から取る | `tests/bff.rs::id_token_with_wrong_nonce_is_rejected`、`tests/security.rs::an_id_token_without_a_nonce_is_rejected`、`tests/bff.rs::replaying_a_callback_is_rejected` |
| §3.1.3.7 step 12、13 SHOULD：`acr`、`auth_time` を確かめる | N/A: `acr_values`、`max_age`、`claims` を送らない | |
| §3.1.3.8 MAY：`at_hash` で access token を確かめる | N/A: code フローでは任意。access token は token endpoint から TLS で直接受ける | |
| §16.3、§16.6 SHOULD：署名で改ざんを防ぐ | step 6 と同じ | `tests/security.rs::an_id_token_with_a_bad_signature_is_rejected` |
| §16.4 MUST NOT：access token を権限の無い相手に見せない | ブラウザに渡さず、`Debug` にも出さない | `tests/bff.rs::happy_path`、`tests/security.rs::tokens_and_session_ids_never_appear_in_a_url`、`tests/security.rs::debug_output_of_logins_and_sessions_holds_no_secret`、`tests/bff.rs::cookie_mode_session_cookie_does_not_hold_the_session_in_clear` |
| §16.11：implicit を使わない | code フローだけ | `tests/bff.rs::happy_path` |
| §16.12 SHOULD NOT：検証で誤りを見つけた瞬間にやめない（タイミング攻撃） | N/A: 署名と AEAD の検証は暗号ライブラリ（RustCrypto、ring）の中。state は定数時間で比べる（src/flow.rs:72）が、時間差はテストで示せない | |
| §16.15 MUST：discovery の `issuer` と ID token の `iss` を一致させる | discovery の `issuer` を設定の issuer と比べ、ID token の `iss` も同じ値と比べる | `tests/security.rs::discovery_naming_another_issuer_is_refused`、`tests/security.rs::an_id_token_from_another_issuer_is_rejected` |
| §16.17 MUST：TLS で守り、サーバー証明書を確かめる | reqwest と rustls（webpki-roots）が証明書を確かめる。issuer は https だけ（loopback を除く）。OP からのリダイレクトはたどらない（src/provider.rs:115） | `tests/security.rs::discovery_over_tls_refuses_an_untrusted_certificate`、`tests/security.rs::config_requires_https_except_for_loopback` |
| §16.17 MUST、RFC 9700 §2.6：discovery が出す endpoint との通信も TLS で守る | discovery が出す `authorization_endpoint`、`token_endpoint`、`jwks_uri`、`userinfo_endpoint`、`end_session_endpoint` のどれかが https でなければ（loopback の http を除く）、`Bff::discover` が失敗する（src/provider.rs:129）。JWKS は discovery の途中で取ってしまうが、使う前に止まる | `tests/security.rs::discovery_with_a_plain_http_endpoint_is_refused` |
| §16.19 MUST：MAC に使う client secret のエントロピー | N/A: HS256 などを許さない | |
| §16.22 MUST NOT（OP）：redirect URI へ 307 で送らない | N/A: OP の要件 | |

## OpenID Connect Discovery 1.0

| 要件 | rp-bff での満たし方 | 証拠 |
|---|---|---|
| §4.3 MUST：返された `issuer` が、取りに行った issuer と同じ。違えばその情報を使わない | openidconnect の `discover_async` が比べ、`Bff::discover` が失敗する（src/provider.rs:122） | `tests/security.rs::discovery_naming_another_issuer_is_refused` |

## OpenID Connect RP-Initiated Logout 1.0

| 要件 | rp-bff での満たし方 | 証拠 |
|---|---|---|
| §2、§3 RECOMMENDED：`id_token_hint` を付ける | 終えるセッションの ID token を付ける（src/lib.rs:443） | `tests/bff.rs::logout_ends_the_session_and_redirects_to_the_op`、`tests/bff.rs::cookie_mode_logout_clears_every_chunk_and_sends_the_id_token_hint` |
| §2 MUST、SHOULD：`post_logout_redirect_uri` は登録した値で、https を使う | 設定の値だけを送り、リクエストからは変えられない。https か loopback の http だけ | `tests/bff.rs::logout_ends_the_session_and_redirects_to_the_op`、`tests/security.rs::the_logout_target_cannot_be_steered_by_the_request`、`tests/security.rs::config_requires_https_except_for_loopback` |
| §2：OP に送る前に RP のセッションを終える | store ではセッションを消し、Cookie を消してから 303（src/lib.rs:418） | `tests/bff.rs::logout_ends_the_session_and_redirects_to_the_op` |
| §2.1：`end_session_endpoint` は discovery から得る | 無ければ `post_logout_redirect_uri` か `/` へ送る（src/lib.rs:436） | `tests/security.rs::logout_without_an_end_session_endpoint_goes_to_the_post_logout_uri` |
| §4 MUST：ログアウトの要求は第三者に起こされうるので、確かめられない情報に頼らない | POST だけで、`Sec-Fetch-Site: same-origin` か、`Sec-Fetch-Site` が無ければアプリ自身の `Origin`（`redirect_uri` のオリジン）が付いた POST だけを受け、ほかは Cookie も store も変えずに 403（src/flow.rs:112）。Cookie を運ばない POST は Cookie を変えない | `tests/bff.rs::a_logout_without_a_session_cookie_touches_no_cookie`、`tests/bff.rs::logout_ends_the_session_and_redirects_to_the_op`、`tests/security.rs::logout_from_another_origin_does_not_end_the_session`、`src/flow.rs::logout_needs_the_apps_own_origin` |

## JWT BCP（RFC 8725）

| 要件 | rp-bff での満たし方 | 証拠 |
|---|---|---|
| §2.8、§3.12 MUST：別の種類や別の宛先の JWT と取り違えない | 受ける JWT は token endpoint からの ID token だけ。`iss`、`aud`、`nonce` で自分宛てのものだけを通す | `tests/security.rs::an_id_token_for_another_audience_is_rejected`、`tests/bff.rs::id_token_with_wrong_nonce_is_rejected` |
| §3.1 MUST：許す alg を絞り、鍵と alg を合わせる | RS256 だけ（src/provider.rs:279） | `tests/security.rs::an_unsigned_id_token_is_rejected`、`tests/security.rs::an_id_token_signed_with_the_client_secret_is_rejected` |
| §3.2 MUST、SHOULD NOT：今も安全な alg だけを使い、`none` を受けない | 同上 | `tests/security.rs::an_unsigned_id_token_is_rejected` |
| §3.3 MUST：暗号の操作をすべて確かめ、1 つでも失敗したら JWT 全体を拒む | 署名と claims の検証がすべて通ったときだけ `Session` を作る | `tests/security.rs::an_id_token_with_a_bad_signature_is_rejected` |
| §3.4、§3.5、§3.6：ECDH-ES の入力、HMAC の鍵、暗号化の前の圧縮 | N/A: JWE も HMAC も使わない | |
| §3.7 MUST：UTF-8 だけを使う | UTF-8 でない claims は token response を読む段階で拒まれる | `tests/security.rs::an_id_token_whose_claims_are_not_utf8_is_rejected` |
| §3.8 MUST：鍵が issuer のものであることを確かめる | JWKS は discovery の `jwks_uri` からだけ取る。ヘッダーの `jku` や `jwk` で鍵を選ばない | `tests/security.rs::an_id_token_does_not_choose_its_own_key`、`tests/security.rs::an_id_token_signed_by_an_unknown_key_is_rejected_after_one_refetch` |
| §3.9 MUST：`aud` を確かめる | OIDC Core §3.1.3.7 step 3 と同じ | `tests/security.rs::an_id_token_for_another_audience_is_rejected` |
| §3.10 SHOULD：`jku` や `x5u` を使った SSRF を防ぐ | ヘッダーの URL を取りに行かない | `tests/security.rs::an_id_token_does_not_choose_its_own_key` |
| §3.11 RECOMMENDED：`typ` で種類を明示する | N/A: ID token の `typ` は OIDC Core が決めていない。受ける JWT は ID token だけ | |

## OAuth 2.0 for Browser-Based Applications（draft-ietf-oauth-browser-based-apps-27）の BFF

| 要件 | rp-bff での満たし方 | 証拠 |
|---|---|---|
| §6.1.3.1 MUST：BFF は confidential client で、authorization code grant を使う | client secret で認証し、code フローだけ | `tests/bff.rs::happy_path` |
| §6.1：token をブラウザに渡さない | store：Cookie はセッション ID だけ。cookie：AES-256-GCM で封じ、HttpOnly | `tests/bff.rs::happy_path`、`tests/bff.rs::cookie_mode_session_cookie_does_not_hold_the_session_in_clear`、`tests/security.rs::tokens_and_session_ids_never_appear_in_a_url` |
| §6.1.3.2 MUST、SHOULD：Secure と HttpOnly を付け、Path=/ にし、Domain を付けない | 消すときも含めて、すべての Cookie に付ける（src/axum.rs:177） | `tests/bff.rs::happy_path`、`tests/security.rs::every_set_cookie_line_keeps_the_host_prefix_rules_and_names_each_cookie_once` |
| §6.1.3.2 SHOULD：SameSite=Strict | 未対応: Lax にしている。callback は OP からのクロスサイトのトップレベル GET なので、Strict では login Cookie が届かずログインできない。session Cookie を Strict にすると、外のリンクから来たときにログインしていない扱いになる | |
| §6.1.3.2 SHOULD：HTTP で置いたことを示す prefix（`__Host-Http-`） | 未対応: `__Host-` を使う。`__Host-Http-` は layered cookies の draft で、ブラウザの対応がまだ広くない | |
| §6.1.3.2 SHOULD：token を入れる Cookie は暗号化する | cookie モードは AES-256-GCM で、AAD に Cookie の名前、issuer、client_id を入れる | `tests/bff.rs::cookie_mode_session_cookie_does_not_hold_the_session_in_clear`、`tests/bff.rs::cookie_mode_tampered_session_cookie_is_rejected`、`src/cookie.rs::aad_differs_by_name_issuer_and_client_id` |
| §6.1.3.3 MUST：アプリの route の CSRF を適切に防ぐ | 未対応: アプリの route の CSRF 対策はアプリに任せ、README と docs/design.md に書いてある（examples/app は `Sec-Fetch-Site` と `Origin` を確かめる） | |
| §6.1.3.3 MUST：ライブラリ自身の、状態を変える route の CSRF を防ぐ | ログインの開始と callback は state と login Cookie で守る。`POST /auth/logout` は、`Sec-Fetch-Site: same-origin` か、`Sec-Fetch-Site` が無ければアプリ自身の `Origin`（`redirect_uri` のオリジン）が付いた POST だけを受け、ほかは Cookie も store も変えずに 403。同じサイトの別のオリジン（兄弟のサブドメイン）からの POST は SameSite=Lax の Cookie を運ぶので、SameSite だけには頼らない | `tests/security.rs::logout_from_another_origin_does_not_end_the_session`、`src/flow.rs::logout_needs_the_apps_own_origin` |
| §6.1.3.6 MUST：token を付けて転送する先を許可リストで絞る | N/A: API へのプロキシをしない（docs/design.md「入れないもの」） | |
| §6.1.2.2：セッションの寿命を refresh token に合わせる | N/A: refresh token を使わない | |
| §8.1 NOT RECOMMENDED：JS から読める Cookie に token を置く | HttpOnly | `tests/bff.rs::happy_path` |
| §6.1.3.3.1、§9.4：同じサイトに別のアプリを置かない、1 つのオリジンに 1 つのアプリ | N/A: 配置の要件 | |

## Cookies（draft-ietf-httpbis-rfc6265bis-22）

| 要件 | rp-bff での満たし方 | 証拠 |
|---|---|---|
| §4.1.1：1 つの応答で、同じ名前の Cookie に 2 つの `Set-Cookie` を送らない | 名前はどれも違う。ログインの開始で消す古い login Cookie が新しいものと同じ名前になるのは、state の先頭 8 文字が一致したとき（64^8 分の 1）だけで、そのときは消す行を先に送る（src/axum.rs:219） | `tests/security.rs::every_set_cookie_line_keeps_the_host_prefix_rules_and_names_each_cookie_once` |
| §4.1.1 SHOULD：値は base64 などで符号化する | base64url（src/session.rs:45、src/cookie.rs:164） | `tests/security.rs::store_mode_every_login_mints_a_new_session_id_and_ends_the_old_one` |
| §4.1.2.1 MUST NOT、§7.4：Cookie が決まった時刻に消えることに頼らない | 期限はサーバー側で `expires_at` を確かめる | `tests/bff.rs::expired_session_is_rejected`、`tests/bff.rs::expired_login_is_rejected`、`src/flow.rs::pending_login_expires_at_its_deadline_whatever_the_store_says` |
| §4.1.3 SHOULD、§4.1.3.2：`__Host-` prefix（Secure、Path=/、Domain なし） | すべての Cookie の名前が `__Host-` で、消す行も要件を満たす。percent-encode した名前は `__Host-` として読まない | `tests/security.rs::every_set_cookie_line_keeps_the_host_prefix_rules_and_names_each_cookie_once`、`tests/bff.rs::a_session_cookie_under_an_encoded_name_is_not_a_session`、`tests/bff.rs::an_encoded_twin_does_not_override_the_real_session_cookie` |
| §5.6、§5.8.3：ブラウザは名前や値に ASCII でない octet を持つ Cookie も保存して送る（アプリの JS や、`Domain=` を付けた兄弟のサブドメインが置ける） | `Cookie` ヘッダーを `;` ごとに bytes のまま区切り、UTF-8 でない組や解析できない組だけを飛ばす（src/axum.rs:33）。名前は送られたとおりに比べ、percent-decode しない | `tests/security.rs::a_cookie_that_is_not_ascii_hides_no_other_cookie` |
| §6.1 SHOULD：Cookie を少なく小さく保ち、ブラウザが Cookie を落としても壊れない | ログインを始めるときに、送られてきた login Cookie のうち読めないものと期限の早いものを消し、新しいものを含めて 3 つまでにする（src/cookie.rs:245）。session の chunk は 4 つまで。chunk が欠けたら「セッションなし」 | `tests/bff.rs::repeated_logins_keep_only_the_newest_three_login_cookies`、`tests/bff.rs::starting_a_login_removes_unreadable_login_cookies`、`src/cookie.rs::a_new_login_keeps_the_two_expiring_last_and_drops_the_unreadable`、`src/cookie.rs::a_session_that_needs_too_many_cookies_is_refused`、`tests/bff.rs::cookie_mode_a_missing_chunk_is_not_a_session` |
| §6.1 SHOULD：Cookie を少なく保つ（同時に始めたログイン） | 設計で受け入れた制限：3 つまでにするのはログインを始めるリクエストが送ってきた Cookie を見てからなので、同時に始めたログインはどれも同じ Cookie を見て、それぞれ自分の login Cookie を足す（src/cookie.rs:231）。次のログインで 3 つに戻る。同時に始めたログイン（一緒に復元された 2 つのタブ）がどれも終われることを、上限より優先した。同時に始められるのは同じオリジンのスクリプトだけで、それは自分で Cookie をいくらでも置ける（クロスサイトのナビゲーション、`<img>`、`<iframe>` は login Cookie を増やさない） | `tests/security.rs::concurrent_logins_each_keep_their_cookie_until_the_next_login`、`tests/bff.rs::two_logins_started_at_once_both_complete` |
| §8.3 SHOULD：Cookie の中身を暗号化して署名し、Secure を付ける | store：値は乱数の ID。cookie：AES-256-GCM | `tests/bff.rs::cookie_mode_tampered_session_cookie_is_rejected`、`tests/bff.rs::happy_path` |
| §8.4 SHOULD：session fixation を防ぐ | ログインのたびに新しい ID を作る | `tests/security.rs::store_mode_every_login_mints_a_new_session_id_and_ends_the_old_one`、`tests/bff.rs::a_session_cookie_under_an_encoded_name_is_not_a_session` |
| §8.5、§8.6 SHOULD NOT：互いを信頼しないサービスを兄弟のドメインや同じホストに置かない | N/A: 配置の要件 | |
| §8.8.1：SameSite だけを CSRF 対策にしない | browser-based-apps §6.1.3.3 の行と同じ。logout は `Sec-Fetch-Site` か `Origin` も確かめる | `tests/security.rs::logout_from_another_origin_does_not_end_the_session`、`src/flow.rs::logout_needs_the_apps_own_origin` |

## OWASP ASVS 4.0.3

| 要件 | rp-bff での満たし方 | 証拠 |
|---|---|---|
| V3.1.1、V8.3.1、V13.1.3 L1：セッションの token や機微なデータを URL に出さない | Cookie だけ | `tests/security.rs::tokens_and_session_ids_never_appear_in_a_url` |
| V3.2.1 L1：認証のたびに新しいセッション token を作る | store：新しい ID を作り、前のセッションを消す。cookie：新しい nonce で封じ直す | `tests/security.rs::store_mode_every_login_mints_a_new_session_id_and_ends_the_old_one`、`src/cookie.rs::each_seal_uses_a_fresh_nonce` |
| V3.2.2 L1、V3.2.4 L2：64 ビット以上のエントロピーで、承認された暗号アルゴリズムで作る | 32 バイトを `rand::rng()`（OS の乱数で種をまいた ChaCha）から作る（src/session.rs:45）。テストは形と毎回違うことを確かめる（乱数の質はテストで示せない） | `tests/security.rs::store_mode_every_login_mints_a_new_session_id_and_ends_the_old_one`、`src/session.rs::tokens_round_trip_and_reject_junk` |
| V3.2.3 L1：ブラウザでは Secure な Cookie にだけ置く | Secure、HttpOnly | `tests/security.rs::every_set_cookie_line_keeps_the_host_prefix_rules_and_names_each_cookie_once` |
| V3.3.1 L1：ログアウトと期限切れでセッションを無効にする（store モード） | store から消す（src/lib.rs:418）。期限は `expires_at` で確かめる | `tests/bff.rs::logout_ends_the_session_and_redirects_to_the_op`、`tests/bff.rs::expired_session_is_rejected` |
| V3.3.1 L1：ログアウトでセッションを無効にする（cookie モード） | 未対応: ブラウザの Cookie を消すだけで、写した Cookie は期限まで通る。docs/sessions.md に書いたトレードオフで、`session_ttl` を短くするよう勧めている | |
| V3.3.2 L1、L2：決まった時間で再認証させる（L2 は 12 時間か、30 分の無操作） | 既定は 8 時間の絶対期限（src/config.rs:98）。無操作の期限は無い | `tests/security.rs::store_mode_default_lifetimes_are_10_minutes_and_8_hours`、`tests/bff.rs::expired_session_is_rejected` |
| V3.3.3、V3.3.4 L2：ほかのセッションを終える、一覧する | N/A: アプリと OP の機能 | |
| V3.4.1〜V3.4.5 L1：Secure、HttpOnly、SameSite、`__Host-`、Path | src/axum.rs:177 | `tests/bff.rs::happy_path`、`tests/security.rs::every_set_cookie_line_keeps_the_host_prefix_rules_and_names_each_cookie_once` |
| V3.5.1 L2：OAuth の連携を取り消せる | N/A: OP の機能 | |
| V3.5.2 L2：静的な API secret ではなくセッションの token を使う | Cookie のセッション | `tests/bff.rs::auth_session_extractor_guards_app_routes` |
| V3.5.3 L2：stateless な token を改ざん、鍵の差し替えから守る | cookie モード：AES-GCM、AAD、鍵の更新 | `tests/bff.rs::cookie_mode_tampered_session_cookie_is_rejected`、`tests/bff.rs::cookie_mode_session_cookies_do_not_open_under_another_client_id`、`tests/bff.rs::cookie_mode_key_rotation_keeps_old_cookies_until_the_old_key_is_dropped`、`tests/bff.rs::cookie_mode_login_cookie_pasted_as_the_session_is_rejected` |
| V3.6.1、V3.6.2 L3：最大の認証時間を決め、最後の認証の時刻を受け取る | 未対応: `max_age` と `auth_time` を扱わない（L3） | |
| V3.7.1 L1：大事な操作の前に再認証する | N/A: アプリの判断 | |
| V8.1.1 L2、V8.2.1 L1：機微なデータをキャッシュさせない | ライブラリの応答には、500 も含めて `Cache-Control: no-store` を付ける（src/axum.rs:194） | `tests/bff.rs::happy_path`、`tests/security.rs::store_mode_a_failing_store_gets_a_500_that_is_not_cached`、`tests/bff.rs::unauthenticated_responses_are_not_cached`、`tests/security.rs::login_callback_and_logout_responses_are_bare_and_not_cached`、`tests/bff.rs::malformed_callback_query_gets_the_uniform_400` |
| V8.2.2 L1：ブラウザの保存領域に機微なデータを置かない | store：乱数の ID だけ。cookie：暗号化 | `tests/bff.rs::cookie_mode_session_cookie_does_not_hold_the_session_in_clear`、`tests/bff.rs::happy_path` |
| V8.2.3 L1：セッションの終わりにクライアントの認証済みデータを消す | N/A: フロントエンドの仕事 | |
| V13.2.1、V14.5.1 L1：操作に合った HTTP メソッドだけを受ける | logout は POST だけ（GET は 405） | `tests/bff.rs::logout_ends_the_session_and_redirects_to_the_op` |
| V13.2.3 L1：Cookie を使う API は CSRF を防ぐ | アプリの route はアプリに任せる。ライブラリの logout は、`Sec-Fetch-Site: same-origin` か、`Sec-Fetch-Site` が無ければアプリ自身の `Origin`（`redirect_uri` のオリジン）が付いた POST だけを受け、ほかは Cookie も store も変えずに 403 | `tests/security.rs::logout_from_another_origin_does_not_end_the_session`、`src/flow.rs::logout_needs_the_apps_own_origin` |
| V14.4.1 L1：Content-Type と charset を付ける | `text/plain; charset=utf-8` と `application/json` | `tests/security.rs::library_responses_carry_a_content_type_and_grant_no_cors` |
| V14.4.2 L1：API の応答に `Content-Disposition` を付ける | N/A: `/auth/session` はフロントエンドが fetch で読む JSON で、ブラウザに表示させない。判断の分かれる項目 | |
| V14.4.3、V14.4.4、V14.4.5、V14.4.7 L1：CSP、`X-Content-Type-Options: nosniff`、HSTS、frame-ancestors | N/A: アプリかプロキシの層で全応答に付けるもの。ライブラリは HTML を返さず、正しい Content-Type を付ける | |
| V14.4.6 L1：Referrer-Policy | 付けない。callback は文書を読み込まない 303 なので、code の入った URL が Referer に出る文書が無い | `tests/security.rs::login_callback_and_logout_responses_are_bare_and_not_cached` |
| V14.5.2 L1：`Origin` で認証や認可を決めない | 認証と認可には `Origin` を使わない。別のオリジンからのリクエストでも、セッションの有無だけで決まる。`Origin` を読むのは logout の CSRF 対策（`Sec-Fetch-Site` を送らないブラウザのため）だけで、通すのはアプリ自身のオリジンのときに限る | `tests/security.rs::library_responses_carry_a_content_type_and_grant_no_cors`、`tests/security.rs::logout_from_another_origin_does_not_end_the_session` |
| V14.5.3 L1：CORS は許可リストにし、`null` を許さない | CORS のヘッダーを付けない | `tests/security.rs::library_responses_carry_a_content_type_and_grant_no_cors` |
