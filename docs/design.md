# 設計

## 目的

fraim-auth（OIDC の OP）を、アプリが下流の Cognito pool を挟まずに直接使うための RP 側の部品です（fraim-auth の spike-results.md「決めること」の案 B）。アプリの Rust バックエンド（axum）に組み込み、BFF（Backend for Frontend）として振る舞います。

- 既定では、ブラウザに token を渡さない。ブラウザが持つのは `__Host-` の Cookie に入ったセッション ID だけで、token はサーバー側の store に置く
- DB を持ちたくない小さなアプリ向けに、セッションを暗号化して Cookie に入れる形（`Storage::Cookie`）も選べる。2 つの違いは [sessions.md](sessions.md) にある
- authorization code フローだけを使い、`nonce` と PKCE（S256）を必ず付ける
- authorization response の `iss`（RFC 9207）を確かめる

fraim-auth 専用の処理は入れず、標準の OIDC で書きます。そのため、ほかの OP（Entra ID など）にもつなげます。

## 形

```
Bff（Clone。Arc の中身を共有）
 ├─ Config            … 起動時に検証済みの設定
 ├─ Provider          … discovery の結果と JWKS。鍵が見つからないときだけ JWKS を取り直す
 ├─ Storage           … PendingLogin と Session の置き場所。Store(dyn SessionStore。MemoryStore を同梱) か Cookie(CookieKeys)
 └─ router()          … GET /auth/login、GET <redirect_uri のパス>、POST /auth/logout、GET /auth/session
AuthSession           … アプリのハンドラが使う extractor。セッションが無ければ 401
```

コアのフローの判断（state の照合、`iss` の照合、期限）は axum に依存しない関数に置き、axum の層は Cookie とリダイレクトの組み立てだけをします。

### データ

下の表は `Storage::Store`（既定）の場合です。`Storage::Cookie` では、store に置くものを暗号化して Cookie に入れます（下の「`Storage::Cookie` のとき」）。

| 型 | 中身 | 置き場所と寿命 |
|---|---|---|
| `PendingLogin` | `deployment`（issuer と client_id）、`nonce`、`pkce_verifier`、`return_to`、`expires_at` | store に、login Cookie の secret の SHA-256（`LoginKey`）をキーにして置く。既定 10 分。callback で取り出すと同時に消す（1 回限り） |
| `Session` | `deployment`（issuer と client_id）、`sub`、ID token の claims、ID token の生の文字列（ログアウトの `id_token_hint` 用）、access token とその期限、`expires_at` | store に `SessionId` をキーにして置く。既定 8 時間 |
| `SessionId` | 32 バイトの乱数を base64url にしたもの | Cookie `__Host-bff-session` |
| login Cookie | `<state>.<secret>.<expires_at>`。secret は 32 バイトの乱数で、URL に出ない。callback の URL（code、state、iss）が漏れても、secret を持たないブラウザは store の `PendingLogin` を引けず、PKCE の verifier を使えない | Cookie `__Host-bff-login-<state の先頭 8 文字>`。ログインごとに 1 つ作り、`Max-Age` は `login_ttl`（途中で放置されたものは期限で消える）。ログインを始めたブラウザと callback を結び付ける（login CSRF 対策）。1 つのブラウザで複数のログインを同時に進めても、同時に始めても、互いを上書きしない。ただし、ログインを始めるときに残すのは新しいものを含めて 3 つまでで、期限の早いものから消す（どのページからでも `/auth/login` へ送れるので、上限が無いと Cookie ヘッダーがプロキシに断られる大きさまで育つ）。古さは値の `expires_at`（`Storage::Cookie` では封じた `expires_at`）で決め、同じなら送ってきた順で決める。読めない login Cookie と、中の `state` が名前と合わない login Cookie は数に入れずに消す。同時に始めたログインはどれも同じ Cookie を見るので、それぞれが自分の Cookie を足し、次のログインまで 3 つを超えうる。これは受け入れている（同時に始められるのは同じオリジンのスクリプトだけで、それは自分で Cookie を置ける。docs/security.md の §6.1 の行） |
| `ReturnTo` | ログイン後に戻るパス。`/` で始まり、`//` や `/\` で始まらない、512 バイトまでのものだけ。JSON にすると `"` と `\` は 2 倍になるが、それでも `Storage::Cookie` の login Cookie は 4096 バイトに収まる | `PendingLogin` の中 |

1 つの store を、issuer か client_id が違う複数の RP で共有してもかまいません。コアは、`deployment` が自分のものでない `PendingLogin` と `Session` を無いものとして扱い（callback は 400、保護された route は 401）、消しません。取り出してしまった `PendingLogin` は store に戻します。ログアウトや、ログインで前のセッションを置き換えるときも、自分のものでないセッションは消しません。同じホストの別のポートで動く RP には、ブラウザが同じ Cookie を送るので、これが無いと別の client の access token を渡してしまいます。

期限は store の TTL に頼らず、コアが `expires_at` で確かめます。DynamoDB の TTL の削除は遅れるためで、store の TTL は掃除のためだけに使います。

Cookie はどれも `Path=/; Secure; HttpOnly; SameSite=Lax` です。

リクエストの Cookie は、名前を送られたとおりに読み、percent-decode しません。`__%48ost-bff-session` のような名前は、ブラウザから見ると `__Host-` で始まらないので、別のサブドメインや http の応答からでも置けます。これを `__Host-bff-session` として読むと、セッション固定や login CSRF になり、本物の Cookie を上書きもできてしまいます。

### `Storage::Cookie` のとき

store を使わず、store に置くはずのものを AES-256-GCM で暗号化して Cookie に入れます。乱数の nonce を毎回作り、AAD に Cookie の名前、issuer、client_id を入れるので、別の名前の Cookie や、同じ鍵を使う別の環境の Cookie を持ってきても開けません。選び方と注意は [sessions.md](sessions.md) にあります。

| 何 | Cookie |
|---|---|
| `{state, PendingLogin}` | login Cookie（名前は同じ）。AAD には login Cookie の名前を入れる。callback で開き、`state` を query と定数時間で比べ、`expires_at` を確かめてから、その Cookie を消す。store は使わない |
| `Session` | `__Host-bff-sess.0`、`.1`、…。`<n>.` を先頭に付けた暗号化の値を 3800 バイトずつに分ける（最大 4 個）。書くときは、ブラウザが持っている古い上位の chunk を消す。読むときは `.0` の `n` 個だけを結合し、欠けていれば拒む。それより上の chunk は無視する。AAD は chunk の番号を除いた `__Host-bff-sess` に issuer と client_id を足したもの |
| ログアウト | 開いたセッションの ID token を `id_token_hint` にし、ブラウザが送ってきた chunk を全部消す |

期限は、この形でもコアが `expires_at` で確かめます。

### 流れ

1. `GET /auth/login?return_to=/x`：`state`、`nonce`、PKCE を作り、`PendingLogin` を store に置き（`Storage::Cookie` では login Cookie に封じ）、そのログインの login Cookie を付けて OP の authorize へ 303 で送る
2. `GET <callback>?code&state&iss`：
   1. query の `state` の先頭 8 文字から login Cookie を選び、その中の `state` と query の `state` を定数時間で比べる。無い・違うなら 400
   2. login Cookie の secret の SHA-256 をキーに、`PendingLogin` を store から取り出して消す。無い・期限切れなら 400（使い回しの拒否。secret を知らないブラウザもここで止まり、ほかのブラウザのログインは消えない）。`Storage::Cookie` では、login Cookie を開いて `PendingLogin` を取り出す。開けなければ 400。使い回しは、成功した callback でブラウザの login Cookie が消えることと、OP の code が 1 回限りであることで止める
   3. `error` が来ていたら 400
   4. `iss` があれば issuer と完全一致を求める。無い場合、discovery が `authorization_response_iss_parameter_supported: true` を出していれば 400
   5. code を `code_verifier` 付きで token endpoint に交換する（client の認証は `client_secret_basic` か `client_secret_post`）
   6. ID token の署名（RS256）、`iss`、`aud`、`exp`、`nonce` を確かめる。署名の鍵が JWKS に無いときは、JWKS を 1 回だけ取り直して確かめ直す（OP の鍵の更新に追従するため）
   7. 新しい `SessionId` でセッションを作る（セッション固定の対策）。前のセッションの Cookie があれば、そのセッションは消す。そのログインの login Cookie だけを消し（ほかのログインの Cookie は残す）、`return_to` へ 303
3. `POST /auth/logout`：`Sec-Fetch-Site: same-origin` か、それが無ければアプリ自身の `Origin`（`redirect_uri` のオリジン）が付いていなければ 403 で、何も変えない。付いていれば、セッションを消して Cookie を消す。discovery に `end_session_endpoint` があれば、`id_token_hint`、`client_id`、`post_logout_redirect_uri` を付けてそこへ 303（RP-Initiated Logout 1.0）。無ければ `post_logout_redirect_uri` か `/` へ 303。GET にしないのは、`<img>` などで勝手にログアウトさせないため
4. `GET /auth/session`：`{"sub": …, "claims": {…}}` を返す。無ければ 401。`Cache-Control: no-store`

callback で失敗したときの応答は、理由を区別しない 400 にします。理由は `tracing` で残します。

### CSRF についての注意

- `POST /auth/logout` は、ほかのオリジンからなら 403 にします。別サイトからの POST は SameSite=Lax の Cookie を運びませんが、同じサイトの別のオリジン（兄弟のサブドメイン）からの POST は運ぶので、SameSite だけではログアウトを強いられます。`Sec-Fetch-Site: same-origin` を求め、それを送らないブラウザでは `Origin` がアプリ自身のものであることを求めます。アプリの logout のフォームは、ふつうの `<form method="post" action="/auth/logout">` で通ります
- `AuthSession` の後ろにあるアプリの route は、CSRF 対策を SameSite=Lax だけに頼っています。状態を変える route では、`Sec-Fetch-Site` やカスタムヘッダーなども確かめてください

## 入れないもの（v1）

| 入れない | 理由 |
|---|---|
| refresh token による更新 | fraim-auth は今のところ下流に refresh token を出す設計ではない。セッションが切れたら入り直す（OP 側のセッションが残っていれば画面は出ない）。セッションは access token より長く残ることがあるので、`AuthSession::access_token()` は期限を過ぎた token を返さない（`None`）。`AuthSession` は `sub()`、`claims()`、`access_token()` だけを出し、`Session` そのものは渡さないので、期限を過ぎた token を読む口はほかに無い。token が要る handler は、そのとき `/auth/login` へ送り直す |
| API へのプロキシ | アプリのバックエンド自身が BFF なので、ハンドラが `AuthSession` から直接 token を使えばよい |
| implicit / hybrid、`client_secret_jwt` など | fraim-auth が出さない |

## 決めていないこと

- fraim-auth の `/logout` は Cognito の形（`client_id` と `logout_uri`）で設計されている。この crate は RP-Initiated Logout 1.0 の形で送るので、fraim-auth が `end_session_endpoint` を discovery に出し、その形も受けるようにそろえる必要がある
- `prompt=login` などを `/auth/login` から OP へ渡すか
