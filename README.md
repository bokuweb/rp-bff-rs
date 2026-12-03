# rp-bff-rs

axum のアプリを OIDC の RP（Relying Party）にする crate です。BFF（Backend for Frontend）の形で動きます。

- ブラウザが持つのは `__Host-bff-session` の Cookie に入ったセッション ID だけで、token はサーバー側の store に置きます
- ログインは authorization code フローだけで、`nonce` と PKCE（S256）を必ず付けます
- ログインごとに login Cookie（`__Host-bff-login-<state の先頭 8 文字>`）を作るので、同じブラウザで複数のログインを同時に進められます。同時に始めたログインも互いを上書きしません（ログインを始めるときに残すのは新しい 3 つまで）
- callback では、state と login Cookie の一致、1 回限りの使用、RFC 9207 の `iss`、ID token の署名（RS256）、`iss`、`aud`、`exp`、`nonce` を確かめます
- OP が鍵を更新したときは、JWKS を 1 回だけ取り直して確かめ直します

fraim-auth を直接の OP として使うために作りましたが、中身は標準の OIDC だけです。設計は [docs/design.md](docs/design.md) に、仕様の要件とそれを示すテストの対応は [docs/security.md](docs/security.md) にあります。

## 使い方

```rust
use std::sync::Arc;
use rp_bff::{AuthSession, Bff, Config, MemoryStore};

let config = Config::new(
    "https://auth.example.com",              // issuer（discovery の issuer と完全一致）
    "client-id",
    "client-secret",
    "https://app.example.com/auth/callback", // redirect_uri。このパスに callback が付く
)?
.post_logout_redirect_uri("https://app.example.com/")?;

let bff = Bff::discover(config, Arc::new(MemoryStore::new())).await?;
let app: axum::Router = axum::Router::<Bff>::new()
    .route("/me", axum::routing::get(|auth: AuthSession| async move { auth.sub().to_owned() }))
    .merge(bff.router())
    .with_state(bff);
```

`bff.router()` が足す route：

| route | 動き |
|---|---|
| `GET /auth/login?return_to=/path` | OP の authorize へ 303。`return_to` はサイト内の 512 バイトまでのパスだけを受け、それ以外は `/` にする |
| `GET <redirect_uri のパス>` | code を token に交換し、新しいセッションを作って `return_to` へ 303。失敗は理由を区別しない 400（理由は `tracing` に出す） |
| `POST /auth/logout` | セッションを消し、OP の `end_session_endpoint` へ 303（RP-Initiated Logout 1.0）。アプリ自身のオリジンからの POST（`Sec-Fetch-Site: same-origin`、それが無ければ `Origin`）だけを受け、ほかは 403 |
| `GET /auth/session` | `{"sub": …, "claims": {…}}`。セッションが無ければ 401 |

アプリが自分の state を持つときは、`FromRef` で `Bff` を取り出せるようにします。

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

アプリのハンドラは `AuthSession` を引数に取れば、ログインしていないときに 401 を返せます。`AuthSession::sub()` と `AuthSession::claims()` から ID token の `sub` と claims を、`AuthSession::access_token()` から access token を読めます。access token は期限を過ぎると `None` になります（セッションは残ります）。access token を期限に関わらず読む口はありません。

`POST /auth/logout` は、ほかのオリジンから（兄弟のサブドメインを含む）なら 403 を返し、セッションも Cookie も変えません。`fetch` で呼ぶときも、ブラウザが付ける `Sec-Fetch-Site` と `Origin` のままで通ります。一方 `AuthSession` の後ろの route は CSRF 対策を SameSite=Lax だけに頼るので、状態を変える route では `Sec-Fetch-Site` やカスタムヘッダーなども確かめてください。

client の認証は既定で `client_secret_basic` です。`Config::client_auth(ClientAuth::Post)` で `client_secret_post` にできます。

## store

store は 3 つ同梱しています。

| store | feature | 向いている場面 |
|---|---|---|
| `MemoryStore` | 既定 | 開発、テスト、1 プロセスの本番（再起動でセッションが消える） |
| `DynamoStore` | `dynamodb` | AWS で複数台。TTL 属性 `ttl` で掃除する |
| `PostgresStore` | `postgres` | すでに Postgres がある。`delete_expired()` を定期的に呼ぶ |

```toml
rp-bff = { version = "0.1", features = ["dynamodb"] } # または "postgres"
```

どの store も `take_login` を「読んで消す」不可分な 1 操作で行います（code の使い回しの拒否がこれに依っています）。期限は crate が `expires_at` で確かめるので、store の TTL は掃除のためだけに使えば足ります。ほかの DB を使うときは `SessionStore` を実装し、`tests/store_conformance.rs` の `conformance` で同梱の store と同じ挙動か確かめられます。選び方は [docs/sessions.md](docs/sessions.md) にあります。

## セッションを Cookie に入れる

DB を持ちたくない小さなアプリでは、セッションを暗号化して Cookie に入れられます（next-auth の JWT strategy に近い形）。`Bff::discover` に `Storage::Cookie` を渡すだけです。

```rust
use rp_bff::{Bff, CookieKeys, Storage};

// 32 バイトの鍵を base64 で。鍵の更新は、新しい鍵を先頭にして古い鍵を後ろに足す。
let keys = CookieKeys::from_base64(&std::env::var("COOKIE_KEY")?, [])?;
let bff = Bff::discover(config, Storage::Cookie(keys)).await?;
```

トレードオフ（ログアウトしても盗まれた Cookie が期限まで通る、鍵が漏れると誰のセッションでも作れる、Cookie が大きくなる）は [docs/sessions.md](docs/sessions.md) にあります。`session_ttl` を短くしてください。

## 例

[examples/app](examples/app) は、アプリに組み込む形をひとまとめにした例です。自前の `AppState`（`FromRef<AppState> for Bff`）、ログインの有無で変わる HTML のページ（`/`）、`AuthSession` の後ろの JSON API（`/api/me`、`/api/notes`）、書き込み route の CSRF 対策（`Sec-Fetch-Site` と `Origin` の確認）を含みます。

```bash
ISSUER=https://auth.example.com CLIENT_ID=app CLIENT_SECRET=secret \
REDIRECT_URI=http://localhost:8080/auth/callback PORT=8080 \
  cargo run --features dynamodb,postgres --example app
```

`http://localhost:8080/` を開いてログインします。issuer と URI は https が必須で、http は loopback のホストだけ受けます。

DB が要るかどうかは、動かすプロセスの数で決まります。1 プロセスなら `MemoryStore` で足り、再起動でセッションが消えるだけです。複数のプロセスで動かすなら、ログインを始めたプロセスと終えるプロセスが別になりうるので、共有の store が要ります。例は `STORE=memory`（既定）、`dynamodb`、`postgres` を選べます。例は両方の feature が要るので、`--features dynamodb,postgres` を付けて動かします。DynamoDB Local や Postgres で 2 プロセスを動かす手順は [examples/app/main.rs](examples/app/main.rs) の冒頭にあります。

## 本物の OP での確認

`e2e/run.sh basic`（または `post`）で、例のアプリを [oidc-provider](https://github.com/panva/node-oidc-provider)（OpenID 認定の Node 実装）につなぎ、ログイン、保護された route、callback の再送の拒否、ログアウトまでを通します。Node が要ります。
