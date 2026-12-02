# セッションの持ち方と store

rp-bff では、セッションの置き場所を 2 つから選べます。サーバー側の store に置く場合は、store の実装も選べます。

| | `Storage::Store`（サーバー側の store） | `Storage::Cookie`（暗号化した Cookie） |
|---|---|---|
| Cookie の中身 | 乱数のセッション ID だけ | セッションそのもの（ID token、access token、claims）を AES-256-GCM で暗号化したもの |
| DB | 要る（1 プロセスなら `MemoryStore` で足りる） | 要らない |
| 複数台で動かす | 共有の store が要る | そのまま動く |
| ログアウト・無効化 | store から消せば、その場で止まる | ブラウザの Cookie を消すだけ。盗まれた Cookie は期限まで使える |
| 鍵が漏れたとき | 鍵は無い。なりすますには store に入る必要がある | 鍵を知っていれば、誰のセッションでも作れる |
| token の置き場所 | サーバーだけ | ブラウザ（暗号化され、`HttpOnly`） |
| Cookie の大きさ | 小さい | 大きい（数 KB）。4 KB を超えたら分割して送る |
| 近い実装 | fraim-auth の design.md（DynamoDB にセッション、Cookie は ID だけ） | next-auth の `session.strategy: "jwt"`（marketplace が使っている形） |

**既定は `Storage::Store` です。** fraim-auth の design.md もこの形です。`Storage::Cookie` は、DB を持ちたくない小さなアプリ向けの選択肢です。

## `Storage::Cookie` を選ぶとき

- `session_ttl` を短くする（例：1 時間）。既定の 8 時間のままだと、盗まれた Cookie や無効にしたユーザーが、その間ずっと通る
- 権限の強い操作の前には、アプリの側でユーザーの状態を確かめる（Cognito の `AdminGetUser` など）
- 鍵は 32 バイトの乱数にし、secret の置き場所（Secrets Manager など）で管理する。鍵の更新は `CookieKeys::new(新しい鍵, [古い鍵])` で行う。暗号化は新しい鍵だけで行い、復号は両方で試す。古い鍵は `session_ttl` が過ぎてから外す
- ログインの途中の情報（`nonce`、PKCE の verifier、`return_to`）も、暗号化した login Cookie に入れる。callback ではその Cookie を消すので、同じ callback はもう通らない。store の「1 回限り」の代わりに、OP の code が 1 回限りであることと PKCE に頼る

暗号化では、Cookie の名前、issuer、client_id を AAD（追加認証データ）に入れます。login Cookie の中身を session Cookie に差し替えても、復号が失敗します。同じ鍵を共有する別の環境（issuer か client_id が違う）の Cookie も開けません。分割した session Cookie（`__Host-bff-sess.0`、`.1`、…）は 1 つの Cookie として扱い、名前の部分は番号を除いた `__Host-bff-sess` です。

session Cookie は最大 4 個（約 15 KB）までで、超えるとログインが失敗します。プロキシはリクエストヘッダー全体を 8〜16 KB ほどで切ることが多いので、セッションは小さく保ってください（scope を絞る、claims を増やさない）。`.0` の先頭に chunk の個数（`<n>.`）を入れてあるので、読むときは先頭から n 個だけを結合し、それより上の chunk は無視します。ログインが同時に 2 つ終わっても、片方の古い上位 chunk が混ざって読めなくなることはありません。

## store の選び方（`Storage::Store`）

| store | feature | 向いている場面 | 期限切れの掃除 |
|---|---|---|---|
| `MemoryStore` | 既定 | 開発、テスト、1 プロセスの本番 | 増えたときに自動で掃除する |
| `DynamoStore` | `dynamodb` | AWS で複数台（Lambda、App Runner など） | DynamoDB の TTL（`ttl` 属性）。削除は遅れるが、期限は crate が確かめる |
| `PostgresStore` | `postgres` | すでに Postgres がある | `delete_expired()` を定期的に呼ぶ |

1 つの store を、issuer か client_id が違う RP で共有できます。セッションとログインには作った RP の issuer と client_id が入っていて、ほかの RP のものは無いものとして扱います。

どの store も、`take_login` を「読んで消す」を不可分に行います（DynamoDB は `DeleteItem` の `ReturnValues=ALL_OLD`、Postgres は `DELETE … RETURNING`）。callback の使い回しを止めているのは、この不可分さです。自分で store を書くときも、ここだけは守ってください。

ほかの DB（Redis など）を使いたいときは、`SessionStore` を実装します。同梱の store と同じ挙動になっているかは、`tests/store_conformance.rs` のテストを、その store に向けて回せば確かめられます。
