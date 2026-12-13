# anki-mcp

Ankiの学習状況を、読み取り専用のMCP（Model Context Protocol）サーバーとして公開するための個人用プロジェクトです。

AnkiWebからローカルへ一方向同期したコレクションのスナップショットを読み取り、期限カード数、学習履歴、苦手カード、カード検索などをStreamable HTTP経由で提供します。MCPクライアントからの認証にはOAuth 2.1を使用します。

## 特徴

- **読み取り専用**
  MCPツールはAnkiコレクションを変更しません。同期時もAnkiWeb側を正とし、ローカルからAnkiWebへアップロードしません。
- **Stateless Streamable HTTP**
  `POST` / `GET` / `DELETE /mcp` を提供します。サーバー再起動でインメモリセッションに依存しません。
- **OAuth 2.1認証**
  Authorization Code Flow、PKCE（`S256`）、動的クライアント登録、トークン失効、refresh tokenに対応します。
- **定期同期とスナップショット**
  systemd timerでAnkiWebから定期的に同期し、MCPサーバーは同期用DBではなく分離されたSQLiteスナップショットを読みます。
- **外部AIクライアント対応**
  ChatGPT、Claude、GeminiなどのMCP／コネクタ機能から接続することを想定しています。

## 構成

```text
AnkiWeb
   │
   │ 一方向同期（ダウンロードのみ）
   ▼
sync_worker.py
   │
   ├── ~/anki-sync/data/collection.anki2
   └── ~/.cache/anki-mcp/snapshot.anki2
                         │
                         │ 読み取り専用
                         ▼
                    server.py
                         │
                    OAuth 2.1
                         │
                         ▼
                   MCPクライアント
```

### 同期ワーカー（`sync_worker.py`）

- `anki-sync.timer` により5分ごとに実行されます。
- `~/.cache/anki-mcp/sync.lock` で排他ロックを取得し、同時実行を防ぎます。
- AnkiWebから `~/anki-sync/data/collection.anki2` へ同期します。
- 競合時やフル同期時もアップロードせず、AnkiWeb側の内容を優先します。
- 同期後、SQLite Online Backup APIを使って `~/.cache/anki-mcp/snapshot.anki2` を作成します。
- 同期結果は `~/.cache/anki-mcp/sync_status.json` に記録されます。

### スナップショット読み取り（`snapshot.py`）

- MCPツールは同期用DBを直接開かず、スナップショットだけを読みます。
- SQLite接続は `mode=ro` を使用します。
- 必要に応じて一時コピーを作り、同期処理と読み取り処理が干渉しないようにします。

### MCP／OAuthサーバー（`server.py`、`oauth_provider.py`）

- MCPエンドポイントは `/mcp` です。
- OAuth 2.1 Authorization Code FlowとPKCE（`S256`）を実装しています。
- RFC 7591の動的クライアント登録に対応します。redirect URIはHTTPS、またはloopbackのHTTPだけを許可します。
- RFC 8414／RFC 9728のdiscovery endpointを提供します。
- RFC 8707の `resource` パラメータを検証します。
- RFC 7009のトークン失効に対応します。
- クライアント認証方式として `none`、`client_secret_post`、`client_secret_basic` をサポートします。
- OAuthクライアントとトークンはSQLiteへ永続化され、refresh tokenを再利用できます。

## 公開ツール

| ツール | 内容 |
| --- | --- |
| `get_anki_status` | 新規・学習中・復習の期限カード数と、デッキ別の内訳を返す |
| `get_study_activity` | 日別の復習回数、学習時間、Again回数、正答率を返す |
| `get_trouble_cards` | lapse回数が多いカードを返す。デッキ指定も可能 |
| `search_cards` | Ankiの検索クエリでカードを検索する |
| `search` | ChatGPTコネクタ互換の検索ツール |
| `fetch` | ChatGPTコネクタ互換の文書取得ツール |

すべてのツールは読み取り専用です。

## セットアップ

### 前提条件

- Python 3.12以上
- `uv`
- AnkiWebへログイン済みのローカル同期環境
  - 既定では `~/anki-sync` を使用します。
  - AnkiWebの認証情報やコレクションDBは、このリポジトリには含まれません。

### 1. 依存関係をインストールする

```bash
uv sync --dev
```

### 2. 認証設定を作成する

`.env.example` を `~/.config/anki-mcp/auth.env` へコピーし、権限を600にします。

```bash
mkdir -p ~/.config/anki-mcp
cp .env.example ~/.config/anki-mcp/auth.env
chmod 600 ~/.config/anki-mcp/auth.env
```

`auth.env` の各項目を、実際に公開するホスト名に合わせて変更します。

| 環境変数 | 内容 |
| --- | --- |
| `ANKI_MCP_ISSUER_URL` | OAuth issuerの公開URL |
| `ANKI_MCP_RESOURCE_URL` | MCPリソースの公開URL。通常はissuer URL + `/mcp` |
| `ANKI_MCP_PASSWORD_HASH` | OAuthログイン用パスワードのscryptハッシュ |
| `ANKI_MCP_ALLOWED_HOSTS` | 許可するHostヘッダー。カンマ区切り |
| `ANKI_MCP_ALLOWED_ORIGINS` | 許可するOrigin。カンマ区切り |

パスワードハッシュは次のコマンドで生成します。

```bash
uv run python set_password.py
```

生成された値を `ANKI_MCP_PASSWORD_HASH` に設定してください。パスワードやハッシュをGitへコミットしないでください。

### 3. テストを実行する

```bash
uv run pytest -v
```

### 4. systemdユーザーサービスとして実行する

`systemd/` にあるunitファイルを `~/.config/systemd/user/` へコピーします。

```bash
mkdir -p ~/.config/systemd/user
cp systemd/anki-mcp.service ~/.config/systemd/user/
cp systemd/anki-sync.service ~/.config/systemd/user/
cp systemd/anki-sync.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now anki-sync.timer
systemctl --user enable --now anki-mcp.service
```

状態確認：

```bash
systemctl --user status anki-mcp.service
systemctl --user list-timers anki-sync.timer
journalctl --user -u anki-mcp.service -f
journalctl --user -u anki-sync.service -n 50
```

既定ではMCPサーバーは `127.0.0.1:8787` で待ち受けます。外部AIクライアントから接続する場合は、Tailscale Funnel、Cloudflare Tunnel、リバースプロキシなどを使ってHTTPSで公開し、`auth.env` のissuer URL、resource URL、許可Host／Originを公開URLに合わせてください。

## 主なファイルとディレクトリ

| パス | 内容 |
| --- | --- |
| `server.py` | MCPツールとHTTPサーバー |
| `oauth_provider.py` | OAuth 2.1プロバイダー |
| `sync_worker.py` | AnkiWeb一方向同期とスナップショット作成 |
| `snapshot.py` | スナップショットDBの読み取り |
| `set_password.py` | OAuthログイン用パスワードハッシュ生成 |
| `systemd/` | systemdユーザーサービスとtimerのテンプレート |
| `tests/test_server.py` | サーバーのテスト |
| `~/.config/anki-mcp/auth.env` | 公開URL、許可Host／Origin、パスワードハッシュ |
| `~/.cache/anki-mcp/snapshot.anki2` | MCPが読むAnkiコレクションのスナップショット |
| `~/.cache/anki-mcp/sync_status.json` | 最終同期状態 |
| `~/.local/share/anki-mcp/oauth.sqlite3` | OAuthクライアントとトークンの保存先 |

## セキュリティ上の注意

- このサーバーは読み取り専用ですが、カード内容や学習履歴を外部クライアントへ返すため、公開する場合は必ずOAuth認証を有効にしてください。
- `auth.env`、AnkiWeb認証情報、OAuth DB、AnkiコレクションDBはGitへコミットしないでください。
- MCPサーバー自体はloopbackで待ち受け、HTTPS化と外部公開はTailscale Funnelやリバースプロキシ側で行う構成を推奨します。
- 許可Hostと許可Originは、実際に使う公開URLとMCPクライアントに合わせて最小限にしてください。
- OAuthクライアントを増やした場合は、不要になったクライアントやrefresh tokenを定期的に整理してください。

## 開発

依存関係の同期：

```bash
uv sync --dev
```

テスト：

```bash
uv run pytest -v
```

ローカルでサーバーを直接起動する場合は、先に `auth.env` を読み込んでください。

```bash
set -a
. ~/.config/anki-mcp/auth.env
set +a
uv run python server.py
```
