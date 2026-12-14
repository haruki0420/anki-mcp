# anki-mcp

Ankiの学習状況の参照と、AnkiWeb優先の安全なカード・デッキ操作をMCP（Model Context Protocol）サーバーとして公開するための個人用プロジェクトです。

Streamable HTTP + OAuth 2.1認証に対応し、ChatGPT・Claude・Gemini・OpenMausBot等の外部AIクライアントから接続できます。

## 特徴

- **AnkiWeb優先のハイブリッド同期**
  - 普段の定期同期（5分間隔）はAnkiWeb→ローカルの**一方向ダウンロード専用**（競合時は自動でAnkiWeb側を採用）。
  - 書き込みツール実行時のみ、排他ロック（`sync.lock`）下で **ローカルDB一時退避 → 事前同期 → 変更適用 → 事後同期 → スナップショット更新** を実行します。
  - `FULL_UPLOAD` は一切実行せず、バリデーション違反・事後同期エラー・フル同期要求が発生した場合は**即座に退避DBへロールバック**します。
- **3段階バリデーション + `dry_run`**
  - **拒否（Error）**：存在しないデッキ/ノートタイプ/フィールド、空の主フィールド、Cloze記法欠落、危険なHTML、重複ノート、専用ノートタイプ（`例題カード` 等）での `出典` 空欄・`科目` 不正、数学/理科カードでの `$...$` / `$$...$$` 記法（Anki標準のMathJax `\(...\)` / `\[...\]` を強制）、削除時の `confirm=true` 未指定。
  - **警告（Warning）**：長文フィールド（300文字超）、既存英語デッキ（LEAP/Vintage等）との類似候補、番号の無い緩い出典。
  - **事前検証（`dry_run=true`）**：全書き込みツールでDB変更・同期をせずに検証結果とプレビューを確認可能。
- **`.env` ハイブリッドログイン**
  - 通常時は発行済み `auth.json`（`hkey`）を使用。
  - 初回起動時（`auth.json` 未作成）または認証切れ時のみ、`.env` の `ANKIWEB_USER` / `ANKIWEB_PASSWORD` で自動ログインして `auth.json` を再発行します。
- **Docker Compose 常駐 & 自動アップグレード対応**
  - 1コンテナで MCP HTTP サーバー（`/mcp`、`/healthz`）と5分定期一方向同期を完結。
  - `uv.lock` 固定ビルド＋週次 GitHub Actions（`.github/workflows/upgrade-anki.yml`）およびローカル用 `./scripts/upgrade.sh` でテスト通過後に安全に `anki` ライブラリを更新。

## 公開ツール

### 読み取り系（スナップショットから安全に参照）

| ツール | 内容 |
| --- | --- |
| `get_anki_status` | 新規・学習中・復習の期限カード数とデッキ別内訳 |
| `get_study_activity` | 日別の復習回数、学習時間、Again回数、正答率 |
| `get_trouble_cards` | lapse回数が多いカードを返す（デッキ絞り込み可） |
| `search_cards` | Anki検索クエリでカードを検索 |
| `search` / `fetch` | ChatGPTコネクタ互換の検索・詳細取得 |
| `list_decks` / `get_deck_config` | デッキ一覧とデッキ設定（上限・FSRS等）を取得 |
| `list_notetypes` | ノートタイプ一覧とフィールド・テンプレート定義を取得 |
| `get_note` | 指定ノートIDの全フィールド・タグ・カード状態を取得 |
| `list_tags` | コレクション内の全タグ一覧を取得 |
| `retrieve_media_file` | `collection.media` からメディアをbase64で取得 |
| `export_apkg` | 指定デッキまたは全体を `.apkg`（base64）で書き出し |

### 書き込み系（AnkiWeb優先トランザクション・すべて `dry_run` 対応）

| ツール | 内容 |
| --- | --- |
| `create_deck` | デッキ作成（`親::子` の階層指定に対応） |
| `add_notes` | 1件〜複数件のノート一括追加（3段階バリデーション付き） |
| `update_note` | 既存ノートのフィールド・タグ更新 |
| `delete_notes` | ノート削除（`confirm=true` 必須） |
| `move_cards` | カードのデッキ移動 |
| `set_card_state` | カードの `suspend` / `unsuspend` / `bury` / `unbury` |
| `update_tags` | 複数ノートへのタグ一括追加・削除 |
| `store_media_file` / `delete_media_file` | メディア保存・削除（`sync_media` 連動） |
| `import_apkg` | base64形式の `.apkg` インポート |

## Docker での起動手順

### 1. `.env` を作成する

```bash
cp .env.example .env
chmod 600 .env
```

`.env` に公開URL、OAuthパスワードハッシュ（`uv run python set_password.py` で生成）、必要に応じて `ANKIWEB_USER` / `ANKIWEB_PASSWORD` を設定します。

### 2. ビルドして起動する

```bash
docker compose up -d --build
docker compose ps
curl -s http://127.0.0.1:8787/healthz
```

コンテナは `127.0.0.1:8787` のみで待ち受けるため、既存の Tailscale Funnel やリバースプロキシをそのまま接続できます。

## テストと `anki` ライブラリの更新

```bash
# テスト実行
uv run pytest -v

# anki ライブラリをテスト通過後に安全に更新・再ビルド
./scripts/upgrade.sh
```

## 主なファイル

| パス | 内容 |
| --- | --- |
| `server.py` | MCPツール・HTTPサーバー・定期同期スレッド |
| `oauth_provider.py` | OAuth 2.1 プロバイダー（PKCE / DCR / SQLite永続化） |
| `sync_worker.py` | 一方向定期同期・書き込みトランザクション（ロールバック付き）・`.env` 自動ログイン |
| `anki_ops.py` | Anki公式ライブラリベースの読み取り／書き込み操作群 |
| `validators.py` | 3段階バリデーション（Error / Warning） |
| `snapshot.py` | SQLite Online Backup APIによるスナップショット分離 |
| `Dockerfile` / `docker-compose.yaml` | Docker実行構成 |
| `scripts/upgrade.sh` / `.github/workflows/upgrade-anki.yml` | テスト付き `anki` アップグレード自動化 |
