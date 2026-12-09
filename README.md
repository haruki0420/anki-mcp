# anki-mcp

Read-only Anki MCP server exposing study due counts, review history, and card search over Stateless Streamable HTTP with OAuth 2.1 and periodic one-way AnkiWeb synchronization.

## Architecture

1. **One-way sync worker (`sync_worker.py`)**
   - Triggered every 5 minutes by `systemd/anki-sync.timer`.
   - Acquires an exclusive `fcntl.flock` lock on `~/.cache/anki-mcp/sync.lock`.
   - Synchronizes AnkiWeb into the local `~/anki-sync/data/collection.anki2` database and never uploads (`upload=False` is enforced on all full-sync/conflict fallbacks so AnkiWeb always wins).
   - Writes an isolated, non-WAL read-only SQLite snapshot (`~/.cache/anki-mcp/snapshot.anki2`) and metadata (`~/.cache/anki-mcp/sync_status.json`).

2. **Snapshot reader (`snapshot.py`)**
   - Uses SQLite Online Backup API + `PRAGMA journal_mode=DELETE` so `snapshot.anki2` is a self-contained single file.
   - Tool handlers only read the snapshot via strict `?mode=ro` connections or isolated temporary copies and never open the live sync database.

3. **OAuth 2.1 + Stateless MCP HTTP server (`server.py`, `oauth_provider.py`)**
   - Exposes `POST/GET/DELETE /mcp` in `stateless_http=True` mode (no in-memory session loss on restart).
   - Implements OAuth 2.1 Authorization Code + PKCE (`S256`), RFC 7591 Dynamic Client Registration (validating `https://` or loopback `http://` redirect URIs), RFC 8414 / RFC 9728 `.well-known` discovery routes, RFC 8707 `resource` validation, and RFC 7009 token revocation.
   - Supports `none`, `client_secret_post`, and `client_secret_basic` (including Basic auth without duplicate `client_id` in the POST body), plus persistent reusable refresh tokens for Google Account Linking, ChatGPT, Claude, and MCP CLI clients.

## Exposed Read-Only Tools

- `get_anki_status`: Current due counts (`new`, `learn`, `review`) and deck breakdown.
- `get_study_activity`: Daily review counts, study minutes, again counts, and accuracy (JST).
- `get_trouble_cards`: Active cards with high lapse counts, optionally filtered by deck.
- `search_cards`: Card search using standard Anki search queries.
- `search` / `fetch`: OpenAI ChatGPT connector-compatible search and document fetch tools.

## Setup

### 1. Install dependencies

Requires Python >= 3.12 and `uv`:

```bash
uv sync --dev
```

### 2. Configure password and environment

Copy `.env.example` to `~/.config/anki-mcp/auth.env` (`chmod 600`), set your public issuer/resource URLs and allowed hosts/origins, and generate the `scrypt` password hash:

```bash
uv run python set_password.py
```

### 3. Run tests

```bash
uv run pytest -v
```

### 4. Run with systemd (Linux user services)

Install unit templates from `systemd/` into `~/.config/systemd/user/`, then enable and start both the MCP server and the 5-minute sync timer:

```bash
systemctl --user daemon-reload
systemctl --user enable --now anki-sync.timer
systemctl --user enable --now anki-mcp.service
```
