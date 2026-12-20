from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import re
import sys
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import unquote_plus, urlparse

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import uvicorn
from mcp.server.auth.errors import stringify_pydantic_error
from mcp.server.auth.handlers.register import RegistrationHandler
from mcp.server.auth.handlers.revoke import RevocationErrorResponse
from mcp.server.auth.handlers.token import TokenErrorResponse
from mcp.server.auth.json_response import PydanticJSONResponse
from mcp.server.auth.middleware.client_auth import AuthenticationError
from mcp.server.auth.provider import TokenError
from mcp.server.auth.routes import AUTHORIZATION_PATH, REGISTRATION_PATH, REVOCATION_PATH, TOKEN_PATH
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import (
    DEFAULT_MAX_REQUEST_BODY_SIZE,
    RequestBodyLimitMiddleware,
    TransportSecuritySettings,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from mcp.types import ToolAnnotations
from pydantic import AnyUrl, BaseModel, Field, TypeAdapter, ValidationError
from starlette.applications import Starlette
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route, request_response
from starlette.types import ASGIApp

from anki_ops import (
    OperationValidationError,
    op_add_notes,
    op_create_deck,
    op_delete_media_file,
    op_delete_notes,
    op_export_apkg,
    op_get_deck_config,
    op_get_note,
    op_import_apkg,
    op_list_decks,
    op_list_notetypes,
    op_list_tags,
    op_move_cards,
    op_retrieve_media_file,
    op_set_card_state,
    op_store_media_file,
    op_update_note,
    op_update_tags,
)
from oauth_provider import (
    MAX_CLIENT_NAME_LEN,
    LoginRateLimiter,
    SQLiteOAuthProvider,
    verify_password,
)
from snapshot import (
    open_anki_collection_copy,
    open_readonly_snapshot,
    read_sync_status,
)
from sync_worker import (
    COL_PATH as DEFAULT_COL_PATH,
    SNAPSHOT_PATH as DEFAULT_SNAPSHOT_PATH,
    STATUS_PATH as DEFAULT_STATUS_PATH,
    run_sync as default_run_sync,
    run_write_transaction as default_run_write_transaction,
)

JST = timezone(timedelta(hours=9))
HTML_TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")
MAX_SEARCH_QUERY_LEN = 1000

DEFAULT_DATA_DIR = Path(
    os.environ.get("ANKI_MCP_DATA_DIR", str(Path.home() / ".local" / "share" / "anki-mcp"))
)
DEFAULT_OAUTH_DB_PATH = Path(
    os.environ.get("ANKI_MCP_OAUTH_DB", str(DEFAULT_DATA_DIR / "oauth.sqlite3"))
)

READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)

WRITE_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=False,
)

DESTRUCTIVE_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=False,
    open_world_hint=False,
)

# Single-scope model: authentication grants full access (read and write).
# "anki:read" is kept as the scope name so existing tokens stay valid.
VALID_SCOPES = ["anki:read", "claudeai", "openid", "profile", "offline_access"]

_AUTH_LOGGER = logging.getLogger("anki-mcp.oauth")

_NO_STORE_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
}

# Do NOT include `form-action 'self'` here; Chromium blocks 302 redirects back to OAuth client callbacks.
_SECURITY_HEADERS = {
    **_NO_STORE_HEADERS,
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
    ),
}

_QUEUE_LABELS = {
    -3: "user_buried",
    -2: "sched_buried",
    -1: "suspended",
    0: "new",
    1: "learning",
    2: "review",
    3: "day_learning",
    4: "preview",
}


class _CompatAuthorizationCodeRequest(BaseModel):
    grant_type: Literal["authorization_code"]
    code: str = Field(..., description="The authorization code")
    redirect_uri: AnyUrl | None = None
    client_id: str | None = None
    client_secret: str | None = None
    code_verifier: str = Field(..., description="PKCE code verifier")
    resource: str | None = None


class _CompatRefreshTokenRequest(BaseModel):
    grant_type: Literal["refresh_token"]
    refresh_token: str = Field(..., description="The refresh token")
    scope: str | None = None
    client_id: str | None = None
    client_secret: str | None = None
    resource: str | None = None


_CompatTokenRequest = Annotated[
    _CompatAuthorizationCodeRequest | _CompatRefreshTokenRequest,
    Field(discriminator="grant_type"),
]
_compat_token_request_adapter = TypeAdapter[_CompatTokenRequest](_CompatTokenRequest)


class _CompatRevocationRequest(BaseModel):
    token: str
    token_type_hint: Literal["access_token", "refresh_token"] | None = None
    client_id: str | None = None
    client_secret: str | None = None


class _CompatClientAuthenticator:
    """Authenticate OAuth clients via client_secret_basic, client_secret_post, or none.

    Unlike mcp==2.3.0's built-in ClientAuthenticator, this allows RFC 6749 section 2.3.1
    Basic authentication without requiring a duplicate `client_id` parameter in the POST body.
    """

    def __init__(self, provider: SQLiteOAuthProvider) -> None:
        self.provider = provider

    async def authenticate_from_form(
        self, request: Request, form_data: Any
    ) -> OAuthClientInformationFull:
        auth_header = request.headers.get("Authorization", "").strip()
        has_basic = auth_header[:6].lower() == "basic "
        basic_client_id: str | None = None
        basic_secret: str | None = None

        if has_basic:
            encoded = auth_header[6:].strip()
            try:
                decoded = base64.b64decode(encoded, validate=True).decode("utf-8")
            except (ValueError, UnicodeDecodeError, binascii.Error):
                raise AuthenticationError("Invalid Basic authentication header")
            if ":" not in decoded:
                raise AuthenticationError("Invalid Basic authentication header")
            raw_id, raw_secret = decoded.split(":", 1)
            basic_client_id = unquote_plus(raw_id)
            basic_secret = unquote_plus(raw_secret)

        raw_form_id = form_data.get("client_id")
        form_client_id = raw_form_id if isinstance(raw_form_id, str) and raw_form_id else None
        raw_form_secret = form_data.get("client_secret")
        form_secret = raw_form_secret if isinstance(raw_form_secret, str) and raw_form_secret != "" else None

        if has_basic and form_client_id and basic_client_id != form_client_id:
            raise AuthenticationError("Client ID mismatch between Basic auth and form body")

        client_id = basic_client_id if has_basic else form_client_id
        if not client_id:
            raise AuthenticationError("Missing client_id")

        if has_basic and form_secret is not None:
            raise AuthenticationError("Client must not use multiple authentication methods")

        client = await self.provider.get_client(client_id)
        if not client:
            raise AuthenticationError("Invalid client_id")

        method = client.token_endpoint_auth_method
        if method == "client_secret_basic":
            if not has_basic:
                raise AuthenticationError("Missing Basic authentication in Authorization header")
            request_secret = basic_secret
        elif method == "client_secret_post":
            if has_basic:
                raise AuthenticationError("Client registered for client_secret_post cannot use Basic auth")
            request_secret = form_secret
        elif method == "none":
            request_secret = None
        else:
            raise AuthenticationError(f"Unsupported auth method: {method}")

        if method != "none":
            if not client.client_secret:
                raise AuthenticationError("Client is registered with a secret method but has no secret")
            if not request_secret:
                raise AuthenticationError("Client secret is required")
            if not hmac.compare_digest(
                client.client_secret.encode("utf-8"),
                request_secret.encode("utf-8"),
            ):
                raise AuthenticationError("Invalid client_secret")
            if client.client_secret_expires_at and client.client_secret_expires_at < int(time.time()):
                raise AuthenticationError("Client secret has expired")

        return client


def _clean_text(raw: str, max_len: int = 150) -> str:
    txt = HTML_TAG_RE.sub(" ", raw or "")
    txt = WS_RE.sub(" ", txt).strip()
    if len(txt) > max_len:
        return txt[: max_len - 1] + "..."
    return txt


def _parse_csv_env(name: str, default: list[str]) -> list[str]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return list(default)
    return [item.strip() for item in raw.split(",") if item.strip()]


def _extract_client_ip(request: Request) -> str:
    """Resolve client IP without trusting client-injected leading X-Forwarded-For values."""
    peer = request.client.host if request.client and request.client.host else "unknown"
    if peer not in ("127.0.0.1", "::1", "testclient", "unknown"):
        return peer
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        for raw_ip in reversed(xff.split(",")):
            candidate = raw_ip.strip()
            if not candidate or candidate in ("127.0.0.1", "::1"):
                continue
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                continue
    return peer


def _parse_deck_tree(node: Any) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    if node.deck_id != 0:
        results.append(
            {
                "id": node.deck_id,
                "name": node.name,
                "new": node.new_count,
                "learn": node.learn_count,
                "review": node.review_count,
                "total_due": node.new_count + node.learn_count + node.review_count,
                "total_in_deck": node.total_in_deck,
            }
        )
    for child in node.children:
        results.extend(_parse_deck_tree(child))
    return results


def _render_login_html(
    *,
    req_id: str,
    csrf_token: str,
    client_name: str,
    scopes: list[str],
    error_message: str | None = None,
) -> str:
    err_html = f'<p class="err">{html.escape(error_message)}</p>' if error_message else ""
    scope_text = " ".join(scopes) if scopes else "anki:read"
    display_client = client_name
    if len(display_client) > MAX_CLIENT_NAME_LEN:
        display_client = display_client[: MAX_CLIENT_NAME_LEN - 3] + "..."
    return f"""<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Anki MCP 認可ログイン</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #f5f6f8; color: #1f2328; margin: 0; padding: 24px; }}
  .card {{ max-width: 420px; margin: 40px auto; background: #fff; border: 1px solid #d0d7de; border-radius: 8px; padding: 24px; }}
  h1 {{ font-size: 18px; margin: 0 0 12px; }}
  p {{ font-size: 14px; line-height: 1.5; margin: 8px 0; }}
  .meta {{ background: #f6f8fa; border: 1px solid #d0d7de; border-radius: 6px; padding: 10px 12px; margin: 12px 0; font-size: 13px; overflow-wrap: anywhere; }}
  .err {{ color: #cf222e; background: #ffebe9; border: 1px solid #ff8182; border-radius: 6px; padding: 8px 10px; font-size: 13px; }}
  label {{ display: block; font-size: 13px; font-weight: 600; margin: 14px 0 6px; }}
  input[type="password"] {{ width: 100%; box-sizing: border-box; padding: 8px 10px; border: 1px solid #d0d7de; border-radius: 6px; font-size: 14px; }}
  .actions {{ display: flex; flex-direction: row-reverse; gap: 10px; margin-top: 16px; }}
  button {{ flex: 1; padding: 9px 12px; border-radius: 6px; font-size: 14px; cursor: pointer; border: 1px solid #d0d7de; }}
  button.primary {{ background: #1f883d; color: #fff; border-color: #1f883d; font-weight: 600; }}
  button.secondary {{ background: #f6f8fa; color: #1f2328; }}
</style>
</head>
<body>
  <div class="card">
    <h1>Anki MCP へのアクセス許可</h1>
    <p>Anki コレクションの参照・編集（AnkiWeb 優先同期）の接続リクエストです。</p>
    <div class="meta">
      <div>クライアント: {html.escape(display_client)}</div>
      <div>要求スコープ: {html.escape(scope_text)}</div>
    </div>
    {err_html}
    <form method="post" action="/login">
      <input type="hidden" name="req_id" value="{html.escape(req_id)}">
      <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
      <label for="password">パスワード</label>
      <input id="password" name="password" type="password" autocomplete="current-password" autofocus>
      <div class="actions">
        <button type="submit" name="action" value="approve" class="primary">許可</button>
        <button type="submit" name="action" value="deny" class="secondary">拒否</button>
      </div>
    </form>
  </div>
</body>
</html>"""


def _render_simple_error_html(title: str, detail: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>
  body {{ font-family: system-ui, sans-serif; background: #f5f6f8; color: #1f2328; padding: 32px; }}
  .card {{ max-width: 420px; margin: 40px auto; background: #fff; border: 1px solid #d0d7de; border-radius: 8px; padding: 24px; }}
  h1 {{ font-size: 18px; margin: 0 0 10px; }}
  p {{ font-size: 14px; line-height: 1.5; }}
</style>
</head>
<body>
  <div class="card">
    <h1>{html.escape(title)}</h1>
    <p>{html.escape(detail)}</p>
  </div>
</body>
</html>"""


def create_mcp_server(
    *,
    issuer_url: str | None = None,
    resource_url: str | None = None,
    password_hash: str | None = None,
    oauth_db_path: Path | None = None,
    snapshot_path: Path | None = None,
    status_path: Path | None = None,
    col_path: Path | None = None,
    sync_fn: Callable[..., dict[str, Any]] | None = None,
    write_tx_fn: Callable[..., dict[str, Any]] | None = None,
) -> MCPServer:
    eff_issuer = (
        issuer_url
        or os.environ.get("ANKI_MCP_ISSUER_URL", "http://127.0.0.1:8787")
    ).rstrip("/")
    eff_resource = (
        resource_url or os.environ.get("ANKI_MCP_RESOURCE_URL", f"{eff_issuer}/mcp")
    ).rstrip("/")
    eff_pw_hash = (
        password_hash
        if password_hash is not None
        else os.environ.get("ANKI_MCP_PASSWORD_HASH", "")
    ).strip()
    eff_oauth_db = oauth_db_path or DEFAULT_OAUTH_DB_PATH
    eff_snapshot = snapshot_path or DEFAULT_SNAPSHOT_PATH
    eff_status = status_path or DEFAULT_STATUS_PATH
    eff_col = col_path or DEFAULT_COL_PATH
    eff_media_dir = eff_col.parent / "collection.media"
    eff_sync_fn = sync_fn or default_run_sync
    eff_write_tx_fn = write_tx_fn or (
        lambda mutator, **kwargs: default_run_write_transaction(
            mutator,
            col_path=eff_col,
            snapshot_path=eff_snapshot,
            status_path=eff_status,
            **kwargs,
        )
    )

    read_lock = threading.Lock()
    rate_limiter = LoginRateLimiter()
    oauth_provider = SQLiteOAuthProvider(
        db_path=eff_oauth_db,
        issuer_url=eff_issuer,
        resource_server_url=eff_resource,
    )

    client_reg_opts = ClientRegistrationOptions(
        enabled=True,
        valid_scopes=VALID_SCOPES,
        default_scopes=VALID_SCOPES,
    )
    auth_settings = AuthSettings(
        issuer_url=eff_issuer,  # type: ignore[arg-type]
        resource_server_url=eff_resource,  # type: ignore[arg-type]
        validate_token_resource=True,
        client_registration_options=client_reg_opts,
        revocation_options=RevocationOptions(enabled=True),
        required_scopes=["anki:read"],
    )

    mcp = MCPServer(
        name="anki-mcp",
        instructions=(
            "Anki MCP server backed by AnkiWeb-priority sync and isolated read snapshots. "
            "Periodic sync is one-way from AnkiWeb; write tools perform pre-sync, mutate, post-sync "
            "with automatic rollback on error (never full-upload). "
            "For math/science cards, use Anki MathJax '\\(...\\)' / '\\[...\\]' instead of '$...$'. "
            "Always set dry_run=true to preview before large or destructive changes."
        ),
        auth_server_provider=oauth_provider,
        auth=auth_settings,
    )
    mcp._anki_issuer_url = eff_issuer  # type: ignore[attr-defined]
    mcp._anki_resource_url = eff_resource  # type: ignore[attr-defined]
    mcp._anki_oauth_provider = oauth_provider  # type: ignore[attr-defined]
    mcp._anki_auth_settings = auth_settings  # type: ignore[attr-defined]
    mcp._anki_status_path = eff_status  # type: ignore[attr-defined]
    mcp._anki_sync_fn = eff_sync_fn  # type: ignore[attr-defined]

    def _ensure_snapshot(
        force_sync: bool = False, force_full_download: bool = False
    ) -> dict[str, Any]:
        if force_sync or force_full_download or not eff_snapshot.exists():
            eff_sync_fn(force_full_download=force_full_download)
        return read_sync_status(eff_status)

    def _compute_status_summary(sync_info: dict[str, Any]) -> dict[str, Any]:
        with read_lock, open_anki_collection_copy(eff_snapshot) as col:
            tree = col.sched.deck_due_tree()
            all_decks = _parse_deck_tree(tree)
            active_decks = [
                d for d in all_decks if d["total_due"] > 0 or d["total_in_deck"] > 0
            ]
            top_decks = [
                {
                    "id": c.deck_id,
                    "name": c.name,
                    "new": c.new_count,
                    "learn": c.learn_count,
                    "review": c.review_count,
                    "total_due": c.new_count + c.learn_count + c.review_count,
                    "total_in_deck": c.total_in_deck,
                }
                for c in tree.children
                if c.name not in ("デフォルト", "Default")
                and (
                    c.new_count + c.learn_count + c.review_count > 0
                    or c.total_in_deck > 0
                )
            ]
            target = top_decks if top_decks else active_decks
            return {
                "total_new": sum(d["new"] for d in target),
                "total_learn": sum(d["learn"] for d in target),
                "total_review": sum(d["review"] for d in target),
                "total_due": sum(d["total_due"] for d in target),
                "top_decks": top_decks,
                "all_active_decks": active_decks,
                **sync_info,
            }

    def _compute_activity_summary(days: int, sync_info: dict[str, Any]) -> dict[str, Any]:
        today_jst = datetime.now(JST).date()
        start_date = today_jst - timedelta(days=days - 1)
        start_dt = datetime(start_date.year, start_date.month, start_date.day, tzinfo=JST)
        start_ms = int(start_dt.timestamp() * 1000)

        with read_lock:
            conn = open_readonly_snapshot(eff_snapshot)
            try:
                cur = conn.cursor()
                cur.execute(
                    "SELECT id, ease, time FROM revlog WHERE id >= ? ORDER BY id ASC",
                    (start_ms,),
                )
                daily: dict[str, dict[str, Any]] = {}
                for i in range(days):
                    d_str = (start_date + timedelta(days=i)).isoformat()
                    daily[d_str] = {
                        "date": d_str,
                        "reviews": 0,
                        "again": 0,
                        "passed": 0,
                        "time_ms": 0,
                    }
                for rev_id_ms, ease, time_ms in cur.fetchall():
                    d_str = (
                        datetime.fromtimestamp(rev_id_ms / 1000.0, tz=JST)
                        .date()
                        .isoformat()
                    )
                    bucket = daily.get(d_str)
                    if not bucket:
                        continue
                    bucket["reviews"] += 1
                    bucket["time_ms"] += int(time_ms or 0)
                    if ease == 1:
                        bucket["again"] += 1
                    elif ease >= 2:
                        bucket["passed"] += 1
            finally:
                conn.close()

        rows = []
        total_reviews = 0
        total_ms = 0
        total_passed = 0
        for d_str in sorted(daily.keys(), reverse=True):
            b = daily[d_str]
            revs = b["reviews"]
            acc = round(b["passed"] / revs * 100, 1) if revs > 0 else None
            mins = round(b["time_ms"] / 60000.0, 1)
            total_reviews += revs
            total_ms += b["time_ms"]
            total_passed += b["passed"]
            rows.append(
                {
                    "date": d_str,
                    "reviews": revs,
                    "study_minutes": mins,
                    "again": b["again"],
                    "accuracy_pct": acc,
                }
            )

        return {
            "days": days,
            "total_reviews": total_reviews,
            "total_study_minutes": round(total_ms / 60000.0, 1),
            "overall_accuracy_pct": round(total_passed / total_reviews * 100, 1)
            if total_reviews > 0
            else None,
            "daily": rows,
            **sync_info,
        }

    @mcp.custom_route("/login", methods=["GET", "POST"])
    async def login_route(request: Request) -> Response:
        if request.method == "GET":
            req_id = request.query_params.get("req", "").strip()
            pending = await asyncio.to_thread(oauth_provider.get_pending_auth, req_id)
            if not pending:
                return HTMLResponse(
                    _render_simple_error_html(
                        "認可リクエストが無効です",
                        "有効期限が切れたか、不正なリクエストです。クライアント側から接続をやり直してください。",
                    ),
                    status_code=400,
                    headers=_SECURITY_HEADERS,
                )
            body = _render_login_html(
                req_id=pending.req_id,
                csrf_token=pending.csrf_token,
                client_name=pending.client_name,
                scopes=pending.scopes,
            )
            return HTMLResponse(body, status_code=200, headers=_SECURITY_HEADERS)

        form = await request.form()
        req_id = str(form.get("req_id", "")).strip()
        csrf_token = str(form.get("csrf_token", "")).strip()
        action = str(form.get("action", "")).strip()
        password = str(form.get("password", ""))

        pending = await asyncio.to_thread(oauth_provider.get_pending_auth, req_id)
        if not pending:
            return HTMLResponse(
                _render_simple_error_html(
                    "認可リクエストが無効です",
                    "有効期限が切れたか、既に使用済みです。クライアント側から接続をやり直してください。",
                ),
                status_code=400,
                headers=_SECURITY_HEADERS,
            )

        if not csrf_token or not hmac.compare_digest(csrf_token, pending.csrf_token):
            _AUTH_LOGGER.warning("OAuth login failed client_id=%s reason=csrf_mismatch", pending.client_id)
            return HTMLResponse(
                _render_simple_error_html(
                    "不正なリクエストです",
                    "CSRF トークンの検証に失敗しました。",
                ),
                status_code=403,
                headers=_SECURITY_HEADERS,
            )

        if action == "deny":
            redirect_url = await asyncio.to_thread(
                oauth_provider.complete_pending_auth, req_id, False
            )
            if not redirect_url:
                _AUTH_LOGGER.warning("OAuth login failed client_id=%s reason=expired_on_deny", pending.client_id)
                return HTMLResponse(
                    _render_simple_error_html("期限切れです", "もう一度やり直してください。"),
                    status_code=400,
                    headers=_SECURITY_HEADERS,
                )
            _AUTH_LOGGER.info("OAuth login decision client_id=%s action=deny", pending.client_id)
            return RedirectResponse(redirect_url, status_code=302, headers=_SECURITY_HEADERS)

        if action != "approve":
            _AUTH_LOGGER.warning("OAuth login failed client_id=%s reason=invalid_action", pending.client_id)
            return HTMLResponse(
                _render_simple_error_html("不正な操作です", "無効なリクエストです。"),
                status_code=400,
                headers=_SECURITY_HEADERS,
            )

        client_key = _extract_client_ip(request)
        if rate_limiter.is_blocked(client_key):
            _AUTH_LOGGER.warning("OAuth login failed client_id=%s reason=rate_limited", pending.client_id)
            return HTMLResponse(
                _render_simple_error_html(
                    "試行回数の上限に達しました",
                    "しばらく時間を置いてから再試行してください。",
                ),
                status_code=429,
                headers=_SECURITY_HEADERS,
            )

        pw_ok = bool(eff_pw_hash) and await asyncio.to_thread(
            verify_password, password, eff_pw_hash
        )
        if not pw_ok:
            rate_limiter.record_failure(client_key)
            invalidated = await asyncio.to_thread(
                oauth_provider.record_pending_login_failure, req_id
            )
            if invalidated:
                _AUTH_LOGGER.warning("OAuth login failed client_id=%s reason=max_attempts_invalidated", pending.client_id)
                return HTMLResponse(
                    _render_simple_error_html(
                        "認可リクエストが無効になりました",
                        "パスワード誤入力の上限に達しました。クライアント側から接続をやり直してください。",
                    ),
                    status_code=401,
                    headers=_SECURITY_HEADERS,
                )
            _AUTH_LOGGER.warning("OAuth login failed client_id=%s reason=bad_password", pending.client_id)
            body = _render_login_html(
                req_id=pending.req_id,
                csrf_token=pending.csrf_token,
                client_name=pending.client_name,
                scopes=pending.scopes,
                error_message="パスワードが正しくありません。",
            )
            return HTMLResponse(body, status_code=401, headers=_SECURITY_HEADERS)

        rate_limiter.reset(client_key)
        redirect_url = await asyncio.to_thread(
            oauth_provider.complete_pending_auth, req_id, True
        )
        if not redirect_url:
            _AUTH_LOGGER.warning("OAuth login failed client_id=%s reason=expired_on_approve", pending.client_id)
            return HTMLResponse(
                _render_simple_error_html("期限切れです", "もう一度やり直してください。"),
                status_code=400,
                headers=_SECURITY_HEADERS,
            )
        _AUTH_LOGGER.info("OAuth login decision client_id=%s action=approve", pending.client_id)
        return RedirectResponse(redirect_url, status_code=302, headers=_SECURITY_HEADERS)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def get_anki_status(
        force_sync: bool = False, force_full_download: bool = False
    ) -> str:
        """Get Anki due counts and deck overview from the latest AnkiWeb snapshot."""
        sync_info = _ensure_snapshot(
            force_sync=force_sync, force_full_download=force_full_download
        )
        if not eff_snapshot.exists():
            return json.dumps(
                {"error": "snapshot.anki2 not found", **sync_info}, ensure_ascii=False
            )
        return json.dumps(_compute_status_summary(sync_info), ensure_ascii=False, indent=2)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def get_study_activity(days: int = 7) -> str:
        """Get daily review count, study minutes, again count, and accuracy for the last N days (JST)."""
        days = max(1, min(90, int(days)))
        sync_info = _ensure_snapshot()
        if not eff_snapshot.exists():
            return json.dumps(
                {"error": "snapshot.anki2 not found", **sync_info}, ensure_ascii=False
            )
        return json.dumps(
            _compute_activity_summary(days, sync_info), ensure_ascii=False, indent=2
        )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def get_trouble_cards(
        deck: str = "", min_lapses: int = 2, limit: int = 20
    ) -> str:
        """Get active cards with high lapse counts."""
        limit = max(1, min(50, int(limit)))
        min_lapses = max(1, int(min_lapses))
        sync_info = _ensure_snapshot()
        if not eff_snapshot.exists():
            return json.dumps(
                {"error": "snapshot.anki2 not found", **sync_info}, ensure_ascii=False
            )
        with read_lock, open_anki_collection_copy(eff_snapshot) as col:
            deck_map = {d.id: d.name for d in col.decks.all_names_and_ids()}
            deck_lower = deck.strip().lower()
            if deck_lower:
                matching_dids = [
                    did for did, dname in deck_map.items() if deck_lower in dname.lower()
                ]
                if not matching_dids:
                    return json.dumps(
                        {"count": 0, "cards": [], **sync_info},
                        ensure_ascii=False,
                        indent=2,
                    )
                placeholders = ",".join("?" for _ in matching_dids)
                rows = col.db.all(
                    f"SELECT c.id, c.nid, c.did, c.lapses, c.reps, c.ivl, n.flds "
                    f"FROM cards c JOIN notes n ON c.nid = n.id "
                    f"WHERE c.queue != -1 AND c.lapses >= ? AND c.did IN ({placeholders}) "
                    f"ORDER BY c.lapses DESC, c.reps DESC LIMIT ?",
                    min_lapses,
                    *matching_dids,
                    limit,
                )
            else:
                rows = col.db.all(
                    "SELECT c.id, c.nid, c.did, c.lapses, c.reps, c.ivl, n.flds "
                    "FROM cards c JOIN notes n ON c.nid = n.id "
                    "WHERE c.queue != -1 AND c.lapses >= ? "
                    "ORDER BY c.lapses DESC, c.reps DESC LIMIT ?",
                    min_lapses,
                    limit,
                )
            matched = []
            for cid, _nid, did, lapses, reps, ivl, flds in rows:
                dname = deck_map.get(did, str(did))
                fields = (flds or "").split("\x1f")
                front = _clean_text(fields[0] if fields else "", 120)
                matched.append(
                    {
                        "card_id": cid,
                        "deck": dname,
                        "front": front,
                        "lapses": lapses,
                        "reps": reps,
                        "interval_days": ivl,
                    }
                )
            return json.dumps(
                {"count": len(matched), "cards": matched, **sync_info},
                ensure_ascii=False,
                indent=2,
            )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def search_cards(query: str, limit: int = 20) -> str:
        """Search Anki cards by query (e.g. 'deck:LEAP is:due', 'prop:lapses>=3')."""
        limit = max(1, min(50, int(limit)))
        q_clean = (query or "").strip()
        if len(q_clean) > MAX_SEARCH_QUERY_LEN:
            return json.dumps(
                {"error": f"Query exceeds maximum length ({MAX_SEARCH_QUERY_LEN})", "cards": []},
                ensure_ascii=False,
            )
        sync_info = _ensure_snapshot()
        if not eff_snapshot.exists():
            return json.dumps(
                {"error": "snapshot.anki2 not found", **sync_info}, ensure_ascii=False
            )
        with read_lock, open_anki_collection_copy(eff_snapshot) as col:
            deck_map = {d.id: d.name for d in col.decks.all_names_and_ids()}
            try:
                cids = col.find_cards(q_clean)
            except Exception as exc:
                return json.dumps(
                    {
                        "error": f"Invalid search query: {exc}",
                        "total_matched": 0,
                        "returned": 0,
                        "cards": [],
                        **sync_info,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            cards = []
            for cid in cids[:limit]:
                card = col.get_card(cid)
                note = card.note()
                fields = note.fields
                front = _clean_text(fields[0] if len(fields) > 0 else "", 150)
                back = _clean_text(fields[1] if len(fields) > 1 else "", 150)
                cards.append(
                    {
                        "card_id": cid,
                        "deck": deck_map.get(card.did, str(card.did)),
                        "state": _QUEUE_LABELS.get(card.queue, str(card.queue)),
                        "lapses": card.lapses,
                        "reps": card.reps,
                        "interval_days": card.ivl,
                        "front": front,
                        "back": back,
                    }
                )
            return json.dumps(
                {
                    "total_matched": len(cids),
                    "returned": len(cards),
                    "cards": cards,
                    **sync_info,
                },
                ensure_ascii=False,
                indent=2,
            )

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def search(query: str = "") -> str:
        """Search Anki cards and study overview (OpenAI ChatGPT connector compatible)."""
        _ensure_snapshot()
        if not eff_snapshot.exists():
            return json.dumps({"results": []}, ensure_ascii=False)

        q_stripped = (query or "").strip()[:MAX_SEARCH_QUERY_LEN]
        q_lower = q_stripped.lower()
        results: list[dict[str, str]] = []
        include_overview = not q_stripped or any(
            k in q_lower for k in ("status", "overview", "概要", "deck", "デッキ", "due", "予定")
        )
        if include_overview:
            results.append(
                {
                    "id": "status:overview",
                    "title": "Anki 学習状況サマリー",
                    "url": f"{eff_resource}#status-overview",
                }
            )

        max_cards = 20 - len(results)
        with read_lock, open_anki_collection_copy(eff_snapshot) as col:
            deck_map = {d.id: d.name for d in col.decks.all_names_and_ids()}
            search_expr = q_stripped if q_stripped else "-is:suspended"
            try:
                cids = col.find_cards(search_expr)
            except Exception:
                cids = col.find_cards("-is:suspended") if q_stripped else []
            for cid in cids[:max_cards]:
                card = col.get_card(cid)
                fields = card.note().fields
                front = _clean_text(fields[0] if fields else "", 80) or f"Card {cid}"
                deck_name = deck_map.get(card.did, str(card.did))
                results.append(
                    {
                        "id": f"card:{cid}",
                        "title": f"[{deck_name}] {front}",
                        "url": f"{eff_resource}#card-{cid}",
                    }
                )

        return json.dumps({"results": results}, ensure_ascii=False)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def fetch(id: str) -> str:
        """Fetch detailed Anki overview or card content by ID (OpenAI ChatGPT connector compatible)."""
        sync_info = _ensure_snapshot()
        if not eff_snapshot.exists():
            return json.dumps(
                {
                    "id": id,
                    "title": "Anki データ未同期",
                    "text": "スナップショットがまだ生成されていません。",
                    "url": f"{eff_resource}#error",
                    "metadata": sync_info,
                },
                ensure_ascii=False,
            )

        if id == "status:overview":
            status_data = _compute_status_summary(sync_info)
            act_data = _compute_activity_summary(7, sync_info)
            lines = [
                f"最終同期: {status_data.get('last_synced_at')}",
                f"合計予定数: {status_data['total_due']} 枚 (新規 {status_data['total_new']}, 学習中 {status_data['total_learn']}, 復習 {status_data['total_review']})",
                "",
                "デッキ別予定数:",
            ]
            for d in status_data.get("top_decks", []):
                lines.append(
                    f"- {d['name']}: 計 {d['total_due']} 枚 (新規 {d['new']}, 学習中 {d['learn']}, 復習 {d['review']})"
                )
            lines.extend(
                [
                    "",
                    f"直近7日間の学習: {act_data['total_reviews']} レビュー, {act_data['total_study_minutes']} 分, 正答率 {act_data['overall_accuracy_pct']}%",
                ]
            )
            return json.dumps(
                {
                    "id": "status:overview",
                    "title": "Anki 学習状況サマリー",
                    "text": "\n".join(lines),
                    "url": f"{eff_resource}#status-overview",
                    "metadata": {
                        "total_due": status_data["total_due"],
                        "total_new": status_data["total_new"],
                        "total_learn": status_data["total_learn"],
                        "total_review": status_data["total_review"],
                        "last_synced_at": status_data.get("last_synced_at"),
                        "sync_mode": status_data.get("sync_mode"),
                    },
                },
                ensure_ascii=False,
            )

        if id.startswith("card:"):
            try:
                cid = int(id.split(":", 1)[1])
            except ValueError:
                return json.dumps(
                    {
                        "id": id,
                        "title": "不正なカード ID",
                        "text": f"不正なカード ID です: {id}",
                        "url": f"{eff_resource}#invalid-id",
                        "metadata": sync_info,
                    },
                    ensure_ascii=False,
                )
            with read_lock, open_anki_collection_copy(eff_snapshot) as col:
                deck_map = {d.id: d.name for d in col.decks.all_names_and_ids()}
                try:
                    card = col.get_card(cid)
                except Exception:
                    return json.dumps(
                        {
                            "id": id,
                            "title": "カードが見つかりません",
                            "text": f"指定されたカード ID は存在しません: {cid}",
                            "url": f"{eff_resource}#not-found",
                            "metadata": sync_info,
                        },
                        ensure_ascii=False,
                    )
                note = card.note()
                fields = note.fields
                front = _clean_text(fields[0] if len(fields) > 0 else "", 500)
                back = _clean_text(fields[1] if len(fields) > 1 else "", 500)
                deck_name = deck_map.get(card.did, str(card.did))
                state = _QUEUE_LABELS.get(card.queue, str(card.queue))
                tags = list(note.tags)
                text = (
                    f"デッキ: {deck_name}\n"
                    f"状態: {state}\n"
                    f"忘却回数: {card.lapses} / 復習回数: {card.reps} / 間隔: {card.ivl} 日\n"
                    f"タグ: {', '.join(tags) if tags else 'なし'}\n\n"
                    f"表面:\n{front}\n\n"
                    f"裏面:\n{back}"
                )
                return json.dumps(
                    {
                        "id": f"card:{cid}",
                        "title": f"[{deck_name}] {_clean_text(front, 80)}",
                        "text": text,
                        "url": f"{eff_resource}#card-{cid}",
                        "metadata": {
                            "card_id": cid,
                            "deck": deck_name,
                            "state": state,
                            "lapses": card.lapses,
                            "reps": card.reps,
                            "interval_days": card.ivl,
                            "tags": tags,
                        },
                    },
                    ensure_ascii=False,
                )

        return json.dumps(
            {
                "id": id,
                "title": "不明な ID",
                "text": f"サポートされていない ID 形式です: {id}",
                "url": f"{eff_resource}#unknown-id",
                "metadata": sync_info,
            },
            ensure_ascii=False,
        )

    # ------------------------------------------------------------------
    # Extended read tools (AnkiConnect-compatible inspection)
    # ------------------------------------------------------------------

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def list_decks() -> str:
        """List all Anki decks with IDs and current due counts."""
        sync_info = _ensure_snapshot()
        if not eff_snapshot.exists():
            return json.dumps({"error": "snapshot.anki2 not found", **sync_info}, ensure_ascii=False)
        with read_lock, open_anki_collection_copy(eff_snapshot) as col:
            return json.dumps({**op_list_decks(col), **sync_info}, ensure_ascii=False, indent=2)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def get_deck_config(deck: str) -> str:
        """Get Anki deck configuration (new/review limits, FSRS/steps settings) for a deck."""
        sync_info = _ensure_snapshot()
        if not eff_snapshot.exists():
            return json.dumps({"error": "snapshot.anki2 not found", **sync_info}, ensure_ascii=False)
        try:
            with read_lock, open_anki_collection_copy(eff_snapshot) as col:
                return json.dumps({**op_get_deck_config(col, deck), **sync_info}, ensure_ascii=False, indent=2)
        except OperationValidationError as exc:
            return json.dumps({"ok": False, "errors": exc.errors}, ensure_ascii=False, indent=2)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def list_notetypes() -> str:
        """List all Anki note types with their exact field names and template names."""
        sync_info = _ensure_snapshot()
        if not eff_snapshot.exists():
            return json.dumps({"error": "snapshot.anki2 not found", **sync_info}, ensure_ascii=False)
        with read_lock, open_anki_collection_copy(eff_snapshot) as col:
            return json.dumps({**op_list_notetypes(col), **sync_info}, ensure_ascii=False, indent=2)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def get_note(note_id: int) -> str:
        """Get full raw fields, tags, and card states for a single Anki note ID."""
        sync_info = _ensure_snapshot()
        if not eff_snapshot.exists():
            return json.dumps({"error": "snapshot.anki2 not found", **sync_info}, ensure_ascii=False)
        try:
            with read_lock, open_anki_collection_copy(eff_snapshot) as col:
                return json.dumps({**op_get_note(col, note_id), **sync_info}, ensure_ascii=False, indent=2)
        except OperationValidationError as exc:
            return json.dumps({"ok": False, "errors": exc.errors}, ensure_ascii=False, indent=2)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def list_tags() -> str:
        """List all tags present in the Anki collection."""
        sync_info = _ensure_snapshot()
        if not eff_snapshot.exists():
            return json.dumps({"error": "snapshot.anki2 not found", **sync_info}, ensure_ascii=False)
        with read_lock, open_anki_collection_copy(eff_snapshot) as col:
            return json.dumps({**op_list_tags(col), **sync_info}, ensure_ascii=False, indent=2)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def retrieve_media_file(filename: str) -> str:
        """Retrieve a media file from Anki collection.media as base64."""
        try:
            return json.dumps(op_retrieve_media_file(eff_media_dir, filename), ensure_ascii=False)
        except OperationValidationError as exc:
            return json.dumps({"ok": False, "errors": exc.errors}, ensure_ascii=False, indent=2)

    @mcp.tool(annotations=READ_ONLY_ANNOTATIONS)
    def export_apkg(
        deck: str = "",
        include_scheduling: bool = False,
        include_media: bool = False,
    ) -> str:
        """Export an Anki deck (or whole collection) as a base64-encoded .apkg package."""
        sync_info = _ensure_snapshot()
        if not eff_snapshot.exists():
            return json.dumps({"error": "snapshot.anki2 not found", **sync_info}, ensure_ascii=False)
        try:
            with read_lock, open_anki_collection_copy(eff_snapshot) as col:
                return json.dumps(
                    op_export_apkg(
                        col,
                        deck=deck or None,
                        include_scheduling=include_scheduling,
                        include_media=include_media,
                    ),
                    ensure_ascii=False,
                )
        except OperationValidationError as exc:
            return json.dumps({"ok": False, "errors": exc.errors}, ensure_ascii=False, indent=2)

    # ------------------------------------------------------------------
    # Write tools (AnkiWeb-priority pre-sync -> mutate -> post-sync + rollback)
    # ------------------------------------------------------------------

    @mcp.tool(annotations=WRITE_ANNOTATIONS)
    def create_deck(name: str, dry_run: bool = False) -> str:
        """Create a new Anki deck (supports 'Parent::Child' nesting) and sync to AnkiWeb."""
        res = eff_write_tx_fn(
            lambda col: op_create_deck(col, name=name, dry_run=dry_run),
            dry_run=dry_run,
        )
        return json.dumps(res, ensure_ascii=False, indent=2)

    @mcp.tool(annotations=WRITE_ANNOTATIONS)
    def add_notes(
        notes: list[dict[str, Any]],
        create_deck_if_missing: bool = False,
        allow_duplicate: bool = False,
        dry_run: bool = False,
    ) -> str:
        """Add one or more Anki notes with validation and AnkiWeb-priority sync.

        Each item in notes must have: {"deck": str, "notetype": str, "fields": dict[str, str], "tags": list[str] (optional)}.
        For math/science cards, use Anki MathJax '\\(...\\)' or '\\[...\\]' instead of '$...$'.
        Strict weak-point note types require non-empty '出典' and valid '科目'.
        Use dry_run=true to preview validation results and warnings without writing.
        """
        res = eff_write_tx_fn(
            lambda col: op_add_notes(
                col,
                notes=notes,
                create_deck_if_missing=create_deck_if_missing,
                allow_duplicate=allow_duplicate,
                dry_run=dry_run,
            ),
            dry_run=dry_run,
        )
        return json.dumps(res, ensure_ascii=False, indent=2)

    @mcp.tool(annotations=WRITE_ANNOTATIONS)
    def update_note(
        note_id: int,
        fields: dict[str, str] | None = None,
        tags: list[str] | None = None,
        dry_run: bool = False,
    ) -> str:
        """Update fields and/or replace tags on an existing Anki note and sync to AnkiWeb."""
        res = eff_write_tx_fn(
            lambda col: op_update_note(
                col,
                note_id=note_id,
                fields=fields,
                tags=tags,
                dry_run=dry_run,
            ),
            dry_run=dry_run,
        )
        return json.dumps(res, ensure_ascii=False, indent=2)

    @mcp.tool(annotations=DESTRUCTIVE_ANNOTATIONS)
    def delete_notes(
        note_ids: list[int],
        confirm: bool = False,
        dry_run: bool = False,
    ) -> str:
        """Delete Anki notes by ID. Requires confirm=true (use dry_run=true first to preview)."""
        res = eff_write_tx_fn(
            lambda col: op_delete_notes(
                col,
                note_ids=note_ids,
                confirm=confirm,
                dry_run=dry_run,
            ),
            dry_run=dry_run,
        )
        return json.dumps(res, ensure_ascii=False, indent=2)

    @mcp.tool(annotations=WRITE_ANNOTATIONS)
    def move_cards(
        card_ids: list[int],
        deck: str,
        create_deck_if_missing: bool = False,
        dry_run: bool = False,
    ) -> str:
        """Move one or more Anki cards to a target deck and sync to AnkiWeb."""
        res = eff_write_tx_fn(
            lambda col: op_move_cards(
                col,
                card_ids=card_ids,
                deck=deck,
                create_deck_if_missing=create_deck_if_missing,
                dry_run=dry_run,
            ),
            dry_run=dry_run,
        )
        return json.dumps(res, ensure_ascii=False, indent=2)

    @mcp.tool(annotations=WRITE_ANNOTATIONS)
    def set_card_state(
        card_ids: list[int],
        action: Literal["suspend", "unsuspend", "bury", "unbury"],
        dry_run: bool = False,
    ) -> str:
        """Suspend, unsuspend, bury, or unbury Anki cards and sync to AnkiWeb."""
        res = eff_write_tx_fn(
            lambda col: op_set_card_state(
                col,
                card_ids=card_ids,
                action=action,
                dry_run=dry_run,
            ),
            dry_run=dry_run,
        )
        return json.dumps(res, ensure_ascii=False, indent=2)

    @mcp.tool(annotations=WRITE_ANNOTATIONS)
    def update_tags(
        note_ids: list[int],
        add_tags: list[str] | None = None,
        remove_tags: list[str] | None = None,
        dry_run: bool = False,
    ) -> str:
        """Add and/or remove tags across one or more Anki notes and sync to AnkiWeb."""
        res = eff_write_tx_fn(
            lambda col: op_update_tags(
                col,
                note_ids=note_ids,
                add_tags=add_tags,
                remove_tags=remove_tags,
                dry_run=dry_run,
            ),
            dry_run=dry_run,
        )
        return json.dumps(res, ensure_ascii=False, indent=2)

    @mcp.tool(annotations=WRITE_ANNOTATIONS)
    def store_media_file(
        filename: str,
        data_base64: str,
        dry_run: bool = False,
    ) -> str:
        """Store a base64-encoded media file into collection.media and sync media to AnkiWeb."""
        res = eff_write_tx_fn(
            lambda col: op_store_media_file(
                col,
                filename=filename,
                data_base64=data_base64,
                dry_run=dry_run,
            ),
            dry_run=dry_run,
            sync_media=True,
        )
        return json.dumps(res, ensure_ascii=False, indent=2)

    @mcp.tool(annotations=DESTRUCTIVE_ANNOTATIONS)
    def delete_media_file(
        filename: str,
        confirm: bool = False,
        dry_run: bool = False,
    ) -> str:
        """Delete a media file from collection.media (requires confirm=true) and sync media."""
        res = eff_write_tx_fn(
            lambda col: op_delete_media_file(
                col,
                filename=filename,
                confirm=confirm,
                dry_run=dry_run,
            ),
            dry_run=dry_run,
            sync_media=True,
        )
        return json.dumps(res, ensure_ascii=False, indent=2)

    @mcp.tool(annotations=WRITE_ANNOTATIONS)
    def import_apkg(data_base64: str, dry_run: bool = False) -> str:
        """Import a base64-encoded .apkg package into Anki and sync to AnkiWeb."""
        res = eff_write_tx_fn(
            lambda col: op_import_apkg(col, data_base64=data_base64, dry_run=dry_run),
            dry_run=dry_run,
            sync_media=True,
        )
        return json.dumps(res, ensure_ascii=False, indent=2)

    return mcp


def build_transport_security(issuer_url: str | None = None) -> TransportSecuritySettings:
    eff_issuer = (issuer_url or os.environ.get("ANKI_MCP_ISSUER_URL", "")).strip().rstrip("/")
    parsed = urlparse(eff_issuer) if eff_issuer else None

    default_hosts = ["127.0.0.1:8787", "localhost:8787"]
    default_origins = [
        "https://chatgpt.com",
        "https://claude.ai",
        "https://gemini.google.com",
        "http://127.0.0.1:8787",
    ]
    if parsed and parsed.netloc:
        if parsed.netloc not in default_hosts:
            default_hosts.insert(0, parsed.netloc)
        if parsed.hostname and parsed.hostname not in default_hosts:
            default_hosts.insert(1, parsed.hostname)
        issuer_origin = f"{parsed.scheme}://{parsed.netloc}"
        if issuer_origin not in default_origins:
            default_origins.insert(0, issuer_origin)

    allowed_hosts = _parse_csv_env("ANKI_MCP_ALLOWED_HOSTS", default_hosts)
    allowed_origins = _parse_csv_env("ANKI_MCP_ALLOWED_ORIGINS", default_origins)
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )


def _auth_cors(app_or_handler: ASGIApp, allow_methods: list[str]) -> ASGIApp:
    return CORSMiddleware(
        app=app_or_handler,
        allow_origins=["*"],
        allow_methods=allow_methods,
        allow_headers=["Authorization", "Content-Type", "Accept", "MCP-Protocol-Version"],
        expose_headers=["WWW-Authenticate"],
    )


def _body_limited(app: ASGIApp) -> ASGIApp:
    return RequestBodyLimitMiddleware(app, DEFAULT_MAX_REQUEST_BODY_SIZE)


def _build_compat_auth_routes(
    provider: SQLiteOAuthProvider,
    client_reg_opts: ClientRegistrationOptions,
) -> list[Route]:
    authenticator = _CompatClientAuthenticator(provider)
    reg_handler = RegistrationHandler(provider, client_reg_opts)
    reg_limiter = LoginRateLimiter(max_failures=60, window_sec=600, global_max_failures=120)

    def _token_json(obj: OAuthToken | TokenErrorResponse, status_code: int = 200) -> Response:
        return PydanticJSONResponse(content=obj, status_code=status_code, headers=_NO_STORE_HEADERS)

    async def handle_token(request: Request) -> Response:
        form_data = await request.form()
        try:
            client_info = await authenticator.authenticate_from_form(request, form_data)
        except AuthenticationError as exc:
            return _token_json(
                TokenErrorResponse(error="invalid_client", error_description=exc.message),
                status_code=401,
            )

        try:
            token_request = _compat_token_request_adapter.validate_python(dict(form_data))
        except ValidationError as exc:
            return _token_json(
                TokenErrorResponse(error="invalid_request", error_description=stringify_pydantic_error(exc)),
                status_code=400,
            )

        if token_request.grant_type not in client_info.grant_types:
            return _token_json(
                TokenErrorResponse(
                    error="unsupported_grant_type",
                    error_description=(
                        f"Unsupported grant type (supported grant types are {client_info.grant_types})"
                    ),
                ),
                status_code=400,
            )

        if isinstance(token_request, _CompatAuthorizationCodeRequest):
            auth_code = await provider.load_authorization_code(client_info, token_request.code)
            if auth_code is None or auth_code.client_id != client_info.client_id:
                return _token_json(
                    TokenErrorResponse(
                        error="invalid_grant",
                        error_description="authorization code does not exist",
                    ),
                    status_code=400,
                )
            if auth_code.expires_at < time.time():
                return _token_json(
                    TokenErrorResponse(
                        error="invalid_grant",
                        error_description="authorization code has expired",
                    ),
                    status_code=400,
                )
            auth_redirect_uri = auth_code.redirect_uri if auth_code.redirect_uri_provided_explicitly else None
            token_redirect_str = str(token_request.redirect_uri) if token_request.redirect_uri is not None else None
            auth_redirect_str = str(auth_redirect_uri) if auth_redirect_uri is not None else None
            if token_redirect_str != auth_redirect_str:
                return _token_json(
                    TokenErrorResponse(
                        error="invalid_request",
                        error_description="redirect_uri did not match the one used when creating auth code",
                    ),
                    status_code=400,
                )
            sha256 = hashlib.sha256(token_request.code_verifier.encode()).digest()
            hashed_verifier = base64.urlsafe_b64encode(sha256).decode().rstrip("=")
            if hashed_verifier != auth_code.code_challenge:
                return _token_json(
                    TokenErrorResponse(error="invalid_grant", error_description="incorrect code_verifier"),
                    status_code=400,
                )
            try:
                tokens = await provider.exchange_authorization_code(client_info, auth_code)
            except TokenError as exc:
                return _token_json(
                    TokenErrorResponse(error=exc.error, error_description=exc.error_description),
                    status_code=400,
                )
            return _token_json(tokens, status_code=200)

        # RefreshTokenRequest branch
        refresh_token = await provider.load_refresh_token(client_info, token_request.refresh_token)
        if refresh_token is None or refresh_token.client_id != client_info.client_id:
            return _token_json(
                TokenErrorResponse(error="invalid_grant", error_description="refresh token does not exist"),
                status_code=400,
            )
        if refresh_token.expires_at and refresh_token.expires_at < time.time():
            return _token_json(
                TokenErrorResponse(error="invalid_grant", error_description="refresh token has expired"),
                status_code=400,
            )
        scopes = token_request.scope.split(" ") if token_request.scope else refresh_token.scopes
        for scope in scopes:
            if scope not in refresh_token.scopes:
                return _token_json(
                    TokenErrorResponse(
                        error="invalid_scope",
                        error_description=f"cannot request scope `{scope}` not provided by refresh token",
                    ),
                    status_code=400,
                )
        try:
            tokens = await provider.exchange_refresh_token(client_info, refresh_token, scopes)
        except TokenError as exc:
            return _token_json(
                TokenErrorResponse(error=exc.error, error_description=exc.error_description),
                status_code=400,
            )
        return _token_json(tokens, status_code=200)

    async def handle_revoke(request: Request) -> Response:
        form_data = await request.form()
        try:
            client_info = await authenticator.authenticate_from_form(request, form_data)
        except AuthenticationError as exc:
            return JSONResponse(
                {"error": "invalid_client", "error_description": exc.message},
                status_code=401,
                headers=_NO_STORE_HEADERS,
            )

        try:
            rev_req = _CompatRevocationRequest.model_validate(dict(form_data))
        except ValidationError as exc:
            return PydanticJSONResponse(
                content=RevocationErrorResponse(
                    error="invalid_request",
                    error_description=stringify_pydantic_error(exc),
                ),
                status_code=400,
                headers=_NO_STORE_HEADERS,
            )

        if client_info.client_id:
            await provider.revoke_raw_token(client_info.client_id, rev_req.token)
        return Response(status_code=200, headers=_NO_STORE_HEADERS)

    async def handle_register(request: Request) -> Response:
        client_key = _extract_client_ip(request)
        if reg_limiter.is_blocked(client_key):
            return JSONResponse(
                {
                    "error": "invalid_request",
                    "error_description": "Too many dynamic client registration requests",
                },
                status_code=429,
                headers=_NO_STORE_HEADERS,
            )
        reg_limiter.record_failure(client_key)
        resp = await reg_handler.handle(request)
        resp.headers.setdefault("Cache-Control", "no-store")
        resp.headers.setdefault("Pragma", "no-cache")
        return resp

    return [
        Route(
            TOKEN_PATH,
            endpoint=_auth_cors(_body_limited(request_response(handle_token)), ["POST", "OPTIONS"]),
            methods=["POST", "OPTIONS"],
        ),
        Route(
            REVOCATION_PATH,
            endpoint=_auth_cors(_body_limited(request_response(handle_revoke)), ["POST", "OPTIONS"]),
            methods=["POST", "OPTIONS"],
        ),
        Route(
            REGISTRATION_PATH,
            endpoint=_auth_cors(_body_limited(request_response(handle_register)), ["POST", "OPTIONS"]),
            methods=["POST", "OPTIONS"],
        ),
    ]


def build_http_app(
    mcp: MCPServer,
    *,
    mcp_path: str = "/mcp",
    transport_security: TransportSecuritySettings | None = None,
    host: str = "127.0.0.1",
) -> Starlette:
    """Create the stateless Streamable HTTP Starlette app with compatible OAuth & CORS routes."""
    app = mcp.streamable_http_app(
        streamable_http_path=mcp_path,
        stateless_http=True,
        transport_security=transport_security,
        host=host,
    )

    eff_issuer = getattr(mcp, "_anki_issuer_url", "http://127.0.0.1:8787").rstrip("/")
    eff_resource = getattr(mcp, "_anki_resource_url", f"{eff_issuer}{mcp_path}").rstrip("/")
    oauth_provider: SQLiteOAuthProvider | None = getattr(mcp, "_anki_oauth_provider", None)
    auth_settings: AuthSettings | None = getattr(mcp, "_anki_auth_settings", None)

    prm_payload = {
        "resource": eff_resource,
        "authorization_servers": [eff_issuer],
        "scopes_supported": ["anki:read"],
        "bearer_methods_supported": ["header"],
    }
    asm_payload = {
        "issuer": eff_issuer,
        "authorization_endpoint": f"{eff_issuer}{AUTHORIZATION_PATH}",
        "token_endpoint": f"{eff_issuer}{TOKEN_PATH}",
        "registration_endpoint": f"{eff_issuer}{REGISTRATION_PATH}",
        "revocation_endpoint": f"{eff_issuer}{REVOCATION_PATH}",
        "scopes_supported": ["anki:read"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": [
            "none",
            "client_secret_post",
            "client_secret_basic",
        ],
        "revocation_endpoint_auth_methods_supported": [
            "none",
            "client_secret_post",
            "client_secret_basic",
        ],
        "code_challenge_methods_supported": ["S256"],
    }

    async def handle_prm(_request: Request) -> Response:
        return JSONResponse(prm_payload, headers=_NO_STORE_HEADERS)

    async def handle_asm(_request: Request) -> Response:
        return JSONResponse(asm_payload, headers=_NO_STORE_HEADERS)

    mcp_suffix = mcp_path if mcp_path != "/" else ""
    replaced_paths = {
        "/.well-known/oauth-protected-resource",
        f"/.well-known/oauth-protected-resource{mcp_suffix}",
        "/.well-known/oauth-authorization-server",
        f"/.well-known/oauth-authorization-server{mcp_suffix}",
        "/.well-known/openid-configuration",
    }
    if oauth_provider is not None:
        replaced_paths.update({TOKEN_PATH, REVOCATION_PATH, REGISTRATION_PATH})

    mcp_origins = (
        list(transport_security.allowed_origins)
        if (
            transport_security
            and transport_security.enable_dns_rebinding_protection
            and transport_security.allowed_origins
        )
        else ["*"]
    )

    updated_routes = []
    for route in app.router.routes:
        r_path = getattr(route, "path", None)
        if r_path in replaced_paths:
            continue
        if r_path == mcp_path and hasattr(route, "app"):
            cors_mcp = CORSMiddleware(
                app=route.app,
                allow_origins=mcp_origins,
                allow_methods=["GET", "HEAD", "POST", "DELETE", "OPTIONS"],
                allow_headers=[
                    "Authorization",
                    "Content-Type",
                    "Accept",
                    "MCP-Protocol-Version",
                    "Mcp-Session-Id",
                    "Last-Event-ID",
                ],
                expose_headers=["Mcp-Session-Id", "WWW-Authenticate"],
            )
            updated_routes.append(Route(mcp_path, endpoint=cors_mcp))
            continue
        updated_routes.append(route)

    eff_status_path: Path = getattr(mcp, "_anki_status_path", DEFAULT_STATUS_PATH)

    async def handle_healthz(_request: Request) -> Response:
        st = read_sync_status(eff_status_path)
        return JSONResponse({"ok": True, **st}, headers=_NO_STORE_HEADERS)

    custom_wk_routes = [
        Route("/healthz", endpoint=handle_healthz, methods=["GET"]),
        Route(
            "/.well-known/oauth-protected-resource",
            endpoint=_auth_cors(request_response(handle_prm), ["GET", "OPTIONS"]),
            methods=["GET", "OPTIONS"],
        ),
        Route(
            f"/.well-known/oauth-protected-resource{mcp_suffix}",
            endpoint=_auth_cors(request_response(handle_prm), ["GET", "OPTIONS"]),
            methods=["GET", "OPTIONS"],
        ),
        Route(
            "/.well-known/oauth-authorization-server",
            endpoint=_auth_cors(request_response(handle_asm), ["GET", "OPTIONS"]),
            methods=["GET", "OPTIONS"],
        ),
        Route(
            f"/.well-known/oauth-authorization-server{mcp_suffix}",
            endpoint=_auth_cors(request_response(handle_asm), ["GET", "OPTIONS"]),
            methods=["GET", "OPTIONS"],
        ),
        Route(
            "/.well-known/openid-configuration",
            endpoint=_auth_cors(request_response(handle_asm), ["GET", "OPTIONS"]),
            methods=["GET", "OPTIONS"],
        ),
    ]

    compat_auth_routes: list[Route] = []
    if oauth_provider is not None:
        reg_opts = (
            auth_settings.client_registration_options
            if auth_settings and auth_settings.client_registration_options
            else ClientRegistrationOptions(enabled=True, valid_scopes=VALID_SCOPES, default_scopes=VALID_SCOPES)
        )
        compat_auth_routes = _build_compat_auth_routes(oauth_provider, reg_opts)

    app.router.routes = custom_wk_routes + compat_auth_routes + updated_routes
    return app


def _start_periodic_sync_thread(
    sync_fn: Callable[..., dict[str, Any]],
    interval_sec: int,
) -> threading.Event:
    stop_event = threading.Event()
    if interval_sec <= 0:
        return stop_event

    logger = logging.getLogger("anki-mcp.sync")

    def _loop() -> None:
        logger.info("Periodic one-way AnkiWeb sync thread started (interval=%ds)", interval_sec)
        # Initial sync shortly after startup so container boots with fresh snapshot
        if not stop_event.wait(5):
            try:
                res = sync_fn()
                logger.info("Initial periodic sync finished: mode=%s err=%s", res.get("sync_mode"), res.get("sync_error"))
            except Exception as exc:
                logger.warning("Initial periodic sync failed: %s", exc)
        while not stop_event.wait(interval_sec):
            try:
                res = sync_fn()
                logger.info("Periodic sync finished: mode=%s err=%s", res.get("sync_mode"), res.get("sync_error"))
            except Exception as exc:
                logger.warning("Periodic sync failed: %s", exc)

    t = threading.Thread(target=_loop, name="anki-periodic-sync", daemon=True)
    t.start()
    return stop_event


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s:%(name)s:%(message)s",
    )
    import platform
    from importlib.metadata import version as _pkg_version
    logging.getLogger(__name__).info(
        "anki-mcp starting: python=%s anki=%s mcp=%s",
        platform.python_version(), _pkg_version("anki"), _pkg_version("mcp"),
    )
    mcp_path = os.environ.get("MCP_PATH", "/mcp")
    host = os.environ.get("MCP_HOST", "127.0.0.1")
    port = int(os.environ.get("MCP_PORT", "8787"))
    sync_interval = int(os.environ.get("ANKI_MCP_SYNC_INTERVAL_SEC", "0"))
    mcp = create_mcp_server()
    app = build_http_app(
        mcp,
        mcp_path=mcp_path,
        transport_security=build_transport_security(),
        host=host,
    )
    stop_event = _start_periodic_sync_thread(default_run_sync, sync_interval)
    try:
        uvicorn.run(app, host=host, port=port, log_level="info")
    finally:
        stop_event.set()


if __name__ == "__main__":
    main()
