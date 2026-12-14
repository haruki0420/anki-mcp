from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import secrets
import sqlite3
import sys
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, quote_plus, urlparse

import httpx
import pytest
from anki import sync_pb2
from anki.collection import Collection
from anki.errors import NetworkError
from mcp.server.transport_security import TransportSecuritySettings

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from oauth_provider import hash_password  # noqa: E402
from server import build_http_app, create_mcp_server  # noqa: E402
from snapshot import create_snapshot  # noqa: E402
from sync_worker import run_sync  # noqa: E402

TEST_BASE_URL = "https://mcp.example.test:8443"
TEST_RESOURCE_URL = f"{TEST_BASE_URL}/mcp"


def _make_sample_collection(col_path: Path) -> None:
    col = Collection(str(col_path))
    try:
        model = col.models.by_name("Basic")
        assert model is not None
        note = col.new_note(model)
        note["Front"] = "abandon"
        note["Back"] = "見捨てる"
        col.add_note(note, col.decks.id("LEAP"))
    finally:
        col.close()


def _make_app(tmp_path: Path, password: str = "correct-horse-battery-staple"):
    src_col = tmp_path / "src_collection.anki2"
    _make_sample_collection(src_col)
    snap_path = tmp_path / "snapshot.anki2"
    create_snapshot(src_col, snap_path)
    status_path = tmp_path / "sync_status.json"
    status_path.write_text(
        json.dumps(
            {
                "last_synced_at": "2026-12-09T20:00:00+09:00",
                "snapshot_updated_at": "2026-12-09T20:00:00+09:00",
                "sync_mode": "no_changes",
                "conflict_resolved_to_web": False,
                "sync_error": None,
            }
        ),
        encoding="utf-8",
    )

    mcp = create_mcp_server(
        issuer_url=TEST_BASE_URL,
        resource_url=TEST_RESOURCE_URL,
        password_hash=hash_password(password),
        oauth_db_path=tmp_path / "oauth.sqlite3",
        snapshot_path=snap_path,
        status_path=status_path,
        sync_fn=lambda force_full_download=False: json.loads(status_path.read_text(encoding="utf-8")),
    )
    ts = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=["mcp.example.test:8443", "127.0.0.1:8787"],
        allowed_origins=[
            TEST_BASE_URL,
            "https://chatgpt.com",
            "https://claude.ai",
            "https://gemini.google.com",
        ],
    )
    return build_http_app(mcp, mcp_path="/mcp", transport_security=ts)


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return verifier, challenge


def _basic_auth_header(client_id: str, client_secret: str) -> str:
    raw = f"{quote_plus(client_id)}:{quote_plus(client_secret)}".encode("utf-8")
    return f"Basic {base64.b64encode(raw).decode('ascii')}"


def _parse_mcp_payload(resp: httpx.Response) -> dict:
    ct = resp.headers.get("content-type", "")
    if "application/json" in ct:
        return resp.json()
    for line in resp.text.splitlines():
        if line.startswith("data: "):
            data_str = line[6:].strip()
            if data_str:
                return json.loads(data_str)
    raise AssertionError(f"Could not parse MCP response: {ct} / {resp.text!r}")


def _run(coro):
    return asyncio.run(coro)


async def _authorize_via_login(
    client: httpx.AsyncClient,
    *,
    client_id: str,
    redirect_uri: str,
    password: str,
    challenge: str,
    state: str,
    scope: str | None = None,
    resource: str | None = TEST_RESOURCE_URL,
) -> str:
    params: dict[str, str] = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": state,
    }
    if scope:
        params["scope"] = scope
    if resource:
        params["resource"] = resource
    auth_resp = await client.get("/authorize", params=params)
    assert auth_resp.status_code == 302, auth_resp.text
    req_id = parse_qs(urlparse(auth_resp.headers["location"]).query)["req"][0]
    login_get = await client.get(f"/login?req={req_id}")
    assert login_get.status_code == 200
    csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_get.text).group(1)
    ok_login = await client.post(
        "/login",
        data={
            "req_id": req_id,
            "csrf_token": csrf,
            "action": "approve",
            "password": password,
        },
    )
    assert ok_login.status_code == 302, ok_login.text
    return parse_qs(urlparse(ok_login.headers["location"]).query)["code"][0]


def test_oauth_metadata_all_five_well_known_and_unauthenticated_401(tmp_path: Path) -> None:
    app = _make_app(tmp_path)

    async def scenario() -> None:
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=TEST_BASE_URL,
            ) as client:
                for prm_path in (
                    "/.well-known/oauth-protected-resource",
                    "/.well-known/oauth-protected-resource/mcp",
                ):
                    prm = await client.get(prm_path)
                    assert prm.status_code == 200, prm_path
                    prm_json = prm.json()
                    assert prm_json["resource"] == TEST_RESOURCE_URL
                    assert prm_json["authorization_servers"] == [TEST_BASE_URL]

                for asm_path in (
                    "/.well-known/oauth-authorization-server",
                    "/.well-known/oauth-authorization-server/mcp",
                    "/.well-known/openid-configuration",
                ):
                    asm = await client.get(asm_path)
                    assert asm.status_code == 200, asm_path
                    asm_json = asm.json()
                    assert asm_json["issuer"] == TEST_BASE_URL
                    assert asm_json["scopes_supported"] == ["anki:read", "anki:write"]
                    assert asm_json["code_challenge_methods_supported"] == ["S256"]
                    assert "none" in asm_json["token_endpoint_auth_methods_supported"]
                    assert "registration_endpoint" in asm_json
                    assert "revocation_endpoint" in asm_json

                hz = await client.get("/healthz")
                assert hz.status_code == 200
                assert hz.json()["ok"] is True

                unauth = await client.post(
                    "/mcp",
                    json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                )
                assert unauth.status_code == 401
                www_auth = unauth.headers.get("www-authenticate", "")
                assert "Bearer" in www_auth
                assert "oauth-protected-resource/mcp" in www_auth

    _run(scenario())


def test_public_pkce_client_chatgpt_claude_antigravity_tools_and_security(tmp_path: Path) -> None:
    password = "test-strong-password-1234"
    app = _make_app(tmp_path, password=password)

    async def scenario() -> None:
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=TEST_BASE_URL,
                follow_redirects=False,
            ) as client:
                reg = await client.post(
                    "/register",
                    json={
                        "client_name": "ChatGPT Public Client",
                        "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
                        "token_endpoint_auth_method": "none",
                        "grant_types": ["authorization_code", "refresh_token"],
                        "response_types": ["code"],
                    },
                )
                assert reg.status_code == 201, reg.text
                reg_data = reg.json()
                assert reg_data.get("client_secret") is None
                assert reg.headers.get("cache-control") == "no-store"
                client_id = reg_data["client_id"]

                reg_claude = await client.post(
                    "/register",
                    json={
                        "client_name": "Claude",
                        "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                        "token_endpoint_auth_method": "none",
                        "grant_types": ["authorization_code", "refresh_token"],
                        "response_types": ["code"],
                        "scope": "claudeai",
                    },
                )
                assert reg_claude.status_code == 201, reg_claude.text

                verifier, challenge = _pkce_pair()
                bad_res = await client.get(
                    "/authorize",
                    params={
                        "response_type": "code",
                        "client_id": client_id,
                        "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "state": "badres",
                        "resource": "https://other.example.com/mcp",
                    },
                )
                assert bad_res.status_code == 302
                assert parse_qs(urlparse(bad_res.headers["location"]).query)["error"] == ["invalid_target"]

                state = secrets.token_urlsafe(16)
                code = await _authorize_via_login(
                    client,
                    client_id=client_id,
                    redirect_uri="https://chatgpt.com/connector_platform_oauth_redirect",
                    password=password,
                    challenge=challenge,
                    state=state,
                    resource=TEST_BASE_URL,
                )

                tok_resp = await client.post(
                    "/token",
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                        "client_id": client_id,
                        "code_verifier": verifier,
                        "resource": TEST_BASE_URL,
                    },
                )
                assert tok_resp.status_code == 200, tok_resp.text
                access_token = tok_resp.json()["access_token"]

                for origin in ("https://chatgpt.com", "https://claude.ai", "https://gemini.google.com"):
                    ok_origin = await client.post(
                        "/mcp",
                        headers={
                            "Authorization": f"Bearer {access_token}",
                            "Origin": origin,
                            "Accept": "application/json, text/event-stream",
                        },
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    )
                    assert ok_origin.status_code == 200, (origin, ok_origin.text)

                evil_origin = await client.post(
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Origin": "https://evil.example.com",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                )
                assert evil_origin.status_code == 403

                evil_host = await client.post(
                    "/mcp",
                    headers={
                        "Host": "evil.example.com",
                        "Authorization": f"Bearer {access_token}",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                )
                assert evil_host.status_code == 421

                stale_resp = await client.post(
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Accept": "application/json, text/event-stream",
                        "mcp-session-id": "stale-session-id-after-restart",
                    },
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                )
                assert stale_resp.status_code == 200, stale_resp.text
                tools_payload = _parse_mcp_payload(stale_resp)
                tools = tools_payload["result"]["tools"]
                tool_names = {t["name"] for t in tools}
                read_only_tools = {
                    "get_anki_status",
                    "get_study_activity",
                    "get_trouble_cards",
                    "search_cards",
                    "search",
                    "fetch",
                    "list_decks",
                    "get_deck_config",
                    "list_notetypes",
                    "get_note",
                    "list_tags",
                    "retrieve_media_file",
                    "export_apkg",
                }
                write_tools = {
                    "create_deck",
                    "add_notes",
                    "update_note",
                    "delete_notes",
                    "move_cards",
                    "set_card_state",
                    "update_tags",
                    "store_media_file",
                    "delete_media_file",
                    "import_apkg",
                }
                assert tool_names == read_only_tools | write_tools
                for t in tools:
                    if t["name"] in read_only_tools:
                        assert t["annotations"]["readOnlyHint"] is True, t
                    else:
                        assert t["annotations"]["readOnlyHint"] is False, t
                        if t["name"] in {"delete_notes", "delete_media_file"}:
                            assert t["annotations"]["destructiveHint"] is True, t

                s_resp = await client.post(
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "search", "arguments": {"query": "abandon"}},
                    },
                )
                assert s_resp.status_code == 200, s_resp.text
                s_text = _parse_mcp_payload(s_resp)["result"]["content"][0]["text"]
                s_json = json.loads(s_text)
                assert len(s_json["results"]) >= 1
                card_item = next(r for r in s_json["results"] if r["id"].startswith("card:"))

                f_card_resp = await client.post(
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "fetch", "arguments": {"id": card_item["id"]}},
                    },
                )
                assert f_card_resp.status_code == 200, f_card_resp.text
                f_card_json = json.loads(_parse_mcp_payload(f_card_resp)["result"]["content"][0]["text"])
                assert f_card_json["id"] == card_item["id"]
                assert "abandon" in f_card_json["text"]
                assert "見捨てる" in f_card_json["text"]

                f_ov_resp = await client.post(
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {"name": "fetch", "arguments": {"id": "status:overview"}},
                    },
                )
                assert f_ov_resp.status_code == 200, f_ov_resp.text
                f_ov_json = json.loads(_parse_mcp_payload(f_ov_resp)["result"]["content"][0]["text"])
                assert f_ov_json["id"] == "status:overview"
                assert "LEAP" in f_ov_json["text"]

                # Public client revocation must work WITHOUT client_secret
                rev_public = await client.post(
                    "/revoke",
                    data={"token": access_token, "client_id": client_id},
                )
                assert rev_public.status_code == 200, rev_public.text
                assert rev_public.headers.get("cache-control") == "no-store"
                after_rev = await client.post(
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={"jsonrpc": "2.0", "id": 6, "method": "tools/list"},
                )
                assert after_rev.status_code == 401

    _run(scenario())


def test_client_secret_basic_without_form_client_id_and_refresh_scope_preservation(tmp_path: Path) -> None:
    password = "basic-auth-strong-password"
    app = _make_app(tmp_path, password=password)

    async def scenario() -> None:
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=TEST_BASE_URL,
                follow_redirects=False,
            ) as client:
                reg = await client.post(
                    "/register",
                    json={
                        "client_name": "Basic Confidential Client",
                        "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                        "token_endpoint_auth_method": "client_secret_basic",
                        "grant_types": ["authorization_code", "refresh_token"],
                        "response_types": ["code"],
                        "scope": "claudeai",
                    },
                )
                assert reg.status_code == 201, reg.text
                reg_data = reg.json()
                client_id = reg_data["client_id"]
                client_secret = reg_data["client_secret"]
                basic_hdr = _basic_auth_header(client_id, client_secret)

                verifier, challenge = _pkce_pair()
                code = await _authorize_via_login(
                    client,
                    client_id=client_id,
                    redirect_uri="https://claude.ai/api/mcp/auth_callback",
                    password=password,
                    challenge=challenge,
                    state="basic-state",
                    scope="claudeai",
                )

                # RFC 6749 §2.3.1: client_id omitted from POST body when using Basic Auth
                tok_resp = await client.post(
                    "/token",
                    headers={"Authorization": basic_hdr},
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                        "code_verifier": verifier,
                    },
                )
                assert tok_resp.status_code == 200, tok_resp.text
                refresh_token = tok_resp.json()["refresh_token"]

                # Refresh with explicit narrowed scope=claudeai must still preserve required anki:read
                ref_resp = await client.post(
                    "/token",
                    headers={"Authorization": basic_hdr},
                    data={
                        "grant_type": "refresh_token",
                        "refresh_token": refresh_token,
                        "scope": "claudeai",
                    },
                )
                assert ref_resp.status_code == 200, ref_resp.text
                ref_json = ref_resp.json()
                assert "anki:read" in (ref_json.get("scope") or "").split(" ")
                refreshed_access = ref_json["access_token"]

                mcp_resp = await client.post(
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {refreshed_access}",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                )
                assert mcp_resp.status_code == 200, mcp_resp.text

                # Revoke via Basic Auth without form client_id
                rev_resp = await client.post(
                    "/revoke",
                    headers={"Authorization": basic_hdr},
                    data={"token": refreshed_access},
                )
                assert rev_resp.status_code == 200, rev_resp.text

                after_rev = await client.post(
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {refreshed_access}",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                )
                assert after_rev.status_code == 401

    _run(scenario())


def test_cors_preflight_on_mcp_and_oauth_endpoints(tmp_path: Path) -> None:
    app = _make_app(tmp_path)

    async def scenario() -> None:
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=TEST_BASE_URL,
            ) as client:
                mcp_preflight = await client.options(
                    "/mcp",
                    headers={
                        "Origin": "https://chatgpt.com",
                        "Access-Control-Request-Method": "POST",
                        "Access-Control-Request-Headers": "authorization,content-type,mcp-protocol-version",
                    },
                )
                assert mcp_preflight.status_code == 200, mcp_preflight.text
                assert mcp_preflight.headers.get("access-control-allow-origin") == "https://chatgpt.com"
                allow_hdrs = mcp_preflight.headers.get("access-control-allow-headers", "").lower()
                assert "authorization" in allow_hdrs

                bad_mcp_preflight = await client.options(
                    "/mcp",
                    headers={
                        "Origin": "https://evil.example.com",
                        "Access-Control-Request-Method": "POST",
                        "Access-Control-Request-Headers": "authorization,content-type",
                    },
                )
                assert bad_mcp_preflight.status_code == 400

                token_preflight = await client.options(
                    "/token",
                    headers={
                        "Origin": "https://claude.ai",
                        "Access-Control-Request-Method": "POST",
                        "Access-Control-Request-Headers": "authorization,content-type",
                    },
                )
                assert token_preflight.status_code == 200, token_preflight.text
                assert "authorization" in token_preflight.headers.get("access-control-allow-headers", "").lower()

    _run(scenario())


def test_register_rejects_unsafe_redirect_uris(tmp_path: Path) -> None:
    app = _make_app(tmp_path)

    async def scenario() -> None:
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=TEST_BASE_URL,
            ) as client:
                for bad_uri in (
                    "javascript:alert(1)",
                    "data:text/html,<script>alert(1)</script>",
                    "http://evil.example.com/callback",
                ):
                    resp = await client.post(
                        "/register",
                        json={
                            "client_name": "Bad URI Client",
                            "redirect_uris": [bad_uri],
                            "token_endpoint_auth_method": "none",
                        },
                    )
                    assert resp.status_code == 400, (bad_uri, resp.text)
                    assert resp.json().get("error") == "invalid_redirect_uri"

                good_loopback = await client.post(
                    "/register",
                    json={
                        "client_name": "Loopback Client",
                        "redirect_uris": ["http://127.0.0.1:18787/callback"],
                        "token_endpoint_auth_method": "none",
                    },
                )
                assert good_loopback.status_code == 201, good_loopback.text

    _run(scenario())


def test_login_ignores_spoofed_xff_and_invalidates_after_failures(tmp_path: Path) -> None:
    password = "rate-limit-password-test"
    app = _make_app(tmp_path, password=password)

    async def scenario() -> None:
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=TEST_BASE_URL,
                follow_redirects=False,
            ) as client:
                reg = await client.post(
                    "/register",
                    json={
                        "client_name": "Limiter Test Client",
                        "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"],
                        "token_endpoint_auth_method": "none",
                    },
                )
                client_id = reg.json()["client_id"]
                _verifier, challenge = _pkce_pair()
                auth_resp = await client.get(
                    "/authorize",
                    params={
                        "response_type": "code",
                        "client_id": client_id,
                        "redirect_uri": "https://claude.ai/api/mcp/auth_callback",
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "state": "lim",
                    },
                )
                req_id = parse_qs(urlparse(auth_resp.headers["location"]).query)["req"][0]
                login_get = await client.get(f"/login?req={req_id}")
                csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_get.text).group(1)

                # Even with rotating leading spoofed X-Forwarded-For headers, 5 failures invalidate pending req_id
                for i in range(5):
                    r = await client.post(
                        "/login",
                        headers={"X-Forwarded-For": f"198.51.100.{i + 1}, 203.0.113.10"},
                        data={
                            "req_id": req_id,
                            "csrf_token": csrf,
                            "action": "approve",
                            "password": "wrong",
                        },
                    )
                    assert r.status_code == 401

                # Pending req_id is now deleted even with the correct password
                after_limit = await client.post(
                    "/login",
                    data={
                        "req_id": req_id,
                        "csrf_token": csrf,
                        "action": "approve",
                        "password": password,
                    },
                )
                assert after_limit.status_code == 400

    _run(scenario())


def test_full_oauth_pkce_mcp_call_google_refresh_and_revoke(tmp_path: Path) -> None:
    password = "test-strong-password-9876"
    app = _make_app(tmp_path, password=password)

    async def scenario() -> None:
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=TEST_BASE_URL,
                follow_redirects=False,
            ) as client:
                reg = await client.post(
                    "/register",
                    json={
                        "client_name": "Gemini Web Test",
                        "redirect_uris": ["https://gemini.google.com/oauth/callback"],
                        "grant_types": ["authorization_code", "refresh_token"],
                        "response_types": ["code"],
                        "scope": "anki:read",
                    },
                )
                assert reg.status_code == 201, reg.text
                reg_data = reg.json()
                client_id = reg_data["client_id"]
                client_secret = reg_data["client_secret"]

                verifier, challenge = _pkce_pair()
                state = secrets.token_urlsafe(16)
                auth_resp = await client.get(
                    "/authorize",
                    params={
                        "response_type": "code",
                        "client_id": client_id,
                        "redirect_uri": "https://gemini.google.com/oauth/callback",
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "state": state,
                        "scope": "anki:read",
                        "resource": TEST_RESOURCE_URL,
                    },
                )
                assert auth_resp.status_code == 302
                login_url = urlparse(auth_resp.headers["location"])
                assert login_url.path == "/login"
                req_id = parse_qs(login_url.query)["req"][0]

                login_get = await client.get(f"/login?req={req_id}")
                assert login_get.status_code == 200
                assert "form-action" not in login_get.headers.get("content-security-policy", "")
                first_submit = re.search(r'<button\s+type="submit"\s+name="action"\s+value="([^"]+)"', login_get.text)
                assert first_submit is not None and first_submit.group(1) == "approve"
                m = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_get.text)
                assert m is not None
                csrf_token = m.group(1)

                bad_login = await client.post(
                    "/login",
                    data={
                        "req_id": req_id,
                        "csrf_token": csrf_token,
                        "action": "approve",
                        "password": "wrong-password",
                    },
                )
                assert bad_login.status_code == 401

                ok_login = await client.post(
                    "/login",
                    data={
                        "req_id": req_id,
                        "csrf_token": csrf_token,
                        "action": "approve",
                        "password": password,
                    },
                )
                assert ok_login.status_code == 302
                assert "form-action" not in ok_login.headers.get("content-security-policy", "")
                cb_url = urlparse(ok_login.headers["location"])
                cb_qs = parse_qs(cb_url.query)
                assert cb_qs["state"][0] == state
                code = cb_qs["code"][0]

                tok_resp = await client.post(
                    "/token",
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "redirect_uri": "https://gemini.google.com/oauth/callback",
                        "client_id": client_id,
                        "client_secret": client_secret,
                        "code_verifier": verifier,
                        "resource": TEST_RESOURCE_URL,
                    },
                )
                assert tok_resp.status_code == 200, tok_resp.text
                tok_data = tok_resp.json()
                access_token = tok_data["access_token"]
                refresh_token = tok_data["refresh_token"]

                # Google Account Linking compatibility: refresh token remains reusable across refreshes
                ref_resp1 = await client.post(
                    "/token",
                    data={
                        "grant_type": "refresh_token",
                        "refresh_token": refresh_token,
                        "client_id": client_id,
                        "client_secret": client_secret,
                    },
                )
                assert ref_resp1.status_code == 200, ref_resp1.text
                assert ref_resp1.json()["refresh_token"] == refresh_token
                new_access_1 = ref_resp1.json()["access_token"]

                ref_resp2 = await client.post(
                    "/token",
                    data={
                        "grant_type": "refresh_token",
                        "refresh_token": refresh_token,
                        "client_id": client_id,
                        "client_secret": client_secret,
                    },
                )
                assert ref_resp2.status_code == 200, ref_resp2.text
                new_access_2 = ref_resp2.json()["access_token"]
                assert new_access_2 != new_access_1

                new_after_refresh = await client.post(
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {new_access_2}",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
                )
                assert new_after_refresh.status_code == 200, new_after_refresh.text

                rev_resp = await client.post(
                    "/revoke",
                    data={
                        "token": new_access_2,
                        "client_id": client_id,
                        "client_secret": client_secret,
                    },
                )
                assert rev_resp.status_code == 200
                for tok in (access_token, new_access_2):
                    r_check = await client.post(
                        "/mcp",
                        headers={
                            "Authorization": f"Bearer {tok}",
                            "Accept": "application/json, text/event-stream",
                        },
                        json={"jsonrpc": "2.0", "id": 5, "method": "tools/list"},
                    )
                    assert r_check.status_code == 401
                after_revoke_ref = await client.post(
                    "/token",
                    data={
                        "grant_type": "refresh_token",
                        "refresh_token": refresh_token,
                        "client_id": client_id,
                        "client_secret": client_secret,
                    },
                )
                assert after_revoke_ref.status_code == 400

    _run(scenario())


@pytest.mark.parametrize(
    "req_enum",
    [
        sync_pb2.SyncCollectionResponse.FULL_SYNC,
        sync_pb2.SyncCollectionResponse.FULL_DOWNLOAD,
        sync_pb2.SyncCollectionResponse.FULL_UPLOAD,
    ],
)
def test_sync_worker_conflict_always_chooses_web(tmp_path: Path, req_enum: int) -> None:
    auth_file = tmp_path / "auth.json"
    auth_file.write_text(json.dumps({"hkey": "dummy", "endpoint": "https://sync.example/"}), encoding="utf-8")
    col_path = tmp_path / "collection.anki2"
    with sqlite3.connect(str(col_path)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("CREATE TABLE IF NOT EXISTS col (id INTEGER PRIMARY KEY)")
        conn.commit()
    snap_path = tmp_path / "snapshot.anki2"
    # Pre-seed stale WAL sidecars to verify create_snapshot cleans them up
    snap_path.with_name("snapshot.anki2-wal").write_text("stale", encoding="utf-8")
    snap_path.with_name("snapshot.anki2-shm").write_text("stale", encoding="utf-8")
    status_path = tmp_path / "sync_status.json"
    lock_path = tmp_path / "sync.lock"

    calls: list[bool] = []

    class FakeCollection:
        def __init__(self, path: str) -> None:
            self.path = path

        def sync_collection(self, auth, sync_media):
            return SimpleNamespace(required=req_enum, server_media_usn=42, new_endpoint=None)

        def full_upload_or_download(self, *, auth, server_usn, upload):
            calls.append(upload)

        def close(self) -> None:
            pass

    res = run_sync(
        collection_factory=FakeCollection,
        auth_file=auth_file,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert calls == [False]
    assert res["sync_error"] is None
    assert res["sync_mode"] == "full_download_from_web"
    assert res["conflict_resolved_to_web"] is True
    assert snap_path.exists()
    assert status_path.exists()
    assert not snap_path.with_name("snapshot.anki2-wal").exists()
    assert not snap_path.with_name("snapshot.anki2-shm").exists()
    with sqlite3.connect(str(snap_path)) as conn:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(mode).lower() == "delete"


def test_sync_worker_conflict_exception_and_network_error_distinction(tmp_path: Path) -> None:
    auth_file = tmp_path / "auth.json"
    auth_file.write_text(json.dumps({"hkey": "dummy", "endpoint": None}), encoding="utf-8")
    col_path = tmp_path / "collection.anki2"
    with sqlite3.connect(str(col_path)) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS col (id INTEGER PRIMARY KEY)")
        conn.commit()
    snap_path = tmp_path / "snapshot.anki2"
    status_path = tmp_path / "sync_status.json"
    lock_path = tmp_path / "sync.lock"

    conflict_calls: list[bool] = []

    class ConflictExcCollection:
        def __init__(self, path: str) -> None:
            self.path = path

        def sync_collection(self, auth, sync_media):
            raise RuntimeError("Collections differ; full sync required")

        def full_upload_or_download(self, *, auth, server_usn, upload):
            conflict_calls.append(upload)

        def close(self) -> None:
            pass

    res = run_sync(
        collection_factory=ConflictExcCollection,
        auth_file=auth_file,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert conflict_calls == [False]
    assert res["sync_error"] is None
    assert res["sync_mode"] == "full_download_from_web"

    net_calls: list[bool] = []

    class NetworkExcCollection:
        def __init__(self, path: str) -> None:
            self.path = path

        def sync_collection(self, auth, sync_media):
            raise NetworkError("sync server connection reset", None, None, None)

        def full_upload_or_download(self, *, auth, server_usn, upload):
            net_calls.append(upload)

        def close(self) -> None:
            pass

    net_res = run_sync(
        collection_factory=NetworkExcCollection,
        auth_file=auth_file,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert net_calls == []
    assert net_res["sync_mode"] == "error"
    assert "NetworkError" in (net_res["sync_error"] or "")


def test_search_cards_syntax_error_and_trouble_cards_deck_filter_beyond_500(tmp_path: Path) -> None:
    col_path = tmp_path / "big_collection.anki2"
    col = Collection(str(col_path))
    try:
        model = col.models.by_name("Basic")
        assert model is not None
        other_did = col.decks.id("OtherDeck")
        leap_did = col.decks.id("LEAP")
        for i in range(505):
            n = col.new_note(model)
            n["Front"] = f"other-{i}"
            n["Back"] = "b"
            col.add_note(n, other_did)
        col.db.execute("UPDATE cards SET lapses = 10 WHERE did = ?", other_did)

        leap_note = col.new_note(model)
        leap_note["Front"] = "abandon"
        leap_note["Back"] = "見捨てる"
        col.add_note(leap_note, leap_did)
        col.db.execute("UPDATE cards SET lapses = 3 WHERE did = ?", leap_did)
        col.save()
    finally:
        col.close()

    snap_path = tmp_path / "snapshot.anki2"
    create_snapshot(col_path, snap_path)
    status_path = tmp_path / "sync_status.json"
    status_path.write_text(json.dumps({"sync_mode": "no_changes", "sync_error": None}), encoding="utf-8")

    password = "tools-regression-password"
    mcp = create_mcp_server(
        issuer_url=TEST_BASE_URL,
        resource_url=TEST_RESOURCE_URL,
        password_hash=hash_password(password),
        oauth_db_path=tmp_path / "oauth.sqlite3",
        snapshot_path=snap_path,
        status_path=status_path,
        sync_fn=lambda force_full_download=False: {"sync_mode": "no_changes", "sync_error": None},
    )
    app = build_http_app(
        mcp,
        mcp_path="/mcp",
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=["mcp.example.test:8443"],
            allowed_origins=[TEST_BASE_URL],
        ),
    )

    async def scenario() -> None:
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=TEST_BASE_URL,
                follow_redirects=False,
            ) as client:
                reg = await client.post(
                    "/register",
                    json={
                        "client_name": "Tool Test",
                        "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
                        "token_endpoint_auth_method": "none",
                    },
                )
                cid = reg.json()["client_id"]
                verifier, challenge = _pkce_pair()
                code = await _authorize_via_login(
                    client,
                    client_id=cid,
                    redirect_uri="https://chatgpt.com/connector_platform_oauth_redirect",
                    password=password,
                    challenge=challenge,
                    state="tools",
                )
                tok = await client.post(
                    "/token",
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                        "client_id": cid,
                        "code_verifier": verifier,
                    },
                )
                access_token = tok.json()["access_token"]

                # Deck-filtered query must find LEAP cards even when >500 higher-lapse cards exist in other decks
                tr_resp = await client.post(
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "get_trouble_cards", "arguments": {"deck": "LEAP", "min_lapses": 2}},
                    },
                )
                assert tr_resp.status_code == 200, tr_resp.text
                tr_json = json.loads(_parse_mcp_payload(tr_resp)["result"]["content"][0]["text"])
                assert tr_json["count"] == 1
                assert tr_json["cards"][0]["front"] == "abandon"

                # Invalid Anki search query must return structured JSON error cleanly
                bad_search = await client.post(
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "search_cards", "arguments": {"query": "((("}},
                    },
                )
                assert bad_search.status_code == 200, bad_search.text
                bad_payload = _parse_mcp_payload(bad_search)
                assert bad_payload["result"].get("isError") is not True
                bad_json = json.loads(bad_payload["result"]["content"][0]["text"])
                assert "error" in bad_json

    _run(scenario())


def test_gemini_scope_offline_access_accepted_after_empty_register(tmp_path: Path) -> None:
    password = "test-strong-password-gemini"
    app = _make_app(tmp_path, password=password)

    async def scenario() -> None:
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),
                base_url=TEST_BASE_URL,
                follow_redirects=False,
            ) as client:
                reg = await client.post(
                    "/register",
                    json={
                        "client_name": "Google",
                        "redirect_uris": ["https://oauth-redirect.googleusercontent.com/r/test"],
                        "token_endpoint_auth_method": "client_secret_post",
                        "grant_types": ["authorization_code", "refresh_token"],
                        "response_types": ["code"],
                    },
                )
                assert reg.status_code == 201, reg.text
                reg_data = reg.json()
                client_id = reg_data["client_id"]
                client_secret = reg_data["client_secret"]

                verifier, challenge = _pkce_pair()
                code = await _authorize_via_login(
                    client,
                    client_id=client_id,
                    redirect_uri="https://oauth-redirect.googleusercontent.com/r/test",
                    password=password,
                    challenge=challenge,
                    state="gem-state",
                    scope="anki:read offline_access",
                    resource=TEST_RESOURCE_URL,
                )

                tok_resp = await client.post(
                    "/token",
                    data={
                        "grant_type": "authorization_code",
                        "code": code,
                        "redirect_uri": "https://oauth-redirect.googleusercontent.com/r/test",
                        "client_id": client_id,
                        "client_secret": client_secret,
                        "code_verifier": verifier,
                        "resource": TEST_RESOURCE_URL,
                    },
                )
                assert tok_resp.status_code == 200, tok_resp.text
                access_token = tok_resp.json()["access_token"]

                mcp_resp = await client.post(
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                )
                assert mcp_resp.status_code == 200, mcp_resp.text

    _run(scenario())
