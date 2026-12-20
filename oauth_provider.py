from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl

logger = logging.getLogger("anki-mcp.oauth")

ACCESS_TOKEN_TTL_SEC = 3600
REFRESH_TOKEN_TTL_SEC = 180 * 24 * 3600
AUTH_CODE_TTL_SEC = 300
PENDING_AUTH_TTL_SEC = 300
UNUSED_CLIENT_TTL_SEC = 24 * 3600
MAX_CLIENT_NAME_LEN = 120
MAX_PENDING_LOGIN_FAILURES = 5
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def hash_password(password: str) -> str:
    """Hash a password with scrypt using a random 16-byte salt."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a scrypt$salt$digest string in constant time."""
    try:
        parts = stored_hash.strip().split("$")
        if len(parts) != 3 or parts[0] != "scrypt":
            return False
        salt = bytes.fromhex(parts[1])
        expected = bytes.fromhex(parts[2])
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _norm_url(url: str | AnyHttpUrl | None) -> str:
    return str(url or "").strip().rstrip("/")


def validate_redirect_uri(uri: Any) -> None:
    """Validate an OAuth 2.1 redirect URI against unsafe schemes and non-loopback HTTP."""
    raw = str(uri or "").strip()
    if not raw:
        raise RegistrationError(error="invalid_redirect_uri", error_description="Redirect URI must not be empty")
    parsed = urlparse(raw)
    if parsed.fragment or parsed.username is not None or parsed.password is not None:
        raise RegistrationError(
            error="invalid_redirect_uri",
            error_description="Redirect URI must not contain fragments or userinfo",
        )
    scheme = (parsed.scheme or "").lower()
    hostname = (parsed.hostname or "").lower()
    if scheme == "https":
        if not hostname:
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description="HTTPS redirect URI must include a valid host",
            )
        return
    if scheme == "http":
        if hostname not in LOOPBACK_HOSTS:
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description="HTTP redirect URIs are only allowed for loopback hosts",
            )
        return
    raise RegistrationError(
        error="invalid_redirect_uri",
        error_description=f"Unsupported redirect URI scheme: {scheme or 'missing'}",
    )


@dataclass
class PendingAuth:
    req_id: str
    client_id: str
    client_name: str
    redirect_uri: str
    redirect_uri_explicit: bool
    state: str | None
    scopes: list[str]
    code_challenge: str
    resource: str | None
    csrf_token: str
    expires_at: float


class LoginRateLimiter:
    """Sliding-window limiter for per-key and global request/failure throttling."""

    def __init__(
        self,
        max_failures: int = 10,
        window_sec: int = 600,
        global_max_failures: int = 30,
        max_keys: int = 2048,
    ) -> None:
        self.max_failures = max_failures
        self.window_sec = window_sec
        self.global_max_failures = global_max_failures
        self.max_keys = max_keys
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._global_failures: deque[float] = deque()

    def _prune_dq(self, dq: deque[float], cutoff: float) -> None:
        while dq and dq[0] < cutoff:
            dq.popleft()

    def _prune_all(self, now: float) -> None:
        cutoff = now - self.window_sec
        self._prune_dq(self._global_failures, cutoff)
        stale_keys: list[str] = []
        for k, dq in self._failures.items():
            self._prune_dq(dq, cutoff)
            if not dq:
                stale_keys.append(k)
        for k in stale_keys:
            self._failures.pop(k, None)
        while len(self._failures) > self.max_keys:
            oldest_key = min(self._failures, key=lambda k: self._failures[k][0])
            self._failures.pop(oldest_key, None)

    def is_blocked(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            self._prune_all(now)
            if len(self._global_failures) >= self.global_max_failures:
                return True
            return len(self._failures.get(key, ())) >= self.max_failures

    def record_failure(self, key: str) -> None:
        now = time.time()
        with self._lock:
            self._prune_all(now)
            self._failures[key].append(now)
            self._global_failures.append(now)
            self._prune_all(now)

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


class SQLiteOAuthProvider(
    OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]
):
    """Persistent SQLite-backed OAuth 2.1 Authorization Server provider for MCP."""

    def __init__(
        self,
        db_path: Path,
        issuer_url: str,
        resource_server_url: str,
        subject: str = "anki-owner",
        default_scopes: tuple[str, ...] | list[str] = ("anki:read",),
    ) -> None:
        self.db_path = db_path
        self.issuer_url = _norm_url(issuer_url)
        self.resource_server_url = _norm_url(resource_server_url)
        self.subject = subject
        self.default_scopes = [s for s in default_scopes if s] or ["anki:read"]
        self._lock = threading.Lock()
        self._pending_failures: dict[str, int] = {}
        self._init_db()

    def _normalize_scopes(self, raw_scopes: list[str] | None) -> list[str]:
        scopes: list[str] = []
        for s in raw_scopes or []:
            s_clean = s.strip()
            if s_clean == "anki:write":
                continue  # legacy scope, folded into the single full-access scope
            if s_clean and s_clean not in scopes:
                scopes.append(s_clean)
        for req_scope in self.default_scopes:
            if req_scope not in scopes:
                scopes.insert(0, req_scope)
        return scopes

    def _normalize_resource(self, raw_resource: str | AnyHttpUrl | None) -> str | None:
        if raw_resource is None or str(raw_resource).strip() == "":
            return self.resource_server_url
        norm = _norm_url(raw_resource)
        if norm in (self.issuer_url, self.resource_server_url):
            return self.resource_server_url
        return None

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.db_path.parent, 0o700)
        except OSError:
            pass
        existed = self.db_path.exists()
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        try:
            if not existed:
                os.chmod(self.db_path, 0o600)
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS clients (
                    client_id TEXT PRIMARY KEY,
                    metadata_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS pending_auth (
                    req_id TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    client_name TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    redirect_uri_explicit INTEGER NOT NULL,
                    state TEXT,
                    scopes_json TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    resource TEXT,
                    csrf_token TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS auth_codes (
                    code_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    scopes_json TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    code_challenge TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    redirect_uri_explicit INTEGER NOT NULL,
                    resource TEXT,
                    subject TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS access_tokens (
                    token_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    scopes_json TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    resource TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    family_id TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS refresh_tokens (
                    token_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    scopes_json TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    resource TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    family_id TEXT NOT NULL
                );
                """
            )

    def _purge_expired(self, conn: sqlite3.Connection) -> None:
        now = time.time()
        expired_reqs = [
            row[0]
            for row in conn.execute("SELECT req_id FROM pending_auth WHERE expires_at < ?", (now,)).fetchall()
        ]
        for req_id in expired_reqs:
            self._pending_failures.pop(req_id, None)
        conn.execute("DELETE FROM pending_auth WHERE expires_at < ?", (now,))
        conn.execute("DELETE FROM auth_codes WHERE expires_at < ?", (now,))
        conn.execute("DELETE FROM access_tokens WHERE expires_at < ?", (int(now),))
        conn.execute("DELETE FROM refresh_tokens WHERE expires_at < ?", (int(now),))
        stale_client_cutoff = int(now - UNUSED_CLIENT_TTL_SEC)
        conn.execute(
            """
            DELETE FROM clients
            WHERE created_at < ?
              AND client_id NOT IN (SELECT DISTINCT client_id FROM pending_auth)
              AND client_id NOT IN (SELECT DISTINCT client_id FROM auth_codes)
              AND client_id NOT IN (SELECT DISTINCT client_id FROM access_tokens)
              AND client_id NOT IN (SELECT DISTINCT client_id FROM refresh_tokens)
            """,
            (stale_client_cutoff,),
        )

    def _get_client_sync(self, client_id: str) -> OAuthClientInformationFull | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT metadata_json FROM clients WHERE client_id = ?", (client_id,)
            ).fetchone()
        if not row:
            return None
        return OAuthClientInformationFull.model_validate_json(row[0])

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        return await asyncio.to_thread(self._get_client_sync, client_id)

    def _register_client_sync(self, client_info: OAuthClientInformationFull) -> None:
        assert client_info.client_id is not None
        if not client_info.redirect_uris:
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description="redirect_uris must contain at least one URI",
            )
        for uri in client_info.redirect_uris:
            validate_redirect_uri(uri)
        if client_info.client_name and len(client_info.client_name) > MAX_CLIENT_NAME_LEN:
            client_info.client_name = client_info.client_name[:MAX_CLIENT_NAME_LEN]
        if not client_info.scope or not client_info.scope.strip():
            client_info.scope = " ".join(self.default_scopes)
        with self._lock, self._connect() as conn:
            self._purge_expired(conn)
            conn.execute(
                "INSERT OR REPLACE INTO clients (client_id, metadata_json, created_at) VALUES (?, ?, ?)",
                (client_info.client_id, client_info.model_dump_json(), int(time.time())),
            )

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        await asyncio.to_thread(self._register_client_sync, client_info)

    def _authorize_sync(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        norm_resource = self._normalize_resource(params.resource)
        if norm_resource is None:
            logger.warning(
                "OAuth authorize rejected invalid resource client_id=%s resource=%s",
                client.client_id,
                params.resource,
            )
            raise AuthorizeError(
                error="invalid_target",
                error_description="Requested resource indicator does not match this server",
            )
        assert client.client_id is not None
        req_id = secrets.token_urlsafe(24)
        csrf_token = secrets.token_urlsafe(24)
        scopes = self._normalize_scopes(params.scopes)
        client_name = (client.client_name or client.client_id)[:MAX_CLIENT_NAME_LEN]
        expires_at = time.time() + PENDING_AUTH_TTL_SEC

        with self._lock, self._connect() as conn:
            self._purge_expired(conn)
            conn.execute(
                """
                INSERT INTO pending_auth (
                    req_id, client_id, client_name, redirect_uri, redirect_uri_explicit,
                    state, scopes_json, code_challenge, resource, csrf_token, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    req_id,
                    client.client_id,
                    client_name,
                    str(params.redirect_uri),
                    1 if params.redirect_uri_provided_explicitly else 0,
                    params.state,
                    json.dumps(scopes),
                    params.code_challenge,
                    norm_resource,
                    csrf_token,
                    expires_at,
                ),
            )
        return f"{self.issuer_url}/login?req={req_id}"

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        return await asyncio.to_thread(self._authorize_sync, client, params)

    def get_pending_auth(self, req_id: str) -> PendingAuth | None:
        if not req_id:
            return None
        with self._lock, self._connect() as conn:
            self._purge_expired(conn)
            row = conn.execute(
                """
                SELECT req_id, client_id, client_name, redirect_uri, redirect_uri_explicit,
                       state, scopes_json, code_challenge, resource, csrf_token, expires_at
                FROM pending_auth WHERE req_id = ?
                """,
                (req_id,),
            ).fetchone()
        if not row or row[10] < time.time():
            return None
        return PendingAuth(
            req_id=row[0],
            client_id=row[1],
            client_name=row[2],
            redirect_uri=row[3],
            redirect_uri_explicit=bool(row[4]),
            state=row[5],
            scopes=json.loads(row[6]),
            code_challenge=row[7],
            resource=row[8],
            csrf_token=row[9],
            expires_at=row[10],
        )

    def record_pending_login_failure(self, req_id: str) -> bool:
        """Record a password failure for req_id; invalidates pending_auth once limit is reached."""
        with self._lock, self._connect() as conn:
            count = self._pending_failures.get(req_id, 0) + 1
            if count >= MAX_PENDING_LOGIN_FAILURES:
                self._pending_failures.pop(req_id, None)
                conn.execute("DELETE FROM pending_auth WHERE req_id = ?", (req_id,))
                return True
            self._pending_failures[req_id] = count
            return False

    def complete_pending_auth(self, req_id: str, approved: bool) -> str | None:
        with self._lock, self._connect() as conn:
            self._purge_expired(conn)
            self._pending_failures.pop(req_id, None)
            row = conn.execute(
                """
                SELECT client_id, redirect_uri, redirect_uri_explicit, state,
                       scopes_json, code_challenge, resource, expires_at
                FROM pending_auth WHERE req_id = ?
                """,
                (req_id,),
            ).fetchone()
            if not row:
                return None
            conn.execute("DELETE FROM pending_auth WHERE req_id = ?", (req_id,))
            client_id, redirect_uri, explicit, state, scopes_json, code_challenge, resource, exp = row
            if exp < time.time():
                return None
            if not approved:
                return construct_redirect_uri(
                    redirect_uri,
                    error="access_denied",
                    error_description="User denied access",
                    state=state,
                )
            code = secrets.token_urlsafe(32)
            conn.execute(
                """
                INSERT INTO auth_codes (
                    code_hash, client_id, scopes_json, expires_at, code_challenge,
                    redirect_uri, redirect_uri_explicit, resource, subject
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _sha256(code),
                    client_id,
                    scopes_json,
                    time.time() + AUTH_CODE_TTL_SEC,
                    code_challenge,
                    redirect_uri,
                    explicit,
                    resource,
                    self.subject,
                ),
            )
            return construct_redirect_uri(redirect_uri, code=code, state=state)

    def _load_authorization_code_sync(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT client_id, scopes_json, expires_at, code_challenge,
                       redirect_uri, redirect_uri_explicit, resource, subject
                FROM auth_codes WHERE code_hash = ? AND client_id = ?
                """,
                (_sha256(authorization_code), client.client_id),
            ).fetchone()
        if not row:
            return None
        return AuthorizationCode(
            code=authorization_code,
            scopes=json.loads(row[1]),
            expires_at=row[2],
            client_id=row[0],
            code_challenge=row[3],
            redirect_uri=AnyHttpUrl(row[4]),
            redirect_uri_provided_explicitly=bool(row[5]),
            resource=row[6],
            subject=row[7],
        )

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        return await asyncio.to_thread(self._load_authorization_code_sync, client, authorization_code)

    def _exchange_authorization_code_sync(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        assert client.client_id is not None
        code_hash = _sha256(authorization_code.code)
        now = int(time.time())
        access_str = secrets.token_urlsafe(32)
        refresh_str = secrets.token_urlsafe(32)
        family_id = secrets.token_hex(16)
        resource = self._normalize_resource(authorization_code.resource)
        if resource is None:
            raise TokenError(error="invalid_target", error_description="Invalid resource indicator")
        scopes = self._normalize_scopes(authorization_code.scopes)
        subject = authorization_code.subject or self.subject

        with self._lock, self._connect() as conn:
            self._purge_expired(conn)
            cur = conn.execute(
                "DELETE FROM auth_codes WHERE code_hash = ? AND client_id = ?",
                (code_hash, client.client_id),
            )
            if cur.rowcount == 0:
                logger.warning("OAuth token exchange failed: invalid authorization_code client_id=%s", client.client_id)
                raise TokenError(
                    error="invalid_grant",
                    error_description="Authorization code was already used or does not exist",
                )
            conn.execute(
                """
                INSERT INTO access_tokens (
                    token_hash, client_id, scopes_json, expires_at, resource, subject, family_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _sha256(access_str),
                    client.client_id,
                    json.dumps(scopes),
                    now + ACCESS_TOKEN_TTL_SEC,
                    resource,
                    subject,
                    family_id,
                ),
            )
            conn.execute(
                """
                INSERT INTO refresh_tokens (
                    token_hash, client_id, scopes_json, expires_at, resource, subject, family_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _sha256(refresh_str),
                    client.client_id,
                    json.dumps(scopes),
                    now + REFRESH_TOKEN_TTL_SEC,
                    resource,
                    subject,
                    family_id,
                ),
            )
        logger.info("OAuth token issued via authorization_code client_id=%s scopes=%s", client.client_id, scopes)
        return OAuthToken(
            access_token=access_str,
            token_type="Bearer",
            expires_in=ACCESS_TOKEN_TTL_SEC,
            scope=" ".join(scopes) if scopes else None,
            refresh_token=refresh_str,
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        return await asyncio.to_thread(self._exchange_authorization_code_sync, client, authorization_code)

    def _load_refresh_token_sync(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT client_id, scopes_json, expires_at, resource, subject
                FROM refresh_tokens WHERE token_hash = ? AND client_id = ?
                """,
                (_sha256(refresh_token), client.client_id),
            ).fetchone()
        if not row:
            logger.warning("OAuth load_refresh_token miss client_id=%s", client.client_id)
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=row[0],
            scopes=json.loads(row[1]),
            expires_at=row[2],
            resource=row[3],
            subject=row[4],
        )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        return await asyncio.to_thread(self._load_refresh_token_sync, client, refresh_token)

    def _exchange_refresh_token_sync(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        assert client.client_id is not None
        if not set(scopes).issubset(set(refresh_token.scopes)):
            logger.warning("OAuth refresh failed (invalid_scope) client_id=%s", client.client_id)
            raise TokenError(error="invalid_scope", error_description="Requested scopes exceed grant")
        normalized_scopes = self._normalize_scopes(scopes)
        token_hash = _sha256(refresh_token.token)
        now = int(time.time())
        access_str = secrets.token_urlsafe(32)
        resource = self._normalize_resource(refresh_token.resource) or self.resource_server_url
        subject = refresh_token.subject or self.subject

        with self._lock, self._connect() as conn:
            self._purge_expired(conn)
            row = conn.execute(
                "SELECT family_id FROM refresh_tokens WHERE token_hash = ? AND client_id = ?",
                (token_hash, client.client_id),
            ).fetchone()
            if not row:
                logger.warning("OAuth refresh failed (not_found) client_id=%s", client.client_id)
                raise TokenError(error="invalid_grant", error_description="Refresh token not found")
            family_id = row[0]
            # Keep the existing refresh_token active (Google Account Linking reuses the same refresh token)
            # and keep in-flight valid access tokens until their natural expiry or explicit revocation.
            conn.execute(
                "UPDATE refresh_tokens SET expires_at = ? WHERE token_hash = ? AND client_id = ?",
                (now + REFRESH_TOKEN_TTL_SEC, token_hash, client.client_id),
            )
            conn.execute(
                """
                INSERT INTO access_tokens (
                    token_hash, client_id, scopes_json, expires_at, resource, subject, family_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _sha256(access_str),
                    client.client_id,
                    json.dumps(normalized_scopes),
                    now + ACCESS_TOKEN_TTL_SEC,
                    resource,
                    subject,
                    family_id,
                ),
            )
        logger.info("OAuth token refreshed client_id=%s scopes=%s", client.client_id, normalized_scopes)
        return OAuthToken(
            access_token=access_str,
            token_type="Bearer",
            expires_in=ACCESS_TOKEN_TTL_SEC,
            scope=" ".join(normalized_scopes) if normalized_scopes else None,
            refresh_token=refresh_token.token,
        )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        return await asyncio.to_thread(self._exchange_refresh_token_sync, client, refresh_token, scopes)

    def _load_access_token_sync(self, token: str) -> AccessToken | None:
        now = int(time.time())
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT client_id, scopes_json, expires_at, resource, subject
                FROM access_tokens WHERE token_hash = ?
                """,
                (_sha256(token),),
            ).fetchone()
        if not row or row[2] < now:
            return None
        return AccessToken(
            token=token,
            client_id=row[0],
            scopes=json.loads(row[1]),
            expires_at=row[2],
            resource=row[3],
            subject=row[4],
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        return await asyncio.to_thread(self._load_access_token_sync, token)

    def _revoke_token_for_client_sync(self, client_id: str, token_str: str) -> None:
        token_hash = _sha256(token_str)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT family_id FROM access_tokens WHERE token_hash = ? AND client_id = ?",
                (token_hash, client_id),
            ).fetchone()
            if not row:
                row = conn.execute(
                    "SELECT family_id FROM refresh_tokens WHERE token_hash = ? AND client_id = ?",
                    (token_hash, client_id),
                ).fetchone()
            if row:
                family_id = row[0]
                conn.execute("DELETE FROM access_tokens WHERE family_id = ?", (family_id,))
                conn.execute("DELETE FROM refresh_tokens WHERE family_id = ?", (family_id,))
                logger.info("OAuth token family revoked client_id=%s", client_id)

    async def revoke_raw_token(self, client_id: str, token_str: str) -> None:
        await asyncio.to_thread(self._revoke_token_for_client_sync, client_id, token_str)

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        await asyncio.to_thread(self._revoke_token_for_client_sync, token.client_id, token.token)
