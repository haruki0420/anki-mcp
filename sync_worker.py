from __future__ import annotations

import argparse
import fcntl
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from anki import sync_pb2
from anki.collection import Collection
from anki.errors import NetworkError, SyncError, SyncErrorKind

from anki_ops import OperationValidationError
from snapshot import (
    create_snapshot,
    open_anki_collection_copy,
    read_sync_status,
    write_sync_status,
)

JST = timezone(timedelta(hours=9))

ANKI_SYNC_DIR = Path(os.environ.get("ANKI_SYNC_DIR", str(Path.home() / "anki-sync")))
AUTH_FILE = Path(os.environ.get("ANKI_AUTH_FILE", str(ANKI_SYNC_DIR / "auth.json")))
COL_PATH = Path(os.environ.get("ANKI_COL_PATH", str(ANKI_SYNC_DIR / "data" / "collection.anki2")))
CACHE_DIR = Path(os.environ.get("ANKI_MCP_CACHE_DIR", str(Path.home() / ".cache" / "anki-mcp")))
SNAPSHOT_PATH = Path(os.environ.get("ANKI_MCP_SNAPSHOT_PATH", str(CACHE_DIR / "snapshot.anki2")))
STATUS_PATH = Path(os.environ.get("ANKI_MCP_STATUS_PATH", str(CACHE_DIR / "sync_status.json")))
LOCK_PATH = Path(os.environ.get("ANKI_MCP_SYNC_LOCK", str(CACHE_DIR / "sync.lock")))

_AUTH_ERR_KEYWORDS = ("401", "unauthorized", "auth", "password", "hkey", "login")
_CONFLICT_ERR_KEYWORDS = (
    "full sync",
    "full_sync",
    "full upload",
    "full download",
    "collections differ",
    "conflict",
    "schema",
)

_FULL_SYNC_REQUIRED_ENUMS = (
    sync_pb2.SyncCollectionResponse.FULL_SYNC,
    sync_pb2.SyncCollectionResponse.FULL_DOWNLOAD,
    sync_pb2.SyncCollectionResponse.FULL_UPLOAD,
)


class FullSyncRequiredError(RuntimeError):
    """Raised when a post-write sync would require a full upload/download."""


def _now_iso() -> str:
    return datetime.now(JST).isoformat(timespec="seconds")


def _is_auth_error(exc: Exception) -> bool:
    if isinstance(exc, SyncError) and exc.kind == SyncErrorKind.AUTH:
        return True
    msg = str(exc).lower()
    return any(k in msg for k in _AUTH_ERR_KEYWORDS)


def _is_conflict_or_fullsync_error(exc: Exception) -> bool:
    if isinstance(exc, NetworkError) or _is_auth_error(exc):
        return False
    msg = str(exc).lower()
    return any(k in msg for k in _CONFLICT_ERR_KEYWORDS)


def _sanitize_error(msg: str) -> str:
    """Strip any credential values that might appear in exception text."""
    text = str(msg or "")[:300]
    for env_key in ("ANKIWEB_PASSWORD", "ANKI_MCP_PASSWORD_HASH"):
        secret = os.environ.get(env_key, "")
        if secret and secret in text:
            text = text.replace(secret, "[REDACTED]")
    return text


def _env_credentials() -> tuple[str, str, str | None] | None:
    user = os.environ.get("ANKIWEB_USER", "").strip()
    password = os.environ.get("ANKIWEB_PASSWORD", "")
    endpoint = os.environ.get("ANKIWEB_ENDPOINT", "").strip() or None
    if user and password:
        return (user, password, endpoint)
    return None


def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=path.parent,
        prefix=f".{path.name}.tmp.",
        delete=False,
    ) as tmp_fh:
        tmp_path = Path(tmp_fh.name)
        tmp_fh.write(json.dumps(payload, indent=2))
    try:
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _load_or_login_auth(
    col: Any,
    auth_p: Path,
    *,
    force_relogin: bool = False,
) -> tuple[sync_pb2.SyncAuth, dict[str, Any]]:
    """Load auth.json or obtain a fresh hkey via ANKIWEB_USER/ANKIWEB_PASSWORD."""
    if not force_relogin and auth_p.exists():
        auth_data = json.loads(auth_p.read_text(encoding="utf-8"))
        endpoint = auth_data.get("endpoint") or None
        return sync_pb2.SyncAuth(hkey=auth_data["hkey"], endpoint=endpoint), auth_data

    creds = _env_credentials()
    if creds is None:
        raise FileNotFoundError(
            "auth.json not found and ANKIWEB_USER/ANKIWEB_PASSWORD not set"
        )
    user, password, endpoint = creds
    auth = col.sync_login(user, password, endpoint)
    auth_data = {
        "hkey": auth.hkey,
        "endpoint": getattr(auth, "endpoint", None) or endpoint,
        "updated_at": _now_iso(),
    }
    _write_json_atomic(auth_p, auth_data)
    return auth, auth_data


def _one_way_sync_on_col(
    col: Any,
    auth: sync_pb2.SyncAuth,
    auth_data: dict[str, Any],
    auth_p: Path,
    *,
    force_full_download: bool = False,
) -> tuple[str, bool, sync_pb2.SyncAuth]:
    """Perform one-way AnkiWeb-priority sync on an open collection."""
    if force_full_download:
        col.full_upload_or_download(auth=auth, server_usn=None, upload=False)
        return "full_download_from_web", True, auth

    try:
        out = col.sync_collection(auth, False)
        if getattr(out, "new_endpoint", None) and out.new_endpoint != auth_data.get("endpoint"):
            auth_data["endpoint"] = out.new_endpoint
            _write_json_atomic(auth_p, auth_data)
            auth = sync_pb2.SyncAuth(hkey=auth_data["hkey"], endpoint=auth_data["endpoint"])

        req = getattr(out, "required", None)
        if req == sync_pb2.SyncCollectionResponse.NO_CHANGES:
            return "no_changes", False, auth
        if req == sync_pb2.SyncCollectionResponse.NORMAL_SYNC:
            return "normal_sync", False, auth
        if req in _FULL_SYNC_REQUIRED_ENUMS:
            col.full_upload_or_download(
                auth=auth,
                server_usn=getattr(out, "server_media_usn", None),
                upload=False,
            )
            return "full_download_from_web", True, auth
        return f"other_{req}", False, auth
    except Exception as sync_exc:
        if _is_conflict_or_fullsync_error(sync_exc):
            col.full_upload_or_download(auth=auth, server_usn=None, upload=False)
            return "full_download_from_web", True, auth
        raise


def _backup_collection_db(src_path: Path, backup_path: Path) -> None:
    """Create a clean standalone SQLite backup of collection.anki2 before mutating."""
    src_conn = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True, timeout=15.0)
    try:
        dst_conn = sqlite3.connect(str(backup_path), timeout=15.0)
        try:
            src_conn.backup(dst_conn)
            dst_conn.execute("PRAGMA journal_mode=DELETE;")
            dst_conn.commit()
        finally:
            dst_conn.close()
    finally:
        src_conn.close()
    os.chmod(backup_path, 0o600)


def _restore_collection_db(backup_path: Path, col_path: Path) -> None:
    """Atomically restore collection.anki2 from a pre-write backup."""
    tmp_restore = col_path.with_name(f".{col_path.name}.restore.{os.getpid()}")
    shutil.copy2(backup_path, tmp_restore)
    os.chmod(tmp_restore, 0o600)
    os.replace(tmp_restore, col_path)
    for suffix in ("-wal", "-shm"):
        col_path.with_name(f"{col_path.name}{suffix}").unlink(missing_ok=True)


def _wait_media_sync(col: Any, auth: sync_pb2.SyncAuth, timeout_sec: float = 30.0) -> None:
    col.sync_media(auth)
    if not hasattr(col, "media_sync_status"):
        return
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        st = col.media_sync_status()
        if not getattr(st, "active", False):
            return
        time.sleep(0.25)


def run_sync(
    force_full_download: bool = False,
    *,
    collection_factory: Callable[[str], Any] = Collection,
    auth_file: Path | None = None,
    col_path: Path | None = None,
    snapshot_path: Path | None = None,
    status_path: Path | None = None,
    lock_path: Path | None = None,
) -> dict[str, Any]:
    """Perform one-way-safe sync from AnkiWeb (auto-choosing AnkiWeb on conflict) and refresh snapshot."""
    auth_p = auth_file or AUTH_FILE
    col_p = col_path or COL_PATH
    snap_p = snapshot_path or SNAPSHOT_PATH
    stat_p = status_path or STATUS_PATH
    lock_p = lock_path or LOCK_PATH

    lock_p.parent.mkdir(parents=True, exist_ok=True)
    prev_status = read_sync_status(stat_p)

    has_env_creds = _env_credentials() is not None
    if not auth_p.exists() and not has_env_creds:
        status = {
            **prev_status,
            "sync_mode": "error",
            "conflict_resolved_to_web": False,
            "sync_error": "auth.json not found",
        }
        write_sync_status(stat_p, status)
        return status

    if not col_p.exists() and not has_env_creds:
        status = {
            **prev_status,
            "sync_mode": "error",
            "conflict_resolved_to_web": False,
            "sync_error": "collection.anki2 not found",
        }
        write_sync_status(stat_p, status)
        return status

    with open(lock_p, "a+", encoding="utf-8") as lock_fh:
        os.chmod(lock_p, 0o600)
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            col_p.parent.mkdir(parents=True, exist_ok=True)
            bootstrap = not col_p.exists()
            col = collection_factory(str(col_p))
            try:
                auth, auth_data = _load_or_login_auth(col, auth_p, force_relogin=False)
                try:
                    sync_mode, conflict_resolved, auth = _one_way_sync_on_col(
                        col,
                        auth,
                        auth_data,
                        auth_p,
                        force_full_download=(force_full_download or bootstrap),
                    )
                except Exception as first_exc:
                    if _is_auth_error(first_exc) and has_env_creds:
                        auth, auth_data = _load_or_login_auth(col, auth_p, force_relogin=True)
                        sync_mode, conflict_resolved, auth = _one_way_sync_on_col(
                            col,
                            auth,
                            auth_data,
                            auth_p,
                            force_full_download=(force_full_download or bootstrap),
                        )
                    else:
                        raise
            finally:
                col.close()

            create_snapshot(col_p, snap_p)
            now = _now_iso()
            status = {
                "last_synced_at": now,
                "snapshot_updated_at": now,
                "sync_mode": sync_mode,
                "conflict_resolved_to_web": conflict_resolved,
                "sync_error": None,
            }
            write_sync_status(stat_p, status)
            return status
        except Exception as exc:
            status = {
                **prev_status,
                "sync_mode": "error",
                "conflict_resolved_to_web": False,
                "sync_error": f"{type(exc).__name__}: {_sanitize_error(str(exc))}",
            }
            write_sync_status(stat_p, status)
            return status
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def run_write_transaction(
    mutator: Callable[[Any], dict[str, Any]],
    *,
    dry_run: bool = False,
    sync_media: bool = False,
    skip_remote_sync: bool = False,
    collection_factory: Callable[[str], Any] = Collection,
    auth_file: Path | None = None,
    col_path: Path | None = None,
    snapshot_path: Path | None = None,
    status_path: Path | None = None,
    lock_path: Path | None = None,
) -> dict[str, Any]:
    """Execute a write operation with AnkiWeb pre-sync, post-sync, and automatic rollback on failure.

    - dry_run=True runs against an isolated temporary copy (no live DB changes, no network sync).
    - Never performs FULL_UPLOAD; if post-sync requires full sync, rolls back immediately.
    """
    auth_p = auth_file or AUTH_FILE
    col_p = col_path or COL_PATH
    snap_p = snapshot_path or SNAPSHOT_PATH
    stat_p = status_path or STATUS_PATH
    lock_p = lock_path or LOCK_PATH

    if dry_run:
        source_db = snap_p if snap_p.exists() else col_p
        if not source_db.exists():
            return {"ok": False, "errors": [f"collection not found: {source_db}"]}
        try:
            with open_anki_collection_copy(source_db) as ro_col:
                return mutator(ro_col)
        except OperationValidationError as exc:
            return {"ok": False, "dry_run": True, "errors": exc.errors, "warnings": exc.warnings}
        except Exception as exc:
            return {"ok": False, "dry_run": True, "error": f"{type(exc).__name__}: {_sanitize_error(str(exc))}"}

    lock_p.parent.mkdir(parents=True, exist_ok=True)
    has_env_creds = _env_credentials() is not None
    if not skip_remote_sync and not auth_p.exists() and not has_env_creds:
        return {"ok": False, "error": "auth.json not found and ANKIWEB_USER/ANKIWEB_PASSWORD not set"}
    if not col_p.exists():
        return {"ok": False, "error": "collection.anki2 not found"}

    with open(lock_p, "a+", encoding="utf-8") as lock_fh:
        os.chmod(lock_p, 0o600)
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        with tempfile.TemporaryDirectory(prefix="anki-mcp-tx-") as tmpdir:
            backup_path = Path(tmpdir) / "pre_write_backup.anki2"
            _backup_collection_db(col_p, backup_path)
            col: Any = None
            mutated = False
            try:
                col = collection_factory(str(col_p))
                auth: sync_pb2.SyncAuth | None = None
                auth_data: dict[str, Any] = {}

                if not skip_remote_sync:
                    auth, auth_data = _load_or_login_auth(col, auth_p, force_relogin=False)
                    try:
                        _, _, auth = _one_way_sync_on_col(
                            col, auth, auth_data, auth_p, force_full_download=False
                        )
                    except Exception as pre_exc:
                        if _is_auth_error(pre_exc) and has_env_creds:
                            auth, auth_data = _load_or_login_auth(col, auth_p, force_relogin=True)
                            _, _, auth = _one_way_sync_on_col(
                                col, auth, auth_data, auth_p, force_full_download=False
                            )
                        else:
                            raise

                mutated = True
                result = mutator(col)

                post_sync_mode = "skipped"
                if not skip_remote_sync:
                    assert auth is not None
                    out = col.sync_collection(auth, False)
                    if getattr(out, "new_endpoint", None) and out.new_endpoint != auth_data.get("endpoint"):
                        auth_data["endpoint"] = out.new_endpoint
                        _write_json_atomic(auth_p, auth_data)
                        auth = sync_pb2.SyncAuth(hkey=auth_data["hkey"], endpoint=auth_data["endpoint"])
                    req = getattr(out, "required", None)
                    if req in _FULL_SYNC_REQUIRED_ENUMS:
                        raise FullSyncRequiredError(
                            f"post-write sync required full sync (code={req}); aborted and rolled back to protect AnkiWeb"
                        )
                    post_sync_mode = (
                        "no_changes"
                        if req == sync_pb2.SyncCollectionResponse.NO_CHANGES
                        else "normal_sync"
                    )
                    if sync_media:
                        _wait_media_sync(col, auth)

                col.close()
                col = None

                create_snapshot(col_p, snap_p)
                now = _now_iso()
                write_sync_status(
                    stat_p,
                    {
                        "last_synced_at": now,
                        "snapshot_updated_at": now,
                        "sync_mode": f"write_{post_sync_mode}",
                        "conflict_resolved_to_web": False,
                        "sync_error": None,
                    },
                )
                return {**result, "sync_mode": f"write_{post_sync_mode}", "synced_at": now}

            except OperationValidationError as exc:
                if col is not None:
                    try:
                        col.close()
                    except Exception:
                        pass
                if mutated:
                    _restore_collection_db(backup_path, col_p)
                return {
                    "ok": False,
                    "dry_run": False,
                    "errors": exc.errors,
                    "warnings": exc.warnings,
                    "rolled_back": mutated,
                }
            except Exception as exc:
                if col is not None:
                    try:
                        col.close()
                    except Exception:
                        pass
                if mutated:
                    _restore_collection_db(backup_path, col_p)
                return {
                    "ok": False,
                    "dry_run": False,
                    "error": f"{type(exc).__name__}: {_sanitize_error(str(exc))}",
                    "rolled_back": mutated,
                }
            finally:
                fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync AnkiWeb -> local collection (one-way) and refresh snapshot.")
    parser.add_argument(
        "--force-full-download",
        action="store_true",
        help="Force full download from AnkiWeb (upload=False).",
    )
    args = parser.parse_args()
    result = run_sync(force_full_download=args.force_full_download)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("sync_error") is None else 1


if __name__ == "__main__":
    sys.exit(main())
