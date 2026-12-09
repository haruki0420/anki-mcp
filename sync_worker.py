from __future__ import annotations

import argparse
import fcntl
import json
import os
import sys
import tempfile
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from anki import sync_pb2
from anki.collection import Collection
from anki.errors import NetworkError, SyncError, SyncErrorKind

from snapshot import create_snapshot, read_sync_status, write_sync_status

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

    if not auth_p.exists():
        status = {
            **prev_status,
            "sync_mode": "error",
            "conflict_resolved_to_web": False,
            "sync_error": "auth.json not found",
        }
        write_sync_status(stat_p, status)
        return status

    if not col_p.exists():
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
            auth_data = json.loads(auth_p.read_text(encoding="utf-8"))
            endpoint = auth_data.get("endpoint") or None
            auth = sync_pb2.SyncAuth(hkey=auth_data["hkey"], endpoint=endpoint)

            sync_mode = "normal_sync"
            conflict_resolved = False

            col = collection_factory(str(col_p))
            try:
                if force_full_download:
                    col.full_upload_or_download(auth=auth, server_usn=None, upload=False)
                    sync_mode = "full_download_from_web"
                    conflict_resolved = True
                else:
                    try:
                        out = col.sync_collection(auth, False)
                        if getattr(out, "new_endpoint", None) and out.new_endpoint != auth_data.get("endpoint"):
                            auth_data["endpoint"] = out.new_endpoint
                            _write_json_atomic(auth_p, auth_data)
                            auth = sync_pb2.SyncAuth(hkey=auth_data["hkey"], endpoint=auth_data["endpoint"])

                        req = getattr(out, "required", None)
                        if req == sync_pb2.SyncCollectionResponse.NO_CHANGES:
                            sync_mode = "no_changes"
                        elif req == sync_pb2.SyncCollectionResponse.NORMAL_SYNC:
                            sync_mode = "normal_sync"
                        elif req in (
                            sync_pb2.SyncCollectionResponse.FULL_SYNC,
                            sync_pb2.SyncCollectionResponse.FULL_DOWNLOAD,
                            sync_pb2.SyncCollectionResponse.FULL_UPLOAD,
                        ):
                            col.full_upload_or_download(
                                auth=auth,
                                server_usn=getattr(out, "server_media_usn", None),
                                upload=False,
                            )
                            sync_mode = "full_download_from_web"
                            conflict_resolved = True
                        else:
                            sync_mode = f"other_{req}"
                    except Exception as sync_exc:
                        if _is_conflict_or_fullsync_error(sync_exc):
                            col.full_upload_or_download(auth=auth, server_usn=None, upload=False)
                            sync_mode = "full_download_from_web"
                            conflict_resolved = True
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
                "sync_error": f"{type(exc).__name__}: {str(exc)[:200]}",
            }
            write_sync_status(stat_p, status)
            return status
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