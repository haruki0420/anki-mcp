from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from anki.collection import Collection


def create_snapshot(src_path: Path, dst_path: Path) -> None:
    """Create an atomic consistent standalone SQLite snapshot using SQLite Online Backup API."""
    if not src_path.exists():
        raise FileNotFoundError(f"Source collection not found: {src_path}")
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        dir=dst_path.parent,
        prefix=f".{dst_path.name}.tmp.",
        delete=False,
    ) as tmp_fh:
        tmp_path = Path(tmp_fh.name)
    try:
        src_conn = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True, timeout=15.0)
        try:
            dst_conn = sqlite3.connect(str(tmp_path), timeout=15.0)
            try:
                src_conn.backup(dst_conn)
                # Convert out of WAL mode so the read-only snapshot never depends on -wal/-shm sidecars.
                dst_conn.execute("PRAGMA journal_mode=DELETE;")
                dst_conn.commit()
            finally:
                dst_conn.close()
        finally:
            src_conn.close()
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, dst_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    for suffix in ("-wal", "-shm"):
        dst_path.with_name(f"{dst_path.name}{suffix}").unlink(missing_ok=True)


def open_readonly_snapshot(snapshot_path: Path) -> sqlite3.Connection:
    """Open the snapshot SQLite database in strict read-only mode."""
    if not snapshot_path.exists():
        raise FileNotFoundError(f"Snapshot not found: {snapshot_path}")
    return sqlite3.connect(f"file:{snapshot_path}?mode=ro", uri=True, timeout=10.0)


@contextmanager
def open_anki_collection_copy(snapshot_path: Path) -> Iterator[Collection]:
    """Open an isolated temporary copy of the snapshot via Anki Collection (never touches live DB)."""
    if not snapshot_path.exists():
        raise FileNotFoundError(f"Snapshot not found: {snapshot_path}")
    with tempfile.TemporaryDirectory(prefix="anki-mcp-ro-") as tmpdir:
        copy_path = Path(tmpdir) / "collection.anki2"
        shutil.copy2(snapshot_path, copy_path)
        col = Collection(str(copy_path))
        try:
            yield col
        finally:
            col.close()


def read_sync_status(status_path: Path) -> dict[str, Any]:
    """Read sync_status.json safely."""
    if not status_path.exists():
        return {
            "last_synced_at": None,
            "snapshot_updated_at": None,
            "sync_mode": None,
            "conflict_resolved_to_web": False,
            "sync_error": None,
        }
    try:
        return json.loads(status_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {
            "last_synced_at": None,
            "snapshot_updated_at": None,
            "sync_mode": None,
            "conflict_resolved_to_web": False,
            "sync_error": f"{type(exc).__name__}: {str(exc)[:200]}",
        }


def write_sync_status(status_path: Path, payload: dict[str, Any]) -> None:
    """Atomically write sync_status.json."""
    status_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=status_path.parent,
        prefix=f".{status_path.name}.tmp.",
        delete=False,
    ) as tmp_fh:
        tmp_path = Path(tmp_fh.name)
        tmp_fh.write(json.dumps(payload, ensure_ascii=False, indent=2))
    try:
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, status_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise