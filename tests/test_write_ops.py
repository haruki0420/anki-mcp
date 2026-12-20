from __future__ import annotations

import os
os.environ.setdefault("ANKI_MCP_STRICT_NOTETYPES", "例題カード,例題カード（穴埋め）")
import base64
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

import pytest
from anki import sync_pb2
from anki.collection import Collection
from anki.errors import NetworkError

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from anki_ops import (  # noqa: E402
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
from snapshot import create_snapshot  # noqa: E402
from sync_worker import run_sync, run_write_transaction  # noqa: E402
from validators import has_disallowed_dollar_math, validate_note_payload  # noqa: E402


def _make_collection(tmp_path: Path, *, with_strict_model: bool = False) -> Path:
    col_path = tmp_path / "collection.anki2"
    col = Collection(str(col_path))
    try:
        if with_strict_model:
            mm = col.models
            m = mm.new("例題カード")
            for fname in ("科目", "問題", "解答", "補足", "出典"):
                mm.add_field(m, mm.new_field(fname))
            tmpl = mm.new_template("Card 1")
            tmpl["qfmt"] = "{{科目}}<br>{{問題}}"
            tmpl["afmt"] = "{{FrontSide}}<hr>{{解答}}<br>{{補足}}<br><small>{{出典}}</small>"
            mm.add_template(m, tmpl)
            mm.add(m)
            col.decks.add_normal_deck_with_name("テストデッキ")
    finally:
        col.close()
    return col_path


def test_dollar_math_detection() -> None:
    assert has_disallowed_dollar_math("$a_n \\neq 0$", is_math_science=True) is True
    assert has_disallowed_dollar_math("$$x^2 + y^2 = r^2$$", is_math_science=False) is True
    assert has_disallowed_dollar_math("\\(a_n \\neq 0\\)", is_math_science=True) is False
    assert has_disallowed_dollar_math("\\[x^2 + y^2 = r^2\\]", is_math_science=True) is False
    # Currency in English should NOT be rejected
    assert has_disallowed_dollar_math("It costs $10 or $20 today.", is_math_science=False) is False
    assert has_disallowed_dollar_math("Price is $50.", is_math_science=False) is False


def test_strict_notetype_and_validator_rules(tmp_path: Path) -> None:
    col_path = _make_collection(tmp_path, with_strict_model=True)
    col = Collection(str(col_path))
    try:
        # Missing 出典 and invalid 科目 + dollar math -> hard errors
        res = validate_note_payload(
            col,
            deck="テストデッキ",
            notetype="例題カード",
            fields={
                "科目": "謎教科",
                "問題": "$a_n \\neq 0$ を示す初手は？",
                "解答": "背理法",
                "補足": "",
                "出典": "",
            },
        )
        assert not res.ok
        joined = "\n".join(res.errors)
        assert "出典" in joined
        assert "科目" in joined
        assert "MathJax" in joined

        # Valid MathJax card with no number in 出典 -> ok with warning
        res2 = validate_note_payload(
            col,
            deck="テストデッキ",
            notetype="例題カード",
            fields={
                "科目": "数学",
                "問題": "逆数型漸化式で \\(a_n \\neq 0\\) を示す初手は？",
                "解答": "背理法または数学的帰納法で \\(a_n = 0\\) を否定する",
                "補足": "分母が0にならない確認",
                "出典": "授業メモ",
            },
        )
        assert res2.ok
        assert any("出典" in w for w in res2.warnings)

        # Script injection rejected
        res3 = validate_note_payload(
            col,
            deck="Default",
            notetype="Basic",
            fields={"Front": "<script>alert(1)</script>", "Back": "x"},
        )
        assert not res3.ok
        assert any("script" in e.lower() for e in res3.errors)
    finally:
        col.close()


def test_full_crud_and_deck_card_tag_media_ops(tmp_path: Path) -> None:
    col_path = _make_collection(tmp_path, with_strict_model=True)
    snap_path = tmp_path / "snapshot.anki2"
    status_path = tmp_path / "sync_status.json"
    lock_path = tmp_path / "sync.lock"
    create_snapshot(col_path, snap_path)

    # Create a nested deck
    res_deck = run_write_transaction(
        lambda col: op_create_deck(col, name="テストデッキ::英語"),
        skip_remote_sync=True,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert res_deck["ok"] is True
    assert res_deck["created"] is True

    # Dry-run add_notes should not mutate collection
    note_payload = [
        {
            "deck": "テストデッキ",
            "notetype": "例題カード",
            "fields": {
                "科目": "数学",
                "問題": "絶対不等式 \\(ax^2+bx+c>0\\) で最初に確認する条件は？",
                "解答": "最高次係数 \\(a=0\\) の場合分け",
                "補足": "2次不等式と決めつけない",
                "出典": "青チャート数Ⅰ 例題105",
            },
            "tags": ["math", "条件落ち"],
        }
    ]
    dry = run_write_transaction(
        lambda col: op_add_notes(col, notes=note_payload, dry_run=True),
        dry_run=True,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert dry["ok"] is True
    assert dry["dry_run"] is True
    assert dry["count"] == 1

    # Actual add_notes
    added = run_write_transaction(
        lambda col: op_add_notes(col, notes=note_payload),
        skip_remote_sync=True,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert added["ok"] is True
    assert added["count"] == 1
    nid = added["added"][0]["note_id"]
    cid = added["added"][0]["card_ids"][0]
    assert "ai-added" in added["added"][0]["tags"]

    # Duplicate add_notes rejected by default
    dup = run_write_transaction(
        lambda col: op_add_notes(col, notes=note_payload),
        skip_remote_sync=True,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert dup["ok"] is False
    assert any("duplicate" in e.lower() for e in dup["errors"])

    # Update note + update tags + move card + suspend/unsuspend
    upd = run_write_transaction(
        lambda col: op_update_note(col, note_id=nid, fields={"補足": "まずa=0を確認する"}),
        skip_remote_sync=True,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert upd["ok"] is True
    assert upd["fields"]["補足"] == "まずa=0を確認する"

    tag_res = run_write_transaction(
        lambda col: op_update_tags(col, note_ids=[nid], add_tags=["priority"], remove_tags=["math"]),
        skip_remote_sync=True,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert tag_res["ok"] is True

    mv = run_write_transaction(
        lambda col: op_move_cards(col, card_ids=[cid], deck="テストデッキ::英語"),
        skip_remote_sync=True,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert mv["ok"] is True

    susp = run_write_transaction(
        lambda col: op_set_card_state(col, card_ids=[cid], action="suspend"),
        skip_remote_sync=True,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert susp["ok"] is True

    # Media store / retrieve / delete
    png_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\nfake").decode("ascii")
    m_store = run_write_transaction(
        lambda col: op_store_media_file(col, filename="test_fig.png", data_base64=png_b64),
        skip_remote_sync=True,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert m_store["ok"] is True
    m_get = op_retrieve_media_file(col_path.parent / "collection.media", m_store["filename"])
    assert m_get["data_base64"] == png_b64

    m_del = run_write_transaction(
        lambda col: op_delete_media_file(col, filename=m_store["filename"], confirm=True),
        skip_remote_sync=True,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert m_del["ok"] is True

    # Inspect read ops on updated snapshot
    col = Collection(str(snap_path))
    try:
        decks_info = op_list_decks(col)
        assert any(d["name"] == "テストデッキ::英語" for d in decks_info["decks"])
        cfg = op_get_deck_config(col, "テストデッキ")
        assert cfg["deck"] == "テストデッキ"
        nts = op_list_notetypes(col)
        assert any(nt["name"] == "例題カード" for nt in nts["notetypes"])
        note_info = op_get_note(col, nid)
        assert "priority" in note_info["tags"]
        assert "math" not in note_info["tags"]
        assert note_info["cards"][0]["state"] == "suspended"
        assert "priority" in op_list_tags(col)["tags"]

        # Export apkg
        exported = op_export_apkg(col, deck="テストデッキ::英語")
        assert exported["size_bytes"] > 0
    finally:
        col.close()

    # Delete requires confirm=True
    del_no_confirm = run_write_transaction(
        lambda col: op_delete_notes(col, note_ids=[nid], confirm=False),
        skip_remote_sync=True,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert del_no_confirm["ok"] is False

    del_ok = run_write_transaction(
        lambda col: op_delete_notes(col, note_ids=[nid], confirm=True),
        skip_remote_sync=True,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert del_ok["ok"] is True
    assert del_ok["deleted_count"] == 1

    # Re-import exported apkg
    imp = run_write_transaction(
        lambda col: op_import_apkg(col, data_base64=exported["data_base64"]),
        skip_remote_sync=True,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert imp["ok"] is True
    assert imp["new_notes"] >= 1


def test_write_transaction_rolls_back_on_post_sync_full_upload_or_network_error(
    tmp_path: Path,
) -> None:
    col_path = _make_collection(tmp_path, with_strict_model=False)
    snap_path = tmp_path / "snapshot.anki2"
    status_path = tmp_path / "sync_status.json"
    lock_path = tmp_path / "sync.lock"
    auth_file = tmp_path / "auth.json"
    auth_file.write_text(json.dumps({"hkey": "dummy", "endpoint": None}), encoding="utf-8")
    create_snapshot(col_path, snap_path)

    def _count_notes(path: Path) -> int:
        with sqlite3.connect(str(path)) as conn:
            return int(conn.execute("SELECT COUNT(*) FROM notes").fetchone()[0])

    assert _count_notes(col_path) == 0

    class PostSyncFullUploadCol:
        def __init__(self, path: str) -> None:
            self._real = Collection(path)
            self._sync_calls = 0

        def __getattr__(self, item: str) -> Any:
            return getattr(self._real, item)

        def sync_collection(self, _auth: Any, _media: bool) -> Any:
            self._sync_calls += 1
            if self._sync_calls == 1:
                return type("Out", (), {"required": sync_pb2.SyncCollectionResponse.NO_CHANGES, "new_endpoint": None})()
            # Post-write sync demands FULL_UPLOAD -> must abort & rollback!
            return type("Out", (), {"required": sync_pb2.SyncCollectionResponse.FULL_UPLOAD, "new_endpoint": None})()

        def full_upload_or_download(self, **_kwargs: Any) -> None:
            raise AssertionError("full_upload_or_download must NOT be called during post-write sync")

        def close(self) -> None:
            self._real.close()

    res = run_write_transaction(
        lambda col: op_add_notes(
            col,
            notes=[{"deck": "Default", "notetype": "Basic", "fields": {"Front": "Q1", "Back": "A1"}}],
        ),
        collection_factory=PostSyncFullUploadCol,
        auth_file=auth_file,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert res["ok"] is False
    assert res["rolled_back"] is True
    assert "full sync" in res["error"].lower()
    # Live collection MUST be rolled back to 0 notes
    assert _count_notes(col_path) == 0

    # Also verify rollback on NetworkError during post-sync
    class PostSyncNetErrCol(PostSyncFullUploadCol):
        def sync_collection(self, _auth: Any, _media: bool) -> Any:
            self._sync_calls += 1
            if self._sync_calls == 1:
                return type("Out", (), {"required": sync_pb2.SyncCollectionResponse.NO_CHANGES, "new_endpoint": None})()
            raise NetworkError("simulated timeout")

    res_net = run_write_transaction(
        lambda col: op_add_notes(
            col,
            notes=[{"deck": "Default", "notetype": "Basic", "fields": {"Front": "Q2", "Back": "A2"}}],
        ),
        collection_factory=PostSyncNetErrCol,
        auth_file=auth_file,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert res_net["ok"] is False
    assert res_net["rolled_back"] is True
    assert _count_notes(col_path) == 0


def test_env_hybrid_login_reissues_auth_json_without_leaking_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    col_path = _make_collection(tmp_path, with_strict_model=False)
    snap_path = tmp_path / "snapshot.anki2"
    status_path = tmp_path / "sync_status.json"
    lock_path = tmp_path / "sync.lock"
    auth_file = tmp_path / "auth.json"  # does not exist initially

    monkeypatch.setenv("ANKIWEB_USER", "user@example.test")
    monkeypatch.setenv("ANKIWEB_PASSWORD", "super-secret-pass-999")

    login_calls: list[tuple[str, str]] = []

    class EnvLoginCol:
        def __init__(self, _path: str) -> None:
            pass

        def sync_login(self, user: str, password: str, endpoint: str | None) -> Any:
            login_calls.append((user, password))
            return sync_pb2.SyncAuth(hkey="fresh_hkey_123", endpoint=endpoint or "https://sync.example/")

        def sync_collection(self, auth: Any, _media: bool) -> Any:
            assert auth.hkey == "fresh_hkey_123"
            return type("Out", (), {"required": sync_pb2.SyncCollectionResponse.NO_CHANGES, "new_endpoint": None})()

        def close(self) -> None:
            pass

    res = run_sync(
        collection_factory=EnvLoginCol,
        auth_file=auth_file,
        col_path=col_path,
        snapshot_path=snap_path,
        status_path=status_path,
        lock_path=lock_path,
    )
    assert res["sync_error"] is None
    assert login_calls == [("user@example.test", "super-secret-pass-999")]
    assert auth_file.exists()
    saved = json.loads(auth_file.read_text(encoding="utf-8"))
    assert saved["hkey"] == "fresh_hkey_123"
    assert "super-secret-pass-999" not in json.dumps(res)
