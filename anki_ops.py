from __future__ import annotations

import base64
import binascii
import tempfile
from pathlib import Path
from typing import Any, Literal

from anki.collection import (
    Collection,
    DeckIdLimit,
    ExportAnkiPackageOptions,
    ImportAnkiPackageRequest,
)
from anki.decks import DeckId
from anki.notes import NoteId

from validators import (
    max_delete_per_batch,
    max_notes_per_batch,
    normalize_tags,
    plain_text,
    validate_note_payload,
    validate_note_update,
)

QUEUE_LABELS = {
    -3: "user_buried",
    -2: "sched_buried",
    -1: "suspended",
    0: "new",
    1: "learning",
    2: "review",
    3: "day_learning",
    4: "preview",
}

MAX_MEDIA_BYTES = 10 * 1024 * 1024  # 10 MiB


class OperationValidationError(Exception):
    """Raised when an Anki write operation fails validation."""

    def __init__(self, errors: list[str], warnings: list[str] | None = None) -> None:
        super().__init__("; ".join(errors))
        self.errors = errors
        self.warnings = warnings or []


def _validate_media_filename(filename: str) -> str:
    clean = (filename or "").strip()
    if not clean or "/" in clean or "\\" in clean or ".." in clean or clean in (".", ".."):
        raise OperationValidationError([f"invalid media filename: {filename!r}"])
    if len(clean) > 200:
        raise OperationValidationError(["media filename exceeds 200 characters"])
    return clean


# ---------------------------------------------------------------------------
# Read operations (safe to run on a read-only snapshot copy)
# ---------------------------------------------------------------------------


def op_list_decks(col: Collection) -> dict[str, Any]:
    tree = col.sched.deck_due_tree()
    due_by_id: dict[int, dict[str, int]] = {}

    def _walk(node: Any) -> None:
        if node.deck_id != 0:
            due_by_id[int(node.deck_id)] = {
                "new": int(node.new_count),
                "learn": int(node.learn_count),
                "review": int(node.review_count),
                "total_due": int(node.new_count + node.learn_count + node.review_count),
                "total_in_deck": int(node.total_in_deck),
            }
        for child in node.children:
            _walk(child)

    _walk(tree)
    decks = []
    for d in sorted(col.decks.all_names_and_ids(), key=lambda x: x.name):
        counts = due_by_id.get(
            int(d.id), {"new": 0, "learn": 0, "review": 0, "total_due": 0, "total_in_deck": 0}
        )
        decks.append({"id": int(d.id), "name": d.name, **counts})
    return {"count": len(decks), "decks": decks}


def op_get_deck_config(col: Collection, deck: str) -> dict[str, Any]:
    deck_name = (deck or "").strip()
    did = col.decks.id_for_name(deck_name)
    if did is None:
        raise OperationValidationError([f"deck '{deck_name}' does not exist"])
    cfg = col.decks.config_dict_for_deck_id(did)
    return {"deck": deck_name, "deck_id": int(did), "config": cfg}


def op_list_notetypes(col: Collection) -> dict[str, Any]:
    models = sorted(col.models.all(), key=lambda m: m["name"])
    items = []
    for m in models:
        fields = [f["name"] for f in m.get("flds", [])]
        templates = [t["name"] for t in m.get("tmpls", [])]
        items.append(
            {
                "id": int(m["id"]),
                "name": m["name"],
                "is_cloze": m.get("type") == 1,
                "fields": fields,
                "templates": templates,
            }
        )
    return {"count": len(items), "notetypes": items}


def op_get_note(col: Collection, note_id: int) -> dict[str, Any]:
    try:
        note = col.get_note(NoteId(int(note_id)))
    except Exception:
        raise OperationValidationError([f"note_id {note_id} does not exist"])
    model = note.note_type()
    field_names = [f["name"] for f in model["flds"]] if model else []
    fields = {name: note[name] for name in field_names}
    deck_map = {int(d.id): d.name for d in col.decks.all_names_and_ids()}
    cards = []
    for cid in col.card_ids_of_note(note.id):
        card = col.get_card(cid)
        cards.append(
            {
                "card_id": int(card.id),
                "deck": deck_map.get(int(card.did), str(card.did)),
                "state": QUEUE_LABELS.get(card.queue, str(card.queue)),
                "lapses": int(card.lapses),
                "reps": int(card.reps),
                "interval_days": int(card.ivl),
            }
        )
    return {
        "note_id": int(note.id),
        "notetype": model["name"] if model else None,
        "fields": fields,
        "tags": list(note.tags),
        "cards": cards,
    }


def op_list_tags(col: Collection) -> dict[str, Any]:
    tags = sorted(col.tags.all())
    return {"count": len(tags), "tags": tags}


def op_retrieve_media_file(media_dir: Path, filename: str) -> dict[str, Any]:
    clean = _validate_media_filename(filename)
    target = (media_dir / clean).resolve()
    if target.parent != media_dir.resolve() or not target.exists() or not target.is_file():
        raise OperationValidationError([f"media file '{clean}' not found"])
    raw = target.read_bytes()
    if len(raw) > MAX_MEDIA_BYTES:
        raise OperationValidationError([f"media file '{clean}' exceeds {MAX_MEDIA_BYTES} bytes"])
    return {
        "filename": clean,
        "size_bytes": len(raw),
        "data_base64": base64.b64encode(raw).decode("ascii"),
    }


def op_export_apkg(
    col: Collection,
    *,
    deck: str | None = None,
    include_scheduling: bool = False,
    include_media: bool = False,
) -> dict[str, Any]:
    limit = None
    deck_name = (deck or "").strip()
    if deck_name:
        did = col.decks.id_for_name(deck_name)
        if did is None:
            raise OperationValidationError([f"deck '{deck_name}' does not exist"])
        limit = DeckIdLimit(did)

    with tempfile.TemporaryDirectory(prefix="anki-mcp-export-") as tmpdir:
        out_path = Path(tmpdir) / "export.apkg"
        opts = ExportAnkiPackageOptions(
            with_scheduling=bool(include_scheduling),
            with_deck_configs=False,
            with_media=bool(include_media),
            legacy=False,
        )
        col.export_anki_package(out_path=str(out_path), options=opts, limit=limit)
        raw = out_path.read_bytes()
        if len(raw) > MAX_MEDIA_BYTES:
            raise OperationValidationError(
                [f"exported package exceeds {MAX_MEDIA_BYTES} bytes ({len(raw)} bytes); export a single smaller deck or set include_media=false"]
            )
        return {
            "deck": deck_name or "ALL",
            "size_bytes": len(raw),
            "data_base64": base64.b64encode(raw).decode("ascii"),
        }


# ---------------------------------------------------------------------------
# Write operations (run inside sync_worker.run_write_transaction)
# ---------------------------------------------------------------------------


def op_create_deck(col: Collection, *, name: str, dry_run: bool = False) -> dict[str, Any]:
    deck_name = (name or "").strip()
    if not deck_name:
        raise OperationValidationError(["deck name must not be empty"])
    if len(deck_name) > 200:
        raise OperationValidationError(["deck name exceeds 200 characters"])

    existing = col.decks.id_for_name(deck_name)
    if existing is not None:
        return {
            "ok": True,
            "dry_run": dry_run,
            "created": False,
            "deck": deck_name,
            "deck_id": int(existing),
            "warnings": [f"deck '{deck_name}' already exists"],
        }
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "created": True,
            "deck": deck_name,
            "warnings": [],
        }
    res = col.decks.add_normal_deck_with_name(deck_name)
    did = int(res.id)
    return {
        "ok": True,
        "dry_run": False,
        "created": True,
        "deck": deck_name,
        "deck_id": did,
        "warnings": [],
    }


def op_add_notes(
    col: Collection,
    *,
    notes: list[dict[str, Any]],
    create_deck_if_missing: bool = False,
    allow_duplicate: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    if not isinstance(notes, list) or not notes:
        raise OperationValidationError(["notes must be a non-empty list"])
    limit = max_notes_per_batch()
    if len(notes) > limit:
        raise OperationValidationError(
            [f"batch size {len(notes)} exceeds maximum ({limit} notes per call)"]
        )

    all_errors: list[str] = []
    all_warnings: list[str] = []
    seen_first_fields: set[tuple[int, str]] = set()
    normalized_items: list[dict[str, Any]] = []

    for idx, item in enumerate(notes):
        if not isinstance(item, dict):
            all_errors.append(f"notes[{idx}]: each item must be an object")
            continue
        deck = str(item.get("deck", "") or "").strip()
        notetype = str(item.get("notetype", "") or "").strip()
        fields = item.get("fields")
        tags = normalize_tags(item.get("tags"))
        if "ai-added" not in tags:
            tags.append("ai-added")

        vres = validate_note_payload(
            col,
            deck=deck,
            notetype=notetype,
            fields=fields if isinstance(fields, dict) else {},
            tags=tags,
            create_deck_if_missing=create_deck_if_missing,
            allow_duplicate=allow_duplicate,
            seen_first_fields=seen_first_fields,
            prefix=f"notes[{idx}]",
        )
        all_errors.extend(vres.errors)
        all_warnings.extend(vres.warnings)
        if vres.ok:
            normalized_items.append(
                {
                    "deck": deck,
                    "notetype": notetype,
                    "fields": {str(k): str(v or "") for k, v in fields.items()},
                    "tags": tags,
                }
            )

    if all_errors:
        raise OperationValidationError(all_errors, all_warnings)

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "count": len(normalized_items),
            "preview": normalized_items,
            "warnings": all_warnings,
        }

    added: list[dict[str, Any]] = []
    for item in normalized_items:
        did = col.decks.id_for_name(item["deck"])
        if did is None:
            res = col.decks.add_normal_deck_with_name(item["deck"])
            did = DeckId(int(res.id))
        model = col.models.by_name(item["notetype"])
        assert model is not None
        note = col.new_note(model)
        for fname, fval in item["fields"].items():
            note[fname] = fval
        note.tags = list(item["tags"])
        col.add_note(note, did)
        cids = [int(cid) for cid in col.card_ids_of_note(note.id)]
        added.append(
            {
                "note_id": int(note.id),
                "card_ids": cids,
                "deck": item["deck"],
                "notetype": item["notetype"],
                "tags": list(note.tags),
            }
        )

    return {
        "ok": True,
        "dry_run": False,
        "count": len(added),
        "added": added,
        "warnings": all_warnings,
    }


def op_update_note(
    col: Collection,
    *,
    note_id: int,
    fields: dict[str, str] | None = None,
    tags: list[str] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    if fields is None and tags is None:
        raise OperationValidationError(["at least one of 'fields' or 'tags' must be provided"])

    vres = validate_note_update(col, note_id=int(note_id), fields=fields, tags=tags)
    if not vres.ok:
        raise OperationValidationError(vres.errors, vres.warnings)

    note = col.get_note(NoteId(int(note_id)))
    model = note.note_type()
    assert model is not None
    field_names = [f["name"] for f in model["flds"]]
    new_fields = {name: note[name] for name in field_names}
    if fields is not None:
        for k, v in fields.items():
            new_fields[k] = str(v or "")
    new_tags = normalize_tags(tags) if tags is not None else list(note.tags)

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "note_id": int(note_id),
            "preview": {"fields": new_fields, "tags": new_tags},
            "warnings": vres.warnings,
        }

    if fields is not None:
        for k, v in fields.items():
            note[k] = str(v or "")
    if tags is not None:
        note.tags = new_tags
    col.update_note(note)

    return {
        "ok": True,
        "dry_run": False,
        "note_id": int(note.id),
        "fields": new_fields,
        "tags": list(note.tags),
        "warnings": vres.warnings,
    }


def op_delete_notes(
    col: Collection,
    *,
    note_ids: list[int],
    confirm: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    if not isinstance(note_ids, list) or not note_ids:
        raise OperationValidationError(["note_ids must be a non-empty list"])
    limit = max_delete_per_batch()
    if len(note_ids) > limit:
        raise OperationValidationError(
            [f"delete batch size {len(note_ids)} exceeds maximum ({limit} notes per call)"]
        )

    unique_ids = list(dict.fromkeys(int(nid) for nid in note_ids))
    previews: list[dict[str, Any]] = []
    missing: list[int] = []
    for nid in unique_ids:
        try:
            note = col.get_note(NoteId(nid))
            model = note.note_type()
            first = plain_text(note.fields[0] if note.fields else "")[:100]
            previews.append(
                {
                    "note_id": nid,
                    "notetype": model["name"] if model else None,
                    "front": first,
                    "tags": list(note.tags),
                }
            )
        except Exception:
            missing.append(nid)

    if missing:
        raise OperationValidationError([f"note_id(s) not found: {missing}"])

    if not dry_run and not confirm:
        raise OperationValidationError(
            [
                "delete_notes requires confirm=true (use dry_run=true first to preview target notes)"
            ]
        )

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "count": len(previews),
            "targets": previews,
            "warnings": [],
        }

    col.remove_notes([NoteId(nid) for nid in unique_ids])
    return {
        "ok": True,
        "dry_run": False,
        "deleted_count": len(unique_ids),
        "deleted_note_ids": unique_ids,
        "warnings": [],
    }


def op_move_cards(
    col: Collection,
    *,
    card_ids: list[int],
    deck: str,
    create_deck_if_missing: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    if not isinstance(card_ids, list) or not card_ids:
        raise OperationValidationError(["card_ids must be a non-empty list"])
    deck_name = (deck or "").strip()
    if not deck_name:
        raise OperationValidationError(["deck is required"])

    did = col.decks.id_for_name(deck_name)
    if did is None and not create_deck_if_missing:
        raise OperationValidationError(
            [f"deck '{deck_name}' does not exist (call create_deck first or set create_deck_if_missing=true)"]
        )

    unique_cids = list(dict.fromkeys(int(cid) for cid in card_ids))
    missing = []
    for cid in unique_cids:
        try:
            col.get_card(cid)
        except Exception:
            missing.append(cid)
    if missing:
        raise OperationValidationError([f"card_id(s) not found: {missing}"])

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "card_ids": unique_cids,
            "target_deck": deck_name,
            "will_create_deck": did is None,
            "warnings": [],
        }

    if did is None:
        res = col.decks.add_normal_deck_with_name(deck_name)
        did = DeckId(int(res.id))
    col.set_deck(unique_cids, int(did))
    return {
        "ok": True,
        "dry_run": False,
        "moved_count": len(unique_cids),
        "card_ids": unique_cids,
        "target_deck": deck_name,
        "deck_id": int(did),
        "warnings": [],
    }


def op_set_card_state(
    col: Collection,
    *,
    card_ids: list[int],
    action: Literal["suspend", "unsuspend", "bury", "unbury"],
    dry_run: bool = False,
) -> dict[str, Any]:
    if action not in ("suspend", "unsuspend", "bury", "unbury"):
        raise OperationValidationError(
            [f"invalid action '{action}'; must be one of suspend, unsuspend, bury, unbury"]
        )
    if not isinstance(card_ids, list) or not card_ids:
        raise OperationValidationError(["card_ids must be a non-empty list"])

    unique_cids = list(dict.fromkeys(int(cid) for cid in card_ids))
    missing = []
    for cid in unique_cids:
        try:
            col.get_card(cid)
        except Exception:
            missing.append(cid)
    if missing:
        raise OperationValidationError([f"card_id(s) not found: {missing}"])

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "action": action,
            "card_ids": unique_cids,
            "warnings": [],
        }

    if action == "suspend":
        col.sched.suspend_cards(unique_cids)
    elif action == "unsuspend":
        col.sched.unsuspend_cards(unique_cids)
    elif action == "bury":
        col.sched.bury_cards(unique_cids, manual=True)
    elif action == "unbury":
        col.sched.unbury_cards(unique_cids)

    return {
        "ok": True,
        "dry_run": False,
        "action": action,
        "updated_count": len(unique_cids),
        "card_ids": unique_cids,
        "warnings": [],
    }


def op_update_tags(
    col: Collection,
    *,
    note_ids: list[int],
    add_tags: list[str] | None = None,
    remove_tags: list[str] | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    if not isinstance(note_ids, list) or not note_ids:
        raise OperationValidationError(["note_ids must be a non-empty list"])
    add_list = normalize_tags(add_tags)
    rem_list = normalize_tags(remove_tags)
    if not add_list and not rem_list:
        raise OperationValidationError(["provide at least one of add_tags or remove_tags"])

    unique_nids = [NoteId(int(nid)) for nid in dict.fromkeys(int(n) for n in note_ids)]
    missing = []
    for nid in unique_nids:
        try:
            col.get_note(nid)
        except Exception:
            missing.append(int(nid))
    if missing:
        raise OperationValidationError([f"note_id(s) not found: {missing}"])

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "note_ids": [int(n) for n in unique_nids],
            "add_tags": add_list,
            "remove_tags": rem_list,
            "warnings": [],
        }

    if add_list:
        col.tags.bulk_add(unique_nids, " ".join(add_list))
    if rem_list:
        col.tags.bulk_remove(unique_nids, " ".join(rem_list))

    return {
        "ok": True,
        "dry_run": False,
        "updated_count": len(unique_nids),
        "note_ids": [int(n) for n in unique_nids],
        "added_tags": add_list,
        "removed_tags": rem_list,
        "warnings": [],
    }


def op_store_media_file(
    col: Collection,
    *,
    filename: str,
    data_base64: str,
    dry_run: bool = False,
) -> dict[str, Any]:
    clean = _validate_media_filename(filename)
    try:
        raw = base64.b64decode(data_base64, validate=True)
    except (ValueError, binascii.Error):
        raise OperationValidationError(["data_base64 is not valid base64"])
    if not raw:
        raise OperationValidationError(["media file data must not be empty"])
    if len(raw) > MAX_MEDIA_BYTES:
        raise OperationValidationError([f"media file exceeds {MAX_MEDIA_BYTES} bytes"])

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "filename": clean,
            "size_bytes": len(raw),
            "warnings": [],
        }

    stored_name = col.media.write_data(clean, raw)
    return {
        "ok": True,
        "dry_run": False,
        "filename": stored_name,
        "size_bytes": len(raw),
        "warnings": [],
    }


def op_delete_media_file(
    col: Collection,
    *,
    filename: str,
    confirm: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    clean = _validate_media_filename(filename)
    if not col.media.have(clean):
        raise OperationValidationError([f"media file '{clean}' not found"])
    if not dry_run and not confirm:
        raise OperationValidationError(["delete_media_file requires confirm=true"])
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "filename": clean,
            "warnings": [],
        }
    col.media.trash_files([clean])
    return {
        "ok": True,
        "dry_run": False,
        "deleted_filename": clean,
        "warnings": [],
    }


def op_import_apkg(
    col: Collection,
    *,
    data_base64: str,
    dry_run: bool = False,
) -> dict[str, Any]:
    try:
        raw = base64.b64decode(data_base64, validate=True)
    except (ValueError, binascii.Error):
        raise OperationValidationError(["data_base64 is not valid base64"])
    if not raw:
        raise OperationValidationError(["apkg data must not be empty"])
    if len(raw) > MAX_MEDIA_BYTES:
        raise OperationValidationError([f"apkg exceeds {MAX_MEDIA_BYTES} bytes"])

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "size_bytes": len(raw),
            "warnings": ["dry_run validates base64 payload only; import applies on dry_run=false"],
        }

    with tempfile.TemporaryDirectory(prefix="anki-mcp-import-") as tmpdir:
        pkg_path = Path(tmpdir) / "import.apkg"
        pkg_path.write_bytes(raw)
        log = col.import_anki_package(ImportAnkiPackageRequest(package_path=str(pkg_path)))
        found_notes = int(log.log.found_notes) if hasattr(log, "log") else 0
        updated = len(log.log.updated) if hasattr(log, "log") else 0
        new_notes = len(log.log.new) if hasattr(log, "log") else 0
        return {
            "ok": True,
            "dry_run": False,
            "new_notes": new_notes,
            "updated_notes": updated,
            "found_notes": found_notes,
            "warnings": [],
        }
