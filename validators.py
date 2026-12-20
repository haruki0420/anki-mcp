from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any

from anki.collection import Collection

HTML_TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")
CLOZE_RE = re.compile(r"\{\{c\d+::.+?\}\}", re.DOTALL)
DANGEROUS_HTML_RE = re.compile(
    r"<\s*script\b|javascript\s*:|on(?:error|load|click|mouseover|focus)\s*=",
    re.IGNORECASE,
)
BLOCK_DOLLAR_RE = re.compile(r"\$\$[\s\S]+?\$\$")
INLINE_DOLLAR_RE = re.compile(r"(?<!\\)\$(?!\s)([^$\n]+?)(?<!\s)\$(?!\d)")
LATEX_MATH_HINT_RE = re.compile(
    r"\\[A-Za-z]+|[_^]|(?<![A-Za-z0-9])[xyzabnθπ]\s*[=<>≤≥≠+-]|[=<>≤≥≠]|\\frac|\\sqrt|\\sum|\\int"
)
CURRENCY_SPAN_RE = re.compile(r"^\d+(?:[.,]\d+)?(?:\s+(?:to|or|and|-|〜|~)\s+\d*)?$", re.IGNORECASE)
DIGIT_RE = re.compile(r"\d")

DEFAULT_STRICT_NOTETYPES: tuple[str, ...] = ()  # set via ANKI_MCP_STRICT_NOTETYPES
DEFAULT_ALLOWED_SUBJECTS = (
    "数学",
    "英語",
    "物理",
    "化学",
    "国語",
    "地理",
    "情報",
    "共テ・情報",
    "その他",
)
MATH_SCIENCE_SUBJECTS = {"数学", "物理", "化学", "math", "physics", "chemistry"}
ENGLISH_SUBJECTS = {"英語", "english"}


def _parse_csv_env(name: str, default: tuple[str, ...]) -> list[str]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return list(default)
    return [item.strip() for item in raw.split(",") if item.strip()]


def _int_env(name: str, default: int, *, minimum: int = 1, maximum: int = 500) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, min(maximum, int(raw)))
    except ValueError:
        return default


def max_notes_per_batch() -> int:
    return _int_env("ANKI_MCP_MAX_NOTES_PER_BATCH", 20, minimum=1, maximum=100)


def max_delete_per_batch() -> int:
    return _int_env("ANKI_MCP_MAX_DELETE_PER_BATCH", 20, minimum=1, maximum=100)


def long_field_warn_len() -> int:
    return _int_env("ANKI_MCP_LONG_FIELD_WARN_LEN", 300, minimum=50, maximum=5000)


def strict_notetypes() -> set[str]:
    return set(_parse_csv_env("ANKI_MCP_STRICT_NOTETYPES", DEFAULT_STRICT_NOTETYPES))


def allowed_subjects() -> set[str]:
    return set(_parse_csv_env("ANKI_MCP_ALLOWED_SUBJECTS", DEFAULT_ALLOWED_SUBJECTS))


def plain_text(raw: str) -> str:
    txt = HTML_TAG_RE.sub(" ", raw or "")
    return WS_RE.sub(" ", txt).strip()


def normalize_tags(tags: list[str] | None) -> list[str]:
    if not tags:
        return []
    seen: set[str] = set()
    cleaned: list[str] = []
    for raw in tags:
        for part in str(raw).split():
            tag = part.strip()
            if not tag or tag in seen:
                continue
            seen.add(tag)
            cleaned.append(tag)
    return cleaned


def has_disallowed_dollar_math(text: str, *, is_math_science: bool) -> bool:
    if not text or "$" not in text:
        return False
    if BLOCK_DOLLAR_RE.search(text):
        return True
    for match in INLINE_DOLLAR_RE.finditer(text):
        inner = match.group(1).strip()
        if not inner:
            continue
        if CURRENCY_SPAN_RE.match(inner):
            continue
        if is_math_science:
            # In math/science cards, reject inline $...$ unless clearly prose currency.
            if not re.match(r"^\d+(?:[.,]\d+)?\s+[A-Za-z]", inner):
                return True
        elif LATEX_MATH_HINT_RE.search(inner):
            return True
    return False


@dataclass
class ValidationResult:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


def _is_math_science_context(
    fields: dict[str, str], tags: list[str], deck: str | None = None
) -> bool:
    subject = (fields.get("科目") or "").strip().lower()
    if subject in {s.lower() for s in MATH_SCIENCE_SUBJECTS}:
        return True
    haystack = " ".join(tags + ([deck] if deck else [])).lower()
    return any(k in haystack for k in ("数学", "物理", "化学", "math", "physics", "chemistry"))


def _is_english_context(
    fields: dict[str, str], tags: list[str], deck: str | None = None
) -> bool:
    subject = (fields.get("科目") or "").strip().lower()
    if subject in {s.lower() for s in ENGLISH_SUBJECTS}:
        return True
    haystack = " ".join(tags + ([deck] if deck else [])).lower()
    return any(k in haystack for k in ("英語", "english", "vocab", "語法"))


def _find_similar_existing_english_cards(
    col: Collection, first_field_plain: str, limit: int = 3
) -> list[int]:
    """Check if a short English headword already exists in major English decks."""
    # Extract candidate single/short English word if the card front is short or has a clear headword.
    words = re.findall(r"[A-Za-z][A-Za-z'-]{2,}", first_field_plain)
    if not words or len(words) > 6:
        return []
    # Check longest non-trivial word against LEAP / Vintage decks.
    candidates = [w for w in words if len(w) >= 4]
    if not candidates:
        return []
    target_word = max(candidates, key=len)
    safe_word = target_word.replace('"', "")
    try:
        cids = col.find_cards(
            f'("deck:必携英単語LEAP" OR "deck:Vintage 4th Edition" OR "deck:速読英熟語") "{safe_word}"'
        )
    except Exception:
        return []
    return list(cids[:limit])


def validate_note_payload(
    col: Collection,
    *,
    deck: str,
    notetype: str,
    fields: dict[str, str],
    tags: list[str] | None = None,
    create_deck_if_missing: bool = False,
    allow_duplicate: bool = False,
    seen_first_fields: set[tuple[int, str]] | None = None,
    prefix: str = "",
) -> ValidationResult:
    """Validate a single note before adding to Anki."""
    res = ValidationResult()
    p = f"{prefix}: " if prefix else ""
    norm_tags = normalize_tags(tags)

    deck_name = (deck or "").strip()
    if not deck_name:
        res.errors.append(f"{p}deck is required")
    elif not create_deck_if_missing and col.decks.id_for_name(deck_name) is None:
        res.errors.append(
            f"{p}deck '{deck_name}' does not exist (call create_deck first or set create_deck_if_missing=true)"
        )

    nt_name = (notetype or "").strip()
    model = col.models.by_name(nt_name) if nt_name else None
    if model is None:
        res.errors.append(f"{p}notetype '{nt_name}' does not exist")
        return res

    if not isinstance(fields, dict) or not fields:
        res.errors.append(f"{p}fields must be a non-empty object")
        return res

    model_fields = [f["name"] for f in model["flds"]]
    model_field_set = set(model_fields)
    unknown_keys = [k for k in fields.keys() if k not in model_field_set]
    if unknown_keys:
        res.errors.append(
            f"{p}unknown field(s) for notetype '{nt_name}': {', '.join(unknown_keys)} (valid: {', '.join(model_fields)})"
        )

    sort_field_name = model_fields[model.get("sortf", 0)]
    first_val = str(fields.get(sort_field_name, "") or "")
    first_plain = plain_text(first_val)
    if not first_plain:
        res.errors.append(f"{p}primary field '{sort_field_name}' must not be empty")

    # Cloze validation
    if model.get("type") == 1:
        has_cloze = any(CLOZE_RE.search(str(v or "")) for v in fields.values())
        if not has_cloze:
            res.errors.append(
                f"{p}cloze notetype '{nt_name}' requires at least one cloze deletion like '{{{{c1::...}}}}'"
            )

    # Dangerous HTML + Math $...$ checks + length warnings
    is_math_sci = _is_math_science_context(fields, norm_tags, deck_name)
    warn_len = long_field_warn_len()
    for fname, raw_val in fields.items():
        val = str(raw_val or "")
        if DANGEROUS_HTML_RE.search(val):
            res.errors.append(f"{p}field '{fname}' contains disallowed script/event HTML")
        if has_disallowed_dollar_math(val, is_math_science=is_math_sci):
            res.errors.append(
                f"{p}field '{fname}' uses '$...$' or '$$...$$' math syntax; use Anki MathJax '\\(...\\)' or '\\[...\\]' instead"
            )
        p_txt = plain_text(val)
        if len(p_txt) > warn_len:
            res.warnings.append(
                f"{p}field '{fname}' is long ({len(p_txt)} chars > {warn_len}); consider splitting into smaller Q&A cards"
            )

    # Strict notetype checks (出典 / 科目)
    if nt_name in strict_notetypes():
        if "出典" in model_field_set:
            src_val = plain_text(str(fields.get("出典", "") or ""))
            if not src_val:
                res.errors.append(
                    f"{p}field '出典' is required for notetype '{nt_name}' (use '出典未確認' if unknown)"
                )
            elif src_val != "出典未確認" and not DIGIT_RE.search(src_val):
                res.warnings.append(
                    f"{p}field '出典' ('{src_val}') has no problem/page/exam number; include a specific reference if available"
                )
        if "科目" in model_field_set:
            subj_val = plain_text(str(fields.get("科目", "") or ""))
            allowed = allowed_subjects()
            if not subj_val:
                res.errors.append(f"{p}field '科目' is required for notetype '{nt_name}'")
            elif subj_val not in allowed:
                res.errors.append(
                    f"{p}field '科目' must be one of {sorted(allowed)} (got '{subj_val}')"
                )
    elif "出典" in fields:
        src_val = plain_text(str(fields.get("出典", "") or ""))
        if src_val and src_val != "出典未確認" and not DIGIT_RE.search(src_val):
            res.warnings.append(
                f"{p}field '出典' ('{src_val}') has no problem/page/exam number"
            )

    # Duplicate check against existing notes + current batch
    if first_plain and not allow_duplicate:
        ntid = int(model["id"])
        batch_key = (ntid, first_plain)
        if seen_first_fields is not None and batch_key in seen_first_fields:
            res.errors.append(
                f"{p}duplicate primary field '{first_plain[:60]}' within this batch"
            )
        else:
            escaped = first_val.replace("\\", "\\\\").replace('"', '\\"')
            try:
                existing_nids = col.find_notes(
                    f'"note:{nt_name}" "{sort_field_name}:{escaped}"'
                )
            except Exception:
                existing_nids = []
            # Confirm exact normalized match to avoid Anki search tokenization false positives
            exact_dupes = []
            for nid in existing_nids[:20]:
                try:
                    existing_note = col.get_note(nid)
                    if plain_text(existing_note[sort_field_name]) == first_plain:
                        exact_dupes.append(nid)
                except Exception:
                    continue
            if exact_dupes:
                res.errors.append(
                    f"{p}duplicate note already exists in notetype '{nt_name}' (note_id={exact_dupes[0]}); set allow_duplicate=true to override"
                )
        if seen_first_fields is not None:
            seen_first_fields.add(batch_key)

    # Non-blocking English overlap warning
    if first_plain and _is_english_context(fields, norm_tags, deck_name):
        similar = _find_similar_existing_english_cards(col, first_plain)
        if similar:
            res.warnings.append(
                f"{p}similar cards found in existing English decks (card_ids={similar}); ensure this card adds context/usage rather than duplicating a basic word"
            )

    return res


def validate_note_update(
    col: Collection,
    *,
    note_id: int,
    fields: dict[str, str] | None = None,
    tags: list[str] | None = None,
) -> ValidationResult:
    """Validate an update to an existing note."""
    res = ValidationResult()
    try:
        note = col.get_note(note_id)
    except Exception:
        res.errors.append(f"note_id {note_id} does not exist")
        return res

    model = note.note_type()
    if model is None:
        res.errors.append(f"notetype for note_id {note_id} not found")
        return res

    nt_name = model["name"]
    model_fields = [f["name"] for f in model["flds"]]
    model_field_set = set(model_fields)

    merged_fields = {name: note[name] for name in model_fields}
    if fields is not None:
        if not isinstance(fields, dict):
            res.errors.append("fields must be an object")
            return res
        unknown_keys = [k for k in fields.keys() if k not in model_field_set]
        if unknown_keys:
            res.errors.append(
                f"unknown field(s) for notetype '{nt_name}': {', '.join(unknown_keys)}"
            )
        for k, v in fields.items():
            if k in model_field_set:
                merged_fields[k] = str(v or "")

    eff_tags = normalize_tags(tags) if tags is not None else list(note.tags)
    sort_field_name = model_fields[model.get("sortf", 0)]
    if not plain_text(merged_fields.get(sort_field_name, "")):
        res.errors.append(f"primary field '{sort_field_name}' must not be empty")

    if model.get("type") == 1:
        if not any(CLOZE_RE.search(str(v or "")) for v in merged_fields.values()):
            res.errors.append(
                f"cloze notetype '{nt_name}' requires at least one cloze deletion like '{{{{c1::...}}}}'"
            )

    is_math_sci = _is_math_science_context(merged_fields, eff_tags)
    warn_len = long_field_warn_len()
    changed_keys = set(fields.keys()) if fields else set()
    for fname in changed_keys:
        if fname not in model_field_set:
            continue
        val = merged_fields[fname]
        if DANGEROUS_HTML_RE.search(val):
            res.errors.append(f"field '{fname}' contains disallowed script/event HTML")
        if has_disallowed_dollar_math(val, is_math_science=is_math_sci):
            res.errors.append(
                f"field '{fname}' uses '$...$' or '$$...$$' math syntax; use Anki MathJax '\\(...\\)' or '\\[...\\]' instead"
            )
        p_txt = plain_text(val)
        if len(p_txt) > warn_len:
            res.warnings.append(
                f"field '{fname}' is long ({len(p_txt)} chars > {warn_len})"
            )

    if nt_name in strict_notetypes():
        if "出典" in model_field_set and not plain_text(merged_fields.get("出典", "")):
            res.errors.append(f"field '出典' must not be empty for notetype '{nt_name}'")
        if "科目" in model_field_set:
            subj = plain_text(merged_fields.get("科目", ""))
            allowed = allowed_subjects()
            if subj not in allowed:
                res.errors.append(
                    f"field '科目' must be one of {sorted(allowed)} (got '{subj}')"
                )

    return res
