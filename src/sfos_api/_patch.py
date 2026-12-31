"""Pure field/item-scoped compare-and-modify delta engine for SFOS RFC 7396 JSON Merge Patch.

Computes minimal PATCH payloads scoped strictly to keys supplied by the caller for
add-only (`create_fields`), merge/update (`update_fields`), and remove-only
(`delete_fields`) operations without sending HTTP DELETE requests or touching
unlisted fields and sibling list items.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from copy import deepcopy
from typing import Any, Literal

type PatchOp = Literal["create", "update", "delete"]

PROTECTED_DELETE_KEYS: frozenset[str] = frozenset({"id", "name", "createdAt", "updatedAt"})


def normalize_json(value: Any) -> Any:
    """Recursively normalize Mapping and Sequence containers to plain dicts and lists."""
    if isinstance(value, Mapping):
        return {k: normalize_json(v) for k, v in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [normalize_json(v) for v in value]
    return value


def _json_equal(a: Any, b: Any) -> bool:
    """Compare JSON-like values while keeping bool distinct from int (True != 1)."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b, strict=True))
    return a == b


def _canonical_repr(value: Any) -> str:
    """Return a deterministic canonical JSON representation for hashing/identity."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=repr)


def _item_identity(item: Any) -> tuple[Any, ...]:
    """Compute a stable identity tuple for matching list elements using name -> id -> full."""
    if not isinstance(item, dict):
        return ("val", _canonical_repr(item))
    if "name" in item and item["name"] is not None:
        return ("key", "name", _canonical_repr(item["name"]))
    if "id" in item and item["id"] is not None:
        return ("key", "id", _canonical_repr(item["id"]))
    return ("full", _canonical_repr(item))


def _dict_subset_matches(candidate: dict[str, Any], pattern: dict[str, Any]) -> bool:
    """Return True iff every key/value in pattern matches candidate (recursing on dicts)."""
    for key, pat_val in pattern.items():
        if key not in candidate:
            return False
        cand_val = candidate[key]
        if isinstance(cand_val, dict) and isinstance(pat_val, dict):
            if not _dict_subset_matches(cand_val, pat_val):
                return False
        elif not _json_equal(cand_val, pat_val):
            return False
    return True


def _apply_delta_in_memory(base: dict[str, Any], delta: dict[str, Any]) -> dict[str, Any]:
    """Apply a computed patch delta onto a copy of base in memory."""
    out = deepcopy(base)
    for key, val in delta.items():
        if isinstance(out.get(key), dict) and isinstance(val, dict):
            out[key] = _apply_delta_in_memory(out[key], val)
        else:
            out[key] = deepcopy(val)
    return out


def _merge_dict_item(
    current_item: dict[str, Any],
    incoming_item: dict[str, Any],
    *,
    op: Literal["create", "update"] = "update",
    field_path: str,
) -> dict[str, Any]:
    """Merge incoming_item into a copy of current_item using field/item-scoped semantics."""
    sub_delta = compute_patch_delta(
        current_item,
        incoming_item,
        op=op,
        _path=field_path,
    )
    if not sub_delta:
        return deepcopy(current_item)
    return _apply_delta_in_memory(current_item, sub_delta)


def _apply_list_op(
    current_list: list[Any],
    incoming_list: list[Any],
    *,
    op: PatchOp,
    field_path: str,
) -> list[Any]:
    """Apply field/item-scoped create, update, or delete semantics to a list relative to current_list."""
    result = deepcopy(current_list)

    if op in ("create", "update"):
        for inc in incoming_list:
            inc_ident = _item_identity(inc)
            if isinstance(inc, dict) and inc_ident[0] == "key":
                matched = False
                for idx, cur in enumerate(result):
                    if isinstance(cur, dict) and _item_identity(cur) == inc_ident:
                        result[idx] = _merge_dict_item(
                            cur,
                            inc,
                            op=op,
                            field_path=field_path,
                        )
                        matched = True
                if not matched:
                    result.append(deepcopy(inc))
            elif not any(_item_identity(cur) == inc_ident for cur in result):
                result.append(deepcopy(inc))
        return result

    # op == "delete" (list-item detachment only; never deletes firewall objects)
    kept: list[Any] = []
    for cur in result:
        matched = False
        for inc in incoming_list:
            if isinstance(cur, dict) and isinstance(inc, dict):
                if _dict_subset_matches(cur, inc):
                    matched = True
                    break
            elif _json_equal(cur, inc):
                matched = True
                break
        if not matched:
            kept.append(cur)
    return kept


def compute_patch_delta(
    current: Mapping[str, Any],
    data: Mapping[str, Any],
    *,
    op: PatchOp,
    _path: str = "",
) -> dict[str, Any]:
    """Compute a minimal RFC 7396 merge-patch delta scoped to the keys in data.

    Read-only fields present only in current are never included in the returned delta.
    """
    cur_map: dict[str, Any] = normalize_json(current)
    inc_map: dict[str, Any] = normalize_json(data)
    delta: dict[str, Any] = {}

    for key, inc_val in inc_map.items():
        if op == "delete" and not _path and key in PROTECTED_DELETE_KEYS:
            raise ValueError(
                f"Cannot clear protected top-level key '{key}' with delete_fields(). "
                "Remove it from data, or use delete() to remove the resource."
            )
        field_path = f"{_path}.{key}" if _path else str(key)
        has_cur = key in cur_map and cur_map[key] is not None
        cur_val = cur_map.get(key)

        if isinstance(cur_val, dict) and isinstance(inc_val, dict):
            if ("any" in cur_val) != ("any" in inc_val):
                raise ValueError(
                    f"Cannot switch mutually exclusive 'any' block at '{field_path}' with {op}_fields(). "
                    "Use patch() to replace the block."
                )
            sub_delta = compute_patch_delta(
                cur_val,
                inc_val,
                op=op,
                _path=field_path,
            )
            if sub_delta:
                delta[key] = sub_delta
            continue

        if isinstance(cur_val, list) and isinstance(inc_val, list):
            new_list = _apply_list_op(
                cur_val,
                inc_val,
                op=op,
                field_path=field_path,
            )
            if not _json_equal(new_list, cur_val):
                delta[key] = new_list
            continue

        if not has_cur:
            if op in ("create", "update") and inc_val is not None:
                delta[key] = deepcopy(inc_val)
            continue

        if op == "update":
            if not _json_equal(inc_val, cur_val):
                delta[key] = deepcopy(inc_val)
        elif op == "delete" and (inc_val is None or _json_equal(inc_val, cur_val)):
            delta[key] = None

    return delta


__all__ = [
    "PROTECTED_DELETE_KEYS",
    "PatchOp",
    "compute_patch_delta",
    "normalize_json",
]
