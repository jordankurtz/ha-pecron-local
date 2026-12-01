"""TTLV field parsing and conversion to a nested key-value dict.

VENDORED COPY of ``custom_components/pecron_local/protocol/fields.py``.
Only the ``custom_components`` import was rewritten to the vendored
``pecron_provision.const`` table. This module is part of the standalone
out-of-band provisioning tool and must never import Home Assistant or the
integration package. Keep it in sync manually with the source file above.
"""
import logging
import struct

from ..const import TSL_ARRAY_CODES, TSL_STRUCT, TSL_TOP

_LOGGER = logging.getLogger(__name__)

# Depth cap for the subtree walk below. Documented structs nest at most a
# couple of levels (a pack element's struct, a struct inside an array
# element); this cap is far above that. It exists so a malformed or
# concatenated stream of nested STRUCT markers cannot exhaust the Python
# stack: at the cap the subtree is drained without being converted.
_MAX_STRUCT_DEPTH = 32


def _truncated(
    tag_id: int | None, tag_type: int | None, need: int, have: int
) -> None:
    if tag_id is None:
        # The tag word itself is incomplete, so there is no id/type to name.
        _LOGGER.warning(
            "TTLV payload truncated before a complete tag word: needs %s byte(s), "
            "%s left (possible physical-layer corruption with a valid checksum)",
            need, have,
        )
        return
    _LOGGER.warning(
        "TTLV payload truncated at tag id=%s type=%s: needs %s byte(s), %s left "
        "(possible physical-layer corruption with a valid checksum)",
        tag_id, tag_type, need, have,
    )


def parse_fields(payload: bytes) -> list[tuple]:
    """Parse TTLV fields. Returns list of (id, type, value).

    Truncated/corrupt payloads stop parsing at the offending tag: the
    fields decoded so far are returned (callers stay resilient) and a
    warning is logged so physical-layer corruption that happened to carry
    a valid checksum is visible. A payload whose final byte cannot complete
    a tag word is a truncation too (warned, not silently dropped).
    """
    fields: list[tuple] = []
    i = 0
    while i < len(payload):
        if i + 2 > len(payload):
            _truncated(None, None, 2, len(payload) - i)
            break
        tag_word = struct.unpack(">H", payload[i: i + 2])[0]
        tag_id = (tag_word >> 3) & 0x1FFF
        tag_type = tag_word & 0x07
        i += 2

        if tag_type in (0, 1):
            fields.append((tag_id, "BOOL", tag_type == 1))
        elif tag_type == 2:
            if i >= len(payload):
                _truncated(tag_id, tag_type, 1, 0)
                break
            meta = payload[i]
            i += 1
            sign = (meta >> 7) & 1
            decimals = (meta >> 3) & 0x0F
            byte_count = (meta & 0x07) + 1
            if i + byte_count > len(payload):
                _truncated(tag_id, tag_type, byte_count, len(payload) - i)
                break
            val = int.from_bytes(payload[i: i + byte_count], "big")
            i += byte_count
            if sign:
                val = -val
            if decimals > 0:
                val = val / (10 ** decimals)
            fields.append((tag_id, "NUM", val))
        elif tag_type in (3, 5):
            if i + 2 > len(payload):
                _truncated(tag_id, tag_type, 2, len(payload) - i)
                break
            dlen = struct.unpack(">H", payload[i: i + 2])[0]
            i += 2
            if i + dlen > len(payload):
                _truncated(tag_id, tag_type, dlen, len(payload) - i)
                break
            fields.append((tag_id, "BYTES", payload[i: i + dlen]))
            i += dlen
        elif tag_type == 4:
            if i + 2 > len(payload):
                _truncated(tag_id, tag_type, 2, len(payload) - i)
                break
            count = struct.unpack(">H", payload[i: i + 2])[0]
            i += 2
            fields.append((tag_id, "STRUCT", count))
        else:
            _LOGGER.warning(
                "TTLV payload stopped at tag id=%s type=%s (unknown type): "
                "%s byte(s) left unparsed (possible physical-layer corruption "
                "with a valid checksum)",
                tag_id, tag_type, len(payload) - i,
            )
            break

    return fields


def extract_iv_from_fields(fields: list[tuple]) -> str | None:
    """Extract the random IV string from a 0x7033 response payload fields.

    Returns None when the field is absent or is not valid UTF-8: callers
    turn that into a domain ``TransportError``, so a corrupt frame can
    never leak ``UnicodeDecodeError`` through the transport or the config
    flow.
    """
    for fid, _ftype, fval in fields:
        if fid == 1 and isinstance(fval, bytes):
            try:
                return fval.decode("utf-8")
            except UnicodeDecodeError:
                _LOGGER.warning(
                    "0x7033 random field is not valid UTF-8 (%d bytes): %s",
                    len(fval),
                    fval.hex(),
                )
                return None
    return None


def _drain_subtree(fields: list[tuple], start: int, count: int) -> int:
    """Consume ``count`` direct children from ``fields[start:]`` iteratively.

    Depth-cap fallback of ``_consume_subtree``: the markers are tracked on an
    explicit stack instead of the call stack, so a pathological chain of
    nested STRUCT markers cannot raise ``RecursionError``. Every descendant
    is still consumed, so none of them can leak into the top-level stream.
    Returns the next unread index.
    """
    i = start
    pending = [count]
    while pending and i < len(fields):
        if pending[-1] == 0:
            pending.pop()
            continue
        _fid, ftype, fval = fields[i]
        pending[-1] -= 1
        i += 1
        if ftype == "STRUCT":
            pending.append(fval)
    return i


def _consume_subtree(
    fields: list[tuple], start: int, count: int, depth: int = 0
) -> tuple[list, int]:
    """Consume ``count`` direct children from ``fields[start:]`` as a tree.

    A child that is itself a STRUCT marker expands to its own subtree first
    (its count spans its own direct children, not grandchildren), so nested
    struct children can never leak out as siblings or top-level tags.
    Returns ``(nodes, next_index)`` where each node is an ``(id, type,
    value)`` tuple whose STRUCT value is the list of its children's nodes.
    Mirrors the report parser's ``_consume_tree``.

    ``depth`` bounds the recursion at ``_MAX_STRUCT_DEPTH``: deeper structs
    are drained with ``_drain_subtree`` and stored as empty structs. Only
    non-documented (adversarial) payloads can reach that cap, so no
    documented shape changes.
    """
    nodes: list = []
    i = start
    remaining = count
    while remaining > 0 and i < len(fields):
        fid, ftype, fval = fields[i]
        if ftype == "STRUCT":
            if depth >= _MAX_STRUCT_DEPTH:
                i = _drain_subtree(fields, i + 1, fval)
                nodes.append((fid, "STRUCT", []))
            else:
                children, i = _consume_subtree(fields, i + 1, fval, depth + 1)
                nodes.append((fid, "STRUCT", children))
        else:
            nodes.append((fid, ftype, fval))
            i += 1
        remaining -= 1
    return nodes, i


def _nodes_to_value(nodes: list, sub_map: dict) -> dict | list:
    """Convert a consumed node tree to the report parser's value shape.

    Mirrors ``report._convert_tree``: a node list made up exclusively of
    STRUCT children is an array of element dicts (pack arrays); everything
    else is a struct dict whose nested STRUCT children are converted
    recursively under their mapped key. Child ids restart at 1 inside every
    struct, so the same ``sub_map`` applies at
    every depth.
    """
    if nodes and all(ftype == "STRUCT" for _fid, ftype, _val in nodes):
        elements: list = []
        for _fid, _ftype, children in nodes:
            element: dict = {}
            for cid, ctype, cval in children:
                key = sub_map.get(cid, f"field_{cid}")
                if ctype == "STRUCT":
                    element[key] = _nodes_to_value([(cid, ctype, cval)], sub_map)
                else:
                    element[key] = cval
            elements.append(element)
        return elements
    out: dict = {}
    for fid, ftype, val in nodes:
        key = sub_map.get(fid, f"field_{fid}")
        if ftype == "STRUCT":
            out[key] = _nodes_to_value(val, sub_map)
        else:
            out[key] = val
    return out


def fields_to_kv(fields: list[tuple], controls: dict | None = None) -> dict:
    """Convert parsed TTLV fields to a nested dict matching SENSOR_FIELDS paths.

    The device's effective controls mapping (per-model TSL ids) is preferred
    over the static TSL_TOP table so models that reassign data point IDs
    (e.g. E1000LFP) decode correctly.

    The flat ``fields`` list is assumed to be one self-contained TTLV body.
    STRUCT child counts are trusted, so a malformed or cut-off count can
    consume fields a caller concatenated from a later frame (the old code
    returned those later values instead). The over-drain is the deliberate
    trade: a struct's children restart at 1 and must never be reinterpreted
    as top-level tags.
    """
    kv: dict = {}
    id_to_code: dict[int, str] = {}
    if controls:
        for code, info in controls.items():
            cid = info.get("id")
            if isinstance(cid, int):
                id_to_code[cid] = code

    i = 0
    while i < len(fields):
        fid, ftype, fval = fields[i]
        code = id_to_code.get(fid, TSL_TOP.get(fid))
        if code is None:
            if ftype == "STRUCT":
                # An unmapped struct's children are only meaningful inside
                # that struct — their ids restart at 1 and collide with the
                # top-level ids. Drain the whole subtree so no child is ever
                # reinterpreted as a top-level tag.
                _, i = _consume_subtree(fields, i + 1, fval)
            else:
                i += 1
            continue

        if ftype == "STRUCT":
            sub_map = TSL_STRUCT.get(code, {})
            sub_dict: dict = {}
            count = fval
            j = i + 1
            consumed = 0
            is_array = False

            while j < len(fields) and consumed < count:
                sid, stype, sval = fields[j]
                sub_code = sub_map.get(sid, f"field_{sid}")
                # Schema-declared array-of-struct fields (per-pack data)
                # repeat their element struct; everything else is a single
                # struct whose children are leaf values.
                if stype == "STRUCT" and code in TSL_ARRAY_CODES:
                    packs = kv.get(code, [])
                    pack: dict = {}
                    elem_count = sval
                    k = j + 1
                    ec = 0
                    while k < len(fields) and ec < elem_count:
                        eid, etype, eval_ = fields[k]
                        if etype != "STRUCT":
                            pack[sub_map.get(eid, f"field_{eid}")] = eval_
                            ec += 1
                        k += 1
                    packs.append(pack)
                    kv[code] = packs
                    is_array = True
                    j = k
                    consumed += 1
                    continue
                if stype == "STRUCT":
                    # A nested struct's children restart at 1 and are not
                    # this struct's siblings: consume the whole subtree and
                    # store the converted value (mirrors the report parser).
                    children, j = _consume_subtree(fields, j + 1, sval)
                    sub_dict[sub_code] = _nodes_to_value(children, sub_map)
                else:
                    sub_dict[sub_code] = sval
                    j += 1
                consumed += 1

            if not is_array and not isinstance(kv.get(code), list):
                kv[code] = sub_dict
            i = j
        elif ftype == "BYTES":
            try:
                kv[code] = fval.decode("utf-8")
            except UnicodeDecodeError:
                kv[code] = fval.hex()
            i += 1
        else:
            kv[code] = fval
            i += 1

    return kv
