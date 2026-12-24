"""Translate Sysmon registry value predicates to native Windows Security 4657."""

import re
from copy import deepcopy
from itertools import product
from math import prod

from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.error import CommentMark
from ruamel.yaml.tokens import CommentToken

from yaml_comments import (as_above, drop_comments, like, put_tail, reindent, restyle, shift_comments,
                           split_comment, take_tail)

_DWORD = re.compile(r"DWORD \(0x([0-9a-f]{1,8})\)", re.IGNORECASE)
_CONTROL_SET = re.compile(
    r"^(\\REGISTRY\\MACHINE\\SYSTEM\\|\\?(?:SYSTEM\\)?)CurrentControlSet(?=\\|$)", re.IGNORECASE
)
_HIVES = {"hklm": r"\REGISTRY\MACHINE", "hku": r"\REGISTRY\USER"}


def _key(path, modifier):
    """Only a complete CurrentControlSet component can be a numbered control set."""
    hive, sep, rest = path.partition("\\")
    path = _HIVES.get(hive.casefold(), hive) + sep + rest
    # The final separator may be the one between ObjectName and ObjectValueName.
    boundary = modifier in ("|contains", "|startswith") and path.endswith("\\")
    if boundary:
        path = path[:-1]
    control = _CONTROL_SET.match(path)
    if not boundary and not control:
        return {"ObjectName" + modifier: path}
    if control:
        pattern = re.escape(control[1]) + r"(?:CurrentControlSet|ControlSet[0-9]{3})"
        pattern += re.escape(path[control.end():])
    else:
        pattern = re.escape(path)
    start = "^" if modifier in ("", "|startswith") else ""
    end = "$" if modifier in ("", "|endswith") else ""
    if boundary or (control and control.end() == len(path) and not end):
        end = r"(?:\\|$)"
    return {"ObjectName|re": "(?i)" + start + pattern.replace(r"\ ", " ") + end}


def _target(path, modifier):
    """Yield alternative field maps for a literal match on key + backslash + name."""
    if path.casefold() == "(default)" and modifier in ("|contains", "|endswith"):
        yield {"ObjectValueName": ""}
        return
    if modifier in ("|contains", "|endswith") and re.match(r"^[a-zA-Z]:\\", path):
        yield {"ObjectValueName" + modifier: path}
        return

    # File paths (e.g. Defender exclusions) are themselves registry value names.
    drive = re.search(r"\\[a-zA-Z]:\\", path)
    if drive:
        key, sep, name = path[:drive.start()], "\\", path[drive.start() + 1:]
    else:
        if modifier in ("|contains", "|startswith"):
            yield _key(path, modifier)
            if path.endswith("\\"):
                return
        key, sep, name = path.rpartition("\\")
    if not sep or (not key and modifier in ("", "|startswith")):
        if modifier in ("|contains", "|endswith"):
            yield {"ObjectValueName" + modifier: path}
        elif not modifier:
            yield _key(path, modifier)
        return

    # Do not independently OR the keys and names of different alternatives.
    key_modifier = "|endswith" if modifier in ("|contains", "|endswith") else ""
    pair = _key(key, key_modifier) if key else {}
    if name.casefold() == "(default)":
        pair["ObjectValueName"] = ""
    elif modifier in ("|contains", "|startswith"):
        pair["ObjectValueName|startswith"] = name
    else:
        pair["ObjectValueName"] = name
    yield pair


def _details(value, modifier):
    if value == "(Empty)":
        return {"NewValue": ""}
    if value == "Binary Data":
        return {"NewValueType": "%%1875"}
    if value == "DWORD" and modifier == "|startswith":
        return {"NewValueType": "%%1876"}
    if isinstance(value, str) and (match := _DWORD.fullmatch(value)):
        # A string containing "1" is not a DWORD. Compare the entire decimal
        # value even for |contains so that 1 cannot accidentally match 10.
        return {"NewValueType": "%%1876", "NewValue": str(int(match[1], 16))}
    return {"NewValue" + modifier: value}


class _Derived(str):
    """A rewritten string that remembers the Sigma value it came from: (key, index, listed)."""


class _DerivedInt(int):
    """An integer that remembers the Sigma value it came from."""


_DERIVED = (_Derived, _DerivedInt)


def _derive(branch, source):
    result = {}
    for field, value in branch.items():
        if isinstance(value, str) or type(value) is int:
            value = (_Derived if isinstance(value, str) else _DerivedInt)(value)
            value.source = source
        result[field] = value
    return result


def _groups(key, value):
    field, _, modifiers = key.partition("|")
    parts = modifiers.split("|") if modifiers else []
    require_all = "all" in parts
    match = [m for m in parts if m != "all"]
    if field not in ("TargetObject", "Details") or match not in ([], ["contains"], ["endswith"], ["startswith"]):
        return
    modifier = "|" + match[0] if match else ""
    values = value if isinstance(value, list) else [value]
    if not values:
        return
    if field == "TargetObject":
        # Leave nonliteral Sigma expressions to the ordinary field mapper.
        if any(not isinstance(v, str) or "*" in v or "?" in v for v in values):
            return
        options = [list(_target(v, modifier)) for v in values]
    else:
        if any(isinstance(v, (list, dict)) for v in values):
            return
        options = [[_details(v, modifier)] for v in values]
        if all(option == [{"NewValue" + modifier: v}] for option, v in zip(options, values)):
            return
    listed = isinstance(value, list)
    options = [[_derive(branch, (key, i, listed)) for branch in alternatives] for i, alternatives in enumerate(options)]
    if require_all:
        yield from options
    else:
        yield [branch for alternatives in options for branch in alternatives]


def _conjunction(terms):
    """Multiple tests on the same field within an AND must all match."""
    fields = {}
    for term in terms:
        for key, value in term.items():
            fields.setdefault(key, []).append(value)
    result = {}
    for field, values in fields.items():
        if len(values) == 1:
            result[field] = values[0]
        elif field.endswith("|re"):
            # Hayabusa interprets the modifier immediately following |re as a
            # regex flag. Put |all first so each predicate remains a regex.
            result[field.removesuffix("|re") + "|all|re"] = values
        else:
            result[field + "|all"] = values
    return result


def _compact(alternatives):
    """Group values only when all the other constraints are identical."""
    fields = dict.fromkeys(k for branch in alternatives for k in branch if "|all" not in k)
    for field in fields:
        groups = {}
        merged = []
        for branch in alternatives:
            if field in branch:
                other = tuple((k, tuple(v) if isinstance(v, list) else v)
                              for k, v in branch.items() if k != field)
                if other in groups:
                    previous = groups[other]
                    if not isinstance(previous[field], list):
                        previous[field] = [previous[field]]
                    previous[field].append(branch[field])
                    continue
                groups[other] = branch
            merged.append(branch)
        alternatives = merged
    return alternatives


def _convert_map(selector, field_map):
    if selector.get("EventType") in ("CreateKey", "DeleteKey", "RenameKey"):
        return [selector]
    groups = []
    common = selector.copy()
    for key, value in selector.items():
        alternatives = list(_groups(key, value))
        if alternatives:
            del common[key]
            groups.extend(alternatives)
    if not groups:
        return [selector]
    # Protect the converter from an exponential expansion of arbitrary |all lists.
    if prod(map(len, groups)) > 1024:
        raise ValueError("Too many registry path combinations for Security 4657")
    # Other modifiers still go through the ordinary field mapper. Account for
    # their destination names before inserting any new native predicates.
    reserved = set()
    for key in common:
        field, sep, modifiers = key.partition("|")
        reserved.add(field_map.get(field, field) + sep + modifiers)
    branches = _compact([_conjunction(terms) for terms in product(*groups)])
    for branch in branches:
        if reserved.intersection(branch):
            raise ValueError("Conflicting native and Sysmon registry fields in Security 4657")
    # Each alternative is transformed in place by the ordinary mapper.
    return _options(selector, common, branches)


def _source_key(value):
    first = value[0] if isinstance(value, list) and value else value
    return first.source[0] if isinstance(first, _DERIVED) else None


def _options(selector, common, branches):
    """Build each alternative with its new fields where the Sigma field was.

    A new value keeps the quotes and comments of the Sigma value it came from.
    Each comment appears once: with the first alternative that has the value,
    after its last field from that value.
    """
    options = []
    for n, branch in enumerate(branches):
        by_key = {}
        for field, value in branch.items():
            by_key.setdefault(_source_key(value), []).append(field)
        option = CommentedMap()
        for key in selector:
            if key in common:
                if n == 0:
                    option[key] = deepcopy(common[key])
                    if isinstance(selector, CommentedMap) and key in selector.ca.items:
                        option.ca.items[key] = list(selector.ca.items[key])
                else:
                    option[key] = drop_comments(deepcopy(common[key]))
            for field in by_key.get(key, ()):
                option[field] = branch[field]
        for field in by_key.get(None, ()):
            option[field] = branch[field]
        options.append(option)

    # Where each Sigma value's comments go: the last field from it in its first alternative.
    after, before = {}, {}
    for n, option in enumerate(options):
        for field, value in option.items():
            items = value if isinstance(value, list) else [value]
            for j, item in enumerate(items):
                if isinstance(item, _DERIVED):
                    place = (n, field, j if isinstance(value, list) else None)
                    before.setdefault(item.source, place)
                    if before[item.source][0] == n:
                        after[item.source] = place
    above = {}
    for source, (n, field, j) in after.items():
        comment = _comment_after(selector, source)
        key, index, listed = source
        if listed and (key, index + 1, True) in before:
            # Full-line comments after a list item introduce the next item.
            comment, lines = split_comment(comment)
            if lines is not None:
                above[(key, index + 1, True)] = [as_above(lines)]
        if comment is not None and not comment.value.startswith("\n"):
            # The value changed, so its old comment column means nothing: one space after it.
            comment = CommentToken(comment.value, CommentMark(0))
        if j is None:
            comment = reindent(comment, *_item_to_key(selector, source))
        _attach(options[n], field, j, 2, comment)
    for source, (n, field, j) in before.items():
        comment = (_comment_before(selector, source) or []) + above.get(source, []) or None
        if j is None:
            comment = reindent(comment, *_item_to_key(selector, source))
        _attach(options[n], field, j, 1, comment)
        _attach_key_comment(selector, source, options[n], field, j)

    for option in options:
        for field, value in option.items():
            if isinstance(value, list):
                seq = value if isinstance(value, CommentedSeq) else CommentedSeq(value)
                for j, item in enumerate(value):
                    seq[j] = _restore(selector, item)
                option[field] = seq
            else:
                option[field] = _restore(selector, value)
    return options


def _restore(selector, value):
    if isinstance(value, _DerivedInt):
        return int(value)
    if not isinstance(value, _Derived):
        return value
    key, index, listed = value.source
    original = selector[key][index] if listed else selector[key]
    return restyle(original, str(value))


def _comment_after(selector, source):
    """The end-of-line comment of a Sigma value and the full-line comments under it."""
    key, index, listed = source
    value = selector[key]
    if listed:
        entry = value.ca.items.get(index) if isinstance(value, CommentedSeq) else None
        return entry[0] if entry else None
    entry = selector.ca.items.get(key) if isinstance(selector, CommentedMap) else None
    return entry[2] if entry else None


def _comment_before(selector, source):
    """The full-line comments above the first item of a Sigma list."""
    key, index, listed = source
    entry = selector.ca.items.get(key) if isinstance(selector, CommentedMap) else None
    if not listed or index != 0 or not entry or not entry[3]:
        return None
    return list(entry[3])


def _column(selector, key):
    try:
        return selector.lc.key(key)[1]
    except (AttributeError, KeyError, TypeError):
        return None


def _item_to_key(selector, source):
    """(start, delta) that move a list item's full-line comments to its key's indentation."""
    key, index, listed = source
    column = _column(selector, key)
    if not listed or column is None:
        return 0, 0
    try:
        dash = selector[key].lc.item(index)[1] - 2
    except (AttributeError, KeyError, TypeError, IndexError):
        return 0, 0
    return dash, column - dash


def _attach_key_comment(selector, source, option, field, index):
    """Keep the end-of-line comment of `key:` above a list (`Details: # note`)."""
    key, item, listed = source
    entry = selector.ca.items.get(key) if isinstance(selector, CommentedMap) else None
    if not listed or item != 0 or not entry or entry[2] is None:
        return
    slot = option.ca.items.setdefault(field, [None, None, None, None])
    if index is not None and slot[2] is None:
        slot[2] = entry[2]  # The new field is a list too: `NewValue: # note`
    else:
        column = _column(selector, key) or 0
        slot[1] = [CommentToken(entry[2].value, CommentMark(column))] + (slot[1] or [])


def _attach(option, field, index, slot, comment):
    """slot 2 puts a comment after the field (or list item), slot 1 above it."""
    if not comment:
        return
    if index is None:
        entry = option.ca.items.setdefault(field, [None, None, None, None])
        if slot == 2:
            entry[2] = comment
        else:
            entry[1] = list(comment) + (entry[1] or [])
        return
    seq = option[field]
    if not isinstance(seq, CommentedSeq):
        seq = option[field] = CommentedSeq(seq)
    entry = seq.ca.items.setdefault(index, [None, None])
    if slot == 2:
        entry[0] = comment
    else:
        entry[1] = list(comment) + (entry[1] or [])


def _convert_one(selector, field_map):
    """Convert one map. The comments after its last line stay after the last alternative."""
    tail = take_tail(selector) if isinstance(selector, CommentedMap) else None
    options = _convert_map(selector, field_map)
    put_tail(options[-1], tail)
    return options


def convert_registry_selector(selector, field_map):
    """Preserve named selectors, OR lists of maps and negated filters."""
    if isinstance(selector, dict):
        options = _convert_one(selector, field_map)
        if len(options) == 1:
            return options[0]
        # The map becomes `- ` items, so its keys and their comments move two columns right.
        start = _column(selector, next(iter(selector), None)) or 0
        for option in options:
            shift_comments(option, start, 2)
        return options
    if isinstance(selector, list) and all(isinstance(item, dict) for item in selector):
        branches = [branch for item in selector for branch in _convert_one(item, field_map)]
        return like(selector, branches) if len(branches) == len(selector) else branches
    return selector
