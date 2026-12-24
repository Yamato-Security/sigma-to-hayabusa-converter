"""Keep a Sigma rule's comments and quote styles while the converter rewrites it.

ruamel.yaml keeps a comment with the map key or list index that precedes it:
an end-of-line comment and the full-line comments under it belong to the line
before them. Moving a key or rebuilding a container must move those comments too.
"""

from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.error import CommentMark
from ruamel.yaml.scalarstring import DoubleQuotedScalarString, SingleQuotedScalarString
from ruamel.yaml.tokens import CommentToken

QUOTED = (SingleQuotedScalarString, DoubleQuotedScalarString)


def restyle(original, value):
    """Give a rewritten string the quotes of the string it replaces.

    Only quotes carry over: a block style (`|`, `>`) suits multiline text, not a rewrite.
    """
    if isinstance(original, QUOTED) and isinstance(value, str) and type(value) is str:
        return type(original)(value)
    return value


def rebuild(original, pairs):
    """A new list from (source index, value) pairs, with each source item's comments.

    An item's end-of-line comment goes to the last value made from it. The
    full-line comments after an item introduce the next one, so they go above
    the first value made from that item, and those after the list stay at its end.
    A source index of None marks a new value.
    """
    values = [value for _, value in pairs]
    if not isinstance(original, CommentedSeq):
        return values
    count = len(original)
    last = {index: position for position, (index, _) in enumerate(pairs) if index is not None}
    first = {}
    for position, (index, _) in enumerate(pairs):
        if index is not None:
            first.setdefault(index, position)
    above = {}
    for index in range(count - 1):
        entry = original.ca.items.get(index)
        if not isinstance(original[index], (dict, list)) and entry and entry[0] is not None:
            entry = original.ca.items[index] = list(entry)
            entry[0], lines = split_comment(entry[0])
            if lines is not None:
                above[index + 1] = [as_above(lines)]
    # The comments after the list move only with an item that this list still owns.
    tail = None
    end = count - 1
    if count and last.get(end) != len(values) - 1 and (
            not isinstance(original[end], (dict, list)) or any(v is original[end] for v in values)):
        tail = take_tail(original)
    result = CommentedSeq(values)
    result.ca.comment = original.ca.comment
    result.ca.end = original.ca.end
    if original.fa.flow_style():
        result.fa.set_flow_style()
    for index, entry in original.ca.items.items():
        if index in last:
            result.ca.items[last[index]] = list(entry)
    pending = []
    for index in range(count):
        pending += above.get(index, [])
        if pending and index in first:
            entry = result.ca.items.setdefault(first[index], [None, None, None, None])
            entry[1] = pending + (entry[1] or [])
            pending = []
    if pending:
        tail = _join(_as_lines(pending), tail)
    put_tail(result, tail)
    return result


def detach_tails(mapping):
    """Before reordering keys: return the full-line comments after each key as {next key: comments above it}."""
    above = {}
    if not isinstance(mapping, CommentedMap):
        return above
    keys = list(mapping)
    for key, following in zip(keys, keys[1:]):
        entry, slot = _key_tail_entry(mapping, key)
        if entry is mapping.ca.items.get(key):
            entry = mapping.ca.items[key] = list(entry)
        entry[slot], lines = split_comment(entry[slot])
        if lines is not None:
            above[following] = [as_above(lines)]
    return above


def attach_above(mapping, above):
    """Put comments from detach_tails above their keys."""
    for key, comments in above.items():
        if key in mapping:
            entry = list(mapping.ca.items.get(key) or [None, None, None, None])
            entry[1] = comments + (entry[1] or [])
            mapping.ca.items[key] = entry


def as_above(lines):
    """Full-line comments (from split_comment) as a comment above an entry."""
    text = lines.value[1:]
    if text.startswith("\n"):
        return CommentToken(text, CommentMark(0))  # Blank lines first: written as they are
    stripped = text.lstrip(" ")
    return CommentToken(stripped, CommentMark(len(text) - len(stripped)))


def _as_lines(tokens):
    """Comments above an entry back as full-line comments after the previous line."""
    text = "".join(t.value if t.value.startswith("\n") else " " * t.start_mark.column + t.value for t in tokens)
    return CommentToken("\n" + text, CommentMark(0))


def _join(lines, more):
    if more is None:
        return lines
    return CommentToken(lines.value + more.value[1:], CommentMark(0))


def like(original, items):
    """A list of rewritten items, one for each original item, with the original's comments."""
    return rebuild(original, list(enumerate(items)))


def append(sequence, value):
    """The list with value added at the end, before the comments that follow the list."""
    return rebuild(sequence, [*enumerate(sequence), (None, value)])


def _tail_entry(node):
    """The comment entry and slot after node's last line: its innermost last key or item."""
    if isinstance(node, CommentedMap) and len(node):
        return _key_tail_entry(node, list(node)[-1])
    if isinstance(node, CommentedSeq) and len(node):
        index = len(node) - 1
        if _commented(node, index):
            return _tail_entry(node[index])
        return node.ca.items.setdefault(index, [None, None, None, None]), 0
    return None, None


def _key_tail_entry(mapping, key):
    """The comment entry and slot after the last line of mapping[key]."""
    if _commented(mapping, key):
        return _tail_entry(mapping[key])
    return mapping.ca.items.setdefault(key, [None, None, None, None]), 2


def _commented(container, key):
    """Whether container[key] is a non-empty map or list; a plain one becomes a commented one."""
    value = container[key]
    if not isinstance(value, (dict, list)) or not value:
        return False
    if not isinstance(value, (CommentedMap, CommentedSeq)):
        container[key] = CommentedMap(value) if isinstance(value, dict) else CommentedSeq(value)
    return True


def split_comment(token):
    """(end-of-line part, full-line comments after it) of a comment token."""
    if token is None:
        return token, None
    eol, newline, rest = token.value.partition("\n")
    if not newline or not rest.strip():
        return token, None
    return (CommentToken(eol + newline, token.start_mark) if eol else None), CommentToken("\n" + rest, CommentMark(0))


def _add_lines(entry, slot, lines):
    if not entry or lines is None:
        return
    token = entry[slot]
    if token is None:
        entry[slot] = lines
    else:
        value = token.value if token.value.endswith("\n") else token.value + "\n"
        entry[slot] = CommentToken(value + lines.value[1:], token.start_mark)


def take_tail(node):
    """Remove the full-line comments after node's last line and return them (or None)."""
    entry, slot = _tail_entry(node)
    if not entry:
        return None
    entry[slot], lines = split_comment(entry[slot])
    return lines


def put_tail(node, lines):
    """Write full-line comments from take_tail after node's last line."""
    if lines is not None:
        _add_lines(*_tail_entry(node), lines)


def copy_comment(source, source_key, target, target_key):
    """Attach the comments of source[source_key] to target[target_key]."""
    if isinstance(source, CommentedMap) and isinstance(target, CommentedMap) and source_key in source.ca.items:
        target.ca.items[target_key] = list(source.ca.items[source_key])


def rename_key(mapping, old, new, value):
    """Replace mapping[old] with mapping[new] = value in the same place, with its comments."""
    if new != old and new in mapping:
        # The key already exists: it keeps its place and takes the new value, as before.
        del mapping[old]
        mapping[new] = value
        return
    if not isinstance(mapping, CommentedMap):
        del mapping[old]
        mapping[new] = value
        return
    position = list(mapping).index(old)
    comment = mapping.ca.items.pop(old, None)
    del mapping[old]
    mapping.insert(position, new, value)
    if comment is not None:
        mapping.ca.items[new] = comment


def remove_key(mapping, key):
    """Delete mapping[key]. Its full-line comments introduce the next key, so they stay."""
    if not isinstance(mapping, CommentedMap) or key not in mapping.ca.items:
        del mapping[key]
        return
    keys = list(mapping)
    position = keys.index(key)
    _, lines = split_comment(mapping.ca.items.pop(key)[2])
    del mapping[key]
    if lines is None:
        return
    if position > 0:
        _add_lines(*_key_tail_entry(mapping, keys[position - 1]), lines)
    elif len(mapping):
        text = lines.value[1:]
        column = len(text) - len(text.lstrip(" "))
        entry = mapping.ca.items.setdefault(next(iter(mapping)), [None, None, None, None])
        entry[1] = [CommentToken(text.lstrip(" "), CommentMark(column))] + (entry[1] or [])


def move_heading_comment(parent, key, child_key):
    """Move the full-line comments right under `key:` to just above parent[key][child_key].

    Use this after inserting a new first key into parent[key], so that the
    comments still introduce the key they were written for.
    """
    child = parent.get(key) if isinstance(parent, CommentedMap) else None
    entry = parent.ca.items.get(key) if child is not None else None
    if not entry or len(entry) < 4 or not entry[3] or not isinstance(child, CommentedMap) or child_key not in child:
        return
    slot = child.ca.items.setdefault(child_key, [None, None, None, None])
    slot[1] = list(entry[3]) + (slot[1] or [])
    entry[3] = None


def set_value(mapping, key, value):
    """Set mapping[key] = value, keeping its place and comments but not the old value's style.

    ruamel.yaml gives a plain string the style of the value it replaces, so a
    rewritten multiline condition would stay a `|` block.
    """
    if isinstance(mapping, CommentedMap) and key in mapping:
        super(CommentedMap, mapping).__setitem__(key, value)
    else:
        mapping[key] = value


def reindent(comment, start, delta, own_line=False):
    """A copy of a comment whose full lines indented `start` or more columns move by `delta`.

    `comment` is a CommentToken or a list of them. A token's first line is an
    end-of-line comment unless own_line is true. A list holds full-line comments.
    Lines indented less than `start` introduce an outer key, so they stay put.
    """
    if comment is None or not delta:
        return comment
    if isinstance(comment, list):
        return [reindent(token, start, delta, own_line=True) for token in comment]
    column = comment.start_mark.column
    if own_line and column >= start:
        column = max(0, column + delta)
    lines = comment.value.split("\n")
    for i in range(1, len(lines)):
        text = lines[i].lstrip(" ")
        indent = len(lines[i]) - len(text)
        if text.startswith("#") and indent >= start:
            lines[i] = " " * max(0, indent + delta) + text
    return CommentToken("\n".join(lines), CommentMark(column))


def shift_comments(node, start, delta):
    """Move the comments in node and its children by `delta` columns, as node moved."""
    if not isinstance(node, (CommentedMap, CommentedSeq)):
        return
    ca = node.ca
    for key, entry in list(ca.items.items()):
        ca.items[key] = [reindent(c, start, delta, own_line=isinstance(c, list)) for c in entry]
    if ca.comment:
        ca.comment = [reindent(c, start, delta, own_line=isinstance(c, list)) for c in ca.comment]
    if ca.end:
        ca.end = reindent(list(ca.end), start, delta)
    for value in (node.values() if isinstance(node, CommentedMap) else node):
        shift_comments(value, start, delta)


def drop_comments(node):
    """Remove the comments of node and its children, so that a copy does not repeat them."""
    if isinstance(node, (CommentedMap, CommentedSeq)):
        node.ca.items.clear()
        node.ca.comment = None
        node.ca.end = []
        for value in (node.values() if isinstance(node, CommentedMap) else node):
            drop_comments(value)
    return node


def add_last(mapping, key, value):
    """Add a key at the end of mapping, before the comments that end it."""
    lines = take_tail(mapping) if isinstance(mapping, CommentedMap) else None
    mapping[key] = value
    put_tail(mapping, lines)
