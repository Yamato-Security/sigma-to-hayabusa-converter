"""Translate Sysmon registry value predicates to native Windows Security 4657."""

import re
from copy import deepcopy
from itertools import product
from math import prod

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
    converted = []
    for branch in _compact([_conjunction(terms) for terms in product(*groups)]):
        if reserved.intersection(branch):
            raise ValueError("Conflicting native and Sysmon registry fields in Security 4657")
        # Each alternative is transformed in place by the ordinary mapper.
        option = deepcopy(common)
        option.update(branch)
        converted.append(option)
    return converted


def convert_registry_selector(selector, field_map):
    """Preserve named selectors, OR lists of maps and negated filters."""
    if isinstance(selector, dict):
        options = _convert_map(selector, field_map)
        return options[0] if len(options) == 1 else options
    if isinstance(selector, list) and all(isinstance(item, dict) for item in selector):
        return [branch for item in selector for branch in _convert_map(item, field_map)]
    return selector
