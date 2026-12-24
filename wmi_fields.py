"""Translate Sysmon consumer destinations to WMI-Activity 5861 predicates."""

import base64
import re

from ruamel.yaml.comments import CommentedMap

from yaml_comments import copy_comment, like, restyle

# PossibleCause contains MOF text for both the filter and its bound consumer.
# Skip whole strings (including escaped quotes) to avoid matching a property
# inside a query or name. Do not depend on the localized text between instances.
_CHAR = r'(?:[^"\\]|\\.)'
_STRING = rf'"{_CHAR}*"'
# Each binding contains one consumer and may have a preceding filter.
# Consume complete properties, including the numeric CreatorSID array.
_VALUE = rf'(?:{_STRING}|\{{[^"{{}}]*\}}|[^";{{}}])*'
_PROPERTIES = rf'(?:\w+\s*={_VALUE};\s*)*'
_BODY = rf'\s*\{{\s*{_PROPERTIES}'
_ACTION = (
    r'(?is)^[^"{}]*?'
    rf'(?:\binstance\s+of\s+__EventFilter{_BODY}\}}\s*;[^"{{}}]*?)?'
    rf'\binstance\s+of\s+(?:CommandLineEventConsumer{_BODY}CommandLineTemplate'
    rf'|ActiveScriptEventConsumer{_BODY}ScriptText)\s*=\s*"'
)
_END = rf'"\s*;\s*{_PROPERTIES}\}}\s*;\s*$'

# No standalone field on a 5861 binding. Leaving an exclusion on an absent
# field in place can also silently broaden a detection.
_SYSMON_ONLY = {
    "EventNamespace", "Query", "Name", "Type", "Filter", "Consumer",
    "Operation", "EventType", "User", "RuleName", "UtcTime",
}


def _offsets(value):
    """Keep only the Base64 characters determined by the indicator's own bits."""
    data = value.encode("utf-8")
    for offset in (0, 1, 2):
        raw = bytes(offset) + data
        # Round the first 6-bit group up and the last one down.
        start, end = (8 * offset + 5) // 6, 8 * len(raw) // 6
        part = base64.b64encode(raw).decode("ascii")[start:end]
        if not part:
            raise ValueError("Base64 indicator is too short for all three offsets")
        yield part


def _indicator(value, modifiers):
    if not isinstance(value, str) or not value or "*" in value or "?" in value:
        raise ValueError("Destination requires non-empty literal strings")
    if "base64offset" in modifiers:
        # Base64 is case-sensitive even though MOF identifiers are not.
        return "(?-i:" + "|".join(re.escape(s) for s in _offsets(value)) + ")"
    # A double quote or backslash in the action is escaped in the MOF string.
    literal = value.replace("\\", "\\\\").replace('"', '\\"')
    pattern = re.escape(literal).replace(r"\ ", " ")
    return "(?-i:" + pattern + ")" if "cased" in modifiers else pattern


def _destination(key, value):
    mods = key.split("|")[1:]
    comparison = [m for m in mods if m not in ("all", "cased")]
    if len(set(mods)) != len(mods) or comparison not in (
        [], ["contains"], ["startswith"], ["endswith"], ["base64offset", "contains"]
    ):
        raise ValueError(f"Unsupported consumer predicate {key}")
    values = value if isinstance(value, list) else [value]
    if not values:
        raise ValueError("Empty Destination list")
    terms = [_indicator(v, mods) for v in values]
    if "all" not in mods and len(terms) > 1:
        terms = ["(?:" + "|".join(terms) + ")"]
    left = _CHAR + "*" if "contains" in mods or "endswith" in mods else ""
    right = _CHAR + "*" if "contains" in mods or "startswith" in mods else ""
    regexes = [_ACTION + left + term + right + _END for term in terms]
    # Hayabusa treats the modifier immediately after |re as a regex flag.
    if len(regexes) > 1:
        return "|all|re", regexes
    return "|re", regexes[0]


def convert_wmi_selector(selector, field_map):
    """Preserve AND within a map and OR across maps, including exclusions."""
    if isinstance(selector, list):
        return like(selector, [convert_wmi_selector(item, field_map) for item in selector])
    if not isinstance(selector, dict):
        return selector
    result = CommentedMap()
    for original_key, value in selector.items():
        key = original_key
        field, *mods = key.split("|")
        if field in _SYSMON_ONLY:
            raise ValueError(f"{field} has no directly comparable field in 5861")
        if set(mods) & {"fieldref", "equalsfield", "startswithfield", "endswithfield"}:
            refs = value if isinstance(value, list) else [value]
            if any(not isinstance(v, str) or v == "Destination" or v in _SYSMON_ONLY for v in refs):
                raise ValueError(f"Cannot compare a field reference inside a WMI binding: {key}")
        if field == "Destination":
            original = value
            suffix, value = _destination(key, value)
            key = field_map[field] + suffix
            # Each regex keeps the quotes of the value it came from.
            if isinstance(value, list):
                value = like(original, [restyle(o, v) for o, v in zip(original, value)])
            else:
                value = restyle(original[0] if isinstance(original, list) else original, value)
        if key in result:
            raise ValueError(f"Conflicting WMI binding predicates for {key}")
        result[key] = value
        copy_comment(selector, original_key, result, key)
    return result
