"""Field matching with Sigma value modifiers.

Supported modifiers: contains, startswith, endswith, re, cidr, all, gt, gte, lt, lte, exists.
String comparison is case-insensitive (as in Sigma) except for `re`. Plain values may use
the `*` and `?` wildcards.
"""

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from sentinel.events import Event

SUPPORTED_MODIFIERS = frozenset(
    {"contains", "startswith", "endswith", "re", "cidr", "all", "gt", "gte", "lt", "lte", "exists"}
)
_NUMERIC: dict[str, Callable[[float, float], bool]] = {
    "gt": lambda a, b: a > b,
    "gte": lambda a, b: a >= b,
    "lt": lambda a, b: a < b,
    "lte": lambda a, b: a <= b,
}


class RuleError(ValueError):
    """A rule file is malformed or uses an unsupported feature."""


MAX_PATTERN_LENGTH = 512
MAX_MATCH_TEXT = 8192  # `re` only looks at the first 8 KB of a value (a log line's maximum)
# A quantified group that itself contains a quantifier, e.g. (a+)+ or (\w*)*: the classic
# shape of catastrophic backtracking. Python's re has no timeout, so such patterns are
# refused. Bounded repeats such as {0,8} are allowed.
_NESTED_QUANTIFIER = re.compile(r"\((?:[^()\\]|\\.)*[+*}](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d*,\})")


@lru_cache(maxsize=4096)
def _wildcard(pattern: str) -> re.Pattern[str]:
    out = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
        i += 1
    return re.compile("".join(out), re.IGNORECASE | re.DOTALL)


@lru_cache(maxsize=1024)
def _network(cidr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    return ipaddress.ip_network(cidr, strict=False)


def _as_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _value_matcher(modifiers: tuple[str, ...], expected: Any) -> Callable[[Any], bool]:
    mods = [m for m in modifiers if m != "all"]
    if len(mods) > 1:
        raise RuleError(f"only one value modifier is supported, got {mods}")
    mod = mods[0] if mods else None

    if mod == "exists":
        want = bool(expected)
        return lambda actual: (actual is not None) is want
    if mod in _NUMERIC:
        try:
            bound = float(expected)
        except (TypeError, ValueError) as exc:
            raise RuleError(f"{mod} needs a number, got {expected!r}") from exc
        op = _NUMERIC[mod]

        def numeric(actual: Any) -> bool:
            try:
                return bool(op(float(actual), bound))
            except (TypeError, ValueError):
                return False

        return numeric
    if mod == "cidr":
        try:
            net = _network(str(expected))
        except ValueError as exc:
            raise RuleError(f"invalid CIDR {expected!r}") from exc

        def in_cidr(actual: Any) -> bool:
            try:
                return ipaddress.ip_address(str(actual)) in net
            except ValueError:
                return False

        return in_cidr
    if mod == "re":
        source = str(expected)
        if len(source) > MAX_PATTERN_LENGTH:
            raise RuleError(f"regular expression longer than {MAX_PATTERN_LENGTH} characters")
        if _NESTED_QUANTIFIER.search(source):
            raise RuleError(f"nested quantifiers in {source!r} can backtrack catastrophically")
        try:
            pattern = re.compile(source)
        except re.error as exc:
            raise RuleError(f"invalid regular expression {expected!r}: {exc}") from exc
        return lambda actual: pattern.search(_as_text(actual)[:MAX_MATCH_TEXT]) is not None

    if expected is None:
        return lambda actual: actual is None
    if isinstance(expected, bool | int | float) and mod is None:
        return lambda actual: actual == expected or _as_text(actual).lower() == _as_text(expected)

    text = str(expected)
    if mod == "contains":
        text = f"*{text}*"
    elif mod == "startswith":
        text = f"{text}*"
    elif mod == "endswith":
        text = f"*{text}"
    elif mod is not None:
        raise RuleError(f"unsupported modifier {mod!r}")
    pattern = _wildcard(text)
    return lambda actual: actual is not None and pattern.fullmatch(_as_text(actual)) is not None


@dataclass(frozen=True, slots=True)
class FieldMatcher:
    field: str
    match_all: bool
    checks: tuple[Callable[[Any], bool], ...]

    def __call__(self, event: Event) -> bool:
        actual = event.get(self.field)
        values = actual if isinstance(actual, list) else [actual]
        hits = (any(check(v) for v in values) for check in self.checks)
        return all(hits) if self.match_all else any(hits)


def build_field_matcher(key: str, expected: Any) -> FieldMatcher:
    field, *modifiers = key.split("|")
    if not field:
        raise RuleError(f"empty field name in {key!r}")
    unknown = set(modifiers) - SUPPORTED_MODIFIERS
    if unknown:
        raise RuleError(f"unsupported modifier(s) {sorted(unknown)} in {key!r}")
    values = expected if isinstance(expected, list) else [expected]
    if not values:
        raise RuleError(f"empty value list for {key!r}")
    mods = tuple(modifiers)
    return FieldMatcher(
        field=field,
        match_all="all" in mods,
        checks=tuple(_value_matcher(mods, v) for v in values),
    )


@dataclass(frozen=True, slots=True)
class Selection:
    """A named detection item: OR over alternatives, each an AND of field matchers."""

    name: str
    alternatives: tuple[tuple[FieldMatcher, ...], ...]

    def __call__(self, event: Event) -> bool:
        return any(all(m(event) for m in alt) for alt in self.alternatives)


def build_selection(name: str, body: Any) -> Selection:
    if isinstance(body, dict):
        alternatives = [body]
    elif isinstance(body, list) and body and all(isinstance(x, dict) for x in body):
        alternatives = body
    elif isinstance(body, list) and body and all(isinstance(x, str | int) for x in body):
        # Keyword list: any keyword anywhere in the raw message.
        alternatives = [{"message|contains": [str(x) for x in body]}]
    else:
        raise RuleError(f"selection {name!r} must be a map, a list of maps or a keyword list")
    built = []
    for alt in alternatives:
        if not alt:
            raise RuleError(f"selection {name!r} has an empty map")
        built.append(tuple(build_field_matcher(k, v) for k, v in alt.items()))
    return Selection(name=name, alternatives=tuple(built))
