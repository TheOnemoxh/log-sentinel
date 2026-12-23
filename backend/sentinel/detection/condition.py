"""The Sigma condition language.

    condition := expr [ "|" aggregation ]
    expr      := term ("or" term)*
    term      := factor ("and" factor)*
    factor    := "not" factor | "(" expr ")" | quantifier | NAME
    quantifier:= ("1" | "any" | "all") "of" (PATTERN | "them")
    aggregation := "count(" [FIELD] ")" ["by" FIELD ("," FIELD)*] OP NUMBER

`count(field)` counts distinct values of `field` (Sigma semantics); `count()` counts events.
"""

import fnmatch
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass

from sentinel.detection.matchers import RuleError, Selection
from sentinel.events import Event

Predicate = Callable[[Event], bool]

MAX_CONDITION_LENGTH = 2000
MAX_DEPTH = 32  # nested parentheses and `not`s; deeper conditions are refused, not recursed

_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*.\-]+)")
_AGG = re.compile(
    r"^\s*count\(\s*(?P<field>[\w.]+)?\s*\)"
    r"(?:\s+by\s+(?P<by>[\w.]+(?:\s*,\s*[\w.]+)*))?"
    r"\s*(?P<op>>=|<=|==|=|>|<)\s*(?P<n>\d+)\s*$"
)
_OPS: dict[str, Callable[[int, int], bool]] = {
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
    "=": lambda a, b: a == b,
    "==": lambda a, b: a == b,
}


@dataclass(frozen=True, slots=True)
class Aggregation:
    distinct_field: str | None
    group_by: tuple[str, ...]
    op: str
    threshold: int

    def satisfied(self, value: int) -> bool:
        return _OPS[self.op](value, self.threshold)


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise RuleError(f"cannot parse condition near {text[pos:]!r}")
        tokens.append(m.group(1))
        pos = m.end()
        while pos < len(text) and text[pos].isspace():
            pos += 1
    return tokens


class _Parser:
    def __init__(self, tokens: list[str], selections: Mapping[str, Selection]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.depth = 0
        self.selections = selections

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        tok = self.peek()
        if tok is None:
            raise RuleError("unexpected end of condition")
        self.pos += 1
        return tok

    def parse(self) -> Predicate:
        pred = self.expr()
        if self.peek() is not None:
            raise RuleError(f"unexpected token {self.peek()!r} in condition")
        return pred

    def expr(self) -> Predicate:
        parts = [self.term()]
        while (tok := self.peek()) is not None and tok.lower() == "or":
            self.take()
            parts.append(self.term())
        if len(parts) == 1:
            return parts[0]
        return lambda e: any(p(e) for p in parts)

    def term(self) -> Predicate:
        parts = [self.factor()]
        while (tok := self.peek()) is not None and tok.lower() == "and":
            self.take()
            parts.append(self.factor())
        if len(parts) == 1:
            return parts[0]
        return lambda e: all(p(e) for p in parts)

    def nested[T](self, parse: Callable[[], T]) -> T:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise RuleError(f"condition is nested more than {MAX_DEPTH} levels deep")
        try:
            return parse()
        finally:
            self.depth -= 1

    def factor(self) -> Predicate:
        tok = self.take()
        low = tok.lower()
        if low == "not":
            inner = self.nested(self.factor)
            return lambda e: not inner(e)
        if tok == "(":
            inner = self.nested(self.expr)
            if self.take() != ")":
                raise RuleError("missing closing parenthesis in condition")
            return inner
        if low in ("1", "any", "all") and (nxt := self.peek()) is not None and nxt.lower() == "of":
            self.take()
            target = self.take()
            names = (
                [n for n in self.selections if not n.startswith("_")]
                if target.lower() == "them"
                else [n for n in self.selections if fnmatch.fnmatchcase(n, target)]
            )
            if not names:
                raise RuleError(f"'{tok} of {target}' matches no selection")
            preds = [self.selections[n] for n in names]
            if low == "all":
                return lambda e: all(p(e) for p in preds)
            return lambda e: any(p(e) for p in preds)
        if tok in self.selections:
            return self.selections[tok]
        raise RuleError(f"condition references unknown selection {tok!r}")


def compile_condition(
    condition: str, selections: Mapping[str, Selection]
) -> tuple[Predicate, Aggregation | None]:
    if len(condition) > MAX_CONDITION_LENGTH:
        raise RuleError(f"condition is longer than {MAX_CONDITION_LENGTH} characters")
    expr_text, sep, agg_text = condition.partition("|")
    predicate = _Parser(_tokenize(expr_text), selections).parse()
    if not sep:
        return predicate, None
    m = _AGG.match(agg_text)
    if not m:
        raise RuleError(f"unsupported aggregation {agg_text.strip()!r}")
    by = tuple(f.strip() for f in m["by"].split(",")) if m["by"] else ()
    return predicate, Aggregation(
        distinct_field=m["field"], group_by=by, op=m["op"], threshold=int(m["n"])
    )
