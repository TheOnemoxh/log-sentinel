"""A small search language for the event explorer, compiled to parameterized SQL.

    src_ip:203.0.113.0/24 AND action:ssh_login AND NOT outcome:success
    http.status:>=400 http.user_agent:*sqlmap*        (adjacent terms are ANDed)
    "Failed password"                                   (free text searches the raw message)

Values are always bound parameters; field names are validated, so input never reaches SQL text.
"""

import ipaddress
import re
from typing import Any

from sqlalchemy import Float, String, and_, case, cast, not_, or_, true
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.sql.elements import ColumnElement

from sentinel.models import EventRecord

_TOKEN = re.compile(r'\s*(\(|\)|"(?:[^"\\]|\\.)*"|[^\s()"]+(?:"(?:[^"\\]|\\.)*")?)')
_FIELD = re.compile(r"^[a-zA-Z_][\w.]{0,63}$")
_COLUMNS: dict[str, Any] = {
    "source": EventRecord.source,
    "host": EventRecord.host,
    "category": EventRecord.category,
    "action": EventRecord.action,
    "outcome": EventRecord.outcome,
    "user": EventRecord.user,
    "message": EventRecord.message,
}
_CMP = re.compile(r"^(>=|<=|>|<)(-?\d+(?:\.\d+)?)$")
_NUMBER_SQL = r"^-?\d+(\.\d+)?$"
MAX_DEPTH = 32


class SearchError(ValueError):
    pass


def _unquote(text: str) -> str:
    if len(text) >= 2 and text[0] == text[-1] == '"':
        return re.sub(r"\\(.)", r"\1", text[1:-1])
    return text


def _like(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return escaped.replace("*", "%")


def _term(token: str) -> ColumnElement[bool]:
    field, sep, raw = token.partition(":")
    if not sep or not field or token.startswith('"'):
        text = _unquote(token)
        return EventRecord.message.ilike(f"%{_like(text)}%", escape="\\")
    if not _FIELD.match(field):
        raise SearchError(f"invalid field name {field!r}")
    value = _unquote(raw)
    if field == "src_ip":
        try:
            if "/" in value:
                net = ipaddress.ip_network(value, strict=False)
                return EventRecord.src_ip.op("<<=")(cast(str(net), INET))
            return EventRecord.src_ip == cast(str(ipaddress.ip_address(value)), INET)
        except ValueError as exc:
            raise SearchError(f"invalid address {value!r}") from exc
    column: Any = _COLUMNS.get(field)
    if column is None:
        column = EventRecord.fields[field].astext
    if m := _CMP.match(value):
        if field in _COLUMNS:
            raise SearchError(
                f"{field} is text; numeric comparisons work on fields such as http.status"
            )
        op, number = m.groups()
        # Cast only values that look numeric: one non-numeric row must not abort the query.
        num = case((column.op("~")(_NUMBER_SQL), cast(column, Float)), else_=None)
        bound = float(number)
        return {">": num > bound, ">=": num >= bound, "<": num < bound, "<=": num <= bound}[op]
    if "*" in value:
        return cast(column, String).ilike(_like(value), escape="\\")
    result: ColumnElement[bool] = column == value
    return result


class _Parser:
    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.depth = 0

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        tok = self.peek()
        if tok is None:
            raise SearchError("unexpected end of query")
        self.pos += 1
        return tok

    def expr(self) -> ColumnElement[bool]:
        parts = [self.conj()]
        while self.peek() == "OR":
            self.take()
            parts.append(self.conj())
        return parts[0] if len(parts) == 1 else or_(*parts)

    def conj(self) -> ColumnElement[bool]:
        parts = [self.unary()]
        while (tok := self.peek()) is not None and tok not in ("OR", ")"):
            if tok == "AND":
                self.take()
            parts.append(self.unary())
        return parts[0] if len(parts) == 1 else and_(*parts)

    def unary(self) -> ColumnElement[bool]:
        tok = self.take()
        if tok in ("NOT", "("):
            self.depth += 1
            if self.depth > MAX_DEPTH:
                raise SearchError(f"query is nested more than {MAX_DEPTH} levels deep")
            try:
                if tok == "NOT":
                    return not_(self.unary())
                inner = self.expr()
                if self.take() != ")":
                    raise SearchError("missing closing parenthesis")
                return inner
            finally:
                self.depth -= 1
        if tok in ("AND", "OR", ")"):
            raise SearchError(f"unexpected {tok!r}")
        return _term(tok)


def compile_query(query: str) -> ColumnElement[bool]:
    query = query.strip()
    if not query:
        return true()
    if len(query) > 1000:
        raise SearchError("query too long")
    tokens: list[str] = []
    pos = 0
    while pos < len(query):
        m = _TOKEN.match(query, pos)
        if not m:
            raise SearchError(f"cannot parse query near {query[pos:]!r}")
        tokens.append(m.group(1))
        pos = m.end()
        while pos < len(query) and query[pos].isspace():
            pos += 1
    parser = _Parser(tokens)
    result = parser.expr()
    if parser.peek() is not None:
        raise SearchError(f"unexpected {parser.peek()!r}")
    return result
