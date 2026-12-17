"""Turn raw log lines into normalized `Event`s."""

from sentinel.parsers.registry import SOURCE_TYPES, parse_line

__all__ = ["SOURCE_TYPES", "parse_line"]
