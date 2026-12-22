"""Replace detected secret values in the tool result that Claude Code hands to
the model.

Standard library only. The replacement is a copy of the hook payload's
``tool_response`` (same type and shape: a string stays a string, an object an
object, a list a list) in which each detected value, in every string, became a
marker that names its label. Claude Code uses a hook's ``updatedToolOutput``
in place of the original, so the model reads the copy and the copy is what is
saved.

Which strings are reached is decided by :func:`detectors.map_strings`: the
same traversal that produced the text that was scanned (a character budget
shared by all strings, a nesting depth limit, the skipped field names). A
string that starts after the budget is spent, a string nested too deep, a
skipped field, a dictionary key and anything that is not a string are copied
as they are. Inside a string that is reached, every occurrence of a detected
value is replaced, by the rules of :class:`redact.LiteralScanner` (a value
under 8 characters is left, a letters-only value inside a longer word is
left, the forms a value takes inside JSON text are replaced as well).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import detectors as det
from .redact import LiteralScanner, OutOfTime

__all__ = ["Replacement", "marker", "replace_output"]


def marker(label: str) -> str:
    """The text that stands in for a value with this (already cleaned) label."""
    return f"[REDACTED:{label}]"


@dataclass
class Replacement:
    """The replaced copy of a tool result, and what was done to make it."""

    tree: Any = None
    occurrences: int = 0
    left_in_words: int = 0  # letters-only occurrences left because they sit inside a longer word
    values: set[str] = field(default_factory=set)  # values replaced at least once
    by_label: dict[str, int] = field(default_factory=dict)  # label -> occurrences replaced
    complete: bool = True  # False when the time budget ran out before every string was checked
    unread: list[str] = field(default_factory=list)  # limits (as phrases) that left part of the result unread


def replace_output(response: Any, scanner: LiteralScanner, *, deadline: float | None = None) -> Replacement:
    """A :class:`Replacement` for ``response``. ``scanner`` finds the detected
    values. Strings not reached before ``deadline`` are copied as they are and
    ``complete`` is False."""
    out = Replacement()

    def _leaf(text: str, _within: int) -> str:
        if not out.complete:
            return text
        data = text.encode("utf-8", "surrogatepass")
        try:
            spans, left = scanner.scan(data, deadline=deadline)
        except OutOfTime:
            out.complete = False
            return text
        out.left_in_words += left
        if not spans:
            return text
        pieces: list[bytes] = []
        cursor = 0
        for start, end, index in spans:
            entry = scanner.entries[index]
            pieces.append(data[cursor:start])
            pieces.append(marker(entry.label).encode("ascii", "replace"))
            cursor = end
            out.occurrences += 1
            out.values.add(entry.value)
            out.by_label[entry.label] = out.by_label.get(entry.label, 0) + 1
        pieces.append(data[cursor:])
        return b"".join(pieces).decode("utf-8", "surrogatepass")

    # Keys count against the character budget exactly as they did when the text
    # was extracted for scanning, so the same strings are reached.
    skipped: list[str] = []
    out.tree = det.map_strings(response, _leaf, key_fn=lambda _key, _within: None, unread=skipped)
    out.unread = sorted(set(skipped))
    return out
