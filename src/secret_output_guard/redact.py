"""Find literal secret values in text and in session files, and overwrite the
files' copies in place.

Standard library only: this module is loaded by the hook on every tool call.

Three independent pieces:

* :class:`LiteralScanner` — finds values (as they are and in the forms they
  take inside JSON text) in bytes, by the rules below. The hook uses it both
  to replace values in the tool result and to overwrite them on disk.
* :func:`overwrite_literals` — given ``{value: label}`` and a list of files,
  overwrites every occurrence of every value in each file, in place, with a
  filler of exactly the same length.
* :func:`transcript_targets` — given the ``transcript_path`` from a Claude
  Code hook payload, works out which files on disk might hold a copy of the
  output: the session transcript itself, plus any co-located subagent
  transcripts and saved tool-result files. Claude Code lays these out as
  ``<session>.jsonl`` (the main transcript) and
  ``<session>/subagents/agent-*.jsonl`` + ``<session>/tool-results/*.txt``
  next to it. Only an absolute ``.jsonl`` path is accepted (any folder: the
  path comes from the hook payload and is trusted to name a transcript), and
  every file it returns resolves (symbolic links followed) to a place inside
  that layout.

What an overwrite does, in order:

1. Opens the file for reading and writing without following a link (the path
   was resolved by :func:`transcript_targets` first). A file that cannot be
   opened for writing is reported as ``unwritable``.
2. Reads it in windows that end at a line break (lines split on LF only; a
   window is as long as the line limit), so memory use is bounded by the
   line limit. A line longer than ``MAX_LINE_BYTES`` bytes, counting its line
   break, is left as it is and reported as ``line_too_long``.
3. For each occurrence, reads the span again right before writing and writes
   only if it still holds the expected bytes (otherwise the span is skipped;
   it is counted as ``changed_while_writing`` unless it already holds the
   filler, which another hook put there). The filler has the same byte
   length, is ASCII, and holds no quote, backslash or control character, so
   the length of the file never changes: a program that appends, a program
   that holds the file open, another name for the same file, and the file's
   permission bits and owner are all unaffected.
4. In a ``*.jsonl`` file, an occurrence that begins right after an odd run of
   backslashes is part of an escape and does not count, and a line that was
   valid JSON and would stop being valid after the change is left as it is
   and reported as ``would_corrupt_line``; this is decided for the whole line
   before any byte of it is written.
5. After a pass that wrote, searches the open file once more for every search
   string (after a pass that wrote nothing, that pass is the search). What
   that search finds is what the report says is still there. If the path
   now names another file (a program replaced it), the pass runs again on the
   new file, a few times at most; then it is reported as ``path_changed``.

Every outcome other than a full overwrite is recorded in
``OverwriteResult.skipped`` under one of the ``SKIP_*`` reasons, so a caller
can say what was NOT overwritten. A literal shorter than ``MIN_REDACT_CHARS``
characters is never searched for: replacing a short string would also replace
ordinary words that contain it. A literal made only of ASCII letters counts
only where it is not part of a longer run of letters (a JSON escape such as
``\\n`` in front of it does not count as a letter); occurrences left in place
for that reason are counted in ``left_in_words``. Any other literal counts
wherever it occurs (plain substring match). A search string that holds a line
break is never matched.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
import errno
import json
import os
from pathlib import Path
import re
import stat
import time

__all__ = [
    "MAX_LINE_BYTES",
    "MIN_REDACT_CHARS",
    "SKIP_REASONS",
    "LiteralScanner",
    "OutOfTime",
    "OverwriteResult",
    "filler",
    "overwrite_literals",
    "search_forms",
    "transcript_targets",
]

MIN_REDACT_CHARS = 8
MAX_LINE_BYTES = 16 * 1024 * 1024

SKIP_UNWRITABLE = "unwritable"
SKIP_LINE_TOO_LONG = "line_too_long"
SKIP_WOULD_CORRUPT = "would_corrupt_line"
SKIP_CHANGED = "changed_while_writing"
SKIP_PATH_CHANGED = "path_changed"
SKIP_TIME_BUDGET = "time_budget"
SKIP_IO_ERROR = "io_error"
SKIP_INTERNAL = "internal_error"
SKIP_REASONS: tuple[str, ...] = (
    SKIP_UNWRITABLE,
    SKIP_LINE_TOO_LONG,
    SKIP_WOULD_CORRUPT,
    SKIP_CHANGED,
    SKIP_PATH_CHANGED,
    SKIP_TIME_BUDGET,
    SKIP_IO_ERROR,
    SKIP_INTERNAL,
)

_PATH_ATTEMPTS = 3
_ESCAPE_LEVELS = 3  # a value inside JSON text inside JSON text inside JSON text
_CLOCK_CHECK_OCCURRENCES = 4096
_OPEN_FLAGS = getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)


class OutOfTime(Exception):
    """The caller's time budget ran out."""


def _check_clock(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() > deadline:
        raise OutOfTime


# ---------------------------------------------------------------------------
# What to search for
# ---------------------------------------------------------------------------
def search_forms(value: str) -> list[str]:
    """The strings to search for to find ``value``: the value itself, then the
    forms it takes inside JSON text that is nested up to three deep. Each
    level of nesting escapes quotes, backslashes and control characters, and
    some JSON writers also escape ``/`` as ``\\/`` or write non-ASCII
    characters as ``\\uXXXX``, so both spellings of each level are included.
    A plain value (letters and digits) has just one form."""
    forms = {value: None}  # a dictionary keeps the order and drops repeats
    for ascii_only in (False, True):
        level = {value}
        for _ in range(_ESCAPE_LEVELS):
            escaped: set[str] = set()
            for form in level:
                text = json.dumps(form, ensure_ascii=ascii_only)[1:-1]
                escaped.add(text)
                escaped.add(text.replace("/", "\\/"))
            forms.update(dict.fromkeys(sorted(escaped)))
            level = escaped
    return list(forms)


def filler(length: int) -> bytes:
    """The text that overwrites an occurrence ``length`` bytes long: ASCII,
    no quote, backslash or control character, and exactly ``length`` bytes
    (``[REDACTED``, asterisks, ``]`` from 10 bytes on; all asterisks below)."""
    if length < 10:
        return b"*" * length
    return b"[REDACTED" + b"*" * (length - 10) + b"]"


# ---------------------------------------------------------------------------
# Deciding what counts as an occurrence (bytes)
# ---------------------------------------------------------------------------
_U_ESCAPE = re.compile(rb"\\u([0-9a-fA-F]{4})")


def _is_letter(byte: int) -> bool:
    return 65 <= byte <= 90 or 97 <= byte <= 122


def _is_letter_code(code: int) -> bool:
    return 0x41 <= code <= 0x5A or 0x61 <= code <= 0x7A


def _odd_backslashes_end_at(buf: bytes, index: int) -> bool:
    """True when an odd number of consecutive backslashes ends at
    ``buf[index]`` (so the last one starts an escape and is not itself
    escaped)."""
    count = 0
    while index >= 0 and buf[index] == 0x5C:
        count += 1
        index -= 1
    return count % 2 == 1


def _u_escape_before(buf: bytes, start: int) -> int | None:
    """The code point of a ``\\uXXXX`` escape that ends just before
    ``buf[start]``, or None when none does."""
    if start < 6:
        return None
    match = _U_ESCAPE.fullmatch(buf, start - 6, start)
    if match is None or not _odd_backslashes_end_at(buf, start - 6):
        return None
    return int(match.group(1), 16)


def _u_escape_at(buf: bytes, index: int) -> int | None:
    """The code point of a ``\\uXXXX`` escape that begins at ``buf[index]``."""
    match = _U_ESCAPE.match(buf, index)
    return int(match.group(1), 16) if match else None


def _json_escape_ends_before(buf: bytes, start: int) -> bool:
    """True when the bytes just before ``buf[start]`` end a JSON string escape
    that does not stand for an ASCII letter: ``\\n``, ``\\t``, ``\\r``,
    ``\\b``, ``\\f`` or ``\\uXXXX``. (``\\"``, ``\\\\`` and ``\\/`` end in a
    character that is not a letter, so they need no special case.)"""
    if start < 2:
        return False
    if buf[start - 1] in b"ntrbf" and buf[start - 2] == 0x5C:
        return _odd_backslashes_end_at(buf, start - 2)
    code = _u_escape_before(buf, start)
    return code is not None and not _is_letter_code(code)


def _whole_word(buf: bytes, start: int, end: int) -> bool:
    """True when ``buf[start:end]`` is not glued to a letter on either side. A
    letter that is the last character of a JSON escape such as ``\\n`` is part
    of the escape, not a letter, and an escape written ``\\uXXXX`` counts as the
    character it stands for (in every file kind: a saved tool result can hold
    JSON text too)."""
    if end < len(buf):
        if _is_letter(buf[end]):
            return False
        after = _u_escape_at(buf, end)
        if after is not None and _is_letter_code(after):
            return False
    if start > 0 and _is_letter(buf[start - 1]):
        return _json_escape_ends_before(buf, start)
    before = _u_escape_before(buf, start)
    return before is None or not _is_letter_code(before)


_CORE_BREAKS = re.compile(r'[\x00-\x1f"\\/]|[^\x00-\x7f]')  # what escaping a value changes
_MIN_CORE_CHARS = 6


def _core(value: str) -> bytes | None:
    """The longest stretch of ``value`` that no JSON escaping changes, when it
    is long enough to be worth searching for first: it occurs in every form of
    the value, so a buffer without it holds no form of the value."""
    longest = max(_CORE_BREAKS.split(value), key=len)
    return longest.encode("ascii") if len(longest) >= _MIN_CORE_CHARS else None


@dataclass(frozen=True)
class _Entry:
    encoded: bytes
    value: str
    label: str
    letters_only: bool


class LiteralScanner:
    """Finds secret values, in the forms of :func:`search_forms`, in bytes.
    ``secrets`` is ``{value: label}``, most important first. Values shorter
    than ``MIN_REDACT_CHARS`` are ignored, and so is a search string that
    holds a line break. A search string made only of ASCII letters counts only
    where it is a whole word (see :func:`_whole_word`); the others count
    wherever they occur. Where matches overlap, the leftmost wins and, at the
    same start, the longest. ``entries[i]`` describes the search string that
    a span's third item ``i`` refers to."""

    def __init__(self, secrets: Mapping[str, str]) -> None:
        entries: list[_Entry] = []
        groups: list[tuple[bytes | None, range]] = []
        known: set[str] = set()
        for value, label in secrets.items():
            if len(value) < MIN_REDACT_CHARS:
                continue
            first = len(entries)
            for form in search_forms(value):
                encoded = form.encode("utf-8", "surrogatepass")
                if form in known or b"\n" in encoded:
                    continue
                known.add(form)
                entries.append(_Entry(encoded, value, label, form.isascii() and form.isalpha()))
            if len(entries) > first:
                many = len(entries) - first > 1
                groups.append((_core(value) if many else None, range(first, len(entries))))
        self.entries = tuple(entries)
        self._groups = tuple(groups)

    def __bool__(self) -> bool:
        return bool(self.entries)

    def scan(
        self, buf: bytes, *, jsonl: bool = False, deadline: float | None = None
    ) -> tuple[list[tuple[int, int, int]], int]:
        """``(spans, left_in_words)`` for ``buf``: ``spans`` is ``[(start, end,
        entry index), ...]`` in order, without overlaps; ``left_in_words``
        counts letters-only occurrences skipped because they sit inside a
        longer run of letters. With ``jsonl``, an occurrence that begins right
        after an odd run of backslashes is part of an escape and is not
        counted. Raises :class:`OutOfTime` when ``deadline`` passes; the clock
        is read before each search string and every few thousand
        occurrences."""
        found: list[tuple[int, int, int]] = []
        skipped = 0
        for core, indexes in self._groups:
            _check_clock(deadline)
            if core is not None and buf.find(core) < 0:
                continue  # none of this value's forms is here
            for index in indexes:
                entry = self.entries[index]
                width = len(entry.encoded)
                position = buf.find(entry.encoded)
                seen = 0
                while position >= 0:
                    end = position + width
                    if jsonl and position > 0 and _odd_backslashes_end_at(buf, position - 1):
                        pass
                    elif entry.letters_only and not _whole_word(buf, position, end):
                        skipped += 1
                    else:
                        found.append((position, end, index))
                    seen += 1
                    if seen % _CLOCK_CHECK_OCCURRENCES == 0:
                        _check_clock(deadline)
                    position = buf.find(entry.encoded, end)
        found.sort(key=lambda span: (span[0], span[0] - span[1]))
        spans: list[tuple[int, int, int]] = []
        last_end = 0
        for start, end, index in found:
            if start >= last_end:
                spans.append((start, end, index))
                last_end = end
        return spans, skipped


# ---------------------------------------------------------------------------
# Overwriting files in place
# ---------------------------------------------------------------------------
@dataclass
class OverwriteResult:
    """Outcome of one :func:`overwrite_literals` call. Holds paths and counts,
    never a value."""

    scanned: int = 0  # files examined
    files_overwritten: int = 0
    occurrences_overwritten: int = 0
    remaining: int = 0  # occurrences the final search still found (they should have been overwritten)
    left_in_words: int = 0  # letters-only occurrences the final search found inside a longer word
    skipped: dict[str, list[str]] = field(default_factory=dict)  # SKIP_* reason -> paths

    def skipped_counts(self) -> dict[str, int]:
        return {reason: len(paths) for reason, paths in self.skipped.items()}


@dataclass
class _Pass:
    """Counters for one walk over one file."""

    written: int = 0
    changed: int = 0
    bad_lines: int = 0
    too_long: int = 0
    found: int = 0  # occurrences found (in a pass that wrote, before the writes)
    left: int = 0  # letters-only occurrences left inside longer words


def _skip(result: OverwriteResult, reason: str, path: Path) -> None:
    paths = result.skipped.setdefault(reason, [])
    if str(path) not in paths:
        paths.append(str(path))


def _valid_json(line: bytes) -> bool:
    try:
        json.loads(line)
    except (ValueError, RecursionError):
        return False
    return True


def _stays_valid(line: bytes, group: list[tuple[int, int, int]], base: int) -> bool:
    """False when ``line`` is valid JSON now and would not be once every span
    in ``group`` (offsets relative to the window, ``base`` = where the line
    starts in it) is overwritten."""
    if not _valid_json(line):
        return True  # nothing to protect (a half-written line, for example)
    changed = bytearray(line)
    for start, end, _index in group:
        changed[start - base : end - base] = filler(end - start)
    return _valid_json(bytes(changed))


def _pwrite_all(fd: int, data: bytes, offset: int) -> None:
    view = memoryview(data)
    while view:
        written = os.pwrite(fd, view, offset)
        view = view[written:]
        offset += written


def _handle_window(
    fd: int,
    data: bytes,
    base: int,
    scanner: LiteralScanner,
    jsonl: bool,
    write: bool,
    deadline: float | None,
    stats: _Pass,
) -> None:
    """Find the occurrences in ``data`` (whole lines read at file offset
    ``base``) and, with ``write``, overwrite them line by line."""
    spans, left = scanner.scan(data, jsonl=jsonl, deadline=deadline)
    stats.left += left
    stats.found += len(spans)
    if not write:
        return
    i = 0
    while i < len(spans):
        _check_clock(deadline)
        line_start = data.rfind(b"\n", 0, spans[i][0]) + 1
        line_end = data.find(b"\n", spans[i][1])
        if line_end < 0:
            line_end = len(data)
        j = i
        while j < len(spans) and spans[j][0] < line_end:
            j += 1
        group = spans[i:j]
        i = j
        if jsonl and not _stays_valid(data[line_start:line_end], group, line_start):
            stats.bad_lines += 1
            continue
        for start, end, _index in group:
            current = os.pread(fd, end - start, base + start)
            if current != data[start:end]:
                if current != filler(end - start):  # not simply already overwritten by another hook
                    stats.changed += 1
                continue
            _pwrite_all(fd, filler(end - start), base + start)
            stats.written += 1


def _end_of_line(fd: int, offset: int, chunk: int, deadline: float | None) -> int:
    """The offset just after the next line break at or after ``offset`` (the
    end of the file when there is none)."""
    while True:
        _check_clock(deadline)
        data = os.pread(fd, chunk, offset)
        if not data:
            return offset
        found = data.find(b"\n")
        if found >= 0:
            return offset + found + 1
        offset += len(data)


def _walk_file(
    fd: int, scanner: LiteralScanner, jsonl: bool, write: bool, deadline: float | None, window: int, stats: _Pass
) -> None:
    """One pass over the open file, window by window. With ``write`` the
    occurrences are overwritten; without, they are only counted."""
    offset = 0
    while True:
        _check_clock(deadline)
        buf = os.pread(fd, window, offset)
        if not buf:
            return
        cut = buf.rfind(b"\n") + 1
        if cut == 0:
            if len(buf) >= window:  # a line longer than the limit: leave it
                stats.too_long += 1
                offset = _end_of_line(fd, offset + len(buf), window, deadline)
                continue
            cut = len(buf)  # the last line has no line break (yet)
        _handle_window(fd, buf[:cut], offset, scanner, jsonl, write, deadline, stats)
        offset += cut


def _open_failure(exc: OSError) -> str:
    unwritable = isinstance(exc, PermissionError) or exc.errno in (errno.EROFS, errno.ELOOP, errno.EISDIR)
    return SKIP_UNWRITABLE if unwritable else SKIP_IO_ERROR


def _overwrite_path(
    path: Path, scanner: LiteralScanner, result: OverwriteResult, deadline: float | None, window: int
) -> None:
    """Overwrite the occurrences in one file (its symbolic-link target, never
    the link) and record the outcome."""
    real = _resolved(path)
    jsonl = path.suffix == ".jsonl"
    written = 0
    for attempt in range(_PATH_ATTEMPTS):
        try:
            fd = os.open(real, os.O_RDWR | _OPEN_FLAGS)
        except OSError as exc:
            _skip(result, _open_failure(exc), path)
            break
        first, final = _Pass(), _Pass()
        try:
            inode = os.fstat(fd)
            if not stat.S_ISREG(inode.st_mode):
                _skip(result, SKIP_IO_ERROR, path)
                break
            try:
                _walk_file(fd, scanner, jsonl, True, deadline, window, first)
                if first.written:
                    _walk_file(fd, scanner, jsonl, False, deadline, window, final)  # the final search
                else:
                    final = first  # nothing was written: the file is as the first pass found it
            except OutOfTime:
                _skip(result, SKIP_TIME_BUDGET, path)
                written += first.written
                break
            except OSError:
                _skip(result, SKIP_IO_ERROR, path)
                written += first.written
                break
        finally:
            os.close(fd)
        written += first.written
        for reason, count in (
            (SKIP_LINE_TOO_LONG, first.too_long),
            (SKIP_WOULD_CORRUPT, first.bad_lines),
            (SKIP_CHANGED, first.changed),
        ):
            if count:
                _skip(result, reason, path)
        try:
            same = os.stat(real).st_ino == inode.st_ino
        except OSError:
            same = False
        if same:  # what the final search found is what is on disk now
            result.remaining += final.found
            result.left_in_words += final.left
            break
        if attempt == _PATH_ATTEMPTS - 1:
            _skip(result, SKIP_PATH_CHANGED, path)
    if written:
        result.files_overwritten += 1
        result.occurrences_overwritten += written


def overwrite_literals(
    paths: Iterable[Path],
    literals: Mapping[str, str],
    *,
    deadline: float | None = None,
    max_line_bytes: int = MAX_LINE_BYTES,
) -> OverwriteResult:
    """Overwrite every occurrence of every literal in ``literals`` (``{value:
    label}``, most important first) in each of ``paths``, in place and with
    same-length filler (see the module docstring). ``deadline`` is a
    ``time.monotonic()`` value: files not finished by then are reported as
    ``time_budget``. ``paths`` are used as given — use
    :func:`transcript_targets` to choose them from a hook payload."""
    result = OverwriteResult()
    scanner = LiteralScanner(literals)
    if not scanner:
        return result
    for path in paths:
        try:
            if not path.is_file():
                continue
        except OSError:
            _skip(result, SKIP_IO_ERROR, path)
            continue
        if deadline is not None and time.monotonic() > deadline:
            _skip(result, SKIP_TIME_BUDGET, path)
            continue
        result.scanned += 1
        _overwrite_path(path, scanner, result, deadline, max_line_bytes)
    return result


# ---------------------------------------------------------------------------
# Which files may hold a copy
# ---------------------------------------------------------------------------
def _is_regular_file(path: Path) -> bool:
    try:
        return path.is_file()
    except (OSError, ValueError):
        return False


def _resolved(path: Path) -> Path:
    return Path(os.path.realpath(path))


def transcript_targets(transcript_path: str | None) -> list[Path]:
    """The files to overwrite: the session transcript +
    ``<session>/subagents/agent-*.jsonl`` + ``<session>/tool-results/*.txt``.
    Works whether ``transcript_path`` is the parent session's transcript or a
    subagent's.

    Nothing is returned unless ``transcript_path`` is an absolute path of a
    ``*.jsonl`` file. Every returned file must resolve, symbolic links
    followed, to a direct child of the folder it belongs to in the layout
    above; a link that leads anywhere else is left out."""
    if not transcript_path or not isinstance(transcript_path, str):
        return []
    try:
        primary = Path(transcript_path)
        if not primary.is_absolute() or ".." in primary.parts or primary.suffix != ".jsonl":
            return []
        if primary.parent.name == "subagents":
            session_dir = primary.parent.parent
            project_dir = session_dir.parent
            parent_transcript = project_dir / f"{session_dir.name}.jsonl"
        else:
            project_dir = primary.parent
            session_dir = project_dir / primary.stem
            parent_transcript = primary
        project_real = _resolved(project_dir)
        session_real = _resolved(session_dir)
        session_ok = session_real.parent == project_real
        dirs = [session_dir / "subagents", session_dir / "tool-results"]

        files: list[Path] = []
        seen: set[Path] = set()

        def _add(candidate: Path, folder_real: Path) -> None:
            if not _is_regular_file(candidate):
                return
            real = _resolved(candidate)
            if real.parent == folder_real and real not in seen:
                seen.add(real)
                files.append(candidate)

        subagents_real = _resolved(dirs[0])
        tool_results_real = _resolved(dirs[1])
        if primary.parent.name == "subagents":
            if session_ok and subagents_real == session_real / "subagents":
                _add(primary, subagents_real)
        else:
            _add(primary, project_real)
        if parent_transcript != primary:
            _add(parent_transcript, project_real)
        if session_ok:
            for folder, folder_real, pattern in (
                (dirs[0], subagents_real, "agent-*.jsonl"),
                (dirs[1], tool_results_real, "*.txt"),
            ):
                if folder_real != session_real / folder.name:
                    continue
                try:
                    if folder.is_dir():
                        for candidate in sorted(folder.glob(pattern)):
                            _add(candidate, folder_real)
                except OSError:
                    continue
        return files
    except (OSError, ValueError):
        return []
