"""CLI entry point for ``secret-output-guard`` / ``python -m secret_output_guard``.

Two modes:

* No arguments (or any arguments Claude Code's hook runner passes) — runs as
  the PostToolUse hook: reads the hook JSON payload on stdin, prints the
  Claude Code hook-contract JSON on stdout, and exits 0 even when something
  inside the hook fails. Your ``settings.json`` ``hooks.PostToolUse`` entry
  should start it through ``scripts/run-hook.sh`` (see the README), not with a
  bare ``python -m`` from the session's working folder.
* ``build-index <file> [<file> ...]`` — builds (or rebuilds) the known-value
  digest index from one or more ``KEY=VALUE`` env-style files (a ``.env``,
  or any file with ``KEY=VALUE`` lines). Never writes a plaintext secret
  value anywhere; the resulting index file is 0600.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

from . import __version__
from . import hook as _hook
from . import known_values as kv

_ENV_LINE_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_INLINE_COMMENT_RE = re.compile(r"\s+#")
# Inside double quotes, a backslash before a quote or a backslash stands for
# that character. No other escape sequence is interpreted.
_ESCAPED_QUOTE_OR_BACKSLASH_RE = re.compile(r'\\(["\\])')


def _unquote(value: str, lines: list[str], next_index: int) -> tuple[str | None, int]:
    """Read a quoted value that starts with a quote character. The value may
    continue over following lines until the closing quote. Returns
    ``(value, index_of_next_unread_line)``, or ``(None, next_index)`` when the
    quote is never closed (the caller skips just the first line)."""
    quote = value[0]
    body = value[1:]
    parts: list[str] = []
    index = next_index
    while True:
        end = _closing_quote(body, quote)
        if end >= 0:
            parts.append(body[:end])
            joined = "\n".join(parts)
            if quote == '"':
                joined = _ESCAPED_QUOTE_OR_BACKSLASH_RE.sub(r"\1", joined)
            return joined, index
        parts.append(body)
        if index >= len(lines):
            return None, next_index
        body = lines[index]
        index += 1


def _closing_quote(text: str, quote: str) -> int:
    """Index of the first closing ``quote`` in ``text``; inside double quotes a
    backslash escapes the next character. -1 when there is none."""
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and quote == '"':
            i += 2
            continue
        if ch == quote:
            return i
        i += 1
    return -1


def _parse_env_file(path: Path) -> tuple[dict[str, str], int]:
    """Best-effort ``KEY=VALUE`` parser. Returns ``(pairs, skipped_lines)``.

    Handled: blank lines and ``#`` comment lines (ignored), an ``export``
    prefix, one layer of single or double quotes around a value (inside double
    quotes ``\\"`` and ``\\\\`` stand for a quote and a backslash), a quoted
    value that continues over several lines (a PEM key, for example), and a
    trailing `` # comment`` after an unquoted value or after the closing quote.
    An unquoted value ends at the first whitespace followed by ``#``. A line
    that is not ``KEY=VALUE``, or a quote that is never closed, is counted in
    ``skipped_lines``. Never raises."""
    pairs: dict[str, str] = {}
    skipped = 0
    try:
        text = path.read_text(encoding="utf-8", errors="surrogateescape")
    except OSError as e:
        print(f"secret-output-guard: cannot read {path}: {e.strerror or type(e).__name__}", file=sys.stderr)
        return pairs, skipped
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        m = _ENV_LINE_RE.match(line)
        if not m:
            skipped += 1
            continue
        key, val = m.group(1), m.group(2).strip()
        if val[:1] in ("'", '"'):
            unquoted, i_after = _unquote(val, lines, i)
            if unquoted is None:
                skipped += 1
                continue
            val, i = unquoted, i_after
        else:
            val = _INLINE_COMMENT_RE.split(val, maxsplit=1)[0].strip()
        pairs[key] = val
    return pairs, skipped


def _cmd_build_index(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="secret-output-guard build-index")
    parser.add_argument("files", nargs="+", type=Path, help="KEY=VALUE files to scan (e.g. .env paths)")
    parser.add_argument(
        "--index",
        type=Path,
        default=None,
        help="index file path (default: $SECRET_OUTPUT_GUARD_INDEX_PATH, else ~/.cache/secret-output-guard/digest_index.json)",
    )
    parser.add_argument("--ignore-label", action="append", default=[], help="label/key to never index (repeatable)")
    args = parser.parse_args(argv)
    try:
        target = args.index or kv.default_index_path()
    except (RuntimeError, OSError):
        print("secret-output-guard: cannot find your home folder; pass --index <path>", file=sys.stderr)
        return 2

    secrets: dict[str, str] = {}
    sources: list[Path] = []
    for f in args.files:
        if not f.is_file():
            print(f"secret-output-guard: skipping {f} (not a file)", file=sys.stderr)
            continue
        pairs, skipped = _parse_env_file(f)
        if skipped:
            print(
                f"secret-output-guard: {f}: skipped {skipped} line(s) that are not KEY=VALUE "
                "(or have an unclosed quote)",
                file=sys.stderr,
            )
        for key, val in pairs.items():
            if val:
                secrets[val] = key
        sources.append(f)

    selected, not_indexed = kv.classify_index_secrets(secrets, ignore_labels=args.ignore_label)

    # Reuse the existing salt (if any) so a rebuild stays comparable / so you
    # can merge indexes built at different times without re-salting.
    previous = kv.load_index(target)
    salt = None
    if previous and previous.get("salt"):
        try:
            salt = bytes.fromhex(str(previous["salt"]))
        except ValueError:
            salt = None

    index = kv.build_index(selected, sources=sources, salt=salt)
    written = kv.write_index(index, target)
    print(
        f"secret-output-guard: wrote {written} "
        f"(sources={len(sources)}, candidate_values={len(secrets)}, index_entries={len(selected)})"
    )
    if not_indexed:
        reasons = ", ".join(f"{reason}={count}" for reason, count in sorted(not_indexed.items()))
        print(f"secret-output-guard: not indexed, by reason: {reasons}")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "build-index":
        return _cmd_build_index(argv[1:])
    if argv and argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if argv and argv[0] == "--version":
        print(f"secret-output-guard {__version__}")
        return 0
    # Default: hook mode (reads JSON on stdin, exits 0 even on an internal error).
    return _hook.main()


if __name__ == "__main__":
    sys.exit(main())
