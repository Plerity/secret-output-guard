"""secret-output-guard — a PostToolUse credential tripwire for Claude Code.

It inspects what a tool call actually PRODUCED, whatever command or tool
produced it, replaces secret-shaped values in the result the model is about to
read, and overwrites earlier copies of them in the session files on disk.
Register it in Claude Code's ``settings.json`` as a ``PostToolUse`` hook
through ``scripts/run-hook.sh``; the README has the exact snippet. The default
matcher is ``Bash|BashOutput|Read|Grep|Task|Agent|TaskOutput|WebFetch|PowerShell|mcp__.*``:
those tools, and MCP tools. Other tools (``Glob``, ``WebSearch``, ``Write``,
``Edit``, ``MultiEdit``, ``NotebookEdit``, and any tool added later) are not
covered unless you add them to the matcher.

Detection:
  a. SHAPE detectors (``detectors.py``) — AWS id/secret/session token, Stripe
     live/webhook, Cloudflare API tokens and tunnel secrets, Anthropic
     API/OAuth, OpenAI, GitHub, Slack, Google, SendGrid, npm, PEM private
     keys, credentialed connection strings, Authorization headers, JWTs,
     Playwright call-log ``fill("…")`` / ``elementHandle.type("…")``
     arguments, and Luhn-valid payment-card numbers. Each has its own
     precision gate. The scan stops after a time budget and says so.
  b. KNOWN VALUES (``known_values.py``) — a salted-digest index of secret
     values YOU tell it about (via ``secret-output-guard build-index``), plus
     the hook process's own secret-shaped environment variables (in memory
     only, never persisted). The text is also searched with its JSON escapes
     undone once and twice.

On a hit:
  * return ``updatedToolOutput``: a copy of the tool result with every
    detected value replaced by a ``[REDACTED:<label>]`` marker (and
    ``updatedMCPToolOutput`` for MCP tools), see ``replace.py``. The model
    reads the copy, and Claude Code saves the copy;
  * overwrite the value, in place and with a same-length filler, in the
    session transcript, the co-located subagent transcripts and the saved
    tool-result files (see ``redact.py``);
  * append a value-free row to a local JSONL log;
  * emit a non-blocking advisory that says what was replaced, what was
    overwritten on disk, and what was left and why.

Exit status: every error inside the hook becomes exit 0 and, at most, a
one-line note on stderr that names the exception type and never a value.

Switches: ``SECRET_OUTPUT_GUARD_OFF=1`` disables the guard for a process
invocation (logged to ``<log dir>/bypass.log``);
``SECRET_OUTPUT_GUARD_NO_REPLACE=1`` turns the replacement of the tool result
off and leaves everything else as it is.

Limits: see the README. This is best-effort and is not a substitute for
rotating a credential that actually left your machine.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import signal
import sys
import time

from . import detectors as det
from . import known_values as kv
from . import redact
from . import replace

MAX_ALERTS_PER_SESSION = 20
# Seconds the shape scan may spend, seconds the replacement of the tool result
# may spend, and seconds the overwrite of the session files may spend. Together
# they stay inside the 15-second timeout the plugin registers for the hook.
_DETECT_BUDGET_SECONDS = 4.0
_REPLACE_BUDGET_SECONDS = 2.0
_DISK_BUDGET_SECONDS = 6.0
_MAX_INPUT_CHARS = 200_000
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_NO_REPLACE_ENV = "SECRET_OUTPUT_GUARD_NO_REPLACE"


def _log_dir() -> Path:
    """The log folder: ``SECRET_OUTPUT_GUARD_LOG_DIR``, else
    ``~/.cache/secret-output-guard``. Looked up on each call (the home folder
    lookup can raise ``RuntimeError`` or ``OSError``)."""
    override = os.environ.get("SECRET_OUTPUT_GUARD_LOG_DIR")
    return Path(override) if override else Path.home() / ".cache" / "secret-output-guard"


def _detection_log() -> Path:
    return _log_dir() / "detections.jsonl"


def _bypass_log() -> Path:
    return _log_dir() / "bypass.log"


def _state_dir() -> Path:
    override = os.environ.get("SECRET_OUTPUT_GUARD_STATE_DIR")
    return Path(override) if override else _log_dir() / "alert_counts"


_REASON_TEXT = {
    redact.SKIP_UNWRITABLE: "the file is not writable, or a link is where it should be",
    redact.SKIP_LINE_TOO_LONG: f"a line of {redact.MAX_LINE_BYTES:,} bytes or more",
    redact.SKIP_WOULD_CORRUPT: "overwriting it would have broken a JSON line",
    redact.SKIP_CHANGED: "the bytes changed while they were being overwritten",
    redact.SKIP_PATH_CHANGED: "another program replaced the file while it was being overwritten",
    redact.SKIP_TIME_BUDGET: "the time budget ran out",
    redact.SKIP_IO_ERROR: "a read or write error",
    redact.SKIP_INTERNAL: "an internal error",
}

_SCAN_INCOMPLETE_SENTENCE = (
    "Scan incomplete: the output was too large to scan within the time limit, so values past the point "
    "reached were not checked."
)


class _Terminated(BaseException):
    """Raised by the signal handler so the hook ends through its normal exit
    path, with status 0."""


def _on_signal(_signum: int, _frame: object) -> None:
    raise _Terminated


def _install_signal_handlers() -> None:
    """Turn SIGTERM and SIGHUP into :class:`_Terminated`. SIGINT already
    raises ``KeyboardInterrupt``."""
    for name in ("SIGTERM", "SIGHUP"):
        number = getattr(signal, name, None)
        if number is None:
            continue
        try:
            signal.signal(number, _on_signal)
        except (ValueError, OSError):
            pass  # not the main thread, or the signal cannot be handled here


def _note(message: str) -> None:
    """One value-free line on stderr. Never raises."""
    try:
        print(f"secret-output-guard: {message}", file=sys.stderr)
    except Exception:
        pass


def _private_dir(path: Path) -> None:
    """Create ``path`` (and missing parents) if needed. The innermost folder
    created here gets mode 0700 (missing parents get the default mode); an
    existing folder is left alone."""
    path.mkdir(mode=0o700, parents=True, exist_ok=True)


def _tool_label(tool_name: str) -> str:
    """The tool name as shown in messages: only name characters, at most 64."""
    return "".join(ch if ch.isascii() and (ch.isalnum() or ch in "_.:-") else "?" for ch in tool_name)[:64]


def _clean_label(label: str) -> str:
    """A detector or index label as shown in messages and markers: only
    letters, digits and ``_.:#-``, at most 64 characters (an environment
    variable name or an index label is chosen by the user)."""
    return "".join(ch if ch.isascii() and (ch.isalnum() or ch in "_.:#-") else "?" for ch in label)[:64]


def _session_key(hook_input: dict) -> str:
    return str(hook_input.get("session_id") or "unknown").replace("/", "_")[:128]


def _under_session_cap(session_key: str) -> bool:
    """True while this session has emitted fewer than ``MAX_ALERTS_PER_SESSION``
    chat-visible alerts. Replacement, overwriting and the JSONL detection log
    are never gated by this — only the advisory ``additionalContext`` message,
    so a noisy repeated-leak scenario does not flood the transcript."""
    try:
        state = _state_dir()
        _private_dir(state)
        f = state / f"{session_key}.txt"
        current = int(f.read_text().strip() or "0") if f.exists() else 0
        if current >= MAX_ALERTS_PER_SESSION:
            return False
        _write_private(f, str(current + 1))
        return True
    except (OSError, ValueError, RuntimeError):
        return True


def _may_advise(session_key: str, failure: bool) -> bool:
    """True when an advisory may be printed: always for a failure the reader
    has to know about (a result that was not replaced, a replacement or a scan
    that did not finish), otherwise while the session is under the cap."""
    return failure or _under_session_cap(session_key)


def _write_private(path: Path, text: str) -> None:
    """Replace the contents of ``path`` (created 0600 when new). A link at
    ``path`` is not followed."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def _append_log(name: Callable[[], Path], row: dict) -> None:
    """Append one JSON row to the log ``name()`` returns. The folder (if
    created here) is 0700 and the file 0600; a link at the log path is not
    followed. A log that cannot be written (or whose folder cannot be worked
    out) is skipped; the hook carries on. The log is never rotated or
    trimmed."""
    try:
        path = name()
        _private_dir(path.parent)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _NOFOLLOW, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(row) + "\n")
    except (OSError, RuntimeError):
        pass


def _load_matcher() -> kv.KnownValueMatcher | None:
    try:
        index_path = kv.default_index_path()
    except (OSError, RuntimeError):
        _note("cannot find your home folder; using the shape detectors only")
        return None
    index = kv.load_index(index_path)
    if index is None:
        if os.path.exists(index_path):  # unlike Path.exists(), never raises
            _note("known-value index is unreadable or malformed; using the shape detectors only")
        return None
    matcher = kv.KnownValueMatcher(index)
    return matcher if matcher else None


_JSON_ESCAPE_RE = re.compile(r'\\(?:u([0-9a-fA-F]{4})|(["\\/bfnrt]))')
_SIMPLE_ESCAPES = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def _unescape(text: str) -> str:
    """``text`` with its JSON escapes (``\\n``, ``\\"``, ``\\\\``, ``\\/``,
    ``\\uXXXX``...) undone once."""

    def decode(match: re.Match[str]) -> str:
        if match.group(1):
            return chr(int(match.group(1), 16))
        return _SIMPLE_ESCAPES[match.group(2)]

    return _JSON_ESCAPE_RE.sub(decode, text)


def _detect(text: str, deadline: float) -> tuple[dict[str, str], dict[str, str], bool]:
    """Return ``({value: label}, {value: severity}, scan_complete)`` — in
    memory only. Known values and environment secrets are looked for in the
    text as it is and, when it holds a backslash, with its JSON escapes undone
    once and twice (a value printed inside JSON text, or inside JSON text
    inside JSON text)."""
    literals: dict[str, str] = {}
    severity: dict[str, str] = {}
    findings, complete = det.scan_shape_leaks(text, deadline=deadline)
    for f in findings:
        literals[f.value] = _clean_label(f.label)
        severity[f.value] = f.severity
    matcher = _load_matcher()
    env = kv.env_layer_secrets(os.environ)
    views = [text]
    if "\\" in text:
        once = _unescape(text)
        views.append(once)
        if "\\" in once:
            views.append(_unescape(once))
    for view in views:
        hits: list[tuple[str, str]] = []
        if matcher:
            hits.extend(matcher.find(view))
        hits.extend(kv.direct_matches(view, env))
        for label, value in hits:
            if value in literals:
                continue
            literals[value] = _clean_label(f"KNOWN:{label}")
            severity[value] = "critical"
    return literals, severity, complete


def _order_values(literals: dict[str, str], severity: dict[str, str]) -> list[str]:
    """The detected values in order of importance: known values and
    environment secrets first, then by severity, then in the order found."""

    def rank(value: str) -> tuple[int, int]:
        known = literals[value].startswith(("KNOWN:", "ENV:"))
        return (0 if known else 1, -det.SEVERITY_RANK.get(severity.get(value, ""), 0))

    return sorted(literals, key=rank)  # a stable sort keeps the order found within a rank


def _replace(
    response: object, scanner: redact.LiteralScanner
) -> tuple[replace.Replacement | None, str]:
    """``(replacement, state)``; ``state`` is ``applied`` (something was
    replaced), ``nothing`` (nothing replaceable was found), ``timeout`` (the
    time ran out before anything was replaced), ``off`` (switched off),
    ``unsupported`` (the result is not a string, an object or a list) or
    ``error``."""
    if os.environ.get(_NO_REPLACE_ENV) == "1":
        return None, "off"
    if not isinstance(response, (dict, list, str)):
        return None, "unsupported"
    try:
        rep = replace.replace_output(response, scanner, deadline=time.monotonic() + _REPLACE_BUDGET_SECONDS)
    except Exception as exc:
        _note(f"replacement stopped ({type(exc).__name__})")
        return None, "error"
    if rep.occurrences:
        try:
            json.dumps(rep.tree, allow_nan=False)  # the output must be strict JSON
        except ValueError:
            return None, "unsupported"
        return rep, "applied"
    return rep, ("nothing" if rep.complete else "timeout")


def _overwrite(transcript_path: object, secrets: dict[str, str]) -> redact.OverwriteResult:
    """Overwrite ``secrets`` in the session files. Never raises: a failure is
    recorded in the result so the advisory can report it."""
    try:
        files = redact.transcript_targets(transcript_path if isinstance(transcript_path, str) else None)
        return redact.overwrite_literals(files, secrets, deadline=time.monotonic() + _DISK_BUDGET_SECONDS)
    except Exception as exc:
        _note(f"overwrite stopped ({type(exc).__name__})")
        failed = redact.OverwriteResult()
        failed.skipped[redact.SKIP_INTERNAL] = [type(exc).__name__]  # an exception type, not a path
        return failed


@dataclass
class _Outcome:
    """Everything the advisory has to be true about."""

    state: str
    replacement: replace.Replacement | None
    disk: redact.OverwriteResult
    short: int  # detected values under the minimum length (never replaced or overwritten)
    unreplaced: int  # values not replaced anywhere in the result (only counted when a replacement was applied)
    scan_complete: bool
    all_short: bool = False  # every detected value is under the minimum length: none is replaced or searched for


def _describe(o: _Outcome) -> tuple[str, str]:
    """``(headline, detail)`` for the user message and the advisory. Both claim
    only what was done."""
    rep, disk = o.replacement, o.disk
    detail: list[str] = []
    if o.state == "applied" and rep is not None:
        labels = ", ".join(sorted(rep.by_label))
        detail.append(
            f"REPLACED in the result you are reading: {rep.occurrences} occurrence(s) of {len(rep.values)} "
            f"value(s) (labels: {labels}) became [REDACTED:<label>] markers."
        )
        if not rep.complete:
            detail.append("The replacement ran out of time: part of the result was not checked and may still hold values.")
    elif o.state == "off":
        detail.append(
            f"The result was NOT replaced because replacement is switched off ({_NO_REPLACE_ENV}=1): "
            "you have seen the value(s)."
        )
    elif o.state == "unsupported":
        detail.append(
            "The result was NOT replaced: the tool result is missing or is not a string, an object or a list (or it "
            "holds a number JSON cannot carry: NaN, Infinity). You have seen the value(s)."
        )
    elif o.state == "error":
        detail.append("The result was NOT replaced because the replacement stopped on an internal error. You have seen the value(s).")
    elif o.state == "timeout":
        detail.append("The result was NOT replaced: the replacement ran out of time. You have seen the value(s).")
    elif not o.all_short:
        detail.append(
            "The result was not changed: none of the detected value(s) is in a part of the result that can be "
            "replaced (a value in the command text is already with the model)."
        )
    if o.unreplaced:
        detail.append(
            f"{o.unreplaced} detected value(s) were not replaced anywhere in the result: they were in the command text, "
            "in a dictionary key, past the scan limits, or inside a longer run of letters. If one was in the command "
            "text, you have already seen it."
        )
    if o.short:
        detail.append(
            f"{o.short} detected value(s) shorter than {redact.MIN_REDACT_CHARS} characters are never replaced or "
            "overwritten and remain."
        )
    in_result = rep.left_in_words if rep is not None else 0
    glued = in_result + disk.left_in_words
    if glued:
        detail.append(
            f"{glued} occurrence(s) of a value made only of letters were left in place because they sit inside a "
            f"longer run of letters (in the result: {in_result}; on disk: {disk.left_in_words})."
        )
    skipped = disk.skipped_counts()
    if o.all_short:
        detail.append(
            f"All detected value(s) are shorter than {redact.MIN_REDACT_CHARS} characters, so none is replaced or "
            "searched for on disk."
        )
    elif disk.occurrences_overwritten:
        detail.append(
            f"On disk: {disk.occurrences_overwritten} occurrence(s) overwritten in place with same-length filler "
            f"in {disk.files_overwritten} file(s)."
        )
    elif disk.scanned == 0 and not skipped:
        detail.append("The hook payload named no session file this package may change, so nothing was checked on disk.")
    elif not disk.remaining and not skipped:
        detail.append(
            f"On disk: no copy was found in the forms searched, in {disk.scanned} file(s) (the result of this call "
            "is normally saved after the hook returns)."
        )
    if disk.remaining:
        detail.append(f"{disk.remaining} occurrence(s) are still on disk after the pass.")
    if skipped:
        reasons = "; ".join(f"{_REASON_TEXT.get(reason, reason)} ({n} file(s))" for reason, n in sorted(skipped.items()))
        detail.append(f"NOT fully overwritten on disk: {reasons}. A value may still be in them.")
    if not o.scan_complete:
        detail.append(_SCAN_INCOMPLETE_SENTENCE)
    if rep is not None and rep.unread:
        detail.append(
            f"Part of the result was not read ({' and '.join(rep.unread)}), so any copy of a value there was not replaced."
        )
    nothing_left = not (o.unreplaced or o.short or glued or disk.remaining or skipped)
    if o.state == "applied" and rep is not None and rep.complete:
        if nothing_left:
            headline = "replaced in the part of the result that was read" if rep.unread else "replaced in the result"
            if disk.occurrences_overwritten:
                headline += f" and overwritten in {disk.files_overwritten} file(s) on disk"
            headline += "."
        else:
            headline = "replaced in the result but NOT everywhere (see agent context)."
    elif o.state == "applied":
        headline = "replaced in part of the result only (see agent context)."
    else:
        headline = "NOT replaced in the result (see agent context)."
    if not o.scan_complete:
        headline += " Scan incomplete."
    return headline, " ".join(detail)


def build_hook_output(
    alert: str | None, headline: str, count: int, replaced: object = None, mcp: bool = False
) -> dict:
    """PostToolUse JSON for Claude Code's hook contract: the advisory (when
    ``alert`` is given) and the replaced tool result (when ``replaced`` is not
    None). This hook never sets a top-level ``decision``."""
    specific: dict = {"hookEventName": "PostToolUse"}
    output: dict = {"hookSpecificOutput": specific}
    if alert is not None:
        output["systemMessage"] = (
            f"SECURITY: secret-output-guard detected {count} credential value(s) in tool output; {headline}"
        )
        specific["additionalContext"] = alert
    if replaced is not None:
        specific["updatedToolOutput"] = replaced
        if mcp:
            specific["updatedMCPToolOutput"] = replaced
    return output


def _print_output(output: dict) -> None:
    print(json.dumps(output, allow_nan=False))
    sys.stdout.flush()  # a failed write must surface here, inside the guard


def _run() -> int:
    try:
        hook_input = json.loads(sys.stdin.read())
    except (ValueError, RecursionError):
        return 0
    if not isinstance(hook_input, dict):
        return 0

    if os.environ.get("SECRET_OUTPUT_GUARD_OFF") == "1":
        _append_log(
            _bypass_log,
            {"ts": time.time(), "session_id": hook_input.get("session_id"), "tool": hook_input.get("tool_name")},
        )
        return 0

    tool_name = str(hook_input.get("tool_name") or "")
    tool_input = hook_input.get("tool_input") or {}
    response = hook_input.get("tool_response")
    if response is None:
        response = hook_input.get("tool_result")  # the field name an older payload used

    text = det.extract_text(response)
    input_text = det.extract_text(tool_input, limit=_MAX_INPUT_CHARS)
    if input_text:
        text = f"{text}\n{input_text}" if text else input_text
    if not text:
        return 0

    detected, severity, scan_complete = _detect(text, time.monotonic() + _DETECT_BUDGET_SECONDS)
    session = _session_key(hook_input)
    transcript_path = hook_input.get("transcript_path")

    if not detected:
        if scan_complete:
            return 0
        _append_log(
            _detection_log,
            {
                "ts": time.time(),
                "session_id": hook_input.get("session_id"),
                "tool": tool_name,
                "transcript_path": transcript_path,
                "labels": [],
                "distinct_values": 0,
                "scan_complete": False,
            },
        )
        if _may_advise(session, True):
            notice = (
                f"secret-output-guard: scan incomplete. This {_tool_label(tool_name)} call's output or input was too large to scan "
                "within the time limit, so part of it was not checked for credentials."
            )
            _print_output(
                {
                    "systemMessage": "SECURITY: secret-output-guard could not finish scanning a tool output (scan incomplete).",
                    "hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": notice},
                }
            )
        return 0

    labels = sorted(set(detected.values()))
    top = max(severity.values(), key=lambda s: det.SEVERITY_RANK.get(s, 0))
    secrets = {value: detected[value] for value in _order_values(detected, severity)}
    scanner = redact.LiteralScanner(secrets)
    long_values = {value for value in secrets if len(value) >= redact.MIN_REDACT_CHARS}

    rep, state = _replace(response, scanner)
    disk = _overwrite(transcript_path, secrets)
    unreplaced = len(long_values - rep.values) if state == "applied" and rep is not None else 0
    outcome = _Outcome(state, rep, disk, len(secrets) - len(long_values), unreplaced, scan_complete, not long_values)

    row = {
        "ts": time.time(),
        "session_id": hook_input.get("session_id"),
        "tool": tool_name,
        "transcript_path": transcript_path,
        "labels": labels,
        "top_severity": top,
        "distinct_values": len(detected),
        "scan_complete": scan_complete,
        "replacement": state,
        "replaced_occurrences": rep.occurrences if rep is not None else 0,
        "replaced_values": len(rep.values) if rep is not None else 0,
        "unreplaced_values": unreplaced,
        "refused_short_values": outcome.short,
        "left_in_words": (rep.left_in_words if rep is not None else 0) + disk.left_in_words,
        "result_partly_unread": bool(rep is not None and rep.unread),
        "files_scanned": disk.scanned,
        "overwritten_occurrences": disk.occurrences_overwritten,
        "overwritten_files": disk.files_overwritten,
        "remaining_occurrences": disk.remaining,
        "skipped_files": disk.skipped_counts(),
    }
    _append_log(_detection_log, row)

    headline, detail = _describe(outcome)
    alert = None
    failed = state in ("unsupported", "error") or (rep is not None and not rep.complete) or not scan_complete
    if _may_advise(session, failed):  # the cap limits an advisory of success only; the replacement below is never capped
        alert = (
            f"SECURITY ALERT [secret-output-guard]: {len(detected)} credential value(s) detected in this "
            f"{_tool_label(tool_name)} call's output or input (detectors/labels: {', '.join(labels)}; top severity: {top}). "
            + detail
            + " DO NOT repeat, quote, summarise or re-print the value anywhere (response, files, tool calls, subagent "
            "prompts). Use metadata-only checks instead (counts, length, hash). If it is a live credential that left "
            "this machine, rotate it."
        )
    replaced = rep.tree if state == "applied" and rep is not None else None
    if alert is None and replaced is None:
        return 0
    _print_output(build_hook_output(alert, headline, len(detected), replaced, tool_name.startswith("mcp__")))
    return 0


def run_guarded(run: Callable[[], int]) -> int:
    """Call ``run()`` and return its status; any exception, including
    ``RecursionError``, ``MemoryError`` and ``KeyboardInterrupt``, becomes exit
    status 0 with at most a one-line note on stderr (the exception type only,
    never a value)."""
    try:
        return run()
    except _Terminated:
        _note("terminated by a signal; the hook stopped early")
        return 0
    except BaseException as exc:  # the hook must never fail or block a tool call
        _note(f"internal error ({type(exc).__name__}); the hook stopped early")
        return 0


def main() -> int:
    _install_signal_handlers()
    return run_guarded(_run)
