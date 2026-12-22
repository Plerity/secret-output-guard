"""Known-value credential matcher over a salted-digest index.

Shape detectors (``detectors.py``) cannot see a credential with no
recognisable shape — a custom ``DB_PASSWORD``, a self-issued API key with no
vendor prefix, a value from a secrets manager. This layer matches the ACTUAL
live values you tell it about, without ever holding them in a persisted
plaintext form:

* The index stores, per secret value, ``blake2b(key=salt)`` digests of its
  first ``WINDOW`` chars (8-byte) and of the full value (16-byte), plus its
  length and a non-secret LABEL (typically the env KEY name). The salt is
  random per index and stored in the same file, so it defeats a precomputed
  table and nothing more: the index is a fingerprint, not protection for a
  weak or guessable value against an offline guess. Build the index 0600
  (``build_index`` + ``write_index``, or the ``secret-output-guard
  build-index`` CLI).
* Matching hashes every ``WINDOW``-char non-whitespace window that starts at a
  token boundary (``(?<![A-Za-z0-9])``), looks the window digest up, and only on
  a hit verifies the full-length digest at that offset. Plaintext exists only
  transiently in the matching process's memory (the tool output it was handed).

Standard library only: a PostToolUse hook loads this module on every tool
call, so it stays cheap to import.

Index lifecycle: run ``secret-output-guard build-index <file> [<file> ...]``
(or call :func:`build_index` / :func:`write_index` directly from Python) to
(re)write the index. There is no automatic background rebuild in this
package — building the index can take a few seconds against a large set of
files, so it is a deliberate, explicit step, not something a PostToolUse hook
(which runs on every tool call and must stay fast) does inline. Re-run it
whenever your secret sources change, or on a schedule of your choosing
(cron, a systemd timer, a pre-commit hook); :func:`staleness_reason` tells you
when a previously-built index is stale (missing / past its TTL / a source
file changed) if you want to automate that decision.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
import json
import math
import os
from pathlib import Path
import re
import time
from typing import Any

__all__ = [
    "INDEX_TTL_SECONDS",
    "INDEX_VERSION",
    "MAX_MATCH_CHARS",
    "WINDOW",
    "KnownValueMatcher",
    "build_index",
    "classify_index_secrets",
    "default_index_path",
    "direct_matches",
    "env_layer_secrets",
    "expand_pem_lines",
    "load_index",
    "select_index_secrets",
    "source_signature",
    "staleness_reason",
    "write_index",
]

INDEX_VERSION = 1
WINDOW = 12
INDEX_TTL_SECONDS = 6 * 3600
# Text beyond this many characters is not searched for known values.
MAX_MATCH_CHARS = 1_000_000

# Labels whose values are identifiers / locations / public-by-design, never a
# secret worth alerting on.
_NON_SECRET_LABEL_RE = re.compile(
    r"(PUBLISHABLE|PUBLIC|_IDS?$|_URL$|_URI$|_PATH$|_DIR$|_FILE$|_HOST(NAME)?$|_REGION$|_NAME$|_EMAIL$|"
    r"_USER(NAME)?$|_PORT$|_ENDPOINT$|_DOMAIN$|_BUCKET$|_PREFIX$|_ALGORITHM$|_VERSION$)",
    re.IGNORECASE,
)
_URL_WITHOUT_CREDS_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://[^@\s]*$", re.IGNORECASE)
# A URL with a user and password in it: a secret whatever its label says.
_URL_WITH_CREDS_RE = re.compile(r"^[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^@\s]+@", re.IGNORECASE)
_PUBLIC_VALUE_PREFIXES = ("pk_live_", "pk_test_")
# Test-account credentials committed alongside their fixtures — reading a
# fixture is not a leak. (Name labels to skip yourself with
# ``select_index_secrets(..., ignore_labels=...)`` or ``--ignore-label``.)
_TEST_LABEL_RE = re.compile(r"(^|_)(TEST|E2E|DEMO|SMOKE)(_|$)", re.IGNORECASE)
# Dictionary-ish dev defaults (e.g. a docker-compose REDIS_PASSWORD committed
# as a placeholder word): letters + separators only and low entropy.
_WORDLIKE_RE = re.compile(r"^[A-Za-z_\-.]+$")
_WORDLIKE_MAX_ENTROPY = 3.5


def _entropy(value: str) -> float:
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    total = 0.0
    for c in counts.values():
        p = c / n
        total -= p * math.log2(p)
    return total


# Secret-shaped env KEY names.
_SECRET_KEY_RE = re.compile(
    r"(SECRET|TOKEN|PASSWORD|PASSWD|_PWD|API_?KEY|PRIVATE|CREDENTIAL|PEPPER|"
    r"_SALT|PASSPHRASE|_DSN|ACCESS_KEY|CLIENT_SECRET|ENCRYPTION_KEY|"
    r"WEBHOOK_SECRET|SIGNING|AUTH_TOKEN|BEARER|SESSION_KEY|_KEY$|^KEY_)",
    re.IGNORECASE,
)

_WINDOW_RE = re.compile(r"(?<![A-Za-z0-9])(?=(\S{" + str(WINDOW) + r"}))")


def default_index_path() -> Path:
    """Where the index lives: ``SECRET_OUTPUT_GUARD_INDEX_PATH``, else
    ``~/.cache/secret-output-guard/digest_index.json``. The home folder is
    looked up on each call, not when the module is imported; the lookup can
    raise ``RuntimeError`` or ``OSError`` when there is no home folder."""
    override = os.environ.get("SECRET_OUTPUT_GUARD_INDEX_PATH")
    if override:
        return Path(override)
    return Path.home() / ".cache" / "secret-output-guard" / "digest_index.json"


_blake2b = None


def _digest(salt: bytes, value: str, size: int) -> str:
    global _blake2b
    if _blake2b is None:  # imported on first use: a call with no index never needs it
        from hashlib import blake2b

        _blake2b = blake2b
    return _blake2b(value.encode("utf-8", "surrogatepass"), key=salt, digest_size=size).hexdigest()


PEM_LINE_MIN_CHARS = 24
_PEM_SPLIT_RE = re.compile(r"\\n|\r?\n")


def expand_pem_lines(secrets: Mapping[str, str]) -> dict[str, str]:
    """``{body_line: "<label>#pem_line"}`` for every PEM-valued secret.

    A PEM value carries whitespace (real newlines in a process env, literal
    ``\\n`` escapes in a ``.env``), so the whole-value matcher can never see it
    once a command prints it LINE BY LINE — e.g. ``env | cut -d= -f1`` prints
    every continuation line of a multi-line env var verbatim because those
    lines hold no ``=``. Each base64 body line is indexed on its own; the
    non-secret ``-----BEGIN/END …-----`` armour lines are not, and public
    material (``BEGIN CERTIFICATE`` / ``PUBLIC KEY``) is skipped."""
    out: dict[str, str] = {}
    for value, label in secrets.items():
        if "-----BEGIN" not in value or "PRIVATE KEY" not in value:
            continue
        for raw in _PEM_SPLIT_RE.split(value):
            line = raw.strip()
            if len(line) >= PEM_LINE_MIN_CHARS and not line.startswith("-----") and not any(c.isspace() for c in line):
                out.setdefault(line, f"{label}#pem_line")
    return out


def classify_index_secrets(
    secrets: Mapping[str, str], *, ignore_labels: Iterable[str] = ()
) -> tuple[dict[str, str], dict[str, int]]:
    """Filter ``{value: label}`` down to values worth ALERTING on and count
    the ones left out, by reason. Returns ``(kept, {reason: count})``.

    Left out (reason): shorter than ``WINDOW`` characters (``too_short``);
    containing whitespace (``whitespace``); a label you named
    (``ignored_label``); an identifier-, location- or setting-shaped label such
    as ``*_ID``, ``*_URL``, ``*_HOST``, ``*_USER`` (``identifier_label``;
    a URL that carries a user name and password is kept whatever its label); a
    label naming a test, demo or smoke account (``test_label``); a path or a
    URL without credentials (``path_or_url``); a public key prefix
    (``public_prefix``); fewer than 6 distinct characters
    (``few_distinct_characters``); letters and separators only with low
    entropy (``wordlike``). A PEM private key is split into its body lines
    (:func:`expand_pem_lines`) and those lines are judged on their own."""
    ignored = {label.strip() for label in ignore_labels if label.strip()}
    expanded = expand_pem_lines(secrets)
    pem_values = {value for value in secrets if "-----BEGIN" in value and "PRIVATE KEY" in value}
    out: dict[str, str] = {}
    skipped: dict[str, int] = {}

    def skip(reason: str) -> None:
        skipped[reason] = skipped.get(reason, 0) + 1

    for value, label in {**secrets, **expanded}.items():
        if value in pem_values:
            continue  # replaced by its body lines
        if len(value) < WINDOW:
            skip("too_short")
            continue
        if any(ch.isspace() for ch in value):
            skip("whitespace")
            continue
        bare_label = label.rsplit(":", 1)[-1].split("#", 1)[0]
        if label in ignored or bare_label in ignored:
            skip("ignored_label")
            continue
        if _NON_SECRET_LABEL_RE.search(bare_label) and not _URL_WITH_CREDS_RE.match(value):
            skip("identifier_label")
            continue
        if _TEST_LABEL_RE.search(bare_label):
            skip("test_label")
            continue
        if value.startswith(("/", "~/", "./")) or _URL_WITHOUT_CREDS_RE.match(value):
            skip("path_or_url")
            continue
        if value.startswith(_PUBLIC_VALUE_PREFIXES):
            skip("public_prefix")
            continue
        if len(set(value)) < 6:
            skip("few_distinct_characters")
            continue
        if _WORDLIKE_RE.match(value) and _entropy(value) < _WORDLIKE_MAX_ENTROPY:
            skip("wordlike")
            continue
        out[value] = label
    return out, skipped


def select_index_secrets(secrets: Mapping[str, str], *, ignore_labels: Iterable[str] = ()) -> dict[str, str]:
    """The values :func:`classify_index_secrets` keeps."""
    return classify_index_secrets(secrets, ignore_labels=ignore_labels)[0]


def source_signature(paths: Sequence[Path]) -> list[list[object]]:
    """``[[path, mtime_ns, size], ...]`` for existing ``paths`` — the cheap
    staleness fingerprint (one ``stat`` per source)."""
    sig: list[list[object]] = []
    for p in paths:
        try:
            st = p.stat()
        except OSError:
            continue
        sig.append([str(p), st.st_mtime_ns, st.st_size])
    return sig


def build_index(
    secrets: Mapping[str, str], *, sources: Sequence[Path] = (), salt: bytes | None = None
) -> dict[str, object]:
    """Build the digest index for ``{value: label}``. No plaintext value is
    present anywhere in the returned structure."""
    salt = salt if salt is not None else os.urandom(16)
    entries: dict[str, list[list[object]]] = {}
    for value, label in secrets.items():
        if len(value) < WINDOW:
            continue
        key = _digest(salt, value[:WINDOW], 8)
        entries.setdefault(key, []).append([len(value), _digest(salt, value, 16), label])
    return {
        "version": INDEX_VERSION,
        "window": WINDOW,
        "salt": salt.hex(),
        "built_at": time.time(),
        "count": len(secrets),
        "sources": source_signature(list(sources)),
        "entries": entries,
    }


def write_index(index: Mapping[str, object], path: Path | None = None) -> Path:
    """Atomically write ``index`` with mode 0600 (to ``default_index_path()``
    when no path is given). A parent directory that this call creates gets
    mode 0700; a directory that already exists keeps its mode."""
    import tempfile  # the CLI and tests write indexes; the hook never does

    path = path if path is not None else default_index_path()
    parent = path.parent
    created = not parent.exists()
    parent.mkdir(parents=True, exist_ok=True)
    if created:
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
    # A new, uniquely named file (O_EXCL, never an existing or linked one).
    fd, tmp_name = tempfile.mkstemp(dir=str(parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(index, fh)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return path


def _is_well_formed(data: object) -> bool:
    """True for a dict with the right version and window, a hex salt, and
    ``entries`` of ``{key: [[length, full_digest, label], ...]}``."""
    if not isinstance(data, dict) or data.get("version") != INDEX_VERSION or data.get("window") != WINDOW:
        return False
    salt = data.get("salt")
    if not isinstance(salt, str):
        return False
    try:
        bytes.fromhex(salt)
    except ValueError:
        return False
    entries = data.get("entries")
    if not isinstance(entries, dict):
        return False
    for key, rows in entries.items():
        if not isinstance(key, str) or not isinstance(rows, list):
            return False
        for row in rows:
            if not (
                isinstance(row, list)
                and len(row) == 3
                and isinstance(row[0], int)
                and not isinstance(row[0], bool)
                and isinstance(row[1], str)
                and isinstance(row[2], str)
            ):
                return False
    return True


def load_index(path: Path | None = None) -> dict[str, object] | None:
    """Load the index (from ``default_index_path()`` when no path is given), or
    None when it is absent, unreadable, malformed or of another version."""
    try:
        path = path if path is not None else default_index_path()
        with path.open(encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError, RecursionError):
        return None
    return data if _is_well_formed(data) else None


def staleness_reason(index: Mapping[str, object] | None, *, ttl_seconds: int = INDEX_TTL_SECONDS) -> str | None:
    """Why the index needs a rebuild (``missing`` / ``ttl`` /
    ``source_changed``), or None when it is fresh."""
    if not index:
        return "missing"
    try:
        if time.time() - float(index.get("built_at", 0)) > ttl_seconds:  # type: ignore[arg-type]
            return "ttl"
        recorded: Any = index.get("sources") or []
        current = source_signature([Path(row[0]) for row in recorded])
        if current != recorded:
            return "source_changed"
    except (TypeError, ValueError, IndexError):
        return "missing"
    return None


class KnownValueMatcher:
    """Match live secret values in text via the digest index."""

    def __init__(self, index: Mapping[str, object]) -> None:
        self._salt = bytes.fromhex(str(index.get("salt", "")))
        entries = index.get("entries")
        self._entries: dict[str, list[list[Any]]] = dict(entries) if isinstance(entries, dict) else {}

    def __bool__(self) -> bool:
        return bool(self._entries) and bool(self._salt)

    def find(self, text: str, *, max_chars: int = MAX_MATCH_CHARS) -> list[tuple[str, str]]:
        """``[(label, value), ...]`` for every indexed secret present in
        ``text``. The returned value is the in-memory literal from ``text``
        (the caller redacts it); nothing is persisted here."""
        if not self or not text:
            return []
        text = text[:max_chars]
        salt = self._salt
        hits: list[tuple[str, str]] = []
        seen: set[str] = set()
        for window in set(_WINDOW_RE.findall(text)):
            rows = self._entries.get(_digest(salt, window, 8))
            if not rows:
                continue
            for length, full, label in rows:
                start = 0
                while True:
                    i = text.find(window, start)
                    if i < 0:
                        break
                    candidate = text[i : i + int(length)]
                    if len(candidate) == int(length) and _digest(salt, candidate, 16) == full:
                        if candidate not in seen:
                            seen.add(candidate)
                            hits.append((str(label), candidate))
                        break
                    start = i + 1
        return hits


def direct_matches(text: str, secrets: Mapping[str, str], *, max_chars: int = MAX_MATCH_CHARS) -> list[tuple[str, str]]:
    """In-memory substring matcher for a small ``{value: label}`` set (e.g.
    the per-process env layer) — never persisted, so no digest needed."""
    if not text or not secrets:
        return []
    text = text[:max_chars]
    return [(label, value) for value, label in secrets.items() if value in text]


def env_layer_secrets(environ: Mapping[str, str]) -> dict[str, str]:
    """``{value: "ENV:<KEY>"}`` for secret-shaped variables in ``environ``
    (the hook's inherited session environment), filtered like the index."""
    raw = {val: f"ENV:{key}" for key, val in environ.items() if val and _SECRET_KEY_RE.search(key)}
    return select_index_secrets(raw)
