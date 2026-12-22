"""Shape detectors for credential VALUES in tool output.

Standard library only: the PostToolUse hook loads this module on every tool
call, so it stays cheap to import (regexes compile lazily on first use) and
pulls in no dependency.

Detection contract
------------------
``find_shape_leaks(text)`` returns :class:`Finding` objects. A finding carries
the literal VALUE (so the caller can redact exactly that literal from
transcripts) but its ``repr``/``str`` are value-free, so an accidental log or
print of a finding never re-leaks the secret.

Precision over recall for alerting. Each detector has its own gate, and a
candidate that fails it is not reported:

  * token-shaped detectors and the Authorization-header / JWT detectors:
    :func:`is_plausible_secret` (placeholders, documentation examples,
    template fields and low-entropy values are rejected);
  * AWS access key ids: the same gate with a lower entropy floor; the secret
    key after an id uses :func:`is_plausible_secret`;
  * connection strings (the user may be empty; a password with ``/`` in it or
    over 200 characters is not matched): a password of at least 8 characters
    that passes the same placeholder and template checks, is not the user
    name, is not a word (letters that stay mostly in one case, optionally
    followed by digits; from 12 letters on they must also read like words),
    and is not a well-known documentation password or a variable reference;
  * PEM private keys: base64 body lines only, at least 64 body characters;
  * payment cards: issuer prefix, length and Luhn check, minus published test
    numbers and identifier-shaped runs; an unseparated number also needs card
    words nearby or must stand alone as a line or quoted value;
  * Playwright call-log ``fill()`` arguments: the call-log credential-context
    rules below.

The known-value layer (``known_values.py``) is the recall backstop for values
that have no recognisable shape.

Work per call is bounded: the first ``MAX_SCAN_CHARS`` characters are scanned,
at most 50 PEM markers, 500 AWS key ids and 200 call-log lines are examined,
no pattern rescans text it has already passed, and a caller can pass a
wall-clock ``deadline`` to :func:`scan_shape_leaks`, which stops and reports
the scan as incomplete when it passes.

Severity vocabulary:
  * ``critical``   — a live-grade secret (AWS secret key / session token,
    Stripe live / webhook secret, Cloudflare, Anthropic API/OAuth, OpenAI,
    GitHub, Slack, Google OAuth client secret, SendGrid, npm, PEM private
    key, a credentialed connection string) and a Luhn-valid payment-card PAN
    with card vocabulary nearby or card grouping (``payment_card_pan`` —
    regulated card data, not a credential, but it must never sit in a
    transcript either).
  * ``high``       — a bearer credential that is usually short-lived or
    public-by-design (Authorization header value, JWT, Google ``AIza`` key),
    and a bare standalone / table-cell ``payment_card_pan`` (redacted the
    same, but lower confidence: numeric identifiers can pass the card
    checksum).
  * ``identifier`` — not itself a secret but always redacted (AWS access key
    id).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
import math
import re
import time
from typing import Any

__all__ = [
    "MAX_SCAN_CHARS",
    "PLAYWRIGHT_CALLLOG_TOKENS",
    "SEVERITY_RANK",
    "Finding",
    "dedupe_findings",
    "extract_text",
    "find_shape_leaks",
    "is_plausible_secret",
    "is_valid_pan",
    "luhn_ok",
    "map_strings",
    "pem_body_literals",
    "scan_shape_leaks",
    "shape_prefilter",
]

SEVERITY_RANK = {"identifier": 0, "high": 1, "critical": 2}

# Hard cap on how much text one detection pass looks at - a hook with a tight
# timeout must never regex a pathological multi-MB blob end to end.
MAX_SCAN_CHARS = 4_000_000
# Per-call caps on the detectors whose per-match work is not constant.
_PEM_MAX_BLOCKS = 50
_AWS_MAX_IDS = 500
_PW_MAX_MATCHES = 200
# Nesting depth that ``extract_text`` descends into a hook payload, counted
# from the value of ``tool_response`` / ``tool_input`` (the object itself is
# depth 0).
_MAX_PAYLOAD_DEPTH = 12


class _Budget:
    """A wall-clock limit shared by the detectors of one scan. ``check`` looks
    at the clock once per ``every`` calls and reports whether the limit has
    passed; once it has, it keeps saying so."""

    __slots__ = ("_calls", "expired", "limit")

    def __init__(self, limit: float | None) -> None:
        self.limit = limit
        self.expired = False
        self._calls = 0

    def check(self, every: int = 256) -> bool:
        if self.limit is None or self.expired:
            return self.expired
        self._calls += 1
        if self._calls % every == 0 and time.monotonic() > self.limit:
            self.expired = True
        return self.expired


class Finding:
    """One detected credential. ``value`` is the literal to redact - it is
    deliberately excluded from ``repr``/``str`` so a stray log line can never
    re-leak it."""

    __slots__ = ("detector", "severity", "value")

    def __init__(self, detector: str, severity: str, value: str) -> None:
        self.detector = detector
        self.severity = severity
        self.value = value

    @property
    def label(self) -> str:
        return f"SHAPE:{self.detector}"

    def __repr__(self) -> str:
        return f"Finding(detector={self.detector!r}, severity={self.severity!r}, len={len(self.value)})"

    __str__ = __repr__

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Finding) and (self.detector, self.severity, self.value) == (
            other.detector,
            other.severity,
            other.value,
        )

    def __hash__(self) -> int:
        return hash((self.detector, self.value))


# ---------------------------------------------------------------------------
# Precision gate
# ---------------------------------------------------------------------------
_PLACEHOLDER_MARKERS = (
    "example",
    "fake",
    "dummy",
    "sample",
    "placeholder",
    "redacted",
    "your_",
    "your-",
    "xxxxx",
    "changeme",
    "notreal",
    "not_real",
    "0000000000",
    "1234567890",
    "abcdefghij",
    "qwertyuiop",
)
_TEMPLATE_CHARS = ("${", "{{", "$(", "<", ">", "...", "***")

# Canonical public documentation examples - never a live credential.
_KNOWN_EXAMPLE_VALUES = frozenset(
    {
        # jwt.io default token signature (HS256, "your-256-bit-secret")
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    }
)


def _shannon_bits_per_char(value: str) -> float:
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def is_plausible_secret(value: str, *, min_len: int = 16, min_distinct: int = 8, min_entropy: float = 3.0) -> bool:
    """True when ``value`` looks like a REAL credential rather than a
    placeholder, doc example, template field, or low-entropy test fake."""
    if len(value) < min_len:
        return False
    lowered = value.lower()
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return False
    if any(tok in value for tok in _TEMPLATE_CHARS):
        return False
    if any(example in value for example in _KNOWN_EXAMPLE_VALUES):
        return False
    distinct = len(set(value))
    if distinct < min_distinct:
        return False
    most_common = max(value.count(ch) for ch in set(value))
    if most_common > 0.4 * len(value):
        return False
    return _shannon_bits_per_char(value) >= min_entropy


def _has_mixed_classes(value: str) -> bool:
    """True when ``value`` has an upper-case letter, a lower-case letter and a
    digit (so an empty string is not mixed)."""
    return any(c.isupper() for c in value) and any(c.islower() for c in value) and any(c.isdigit() for c in value)


class _Lazy:
    """A regex compiled on first use - most tool outputs trip no detector's
    prefilter, so the hot path never pays for compiling them."""

    __slots__ = ("_args", "_compiled")

    def __init__(self, pattern: str, flags: int = 0) -> None:
        self._args = (pattern, flags)
        self._compiled: re.Pattern[str] | None = None

    @property
    def rx(self) -> re.Pattern[str]:
        if self._compiled is None:
            self._compiled = re.compile(*self._args)
        return self._compiled

    @property
    def pattern(self) -> str:
        return self._args[0]

    def finditer(self, text: str) -> Iterator[re.Match[str]]:
        return self.rx.finditer(text)

    def match(self, text: str) -> re.Match[str] | None:
        return self.rx.match(text)


# ---------------------------------------------------------------------------
# Detector table
# ---------------------------------------------------------------------------
# Each entry: (name, severity, case-sensitive prefilter tokens, lower-cased
# prefilter tokens, compiled regex with a ``v`` group). A detector's regex
# only runs when one of its prefilter tokens is present in the text.
_NB = r"(?<![A-Za-z0-9_\-])"  # left boundary for prefixed tokens

_AWS_ID_RE = _Lazy(r"(?<![A-Z0-9])(?P<v>(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})(?![A-Z0-9])")
_AWS_SECRET_KW_RE = _Lazy(r"(?i)secret_?access_?key[\"']?\s*[:=]\s*[\"']?(?P<v>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])")
_AWS_SESSION_RE = _Lazy(r"(?i)(?:session|security)_?token[\"']?\s*[:=]\s*[\"']?(?P<v>[A-Za-z0-9/+=]{100,})")
_B64_40_RE = _Lazy(r"(?<![A-Za-z0-9/+])(?P<v>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])")

_SIMPLE_DETECTORS: tuple[tuple[str, str, tuple[str, ...], tuple[str, ...], _Lazy], ...] = (
    (
        "aws_secret_access_key",
        "critical",
        (),
        ("secret_access_key", "secretaccesskey", "secret_accesskey", "secretaccess_key"),
        _AWS_SECRET_KW_RE,
    ),
    (
        "aws_session_token",
        "critical",
        (),
        ("session_token", "sessiontoken", "security_token", "securitytoken"),
        _AWS_SESSION_RE,
    ),
    (
        "stripe_live_key",
        "critical",
        ("sk_live_", "rk_live_"),
        (),
        _Lazy(_NB + r"(?P<v>(?:sk|rk)_live_[A-Za-z0-9]{20,})"),
    ),
    ("stripe_webhook_secret", "critical", ("whsec_",), (), _Lazy(_NB + r"(?P<v>whsec_[A-Za-z0-9+/=]{24,})")),
    (
        "cloudflare_api_token",
        "critical",
        ("cfat_", "cfut_"),
        (),
        _Lazy(_NB + r"(?P<v>cf(?:at|ut)_[A-Za-z0-9_\-]{30,})"),
    ),
    (
        "anthropic_api_key",
        "critical",
        ("sk-ant-api", "sk-ant-admin"),
        (),
        _Lazy(_NB + r"(?P<v>sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{20,})"),
    ),
    (
        # Claude Code OAuth access token (``sk-ant-oat``).
        "anthropic_oauth_token",
        "critical",
        ("sk-ant-oat",),
        (),
        _Lazy(_NB + r"(?P<v>sk-ant-oat\d{2}-[A-Za-z0-9_\-]{20,})"),
    ),
    (
        "openai_api_key",
        "critical",
        ("sk-proj-", "sk-svcacct-", "sk-admin-", "T3BlbkFJ"),
        (),
        _Lazy(_NB + r"(?P<v>sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})"),
    ),
    (
        "github_token",
        "critical",
        ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
        (),
        _Lazy(_NB + r"(?P<v>gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{40,255})"),
    ),
    (
        # Slack bot/user/legacy tokens (``xoxb-``, ``xoxp-`` ...), app-level
        # tokens (``xapp-``) and rotating tokens (``xoxe-``, ``xoxe.xoxp-``).
        "slack_token",
        "critical",
        ("xox", "xapp-"),
        (),
        _Lazy(
            _NB + r"(?P<v>xox[abposr]-(?:2-)?[0-9]{6,}-[A-Za-z0-9\-]{10,}"
            r"|xapp-[0-9]-[A-Za-z0-9]{8,}-[0-9]{6,}-[A-Za-z0-9]{20,}"
            r"|xoxe(?:\.xox[bp])?-[0-9]-[A-Za-z0-9_\-]{40,})"
        ),
    ),
    (
        "google_oauth_client_secret",
        "critical",
        ("GOCSPX-",),
        (),
        _Lazy(_NB + r"(?P<v>GOCSPX-[A-Za-z0-9_\-]{24,})"),
    ),
    ("google_api_key", "high", ("AIza",), (), _Lazy(_NB + r"(?P<v>AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])")),
    (
        "sendgrid_api_key",
        "critical",
        ("SG.",),
        (),
        _Lazy(_NB + r"(?P<v>SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})(?![A-Za-z0-9_\-])"),
    ),
    ("npm_token", "critical", ("npm_",), (), _Lazy(_NB + r"(?P<v>npm_[A-Za-z0-9]{36})(?![A-Za-z0-9])")),
    # cloudflared tunnel credentials JSON (~/.cloudflared/<uuid>.json). The
    # TunnelSecret lets anyone run the tunnel (hijack its public hostnames).
    # Matches raw JSON and the JSON-escaped form found in transcript JSONL.
    (
        "cloudflare_tunnel_secret",
        "critical",
        ("TunnelSecret",),
        (),
        _Lazy(r"TunnelSecret\\*\"\s*:\s*\\*\"(?P<v>[A-Za-z0-9+/]{32,}={0,2})"),
    ),
    (
        "authorization_header",
        "high",
        (),
        ("authorization",),
        _Lazy(r"(?i)authorization[\"']?\s*[:=]\s*[\"']?(?:bearer|basic|token)\s+(?P<v>[A-Za-z0-9._~+/\-]{20,}=*)"),
    ),
    (
        "jwt",
        "high",
        ("eyJ",),
        (),
        _Lazy(r"(?<![A-Za-z0-9_\-])(?P<v>eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,})"),
    ),
)

_PEM_BEGIN_RE = _Lazy(r"-----BEGIN (?P<kind>[A-Z0-9 ]*?)PRIVATE KEY(?: BLOCK)?-----")
_PEM_LINE_RE = _Lazy(r"^[A-Za-z0-9+/=]{16,}$")
_PEM_SHORT_LINE_RE = _Lazy(r"^[A-Za-z0-9+/=]{4,15}$")
_PEM_HEADER_RE = _Lazy(r"^(?:Proc-Type|DEK-Info|Version|Comment|Hash)\s*:", re.IGNORECASE)
_PEM_MIN_BODY_CHARS = 64

# Credentialed connection strings (DSNs): scheme://user:password@host. Only
# the password portion is treated as the secret VALUE (the scheme, user and
# host are not).
# The user may be empty (``redis://:password@host``). A password containing
# ``/`` (which a URL requires to be percent-encoded) or longer than 200
# characters is not matched.
_DSN_RE = _Lazy(r"(?i)\b[a-z][a-z0-9+.\-]{1,20}://(?P<user>[^\s:@/]{0,64}):(?P<v>[^\s@/]{4,200})@[^\s/]+")
_DSN_MIN_PASSWORD_CHARS = 8
# Passwords that appear in documentation and quick-start examples. A DSN
# using one is an example, not a credential.
_DSN_EXAMPLE_PASSWORDS = frozenset(
    {
        "password",
        "passw0rd",
        "p@ssw0rd",
        "pa55word",
        "admin",
        "administrator",
        "changeme",
        "letmein",
        "welcome1",
        "qwerty123",
        "12345678",
        "123456789",
        "hunter2",
        "postgres",
        "postgresql",
        "mysql",
        "mariadb",
        "mongodb",
        "redis",
        "rabbitmq",
        "username",
        "secret",
        "supersecret",
        "mypassword",
        "yourpassword",
        "dbpassword",
        "pgpassword",
        "testing",
        "test1234",
        "x-oauth-basic",  # the placeholder password of a URL that carries a token as its user name
    }
)
# A password written as a variable reference (``$VAR``, ``{var}``) or as an
# upper-case identifier with underscores (``DB_PASSWORD``).
_DSN_REFERENCE_RE = _Lazy(r"^(?:\$[A-Za-z_]\w*|\{[A-Za-z_]\w*\}|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)$")
_DSN_EXAMPLE_SUBSTRINGS = ("password", "passwd", "secret")
# Letters, optionally followed by digits ("elephant", "redispass", "admin123",
# "HunterGatherer"): dictionary-style when the letters stay mostly in one case.
# A generated letters-only password switches case about every other character.
# From 12 letters on, the letters must also read like words (at least three
# vowels in ten letters, no run of more than four consonants): a random
# 12-letter lower-case string rarely does.
_DSN_LETTERS_AND_DIGITS_RE = _Lazy(r"^([A-Za-z]+)[0-9]*$")
_DSN_MAX_CASE_CHANGES_TENTHS = 3  # case changes per adjacent pair of letters, in tenths
_DSN_WORD_CHECK_FROM_LETTERS = 12
_DSN_MIN_VOWEL_TENTHS = 3
_DSN_MAX_CONSONANT_RUN = 4
_VOWELS = frozenset("aeiouAEIOU")
# Common look-alike substitutions, undone before the example-word check
# ("p@ssw0rd", "s3cr3t").
_LEET_TABLE = str.maketrans({"@": "a", "4": "a", "3": "e", "1": "i", "0": "o", "$": "s", "5": "s", "7": "t"})


def _reads_like_words(letters: str) -> bool:
    """True when ``letters`` has enough vowels and no long run of consonants."""
    vowels = 0
    run = 0
    for ch in letters:
        if ch in _VOWELS:
            vowels += 1
            run = 0
        else:
            run += 1
            if run > _DSN_MAX_CONSONANT_RUN:
                return False
    return vowels * 10 >= _DSN_MIN_VOWEL_TENTHS * len(letters)


def _is_dictionary_style(value: str) -> bool:
    match = _DSN_LETTERS_AND_DIGITS_RE.rx.match(value)
    if not match:
        return False
    letters = match.group(1)
    changes = sum(1 for a, b in zip(letters, letters[1:]) if a.isupper() != b.isupper())
    if changes * 10 > _DSN_MAX_CASE_CHANGES_TENTHS * max(len(letters) - 1, 0):
        return False
    return len(letters) < _DSN_WORD_CHECK_FROM_LETTERS or _reads_like_words(letters)


_ALL_CASE_TOKENS = tuple(
    sorted({t for d in _SIMPLE_DETECTORS for t in d[2]} | {"AKIA", "ASIA", "ABIA", "ACCA", "PRIVATE KEY"})
)
_ALL_LOWER_TOKENS = tuple(sorted({t for d in _SIMPLE_DETECTORS for t in d[3]}))


def _contains_any(haystack: str, tokens: Iterable[str]) -> bool:
    """True when at least one of ``tokens`` occurs in ``haystack`` (False for
    no tokens)."""
    for tok in tokens:
        if tok in haystack:
            return True
    return False


def shape_prefilter(text: str) -> bool:
    """Near-zero-cost gate: True if ANY detector could possibly match. Plain
    substring checks only - can over-trigger the regex pass, never under."""
    if _contains_any(text, _ALL_CASE_TOKENS) or _contains_any(text, PLAYWRIGHT_CALLLOG_TOKENS):
        return True
    if "://" in text:
        return True  # DSN detector prefilter
    return _contains_any(text.lower(), _ALL_LOWER_TOKENS)


def pem_body_literals(text: str) -> list[str]:
    """Base64 body lines of every PEM private-key block in ``text`` (handles
    both real newlines and JSON-escaped ``\\n``). Only consecutive pure-base64
    lines directly after the BEGIN marker count, and a block needs at least
    ``_PEM_MIN_BODY_CHARS`` of body - so a source line that merely MENTIONS the
    BEGIN marker never yields a finding. A truncated block (no END line, e.g.
    ``head -5 key.pem``) still yields its visible body lines."""
    literals: list[str] = []
    for blocks_seen, m in enumerate(_PEM_BEGIN_RE.finditer(text)):
        if blocks_seen >= _PEM_MAX_BLOCKS:
            break
        tail = text[m.end() : m.end() + 20000].replace("\\r\\n", "\n").replace("\\n", "\n").replace("\\r", "\n")
        body: list[str] = []
        started = False
        for raw in tail.split("\n"):
            line = raw.strip().strip("\"',\\")
            if not started and (not line or _PEM_HEADER_RE.match(line)):
                continue
            if _PEM_LINE_RE.match(line):
                started = True
                body.append(line)
                continue
            if started and _PEM_SHORT_LINE_RE.match(line):
                body.append(line)  # the last line of a key is usually shorter than the others
            break
        if sum(len(b) for b in body) >= _PEM_MIN_BODY_CHARS:
            literals.extend(b for b in body if len(set(b)) >= 8)
    return literals


def _iter_simple(text: str, lowered: str, budget: _Budget) -> Iterator[Finding]:
    for name, severity, case_tokens, lower_tokens, regex in _SIMPLE_DETECTORS:
        if budget.check(1):
            return
        if not (_contains_any(text, case_tokens) or _contains_any(lowered, lower_tokens)):
            continue
        for m in regex.finditer(text):
            if budget.check():
                return
            value = m.group("v")
            if name == "aws_secret_access_key" and not _has_mixed_classes(value):
                continue
            if is_plausible_secret(value):
                yield Finding(name, severity, value)


def _iter_aws(text: str, budget: _Budget) -> Iterator[Finding]:
    """AWS access key ids (identifier) + a 40-char secret sitting within 300
    chars AFTER an id (CSV credential exports, ``aws configure`` listings,
    ``grep`` output of a credentials file). At most ``_AWS_MAX_IDS`` ids are
    examined per call."""
    if not _contains_any(text, ("AKIA", "ASIA", "ABIA", "ACCA")):
        return
    for ids_seen, m in enumerate(_AWS_ID_RE.finditer(text)):
        if ids_seen >= _AWS_MAX_IDS or budget.check():
            break
        key_id = m.group("v")
        if not is_plausible_secret(key_id, min_len=20, min_distinct=8, min_entropy=2.5):
            continue
        yield Finding("aws_access_key_id", "identifier", key_id)
        window = text[m.end() : m.end() + 300]
        for s in _B64_40_RE.finditer(window):
            candidate = s.group("v")
            if _has_mixed_classes(candidate) and is_plausible_secret(candidate):
                yield Finding("aws_secret_access_key", "critical", candidate)


def _dsn_password_plausible(user: str, value: str) -> bool:
    """True when a connection-string password looks like a real credential
    rather than a documentation example or a template."""
    lowered = value.lower()
    if lowered == user.lower() or lowered in _DSN_EXAMPLE_PASSWORDS:
        return False
    if _contains_any(lowered.translate(_LEET_TABLE), _DSN_EXAMPLE_SUBSTRINGS):
        return False
    if _DSN_REFERENCE_RE.rx.match(value) or _is_dictionary_style(value):
        return False
    return is_plausible_secret(value, min_len=_DSN_MIN_PASSWORD_CHARS, min_distinct=4, min_entropy=2.0)


def _iter_dsn(text: str, budget: _Budget) -> Iterator[Finding]:
    """Credentialed connection strings (``scheme://user:PASSWORD@host``). Only
    the password portion is yielded as the secret value, and only when it
    passes :func:`_dsn_password_plausible`."""
    if "://" not in text or "@" not in text:
        return
    for m in _DSN_RE.finditer(text):
        if budget.check():
            return
        value = m.group("v")
        if _dsn_password_plausible(m.group("user"), value):
            yield Finding("credentialed_connection_string", "critical", value)


# ---------------------------------------------------------------------------
# Payment-card PAN (Luhn + IIN gated)
# ---------------------------------------------------------------------------
# None of the token-prefixed detectors above can see a bare digit run, so card
# numbers get their own pass: a cheap digit-run prefilter, then candidate
# grouping, then an issuer-prefix (IIN) + length + Luhn gate, then a reject
# list for well-known test cards and synthetic shapes.
#
# Precision notes: Visa is accepted at 16 digits only (13-digit Visa is
# retired, and 13-digit identifiers would otherwise flood). Numbers that start
# with 1/7/8/9/0 (epoch milliseconds, snowflake ids) never pass the IIN gate.
# A separated candidate must use ONE separator consistently and look like card
# grouping (first group 4 digits, groups 3-6).
_PAN_PREFILTER_RE = _Lazy(r"[0-9](?:[ \-]?[0-9]){12}")
# Maximal digit-group run (finditer always starts at the FIRST digit of a run,
# so no lookbehind is needed). No lookaround => no backtracking, linear time.
# Both boundaries are checked in Python so JSON escapes (``\n`` / ``\"`` in a
# transcript JSONL line) count as boundaries, not as glue.
_PAN_RUN_RE = _Lazy(r"[0-9]+(?:[ \-][0-9]+)*")
# Boundary chars that tie a digit run to a URL / path / identifier / amount
# rather than free text ("/items/<n>/", "<n>_<n>", "?id=<n>", "<n>.jpg",
# "+<phone>", "$<amount>").
_PAN_LEFT_STOP = frozenset("_./=&?@+$%\\")
_PAN_RIGHT_STOP = frozenset("_/?&@%=\\")
# Backslash escapes that are whitespace / quotes in JSON-escaped text.
_JSON_ESCAPES = frozenset("ntr\"'")
# An UNSEPARATED digit run only counts when it has card vocabulary nearby or
# stands alone (a whole line / message / quoted value). Numeric identifiers in
# logs and tables pass the card checksum about one time in ten, so a bare
# standalone number is weak evidence on its own.
_PAN_CONTEXT_RE = _Lazy(
    r"(?i)(?:\bcards?\b|\bvisa\b|master\s?card|\bamex\b|american express|\bdiscover\b|\bcredit\b|\bdebit\b"
    r"|\bcc[#:n]?\b|\bcvv2?\b|\bcvc2?\b|\bexp(?:iry|iration|ires)?\b|\bbilling\b|\bpayment\b|\bcharge\b|\bpan\b)"
)
# Identifier vocabulary. A WEAK match (standalone / table cell, no card words)
# next to one of these words is a numeric identifier, not a card.
_PAN_IDENTIFIER_WORD_RE = _Lazy(
    r"(?i)(?:\bids?\b|identifier|\brefs?\b|reference|\border\b|\binvoice\b|\bticket\b|tracking|\bserial\b"
    r"|\bsku\b|\brecord\b|\brow\b|\bentry\b|\btrace\b|\brequest\b|\bbatch\b|\bjob\b|\bhandle\b)"
)
_PAN_CONTEXT_BEFORE = 48
_PAN_CONTEXT_AFTER = 32
_STANDALONE_LEFT = ("\n", "\\n", "\\r", "\\t", '"', "'", ">", "\t", "|")
_STANDALONE_RIGHT = ("\n", "\\n", "\\r", "\\t", '"', "'", "<", '\\"', "\t", ".", "!", "?", "|")
# A run that is the VALUE of an id-like key ("id": "...", order_id=...) is an
# identifier, not a card. "card number: <pan>" stays detected.
_PAN_ID_KEY_RE = _Lazy(
    r"(?i)(?:\bid|_id|ids|\bpk|uuid|hash|_key|\bkey|sid|guid)\\?[\"']?\s*[:=#]?\s*\[?\s*\\?[\"']?\s*$"
)
_PAN_MIN_DIGITS = 13
_PAN_MAX_DIGITS = 19

# Published test PANs (Stripe / Braintree / Adyen / PayPal docs). Digits only.
_TEST_PANS = frozenset(
    {
        "4242424242424242",
        "4111111111111111",
        "4012888888881881",
        "4000056655665556",
        "4000002500003155",
        "4000002760003184",
        "4000003800000446",
        "4000000000003220",
        "4000000000009995",
        "4000000000000002",
        "4000000000000069",
        "4000000000000127",
        "4000000000000119",
        "4000000000000077",
        "4000000000000341",
        "4100000000000019",
        "4222222222222",
        "4917610000000000",
        "4462030000000000",
        "4917300800000000",
        "4484070000000000",
        "5555555555554444",
        "5200828282828210",
        "5105105105105100",
        "5454545454545454",
        "2223003122003222",
        "2223000048400011",
        "2221000000000009",
        "378282246310005",
        "371449635398431",
        "378734493671000",
        "340000000000009",
        "6011111111111117",
        "6011000990139424",
        "6011000400000000",
        "6011981111111113",
        "6011601160116611",
        "3056930009020004",
        "36227206271667",
        "30569309025904",
        "38520000023237",
        "3566002020360505",
        "3530111333300000",
        "3566111111111113",
        "6200000000000005",
        "6205500000000000004",
        "6243030000000001",
        "6703444444444449",
        "6759649826438453",
        "5019717010103742",
    }
)
_SEQ_PLACEHOLDERS = ("123456789", "987654321", "012345678")


def luhn_ok(digits: str) -> bool:
    """Luhn (mod-10) checksum over a digits-only string."""
    total = 0
    parity = len(digits) % 2
    for i, ch in enumerate(digits):
        d = ord(ch) - 48
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _iin_ok(d: str) -> bool:
    """True when ``d``'s issuer prefix + length match a real card network."""
    n = len(d)
    p2 = int(d[:2])
    p3 = int(d[:3])
    p4 = int(d[:4])
    # Lengths are the ones networks issue in practice. 13/19-digit Visa and
    # 17-19-digit Discover/JCB/Mir exist on paper but are vanishingly rare, while
    # long numeric identifiers are everywhere - the precision trade is
    # deliberate.
    if d[0] == "4":
        return n == 16  # Visa
    if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:
        return n == 16  # Mastercard
    if p2 in (34, 37):
        return n == 15  # Amex
    if 2200 <= p4 <= 2204:
        return n == 16  # Mir
    if p4 == 6011 or 644 <= p3 <= 649 or p2 == 65:
        return n == 16  # Discover
    if p2 == 62:
        return 16 <= n <= 19  # UnionPay (incl. Discover 622126-622925)
    if 3528 <= p4 <= 3589:
        return n == 16  # JCB
    if 300 <= p3 <= 305 or p4 == 3095 or p2 in (36, 38, 39):
        return n in (14, 16)  # Diners
    if p4 in (5018, 5020, 5038, 5893, 6304, 6759, 6761, 6762, 6763):
        return 16 <= n <= 19  # Maestro
    return False


def _synthetic_pan(d: str) -> bool:
    """Doc/test/placeholder card numbers - never a real PAN."""
    if d in _TEST_PANS or len(set(d)) < 4:
        return True
    if any(seq in d for seq in _SEQ_PLACEHOLDERS):
        return True
    run = 1
    for i in range(1, len(d)):
        run = run + 1 if d[i] == d[i - 1] else 1
        if run >= 6:
            return True
    return False


def is_valid_pan(digits: str) -> bool:
    """IIN + length + Luhn gate, minus known test / synthetic numbers."""
    return (
        digits.isdigit()
        and _PAN_MIN_DIGITS <= len(digits) <= _PAN_MAX_DIGITS
        and _iin_ok(digits)
        and luhn_ok(digits)
        and not _synthetic_pan(digits)
    )


def _pan_candidates_in_run(run: str, budget: _Budget) -> Iterator[tuple[int, str]]:
    """``(offset_in_run, literal)`` for the card-shaped literals inside one
    maximal digit-group run. Unseparated groups must be a whole PAN; separated
    groups are tried as contiguous sub-sequences (longest first) so a trailing
    expiry / CVV group or a leading reference number does not hide the PAN.
    Offsets come from a running sum, so the work is linear in the run. Stops
    early when ``budget`` has expired."""
    groups = re.split(r"([ \-])", run)
    nums = groups[0::2]
    seps = groups[1::2]
    starts: list[int] = []
    position = 0
    for g in nums:
        starts.append(position)
        position += len(g) + 1  # one separator character between groups
    for k, g in enumerate(nums):
        if _PAN_MIN_DIGITS <= len(g) <= _PAN_MAX_DIGITS:
            yield starts[k], g
    if len(nums) < 2:
        return
    for i in range(len(nums)):
        if budget.check():
            return
        if len(nums[i]) != 4:
            continue
        total = len(nums[i])
        best: int | None = None
        for j in range(i + 1, len(nums)):
            if seps[j - 1] != seps[i] or not 3 <= len(nums[j]) <= 6:
                break
            total += len(nums[j])
            if total > _PAN_MAX_DIGITS:
                break
            if total >= _PAN_MIN_DIGITS and is_valid_pan("".join(nums[i : j + 1])):
                best = j
        if best is not None:
            yield starts[i], seps[i].join(nums[i : best + 1])


def _left_boundary_ok(text: str, start: int) -> bool:
    if start == 0:
        return True
    prev = text[start - 1]
    if prev.isalpha() and start >= 2 and text[start - 2] == "\\" and prev in _JSON_ESCAPES:
        return True  # "...\n<digits>" in JSON-escaped text
    return not (prev.isalnum() or prev in _PAN_LEFT_STOP)


def _right_glued(text: str, end: int) -> bool:
    """True when the char(s) after ``end`` glue the run to a non-card token."""
    nxt = text[end : end + 2]
    if not nxt:
        return False
    if nxt[0] == "\\" and len(nxt) == 2 and nxt[1] in _JSON_ESCAPES:
        return False  # "<digits>\n" / "<digits>\"" in JSON-escaped text
    if nxt[0].isalnum() or nxt[0] in _PAN_RIGHT_STOP:
        return True
    return len(nxt) == 2 and nxt[0] == "." and nxt[1].isalnum()  # "<digits>.jpg"


def _standalone(text: str, start: int, end: int) -> bool:
    """The literal is a whole line / message / quoted value."""
    lo = max(0, start - 16)
    before = text[lo:start].rstrip(" ")
    if before.endswith(("->", "=>")):
        return False  # "created -> <id>" is an arrow, not a tag close
    left_ok = (not before and lo == 0) or before.endswith(_STANDALONE_LEFT)
    hi = end + 16
    after = text[end:hi].lstrip(" ")
    right_ok = (not after and hi >= len(text)) or after.startswith(_STANDALONE_RIGHT)
    return left_ok and right_ok


def _looks_like_id_list(literal: str) -> bool:
    """ "1203 1204 1207 1209" - a list of nearby 4-digit ids, not card grouping
    (the 4 groups of a real PAN are effectively random; all within 1500 of
    each other happens < 1% of the time)."""
    groups = re.split(r"[ \-]", literal)
    if len(groups) < 3 or any(len(g) != 4 for g in groups):
        return False
    values = [int(g) for g in groups]
    return max(values) - min(values) <= 1500


def _has_identifier_context(text: str, start: int, end: int) -> bool:
    window = text[max(0, start - _PAN_CONTEXT_BEFORE) : start] + " " + text[end : end + _PAN_CONTEXT_AFTER]
    return bool(_PAN_IDENTIFIER_WORD_RE.rx.search(window))


def _has_card_context(text: str, start: int, end: int) -> bool:
    window = text[max(0, start - _PAN_CONTEXT_BEFORE) : start] + " " + text[end : end + _PAN_CONTEXT_AFTER]
    return bool(_PAN_CONTEXT_RE.rx.search(window))


def _find_pan(text: str, budget: _Budget) -> dict[str, bool]:
    """``{literal: strong}`` for every distinct Luhn-valid card number in
    ``text``, exactly as written (separators kept, so the literal can be
    redacted). ``strong`` = card vocabulary nearby, or a card-grouped number
    that is its whole digit run; a bare standalone / table-cell number is weak
    (still a card number, lower alert severity).

    An UNSEPARATED run must have card vocabulary within a few words, or stand
    alone as a whole line / message / quoted value. Card-grouped runs
    ("dddd dddd dddd dddd") always count."""
    if not text or not _PAN_PREFILTER_RE.rx.search(text):
        return {}
    out: dict[str, bool] = {}
    for m in _PAN_RUN_RE.finditer(text):
        if budget.check():
            break
        run = m.group(0)
        if len(run) < _PAN_MIN_DIGITS or not _left_boundary_ok(text, m.start()):
            continue
        if _right_glued(text, m.end()):
            # The LAST group is glued to a path / id / filename / "MM/YY"
            # expiry. Drop that group; a single-group run is not a PAN.
            cut = max(run.rfind(" "), run.rfind("-"))
            if cut < 0:
                continue
            run = run[:cut]
            if len(run) < _PAN_MIN_DIGITS:
                continue
        if _PAN_ID_KEY_RE.rx.search(text[max(0, m.start() - 24) : m.start()]):
            continue
        for offset, cand in _pan_candidates_in_run(run, budget):
            if budget.check():
                break
            if cand in out or not is_valid_pan(cand.replace(" ", "").replace("-", "")):
                continue
            start = m.start() + offset
            end = start + len(cand)
            grouped_whole = cand == run and not cand.isdigit() and not _looks_like_id_list(cand)
            strong = grouped_whole or _has_card_context(text, start, end)
            # Only a card-GROUPED number that is its whole digit run is
            # accepted bare; an unseparated run, or a 4-digit-group window cut
            # out of a longer list ("1203 1204 ... 1209"), needs card vocabulary
            # nearby or (unseparated) to stand alone as a line / quoted value /
            # table cell.
            if not strong:
                if not (cand.isdigit() and _standalone(text, start, end)):
                    continue
                if _has_identifier_context(text, start, end):
                    continue  # weak match beside identifier vocabulary
            out[cand] = strong
    return out


def _iter_pan(text: str, budget: _Budget) -> Iterator[Finding]:
    """Strong PANs (card words nearby / card-grouped) are ``critical``; a bare
    standalone or table-cell number is ``high`` - still redacted everywhere,
    but lower confidence (numeric identifiers can pass the card checksum)."""
    for literal, strong in _find_pan(text, budget).items():
        yield Finding("payment_card_pan", "critical" if strong else "high", literal)


# ---------------------------------------------------------------------------
# Playwright call-log fill / type arguments
# ---------------------------------------------------------------------------
# Playwright's TimeoutError / Error messages embed the action's "Call log:",
# and the server logs the LITERAL argument of Locator.fill()
# (``  fill("<value>")``) and of Locator.type() / press_sequentially()
# (``elementHandle.type("<value>")``), unescaped. A browser login that timed
# out therefore prints the just-typed password into tool output. Every
# call-log line is rendered as ``  - <message>``, so the detector anchors on
# that bullet (code such as ``await page.fill("#pw", x)`` never matches). Two
# forms: raw text (live tool output) and JSON-escaped text (a transcript JSONL
# line). A value that contains a line break is not matched. The selector /
# resolved-element lines that precede the value in the SAME call log decide
# the severity:
#   * credential-like target (password / passwd / pin / secret / token / otp /
#     mfa / 2fa / ``type="password"`` …) -> ``critical``, any value >= 6 chars;
#   * anything else -> ``high`` only when the value itself looks like a token
#     (no whitespace, upper+lower+digit, passes :func:`is_plausible_secret`) -
#     a search box / email / plain name stays untouched.
PLAYWRIGHT_CALLLOG_TOKENS: tuple[str, ...] = ('fill("', 'fill(\\"', 'elementHandle.type("', 'elementHandle.type(\\"')
_PW_RAW_RE = _Lazy(r'(?m)^[ \t]*-[ \t]+(?P<op>fill|elementHandle\.type)\("(?P<v>[^\r\n]*)"\)[ \t]*\r?$')
# JSON-escaped form. The value is a run of plain characters and two-character
# escapes; an escaped line break (``\n`` / ``\r``) ends the line, so the value
# of one bullet never reaches into the next bullet. That keeps the work per
# bullet inside its own line (linear overall), and the group is also bounded.
_PW_ESC_RE = _Lazy(
    r'(?:\\[nr]|^)[ \t]*-[ \t]+(?P<op>fill|elementHandle\.type)\(\\"'
    r'(?P<v>(?:[^"\\\r\n]|\\[^nr\r\n]){0,2048}?)\\"\)'
    r'(?=[ \t]*(?:\\[nr]|"|$))'
)
_PW_CREDENTIAL_CONTEXT_RE = _Lazy(
    r"(?i)(?:pass(?:word|wd|code|phrase)|(?<![a-z])(?:pass|pwd|pin|otp|totp|mfa|2fa|cvv|cvc)(?![a-z])|secret"
    r"|token|one[-_ ]?time|verif(?:y|ication)[-_ ]?code|security[-_ ]?code|auth[-_ ]?code|api[-_ ]?key"
    r"|credential|autocomplete=\\*[\"']?(?:current|new)-password|type=\\*[\"']?password)"
)
_PW_CONTEXT_CHARS = 1500
_PW_CREDENTIAL_MIN_LEN = 6
_PW_MAX_VALUE_CHARS = 512


def _pw_unescape(value: str) -> str | None:
    """JSON-unescape a value captured from an escaped transcript line."""
    import json  # local: only reached on a call-log hit, keeps the hot path lean

    try:
        out = json.loads(f'"{value}"')
    except ValueError:
        return None
    return out if isinstance(out, str) else None


def _pw_call_log_context(text: str, start: int) -> str:
    """The text of THIS action's call log before ``start`` (the selector,
    ``locator resolved to <input …>`` lines), bounded to ``_PW_CONTEXT_CHARS``."""
    window = text[max(0, start - _PW_CONTEXT_CHARS) : start]
    header = window.rfind("Call log:")
    return window[header:] if header >= 0 else window[-400:]


_PW_SLICE_CHARS = 32_768
_PW_SLICE_OVERLAP = 4_096  # longer than any bullet that can be reported


def _pw_matches(regex: _Lazy, text: str, budget: _Budget) -> Iterator[tuple[re.Match[str], int]]:
    """``(match, offset)`` for each match of ``regex`` in ``text``, looked for
    in slices with a clock look before each, so text that starts many bullets
    and ends none cannot run the scan past its deadline. ``offset`` is added to
    the match's positions to get positions in ``text``. A match belongs to the
    slice it starts in; a slice reads past its end and starts two characters
    early, so a bullet cut by a boundary is still seen whole and the start of a
    slice is never mistaken for the start of a line."""
    for base in range(0, len(text), _PW_SLICE_CHARS):
        if budget.check(1):
            return
        low = max(0, base - 2)
        chunk = text[low : base + _PW_SLICE_CHARS + _PW_SLICE_OVERLAP]
        for m in regex.finditer(chunk):
            start = low + m.start()
            if start < base:
                continue
            if start >= base + _PW_SLICE_CHARS:
                break
            yield m, low


def _iter_playwright_calllog(text: str, budget: _Budget) -> Iterator[Finding]:
    """Call-log ``fill()`` / ``type()`` arguments. At most ``_PW_MAX_MATCHES``
    bullets are examined per call (each one costs a context search)."""
    if not _contains_any(text, PLAYWRIGHT_CALLLOG_TOKENS):
        return
    seen: set[str] = set()
    examined = 0
    for regex, escaped in ((_PW_RAW_RE, False), (_PW_ESC_RE, True)):
        for m, offset in _pw_matches(regex, text, budget):
            examined += 1
            if examined > _PW_MAX_MATCHES or budget.check():
                return
            value: str | None = m.group("v")
            if escaped and value:
                value = _pw_unescape(value)
            if not value or len(value) > _PW_MAX_VALUE_CHARS or value in seen:
                continue
            if any(tok in value for tok in ("${", "{{", "***")) or value.startswith("[REDACTED"):
                continue
            credential = bool(_PW_CREDENTIAL_CONTEXT_RE.rx.search(_pw_call_log_context(text, offset + m.start())))
            if credential and len(value) >= _PW_CREDENTIAL_MIN_LEN:
                seen.add(value)
                yield Finding("playwright_calllog_credential_fill", "critical", value)
            elif not any(ch.isspace() for ch in value) and _has_mixed_classes(value) and is_plausible_secret(value):
                seen.add(value)
                yield Finding("playwright_calllog_fill", "high", value)


def scan_shape_leaks(text: str, *, deadline: float | None = None) -> tuple[list[Finding], bool]:
    """``(findings, complete)`` for the first ``MAX_SCAN_CHARS`` characters of
    ``text`` (text after that point is not scanned). ``deadline`` is a
    ``time.monotonic()`` value: when it passes, the scan stops where it is and
    ``complete`` is False (the findings so far are still returned)."""
    if not text:
        return [], True
    text = text[:MAX_SCAN_CHARS]
    budget = _Budget(deadline)
    pan_findings = list(_iter_pan(text, budget)) + list(_iter_playwright_calllog(text, budget))
    if not shape_prefilter(text):
        return dedupe_findings(pan_findings), not budget.expired
    lowered = text.lower()
    seen: dict[str, Finding] = {}

    def _add(f: Finding) -> None:
        prev = seen.get(f.value)
        if prev is None or SEVERITY_RANK[f.severity] > SEVERITY_RANK[prev.severity]:
            seen[f.value] = f

    for f in pan_findings:
        _add(f)
    for f in _iter_simple(text, lowered, budget):
        _add(f)
    for f in _iter_aws(text, budget):
        _add(f)
    for f in _iter_dsn(text, budget):
        _add(f)
    if "PRIVATE KEY" in text and not budget.expired:
        for literal in pem_body_literals(text):
            _add(Finding("pem_private_key", "critical", literal))
    return list(seen.values()), not budget.expired


def find_shape_leaks(text: str) -> list[Finding]:
    """Every distinct shape finding in the first ``MAX_SCAN_CHARS`` characters
    of ``text`` (text after that point is not scanned)."""
    return scan_shape_leaks(text)[0]


# ---------------------------------------------------------------------------
# Tool-output text extraction
# ---------------------------------------------------------------------------
_SKIP_KEYS = frozenset({"base64", "image", "originalFile", "structuredPatch"})


def map_strings(
    payload: Any,
    leaf_fn: Callable[[str, int], str],
    *,
    limit: int = MAX_SCAN_CHARS,
    key_fn: Callable[[str, int], object] | None = None,
    unread: list[str] | None = None,
) -> Any:
    """A copy of a hook ``tool_response`` / ``tool_input`` (any shape: Bash
    ``{stdout, stderr}``, Read ``{file: {content}}``, Grep ``{content,
    filenames}``, Task result blocks, MCP content lists) in which every string
    has been replaced by ``leaf_fn(text, within)``. ``within`` is how much of
    the text still fits the ``limit`` budget of characters shared by all
    strings (``leaf_fn`` sees the whole string and decides what to do with the
    rest). Dictionary keys count against the budget and are shown to
    ``key_fn(key, within)``; they are never renamed. Strings nested deeper than
    ``_MAX_PAYLOAD_DEPTH`` levels, under a key in ``_SKIP_KEYS``, or after the
    budget is spent are copied as they are, and so is anything that is not a
    string, list, tuple or dictionary. When ``unread`` is a list, the reason
    (the character limit or the depth limit, as a phrase) is appended to it for
    every non-empty string or container skipped for either limit; a skipped
    field name does not count."""
    budget = [limit]

    def _take(text: str) -> int:
        within = min(len(text), budget[0])
        budget[0] -= within
        return within

    def _walk(node: Any, depth: int) -> Any:
        if depth > _MAX_PAYLOAD_DEPTH or budget[0] <= 0:
            if unread is not None and isinstance(node, (str, dict, list, tuple)) and node:
                unread.append(
                    f"nested more than {_MAX_PAYLOAD_DEPTH} levels deep"
                    if depth > _MAX_PAYLOAD_DEPTH
                    else f"past the {limit:,}-character limit"
                )
            return node
        if isinstance(node, str):
            return leaf_fn(node, _take(node)) if node else node
        if isinstance(node, dict):
            out: dict[Any, Any] = {}
            for key, val in node.items():
                if key in _SKIP_KEYS:
                    out[key] = val
                    continue
                if key_fn is not None and isinstance(key, str) and key and budget[0] > 0:
                    key_fn(key, _take(key))
                out[key] = _walk(val, depth + 1)
            return out
        if isinstance(node, list):
            return [_walk(item, depth + 1) for item in node]
        if isinstance(node, tuple):
            return tuple(_walk(item, depth + 1) for item in node)
        return node

    return _walk(payload, 0)


def extract_text(payload: object, *, limit: int = MAX_SCAN_CHARS) -> str:
    """Every string inside a hook ``tool_response`` / ``tool_input``, and every
    dictionary key, joined by line breaks, read by the rules of
    :func:`map_strings` (``limit`` characters, ``_MAX_PAYLOAD_DEPTH`` levels,
    base64 and image payloads skipped: never text, and expensive to scan)."""
    parts: list[str] = []

    def _leaf(text: str, within: int) -> str:
        parts.append(text[:within])
        return text

    def _key(key: str, within: int) -> None:
        parts.append(key[:within])

    map_strings(payload, _leaf, limit=limit, key_fn=_key)
    return "\n".join(parts)


def dedupe_findings(findings: Iterable[Finding]) -> list[Finding]:
    """Collapse findings by value, keeping the most severe detector."""
    out: dict[str, Finding] = {}
    for f in findings:
        prev = out.get(f.value)
        if prev is None or SEVERITY_RANK[f.severity] > SEVERITY_RANK[prev.severity]:
            out[f.value] = f
    return list(out.values())
