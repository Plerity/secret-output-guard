"""Runtime credential-VALUE generators for the test suite.

No real (or literal fake-but-realistic) secret value is written as a string
literal in test source. Every credential-shaped value used by this suite is
built here, at call time, from a seeded ``random.Random``, so runs are
reproducible and a secret scanner never sees a plausible live credential in
the source text.

None of these builders read a real secret from disk/env — they are pure
string generators. Named with a leading underscore (not ``conftest.py``) so
pytest never treats it as a fixture module — callers ``import`` it directly.
"""

from __future__ import annotations

import random
import string

_ALNUM = string.ascii_letters + string.digits
_B64 = string.ascii_letters + string.digits + "+/"
_URLSAFE = string.ascii_letters + string.digits + "-_"


def rand_chars(seed: int, n: int, alphabet: str = _ALNUM, mixed: bool = True) -> str:
    """``n`` chars from ``alphabet``, deterministic per ``seed``. When
    ``mixed`` and the alphabet allows it, forces at least one upper/lower/
    digit so callers relying on mixed-class checks pass reliably rather than
    by chance."""
    rng = random.Random(seed)
    chars = [rng.choice(alphabet) for _ in range(n)]
    if mixed and n >= 3:
        if any(c.isupper() for c in alphabet):
            chars[0] = rng.choice([c for c in alphabet if c.isupper()])
        if any(c.islower() for c in alphabet):
            chars[1] = rng.choice([c for c in alphabet if c.islower()])
        if any(c.isdigit() for c in alphabet):
            chars[2] = rng.choice([c for c in alphabet if c.isdigit()])
        rng.shuffle(chars)
    return "".join(chars)


def aws_access_key_id(seed: int = 101) -> str:
    return "AKIA" + rand_chars(seed, 16, string.ascii_uppercase + string.digits, mixed=False)


def aws_secret_key(seed: int = 102, n: int = 40) -> str:
    return rand_chars(seed, n, _B64, mixed=True)


def aws_secret_key_lowercase(seed: int = 121, n: int = 40) -> str:
    """40 random lower-case letters and digits: high entropy, but with no
    upper-case letter, so it is not shaped like an AWS secret key."""
    return rand_chars(seed, n, string.ascii_lowercase + string.digits, mixed=False)


def aws_session_token(seed: int = 103, n: int = 140) -> str:
    return rand_chars(seed, n, _B64, mixed=True)


def stripe_live_key(seed: int = 104, kind: str = "sk") -> str:
    return f"{kind}_live_" + rand_chars(seed, 24, _ALNUM)


def stripe_webhook_secret(seed: int = 105) -> str:
    return "whsec_" + rand_chars(seed, 30, _B64)


def cloudflare_token(seed: int = 106, kind: str = "cfat") -> str:
    return f"{kind}_" + rand_chars(seed, 32, _ALNUM + "_-")


def anthropic_key(seed: int = 107) -> str:
    return "sk-ant-api03-" + rand_chars(seed, 24, _ALNUM + "_-")


def anthropic_oauth_token(seed: int = 107) -> str:
    return "sk-ant-oat01-" + rand_chars(seed, 24, _ALNUM + "_-")


def openai_key(seed: int = 108) -> str:
    return "sk-proj-" + rand_chars(seed, 24, _ALNUM + "_-")


def github_token(seed: int = 109, kind: str = "ghp") -> str:
    return f"{kind}_" + rand_chars(seed, 36, _ALNUM)


def github_pat(seed: int = 110) -> str:
    return "github_pat_" + rand_chars(seed, 40, _ALNUM + "_")


def slack_token(seed: int = 111) -> str:
    rng = random.Random(seed)
    digits = "".join(rng.choice(string.digits) for _ in range(9))
    return f"xoxb-{digits}-" + rand_chars(seed + 1, 12, _ALNUM + "-")


def slack_app_token(seed: int = 118) -> str:
    """An app-level token: ``xapp-1-<app id>-<digits>-<hex-like tail>``."""
    rng = random.Random(seed)
    digits = "".join(rng.choice(string.digits) for _ in range(13))
    app_id = rand_chars(seed + 1, 11, string.ascii_uppercase + string.digits, mixed=False)
    tail = rand_chars(seed + 2, 64, string.ascii_lowercase + string.digits, mixed=False)
    return f"xapp-1-{app_id}-{digits}-{tail}"


def slack_workspace_token(seed: int = 121) -> str:
    """A workspace token: ``xoxa-2-<digits>-<digits>-<alphanumerics>``."""
    rng = random.Random(seed)
    first = "".join(rng.choice(string.digits) for _ in range(12))
    second = "".join(rng.choice(string.digits) for _ in range(13))
    return f"xoxa-2-{first}-{second}-" + rand_chars(seed + 1, 24, _ALNUM, mixed=False)


def slack_rotating_token(seed: int = 119, user: bool = True) -> str:
    """A rotating token: ``xoxe.xoxp-1-...`` (user) or ``xoxe-1-...``."""
    prefix = "xoxe.xoxp-1-" if user else "xoxe-1-"
    return prefix + rand_chars(seed, 140, _URLSAFE, mixed=False)


def google_oauth_secret(seed: int = 112) -> str:
    return "GOCSPX-" + rand_chars(seed, 28, _ALNUM + "_-")


def google_api_key(seed: int = 113) -> str:
    return "AIza" + rand_chars(seed, 35, _ALNUM + "_-")


def sendgrid_key(seed: int = 114) -> str:
    return "SG." + rand_chars(seed, 22, _ALNUM + "_-") + "." + rand_chars(seed + 1, 43, _ALNUM + "_-")


def npm_token(seed: int = 115) -> str:
    return "npm_" + rand_chars(seed, 36, _ALNUM)


def bearer_token(seed: int = 116, n: int = 32) -> str:
    return rand_chars(seed, n, _ALNUM + "._~+/-")


def jwt_token(seed: int = 117) -> str:
    header = "eyJ" + rand_chars(seed, 20, _URLSAFE)
    payload = "eyJ" + rand_chars(seed + 1, 30, _URLSAFE)
    sig = rand_chars(seed + 2, 40, _URLSAFE)
    return f"{header}.{payload}.{sig}"


def pem_block(seed: int = 118, kind: str = "RSA ", n_lines: int = 4, line_len: int = 64) -> str:
    # The marker lines are assembled from parts, so no literal marker pair
    # sits in this file.
    lines = ["-----BEGIN " + kind + "PRIVATE " + "KEY-----"]
    for i in range(n_lines):
        lines.append(rand_chars(seed + i + 1, line_len, _B64))
    lines.append("-----END " + kind + "PRIVATE " + "KEY-----")
    return "\n".join(lines)


def dsn_password(seed: int = 119, n: int = 20) -> str:
    return rand_chars(seed, n, _ALNUM)


def dsn_with_password(seed: int = 119, scheme: str = "postgresql", n: int = 20) -> str:
    return f"{scheme}://appuser:{dsn_password(seed, n)}@dbhost/appdb"


def tunnel_secret(seed: int = 120, n: int = 44) -> str:
    """A base64-shaped tunnel credential secret."""
    return rand_chars(seed, n, _B64)


def playwright_password(seed: int = 900) -> str:
    """A form password typed into a browser field: mixed case, digits, and a
    symbol, 16 characters."""
    rng = random.Random(seed)
    return "Pw" + "".join(rng.choice(_ALNUM) for _ in range(12)) + "7!"


def generic_secret_value(seed: int = 200, n: int = 24) -> str:
    """A shapeless secret VALUE (no recognisable prefix/pattern) for the
    known-value / index tests — mixed-class so it clears the entropy gate."""
    return rand_chars(seed, n, _ALNUM)


def luhn_valid_pans(count: int, seed: int = 400) -> list[str]:
    """``count`` distinct 16-digit Visa-shaped numbers that pass the Luhn
    checksum, generated quickly from one seeded stream."""
    rng = random.Random(seed)
    out: list[str] = []
    seen: set[str] = set()
    while len(out) < count:
        body = [4] + [rng.randrange(10) for _ in range(14)]
        total = 0
        for i, d in enumerate(body):
            if i % 2 == 0:  # positions that double when the check digit is appended
                d *= 2
                if d > 9:
                    d -= 9
            total += d
        pan = "".join(map(str, body)) + str((10 - total % 10) % 10)
        if pan not in seen and len(set(pan)) >= 4:
            seen.add(pan)
            out.append(pan)
    return out


def _luhn_check_digit(body: str) -> str:
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch)
        if i % 2 == 0:  # positions that double once the check digit is appended
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - total % 10) % 10)


def longest_run(digits: str) -> int:
    best = run = 1
    for a, b in zip(digits, digits[1:]):
        run = run + 1 if a == b else 1
        best = max(best, run)
    return best


def luhn_pan_with_prefix(prefix: str, length: int, seed: int = 500) -> str:
    """A ``length``-digit number that starts with ``prefix`` and passes the
    Luhn checksum, with at least 6 different digits and no digit three times in
    a row."""
    rng = random.Random(seed)
    while True:
        body = prefix + "".join(rng.choice(string.digits) for _ in range(length - 1 - len(prefix)))
        pan = body + _luhn_check_digit(body)
        if len(set(pan)) >= 6 and longest_run(pan) <= 2:
            return pan


def luhn_pan_with_run(run: int, seed: int = 600) -> str:
    """A 16-digit Visa-shaped number that passes the Luhn checksum and whose
    longest run of one repeated digit is exactly ``run`` (with at least 4
    different digits and no long ascending or descending sequence)."""
    rng = random.Random(seed)
    while True:
        digit = rng.choice("123567890")
        head = "4" + "".join(rng.choice(string.digits) for _ in range(4))
        tail = "".join(rng.choice(string.digits) for _ in range(15 - 5 - run))
        body = head + digit * run + tail
        pan = body + _luhn_check_digit(body)
        if longest_run(pan) == run and len(set(pan)) >= 4 and not any(s in pan for s in ("123456789", "987654321")):
            return pan


def luhn_valid_pan(seed: int = 300) -> str:
    """A 16-digit Visa-shaped PAN that passes the Luhn checksum, built at
    runtime rather than copied from any published test-card list."""
    rng = random.Random(seed)
    digits = [4] + [rng.randint(0, 9) for _ in range(14)]

    def luhn_check_digit(body: list[int]) -> int:
        total = 0
        parity = (len(body) + 1) % 2
        for i, d in enumerate(body):
            if i % 2 == parity:
                d *= 2
                if d > 9:
                    d -= 9
            total += d
        return (10 - (total % 10)) % 10

    digits.append(luhn_check_digit(digits))
    return "".join(str(d) for d in digits)
