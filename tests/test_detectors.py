"""Tests for ``secret_output_guard.detectors`` — the standard-library shape
detector layer.

Every credential-shaped value used below is built at run time by
``_secret_factory``; the published vendor examples are marked where they
appear.
"""

from __future__ import annotations

import pytest

from secret_output_guard import detectors as det

import _secret_factory as sf

# The PEM marker words are assembled from parts so that this file holds no
# literal marker pair for a repository secret scanner to flag.
_PEM_BEGIN = "-----BEGIN RSA " + "PRIVATE KEY-----"
_PEM_END = "-----END RSA " + "PRIVATE KEY-----"

# ─────────────────────────── Finding ────────────────────────────────────────


class TestFinding:
    def test_repr_never_contains_value(self):
        value = sf.aws_secret_key(seed=1)
        f = det.Finding("aws_secret_access_key", "critical", value)
        assert value not in repr(f)
        assert value not in str(f)
        assert "len=" in repr(f)

    def test_label_property(self):
        f = det.Finding("npm_token", "critical", sf.npm_token(seed=2))
        assert f.label == "SHAPE:npm_token"

    def test_equality_and_hash_by_detector_and_value(self):
        value = sf.github_token(seed=3)
        a = det.Finding("github_token", "critical", value)
        b = det.Finding("github_token", "critical", value)
        c = det.Finding("github_token", "high", value)
        assert a == b
        assert hash(a) == hash(b)
        assert a != det.Finding("npm_token", "critical", value)
        assert a != c


# ─────────────────────────── is_plausible_secret ────────────────────────────


class TestIsPlausibleSecretAccepts:
    @pytest.mark.parametrize(
        "value",
        [
            sf.aws_secret_key(seed=10),
            sf.anthropic_key(seed=11),
            sf.openai_key(seed=12),
            sf.stripe_live_key(seed=13),
            sf.github_token(seed=14),
            sf.jwt_token(seed=15),
        ],
    )
    def test_genuine_generated_values_accepted(self, value):
        assert det.is_plausible_secret(value) is True


class TestIsPlausibleSecretRejects:
    def test_too_short(self):
        assert det.is_plausible_secret(sf.rand_chars(20, 8)) is False

    @pytest.mark.parametrize(
        "marker", ["example", "fake", "dummy", "sample", "placeholder", "redacted", "changeme", "notreal"]
    )
    def test_placeholder_markers_rejected(self, marker):
        value = marker + sf.rand_chars(21, 24)
        assert det.is_plausible_secret(value) is False

    @pytest.mark.parametrize("token", ["${", "{{", "$(", "<", ">", "...", "***"])
    def test_template_chars_rejected(self, token):
        value = sf.rand_chars(22, 12) + token + sf.rand_chars(23, 12)
        assert det.is_plausible_secret(value) is False

    def test_known_example_value_rejected(self):
        known = next(iter(det._KNOWN_EXAMPLE_VALUES))
        assert det.is_plausible_secret(known) is False
        assert det.is_plausible_secret("eyJhead." + known) is False

    def test_low_entropy_repeated_char_rejected(self):
        assert det.is_plausible_secret("Z" * 20) is False

    def test_low_distinct_count_rejected(self):
        assert det.is_plausible_secret("ab" * 10) is False

    def test_dominant_character_rejected(self):
        value = "A" * 9 + sf.rand_chars(24, 11)
        assert det.is_plausible_secret(value) is False


# ─────────────────────────── pem_body_literals ──────────────────────────────


class TestDominantCharacterRule:
    """A value in which one character makes up more than 40% is rejected (checked here with the entropy
    floor lowered, so only the dominant-character rule can reject)."""

    @staticmethod
    def _value(dominant: int, length: int = 20) -> str:
        return "a" * dominant + "mnpqrstvwxzk"[: length - dominant]

    def test_a_character_making_up_exactly_40_percent_is_accepted_and_one_more_is_not(self):
        accepted = self._value(8)  # 8 of 20
        rejected = self._value(9)  # 9 of 20
        assert det.is_plausible_secret(accepted, min_len=8, min_distinct=4, min_entropy=0.0) is True
        assert det.is_plausible_secret(rejected, min_len=8, min_distinct=4, min_entropy=0.0) is False


class TestExtractTextSkippedKeys:
    @pytest.mark.parametrize("key", ["base64", "image", "originalFile", "structuredPatch"])
    def test_the_named_fields_are_not_read_wherever_they_sit(self, key):
        payload = {"outer": [{"inner": {key: "z" * 40, "kept": "visible"}}]}
        text = det.extract_text(payload)
        assert text.split("\n") == ["outer", "inner", "kept", "visible"]  # neither the field's name nor its value

    def test_a_field_with_a_similar_name_is_read(self):
        assert det.extract_text({"images": "still read"}) == "images\nstill read"


class TestPemBodyLiterals:
    def test_full_block_yields_body_lines(self):
        block = sf.pem_block(seed=30, n_lines=3, line_len=64)
        literals = det.pem_body_literals(block)
        assert len(literals) == 3
        assert literals and all(len(line) == 64 for line in literals)

    def test_mere_mention_of_begin_marker_yields_nothing(self):
        text = f"See {_PEM_BEGIN} for the format, no body follows."
        assert det.pem_body_literals(text) == []

    def test_truncated_block_no_end_marker_still_yields_visible_lines(self):
        block = sf.pem_block(seed=31, n_lines=2, line_len=64)
        truncated = block.rsplit("\n", 1)[0]
        assert "-----END" not in truncated
        literals = det.pem_body_literals(truncated)
        assert len(literals) == 2

    def test_json_escaped_newlines_handled(self):
        block = sf.pem_block(seed=32, n_lines=2, line_len=64)
        escaped = block.replace("\n", "\\n")
        literals = det.pem_body_literals(escaped)
        assert len(literals) == 2

    def test_short_body_below_minimum_rejected(self):
        text = f"{_PEM_BEGIN}\nQUJD\n{_PEM_END}"
        assert det.pem_body_literals(text) == []

    def test_body_of_63_characters_rejected_and_64_accepted(self):
        for length, expected in ((63, 0), (64, 1)):
            body = sf.rand_chars(33, length, sf._B64)
            assert len(det.pem_body_literals(f"{_PEM_BEGIN}\n{body}\n{_PEM_END}")) == expected

    def test_body_split_over_two_short_lines_counts_in_total(self):
        lines = [sf.rand_chars(34, 32, sf._B64), sf.rand_chars(35, 32, sf._B64)]
        assert len(det.pem_body_literals(f"{_PEM_BEGIN}\n" + "\n".join(lines) + f"\n{_PEM_END}")) == 2


# ─────────────────────────── extract_text ───────────────────────────────────


class TestExtractText:
    def test_flattens_nested_dict_and_list(self):
        payload = {"a": "one", "b": [{"c": "two"}, "three"], "d": {"e": {"f": "four"}}}
        text = det.extract_text(payload)
        for word in ("one", "two", "three", "four"):
            assert word in text

    def test_skips_base64_image_keys(self):
        payload = {"type": "image", "image": "a" * 10_000, "note": "screenshot"}
        text = det.extract_text(payload)
        assert "screenshot" in text
        assert "a" * 100 not in text

    def test_respects_limit(self):
        assert len(det.extract_text("y" * 1000, limit=10)) == 10
        # a key counts against the limit too: one character for "x", nine for the string
        assert det.extract_text({"x": "y" * 1000}, limit=10) == "x\n" + "y" * 9

    def test_a_key_after_the_limit_is_spent_adds_nothing_to_the_text(self):
        assert det.extract_text({"a": "xyz", "b": "q"}, limit=3) == "a\nxy"
        assert det.extract_text({"a": "xyz", "b": "q"}, limit=4) == "a\nxyz"

    def test_dictionary_keys_are_read_and_a_secret_key_is_found(self):
        token = sf.npm_token(seed=44)
        assert det.extract_text({token: 1}) == token
        assert [f.value for f in det.find_shape_leaks(det.extract_text({token: 1}))] == [token]

    def test_numbers_and_other_scalars_are_not_read(self):
        assert det.extract_text({"a": 1, "b": 2.5, "c": True, "d": None}) == "a\nb\nc\nd"

    def test_none_and_empty(self):
        assert det.extract_text(None) == ""
        assert det.extract_text({}) == ""
        assert det.extract_text("") == ""

    @staticmethod
    def _nested(levels: int, leaf: str) -> dict:
        node: object = leaf
        for _ in range(levels):
            node = {"k": node}
        return node  # type: ignore[return-value]

    def test_strings_12_levels_below_the_payload_are_read_13_are_not(self):
        assert det.extract_text(self._nested(12, "leaf-12")).split("\n") == ["k"] * 12 + ["leaf-12"]
        assert "leaf-13" not in det.extract_text(self._nested(13, "leaf-13"))
        # the dictionary at the 13th level is still looked into (its key is read), its string is one level too deep
        assert det.extract_text(self._nested(13, "leaf-13")).split("\n") == ["k"] * 13


class TestScanLimit:
    """The first 4,000,000 characters of the text are scanned and no more."""

    def test_extract_text_stops_at_four_million_characters_by_default(self):
        text = det.extract_text({"a": "y" * 3_000_000, "b": "z" * 2_000_000})
        # keys and strings share the budget: "a" (1), 3,000,000 y, "b" (1), then what is left for the z
        assert text.count("y") == 3_000_000 and text.count("z") == 4_000_000 - 3_000_000 - 2
        assert text.startswith("a\n") and "\nb\n" in text

    def test_extract_text_cuts_a_single_string_at_the_limit(self):
        assert len(det.extract_text("q" * 4_000_001)) == 4_000_000
        assert len(det.extract_text("q" * 4_000_000)) == 4_000_000

    def test_token_ending_at_the_limit_is_found_and_one_past_it_is_not(self):
        token = sf.npm_token(seed=40)
        inside = " " * (4_000_000 - len(token) - 1) + " " + token
        assert len(inside) == 4_000_000
        assert [f.value for f in det.find_shape_leaks(inside)] == [token]
        outside = " " * (4_000_000 - len(token) + 1) + token  # its last character is the 4,000,001st
        assert len(outside) == 4_000_001
        assert det.find_shape_leaks(outside) == []


# ─────────────────────────── shape detectors end-to-end ────────────────────

_SHAPE_CASES: list[tuple[str, str, str]] = [
    ("stripe_live_key", sf.stripe_live_key(seed=600), f"stripe key: {sf.stripe_live_key(seed=600)}"),
    (
        "stripe_live_key",
        sf.stripe_live_key(seed=601, kind="rk"),
        f"stripe key: {sf.stripe_live_key(seed=601, kind='rk')}",
    ),
    ("stripe_webhook_secret", sf.stripe_webhook_secret(seed=602), f"whsec: {sf.stripe_webhook_secret(seed=602)}"),
    (
        "cloudflare_api_token",
        sf.cloudflare_token(seed=603, kind="cfat"),
        f"CF_API_TOKEN={sf.cloudflare_token(seed=603, kind='cfat')}",
    ),
    ("anthropic_api_key", sf.anthropic_key(seed=605), f"ANTHROPIC_API_KEY={sf.anthropic_key(seed=605)}"),
    (
        "anthropic_oauth_token",
        sf.anthropic_oauth_token(seed=699),
        f"Authorization: Bearer {sf.anthropic_oauth_token(seed=699)}",
    ),
    ("openai_api_key", sf.openai_key(seed=606), f"OPENAI_API_KEY={sf.openai_key(seed=606)}"),
    ("github_token", sf.github_token(seed=607), f"GITHUB_TOKEN={sf.github_token(seed=607)}"),
    ("github_token", sf.github_pat(seed=608), f"GITHUB_TOKEN={sf.github_pat(seed=608)}"),
    ("slack_token", sf.slack_token(seed=609), f"SLACK_BOT_TOKEN={sf.slack_token(seed=609)}"),
    ("slack_token", sf.slack_workspace_token(seed=621), f"SLACK_TOKEN={sf.slack_workspace_token(seed=621)}"),
    ("slack_token", sf.slack_app_token(seed=618), f"SLACK_APP_TOKEN={sf.slack_app_token(seed=618)}"),
    ("slack_token", sf.slack_rotating_token(seed=619), f"SLACK_USER_TOKEN={sf.slack_rotating_token(seed=619)}"),
    (
        "slack_token",
        sf.slack_rotating_token(seed=620, user=False),
        f"SLACK_TOKEN={sf.slack_rotating_token(seed=620, user=False)}",
    ),
    ("google_api_key", sf.google_api_key(seed=610), f"GOOGLE_API_KEY={sf.google_api_key(seed=610)}"),
    (
        "google_oauth_client_secret",
        sf.google_oauth_secret(seed=611),
        f"client_secret={sf.google_oauth_secret(seed=611)}",
    ),
    ("sendgrid_api_key", sf.sendgrid_key(seed=612), f"SENDGRID_API_KEY={sf.sendgrid_key(seed=612)}"),
    ("npm_token", sf.npm_token(seed=613), f"npm token leaked: {sf.npm_token(seed=613)}"),
    ("authorization_header", sf.bearer_token(seed=614), f"Authorization: Bearer {sf.bearer_token(seed=614)}"),
    ("jwt", sf.jwt_token(seed=615), f"token={sf.jwt_token(seed=615)}"),
    ("aws_session_token", sf.aws_session_token(seed=616), f'session_token: "{sf.aws_session_token(seed=616)}"'),
    (
        "credentialed_connection_string",
        sf.dsn_password(seed=617),
        f"connecting via {sf.dsn_with_password(seed=617)}",
    ),
]


class TestEveryShapeDetector:
    @pytest.mark.parametrize(
        "expected_label, value, text", _SHAPE_CASES, ids=[c[0] + "-" + str(i) for i, c in enumerate(_SHAPE_CASES)]
    )
    def test_detected_with_label_and_value_present(self, expected_label, value, text):
        findings = det.find_shape_leaks(text)
        matched = [f for f in findings if f.value == value]
        assert matched, (expected_label, text)
        assert matched[0].detector == expected_label


class TestAwsWindowDetection:
    def test_aws_id_and_secret_window_detected(self):
        key_id = sf.aws_access_key_id(seed=771)
        secret = sf.aws_secret_key(seed=772)
        text = f"aws_access_key_id = {key_id}\naws_secret_access_key = {secret}\n"
        findings = det.find_shape_leaks(text)
        detectors_hit = {f.detector for f in findings}
        assert "aws_access_key_id" in detectors_hit
        assert "aws_secret_access_key" in detectors_hit


class TestAwsKeywordDetection:
    def test_secret_access_key_keyword_needs_a_mixed_class_value(self):
        mixed = sf.aws_secret_key(seed=722)
        lower = sf.aws_secret_key_lowercase(seed=723)
        assert [f.value for f in det.find_shape_leaks(f"aws_secret_access_key = {mixed}")] == [mixed]
        assert det.find_shape_leaks(f"aws_secret_access_key = {lower}") == []


class TestTunnelSecretDetection:
    def test_tunnel_credentials_json_detected(self):
        value = sf.tunnel_secret(seed=700)
        text = '{"AccountTag":"a1","TunnelSecret":"' + value + '","TunnelID":"t1"}'
        matched = [f for f in det.find_shape_leaks(text) if f.value == value]
        assert matched
        assert matched[0].detector == "cloudflare_tunnel_secret"

    def test_json_escaped_tunnel_credentials_detected(self):
        value = sf.tunnel_secret(seed=701)
        text = '{\\"AccountTag\\":\\"a1\\",\\"TunnelSecret\\":\\"' + value + '\\",\\"TunnelID\\":\\"t1\\"}'
        assert any(f.value == value for f in det.find_shape_leaks(text))


# Connection strings are built from parts, so this file holds no literal
# ``scheme://user:password@host`` for a secret scanner to flag.
def _dsn(scheme: str, user: str, password: str, rest: str = "@host/db") -> str:
    return f"{scheme}://{user}:{password}{rest}"


_PG = "post" + "gres"
_DOC_STYLE_DSNS = {
    "user and password both the database name": _dsn(_PG, _PG, _PG, "@localhost:5432/db"),
    "user and password both root": _dsn("my" + "sql", "root", "root", "@localhost/db"),
    "short word password": _dsn(_PG, "user", "pa" + "ss"),
    "shell template": _dsn(_PG, "user", "$" + "{PASSWORD}"),
    "angle-bracket template": _dsn(_PG, "user", "<" + "password>"),
    "your_password placeholder": _dsn(_PG, "user", "your_" + "password"),
}


class TestConnectionStringPrecisionGate:
    @pytest.mark.parametrize("text", list(_DOC_STYLE_DSNS.values()), ids=list(_DOC_STYLE_DSNS))
    def test_documentation_style_connection_string_not_reported(self, text):
        assert [f for f in det.find_shape_leaks(text) if f.detector == "credentialed_connection_string"] == []

    @pytest.mark.parametrize(
        "password",
        ["$" + "DB_PASS", "{" + "db_pass}", "STAGING_DB_" + "PW", "my" + "secretpassword", "pass" + "word123"],
    )
    def test_references_and_example_passwords_not_reported(self, password):
        text = _dsn(_PG, "app", password)
        assert [f for f in det.find_shape_leaks(text) if f.detector == "credentialed_connection_string"] == []

    def test_password_shorter_than_eight_characters_not_reported(self):
        short = sf.rand_chars(710, 7)
        text = _dsn(_PG, "app", short)
        assert [f for f in det.find_shape_leaks(text) if f.detector == "credentialed_connection_string"] == []

    def test_eight_character_random_password_reported(self):
        value = sf.rand_chars(711, 8)
        matched = [f for f in det.find_shape_leaks(_dsn(_PG, "app", value)) if f.value == value]
        assert matched and matched[0].detector == "credentialed_connection_string"

    def test_random_password_reported(self):
        value = sf.dsn_password(seed=712)
        matched = [f for f in det.find_shape_leaks(_dsn(_PG, "app", value)) if f.value == value]
        assert matched and matched[0].severity == "critical"

    def test_password_equal_to_the_user_name_not_reported_even_when_random(self):
        value = sf.rand_chars(713, 14)
        assert [f.value for f in det.find_shape_leaks(_dsn(_PG, value, value))] == []
        assert [f.value for f in det.find_shape_leaks(_dsn(_PG, value.upper(), value))] == []
        other = sf.rand_chars(714, 14)
        assert [f.value for f in det.find_shape_leaks(_dsn(_PG, other, value))] == [value]

    def test_tutorial_style_connection_strings_are_not_reported(self):
        # 32 passwords of the kind that fill tutorials: common words, words
        # with digits, camel-case phrases, look-alike spellings, product names.
        parts = [
            ("user", "pass" + "word"),
            ("root", "root"),
            ("root", "root" + "password"),
            ("admin", "admin" + "123"),
            ("myUser", "my" + "Password"),
            ("default", "redis" + "pass"),
            ("guest", "guest"),
            ("username", "pass" + "word"),
            ("user", "my" + "pass" + "word123"),
            ("myuser", "my" + "pass" + "word"),
            ("scott", "ti" + "ger" + "tiger"),
            ("dbuser", "db" + "pass" + "word"),
            ("admin", "super" + "secret" + "pass" + "word"),
            ("user", "pass" + "wd123"),
            ("user", "test" + "pass1"),
            ("user", "abcd" + "1234"),
            ("app", "s3cr3t" + "_pw_123"),
            ("anonymous", "anonymous"),
            ("user", "secret" + "123"),
            ("oauth2", "abcdef" + "12345678"),
            ("app", "data" + "base"),
            ("app", "ele" + "phant"),
            ("app", "Hunter" + "Gatherer"),
            ("app", "wel" + "come" + "to" + "the" + "jungle"),
            ("app", "Pa" + "ssw0rd"),
            ("app", "P@" + "ssw0rd1"),
            ("app", "Summer" + "Holiday"),
            ("app", "Football" + "2024"),
            ("app", "ONE" + "TWOTHREE"),
            ("app", "mysecret" + "key"),
            ("u", "qwerty" + "uiop"),
            ("svc", "elephant" + "elephant"),
        ]
        assert len(parts) == 32
        reported = [pw for user, pw in parts if det.find_shape_leaks(_dsn(_PG, user, pw))]
        assert reported == []

    def test_generated_letters_only_password_is_still_reported(self):
        value = sf.rand_chars(715, 16, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", mixed=False)
        assert [f.value for f in det.find_shape_leaks(_dsn(_PG, "app", value))] == [value]

    @staticmethod
    def _reported(password: str) -> bool:
        return [f.value for f in det.find_shape_leaks(_dsn(_PG, "app", password))] == [password]

    @staticmethod
    def _word_like(length: int, vowels: int) -> str:
        """``length`` lower-case letters with ``vowels`` vowels spread evenly (no run of consonants over 4)."""
        consonants = "bcdfghjklmnpqrstvwxz"
        slots = {round((i + 1) * length / (vowels + 1)) - 1 for i in range(vowels)}
        assert len(slots) == vowels
        out = []
        for i in range(length):
            out.append("aeiou"[i % 5] if i in slots else consonants[i % len(consonants)])
        return "".join(out)

    def test_eleven_letters_are_a_word_and_twelve_consonants_are_not(self):
        assert not self._reported("bcdfghjklmn")  # 11 letters: taken as a word whatever they are
        assert self._reported("bcdfghjklmnp")  # 12 letters, no vowel

    def test_from_twelve_letters_on_three_vowels_in_ten_make_a_word(self):
        six_of_twenty = self._word_like(20, 6)
        five_of_twenty = self._word_like(20, 5)
        assert sum(c in "aeiou" for c in six_of_twenty) == 6 and sum(c in "aeiou" for c in five_of_twenty) == 5
        assert not self._reported(six_of_twenty)  # exactly three in ten
        assert self._reported(five_of_twenty)  # fewer

    def test_from_twelve_letters_on_a_run_of_five_consonants_is_not_a_word(self):
        assert not self._reported("ebcdfaeiouaeio")  # a run of four
        assert self._reported("ebcdfgaeiouaeio")  # a run of five

    def test_a_long_all_lower_case_random_password_is_reported(self):
        value = sf.rand_chars(716, 20, "abcdefghijklmnopqrstuvwxyz", mixed=False)
        assert self._reported(value)

    def test_case_changes_up_to_three_in_ten_pairs_still_make_a_word(self):
        assert not self._reported("mqzxRTVHbdK")  # 3 changes in 10 pairs
        assert self._reported("mqzXRTvhbDk")  # 4 changes in 10 pairs

    def test_a_connection_string_with_an_empty_user_is_checked_like_any_other(self):
        value = sf.dsn_password(seed=717)
        text = _dsn("re" + "dis", "", value, "@cache:6379/0")
        assert [f.value for f in det.find_shape_leaks(text)] == [value]
        assert det.find_shape_leaks(_dsn("re" + "dis", "", "pa" + "ss", "@cache:6379/0")) == []

    def test_a_password_with_a_slash_or_over_200_characters_is_not_matched(self):
        value = sf.dsn_password(seed=718)
        assert det.find_shape_leaks(_dsn(_PG, "app", value[:10] + "/" + value[10:])) == []
        assert self._reported(sf.rand_chars(719, 200))
        assert det.find_shape_leaks(_dsn(_PG, "app", sf.rand_chars(719, 201))) == []


# ─────────────────────────── false positives ────────────────────────────────


class TestFalsePositivesYieldNoFindings:
    def test_git_sha(self):
        import hashlib

        sha = hashlib.sha1(b"deterministic non-secret content").hexdigest()
        assert det.find_shape_leaks(f"commit {sha} applied cleanly") == []

    def test_uuid(self):
        import uuid

        assert det.find_shape_leaks(f"request id {uuid.uuid4()} processed") == []

    def test_aws_doc_example_placeholder(self):
        # AWS's published documentation example key id.
        assert det.find_shape_leaks("aws_access_key_id = AKIAIOSFODNN7EXAMPLE") == []

    def test_bearer_shell_variable(self):
        assert det.find_shape_leaks("Authorization: Bearer ${TOKEN}") == []

    def test_jwt_io_default_demo_token(self):
        # The demo token shown on jwt.io.
        header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        body = "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
        sig = next(iter(det._KNOWN_EXAMPLE_VALUES))
        assert det.find_shape_leaks(f"token={header}.{body}.{sig}") == []

    def test_truncated_stripe_key_placeholder(self):
        assert det.find_shape_leaks("key=sk_live_...") == []

    def test_low_entropy_repeated_char_akia(self):
        low_entropy_id = "AKIA" + "Z" * 16
        assert det.find_shape_leaks(f"key: {low_entropy_id}") == []

    def test_plain_prose(self):
        assert det.find_shape_leaks("42 tests passed, everything looks fine.") == []

    def test_credential_free_url_not_flagged_as_dsn(self):
        assert det.find_shape_leaks("fetching https://api.example.com/v1/resource now") == []


# ─────────────────────────── boundaries of the detectors ───────────────────


class TestPemLastLine:
    def test_the_short_last_line_of_a_key_is_included(self):
        full = [sf.rand_chars(70 + i, 64, sf._B64) for i in range(3)]
        last = "Qk9VTkRBUllZ"  # 12 characters, 10 different
        text = f"{_PEM_BEGIN}\n" + "\n".join(full + [last]) + f"\n{_PEM_END}"
        assert det.pem_body_literals(text) == full + [last]

    def test_a_last_line_of_three_characters_is_not_a_body_line(self):
        full = [sf.rand_chars(80 + i, 64, sf._B64) for i in range(2)]
        text = f"{_PEM_BEGIN}\n" + "\n".join(full + ["QUJ"]) + f"\n{_PEM_END}"
        assert det.pem_body_literals(text) == full

    def test_a_last_line_of_four_characters_is_a_body_line_but_too_short_to_be_a_finding_worth_keeping(self):
        full = [sf.rand_chars(90 + i, 64, sf._B64) for i in range(2)]
        text = f"{_PEM_BEGIN}\n" + "\n".join(full + ["QUJD"]) + f"\n{_PEM_END}"
        assert det.pem_body_literals(text) == full  # fewer than 8 different characters: left out

    def test_only_one_short_line_is_taken_and_only_after_a_full_line(self):
        full = sf.rand_chars(95, 64, sf._B64)
        text = f"{_PEM_BEGIN}\n{full}\nQk9VTkRBUllZ\nQk9VTkRBUllZ2\n{_PEM_END}"
        assert det.pem_body_literals(text) == [full, "Qk9VTkRBUllZ"]
        assert det.pem_body_literals(f"{_PEM_BEGIN}\nQk9VTkRBUllZ\n{full}\n{_PEM_END}") == []

    def test_a_line_with_fewer_than_eight_different_characters_is_left_out_of_the_literals(self):
        full = [sf.rand_chars(96, 64, sf._B64), "ABAB" * 16]
        text = f"{_PEM_BEGIN}\n" + "\n".join(full) + f"\n{_PEM_END}"
        assert det.pem_body_literals(text) == [full[0]]

    def test_a_last_line_of_four_characters_counts_toward_the_sixty_four_character_minimum(self):
        full = [sf.rand_chars(98, 60, sf._B64)]
        with_four = f"{_PEM_BEGIN}\n{full[0]}\nQk9V\n{_PEM_END}"
        assert det.pem_body_literals(with_four) == full  # 60 + 4 reaches 64 (the short line itself is not kept)
        with_three = f"{_PEM_BEGIN}\n{full[0]}\nQk9\n{_PEM_END}"
        assert det.pem_body_literals(with_three) == []  # 60 + 0 does not

    def test_a_last_line_of_fifteen_characters_counts_and_sixteen_makes_an_ordinary_line(self):
        first = sf.rand_chars(99, 49, sf._B64)
        last15 = "Qk9VTkRBUllZMDE"
        assert len(last15) == 15 and len(set(last15)) >= 8
        assert det.pem_body_literals(f"{_PEM_BEGIN}\n{first}\n{last15}\n{_PEM_END}") == [first, last15]
        last16 = last15 + "2"
        two = f"{_PEM_BEGIN}\n{first}\n{last16}\n{last16}\n{_PEM_END}"
        assert det.pem_body_literals(two) == [first, last16, last16]  # sixteen characters make a full line: another may follow

    def test_a_json_escaped_key_also_yields_its_short_last_line(self):
        full = sf.rand_chars(97, 64, sf._B64)
        escaped = f"{_PEM_BEGIN}\\n{full}\\nQk9VTkRBUllZ\\n{_PEM_END}"
        assert det.pem_body_literals(escaped) == [full, "Qk9VTkRBUllZ"]


class TestSlackWorkspaceAndPlaceholders:
    def test_a_workspace_token_with_a_single_digit_after_the_version_is_found(self):
        token = sf.slack_workspace_token(seed=130)
        assert [f.value for f in det.find_shape_leaks(f"SLACK_TOKEN={token}")] == [token]

    def test_a_token_in_the_user_field_of_a_url_with_the_documented_placeholder_password_is_not_a_finding(self):
        url = "https://" + sf.github_token(seed=131)[:24] + ":" + "x-oauth-" + "basic@github.example/repo.git"
        assert [f for f in det.find_shape_leaks(f"cloning {url}") if f.detector == "credentialed_connection_string"] == []


class TestSessionTokenAndStripeMinimums:
    def test_a_session_token_value_needs_at_least_100_characters(self):
        for length, expected in ((99, 0), (100, 1)):
            token = sf.rand_chars(140, length, sf._B64)
            found = [f for f in det.find_shape_leaks(f'session_token: "{token}"') if f.detector == "aws_session_token"]
            assert len(found) == expected, length

    def test_a_stripe_key_needs_at_least_20_characters_after_the_prefix(self):
        for length, expected in ((19, 0), (20, 1)):
            key = "sk_" + "live_" + sf.rand_chars(141, length)
            assert len([f for f in det.find_shape_leaks(f"key {key}") if f.detector == "stripe_live_key"]) == expected


class TestPlausibleSecretBoundaries:
    def test_exactly_eight_different_characters_is_enough_and_seven_is_not(self):
        eight = "abcdefgh" * 2  # 16 characters, 8 different
        seven = "abcdefg" * 2 + "ab"  # 16 characters, 7 different
        assert len(set(eight)) == 8 and len(set(seven)) == 7
        assert det.is_plausible_secret(eight, min_len=16, min_distinct=8, min_entropy=0.0) is True
        assert det.is_plausible_secret(seven, min_len=16, min_distinct=8, min_entropy=0.0) is False


class TestCardNumberBoundaries:
    @staticmethod
    def _pan_findings(text: str):
        return [f for f in det.find_shape_leaks(text) if f.detector == "payment_card_pan"]

    def test_a_19_digit_card_is_a_card_and_a_20_digit_number_is_not(self):
        unionpay = sf.luhn_pan_with_prefix("62", 19, 12)
        assert det.is_valid_pan(unionpay) is True
        assert [f.value for f in self._pan_findings(f"union card {unionpay}")] == [unionpay]
        assert det.is_valid_pan(sf.luhn_pan_with_prefix("62", 20, 12)) is False

    def test_a_list_of_nearby_four_digit_numbers_is_ids_up_to_a_spread_of_1500(self):
        assert det._looks_like_id_list("1000 2500 1200") is True
        assert det._looks_like_id_list("1000 2501 1200") is False
        assert det._looks_like_id_list("1000 2500") is False  # fewer than three groups

    def test_card_words_count_up_to_48_characters_before_and_32_after_the_number(self):
        before = det._has_card_context
        number = "4" * 16
        word = "card"
        for gap, expected in ((48 - len(word), True), (48 - len(word) + 1, False)):  # the word starts at start-48, start-49
            text = word + " " * gap + number
            assert before(text, len(text) - 16, len(text)) is expected, gap
        for gap, expected in ((32 - len(word), True), (32 - len(word) + 1, False)):  # the word ends at end+31, end+32
            text = number + " " * gap + word
            assert before(text, 0, 16) is expected, gap

    def test_the_word_cc_is_a_card_word(self):
        pan = sf.luhn_valid_pan(seed=150)
        assert [f.value for f in self._pan_findings(f"seen cc {pan} twice")] == [pan]
        assert self._pan_findings(f"seen xx {pan} twice") == []

    def test_a_bare_number_that_is_a_whole_line_ending_in_a_full_stop_is_a_card(self):
        pan = sf.luhn_valid_pan(seed=151)
        assert [f.value for f in self._pan_findings(f"{pan}.")] == [pan]


class TestCallLogBoundaries:
    @staticmethod
    def _values(text: str) -> list[str]:
        return [f.value for f in det.find_shape_leaks(text) if f.detector.startswith("playwright_calllog")]

    def test_a_value_of_512_characters_is_examined_and_one_of_513_is_not(self):
        for length, expected in ((512, 1), (513, 0)):
            value = sf.rand_chars(160, length)
            text = f"Call log:\n  - waiting for locator(\"input[type='password']\")\n  - fill(\"{value}\")\n"
            assert len(self._values(text)) == expected, length

    def test_without_a_call_log_header_the_last_400_characters_before_a_bullet_decide(self):
        value = sf.rand_chars(161, 8)  # not token-like: only a credential field reports it
        # the bullet starts at offset 9 + gap; the 400 characters before it begin at offset 0 only up to gap 391
        for gap, expected in ((391, 1), (392, 0)):
            text = "password" + "-" * gap + f'\n  - fill("{value}")\n'
            assert text.index("  - fill") == 9 + gap
            assert len(self._values(text)) == expected, gap


class TestConnectionStringUserLength:
    def test_a_user_name_of_64_characters_is_matched_and_one_of_65_is_not(self):
        password = sf.rand_chars(170, 16)
        for length, expected in ((64, 1), (65, 0)):
            user = "u" * length
            found = [f for f in det.find_shape_leaks(f"{'post' + 'gres'}://{user}:{password}@db/x") if f.value == password]
            assert len(found) == expected, length


# ─────────────────────────── dedupe_findings ────────────────────────────────


class TestDedupeFindings:
    def test_keeps_most_severe_detector_for_same_value(self):
        value = sf.npm_token(seed=800)
        low = det.Finding("x", "identifier", value)
        high = det.Finding("y", "critical", value)
        out = det.dedupe_findings([low, high])
        assert out == [high]

    def test_distinct_values_both_kept(self):
        a = det.Finding("x", "high", sf.npm_token(seed=801))
        b = det.Finding("y", "high", sf.npm_token(seed=802))
        assert set(det.dedupe_findings([a, b])) == {a, b}
