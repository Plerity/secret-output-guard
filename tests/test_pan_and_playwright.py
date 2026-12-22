"""Tests for the payment-card number detector and the Playwright call-log
credential-fill detector in ``secret_output_guard.detectors``.

Every card number used below is built at run time from a seeded random stream
(``_secret_factory.luhn_valid_pan`` / ``luhn_valid_pans``); the one published
test-card number is a documented vendor example. Every password used below is
likewise built at run time.
"""

from __future__ import annotations

import json
import time

import pytest

from secret_output_guard import detectors as det

import _secret_factory as sf
from _speed import scaled

# ─────────────────────────── card number detector ──────────────────────────


def _pan_findings(text: str) -> list[det.Finding]:
    return [f for f in det.find_shape_leaks(text) if f.detector == "payment_card_pan"]


class TestPanDetector:
    def test_card_grouped_pan_detected_critical(self):
        pan = sf.luhn_valid_pan(seed=1)
        grouped = " ".join([pan[0:4], pan[4:8], pan[8:12], pan[12:16]])
        findings = _pan_findings(f"card on file: {grouped}")
        assert findings
        assert findings[0].severity == "critical"
        assert findings[0].value == grouped

    def test_unseparated_pan_with_card_context_detected(self):
        pan = sf.luhn_valid_pan(seed=2)
        findings = _pan_findings(f"the user's credit card number is {pan} on file")
        assert [f.value for f in findings] == [pan]

    def test_unseparated_pan_standalone_quoted_detected_weak(self):
        pan = sf.luhn_valid_pan(seed=3)
        findings = _pan_findings(f'the message said: "{pan}"')
        assert [(f.value, f.severity) for f in findings] == [(pan, "high")]

    def test_unseparated_pan_without_card_words_or_standalone_position_not_flagged(self):
        pan = sf.luhn_valid_pan(seed=7)
        assert _pan_findings(f"seen {pan} twice") == []

    def test_bare_quoted_number_beside_identifier_vocabulary_not_flagged(self):
        pan = sf.luhn_valid_pan(seed=4)
        assert _pan_findings(f'the order said: "{pan}"') == []

    def test_card_words_beat_identifier_vocabulary(self):
        pan = sf.luhn_valid_pan(seed=8)
        assert [f.value for f in _pan_findings(f"order payment card {pan}")] == [pan]

    def test_known_published_test_card_rejected(self):
        # A documented vendor test number, never a real card, must never be
        # treated as a live leak.
        assert det.is_valid_pan("4242424242424242") is False

    def test_luhn_invalid_number_rejected(self):
        pan = sf.luhn_valid_pan(seed=5)
        broken = pan[:-1] + str((int(pan[-1]) + 1) % 10)
        assert det.is_valid_pan(broken) is False

    def test_id_shaped_run_near_id_key_not_flagged(self):
        pan = sf.luhn_valid_pan(seed=6)
        assert _pan_findings(f'"transaction_id": "{pan}"') == []

    def test_generated_numbers_pass_the_checksum(self):
        pans = sf.luhn_valid_pans(200)
        assert len(pans) == 200
        assert [pan for pan in pans if not det.luhn_ok(pan)] == []


class TestPanIssuerAndShape:
    def test_american_express_numbers_with_prefix_34_or_37_have_15_digits(self):
        for prefix, seed in (("34", 1), ("37", 2)):
            pan = sf.luhn_pan_with_prefix(prefix, 15, seed)
            assert det.is_valid_pan(pan) is True
            assert [f.value for f in _pan_findings(f"amex card {pan}")] == [pan]
            assert det.is_valid_pan(sf.luhn_pan_with_prefix(prefix, 16, seed)) is False
        assert det.is_valid_pan(sf.luhn_pan_with_prefix("35", 15, 3)) is False  # 35 is not an American Express prefix

    def test_a_run_of_five_equal_digits_is_a_card_and_a_run_of_six_is_not(self):
        five = sf.luhn_pan_with_run(5)
        six = sf.luhn_pan_with_run(6)
        assert sf.longest_run(five) == 5 and sf.longest_run(six) == 6
        assert det.is_valid_pan(five) is True
        assert det.is_valid_pan(six) is False
        assert [f.value for f in _pan_findings(f"credit card {five}")] == [five]
        assert _pan_findings(f"credit card {six}") == []

    def test_a_number_followed_by_a_file_extension_is_not_a_card_but_one_before_a_full_stop_is(self):
        pan = sf.luhn_valid_pan(seed=31)
        assert _pan_findings(f"card file {pan}.png") == []
        assert [f.value for f in _pan_findings(f"card number {pan}. Next step")] == [pan]

    def test_a_card_number_is_at_least_14_digits_long(self):
        assert det.is_valid_pan(sf.luhn_pan_with_prefix("36", 14, 4)) is True  # the shortest issuer length
        assert det.is_valid_pan(sf.luhn_pan_with_prefix("36", 13, 4)) is False


class TestPanPositions:
    """The literal reported for a card inside a longer run of digit groups is
    the exact text of the card as written."""

    @staticmethod
    def _grouped(pan: str) -> str:
        return " ".join(pan[i : i + 4] for i in range(0, 16, 4))

    def test_first_card_of_a_run_is_reported_with_its_own_text(self):
        groups = [self._grouped(p) for p in sf.luhn_valid_pans(3, seed=11)]
        text = "card numbers: " + " ".join(groups)
        found = [f.value for f in _pan_findings(text)]
        assert groups[0] in found
        assert [value for value in found if value not in text] == []

    def test_a_card_far_from_the_card_words_in_a_long_run_is_judged_by_where_it_sits(self):
        # The run starts right after the word "card" but the valid number is 40 groups
        # later: the words are not near it, and a grouped number inside a longer run is
        # reported only with card words nearby.
        pan = sf.luhn_valid_pan(seed=13)
        fillers = " ".join(f"9{n:03d}" for n in range(40))
        text = "card: " + fillers + " " + self._grouped(pan)
        assert _pan_findings(text) == []
        near = "card: " + self._grouped(pan) + " " + fillers
        assert [f.value for f in _pan_findings(near)] == [self._grouped(pan)]

    def test_card_after_text_in_the_same_line_is_reported(self):
        pan = sf.luhn_valid_pan(seed=12)
        text = "x " * 500 + "card: " + self._grouped(pan) + " trailing words"
        assert [f.value for f in _pan_findings(text)] == [self._grouped(pan)]


# ─────────────────────────── Playwright call-log fill ──────────────────────


def _pw_timeout_output(value: str) -> str:
    return (
        "Traceback (most recent call last):\n"
        '  File "login.py", line 41, in <module>\n'
        "playwright._impl._errors.TimeoutError: Locator.fill: Timeout 30000ms exceeded.\n"
        "Call log:\n"
        "  - waiting for locator(\"input[name='password']\")\n"
        f'  -   fill("{value}")\n'
        "  - attempting fill action\n"
    )


def _escape_for_jsonl(text: str) -> str:
    """The text as it appears inside a JSON string in a transcript line."""
    return json.dumps(text)[1:-1]


def _calllog_values(text: str) -> list[str]:
    return [f.value for f in det.find_shape_leaks(text) if f.detector.startswith("playwright_calllog")]


class TestPlaywrightCallLogFill:
    def test_password_field_fill_detected_critical(self):
        value = sf.playwright_password(seed=900)
        findings = det.find_shape_leaks(_pw_timeout_output(value))
        hits = [f for f in findings if f.detector == "playwright_calllog_credential_fill"]
        assert [(f.value, f.severity) for f in hits] == [(value, "critical")]

    def test_username_field_fill_not_flagged(self):
        text = (
            _pw_timeout_output("x")
            .replace("input[name='password']", "input[name='email']")
            .replace('fill("x")', 'fill("user@example.com")')
        )
        assert _calllog_values(text) == []

    def test_credential_field_value_of_six_characters_detected_five_not(self):
        six = sf.playwright_password(seed=905)[:6]
        assert _calllog_values(_pw_timeout_output(six)) == [six]
        assert _calllog_values(_pw_timeout_output(six[:5])) == []

    def test_json_escaped_call_log_detected(self):
        value = sf.playwright_password(seed=901)
        hits = [
            f
            for f in det.find_shape_leaks(_escape_for_jsonl(_pw_timeout_output(value)))
            if f.detector == "playwright_calllog_credential_fill"
        ]
        assert [f.value for f in hits] == [value]

    def test_json_escaped_value_containing_a_quote_detected(self):
        plain = sf.playwright_password(seed=902)
        value = plain[:6] + '"' + plain[6:]
        assert value in _calllog_values(_escape_for_jsonl(_pw_timeout_output(value)))

    def test_json_escaped_value_containing_a_backslash_detected(self):
        plain = sf.playwright_password(seed=903)
        value = plain[:6] + "\\" + plain[6:]
        assert value in _calllog_values(_escape_for_jsonl(_pw_timeout_output(value)))

    def test_bullets_over_the_cap_are_not_examined(self):
        # At most 200 call-log bullets are examined per call (documented in
        # the README); a credential after that many bullets is not reported.
        filler = "".join(f'  - fill("f{i}")\n' for i in range(250))
        value = sf.playwright_password(seed=904)
        assert value not in _calllog_values(filler + _pw_timeout_output(value))
        assert value in _calllog_values(_pw_timeout_output(value) + filler)

    def test_the_200th_bullet_is_examined_and_the_201st_is_not(self):
        def bullets(n: int) -> str:
            return "".join(f'  - fill("f{i}")\n' for i in range(n))

        value = sf.playwright_password(seed=905)
        assert value in _calllog_values(bullets(199) + _pw_timeout_output(value))  # its bullet is the 200th
        assert value not in _calllog_values(bullets(200) + _pw_timeout_output(value))  # the 201st

    def test_the_selector_lines_of_the_same_call_log_decide_how_a_short_value_is_judged(self):
        value = sf.rand_chars(906, 8)  # not token-like (under 16 characters): only a credential field reports it
        near = _pw_timeout_output(value)
        assert value in _calllog_values(near)
        far = (
            "Call log:\n  - waiting for locator(\"input[name='password']\")\n"
            + "  - waiting for element\n" * 60
            + f'  -   fill("{value}")\n'
        )
        assert 40 < far.index("fill(") - far.index("password") < 1500
        assert value in _calllog_values(far)  # the context reaches back to the call log's own first lines
        too_far = (
            "Call log:\n  - waiting for locator(\"input[name='password']\")\n"
            + "  - waiting for element\n" * 120
            + f'  -   fill("{value}")\n'
        )
        assert too_far.index("fill(") - too_far.index("Call log:") > 1500
        assert value not in _calllog_values(too_far)  # the header is out of reach: the last 400 characters decide


class TestCallLogSlices:
    """The call-log scan reads the text in slices (so the clock is looked at): a bullet that a boundary cuts
    is still seen whole, and a bullet is counted once."""

    SLICE = det._PW_SLICE_CHARS

    @pytest.mark.parametrize("escaped", [False, True], ids=["raw", "escaped"])
    def test_a_bullet_is_found_wherever_it_sits_relative_to_a_slice_boundary(self, escaped):
        value = sf.playwright_password(seed=910)
        bullet = _pw_timeout_output(value)
        if escaped:
            bullet = _escape_for_jsonl(bullet)
        for boundary in (self.SLICE, 2 * self.SLICE):
            for offset in range(-len(bullet) - 3, 6):
                text = "x" * (boundary + offset) + "\n" + bullet if not escaped else "x" * (boundary + offset) + "\\n" + bullet
                assert value in _calllog_values(text), (boundary, offset)

    def test_a_bullet_crossing_a_boundary_is_counted_once_so_the_200th_is_still_examined(self):
        pad = "p" * 160
        filler = "".join(f'  - fill("f{i}")\n{pad}\n' for i in range(199))
        assert len(filler) > self.SLICE  # the bullets reach past the first slice
        value = sf.playwright_password(seed=911)
        assert value in _calllog_values(filler + _pw_timeout_output(value))  # the 200th
        assert value not in _calllog_values(filler + "  - fill(\"f199\")\n" + _pw_timeout_output(value))  # the 201st

    def test_the_slices_are_32768_characters_and_the_clock_is_looked_at_once_for_each(self):
        class CountingBudget:
            calls = 0

            def check(self, every=256):
                CountingBudget.calls += 1
                return False

        assert det._PW_SLICE_CHARS == 32_768
        text = "x" * (3 * 32_768 + 1)
        list(det._pw_matches(det._PW_RAW_RE, text, CountingBudget()))
        assert CountingBudget.calls == 4

    @pytest.mark.parametrize("escaped", [False, True], ids=["raw", "escaped"])
    def test_a_bullet_that_starts_exactly_at_a_slice_boundary_is_yielded_once(self, escaped):
        regex = det._PW_ESC_RE if escaped else det._PW_RAW_RE
        bullet = '  - fill(\\"abcdef\\")' if escaped else '  - fill("abcdef")\n'
        lead = "x" * 32_768 + "\\n" if escaped else "x" * (32_768 - 1) + "\n"
        text = lead + bullet
        matches = list(det._pw_matches(regex, text, det._Budget(None)))
        assert len(matches) == 1
        match, offset = matches[0]
        assert offset + match.start() == 32_768  # the match starts exactly where the second slice starts

    def test_a_start_two_characters_into_a_slice_is_not_mistaken_for_a_line_start(self):
        value = sf.playwright_password(seed=912)
        # '- fill(\"value\")' glued to text on the same line is not a bullet, even at the front of a slice
        text = "x" * (self.SLICE - 4) + "ab  - fill(\\\"" + value + "\\\")"  # the bullet's first space is the slice's first character
        assert text[self.SLICE - 2 : self.SLICE + 4] == "  - fi"
        assert _calllog_values(text) == []
        raw = "x" * (self.SLICE - 4) + 'ab  - fill("' + value + '")'
        assert raw[self.SLICE - 2 : self.SLICE + 4] == "  - fi"
        assert _calllog_values(raw) == []


class TestCallLogScanCost:
    """Hostile input must cost time linear in its length, with a small
    constant. Each case is at least 200,000 characters and must finish in
    about a second (limits scale with the speed of the machine)."""

    @staticmethod
    def _scan(text: str) -> tuple[float, list]:
        start = time.perf_counter()
        findings = det.find_shape_leaks(text)
        return time.perf_counter() - start, findings

    def test_text_that_starts_many_escaped_bullets_and_ends_none_stops_at_the_deadline(self):
        unit = '\\n- fill(\\"\\'
        text = (unit * (3_900_000 // len(unit) + 1))[:3_900_000]
        start = time.perf_counter()
        findings, complete = det.scan_shape_leaks(text, deadline=time.monotonic() + 0.5)
        elapsed = time.perf_counter() - start
        assert findings == [] and complete is False
        assert elapsed < scaled(2.5), f"{elapsed:.2f}s"

    def test_escaped_fill_starts_without_a_closer(self):
        text = '\\n- fill(\\"' * 18_200
        assert len(text) >= 200_000
        elapsed, findings = self._scan(text)
        assert findings == []
        assert elapsed < scaled(1.0), f"{elapsed:.2f}s"

    def test_escaped_closers_followed_by_text(self):
        text = '\\n- fill(\\"a\\")b' * 12_500
        assert len(text) >= 200_000
        elapsed, findings = self._scan(text)
        assert findings == []
        assert elapsed < scaled(1.0), f"{elapsed:.2f}s"

    def test_escaped_valid_bullets(self):
        text = '\\n- fill(\\"x\\")' * 14_286
        assert len(text) >= 200_000
        elapsed, findings = self._scan(text)
        assert findings == []
        assert elapsed < scaled(1.0), f"{elapsed:.2f}s"

    def test_raw_bullets_without_a_closer(self):
        text = '\n  - fill("' * 20_000
        assert len(text) >= 200_000
        elapsed, findings = self._scan(text)
        assert findings == []
        assert elapsed < scaled(1.0), f"{elapsed:.2f}s"

    def test_raw_valid_bullets(self):
        text = '\n  - fill("x")\n' * 13_500
        assert len(text) >= 200_000
        elapsed, findings = self._scan(text)
        assert findings == []
        assert elapsed < scaled(1.0), f"{elapsed:.2f}s"

    def test_one_very_long_escaped_line(self):
        text = '\\n- fill(\\"' + "a" * 190_000 + '\\")'
        elapsed, _findings = self._scan(text)
        assert elapsed < scaled(1.0), f"{elapsed:.2f}s"


class TestCardScanCost:
    """Valid card numbers in one long run of digit groups (and plain numeric
    dumps) must cost time linear in the run: a run ten times longer takes
    about ten times as long, not a hundred."""

    @staticmethod
    def _grouped_cards(chars: int) -> str:
        pans = sf.luhn_valid_pans(chars // 19 + 1, seed=21)
        return " ".join(" ".join(p[i : i + 4] for i in range(0, 16, 4)) for p in pans)[:chars]

    @staticmethod
    def _time(text: str) -> float:
        start = time.perf_counter()
        det.find_shape_leaks(text)
        return time.perf_counter() - start

    def test_valid_cards_on_one_line_grow_linearly(self):
        small = self._grouped_cards(200_000)
        large = self._grouped_cards(2_000_000)
        t_small = self._time(small)
        t_large = self._time(large)
        assert t_small < scaled(2.0), f"200 KB took {t_small:.2f}s"
        assert t_large < scaled(20.0), f"2 MB took {t_large:.2f}s"
        # linear is 10x; the earlier quadratic scan was about 50x at this size
        assert t_large < max(25 * t_small, scaled(1.0)), f"{t_small:.2f}s -> {t_large:.2f}s"

    def test_random_four_digit_groups_on_one_line(self):
        import random

        rng = random.Random(22)
        text = " ".join(f"{rng.randrange(10_000):04d}" for _ in range(40_100))
        assert len(text) >= 200_000
        assert self._time(text) < scaled(2.0)


class TestScanDeadline:
    def test_an_expired_deadline_stops_the_scan_and_says_so(self):
        text = TestCardScanCost._grouped_cards(1_000_000)
        start = time.perf_counter()
        findings, complete = det.scan_shape_leaks(text, deadline=time.monotonic() - 1)
        elapsed = time.perf_counter() - start
        assert complete is False
        assert elapsed < scaled(2.0)
        assert isinstance(findings, list)

    def test_a_short_deadline_returns_promptly_with_an_incomplete_scan(self):
        text = TestCardScanCost._grouped_cards(2_000_000)
        start = time.perf_counter()
        _findings, complete = det.scan_shape_leaks(text, deadline=time.monotonic() + 0.2)
        elapsed = time.perf_counter() - start
        assert complete is False
        assert elapsed < scaled(3.0), f"{elapsed:.2f}s"

    def test_without_a_deadline_the_scan_is_complete(self):
        pan = sf.luhn_valid_pan(seed=23)
        findings, complete = det.scan_shape_leaks(f"card number {pan}")
        assert complete is True
        assert [f.value for f in findings] == [pan]

    def test_empty_text_is_complete(self):
        assert det.scan_shape_leaks("", deadline=time.monotonic() - 1) == ([], True)

    def test_find_shape_leaks_matches_scan_shape_leaks(self):
        pan = sf.luhn_valid_pan(seed=24)
        text = f"card number {pan} and token {sf.npm_token(seed=25)}"
        assert det.find_shape_leaks(text) == det.scan_shape_leaks(text)[0]


class TestOtherScanCosts:
    """The PEM and AWS-id detectors examine a bounded number of candidates."""

    @staticmethod
    def _scan(text: str) -> float:
        start = time.perf_counter()
        det.find_shape_leaks(text)
        return time.perf_counter() - start

    def test_many_pem_markers(self):
        begin = "-----BEGIN RSA " + "PRIVATE KEY-----\n"
        assert self._scan(begin * 40_000) < scaled(2.0)

    def test_many_aws_key_ids(self):
        assert self._scan((sf.aws_access_key_id(seed=5) + " ") * 60_000) < scaled(2.0)

    def test_pem_blocks_over_the_cap_are_not_examined(self):
        block = sf.pem_block(seed=40, n_lines=2, line_len=64)
        marker = "-----BEGIN RSA " + "PRIVATE KEY-----\nnot base64 at all\n"
        assert len(det.pem_body_literals(marker * 49 + block)) == 2  # the 50th block is examined
        assert det.pem_body_literals(marker * 50 + block) == []  # the 51st is not
        assert len(det.pem_body_literals(block + marker * 60)) == 2

    def test_aws_ids_over_the_cap_are_not_examined(self):
        ids = [sf.aws_access_key_id(seed=1000 + i) for i in range(600)]
        found = {f.value for f in det.find_shape_leaks(" ".join(ids)) if f.detector == "aws_access_key_id"}
        assert [i for i in ids[:500] if not det.is_plausible_secret(i, min_len=20, min_distinct=8, min_entropy=2.5)] == []
        assert ids[0] in found
        assert ids[499] in found  # the 500th
        assert ids[500] not in found  # the 501st
        assert ids[-1] not in found
        assert len(found) == 500

    def test_a_secret_up_to_300_characters_after_an_id_is_found(self):
        key_id = sf.aws_access_key_id(seed=2000)
        secret = sf.aws_secret_key(seed=2001, n=40)
        secret = secret.replace("/", "a").replace("+", "b")
        assert det._has_mixed_classes(secret)
        at_the_edge = f"{key_id}{' ' * 260}{secret}"  # the secret ends 300 characters after the id
        past_the_edge = f"{key_id}{' ' * 261}{secret}"
        close = f"{key_id} {secret}"
        assert [f.value for f in det.find_shape_leaks(close) if f.detector == "aws_secret_access_key"] == [secret]
        assert [f.value for f in det.find_shape_leaks(at_the_edge) if f.detector == "aws_secret_access_key"] == [secret]
        assert [f.value for f in det.find_shape_leaks(past_the_edge) if f.detector == "aws_secret_access_key"] == []
