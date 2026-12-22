"""Tests for ``secret_output_guard.redact`` — finding values and overwriting
them in session files.

Every credential-shaped value used below is built at run time by
``_secret_factory``. No test touches a file outside ``tmp_path``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import threading
import time

import pytest

from secret_output_guard import redact

import _secret_factory as sf
from _speed import scaled

needs_non_root = pytest.mark.skipif(
    hasattr(os, "geteuid") and os.geteuid() == 0, reason="file permission checks do not apply to root"
)


def _jsonl(path: Path, *texts: str) -> Path:
    path.write_text("".join(json.dumps({"text": t}) + "\n" for t in texts), encoding="utf-8")
    return path


def _spans(scanner: redact.LiteralScanner, text: str, **kwargs):
    spans, left = scanner.scan(text.encode("utf-8"), **kwargs)
    return [(s, e, scanner.entries[i].value) for s, e, i in spans], left


# ─────────────────────────── what is searched for ──────────────────────────


class TestSearchForms:
    def test_a_plain_value_has_one_form(self):
        assert redact.search_forms("abcdefgh12") == ["abcdefgh12"]

    def test_a_value_with_a_slash_also_has_the_backslash_slash_forms(self):
        forms = set(redact.search_forms("abc/def+ghi"))
        assert {"abc/def+ghi", "abc\\/def+ghi", "abc\\\\/def+ghi", "abc\\\\\\/def+ghi"} <= forms

    def test_a_value_with_quote_and_backslash_has_a_form_for_each_level_of_json_nesting(self):
        value = 'ab"cd\\ef' + "ghij"
        once = json.dumps(value)[1:-1]
        twice = json.dumps(once)[1:-1]
        thrice = json.dumps(twice)[1:-1]
        forms = redact.search_forms(value)
        assert forms[0] == value
        assert {value, once, twice, thrice} <= set(forms)
        assert len({once, twice, thrice}) == 3

    def test_a_value_with_non_ascii_has_the_raw_and_the_backslash_u_spelling_at_every_level(self):
        value = "abcdefé中gh"
        forms = set(redact.search_forms(value))
        assert value in forms  # raw, as a writer that does not escape non-ASCII leaves it
        assert "abcdef\\u00e9\\u4e2dgh" in forms  # as json.dumps writes it
        assert "abcdef\\\\u00e9\\\\u4e2dgh" in forms  # one level deeper

    def test_the_levels_stop_at_three(self):
        value = 'ab"cdefghij'
        forms = redact.search_forms(value)
        deepest = value
        for _ in range(3):
            deepest = json.dumps(deepest)[1:-1]
        assert deepest in forms
        assert json.dumps(deepest)[1:-1] not in forms

    def test_a_form_that_holds_a_line_break_is_not_searched_for(self):
        scanner = redact.LiteralScanner({"line one\nline two here": "L"})
        searched = [e.encoded for e in scanner.entries]
        assert b"line one\\nline two here" in searched  # the escaped spelling is searched for
        assert [e for e in searched if b"\n" in e] == []  # the one with a real line break is not

    def test_the_first_value_comes_first(self):
        scanner = redact.LiteralScanner({"firstvalue1": "A", "secondvalue": "B"})
        assert [e.label for e in scanner.entries] == ["A", "B"]


class TestTheQuickCheckBeforeTheForms:
    """A value with a quote, slash or non-ASCII character has many search
    forms; a stretch of it that no escaping changes is looked for first."""

    def test_the_longest_unchanged_stretch_is_chosen(self):
        assert redact._core('abcdefg"hijklmnopq/rstuvwx') == b"hijklmnopq"

    def test_a_stretch_of_six_is_long_enough_and_five_is_not(self):
        assert redact._core('abcdef"xy') == b"abcdef"
        assert redact._core('abcde"fghi') is None

    def test_a_non_ascii_character_or_a_control_character_ends_a_stretch(self):
        assert redact._core("abcdefé" + "ghijklmnopqr") == b"ghijklmnopqr"
        assert redact._core("abcdefghi\tjklmnopqrstu") == b"jklmnopqrstu"

    def test_a_backslash_ends_a_stretch(self):
        assert redact._core("abcdefghi\\jklmnopqrstu") == b"jklmnopqrstu"

    def test_a_stretch_is_the_same_in_every_form_of_the_value(self):
        value = 'passw/ord"with~chars' + chr(233)
        core = redact._core(value)
        assert core is not None
        assert [f for f in redact.search_forms(value) if core.decode() not in f] == []

    def test_a_buffer_without_the_stretch_has_no_occurrence(self):
        scanner = redact.LiteralScanner({'user:pa"ss-word-here': "L"})
        assert _spans(scanner, "nothing to see here at all") == ([], 0)

    @pytest.mark.parametrize("nested", [0, 1, 2, 3])
    def test_the_value_is_found_at_every_nesting_depth_with_the_quick_check(self, nested):
        value = 'pa"ssword-with-quote-x'
        text = value
        for _ in range(nested):
            text = json.dumps(text)[1:-1]
        spans, _left = _spans(redact.LiteralScanner({value: "L"}), f"> {text} <")
        assert [(s, e) for s, e, _v in spans] == [(2, 2 + len(text))]

    def test_a_stretch_at_the_very_start_of_the_buffer_is_found(self):
        value = 'abcdefghijkl"mn'  # the longest stretch is its first twelve characters
        spans, _left = _spans(redact.LiteralScanner({value: "L"}), value)
        assert [(s, e) for s, e, _v in spans] == [(0, len(value))]

    def test_a_value_with_a_short_stretch_is_found_without_the_quick_check(self):
        value = 'ab"cd/ef"gh/ij'
        text = json.dumps(json.dumps(value)[1:-1])[1:-1]
        spans, _left = _spans(redact.LiteralScanner({value: "L"}), f"x {text} y")
        assert [(s, e) for s, e, _v in spans] == [(2, 2 + len(text))]

    def test_one_value_without_the_stretch_does_not_hide_another_value(self):
        scanner = redact.LiteralScanner({'first"value-one-here': "A", "second-value-plain": "B"})
        spans, _left = _spans(scanner, "see second-value-plain now")
        assert [v for _s, _e, v in spans] == ["second-value-plain"]


class TestShortLiteralsAreNeverSearchedFor:
    def test_the_scanner_skips_short_values(self):
        assert not redact.LiteralScanner({"short": "L"})
        scanner = redact.LiteralScanner({"short": "L", "longer-value": "L"})
        assert scanner
        assert _spans(scanner, "a short word") == ([], 0)
        spans, _left = _spans(scanner, "a longer-value here")
        assert spans == [(2, 14, "longer-value")]

    def test_eight_characters_is_the_shortest_value_that_is_searched_for(self):
        assert redact.LiteralScanner({"abcdefg1": "L"})
        assert not redact.LiteralScanner({"abcdef1": "L"})

    def test_a_short_value_is_left_and_ordinary_words_that_contain_it_are_untouched(self, tmp_path):
        long_value = sf.generic_secret_value(seed=1, n=20)
        f = _jsonl(tmp_path / "s.jsonl", f"the password is passed {long_value} compass")
        before = f.stat().st_size
        result = redact.overwrite_literals([f], {"pass": "SHAPE:x", long_value: "SHAPE:y"})
        text = f.read_text(encoding="utf-8")
        assert result.files_overwritten == 1
        assert long_value not in text
        assert "password is passed" in text and "compass" in text
        assert f.stat().st_size == before

    def test_only_short_values_means_nothing_is_scanned(self, tmp_path):
        f = _jsonl(tmp_path / "s.jsonl", "pass word")
        result = redact.overwrite_literals([f], {"pass": "SHAPE:x"})
        assert result.scanned == 0 and result.files_overwritten == 0


# ─────────────────────────── the filler ────────────────────────────────────


class TestFiller:
    @pytest.mark.parametrize("length", [1, 8, 9, 10, 11, 12, 40, 4000])
    def test_it_has_exactly_the_length_asked_for_and_only_safe_characters(self, length):
        text = redact.filler(length)
        assert len(text) == length
        assert text.isascii()
        assert not set(text) & set(b'"\\') and not [c for c in text if c < 32 or c == 127]

    def test_nine_bytes_and_fewer_are_all_asterisks_and_ten_bytes_and_more_start_with_a_marker(self):
        assert redact.filler(9) == b"*" * 9
        assert redact.filler(10) == b"[REDACTED]"
        assert redact.filler(14) == b"[REDACTED****]"


# ─────────────────────────── overwriting ───────────────────────────────────


class TestOverwrite:
    def test_value_overwritten_counts_reported_and_the_length_is_unchanged(self, tmp_path):
        value = sf.npm_token(seed=2)
        f = _jsonl(tmp_path / "s.jsonl", f"a {value} b", "clean", f"again {value}")
        size, inode = f.stat().st_size, f.stat().st_ino
        result = redact.overwrite_literals([f], {value: "SHAPE:npm_token"})
        assert result.scanned == 1
        assert result.files_overwritten == 1
        assert result.occurrences_overwritten == 2
        assert result.remaining == 0 and result.left_in_words == 0
        assert result.skipped == {}
        text = f.read_text(encoding="utf-8")
        assert value not in text and "[REDACTED" in text
        assert f.stat().st_size == size and f.stat().st_ino == inode
        assert sorted(p.name for p in tmp_path.iterdir()) == ["s.jsonl"]  # nothing else is ever created

    def test_the_filler_replaces_the_value_byte_for_byte(self, tmp_path):
        value = sf.npm_token(seed=3)
        f = tmp_path / "s.txt"
        f.write_text(f"[{value}]", encoding="utf-8")
        redact.overwrite_literals([f], {value: "L"})
        assert f.read_bytes() == b"[" + redact.filler(len(value)) + b"]"

    def test_running_it_again_finds_nothing_to_do(self, tmp_path):
        value = sf.npm_token(seed=4)
        f = _jsonl(tmp_path / "s.jsonl", f"a {value}")
        redact.overwrite_literals([f], {value: "L"})
        after = f.read_bytes()
        again = redact.overwrite_literals([f], {value: "L"})
        assert again.files_overwritten == 0 and again.occurrences_overwritten == 0 and again.remaining == 0
        assert f.read_bytes() == after

    def test_json_escaped_form_is_overwritten_and_the_line_stays_valid(self, tmp_path):
        value = sf.rand_chars(5, 10) + '"' + sf.rand_chars(6, 6) + "\\" + sf.rand_chars(7, 4)
        f = _jsonl(tmp_path / "s.jsonl", f"value {value} end")
        result = redact.overwrite_literals([f], {value: "L"})
        assert result.files_overwritten == 1
        (line,) = f.read_text(encoding="utf-8").splitlines()
        assert value not in json.loads(line)["text"]
        assert json.loads(line)["text"].startswith("value [REDACTED")

    def test_bytes_outside_an_overwrite_are_preserved(self, tmp_path):
        value = sf.npm_token(seed=8)
        f = tmp_path / "s.jsonl"
        f.write_bytes(b'{"a": 1}\r\n\xff\xfe not utf-8 \n{"t": "' + value.encode() + b'"}\nno newline at the end')
        redact.overwrite_literals([f], {value: "L"})
        expected = b'{"a": 1}\r\n\xff\xfe not utf-8 \n{"t": "' + redact.filler(len(value)) + b'"}\nno newline at the end'
        assert f.read_bytes() == expected

    def test_a_non_ascii_value_is_overwritten_with_an_ascii_filler_of_the_same_byte_length(self, tmp_path):
        value = "abcdefé中ghij"
        f = tmp_path / "s.txt"
        f.write_text(f"x {value} y", encoding="utf-8")
        redact.overwrite_literals([f], {value: "L"})
        data = f.read_bytes()
        assert data == b"x " + redact.filler(len(value.encode("utf-8"))) + b" y"

    def test_symlink_in_the_given_list_has_its_target_overwritten_and_the_link_kept(self, tmp_path):
        value = sf.npm_token(seed=10)
        real = _jsonl(tmp_path / "real.jsonl", f"a {value}")
        link = tmp_path / "link.jsonl"
        link.symlink_to(real)
        redact.overwrite_literals([link], {value: "L"})
        assert link.is_symlink()
        assert value not in real.read_text(encoding="utf-8")

    def test_lines_that_do_not_change_are_not_checked_for_json(self, tmp_path):
        value = sf.npm_token(seed=11)
        f = tmp_path / "s.jsonl"
        garbage = "this line is not json at all\n"
        f.write_text(garbage + json.dumps({"t": value}) + "\n" + '{"half": "writ', encoding="utf-8")
        result = redact.overwrite_literals([f], {value: "L"})
        assert result.files_overwritten == 1 and result.skipped == {}
        text = f.read_text(encoding="utf-8")
        assert text.startswith(garbage) and text.endswith('{"half": "writ')
        assert value not in text

    def test_a_line_that_would_stop_being_json_is_left_and_reported_and_the_other_lines_are_done(self, tmp_path):
        # The value spans the quotes around a JSON string, so overwriting it would leave
        # ``{"k":[REDACTED...]}``, which is not JSON.
        inner = sf.rand_chars(12, 12)
        other = sf.npm_token(seed=14)
        f = tmp_path / "s.jsonl"
        f.write_text(json.dumps({"other": other}) + "\n" + '{"k":"' + inner + '"}\n', encoding="utf-8")
        result = redact.overwrite_literals([f], {f'"{inner}"': "L", other: "M"})
        assert result.skipped == {redact.SKIP_WOULD_CORRUPT: [str(f)]}
        assert result.occurrences_overwritten == 1  # the other line
        assert result.remaining == 1  # found again by the final search
        lines = f.read_text(encoding="utf-8").splitlines()
        assert json.loads(lines[1]) == {"k": inner}
        assert other not in lines[0]

    def test_a_line_that_was_not_valid_json_is_overwritten_even_when_it_stays_invalid(self, tmp_path):
        value = sf.npm_token(seed=15)
        f = tmp_path / "s.jsonl"
        f.write_text('not json {"k": "' + value + '"\n', encoding="utf-8")
        result = redact.overwrite_literals([f], {value: "L"})
        assert result.skipped == {} and result.occurrences_overwritten == 1
        assert value not in f.read_text(encoding="utf-8")

    def test_a_text_file_is_not_checked_for_json(self, tmp_path):
        inner = sf.rand_chars(13, 12)
        f = tmp_path / "r.txt"
        f.write_text('{"k":"' + inner + '"}\n', encoding="utf-8")
        result = redact.overwrite_literals([f], {f'"{inner}"': "L"})
        assert result.files_overwritten == 1 and result.skipped == {}
        assert inner not in f.read_text(encoding="utf-8")

    def test_a_value_inside_json_text_inside_json_text_is_overwritten(self, tmp_path):
        value = sf.rand_chars(16, 8) + '"' + sf.rand_chars(17, 8) + "\\" + sf.rand_chars(18, 6)
        # the transcript line is one level of escaping; each JSON text inside it is one more
        for depth in (0, 1, 2):
            f = tmp_path / f"d{depth}.jsonl"
            text = value
            for _ in range(depth):
                text = json.dumps({"password": text})
            f.write_text(json.dumps({"t": text}) + "\n", encoding="utf-8")
            result = redact.overwrite_literals([f], {value: "L"})
            assert result.occurrences_overwritten == 1 and result.remaining == 0, depth
            inner = json.loads(f.read_text(encoding="utf-8"))["t"]
            for _ in range(depth):
                inner = json.loads(inner)["password"]
            assert inner.startswith("[REDACTED"), depth
        # a fourth level is beyond what is searched for
        f = tmp_path / "d3.jsonl"
        text = value
        for _ in range(3):
            text = json.dumps({"password": text})
        f.write_text(json.dumps({"t": text}) + "\n", encoding="utf-8")
        assert redact.overwrite_literals([f], {value: "L"}).occurrences_overwritten == 0

    @pytest.mark.parametrize("slash_style", ["plain", "escaped"])
    def test_a_value_with_a_slash_is_overwritten_whichever_way_the_writer_spells_it(self, tmp_path, slash_style):
        value = sf.rand_chars(50, 6) + "/" + sf.rand_chars(51, 6) + "+" + sf.rand_chars(52, 6)
        f = tmp_path / "s.jsonl"
        spelled = value.replace("/", "\\/") if slash_style == "escaped" else value
        f.write_text('{"t": "x ' + spelled + ' y"}\n', encoding="utf-8")
        result = redact.overwrite_literals([f], {value: "L"})
        assert result.occurrences_overwritten == 1
        assert json.loads(f.read_text(encoding="utf-8"))["t"].startswith("x [REDACTED")

    def test_a_value_with_a_lone_surrogate_is_overwritten_through_its_escaped_form(self, tmp_path):
        value = "abcdefgh\ud800ijklmn"
        f = tmp_path / "s.jsonl"
        f.write_text(json.dumps({"t": f"x {value} y"}) + "\n", encoding="utf-8")
        assert "\\ud800" in f.read_text(encoding="utf-8")
        result = redact.overwrite_literals([f], {value: "L"})
        assert result.occurrences_overwritten == 1 and result.skipped == {}
        assert "\\ud800" not in f.read_text(encoding="utf-8")

    def test_the_longest_search_string_wins_where_two_start_together(self, tmp_path):
        f = tmp_path / "s.txt"
        f.write_text("xx abcdefgh1 yy abcdefgh12 zz", encoding="utf-8")
        redact.overwrite_literals([f], {"abcdefgh1": "A", "abcdefgh12": "B"})
        assert f.read_bytes() == b"xx " + redact.filler(9) + b" yy " + redact.filler(10) + b" zz"

    def test_an_occurrence_right_after_an_odd_run_of_backslashes_in_a_jsonl_file_is_part_of_an_escape(self, tmp_path):
        value = "nabcdefg1"  # begins with a letter that would complete \n
        f = tmp_path / "s.jsonl"
        f.write_text('{"t": "x\\' + value + ' and \\\\' + value + '"}\n', encoding="utf-8")
        result = redact.overwrite_literals([f], {value: "L"})
        # the first is "\n" + "abcdefg1" (an escape, not our value); the second follows an escaped backslash
        assert result.occurrences_overwritten == 1
        text = f.read_text(encoding="utf-8")
        assert text.count(value) == 1 and text.startswith('{"t": "x\\' + value)

    def test_the_same_text_in_a_txt_file_has_no_escapes(self, tmp_path):
        value = "nabcdefg1"
        f = tmp_path / "r.txt"
        f.write_text("x\\" + value, encoding="utf-8")
        result = redact.overwrite_literals([f], {value: "L"})
        assert result.occurrences_overwritten == 1

    def test_a_trailing_backslash_right_after_one_letter_does_not_wrap_around(self, tmp_path):
        value = "abcdefg1"
        f = tmp_path / "s.jsonl"
        f.write_text('"' + value + '"\\', encoding="utf-8")  # the value at offset 1, the last byte a backslash
        result = redact.overwrite_literals([f], {value: "L"})
        assert result.occurrences_overwritten == 1


# ─────────────────────────── skips and limits ──────────────────────────────


class TestOverwriteSkipsAreReported:
    @needs_non_root
    def test_a_read_only_file_is_reported_and_left_alone(self, tmp_path):
        value = sf.npm_token(seed=22)
        f = _jsonl(tmp_path / "s.jsonl", f"a {value}")
        f.chmod(0o444)
        before = f.read_bytes()
        result = redact.overwrite_literals([f], {value: "L"})
        assert result.skipped == {redact.SKIP_UNWRITABLE: [str(f)]}
        assert f.read_bytes() == before
        assert result.occurrences_overwritten == 0

    def test_a_line_over_the_cap_is_left_and_the_lines_around_it_are_done(self, tmp_path):
        value = sf.npm_token(seed=23)
        f = tmp_path / "s.jsonl"
        short = json.dumps({"t": f"a {value}"}) + "\n"
        long_line = json.dumps({"t": f"x {value} " + "y" * 600}) + "\n"
        f.write_text(short + long_line + short, encoding="utf-8")
        result = redact.overwrite_literals([f], {value: "L"}, max_line_bytes=300)
        assert result.skipped == {redact.SKIP_LINE_TOO_LONG: [str(f)]}
        assert result.occurrences_overwritten == 2
        assert result.remaining == 0  # the final search does not look inside a line it cannot hold
        lines = f.read_text(encoding="utf-8").splitlines()
        assert value not in lines[0] and value in lines[1] and value not in lines[2]

    def test_the_cap_counts_bytes_and_a_line_exactly_at_it_is_accepted(self, tmp_path):
        value = sf.npm_token(seed=24)
        line = json.dumps({"t": f"a {value} é"}, ensure_ascii=False) + "\n"
        size = len(line.encode("utf-8"))
        assert size > len(line)  # the accented letter takes two bytes
        f = tmp_path / "s.jsonl"
        f.write_text(line, encoding="utf-8")
        at_cap = redact.overwrite_literals([f], {value: "L"}, max_line_bytes=size)
        assert at_cap.files_overwritten == 1 and at_cap.skipped == {}
        f.write_text(line, encoding="utf-8")
        before = f.read_bytes()
        past_cap = redact.overwrite_literals([f], {value: "L"}, max_line_bytes=size - 1)
        assert past_cap.skipped == {redact.SKIP_LINE_TOO_LONG: [str(f)]}
        assert f.read_bytes() == before

    def test_the_default_cap_is_16_mebibytes_counting_the_line_break(self, tmp_path):
        value = sf.npm_token(seed=25)
        prefix, suffix = b'{"t": "', b'"}\n'
        for extra, expect_skip in ((0, False), (1, True)):
            line = prefix + b"x" * (16_777_216 - len(prefix) - len(suffix) - len(value) + extra) + value.encode() + suffix
            assert len(line) == 16_777_216 + extra
            f = tmp_path / f"cap_{extra}.jsonl"
            f.write_bytes(line)
            result = redact.overwrite_literals([f], {value: "L"})
            if expect_skip:
                assert result.skipped == {redact.SKIP_LINE_TOO_LONG: [str(f)]}
                assert value in f.read_text(encoding="utf-8")
            else:
                assert result.skipped == {} and result.files_overwritten == 1
                assert value not in f.read_text(encoding="utf-8")
            f.unlink()

    def test_lines_are_found_in_every_window_whatever_the_window_size(self, tmp_path):
        values = [sf.npm_token(seed=600 + i) for i in range(60)]
        f = tmp_path / "s.jsonl"
        lines = [json.dumps({"i": i, "t": f"x {v} " + "p" * (i % 17)}) + "\n" for i, v in enumerate(values)]
        f.write_text("".join(lines), encoding="utf-8")
        longest = max(len(line) for line in lines)
        size = f.stat().st_size
        result = redact.overwrite_literals([f], dict.fromkeys(values, "L"), max_line_bytes=longest)  # a window holds ~1 line
        assert result.occurrences_overwritten == 60 and result.remaining == 0 and result.skipped == {}
        assert f.stat().st_size == size
        assert [v for v in values if v in f.read_text(encoding="utf-8")] == []
        for line in f.read_text(encoding="utf-8").splitlines():
            json.loads(line)

    def test_a_short_read_in_the_middle_of_a_line_is_harmless(self, tmp_path, monkeypatch):
        values = [sf.npm_token(seed=700 + i) for i in range(3)]
        f = tmp_path / "s.jsonl"
        f.write_text("".join(json.dumps({"seq": i, "t": f"leak {v}"}) + "\n" for i, v in enumerate(values)), encoding="utf-8")
        real_pread = os.pread
        calls: list[int] = []

        def half_the_first_read(fd, length, offset):
            data = real_pread(fd, length, offset)
            calls.append(len(data))
            return data[: len(data) // 2 + 7] if len(calls) == 1 else data

        monkeypatch.setattr(redact.os, "pread", half_the_first_read)
        result = redact.overwrite_literals([f], dict.fromkeys(values, "L"))
        assert result.remaining == 0 and result.skipped == {}
        lines = f.read_text(encoding="utf-8").splitlines()
        assert [json.loads(line)["seq"] for line in lines] == [0, 1, 2]
        assert [v for v in values if v in "".join(lines)] == []

    def test_a_span_that_changes_between_the_read_and_the_write_is_skipped_and_counted(self, tmp_path, monkeypatch):
        value = sf.npm_token(seed=26)
        f = _jsonl(tmp_path / "s.jsonl", f"a {value}")
        real_pread = os.pread
        state = {"reads": 0}

        def change_the_file_after_the_window_is_read(fd, length, offset):
            data = real_pread(fd, length, offset)
            state["reads"] += 1
            if state["reads"] == 1:  # the window has been read; someone else now edits the span
                os.pwrite(fd, b"Z", offset + data.index(value.encode()))
            return data

        monkeypatch.setattr(redact.os, "pread", change_the_file_after_the_window_is_read)
        result = redact.overwrite_literals([f], {value: "L"})
        assert result.skipped == {redact.SKIP_CHANGED: [str(f)]}
        assert result.occurrences_overwritten == 0
        assert "Z" + value[1:] in f.read_text(encoding="utf-8")  # the edit is kept, nothing was written over it

    def test_a_path_that_names_another_file_afterwards_is_done_again(self, tmp_path, monkeypatch):
        value = sf.npm_token(seed=27)
        f = _jsonl(tmp_path / "s.jsonl", f"a {value}")
        swaps = {"n": 0}
        real_walk = redact._walk_file

        def swap_the_file_once(fd, scanner, jsonl, write, deadline, window, stats):
            real_walk(fd, scanner, jsonl, write, deadline, window, stats)
            if write and swaps["n"] == 0:
                swaps["n"] += 1
                new = tmp_path / "new.tmp"
                new.write_text(json.dumps({"text": f"replacement holds {value}"}) + "\n", encoding="utf-8")
                os.replace(new, f)

        monkeypatch.setattr(redact, "_walk_file", swap_the_file_once)
        result = redact.overwrite_literals([f], {value: "L"})
        assert result.skipped == {}
        assert value not in f.read_text(encoding="utf-8")  # the new file was done too
        assert result.occurrences_overwritten == 2

    def test_a_path_that_keeps_naming_another_file_is_reported(self, tmp_path, monkeypatch):
        value = sf.npm_token(seed=28)
        f = _jsonl(tmp_path / "s.jsonl", f"a {value}")
        real_walk = redact._walk_file
        counter = {"n": 0}

        def swap_every_time(fd, scanner, jsonl, write, deadline, window, stats):
            real_walk(fd, scanner, jsonl, write, deadline, window, stats)
            if write:
                counter["n"] += 1
                new = tmp_path / f"new{counter['n']}.tmp"
                new.write_text(json.dumps({"text": f"again {value}"}) + "\n", encoding="utf-8")
                os.replace(new, f)

        monkeypatch.setattr(redact, "_walk_file", swap_every_time)
        result = redact.overwrite_literals([f], {value: "L"})
        assert result.skipped == {redact.SKIP_PATH_CHANGED: [str(f)]}
        assert counter["n"] == 3  # three attempts, then it says so

    def test_a_file_that_is_deleted_during_the_pass_is_reported(self, tmp_path, monkeypatch):
        value = sf.npm_token(seed=29)
        f = _jsonl(tmp_path / "s.jsonl", f"a {value}")
        real_walk = redact._walk_file

        def delete_after_the_write_pass(fd, scanner, jsonl, write, deadline, window, stats):
            real_walk(fd, scanner, jsonl, write, deadline, window, stats)
            if write:
                f.unlink()

        monkeypatch.setattr(redact, "_walk_file", delete_after_the_write_pass)
        result = redact.overwrite_literals([f], {value: "L"})
        assert result.skipped == {redact.SKIP_IO_ERROR: [str(f)]}  # the path names nothing any more
        assert result.occurrences_overwritten == 1  # what was done before stays counted

    def test_a_directory_or_a_missing_file_in_the_list_is_not_an_error(self, tmp_path):
        value = sf.npm_token(seed=30)
        (tmp_path / "folder.jsonl").mkdir()
        result = redact.overwrite_literals([tmp_path / "folder.jsonl", tmp_path / "missing.jsonl"], {value: "L"})
        assert result.scanned == 0 and result.skipped == {}

    def test_deadline_already_passed_skips_every_file(self, tmp_path):
        value = sf.npm_token(seed=31)
        files = [_jsonl(tmp_path / f"s{i}.jsonl", f"a {value}") for i in range(2)]
        before = [f.read_bytes() for f in files]
        result = redact.overwrite_literals(files, {value: "L"}, deadline=time.monotonic() - 1)
        assert sorted(result.skipped[redact.SKIP_TIME_BUDGET]) == sorted(str(f) for f in files)
        assert [f.read_bytes() for f in files] == before

    def test_a_deadline_that_passes_while_a_file_is_read_leaves_what_is_left_alone(self, tmp_path):
        value = sf.npm_token(seed=32)
        f = tmp_path / "big.jsonl"
        f.write_text((json.dumps({"t": "y" * 1000}) + "\n") * 3000 + json.dumps({"t": value}) + "\n", encoding="utf-8")
        before = f.read_bytes()
        scanner_input = {value: "L"}
        result = redact.OverwriteResult()
        redact._overwrite_path(f, redact.LiteralScanner(scanner_input), result, time.monotonic() - 1, 4096)
        assert result.skipped == {redact.SKIP_TIME_BUDGET: [str(f)]}
        assert f.read_bytes() == before

    def test_skipped_counts_sums_paths_per_reason(self):
        result = redact.OverwriteResult()
        result.skipped = {"time_budget": ["a", "b"], "io_error": ["c"]}
        assert result.skipped_counts() == {"time_budget": 2, "io_error": 1}


# ─────────────────────────── writers that keep going ───────────────────────


class TestWritersAreUnaffected:
    """The file's length never changes during an overwrite, so a program that
    appends (by path, in one write or in several, or through a handle it keeps
    open) is not affected."""

    @staticmethod
    def _appender(path: Path, stop: threading.Event, spacing: float, pieces: int, line_lock: threading.Lock, kept_open: bool = False):
        """A thread that appends numbered lines, each in ``pieces`` write calls. ``line_lock`` keeps the test's own
        appends (the lines that hold a value) from landing between the pieces of one of these lines: the only
        thing that may touch a half-written line here is the overwrite under test."""
        appended: list[int] = []

        def work() -> None:
            handle = os.open(path, os.O_WRONLY | os.O_APPEND) if kept_open else None
            i = 0
            while not stop.is_set():
                line = (json.dumps({"seq": i, "src": "app", "pad": "p" * 200}) + "\n").encode()
                with line_lock:
                    fd = handle if handle is not None else os.open(path, os.O_WRONLY | os.O_APPEND)
                    try:
                        step = max(1, len(line) // pieces)
                        for k in range(0, len(line), step):
                            os.write(fd, line[k : k + step])
                            if pieces > 1:
                                time.sleep(0.0003)
                    finally:
                        if handle is None:
                            os.close(fd)
                appended.append(i)
                i += 1
                time.sleep(spacing)
            if handle is not None:
                os.close(handle)

        thread = threading.Thread(target=work)
        return thread, appended

    @pytest.mark.parametrize("pieces, kept_open", [(1, False), (3, False), (1, True)], ids=["by path", "in three writes", "handle kept open"])
    def test_no_line_is_lost_split_repeated_or_reordered(self, tmp_path, pieces, kept_open):
        f = tmp_path / "s.jsonl"
        f.write_text("".join(json.dumps({"seq": -1 - i, "src": "init"}) + "\n" for i in range(300)), encoding="utf-8")
        stop = threading.Event()
        line_lock = threading.Lock()
        thread, appended = self._appender(f, stop, 0.001, pieces, line_lock, kept_open)
        thread.start()
        deadline = time.time() + 1.5
        rounds = 0
        seed = 1000
        try:
            while time.time() < deadline:
                value = sf.npm_token(seed=seed)
                seed += 1
                with line_lock, open(f, "ab") as fh:  # a line that holds a value, appended like the others
                    fh.write((json.dumps({"seq": 10_000_000 + rounds, "src": "sec", "text": f"x {value} y"}) + "\n").encode())
                result = redact.overwrite_literals([f], {value: "L"})
                assert result.skipped == {} and result.remaining == 0, result
                rounds += 1
        finally:
            stop.set()
            thread.join()
        rows = [json.loads(line) for line in f.read_text(encoding="utf-8").splitlines()]  # every line parses
        seen = [r["seq"] for r in rows if r["src"] == "app"]
        assert seen == list(range(len(appended)))  # none lost, none repeated, none out of order
        assert [r["seq"] for r in rows if r["src"] == "init"] == [-1 - i for i in range(300)]
        assert len([r for r in rows if r["src"] == "sec"]) == rounds
        assert rounds > 5

    def test_the_length_the_mode_and_the_owner_are_unchanged(self, tmp_path):
        value = sf.npm_token(seed=40)
        f = _jsonl(tmp_path / "s.jsonl", f"a {value}")
        f.chmod(0o640)
        before = f.stat()
        redact.overwrite_literals([f], {value: "L"})
        after = f.stat()
        assert (after.st_size, after.st_ino, after.st_uid, after.st_gid, stat.S_IMODE(after.st_mode)) == (
            before.st_size,
            before.st_ino,
            before.st_uid,
            before.st_gid,
            0o640,
        )

    def test_two_overwriters_of_the_same_value_at_once_do_no_harm(self, tmp_path):
        value = sf.npm_token(seed=41)
        f = tmp_path / "s.jsonl"
        f.write_text("".join(json.dumps({"i": i, "t": f"x {value} " + "p" * 300}) + "\n" for i in range(800)), encoding="utf-8")
        size = f.stat().st_size
        results: list[redact.OverwriteResult] = []
        threads = [threading.Thread(target=lambda: results.append(redact.overwrite_literals([f], {value: "L"}))) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert value not in f.read_text(encoding="utf-8") and f.stat().st_size == size
        assert sum(r.occurrences_overwritten for r in results) >= 800
        assert [r for r in results if r.remaining] == []
        for line in f.read_text(encoding="utf-8").splitlines():
            json.loads(line)


# ─────────────────────────── whole words only for letters-only values ─────


class TestLettersOnlyValuesNeedWordBoundaries:
    def test_value_inside_longer_words_is_left_alone_standalone_uses_are_overwritten(self, tmp_path):
        word = "foot" + "balls"
        f = tmp_path / "s.jsonl"
        f.write_text(
            json.dumps({"text": f"{word} {word}ing un{word} {word}. ({word}) {word}s and {word}"}) + "\n",
            encoding="utf-8",
        )
        result = redact.overwrite_literals([f], {word: "L"})
        (line,) = f.read_text(encoding="utf-8").splitlines()
        text = json.loads(line)["text"]
        fill = redact.filler(len(word)).decode()
        assert text == f"{fill} {word}ing un{word} {fill}. ({fill}) {word}s and {fill}"
        assert result.occurrences_overwritten == 4  # four standalone uses
        assert result.left_in_words == 3  # the three glued to letters are left, and counted by the final search

    def test_a_value_with_a_digit_or_symbol_is_overwritten_wherever_it_occurs(self, tmp_path):
        value = "foot" + "ball1"
        f = tmp_path / "s.jsonl"
        f.write_text(json.dumps({"text": f"x{value}y {value}"}) + "\n", encoding="utf-8")
        redact.overwrite_literals([f], {value: "L"})
        (line,) = f.read_text(encoding="utf-8").splitlines()
        fill = redact.filler(len(value)).decode()
        assert json.loads(line)["text"] == f"x{fill}y {fill}"

    def test_only_letters_only_search_strings_need_a_word_boundary(self):
        scanner = redact.LiteralScanner({"ele" + "phants": "L", "ele" + "phant1": "L"})
        assert _spans(scanner, "xelephantsx") == ([], 1)
        spans, left = _spans(scanner, "xelephant1x")
        assert spans == [(1, 10, "ele" + "phant1")] and left == 0

    def test_a_value_with_a_non_ascii_letter_is_not_letters_only(self):
        value = "café" + "latte"
        scanner = redact.LiteralScanner({value: "L"})
        spans, left = _spans(scanner, f"x{value}y")
        assert len(spans) == 1 and left == 0

    def test_leftmost_wins_and_at_one_start_the_longest(self):
        scanner = redact.LiteralScanner({"abcdefgh1": "A", "abcdefgh12": "B", "defgh12345": "C"})
        spans, _left = _spans(scanner, "abcdefgh12345")
        assert spans == [(0, 10, "abcdefgh12")]
        spans, _left = _spans(scanner, "xdefgh12345 abcdefgh1")
        assert spans == [(1, 11, "defgh12345"), (12, 21, "abcdefgh1")]

    def test_the_entry_index_says_which_value_and_label_a_span_is_for(self):
        scanner = redact.LiteralScanner({"firstvalue1": "A", "secondvalue": "B"})
        spans, _left = scanner.scan(b"..secondvalue..firstvalue1")
        assert [(scanner.entries[i].value, scanner.entries[i].label) for _s, _e, i in spans] == [
            ("secondvalue", "B"),
            ("firstvalue1", "A"),
        ]


# A value made only of letters, next to a JSON escape. On disk a transcript line holds the escape as two
# characters (backslash, letter) or six (backslash, u, four hex digits); the letter at its end is not part of a word.
_ESCAPES = ["\\n", "\\t", "\\r", "\\b", "\\f", '\\"', "\\\\", "\\/", "\\u000a", "\\u00e9", "\\u2028", "\\\\\\n"]


class TestJsonEscapesAreNotLetters:
    WORD = "ele" + "phants"

    def _run(self, tmp_path, raw_text: str, name: str = "s.jsonl"):
        """Write ``{"text": "<raw_text>"}`` as one line (``raw_text`` is already JSON-escaped) and overwrite."""
        f = tmp_path / name
        f.write_text('{"text": "' + raw_text + '"}\n', encoding="utf-8")
        result = redact.overwrite_literals([f], {self.WORD: "L"})
        return result, f.read_text(encoding="utf-8")

    @pytest.mark.parametrize("escape", _ESCAPES)
    def test_value_right_after_an_escape_is_overwritten(self, tmp_path, escape):
        result, text = self._run(tmp_path, f"before{escape}{self.WORD} after")
        assert self.WORD not in text
        assert result.occurrences_overwritten == 1
        assert result.left_in_words == 0
        assert json.loads(text)["text"].endswith(f"{redact.filler(len(self.WORD)).decode()} after")

    @pytest.mark.parametrize("escape", _ESCAPES)
    def test_value_right_before_an_escape_is_overwritten(self, tmp_path, escape):
        result, text = self._run(tmp_path, f"before {self.WORD}{escape}after")
        assert self.WORD not in text
        assert result.occurrences_overwritten == 1

    @pytest.mark.parametrize("escape", ["\\n", "\\t", "\\r", "\\b", "\\f", "\\u000a", "\\u00e9"])
    def test_value_between_two_escapes_is_overwritten(self, tmp_path, escape):
        result, text = self._run(tmp_path, f"{escape}{self.WORD}{escape}")
        assert self.WORD not in text and result.occurrences_overwritten == 1

    @pytest.mark.parametrize("escape", ["\\n", "\\t", "\\r", "\\b", "\\f", "\\u000a"])
    def test_value_at_the_start_of_the_string_after_an_escape_and_at_the_end(self, tmp_path, escape):
        result, text = self._run(tmp_path, f"{escape}{self.WORD}")
        assert self.WORD not in text and result.occurrences_overwritten == 1

    def test_value_at_the_very_start_of_a_line_and_at_the_end_of_the_last_line_without_a_newline(self, tmp_path):
        f = tmp_path / "s.jsonl"
        f.write_bytes((self.WORD + "\n" + '{"t": "x\\n' + self.WORD + '"}\n' + self.WORD).encode())
        result = redact.overwrite_literals([f], {self.WORD: "L"})
        assert result.occurrences_overwritten == 3
        assert self.WORD not in f.read_text(encoding="utf-8")

    def test_value_glued_to_a_real_letter_is_left_and_counted(self, tmp_path):
        result, text = self._run(tmp_path, f"x{self.WORD} and {self.WORD}x and {self.WORD}")
        assert json.loads(text)["text"] == f"x{self.WORD} and {self.WORD}x and {redact.filler(len(self.WORD)).decode()}"
        assert result.occurrences_overwritten == 1
        assert result.left_in_words == 2

    def test_a_backslash_that_is_itself_escaped_does_not_make_an_escape(self, tmp_path):
        # JSON text ``\\n`` is a backslash followed by the letter n: the value after it is glued to a letter.
        result, text = self._run(tmp_path, f"a\\\\n{self.WORD}")
        assert self.WORD in text
        assert result.occurrences_overwritten == 0 and result.left_in_words == 1
        # three backslashes: an escaped backslash, then the escape for a line feed
        result, text = self._run(tmp_path, f"a\\\\\\n{self.WORD}", "t.jsonl")
        assert self.WORD not in text and result.occurrences_overwritten == 1

    def test_u_escape_needs_four_hex_digits(self, tmp_path):
        result, text = self._run(tmp_path, f"a\\u00e{self.WORD}", "a.jsonl")  # three digits: not an escape
        assert result.left_in_words == 1 and self.WORD in text
        result, text = self._run(tmp_path, f"a\\u00eg{self.WORD}", "b.jsonl")  # 'g' is a letter anyway
        assert result.left_in_words == 1 and self.WORD in text
        result, text = self._run(tmp_path, f"a\\x000a{self.WORD}", "c.jsonl")  # not a \\u escape
        assert result.left_in_words == 1 and self.WORD in text

    def test_a_u_escape_after_a_hex_looking_word_is_found_by_its_start(self, tmp_path):
        result, text = self._run(tmp_path, f"dead\\u00e9{self.WORD}")
        assert self.WORD not in text and result.occurrences_overwritten == 1

    @pytest.mark.parametrize("code", ["0040", "005b", "0060", "007b", "0030", "0039", "00c9"])
    def test_an_escape_for_a_character_just_outside_the_letter_ranges_is_not_a_letter(self, tmp_path, code):
        result, text = self._run(tmp_path, f"a\\u{code}{self.WORD}\\u{code}b", f"{code}.jsonl")
        assert self.WORD not in text and result.occurrences_overwritten == 1

    @pytest.mark.parametrize("code", ["0041", "005a", "0061", "007a", "005A", "007A"])
    def test_an_escape_for_the_first_or_last_letter_of_a_range_is_a_letter(self, tmp_path, code):
        result, text = self._run(tmp_path, f"\\u{code}{self.WORD} {self.WORD}\\u{code}", f"{code}.jsonl")
        assert self.WORD in text
        assert result.occurrences_overwritten == 0 and result.left_in_words == 2

    @pytest.mark.parametrize("letter_escape", ["\\u0041", "\\u007a", "\\u004a"])
    def test_an_escape_that_stands_for_a_letter_is_a_letter(self, tmp_path, letter_escape):
        result, text = self._run(tmp_path, f"{letter_escape}{self.WORD} {self.WORD}{letter_escape}", "a.jsonl")
        assert self.WORD in text
        assert result.occurrences_overwritten == 0 and result.left_in_words == 2

    def test_a_saved_tool_result_file_gets_the_same_treatment(self, tmp_path):
        f = tmp_path / "result.txt"
        f.write_text('{"out": "line\\n' + self.WORD + "\\t" + self.WORD + 'x"}', encoding="utf-8")
        result = redact.overwrite_literals([f], {self.WORD: "L"})
        assert result.occurrences_overwritten == 1 and result.left_in_words == 1

    def test_the_overwrite_and_the_final_search_agree(self, tmp_path):
        f = tmp_path / "s.jsonl"
        f.write_text('{"text": "a\\n' + self.WORD + '"}\n', encoding="utf-8")
        result = redact.overwrite_literals([f], {self.WORD: "L"})
        assert result.occurrences_overwritten == 1 and result.remaining == 0

    def test_json_escape_helper_boundaries(self):
        ends = redact._json_escape_ends_before
        assert ends(b"\\nX", 2)
        assert not ends(b"\\nX", 1)  # nothing before the escape
        assert not ends(b"nX", 1)
        assert ends(b"\\u00e9X", 6)
        assert not ends(b"\\u0e9X", 5)
        assert not ends(b"u00e9X", 5)
        assert not ends(b"\\\\nX", 3)
        assert ends(b"\\\\\\nX", 4)
        assert not ends(b"\\qX", 2)  # not an escape letter
        assert not ends(b"\\u0041X", 6)  # stands for a letter
        assert redact._u_escape_before(b"\\u0041X", 6) == 0x41
        assert redact._u_escape_before(b"\\\\u0041X", 7) is None  # the backslash is escaped
        assert redact._u_escape_at(b"\\u0041", 0) == 0x41
        assert redact._u_escape_at(b"\\u004", 0) is None  # too short
        assert redact._u_escape_at(b"\\u004g", 0) is None

    def test_a_u_escape_that_starts_at_the_first_byte_is_found_only_when_nothing_precedes_it(self):
        assert redact._u_escape_before(b"\\u0041", 6) == 0x41
        assert redact._u_escape_before(b"\\u0041", 5) is None


class TestLongLinesAndTheClock:
    LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

    def _values(self, n: int) -> list[str]:
        return [sf.rand_chars(8100 + i, 24, self.LETTERS, mixed=False) for i in range(n)]

    def _big_file(self, tmp_path: Path, values: list[str]) -> Path:
        filler = "the quick brown fox jumps over the lazy dog and keeps running " * 70_000
        f = tmp_path / "big.jsonl"
        f.write_text(json.dumps({"text": filler + " " + " ".join(values)}) + "\n", encoding="utf-8")
        assert f.stat().st_size > 4_000_000
        return f

    def test_200_letters_only_values_on_a_four_megabyte_line_take_well_under_the_budget(self, tmp_path):
        values = self._values(200)
        f = self._big_file(tmp_path, values)
        start = time.perf_counter()
        result = redact.overwrite_literals([f], dict.fromkeys(values, "L"))
        elapsed = time.perf_counter() - start
        assert result.occurrences_overwritten == 200 and result.skipped == {} and result.remaining == 0
        assert elapsed < scaled(4.0), f"{elapsed:.1f}s"
        assert [v for v in values if v in f.read_text(encoding="utf-8")] == []

    def test_a_deadline_that_passes_inside_one_line_stops_the_scan_and_leaves_the_file_alone(self, tmp_path):
        values = self._values(200)
        f = self._big_file(tmp_path, values)
        before = f.read_bytes()
        start = time.perf_counter()
        result = redact.overwrite_literals([f], dict.fromkeys(values, "L"), deadline=time.monotonic() + 0.03)
        elapsed = time.perf_counter() - start
        assert result.skipped == {redact.SKIP_TIME_BUDGET: [str(f)]}
        assert f.read_bytes() == before
        assert elapsed < scaled(3.0), f"{elapsed:.1f}s"

    def test_the_clock_is_looked_at_every_4096_occurrences_of_one_value(self, monkeypatch):
        value = "abcdefgh1"
        calls: list[int] = []
        monkeypatch.setattr(redact, "_check_clock", lambda deadline: calls.append(1))
        scanner = redact.LiteralScanner({value: "L"})
        text = ((value + " ") * 8191).encode()
        spans, _left = scanner.scan(text, deadline=1.0)
        assert len(spans) == 8191
        assert len(calls) == 1 + 1  # once for the string, once at the 4096th occurrence
        calls.clear()
        scanner.scan(((value + " ") * 8192).encode(), deadline=1.0)
        assert len(calls) == 1 + 2  # and again at the 8192nd

    def test_the_clock_is_looked_at_before_each_search_string(self, monkeypatch):
        calls: list[int] = []
        monkeypatch.setattr(redact, "_check_clock", lambda deadline: calls.append(1))
        scanner = redact.LiteralScanner({f"value{i:03d}x": "L" for i in range(33)})
        scanner.scan(b"nothing here", deadline=1.0)
        assert len(calls) == 33

    def test_a_scan_past_its_deadline_raises(self):
        scanner = redact.LiteralScanner({"abcdefgh1": "L"})
        with pytest.raises(redact.OutOfTime):
            scanner.scan(b"abcdefgh1", deadline=time.monotonic() - 1)
        assert scanner.scan(b"abcdefgh1", deadline=time.monotonic() + 60)[0]

    def test_a_deadline_that_passes_in_the_middle_of_the_writes_is_reported_and_keeps_what_was_done(self, tmp_path, monkeypatch):
        values = [sf.npm_token(seed=800 + i) for i in range(4)]
        f = tmp_path / "s.jsonl"
        f.write_text("".join(json.dumps({"i": i, "t": v}) + "\n" for i, v in enumerate(values)), encoding="utf-8")
        ticks = {"n": 0}
        real_pwrite = os.pwrite

        def pwrite_then_expire(fd, data, offset):
            ticks["n"] += 1
            return real_pwrite(fd, data, offset)

        real_check = redact._check_clock

        def check(deadline):
            if ticks["n"] >= 2:
                raise redact.OutOfTime
            real_check(deadline)

        monkeypatch.setattr(redact.os, "pwrite", pwrite_then_expire)
        monkeypatch.setattr(redact, "_check_clock", check)
        result = redact.overwrite_literals([f], dict.fromkeys(values, "L"), deadline=time.monotonic() + 60)
        assert result.skipped == {redact.SKIP_TIME_BUDGET: [str(f)]}
        assert result.occurrences_overwritten == 2  # what was written stays written
        lines = f.read_text(encoding="utf-8").splitlines()
        for line in lines:
            json.loads(line)
        assert len([v for v in values if v in "".join(lines)]) == 2


class TestTheFirstLineAndOddPaths:
    def test_a_first_line_that_would_stop_being_json_is_left_like_any_other(self, tmp_path):
        inner = sf.rand_chars(31, 12)
        f = tmp_path / "s.jsonl"
        f.write_text('{"k":"' + inner + '"}\n{"j":"' + inner + '"}\n', encoding="utf-8")
        before = f.read_bytes()
        result = redact.overwrite_literals([f], {f'"{inner}"': "L"})
        assert result.skipped == {redact.SKIP_WOULD_CORRUPT: [str(f)]}
        assert result.occurrences_overwritten == 0
        assert f.read_bytes() == before

    def test_a_line_with_two_occurrences_is_checked_as_a_whole(self, tmp_path):
        inner = sf.rand_chars(32, 12)
        okay = sf.npm_token(seed=33)
        f = tmp_path / "s.jsonl"
        f.write_text(json.dumps({"a": okay, "b": f"x{inner}y"}) + "\n", encoding="utf-8")
        before = f.read_bytes()
        # the first value is safe inside its string, the second is not: nothing of the line is written
        result = redact.overwrite_literals([f], {okay: "A", f'"b": "x{inner}y"': "B"})
        assert result.skipped == {redact.SKIP_WOULD_CORRUPT: [str(f)]}
        assert f.read_bytes() == before

    def test_a_path_that_became_a_directory_after_it_was_listed_is_reported_as_not_writable(self, tmp_path, monkeypatch):
        listed = tmp_path / "s.jsonl"
        listed.write_text("x\n", encoding="utf-8")
        folder = tmp_path / "now-a-folder"
        folder.mkdir()
        monkeypatch.setattr(redact, "_resolved", lambda path: folder)
        result = redact.overwrite_literals([listed], {sf.npm_token(seed=34): "L"})
        assert result.skipped == {redact.SKIP_UNWRITABLE: [str(listed)]}

    @pytest.mark.skipif(not os.path.exists("/dev/zero"), reason="needs /dev/zero")
    def test_a_path_that_became_a_device_is_never_read(self, tmp_path, monkeypatch):
        # a character device yields bytes without end: without the check this runs until the deadline
        listed = tmp_path / "s.jsonl"
        listed.write_text("x\n", encoding="utf-8")
        monkeypatch.setattr(redact, "_resolved", lambda path: Path("/dev/zero"))
        result = redact.overwrite_literals([listed], {sf.npm_token(seed=35): "L"}, deadline=time.monotonic() + 5)
        assert result.skipped == {redact.SKIP_IO_ERROR: [str(listed)]}

    def test_a_read_only_file_system_is_reported_as_not_writable(self, tmp_path, monkeypatch):
        import errno

        value = sf.npm_token(seed=37)
        f = tmp_path / "s.jsonl"
        f.write_text(json.dumps({"t": value}) + "\n", encoding="utf-8")
        before = f.read_bytes()

        def read_only(path, flags, *args, **kwargs):
            raise OSError(errno.EROFS, "Read-only file system")

        monkeypatch.setattr(redact.os, "open", read_only)
        result = redact.overwrite_literals([f], {value: "L"})
        assert result.skipped == {redact.SKIP_UNWRITABLE: [str(f)]}
        assert f.read_bytes() == before

    def test_a_short_write_is_continued_at_the_right_offset(self, tmp_path, monkeypatch):
        value = sf.npm_token(seed=38)
        f = tmp_path / "s.jsonl"
        f.write_text(json.dumps({"t": f"a {value} b"}) + "\n", encoding="utf-8")
        before = f.read_bytes()
        real_pwrite = os.pwrite

        def five_bytes_at_a_time(fd, data, offset):
            return real_pwrite(fd, bytes(data)[:5], offset)

        monkeypatch.setattr(redact.os, "pwrite", five_bytes_at_a_time)
        result = redact.overwrite_literals([f], {value: "L"})
        expected = before.replace(value.encode(), redact.filler(len(value)))
        assert f.read_bytes() == expected
        assert result.occurrences_overwritten == 1 and result.remaining == 0

    def test_a_path_that_became_a_link_after_it_was_resolved_is_not_followed(self, tmp_path, monkeypatch):
        value = sf.npm_token(seed=36)
        target = tmp_path / "target.jsonl"
        target.write_text(json.dumps({"t": value}) + "\n", encoding="utf-8")
        link = tmp_path / "s.jsonl"
        link.symlink_to(target)
        before = target.read_bytes()
        monkeypatch.setattr(redact, "_resolved", lambda path: Path(path))  # the link appears after the path was resolved
        result = redact.overwrite_literals([link], {value: "L"})
        assert result.skipped == {redact.SKIP_UNWRITABLE: [str(link)]}
        assert target.read_bytes() == before


class TestTheEdgesOfWhatCountsAsALetter:
    VALUE = "abcdefgh"

    @pytest.mark.parametrize("glue", ["A", "Z", "a", "z", "m"])
    def test_a_letter_next_to_a_letters_only_value_glues_it_to_a_word(self, glue):
        scanner = redact.LiteralScanner({self.VALUE: "L"})
        assert _spans(scanner, f"{glue}{self.VALUE}") == ([], 1)
        assert _spans(scanner, f"{self.VALUE}{glue}") == ([], 1)

    @pytest.mark.parametrize("neighbour", ["@", "[", "`", "{", "0", "_", "-"])
    def test_the_characters_just_outside_the_letter_ranges_do_not_glue(self, neighbour):
        scanner = redact.LiteralScanner({self.VALUE: "L"})
        before, _ = _spans(scanner, f"{neighbour}{self.VALUE}")
        after, _ = _spans(scanner, f"{self.VALUE}{neighbour}")
        assert [(s, e) for s, e, _v in before] == [(1, 9)]
        assert [(s, e) for s, e, _v in after] == [(0, 8)]

    def test_a_value_one_byte_into_the_buffer_after_a_letter_that_ends_an_escape_name_is_glued(self):
        # the byte before the value is "n", and the last byte of the buffer is a backslash: the pair
        # must not be read as the escape \n (nothing in front of the "n")
        scanner = redact.LiteralScanner({self.VALUE: "L"})
        text = "n" + self.VALUE + chr(92)
        assert _spans(scanner, text) == ([], 1)

    def test_a_value_right_after_a_real_escape_is_not_glued(self):
        scanner = redact.LiteralScanner({self.VALUE: "L"})
        text = "x" + chr(92) + "n" + self.VALUE
        spans, left = _spans(scanner, text)
        assert [(s, e) for s, e, _v in spans] == [(3, 11)] and left == 0


# ─────────────────────────── which files are targets ───────────────────────


class TestTranscriptTargets:
    def _layout(self, tmp_path: Path) -> tuple[Path, Path, Path, Path]:
        proj = tmp_path / "projects" / "p"
        main = proj / "s1.jsonl"
        sub = proj / "s1" / "subagents" / "agent-a.jsonl"
        res = proj / "s1" / "tool-results" / "r.txt"
        for f in (main, sub, res):
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text("x\n", encoding="utf-8")
        return proj, main, sub, res

    def test_main_transcript_lists_itself_subagents_and_tool_results(self, tmp_path):
        _proj, main, sub, res = self._layout(tmp_path)
        assert redact.transcript_targets(str(main)) == [main, sub, res]

    def test_subagent_transcript_also_reaches_the_parent_transcript(self, tmp_path):
        _proj, main, sub, res = self._layout(tmp_path)
        files = redact.transcript_targets(str(sub))
        assert set(files) == {main, sub, res}

    @pytest.mark.parametrize("bad", [None, "", 5, ["x"], "relative/s.jsonl", "/x/../y/s.jsonl", "/x/notes.txt", "/x/y\x00z.jsonl"])
    def test_unusable_paths_give_nothing(self, bad):
        assert redact.transcript_targets(bad) == []

    def test_only_matching_names_in_the_session_folders_are_targets(self, tmp_path):
        proj, main, sub, res = self._layout(tmp_path)
        (proj / "s1" / "subagents" / "notes.txt").write_text("x", encoding="utf-8")
        (proj / "s1" / "subagents" / "other.jsonl").write_text("x", encoding="utf-8")  # not named agent-*.jsonl
        (proj / "s1" / "tool-results" / "other.jsonl").write_text("x", encoding="utf-8")
        (proj / "s2.jsonl").write_text("x", encoding="utf-8")
        files = redact.transcript_targets(str(main))
        assert files == [main, sub, res]

    def test_symlinks_that_leave_the_folder_are_left_out(self, tmp_path):
        proj, main, sub, res = self._layout(tmp_path)
        outside = tmp_path / "outside.txt"
        outside.write_text("x", encoding="utf-8")
        (proj / "s1" / "tool-results" / "link.txt").symlink_to(outside)
        files = redact.transcript_targets(str(main))
        assert files == [main, sub, res]

    def test_symlink_to_a_sibling_in_the_same_folder_is_kept_once(self, tmp_path):
        proj, main, sub, res = self._layout(tmp_path)
        (proj / "s1" / "tool-results" / "alias.txt").symlink_to(res)
        files = redact.transcript_targets(str(main))
        assert main in files and sub in files
        assert len([f for f in files if f.parent.name == "tool-results"]) == 1

    def test_a_session_folder_that_is_a_link_out_of_the_project_gives_only_the_transcript(self, tmp_path):
        proj = tmp_path / "projects" / "p"
        proj.mkdir(parents=True)
        main = proj / "s1.jsonl"
        main.write_text("x\n", encoding="utf-8")
        elsewhere = tmp_path / "elsewhere"
        (elsewhere / "subagents").mkdir(parents=True)
        (elsewhere / "tool-results").mkdir()
        (elsewhere / "subagents" / "agent-a.jsonl").write_text("x\n", encoding="utf-8")
        (elsewhere / "tool-results" / "r.txt").write_text("x\n", encoding="utf-8")
        (proj / "s1").symlink_to(elsewhere)
        files = redact.transcript_targets(str(main))
        assert files == [main]
        sub_via_link = proj / "s1" / "subagents" / "agent-a.jsonl"
        assert redact.transcript_targets(str(sub_via_link)) == [main]  # only the parent transcript
