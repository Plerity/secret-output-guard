"""Tests for ``secret_output_guard.replace`` — the copy of a tool result in
which detected values are replaced — and for the traversal it uses
(``detectors.map_strings``).

Every credential-shaped value used below is built at run time by
``_secret_factory``.
"""

from __future__ import annotations

import copy
import json
import time

import pytest

from secret_output_guard import detectors as det
from secret_output_guard import redact, replace

import _secret_factory as sf

VALUE = sf.npm_token(seed=1)
OTHER = sf.github_token(seed=2)
MARK = "[REDACTED:SHAPE:npm_token]"


def _scanner(**secrets: str) -> redact.LiteralScanner:
    return redact.LiteralScanner({VALUE: "SHAPE:npm_token", **{v: label for v, label in secrets.items()}})


def _replace(response, **kwargs):
    return replace.replace_output(response, kwargs.pop("scanner", _scanner()), **kwargs)


class TestShapes:
    def test_a_string_stays_a_string(self):
        rep = _replace(f"npm {VALUE} and {VALUE}")
        assert rep.tree == f"npm {MARK} and {MARK}"
        assert rep.occurrences == 2 and rep.values == {VALUE} and rep.by_label == {"SHAPE:npm_token": 2}

    def test_a_dictionary_with_stdout_and_stderr(self):
        response = {"stdout": f"out {VALUE}", "stderr": f"err {VALUE}", "interrupted": False, "code": 0}
        rep = _replace(response)
        assert rep.tree == {"stdout": f"out {MARK}", "stderr": f"err {MARK}", "interrupted": False, "code": 0}
        assert type(rep.tree) is dict

    def test_the_nested_object_of_a_file_read(self):
        response = {"type": "text", "file": {"filePath": "/x/y.txt", "content": f"line\n{VALUE}\nline", "numLines": 3}}
        assert _replace(response).tree == {
            "type": "text",
            "file": {"filePath": "/x/y.txt", "content": f"line\n{MARK}\nline", "numLines": 3},
        }

    def test_a_list_stays_a_list_and_a_tuple_a_tuple(self):
        assert _replace([f"a {VALUE}", ["b", f"{VALUE}"]]).tree == [f"a {MARK}", ["b", MARK]]
        tree = _replace((f"a {VALUE}", 1)).tree
        assert tree == (f"a {MARK}", 1) and type(tree) is tuple

    def test_mcp_content_blocks(self):
        response = {
            "content": [{"type": "text", "text": f"npm {VALUE}"}, {"type": "image", "data": VALUE}],
            "isError": False,
            "structuredContent": {"rows": [{"token": VALUE}]},
        }
        rep = _replace(response)
        assert rep.tree["content"][0]["text"] == f"npm {MARK}"
        assert rep.tree["structuredContent"] == {"rows": [{"token": MARK}]}
        assert rep.tree["isError"] is False
        assert rep.occurrences == 3  # the "data" string of a block is still a string

    def test_scalars_that_are_not_strings_are_copied_as_they_are(self):
        response = {"a": 1, "b": 2.5, "c": True, "d": None, "e": [1, None, False], f"{VALUE}": 7}
        rep = _replace(response)
        assert rep.tree == response and rep.occurrences == 0

    def test_the_result_is_json_and_mirrors_the_input_type(self):
        for response in (f"x {VALUE}", [f"x {VALUE}"], {"k": f"x {VALUE}"}):
            rep = _replace(response)
            assert type(rep.tree) is type(response)
            assert json.loads(json.dumps(rep.tree)) == rep.tree

    def test_the_original_is_not_changed(self):
        response = {"stdout": f"x {VALUE}", "list": [f"{VALUE}", {"k": VALUE}]}
        before = copy.deepcopy(response)
        _replace(response)
        assert response == before

    def test_nothing_to_replace_gives_an_equal_copy_and_no_occurrences(self):
        response = {"stdout": "clean", "n": [1, 2]}
        rep = _replace(response)
        assert rep.tree == response and rep.occurrences == 0 and rep.values == set() and rep.complete


class TestUnreadParts:
    LIMIT = f"past the {det.MAX_SCAN_CHARS:,}-character limit"
    DEPTH = "nested more than 12 levels deep"

    @staticmethod
    def _nested(levels: int, leaf: object) -> dict:
        node: object = leaf
        for _ in range(levels):
            node = {"k": node}
        return node  # type: ignore[return-value]

    def test_a_fully_read_result_has_no_unread_part(self):
        assert _replace({"a": f"x {VALUE}", "b": [1, "y"]}).unread == []

    def test_a_string_after_the_character_limit_is_reported(self):
        first = f"{VALUE}" + " " * (det.MAX_SCAN_CHARS - len(VALUE))
        assert _replace({"a": first, "b": "later"}).unread == [self.LIMIT]

    def test_a_container_after_the_character_limit_is_reported(self):
        first = " " * det.MAX_SCAN_CHARS
        assert _replace({"a": first, "b": ["later"]}).unread == [self.LIMIT]
        assert _replace({"a": first, "b": {"k": "later"}}).unread == [self.LIMIT]

    def test_a_tuple_after_the_character_limit_is_reported(self):
        first = " " * det.MAX_SCAN_CHARS
        assert _replace({"a": first, "b": ("later",)}).unread == [self.LIMIT]

    def test_a_string_at_the_deepest_allowed_level_that_the_budget_skipped_is_called_a_limit_not_depth(self):
        first = " " * det.MAX_SCAN_CHARS
        response = self._nested(11, {"a": first, "b": "later"})  # "later" sits at level 12, which is allowed
        assert _replace(response).unread == [self.LIMIT]

    def test_nothing_after_the_limit_that_holds_text_is_not_reported(self):
        first = " " * det.MAX_SCAN_CHARS
        assert _replace({"a": first, "b": 1, "c": None, "d": "", "e": [], "f": {}}).unread == []

    def test_a_string_nested_too_deep_is_reported_and_one_at_the_limit_is_not(self):
        assert _replace(self._nested(12, "x")).unread == []
        assert _replace(self._nested(13, "x")).unread == [self.DEPTH]
        assert _replace(self._nested(13, {"deeper": ["x"]})).unread == [self.DEPTH]

    def test_deep_scalars_and_empty_strings_are_not_reported(self):
        assert _replace(self._nested(13, 5)).unread == []
        assert _replace(self._nested(13, "")).unread == []
        assert _replace(self._nested(13, None)).unread == []

    def test_both_limits_are_listed_once_each_in_sorted_order(self):
        first = " " * det.MAX_SCAN_CHARS
        response = {"d": self._nested(13, "x"), "a": first, "b": "later", "c": "later too"}
        assert _replace(response).unread == sorted({self.LIMIT, self.DEPTH})

    @pytest.mark.parametrize("key", ["base64", "image", "originalFile", "structuredPatch"])
    def test_a_skipped_field_name_is_not_reported(self, key):
        assert _replace({key: f"x {VALUE}", "ok": "y"}).unread == []

    def test_the_traversal_reports_to_a_list_and_returns_the_same_tree_without_one(self):
        response = {"a": " " * 20, "b": "later"}
        reasons: list[str] = []
        with_list = det.map_strings(response, lambda text, within: text, limit=10, unread=reasons)
        without = det.map_strings(response, lambda text, within: text, limit=10)
        assert with_list == without == response
        assert reasons == ["past the 10-character limit"]


class TestWordsLeftInPlace:
    def test_letters_only_values_inside_longer_words_are_counted_across_all_strings(self):
        scanner = _scanner(abcdefgh="SHAPE:word")
        rep = _replace(["xabcdefgh", {"k": "abcdefghy"}, "see abcdefgh here"], scanner=scanner)
        assert rep.left_in_words == 2
        assert rep.tree == ["xabcdefgh", {"k": "abcdefghy"}, "see [REDACTED:SHAPE:word] here"]
        assert rep.occurrences == 1


class TestWhatIsReached:
    @pytest.mark.parametrize("key", ["base64", "image", "originalFile", "structuredPatch"])
    def test_skipped_fields_are_copied_untouched_wherever_they_sit(self, key):
        response = {"outer": [{"inner": {key: f"x {VALUE}", "kept": f"x {VALUE}"}}]}
        rep = _replace(response)
        assert rep.tree == {"outer": [{"inner": {key: f"x {VALUE}", "kept": f"x {MARK}"}}]}

    def test_a_similar_field_name_is_not_skipped(self):
        assert _replace({"images": f"x {VALUE}"}).tree == {"images": f"x {MARK}"}

    @staticmethod
    def _nested(levels: int, leaf: str) -> dict:
        node: object = leaf
        for _ in range(levels):
            node = {"k": node}
        return node  # type: ignore[return-value]

    def test_strings_12_levels_down_are_replaced_and_13_are_not(self):
        deep12 = self._nested(12, f"x {VALUE}")
        deep13 = self._nested(13, f"x {VALUE}")
        assert json.dumps(_replace(deep12).tree).count(MARK) == 1
        assert _replace(deep13).tree == deep13

    def test_keys_are_never_renamed(self):
        response = {VALUE: f"x {VALUE}"}
        rep = _replace(response)
        assert list(rep.tree) == [VALUE] and rep.tree[VALUE] == f"x {MARK}"

    def test_a_string_that_starts_after_the_character_budget_is_copied_as_it_is(self):
        first = f"{VALUE}" + " " * (det.MAX_SCAN_CHARS - len(VALUE))
        rep = _replace({"a": first, "b": f"{VALUE}"})
        assert rep.tree["a"].startswith(MARK)
        assert rep.tree["b"] == VALUE
        assert rep.occurrences == 1

    def test_a_string_that_starts_inside_the_budget_is_searched_to_its_end(self):
        first = " " * (det.MAX_SCAN_CHARS - 5) + VALUE  # most of it is inside the budget, the end is not
        rep = _replace({"a": first})
        assert rep.tree["a"].endswith(MARK)

    def test_keys_use_up_the_budget_as_they_do_when_the_text_is_extracted(self):
        key = "k" * (det.MAX_SCAN_CHARS - 3)
        response = {key: "x", "second": f"{VALUE}"}
        assert det.extract_text(response).count(VALUE) == 0  # the budget is spent before "second"
        assert _replace(response).tree["second"] == VALUE


class TestWhatIsReplaced:
    def test_every_form_a_value_takes_inside_json_text_is_replaced_and_the_text_stays_valid_json(self):
        value = sf.rand_chars(3, 8) + '"' + sf.rand_chars(4, 8) + "\\" + sf.rand_chars(5, 6)
        scanner = redact.LiteralScanner({value: "ENV:PW"})
        text = json.dumps({"password": value, "again": [value]})
        rep = replace.replace_output({"stdout": text}, scanner)
        replaced = json.loads(rep.tree["stdout"])
        assert replaced == {"password": "[REDACTED:ENV:PW]", "again": ["[REDACTED:ENV:PW]"]}
        twice = json.dumps(json.dumps({"password": value}))
        rep = replace.replace_output(twice, scanner)
        assert json.loads(json.loads(rep.tree)) == {"password": "[REDACTED:ENV:PW]"}
        assert rep.occurrences == 1

    def test_a_value_that_holds_a_slash_is_replaced_in_its_slash_escaped_spelling_too(self):
        value = sf.rand_chars(6, 6) + "/" + sf.rand_chars(7, 6) + "+" + sf.rand_chars(8, 6)
        scanner = redact.LiteralScanner({value: "L"})
        text = 'x ' + value + ' y ' + value.replace("/", "\\/") + " z"
        assert replace.replace_output(text, scanner).tree == "x [REDACTED:L] y [REDACTED:L] z"

    def test_a_letters_only_value_inside_a_longer_word_is_left_and_counted(self):
        word = "ele" + "phants"
        scanner = redact.LiteralScanner({word: "L"})
        rep = replace.replace_output(f"{word} {word}ing un{word} {word}.", scanner)
        assert rep.tree == f"[REDACTED:L] {word}ing un{word} [REDACTED:L]."
        assert rep.occurrences == 2 and rep.left_in_words == 2

    def test_a_value_under_eight_characters_is_never_replaced(self):
        scanner = redact.LiteralScanner({"short1": "L"})
        rep = replace.replace_output("a short1 b", scanner)
        assert rep.tree == "a short1 b" and rep.occurrences == 0

    def test_a_marker_is_the_label_in_brackets(self):
        assert replace.marker("SHAPE:x") == "[REDACTED:SHAPE:x]"
        scanner = redact.LiteralScanner({"abcdefgh12": "KNOWN:DB_PASSWORD"})
        assert replace.replace_output("abcdefgh12", scanner).tree == "[REDACTED:KNOWN:DB_PASSWORD]"

    def test_the_replacement_is_never_found_again_by_the_detectors(self):
        rep = _replace(f"npm {VALUE}")
        assert det.find_shape_leaks(rep.tree) == []

    def test_text_with_a_lone_surrogate_and_non_bmp_characters_survives(self):
        text = f"cut \ud83d emoji \U0001f600 and {VALUE} and café"
        rep = _replace(text)
        assert rep.tree == f"cut \ud83d emoji \U0001f600 and {MARK} and café"

    def test_values_replaced_and_labels_are_counted_per_value(self):
        scanner = redact.LiteralScanner({VALUE: "SHAPE:npm_token", OTHER: "SHAPE:github_token"})
        rep = replace.replace_output({"a": f"{VALUE} {OTHER}", "b": f"{VALUE}"}, scanner)
        assert rep.values == {VALUE, OTHER}
        assert rep.by_label == {"SHAPE:npm_token": 2, "SHAPE:github_token": 1}
        assert rep.occurrences == 3

    def test_a_value_that_is_not_in_the_result_is_not_counted_as_replaced(self):
        scanner = redact.LiteralScanner({VALUE: "SHAPE:npm_token", OTHER: "SHAPE:github_token"})
        rep = replace.replace_output({"a": f"{VALUE}"}, scanner)
        assert rep.values == {VALUE}


class TestTime:
    def test_an_expired_deadline_copies_the_strings_as_they_are_and_says_so(self):
        response = {"a": f"{VALUE}", "b": [f"{VALUE}"]}
        rep = _replace(response, deadline=time.monotonic() - 1)
        assert rep.tree == response and rep.occurrences == 0 and rep.complete is False

    def test_strings_before_the_deadline_are_replaced_and_the_rest_are_copied(self):
        class Expiring:
            """A scanner that works for one string, then runs out of time."""

            def __init__(self) -> None:
                self.inner = _scanner()
                self.entries = self.inner.entries
                self.calls = 0

            def scan(self, buf, **kwargs):
                self.calls += 1
                if self.calls > 1:
                    raise redact.OutOfTime
                return self.inner.scan(buf, **kwargs)

        rep = replace.replace_output({"a": f"{VALUE}", "b": f"{VALUE}", "c": f"{VALUE}"}, Expiring())  # type: ignore[arg-type]
        assert rep.tree == {"a": MARK, "b": VALUE, "c": VALUE}
        assert rep.complete is False and rep.occurrences == 1


class TestMapStrings:
    def test_it_passes_each_string_and_how_much_of_it_fits_the_budget(self):
        seen: list[tuple[str, int]] = []

        def leaf(text: str, within: int) -> str:
            seen.append((text, within))
            return text.upper()

        out = det.map_strings({"a": "abcd", "b": ["efgh", "ij"]}, leaf, limit=6)
        assert seen == [("abcd", 4), ("efgh", 2)]  # the budget is spent inside the second string
        assert out == {"a": "ABCD", "b": ["EFGH", "ij"]}  # the third is copied as it was

    def test_keys_reach_the_key_function_and_use_up_the_budget(self):
        keys: list[tuple[str, int]] = []
        out = det.map_strings({"kkkk": "v"}, lambda t, w: t, limit=3, key_fn=lambda k, w: keys.append((k, w)))
        assert keys == [("kkkk", 3)] and out == {"kkkk": "v"}

    def test_empty_strings_and_empty_keys_are_not_passed_on(self):
        seen: list[str] = []
        det.map_strings({"": "", "a": ["", "x"]}, lambda t, w: seen.append(t) or t, key_fn=lambda k, w: seen.append("K" + k))
        assert seen == ["Ka", "x"]

    def test_extract_text_reads_keys_and_strings_in_order(self):
        assert det.extract_text({"a": "one", "b": [{"c": "two"}, "three"]}) == "a\none\nb\nc\ntwo\nthree"
