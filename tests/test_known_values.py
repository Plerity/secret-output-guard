"""Tests for ``secret_output_guard.known_values`` — the salted-digest
known-value credential matcher.

Every credential-shaped value used below is built at run time by
``_secret_factory``. No real file outside ``tmp_path`` is ever read.
"""

from __future__ import annotations

import json
import os
import stat
import time

import pytest

from secret_output_guard import known_values as kv

import _secret_factory as sf

# ─────────────────────────── select_index_secrets ──────────────────────────


class TestSelectIndexSecrets:
    def test_secret_shaped_value_kept(self):
        value = sf.generic_secret_value(seed=1)
        out = kv.select_index_secrets({value: "DB_PASSWORD"})
        assert out == {value: "DB_PASSWORD"}

    def test_too_short_dropped(self):
        assert kv.select_index_secrets({"short": "DB_PASSWORD"}) == {}

    def test_whitespace_value_dropped(self):
        value = sf.generic_secret_value(seed=2)[:10] + " " + sf.generic_secret_value(seed=3)[:10]
        assert kv.select_index_secrets({value: "DB_PASSWORD"}) == {}

    def test_non_secret_shaped_label_dropped(self):
        value = sf.generic_secret_value(seed=4)
        for label in ("FOO_PUBLISHABLE_KEY", "SOME_IDS", "SERVICE_URL", "DATA_DIR", "DB_HOSTNAME"):
            assert kv.select_index_secrets({value: label}) == {}

    def test_test_labeled_value_dropped(self):
        value = sf.generic_secret_value(seed=5)
        assert kv.select_index_secrets({value: "STAGING_TEST_PASSWORD"}) == {}

    def test_path_shaped_value_dropped(self):
        out = kv.select_index_secrets({"/home/user/.aws/credentials-longer": "SOME_UNRELATED_SECRET"})
        assert out == {}

    def test_credential_free_url_dropped(self):
        out = kv.select_index_secrets({"https://api.example.com/v1/resource": "SOME_UNRELATED_SECRET"})
        assert out == {}

    def test_public_key_prefix_dropped(self):
        out = kv.select_index_secrets({"pk_live_" + sf.rand_chars(6, 24): "SOME_UNRELATED_SECRET"})
        assert out == {}

    def test_low_distinct_count_dropped(self):
        assert kv.select_index_secrets({"a" * 12: "SOME_UNRELATED_SECRET"}) == {}

    def test_caller_supplied_ignore_label_dropped(self):
        value = sf.generic_secret_value(seed=8)
        out = kv.select_index_secrets({value: "CUSTOM_LABEL"}, ignore_labels=["CUSTOM_LABEL"])
        assert out == {}

    def test_wordlike_low_entropy_dropped(self):
        assert kv.select_index_secrets({"default-default-default": "REDIS_PASSWORD"}) == {}

    def test_bare_label_matched_via_prefix(self):
        value = sf.generic_secret_value(seed=9)
        out = kv.select_index_secrets({value: "AWS:default:aws_publishable_url"})
        assert out == {}


class TestClassifyIndexSecrets:
    """Every value left out of the index is counted under a reason."""

    def test_twelve_characters_are_indexed_eleven_are_not(self):
        twelve = sf.generic_secret_value(seed=50, n=12)
        eleven = sf.generic_secret_value(seed=51, n=11)
        kept, skipped = kv.classify_index_secrets({twelve: "DB_PASSWORD", eleven: "API_TOKEN"})
        assert kept == {twelve: "DB_PASSWORD"}
        assert skipped == {"too_short": 1}

    def test_each_reason_is_counted(self):
        good = sf.generic_secret_value(seed=52)
        spaced = sf.generic_secret_value(seed=53)[:10] + " " + sf.generic_secret_value(seed=54)[:10]
        secrets = {
            good: "DB_PASSWORD",
            "short": "DB_PASSWORD",
            spaced: "DB_PASSWORD",
            sf.generic_secret_value(seed=55): "MY_HOST",
            sf.generic_secret_value(seed=56): "STAGING_TEST_PASSWORD",
            "/var/lib/some/long/path": "SOME_SECRET",
            "https://api.example.com/v1/resource": "SOME_SECRET",
            "pk_live_" + sf.rand_chars(57, 24): "SOME_SECRET",
            "a" * 12 + "b": "SOME_SECRET",
            "default-default-default": "REDIS_PASSWORD",
            sf.generic_secret_value(seed=58): "CUSTOM_LABEL",
        }
        kept, skipped = kv.classify_index_secrets(secrets, ignore_labels=["CUSTOM_LABEL"])
        assert kept == {good: "DB_PASSWORD"}
        assert skipped == {
            "too_short": 1,
            "whitespace": 1,
            "identifier_label": 1,
            "test_label": 1,
            "path_or_url": 2,
            "public_prefix": 1,
            "few_distinct_characters": 1,
            "wordlike": 1,
            "ignored_label": 1,
        }

    @pytest.mark.parametrize(
        "suffix",
        [
            "_ID", "_IDS", "_URL", "_URI", "_PATH", "_DIR", "_FILE", "_HOST", "_HOSTNAME", "_REGION", "_NAME",
            "_EMAIL", "_USER", "_USERNAME", "_PORT", "_ENDPOINT", "_DOMAIN", "_BUCKET", "_PREFIX", "_ALGORITHM",
            "_VERSION",
        ],
    )
    def test_every_label_ending_the_documented_way_is_left_out_as_an_identifier(self, suffix):
        value = sf.generic_secret_value(seed=62, n=24)
        kept, skipped = kv.classify_index_secrets({value: "SERVICE" + suffix})
        assert (kept, skipped) == ({}, {"identifier_label": 1})
        kept, skipped = kv.classify_index_secrets({value: "SERVICE" + suffix + "_SECRET"})  # not at the end
        assert (kept, skipped) == ({value: "SERVICE" + suffix + "_SECRET"}, {})

    @pytest.mark.parametrize("word", ["PUBLIC", "PUBLISHABLE"])
    def test_a_label_containing_public_or_publishable_is_left_out(self, word):
        value = sf.generic_secret_value(seed=63, n=24)
        assert kv.classify_index_secrets({value: f"STRIPE_{word}_SIGNING"}) == ({}, {"identifier_label": 1})

    @pytest.mark.parametrize("prefix", ["pk_live_", "pk_test_"])
    def test_a_value_that_starts_with_a_publishable_key_prefix_is_left_out(self, prefix):
        value = prefix + sf.rand_chars(64, 24)
        assert kv.classify_index_secrets({value: "SOME_SECRET"}) == ({}, {"public_prefix": 1})

    def test_six_different_characters_are_enough_and_five_are_not(self):
        six = "aB1!xY" * 3
        five = "aB1!x" * 4
        assert len(set(six)) == 6 and len(set(five)) == 5
        kept, skipped = kv.classify_index_secrets({six: "API_TOKEN", five: "OTHER_TOKEN"})
        assert kept == {six: "API_TOKEN"}
        assert skipped == {"few_distinct_characters": 1}

    def test_letters_and_separators_are_a_word_below_3_and_a_half_bits_per_character_and_not_above(self):
        twelve_kinds = "abcdefghijkl"  # 12 equally common letters: 3.58 bits per character
        eleven_kinds = "abcdefghijk" * 2  # 11 equally common letters: 3.46 bits per character
        kept, skipped = kv.classify_index_secrets({twelve_kinds: "API_TOKEN", eleven_kinds: "OTHER_TOKEN"})
        assert kept == {twelve_kinds: "API_TOKEN"}
        assert skipped == {"wordlike": 1}

    def test_a_url_with_a_password_is_kept_whatever_its_label(self):
        url = "post" + "gres://app:" + sf.generic_secret_value(seed=59) + "@db.internal:5432/app"
        kept, skipped = kv.classify_index_secrets({url: "DATABASE_URL"})
        assert kept == {url: "DATABASE_URL"}
        assert skipped == {}

    def test_a_credential_free_url_under_a_url_label_is_still_left_out(self):
        kept, skipped = kv.classify_index_secrets({"https://api.example.com/v1/resource": "SERVICE_URL"})
        assert kept == {}
        assert skipped == {"identifier_label": 1}

    def test_a_pem_key_is_judged_by_its_body_lines_not_as_whitespace(self):
        pem = sf.pem_block(seed=60, kind="", n_lines=2)
        kept, skipped = kv.classify_index_secrets({pem: "SERVICE_PRIVATE_KEY"})
        assert set(kept) == set(pem.splitlines()[1:-1])
        assert skipped == {}

    def test_select_index_secrets_returns_the_kept_values(self):
        value = sf.generic_secret_value(seed=61)
        assert kv.select_index_secrets({value: "DB_PASSWORD", "short": "X"}) == {value: "DB_PASSWORD"}


class TestMatchLimit:
    """Known-value matching reads the first 1,000,000 characters of the text."""

    def test_value_ending_at_the_limit_is_found_and_one_past_it_is_not(self):
        value = sf.generic_secret_value(seed=62, n=30)
        matcher = kv.KnownValueMatcher(kv.build_index({value: "DB_PASSWORD"}, salt=b"\x21" * 16))
        inside = " " * (1_000_000 - len(value)) + value
        assert len(inside) == 1_000_000
        assert matcher.find(inside) == [("DB_PASSWORD", value)]
        outside = " " * (1_000_000 - len(value) + 1) + value  # its last character is the 1,000,001st
        assert len(outside) == 1_000_001
        assert matcher.find(outside) == []

    def test_environment_check_has_the_same_limit(self):
        value = sf.generic_secret_value(seed=63, n=30)
        env = {value: "ENV:FOO_API_KEY"}
        assert kv.direct_matches(" " * (1_000_000 - len(value)) + value, env) == [("ENV:FOO_API_KEY", value)]
        assert kv.direct_matches(" " * (1_000_000 - len(value) + 1) + value, env) == []


# ─────────────────────────── PEM body-line expansion ───────────────────────


class TestExpandPemLines:
    def test_real_newline_pem_expands_to_body_lines(self):
        pem = sf.pem_block(seed=300, kind="", n_lines=3)
        body = pem.splitlines()[1:-1]
        out = kv.expand_pem_lines({pem: "SERVICE_ACCOUNT_PRIVATE_KEY"})
        assert out == dict.fromkeys(body, "SERVICE_ACCOUNT_PRIVATE_KEY#pem_line")

    def test_escaped_newline_pem_expands(self):
        pem = sf.pem_block(seed=310, kind="RSA ", n_lines=2)
        escaped = pem.replace("\n", "\\n") + "\\n"
        body = pem.splitlines()[1:-1]
        out = kv.expand_pem_lines({escaped: "SA_PRIVATE_KEY"})
        assert set(out) == set(body)

    def test_armour_lines_never_indexed(self):
        pem = sf.pem_block(seed=320, n_lines=1)
        out = kv.expand_pem_lines({pem: "X_PRIVATE_KEY"})
        assert not any(k.startswith("-----") for k in out)

    def test_a_body_line_of_exactly_24_characters_is_kept_and_one_of_23_is_not(self):
        for length, expected in ((24, 1), (23, 0)):
            pem = sf.pem_block(seed=335, n_lines=1, line_len=length)
            assert len(kv.expand_pem_lines({pem: "X_PRIVATE_KEY"})) == expected, length

    def test_short_trailing_line_skipped(self):
        pem = sf.pem_block(seed=330, n_lines=1, line_len=kv.PEM_LINE_MIN_CHARS - 1)
        assert kv.expand_pem_lines({pem: "X_PRIVATE_KEY"}) == {}

    def test_public_certificate_not_expanded(self):
        cert = sf.pem_block(seed=340, n_lines=2).replace("RSA PRIVATE KEY", "CERTIFICATE")
        assert kv.expand_pem_lines({cert: "TLS_CERT_SECRET"}) == {}

    def test_non_pem_value_ignored(self):
        assert kv.expand_pem_lines({sf.generic_secret_value(seed=350): "DB_PASSWORD"}) == {}


class TestSelectIndexSecretsPem:
    def test_multiline_pem_body_lines_selected(self):
        pem = sf.pem_block(seed=360, kind="", n_lines=2)
        body = pem.splitlines()[1:-1]
        out = kv.select_index_secrets({pem: "SERVICE_ACCOUNT_PRIVATE_KEY"})
        assert pem not in out
        assert set(out) == set(body)

    def test_env_layer_matches_single_printed_body_line(self):
        pem = sf.pem_block(seed=380, kind="", n_lines=3)
        line = pem.splitlines()[2]
        env = {"SERVICE_ACCOUNT_PRIVATE_KEY": pem}
        printed = f"SOME_API_KEY {line} ANOTHER_TOKEN"
        hits = kv.direct_matches(printed, kv.env_layer_secrets(env))
        assert hits == [("ENV:SERVICE_ACCOUNT_PRIVATE_KEY#pem_line", line)]

    def test_index_matcher_finds_body_line(self):
        pem = sf.pem_block(seed=390, kind="", n_lines=2)
        line = pem.splitlines()[1]
        index = kv.build_index(kv.select_index_secrets({pem: "SA_PRIVATE_KEY"}))
        hits = kv.KnownValueMatcher(index).find(f"names: FOO {line} BAR")
        assert hits == [("SA_PRIVATE_KEY#pem_line", line)]


# ─────────────────────────── source_signature ──────────────────────────────


class TestDefaultIndexPath:
    def test_the_variable_names_the_index_and_without_it_the_index_is_under_the_home_folder(self, tmp_path, monkeypatch):
        monkeypatch.delenv("SECRET_OUTPUT_GUARD_INDEX_PATH", raising=False)
        monkeypatch.setenv("HOME", str(tmp_path))
        assert kv.default_index_path() == tmp_path / ".cache" / "secret-output-guard" / "digest_index.json"
        monkeypatch.setenv("SECRET_OUTPUT_GUARD_INDEX_PATH", str(tmp_path / "elsewhere.json"))
        assert kv.default_index_path() == tmp_path / "elsewhere.json"
        monkeypatch.setenv("SECRET_OUTPUT_GUARD_INDEX_PATH", "")
        assert kv.default_index_path() == tmp_path / ".cache" / "secret-output-guard" / "digest_index.json"

    def test_write_and_load_use_the_default_when_no_path_is_given(self, tmp_path, monkeypatch):
        monkeypatch.setenv("SECRET_OUTPUT_GUARD_INDEX_PATH", str(tmp_path / "nested" / "idx.json"))
        index = kv.build_index({sf.generic_secret_value(seed=70): "API_TOKEN"}, salt=b"\x12" * 16)
        written = kv.write_index(index)
        assert written == tmp_path / "nested" / "idx.json"
        assert kv.load_index() == json.loads(json.dumps(index))


class TestSourceSignature:
    def test_existing_file_included(self, tmp_path):
        f = tmp_path / "a.env"
        f.write_text("X=1")
        sig = kv.source_signature([f])
        assert len(sig) == 1
        assert sig[0][0] == str(f)

    def test_missing_file_skipped(self, tmp_path):
        assert kv.source_signature([tmp_path / "nope.env"]) == []

    def test_signature_changes_on_mtime(self, tmp_path):
        f = tmp_path / "a.env"
        f.write_text("X=1")
        sig1 = kv.source_signature([f])
        later = f.stat().st_mtime_ns + 5_000_000_000
        f.write_text("X=2")  # same size as before
        os.utime(f, ns=(later, later))
        sig2 = kv.source_signature([f])
        assert sig1 != sig2


# ─────────────────────────── build_index / write_index / load_index ───────


class TestIndexRoundTrip:
    def test_build_index_never_contains_plaintext(self):
        value = sf.generic_secret_value(seed=10)
        index = kv.build_index({value: "DB_PASSWORD"}, salt=b"\x01" * 16)
        assert value not in repr(index)
        assert value not in str(index)

    def test_write_index_permissions(self, tmp_path):
        value = sf.generic_secret_value(seed=11)
        index = kv.build_index({value: "DB_PASSWORD"}, salt=b"\x02" * 16)
        path = tmp_path / "cache" / "digest_index.json"
        written = kv.write_index(index, path)
        assert stat.S_IMODE(written.stat().st_mode) == 0o600
        assert stat.S_IMODE(written.parent.stat().st_mode) == 0o700

    def test_existing_parent_directory_keeps_its_mode(self, tmp_path):
        shared = tmp_path / "shared"
        shared.mkdir()
        shared.chmod(0o755)
        index = kv.build_index({sf.generic_secret_value(seed=111): "DB_PASSWORD"}, salt=b"\x02" * 16)
        written = kv.write_index(index, shared / "digest_index.json")
        assert stat.S_IMODE(shared.stat().st_mode) == 0o755
        assert stat.S_IMODE(written.stat().st_mode) == 0o600

    def test_a_planted_link_at_a_predictable_temporary_name_is_not_followed(self, tmp_path):
        victim = tmp_path / "victim.txt"
        victim.write_text("keep me", encoding="utf-8")
        index = kv.build_index({sf.generic_secret_value(seed=113): "DB_PASSWORD"}, salt=b"\x02" * 16)
        target = tmp_path / "digest_index.json"
        for name in (f".{target.name}.{os.getpid()}.tmp", f".{target.name}.tmp", f"{target.name}.tmp"):
            (tmp_path / name).symlink_to(victim)
        kv.write_index(index, target)
        assert victim.read_text(encoding="utf-8") == "keep me"
        assert kv.load_index(target) is not None
        assert sorted(p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp") and not p.is_symlink()) == []

    def test_a_failed_write_leaves_neither_a_temporary_file_nor_a_changed_index(self, tmp_path):
        good = kv.build_index({sf.generic_secret_value(seed=116): "DB_PASSWORD"}, salt=b"\x02" * 16)
        target = tmp_path / "digest_index.json"
        kv.write_index(good, target)
        before = target.read_bytes()
        broken = dict(good, entries={"k": object()})  # json cannot serialise this
        with pytest.raises(TypeError):
            kv.write_index(broken, target)
        assert target.read_bytes() == before
        assert [p.name for p in tmp_path.iterdir() if p.name != target.name] == []

    def test_created_parent_directory_is_0700(self, tmp_path):
        index = kv.build_index({sf.generic_secret_value(seed=112): "DB_PASSWORD"}, salt=b"\x02" * 16)
        path = tmp_path / "outer" / "inner" / "digest_index.json"
        kv.write_index(index, path)
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700

    def test_written_file_has_no_plaintext_value(self, tmp_path):
        value = sf.generic_secret_value(seed=12, n=30)
        index = kv.build_index({value: "DB_PASSWORD"}, salt=b"\x03" * 16)
        path = tmp_path / "digest_index.json"
        kv.write_index(index, path)
        raw = path.read_text(encoding="utf-8")
        assert value not in raw
        for i in range(0, len(value) - kv.WINDOW):
            assert value[i : i + kv.WINDOW] not in raw

    def test_load_index_round_trip(self, tmp_path):
        value = sf.generic_secret_value(seed=13)
        built = kv.build_index({value: "DB_PASSWORD"}, salt=b"\x04" * 16)
        path = tmp_path / "digest_index.json"
        kv.write_index(built, path)
        loaded = kv.load_index(path)
        assert loaded is not None
        assert loaded["version"] == kv.INDEX_VERSION
        assert loaded["window"] == kv.WINDOW
        assert loaded["count"] == 1

    def test_load_index_missing_file_returns_none(self, tmp_path):
        assert kv.load_index(tmp_path / "nope.json") is None

    def test_load_index_wrong_version_returns_none(self, tmp_path):
        path = tmp_path / "digest_index.json"
        built = kv.build_index({sf.generic_secret_value(seed=14): "X"}, salt=b"\x05" * 16)
        built["version"] = 999
        kv.write_index(built, path)
        assert kv.load_index(path) is None

    def test_load_index_malformed_json_returns_none(self, tmp_path):
        path = tmp_path / "digest_index.json"
        path.write_text("not json{", encoding="utf-8")
        assert kv.load_index(path) is None

    def test_load_index_deeply_nested_json_returns_none(self, tmp_path):
        path = tmp_path / "digest_index.json"
        path.write_text("[" * 100_000, encoding="utf-8")
        assert kv.load_index(path) is None

    @pytest.mark.parametrize(
        "damage",
        [
            lambda d: d.update(salt="zz"),
            lambda d: d.update(salt=7),
            lambda d: d.pop("salt"),
            lambda d: d.update(entries=["a", "b"]),
            lambda d: d.update(entries=None),
            lambda d: d["entries"].update(k="not a list"),
            lambda d: d["entries"].update(k=[[1, 2]]),
            lambda d: d["entries"].update(k=[["12", "digest", "LABEL"]]),
            lambda d: d["entries"].update(k=[[True, "digest", "LABEL"]]),
            lambda d: d["entries"].update(k=[[12, 5, "LABEL"]]),
            lambda d: d["entries"].update(k=[[12, "digest", None]]),
        ],
        ids=[
            "salt-not-hex",
            "salt-not-text",
            "salt-missing",
            "entries-list",
            "entries-null",
            "rows-not-list",
            "row-two-fields",
            "row-length-text",
            "row-length-bool",
            "row-digest-number",
            "row-label-null",
        ],
    )
    def test_load_index_malformed_structure_returns_none(self, tmp_path, damage):
        good = json.loads(json.dumps(kv.build_index({sf.generic_secret_value(seed=114): "X"}, salt=b"\x05" * 16)))
        damage(good)
        path = tmp_path / "digest_index.json"
        path.write_text(json.dumps(good), encoding="utf-8")
        assert kv.load_index(path) is None

    def test_load_index_accepts_what_build_index_writes(self, tmp_path):
        built = kv.build_index({sf.generic_secret_value(seed=115): "X"}, salt=b"\x05" * 16)
        path = tmp_path / "digest_index.json"
        kv.write_index(built, path)
        assert kv.load_index(path) is not None

    def test_build_index_short_value_excluded(self):
        index = kv.build_index({"short": "X"}, salt=b"\x06" * 16)
        assert index["entries"] == {}

    def test_build_index_deterministic_with_fixed_salt(self):
        value = sf.generic_secret_value(seed=15)
        salt = b"\x07" * 16
        a = kv.build_index({value: "X"}, salt=salt)
        b = kv.build_index({value: "X"}, salt=salt)
        assert a["entries"] == b["entries"]


# ─────────────────────────── staleness_reason ──────────────────────────────


class TestStalenessReason:
    def test_missing_index(self):
        assert kv.staleness_reason(None) == "missing"

    def test_fresh_index(self, tmp_path):
        f = tmp_path / "a.env"
        f.write_text("X=1")
        index = kv.build_index({sf.generic_secret_value(seed=16): "X"}, sources=[f], salt=b"\x08" * 16)
        assert kv.staleness_reason(index) is None

    def test_ttl_expired(self, tmp_path):
        f = tmp_path / "a.env"
        f.write_text("X=1")
        index = kv.build_index({sf.generic_secret_value(seed=17): "X"}, sources=[f], salt=b"\x09" * 16)
        index["built_at"] = time.time() - (7 * 3600)
        assert kv.staleness_reason(index) == "ttl"

    def test_source_changed(self, tmp_path):
        f = tmp_path / "a.env"
        f.write_text("X=1")
        index = kv.build_index({sf.generic_secret_value(seed=18): "X"}, sources=[f], salt=b"\x0a" * 16)
        later = f.stat().st_mtime_ns + 5_000_000_000
        f.write_text("X=999999")
        os.utime(f, ns=(later, later))
        assert kv.staleness_reason(index) == "source_changed"

    def test_malformed_index_returns_missing(self):
        assert kv.staleness_reason({"built_at": "not-a-number"}) == "missing"

    def test_the_default_lifetime_is_six_hours(self, tmp_path):
        f = tmp_path / "a.env"
        f.write_text("X=1")
        index = kv.build_index({sf.generic_secret_value(seed=15): "X"}, sources=[f], salt=b"\x07" * 16)
        index["built_at"] = time.time() - (6 * 3600 - 120)
        assert kv.staleness_reason(index) is None
        index["built_at"] = time.time() - (6 * 3600 + 120)
        assert kv.staleness_reason(index) == "ttl"

    def test_custom_ttl_seconds(self, tmp_path):
        f = tmp_path / "a.env"
        f.write_text("X=1")
        index = kv.build_index({sf.generic_secret_value(seed=19): "X"}, sources=[f], salt=b"\x0b" * 16)
        index["built_at"] = time.time() - 10
        assert kv.staleness_reason(index, ttl_seconds=5) == "ttl"
        assert kv.staleness_reason(index, ttl_seconds=3600) is None


# ─────────────────────────── KnownValueMatcher ──────────────────────────────


class TestKnownValueMatcher:
    def test_finds_indexed_value_in_text(self):
        value = sf.generic_secret_value(seed=20, n=28)
        index = kv.build_index({value: "DB_PASSWORD"}, salt=b"\x0c" * 16)
        matcher = kv.KnownValueMatcher(index)
        hits = matcher.find(f"connecting with password={value} now")
        assert hits == [("DB_PASSWORD", value)]

    def test_no_hit_on_clean_text(self):
        value = sf.generic_secret_value(seed=21)
        index = kv.build_index({value: "DB_PASSWORD"}, salt=b"\x0d" * 16)
        matcher = kv.KnownValueMatcher(index)
        assert matcher.find("nothing interesting here at all") == []

    def test_empty_index_is_falsy_and_finds_nothing(self):
        matcher = kv.KnownValueMatcher({"salt": "", "entries": {}})
        assert bool(matcher) is False
        assert matcher.find("anything") == []

    def test_multiple_values_all_found(self):
        v1 = sf.generic_secret_value(seed=22, n=28)
        v2 = sf.generic_secret_value(seed=23, n=32)
        index = kv.build_index({v1: "DB_PASSWORD", v2: "API_SECRET"}, salt=b"\x0e" * 16)
        matcher = kv.KnownValueMatcher(index)
        hits = matcher.find(f"{v1} and also {v2} appear here")
        assert {label for label, _ in hits} == {"DB_PASSWORD", "API_SECRET"}

    def test_no_false_match_on_similar_but_different_value(self):
        value = sf.generic_secret_value(seed=24, n=28)
        different = sf.generic_secret_value(seed=25, n=28)
        index = kv.build_index({value: "DB_PASSWORD"}, salt=b"\x0f" * 16)
        matcher = kv.KnownValueMatcher(index)
        assert matcher.find(different) == []

    def test_truncated_occurrence_not_matched(self):
        value = sf.generic_secret_value(seed=26, n=30)
        index = kv.build_index({value: "DB_PASSWORD"}, salt=b"\x10" * 16)
        matcher = kv.KnownValueMatcher(index)
        assert matcher.find(value[: kv.WINDOW + 2]) == []

    def test_a_value_present_twice_is_reported_once(self):
        value = sf.generic_secret_value(seed=29, n=30)
        matcher = kv.KnownValueMatcher(kv.build_index({value: "DB_PASSWORD"}, salt=b"\x13" * 16))
        assert matcher.find(f"{value} and again {value}") == [("DB_PASSWORD", value)]

    def test_a_lone_surrogate_next_to_a_window_does_not_raise(self):
        value = sf.generic_secret_value(seed=31, n=30)
        matcher = kv.KnownValueMatcher(kv.build_index({value: "DB_PASSWORD"}, salt=b"\x14" * 16))
        text = f"cut \ud83d {value} \ude00abcdefghijkl and 𐏿12345678901234 done"
        assert matcher.find(text) == [("DB_PASSWORD", value)]
        assert kv.direct_matches(text, {value: "ENV:X"}) == [("ENV:X", value)]

    def test_same_first_twelve_characters_and_same_length_is_not_a_match(self):
        value = sf.generic_secret_value(seed=27, n=30)
        other_tail = sf.generic_secret_value(seed=28, n=18)
        lookalike = value[:12] + other_tail  # the window and the length agree; the rest does not
        assert len(lookalike) == len(value) and lookalike != value
        matcher = kv.KnownValueMatcher(kv.build_index({value: "DB_PASSWORD"}, salt=b"\x11" * 16))
        assert matcher.find(f"x {lookalike} y") == []
        assert matcher.find(f"x {lookalike} y {value} z") == [("DB_PASSWORD", value)]


# ─────────────────────────── direct_matches ─────────────────────────────────


class TestDirectMatches:
    def test_finds_value_in_text(self):
        value = sf.generic_secret_value(seed=30)
        hits = kv.direct_matches(f"env FOO={value}", {value: "ENV:FOO"})
        assert hits == [("ENV:FOO", value)]

    def test_empty_secrets_no_hits(self):
        assert kv.direct_matches("anything", {}) == []

    def test_empty_text_no_hits(self):
        assert kv.direct_matches("", {sf.generic_secret_value(seed=31): "ENV:FOO"}) == []

    def test_no_hit_when_absent(self):
        value = sf.generic_secret_value(seed=32)
        assert kv.direct_matches("clean text", {value: "ENV:FOO"}) == []


# ─────────────────────────── env_layer_secrets ──────────────────────────────


class TestEnvLayerSecrets:
    def test_secret_shaped_var_included(self):
        value = sf.generic_secret_value(seed=40, n=24)
        out = kv.env_layer_secrets({"FOO_API_KEY": value})
        assert out == {value: "ENV:FOO_API_KEY"}

    def test_non_secret_shaped_var_excluded(self):
        out = kv.env_layer_secrets({"FOO_HOSTNAME": sf.generic_secret_value(seed=41)})
        assert out == {}

    def test_empty_value_excluded(self):
        assert kv.env_layer_secrets({"FOO_API_KEY": ""}) == {}

    def test_mix_of_secret_and_nonsecret_vars(self):
        secret = sf.generic_secret_value(seed=45, n=24)
        env = {"FOO_API_KEY": secret, "PATH": "/usr/bin", "HOME": "/home/x"}
        out = kv.env_layer_secrets(env)
        assert out == {secret: "ENV:FOO_API_KEY"}

    def test_anthropic_oauth_shaped_value_indexed_too(self):
        # An sk-ant-oat-shaped value under a secret-shaped key is indexed like
        # any other secret (the shape detector in detectors.py also catches
        # it, so either layer alone would find it).
        value = sf.anthropic_oauth_token(seed=46)
        out = kv.env_layer_secrets({"MY_ANTHROPIC_TOKEN": value})
        assert out == {value: "ENV:MY_ANTHROPIC_TOKEN"}
