"""Tests for the ``secret-output-guard build-index`` CLI
(``secret_output_guard.__main__``) and package import isolation.

Every credential-shaped value used below is built at run time by
``_secret_factory``.
"""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

import pytest

from secret_output_guard import known_values as kv
from secret_output_guard.__main__ import _parse_env_file

import _secret_factory as sf

PKG_SRC = Path(__file__).resolve().parents[1] / "src"


def _run_cli(args: list[str], tmp_path: Path, extra_env: dict[str, str] | None = None):
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path),
        "PYTHONPATH": str(PKG_SRC),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-m", "secret_output_guard", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
    )


class TestBuildIndexCli:
    def test_builds_index_from_env_style_file(self, tmp_path):
        value = sf.generic_secret_value(seed=1, n=24)
        env_file = tmp_path / "service.env"
        env_file.write_text(f"DB_PASSWORD={value}\nDB_HOST=localhost\n", encoding="utf-8")
        index_path = tmp_path / "out" / "digest_index.json"

        proc = _run_cli(["build-index", "--index", str(index_path), str(env_file)], tmp_path)
        assert proc.returncode == 0, proc.stderr
        assert value not in proc.stdout
        assert value not in proc.stderr

        index = kv.load_index(index_path)
        assert index is not None
        matcher = kv.KnownValueMatcher(index)
        hits = matcher.find(f"the password is {value} today")
        assert hits == [("DB_PASSWORD", value)]

    def test_non_secret_shaped_key_not_indexed(self, tmp_path):
        env_file = tmp_path / "service.env"
        env_file.write_text("DB_HOST=localhost\nDB_PORT=5432\n", encoding="utf-8")
        index_path = tmp_path / "out" / "digest_index.json"
        proc = _run_cli(["build-index", "--index", str(index_path), str(env_file)], tmp_path)
        assert proc.returncode == 0
        index = kv.load_index(index_path)
        assert index is not None
        assert index["entries"] == {}

    def test_missing_file_reported_but_does_not_crash(self, tmp_path):
        index_path = tmp_path / "out" / "digest_index.json"
        proc = _run_cli(["build-index", "--index", str(index_path), str(tmp_path / "nope.env")], tmp_path)
        assert proc.returncode == 0
        assert "not a file" in proc.stderr

    def test_ignore_label_excludes_matching_key(self, tmp_path):
        value = sf.generic_secret_value(seed=2, n=24)
        env_file = tmp_path / "service.env"
        env_file.write_text(f"VENDOR_FIXED_KEY={value}\n", encoding="utf-8")
        index_path = tmp_path / "out" / "digest_index.json"
        proc = _run_cli(
            ["build-index", "--index", str(index_path), "--ignore-label", "VENDOR_FIXED_KEY", str(env_file)],
            tmp_path,
        )
        assert proc.returncode == 0
        index = kv.load_index(index_path)
        assert index["entries"] == {}

    def test_rebuild_reuses_existing_salt(self, tmp_path):
        value1 = sf.generic_secret_value(seed=3, n=24)
        value2 = sf.generic_secret_value(seed=4, n=24)
        env_file1 = tmp_path / "a.env"
        env_file1.write_text(f"KEY_ONE={value1}\n", encoding="utf-8")
        index_path = tmp_path / "out" / "digest_index.json"
        _run_cli(["build-index", "--index", str(index_path), str(env_file1)], tmp_path)
        salt1 = kv.load_index(index_path)["salt"]

        env_file2 = tmp_path / "b.env"
        env_file2.write_text(f"KEY_TWO={value2}\n", encoding="utf-8")
        _run_cli(["build-index", "--index", str(index_path), str(env_file2)], tmp_path)
        salt2 = kv.load_index(index_path)["salt"]
        assert salt1 == salt2

    def test_index_in_an_existing_folder_leaves_the_folder_mode_alone(self, tmp_path):
        shared = tmp_path / "shared"
        shared.mkdir()
        shared.chmod(0o755)
        env_file = tmp_path / "service.env"
        env_file.write_text(f"DB_PASSWORD={sf.generic_secret_value(seed=5, n=24)}\n", encoding="utf-8")
        proc = _run_cli(["build-index", "--index", str(shared / "idx.json"), str(env_file)], tmp_path)
        assert proc.returncode == 0, proc.stderr
        assert stat.S_IMODE(shared.stat().st_mode) == 0o755
        assert stat.S_IMODE((shared / "idx.json").stat().st_mode) == 0o600

    def test_values_left_out_are_counted_per_reason(self, tmp_path):
        env_file = tmp_path / "service.env"
        env_file.write_text(
            f"DB_PASSWORD={sf.generic_secret_value(seed=6, n=10)}\n"
            f"API_TOKEN={sf.generic_secret_value(seed=7, n=24)}\n"
            f"SERVICE_HOST={sf.generic_secret_value(seed=8, n=24)}\n"
            "SERVICE_URL=https://api.example.com/v1/resource\n",
            encoding="utf-8",
        )
        proc = _run_cli(["build-index", "--index", str(tmp_path / "i.json"), str(env_file)], tmp_path)
        assert proc.returncode == 0, proc.stderr
        assert "candidate_values=4, index_entries=1" in proc.stdout
        assert "not indexed, by reason: identifier_label=2, too_short=1" in proc.stdout

    def test_a_key_that_merely_starts_with_export_keeps_its_whole_name(self, tmp_path):
        value = sf.generic_secret_value(seed=10, n=24)
        env_file = tmp_path / "service.env"
        env_file.write_text(f"exported_api_token={value}\nexport REAL_API_TOKEN={sf.generic_secret_value(seed=11, n=24)}\n", encoding="utf-8")
        pairs, skipped = _parse_env_file(env_file)
        assert skipped == 0
        assert list(pairs) == ["exported_api_token", "REAL_API_TOKEN"]

    def test_an_empty_value_is_not_a_candidate(self, tmp_path):
        env_file = tmp_path / "service.env"
        env_file.write_text(f"EMPTY_API_TOKEN=\nAPI_TOKEN={sf.generic_secret_value(seed=12, n=24)}\n", encoding="utf-8")
        proc = _run_cli(["build-index", "--index", str(tmp_path / "i.json"), str(env_file)], tmp_path)
        assert proc.returncode == 0, proc.stderr
        assert "candidate_values=1, index_entries=1" in proc.stdout
        assert "not indexed" not in proc.stdout

    def test_nothing_left_out_prints_no_reason_line(self, tmp_path):
        env_file = tmp_path / "service.env"
        env_file.write_text(f"API_TOKEN={sf.generic_secret_value(seed=9, n=24)}\n", encoding="utf-8")
        proc = _run_cli(["build-index", "--index", str(tmp_path / "i.json"), str(env_file)], tmp_path)
        assert "not indexed" not in proc.stdout

    def test_version_flag(self, tmp_path):
        from secret_output_guard import __version__

        proc = _run_cli(["--version"], tmp_path)
        assert proc.returncode == 0
        assert proc.stdout.strip() == f"secret-output-guard {__version__}"

    def test_help_names_the_default_index_path_and_the_variable_that_changes_it(self, tmp_path):
        proc = _run_cli(["build-index", "--help"], tmp_path, extra_env={"COLUMNS": "1000"})
        assert proc.returncode == 0
        assert "(default: None)" not in proc.stdout
        assert "~/.cache/secret-output-guard/digest_index.json" in proc.stdout
        assert "SECRET_OUTPUT_GUARD_INDEX_PATH" in proc.stdout


class TestEnvFileParser:
    def _parse(self, tmp_path: Path, text: str) -> tuple[dict[str, str], int]:
        f = tmp_path / "x.env"
        f.write_text(text, encoding="utf-8")
        return _parse_env_file(f)

    def test_plain_export_and_quoted_values(self, tmp_path):
        pairs, skipped = self._parse(
            tmp_path, "A=one\nexport B=two\nC='three'\nD=\"four\"\n\n# a comment\nE = not a pair\n"
        )
        assert pairs == {"A": "one", "B": "two", "C": "three", "D": "four"}
        assert skipped == 1  # "E = not a pair"

    def test_trailing_comment_after_an_unquoted_value_is_dropped(self, tmp_path):
        value = sf.generic_secret_value(seed=20, n=24)
        pairs, skipped = self._parse(tmp_path, f"K_TOKEN={value} # rotated monthly\n")
        assert pairs == {"K_TOKEN": value}
        assert skipped == 0

    def test_hash_inside_an_unquoted_value_is_kept(self, tmp_path):
        pairs, _skipped = self._parse(tmp_path, "K_TOKEN=abc#def\n")
        assert pairs == {"K_TOKEN": "abc#def"}

    def test_trailing_comment_after_a_quoted_value_is_dropped(self, tmp_path):
        pairs, _skipped = self._parse(tmp_path, 'K_TOKEN="has # inside" # and a comment\nL_TOKEN=\'x y\' # c\n')
        assert pairs == {"K_TOKEN": "has # inside", "L_TOKEN": "x y"}

    def test_quoted_value_over_several_lines(self, tmp_path):
        body = [sf.rand_chars(30 + i, 64, sf._B64) for i in range(2)]
        pem = "\n".join(["-----BEGIN PRIVATE " + "KEY-----", *body, "-----END PRIVATE " + "KEY-----"])
        pairs, skipped = self._parse(tmp_path, f'K_PRIVATE_KEY="{pem}"\nNEXT=after\n')
        assert pairs == {"K_PRIVATE_KEY": pem, "NEXT": "after"}
        assert skipped == 0

    def test_unclosed_quote_is_counted_and_does_not_swallow_the_rest(self, tmp_path):
        pairs, skipped = self._parse(tmp_path, 'BROKEN="never closed\nNEXT=after\n')
        assert pairs == {"NEXT": "after"}
        assert skipped == 1

    def test_escaped_quote_and_backslash_inside_double_quotes_are_unescaped(self, tmp_path):
        pairs, _skipped = self._parse(tmp_path, 'K_TOKEN="ab\\"cd\\\\ef" # c\n')
        assert pairs == {"K_TOKEN": 'ab"cd\\ef'}

    def test_other_escapes_inside_double_quotes_are_left_as_written(self, tmp_path):
        pairs, _skipped = self._parse(tmp_path, 'K_TOKEN="ab\\ncd"\n')
        assert pairs == {"K_TOKEN": "ab\\ncd"}

    def test_single_quotes_are_literal(self, tmp_path):
        pairs, _skipped = self._parse(tmp_path, "K_TOKEN='ab\\\"cd'\n")
        assert pairs == {"K_TOKEN": 'ab\\"cd'}

    def test_an_escaped_quote_value_is_indexed_in_its_real_form(self, tmp_path):
        plain = sf.generic_secret_value(seed=30, n=24)
        real = plain[:10] + '"' + plain[10:]
        env_file = tmp_path / "svc.env"
        env_file.write_text('API_TOKEN="' + real.replace('"', '\\"') + '"\n', encoding="utf-8")
        index_path = tmp_path / "out" / "digest_index.json"
        proc = _run_cli(["build-index", "--index", str(index_path), str(env_file)], tmp_path)
        assert proc.returncode == 0, proc.stderr
        hits = kv.KnownValueMatcher(kv.load_index(index_path)).find(f"seen: {real} end")
        assert hits == [("API_TOKEN", real)]

    def test_multiline_value_is_indexed_and_matched_line_by_line(self, tmp_path):
        body = [sf.rand_chars(40 + i, 64, sf._B64) for i in range(3)]
        pem = "\n".join(["-----BEGIN PRIVATE " + "KEY-----", *body, "-----END PRIVATE " + "KEY-----"])
        env_file = tmp_path / "svc.env"
        env_file.write_text(f'SA_PRIVATE_KEY="{pem}"\n', encoding="utf-8")
        index_path = tmp_path / "out" / "digest_index.json"
        proc = _run_cli(["build-index", "--index", str(index_path), str(env_file)], tmp_path)
        assert proc.returncode == 0, proc.stderr
        hits = kv.KnownValueMatcher(kv.load_index(index_path)).find(f"printed: {body[1]} done")
        assert hits == [("SA_PRIVATE_KEY#pem_line", body[1])]

    def test_cli_reports_how_many_lines_were_skipped(self, tmp_path):
        env_file = tmp_path / "svc.env"
        env_file.write_text(f"OK_TOKEN={sf.generic_secret_value(seed=21, n=24)}\nthis is not a pair\n", encoding="utf-8")
        proc = _run_cli(["build-index", "--index", str(tmp_path / "i.json"), str(env_file)], tmp_path)
        assert proc.returncode == 0
        assert "skipped 1 line(s)" in proc.stderr


class TestImportIsolation:
    def test_only_stdlib_and_package_modules_imported(self, tmp_path):
        """The package imports with the standard library alone: no
        third-party package is pulled onto the import chain. Runs in an
        isolated interpreter (``-I``: ignores the user site folder and the
        ``PYTHON*`` environment variables); the script adjusts ``sys.path``
        itself, since ``-I`` ignores ``PYTHONPATH``."""

        def extra_modules(import_package: bool) -> set[str]:
            script = (
                f"import sys; sys.dont_write_bytecode = True; sys.path.insert(0, {str(PKG_SRC)!r}); "
                + ("import secret_output_guard.hook, secret_output_guard.__main__; " if import_package else "")
                + "mods = sorted({m.split('.')[0] for m in sys.modules}); "
                "allowed = set(getattr(sys, 'stdlib_module_names', set())) | {'secret_output_guard', 'sys'}; "
                "extra = [m for m in mods if m not in allowed and not m.startswith('_')]; "
                "print('EXTRA_MODULES:' + ','.join(extra))"
            )
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path)}
            proc = subprocess.run([sys.executable, "-I", "-c", script], capture_output=True, text=True, env=env, timeout=15)
            assert proc.returncode == 0, proc.stderr
            assert "EXTRA_MODULES:" in proc.stdout, proc.stdout
            return {m for m in proc.stdout.strip().split("EXTRA_MODULES:")[1].split(",") if m}

        # An interpreter can load modules of its own at start-up (a distribution's crash-report hook, for
        # example); only what importing the package adds on top of that counts.
        added = extra_modules(True) - extra_modules(False)
        assert added == set(), f"non-stdlib modules pulled in by import: {sorted(added)!r}"

    @pytest.mark.parametrize(
        "forbidden",
        ["subprocess", "socket", "ssl", "urllib", "http", "ftplib", "smtplib", "ctypes", "requests", "_blake2"],
    )
    def test_package_source_never_imports(self, forbidden):
        """The README says the package sends nothing over the network and
        starts no other program; no source file imports a module that could."""
        for source in sorted((PKG_SRC / "secret_output_guard").glob("*.py")):
            tree = ast.parse(source.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or ""]
                else:
                    continue
                for name in names:
                    assert name.split(".")[0] != forbidden, f"{source.name} imports {name}"

    def test_package_source_never_starts_a_program_or_loads_code_by_name(self):
        """No ``os.system``/``os.popen``/``os.exec*``/``os.spawn*``/``os.fork``
        call, and no ``__import__``, ``eval`` or ``exec``, anywhere in the
        package source."""
        banned_os = ("system", "popen", "fork", "forkpty", "posix_spawn", "posix_spawnp")
        banned_prefixes = ("exec", "spawn")
        banned_names = {"__import__", "eval", "exec"}
        for source in sorted((PKG_SRC / "secret_output_guard").glob("*.py")):
            tree = ast.parse(source.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Name):
                    assert node.id not in banned_names, f"{source.name} uses {node.id}"
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os":
                    assert node.attr not in banned_os, f"{source.name} uses os.{node.attr}"
                    assert not node.attr.startswith(banned_prefixes), f"{source.name} uses os.{node.attr}"

    def test_cli_help_does_not_crash(self, tmp_path):
        proc = _run_cli(["--help"], tmp_path)
        assert proc.returncode == 0
