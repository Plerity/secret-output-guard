#!/bin/sh
# Runs the guard as a PostToolUse hook from the plugin's own source tree.
#
# What this script does, in full:
#   - checks that ${CLAUDE_PLUGIN_ROOT}/src/secret_output_guard exists and that
#     python3 is version 3.10 or newer;
#   - starts python3 in isolated mode (-I) and imports the package from
#     ${CLAUDE_PLUGIN_ROOT}/src. Isolated mode ignores the session's working
#     folder, PYTHONPATH and the user site folder, so a project cannot put a
#     file named like a standard-library module (re.py, json.py, ...) or its own
#     secret_output_guard/ folder in front of this code;
#   - passes the hook payload on standard input straight through.
# It installs nothing, downloads nothing and sends nothing anywhere.
# If a check fails it prints one line on stderr and exits 0, so a tool call is
# never blocked. POSIX shell.

# Python cannot start in a working folder that has been deleted; the hook uses
# only absolute paths, so any existing folder will do.
[ -n "$(pwd -P 2>/dev/null)" ] || cd / 2>/dev/null

if [ -z "${CLAUDE_PLUGIN_ROOT:-}" ] || [ ! -d "${CLAUDE_PLUGIN_ROOT}/src/secret_output_guard" ]; then
  echo "secret-output-guard: plugin folder not found (CLAUDE_PLUGIN_ROOT); hook skipped" >&2
  exit 0
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "secret-output-guard: python3 not found; hook skipped" >&2
  exit 0
fi

if ! python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
  echo "secret-output-guard: needs Python 3.10 or newer; hook skipped" >&2
  exit 0
fi

exec python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); from secret_output_guard.__main__ import main; sys.exit(main([]))' "${CLAUDE_PLUGIN_ROOT}/src"
