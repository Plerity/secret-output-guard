"""secret_output_guard — a PostToolUse output-side credential tripwire for
Claude Code.

See ``hook.py`` for the entry point used by ``settings.json``, and the
project README for installation + configuration.
"""

from __future__ import annotations

from . import detectors, known_values, redact, replace
from .detectors import Finding, find_shape_leaks, is_plausible_secret
from .known_values import KnownValueMatcher, build_index, load_index, write_index

__version__ = "0.1.0"

__all__ = [
    "Finding",
    "KnownValueMatcher",
    "__version__",
    "build_index",
    "detectors",
    "find_shape_leaks",
    "is_plausible_secret",
    "known_values",
    "load_index",
    "redact",
    "replace",
    "write_index",
]
