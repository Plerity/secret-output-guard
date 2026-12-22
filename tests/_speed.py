"""Scales the time limits of the cost tests to the speed of the machine.

A limit written for a quick machine would fail on a slow or busy one without
any code being wrong. ``scaled(seconds)`` multiplies a limit by how much slower
this machine runs a small fixed loop than the machine the limits were written
on (never by less than 1).
"""

from __future__ import annotations

import time

_REFERENCE_SECONDS = 0.016  # best of three runs of the loop below, on the reference machine
_factor: float | None = None


def _measure() -> float:
    best = float("inf")
    for _ in range(3):
        start = time.perf_counter()
        sum(i * i for i in range(300_000))
        best = min(best, time.perf_counter() - start)
    return best


def scaled(seconds: float) -> float:
    """``seconds``, made longer on a machine slower than the reference."""
    global _factor
    if _factor is None:
        _factor = max(1.0, _measure() / _REFERENCE_SECONDS)
    return seconds * _factor
