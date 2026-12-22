# Security

## Reporting a problem

Please report a suspected vulnerability privately, through this repository's
"Report a vulnerability" button (GitHub private vulnerability reporting), and
not in a public issue.

Never paste a real credential into an issue, a pull request or a report. To
show that a detector misses a shape, describe the shape or build a fake value
of the same form, as this project's tests do (`tests/_secret_factory.py`).

## What this tool does and does not protect

This hook runs after a tool call. It looks for secret-shaped values in the
tool's output and input, replaces them in the result the model reads (when
Claude Code accepts the replacement) and overwrites earlier copies in the
session transcript files on disk, and it says so when it could not. A false
positive changes what the model reads. It does not stop a secret from being
printed, and it cannot take back a value the model has already seen, such as
one in the command text. If a live credential appeared in a tool's output,
rotate it. The README's "Limits" section says more.

## Supported versions

The latest release.
