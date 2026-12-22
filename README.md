# secret-output-guard

A [Claude Code](https://claude.com/claude-code) `PostToolUse` hook that
inspects what a tool call actually **produced** — stdout, a file read, a
subagent's result — and, when it finds a secret-shaped value, does two things:
it replaces the value in the tool result the model is about to read, and it
overwrites earlier copies of the value in the session files on disk. It says so
when it could not do one of them (within the advisory cap described below). Zero runtime dependencies (Python 3.10+,
standard library only). POSIX only: the launcher is a POSIX shell script and
the overwrite uses `pread` and `pwrite`. It has been run on Linux; macOS and
other Unix-like systems are expected to work but are untested.

**What it changes on your machine.** It changes the tool result that the model
receives, and so what Claude Code saves of it: a detected value becomes a
marker, `[REDACTED:<label>]`. **A false positive therefore changes what the
model reads**, and the model cannot tell that a marker was a harmless string.
In an independent test of this package's detectors (10,400 generated samples of
52 credential shapes and 6,700 samples of ordinary text: git logs, UUIDs,
sha256 and sha512 digests, lockfile integrity strings, base64 data URIs, ssh
public keys, certificates, docker and pip hashes, numeric ids in logs, phone
numbers and dates, ARNs, environment listings), none of the 6,700 ordinary
samples was flagged. Two further sets were flagged in part: lines holding only
a 16-digit number were flagged as card numbers, 18 to 38 of 1,000 lines and 41
to 51 of 500 such lines that start with 4 (the range is over two independent
tests with different generators); and 1 of 25 tutorial connection strings,
which is fixed in this version (the placeholder password `x-oauth-basic`; the
figure was 0 of 25 when the test was run again on it). The tests generate their
samples, so they say little about your own output. Values that are public by
design, such as Google API keys (`AIza…`) in a mobile app's config file and
JWTs, are detected and replaced like any other.

It also overwrites files outside its own folder: the current session's
transcript (`*.jsonl`), any subagent transcripts beside it, and saved
tool-result files (`*.txt`; saved tool results with another extension, `.json`,
`.pdf` and `.bin` were seen in one session store, are not searched). An
overwrite happens inside the file, in place, and
the new text is exactly as long as the old: no temporary copy, no rename, no
lock file, and the file's size, permission bits and owner do not change. It
writes a log of detections under `~/.cache/secret-output-guard/`: labels,
severity, tool name, session id, the transcript path and counts — never the
value. It also keeps a per-session alert counter there. None of these files
is rotated or trimmed: `detections.jsonl` gains a row per detection,
`bypass.log` a row per tool call while the guard is switched off, and
`alert_counts/` one small file per session. Python itself caches
the compiled package in a `__pycache__` folder next to the source it imports
(the launcher starts Python with `-I`, which ignores `PYTHONDONTWRITEBYTECODE`).
It sends nothing over the network, starts no other program, installs nothing,
and changes no Claude Code setting. Other files Claude Code keeps for a
session (for example `subagents/agent-*.meta.json`, debug logs) are not touched.

**What it does not do.** It runs after the tool call. A replacement reaches
the model only when the hook returns one that Claude Code accepts (see
"Related tools" for what has been observed); a tool result the hook cannot
replace has already been seen by the model and is saved as it is. It does not
stop a secret from being printed, it cannot take back a value that is in the
command text the model wrote, and it is not a reason to skip rotating a
credential that leaked.

## Why an output-side guard

Most credential-leak prevention for agent tools works on the **command
text**: a `PreToolUse` guard pattern-matches the command about to run and
blocks known-dangerous shapes (`cat ~/.aws/credentials`, `env | grep
SECRET`, …). That only catches command shapes you already thought of.

For example, a `grep` whose pattern was meant as a literal string, such as
`grep -A3 "[profile prod]" ~/.aws/credentials`, is read by `grep` as a
character class. It matches far more lines than intended and can print a
secret key. No command-text guard has a rule for "a character class that
over-matches", and there is no way to enumerate every such shape in advance.

This hook is the complementary layer: it doesn't care how the output was
produced. It looks at the **result** of the tools it is registered for, and
if it finds something that looks like a live credential it replaces it in the
result, overwrites earlier copies on disk and raises a non-blocking advisory.

## Related tools

Other open-source projects deal with secrets in Claude Code sessions in other
ways. This list was compiled on 2026-12-08 from GitHub searches. It is not
complete, the projects were read and not run, and each project's own README is
the authority on what it does.

* **Replace the output the model sees.** A `PostToolUse` hook can return
  `updatedToolOutput` (see the
  [hooks reference](https://code.claude.com/docs/en/hooks)); this package uses
  the same documented field. Projects:
  [tightlip](https://github.com/vntrungld/tightlip),
  [claude-secret-mask](https://github.com/ejklock/claude-secret-mask),
  [claude-code-redact](https://github.com/marpisco/claude-code-redact).
  Observed in the author's own sessions, with a private hook that returns
  `updatedToolOutput` for `Bash` calls. Its log shows that the hook runs
  before Claude Code writes the tool result to the session transcript: in 333
  of 448 logged detections, the hook's own search of the transcript did not
  find the value of the call that was running. On Claude Code 2.1.280 a
  replacement of the same shape as `tool_response` took effect, a plain string
  returned for an object-shaped response was ignored, and with several hooks
  returning a replacement the last to finish won. On 2.1.308, in one watched
  `Bash` call, a made-up value was replaced this way: the result saved in the
  transcript held the marker; the transcript grew by 18,483 bytes in three
  appends, the last 7.4 seconds after the call, with 0 occurrences of the
  original; and the transcript and the session folder held 0 occurrences at
  18 and at 45 seconds. Versions before 2.1.280 are untested and other
  versions may behave differently. The hook cannot see what Claude Code does
  with a replacement: if Claude Code does not use it, the advisory still says
  "replaced in the result". A result the hook cannot replace is saved as it
  is.
* **Scan or clean stored sessions after the fact.**
  [agent-sweep](https://github.com/Ishannaik/agent-sweep),
  [scrubscript](https://github.com/gbottari/scrubscript),
  [transcript-scrubber](https://github.com/brendanlong/transcript-scrubber),
  [cc-scrub](https://github.com/lelouchB/cc-scrub).
* **Check or block before a command runs, and wider agent security.**
  [Stroq](https://github.com/AGGIB/Stroq),
  [agent-security](https://github.com/mintmcp/agent-security),
  [agent-guard](https://github.com/JeongJaeSoon/agent-guard).

**Where this package differs.** It runs after every covered tool call, replaces
detected values in the result with the same type and shape as the original,
and overwrites earlier copies in the current session transcript, any subagent
transcripts beside it and saved tool-result files, in place. It uses only the
Python standard library, and its advisory says how many values it replaced and
under which labels, how many copies it overwrote on disk, and what it left and
why. It does not stop a value in the command text from reaching the model, so
it is meant to be used alongside a command-side guard, not instead of one.

## What it detects

1. **Shape detectors** (`detectors.py`) — no configuration needed. Each is
   matched by shape, and the ones with a fixed prefix are listed with it:

   * AWS access key ids (`AKIA`, `ASIA`, `ABIA`, `ACCA`), the 40-character
     secret key within 300 characters after an id or after a
     `secret_access_key` keyword, and session tokens named by a
     `session_token` / `security_token` keyword;
   * Stripe live and restricted keys (`sk_live_`, `rk_live_`) and webhook
     secrets (`whsec_`);
   * Cloudflare API tokens (`cfat_`, `cfut_`) and tunnel secrets (the
     `TunnelSecret` field of a tunnel credentials file);
   * Anthropic API, admin and OAuth tokens (`sk-ant-api`, `sk-ant-admin`,
     `sk-ant-oat`) and OpenAI keys (`sk-proj-`, `sk-svcacct-`, `sk-admin-`, and
     the older form that contains `T3BlbkFJ`);
   * GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`);
   * Slack tokens: `xoxb-`, `xoxp-`, `xoxa-` (including the `xoxa-2-` form),
     `xoxo-`, `xoxs-`, `xoxr-`, app-level tokens (`xapp-`) and rotating tokens
     (`xoxe-`, `xoxe.xoxp-`);
   * Google OAuth client secrets (`GOCSPX-`) and API keys (`AIza`);
   * SendGrid keys (`SG.`) and npm tokens (`npm_`);
   * PEM private keys (the base64 body lines);
   * JWTs (`eyJ…`) and `Authorization: Bearer|Basic|Token` header values;
   * credentialed connection strings, `scheme://user:password@host`; the user
     may be empty (`redis://:password@host`);
   * Playwright call-log `fill("…")` / `elementHandle.type("…")` arguments
     (which can print a just-typed password when a login step times out);
   * Luhn-valid payment-card numbers.

   Each detector has its own precision gate, and a candidate that fails it
   is not reported:

   * token-shaped values, `Authorization` headers and JWTs must pass
     `is_plausible_secret`, which rejects placeholders ("example", "fake",
     "dummy", …), template fields (`${...}`, `<...>`), published
     documentation examples and low-entropy values. That is why it does not
     flag AWS's documented example key id or `sk_live_...`;
   * AWS access key ids use the same gate with a lower entropy floor;
   * a connection-string password must be 8 to 200 characters long (the
     pattern takes 4 to 200 before the gate applies) and must not contain `/`
     or `@` (a URL needs those percent-encoded, and a password written with a
     literal `/` is not matched). It must also pass the same placeholder and
     template checks. It is not reported when it equals
     the user name in the same string, is a well-known documentation password
     (`password`, `postgres`, `admin`, `x-oauth-basic`, …), contains
     `password`, `passwd` or
     `secret` (look-alike spellings such as `p@ssw0rd` included), is a
     variable reference (`$VAR`, `{var}`, `UPPER_SNAKE`), or is a word:
     letters that stay mostly in one case (at most 3 case changes in every 10
     neighbouring letters), optionally followed by digits (`elephant`,
     `redispass`, `admin123`, `HunterGatherer`). From 12 letters on, the
     letters must also read like words, with at least 3 vowels in every 10
     letters and no run of more than 4 consonants, so a random lower-case
     password of 12 or more letters is usually still reported. A random
     letters-only password is therefore missed in these cases. Of 3,000
     random strings of each kind in each run, the share not reported, as the
     range over several runs with different seeds and generators: all lower-case
     or all upper-case strings of 8 to 11 letters, 100%; lower-case 12
     letters 12.6 to 14.3%, 16 letters 8.2 to 9.6%, 24 letters 1.5 to 2.9%;
     upper-case 12 letters 12.6 to 14.3%, 16 letters 8.4 to 9.6%, 24 letters
     2.2 to 2.9%; mixed-case 8 letters 22.3 to 23.9%, 11 letters 15.7 to
     18.2%, 12 letters 1.5 to 1.9%, 16 letters 0.5 to 0.7%, 24 letters 0.0%;
   * PEM keys count only base64 body lines, at least 64 body characters in
     all, and only lines with at least 8 different characters are reported.
     The last line of a key is usually shorter than the others: a last line of
     4 to 15 characters counts toward the body, and is reported when it has at
     least 8 different characters, so a last line of fewer than 8 characters
     stays in place, unreported. In a test of 200 generated keys of each kind,
     a mean of 0.5 (RSA), 0.4 (OpenSSH), 0.6 (PKCS8) and 0.0 (EC) base64
     characters per key stayed;
   * card numbers need a real issuer prefix, a valid length and a Luhn
     check, minus published test numbers and runs that follow an identifier
     key. A number written without separators is also reported only when card
     words (`card`, `visa`, `cvv`, `expiry`, …) are nearby or it stands alone
     as a line or a quoted value (and a standalone number is not reported if
     identifier words such as `id`, `order`, `invoice` or `ticket` are nearby);
   * a call-log `fill()` argument is reported when the target looks like a
     credential field (password, token, one-time code, …) and the value is at
     least 6 characters, or when the value itself looks like a token.

2. **Known-value matching** (`known_values.py`) — for secrets with no
   recognisable shape (a self-issued API key, a database password with no
   vendor prefix). You build a salted-digest index from files you choose
   (see below); the hook matches against the index without holding plaintext
   in a persisted form. It also checks the hook process's own secret-shaped
   environment variables, in memory only. Both skip some values; the list is
   in the index section. They look for the value in the text as it is, and, when
   the text holds a backslash, in the text with its JSON escapes undone once
   and twice, so a value printed inside JSON text (or inside JSON text inside
   JSON text) is found too.

Detection reads every string of the tool's result and of its input, **and
every dictionary key**. A detected value that is only a key is reported as left
in place, because the hook does not rename keys.

On a hit, the hook:

* **replaces** the value in the tool result: it returns
  `hookSpecificOutput.updatedToolOutput`, a copy of the result with the same
  type and shape (a string stays a string, an object an object, a list a
  list, MCP content blocks stay blocks), in which every occurrence of every
  detected value, in every string it read, became `[REDACTED:<label>]`. For an
  `mcp__*` tool it returns the same copy as `updatedMCPToolOutput` as well.
  Numbers, booleans and `null` are copied as they are. When nothing in the
  result changed, it returns no replacement at all. The occurrence rules are
  the ones of the overwrite below: a value under 8 characters is left, and a
  value made only of letters is left where it sits inside a longer run of
  letters;
* **overwrites** the same values in the session transcript, the co-located
  subagent transcripts and the saved tool-result files, under the rules in
  the next section;
* appends a value-free row to a local JSONL log (`detections.jsonl`),
  including how many occurrences were replaced and overwritten, how many files
  were skipped, and why. The log is never rotated or trimmed;
* emits a non-blocking advisory (`systemMessage` and
  `additionalContext`). It says how many occurrences of how many values it
  replaced and under which labels, how many occurrences it overwrote on disk
  and in how many files, and what it left and why. It says "replaced in the
  result" only when something was replaced and "overwritten" only when a file
  was changed. So that a repeated leak doesn't flood the chat, after 20
  advisories in one session the cap silences every further advisory except a
  notice that a replacement or a scan failed: a result that could not be
  replaced (a type the hook cannot copy, or a number JSON cannot carry), a
  replacement that ran out of time or stopped on an error, or a scan that was
  incomplete. Past the cap these stay silent: an advisory that reports only
  success, one for a value that is only in the command text, one that says a
  file on disk was not fully overwritten or that copies are still on disk, and
  every advisory of a run where you set `SECRET_OUTPUT_GUARD_NO_REPLACE=1`. Replacement,
  overwriting and logging are never capped.

Set `SECRET_OUTPUT_GUARD_NO_REPLACE=1` and the hook stops replacing the tool
result: detection, the overwrite on disk and the advisory stay as they are, and
the advisory says the result was not replaced and that the model has seen the
value.

### What is replaced in the result, and what is not

* **Replaced:** every occurrence of a detected value in every string the hook
  read, wherever it occurs in that string, in the forms described under
  "Everywhere it occurs" below. The copy the hook returns holds everything else
  in the result as it was, so a value the hook did not detect is in the hook's
  output too.
* **Not replaced, and the advisory says so:** a value shorter than 8
  characters; a value made only of letters where it is part of a longer run of
  letters; a value that is only a dictionary key (keys are not renamed); a value
  that is only in the tool's *input*, that is in the command text (the model
  wrote it and has seen it; the overwrite handles the copy that is saved).
* **Fields the hook does not read, and so does not replace:** any field named
  `base64`, `image`, `originalFile` or `structuredPatch`, wherever it sits;
  strings that start after the first 4,000,000 characters of the result (the
  tool's result is read up to that many characters, keys and strings together);
  strings nested more than 12 levels below `tool_response`. A value in one of
  these places is not detected either (unless the same value is detected
  elsewhere, and then it is replaced only in the places the hook reads). A
  string that starts inside the limit is replaced in full. When part of the
  result was not read because of the character limit or the depth limit, the
  headline says "replaced in the part of the result that was read", the advisory
  names the limit and says any copy of a value in the unread part was not
  replaced, and the log row has `result_partly_unread: true`; a skipped field
  name does not trigger this.
* **When the result has a type the hook cannot copy** (it is not a string, an
  object or a list), nothing is replaced and the advisory says so.
* **When the time runs out.** Replacing stops after about 2 seconds; strings
  not reached keep their values and the advisory says that the replacement ran
  out of time.

### When a file is overwritten, and when it is not

* **Which files.** The hook payload's `transcript_path` must be an absolute
  path ending in `.jsonl`. The payload is trusted for *where* the transcript
  is: a `.jsonl` file in any folder is treated as a transcript, so a data file
  named `export.jsonl` would be overwritten too if the payload named it, along
  with `<name>/subagents/agent-*.jsonl` and `<name>/tool-results/*.txt` beside
  it. The files considered are that file, its parent transcript if it is a
  subagent's, and those two folders. A file is used only if, with symbolic
  links followed, it is a direct child of the folder it belongs to in that
  layout; a link that leads anywhere else is left alone. A path that is
  relative, contains `..`, or does not end in `.jsonl` is ignored.
* **How.** The file is opened for reading and writing without following a
  link, and read in windows that end at a line break (lines end at LF), so
  memory use is bounded by the line limit. For each occurrence the hook reads
  the bytes again just before writing; if they are no longer what it found, it
  skips that occurrence and counts it as "changed while it was being
  overwritten". Otherwise it writes over the occurrence, in place, text of the
  same number of bytes: `[REDACTED`, then asterisks, then `]` from 10 bytes
  on, only asterisks below that. The filler is ASCII and holds no quote,
  backslash or control character. Because the length never changes, a program
  that appends to the file, a program that keeps it open, another name for the
  same file (a hard link, which shows the overwritten text too), the file's
  permission bits and its owner are all unaffected, and no free disk space is
  needed. A file the hook cannot open for writing (a read-only file or file
  system, a file it has no permission to write, a path that has become a link)
  is not changed and is reported as not writable.
* **After the writes.** The hook searches the file once more for every value
  and builds the "still on disk" count from that search; when it wrote nothing,
  the first search is that search. If the path now names a different file (a
  program replaced it while the hook worked), the pass is made again on the new
  file, up to three times in all; after that the advisory says that another
  program replaced the file. If Claude Code itself truncates or rewrites the
  transcript in the instant between the hook's check of an occurrence and its
  write, a write can land on bytes that are no longer that occurrence; that
  window is the time between two system calls and the hook cannot detect it.
* **JSON Lines stay valid.** In a `*.jsonl` file, a line that was valid JSON
  and would stop being valid after the overwrite is never written, and the
  advisory says so (this is decided for a whole line before any byte of it is
  written; the filler is safe inside a JSON string, so it happens only for a
  value that sits outside one). Lines the
  overwrite does not change are not checked, so a half-written last line does
  not block it. An occurrence that begins right after an odd number of
  backslashes is part of a JSON escape such as `\n` and is not an occurrence.
* **Limits per file.** A line whose text is 16,777,216 bytes or more, not
  counting its line break (so a line of 16,777,215 bytes and its line break is
  overwritten), is left as it is and reported; the other lines of the file are
  still overwritten. A last line that has no line break yet follows the same
  rule.
* **Time.** The scan of the output stops after about 4 seconds, the
  replacement after about 2 more and the overwrite after about 6 more, inside
  the 15-second timeout the plugin registers. The scan looks at the clock
  between detectors and every few hundred matches, and the call-log scan in
  slices of 32,768 characters, so one hostile string cannot overrun it; the
  overwrite looks at it before every value it searches for, before every window
  it reads and every line it writes, and every 4,096 occurrences of one search
  string. When the scan stops early the advisory says "Scan
  incomplete" and values past the point reached were not checked; if nothing
  had been found before that, the hook still prints a short note saying so.
  Files the overwrite did not reach are reported ("the time budget ran out").
  In a test with 3.9 MB of repeated text built to be slow for the call-log scan
  and a real token after it, the whole hook took 4.6 to 4.8 seconds (two runs)
  and reported the scan as incomplete; the token, past the point reached, was
  not found. Building the search structure for the detected values is outside
  these limits: in one test with 135,000 distinct values in one result it took
  1.4 s, twice, and the whole hook took 11.6 s on a 5 MB transcript.
* **How many values.** All detected values are searched for in one pass over
  each file; known values and environment secrets come first, then the most
  severe findings, then the order found. The cost grows with the number of
  values times the size of the transcript. Measured on a 4.7 MB transcript of
  5,001 lines, with the values not present: 50 values 0.02 s, 200 values 0.13 s,
  800 values 0.57 s, 3,000 values 2.1 s; when one of them is present and is
  overwritten, twice that (the file is searched once more afterwards). At the
  hook level, with a real token placed after N distinct token-shaped strings in
  the output, on that transcript and a host with a load average of 11 to 22
  (best of three, identical in all three): 500 strings 1.0 s, real token
  overwritten; 2,000 strings 3.1 s, overwritten; 5,000 strings 6.5 s,
  overwritten, advisory "NOT fully overwritten on disk: the time budget ran
  out"; 20,000 strings 8.2 to 8.9 s, real token left on disk, same advisory. A
  larger transcript costs proportionally more: by that scaling (not measured) a
  27 MB transcript runs out after roughly a sixth of those counts. The
  replacement in the result was complete in all four cases.
* **Short values.** A detected value shorter than 8 characters is never
  replaced or overwritten, because replacing a short string everywhere would
  also replace ordinary words that contain it. It is reported as detected and
  left in place.
* **Everywhere it occurs.** Every replaced or overwritten value is found
  wherever it occurs, as a plain substring with no word boundary, as it is and
  as it appears inside JSON text nested one, two and three deep (each level
  escapes quotes, backslashes and control characters), with and without `\/`
  for `/` and with non-ASCII characters both as they are and as `\uXXXX`.
  A value nested deeper than three levels is not found. Every nesting level is
  assumed to use the same escape style: a `\uXXXX` escape written with
  upper-case hex digits, a DEL character (0x7f) written as an escape, and a
  value escaped in one style at one level and in another style at the next are
  not found, and nothing reports them. The one exception to
  "wherever it occurs": a value made only of ASCII letters counts only where it
  is not part of a longer run of letters. A JSON escape in front of it or
  behind it (`\n`, `\t`, `\u00e9` and so on) is not a letter, so a value after
  a line break in a transcript line is found; an escape that stands for a
  letter (`\u0041`) is one. Occurrences left in place because they sit inside
  a longer run of letters are counted, and the advisory says so ("N
  occurrence(s) of a value made only of letters were left in place"). A long
  value of any other kind that is also an ordinary word would replace that
  word throughout the result and the file.
* **Testing under concurrency.** In tests on a 3,000-line transcript, 16 hook
  processes at once while a separate process appended a line every millisecond
  for 8 seconds (416 hook runs, 7,384 appended lines), and 8 at once with a
  line every 5 ms (two runs, 216 and 224 hook runs): no appended line was lost,
  repeated, reordered or unparseable, and no value was left. The same with 16
  threads calling the overwrite function in one process, three runs of 8
  seconds, about 26,900 overwrites in all. With a writer that appends 1.2 MB
  lines in 524,288-byte write calls, nine runs of 8 seconds with one or four
  overwriting processes (175 lines each): no line was lost or unparseable. With
  another process replacing the file by rename every 3 ms, or deleting and
  recreating it, while the overwrite ran about 230,000 times: the final file
  held only whole lines, and the runs on the deleted file reported "a read or
  write error" where the file had just disappeared. The hook was killed 64
  times (40 SIGKILL, 12 SIGTERM, 6 SIGHUP, 6 SIGINT) while overwriting a 37 MB
  transcript: every time the file was afterwards the same length and valid
  JSON Lines, with all of the occurrences, some or none overwritten, and a
  second hook run finished the job each time.

Every file that is not fully overwritten is counted in the advisory and in the
log row, by reason: the file is not writable, a line over the limit, overwriting
would break a JSON line, the bytes changed while they were being overwritten,
another program replaced the file, the time budget ran out, a read or write
error, an internal error.

**Exit status.** An error inside the Python hook, including a recursion or
memory error, ends with exit status 0 and at most a one-line note on stderr
that names the exception type and never a value. A machine whose home folder
cannot be found is handled the same way: the hook still scans, replaces and
overwrites. Where a folder would default to the home folder and no variable
from the Configuration section names another, the hook skips it: no log is
written, no alert counter is kept (so the cap of 20 advisories per session does
not apply) and the default index is not looked for. It prints one line on
stderr when it cannot look for the index. A malformed or corrupt index is
skipped (the shape detectors and the environment check still run). A lone
surrogate character in the output is handled. The launcher script exits 0
when it cannot start (no `python3`, Python older than 3.10, or the plugin
folder missing), with one line on stderr; it moves to `/` first when the working
folder has been deleted. A broken installation that cannot import the package
fails with Python's own message and a non-zero status.

## Install

Until the package is published on PyPI, install it from a checkout or from
GitHub:

```bash
pip install .
# or, straight from GitHub:
pip install git+https://github.com/plerity/secret-output-guard
```

Requires Python 3.10+ on a POSIX system (tested on Linux only). No runtime
dependencies. The GitHub workflow in this repository runs the tests on Python
3.10, 3.11 and 3.12. `secret-output-guard --version` prints the version and
`secret-output-guard build-index` builds the known-value index (below).

## Install as a Claude Code plugin

This repository is also a plugin marketplace with one plugin in it:

```bash
claude plugin marketplace add plerity/secret-output-guard
claude plugin install secret-output-guard@plerity
```

The plugin registers one `PostToolUse` hook (`hooks/hooks.json`, 15-second
timeout). The hook runs `scripts/run-hook.sh`, which starts the Python
package in `src/` with the system `python3` (3.10 or newer) in **isolated
mode** (`python3 -I`) and passes the hook payload through. Isolated mode
ignores the session's working folder, `PYTHONPATH` and the user site folder,
so a project cannot put a file named like a standard-library module (`re.py`,
`json.py`, …) or its own `secret_output_guard/` folder in front of this code.
If `python3` is not on the `PATH`, is older than 3.10, or the plugin folder is
missing, the script prints one line and exits 0 and does nothing.

## Wire it into Claude Code by hand

Add to your `.claude/settings.json` (project or user level), with the real
path of this checkout in both places:

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Bash|BashOutput|Read|Grep|Task|Agent|TaskOutput|WebFetch|PowerShell|mcp__.*",
        "hooks": [
          {
            "type": "command",
            "command": "CLAUDE_PLUGIN_ROOT=/absolute/path/to/secret-output-guard /absolute/path/to/secret-output-guard/scripts/run-hook.sh",
            "timeout": 15
          }
        ]
      }
    ]
  }
}
```

If you installed the package with `pip install .` into one interpreter (not
`pip install --user`), the command can instead be that interpreter's absolute
path followed by `-I -m secret_output_guard`, for example
`/usr/bin/python3 -I -m secret_output_guard`.

**Do not use a bare `python -m secret_output_guard`.** Python puts the
session's working folder, then `PYTHONPATH`, ahead of the standard library, so
a project could run its own `re.py` or `secret_output_guard/` as the hook. `-I`
(isolated mode, which the launcher uses) ignores both.

**Which tools the matcher covers.** `Bash`, `BashOutput`, `Read`, `Grep`,
`Task`, `Agent`, `TaskOutput`, `WebFetch`, `PowerShell`, and every MCP tool
(`mcp__.*`). The matcher is a regular expression that Claude Code tests
without anchoring it (its hooks reference gives `Edit.*` matching both `Edit`
and `NotebookEdit` as an example), so a tool whose name merely contains one of
these names, `Read` or `Task` for example, is covered too. It does **not** cover
`Glob`, `WebSearch`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, or any tool
added to Claude Code later; add them to the matcher if you want their output
checked. For a covered tool the hook checks both the tool's result and the
tool's input.

The hook reads the hook JSON payload on stdin and prints Claude Code's
hook-contract JSON when it finds something (`systemMessage`,
`hookSpecificOutput.additionalContext` and, when it replaced something,
`hookSpecificOutput.updatedToolOutput`, plus `updatedMCPToolOutput` for MCP
tools); otherwise it prints nothing. It never sets a top-level `decision`.

## The known-value index

For secrets with no recognisable shape, build a digest index from files you
choose (typically `.env` files, or any file of `KEY=VALUE` lines):

```bash
secret-output-guard build-index .env .env.production
# or, with a custom index location / ignore list:
secret-output-guard build-index --index /path/to/index.json --ignore-label SOME_PUBLIC_KEY_NAME .env
```

The `.env` reader handles blank lines, `#` comment lines, an `export` prefix,
single or double quotes around a value (inside double quotes `\"` and `\\`
stand for a quote and a backslash; no other escape is interpreted), a quoted
value that continues over several lines (a PEM key, for example), and a
trailing ` # comment` after a value. An unquoted value ends at the first
whitespace followed by `#`. A line that is not `KEY=VALUE`, or a quote that is
never closed, is skipped, and the command prints how many lines it skipped.

**What is not indexed.** The command prints, per reason, how many values it
left out (`not indexed, by reason: …`). The reasons:

* `too_short` — fewer than 12 characters. This is the window the index
  matches on; a database password of 10 or 11 characters is not protected by
  the index (the environment check has the same minimum);
* `whitespace` — the value contains a space or other whitespace;
* `ignored_label` — you named the label with `--ignore-label`;
* `identifier_label` — the key name looks like an identifier or a setting:
  it ends in `_ID`, `_IDS`, `_URL`, `_URI`, `_PATH`, `_DIR`, `_FILE`, `_HOST`,
  `_HOSTNAME`, `_REGION`, `_NAME`, `_EMAIL`, `_USER`, `_USERNAME`, `_PORT`,
  `_ENDPOINT`, `_DOMAIN`, `_BUCKET`, `_PREFIX`, `_ALGORITHM` or `_VERSION`, or
  contains `PUBLIC` or `PUBLISHABLE`. A URL that carries a user name and a
  password (`scheme://user:password@host`) is indexed whatever its key name;
* `test_label` — the key name contains `TEST`, `E2E`, `DEMO` or `SMOKE` as a
  word, as in `STRIPE_TEST_SECRET_KEY`;
* `path_or_url` — the value is a path, or a URL without a password;
* `public_prefix` — the value starts `pk_live_` or `pk_test_`;
* `few_distinct_characters` — fewer than 6 different characters;
* `wordlike` — letters and separators only, with low entropy.

A PEM private key is split into its base64 lines, and each line is judged on
its own. Matching also starts only at a word boundary: a known value glued
directly to a letter or digit before it (`Bearer<value>` with no space) is not
found.

**What the index is.** It never writes a plaintext secret value. For each
value it stores a keyed `blake2b` digest of the first 12 characters and a
digest of the whole value, the value's length, the key name, and the salt
(random per index) — all in the same file. It also stores the path of each
source file, as you gave it on the command line, with its size and
modification time. Treat it as sensitive: the file is created `0600` through a
new, uniquely named temporary file, and the innermost folder the command
creates for it is `0700` (any missing folders above it get the default mode;
an existing folder keeps its mode).

**What it protects.** The salt defeats a precomputed table, nothing more.
Someone who reads the file can test guesses offline at the speed of a keyed
hash, so a weak or guessable password can be recovered from it quickly. A
long random value cannot be recovered that way in practice. They also learn
the key names, the value lengths and your source file paths. The digest of the
first 12 characters is stored on its own and is short (8 bytes), so for a
value that begins with a vendor prefix (`sk_live_`, `ghp_`) only a few of those
12 characters are unknown and they can be recovered by guessing; the rest of a
long random value stays out of reach.

There is **no automatic background rebuild** — building the index reads
every file you point it at, which can take real time against a large set,
so it's a deliberate step rather than something a hook (which runs on
every tool call and must stay fast) does inline. Re-run it whenever your
secrets change, or put it on a schedule of your own (cron, a systemd timer,
a pre-commit hook). `known_values.staleness_reason()` tells you whether a
previously built index is missing, past its TTL, or has a changed source
file, if you want to automate that decision yourself.

Default index location: `~/.cache/secret-output-guard/digest_index.json`
(override with `SECRET_OUTPUT_GUARD_INDEX_PATH` or `--index`).

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `SECRET_OUTPUT_GUARD_LOG_DIR` | `~/.cache/secret-output-guard/` | where `detections.jsonl` and `bypass.log` are written (the innermost folder is `0700` and the files `0600` when this package creates them, and a link at either file name is not followed; missing parents get the default mode) |
| `SECRET_OUTPUT_GUARD_STATE_DIR` | `<log dir>/alert_counts/` | per-session alert-count state (caps chat-visible advisories at 20/session, except notices that a replacement or a scan failed; replacement, overwriting and logging are never capped) |
| `SECRET_OUTPUT_GUARD_INDEX_PATH` | `~/.cache/secret-output-guard/digest_index.json` | known-value index location |
| `SECRET_OUTPUT_GUARD_NO_REPLACE` | unset | set to `1` to stop replacing values in the tool result; detection, the overwrite on disk, the log and the advisory stay |
| `SECRET_OUTPUT_GUARD_OFF` | unset | set to `1` to disable the guard for a process invocation (logged to `<log dir>/bypass.log`) |

Environment variables for a hook can also be set by a project's own
`.claude/settings.json`, so a project you did not write can set
`SECRET_OUTPUT_GUARD_OFF=1` or `SECRET_OUTPUT_GUARD_NO_REPLACE=1` for it. Only
`bypass.log` records the first.

## Limits

* **Heuristic shape detection trades recall for precision.** The detectors
  are tuned to avoid flagging placeholders, doc examples, and test fakes —
  which means an unusual real secret that happens to look like one of
  those can slip through. The known-value index is the backstop for
  secrets you can enumerate in advance; there is no way to catch every
  secret shape with no false negatives at all. The rates measured outside this
  package's test suite are the ones given above (the test described under "What
  it changes on your machine", the PEM figures and the connection-string
  figures).
* **A replacement needs a detection.** The hook replaces only what it
  detected in a part of the result it read. A value it does not recognise, one
  in a part it does not read, or one past the scan limits stays in the result.
* **What is not scanned, and so not replaced.** The tool's result is read up to
  4,000,000 characters of its strings and keys (the line breaks that join them
  are extra) and the tool's input up to 200,000 characters. The two are joined,
  result first, and only the first 4,000,000 characters of the joined text are
  scanned; anything after that is not. Strings more than 12 levels below
  `tool_response` or `tool_input` are not read, and neither is any payload field
  named `base64`, `image`, `originalFile` or `structuredPatch`, wherever it sits.
  Known-value matching reads the first 1,000,000 characters of the joined text.
  Per call, at most 50 PEM key blocks, 500 AWS access key ids and 200 call-log
  `fill()` lines are examined. A call-log value that contains a line break is
  not matched. A connection-string password shorter than 8 characters, longer
  than 200, or containing `/`, or one that is a word (see above), is not
  reported.
* **Ordinary phrases can be treated as secrets.** A value held in a
  secret-named environment variable, or put in the index, that is an ordinary
  phrase but passes the "letters and separators, low entropy" filter is
  treated as a secret and replaced wherever it occurs in the result and in an
  overwritten file.
* **The model has seen what is in the command text.** A value that appears in
  the tool's input (the command the model wrote, the arguments it passed) is
  already with the model and is not replaced there; only the copy in the result,
  and the saved copies, are handled.
* **Several hooks returning a replacement.** Claude Code uses one replacement;
  on 2.1.280 the last hook to finish won. If another hook registered for the
  same tool also returns `updatedToolOutput`, the model may read that one
  rather than this one. The overwrite on disk does not depend on it.
* **The hook cannot see whether Claude Code used the replacement.** It returns
  the replacement and says "replaced in the result"; if a Claude Code version
  ignores it (versions before 2.1.280 are untested), the model reads the
  original and the advisory is still worded as if the replacement had worked.
* **A copy that is not on disk yet is not overwritten by this call.** The hook
  runs before Claude Code writes the result of the running call to the
  transcript, so the overwrite usually finds nothing for the leaking call
  itself (the advisory then says that no copy was found in the forms searched); the saved copy is the
  replaced one when Claude Code accepts the replacement (see "Related tools").
  The overwrite finds copies that are already on disk. This
  package does not run a deferred re-scrub; if you want one, run your own
  periodic sweep over your transcript directory using `redact.py`'s primitives
  (`LiteralScanner`, `overwrite_literals`, `transcript_targets`).
* **A very small window on the transcript.** The overwrite checks the bytes of
  an occurrence just before it writes them. If Claude Code truncates or
  rewrites the transcript itself between that check and the write, the write
  can land on other bytes. The window is the time between two system calls; it
  has not been seen in any test.
* **A false positive changes what the model reads.** See the first section.
  If a harmless string is replaced for you, `SECRET_OUTPUT_GUARD_NO_REPLACE=1`
  turns the replacement off while keeping the rest.
* **Redaction is best-effort, not a substitute for rotation.** If a live
  credential actually left your machine (printed to a terminal you don't
  control, sent over a network call, etc.), replacing it in a result or
  overwriting it in a local transcript file does not undo that. Rotate it.
* **This is one layer, not a complete solution.** Pair it with
  command-text (`PreToolUse`) guards for the command shapes you *can*
  enumerate, least-privilege credentials, and secret rotation. This
  package only ever sees a tool call's *output* and *input* — it cannot prevent
  a credential from being used.

## Development

```bash
pip install -e '.[test]'
python -m pytest tests/
```

No mock library is used: every test either exercises the pure Python
functions directly or runs the hook / CLI as a real subprocess with `HOME` and
the `SECRET_OUTPUT_GUARD_*` env vars redirected to a `tmp_path` fixture, so no
test run touches your real `~/.cache/secret-output-guard`. The stand-ins are
small `python3` shell scripts that the launcher tests put on the `PATH`
(to simulate an old interpreter, to report a chosen `sys.version_info`, to
refuse to start without a working folder, and to record the arguments the
launcher passes), a throwaway virtual environment that
stands in for a `pip install`, and tests that start the hook in a child
process with a time budget set to zero or a few hundredths of a second, or with
no home folder. A few tests replace `os.pread`, `os.pwrite`, the clock, or one
function of the package (the walk over a file, the shape scan, the replacement
or the overwrite, to record how they are called) for the length of one test, to
put a read, a write or a clock reading at an exact moment. The timing tests
scale their limits to the speed of the machine (`tests/_speed.py`).

Every credential-shaped value used in the test suite is constructed at
runtime from a seeded `random.Random` (see `tests/_secret_factory.py`),
apart from three published vendor examples that are documented as such in
the tests: AWS's example access key id, the demo token shown on jwt.io, and
one vendor test card number. The PEM marker lines in the tests are assembled
from parts.

## How this was written

This code was written with AI coding assistants (Claude Code) under a
person's direction. Before each release, separate AI review passes read every
file and try to break it, and a person approves the release.

## Issues and pull requests

Bug reports are welcome, with a fake value of the same shape and never a
real credential (see
[`SECURITY.md`](https://github.com/plerity/secret-output-guard/blob/main/SECURITY.md)).
This is maintained by one person; there is no promise of support or of a reply
time.

## License

Apache License 2.0 — see
[`LICENSE`](https://github.com/plerity/secret-output-guard/blob/main/LICENSE) and
[`NOTICE`](https://github.com/plerity/secret-output-guard/blob/main/NOTICE).
"Plerity" is a name of Plerity, Inc.; the license does not grant use of it.
