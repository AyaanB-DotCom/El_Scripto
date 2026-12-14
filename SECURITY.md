# Security

## Threat model

El_Scripto reads hostile data. Assume a repository is crafted to execute code in, crash, stall, blind or mislead
the scanner or the analyst. The target directory, the files in it and any report being compared are untrusted.
The El_Scripto directory, the Python installation and imported intelligence files are trusted.

## Controls

| Threat | Control |
|---|---|
| Target code execution | Source is parsed, never imported, run or installed. No `pickle`, `eval` or YAML loading of target data |
| Module hijacking | The parser process runs with `python -I` from the tool directory, so a planted `json.py` or `sitecustomize.py` is not on its path |
| Parser crash or hang | Separate worker, per-file timeout, restart on failure; the file is reported as `failed` |
| Resource exhaustion | Caps on size, count, depth, findings, archive members and expansion ([values](docs/ARCHITECTURE.md#limits)) |
| Path traversal and links | Symlinks and reparse points are not followed; only regular files are read; archives are never extracted to disk |
| Terminal and report injection | Control, bidi and format characters escaped; HTML escaped, script-free, with a restrictive CSP; JSON is ASCII |
| Secret leakage | Recognized token, key, webhook and URL-credential formats are redacted from evidence and destinations |
| Hostile configuration | No rules, configuration or intelligence are loaded from the target |
| Network | No networking code; URLs found in targets are never contacted |
| Report write redirection | `--output` is refused if it is a symlink or any part of its path resolves into the target |

## Boundaries and limitations

- Detection can be evaded. See the [limitations](README.md#limitations).
- The worker provides **robustness, not sandboxing**. It runs with your privileges. A memory-corruption flaw in
  CPython or a bundled C library would not be contained. Use a disposable VM without network access for
  high-risk samples.
- Only the worker runs isolated. The parent inherits your environment; launch with `python3 -E -s` if `PYTHON*`
  variables are not under your control.
- Memory limits use `RLIMIT_AS`: effective on Linux, unreliable on macOS, absent on Windows.
- A tree modified during a scan can race path checks (`O_NOFOLLOW` covers only the last path component). Scan a
  static copy.
- Redaction is pattern-based and misses unfamiliar secret formats. Reports contain code excerpts and URLs from
  the target; treat them as sensitive and untrusted.
- When the target is a single file, only that file counts as the target for the `--output` check.
- A target passed directly as a symlink is resolved and scanned, since you named it.
- `intel import` trusts the file you choose. SQLite input is opened read-only with a work limit.

## Reporting a vulnerability

Security bugs include executing target content, reading or writing outside intended paths, hanging the scanner,
or emitting unescaped control characters. A missed detection is an ordinary bug.

No dedicated security contact is configured. If the hosting platform offers private vulnerability reporting, use
it; otherwise open an issue asking for a private channel, without exploit details. Include a minimal **inert**
reproduction, never live malware.
