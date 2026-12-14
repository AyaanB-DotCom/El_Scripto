# Architecture

## Execution flow

1. `el_scripto.py` checks the Python version and calls `cli.main`.
2. `cli` parses arguments, loads the intelligence store and calls `engine.scan`.
3. `inventory.walk` yields files in sorted order. Links, special files and limit breaches are recorded, not read.
4. `inventory.read_file` hashes each file and returns its bytes if within the analysis limit.
5. `pool.Worker` sends the bytes to `worker.py` over a length-prefixed pipe and receives JSON.
6. `analyze.analyze` detects the type from magic bytes and dispatches to the detectors.
7. `engine` identifies concealed resources named by build files, then calls `correlate`, `match_intel`,
   `dedupe`, `score` and `verdict`.
8. `report` renders the result.

The worker never opens files in the target. It only sees the bytes it is sent.

## Modules

| Module | Responsibility |
|---|---|
| `cli` | Arguments, exit codes, output |
| `engine` | Orchestration and report assembly |
| `inventory` | Safe traversal, hashing |
| `pool`, `worker` | Process isolation and timeouts |
| `analyze` | Type dispatch, hidden-Unicode checks, archive recursion |
| `pyscan` | Python AST analysis |
| `lexscan` | Comment-aware analysis for other languages |
| `supply` | Manifests, CI, Git and IDE configuration |
| `binary` | PE, ELF, Mach-O, WASM, ZIP, TAR, compressed streams |
| `context`, `patterns`, `rules`, `model` | Finding collection, shared patterns, catalog, types and redaction |
| `correlate` | Correlation, deduplication, scoring, verdict |
| `intel`, `compare`, `report` | Intelligence, differential analysis, rendering |

`elscripto/tui/` is presentation only: `term.py` (curses and ANSI backends), `ui.py` (theme, canvas, widgets),
`screens.py` and `results.py` (screens), `store.py` (settings, history, loading reports and source for display).
It calls `scan`, `compare` and `intel` directly. `scan` accepts an `observer(stage, path, files, findings)` for
live progress and a `cancel` event that stops the worker; neither changes the report. All text reaches the screen
through `Canvas.put`, which escapes control and bidirectional characters.

## Source analysis

**Python (`pyscan`).** Statements are walked in source order. Each value carries an optional constant string and
a set of taint labels (sensitive, downloaded, decoded, sensitive path, environment, socket, file handle).
Imports are resolved to qualified names (for star imports, only the names detectors use), string concatenation and joins are folded, and literal base64 or hex
payloads are decoded (bounded) for inspection. A function's return taint is visible to callers defined later.
Unparseable source falls back to lexical analysis and is marked partial. Gaps are listed in the
[README](../README.md#limitations).

**Other languages (`lexscan`).** Comments are blanked while string literals and line numbers are preserved,
continuation lines are joined, and each line is matched against source, send, execute and decode patterns.
Simple assignments propagate labels to variable names; downloaded output paths are tracked to later execution.
This is not parsing.

## Binaries and archives

| Format | Extracted |
|---|---|
| PE | Architecture, sections and entropy, import names, signature presence |
| ELF | Architecture, type, sections, `.dynsym` names, AppImage marker |
| Mach-O | Architecture, segments, linked libraries, code-signature presence |
| WASM | Section IDs |
| ZIP, JAR | Members, encryption flag, JAR signature files |
| TAR, gzip, bzip2, xz | Members and links, streamed |

Printable ASCII and UTF-16LE strings are matched against the command patterns. Such hits are capped at MEDIUM
severity with low confidence, because a string is not a behavior. Archive members are analyzed recursively in
memory and reported as `outer.zip!member`. They are not listed separately in the inventory.

## Limits

| Limit | Standard | `--deep` |
|---|---|---|
| Bytes analyzed per file (larger files are hashed only) | 5 MB | 40 MB |
| Time per file | 10 s | 60 s |
| Total runtime (checked between files) | 900 s | 3600 s |
| Archive nesting | 2 | 4 |
| Archive members per top-level file | 2,000 | 20,000 |
| Uncompressed bytes per top-level archive | 100 MB | 500 MB |
| Compression ratio (ZIP members and single streams over 1 MB) | 100:1 | 100:1 |
| Worker address space (Linux) | 1.5 GB | 3 GB |

Both modes: 100,000 files, directory depth 64, hashing up to 2 GB per file, 20,000 findings per report, and 5
findings per rule per file (later ones are counted on the fifth).

## Report data

JSON contains `verdict`, `score`, `score_breakdown`, `counts`, `coverage`, `findings`, `files` (path, size,
SHA-256, type, executable bit, coverage, metadata), `destinations`, `dependencies`, `install_files`,
`intelligence` and `run.elapsed_seconds`. Apart from `run`, scanning the same tree with the same settings gives
the same report, barring timeouts.

`compare` reports added, removed and changed files, new binaries, changed install files, dependencies,
destinations, new and resolved findings, and coverage changes. Findings are matched on rule, path and evidence,
not line number.
