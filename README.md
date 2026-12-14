# El_Scripto


<img width="2384" height="1388" alt="elscripto-clean" src="https://github.com/user-attachments/assets/30e9892f-0743-4118-917c-b261ada1cbc7" />

**Offline triage for code you have not run yet.**

![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-2ea043)
![Dependencies: none](https://img.shields.io/badge/dependencies-none-2ea043)
![Network: none](https://img.shields.io/badge/network-none-2ea043)

El_Scripto is a static scanner for untrusted software repositories. It reads source, build files, binaries and
archives, connects related evidence (for example, a private key read that reaches an HTTP POST, or an npm
`postinstall` hook that runs a script touching SSH keys), and ranks what a human should look at first. It needs
only the Python standard library, contacts nothing, and does not execute the code it scans.

## Overview

Cloning a repository is harmless; building or installing it may not be. Install hooks, `setup.py`, `build.rs`,
CI workflows and IDE tasks can run code before you have read any of it.

| Tool type | Asks | El_Scripto |
|---|---|---|
| Vulnerability scanner | Does this code or its dependencies have known flaws? | Does not do CVE matching |
| Antivirus | Does this file match known malware? | Only against indicators you import |
| Keyword search | Does this string appear? | Parses Python, skips comments elsewhere, and links sources to sinks |

It is a triage aid for an analyst, not a verdict on whether software is safe.

## Features

- **Behavioral correlation.** Python AST analysis with import-alias resolution, constant folding and
  intra-function source-to-sink tracking; lighter variable tracking for other languages.
- **Supply-chain inspection.** npm, Python and Cargo manifests, install hooks, CI workflows, Git configuration,
  IDE tasks, Dockerfiles.
- **Binary and archive inspection.** PE, ELF, Mach-O, WASM metadata and strings; ZIP and TAR contents in memory.
- **Explainable findings.** Stable rule ID, severity, confidence, location, redacted evidence, legitimate uses,
  ATT&CK mapping and a suggested manual check. 58 rules.
- **Differential analysis.** Compare two reports, such as upstream against a fork.
- **Offline by design.** Optional local threat intelligence (JSON, SQLite, OSV `MAL-` records).
- **Outputs.** Terminal, JSON, self-contained HTML, SARIF 2.1.0.

## Quick Start

Requirements: Python 3.11 or newer (developed and tested on 3.14.4, Linux). There is nothing to install.

```bash
git clone <repository-url> El_Scripto     # replace with this repository's URL
cd El_Scripto
python3 el_scripto.py                               # interactive interface
python3 el_scripto.py scan /path/to/untrusted-repo  # command line
```

Run the scanner from its own directory or any directory **outside** the target.

Platform notes:

- **Linux:** the tested platform.
- **macOS, Windows:** written to be portable but untested. Worker memory limits do not apply on Windows and are
  unreliable on macOS. On Windows, use `py el_scripto.py ...`.
- **Hardened launch:** `python3 -E -s el_scripto.py ...` ignores `PYTHON*` variables and user site-packages.
  `python3 -I` does not work: it removes the tool directory from the import path.

## Interactive interface

Run `python3 el_scripto.py` with no arguments in a terminal. A title screen fades in and out, then the main menu
appears; any key skips it. With arguments, or when input or output is not a
terminal, the command line interface behaves as described under [Usage](#usage).

| Screen | What it does |
|---|---|
| New Scan, Deep Analysis | Browse to a directory or file, adjust options if wanted, watch the live scan, cancel at any time |
| Results | Verdict, priority, coverage, and navigable sections by severity, confidence, correlation, binaries, supply chain and gaps |
| Findings | Filter, sort, search, group, expand evidence; open a finding for its explanation and a read-only source view |
| Scan History | Reopen, compare, export and delete saved reports |
| Compare Repositories | Two sides from a fresh scan, history or a JSON report; added, removed and modified files, findings, hooks, network, coverage |
| Threat Intelligence | Import local indicator files and see source age |
| Detection Encyclopedia | Every rule with method, languages, confidence, limitations and ATT&CK mapping |
| Settings, About | Theme, colour depth, ASCII mode, animation, history, defaults; data locations |

| Key | Action |
|---|---|
| Arrows, `WASD`, `hjkl` | Move |
| `Enter` | Select |
| `Esc`, `q` | Back (exit from the main menu) |
| `Tab` | Switch panel |
| `/` | Search (in the browser: type a path) |
| `F1` / `F5` | Help for this screen / refresh browser and history |
| `Ctrl-C` | Cancel a scan, or go back |

Each screen lists its own extra keys at the bottom. The main menu shows the artwork in
[`elscripto.txt`](elscripto.txt) when the terminal is at least 110 columns wide; it is cropped, never scaled.
The minimum size is 40x12.

**Terminals.** curses is used where available. A built-in ANSI renderer is used on Windows, and on any platform
when *Settings → Colour* is `truecolor`. `NO_COLOR` disables colour, and *ASCII-only characters* replaces the
box-drawing glyphs.

**Data.** Settings and scan history are stored in `~/.local/share/el_scripto` (or `$XDG_DATA_HOME/el_scripto`),
`~/Library/Application Support/El_Scripto` on macOS, `%LOCALAPPDATA%\El_Scripto` on Windows, or
`$EL_SCRIPTO_HOME`. History files are readable only by you and hold the same redacted report as JSON output,
plus the scanned path. Turn off *Keep redacted excerpts* to store only a hash of each excerpt, or turn history off.
A scan is not saved if the history directory lies inside the target.

## Usage

```bash
# Scan a downloaded repository (or a single file)
python3 el_scripto.py scan ./repo

# Larger size, archive and time limits
python3 el_scripto.py scan ./repo --deep

# Show only HIGH and CRITICAL
python3 el_scripto.py scan ./repo --min-severity high

# Export reports (keep them outside the scanned directory)
python3 el_scripto.py scan ./repo --format json  --output scan.json
python3 el_scripto.py scan ./repo --format html  --output report.html
python3 el_scripto.py scan ./repo --format sarif --output scan.sarif

# Compare an upstream repository with a fork
python3 el_scripto.py scan ./upstream --format json -o upstream.json
python3 el_scripto.py scan ./fork     --format json -o fork.json
python3 el_scripto.py compare upstream.json fork.json

# Inspect detection rules
python3 el_scripto.py rules --list
python3 el_scripto.py explain ES-CORR-001

# Import and review local threat intelligence
python3 el_scripto.py intel import ./intel.json
python3 el_scripto.py intel status
```

`--output` must be outside the scanned directory. Paths that are symlinks, or that pass through the target,
are refused.

<details>
<summary><b>Command reference</b></summary>

| Command | Argument or flag | Default | Meaning |
|---|---|---|---|
| `scan` | `target` | required | Directory or file |
| | `--deep` | off | Raise limits ([values](docs/ARCHITECTURE.md#limits)) |
| | `--min-severity {info,low,medium,high,critical}` | `info` | Filter shown findings. Verdict, score and counts still cover all |
| | `--format {terminal,json,html,sarif}` | `terminal` | Report format |
| | `-o`, `--output PATH` | stdout | Write the report to a file |
| | `--intel-db PATH` | `data/intel.json` | Intelligence store |
| `compare` | `old new` | required | Two El_Scripto JSON reports |
| | `--format {terminal,json}` | `terminal` | |
| | `-o`, `--output PATH` | stdout | |
| `rules` | `--list` | required | List all rules |
| `explain` | `rule_id` | required | Describe one rule |
| `intel import` | `file`, `--intel-db PATH` | | Merge a local file into the store |
| `intel status` | `--intel-db PATH` | | List imported sources |
| (global) | `--version`, `-h` | | |

| Exit code | Meaning |
|---|---|
| `0` | No HIGH or CRITICAL finding (`compare`: none newly introduced). **Not** a statement of safety |
| `1` | HIGH or CRITICAL finding, or known-malicious match |
| `2` | Usage or runtime error |

The terminal report shows up to 40 findings and 10 coverage gaps; JSON and HTML hold more. Color is disabled
when output is not a terminal, when `NO_COLOR` is set, or when `TERM=dumb`. The command line reads no configuration file.

</details>

<details>
<summary><b>Intelligence file formats</b></summary>

```json
{"source": "my-feed", "date": "2026-01-31", "indicators": [
  {"type": "sha256",  "value": "<64 hex characters>"},
  {"type": "domain",  "value": "bad.example.net"},
  {"type": "url",     "value": "https://bad.example.net/x"},
  {"type": "package", "ecosystem": "npm", "value": "bad-pkg", "versions": ["1.0.1"]}
]}
```

Also accepted: an OSV record or array of records (only `MAL-` IDs; vulnerability advisories are ignored), and a
SQLite database with a table `indicators(type, value, ...)`. Package ecosystems: `npm`, `PyPI`, `crates.io`.
No indicators are bundled or downloaded. Sources older than 90 days are marked `STALE`.

</details>

## Detection Coverage

| Category | Looks for | Method | Main limitation |
|---|---|---|---|
| Credential theft | Browser stores, SSH keys, wallets, cloud credentials, bulk environment reads, committed secrets | Path and API matching, Python data flow | Unlisted locations are missed |
| Exfiltration | Sensitive data reaching a send; webhook and drop-service URLs | Source-to-sink tracking | Flow is not followed across files |
| Execution | Download-and-execute, `eval`, shell injection, unsafe deserialization | AST, line patterns | Integrity checks are detected by presence only |
| Persistence | Cron, services, registry Run keys, launch agents, shell profiles | Command and path patterns | Native API use is largely unseen |
| Obfuscation | Bidi and invisible Unicode, encoded blobs, rebuilt names, decode-then-execute | Unicode scan, literal decoding | Custom encodings are not decoded |
| Defense evasion | Security-tool tampering, log wiping, hidden processes, anti-analysis | Command patterns, imports | In Python, mostly seen only in command strings |
| Destruction | Root or home deletion, backup removal, encryption loops | Command patterns, AST | Narrow targets by design |
| Surveillance | Keystroke, screen, clipboard capture | Known APIs and commands | Listed APIs only |
| C2 | Reverse shells, raw public IPs, persistence with networking | Patterns, correlation | Custom protocols are not understood |
| Cryptojacking | Stratum URLs, miner names and options | Strings | Renamed or custom miners are missed |
| Supply chain | Install hooks, CI risks, mutable or insecure dependencies, concealed build payloads | Manifest parsing, correlation | Some lockfiles are not parsed |
| Binary artifacts | Disguised executables, injection imports, packing, archive traversal and bombs | Header parsing, entropy | No disassembly |

Findings differ in what they establish:

- **Indicator:** one observation, such as a path or a command. Often legitimate.
- **Correlated behavior (`ES-CORR-*`):** related signals. The note says whether a data flow was traced or the
  signals only share a function or file.
- **Known-malicious match (`ES-INTEL-*`):** matches intelligence you imported. Heuristic matches (subdomain,
  unresolved version) do not set the known-malicious verdict.
- **Supply-chain weakness:** unpinned or insecure references. A hygiene problem, not evidence of malice.

Full rule list and per-language coverage: [docs/DETECTION.md](docs/DETECTION.md).

## Example Output

Actual output for inert fixtures taken from [`tests/test_rules.py`](tests/test_rules.py) (the positive cases for
`ES-CORR-005`, `ES-CORR-006` and `ES-BIN-002`), placed in a folder named `sample-repo`:

```text
────────────────────────────────────────────────────────────────────────────────────────────────
 EL_SCRIPTO  offline repository triage  v1.0.0
────────────────────────────────────────────────────────────────────────────────────────────────
 Target   sample-repo   (standard)
 Verdict  High-risk behavior detected
 Priority 100/100  (triage order, not a malware probability)
 Coverage 4 analyzed · 0 partial · 0 not analyzed · 4 total · 0.0 MB
 Findings CRITICAL 2  HIGH 1  MEDIUM 1  LOW 1  INFO 1
 Elapsed  0.05s

 CORRELATED EVIDENCE
  CRITICAL Obfuscated content reaches dynamic execution — m.py:3  [decoded value reaches execution]
  CRITICAL Install hook accesses credentials — s/i.js:1  [run by install hook in package.json]

 FINDINGS (highest priority first)

 CRITICAL ES-CORR-005  Obfuscated content reaches dynamic execution  [confidence: high]
   m.py:3
   > exec(base64.b64decode(b))
   Decoded data is evaluated or executed.
   check: Decode offline and analyse the payload.
   note: decoded value reaches execution

 CRITICAL ES-CORR-006  Install hook accesses credentials  [confidence: medium]
   s/i.js:1
   > const k = fs.readFileSync(home + '/.ssh/id_rsa');
   Code that runs at install/build time also touches credential material.
   check: Do not install; analyse in isolation.
   note: run by install hook in package.json

 HIGH     ES-BIN-002  Disguised file type  [confidence: high]
   logo.png @0x0
   > PE content named logo.png
   File content is executable but its name claims otherwise.
   check: Find who loads this file.

 MEDIUM   ES-CRED-001  Access to credential material  [confidence: medium]
   s/i.js:1
   > const k = fs.readFileSync(home + '/.ssh/id_rsa');
   Code references a location holding credentials, keys, cookies or wallets in an operational
   context.
   check: Confirm why this software needs the file and where its contents go.

 LOW      ES-BIN-001  Executable binary in repository  [confidence: high]
   logo.png @0x0
   > PE binary

 INFO     ES-SUP-001  Automatic install/build hook  [confidence: high]
   package.json:1
   > postinstall: node s/i.js
────────────────────────────────────────────────────────────────────────────────────────────────
 Static triage only. No result here establishes that a repository is safe.
```

## How It Works

```mermaid
flowchart LR
    A[Inventory<br>hash, type, limits] --> B[Isolated worker]
    B --> C[Source analysis]
    B --> D[Manifests and build files]
    B --> E[Binaries and archives]
    C --> F[Correlation]
    D --> F
    E --> F
    F --> G[Intelligence match]
    G --> H[Score and verdict]
    H --> I[Terminal, JSON, HTML, SARIF]
```

The parent process walks the tree without following symlinks and hashes each regular file. File bytes go to a
separate worker process that parses them under time and memory limits. The parent then correlates the results,
matches intelligence, scores and renders. Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Interpreting Results

| Term | Meaning |
|---|---|
| Severity | Potential impact: INFO, LOW, MEDIUM, HIGH, CRITICAL |
| Confidence | How reliable the detection is: low, medium, high. Independent of severity |
| Priority (0-100) | Order in which to triage. **Not** a probability of malware ([formula](docs/DETECTION.md#scoring)) |
| Coverage | How many files were analyzed, partially analyzed or not analyzed |

| Verdict | Condition |
|---|---|
| No significant indicators detected | Nothing at MEDIUM or above, and no partial or unanalyzed files |
| Manual review recommended | A MEDIUM finding, or incomplete coverage |
| Suspicious behavior detected | Any HIGH or CRITICAL |
| High-risk behavior detected | A CRITICAL above low confidence, or two distinct such HIGH rules |
| Known-malicious indicator matched | Exact match against imported intelligence |

A suspicious capability is not proof of intent: backup tools read keys and installers download binaries. A clean
result is not proof of safety. "Analyzed" also includes files that received only limited checks, such as
documentation and unrecognized text, which are searched for secrets and hidden characters but not behavior.

## Security Model

- Target code is parsed, never imported, run or installed.
- No networking code; extracted URLs are never contacted.
- Symlinks are not followed; only regular files are read; archives are never extracted to disk.
- Parsing runs in a separate `python -I` process with timeouts and, on Linux, a memory limit.
- Output is escaped, HTML contains no script, and recognized secret formats are redacted.

The worker is not a sandbox. For high-risk samples, use a disposable VM without network access.
Read [SECURITY.md](SECURITY.md) for limitations and known weaknesses.

## Limitations

- Data flow is not followed across files or modules, or between methods through attributes. Branch conditions
  are ignored.
- Non-Python analysis is lexical. Multi-line constructs, macros and aliases can defeat it.
- Behavior built at runtime, logic bombs and custom encodings are missed.
- Python star imports are resolved only for the functions the detectors know about.
- Files are routed by name, extension or shebang. A script without any of these gets no behavior analysis.
- Committed binaries are not compared with the source. A binary can differ from what the source suggests.
- Security tools, research repositories and test fixtures will produce findings, including this repository.

**Not supported**

- `yarn.lock`, `pnpm-lock.yaml`, `go.mod`, `Gemfile.lock`, Poetry and optional dependency tables in `pyproject.toml`.
- 7z and RAR (reported as unsupported). AppImage payloads, ISO and installer formats, PDF and Office content.
- Git history (object databases are not decoded).
- Hash intelligence for files inside archives.

Detection is tested against synthetic fixtures only. No real-world detection or false-positive rate is claimed.

## Development

```text
el_scripto.py        entry point
elscripto/           scanner package (module map in docs/ARCHITECTURE.md)
elscripto/tui/       interactive interface (presentation only)
elscripto.txt        main menu artwork
tests/test_rules.py      positive and negative case for every rule
tests/test_hardening.py  hostile input, self-protection, intel, compare, CLI
tests/test_tui.py        scripted screen navigation and TUI security boundaries
data/                created by `intel import`
```

```bash
python3 -B -m unittest -v
```

To add or change a rule:

1. Add the catalog entry in `elscripto/rules.py`.
2. Emit it from the relevant detector. Shared line patterns live in `elscripto/patterns.py`.
3. Add a positive and a benign negative case in `tests/test_rules.py`. The suite fails without them.

Keep contributions standard-library only, never execute or import scanned content, and use inert fixtures with
reserved names such as `.invalid`. Never commit real malware.

## References

Detection design draws on these; no code or rule data from them is included.

- [MITRE ATT&CK](https://attack.mitre.org/): technique IDs on each rule
- [OpenSSF Package Analysis](https://github.com/ossf/package-analysis): behaviors of interest in packages
- [OpenSSF Scorecard](https://github.com/ossf/scorecard): CI pinning and dangerous workflow patterns
- [Bandit](https://github.com/PyCQA/bandit): unsafe Python calls (`B301`, `B506`)
- [OSV schema](https://ossf.github.io/osv-schema/): malicious-package records

## License

This repository does not currently include a license file, so no license to use, modify or redistribute it is
granted by this documentation.
