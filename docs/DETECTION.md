# Detection

## Where rules apply

| Input | Behavior analysis |
|---|---|
| `.py`, `.pyw`, Python shebang | AST data flow. Shell-command patterns apply to strings passed to `exec`/`eval`/process calls and to decoded literals |
| JS/TS, C/C++, C#, Java, Kotlin, Go, Rust, Swift, Objective-C, PHP, Ruby, Perl, Lua, shell, PowerShell, batch, YAML, CMake, Make, Dockerfile, HTML | Line patterns and lexical variable tracking |
| npm scripts, MSBuild and Maven exec lines | Command patterns |
| PE, ELF, Mach-O, WASM, unknown binary | Imports and strings |
| JSON, TOML, XML, INI | Manifest checks and URL collection |
| Documentation (`.md`, `.rst`, `.txt`, `.adoc`) and unrecognized text | Secret search; hidden Unicode for non-documentation. No behavior analysis |

`ES-EXEC-003`, `ES-EXEC-004` and name reconstruction (`ES-OBF-003`) are Python-specific; other languages get only
character-code reconstruction checks for `ES-OBF-003`. In Python, evasion and destruction commands are seen
mainly inside command strings.

## Correlation

| Rule | Requires |
|---|---|
| `ES-CORR-001` | A sensitive value reaching a send: traced variable or same statement |
| `ES-CORR-002` | Sensitive access and send in one Python function, or one non-Python file; no traced flow |
| `ES-CORR-003` | Downloaded or received data, or a downloaded file, reaching execution. MEDIUM if a hash or signature check is present |
| `ES-CORR-004` | Persistence and networking in one file |
| `ES-CORR-005` | Decoded data reaching execution |
| `ES-CORR-006` | Credential access in a build/install file, or in a script named by an npm lifecycle hook |
| `ES-CORR-007` | Download or send plus execution in such a file, with no integrity check |
| `ES-CORR-008` | An updater-named file that downloads and executes without verification |
| `ES-CORR-009` | A build file that can execute and names a disguised, hidden or test-directory binary |

Unrelated files are never combined. The `ES-CORR-009` name match is textual, and integrity checks are detected by
presence, not correctness.

Build/install files: `setup.py`, `build.rs`, `Makefile`, `CMakeLists.txt`, `configure`, `configure.ac`, Gradle
build and settings files, `*.pth`, `*.targets`, `*.nsi`, and `install`, `preinstall`, `postinstall` or
`installer` scripts.

## Scoring

Each distinct rule contributes once, using its strongest instance:

```text
points = severity weight x confidence factor
score  = min(100, round(sum of points))
```

| INFO | LOW | MEDIUM | HIGH | CRITICAL |
|---|---|---|---|---|
| 0 | 3 | 10 | 30 | 60 |

Confidence factors: low 0.5, medium 0.75, high 1.0. JSON includes `score_breakdown`. Verdict conditions are in the
[README](../README.md#interpreting-results).

## Rules

Severity and confidence are defaults; context can raise or lower them.
`python3 el_scripto.py explain RULE-ID` gives the explanation, legitimate uses and suggested check.

<details>
<summary><b>Credential theft</b> (3)</summary>

| Rule | Severity | Confidence | Title | ATT&CK |
|---|---|---|---|---|
| `ES-CRED-001` | MEDIUM | medium | Access to credential material | T1552.001, T1555.003 |
| `ES-CRED-002` | LOW | medium | Bulk environment harvesting | T1552 |
| `ES-CRED-003` | LOW | medium | Hard-coded secret in repository | T1552.001 |

</details>

<details>
<summary><b>Exfiltration</b> (3)</summary>

| Rule | Severity | Confidence | Title | ATT&CK |
|---|---|---|---|---|
| `ES-EXFIL-001` | MEDIUM | medium | Webhook or drop-service endpoint | T1567.004 |
| `ES-CORR-001` | CRITICAL | high | Sensitive data flows to network transmission | T1041, T1567 |
| `ES-CORR-002` | HIGH | low | Sensitive access alongside network transmission | T1041 |

</details>

<details>
<summary><b>Execution</b> (5)</summary>

| Rule | Severity | Confidence | Title | ATT&CK |
|---|---|---|---|---|
| `ES-EXEC-001` | HIGH | high | Download-and-execute chain | T1059, T1105 |
| `ES-EXEC-002` | LOW | medium | Dynamic code evaluation | T1059 |
| `ES-EXEC-003` | LOW | medium | Shell invocation with dynamic input | T1059.004 |
| `ES-EXEC-004` | LOW | medium | Unsafe deserialization | T1059.006 |
| `ES-CORR-003` | CRITICAL | high | Remote content reaches execution | T1105, T1059 |

</details>

<details>
<summary><b>Persistence</b> (1)</summary>

| Rule | Severity | Confidence | Title | ATT&CK |
|---|---|---|---|---|
| `ES-PERS-001` | MEDIUM | medium | Persistence mechanism | T1053, T1543, T1547, T1546.004 |

</details>

<details>
<summary><b>Obfuscation</b> (5)</summary>

| Rule | Severity | Confidence | Title | ATT&CK |
|---|---|---|---|---|
| `ES-OBF-001` | MEDIUM | high | Hidden or bidirectional Unicode | T1036.002 |
| `ES-OBF-002` | LOW | low | Large encoded blob | T1027 |
| `ES-OBF-003` | LOW | medium | String reconstruction | T1027 |
| `ES-OBF-004` | MEDIUM | medium | Encoded command or URL | T1027, T1140 |
| `ES-CORR-005` | CRITICAL | high | Obfuscated content reaches dynamic execution | T1027, T1140, T1059 |

</details>

<details>
<summary><b>Defense evasion</b> (5)</summary>

| Rule | Severity | Confidence | Title | ATT&CK |
|---|---|---|---|---|
| `ES-EVADE-001` | HIGH | high | Security software tampering | T1562.001, T1562.004 |
| `ES-EVADE-002` | MEDIUM | medium | Log or history removal | T1070 |
| `ES-EVADE-003` | LOW | medium | Concealed execution | T1564.003 |
| `ES-EVADE-004` | LOW | low | Anti-analysis check | T1497, T1622 |
| `ES-FS-001` | LOW | high | Symlink escapes the repository | T1036 |

</details>

<details>
<summary><b>Destruction</b> (3)</summary>

| Rule | Severity | Confidence | Title | ATT&CK |
|---|---|---|---|---|
| `ES-DEST-001` | HIGH | medium | Destructive filesystem operation | T1485, T1561 |
| `ES-DEST-002` | CRITICAL | high | Backup or recovery interference | T1490 |
| `ES-DEST-003` | MEDIUM | low | Bulk file encryption pattern | T1486 |

</details>

<details>
<summary><b>Surveillance</b> (3)</summary>

| Rule | Severity | Confidence | Title | ATT&CK |
|---|---|---|---|---|
| `ES-SURV-001` | MEDIUM | medium | Keystroke capture | T1056.001 |
| `ES-SURV-002` | LOW | medium | Screen capture | T1113 |
| `ES-SURV-003` | LOW | medium | Clipboard access | T1115 |

</details>

<details>
<summary><b>C2</b> (3)</summary>

| Rule | Severity | Confidence | Title | ATT&CK |
|---|---|---|---|---|
| `ES-C2-001` | HIGH | high | Reverse or bind shell | T1059, T1095 |
| `ES-C2-002` | LOW | low | Hard-coded public IP destination | T1071 |
| `ES-CORR-004` | HIGH | low | Persistence with external communication | T1547, T1071 |

</details>

<details>
<summary><b>Cryptojacking</b> (1)</summary>

| Rule | Severity | Confidence | Title | ATT&CK |
|---|---|---|---|---|
| `ES-MINE-001` | MEDIUM | medium | Cryptocurrency mining indicator | T1496 |

</details>

<details>
<summary><b>Supply chain</b> (15)</summary>

| Rule | Severity | Confidence | Title | ATT&CK |
|---|---|---|---|---|
| `ES-SUP-001` | INFO | high | Automatic install/build hook | T1195.001 |
| `ES-SUP-002` | HIGH | medium | Install hook performs network or shell actions | T1195.002, T1059 |
| `ES-SUP-003` | MEDIUM | high | Insecure transport or disabled verification | T1195 |
| `ES-SUP-004` | LOW | high | Mutable dependency reference | T1195.001 |
| `ES-SUP-005` | LOW | high | Non-default package registry | T1195.001 |
| `ES-SUP-006` | MEDIUM | medium | Active behaviour at build or interpreter start | T1546, T1195.001 |
| `ES-SUP-007` | LOW | high | Unpinned third-party CI action | T1195.002 |
| `ES-SUP-008` | HIGH | medium | Privileged workflow checks out untrusted code | T1195.002 |
| `ES-SUP-009` | MEDIUM | medium | Git configuration or hook executes commands | T1546 |
| `ES-SUP-010` | HIGH | high | IDE task runs on folder open | T1204.002 |
| `ES-SUP-011` | MEDIUM | medium | Unverified download in build or installer | T1105 |
| `ES-CORR-006` | CRITICAL | medium | Install hook accesses credentials | T1195.002, T1552 |
| `ES-CORR-007` | HIGH | medium | Install hook downloads and executes | T1195.002, T1105 |
| `ES-CORR-008` | HIGH | medium | Updater executes unverified download | T1195.002 |
| `ES-CORR-009` | HIGH | medium | Concealed resource used at build time | T1027.009, T1195.002 |

</details>

<details>
<summary><b>Binary artifacts</b> (8)</summary>

| Rule | Severity | Confidence | Title | ATT&CK |
|---|---|---|---|---|
| `ES-BIN-001` | LOW | high | Executable binary in repository | T1204.002 |
| `ES-BIN-002` | HIGH | high | Disguised file type | T1036.008 |
| `ES-BIN-003` | HIGH | medium | Process-injection imports | T1055 |
| `ES-BIN-004` | MEDIUM | medium | Packed or high-entropy code section | T1027.002 |
| `ES-BIN-005` | MEDIUM | low | Embedded executable | T1027.009 |
| `ES-ARC-001` | HIGH | high | Archive path traversal or escaping link | T1204.002 |
| `ES-ARC-002` | MEDIUM | medium | Archive exceeds safety limits | T1027.015 |
| `ES-ARC-003` | LOW | high | Encrypted archive member | T1027.013 |

</details>

<details>
<summary><b>Known malicious</b> (3)</summary>

| Rule | Severity | Confidence | Title | ATT&CK |
|---|---|---|---|---|
| `ES-INTEL-001` | CRITICAL | high | Known-malicious file hash | T1204.002 |
| `ES-INTEL-002` | HIGH | high | Known-malicious URL or domain | T1071 |
| `ES-INTEL-003` | CRITICAL | high | Known-malicious package | T1195.001 |

</details>
