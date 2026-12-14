"""Rule catalog. Severity/confidence are defaults; detectors may override them with context."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: str
    confidence: str
    title: str
    explanation: str
    legitimate: str
    attack: str
    investigate: str


RULES: dict[str, Rule] = {}


def _r(*args: str) -> None:
    RULES[args[0]] = Rule(*args)


# id, category, severity, confidence, title, explanation, legitimate use, ATT&CK, investigation
_r("ES-CRED-001", "Credential theft", "MEDIUM", "medium", "Access to credential material",
   "Code references a location holding credentials, keys, cookies or wallets in an operational context.",
   "SSH clients, password managers, backup and migration tools.", "T1552.001, T1555.003",
   "Confirm why this software needs the file and where its contents go.")
_r("ES-CRED-002", "Credential theft", "LOW", "medium", "Bulk environment harvesting",
   "The entire process environment is collected; it commonly holds tokens and cloud secrets.",
   "Passing the environment to a child process, diagnostics.", "T1552",
   "Check whether the collected environment is serialised, logged or transmitted.")
_r("ES-CRED-003", "Credential theft", "LOW", "medium", "Hard-coded secret in repository",
   "A value shaped like a live secret is committed. This is a security weakness, not malware evidence.",
   "Example or test keys.", "T1552.001", "Verify the key is inert; rotate it if real.")
_r("ES-EXFIL-001", "Exfiltration", "MEDIUM", "medium", "Webhook or drop-service endpoint",
   "A chat webhook, paste or file-drop endpoint is referenced. These are common exfiltration channels.",
   "CI notifications, chat bots.", "T1567.004",
   "Determine what is posted to the endpoint and who controls it.")
_r("ES-EXEC-001", "Execution", "HIGH", "high", "Download-and-execute chain",
   "Remote content is piped or passed directly into an interpreter without integrity verification.",
   "Convenience installers (e.g. 'curl | sh'); still unverifiable.", "T1059, T1105",
   "Retrieve and review the remote content out-of-band. Do not run it.")
_r("ES-EXEC-002", "Execution", "LOW", "medium", "Dynamic code evaluation",
   "Code is built and evaluated at runtime (eval/exec of a non-literal).",
   "Plugin loaders, REPLs, templating.", "T1059", "Trace where the evaluated value originates.")
_r("ES-EXEC-003", "Execution", "LOW", "medium", "Shell invocation with dynamic input",
   "A shell is invoked with a constructed command string (injection weakness, not malware evidence).",
   "Build scripts and automation.", "T1059.004", "Check whether untrusted input can reach the command.")
_r("ES-EXEC-004", "Execution", "LOW", "medium", "Unsafe deserialization",
   "pickle/marshal/yaml.load can execute code from data (Bandit B301/B506).",
   "Loading trusted caches.", "T1059.006", "Verify the data source is trusted.")
_r("ES-PERS-001", "Persistence", "MEDIUM", "medium", "Persistence mechanism",
   "Startup entries, services, scheduled tasks, shell profiles or launch agents are created or modified.",
   "Service installers, developer tooling.", "T1053, T1543, T1547, T1546.004",
   "Identify what is persisted and whether the user is informed.")
_r("ES-OBF-001", "Obfuscation", "MEDIUM", "high", "Hidden or bidirectional Unicode",
   "Invisible or direction-overriding characters can make reviewed code differ from executed code.",
   "Legitimate right-to-left text in string literals.", "T1036.002",
   "View the line with escapes shown and compare logical to visual order.")
_r("ES-OBF-002", "Obfuscation", "LOW", "low", "Large encoded blob",
   "A very long encoded or high-entropy literal is embedded in source.",
   "Embedded assets, test vectors, certificates.", "T1027",
   "Decode offline and identify the content type.")
_r("ES-OBF-003", "Obfuscation", "LOW", "medium", "String reconstruction",
   "Names or strings are assembled from character codes or fragments, hiding intent.",
   "Code generators, minifiers.", "T1027", "Reconstruct the string and see how it is used.")
_r("ES-OBF-004", "Obfuscation", "MEDIUM", "medium", "Encoded command or URL",
   "Encoded data decodes to a command or network destination.",
   "Some installers encode commands to avoid quoting problems.", "T1027, T1140",
   "Decode offline and review the content.")
_r("ES-EVADE-001", "Defense evasion", "HIGH", "high", "Security software tampering",
   "Antivirus, firewall or mandatory access control is disabled or excluded.",
   "Administrator hardening scripts (usually enable, not disable).", "T1562.001, T1562.004",
   "Treat as hostile unless clearly documented and user-initiated.")
_r("ES-EVADE-002", "Defense evasion", "MEDIUM", "medium", "Log or history removal",
   "System logs or shell history are cleared.", "Image preparation scripts.", "T1070",
   "Check what activity precedes the cleanup.")
_r("ES-EVADE-003", "Defense evasion", "LOW", "medium", "Concealed execution",
   "A process is hidden, detached or has its output suppressed.",
   "Daemons and background services.", "T1564.003", "Identify the concealed process.")
_r("ES-EVADE-004", "Defense evasion", "LOW", "low", "Anti-analysis check",
   "Debugger, virtual machine or sandbox detection is present.",
   "Licensing, anti-cheat, platform detection.", "T1497, T1622",
   "See what behaviour changes when analysis is detected.")
_r("ES-DEST-001", "Destruction", "HIGH", "medium", "Destructive filesystem operation",
   "Recursive deletion or formatting targets a home directory, filesystem root or drive.",
   "Uninstallers with a badly scoped path.", "T1485, T1561", "Verify the exact target and trigger.")
_r("ES-DEST-002", "Destruction", "CRITICAL", "high", "Backup or recovery interference",
   "Shadow copies, backups or boot recovery are deleted or disabled.",
   "Very rare outside storage administration.", "T1490", "Treat as ransomware tradecraft until disproven.")
_r("ES-DEST-003", "Destruction", "MEDIUM", "low", "Bulk file encryption pattern",
   "Files are enumerated, encrypted and rewritten or a ransom note is present.",
   "Backup and encryption utilities.", "T1486", "Determine which paths are encrypted and who holds the key.")
_r("ES-SURV-001", "Surveillance", "MEDIUM", "medium", "Keystroke capture",
   "Global keyboard input is hooked or polled.", "Hotkey tools, accessibility software, games.",
   "T1056.001", "Check whether captured keys are stored or sent.")
_r("ES-SURV-002", "Surveillance", "LOW", "medium", "Screen capture",
   "The screen is captured programmatically.", "Screenshot and remote-support tools.", "T1113",
   "Check where captures go.")
_r("ES-SURV-003", "Surveillance", "LOW", "medium", "Clipboard access",
   "Clipboard contents are read or replaced.", "Editors and clipboard managers.", "T1115",
   "Look for address substitution or transmission.")
_r("ES-C2-001", "C2", "HIGH", "high", "Reverse or bind shell",
   "An interactive shell is connected to a network socket.",
   "Penetration-testing tools.", "T1059, T1095", "Identify the peer and the trigger.")
_r("ES-C2-002", "C2", "LOW", "low", "Hard-coded public IP destination",
   "Code contacts a raw public IP address rather than a named service.",
   "DNS resolvers, documented appliances.", "T1071", "Establish who operates the address.")
_r("ES-MINE-001", "Cryptojacking", "MEDIUM", "medium", "Cryptocurrency mining indicator",
   "Mining pool protocol, miner name or miner options are present.",
   "Mining software that the user intends to run.", "T1496", "Check whether mining is disclosed.")
_r("ES-SUP-001", "Supply chain", "INFO", "high", "Automatic install/build hook",
   "Code runs automatically during installation or build.", "Very common and usually benign.",
   "T1195.001", "Read the hook before installing.")
_r("ES-SUP-002", "Supply chain", "HIGH", "medium", "Install hook performs network or shell actions",
   "A lifecycle script downloads, evaluates or spawns shells at install time.",
   "Fetching prebuilt native binaries.", "T1195.002, T1059", "Audit the hook and everything it calls.")
_r("ES-SUP-003", "Supply chain", "MEDIUM", "high", "Insecure transport or disabled verification",
   "Dependencies or downloads use plain HTTP or disable TLS verification (weakness).",
   "Internal mirrors.", "T1195", "Switch to HTTPS with verification.")
_r("ES-SUP-004", "Supply chain", "LOW", "high", "Mutable dependency reference",
   "A dependency points to a URL, branch or floating tag that can change (weakness).",
   "Active development forks.", "T1195.001", "Pin to a commit or hash.")
_r("ES-SUP-005", "Supply chain", "LOW", "high", "Non-default package registry",
   "Packages are resolved from a custom registry or extra index (dependency-confusion risk).",
   "Corporate mirrors.", "T1195.001", "Confirm the registry operator.")
_r("ES-SUP-006", "Supply chain", "MEDIUM", "medium", "Active behaviour at build or interpreter start",
   "Build scripts, .pth files or setup code spawn processes or reach the network.",
   "Native-extension builds.", "T1546, T1195.001", "Review what runs and when.")
_r("ES-SUP-007", "Supply chain", "LOW", "high", "Unpinned third-party CI action",
   "A workflow uses a third-party action by mutable tag or branch (OpenSSF Scorecard).",
   "Very common.", "T1195.002", "Pin actions to a full commit SHA.")
_r("ES-SUP-008", "Supply chain", "HIGH", "medium", "Privileged workflow checks out untrusted code",
   "pull_request_target combined with checkout of the PR head exposes secrets to forks.",
   "Rarely safe.", "T1195.002", "Use pull_request or never execute the checked-out code.")
_r("ES-SUP-009", "Supply chain", "MEDIUM", "medium", "Git configuration or hook executes commands",
   "Repository Git metadata can run programs during normal Git operations.",
   "Developer-installed hooks.", "T1546", "Inspect the command before running Git in this tree.")
_r("ES-SUP-010", "Supply chain", "HIGH", "high", "IDE task runs on folder open",
   "Opening the folder in an IDE can execute a command automatically.",
   "Some teams start watchers this way.", "T1204.002", "Open only with workspace trust disabled.")
_r("ES-SUP-011", "Supply chain", "MEDIUM", "medium", "Unverified download in build or installer",
   "A file is fetched without any visible checksum or signature verification (weakness).",
   "Common in Dockerfiles and installers.", "T1105", "Add a pinned hash check.")
_r("ES-CORR-001", "Exfiltration", "CRITICAL", "high", "Sensitive data flows to network transmission",
   "Data read from a sensitive source reaches an outbound send through a traced data flow.",
   "Credential sync or backup tools the user configured.", "T1041, T1567",
   "Identify the destination and confirm informed user consent.")
_r("ES-CORR-002", "Exfiltration", "HIGH", "low", "Sensitive access alongside network transmission",
   "Sensitive access and outbound transmission occur in the same function or file; flow not demonstrated.",
   "Clients that authenticate with local keys.", "T1041", "Trace manually whether the data is sent.")
_r("ES-CORR-003", "Execution", "CRITICAL", "high", "Remote content reaches execution",
   "Downloaded or received data is executed through a traced flow.",
   "Self-updaters that verify signatures.", "T1105, T1059",
   "Check for signature verification and who controls the source.")
_r("ES-CORR-004", "C2", "HIGH", "low", "Persistence with external communication",
   "The same file establishes persistence and communicates externally.",
   "Agents and auto-updaters.", "T1547, T1071", "Determine what the persisted component contacts.")
_r("ES-CORR-005", "Obfuscation", "CRITICAL", "high", "Obfuscated content reaches dynamic execution",
   "Decoded data is evaluated or executed.", "Rare; some packers.", "T1027, T1140, T1059",
   "Decode offline and analyse the payload.")
_r("ES-CORR-006", "Supply chain", "CRITICAL", "medium", "Install hook accesses credentials",
   "Code that runs at install/build time also touches credential material.",
   "Essentially none for ordinary packages.", "T1195.002, T1552", "Do not install; analyse in isolation.")
_r("ES-CORR-007", "Supply chain", "HIGH", "medium", "Install hook downloads and executes",
   "Install/build time code both reaches the network and executes content.",
   "Native binary bootstrap.", "T1195.002, T1105", "Verify integrity checks on fetched content.")
_r("ES-CORR-008", "Supply chain", "HIGH", "medium", "Updater executes unverified download",
   "An updater replaces or runs executables without verifying integrity.",
   "Poorly written but benign updaters.", "T1195.002", "Require signature verification.")
_r("ES-CORR-009", "Supply chain", "HIGH", "medium", "Concealed resource used at build time",
   "Install/build code references a disguised, hidden or binary resource and can execute content.",
   "Vendored build tools.", "T1027.009, T1195.002", "Examine the referenced file.")
_r("ES-BIN-001", "Binary artifacts", "LOW", "high", "Executable binary in repository",
   "A compiled executable or library is committed and cannot be reviewed as source.",
   "Vendored tools, fixtures, releases.", "T1204.002", "Verify provenance by hash against upstream.")
_r("ES-BIN-002", "Binary artifacts", "HIGH", "high", "Disguised file type",
   "File content is executable but its name claims otherwise.", "Test fixtures.", "T1036.008",
   "Find who loads this file.")
_r("ES-BIN-003", "Binary artifacts", "HIGH", "medium", "Process-injection imports",
   "Import/symbol metadata includes a combination used to inject code into other processes.",
   "Debuggers, instrumentation, anti-cheat.", "T1055", "Disassemble in an isolated environment.")
_r("ES-BIN-004", "Binary artifacts", "MEDIUM", "medium", "Packed or high-entropy code section",
   "Executable code appears compressed or encrypted.", "Size-optimised releases (UPX).",
   "T1027.002", "Unpack in isolation before judging.")
_r("ES-BIN-005", "Binary artifacts", "MEDIUM", "low", "Embedded executable",
   "An executable image appears inside another file.", "Installers and self-extractors.", "T1027.009",
   "Carve and hash the embedded image.")
_r("ES-ARC-001", "Binary artifacts", "HIGH", "high", "Archive path traversal or escaping link",
   "Extracting this archive could write outside the destination directory.",
   "Root filesystem images.", "T1204.002", "Never extract with a naive tool.")
_r("ES-ARC-002", "Binary artifacts", "MEDIUM", "medium", "Archive exceeds safety limits",
   "Compression ratio, size, member count or nesting exceeds bounds; contents only partly inspected.",
   "Large datasets.", "T1027.015", "Inspect in an isolated, resource-limited environment.")
_r("ES-ARC-003", "Binary artifacts", "LOW", "high", "Encrypted archive member",
   "Encrypted content cannot be inspected.", "Password-protected test data.", "T1027.013",
   "Look for the password and its use in the repository.")
_r("ES-FS-001", "Defense evasion", "LOW", "high", "Symlink escapes the repository",
   "A link points outside the scan root and was not followed.", "Developer convenience links.",
   "T1036", "Check what the link would expose when used.")
_r("ES-INTEL-001", "Known malicious", "CRITICAL", "high", "Known-malicious file hash",
   "SHA-256 exactly matches imported intelligence.", "Intelligence error.", "T1204.002",
   "Quarantine and check the intelligence source.")
_r("ES-INTEL-002", "Known malicious", "HIGH", "high", "Known-malicious URL or domain",
   "A destination matches imported intelligence.", "Blocklists, detection content, stale entries.",
   "T1071", "Check the intelligence age and how the destination is used.")
_r("ES-INTEL-003", "Known malicious", "CRITICAL", "high", "Known-malicious package",
   "A declared dependency matches imported intelligence.", "Intelligence error or name-only match.",
   "T1195.001", "Confirm the exact resolved version.")
