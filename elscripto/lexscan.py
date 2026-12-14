"""Conservative lexical analysis for non-Python languages. Comment-aware, line-based; not a parser."""
from __future__ import annotations

import re

from .context import Context
from .patterns import BULK_ENV, DECODE, DOWNLOAD, EXEC, NET_SEND, SENSITIVE_PATH, VERIFY

_DQ = r'"(?:\\.|[^"\\\n])*"?'
_SQ = r"'(?:\\.|[^'\\\n])*'?"
_BT = r"`(?:\\.|[^`\\])*`?"
_STYLES = {
    "c": rf"({_DQ}|{_SQ}|{_BT})|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)",
    "rust": rf"({_DQ})|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)",
    "php": rf"({_DQ}|{_SQ})|//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|(?<![^\s;])#[^\n]*",
    "hash": rf"({_DQ}|{_SQ})|(?<![^\s;])#[^\n]*",
    "ps": rf"({_DQ}|{_SQ})|<#[\s\S]*?(?:#>|\Z)|(?<![^\s;])#[^\n]*",
    "lua": rf"({_DQ}|{_SQ})|--\[\[[\s\S]*?(?:\]\]|\Z)|--[^\n]*",
    "batch": r"(?!x)x()|(?im:^[ \t]*(?:@?rem\b|::)[^\n]*)",
}
_STYLES = {k: re.compile(v) for k, v in _STYLES.items()}
LANGUAGES = {
    ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c", ".cs": "c", ".java": "c", ".js": "c",
    ".jsx": "c", ".ts": "c", ".tsx": "c", ".mjs": "c", ".cjs": "c", ".go": "c", ".kt": "c", ".kts": "c",
    ".gradle": "c", ".swift": "c", ".m": "c", ".html": "c", ".htm": "c", ".vue": "c", ".svelte": "c",
    ".rs": "rust", ".php": "php", ".sh": "hash", ".bash": "hash", ".zsh": "hash", ".ksh": "hash", ".fish": "hash",
    ".rb": "hash", ".pl": "hash", ".yml": "hash", ".yaml": "hash", ".cmake": "hash", ".mk": "hash",
    ".am": "hash", ".ac": "hash", ".m4": "hash", ".service": "hash", ".desktop": "hash", ".py": "hash", ".pyw": "hash",
    ".ps1": "ps", ".psm1": "ps", ".psd1": "ps", ".lua": "lua", ".bat": "batch", ".cmd": "batch", ".vbs": "batch",
}
_ASSIGN = re.compile(r"^\s{0,40}(?:export\s+|local\s+|const\s+|let\s+|var\s+|set\s+|auto\s+|String\s+)?[$@%]?"
                     r"([A-Za-z_]\w{0,60})\s{0,8}(?::\s?[\w<>\[\]]{1,40}\s?)?:?=(?!=)\s{0,8}(.*)$")
_OUTFILE = re.compile(r"(?:\s-o|\s--output|\s-O|-OutFile|\s>|DownloadFile\([^,\n]{1,200},)\s{0,4}[\"']?([\w$%./\\~{}:\-]{3,120})", re.I)


def strip_comments(text: str, lang: str) -> str:
    """Blank out comments while preserving string literals and line numbers."""
    return _STYLES[lang].sub(lambda m: m.group(1) or "\n" * m.group(0).count("\n"), text)


def logical_lines(text: str, lang: str):
    """Join backslash/backtick continuations; chop pathological lines."""
    cont = "`" if lang == "ps" else "^" if lang == "batch" else "\\"
    buf, start = "", 0
    for number, line in enumerate(text.split("\n"), 1):
        start = start or number
        stripped = line.rstrip()
        if stripped.endswith(cont) and len(buf) < 4000:
            buf += stripped[:-1] + " "
            continue
        full = buf + line
        for i in range(0, min(len(full), 400_000), 2000):
            yield start, full[i:i + 2200]
        buf, start = "", 0
    if buf:
        yield start, buf


def scan_lexical(ctx: Context, text: str, lang: str) -> set[str]:
    code = strip_comments(text, lang)
    verified = bool(VERIFY.search(code))
    tags: set[str] = set()
    names: dict[str, set[str]] = {"sensitive": set(), "download": set(), "decode": set()}
    netfiles: set[str] = set()
    tables = (("sensitive", SENSITIVE_PATH), ("download", DOWNLOAD), ("decode", DECODE))

    def refs(line: str, kind: str) -> bool:
        return any(n in line and re.search(rf"(?<![\w.]){re.escape(n)}(?!\w)", line) for n in names[kind])

    for number, line in logical_lines(code, lang):
        if not line.strip():
            continue
        hits = ctx.command(line, number)
        ctx.url(line, number)
        for finding in ctx.findings:
            if finding.line == number and finding.rule in hits:
                tags.update(finding.tags)
        sens = bool(SENSITIVE_PATH.search(line))
        bulk = bool(BULK_ENV.search(line))
        send = bool(NET_SEND.search(line))
        down = bool(DOWNLOAD.search(line))
        run = bool(EXEC.search(line))
        dec = bool(DECODE.search(line))
        if sens:
            ctx.add("ES-CRED-001", number, line, tags=("sensitive",))
        if bulk:
            ctx.add("ES-CRED-002", number, line, tags=("sensitive",))
        if sens or bulk:
            tags.add("sensitive")
        if send:
            tags.update({"netsend", "network"})
        if down:
            tags.update({"download", "network"})
        if run:
            tags.add("exec")
        if dec:
            tags.add("decode")

        if send and (sens or bulk or refs(line, "sensitive")):
            direct = sens or bulk
            ctx.add("ES-CORR-001", number, line, confidence="high" if direct else "medium", tags=("sensitive", "netsend"),
                    note="same statement" if direct else "variable flow (lexical)")
        from_file = any(f in line and re.search(rf"(^|[;&|]\s*|\b(sh|bash|chmod \+x|Start-Process|start|source|python3?|node)\s+)[\"']?{re.escape(f)}(?![\w.])", line.strip())
                        for f in netfiles)
        if from_file or (run and refs(line, "download")):
            ctx.add("ES-CORR-003", number, line, severity="MEDIUM" if verified else "", confidence="medium",
                    tags=("download", "exec", "network") + (("verified",) if verified else ()),
                    note="checksum/signature check present in file" if verified else "lexical flow")
        if run and "ES-EXEC-001" not in hits and (dec or refs(line, "decode")):
            ctx.add("ES-CORR-005", number, line, confidence="medium", tags=("decode", "exec"),
                    note="decoded value reaches execution (lexical)")
        elif re.search(r"(?<![\w.])eval\s*\(\s*[A-Za-z_$]", line) or re.search(r"new\s+Function\s*\(\s*[A-Za-z_$]", line):
            ctx.add("ES-EXEC-002", number, line, tags=("exec",))

        if down:
            for m in _OUTFILE.finditer(line):
                if not m.group(1).startswith(("/dev/", "-")) and len(netfiles) < 100:
                    netfiles.add(m.group(1))
        assign = _ASSIGN.match(line)
        if assign:
            var, rhs = assign.groups()
            for kind, rx in tables:
                if (rx.search(rhs) or refs(rhs, kind) or (kind == "sensitive" and BULK_ENV.search(rhs))) and len(names[kind]) < 100:
                    names[kind].add(var)
        if len(line) > 800 and re.search(r"[A-Za-z0-9+/]{800}", line):
            ctx.add("ES-OBF-002", number, line, tags=("encoded",))
    if len(re.findall(r"String\.fromCharCode\(|\[char\]\s?\d|\bchr\(\d", code)) >= 6 or re.search(r"fromCharCode\((\s?\d{1,3}\s?,){8}", code):
        ctx.add("ES-OBF-003", 0, "repeated character-code string construction")
    return tags
