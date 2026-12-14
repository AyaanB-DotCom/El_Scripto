"""Core data types, limits, redaction and display sanitising."""
from __future__ import annotations

import re
import unicodedata
from dataclasses import asdict, dataclass, field

SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
CONFIDENCES = ("low", "medium", "high")


@dataclass
class Limits:
    max_analyze: int = 5_000_000        # bytes of a file handed to parsers
    max_hash: int = 2_000_000_000
    max_files: int = 100_000
    max_depth: int = 64
    file_timeout: float = 10.0
    total_timeout: float = 900.0
    archive_depth: int = 2
    archive_members: int = 2_000
    archive_bytes: int = 100_000_000    # total uncompressed bytes per archive tree
    archive_ratio: int = 100
    worker_memory: int = 1_500_000_000
    deep: bool = False

    @classmethod
    def for_mode(cls, deep: bool) -> "Limits":
        if not deep:
            return cls()
        return cls(max_analyze=40_000_000, file_timeout=60.0, total_timeout=3600.0, archive_depth=4,
                   archive_members=20_000, archive_bytes=500_000_000, worker_memory=3_000_000_000, deep=True)


@dataclass
class Finding:
    rule: str
    path: str
    severity: str
    confidence: str
    evidence: str = ""
    line: int = 0
    end_line: int = 0
    offset: int = -1
    scope: str = ""
    note: str = ""
    tags: list[str] = field(default_factory=list)
    count: int = 1

    def to_dict(self) -> dict:
        return asdict(self)


_REDACTIONS = [
    (re.compile(r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----[\s\S]*"), "[REDACTED PRIVATE KEY]"),
    (re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), r"\1[REDACTED]"),
    (re.compile(r"\b(gh[pousr]_|github_pat_|xox[abprs]-|sk_live_|sk-|npm_|pypi-)[A-Za-z0-9_\-]{10,}"), r"\1[REDACTED]"),
    (re.compile(r"(discord(?:app)?\.com/api/webhooks/)[\w\-/]{1,200}", re.I), r"\1[REDACTED]"),
    (re.compile(r"(hooks\.slack\.com/services/)[\w\-/]{1,200}", re.I), r"\1[REDACTED]"),
    (re.compile(r"(api\.telegram\.org/bot)[\w:\-]{1,200}", re.I), r"\1[REDACTED]"),
    (re.compile(r"(\b[a-z][a-z0-9+.\-]{1,20}://)[^/\s\"'@]{1,200}@", re.I), r"\1[REDACTED]@"),
    (re.compile(r"((?:password|passwd|secret|token|api[_-]?key|authorization)[\"']?\s{0,5}[:=]\s{0,5}[\"'])[^\"']{4,}([\"'])", re.I), r"\1[REDACTED]\2"),
    (re.compile(r"[A-Za-z0-9+/]{60,}={0,2}"), "[LONG-ENCODED-DATA]"),
]


def redact(text: str) -> str:
    for rx, repl in _REDACTIONS:
        text = rx.sub(repl, text)
    return text


def clean(text: str) -> str:
    """Make hostile text safe to print: escape control, format (bidi) and surrogate characters."""
    if text.isascii() and text.isprintable():
        return text
    out = []
    for ch in text:
        if ch == "\t":
            out.append(" ")
        elif unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"):
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return "".join(out)


def excerpt(text: str, limit: int = 180) -> str:
    text = clean(redact(text[:4000].strip()))
    return text if len(text) <= limit else text[: limit - 3] + "..."
