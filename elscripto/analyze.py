"""Content dispatch for one file (and, recursively, archive members). Pure: bytes in, results out."""
from __future__ import annotations

import re
import unicodedata

from .binary import ARCHIVE, EXECUTABLE, Budget, entropy, file_kind, scan_archive, scan_binary
from .context import Context
from .lexscan import LANGUAGES, scan_lexical
from .model import Limits
from .pyscan import scan_python
from .supply import scan_supply

_BIDI = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
_INVISIBLE = re.compile("[\u200b\u200c\u2060\u2061\u2062\u2063\u2064\ufeff\U000e0000-\U000e007f\u202a-\u202e\u2066-\u2069]")
_DOC_EXT = {".md", ".rst", ".txt", ".adoc"}


def _ext(path: str) -> str:
    name = path.rsplit("!", 1)[-1].rsplit("/", 1)[-1].lower()
    return "." + name.rsplit(".", 1)[-1] if "." in name else ""


def language(path: str, text: str) -> str:
    name = path.rsplit("!", 1)[-1].rsplit("/", 1)[-1].lower()
    if name in ("makefile", "gnumakefile", "dockerfile", "rakefile", "gemfile", "configure", "cmakelists.txt",
                ".bashrc", ".profile", ".zshrc") or name.startswith("dockerfile."):
        return "hash"
    lang = LANGUAGES.get(_ext(path), "")
    if not lang and text.startswith("#!"):
        first = text[:200].split("\n")[0]
        lang = "c" if "node" in first else "hash"
    if not lang and re.search(r"(^|/)\.git/hooks/", path.lower()):
        lang = "hash"
    return lang


def hidden_unicode(ctx: Context, text: str) -> None:
    if text.isascii():
        return
    for number, line in enumerate(text.split("\n"), 1):
        m = _INVISIBLE.search(line, 1 if number == 1 and line.startswith("\ufeff") else 0)
        if m:
            char = m.group(0)
            strong = char in _BIDI or "\U000e0000" <= char <= "\U000e007f"
            ctx.add("ES-OBF-001", number, line, severity="" if strong else "LOW", confidence="high" if strong else "medium",
                    note=f"U+{ord(char):04X} {unicodedata.name(char, 'TAG CHARACTER')}")


def analyze_text(ctx: Context, path: str, data: bytes) -> tuple[list[str], str]:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16", "replace")
    else:
        text = data.decode("utf-8-sig", "replace")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lang = language(path, text)
    documentation = _ext(path) in _DOC_EXT and not lang
    ctx.secrets(text)
    if not documentation or "requirements" in path.lower():
        hidden_unicode(ctx, text)
    tags: set[str] = set()
    if _ext(path) in (".py", ".pyw") or re.match(r"#![^\n]{0,100}python", text):
        result = scan_python(ctx, text)
        if result is None:
            ctx.notes.append("partial: Python syntax not parseable; lexical fallback")
            tags = scan_lexical(ctx, text, "hash")
        else:
            tags = result
        lang = "python"
    elif lang:
        tags = scan_lexical(ctx, text, lang)
    elif _ext(path) in (".json", ".toml", ".xml", ".ini", ".cfg", ".conf", ".properties"):
        ctx.url(text[:1_000_000], 0, flag_ip=False)
    scan_supply(ctx, path, text)
    if lang == "":
        lang = "documentation" if documentation else "text"
    return sorted(tags), lang


def analyze(path: str, data: bytes, limits: Limits) -> dict:
    """Return findings and metadata for one top-level file."""
    contexts: list[Context] = []
    budget: list[Budget] = []

    def visit(vpath: str, blob: bytes, depth: int) -> dict:
        ctx = Context(vpath, limits)
        contexts.append(ctx)
        if not budget:
            budget.append(Budget(ctx))
        kind = file_kind(blob)
        info: dict = {"kind": kind, "tags": [], "language": "", "meta": {}}
        if kind in ARCHIVE:
            info["meta"] = scan_archive(ctx, blob, kind, depth + 1, budget[0],
                                        lambda n, b, d: visit(f"{vpath}!{n[:300]}", b, d))
            info["kind"] = info["meta"].get("format", kind)
            info["coverage"] = "analyzed"
        elif kind in ("text", "script"):
            info["tags"], info["language"] = analyze_text(ctx, vpath, blob)
            info["coverage"] = "analyzed" if info["language"] not in ("text", "documentation") else "metadata"
        elif kind in EXECUTABLE or kind in ("mz", "data", "pdf", "png", "jpeg", "gif", "ole", "sqlite"):
            info["meta"] = scan_binary(ctx, blob, kind)
            info["coverage"] = "strings"
        else:
            info["coverage"] = "unsupported"
            ctx.notes.append(f"unsupported format: {kind}")
        return info

    top = visit(path, data, 0)
    if top["kind"] not in ("text", "script"):
        top["meta"]["entropy"] = round(entropy(data), 2)
    return {
        "kind": top["kind"], "language": top["language"], "meta": top["meta"],
        "coverage": "partial" if any(n.startswith("partial") for c in contexts for n in c.notes) else top["coverage"],
        "behaviour": top["tags"],
        "findings": [f.to_dict() for c in contexts for f in c.findings],
        "urls": sorted({(u, c.path) for c in contexts for u in c.urls}),
        "deps": [d for c in contexts for d in c.deps],
        "hooks": [[c.path, h] for c in contexts for h in c.hooks],
        "notes": [f"{c.path}: {n}" for c in contexts for n in c.notes],
    }
