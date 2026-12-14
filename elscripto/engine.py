"""Scan orchestration."""
from __future__ import annotations

import os
import re
import stat
import time

from . import __version__
from .binary import EXECUTABLE, file_kind
from .correlate import correlate, dedupe, score, verdict
from .intel import match_intel
from .inventory import read_file, walk
from .model import Finding, Limits, clean, excerpt, redact
from .pool import Worker
from .rules import RULES
from .supply import is_install_context

MAX_FINDINGS = 20_000
_BINARY_EXT = re.compile(r"\.(bin|dat|so|dll|exe|o|a|pyc|zip|gz|xz|bz2|tar)$", re.I)


def _finding(rule: str, path: str, evidence: str, **kw) -> Finding:
    meta = RULES[rule]
    return Finding(rule, path, kw.get("severity", meta.severity), kw.get("confidence", meta.confidence),
                   excerpt(evidence), note=kw.get("note", ""))


def scan(target: str, limits: Limits, intel: dict | None = None, progress=None, observer=None, cancel=None) -> dict:
    """observer(stage, path, files, findings) reports live state; raising from it aborts the scan."""
    started = time.monotonic()
    root = os.path.realpath(target)
    single = None
    if os.path.isfile(root):
        single, root = os.path.basename(root), os.path.dirname(root)
    elif not os.path.isdir(root):
        raise ValueError(f"not a file or directory: {target}")

    files: list[dict] = []
    findings: list[Finding] = []
    behaviour: dict[str, list[str]] = {}
    urls: set[tuple[str, str]] = set()
    deps: list[dict] = []
    hooks: list[list[str]] = []
    notes: list[str] = []
    concealment: dict[str, dict] = {}
    install_text: dict[str, str] = {}
    worker = Worker(cancel)
    entries = [(single, os.path.join(root, single), "")] if single else walk(root, limits)
    try:
        for index, (rel, absolute, problem) in enumerate(entries):
            record = {"path": rel, "size": 0, "sha256": "", "type": "", "executable": False, "coverage": "skipped", "reason": problem}
            files.append(record)
            if progress:
                progress(index, rel)
            if observer:
                observer("analyzing", rel, files, findings)
            if problem:
                if problem == "symlink-escape":
                    findings.append(_finding("ES-FS-001", rel, f"{rel} points outside the repository"))
                if problem != "symlink":
                    notes.append(f"{rel}: {problem}")
                continue
            if time.monotonic() - started > limits.total_timeout:
                record["reason"] = "total runtime limit"
                notes.append(f"{rel}: total runtime limit")
                continue
            try:
                data, digest, size, mode = read_file(absolute, limits)
            except OSError as exc:
                record["reason"] = f"unreadable: {exc.strerror or exc}"
                notes.append(f"{rel}: {record['reason']}")
                continue
            record.update(size=size, sha256=digest, executable=bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)))
            if any(c != clean(c) for c in rel):
                findings.append(_finding("ES-OBF-001", rel, rel, note="control or bidirectional characters in file name"))
            if data is None:
                record["reason"] = "oversized: hashed only" if digest else "oversized: not hashed"
                try:
                    with open(absolute, "rb") as fh:
                        record["type"] = file_kind(fh.read(8192))
                except OSError:
                    pass
                notes.append(f"{rel}: {record['reason']}")
                if record["type"] in EXECUTABLE:
                    findings.append(_finding("ES-BIN-001", rel, f"oversized {record['type']} binary"))
                continue
            result = worker.analyze(rel, data, limits)
            if "error" in result:
                record.update(coverage="failed", reason=result["error"], type=file_kind(data))
                notes.append(f"{rel}: analysis failed ({result['error']})")
                continue
            record.update(type=result["language"] or result["kind"], coverage=result["coverage"], reason="")
            if result["meta"]:
                record["meta"] = result["meta"]
            local = [Finding(**f) for f in result["findings"]]
            findings += local
            behaviour[rel] = result["behaviour"]
            urls.update((u, p) for u, p in result["urls"])
            deps += result["deps"]
            hooks += result["hooks"]
            notes += result["notes"]
            name = rel.rsplit("/", 1)[-1]
            concealed = any(f.rule == "ES-BIN-002" and f.path == rel for f in local) or (
                (name.startswith(".") or re.search(r"(^|/)(tests?|fixtures|testdata)/", rel)) and
                (result["kind"] in EXECUTABLE or result["kind"] == "data" or _BINARY_EXT.search(name)))
            if concealed:
                concealment[rel] = {"concealed": True}
            if is_install_context(rel) or name == "package.json":
                install_text[rel] = data[:500_000].decode("utf-8", "replace")
    finally:
        worker.close()

    # Which concealed resources are named by install-time code that can execute?
    for source, text in install_text.items():
        refs = {p for p, i in concealment.items() if i.get("concealed") and
                (p in text or re.search(rf"(?<![\w.]){re.escape(p.rsplit('/', 1)[-1])}(?![\w.])", text))}
        if refs and re.search(r"exec|eval|system|spawn|subprocess|\bsh\b|Command::new|\|\s*(ba)?sh|chmod|\$\(|postinstall|preinstall", text):
            concealment.setdefault(source, {})["refs"] = refs

    if observer:
        observer("correlating", "", files, findings)
    findings = correlate(findings, behaviour, hooks, concealment)
    intel_hits, known_bad = match_intel(intel or {}, files, urls, deps)
    findings = dedupe(findings + intel_hits)

    if len(findings) > MAX_FINDINGS:  # already sorted worst-first
        notes.append(f"report truncated: {len(findings) - MAX_FINDINGS} lowest-priority findings omitted")
        del findings[MAX_FINDINGS:]
    analyzed = sum(f["coverage"] in ("analyzed", "strings", "metadata") for f in files)
    partial = sum(f["coverage"] == "partial" for f in files)
    skipped = sum(f["coverage"] in ("skipped", "failed", "unsupported") and f["reason"] != "symlink" for f in files)
    total, breakdown = score(findings)
    counts = {s: sum(f.severity == s for f in findings) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
    install_files = sorted({f.path for f in findings if "install" in f.tags} |
                           {f["path"] for f in files if is_install_context(f["path"])})
    return {
        "tool": "El_Scripto", "version": __version__, "format": 1,
        "target": os.path.basename(root) if not single else single,
        "mode": "deep" if limits.deep else "standard",
        "verdict": verdict(findings, known_bad, bool(skipped or partial)),
        "score": total, "score_breakdown": breakdown, "counts": counts,
        "coverage": {"files": len(files), "analyzed": analyzed, "partial": partial, "not_analyzed": skipped,
                     "bytes": sum(f["size"] for f in files), "notes": sorted(set(notes))[:2000]},
        "findings": [f.to_dict() for f in findings],
        "files": sorted(files, key=lambda f: f["path"]),
        "destinations": sorted({redact(u) for u, _ in urls})[:5000],
        "dependencies": sorted(({**d, "spec": redact(d["spec"])} for d in deps), key=lambda d: (d["ecosystem"], d["name"], d["path"], d["spec"]))[:20000],
        "install_files": install_files,
        "intelligence": (intel or {}).get("sources", []),
        "run": {"elapsed_seconds": round(time.monotonic() - started, 3)},
    }
