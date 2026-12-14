"""User-local settings and scan history, plus safe handling of stored reports and source files."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import sys

from .. import intel
from ..cli import check_output
from ..compare import load_report
from ..inventory import read_file
from ..model import CONFIDENCES, SEVERITIES, Limits, redact
from ..rules import RULES

DEFAULTS = {"theme": "crystal", "color": "auto", "ascii": False, "animations": True, "splash": True, "history": True,
            "evidence": True, "deep": False, "min_severity": "INFO", "intel_db": intel.DEFAULT_STORE,
            "hidden": False, "recent": []}


def app_dir() -> str:
    """$EL_SCRIPTO_HOME, else the platform's per-user data directory."""
    override = os.environ.get("EL_SCRIPTO_HOME")
    if override:
        return os.path.abspath(override)
    home = os.path.expanduser("~")
    if os.name == "nt":
        return os.path.join(os.environ.get("LOCALAPPDATA") or home, "El_Scripto")
    if sys.platform == "darwin":
        return os.path.join(home, "Library", "Application Support", "El_Scripto")
    base = os.environ.get("XDG_DATA_HOME", "")
    return os.path.join(base if os.path.isabs(base) else os.path.join(home, ".local", "share"), "el_scripto")


def _write_private(path: str, data: dict) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(tmp, flags, 0o600), "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=True)
    os.replace(tmp, path)


def load_settings() -> dict:
    out = dict(DEFAULTS)
    try:
        with open(os.path.join(app_dir(), "settings.json"), encoding="utf-8") as fh:
            data = json.load(fh)
        out.update({k: v for k, v in data.items() if k in DEFAULTS and type(v) is type(DEFAULTS[k])})
    except (OSError, ValueError, AttributeError, RecursionError):
        pass
    out["recent"] = [r for r in out["recent"] if isinstance(r, str)][:10]
    return out


def save_settings(settings: dict) -> None:
    try:
        _write_private(os.path.join(app_dir(), "settings.json"), settings)
    except OSError:
        pass  # a read-only home must not stop the application


def remember(settings: dict, path: str) -> None:
    settings["recent"] = [path] + [p for p in settings["recent"] if p != path][:9]
    save_settings(settings)


# --------------------------------------------------------------------------- reports
def _s(value, default: str = "") -> str:
    return value if isinstance(value, str) else default


def _n(value, default: int = 0) -> int:
    return value if type(value) is int else default


def _list(value) -> list:
    return value if isinstance(value, list) else []


def sanitize(report: dict) -> dict:
    """Coerce a report loaded from disk into the shape the screens rely on. Reports are untrusted."""
    cov = report.get("coverage") if isinstance(report.get("coverage"), dict) else {}
    findings, dropped = [], 0
    for f in _list(report.get("findings")):
        if not (isinstance(f, dict) and f.get("rule") in RULES and f.get("severity") in SEVERITIES
                and f.get("confidence") in CONFIDENCES):
            dropped += 1
            continue
        findings.append({"rule": f["rule"], "severity": f["severity"], "confidence": f["confidence"],
                         "path": _s(f.get("path")), "evidence": _s(f.get("evidence")), "note": _s(f.get("note")),
                         "scope": _s(f.get("scope")), "line": _n(f.get("line")), "end_line": _n(f.get("end_line")),
                         "offset": _n(f.get("offset"), -1), "count": _n(f.get("count"), 1),
                         "tags": [t for t in _list(f.get("tags")) if isinstance(t, str)]})
    files = [{"path": _s(f.get("path")), "sha256": _s(f.get("sha256")), "type": _s(f.get("type")),
              "coverage": _s(f.get("coverage")), "reason": _s(f.get("reason")), "size": _n(f.get("size")),
              "executable": f.get("executable") is True} for f in _list(report.get("files")) if isinstance(f, dict)]
    notes = [n for n in _list(cov.get("notes")) if isinstance(n, str)]
    if dropped:
        notes.append(f"{dropped} unrecognised finding(s) in the loaded report were ignored")
    run = report.get("run") if isinstance(report.get("run"), dict) else {}
    elapsed = run.get("elapsed_seconds")
    out = {
        "tool": "El_Scripto", "format": 1, "version": _s(report.get("version"), "?"), "target": _s(report.get("target"), "?"),
        "mode": _s(report.get("mode"), "standard"), "verdict": _s(report.get("verdict"), "Unknown"),
        "score": _n(report.get("score")),
        "score_breakdown": [p for p in _list(report.get("score_breakdown")) if isinstance(p, dict)],
        "counts": {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES},
        "coverage": {k: _n(cov.get(k)) for k in ("files", "analyzed", "partial", "not_analyzed", "bytes")} | {"notes": notes},
        "findings": findings, "files": files,
        "destinations": [d for d in _list(report.get("destinations")) if isinstance(d, str)],
        "dependencies": [{k: _s(d.get(k)) for k in ("ecosystem", "name", "spec", "path")}
                         for d in _list(report.get("dependencies")) if isinstance(d, dict)],
        "install_files": [p for p in _list(report.get("install_files")) if isinstance(p, str)],
        "intelligence": [{"name": _s(s.get("name")), "date": _s(s.get("date"))}
                         for s in _list(report.get("intelligence")) if isinstance(s, dict)],
        "run": {"elapsed_seconds": elapsed if isinstance(elapsed, (int, float)) else 0.0},
    }
    if isinstance(report.get("min_severity"), str) and report["min_severity"] in SEVERITIES:
        out["min_severity"] = report["min_severity"]
    return out


def open_report(path: str) -> dict:
    try:
        return sanitize(load_report(path))
    except RecursionError:
        raise ValueError("report is nested too deeply") from None


def withheld(evidence: str) -> str:
    """A stable stand-in, so comparisons still work when excerpts are not retained."""
    if not evidence or evidence.startswith("[withheld "):
        return evidence
    return f"[withheld {hashlib.sha256(evidence.encode('utf-8', 'replace')).hexdigest()[:16]}]"


def without_evidence(report: dict) -> dict:
    return dict(report, findings=[dict(f, evidence=withheld(f["evidence"])) for f in report["findings"]])


# --------------------------------------------------------------------------- history
def history_dir() -> str:
    return os.path.join(app_dir(), "history")


def save_scan(root: str, report: dict, keep_evidence: bool) -> str:
    """Store a report outside the scanned tree. Raises ValueError if the history directory is inside it."""
    now = dt.datetime.now()
    path = os.path.join(history_dir(), now.strftime("%Y%m%d-%H%M%S-%f") + ".json")
    check_output(path, root)
    _write_private(path, {"saved": now.isoformat(timespec="seconds"), "root": root,
                          "report": report if keep_evidence else without_evidence(report)})
    return path


def load_entry(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or not isinstance(data.get("report"), dict):
        raise ValueError("not a history entry")
    return {"path": path, "saved": _s(data.get("saved"), "?"), "root": _s(data.get("root")),
            "report": sanitize(data["report"])}


def list_history() -> list[dict]:
    """Newest first. ponytail: parses every entry; add an index file if histories grow into the thousands."""
    try:
        names = sorted((n for n in os.listdir(history_dir()) if n.endswith(".json")), reverse=True)
    except OSError:
        return []
    out = []
    for name in names:
        try:
            out.append(load_entry(os.path.join(history_dir(), name)))
        except (OSError, ValueError, RecursionError):
            continue
    return out


def delete_entry(path: str) -> None:
    if os.path.dirname(os.path.abspath(path)) != os.path.abspath(history_dir()):
        raise ValueError("not a history entry")
    os.remove(path)


# --------------------------------------------------------------------------- source
def read_source(root: str, rel: str, expected_sha: str = "") -> tuple[list[str], bool]:
    """Read one scanned file for display. Returns (redacted lines, changed_since_scan). Nothing is executed."""
    if "!" in rel and not os.path.isfile(os.path.join(root, rel)):
        raise ValueError("this file is inside an archive; archives are never extracted to disk")
    base = os.path.realpath(root)
    full = os.path.join(base, *rel.split("/"))
    # The scan never follows links, so a path that now resolves elsewhere has been swapped since.
    if os.path.normcase(os.path.realpath(full)) != os.path.normcase(os.path.normpath(full)) \
            or os.path.commonpath([base, os.path.normpath(full)]) != base:
        raise ValueError("path goes through a link or leaves the repository; not opened")
    data, digest, size, _ = read_file(full, Limits())
    if data is None:
        raise ValueError(f"file is too large to display ({size:,} bytes)")
    if b"\0" in data[:8192] and data[:2] not in (b"\xff\xfe", b"\xfe\xff"):
        raise ValueError("binary file; no source view")
    encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    text = data.decode(encoding, "replace").replace("\r\n", "\n").replace("\r", "\n")
    lines, secret = [], False
    for line in text.split("\n"):
        if "PRIVATE KEY-----" in line and "BEGIN" in line:
            secret = "END " not in line
            lines.append("[REDACTED PRIVATE KEY]")
        elif secret:
            secret = "END " not in line
            lines.append("[REDACTED]")
        else:
            lines.append(redact(line[:2000]))
    return lines, bool(expected_sha) and digest != expected_sha
