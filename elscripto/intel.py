"""Offline intelligence: local JSON / SQLite / OSV malicious-package records. Never fetched."""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import sqlite3
from urllib.parse import urlsplit

from .model import Finding, excerpt
from .rules import RULES

DEFAULT_STORE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "intel.json")
MAX_INPUT = 200_000_000
STALE_DAYS = 90


def empty() -> dict:
    return {"sources": [], "sha256": {}, "url": {}, "domain": {}, "package": {}}


def load(path: str = DEFAULT_STORE) -> dict:
    if not os.path.exists(path):
        return empty()
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return {**empty(), **data}


def _norm_pkg(ecosystem: str, name: str) -> str:
    name = name.lower()
    if ecosystem == "PyPI":
        name = re.sub(r"[-_.]+", "-", name)
    return f"{ecosystem}:{name}"


def _add(store: dict, kind: str, value: str, info: dict) -> bool:
    value = str(value).strip()
    if kind == "sha256":
        value = value.lower()
        if not re.fullmatch(r"[0-9a-f]{64}", value):
            return False
    elif kind == "domain":
        value = value.lower().rstrip(".")
        if not re.fullmatch(r"[a-z0-9.\-]{3,253}", value) or "." not in value:
            return False
    elif kind == "url":
        if "://" not in value:
            return False
    elif kind == "package":
        eco = info.get("ecosystem", "")
        if not eco or not value:
            return False
        value = _norm_pkg(eco, value)
    else:
        return False
    store[kind][value] = info
    return True


def _osv(record: dict, store: dict, source: str) -> tuple[int, int]:
    ident = str(record.get("id", ""))
    if not ident.startswith("MAL-"):
        return 0, 1  # vulnerability advisories are not malware intelligence
    added = skipped = 0
    for affected in record.get("affected") or []:
        pkg = affected.get("package") or {}
        ranges = affected.get("ranges") or []
        events = [e for r in ranges for e in r.get("events", [])]
        all_versions = any(e.get("introduced") == "0" for e in events) and not any("fixed" in e or "last_affected" in e for e in events)
        info = {"ecosystem": pkg.get("ecosystem", ""), "versions": affected.get("versions") or [],
                "all_versions": all_versions, "source": source, "date": str(record.get("modified", ""))[:10], "note": ident}
        if _add(store, "package", pkg.get("name", ""), info):
            added += 1
        else:
            skipped += 1
    return added, skipped


def _from_sqlite(path: str) -> dict:
    con = sqlite3.connect(f"file:{os.path.abspath(path).replace('?', '%3f').replace('#', '%23')}?mode=ro", uri=True)
    try:
        con.execute("PRAGMA trusted_schema=OFF")
        ticks = [0]
        con.set_progress_handler(lambda: ticks.__setitem__(0, ticks[0] + 1) or ticks[0] > 10_000, 10_000)
        con.row_factory = sqlite3.Row
        kind = con.execute("SELECT type FROM sqlite_master WHERE name='indicators'").fetchone()
        if not kind or kind[0] != "table":
            raise ValueError("SQLite input needs a table 'indicators(type, value, ...)'")
        rows = [dict(r) for r in con.execute("SELECT * FROM indicators LIMIT 1000000")]
    finally:
        con.close()
    return {"source": os.path.basename(path), "indicators": rows}


def import_file(path: str, store_path: str = DEFAULT_STORE) -> tuple[int, int]:
    """Merge a local intelligence file into the store. Returns (imported, rejected)."""
    if os.path.getsize(path) > MAX_INPUT:
        raise ValueError("intelligence file exceeds size limit")
    with open(path, "rb") as fh:
        head = fh.read(16)
    if head.startswith(b"SQLite format 3"):
        data = _from_sqlite(path)
    else:
        with open(path, encoding="utf-8-sig") as fh:
            data = json.load(fh)
    store = load(store_path)
    source = os.path.basename(path)
    added = rejected = 0
    date = ""
    if isinstance(data, dict) and "indicators" in data:
        source = str(data.get("source") or source)[:200]
        date = str(data.get("date", ""))[:10]
        for item in data["indicators"]:
            if not isinstance(item, dict):
                rejected += 1
                continue
            info = {"source": str(item.get("source") or source)[:200], "date": str(item.get("date") or date)[:10],
                    "note": str(item.get("note") or "")[:300]}
            if item.get("type") == "package":
                versions = item.get("versions") or []
                if isinstance(versions, str):
                    versions = [v.strip() for v in versions.split(",") if v.strip()]
                info.update(ecosystem=item.get("ecosystem", ""), versions=versions, all_versions=not versions)
            if _add(store, str(item.get("type")), item.get("value", ""), info):
                added += 1
                date = max(date, info["date"])
            else:
                rejected += 1
    else:
        records = data if isinstance(data, list) else [data]
        for record in records:
            if not isinstance(record, dict) or "affected" not in record:
                raise ValueError("unrecognised intelligence format (expected 'indicators' or OSV records)")
            a, r = _osv(record, store, source)
            added, rejected = added + a, rejected + r
            date = max(date, str(record.get("modified", ""))[:10])
    if added:
        store["sources"] = [s for s in store["sources"] if s["name"] != source]
        store["sources"].append({"name": source, "date": date, "imported": dt.date.today().isoformat(), "indicators": added})
        os.makedirs(os.path.dirname(os.path.abspath(store_path)), exist_ok=True)
        tmp = store_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(store, fh, sort_keys=True)
        os.replace(tmp, store_path)
    return added, rejected


def age_days(date: str) -> int | None:
    try:
        return (dt.date.today() - dt.date.fromisoformat(date)).days
    except ValueError:
        return None


def _hit(rule: str, path: str, evidence: str, info: dict, line: int = 0, **kw) -> Finding:
    meta = RULES[rule]
    age = age_days(info.get("date", ""))
    note = f"source={info.get('source', '?')} date={info.get('date') or 'unknown'}" + (f" age={age}d" if age is not None else "")
    if info.get("note"):
        note += f" ref={info['note']}"
    return Finding(rule, path, kw.get("severity", meta.severity), kw.get("confidence", meta.confidence),
                   excerpt(evidence), line, line, note=excerpt(note + (" " + kw["extra"] if kw.get("extra") else ""), 300))


def match_intel(store: dict, files: list[dict], urls: set, deps: list[dict]) -> tuple[list[Finding], bool]:
    """Return findings and whether any match is exact (drives the known-malicious verdict)."""
    if not store:
        return [], False
    out: list[Finding] = []
    exact = False
    for f in files:
        info = store["sha256"].get(f["sha256"])
        if info:
            out.append(_hit("ES-INTEL-001", f["path"], f["sha256"], info, extra="exact hash"))
            exact = True
    for url, path in sorted(urls):
        info = store["url"].get(url) or store["url"].get(url.rstrip("/"))
        if info:
            out.append(_hit("ES-INTEL-002", path, url, info, extra="exact URL"))
            exact = True
            continue
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            continue
        labels = host.split(".")
        for i in range(len(labels) - 1):
            info = store["domain"].get(".".join(labels[i:]))
            if info:
                same = i == 0
                out.append(_hit("ES-INTEL-002", path, url, info, confidence="high" if same else "medium",
                                extra="exact domain" if same else "subdomain match (heuristic)"))
                exact = exact or same
                break
    for dep in deps:
        info = store["package"].get(_norm_pkg(dep["ecosystem"], dep["name"]))
        if not info:
            continue
        version = dep["spec"].lstrip("=v ")
        label = f"{dep['ecosystem']} {dep['name']} {dep['spec']}"
        if info.get("all_versions") or version in info.get("versions", []):
            out.append(_hit("ES-INTEL-003", dep["path"], label, info, dep["line"], extra="exact package/version"))
            exact = True
        elif not re.fullmatch(r"\d+(\.\d+){1,3}([\w.+\-]*)", version):
            out.append(_hit("ES-INTEL-003", dep["path"], label, info, dep["line"], severity="MEDIUM", confidence="low",
                            extra="name match, version unresolved (heuristic)"))
    return out, exact
