"""Differential analysis of two JSON reports. Reports are treated as untrusted data."""
from __future__ import annotations

import json
import os

MAX_REPORT = 300_000_000


def load_report(path: str) -> dict:
    if os.path.getsize(path) > MAX_REPORT:
        raise ValueError(f"report too large: {path}")
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or data.get("tool") != "El_Scripto" or data.get("format") != 1:
        raise ValueError(f"not an El_Scripto JSON report: {path}")
    return data


def _key(f: dict) -> tuple:
    # Line numbers are excluded so unrelated edits do not make a finding look new.
    return (f["rule"], f["path"], f["evidence"])


def compare(old: dict, new: dict) -> dict:
    a = {f["path"]: f for f in old["files"]}
    b = {f["path"]: f for f in new["files"]}
    added = sorted(set(b) - set(a))
    removed = sorted(set(a) - set(b))
    changed = sorted(p for p in set(a) & set(b) if a[p]["sha256"] != b[p]["sha256"])
    binaries = {f["path"] for f in new["findings"] if f["rule"] in ("ES-BIN-001", "ES-BIN-002")}
    hooks = set(old.get("install_files", [])) | set(new.get("install_files", []))
    deps = lambda r: {f"{d['ecosystem']} {d['name']} {d['spec']} ({d['path']})" for d in r.get("dependencies", [])}  # noqa: E731
    old_keys = {_key(f) for f in old["findings"]}
    new_keys = {_key(f) for f in new["findings"]}
    return {
        "tool": "El_Scripto", "comparison": {"old": old.get("target"), "new": new.get("target")},
        "verdict": {"old": old["verdict"], "new": new["verdict"]},
        "score": {"old": old["score"], "new": new["score"]},
        "files_added": added, "files_removed": removed, "files_changed": changed,
        "new_binaries": sorted(binaries & set(added + changed)),
        "install_hooks_changed": sorted(hooks & set(added + removed + changed)),
        "dependencies_added": sorted(deps(new) - deps(old)),
        "dependencies_removed": sorted(deps(old) - deps(new)),
        "destinations_added": sorted(set(new.get("destinations", [])) - set(old.get("destinations", []))),
        "destinations_removed": sorted(set(old.get("destinations", [])) - set(new.get("destinations", []))),
        "findings_new": [f for f in new["findings"] if _key(f) not in old_keys],
        "findings_resolved": [f for f in old["findings"] if _key(f) not in new_keys],
        "coverage": {k: {"old": old["coverage"].get(k), "new": new["coverage"].get(k)}
                     for k in ("files", "analyzed", "partial", "not_analyzed")},
        "coverage_notes_added": sorted(set(new["coverage"]["notes"]) - set(old["coverage"]["notes"])),
        "mode": {"old": old.get("mode"), "new": new.get("mode")},
        "min_severity": {"old": old.get("min_severity", "INFO"), "new": new.get("min_severity", "INFO")},
    }
