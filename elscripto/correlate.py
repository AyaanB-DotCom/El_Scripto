"""Cross-signal correlation, deduplication, scoring and verdict.

Correlation is only drawn inside one file, or along an explicit reference (install hook -> script).
"""
from __future__ import annotations

from .model import CONFIDENCES, SEVERITIES, Finding
from .rules import RULES
from .supply import is_install_context, is_updater

WEIGHT = {"INFO": 0, "LOW": 3, "MEDIUM": 10, "HIGH": 30, "CRITICAL": 60}
FACTOR = {"low": 0.5, "medium": 0.75, "high": 1.0}
VERDICTS = ("No significant indicators detected", "Manual review recommended", "Suspicious behavior detected",
            "High-risk behavior detected", "Known-malicious indicator matched")


def _make(rule: str, anchor: Finding, note: str, **kw) -> Finding:
    meta = RULES[rule]
    return Finding(rule, anchor.path, kw.get("severity", meta.severity), kw.get("confidence", meta.confidence),
                   anchor.evidence, anchor.line, anchor.end_line, anchor.offset, anchor.scope, note,
                   sorted(set(anchor.tags)))


def correlate(findings: list[Finding], behaviour: dict[str, list[str]], hooks: list[list[str]],
              files: dict[str, dict]) -> list[Finding]:
    by_path: dict[str, list[Finding]] = {}
    for f in findings:
        by_path.setdefault(f.path, []).append(f)

    hook_targets: dict[str, str] = {}
    for source, target in hooks:
        base = source[:max(source.rfind("/"), source.rfind("!")) + 1]
        hook_targets[base + target.removeprefix("./")] = source

    new: list[Finding] = []
    for path in sorted(set(by_path) | set(behaviour) | set(hook_targets)):
        local = by_path.get(path, [])
        tags = set(behaviour.get(path, ())) | {t for f in local for t in f.tags}
        rules = {f.rule for f in local}

        def anchor(*wanted: str) -> Finding:
            for w in wanted:
                for f in local:
                    if w in f.tags or f.rule == w:
                        return f
            return Finding(local[0].rule, path, "INFO", "low", local[0].evidence, local[0].line, local[0].line) if local \
                else Finding("ES-SUP-001", path, "INFO", "low", "script referenced by install hook")

        python = path.lower().endswith((".py", ".pyw"))
        if not python and {"sensitive", "netsend"} <= tags and "ES-CORR-001" not in rules:
            new.append(_make("ES-CORR-002", anchor("netsend", "sensitive"), "same file; flow not demonstrated"))
        if "persistence" in tags and ("network" in tags or "netsend" in tags):
            new.append(_make("ES-CORR-004", anchor("persistence"), "same file"))

        installed_by = hook_targets.get(path)
        if installed_by or is_install_context(path):
            why = f"run by install hook in {installed_by}" if installed_by else "file runs at install/build time"
            if "sensitive" in tags:
                new.append(_make("ES-CORR-006", anchor("sensitive"), why))
            if tags & {"download", "netsend"} and "exec" in tags and "verified" not in tags:
                new.append(_make("ES-CORR-007", anchor("ES-CORR-003", "ES-EXEC-001", "exec", "download"), why))
            elif path.lower().endswith(".py") and tags & {"network", "exec"} and "ES-SUP-006" not in rules:
                new.append(_make("ES-SUP-006", anchor("network", "exec", "download"), why))
            elif installed_by and tags & {"network", "exec"}:
                new.append(_make("ES-SUP-002", anchor("network", "exec", "download"), why))
        if is_updater(path) and {"download", "exec"} <= tags and "verified" not in tags \
                and rules & {"ES-CORR-003", "ES-EXEC-001", "ES-SUP-011"}:
            new.append(_make("ES-CORR-008", anchor("ES-CORR-003", "ES-EXEC-001", "ES-SUP-011"), "updater filename"))

    # Concealed resources referenced by install-time code.
    concealed = {p for p, info in files.items() if info.get("concealed")}
    for source, names in files.items():
        refs = names.get("refs")
        if not refs:
            continue
        local = by_path.get(source, [])
        for target in sorted(concealed):
            if target != source and target in refs:
                anchor_f = local[0] if local else Finding("ES-SUP-001", source, "INFO", "low")
                item = _make("ES-CORR-009", anchor_f, f"references concealed resource {target}")
                item.evidence = f"reference to {target}"
                new.append(item)
    return findings + new


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen: dict[tuple, Finding] = {}
    for f in findings:
        seen.setdefault((f.rule, f.path, f.line, f.offset), f)
    out = list(seen.values())
    # A demonstrated flow supersedes the weaker rules describing the same line.
    strong = {(f.path, f.line) for f in out if f.rule in ("ES-CORR-001", "ES-CORR-003", "ES-CORR-005")}
    out = [f for f in out if not (f.rule in ("ES-EXEC-002", "ES-CORR-002") and (f.path, f.line) in strong)]
    return sorted(out, key=lambda f: (-SEVERITIES.index(f.severity), -CONFIDENCES.index(f.confidence),
                                      f.path, f.line, f.offset, f.rule))


def score(findings: list[Finding]) -> tuple[int, list[dict]]:
    """Each distinct rule contributes once (its strongest instance): weight x confidence factor, capped at 100."""
    best: dict[str, float] = {}
    for f in findings:
        best[f.rule] = max(best.get(f.rule, 0), WEIGHT[f.severity] * FACTOR[f.confidence])
    parts = [{"rule": r, "points": round(p, 1)} for r, p in sorted(best.items(), key=lambda x: (-x[1], x[0])) if p]
    return min(100, round(sum(p["points"] for p in parts))), parts


def verdict(findings: list[Finding], known_bad: bool, incomplete: bool) -> str:
    if known_bad:
        return VERDICTS[4]
    solid = [f for f in findings if f.confidence != "low"]
    if any(f.severity == "CRITICAL" for f in solid) or len({f.rule for f in solid if f.severity == "HIGH"}) >= 2:
        return VERDICTS[3]
    if any(f.severity in ("HIGH", "CRITICAL") for f in findings):
        return VERDICTS[2]
    if incomplete or any(f.severity == "MEDIUM" for f in findings):
        return VERDICTS[1]
    return VERDICTS[0]
