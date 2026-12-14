"""Terminal, JSON, HTML and SARIF rendering. Every repository-derived string is sanitised."""
from __future__ import annotations

import html
import json
import shutil
import textwrap

from .intel import STALE_DAYS, age_days
from .model import SEVERITIES, clean
from .rules import RULES

_COLOR = {"CRITICAL": "1;97;41", "HIGH": "1;91", "MEDIUM": "33", "LOW": "36", "INFO": "90"}
DISCLAIMER = "Static triage only. No result here establishes that a repository is safe."


def visible(report: dict, minimum: str) -> list[dict]:
    floor = SEVERITIES.index(minimum)
    return [f for f in report["findings"] if SEVERITIES.index(f["severity"]) >= floor]


def as_json(data: dict) -> str:
    # ensure_ascii escapes bidi/control characters so the file itself is safe to cat.
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


class Paint:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def __call__(self, code: str, text: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.enabled else text


def _wrap(text: str, width: int, indent: str) -> str:
    return "\n".join(textwrap.wrap(text, width - len(indent), initial_indent="", subsequent_indent="") or [""]).replace("\n", "\n" + indent)


def _where(f: dict) -> str:
    path = clean(f["path"])
    line, offset = int(f["line"]), int(f["offset"])  # reports being compared are untrusted
    if line:
        return f"{path}:{line}"
    return f"{path} @0x{offset:x}" if offset >= 0 else path


def terminal(report: dict, minimum: str = "INFO", color: bool = False, limit: int = 40) -> str:
    p = Paint(color)
    width = max(70, min(shutil.get_terminal_size((100, 24)).columns, 130))
    rule = p("32", "─" * width)
    cov = report["coverage"]
    out = [rule, p("1;92", " EL_SCRIPTO") + p("32", f"  offline repository triage  v{report['version']}"), rule,
           f" {p('32', 'Target  ')} {clean(report['target'])}   ({report['mode']})",
           f" {p('32', 'Verdict ')} " + p("1;92" if report["score"] < 10 else "1;93" if report["score"] < 40 else "1;91", report["verdict"]),
           f" {p('32', 'Priority')} {report['score']}/100  (triage order, not a malware probability)",
           f" {p('32', 'Coverage')} {cov['analyzed']} analyzed · {cov['partial']} partial · {cov['not_analyzed']} not analyzed · "
           f"{cov['files']} total · {cov['bytes'] / 1e6:.1f} MB",
           f" {p('32', 'Findings')} " + "  ".join(p(_COLOR[s], f"{s} {report['counts'][s]}") for s in reversed(SEVERITIES)),
           f" {p('32', 'Elapsed ')} {report['run']['elapsed_seconds']:.2f}s"]
    for src in report.get("intelligence", []):
        age = age_days(src.get("date", ""))
        stale = "  STALE" if age is None or age > STALE_DAYS else ""
        out.append(f" {p('32', 'Intel   ')} {clean(src['name'])} dated {clean(src.get('date') or 'unknown')}{p('33', stale)}")
    shown = visible(report, minimum)
    correlated = [f for f in shown if f["rule"].startswith("ES-CORR")]
    if correlated:
        out += ["", p("1;92", " CORRELATED EVIDENCE")]
        for f in correlated[:15]:
            out.append(f"  {p(_COLOR[f['severity']], f['severity'].ljust(8))} {RULES[f['rule']].title} — {_where(f)}"
                       + (f"  [{clean(f['note'])}]" if f["note"] else ""))
    if shown:
        out += ["", p("1;92", " FINDINGS (highest priority first)")]
    for f in shown[:limit]:
        meta = RULES.get(f["rule"])
        more = f"  (+{f['count'] - 1} similar)" if f["count"] > 1 else ""
        out.append(f"\n {p(_COLOR[f['severity']], f['severity'].ljust(8))} {p('32', f['rule'])}  {meta.title if meta else ''}"
                   f"  [confidence: {f['confidence']}]{more}")
        out.append(f"   {p('92', _where(f))}")
        if f["evidence"]:
            out.append(f"   > {f['evidence'][: width - 6]}")
        if meta and f["severity"] not in ("INFO", "LOW"):
            out.append("   " + _wrap(meta.explanation, width, "   "))
            out.append("   " + p("90", "check: ") + _wrap(meta.investigate, width, "          "))
        if f["note"]:
            out.append("   " + p("90", "note: " + clean(f["note"])))
    if len(shown) > limit:
        out.append(f"\n … {len(shown) - limit} more findings; use --format json or html for all.")
    hidden = len(report["findings"]) - len(shown)
    if hidden:
        out.append(f" {hidden} finding(s) below --min-severity not shown (verdict and score include them).")
    if cov["notes"]:
        out += ["", p("1;92", " COVERAGE GAPS")] + [f"  - {clean(n)}"[:width] for n in cov["notes"][:10]]
        if len(cov["notes"]) > 10:
            out.append(f"  … {len(cov['notes']) - 10} more")
    out += [rule, p("90", " " + DISCLAIMER)]
    return "\n".join(out) + "\n"


def terminal_compare(diff: dict, color: bool = False) -> str:
    p = Paint(color)
    out = [p("1;92", "EL_SCRIPTO differential analysis"),
           f"verdict  {clean(str(diff['verdict']['old']))}  ->  {clean(str(diff['verdict']['new']))}",
           f"priority {clean(str(diff['score']['old']))}  ->  {clean(str(diff['score']['new']))}"]
    if diff["min_severity"]["old"] != diff["min_severity"]["new"]:
        out.append("WARNING: the reports were filtered with different --min-severity values")
    for key in ("new_binaries", "install_hooks_changed", "dependencies_added", "dependencies_removed", "destinations_added",
                "destinations_removed", "files_added", "files_removed", "files_changed", "coverage_notes_added"):
        items = diff[key]
        if items:
            out.append("\n" + p("32", f"{key.replace('_', ' ').upper()} ({len(items)})"))
            out += [f"  {clean(str(i))}" for i in items[:30]]
            if len(items) > 30:
                out.append(f"  … {len(items) - 30} more")
    for key, sign in (("findings_new", "+"), ("findings_resolved", "-")):
        if diff[key]:
            out.append("\n" + p("32", f"{key.replace('_', ' ').upper()} ({len(diff[key])})"))
            for f in diff[key][:30]:
                out.append(f"  {sign} {p(_COLOR.get(f['severity'], '0'), clean(str(f['severity'])).ljust(8))} "
                           f"{clean(f['rule'])}  {_where(f)}")
    changes = sum(len(v) for v in diff.values() if isinstance(v, list))
    if not changes:
        out.append("\nNo differences in files, findings, dependencies or destinations.")
    cov = diff["coverage"]
    out.append("\ncoverage " + "  ".join(f"{k}: {clean(str(v['old']))}->{clean(str(v['new']))}" for k, v in cov.items()))
    return "\n".join(out) + "\n"


def as_html(report: dict, minimum: str = "INFO") -> str:
    e = lambda s: html.escape(clean(str(s)), quote=True)  # noqa: E731
    rows = []
    for f in visible(report, minimum):
        m = RULES[f["rule"]]
        rows.append(
            f"<section class='f {f['severity']}'><h3><b>{f['severity']}</b> {e(f['rule'])} — {e(m.title)}</h3>"
            f"<p class='w'>{e(_where(f))} · confidence {e(f['confidence'])} · {e(m.category)} · ATT&amp;CK {e(m.attack)}</p>"
            f"<pre>{e(f['evidence'])}</pre><p>{e(m.explanation)}</p><p><i>Legitimate use:</i> {e(m.legitimate)}</p>"
            f"<p><i>Investigate:</i> {e(m.investigate)}</p>" + (f"<p><i>Note:</i> {e(f['note'])}</p>" if f["note"] else "") + "</section>")
    cov = report["coverage"]
    counts = " · ".join(f"{s} {report['counts'][s]}" for s in reversed(SEVERITIES))
    notes = "".join(f"<li>{e(n)}</li>" for n in cov["notes"][:500])
    files = "".join(f"<tr><td>{e(f['path'])}</td><td>{e(f['type'])}</td><td>{f['size']}</td><td>{e(f['coverage'])}</td>"
                    f"<td>{e(f['sha256'])}</td></tr>" for f in report["files"][:5000])
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>El_Scripto report</title><style>
body{{background:#050805;color:#b8f5b8;font:14px/1.5 ui-monospace,Consolas,monospace;max-width:1000px;margin:auto;padding:16px}}
h1,h2{{color:#39ff6a}} .f{{border:1px solid #1d3b1d;border-left:5px solid #555;padding:4px 14px;margin:12px 0}}
.CRITICAL{{border-left-color:#ff2d2d}} .HIGH{{border-left-color:#ff7a45}} .MEDIUM{{border-left-color:#e6c229}}
.LOW{{border-left-color:#35b8c4}} h3{{font-size:14px}} .w{{color:#39ff6a}}
pre{{background:#000;padding:8px;white-space:pre-wrap;word-break:break-all}}
table{{border-collapse:collapse;width:100%;font-size:12px}} td{{border:1px solid #1d3b1d;padding:2px 6px;word-break:break-all}}
</style></head><body>
<h1>EL_SCRIPTO — {e(report['target'])}</h1>
<p><b>Verdict:</b> {e(report['verdict'])}<br><b>Triage priority:</b> {report['score']}/100 (not a malware probability)<br>
<b>Coverage:</b> {cov['analyzed']} analyzed, {cov['partial']} partial, {cov['not_analyzed']} not analyzed, {cov['files']} total<br>
<b>Findings:</b> {counts}<br><b>Elapsed:</b> {report['run']['elapsed_seconds']:.2f}s · mode {e(report['mode'])}</p>
<p>{DISCLAIMER}</p>
<h2>Findings</h2>{''.join(rows) or '<p>None at this severity threshold.</p>'}
<h2>Coverage gaps</h2><ul>{notes or '<li>None recorded.</li>'}</ul>
<h2>Inventory</h2><table><tr><td>path</td><td>type</td><td>bytes</td><td>coverage</td><td>sha256</td></tr>{files}</table>
</body></html>
"""


def as_sarif(report: dict, minimum: str = "INFO") -> str:
    from urllib.parse import quote
    found = visible(report, minimum)
    used = sorted({f["rule"] for f in found})
    level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
    security = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0", "INFO": "0.0"}
    results = []
    for f in found:
        location: dict = {"artifactLocation": {"uri": quote(f["path"].split("!")[0], errors="replace")}}
        if f["line"]:
            location["region"] = {"startLine": f["line"], "endLine": max(f["line"], f["end_line"])}
        elif f["offset"] >= 0:
            location["region"] = {"byteOffset": f["offset"]}
        results.append({"ruleId": f["rule"], "ruleIndex": used.index(f["rule"]), "level": level[f["severity"]],
                        "message": {"text": f"{RULES[f['rule']].title}: {f['evidence']}"},
                        "locations": [{"physicalLocation": location}],
                        "properties": {"confidence": f["confidence"], "severity": f["severity"], "member": f["path"],
                                       "security-severity": security[f["severity"]]}})
    rules = [{"id": r, "shortDescription": {"text": RULES[r].title}, "fullDescription": {"text": RULES[r].explanation},
              "help": {"text": RULES[r].investigate}, "properties": {"category": RULES[r].category, "attack": RULES[r].attack}} for r in used]
    return as_json({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "El_Scripto", "version": report["version"], "rules": rules}},
                  "results": results,
                  "properties": {"verdict": report["verdict"], "score": report["score"], "coverage": report["coverage"]}}],
    })
