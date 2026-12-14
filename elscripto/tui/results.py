"""Results dashboard, findings explorer, finding detail, source viewer, history and comparison."""
from __future__ import annotations

import os

from ..compare import compare
from ..model import CONFIDENCES, SEVERITIES
from ..report import DISCLAIMER
from ..rules import RULES
from . import screens, store
from .ui import App, Cursor, SEVERITY_ROLE, draw_list, nav, shorten, wrap

UNSAFE_NOTE = "A low score or an empty list is not evidence that a repository is safe."


def where(f: dict) -> str:
    if f["line"]:
        return f"{f['path']}:{f['line']}"
    return f"{f['path']} @0x{f['offset']:x}" if f["offset"] >= 0 else f["path"]


def title_of(f: dict) -> str:
    meta = RULES.get(f["rule"])
    return meta.title if meta else f["rule"]


def is_binary_or_archive(f: dict) -> bool:
    return f["rule"].startswith(("ES-BIN", "ES-ARC")) or "!" in f["path"]


def is_supply(f: dict) -> bool:
    meta = RULES.get(f["rule"])
    return bool(meta) and meta.category == "Supply chain"


def rank(f: dict) -> tuple:
    return (-SEVERITIES.index(f["severity"]), -CONFIDENCES.index(f["confidence"]), f["path"], f["line"])


# --------------------------------------------------------------------------- dashboard
def dashboard(app: App, outcome: dict) -> None:
    report = outcome["report"]
    cursor = Cursor()
    while True:
        found = report["findings"]
        cov = report["coverage"]
        floor = outcome.get("min", "INFO")
        sections = []  # (label, role, count, action)

        def add(label, items, action, role="text"):
            count = len(items)
            sections.append((label, role if count else "dim", f"{count:,}", action))

        def explore(label, **preset):
            return lambda: explorer(app, outcome, label, **preset)

        shown = [f for f in found if SEVERITIES.index(f["severity"]) >= SEVERITIES.index(floor)]
        add(f"All findings (≥ {floor})", shown, explore("All findings", min_severity=floor), "accent")
        urgent = [f for f in found if f["severity"] in ("CRITICAL", "HIGH")]
        add("Highest priority", urgent, explore("Highest priority", min_severity="HIGH"), "danger")
        for sev in reversed(SEVERITIES):
            group = [f for f in found if f["severity"] == sev]
            if group:
                add(f"  {sev}", group, explore(sev, only_severity=sev), SEVERITY_ROLE[sev])
        for conf in reversed(CONFIDENCES):
            group = [f for f in found if f["confidence"] == conf]
            add(f"  {conf} confidence", group, explore(f"{conf} confidence", confidence=conf))
        for label, test in (("Correlated behaviours", lambda f: f["rule"].startswith("ES-CORR")),
                            ("Binary and archive findings", is_binary_or_archive),
                            ("Supply-chain concerns", is_supply)):
            add(label, [f for f in found if test(f)], explore(label, only=test))
        skipped = [f for f in report["files"] if f["coverage"] in ("skipped", "failed", "unsupported", "partial")]
        add("Skipped, partial and unsupported", skipped, lambda: listing(app, "Not fully analysed", [
            f"{f['coverage']:<12}{f['path']}" + (f"  ({f['reason']})" if f["reason"] else "") for f in skipped]),
            "warn")
        add("Coverage notes", cov["notes"], lambda: listing(app, "Coverage notes", cov["notes"]), "warn")
        add("Network destinations", report["destinations"],
            lambda: listing(app, "Destinations (never contacted)", report["destinations"]))
        deps = [f"{d['ecosystem']} {d['name']} {d['spec']}  ({d['path']})" for d in report["dependencies"]]
        add("Declared dependencies", deps, lambda: listing(app, "Dependencies", deps))
        add("Install and build files", report["install_files"],
            lambda: listing(app, "Install and build files", report["install_files"]))
        add("Files inventory", report["files"], lambda: listing(app, "Inventory", [
            f"{f['path']}  ·  {f['type'] or '?'}  ·  {f['size']:,} B  ·  {f['coverage']}  ·  {f['sha256'][:16]}"
            for f in report["files"]]))
        sections.append(("Export report…", "accent", "", lambda: export(app, outcome)))

        cv, (x, y, w, h) = app.frame("Results", "↑↓ move · Enter open · / search findings · e export · Esc back", [
            "Each row opens the matching detail. Counts come from this report.",
            "Priority orders triage; it is not a probability of malware.", UNSAFE_NOTE])
        top = 9 if h >= 18 else 6
        px, py, pw, _ = cv.panel(x, y, w, top, f"Overview · {report['target']} · {report['mode']}")
        worst = "danger" if report["score"] >= 40 else "warn" if report["score"] >= 10 else "title"
        cv.put(px, py, report["verdict"], worst, width=pw, bold=True)
        end = cv.put(px, py + 1, f"Triage priority {report['score']:>3}/100 ", width=pw)
        cv.meter(end, py + 1, max(8, min(30, pw - (end - px) - 1)), report["score"] / 100, worst)
        done = cov["analyzed"] / max(1, cov["files"])
        end = cv.put(px, py + 2, f"Coverage        {done:>4.0%}    ", width=pw)
        cv.meter(end, py + 2, max(8, min(30, pw - (end - px) - 1)), done)
        cv.put(px, py + 3, f"{cov['analyzed']:,} analysed · {cov['partial']:,} partial · {cov['not_analyzed']:,} not analysed"
                           f" · {cov['files']:,} files · {report['run']['elapsed_seconds']:.2f}s",
               "warn" if cov["partial"] or cov["not_analyzed"] else "dim", width=pw)
        if top == 9:
            cx = px
            for sev in reversed(SEVERITIES):
                n = report["counts"][sev]
                cx = cv.put(cx, py + 4, f"{sev} {n}   ", SEVERITY_ROLE[sev] if n else "dim", width=px + pw - cx)
            cv.put(px, py + 5, DISCLAIMER, "dim", width=pw)
            notice = " · ".join(outcome.get("notices", []))
            cv.put(px, py + 6, notice or UNSAFE_NOTE, "warn" if notice else "dim", width=pw)
        left = w if w < 96 else w // 2
        inner = cv.panel(x, y + top, left, h - top, "Sections", focus=True)
        draw_list(cv, inner, cursor, [(s[0], s[1], s[2]) for s in sections])
        if left < w:
            rx, ry, rw, rh = cv.panel(x + left + 1, y + top, w - left - 1, h - top, "Look at first")
            row = 0
            for f in sorted(found, key=rank):
                if row + 2 > rh:
                    break
                cv.put(rx, ry + row, f"{f['severity']:<9}{title_of(f)}", SEVERITY_ROLE[f["severity"]], width=rw)
                cv.put(rx + 9, ry + row + 1, shorten(where(f), rw - 9), "dim", width=rw - 9)
                row += 2
            if not found:
                for i, text in enumerate(wrap("No findings from the implemented rules. " + UNSAFE_NOTE, rw)):
                    cv.put(rx, ry + i, text, "text", width=rw)
        key = app.read()
        move = nav(key)
        if move == "back":
            return
        if key == "e":
            export(app, outcome)
        elif key == "/":
            query = app.prompt("Search findings")
            if query:
                explorer(app, outcome, "Search", query=query)
        elif move in ("select", "right"):
            sections[cursor.sel][3]()
        else:
            cursor.move(move, len(sections))


def listing(app: App, title: str, items: list[str]) -> None:
    """Searchable read-only list; Enter shows the whole entry."""
    cursor, query = Cursor(), ""
    while True:
        shown = [i for i in items if query.lower() in i.lower()]
        cv, (x, y, w, h) = app.frame(title, "↑↓ scroll · Enter expand · / search · Esc back")
        inner = cv.panel(x, y, w, h, f"{title} · {len(shown):,}" + (f" matching “{query}”" if query else ""), focus=True)
        draw_list(cv, inner, cursor, [(i, "text") for i in shown])
        if not shown:
            cv.put(inner[0], inner[1], "Nothing recorded.", "dim")
        key = app.read()
        move = nav(key)
        if move == "back":
            return
        if key == "/":
            typed = app.prompt("Search", query)
            if typed is not None:
                query, cursor = typed, Cursor()
        elif move == "select" and shown:
            app.message(title, shown[cursor.sel])
        else:
            cursor.move(move, len(shown))


def export(app: App, outcome: dict) -> None:
    fmt = 0
    cursor = Cursor()
    while True:
        cv, (x, y, w, h) = app.frame("Export", "↑↓ choose format · Enter export · Esc back")
        inner = cv.panel(x, y, w, 6, "Report format", focus=True)
        draw_list(cv, inner, cursor, [(f, "text") for f in screens.FORMATS])
        move = nav(app.read())
        if move == "back":
            return
        cursor.move(move, len(screens.FORMATS))
        if move != "select":
            continue
        fmt = screens.FORMATS[cursor.sel]
        ext = "txt" if fmt == "terminal" else fmt
        path = app.prompt("Export to", os.path.join(os.path.expanduser("~"), f"el_scripto-{outcome['report']['target']}.{ext}"))
        if not path:
            continue
        path = os.path.abspath(os.path.expanduser(path))
        if os.path.exists(path) and not app.confirm(f"Overwrite {path}?"):
            continue
        try:
            done = screens.write_report(outcome["report"], fmt, outcome.get("min", "INFO"), path, outcome.get("target") or outcome.get("root") or "")
        except (OSError, ValueError) as exc:
            app.message("Export failed", str(exc))
            continue
        app.message("Exported", done)
        return


# --------------------------------------------------------------------------- findings explorer
SORTS = ("priority", "confidence", "path", "rule")
GROUPS = ("none", "file", "correlated")


def select_findings(found: list[dict], flt: dict) -> list:
    """Apply filters, sorting and grouping. Returns rows: ('head', text) or ('item', finding)."""
    query = flt["query"].lower()
    items = []
    for f in found:
        meta = RULES.get(f["rule"])
        if SEVERITIES.index(f["severity"]) < SEVERITIES.index(flt["min_severity"]):
            continue
        if flt["only_severity"] and f["severity"] != flt["only_severity"]:
            continue
        if flt["confidence"] and f["confidence"] != flt["confidence"]:
            continue
        if flt["category"] and (not meta or meta.category != flt["category"]):
            continue
        if flt["only"] and not flt["only"](f):
            continue
        if query and query not in f"{f['rule']} {title_of(f)} {f['path']} {f['evidence']} {f['note']}".lower():
            continue
        items.append(f)
    keys = {"priority": rank, "confidence": lambda f: (-CONFIDENCES.index(f["confidence"]), rank(f)),
            "path": lambda f: (f["path"], f["line"]), "rule": lambda f: (f["rule"], f["path"], f["line"])}
    items.sort(key=keys[flt["sort"]])
    if flt["group"] == "none":
        return [("item", f) for f in items]
    if flt["group"] == "correlated":
        linked = {f["path"] for f in found if f["rule"].startswith("ES-CORR")}
        items = [f for f in items if f["path"] in linked]
    groups: dict[str, list] = {}
    for f in items:
        groups.setdefault(f["path"], []).append(f)
    rows = []
    for path, group in groups.items():
        rows.append(("head", f"{path}  ({len(group)})"))
        rows += [("item", f) for f in group]
    return rows


def new_filter(**preset) -> dict:
    return {"min_severity": "INFO", "only_severity": "", "confidence": "", "category": "", "only": None, "query": "",
            "sort": "priority", "group": "none"} | preset


def explorer(app: App, outcome: dict, label: str, **preset) -> None:
    report = outcome["report"]
    flt = new_filter(**preset)
    cursor, expanded, preview_focus, scroll = Cursor(), set(), False, 0
    categories = [""] + sorted({RULES[f["rule"]].category for f in report["findings"] if f["rule"] in RULES})

    def cycle(values, current):
        return values[(values.index(current) + 1) % len(values)]

    while True:
        rows = select_findings(report["findings"], flt)
        lines, owner = [], []  # screen rows, and the finding/header each belongs to
        for index, (kind, value) in enumerate(rows):
            if kind == "head":
                lines.append((f"◇ {value}", "accent"))
            else:
                mark = "▾" if id(value) in expanded else "·"
                lines.append((f"{mark} {value['severity']:<9}{title_of(value)}", SEVERITY_ROLE[value["severity"]],
                              shorten(where(value), 36)))
            owner.append(index)
        cv, (x, y, w, h) = app.frame(f"Findings · {label}",
                                     "Enter open · e expand · / search · v n t filter · o sort · g group · r reset", [
            "v  minimum severity", "n  confidence", "t  category", "o  sort order",
            "g  group by file, or files with correlated evidence", "/  text search", "e  show evidence inline",
            "r  clear filters", "Tab  move to the preview panel"])
        cv.put(x, y, f"severity ≥ {flt['only_severity'] or flt['min_severity']}  confidence {flt['confidence'] or 'any'}  "
                     f"category {flt['category'] or 'all'}  sort {flt['sort']}  group {flt['group']}  "
                     f"search {flt['query'] or '—'}", "accent", width=w)
        preview_h = min(10, max(0, h // 3)) if h >= 16 else 0
        inner = cv.panel(x, y + 1, w, h - 1 - preview_h, f"{sum(k == 'item' for k, _ in rows):,} findings", focus=not preview_focus)
        current = rows[min(cursor.sel, len(rows) - 1)] if rows else None
        # Expanded evidence is drawn as extra, non-selectable rows under its finding.
        display, positions = [], []
        for index, line in zip(owner, lines):
            positions.append(len(display))
            display.append((line, index))
            kind, value = rows[index]
            if kind == "item" and id(value) in expanded:
                for text in wrap("> " + (value["evidence"] or "(no excerpt)"), inner[2] - 8)[:4]:
                    display.append((("      " + text, "dim"), None))
                if value["note"]:
                    display.append((("      note: " + value["note"], "dim"), None))
        ih = inner[3]
        if rows:
            cursor.sel = max(0, min(cursor.sel, len(rows) - 1))
            at = positions[cursor.sel]
            extra = 1
            while at + extra < len(display) and display[at + extra][1] is None:
                extra += 1
            if at < cursor.top:
                cursor.top = at
            elif at + extra > cursor.top + ih:
                cursor.top = max(0, min(at, at + extra - ih))
            cursor.top = max(0, min(cursor.top, len(display) - ih))
            cursor.page = max(1, ih - 1)
        else:
            cv.put(inner[0], inner[1], "No findings match. " + UNSAFE_NOTE, "dim", width=inner[2])
        for i, (line, index) in enumerate(display[cursor.top:cursor.top + ih]):
            chosen = index is not None and index == cursor.sel
            role = "select" if chosen else line[1]
            cv.line(inner[0], inner[1] + i, inner[2], ("◆ " if chosen else "  ") + line[0], role)
            if len(line) > 2 and inner[2] > 70:
                note = line[2]
                cv.put(inner[0] + inner[2] - len(note) - 1, inner[1] + i, " " + note, role if chosen else "dim")
        if preview_h >= 3 and current and current[0] == "item":
            f = current[1]
            px, py, pw, ph = cv.panel(x, y + h - preview_h, w, preview_h, f["rule"], focus=preview_focus)
            text = [(f"{where(f)}", "accent"), ("> " + (f["evidence"] or "(no excerpt)"), "text")]
            if f["rule"] in RULES:
                text += [(RULES[f["rule"]].explanation, "text"), ("Check: " + RULES[f["rule"]].investigate, "dim")]
            flat = [(t, role) for s, role in text for t in wrap(s, pw)]
            scroll = max(0, min(scroll, len(flat) - ph))
            for i, (t, role) in enumerate(flat[scroll:scroll + ph]):
                cv.put(px, py + i, t, role, width=pw)
        key = app.read()
        move = nav(key)
        if move == "back":
            return
        if key == "tab":
            preview_focus = not preview_focus
        elif preview_focus and move in ("up", "down"):
            scroll += 1 if move == "down" else -1
        elif key == "/":
            typed = app.prompt("Search findings", flt["query"])
            if typed is not None:
                flt["query"], cursor = typed, Cursor()
        elif key == "v":
            flt["only_severity"] = ""
            flt["min_severity"], cursor = cycle(SEVERITIES, flt["min_severity"]), Cursor()
        elif key == "n":
            flt["confidence"], cursor = cycle(("",) + CONFIDENCES, flt["confidence"]), Cursor()
        elif key == "t":
            flt["category"], cursor = cycle(categories, flt["category"]), Cursor()
        elif key == "o":
            flt["sort"] = cycle(SORTS, flt["sort"])
        elif key == "g":
            flt["group"], cursor = cycle(GROUPS, flt["group"]), Cursor()
        elif key == "r":
            flt, cursor = new_filter(), Cursor()
        elif key in ("e", " ") and current and current[0] == "item":
            expanded ^= {id(current[1])}
        elif move in ("select", "right") and current and current[0] == "item":
            detail(app, outcome, current[1])
        else:
            cursor.move(move, len(rows))
            if move:
                scroll = 0


# --------------------------------------------------------------------------- detail and source
def detail_lines(report: dict, f: dict) -> list:
    meta = RULES[f["rule"]]
    role = SEVERITY_ROLE[f["severity"]]
    more = f" (+{f['count'] - 1} similar in this file)" if f["count"] > 1 else ""
    location = where(f) + (f"-{f['end_line']}" if f["end_line"] > f["line"] else "") + (f"  in {f['scope']}" if f["scope"] else "")
    related = [o for o in report["findings"] if o is not f and (o["path"] == f["path"] or (o["path"] and o["path"] in f["note"]))]
    lines = [(f"{f['rule']}  {meta.title}", "title"), meta.explanation, "",
             (f"Severity {f['severity']}   Confidence {f['confidence']}{more}", role),
             (location, "accent"), "",
             ("Sanitised excerpt", "accent"), "> " + (f["evidence"] or "(no excerpt)")]
    if f["note"]:
        lines.append(("note: " + f["note"], "dim"))
    lines += ["", ("Related evidence", "accent")]
    lines += [(f"{o['severity']:<9}{o['rule']}  {title_of(o)}  ·  {where(o)}", SEVERITY_ROLE[o["severity"]])
              for o in sorted(related, key=rank)[:20]] or [("None recorded in the same file.", "dim")]
    lines += ["", ("Possible legitimate explanations", "accent"), meta.legitimate,
              "", ("MITRE ATT&CK", "accent"), meta.attack or "—",
              "", ("Recommended manual verification", "accent"), meta.investigate]
    return lines


def detail(app: App, outcome: dict, f: dict) -> None:
    report = outcome["report"]
    while app.document("Finding", detail_lines(report, f), "v view source", {"v": "source", "enter": "source"}):
        source_view(app, outcome, f)


def source_view(app: App, outcome: dict, focus: dict) -> None:
    root = outcome.get("root")
    if not root or not os.path.isdir(root):
        if not app.confirm("The scanned directory is not known or no longer exists. Locate it now?", "Source"):
            return
        root = screens.browse(app, "Locate repository", want="dir")
        if not root:
            return
        outcome["root"] = root
    report = outcome["report"]
    record = next((r for r in report["files"] if r["path"] == focus["path"]), {})
    try:
        lines, changed = store.read_source(root, focus["path"], record.get("sha256", ""))
    except (OSError, ValueError) as exc:
        app.message("Source not shown", str(exc))
        return
    marks = sorted((f for f in report["findings"] if f["path"] == focus["path"] and f["line"]), key=lambda f: f["line"])
    marked = {n: f for f in sorted(marks, key=rank, reverse=True) for n in range(f["line"], min(max(f["line"], f["end_line"]), f["line"] + 200) + 1)}
    line = max(1, focus["line"])
    top, left = max(0, line - 6), 0
    while True:
        cv, (x, y, w, h) = app.frame("Source (read-only)", "↑↓ scroll · ←→ pan · n / p finding · Esc back", [
            "Lines with findings are marked. The file is only read, never executed.",
            "Secrets are redacted and control characters are shown escaped."])
        cv.put(x, y, shorten(focus["path"], w), "accent", width=w)
        if changed:
            cv.put(x, y + 1, "This file has changed since the scan: line numbers may not match.", "warn", width=w)
        px, py, pw, ph = cv.panel(x, y + 1 + changed, w, h - 1 - changed, "")
        top = max(0, min(top, len(lines) - ph))
        gutter = len(str(len(lines))) + 3
        for i, text in enumerate(lines[top:top + ph]):
            number = top + i + 1
            f = marked.get(number)
            role = SEVERITY_ROLE[f["severity"]] if f else "text"
            sign = "◆" if number == line else "▸" if f else " "
            body = text.replace("\t", "    ")[left:]
            if number == line:
                cv.line(px, py + i, pw, f"{sign}{number:>{gutter - 3}} │ {body}", "select")
            else:
                cv.put(px, py + i, f"{sign}{number:>{gutter - 3}} │ ", role if f else "dim")
                cv.put(px + gutter + 1, py + i, body, role, width=pw - gutter - 1)
        current = marked.get(line)
        if current:
            cv.put(x + 2, y + h - 1, f" {current['rule']} {title_of(current)} ", SEVERITY_ROLE[current["severity"]], width=w - 6)
        key = app.read()
        move = nav(key)
        if move == "back":
            return
        step = {"up": -1, "down": 1, "pgup": -ph, "pgdn": ph, "home": -len(lines), "end": len(lines)}.get(move or "")
        if step:
            line = max(1, min(len(lines), line + step))
        elif move in ("left", "right"):
            left = max(0, left + (16 if move == "right" else -16))
        elif key in ("n", "p") and marks:
            numbers = sorted({f["line"] for f in marks})
            ahead = [n for n in numbers if n > line] if key == "n" else [n for n in reversed(numbers) if n < line]
            line = min(len(lines), ahead[0] if ahead else numbers[0 if key == "n" else -1])
        if line - 1 < top or line > top + ph:
            top = line - 1 - ph // 3


# --------------------------------------------------------------------------- history
def entry_label(entry: dict) -> str:
    r = entry["report"]
    return f"{entry['saved'].replace('T', ' ')}  {r['target']}  [{r['mode']}]"


def pick_history(app: App, title: str) -> dict | None:
    entries, cursor = store.list_history(), Cursor()
    while True:
        cv, (x, y, w, h) = app.frame(title, "↑↓ · Enter choose · Esc back")
        inner = cv.panel(x, y, w, h, f"{len(entries)} saved scan(s)", focus=True)
        draw_list(cv, inner, cursor, [(entry_label(e), "text", f"{e['report']['score']}/100") for e in entries])
        if not entries:
            cv.put(inner[0], inner[1], "No saved scans yet.", "dim")
        move = nav(app.read())
        if move == "back":
            return None
        if move == "select" and entries:
            return entries[cursor.sel]
        cursor.move(move, len(entries))


def outcome_of(entry: dict) -> dict:
    return {"report": entry["report"], "root": entry["root"], "min": "INFO", "notices": []}


def history(app: App) -> None:
    entries, cursor = store.list_history(), Cursor()
    while True:
        cv, (x, y, w, h) = app.frame("Scan History", "Enter open · c compare · e export · x delete · X delete all · F5", [
            f"Stored in {store.history_dir()}", "c  compare the selected report with another saved one",
            "x  delete the selected report    X  delete every report"])
        low = h - 6 if h > 12 else h
        inner = cv.panel(x, y, w, low, f"{len(entries)} saved scan(s)", focus=True)
        draw_list(cv, inner, cursor, [(entry_label(e), "text", f"{e['report']['score']}/100") for e in entries])
        if not entries:
            cv.put(inner[0], inner[1], "No saved scans yet. Run a scan to create one.", "dim", width=inner[2])
        elif low < h:
            e = entries[cursor.sel]
            px, py, pw, _ = cv.panel(x, y + low, w, h - low, "Selected")
            r = e["report"]
            cv.put(px, py, shorten(e["root"], pw), "accent", width=pw)
            cv.put(px, py + 1, r["verdict"], width=pw)
            cv.put(px, py + 2, "  ".join(f"{s} {r['counts'][s]}" for s in reversed(SEVERITIES)), "dim", width=pw)
            cv.put(px, py + 3, f"{r['coverage']['files']:,} files · {r['coverage']['not_analyzed']:,} not analysed", "dim", width=pw)
        key = app.read()
        move = nav(key)
        if move == "back":
            return
        if key == "f5":
            entries = store.list_history()
        elif key == "X" and entries:
            if app.confirm(f"Permanently delete all {len(entries)} saved reports?"):
                for e in entries:
                    store.delete_entry(e["path"])
                entries = store.list_history()
        elif not entries:
            continue
        elif move == "select":
            dashboard(app, outcome_of(entries[cursor.sel]))
        elif key == "e":
            export(app, outcome_of(entries[cursor.sel]))
        elif key == "c":
            first = entries[cursor.sel]
            other = pick_history(app, "Compare with")
            if other:
                old, new = sorted((first, other), key=lambda e: e["saved"])
                comparison(app, outcome_of(old), outcome_of(new))
        elif key in ("x", "delete"):
            if app.confirm(f"Permanently delete this report?\n{entry_label(entries[cursor.sel])}"):
                store.delete_entry(entries[cursor.sel]["path"])
                entries = store.list_history()
        else:
            cursor.move(move, len(entries))


# --------------------------------------------------------------------------- comparison
def pick_side(app: App, label: str) -> dict | None:
    choices = ["Scan a directory or file now", "Saved scan from history", "JSON report file"]
    cursor = Cursor()
    while True:
        cv, (x, y, w, h) = app.frame(f"Compare · {label}", "↑↓ · Enter choose · Esc cancel")
        inner = cv.panel(x, y, w, 5, f"Source for the {label} side", focus=True)
        draw_list(cv, inner, cursor, [(c, "text") for c in choices])
        move = nav(app.read())
        if move == "back":
            return None
        cursor.move(move, len(choices))
        if move != "select":
            continue
        if cursor.sel == 0:
            target = screens.browse(app, f"{label} repository")
            if target:
                result = screens.run_scan(app, screens.default_config(app, target, app.settings["deep"]) | {"min_severity": "INFO"})
                if result:
                    return result
        elif cursor.sel == 1:
            entry = pick_history(app, f"{label} report")
            if entry:
                return outcome_of(entry)
        else:
            path = screens.browse(app, f"{label} JSON report", want="file")
            if path:
                try:
                    return {"report": store.open_report(path), "root": "", "min": "INFO", "notices": []}
                except (OSError, ValueError) as exc:
                    app.message("Cannot load report", str(exc))


def compare_screen(app: App) -> None:
    old = pick_side(app, "OLD / upstream")
    if old:
        new = pick_side(app, "NEW / fork")
        if new:
            comparison(app, old, new)


def diff_sections(old: dict, new: dict) -> tuple[dict, list]:
    """Turn compare() output into [(title, rows)] where a row is (left, right, role, finding-or-None, side)."""
    a, b = old["report"], new["report"]
    if any(f["evidence"].startswith("[withheld ") for r in (a, b) for f in r["findings"]):
        a, b = store.without_evidence(a), store.without_evidence(b)
    diff = compare(a, b)

    def plain(items, sign, role):
        return [(f"- {i}", "", role, None, None) if sign == "-" else ("", f"+ {i}", role, None, None) for i in items]

    def findings(items, sign, side):
        def label(f):
            return f"{sign} {f['severity']} {where(f)} · {title_of(f)}"

        return [((label(f), "") if sign == "-" else ("", label(f))) + (SEVERITY_ROLE[f["severity"]], f, side)
                for f in sorted(items, key=rank)]

    changed = [(f"~ {p}", f"~ {p}", "accent", None, None) for p in diff["files_changed"]]
    records = {f["path"]: f for f in b["files"]}
    executables = sorted(set(diff["new_binaries"]) | {p for p in diff["files_added"] + diff["files_changed"]
                                                      if records.get(p, {}).get("executable")})
    suspicious = [f for f in diff["findings_new"]
                  if f["rule"].startswith("ES-CORR") or SEVERITIES.index(f["severity"]) >= SEVERITIES.index("MEDIUM")]
    hooks = [(f"  {p}", f"  {p}", "warn", None, None) for p in diff["install_hooks_changed"]]
    coverage = [(f"{k}: {v['old']}", f"{k}: {v['new']}", "text" if v["old"] == v["new"] else "warn", None, None)
                for k, v in diff["coverage"].items()] + plain(diff["coverage_notes_added"], "+", "warn")
    return diff, [
        ("Newly suspicious", findings(suspicious, "+", "new")),
        ("New findings", findings(diff["findings_new"], "+", "new")),
        ("Resolved findings", findings(diff["findings_resolved"], "-", "old")),
        ("Modified files", changed),
        ("Added files", plain(diff["files_added"], "+", "accent")),
        ("Removed files", plain(diff["files_removed"], "-", "dim")),
        ("Changed executables", [("", f"+ {p}", "warn", None, None) for p in executables]),
        ("Modified build hooks", hooks),
        ("Network destinations", plain(diff["destinations_removed"], "-", "dim") + plain(diff["destinations_added"], "+", "warn")),
        ("Dependencies", plain(diff["dependencies_removed"], "-", "dim") + plain(diff["dependencies_added"], "+", "accent")),
        ("Coverage differences", coverage),
    ]


def comparison(app: App, old: dict, new: dict) -> None:
    diff, sections = diff_sections(old, new)
    warnings = []
    for key, label in (("mode", "analysis modes"), ("min_severity", "severity filters")):
        if diff[key]["old"] != diff[key]["new"]:
            warnings.append(f"the reports use different {label}")
    menu, rows_cursor, in_rows, shown = Cursor(), Cursor(), False, -1
    while True:
        cv, (x, y, w, h) = app.frame("Comparison", "↑↓ · Tab switch panel · Enter inspect · Esc back", [
            "Left column is the old side, right column the new side.", "+ added   - removed   ~ modified",
            "Findings are matched on rule, file and evidence, not line number."])
        half = (w - 4) // 2
        px, py, pw, _ = cv.panel(x, y, w, 6, "Old  ◇  New")
        for i, side in enumerate((diff["comparison"]["old"], diff["comparison"]["new"])):
            report = (old if i == 0 else new)["report"]
            cx = px + i * half
            cv.put(cx, py, str(side), "title", width=half - 2)
            cv.put(cx, py + 1, report["verdict"], width=half - 2)
            cv.put(cx, py + 2, f"priority {report['score']}/100 · {report['coverage']['files']:,} files", "accent", width=half - 2)
        cv.put(px, py + 3, "Warning: " + "; ".join(warnings) if warnings else UNSAFE_NOTE,
               "warn" if warnings else "dim", width=pw)
        side_w = min(32, w // 3)
        inner = cv.panel(x, y + 6, side_w, h - 6, "Changes", focus=not in_rows)
        draw_list(cv, inner, menu, [(t, "text" if r else "dim", str(len(r))) for t, r in sections], focus=not in_rows)
        if menu.sel != shown:
            shown, rows_cursor = menu.sel, Cursor()
        title, rows = sections[menu.sel]
        rx, ry, rw, rh = cv.panel(x + side_w + 1, y + 6, w - side_w - 1, h - 6, title, focus=in_rows)
        col = (rw - 1) // 2
        full = []
        if in_rows and rows and rh > 6:  # the columns are narrow: repeat the selected row in full underneath
            left, right, role, _, _ = rows[min(rows_cursor.sel, len(rows) - 1)]
            text = left if left == right else " → ".join(t for t in (left, right) if t)
            full = wrap(text, rw)[:3]
            for i, piece in enumerate(full):
                cv.put(rx, ry + rh - len(full) + i, piece, role, width=rw)
            rh -= len(full) + 1
            cv.put(rx, ry + rh, "─" * rw, "border")
        if not rows:
            cv.put(rx, ry, "No differences.", "dim")
        for i, index in enumerate(rows_cursor.window(len(rows), rh)):
            left, right, role, finding, _ = rows[index]
            cut = (lambda t, n: t if len(t) <= n else t[:n - 1] + "…") if finding else shorten_keep
            style = "select" if in_rows and index == rows_cursor.sel else role
            cv.line(rx, ry + i, col, cut(left, col), style)
            cv.put(rx + col, ry + i, "│", "border")
            cv.line(rx + col + 1, ry + i, rw - col - 1, cut(right, rw - col - 1), style)
        key = app.read()
        move = nav(key)
        if key == "tab":
            in_rows = not in_rows and bool(rows)
        elif move == "back":
            if not in_rows:
                return
            in_rows = False
        elif not in_rows:
            menu.move(move, len(sections))
            in_rows = move in ("select", "right") and bool(rows)
        elif move == "left":
            in_rows = False
        elif move == "select" and rows:
            left, right, _, finding, side = rows[rows_cursor.sel]
            if finding:
                detail(app, old if side == "old" else new, finding)
            else:
                app.message(title, "\n".join(t for t in (left, right) if t))
        else:
            rows_cursor.move(move, len(rows))


def shorten_keep(text: str, width: int) -> str:
    """Shorten from the middle so both the change marker and the file name stay visible."""
    if len(text) <= width or width < 8:
        return text
    return text[:4] + "…" + text[-(width - 5):]
