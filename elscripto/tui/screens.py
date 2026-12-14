"""Main menu, repository browser, scan configuration, live scan, intelligence, encyclopedia, settings, about."""
from __future__ import annotations

import os
import stat
import threading
import time
from collections import deque
from dataclasses import replace

from .. import __version__, intel
from ..cli import _no_follow, check_output, render
from ..engine import scan
from ..inventory import walk
from ..model import CONFIDENCES, SEVERITIES, Limits, clean
from ..rules import RULES
from . import results, store
from .term import open_term
from .ui import App, Cursor, SEVERITY_ROLE, draw_list, nav, shorten, wrap

ART_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "elscripto.txt")
# Character density -> luminance band, so the supplied artwork is tinted without altering it.
_ART_BANDS = ((".,'`", (70, 100, 150)), (":;-~\"", (90, 140, 190)), ("cloi!", (110, 190, 220)),
              ("dxkCJYL", (176, 208, 232)), ("O0KXNWM#@&", (236, 246, 255)))
_ART_COLOR = {c: rgb for chars, rgb in _ART_BANDS for c in chars}


def load_art() -> list[str]:
    try:
        with open(ART_PATH, encoding="utf-8", errors="replace") as fh:
            return [clean(line) for line in fh.read(200_000).rstrip("\n").split("\n")]
    except OSError:
        return []


def draw_art(cv, art: list[str], x: int, y: int, height: int, fade: float = 1.0) -> None:
    """Never scaled. When it is taller than the space, a centred window of whole rows is shown."""
    first = max(0, (len(art) - height) // 2)
    for row, line in enumerate(art[first:first + height]):
        col = 0
        while col < len(line):
            rgb = _ART_COLOR.get(line[col], (150, 176, 206))
            end = col + 1
            while end < len(line) and _ART_COLOR.get(line[end], (150, 176, 206)) == rgb:
                end += 1
            cv.put(x + col, y + row, line[col:end], "accent", color=tuple(round(v * fade) for v in rgb))
            col = end


# Thin serif wordmark, one tuple of five rows per letter of "EL SCRIPTO".
_LOGO = (("┌───╴", "│    ", "├──╴ ", "│    ", "└───╴"), ("╷    ", "│    ", "│    ", "│    ", "┴───╴"), ("  ",) * 5,
         ("╭───╴", "│    ", "╰───╮", "    │", "╶───╯"), ("╭───╴", "│    ", "│    ", "│    ", "╰───╴"),
         ("┬───╮", "│   │", "├─┬─╯", "│ ╰╮ ", "┴  ╰╴"), ("╶┬╴", " │ ", " │ ", " │ ", "╶┴╴"),
         ("┬───╮", "│   │", "├───╯", "│    ", "┴    "), ("╶─┬─╴", "  │  ", "  │  ", "  │  ", " ╶┴╴ "),
         ("╭───╮", "│   │", "│   │", "│   │", "╰───╯"))
LOGO = [" ".join(letter[row] for letter in _LOGO) for row in range(5)]
_SILVER = ((255, 255, 255), (236, 244, 255), (206, 222, 244), (170, 194, 228), (136, 164, 208))


def draw_title(app: App, art: list[str], fade: float) -> None:
    cv = app.canvas()
    tint = lambda rgb: tuple(round(v * fade) for v in rgb)  # noqa: E731
    big = not cv.ascii and cv.w >= len(LOGO[0]) + 2 and cv.h >= 18
    below = 6 if big else 1
    aw = max((len(x) for x in art), default=0)
    rows = min(len(art), cv.h - below - 2) if art and cv.w >= aw else 0
    rows = rows if rows >= 8 else 0
    y = max(0, (cv.h - rows - below - bool(rows)) // 2)
    if rows:
        draw_art(cv, art, (cv.w - aw) // 2, y, rows, fade)
        y += rows + 1
    if big:
        x = (cv.w - len(LOGO[0])) // 2
        for i, line in enumerate(LOGO):
            cv.put(x, y + i, line, "title", color=tint(_SILVER[i]))
        sub = "repository triage"
        cv.put(x + len(LOGO[0]) - len(sub), y + 5, sub, "dim", color=tint(_SILVER[4]))
    else:
        cv.put((cv.w - 10) // 2, y, "EL_SCRIPTO", "title", bold=True, color=tint(_SILVER[0]))


def title_screen(app: App, art: list[str]) -> None:
    """Fade in, hold, fade out into the main menu. Any key skips."""
    steps = [i / 8 for i in range(1, 9)]
    timeline = [(f, 0.06) for f in steps] + [(1.0, 1.4)] + [(f, 0.05) for f in reversed(steps[:-1])]
    if not app.settings["animations"]:
        timeline = [(1.0, 1.6)]
    for fade, wait in timeline:
        draw_title(app, art, fade)
        app.show()
        key = app.term.key(wait)
        if key and key != "resize":
            return


MENU = [
    ("New Scan", "Choose a repository or file and run a static triage scan. Nothing in it is executed."),
    ("Deep Analysis", "The same scan with larger file, archive and time limits. Use for big or layered repositories."),
    ("Scan History", "Reopen, compare, export or delete earlier reports stored in your user data directory."),
    ("Compare Repositories", "Upstream against fork, or one version against another: files, findings, hooks, network."),
    ("Threat Intelligence", "Import and review local indicator files. Nothing is ever downloaded."),
    ("Detection Encyclopedia", "Every implemented rule: purpose, method, limits and how to verify a hit."),
    ("Settings", "Theme, colour depth, ASCII mode, animation, history and scan defaults."),
    ("About", "Version, security model and data locations."),
    ("Exit", "Leave El_Scripto and restore the terminal."),
]


def main_menu(app: App, art: list[str]) -> None:
    cursor, info_focus, scroll = Cursor(), False, 0
    actions = [lambda: new_scan(app, False), lambda: new_scan(app, True), lambda: results.history(app),
               lambda: results.compare_screen(app), lambda: threat_intel(app), lambda: encyclopedia(app),
               lambda: settings_screen(app), lambda: about(app)]

    while True:
        cv, (x, y, w, h) = app.frame("Main Menu", "↑↓ move · Enter select · Tab panel · q exit", [
            "Choose a command. The panel below the menu describes the selection.",
            "The artwork appears when the terminal is at least 110 columns wide."])
        aw = max((len(r) for r in art), default=0)
        show_art = bool(art) and w >= aw + 34 and h >= 20
        side = min(w - aw - 5 if show_art else w, 44 if show_art else 64)
        sx = x if show_art else x + (w - side) // 2
        menu_h = min(len(MENU) + 2, h)
        inner = cv.panel(sx, y, side, menu_h, "Command", focus=not info_focus)
        cursor.page = len(MENU)
        draw_list(cv, inner, cursor, [(label, "text") for label, _ in MENU], focus=not info_focus)
        if h - menu_h >= 3:
            ix, iy, iw, ih = cv.panel(sx, y + menu_h, side, h - menu_h, MENU[cursor.sel][0], focus=info_focus)
            lines = [(t, "text") for t in wrap(MENU[cursor.sel][1], iw)]
            if app.settings["recent"]:
                lines += [("", "text"), ("Last scanned", "accent"), (shorten(app.settings["recent"][0], iw), "dim")]
            scroll = max(0, min(scroll, len(lines) - ih))
            for i, (text, role) in enumerate(lines[scroll:scroll + ih]):
                cv.put(ix, iy + i, text, role, width=iw)
        if show_art:
            ax, ay, pw, ph = cv.panel(x + side + 1, y, w - side - 1, h, "")
            rows = min(len(art), ph - 1 if ph > 12 else ph)
            draw_art(cv, art, ax + max(0, (pw - aw) // 2), ay + max(0, (ph - 1 - rows) // 2), rows)
            if ph > 12:
                cv.put(ax + (pw - 10) // 2, ay + ph - 1, "EL_SCRIPTO", "title")
        elif not art and w >= 90:
            cv.put(x, y + h - 1, f"artwork file not found: {ART_PATH}", "warn", width=w)
        key = app.read()
        move = nav(key)
        if key == "tab":
            info_focus, scroll = not info_focus, 0
        elif info_focus and move in ("up", "down"):
            scroll += 1 if move == "down" else -1
        elif move in ("up", "down", "home", "end"):
            cursor.move(move, len(MENU))
            scroll = 0
        elif move == "back" or (move == "select" and cursor.sel == len(MENU) - 1):
            if app.confirm("Exit El_Scripto?"):
                return
        elif move in ("select", "right"):
            try:
                actions[cursor.sel]()
            except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
                app.message("Error", str(exc))


# --------------------------------------------------------------------------- repository browser
def _list_dir(path: str, hidden: bool) -> list[tuple[str, str]]:
    """(name, kind) with kind in dir/file/link/other. Links are listed but never followed."""
    out = []
    with os.scandir(path) as it:
        for entry in it:
            if not hidden and entry.name.startswith("."):
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                kind = "other"
            else:
                if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
                    kind = "link"
                else:
                    kind = "dir" if stat.S_ISDIR(st.st_mode) else "file" if stat.S_ISREG(st.st_mode) else "other"
            out.append((entry.name, kind))
    return sorted(out, key=lambda e: (e[1] != "dir", e[0].lower()))


def browse(app: App, title: str, want: str = "any", start: str = "") -> str | None:
    """Pick a path. want: 'any' (directory or file), 'dir' or 'file'. Returns a resolved path or None."""
    here = os.path.realpath(start or os.getcwd())
    cursor, recent_cursor, in_recent, error = Cursor(), Cursor(), False, ""
    cache: tuple | None = None
    while True:
        if cache is None:
            try:
                entries, error = _list_dir(here, app.settings["hidden"]), ""
            except OSError as exc:
                entries, error = [], f"cannot open: {exc.strerror or exc}"
            cache = tuple(entries)
        rows = []
        if want != "file":
            rows.append(("◇ Select this directory", "accent", "", "here"))
        rows.append(("../", "text", "parent", "up"))
        for name, kind in cache:
            note = {"link": "link · not followed", "other": "special"}.get(kind, "")
            label = name + ("/" if kind == "dir" else "")
            role = "dim" if kind in ("link", "other") or (kind == "file" and want == "dir") else "text"
            rows.append((label, role, note, (kind, name)))
        recent = [p for p in app.settings["recent"] if os.path.exists(p)] if want != "file" else []
        cv, (x, y, w, h) = app.frame(title, "Enter open/select · ← parent · / type path · . hidden · Tab recent · F5", [
            "Pick what to scan. Symbolic links and junctions are shown but never followed.",
            "/  type or paste a path", ".  show or hide hidden files", "Tab  recent scan locations",
            "F5  re-read the directory"])
        cv.put(x, y, "Location  " + shorten(here, w - 12), "accent", width=w)
        if error:
            cv.put(x, y + h - 1, error, "warn", width=w)
        side = min(36, w // 3) if recent and w >= 80 else 0
        if side:
            inner = cv.panel(x + w - side, y + 1, side, h - 1, "Recent", focus=in_recent)
            draw_list(cv, inner, recent_cursor, [(shorten(p, side - 6), "text") for p in recent], focus=in_recent)
        inner = cv.panel(x, y + 1, w - side - (1 if side else 0), h - 1 - bool(error), "Files", focus=not in_recent)
        draw_list(cv, inner, cursor, [r[:3] for r in rows], focus=not in_recent)
        key = app.read()
        move = nav(key)
        chosen = None
        if move == "back":
            return None
        if key == "tab" and recent:
            in_recent = not in_recent
        elif key == ".":
            app.settings["hidden"] = not app.settings["hidden"]
            cache = None
        elif key == "f5":
            cache = None
        elif key == "/":
            typed = app.prompt("Path (absolute, ~ or relative to this folder)")
            if typed:
                full = os.path.normpath(os.path.join(here, os.path.expanduser(typed)))
                if not os.path.exists(full):
                    app.message("Invalid path", f"No such file or directory:\n{full}")
                    continue
                real = os.path.realpath(full)
                if os.path.islink(full) and not app.confirm(f"That path is a link. Use its destination?\n{real}"):
                    continue
                if os.path.isdir(real) and want == "file":
                    here, cache, cursor = real, None, Cursor()
                elif os.path.isfile(real) and want == "dir":
                    app.message("Invalid selection", "A directory is required.")
                elif os.path.isdir(real) or os.path.isfile(real):
                    chosen = real
                else:
                    app.message("Invalid selection", "Only regular files and directories can be used.")
        elif in_recent:
            recent_cursor.move(move, len(recent))
            if move == "select" and recent:
                chosen = os.path.realpath(recent[recent_cursor.sel])
        elif move == "left" or key == "backspace" or (move in ("select", "right") and rows[cursor.sel][3] == "up"):
            child = os.path.basename(here)
            parent = os.path.dirname(here)
            if parent != here:
                here, cache, cursor = parent, None, Cursor()
                names = [n for n, _ in _safe_list(here, app.settings["hidden"])]
                if child in names:
                    cursor.sel = names.index(child) + (2 if want != "file" else 1)
        elif move in ("select", "right"):
            action = rows[cursor.sel][3]
            if action == "here":
                if move == "select":
                    chosen = here
            else:
                kind, name = action
                full = os.path.join(here, name)
                if kind == "dir":
                    here, cache, cursor = full, None, Cursor()
                elif kind == "file" and want != "dir" and move == "select":
                    chosen = full
                elif kind == "link":
                    app.message("Link not followed", "Links are never followed. Type the destination with / if you trust it.")
        else:
            cursor.move(move, len(rows))
        if chosen and (want == "file" or app.confirm(f"Use this {'directory' if os.path.isdir(chosen) else 'file'}?\n{chosen}")):
            return chosen


def _safe_list(path: str, hidden: bool) -> list:
    try:
        return _list_dir(path, hidden)
    except OSError:
        return []


# --------------------------------------------------------------------------- scan configuration
LIMIT_FIELDS = [("max_analyze", "Bytes analysed per file"), ("file_timeout", "Seconds per file"),
                ("total_timeout", "Total runtime seconds"), ("max_files", "Maximum files"),
                ("max_depth", "Maximum directory depth"), ("archive_depth", "Archive nesting (0 = not opened)"),
                ("archive_members", "Archive members"), ("archive_bytes", "Archive expanded bytes")]
FORMATS = ("json", "html", "sarif", "terminal")


def new_scan(app: App, deep: bool) -> None:
    target = browse(app, "Deep Analysis" if deep else "New Scan")
    if target:
        cfg = scan_config(app, target, deep or app.settings["deep"])
        if cfg:
            outcome = run_scan(app, cfg)
            if outcome:
                results.dashboard(app, outcome)


def default_config(app: App, target: str, deep: bool = False) -> dict:
    return {"target": target, "limits": Limits.for_mode(deep), "min_severity": app.settings["min_severity"],
            "intel": True, "format": "json", "output": ""}


def scan_config(app: App, target: str, deep: bool) -> dict | None:
    cfg = default_config(app, target, deep)
    cursor = Cursor()
    cursor.sel = 0
    while True:
        lim = cfg["limits"]
        rows = [("▶ Start scan", "start"), (f"Analysis            {'deep' if lim.deep else 'standard'}", "mode"),
                (f"Minimum severity    {cfg['min_severity']}", "min"),
                (f"Local intelligence  {'on' if cfg['intel'] else 'off'}", "intel"),
                (f"Report file         {cfg['output'] or '(none)'}", "output"),
                (f"Report format       {cfg['format']}", "format")]
        rows += [(f"{label:<34}{getattr(lim, name):,.0f}", name) for name, label in LIMIT_FIELDS]
        cv, (x, y, w, h) = app.frame("Scan Configuration", "↑↓ move · ←→ change · Enter edit/start · Esc cancel", [
            "Defaults are ready: press Enter on Start scan.",
            "Deep analysis raises the resource limits. Changing it resets the limits below.",
            "Minimum severity filters what is shown and exported. Verdict and score use every finding.",
            "All detection modules always run; there is no switch that weakens detection.",
            "Archive nesting 0 leaves archives unopened and reports the scan as partial."])
        cv.put(x, y, "Target  " + shorten(cfg["target"], w - 10), "accent", width=w)
        inner = cv.panel(x, y + 1, w, h - 1, "Options", focus=True)
        draw_list(cv, inner, cursor, [(t, "accent" if a == "start" else "text") for t, a in rows])
        key = app.read()
        move = nav(key)
        action = rows[cursor.sel][1]
        step = {"left": -1, "right": 1, "select": 1}.get(move or "", 0)
        if move == "back":
            return None
        if move in ("up", "down", "pgup", "pgdn", "home", "end"):
            cursor.move(move, len(rows))
        elif not step:
            continue
        elif action == "start" and move == "select":
            if cfg["output"]:
                try:
                    check_output(cfg["output"], cfg["target"])
                except ValueError as exc:
                    app.message("Report destination", str(exc))
                    continue
                if os.path.exists(cfg["output"]) and not app.confirm(f"Overwrite {cfg['output']}?"):
                    continue
            return cfg
        elif action == "mode":
            cfg["limits"] = Limits.for_mode(not lim.deep)
        elif action == "min":
            cfg["min_severity"] = SEVERITIES[(SEVERITIES.index(cfg["min_severity"]) + step) % len(SEVERITIES)]
        elif action == "intel":
            cfg["intel"] = not cfg["intel"]
        elif action == "format":
            cfg["format"] = FORMATS[(FORMATS.index(cfg["format"]) + step) % len(FORMATS)]
        elif action == "output" and move == "select":
            typed = app.prompt("Report file (empty for none)", cfg["output"] or os.path.join(
                os.path.expanduser("~"), f"el_scripto-report.{'txt' if cfg['format'] == 'terminal' else cfg['format']}"))
            if typed is not None:
                cfg["output"] = os.path.abspath(os.path.expanduser(typed)) if typed else ""
        elif action not in ("start", "output"):
            current = getattr(lim, action)
            if move == "select":
                typed = app.prompt(dict(LIMIT_FIELDS)[action], f"{current:.0f}")
                if typed is None:
                    continue
                if not typed.replace(",", "").replace("_", "").isdigit() or len(typed) > 12:
                    app.message("Invalid value", "Enter a whole number.")
                    continue
                value = int(typed.replace(",", "").replace("_", ""))
            elif action == "archive_depth":
                value = int(current) + step
            else:
                value = int(current * 2 if step > 0 else current / 2)
            floor = 0 if action == "archive_depth" else 1
            cfg["limits"] = replace(lim, **{action: type(current)(max(floor, min(value, 10**11)))})


# --------------------------------------------------------------------------- live scan
class Cancelled(Exception):
    pass


class ScanJob(threading.Thread):
    """Runs the engine off the UI thread. State is bounded: counters plus the last few findings."""

    def __init__(self, cfg: dict, intel_store: dict):
        super().__init__(daemon=True)
        self.cfg, self.intel = cfg, intel_store
        self.cancel = threading.Event()
        self.lock = threading.Lock()
        self.stage, self.current = "Inventory", ""
        self.discovered = self.processed = self.skipped = self._seen_findings = self._seen_files = 0
        self.counts = dict.fromkeys(SEVERITIES, 0)
        self.recent: deque = deque(maxlen=100)
        self.report: dict | None = None
        self.error = ""

    def observe(self, stage: str, rel: str, files: list, findings: list) -> None:
        if self.cancel.is_set():
            raise Cancelled
        done = len(files) - 1 if stage == "analyzing" else len(files)
        with self.lock:
            self.stage = "Analysing files" if stage == "analyzing" else "Correlating evidence and matching intelligence"
            self.current = rel
            self.processed = done
            self.discovered = max(self.discovered, len(files))
            for record in files[self._seen_files:done]:
                if record["coverage"] in ("skipped", "failed", "unsupported") and record["reason"] != "symlink":
                    self.skipped += 1
            self._seen_files = done
            for f in findings[self._seen_findings:]:
                self.counts[f.severity] += 1
                self.recent.append((f.severity, f.rule, f.path, f.line))
            self._seen_findings = len(findings)

    def run(self) -> None:
        try:
            target, limits = os.path.realpath(self.cfg["target"]), self.cfg["limits"]
            if os.path.isdir(target):  # count first, so progress is measured rather than invented
                for _ in walk(target, limits):
                    if self.cancel.is_set():
                        raise Cancelled
                    self.discovered += 1
            else:
                self.discovered = 1
            report = scan(target, limits, self.intel, observer=self.observe, cancel=self.cancel)
            if self.cancel.is_set():
                raise Cancelled
            self.report = report
        except Cancelled:
            pass
        except Exception as exc:  # shown to the user; a thread must not die silently
            self.error = f"{type(exc).__name__}: {exc}"


def draw_scan(app: App, job: ScanJob, started: float, tick: int) -> None:
    cv, (x, y, w, h) = app.frame("Live Scan", "Esc / c / Ctrl-C cancel", [
        "Counters show raw signals as files are analysed.",
        "Correlation, deduplication and intelligence matching run at the end, so final counts can differ."])
    target = job.cfg["target"]
    px, py, pw, _ = cv.panel(x, y, w, 8, os.path.basename(target) or target, focus=True)
    cv.put(px, py, shorten(target, pw), "dim", width=pw)
    spin = "◇◈◆◈"[tick % 4] if app.settings["animations"] and not cv.ascii else "*"
    stage = "Cancelling…" if job.cancel.is_set() else job.stage
    cv.put(px, py + 1, f"{spin} {stage}", "accent", width=pw)
    elapsed = int(time.monotonic() - started)
    cv.put(px + max(0, pw - 14), py + 1, f"{elapsed // 60:02d}:{elapsed % 60:02d} elapsed", "text")
    with job.lock:
        counts, recent, current = dict(job.counts), list(job.recent), job.current
        processed, discovered, skipped = job.processed, job.discovered, job.skipped
    label = f" {processed:,}/{discovered:,} files"
    bar = max(10, pw - len(label) - 1)
    if job.stage == "Inventory":
        offset = tick % max(1, bar - 6)
        cv.put(px, py + 2, "░" * bar, "dim")
        cv.put(px + offset, py + 2, "█" * 6, "accent")
        cv.put(px + bar, py + 2, f" {discovered:,} found", "text")
    else:
        cv.meter(px, py + 2, bar, processed / max(1, discovered))
        cv.put(px + bar, py + 2, label, "text")
    cv.put(px, py + 3, "File     " + shorten(current or "—", pw - 9), width=pw)
    cv.put(px, py + 4, f"Coverage {processed - skipped:,} read · {skipped:,} skipped or unsupported", "dim", width=pw)
    cx = px
    for sev in reversed(SEVERITIES):
        cx = cv.put(cx, py + 5, f"{sev} {counts[sev]}   ", SEVERITY_ROLE[sev] if counts[sev] else "dim", width=px + pw - cx)
    if h > 11:
        fx, fy, fw, fh = cv.panel(x, y + 8, w, h - 8, "Signals as discovered")
        for i, (sev, rule, path, line) in enumerate(recent[::-1][:fh]):
            end = cv.put(fx, fy + i, f"{sev:<9}{rule:<14}", SEVERITY_ROLE[sev])
            cv.put(end, fy + i, shorten(f"{path}:{line}" if line else path, fx + fw - end), width=fx + fw - end)


def run_scan(app: App, cfg: dict) -> dict | None:
    """Scan with a live screen. Returns a results context, or None if cancelled or failed."""
    intel_store = intel.load(app.settings["intel_db"]) if cfg["intel"] else intel.empty()
    job, started, tick = ScanJob(cfg, intel_store), time.monotonic(), 0
    job.start()
    while job.is_alive():
        draw_scan(app, job, started, tick)
        key = app.read(0.12)
        tick += 1
        if (key in ("c", "C") or nav(key) == "back") and not job.cancel.is_set():
            if app.confirm("Cancel this scan? No report will be produced."):
                job.cancel.set()
    if job.error:
        app.message("Scan failed", job.error)
        return None
    if job.cancel.is_set() or job.report is None:
        app.message("Scan cancelled", "The scan was cancelled. No report was saved.")
        return None
    real = os.path.realpath(cfg["target"])
    root = real if os.path.isdir(real) else os.path.dirname(real)
    outcome = {"report": job.report, "root": root, "target": real, "min": cfg["min_severity"], "notices": []}
    store.remember(app.settings, real)
    if app.settings["history"]:
        try:
            store.save_scan(root, job.report, app.settings["evidence"])
        except (OSError, ValueError) as exc:
            outcome["notices"].append(f"not saved to history: {exc}")
    if cfg["output"]:
        try:
            outcome["notices"].append(write_report(job.report, cfg["format"], cfg["min_severity"], cfg["output"], real))
        except (OSError, ValueError) as exc:
            outcome["notices"].append(f"report not written: {exc}")
    return outcome


def write_report(report: dict, fmt: str, minimum: str, output: str, target: str = "") -> str:
    check_output(output, target if target and os.path.exists(target) else None)
    text = render(report, fmt, minimum)
    with open(output, "w", encoding="utf-8", errors="backslashreplace", newline="\n", opener=_no_follow) as fh:
        fh.write(text)
    return f"report written: {output}"


# --------------------------------------------------------------------------- threat intelligence
def threat_intel(app: App) -> None:
    cursor = Cursor()
    while True:
        db = app.settings["intel_db"]
        try:
            data, error = intel.load(db), ""
        except (OSError, ValueError, TypeError) as exc:
            data, error = intel.empty(), f"cannot read store: {exc}"
        cv, (x, y, w, h) = app.frame("Threat Intelligence", "↑↓ move · Enter select · F5 reload · Esc back", [
            "Indicators come only from files you import. Nothing is fetched.",
            "Accepted: El_Scripto JSON, OSV MAL- records, SQLite table indicators(type, value, …).",
            f"Sources older than {intel.STALE_DAYS} days are marked STALE."])
        rows = [("Import an intelligence file…", "accent"), ("Change store location…", "text")]
        inner = cv.panel(x, y, w, 4, "Actions", focus=True)
        draw_list(cv, inner, cursor, rows)
        px, py, pw, ph = cv.panel(x, y + 4, w, h - 4, "Imported sources")
        lines = [("Store  " + shorten(db, pw - 7), "dim")]
        lines.append(("  ".join(f"{k} {len(data[k]):,}" for k in ("sha256", "url", "domain", "package")), "accent"))
        for src in data["sources"]:
            age = intel.age_days(str(src.get("date", "")))
            stale = age is None or age > intel.STALE_DAYS
            lines.append((f"{src.get('name', '?')}  ·  dated {src.get('date') or 'unknown'}  ·  imported "
                          f"{src.get('imported', '?')}  ·  {src.get('indicators', 0)} indicator(s)" +
                          ("  STALE" if stale else ""), "warn" if stale else "text"))
        if not data["sources"]:
            lines.append(("No intelligence imported. Scans still run all behaviour rules.", "text"))
        if error:
            lines.append((error, "warn"))
        for i, (text, role) in enumerate(lines[:ph]):
            cv.put(px, py + i, text, role, width=pw)
        move = nav(app.read())
        if move == "back":
            return
        cursor.move(move, len(rows))
        if move != "select":
            continue
        if cursor.sel == 0:
            path = browse(app, "Import Intelligence", want="file")
            if path:
                added, rejected = intel.import_file(path, db)
                app.message("Import", f"Imported {added} indicator(s), rejected or ignored {rejected}.")
        else:
            typed = app.prompt("Intelligence store path", db)
            if typed:
                app.settings["intel_db"] = os.path.abspath(os.path.expanduser(typed))
                store.save_settings(app.settings)


# --------------------------------------------------------------------------- detection encyclopedia
# category -> (method, limitation); mirrors the Detection Coverage table in README.md
CATEGORY = {
    "Credential theft": ("Path and API matching, Python data flow", "Unlisted locations are missed"),
    "Exfiltration": ("Source-to-sink tracking and endpoint matching", "Flow is not followed across files"),
    "Execution": ("Python AST and line patterns", "Integrity checks are detected by presence only"),
    "Persistence": ("Command and path patterns", "Native API use is largely unseen"),
    "Obfuscation": ("Unicode scan and literal decoding", "Custom encodings are not decoded"),
    "Defense evasion": ("Command patterns and imports", "In Python, mostly seen only in command strings"),
    "Destruction": ("Command patterns and AST", "Narrow targets by design"),
    "Surveillance": ("Known APIs and commands", "Listed APIs only"),
    "C2": ("Patterns and correlation", "Custom protocols are not understood"),
    "Cryptojacking": ("Strings", "Renamed or custom miners are missed"),
    "Supply chain": ("Manifest parsing and correlation", "Some lockfiles are not parsed"),
    "Binary artifacts": ("Header parsing and entropy", "No disassembly"),
    "Known malicious": ("Match against intelligence you imported", "Hashes of files inside archives are not checked"),
}
CORRELATION = {
    "ES-CORR-001": "A sensitive value reaches a send: traced variable or same statement.",
    "ES-CORR-002": "Sensitive access and send in one Python function or one non-Python file; no traced flow.",
    "ES-CORR-003": "Downloaded or received data reaches execution. MEDIUM if a hash or signature check is present.",
    "ES-CORR-004": "Persistence and networking in one file.",
    "ES-CORR-005": "Decoded data reaches execution.",
    "ES-CORR-006": "Credential access in a build/install file, or a script named by an npm lifecycle hook.",
    "ES-CORR-007": "Download or send plus execution in such a file, with no integrity check.",
    "ES-CORR-008": "An updater-named file downloads and executes without verification.",
    "ES-CORR-009": "A build file that can execute names a disguised, hidden or test-directory binary.",
}


def languages(rule) -> str:
    if rule.id in ("ES-EXEC-003", "ES-EXEC-004"):
        return "Python only."
    if rule.id == "ES-OBF-003":
        return "Python name reconstruction; other languages get character-code reconstruction checks."
    if rule.id == "ES-CRED-003":
        return "Any text, including documentation."
    if rule.category == "Binary artifacts":
        return "ZIP and TAR archives." if "-ARC-" in rule.id else "PE, ELF, Mach-O, WASM and unknown binaries."
    if rule.category == "Supply chain":
        return "Manifests, install hooks, CI workflows, Git configuration, IDE tasks, Dockerfiles and build files."
    if rule.category == "Known malicious":
        return "Any file hash; extracted URLs and domains; npm, PyPI and crates.io dependencies."
    if rule.id == "ES-FS-001":
        return "Any repository (filesystem check)."
    return ("Python (AST data flow); JS/TS, C/C++, C#, Java, Kotlin, Go, Rust, Swift, PHP, Ruby, Perl, Lua, shell, "
            "PowerShell, batch, YAML, CMake, Make, Dockerfile, HTML (line patterns and lexical tracking).")


def rule_entry(rule) -> list:
    method, limit = CATEGORY.get(rule.category, ("", ""))
    need = CORRELATION.get(rule.id)
    return [(f"{rule.id}  {rule.title}", "title"),
            (f"{rule.category} · default severity {rule.severity} · default confidence {rule.confidence}",
             SEVERITY_ROLE[rule.severity]),
            "", ("Purpose", "accent"), rule.explanation,
            "", ("Detection method", "accent"), method + (f". Requires: {need}" if need else "."),
            "", ("Applies to", "accent"), languages(rule),
            "", ("Confidence", "accent"),
            f"Default {rule.confidence} ({'/'.join(CONFIDENCES)}); context can raise or lower it. It is independent of "
            "severity, and a low-confidence finding alone cannot produce the High-risk verdict.",
            "", ("Limitations", "accent"), limit + ". Static analysis only: behaviour built at runtime is missed.",
            "", ("Legitimate explanations", "accent"), rule.legitimate,
            "", ("MITRE ATT&CK", "accent"), rule.attack,
            "", ("How to verify by hand", "accent"), rule.investigate]


def encyclopedia(app: App) -> None:
    cursor, query, category = Cursor(), "", 0
    categories = ["All"] + list(dict.fromkeys(r.category for r in RULES.values()))
    while True:
        rules = [r for r in RULES.values() if (category == 0 or r.category == categories[category])
                 and query.lower() in f"{r.id} {r.title} {r.category} {r.attack} {r.explanation}".lower()]
        cv, (x, y, w, h) = app.frame("Detection Encyclopedia", "↑↓ · Enter open · / search · ←→ category · Esc back", [
            "Each entry explains one implemented rule.", "/  search id, title, text or ATT&CK technique",
            "← →  change category"])
        cv.put(x, y, f"Category ‹ {categories[category]} ›   Search: {query or '—'}   {len(rules)}/{len(RULES)} rules",
               "accent", width=w)
        left = w if w < 90 else w * 2 // 5
        inner = cv.panel(x, y + 1, left, h - 1, "Rules", focus=True)
        draw_list(cv, inner, cursor, [(f"{r.id:<13}{r.title}", "text") for r in rules])
        if left < w and rules:
            px, py, pw, ph = cv.panel(x + left + 1, y + 1, w - left - 1, h - 1, rules[cursor.sel].id)
            flat = []
            for item in rule_entry(rules[cursor.sel]):
                text, role = (item, "text") if isinstance(item, str) else item
                flat += [(t, role) for t in wrap(text, pw)]
            for i, (text, role) in enumerate(flat[:ph]):
                cv.put(px, py + i, text, role, width=pw)
        key = app.read()
        move = nav(key)
        if move == "back":
            return
        if key == "/":
            typed = app.prompt("Search rules", query)
            if typed is not None:
                query, cursor = typed, Cursor()
        elif move in ("left", "right"):
            category, cursor = (category + (1 if move == "right" else -1)) % len(categories), Cursor()
        elif move == "select" and rules:
            app.document(rules[cursor.sel].id, rule_entry(rules[cursor.sel]))
        else:
            cursor.move(move, len(rules))


# --------------------------------------------------------------------------- settings and about
SETTINGS = [("theme", "Theme", ("crystal", "midnight", "storm")), ("color", "Colour", ("auto", "truecolor", "256", "basic", "none")),
            ("ascii", "ASCII-only characters", (False, True)), ("animations", "Animations", (True, False)),
            ("splash", "Title screen at startup", (True, False)), ("history", "Save scan history", (True, False)),
            ("evidence", "Keep redacted excerpts in history", (True, False)), ("deep", "Deep analysis by default", (False, True)),
            ("min_severity", "Default minimum severity", SEVERITIES), ("hidden", "Show hidden files in browser", (False, True))]


def settings_screen(app: App) -> None:
    cursor = Cursor()
    while True:
        cv, (x, y, w, h) = app.frame("Settings", "↑↓ move · ←→ / Enter change · Esc back", [
            "Settings are saved immediately.",
            "Colour: truecolor uses the built-in ANSI renderer and applies at next start. NO_COLOR always wins."])
        inner = cv.panel(x, y, w, min(h, len(SETTINGS) + 2), "Preferences", focus=True)
        fmt = lambda v: {True: "on", False: "off"}[v] if isinstance(v, bool) else v  # noqa: E731
        draw_list(cv, inner, cursor, [(f"{label:<36}{fmt(app.settings[k])}", "text") for k, label, _ in SETTINGS])
        if h > len(SETTINGS) + 4:
            cv.put(x + 1, y + len(SETTINGS) + 3, "Data directory  " + shorten(store.app_dir(), w - 18), "dim", width=w)
        move = nav(app.read())
        if move == "back":
            return
        cursor.move(move, len(SETTINGS))
        step = {"left": -1, "right": 1, "select": 1}.get(move or "")
        if step:
            name, _, values = SETTINGS[cursor.sel]
            current = app.settings[name]
            index = values.index(current) if current in values else 0
            app.settings[name] = values[(index + step) % len(values)]
            if name == "color" and app.settings[name] != "truecolor":
                app.term.set_mode("none" if "NO_COLOR" in os.environ else app.settings[name])
            store.save_settings(app.settings)


def about(app: App) -> None:
    app.document("About", [
        (f"El_Scripto {__version__}", "title"),
        "Offline static triage for code you have not run yet.", "",
        ("Security model", "accent"),
        "Target files are parsed, never imported, built, run or extracted to disk.",
        "Symbolic links are not followed. Parsing happens in a separate, time- and memory-limited process.",
        "No networking code exists; extracted URLs are shown as text and never opened.",
        "The worker is not a sandbox: use a disposable offline VM for hostile samples.", "",
        ("Reading results", "accent"),
        "The priority score orders triage. It is not a probability of malware, and a low score does not show "
        "that a repository is safe.", "",
        ("Rules", "accent"), f"{len(RULES)} detection rules. See the Detection Encyclopedia.", "",
        ("Local data", "accent"), f"Settings and history: {store.app_dir()}",
        f"Intelligence store: {app.settings['intel_db']}", f"Artwork: {ART_PATH}", "",
        ("Command line", "accent"), "python3 el_scripto.py --help lists the scripting interface."])


def run_tui() -> int:
    settings = store.load_settings()
    term = open_term(settings["color"])
    try:
        app = App(term, settings)
        art = load_art()
        if settings["splash"]:
            title_screen(app, art)
        while True:
            try:
                main_menu(app, art)
                break
            except KeyboardInterrupt:
                continue
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        term.close()
        store.save_settings(settings)
    return 0
