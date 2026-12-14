"""Theme, canvas and the few reusable widgets every screen is built from."""
from __future__ import annotations

import os
import textwrap
import unicodedata

from .. import __version__
from ..model import clean

# name -> (screen bg, panel top, panel bottom, border, title, text, dim, accent, selection bg)
THEMES = {
    "crystal": ((6, 10, 26), (20, 36, 74), (10, 20, 46), (112, 160, 200), (232, 244, 255), (206, 220, 238),
                (120, 140, 170), (120, 214, 236), (44, 84, 140)),
    "midnight": ((3, 6, 30), (22, 34, 104), (8, 12, 52), (150, 166, 196), (240, 246, 255), (214, 222, 240),
                 (128, 140, 178), (98, 206, 230), (54, 72, 168)),
    "storm": ((16, 18, 22), (48, 54, 64), (28, 32, 40), (168, 178, 190), (246, 248, 252), (214, 218, 226),
              (140, 148, 160), (176, 208, 232), (84, 98, 120)),
}
WARN, DANGER = (232, 176, 72), (236, 92, 96)
SEVERITY_ROLE = {"CRITICAL": "danger", "HIGH": "danger", "MEDIUM": "warn", "LOW": "accent", "INFO": "dim"}

_ASCII = str.maketrans("─│┌┐└┘├┤◆◇▸▾•·…›↑↓←→↷█░✦╱╲═☞", "-|++++++*+>v*..>^v<>~#.*/\\=>")


def mix(a, b, t):
    return tuple(round(x + (y - x) * t) for x, y in zip(a, b))


class Canvas:
    def __init__(self, width: int, height: int, theme: str, mono: bool, ascii_only: bool):
        self.w, self.h = width, height
        self.colors = THEMES.get(theme, THEMES["crystal"])
        self.mono, self.ascii = mono, ascii_only
        base = self.style("text", None)
        self.chars = [[" "] * width for _ in range(height)]
        self.styles = [[base] * width for _ in range(height)]

    def style(self, role: str, bg, bold: bool = False):
        screen, _, _, border, title, text, dim, accent, select = self.colors
        if self.mono:
            return (None, None, bold or role in ("title", "accent", "danger", "warn"), role == "select")
        fg = {"border": border, "title": title, "text": text, "dim": dim, "accent": accent,
              "warn": WARN, "danger": DANGER, "select": title}.get(role, text)
        if role == "select":
            return (fg, select, True, False)
        return (fg, bg or screen, bold or role == "title", False)

    def bg_at(self, x: int, y: int):
        if 0 <= x < self.w and 0 <= y < self.h:
            return self.styles[y][x][1]
        return None

    def put(self, x: int, y: int, text: str, role="text", width: int | None = None, bold: bool = False,
            bg=None, color=None) -> int:
        """Write sanitised text. This is the only way characters reach the screen."""
        if not 0 <= y < self.h or x >= self.w:
            return x
        text = clean(text)
        if self.ascii and not text.isascii():
            text = "".join(c if c.isascii() else "?" for c in text.translate(_ASCII))
        end = self.w if width is None else min(self.w, x + max(0, width))
        for ch in text:
            wide = 1
            if not ch.isascii():
                if unicodedata.category(ch) in ("Mn", "Me"):
                    continue
                wide = 2 if unicodedata.east_asian_width(ch) in "WF" else 1
            if x + wide > end:
                break
            if x >= 0:
                style = self.style(role, bg or self.bg_at(x, y), bold)
                if color and not self.mono:
                    style = (color, style[1], style[2], style[3])
                self.chars[y][x] = ch
                self.styles[y][x] = style
                if wide == 2:
                    self.chars[y][x + 1] = ""
                    self.styles[y][x + 1] = style
            x += wide
        return x

    def line(self, x: int, y: int, width: int, text: str, role="text", **kw) -> None:
        """A full-width row: text padded to width (used for selection bars)."""
        self.put(x, y, " " * width, role, width=width, **kw)
        self.put(x, y, text, role, width=width, **kw)

    def panel(self, x: int, y: int, w: int, h: int, title: str = "", focus: bool = False) -> tuple[int, int, int, int]:
        """Thin angular frame over a vertical blue gradient. Returns the inner rectangle."""
        if w < 4 or h < 3:
            return x, y, max(0, w), max(0, h)
        _, top, bottom = self.colors[:3]
        role = "accent" if focus else "border"
        for i in range(h):
            row = y + i
            if not 0 <= row < self.h:
                continue
            bg = None if self.mono else mix(top, bottom, i / max(1, h - 1))
            left, right = ("┌", "┐") if i == 0 else ("└", "◇") if i == h - 1 else ("│", "│")
            fill = "─" if i in (0, h - 1) else " "
            self.put(x, row, left + fill * (w - 2) + right, role, bg=bg)
        if title:
            self.put(x + 1, y, f"◆ {title} ", "accent" if focus else "title", width=w - 3)
        return x + 2, y + 1, w - 4, h - 2

    def meter(self, x: int, y: int, width: int, fraction: float, role="accent") -> None:
        """Segmented bar."""
        filled = round(max(0.0, min(1.0, fraction)) * width)
        self.put(x, y, "█" * filled, role)
        self.put(x + filled, y, "░" * (width - filled), "dim")


def wrap(text: str, width: int) -> list[str]:
    out: list[str] = []
    for para in clean_lines(text):
        out += textwrap.wrap(para, max(8, width), break_long_words=True, replace_whitespace=False) or [""]
    return out


def clean_lines(text: str) -> list[str]:
    return [clean(p) for p in text.split("\n")]


def shorten(path: str, width: int) -> str:
    """Keep the end of long paths: the file name is what matters."""
    path = clean(path)
    return path if len(path) <= width else "…" + path[-(width - 1):] if width > 1 else path[:width]


_NAV = {"up": "up", "w": "up", "k": "up", "down": "down", "s": "down", "j": "down", "left": "left", "a": "left",
        "h": "left", "right": "right", "d": "right", "l": "right", "esc": "back", "q": "back", "Q": "back",
        "ctrl-c": "back", "enter": "select", "pgup": "pgup", "pgdn": "pgdn", "home": "home", "end": "end"}


def nav(key: str | None) -> str | None:
    return _NAV.get(key or "")


class Cursor:
    """Selection plus scroll position for a list."""

    def __init__(self) -> None:
        self.sel = self.top = 0
        self.page = 10

    def move(self, action: str | None, count: int, wrap_around: bool = True) -> None:
        step = {"up": -1, "down": 1, "pgup": -self.page, "pgdn": self.page, "home": -count, "end": count}.get(action or "")
        if step is None or not count:
            return
        new = self.sel + step
        if wrap_around and abs(step) == 1:
            new %= count
        self.sel = max(0, min(count - 1, new))

    def window(self, count: int, height: int) -> range:
        self.page = max(1, height - 1)
        self.sel = max(0, min(self.sel, count - 1))
        if self.sel < self.top:
            self.top = self.sel
        if self.sel >= self.top + height:
            self.top = self.sel - height + 1
        self.top = max(0, min(self.top, count - height))
        return range(self.top, min(count, self.top + height))


def draw_list(cv: Canvas, rect, cursor: Cursor, rows: list, focus: bool = True) -> None:
    """rows: (text, role) or (text, role, right-aligned note)."""
    x, y, w, h = rect
    for line, i in enumerate(cursor.window(len(rows), h)):
        text, role, *note = rows[i]
        chosen = i == cursor.sel
        mark = "◆ " if chosen and focus else "▸ " if chosen else "  "
        style = "select" if chosen and focus else role
        cv.line(x, y + line, w, mark + text, style)
        if note and note[0]:
            right = f" {note[0]} "
            if len(right) < w - 12:
                cv.put(x + w - len(right), y + line, right, style if style == "select" else "dim")
    if len(rows) > h > 0:
        cv.put(x + w, y + round((h - 1) * cursor.sel / max(1, len(rows) - 1)), "◆", "accent")


class App:
    def __init__(self, term, settings: dict):
        self.term, self.settings = term, settings
        self.cv: Canvas | None = None
        self.help: list[str] = []

    # -- frame and input ---------------------------------------------------
    def canvas(self) -> Canvas:
        w, h = self.term.size()
        mono = self.term.mode == "none"
        ascii_only = self.settings.get("ascii", False) or "utf" not in (os.environ.get("LANG", "utf-8") +
                                                                       os.environ.get("LC_ALL", "") +
                                                                       os.environ.get("LC_CTYPE", "")).lower().replace("-", "")
        if os.name == "nt":
            ascii_only = self.settings.get("ascii", False)
        self.cv = Canvas(w, h, self.settings.get("theme", "crystal"), mono, ascii_only)
        return self.cv

    def frame(self, title: str, keys: str, help_lines: list[str] | None = None):
        """Header, footer and help context. Returns (canvas, body rectangle)."""
        cv = self.canvas()
        self.help = help_lines or []
        cv.put(1, 0, "◆ EL_SCRIPTO", "accent", bold=True)
        cv.put(15, 0, f"› {title}", "title", width=cv.w - 24)
        cv.put(cv.w - len(__version__) - 3, 0, f"v{__version__}", "dim")
        cv.put(0, 1, "─" * cv.w, "border")
        cv.put(0, cv.h - 2, "─" * cv.w, "border")
        cv.put(1, cv.h - 1, keys + "  ·  F1 help", "dim", width=cv.w - 2)
        return cv, (1, 2, cv.w - 2, cv.h - 4)

    def show(self) -> None:
        cv = self.cv
        self.term.draw(cv.chars, cv.styles)

    def read(self, timeout=None) -> str | None:
        """Show the frame, then wait for a key. F1 and too-small terminals are handled here."""
        w, h = self.term.size()
        if w < 40 or h < 12:
            cv = self.canvas()
            for i, text in enumerate(("Terminal too small.", "Need 40x12.", f"Now {w}x{h}.", "q to go back")):
                cv.put(0, i, text, "warn")
            self.show()
            key = self.term.key(timeout)
            return key if nav(key) == "back" else "resize" if key else None
        self.show()
        key = self.term.key(timeout)
        if key == "f1":
            self.overlay("Help", self.help + [
                "", "Arrows / WASD / hjkl   move", "Enter   select", "Esc / q   back", "Tab   switch panel",
                "PgUp PgDn Home End   scroll", "Ctrl-C   cancel or go back"])
            return "resize"
        return key

    # -- dialogs -----------------------------------------------------------
    def _box(self, title: str, lines: list[str], keys: str):
        cv = self.cv or self.canvas()
        w = min(cv.w - 4, max(44, max((len(x) for x in lines), default=0) + 6))
        h = min(cv.h - 2, len(lines) + 4)
        x, y = (cv.w - w) // 2, (cv.h - h) // 2
        inner = cv.panel(x, y, w, h, title, focus=True)
        cv.put(inner[0], y + h - 2, keys, "dim", width=inner[2])
        return cv, inner

    def overlay(self, title: str, lines: list[str]) -> None:
        cv = self.cv
        saved = ([r[:] for r in cv.chars], [r[:] for r in cv.styles])
        top = 0
        while True:
            cv = self.cv = self.canvas()
            if cv.w == len(saved[0][0]) and cv.h == len(saved[0]):
                cv.chars, cv.styles = [r[:] for r in saved[0]], [r[:] for r in saved[1]]
            flat = [piece for line in lines for piece in wrap(line, min(cv.w - 10, 70))]
            cv, (x, y, w, h) = self._box(title, flat, "↑↓ scroll · any other key closes")
            room = max(1, h - 2)
            for i, text in enumerate(flat[top:top + room]):
                cv.put(x, y + i, text, "text", width=w)
            self.show()
            key = self.term.key(None)
            if key in ("up", "down"):
                top = max(0, min(len(flat) - room, top + (1 if key == "down" else -1)))
            elif key != "resize":
                return

    def message(self, title: str, text: str) -> None:
        if self.cv is None:
            self.frame(title, "")
        self.overlay(title, clean_lines(text))

    def confirm(self, question: str, title: str = "Confirm") -> bool:
        while True:
            cv = self.cv or self.canvas()
            lines = wrap(question, min(cv.w - 10, 70))
            cv, (x, y, w, _) = self._box(title, lines, "y / Enter confirm · n / Esc cancel")
            for i, text in enumerate(lines):
                cv.put(x, y + i, text, width=w)
            self.show()
            key = self.term.key(None)
            if key in ("y", "Y", "enter"):
                return True
            if key in ("n", "N") or nav(key) == "back":
                return False

    def prompt(self, label: str, initial: str = "") -> str | None:
        """One-line text input. Returns None when cancelled."""
        text = initial
        while True:
            cv = self.cv or self.canvas()
            cv, (x, y, w, _) = self._box(label, [" " * 60], "Enter accept · Esc cancel · Del clear")
            shown = text[-(w - 3):] if len(text) > w - 3 else text
            cv.line(x, y, w, "› " + shown + "▾", "select")
            self.show()
            key = self.term.key(None)
            if key == "enter":
                return text.strip()
            if key in ("esc", "ctrl-c"):
                return None
            if key == "backspace":
                text = text[:-1]
            elif key == "delete":
                text = ""
            elif key and len(key) == 1:
                text = (text + key)[:4096]

    # -- generic scrolling document ----------------------------------------
    def document(self, title: str, lines: list, keys: str = "", actions: dict | None = None,
                 help_lines: list[str] | None = None) -> str | None:
        """Scrollable, word-wrapped text. lines: str or (str, role). Returns an action value or None."""
        top = 0
        actions = actions or {}
        while True:
            cv, (x, y, w, h) = self.frame(title, "↑↓ scroll" + (f" · {keys}" if keys else "") + " · Esc back", help_lines)
            inner = cv.panel(x, y, w, h, title)
            flat = []
            for item in lines:
                text, role = (item, "text") if isinstance(item, str) else item
                flat += [(piece, role) for piece in wrap(text, inner[2])]
            top = max(0, min(top, len(flat) - inner[3]))
            for i, (text, role) in enumerate(flat[top:top + inner[3]]):
                cv.put(inner[0], inner[1] + i, text, role, width=inner[2])
            if len(flat) > inner[3]:
                cv.put(x + 2, y + h - 1, f" {top + 1}-{min(len(flat), top + inner[3])} of {len(flat)} ", "dim")
            key = self.read()
            if key in actions:
                return actions[key]
            move = nav(key)
            if move == "back" or (move == "select" and "enter" not in actions):
                return None
            top += {"up": -1, "down": 1, "pgup": -inner[3], "pgdn": inner[3], "home": -len(flat),
                    "end": len(flat)}.get(move or "", 0)
