"""Terminal backends. curses where available; a plain ANSI backend for Windows and for true colour.

A backend offers: size(), draw(chars, styles), key(timeout) and close().
A style is (foreground RGB or None, background RGB or None, bold, reverse).
"""
from __future__ import annotations

import codecs
import os
import shutil
import sys
import time

_ANSI16 = [(0, 0, 0), (170, 0, 0), (0, 170, 0), (170, 85, 0), (0, 0, 170), (170, 0, 170), (0, 170, 170), (170, 170, 170),
           (85, 85, 85), (255, 85, 85), (85, 255, 85), (255, 255, 85), (85, 85, 255), (255, 85, 255), (85, 255, 255), (255, 255, 255)]
_CUBE = (0, 95, 135, 175, 215, 255)


def _dist(a, b) -> int:
    return sum((x - y) ** 2 for x, y in zip(a, b))


def to256(rgb) -> int:
    idx = [min(range(6), key=lambda i: abs(_CUBE[i] - c)) for c in rgb]
    cube = tuple(_CUBE[i] for i in idx)
    g = max(0, min(23, round((sum(rgb) / 3 - 8) / 10)))
    if _dist(rgb, (8 + 10 * g,) * 3) < _dist(rgb, cube):
        return 232 + g
    return 16 + 36 * idx[0] + 6 * idx[1] + idx[2]


def to16(rgb, background: bool) -> int:
    r, g, b = rgb
    if background:  # keep dark panels blue/black rather than muddy grey
        if max(rgb) < 45:
            return 0
        if sum(rgb) > 220:  # selection bar: must stand apart from blue panels
            return 6
        if b > r + 25 and b > g + 5:
            return 4
        return min(range(8), key=lambda i: _dist(rgb, _ANSI16[i]))
    return min(range(16), key=lambda i: _dist(rgb, _ANSI16[i]))


# --------------------------------------------------------------------------- curses
class CursesTerm:
    def __init__(self, mode: str):
        import curses
        self.c = curses
        self.scr = curses.initscr()
        try:
            curses.noecho()
            curses.raw()  # Ctrl-C arrives as a key, so a scan can be cancelled cleanly
            self.scr.keypad(True)
            if hasattr(curses, "set_escdelay"):
                curses.set_escdelay(25)
            try:
                curses.curs_set(0)
            except curses.error:
                pass
            self.colors = 0
            if curses.has_colors():
                curses.start_color()
                try:
                    curses.use_default_colors()
                except curses.error:
                    pass
                self.colors = curses.COLORS
        except BaseException:
            self.close()
            raise
        self.pairs: dict = {}
        self.set_mode(mode)

    def set_mode(self, mode: str) -> None:
        if not self.colors:
            mode = "none"
        elif mode in ("auto", "truecolor", "256"):
            mode = "256" if self.colors >= 256 else "basic"
        self.mode = mode
        self.cache: dict = {}

    def size(self):
        h, w = self.scr.getmaxyx()
        return w, h

    def _attr(self, style):
        if style not in self.cache:
            c = self.c
            fg, bg, bold, reverse = style
            attr = (c.A_BOLD if bold else 0) | (c.A_REVERSE if reverse else 0)
            if self.mode != "none":
                conv = (lambda v, back: to256(v)) if self.mode == "256" else to16
                pair = (-1 if fg is None else conv(fg, False), -1 if bg is None else conv(bg, True))
                if self.mode == "basic":
                    pair = tuple(p if p < self.colors else p % 8 for p in pair)
                    if pair[0] == pair[1]:
                        pair = (7, pair[1])
                number = self.pairs.get(pair)
                if number is None and len(self.pairs) < min(255, c.COLOR_PAIRS - 1):
                    number = len(self.pairs) + 1
                    try:
                        c.init_pair(number, *pair)
                        self.pairs[pair] = number
                    except c.error:
                        number = None
                if number:
                    attr |= c.color_pair(number)
            self.cache[style] = attr
        return self.cache[style]

    def draw(self, chars, styles) -> None:
        self.scr.erase()
        for y, (row, st) in enumerate(zip(chars, styles)):
            x = 0
            while x < len(row):
                end = x + 1
                while end < len(row) and st[end] == st[x]:
                    end += 1
                try:
                    self.scr.addstr(y, x, "".join(row[x:end]), self._attr(st[x]))
                except self.c.error:  # writing the bottom-right cell raises after drawing it
                    pass
                x = end
        self.scr.refresh()

    def key(self, timeout):
        c = self.c
        self.scr.timeout(-1 if timeout is None else int(timeout * 1000))
        try:
            k = self.scr.get_wch()
        except c.error:
            return None
        if isinstance(k, int):
            names = {c.KEY_UP: "up", c.KEY_DOWN: "down", c.KEY_LEFT: "left", c.KEY_RIGHT: "right", c.KEY_PPAGE: "pgup",
                     c.KEY_NPAGE: "pgdn", c.KEY_HOME: "home", c.KEY_END: "end", c.KEY_BACKSPACE: "backspace",
                     c.KEY_ENTER: "enter", c.KEY_RESIZE: "resize", c.KEY_F1: "f1", c.KEY_F5: "f5", c.KEY_DC: "delete"}
            return names.get(k)
        return _CHARS.get(k, k if k.isprintable() else None)

    def close(self) -> None:
        c = self.c
        try:
            self.scr.keypad(False)
            c.noraw()
            c.echo()
        finally:
            c.endwin()


_CHARS = {"\r": "enter", "\n": "enter", "\t": "tab", "\x1b": "esc", "\x7f": "backspace", "\x08": "backspace",
          "\x03": "ctrl-c"}

# --------------------------------------------------------------------------- ANSI (Windows console / true colour)
_SEQ = {"[A": "up", "[B": "down", "[C": "right", "[D": "left", "OA": "up", "OB": "down", "OC": "right", "OD": "left",
        "[5~": "pgup", "[6~": "pgdn", "[H": "home", "[F": "end", "OH": "home", "OF": "end", "[1~": "home", "[4~": "end",
        "OP": "f1", "[11~": "f1", "[15~": "f5", "[3~": "delete"}
_WIN = {"H": "up", "P": "down", "K": "left", "M": "right", "I": "pgup", "Q": "pgdn", "G": "home", "O": "end",
        ";": "f1", "?": "f5", "S": "delete"}


def parse_keys(text: str) -> list[str]:
    """Split raw terminal input into key names."""
    out, i = [], 0
    while i < len(text):
        ch = text[i]
        if ch == "\x1b" and i + 1 < len(text) and text[i + 1] in "[O":
            j = i + 2
            while j < len(text) and not ("@" <= text[j] <= "~"):
                j += 1
            name = _SEQ.get(text[i + 1:j + 1])
            if name:
                out.append(name)
            i = j + 1
            continue
        if ch in _CHARS:
            out.append(_CHARS[ch])
        elif ch.isprintable():
            out.append(ch)
        i += 1
    return out


class AnsiTerm:
    def __init__(self, mode: str):
        self.out = sys.stdout
        self.queue: list[str] = []
        self.shown: list[str] = []
        self.old = None
        self.win_mode = None
        if os.name == "nt":
            import ctypes
            kernel = ctypes.windll.kernel32
            handle, current = kernel.GetStdHandle(-11), ctypes.c_uint32()
            if not kernel.GetConsoleMode(handle, ctypes.byref(current)) or not kernel.SetConsoleMode(handle, current.value | 4):
                raise OSError("this console does not support ANSI sequences; use the command line interface")
            self.win_mode = (handle, current.value)
        else:
            import termios
            import tty
            self.fd = sys.stdin.fileno()
            self.old = termios.tcgetattr(self.fd)
            tty.setraw(self.fd)
            self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.last_size = self.size()
        if hasattr(self.out, "reconfigure"):
            self.out.reconfigure(encoding="utf-8", errors="replace")
        self.out.write("\x1b[?1049h\x1b[?25l\x1b[?7l")
        self.set_mode(mode)

    def set_mode(self, mode: str) -> None:
        if mode == "auto":
            term = os.environ.get("TERM", "")
            if os.environ.get("COLORTERM") in ("truecolor", "24bit") or "WT_SESSION" in os.environ:
                mode = "truecolor"
            else:
                mode = "256" if "256" in term else "basic"
        self.mode = mode
        self.shown = []

    def size(self):
        s = shutil.get_terminal_size((80, 24))
        return s.columns, s.lines

    def _sgr(self, style) -> str:
        fg, bg, bold, reverse = style
        codes = ["0"] + (["1"] if bold else []) + (["7"] if reverse else [])
        for rgb, base, back in ((fg, 38, False), (bg, 48, True)):
            if rgb is None or self.mode == "none":
                continue
            if self.mode == "truecolor":
                codes.append(f"{base};2;{rgb[0]};{rgb[1]};{rgb[2]}")
            elif self.mode == "256":
                codes.append(f"{base};5;{to256(rgb)}")
            else:
                n = to16(rgb, back)
                codes.append(str((40 if back else 30) + n if n < 8 else (100 if back else 90) + n - 8))
        return f"\x1b[{';'.join(codes)}m"

    def draw(self, chars, styles) -> None:
        if len(self.shown) != len(chars):
            self.shown = [""] * len(chars)
            self.out.write("\x1b[0m\x1b[2J")
        for y, (row, st) in enumerate(zip(chars, styles)):
            parts, last = [], None
            for ch, style in zip(row, st):
                if style != last:
                    parts.append(self._sgr(style))
                    last = style
                parts.append(ch)
            line = "".join(parts)
            if line != self.shown[y]:
                self.shown[y] = line
                self.out.write(f"\x1b[{y + 1};1H{line}\x1b[0m")
        self.out.flush()

    def key(self, timeout):
        deadline = None if timeout is None else time.monotonic() + timeout
        while not self.queue:
            if self.size() != self.last_size:
                self.last_size = self.size()
                self.shown = []
                return "resize"
            wait = 0.1 if deadline is None else max(0.0, min(0.1, deadline - time.monotonic()))
            self._read(wait)
            if not self.queue and deadline is not None and time.monotonic() >= deadline:
                return None
        return self.queue.pop(0)

    def _read(self, wait: float) -> None:
        if os.name == "nt":
            import msvcrt
            if not msvcrt.kbhit():
                time.sleep(min(wait, 0.03))
                return
            while msvcrt.kbhit():
                ch = msvcrt.getwch()
                if ch in ("\x00", "\xe0"):
                    name = _WIN.get(msvcrt.getwch())
                    if name:
                        self.queue.append(name)
                else:
                    self.queue += parse_keys(ch)
            return
        import select
        if select.select([self.fd], [], [], wait)[0]:
            data = os.read(self.fd, 4096)
            if not data:  # terminal went away
                raise EOFError("terminal closed")
            self.queue += parse_keys(self.decoder.decode(data))

    def close(self) -> None:
        self.out.write("\x1b[0m\x1b[?7h\x1b[?25h\x1b[?1049l")
        self.out.flush()
        if self.old is not None:
            import termios
            termios.tcsetattr(self.fd, termios.TCSADRAIN, self.old)
        if self.win_mode:
            import ctypes
            ctypes.windll.kernel32.SetConsoleMode(*self.win_mode)


def open_term(mode: str):
    """curses when possible; ANSI if curses is missing (Windows) or true colour was asked for."""
    if "NO_COLOR" in os.environ:
        mode = "none"
    if mode != "truecolor":
        try:
            import curses  # noqa: F401
            return CursesTerm(mode)
        except ImportError:
            pass
    return AnsiTerm(mode)
