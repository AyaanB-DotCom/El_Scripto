"""Command line interface. Exit codes: 0 no HIGH/CRITICAL, 1 HIGH/CRITICAL or known-bad, 2 usage or runtime error."""
from __future__ import annotations

import argparse
import os
import sys

from . import __version__, intel
from .compare import compare, load_report
from .engine import scan
from .model import SEVERITIES, Limits, clean
from .report import as_html, as_json, as_sarif, terminal, terminal_compare
from .rules import RULES


def use_color(stream) -> bool:
    return "NO_COLOR" not in os.environ and hasattr(stream, "isatty") and stream.isatty() and os.environ.get("TERM") != "dumb"


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="el_scripto.py", description="Offline static triage of untrusted repositories.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan", help="scan a directory or file")
    s.add_argument("target")
    s.add_argument("--deep", action="store_true", help="larger size, archive and time limits")
    s.add_argument("--min-severity", default="info", type=str.lower, choices=[x.lower() for x in SEVERITIES])
    s.add_argument("--format", default="terminal", choices=["terminal", "json", "html", "sarif"])
    s.add_argument("--output", "-o", help="write the report to this file")
    s.add_argument("--intel-db", default=intel.DEFAULT_STORE, help="intelligence store to use")
    c = sub.add_parser("compare", help="diff two JSON reports")
    c.add_argument("old")
    c.add_argument("new")
    c.add_argument("--format", default="terminal", choices=["terminal", "json"])
    c.add_argument("--output", "-o")
    r = sub.add_parser("rules", help="rule catalog")
    r.add_argument("--list", action="store_true", required=True)
    x = sub.add_parser("explain", help="describe one rule")
    x.add_argument("rule_id")
    i = sub.add_parser("intel", help="offline intelligence")
    isub = i.add_subparsers(dest="intel_command", required=True)
    for name in ("import", "status"):
        q = isub.add_parser(name)
        if name == "import":
            q.add_argument("file")
        q.add_argument("--intel-db", default=intel.DEFAULT_STORE)
    return ap


def check_output(output: str, target: str | None = None) -> None:
    """Keep report writes away from anything the target controls: no links, nothing reached through the target."""
    if os.path.islink(output):
        raise ValueError("refusing to write the report through a symlink")
    if target is None:
        return
    root = os.path.normcase(os.path.realpath(target))
    # Every component is resolved, so a link planted in the target cannot carry the write outside it.
    path = os.path.join(os.getcwd(), output)
    while True:
        real = os.path.normcase(os.path.realpath(path))
        try:
            inside = real == root or (os.path.isdir(root) and os.path.commonpath([root, real]) == root)
        except ValueError:  # different Windows drive
            inside = False
        if inside:
            raise ValueError("refusing to write the report inside, or through, the scanned target")
        parent = os.path.dirname(path)
        if parent == path:
            return
        path = parent


def _no_follow(path: str, flags: int) -> int:
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), 0o666)


def emit(text: str, output: str | None) -> None:
    if output:
        check_output(output)
        with open(output, "w", encoding="utf-8", newline="\n", opener=_no_follow) as fh:
            fh.write(text)
        print(f"report written: {output}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def render(report: dict, fmt: str, minimum: str = "INFO", color: bool = False) -> str:
    if fmt == "json":
        data = dict(report, min_severity=minimum)
        data["findings"] = [f for f in report["findings"] if SEVERITIES.index(f["severity"]) >= SEVERITIES.index(minimum)]
        return as_json(data)
    if fmt == "html":
        return as_html(report, minimum)
    if fmt == "sarif":
        return as_sarif(report, minimum)
    return terminal(report, minimum, color)


def run(args: argparse.Namespace) -> int:
    if args.command == "rules":
        for rule in RULES.values():
            print(f"{rule.id:<13} {rule.severity:<8} {rule.category:<17} {rule.title}")
        return 0
    if args.command == "explain":
        rule = RULES.get(args.rule_id.upper())
        if rule is None:
            print(f"unknown rule: {clean(args.rule_id)}", file=sys.stderr)
            return 2
        print(f"{rule.id}  {rule.title}\n\ncategory     {rule.category}\nseverity     {rule.severity} (default; context may change it)"
              f"\nconfidence   {rule.confidence}\nATT&CK       {rule.attack}\n\n{rule.explanation}\n\n"
              f"Legitimate use: {rule.legitimate}\nInvestigate:    {rule.investigate}")
        return 0
    if args.command == "intel":
        if args.intel_command == "import":
            added, rejected = intel.import_file(args.file, args.intel_db)
            print(f"imported {added} indicator(s), rejected/ignored {rejected}")
            return 0 if added else 2
        store = intel.load(args.intel_db)
        for src in store["sources"]:
            print(f"{clean(src['name'])}  dated {clean(src['date'] or 'unknown')}  imported {src['imported']}  {src['indicators']} indicator(s)")
        if not store["sources"]:
            print("no intelligence imported")
        return 0
    if args.command == "compare":
        diff = compare(load_report(args.old), load_report(args.new))
        emit(as_json(diff) if args.format == "json" else terminal_compare(diff, not args.output and use_color(sys.stdout)), args.output)
        return 1 if any(f["severity"] in ("HIGH", "CRITICAL") for f in diff["findings_new"]) else 0

    if not os.path.exists(args.target):
        raise ValueError(f"no such target: {args.target}")
    if args.output:
        check_output(args.output, args.target)
    progress = None
    if sys.stderr.isatty():
        def progress(n: int, rel: str) -> None:
            if n % 25 == 0:
                sys.stderr.write(f"\r\x1b[Kscanning [{n}] {clean(rel)[:60]}")
    report = scan(args.target, Limits.for_mode(args.deep), intel.load(args.intel_db), progress)
    if progress:
        sys.stderr.write("\r\x1b[K")
    minimum = args.min_severity.upper()
    text = render(report, args.format, minimum, not args.output and use_color(sys.stdout))
    emit(text, args.output)
    bad = report["counts"]["HIGH"] or report["counts"]["CRITICAL"] or report["verdict"].startswith("Known")
    return 1 if bad else 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    # No arguments on a real terminal opens the TUI; scripts and pipes keep the usual usage error.
    if not argv and sys.stdin and sys.stdin.isatty() and sys.stdout.isatty() and os.environ.get("TERM") != "dumb":
        from .tui.screens import run_tui
        return run_tui()
    args = parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    try:
        return run(args)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        print(f"error: {clean(str(exc))}", file=sys.stderr)
        return 2
