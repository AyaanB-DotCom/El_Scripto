"""Per-file analysis context shared by all detectors."""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit

from .model import SEVERITIES, Finding, Limits, excerpt
from .patterns import LINE_RULES, SECRETS, URL
from .rules import RULES

_BORING_HOSTS = {"www.w3.org", "w3.org", "schemas.microsoft.com", "schemas.android.com", "json-schema.org",
                 "maven.apache.org", "localhost", "example.com", "example.org"}
MAX_PER_RULE = 5


class Context:
    def __init__(self, path: str, limits: Limits):
        self.path = path
        self.limits = limits
        self.findings: list[Finding] = []
        self.urls: set[str] = set()
        self.deps: list[dict] = []
        self.hooks: list[str] = []      # files referenced by automatic install hooks
        self.notes: list[str] = []
        self._seen: dict = {}

    def add(self, rule: str, line: int = 0, evidence: str = "", *, severity: str = "", confidence: str = "",
            tags=(), scope: str = "", note: str = "", offset: int = -1) -> None:
        meta = RULES[rule]
        key = (rule, line, offset)
        if key in self._seen:
            old = self._seen[key]
            old.tags = sorted(set(old.tags) | set(tags))
            return
        same = [f for k, f in self._seen.items() if k[0] == rule]
        if len(same) >= MAX_PER_RULE:
            same[-1].count += 1
            same[-1].tags = sorted(set(same[-1].tags) | set(tags))
            return
        finding = Finding(rule, self.path, severity or meta.severity, confidence or meta.confidence,
                          excerpt(evidence), line, line, offset, scope, note, sorted(set(tags)))
        self._seen[key] = finding
        self.findings.append(finding)

    def has(self, rule: str) -> bool:
        return any(f.rule == rule for f in self.findings)

    def command(self, text: str, line: int, *, scope: str = "", evidence: str = "", offset: int = -1,
                confidence: str = "", cap: str = "") -> set[str]:
        """Apply the shared line rules to a command or executable line. Returns matched rule IDs."""
        hit = set()
        for rule, rx, tags in LINE_RULES:
            if rule not in hit and rx.search(text):
                hit.add(rule)
                default = RULES[rule].severity
                severity = cap if cap and SEVERITIES.index(default) > SEVERITIES.index(cap) else ""
                self.add(rule, line, evidence or text, scope=scope, tags=tags, offset=offset, confidence=confidence,
                         severity=severity)
        return hit

    def url(self, text: str, line: int = 0, *, flag_ip: bool = True, offset: int = -1) -> None:
        for match in URL.finditer(text):
            raw = match.group(0).rstrip(".,;:")
            try:
                host = urlsplit(raw).hostname or ""
            except ValueError:
                continue
            if not host or host in _BORING_HOSTS or len(self.urls) >= 500:
                continue
            self.urls.add(raw[:2000])  # raw for intel matching; redacted on output
            if flag_ip:
                try:
                    if ipaddress.ip_address(host).is_global:
                        self.add("ES-C2-002", line, raw, tags=("network",), offset=offset)
                except ValueError:
                    pass

    def secrets(self, text: str) -> None:
        for n, match in enumerate(SECRETS.finditer(text)):
            if n >= MAX_PER_RULE:
                break
            self.add("ES-CRED-003", text.count("\n", 0, match.start()) + 1, match.group(0))
