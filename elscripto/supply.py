"""Build and supply-chain checks. Manifests are parsed, never executed."""
from __future__ import annotations

import json
import re
import tomllib

from .context import Context
from .patterns import DOWNLOAD, VERIFY

LIFECYCLE = ("preinstall", "install", "postinstall", "preprepare", "prepare", "postprepare", "prepublish")
BUILD_NAMES = {"setup.py", "build.rs", "makefile", "gnumakefile", "cmakelists.txt", "configure", "configure.ac",
               "build.gradle", "build.gradle.kts", "settings.gradle"}
_HOOK_ACTIVE = re.compile(r"(https?://|\bcurl\b|\bwget\b|\bnode\s+-e\b|\b(ba)?sh\s+-c\b|powershell|base64|/dev/tcp|\beval\b|Invoke-)", re.I)
_PINNED = re.compile(r"[@#][0-9a-f]{40}\b")
_HASHREF = re.compile(r"^[0-9a-f]{40}$")


def is_install_context(path: str) -> bool:
    name = path.rsplit("!", 1)[-1].rsplit("/", 1)[-1].lower()
    return name in BUILD_NAMES or name.endswith((".pth", ".targets", ".nsi")) or \
        re.fullmatch(r"(pre|post)?install(er)?\.(sh|ps1|bat|cmd|py|js)", name) is not None


def is_updater(path: str) -> bool:
    return re.search(r"(^|[/_\-.])(auto)?updat(e|er)([_\-.]|$)", path.lower().rsplit("/", 1)[-1]) is not None


def line_of(text: str, needle: str) -> int:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 0


def _json(ctx: Context, text: str):
    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else None
    except (ValueError, RecursionError):
        ctx.notes.append("partial: invalid JSON manifest")
        return None


def _dep(ctx: Context, ecosystem: str, name: str, spec: str, line: int = 0) -> None:
    if len(ctx.deps) < 5000:
        ctx.deps.append({"ecosystem": ecosystem, "name": str(name)[:200], "spec": str(spec)[:200], "path": ctx.path, "line": line})


def _ref(ctx: Context, spec: str, line: int, evidence: str) -> None:
    """Classify a dependency specifier for transport and mutability weaknesses."""
    if re.match(r"(git\+)?http://", spec):
        ctx.add("ES-SUP-003", line, evidence)
    if spec in ("*", "latest", "") or (re.match(r"(git|git\+\w+|https?|github|ssh):", spec) and not _PINNED.search(spec) and "#sha" not in spec):
        ctx.add("ES-SUP-004", line, evidence)


def package_json(ctx: Context, text: str) -> None:
    data = _json(ctx, text)
    if data is None:
        return
    scripts = data.get("scripts")
    for hook, command in (scripts.items() if isinstance(scripts, dict) else ()):
        if hook not in LIFECYCLE or not isinstance(command, str):
            continue
        line = line_of(text, f'"{hook}"')
        evidence = f"{hook}: {command}"
        ctx.add("ES-SUP-001", line, evidence, tags=("install",))
        hits = ctx.command(command[:4000], line, evidence=evidence)
        ctx.url(command[:4000], line)
        if hits or _HOOK_ACTIVE.search(command[:4000]):
            ctx.add("ES-SUP-002", line, evidence, tags=("install", "exec"))
        ctx.hooks += re.findall(r"(?<![\w/.\-])(?:\./)?([\w\-][\w\-./]{0,200}\.(?:js|cjs|mjs|sh|py|ps1))\b", command[:4000])
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(section)
        for name, spec in (deps.items() if isinstance(deps, dict) else ()):
            if isinstance(spec, str):
                line = line_of(text, f'"{name}"')
                _dep(ctx, "npm", name, spec, line)
                if section != "peerDependencies":
                    _ref(ctx, spec, line, f"{name}: {spec}")


def npm_lock(ctx: Context, text: str) -> None:
    data = _json(ctx, text)
    if data is None:
        return
    packages = data.get("packages") or data.get("dependencies") or {}
    for key, info in (packages.items() if isinstance(packages, dict) else ()):
        if not isinstance(info, dict) or not key:
            continue
        name = key.rsplit("node_modules/", 1)[-1]
        resolved = info.get("resolved")
        _dep(ctx, "npm", name, info.get("version", ""))
        if isinstance(resolved, str) and resolved:
            line = line_of(text, resolved)
            if resolved.startswith("http://"):
                ctx.add("ES-SUP-003", line, resolved)
            if resolved.startswith("http") and not re.match(r"https?://(registry\.npmjs\.org|registry\.yarnpkg\.com)/", resolved):
                ctx.add("ES-SUP-005", line, resolved)


def requirements(ctx: Context, text: str) -> None:
    for number, raw in enumerate(text.split("\n")[:5000], 1):
        line = re.split(r"(^|\s)#", raw)[0].strip()[:1000]
        if not line:
            continue
        ctx.url(line, number)
        if re.match(r"(-i|--index-url|--extra-index-url|--find-links|-f)[\s=]", line):
            ctx.add("ES-SUP-005", number, line)
            if "http://" in line:
                ctx.add("ES-SUP-003", number, line)
        elif line.startswith("--trusted-host"):
            ctx.add("ES-SUP-003", number, line)
        elif "://" in line:
            _ref(ctx, line.split(" @ ")[-1].removeprefix("-e ").strip(), number, line)
        else:
            m = re.match(r"([A-Za-z0-9_.\-]{1,100})\s*(\[[^\]]{0,100}\])?\s*(==\s*([\w.+!\-]+))?", line)
            if m:
                _dep(ctx, "PyPI", m.group(1), m.group(4) or "", number)


def toml_manifest(ctx: Context, text: str, name: str) -> None:
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError):
        ctx.notes.append("partial: invalid TOML manifest")
        return
    if name == "pyproject.toml":
        build = data.get("build-system") or {}
        if build.get("backend-path"):
            ctx.add("ES-SUP-006", line_of(text, "backend-path"), "in-tree build backend", severity="LOW", tags=("install",))
        project = data.get("project") or {}
        for item in list(project.get("dependencies") or []) + list(build.get("requires") or []):
            if isinstance(item, str):
                m = re.match(r"([A-Za-z0-9_.\-]{1,100})\s*(==\s*([\w.+!\-]+))?", item)
                if m:
                    _dep(ctx, "PyPI", m.group(1), m.group(3) or "", line_of(text, item))
                if "://" in item:
                    _ref(ctx, item.split("@", 1)[-1].strip(), line_of(text, item), item)
    elif name == "cargo.toml":
        for section in ("dependencies", "build-dependencies", "dev-dependencies"):
            for dep, spec in (data.get(section) or {}).items():
                line = line_of(text, dep)
                if isinstance(spec, str):
                    _dep(ctx, "crates.io", dep, spec, line)
                    if spec == "*":
                        ctx.add("ES-SUP-004", line, f"{dep} = *")
                elif isinstance(spec, dict):
                    _dep(ctx, "crates.io", dep, spec.get("version", ""), line)
                    git = spec.get("git")
                    if git and not spec.get("rev"):
                        ctx.add("ES-SUP-004", line, f"{dep}: git {git} without rev")
                    if str(git).startswith("http://"):
                        ctx.add("ES-SUP-003", line, f"{dep}: {git}")
    elif name in ("cargo.lock", "poetry.lock", "uv.lock"):
        eco = "crates.io" if name == "cargo.lock" else "PyPI"
        for pkg in data.get("package") or []:
            _dep(ctx, eco, pkg.get("name", ""), pkg.get("version", ""))


def workflow(ctx: Context, text: str) -> None:
    for number, line in enumerate(text.split("\n")[:5000], 1):
        m = re.match(r"\s*-?\s*uses:\s*[\"']?([\w\-.]+)/([\w\-./]+)@([\w\-./]+)", line[:500])
        if m and m.group(1) not in ("actions", "github") and not _HASHREF.match(m.group(3)):
            ctx.add("ES-SUP-007", number, line)
    if "pull_request_target" in text and re.search(r"github\.event\.pull_request\.head\.(sha|ref)|refs/pull/", text):
        ctx.add("ES-SUP-008", line_of(text, "pull_request_target"), "pull_request_target with PR head checkout", tags=("install",))


def git_meta(ctx: Context, text: str, path: str) -> None:
    if "/hooks/" in "/" + path and ".git/" in path:
        if not path.endswith(".sample") and text.strip():
            ctx.add("ES-SUP-009", 1, text.strip().split("\n")[0], note="active Git hook")
        return
    for number, line in enumerate(text.split("\n")[:2000], 1):
        if re.match(r"\s*(fsmonitor|sshCommand|hooksPath|pager|editor|askpass)\s*=\s*\S*[/!\s]", line[:500], re.I) \
                or re.search(r"ext::|^\s*(url|update)\s*=\s*(!|-)", line[:500]) \
                or re.match(r"\s*(clean|smudge|process|textconv)\s*=(?!\s*git-lfs)", line[:500]):
            ctx.add("ES-SUP-009", number, line, severity="HIGH" if "ext::" in line else "")
        elif re.match(r"\s*url\s*=\s*http://", line):
            ctx.add("ES-SUP-003", number, line)


def scan_supply(ctx: Context, path: str, text: str) -> None:
    """Dispatch on filename. Line rules on script bodies are handled by the lexical scanner."""
    inner = path.rsplit("!", 1)[-1]
    low = inner.lower()
    name = low.rsplit("/", 1)[-1]
    if name == "package.json":
        package_json(ctx, text)
    elif name in ("package-lock.json", "npm-shrinkwrap.json"):
        npm_lock(ctx, text)
    elif re.fullmatch(r"(requirements|constraints)[\w\-.]*\.(txt|in)", name) or re.search(r"(^|/)requirements/[^/]+\.txt$", low):
        requirements(ctx, text)
    elif name in ("pyproject.toml", "cargo.toml", "cargo.lock", "poetry.lock", "uv.lock"):
        toml_manifest(ctx, text, name)
    elif name.endswith(".pth"):
        for number, line in enumerate(text.split("\n")[:1000], 1):
            if line.startswith(("import ", "import\t")):
                ctx.add("ES-SUP-006", number, line, severity="HIGH", tags=("install", "exec"),
                        note=".pth import lines run at every interpreter start")
    elif re.search(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", low):
        workflow(ctx, text)
    elif name == ".gitmodules" or re.search(r"(^|/)\.git/(config|hooks/)|(^|/)\.(gitconfig|gitattributes)$", low):
        git_meta(ctx, text, inner)
    elif re.search(r"(^|/)\.vscode/tasks\.json$", low):
        if re.search(r'"runOn"\s*:\s*"folderOpen"', text):
            ctx.add("ES-SUP-010", line_of(text, '"runOn"'), "runOn: folderOpen", tags=("install", "exec"))
    elif name in (".npmrc", ".yarnrc", ".yarnrc.yml", "pip.conf", "pip.ini", ".pypirc"):
        for number, line in enumerate(text.split("\n")[:1000], 1):
            if re.match(r"\s*(@[\w\-]+:)?(registry|index-url|extra-index-url|npmRegistryServer)\s*[=: ]\s*\S", line[:500], re.I) \
                    and not re.search(r"registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org", line):
                ctx.add("ES-SUP-005", number, line)
            if re.search(r"strict-ssl\s*[=: ]\s*false|trusted-host|=\s*http://", line[:500], re.I):
                ctx.add("ES-SUP-003", number, line)
    elif name == "build.rs":
        m = re.search(r"Command::new|TcpStream|reqwest|ureq::|https?://", text)
        if m:
            ctx.add("ES-SUP-006", line_of(text, m.group(0)), m.group(0) + " in build script", tags=("install",))
    elif name in ("pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "nuget.config") or name.endswith((".csproj", ".targets", ".vcxproj", ".props")):
        for number, line in enumerate(text.split("\n")[:5000], 1):
            if re.search(r"(<url>|url\s*[=(]?\s*[\"']|value=\")http://(?!(maven\.apache|localhost|www\.w3))", line[:1000]):
                ctx.add("ES-SUP-003", number, line)
            if re.search(r"<Exec\s|exec-maven-plugin|<PreBuildEvent>|<PostBuildEvent>", line[:1000]):
                ctx.add("ES-SUP-001", number, line, tags=("install", "exec"))
                ctx.command(line[:2000], number)

    if name == "setup.py" and re.search(r"\bcmdclass\b", text):
        ctx.add("ES-SUP-001", line_of(text, "cmdclass"), "custom setup.py command class", tags=("install",))

    # Build files, installers and containers that fetch without verification.
    if is_install_context(path) or name.startswith("dockerfile") or name.endswith(".dockerfile") or is_updater(path):
        if not VERIFY.search(text):
            for number, line in enumerate(text.split("\n")[:5000], 1):
                line = line[:2000]
                if line.lstrip().startswith(("#", "//")):
                    continue
                if (re.match(r"\s*ADD\s+https?://", line) or
                        (DOWNLOAD.search(line) and re.search(r"(\s-o\b|\s-O\b|--output|-OutFile|DownloadFile|\bwget\s)", line))):
                    ctx.add("ES-SUP-011", number, line, tags=("download", "network"))
                if re.search(r"(curl\s[^\n]{0,200}(\s-k\b|--insecure)|--no-check-certificate|[^\w]http://(?!localhost|127\.)[\w.\-]+/[^\s\"']*\.(sh|exe|tar|gz|zip|msi|ps1))", line):
                    ctx.add("ES-SUP-003", number, line)
