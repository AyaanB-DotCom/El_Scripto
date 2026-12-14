"""Python analysis: AST walk with import aliasing, constant folding and intra-function taint.

Statements are processed in source order; branches are not modelled separately (over-approximation).
Module-level function return taint is propagated to callers one level deep.
"""
from __future__ import annotations

import ast
import base64
import binascii
import io
import tokenize
import zlib
from dataclasses import dataclass

from .context import Context
from .patterns import LINE_RULES, SENSITIVE_PATH

SENS, NET, DEC, SENSPATH, ENV = "sensitive", "download", "decoded", "senspath", "environ"


@dataclass(frozen=True)
class Val:
    const: str | None = None
    taint: frozenset = frozenset()


EMPTY = Val()

NET_SOURCES = {"requests.get", "requests.request", "requests.post", "urllib.request.urlopen", "urllib2.urlopen",
               "urllib.urlopen", "httpx.get", "httpx.post", "requests.Session.get", "aiohttp.request"}
SENDERS = {"requests.post", "requests.put", "requests.patch", "requests.get", "requests.request", "httpx.post",
           "httpx.put", "httpx.get", "urllib.request.urlopen", "urllib.request.Request", "urllib2.urlopen", "urllib2.Request"}
SEND_METHODS = {"sendall", "sendto", "send", "sendmail", "send_message", "storbinary", "storlines", "upload_file", "post", "put"}
EXEC_CALLS = {"os.system", "os.popen", "os.startfile", "subprocess.run", "subprocess.call", "subprocess.Popen",
              "subprocess.check_call", "subprocess.check_output", "subprocess.getoutput", "subprocess.getstatusoutput",
              "pty.spawn", "runpy.run_path"}
EVAL_CALLS = {"eval", "exec", "builtins.eval", "builtins.exec"}
DECODERS = {"base64.b64decode", "base64.standard_b64decode", "base64.urlsafe_b64decode", "base64.b32decode",
            "base64.b85decode", "base64.a85decode", "base64.b16decode", "bytes.fromhex", "bytearray.fromhex",
            "binascii.unhexlify", "binascii.a2b_base64", "zlib.decompress", "gzip.decompress", "lzma.decompress",
            "bz2.decompress", "codecs.decode", "marshal.loads"}
API_RULES = {
    "pynput.keyboard.Listener": "ES-SURV-001", "keyboard.on_press": "ES-SURV-001", "keyboard.hook": "ES-SURV-001",
    "keyboard.record": "ES-SURV-001", "PIL.ImageGrab.grab": "ES-SURV-002", "pyautogui.screenshot": "ES-SURV-002",
    "mss.mss": "ES-SURV-002", "pyperclip.paste": "ES-SURV-003", "pyperclip.copy": "ES-SURV-003",
    "win32clipboard.GetClipboardData": "ES-SURV-003",
}
UNSAFE_LOAD = {"pickle.load", "pickle.loads", "marshal.loads", "yaml.load", "yaml.unsafe_load", "dill.loads",
               "jsonpickle.decode", "shelve.open"}

# `from X import *` cannot be resolved statically, so bind the names detectors care about.
STAR_NAMES = (NET_SOURCES | SENDERS | EXEC_CALLS | EVAL_CALLS | DECODERS | UNSAFE_LOAD | set(API_RULES) | {
    "os.environ", "os.dup2", "os.walk", "os.scandir", "os.path.join", "os.path.expanduser", "shutil.rmtree",
    "shutil.copy", "shutil.copytree", "urllib.request.urlretrieve", "socket.socket", "socket.create_connection",
} | {f"os.{p}{s}" for p in ("exec", "spawn") for s in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")})


def _decode(name: str, data: str) -> str | None:
    """Decode a literal payload for inspection only. Output is bounded."""
    if len(data) > 200_000:
        return None
    try:
        if "64" in name:
            raw = base64.b64decode(data + "=" * (-len(data) % 4))
        elif "fromhex" in name or "unhex" in name or "16" in name:
            raw = bytes.fromhex(data)
        else:
            return None
        if raw[:1] == b"\x78":
            raw = zlib.decompressobj().decompress(raw, 200_000)
        return raw.decode("utf-8", "replace")
    except (ValueError, binascii.Error, zlib.error):
        return None


class Analyzer:
    def __init__(self, ctx: Context, lines: list[str]):
        self.ctx = ctx
        self.lines = lines
        self.aliases: dict[str, str] = {}
        self.returns: dict[str, frozenset] = {}
        self.tags: set[str] = set()

    # ---- helpers
    def src(self, node) -> str:
        n = getattr(node, "lineno", 0)
        return self.lines[n - 1] if 0 < n <= len(self.lines) else ""

    def qualname(self, node) -> str:
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(self.aliases.get(node.id, node.id))
        elif isinstance(node, ast.Call):
            parts.append(self.qualname(node.func) + "()")
        else:
            parts.append("?")
        return ".".join(reversed(parts))

    def add(self, rule, node, scope, **kw):
        self.ctx.add(rule, getattr(node, "lineno", 0), self.src(node), scope=scope, **kw)

    # ---- expression evaluation
    def ev(self, node, env: dict, st: "State") -> Val:
        if node is None:
            return EMPTY
        if isinstance(node, ast.Constant):
            v = node.value
            if isinstance(v, bytes):
                v = v[:200_000].decode("latin-1")
            if not isinstance(v, str):
                return EMPTY
            self.literal(v, node, st)
            return Val(v, frozenset({SENSPATH}) if len(v) < 500 and SENSITIVE_PATH.search(v) else frozenset())
        if isinstance(node, ast.Name):
            if node.id not in env and self.aliases.get(node.id) == "os.environ":
                return Val(None, frozenset({ENV}))
            return env.get(node.id, EMPTY)
        if isinstance(node, ast.Attribute):
            if self.qualname(node) == "os.environ":
                return Val(None, frozenset({ENV}))
            base = self.ev(node.value, env, st)
            key = self.qualname(node)
            return env.get(key, Val(None, base.taint))
        if isinstance(node, ast.Call):
            return self.call(node, env, st)
        if isinstance(node, ast.BinOp):
            a, b = self.ev(node.left, env, st), self.ev(node.right, env, st)
            const = None
            if a.const is not None or b.const is not None:
                if isinstance(node.op, ast.Add) and a.const is not None and b.const is not None and len(a.const) + len(b.const) < 100_000:
                    const = a.const + b.const
                elif isinstance(node.op, ast.Div):
                    const = f"{a.const or '~'}/{b.const or ''}"[:2000]
            return self.joined(const, a.taint | b.taint)
        if isinstance(node, ast.Subscript):
            base = self.ev(node.value, env, st)
            self.ev(node.slice, env, st)
            return Val(None, base.taint - {ENV})
        if isinstance(node, ast.JoinedStr):
            vals = [self.ev(v.value if isinstance(v, ast.FormattedValue) else v, env, st) for v in node.values]
            const = "".join(v.const if v.const is not None else "{}" for v in vals)[:100_000]
            return self.joined(const, frozenset().union(*(v.taint for v in vals)))
        if isinstance(node, ast.NamedExpr):
            val = self.ev(node.value, env, st)
            self.assign(node.target, val, env)
            return val
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            local = dict(env)
            for gen in node.generators:
                self.assign(gen.target, self.ev(gen.iter, local, st), local)
                for cond in gen.ifs:
                    self.ev(cond, local, st)
            parts = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
            return Val(None, frozenset().union(*(self.ev(p, local, st).taint for p in parts)))
        if isinstance(node, ast.Lambda):
            for default in node.args.defaults + node.args.kw_defaults:
                self.ev(default, env, st)
            return Val(None, self.ev(node.body, env, st).taint)
        taint: frozenset = frozenset()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                taint |= self.ev(child, env, st).taint
        return Val(None, taint)

    def joined(self, const, taint) -> Val:
        if const and len(const) < 500 and SENSITIVE_PATH.search(const):
            taint = taint | {SENSPATH}
        return Val(const, taint)

    def literal(self, text: str, node, st) -> None:
        if len(text) < 12 or node.lineno in st.docstrings:
            return
        self.ctx.url(text[:4000], node.lineno)
        for rule, rx, tags in LINE_RULES:
            if rule in ("ES-EXFIL-001", "ES-MINE-001", "ES-DEST-003") and rx.search(text[:4000]):
                self.add(rule, node, st.scope, tags=tags)
                if "network" in tags:
                    st.tags.add("network")
        if len(text) > 800 and " " not in text[:800] and text[:800].replace("+", "").replace("/", "").replace("=", "").isalnum():
            self.add("ES-OBF-002", node, st.scope, tags=("encoded",))

    # ---- calls
    def call(self, node: ast.Call, env: dict, st: "State") -> Val:
        ctx, scope = self.ctx, st.scope
        name = self.qualname(node.func)
        if isinstance(node.func, ast.Name) and env.get(node.func.id, EMPTY).const in EVAL_CALLS:
            name = env[node.func.id].const
        if not isinstance(node.func, (ast.Name, ast.Attribute)):
            # e.g. getattr(os, "sys" + "tem")(cmd): evaluate the callee and use the name it resolves to.
            name = self.ev(node.func, env, st).const or name
        receiver = self.ev(node.func.value, env, st) if isinstance(node.func, ast.Attribute) else EMPTY
        args = [self.ev(a.value if isinstance(a, ast.Starred) else a, env, st) for a in node.args]
        kws = {k.arg or "**": self.ev(k.value, env, st) for k in node.keywords}
        taint = receiver.taint.union(*(v.taint for v in args), *(v.taint for v in kws.values()))
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        first = args[0] if args else EMPTY
        key = ast.unparse(node.args[0])[:200] if node.args else ""

        if name == "getattr" and len(args) >= 2 and args[1].const is not None:
            resolved = f"{self.qualname(node.args[0])}.{args[1].const}".replace("__builtins__.", "").replace("builtins.", "")
            self.rebuilt(node, node.args[1], args[1].const, resolved, scope)
            return Val(resolved, args[0].taint)
        if name in ("__import__", "importlib.import_module") and first.const and node.args:
            self.rebuilt(node, node.args[0], first.const, first.const, scope)
            return Val(first.const)
        if name == "chr":
            v = node.args[0] if node.args else None
            if isinstance(v, ast.Constant) and isinstance(v.value, int) and 0 <= v.value < 0x110000:
                st.chars += 1
                return Val(chr(v.value), taint)
            st.chars += 1
        if method == "join" and node.args and isinstance(node.args[0], (ast.List, ast.Tuple)):
            parts = [self.ev(e, env, st).const for e in node.args[0].elts]
            if all(p is not None for p in parts) and receiver.const is not None:
                return self.joined(receiver.const.join(parts)[:100_000], taint)
        if name in ("os.path.join", "pathlib.Path", "pathlib.PurePath"):
            const = "/".join(a.const if a.const is not None else "~" for a in args)[:2000]
            if SENSPATH in self.joined(const, taint).taint:
                self.add("ES-CRED-001", node, scope, tags=(SENS,))
                st.tags.add(SENS)
            return self.joined(const, taint)
        if name in ("os.path.expanduser", "os.path.expandvars", "os.fspath", "str"):
            return Val(first.const, taint)

        # --- sensitive sources
        if ENV in taint and method not in ("get", "pop", "setdefault", "copy", "update") and (
                name in ("dict", "json.dumps", "str", "repr", "urllib.parse.urlencode") or name in SENDERS or method == "items"):
            self.add("ES-CRED-002", node, scope, tags=(SENS,))
            st.tags.add(SENS)
            taint = (taint - {ENV}) | {SENS}
        if method == "copy" and receiver.taint == {ENV}:
            return Val(None, receiver.taint)
        is_read = name in ("open", "io.open", "sqlite3.connect", "shutil.copy", "shutil.copy2", "shutil.copyfile",
                           "shutil.copytree") or method in ("read_text", "read_bytes", "open")
        mode = (args[1].const if len(args) > 1 else None) or kws.get("mode", EMPTY).const or ""
        if method == "open" and args and name != "io.open":
            mode = first.const or mode
        writing = any(c in mode for c in "wax") or method in ("write_text", "write_bytes")
        if (is_read and not writing and SENSPATH in taint) or name.startswith("browser_cookie3."):
            self.add("ES-CRED-001", node, scope, tags=(SENS,))
            st.tags.add(SENS)
            taint |= {SENS}

        # --- persistence by writing into startup locations
        if writing:
            target = (receiver.const if method.startswith("write_") or method == "open" else first.const) or ""
            if any(r == "ES-PERS-001" and rx.search(target) for r, rx, _ in LINE_RULES) or \
                    target.replace("\\", "/").endswith((".bashrc", ".zshrc", ".bash_profile", "/.profile")):
                self.add("ES-PERS-001", node, scope, tags=("persistence",))
                st.tags.add("persistence")
        if name == "open" and writing and key:
            return Val(None, frozenset({f"handle:{key}"}))
        if method in ("write", "write_bytes", "write_text", "writelines") and NET in taint:
            for t in receiver.taint:
                if t.startswith("handle:"):
                    st.netfiles.add(t[7:])
            if method != "write" and isinstance(node.func, ast.Attribute):
                st.netfiles.add(ast.unparse(node.func.value)[:200])
        if name == "urllib.request.urlretrieve" and len(node.args) > 1:
            st.netfiles.add(ast.unparse(node.args[1])[:200])
            if args[1].const:
                st.netfiles.add(args[1].const)
            st.tags.update({"network", NET})

        if name in API_RULES:
            self.add(API_RULES[name], node, scope)
        if name.startswith("winreg.SetValue"):
            if any("\\run" in (v.const or "").lower() for v in list(env.values()) + args):
                self.add("ES-PERS-001", node, scope, tags=("persistence",))
                st.tags.add("persistence")
        if name.endswith("IsDebuggerPresent"):
            self.add("ES-EVADE-004", node, scope)
        if name == "os.dup2" and args and "socket" in args[0].taint:
            self.add("ES-C2-001", node, scope, tags=("network", "exec"))
        if name == "shutil.rmtree" and node.args:
            target = ast.unparse(node.args[0])
            if (first.const or "").rstrip("/\\") in ("", "~", "/home", "C:") and first.const is not None \
                    or target in ("os.path.expanduser('~')", "Path.home()", "pathlib.Path.home()"):
                self.add("ES-DEST-001", node, scope)
        if "encrypt" in method.lower():
            st.encrypts = node
        if name in ("os.walk", "os.scandir", "glob.glob", "glob.iglob") or method in ("rglob", "iterdir"):
            st.walks = True
        if name.startswith("hashlib.") or name.endswith("compare_digest") or method == "verify":
            st.verifies = True
        if name in UNSAFE_LOAD:
            safe = name == "yaml.load" and any("Safe" in ast.unparse(a) for a in node.args[1:] + [k.value for k in node.keywords])
            if not safe:
                self.add("ES-EXEC-004", node, scope)
        if name in ("socket.socket", "socket.create_connection"):
            st.tags.add("network")
            return Val(None, frozenset({"socket"}))

        # --- outbound transmission
        is_send = name in SENDERS or (method in SEND_METHODS and ("socket" in receiver.taint or method in (
            "sendall", "sendmail", "send_message", "storbinary", "upload_file", "post")))
        if is_send:
            st.tags.add("network")
            payload = frozenset().union(*(v.taint for v in args), *(v.taint for v in kws.values()))
            if SENS in payload:
                self.add("ES-CORR-001", node, scope, tags=(SENS, "netsend"), note="traced data flow")
            if name not in ("requests.get", "httpx.get") and (name not in ("urllib.request.urlopen", "urllib2.urlopen")
                                                             or "data" in kws or len(args) > 1):
                st.tags.add("netsend")
                st.send_node = node
        if method in ("recv", "recvfrom") or name in NET_SOURCES:
            st.tags.update({"network", NET})
            taint |= {NET}

        # --- decoding
        if name in DECODERS or (method == "decode" and first.const in ("rot13", "base64", "hex")):
            st.tags.add("decode")
            if first.const is not None and name in DECODERS:
                text = _decode(name, first.const)
                if text is not None:
                    lowered = text[:4000]
                    if ctx.command(lowered, node.lineno, scope=scope) or "http://" in lowered or "https://" in lowered \
                            or "import os" in lowered or "subprocess" in lowered:
                        ctx.add("ES-OBF-004", node.lineno, "decodes to: " + lowered[:120], scope=scope, tags=("decode",))
                    ctx.url(lowered, node.lineno)
                    return Val(text, taint | {DEC})
            taint |= {DEC}

        # --- execution
        is_eval = name in EVAL_CALLS
        is_exec = name in EXEC_CALLS or name.startswith(("os.exec", "os.spawn"))
        if is_eval or is_exec:
            st.tags.add("exec")
            argv = node.args[0] if node.args else None
            elements = argv.elts if isinstance(argv, (ast.List, ast.Tuple)) else []
            parts = [self.ev(e, env, st).const for e in elements]
            command = " ".join(p for p in parts if p) if elements else (first.const or "")
            if command and is_exec:
                for rule in ctx.command(command[:4000], node.lineno, scope=scope, evidence=self.src(node)):
                    if rule == "ES-EXEC-001":
                        st.tags.update({"network", NET})
                ctx.url(command[:4000], node.lineno)
            keys = {key} | {ast.unparse(e)[:200] for e in elements} | {a.const for a in args if a.const} | set(filter(None, parts))
            if NET in taint or keys & st.netfiles:
                st.download_exec.append(node)
            elif DEC in taint:
                self.add("ES-CORR-005", node, scope, tags=("decode", "exec"), note="decoded value reaches execution")
            elif is_eval and first.const is None and args:
                self.add("ES-EXEC-002", node, scope, tags=("exec",))
            elif is_exec and first.const is None and args and (
                    name in ("os.system", "os.popen", "subprocess.getoutput") or
                    any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)):
                self.add("ES-EXEC-003", node, scope, tags=("exec",))
            if any("CREATE_NO_WINDOW" in ast.unparse(k.value) or "DETACHED_PROCESS" in ast.unparse(k.value) for k in node.keywords):
                self.add("ES-EVADE-003", node, scope)
        if name in self.returns:
            taint |= self.returns[name]
        return Val(None, taint)

    def rebuilt(self, node, arg, value: str, resolved: str, scope: str) -> None:
        """Flag names hidden by construction. Named constants and templated dispatch are normal Python."""
        if isinstance(arg, ast.Constant) or "{}" in value:
            return
        dangerous = resolved in EXEC_CALLS | EVAL_CALLS | SENDERS or resolved in ("os", "subprocess", "socket")
        assembled = isinstance(arg, (ast.BinOp, ast.Call, ast.JoinedStr, ast.Subscript))
        if assembled or (dangerous and not isinstance(arg, ast.Name)) or (dangerous and resolved != value):
            self.add("ES-OBF-003", node, scope, severity="MEDIUM" if dangerous else "",
                     note=f"name rebuilt: {value[:40]}")

    # ---- statements
    def assign(self, target, val: Val, env: dict) -> None:
        if isinstance(target, ast.Name):
            env[target.id] = val
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self.assign(elt.value if isinstance(elt, ast.Starred) else elt, Val(None, val.taint), env)
        elif isinstance(target, ast.Attribute):
            env[self.qualname(target)] = val
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            old = env.get(target.value.id, EMPTY)
            env[target.value.id] = Val(None, old.taint | val.taint)

    def block(self, body: list, env: dict, st: "State") -> None:
        for node in body:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    if alias.name == "*":
                        for known in STAR_NAMES:
                            module, _, short = known.rpartition(".")
                            if module == node.module:
                                self.aliases[short] = known
                    elif isinstance(node, ast.Import):
                        self.aliases[alias.asname or alias.name.split(".")[0]] = alias.name if alias.asname else alias.name.split(".")[0]
                    else:
                        self.aliases[alias.asname or alias.name] = f"{node.module or ''}.{alias.name}".lstrip(".")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = node.args
                every = args.posonlyargs + args.args + args.kwonlyargs + [args.vararg, args.kwarg]
                # Decorators, defaults and annotations run in the enclosing scope when the def executes.
                for expr in (node.decorator_list + args.defaults + args.kw_defaults + [node.returns]
                             + [a.annotation for a in every if a]):
                    self.ev(expr, env, st)
                self.aliases.pop(node.name, None)  # a local def shadows an imported name
                self.function(node, env)
            elif isinstance(node, ast.ClassDef):
                for expr in node.decorator_list + node.bases + [k.value for k in node.keywords]:
                    self.ev(expr, env, st)
                self.block(node.body, dict(env), st)
            elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                if node.value is None:
                    continue
                val = self.ev(node.value, env, st)
                if isinstance(node, ast.Assign):
                    if isinstance(node.value, ast.Name) and self.aliases.get(node.value.id, node.value.id) in EVAL_CALLS | EXEC_CALLS:
                        for t in node.targets:
                            if isinstance(t, ast.Name):
                                self.aliases[t.id] = self.aliases.get(node.value.id, node.value.id)
                    for t in node.targets:
                        if not isinstance(t, ast.Name):
                            self.ev(t, env, st)  # e.g. table[run()] = value
                        self.assign(t, val, env)
                elif isinstance(node, ast.AugAssign):
                    old = self.ev(node.target, env, st)
                    self.assign(node.target, Val(None, old.taint | val.taint), env)
                else:
                    self.assign(node.target, val, env)
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                self.assign(node.target, Val(None, self.ev(node.iter, env, st).taint), env)
                self.block(node.body + node.orelse, env, st)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    val = self.ev(item.context_expr, env, st)
                    if item.optional_vars is not None:
                        self.assign(item.optional_vars, val, env)
                self.block(node.body, env, st)
            elif isinstance(node, ast.Match):
                taint = self.ev(node.subject, env, st).taint
                for case in node.cases:
                    for part in ast.walk(case.pattern):
                        captured = getattr(part, "name", None) or getattr(part, "rest", None)
                        if captured:
                            env[captured] = Val(None, taint)
                        elif isinstance(part, ast.MatchValue):
                            self.ev(part.value, env, st)
                    self.ev(case.guard, env, st)
                    self.block(case.body, env, st)
            elif isinstance(node, ast.Return):
                st.returned |= self.ev(node.value, env, st).taint
            else:
                for _, value in ast.iter_fields(node):
                    if isinstance(value, ast.expr):
                        self.ev(value, env, st)
                    elif isinstance(value, list) and value:
                        if isinstance(value[0], ast.stmt):
                            self.block(value, env, st)
                        else:
                            for item in value:
                                if isinstance(item, ast.expr):
                                    self.ev(item, env, st)
                                elif isinstance(item, ast.excepthandler):
                                    self.ev(item.type, env, st)
                                    self.block(item.body, env, st)

    def function(self, node, outer: dict) -> None:
        st = State(node.name, docstrings_of(node))
        env = dict(outer)
        for arg in node.args.args + node.args.kwonlyargs + node.args.posonlyargs:
            env.pop(arg.arg, None)
        self.block(node.body, env, st)
        self.finish(st)
        self.returns[node.name] = frozenset(t for t in st.returned if t in (SENS, NET, DEC))

    def finish(self, st: "State") -> None:
        for node in st.download_exec:
            if st.verifies:
                self.add("ES-CORR-003", node, st.scope, severity="MEDIUM", confidence="medium",
                         tags=(NET, "exec", "verified"), note="integrity check present in scope; verify it gates execution")
            else:
                self.add("ES-CORR-003", node, st.scope, tags=(NET, "exec", "network"), note="traced data flow")
        if {SENS, "netsend"} <= st.tags and not self.ctx.has("ES-CORR-001"):
            self.add("ES-CORR-002", st.send_node, st.scope, tags=(SENS, "netsend"), note="same function; flow not demonstrated")
        if st.encrypts is not None and st.walks:
            self.add("ES-DEST-003", st.encrypts, st.scope)
        if st.chars >= 8:
            self.ctx.add("ES-OBF-003", st.chars_line, f"{st.chars} chr() conversions in {st.scope}", scope=st.scope)
        self.tags |= st.tags


class State:
    def __init__(self, scope: str, docstrings: set[int]):
        self.scope = scope
        self.docstrings = docstrings
        self.tags: set[str] = set()
        self.netfiles: set[str] = set()
        self.download_exec: list = []
        self.returned: frozenset = frozenset()
        self.verifies = self.walks = False
        self.encrypts = None
        self.send_node = None
        self.chars = 0
        self.chars_line = 0


def docstrings_of(node) -> set[int]:
    out = set()
    for child in getattr(node, "body", []):
        if isinstance(child, ast.Expr) and isinstance(child.value, ast.Constant) and isinstance(child.value.value, str):
            out.add(child.value.lineno)
    return out


def scan_python(ctx: Context, text: str) -> set[str] | None:
    """Return the set of behaviour tags, or None if the source cannot be parsed."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    lines = text.split("\n")
    analyzer = Analyzer(ctx, lines)
    docs = docstrings_of(tree)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            docs |= docstrings_of(node)
    state = State("<module>", docs)
    try:
        analyzer.block(tree.body, {}, state)
        analyzer.finish(state)
    except RecursionError:
        ctx.notes.append("partial: expression nesting too deep")
    # Comments are not executable, but a hidden instruction after long padding is worth surfacing.
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.OP and tok.string == ";" and tok.line.find(";") > 200:
                ctx.add("ES-OBF-003", tok.start[0], tok.line, severity="MEDIUM", note="statement hidden far off-screen")
    except (tokenize.TokenError, SyntaxError, IndentationError):
        pass
    return analyzer.tags
