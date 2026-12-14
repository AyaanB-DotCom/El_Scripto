"""Bounded static inspection of executables and archives. String inspection is not disassembly."""
from __future__ import annotations

import bz2
import gzip
import io
import lzma
import math
import re
import struct
import tarfile
import zipfile
import zlib
from collections import Counter

from .context import Context

EXECUTABLE = {"pe", "elf", "macho", "wasm", "class"}
ARCHIVE = {"zip", "tar", "gzip", "bzip2", "xz"}
_DATA_EXT = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".pdf", ".txt", ".md", ".json", ".xml", ".yml",
             ".yaml", ".csv", ".log", ".dat", ".mp3", ".mp4", ".wav", ".ttf", ".woff", ".woff2", ".svg", ".doc", ".docx",
             ".py", ".js", ".ts", ".c", ".h", ".sh", ".css", ".html"}


def entropy(data: bytes) -> float:
    data = data[:4_000_000]
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def file_kind(data: bytes) -> str:
    head = data[:600]
    if head[:2] == b"MZ" and len(data) > 64:
        off = int.from_bytes(data[60:64], "little")
        return "pe" if data[off:off + 4] == b"PE\0\0" else "mz"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "macho"
    if head[:4] == b"\xca\xfe\xba\xbe":
        return "macho" if int.from_bytes(head[4:8], "big") < 20 else "class"
    for magic, kind in ((b"\0asm", "wasm"), (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"), (b"\x1f\x8b", "gzip"),
                        (b"BZh", "bzip2"), (b"\xfd7zXZ\0", "xz"), (b"%PDF", "pdf"), (b"\x89PNG", "png"),
                        (b"\xff\xd8\xff", "jpeg"), (b"GIF8", "gif"), (b"SQLite format 3\0", "sqlite"),
                        (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!", "rar"), (b"\xd0\xcf\x11\xe0", "ole")):
        if head.startswith(magic):
            return kind
    if head[257:262] == b"ustar":
        return "tar"
    if head.startswith(b"#!"):
        return "script"
    if head[:2] in (b"\xff\xfe", b"\xfe\xff") or b"\0" not in data[:8192]:
        return "text"
    return "data"


def strings(data: bytes, limit: int):
    """Yield (offset, text) for printable ASCII and UTF-16LE runs."""
    n = 0
    for rx, enc in ((rb"[\x20-\x7e]{6,1000}", "ascii"), (rb"(?:[\x20-\x7e]\x00){6,1000}", "utf-16le")):
        for m in re.finditer(rx, data):
            yield m.start(), m.group().decode(enc)
            n += 1
            if n >= limit:
                return


def _cstr(data: bytes, off: int) -> str:
    end = data.find(b"\0", off, off + 256)
    return data[off:end].decode("latin-1") if 0 <= off < len(data) and end >= 0 else ""


def parse_pe(data: bytes) -> dict:
    pe = struct.unpack_from("<I", data, 60)[0]
    machine, nsec, _, _, _, optsize, chars = struct.unpack_from("<HHIIIHH", data, pe + 4)
    opt = pe + 24
    plus = struct.unpack_from("<H", data, opt)[0] == 0x20B
    ndirs = struct.unpack_from("<I", data, opt + (108 if plus else 92))[0]
    dirs = opt + (112 if plus else 96)
    directory = lambda i: struct.unpack_from("<II", data, dirs + 8 * i) if i < ndirs else (0, 0)  # noqa: E731
    sections = []
    for i in range(min(nsec, 96)):
        name, vsize, vaddr, rsize, rptr, _, _, _, _, flags = struct.unpack_from("<8sIIIIIIHHI", data, opt + optsize + 40 * i)
        sections.append({"name": name.rstrip(b"\0").decode("latin-1"), "vaddr": vaddr, "vsize": vsize, "raw": rptr,
                         "size": rsize, "exec": bool(flags & 0x20000000), "entropy": round(entropy(data[rptr:rptr + rsize]), 2)})

    def rva(addr: int) -> int:
        for s in sections:
            if s["vaddr"] <= addr < s["vaddr"] + max(s["vsize"], s["size"]):
                return s["raw"] + addr - s["vaddr"]
        return -1

    imports = []
    table = rva(directory(1)[0]) if directory(1)[0] else -1
    width = 8 if plus else 4
    for i in range(256):
        if table < 0:
            break
        oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", data, table + 20 * i)
        if not name_rva:
            break
        imports.append(_cstr(data, rva(name_rva)))
        thunk = rva(oft or ft)
        for j in range(2000):
            if thunk < 0 or len(imports) > 5000:
                break
            value = int.from_bytes(data[thunk + j * width:thunk + (j + 1) * width], "little")
            if not value:
                break
            if not value >> (width * 8 - 1):
                imports.append(_cstr(data, rva(value) + 2))
    return {"format": "PE32+" if plus else "PE32", "arch": {0x14C: "x86", 0x8664: "x86-64", 0xAA64: "arm64"}.get(machine, hex(machine)),
            "dll": bool(chars & 0x2000), "sections": sections, "imports": [i for i in imports if i],
            "signature_present": directory(4)[1] > 0}


def parse_elf(data: bytes) -> dict:
    is64, end = data[4] == 2, "<" if data[5] == 1 else ">"
    etype, machine = struct.unpack_from(end + "HH", data, 16)
    if is64:
        shoff = struct.unpack_from(end + "Q", data, 40)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(end + "HHH", data, 58)
        fmt = end + "IIQQQQIIQQ"
    else:
        shoff = struct.unpack_from(end + "I", data, 32)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(end + "HHH", data, 46)
        fmt = end + "IIIIIIIIII"
    raw = [struct.unpack_from(fmt, data, shoff + i * shentsize) for i in range(min(shnum, 200))] if shoff else []
    names = raw[shstrndx][4] if shstrndx < len(raw) else 0
    sections, imports = [], []
    for s in raw:
        name = _cstr(data, names + s[0])
        stype, flags, offset, size = s[1], s[2], s[4], s[5]
        sections.append({"name": name, "raw": offset, "size": size, "exec": bool(flags & 4),
                         "entropy": round(entropy(data[offset:offset + size]), 2) if stype != 8 else 0.0})
        if stype == 11 and s[6] < len(raw):  # SHT_DYNSYM
            strtab, step = raw[s[6]][4], 24 if is64 else 16
            for off in range(offset, offset + min(size, step * 5000), step):
                sym = _cstr(data, strtab + struct.unpack_from(end + "I", data, off)[0])
                if sym:
                    imports.append(sym)
    return {"format": "ELF64" if is64 else "ELF32", "arch": {3: "x86", 62: "x86-64", 40: "arm", 183: "arm64", 243: "riscv"}.get(machine, str(machine)),
            "type": {1: "relocatable", 2: "executable", 3: "shared/pie"}.get(etype, str(etype)), "sections": sections,
            "imports": imports, "appimage": data[8:11] == b"AI\x02", "signature_present": any(s["name"] in (".sig", ".sha256_sig") for s in sections)}


def parse_macho(data: bytes) -> dict:
    if data[:4] == b"\xca\xfe\xba\xbe":
        count = struct.unpack_from(">I", data, 4)[0]
        return {"format": "Mach-O universal", "arch": ",".join(hex(struct.unpack_from(">I", data, 8 + 20 * i)[0]) for i in range(min(count, 8))),
                "sections": [], "imports": [], "signature_present": None}
    end = "<" if data[0] in (0xCE, 0xCF) else ">"
    is64 = data[0] == 0xCF or data[3] == 0xCF
    cpu, _, _, ncmds = struct.unpack_from(end + "IIII", data, 4)
    off, signed, libs, sections = 32 if is64 else 28, False, [], []
    for _ in range(min(ncmds, 500)):
        cmd, size = struct.unpack_from(end + "II", data, off)
        if size < 8:
            break
        if cmd == 0x1D:
            signed = True
        elif cmd in (0xC, 0x80000018):
            libs.append(_cstr(data, off + struct.unpack_from(end + "I", data, off + 8)[0]))
        elif cmd in (1, 0x19):
            sections.append({"name": data[off + 8:off + 24].rstrip(b"\0").decode("latin-1"), "exec": False, "entropy": 0.0, "size": 0})
        off += size
    return {"format": "Mach-O", "arch": {7: "x86", 0x01000007: "x86-64", 0x0100000C: "arm64"}.get(cpu, hex(cpu)),
            "sections": sections, "imports": libs, "signature_present": signed}


def parse_wasm(data: bytes) -> dict:
    off, ids = 8, []
    while off < len(data) and len(ids) < 100:
        ids.append(data[off])
        off += 1
        size = shift = 0
        while off < len(data) and shift < 35:
            byte = data[off]
            off += 1
            size |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                break
        off += size
    return {"format": "WASM", "arch": "wasm", "sections": [{"name": str(i)} for i in ids], "imports": [], "signature_present": None}


def scan_binary(ctx: Context, data: bytes, kind: str) -> dict:
    name = ctx.path.rsplit("!", 1)[-1].rsplit("/", 1)[-1].lower()
    ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
    meta: dict = {}
    if kind in EXECUTABLE and kind != "class":
        ctx.add("ES-BIN-001", 0, f"{kind.upper()} binary", tags=("binary",), offset=0)
    if (kind in EXECUTABLE or kind == "mz") and ext in _DATA_EXT:
        ctx.add("ES-BIN-002", 0, f"{kind.upper()} content named {name}", tags=("binary", "concealed"), offset=0)
    parser = {"pe": parse_pe, "elf": parse_elf, "macho": parse_macho, "wasm": parse_wasm}.get(kind)
    if parser:
        try:
            meta = parser(data)
        except (struct.error, IndexError, ValueError, OverflowError):
            ctx.notes.append(f"partial: malformed {kind} headers")
    imports = {re.sub(r"[AW]$", "", i.split("@")[0]) for i in meta.get("imports", [])}
    if "WriteProcessMemory" in imports and imports & {"CreateRemoteThread", "NtUnmapViewOfSection", "SetThreadContext", "QueueUserAPC"}:
        ctx.add("ES-BIN-003", 0, "imports: " + ", ".join(sorted(imports & {"WriteProcessMemory", "CreateRemoteThread", "VirtualAllocEx", "SetThreadContext", "QueueUserAPC", "NtUnmapViewOfSection"})), offset=0)
    if imports & {"GetAsyncKeyState", "SetWindowsHookEx"}:
        ctx.add("ES-SURV-001", 0, "import: " + ", ".join(sorted(imports & {"GetAsyncKeyState", "SetWindowsHookEx"})), offset=0, confidence="low")
    if imports & {"IsDebuggerPresent", "CheckRemoteDebuggerPresent"} and len(imports) < 40:
        ctx.add("ES-EVADE-004", 0, "import: IsDebuggerPresent", offset=0)
    for s in meta.get("sections", []):
        if s.get("name", "").startswith("UPX") or (s.get("exec") and s.get("size", 0) > 4096 and s.get("entropy", 0) > 7.2):
            ctx.add("ES-BIN-004", 0, f"section {s['name']} entropy {s.get('entropy')}", offset=s.get("raw", 0))
    # Embedded executables
    marker = b"This program cannot be run in DOS mode"
    first = data.find(marker)
    if first >= 0 and kind == "pe":
        first = data.find(marker, first + 1)
    elf = data.find(b"\x7fELF\x02\x01\x01", 1)
    embedded = first if first >= 0 else elf
    if embedded >= 0:
        ctx.add("ES-BIN-005", 0, "embedded executable image", offset=embedded)
    for offset, text in strings(data, 100_000 if ctx.limits.deep else 20_000):
        ctx.command(text, 0, offset=offset, confidence="low", cap="MEDIUM")  # a string is not behaviour
        ctx.url(text, 0, offset=offset)
    if "sections" in meta:
        meta["sections"] = [{k: v for k, v in s.items() if k in ("name", "entropy", "size", "exec")} for s in meta["sections"][:60]]
    meta.pop("imports", None) if not imports else meta.update(imports=sorted(imports)[:200])
    return meta


class Budget:
    def __init__(self, ctx: Context):
        self.members = ctx.limits.archive_members
        self.bytes = ctx.limits.archive_bytes


def _unsafe_name(name: str) -> bool:
    n = name.replace("\\", "/")
    return n.startswith("/") or re.match(r"[A-Za-z]:", n) is not None or ".." in n.split("/")


def scan_archive(ctx: Context, data: bytes, kind: str, depth: int, budget: Budget, visit) -> dict:
    """Inspect members in memory. `visit(name, bytes, depth)` analyses one member."""
    if depth > ctx.limits.archive_depth:
        ctx.add("ES-ARC-002", 0, "nesting depth limit reached", offset=0)
        ctx.notes.append("partial: archive nesting limit")
        return {}
    meta = {"format": kind, "members": 0}
    limit = ctx.limits.max_analyze

    def over(message: str) -> None:
        ctx.add("ES-ARC-002", 0, message, offset=0)
        ctx.notes.append("partial: " + message)

    def take(name: str, size: int) -> bool:
        budget.members -= 1
        budget.bytes -= size
        meta["members"] += 1
        if budget.members < 0 or budget.bytes < 0:
            over("archive member count or expansion limit exceeded")
            return False
        if _unsafe_name(name):
            ctx.add("ES-ARC-001", 0, f"member {name}", offset=0)
        if size > limit:
            ctx.notes.append(f"partial: member too large to inspect: {name[:80]}")
        return True

    try:
        if kind == "zip":
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = set()
                for info in zf.infolist():
                    names.add(info.filename)
                    if not take(info.filename, info.file_size):
                        break
                    if info.is_dir():
                        continue
                    if info.flag_bits & 1:
                        ctx.add("ES-ARC-003", 0, f"member {info.filename}", offset=info.header_offset)
                        continue
                    if info.file_size > 1_000_000 and info.file_size > ctx.limits.archive_ratio * max(info.compress_size, 1):
                        over(f"suspicious compression ratio: {info.filename[:80]}")
                        continue
                    if info.file_size <= limit:
                        with zf.open(info) as fh:
                            visit(info.filename, fh.read(limit + 1)[:limit], depth)
                if "META-INF/MANIFEST.MF" in names:
                    meta["format"] = "jar"
                    meta["signature_present"] = any(re.match(r"META-INF/[^/]+\.(RSA|DSA|EC)$", n) for n in names)
        elif kind == "tar" or _is_compressed_tar(data, kind):
            with tarfile.open(fileobj=io.BytesIO(data), mode="r|*") as tf:
                for member in tf:
                    if not take(member.name, member.size):
                        break
                    if (member.issym() or member.islnk()) and (_unsafe_name(member.linkname)):
                        ctx.add("ES-ARC-001", 0, f"link {member.name} -> {member.linkname}", offset=0)
                    if member.isfile() and member.size <= limit:
                        fh = tf.extractfile(member)
                        if fh:
                            visit(member.name, fh.read(limit), depth)
        else:
            opener = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}[kind]
            with opener(io.BytesIO(data)) as fh:
                out = fh.read(limit + 1)
            if len(out) > limit or (len(out) > 1_000_000 and len(out) > ctx.limits.archive_ratio * len(data)):
                over("compressed stream expands beyond limits")
            elif take("content", len(out)):
                visit("content", out, depth)
    except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError, ValueError,
            RuntimeError, NotImplementedError, struct.error) as exc:
        ctx.notes.append(f"partial: malformed or unsupported {kind} archive ({type(exc).__name__})")
    return meta


def _is_compressed_tar(data: bytes, kind: str) -> bool:
    try:
        opener = {"gzip": gzip.open, "bzip2": bz2.open, "xz": lzma.open}[kind]
        with opener(io.BytesIO(data)) as fh:
            return fh.read(512)[257:262] == b"ustar"
    except (OSError, EOFError, zlib.error, lzma.LZMAError, KeyError):
        return False
