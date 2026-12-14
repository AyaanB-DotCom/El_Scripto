"""Inert synthetic fixtures. Nothing here is executable malware; every destination uses reserved names."""
from __future__ import annotations

import io
import os
import struct
import tarfile
import tempfile
import zipfile

from elscripto.engine import scan
from elscripto.model import Limits


def write(root: str, files: dict) -> None:
    for name, content in files.items():
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(content.encode() if isinstance(content, str) else content)


def scan_files(files: dict, limits: Limits | None = None, intel: dict | None = None) -> dict:
    with tempfile.TemporaryDirectory() as root:
        write(root, files)
        return scan(root, limits or Limits(), intel)


def rules_of(report: dict) -> set[str]:
    return {f["rule"] for f in report["findings"]}


def zipped(members: dict, compression=zipfile.ZIP_DEFLATED) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression) as zf:
        for name, content in members.items():
            zf.writestr(name, content)
    return out.getvalue()


def tarred(members: dict, links: dict | None = None, mode="w:gz") -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode=mode) as tf:
        for name, content in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            tf.addfile(info)
    return out.getvalue()


def encrypted_zip() -> bytes:
    """A normal zip with the 'encrypted' flag bit set in both headers."""
    data = bytearray(zipped({"s.txt": "inert"}, zipfile.ZIP_STORED))
    data[6] |= 1
    data[data.find(b"PK\x01\x02") + 8] |= 1
    return bytes(data)


def pe(imports: tuple = (), section: bytes = b"\x90" * 512, exec_flag: bool = True, name: bytes = b".text") -> bytes:
    """Minimal PE32+ header: one code section and one import section. Not runnable."""
    idata = bytearray(1024)
    names_at, thunk_at = 512, 100
    for i, imp in enumerate(imports):
        blob = b"\0\0" + imp.encode() + b"\0"
        idata[names_at:names_at + len(blob)] = blob
        struct.pack_into("<Q", idata, thunk_at + 8 * i, 0x3000 + names_at)
        names_at += len(blob)
    idata[60:73] = b"KERNEL32.dll\0"
    if imports:
        struct.pack_into("<IIIII", idata, 0, 0x3000 + thunk_at, 0, 0, 0x3000 + 60, 0x3000 + thunk_at)
    header = bytearray(1024)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 60, 128)
    header[128:132] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", header, 132, 0x8664, 2, 0, 0, 0, 240, 0x22)
    opt = 152
    struct.pack_into("<H", header, opt, 0x20B)
    struct.pack_into("<I", header, opt + 108, 16)
    struct.pack_into("<II", header, opt + 112 + 8, 0x3000 if imports else 0, 40)
    table = opt + 240
    size = len(section)
    struct.pack_into("<8sIIIIIIHHI", header, table, name, size, 0x1000, size, 1024, 0, 0, 0, 0, 0x20000000 if exec_flag else 0x40000000)
    struct.pack_into("<8sIIIIIIHHI", header, table + 40, b".idata", 1024, 0x3000, 1024, 1024 + size, 0, 0, 0, 0, 0x40000000)
    return bytes(header) + section + bytes(idata)
