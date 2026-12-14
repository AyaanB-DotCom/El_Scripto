"""Secure traversal: no symlink/junction following, regular files only, bounded."""
from __future__ import annotations

import hashlib
import os
import stat
from typing import Iterator

from .model import Limits

_REPARSE = 0x400


def walk(root: str, limits: Limits) -> Iterator[tuple[str, str, str]]:
    """Yield (relative posix path, absolute path, problem). problem == '' means a readable regular file."""
    stack = [("", 0)]
    count = 0
    while stack:
        rel, depth = stack.pop()
        absolute = os.path.join(root, rel) if rel else root
        try:
            with os.scandir(absolute) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            yield rel or ".", absolute, "inaccessible directory"
            continue
        subdirs = []
        for entry in entries:
            child = f"{rel}/{entry.name}" if rel else entry.name
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                yield child, entry.path, "inaccessible"
                continue
            if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & _REPARSE:
                try:
                    target = os.path.realpath(entry.path)
                    inside = os.path.commonpath([root, target]) == root
                except (OSError, ValueError):
                    inside = False
                yield child, entry.path, "symlink" if inside else "symlink-escape"
            elif stat.S_ISDIR(st.st_mode):
                if depth >= limits.max_depth:
                    yield child, entry.path, "directory depth limit"
                else:
                    subdirs.append((child, depth + 1))
            elif stat.S_ISREG(st.st_mode):
                count += 1
                if count > limits.max_files:
                    yield child, entry.path, "file count limit"
                    return
                yield child, entry.path, ""
            else:
                yield child, entry.path, "special file"
        stack.extend(reversed(subdirs))


def read_file(path: str, limits: Limits) -> tuple[bytes | None, str, int, int]:
    """Return (content or None if oversized, sha256 or '', size, mode). Raises OSError."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as fh:
        st = os.fstat(fh.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        if st.st_size > limits.max_hash:
            return None, "", st.st_size, st.st_mode
        digest = hashlib.sha256()
        keep: list[bytes] | None = []
        size = 0
        while chunk := fh.read(1 << 20):
            digest.update(chunk)
            size += len(chunk)
            if size > limits.max_hash:
                return None, "", size, st.st_mode
            if keep is not None:
                keep.append(chunk)
                if size > limits.max_analyze:
                    keep = None
        return (None if keep is None else b"".join(keep)), digest.hexdigest(), size, st.st_mode
