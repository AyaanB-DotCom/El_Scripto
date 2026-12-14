"""Isolated parser process. Receives bytes over stdin, returns JSON over stdout. Never touches the target tree."""
from __future__ import annotations

import json
import os
import struct
import sys


def read_exact(stream, n: int) -> bytes:
    chunks = []
    while n:
        chunk = stream.read(n)
        if not chunk:
            raise EOFError
        chunks.append(chunk)
        n -= len(chunk)
    return b"".join(chunks)


def main() -> None:
    sys.dont_write_bytecode = True
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    import warnings
    warnings.simplefilter("ignore")  # hostile sources trigger SyntaxWarning in ast.parse
    from elscripto.analyze import analyze
    from elscripto.model import Limits

    source, sink = sys.stdin.buffer, sys.stdout.buffer
    limited = False
    while True:
        try:
            header = json.loads(read_exact(source, struct.unpack(">I", read_exact(source, 4))[0]))
            data = read_exact(source, header["length"])
        except EOFError:
            return
        limits = Limits(**header["limits"])
        if not limited:
            limited = True
            try:  # POSIX only; Windows relies on the parent's timeout and input size caps.
                import resource
                resource.setrlimit(resource.RLIMIT_AS, (limits.worker_memory, limits.worker_memory))
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
            except (ImportError, ValueError, OSError):
                pass
        try:
            result = analyze(header["path"], data, limits)
        except (Exception, RecursionError) as exc:  # one hostile file must not end the scan
            result = {"error": type(exc).__name__}
        payload = json.dumps(result).encode()
        sink.write(struct.pack(">I", len(payload)) + payload)
        sink.flush()


if __name__ == "__main__":
    main()
