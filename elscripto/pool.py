"""Parent side of the worker protocol with hard timeouts."""
from __future__ import annotations

import json
import os
import queue
import struct
import subprocess
import sys
import threading
import time
from dataclasses import asdict

from .model import Limits
from .worker import read_exact

_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "worker.py")


class Worker:
    def __init__(self, cancel: threading.Event | None = None) -> None:
        self.cancel = cancel
        self.proc = None
        self.replies: queue.Queue = queue.Queue()

    def _start(self) -> None:
        # -I: no cwd/script dir/PYTHON* variables on sys.path, so the target cannot inject modules.
        self.proc = subprocess.Popen([sys.executable, "-I", "-B", _SCRIPT], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     cwd=os.path.dirname(_SCRIPT))
        self.replies = queue.Queue()
        threading.Thread(target=self._reader, args=(self.proc.stdout, self.replies), daemon=True).start()

    @staticmethod
    def _reader(stream, replies: queue.Queue) -> None:
        try:
            while True:
                size = struct.unpack(">I", read_exact(stream, 4))[0]
                if size > 50_000_000:
                    break
                replies.put(read_exact(stream, size))
        except (EOFError, OSError, ValueError):
            pass
        replies.put(None)

    def analyze(self, path: str, data: bytes, limits: Limits) -> dict:
        if self.proc is None or self.proc.poll() is not None:
            self.close()
            self._start()
        header = json.dumps({"path": path, "length": len(data), "limits": asdict(limits)}).encode()
        try:
            # A wedged worker cannot block this write: it always drains its input before parsing.
            self.proc.stdin.write(struct.pack(">I", len(header)) + header)
            self.proc.stdin.write(data)
            self.proc.stdin.flush()
            reply = self._wait(limits.file_timeout)
        except queue.Empty:
            self.close()
            return {"error": "timeout"}
        except OSError:
            self.close()
            return {"error": "worker crashed"}
        if reply is None:
            self.close()
            return {"error": "worker crashed (memory limit or parser fault)"}
        try:
            return json.loads(reply)
        except ValueError:
            return {"error": "invalid worker reply"}

    def _wait(self, timeout: float):
        if self.cancel is None:
            return self.replies.get(timeout=timeout)
        deadline = time.monotonic() + timeout
        while not self.cancel.is_set():
            try:
                return self.replies.get(timeout=max(0.0, min(0.1, deadline - time.monotonic())))
            except queue.Empty:
                if time.monotonic() >= deadline:
                    raise
        raise queue.Empty  # cancelled: treated like a timeout, which kills the worker

    def close(self) -> None:
        proc, self.proc = self.proc, None
        if proc is None:
            return
        proc.kill()
        proc.wait()
        for stream in (proc.stdin, proc.stdout):
            try:
                stream.close()
            except OSError:
                pass
