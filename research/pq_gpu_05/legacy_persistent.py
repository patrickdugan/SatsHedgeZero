#!/usr/bin/env python3
"""Persistent GPU worker driver for upstream Espresso PQSB (Legacy Modes 7/8 & SegWit Mode 4).

Reuses one CUDA context and reusable device buffers across solver invocations while
preserving exact upstream job binaries, candidate ranges, launch sizes, hit sorting,
early termination (`--max-hits`), and independent Python verification.
"""
from __future__ import annotations

import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any

PQSB_APP = Path(os.path.expanduser("~/pq-gpu-03/work/pqsb-app"))
if str(PQSB_APP) not in sys.path:
    sys.path.insert(0, str(PQSB_APP))


class DaemonProtocolError(RuntimeError):
    """Raised when the persistent solver daemon returns malformed or incomplete output."""


class PersistentEspressoWorker:
    """Manages one long-lived `search_daemon --daemon` process over stdin/stdout."""

    def __init__(
        self,
        binary: str | Path,
        device: int = 0,
        startup_timeout_s: float = 30.0,
    ) -> None:
        self.binary = str(binary)
        self.device = int(device)
        self.startup_timeout_s = float(startup_timeout_s)
        self._proc: subprocess.Popen[bytes] | None = None
        self._rx_buf = bytearray()
        self.startup_s: float = 0.0
        self.requests_completed: int = 0

    def __enter__(self) -> "PersistentEspressoWorker":
        self.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def start(self) -> float:
        if self._proc is not None and self._proc.poll() is None:
            return 0.0
        self._rx_buf.clear()
        t0 = time.perf_counter()
        self._proc = subprocess.Popen(
            [self.binary, "--daemon", "--device", str(self.device)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
            start_new_session=True,
        )
        assert self._proc.stdout is not None
        ready_line = self._readline_with_timeout(self.startup_timeout_s)
        if ready_line is None or not ready_line.startswith("READY"):
            self.close()
            raise DaemonProtocolError(f"Expected READY from daemon, got: {ready_line!r}")
        self.startup_s = time.perf_counter() - t0
        self.requests_completed = 0
        return self.startup_s

    def _readline_with_timeout(self, timeout_s: float | None) -> str | None:
        import select

        assert self._proc is not None and self._proc.stdout is not None
        fd = self._proc.stdout.fileno()
        deadline = (time.monotonic() + timeout_s) if timeout_s is not None else None
        while True:
            nl = self._rx_buf.find(b"\n")
            if nl != -1:
                raw = bytes(self._rx_buf[:nl])
                del self._rx_buf[: nl + 1]
                return raw.decode("utf-8", "replace").strip()
            rem = (deadline - time.monotonic()) if deadline is not None else None
            if rem is not None and rem <= 0:
                raise TimeoutError(f"Daemon timed out after {timeout_s:.2f}s")
            r, _, _ = select.select([fd], [], [], rem)
            if not r:
                raise TimeoutError(f"Daemon timed out after {timeout_s:.2f}s")
            chunk = os.read(fd, 8192)
            if not chunk:
                if self._rx_buf:
                    raw = bytes(self._rx_buf)
                    self._rx_buf.clear()
                    return raw.decode("utf-8", "replace").strip()
                return None
            self._rx_buf.extend(chunk)

    def run_jobs(
        self,
        jobs: list[bytes],
        args: list[Any],
        timeout_s: float | None = None,
    ) -> tuple[list[list[str]], float, float, int, bool]:
        """Run one batch of job payloads on the warm daemon.

        Returns `(lines, solver_s, host_call_s, searched, timed_out)` matching `_run_solver_timed`.
        """
        if self._proc is None or self._proc.poll() is not None:
            raise DaemonProtocolError("Daemon is not running")
        assert self._proc.stdin is not None and self._proc.stdout is not None

        names: list[str] = []
        timed_out = False
        lines: list[list[str]] = []
        t0 = time.perf_counter()
        try:
            with tempfile.TemporaryDirectory(prefix="pq05-jobs-") as tmpd:
                os.chmod(tmpd, 0o700)
                for idx, payload in enumerate(jobs):
                    p = os.path.join(tmpd, f"j{idx}.qsbjob")
                    with open(p, "wb") as f:
                        f.write(payload)
                    names.append(p)
                tokens = ["RUN"] + names + [str(a) for a in args]
                self._proc.stdin.write((" ".join(tokens) + "\n").encode("utf-8"))
                self._proc.stdin.flush()

                deadline = (time.monotonic() + timeout_s) if timeout_s is not None else None
                while True:
                    rem = (deadline - time.monotonic()) if deadline is not None else None
                    if rem is not None and rem <= 0:
                        timed_out = True
                        self.close()
                        break
                    try:
                        ln = self._readline_with_timeout(rem)
                    except TimeoutError:
                        timed_out = True
                        self.close()
                        break
                    if ln is None:
                        raise DaemonProtocolError("Unexpected EOF from persistent daemon")
                    if ln.startswith("END_RUN"):
                        parts = dict(w.split("=") for w in ln.split()[1:] if "=" in w)
                        rc = int(parts.get("status", "1"))
                        if rc != 0:
                            raise DaemonProtocolError(f"Daemon returned non-zero status: {ln}")
                        break
                    if ln:
                        lines.append(ln.split())
        finally:
            host_call_s = time.perf_counter() - t0

        solver_s = 0.0
        searched = 0
        for ln in lines:
            if ln and ln[0] == "DONE":
                d = dict(w.split("=") for w in ln[1:] if "=" in w)
                searched += int(d["searched"])
                solver_s += float(d["seconds"])
        if not timed_out:
            self.requests_completed += 1
        return lines, solver_s, host_call_s, searched, timed_out

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.poll() is None and proc.stdin is not None:
                try:
                    proc.stdin.write(b"QUIT\n")
                    proc.stdin.flush()
                    proc.stdin.close()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                    try:
                        proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                        proc.wait(timeout=2.0)
        except Exception:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                pass


def run_fresh_process(
    binary: str | Path,
    jobs: list[bytes],
    args: list[Any],
    timeout_s: float | None = None,
) -> tuple[list[list[str]], float, float, int, bool]:
    """Unmodified fresh-process invocation baseline for exact like-for-like arm comparisons."""
    timed_out = False
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="pq05-fresh-") as tmpd:
        os.chmod(tmpd, 0o700)
        names = []
        for idx, payload in enumerate(jobs):
            p = os.path.join(tmpd, f"j{idx}.qsbjob")
            with open(p, "wb") as f:
                f.write(payload)
            names.append(p)
        cmd = [str(binary)] + names + [str(a) for a in args]
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout_s
            )
            host_call_s = time.perf_counter() - t0
            if proc.returncode != 0:
                raise RuntimeError(f"Fresh solver failed ({proc.returncode}): {proc.stderr.strip()}")
            stdout = proc.stdout
        except subprocess.TimeoutExpired as exc:
            host_call_s = time.perf_counter() - t0
            timed_out = True
            stdout = (
                exc.stdout.decode("utf-8", "replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
    lines = [ln.split() for ln in stdout.splitlines() if ln.strip()]
    solver_s = 0.0
    searched = 0
    for ln in lines:
        if ln and ln[0] == "DONE":
            d = dict(w.split("=") for w in ln[1:] if "=" in w)
            searched += int(d["searched"])
            solver_s += float(d["seconds"])
    return lines, solver_s, host_call_s, searched, timed_out


def query_gpu_temp_c() -> float | None:
    try:
        r = subprocess.run(
            ["nvidia-smi", "--query-gpu=temperature.gpu", "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=5,
        )
        return float(r.stdout.strip().splitlines()[0])
    except Exception:
        return None


def wait_for_thermal_envelope(max_start_c: float = 84.0, target_cool_c: float = 76.0, max_wait_s: float = 90.0) -> dict[str, Any]:
    """Pause between benchmark runs if GPU approaches manufacturer thermal target (87 C)."""
    t0 = query_gpu_temp_c()
    if t0 is None or t0 <= max_start_c:
        return {"paused": False, "start_temp_c": t0, "end_temp_c": t0, "wait_s": 0.0}
    w0 = time.monotonic()
    cur = t0
    while cur is not None and cur > target_cool_c and (time.monotonic() - w0) < max_wait_s:
        time.sleep(2.0)
        cur = query_gpu_temp_c()
    return {
        "paused": True,
        "start_temp_c": t0,
        "end_temp_c": cur,
        "wait_s": round(time.monotonic() - w0, 2),
    }
