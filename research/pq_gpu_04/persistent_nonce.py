"""Persistent transport for PQSB-01's unchanged explicit-nonce candidate kernel.

Each worker holds exactly one immutable job. The caller supplies fresh nonce
bytes and performs the full witness checks; this module only filters candidates.
Its bounded pipe protocol is intended for Linux and WSL2.
"""
from __future__ import annotations

import math
import os
from pathlib import Path
import selectors
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time

PQSB01 = Path(__file__).resolve().parents[1] / "pqsb_01"
if str(PQSB01) not in sys.path:
    sys.path.insert(0, str(PQSB01))
from pinned_source import sha256, snapshot


def build(source: Path, backend: str, output: Path, *, cuda_arch="sm_86", persistent=True) -> dict:
    if backend not in ("cpu", "cuda"):
        raise ValueError("backend must be cpu or cuda")
    if cuda_arch not in ("default", "sm_86", "sm_120"):
        raise ValueError("cuda_arch must be default, sm_86 (PTX JIT), or sm_120")
    kernel = Path(__file__).with_suffix(".cu") if persistent else PQSB01 / "nonce_search.cu"
    compiler = shutil.which("nvcc" if backend == "cuda" else "g++")
    if compiler is None:
        raise RuntimeError(f"{backend} compiler unavailable")
    flags = (["-O3", "-std=c++17"] if backend == "cuda" else
             ["-O2", "-std=gnu++17", "-x", "c++", "-DQSB_HOST_BUILD", "-pthread"])
    if backend == "cuda" and cuda_arch == "sm_86":
        flags += ["-gencode=arch=compute_86,code=compute_86"]
    elif backend == "cuda" and cuda_arch == "sm_120":
        flags += ["-arch=sm_120"]
    elif (backend == "cpu" and Path("/proc/cpuinfo").exists()
          and "sha_ni" in Path("/proc/cpuinfo").read_text().split()):
        flags += ["-DQSB_X86_SHA", "-msha", "-msse4.1"]
    output = Path(output).resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    with snapshot(Path(source), import_modules=False) as (app, provenance):
        command = [compiler, *flags, "-I", str(app / "solver"), "-o", str(output), str(kernel)]
        result = subprocess.run(command, check=True, capture_output=True, text=True, timeout=240)
    return {
        "backend": backend, "worker_kind": "persistent" if persistent else "fresh_process",
        "upstream": provenance, "compiler": compiler,
        "compiler_version": subprocess.check_output([compiler, "--version"], text=True).splitlines()[0],
        "flags": flags, "cuda_arch": cuda_arch if backend == "cuda" else None,
        "cuda_target_description": ("compute_86 PTX only, JIT by installed driver" if cuda_arch == "sm_86"
                                    else cuda_arch) if backend == "cuda" else None,
        "worker_sha256": sha256(kernel), "candidate_kernel_sha256": sha256(PQSB01 / "nonce_search.cu"),
        "binary_sha256": sha256(output), "build_seconds": time.perf_counter() - started,
        "compiler_stderr": result.stderr,
    }


def _deadline(timeout: float) -> float:
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be finite and positive")
    return time.monotonic() + timeout


class PersistentWorker:
    """One process and CUDA context per fixed transaction/job; never rebinds."""

    def __init__(self, binary: Path, job: bytes, max_count=65536, threads=2, timeout=120):
        if not isinstance(max_count, int) or not 1 <= max_count <= 1 << 24:
            raise ValueError("max_count outside 1..2^24")
        if not isinstance(threads, int) or not 1 <= threads <= 64:
            raise ValueError("threads outside 1..64")
        end = _deadline(timeout)
        self.max_count, self.request = max_count, 0
        self.process = None
        self._closed = False
        self._buffer = bytearray()
        self._temp = tempfile.TemporaryDirectory(prefix="pqsb-persistent-")
        root = Path(self._temp.name)
        (root / "job.bin").write_bytes(job)
        self._stderr = (root / "stderr.txt").open("w+b")
        started = time.perf_counter()
        try:
            self.process = subprocess.Popen(
                [str(Path(binary).resolve()), str(root / "job.bin"), str(max_count), str(threads)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self._stderr,
                bufsize=0, start_new_session=True)
            os.set_blocking(self.process.stdout.fileno(), False)
            os.set_blocking(self.process.stdin.fileno(), False)
            kind, fields = self._record(self._line(end))
            if kind != "READY" or set(fields) != {"protocol", "backend", "capacity", "contexts", "setup_seconds"}:
                raise RuntimeError("invalid worker startup record")
            if fields["protocol"] != "1" or int(fields["capacity"]) != max_count:
                raise RuntimeError("worker protocol/capacity mismatch")
            if fields["backend"] not in ("cpu", "cuda") or not 2 <= int(fields["contexts"]) <= 11:
                raise RuntimeError("invalid worker backend or context count")
            setup_seconds = float(fields["setup_seconds"])
            if not math.isfinite(setup_seconds) or setup_seconds < 0:
                raise RuntimeError("invalid worker setup duration")
            self.backend, self.contexts = fields["backend"], int(fields["contexts"])
            self.setup = {"backend": self.backend, "capacity": max_count, "contexts": self.contexts,
                          "setup_seconds": setup_seconds}
            self.startup_seconds = time.perf_counter() - started
        except BaseException:
            self.close()
            raise

    def _wait(self, fd: int, events: int, end: float):
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("persistent nonce worker exceeded request timeout")
        with selectors.DefaultSelector() as selector:
            selector.register(fd, events)
            if not selector.select(remaining):
                raise TimeoutError("persistent nonce worker exceeded request timeout")

    def _line(self, end: float) -> str:
        while b"\n" not in self._buffer:
            self._wait(self.process.stdout.fileno(), selectors.EVENT_READ, end)
            chunk = os.read(self.process.stdout.fileno(), 8192)
            if not chunk:
                self._stderr.seek(0)
                detail = self._stderr.read(2048).decode("utf-8", "replace").strip()
                raise RuntimeError(f"persistent worker exited before completing a response: {detail}")
            self._buffer.extend(chunk)
            if len(self._buffer) > 32768 and b"\n" not in self._buffer:
                raise RuntimeError("oversized worker output line")
        raw, _, tail = self._buffer.partition(b"\n")
        self._buffer = bytearray(tail)
        if len(raw) > 2048:
            raise RuntimeError("oversized worker output line")
        return raw.decode("ascii")

    def _write(self, payload: bytes, end: float):
        view = memoryview(payload)
        while view:
            self._wait(self.process.stdin.fileno(), selectors.EVENT_WRITE, end)
            try:
                written = os.write(self.process.stdin.fileno(), view)
            except BlockingIOError:
                continue
            if written == 0:
                raise RuntimeError("worker request pipe closed")
            view = view[written:]

    @staticmethod
    def _record(line: str):
        parts = line.split()
        if not parts:
            raise RuntimeError("empty worker record")
        fields = {}
        for item in parts[1:]:
            key, value = item.split("=", 1)
            if key in fields:
                raise RuntimeError("duplicate worker field")
            fields[key] = value
        return parts[0], fields

    def invoke(self, nonces: bytes, probes=0, timeout=120):
        if self._closed:
            raise RuntimeError("worker is closed")
        if not nonces or len(nonces) % 32:
            raise ValueError("nonce buffer must hold complete 32-byte samples")
        count = len(nonces) // 32
        if count > self.max_count or not isinstance(probes, int) or not 0 <= probes <= min(count, 64):
            raise ValueError("request outside worker bounds")
        end = _deadline(timeout)
        started = time.perf_counter()
        self.request += 1
        hits, digests = [], []
        received = 0
        try:
            self._write(struct.pack("<II", count, probes), end)
            self._write(nonces, end)
            while True:
                line = self._line(end)
                received += len(line)
                if received > 1 << 20:
                    raise RuntimeError("worker response exceeds bounded result size")
                kind, fields = self._record(line)
                if kind == "HIT" and set(fields) == {"index"}:
                    hits.append(int(fields["index"]))
                elif kind == "DIGEST" and set(fields) == {"index", "context", "value"}:
                    if len(fields["value"]) != 64:
                        raise RuntimeError("invalid digest width")
                    digests.append((int(fields["index"]), int(fields["context"]), int(fields["value"], 16)))
                elif kind == "DONE":
                    expected = {"backend", "request", "searched", "hits", "kernel_seconds", "upload_seconds",
                                "download_seconds", "transfer_and_kernel_seconds"}
                    if self.backend == "cuda":
                        expected.add("kernel_event_seconds")
                    if set(fields) != expected:
                        raise RuntimeError("invalid worker completion fields")
                    done = {key: value if key == "backend" else int(value) if key in ("request", "searched", "hits")
                            else float(value) for key, value in fields.items()}
                    if (done["backend"] != self.backend or done["request"] != self.request
                            or done["searched"] != count or done["hits"] != len(hits)):
                        raise RuntimeError("worker completion mismatch")
                    if any(not math.isfinite(value) or value < 0 for key, value in done.items() if key != "backend"):
                        raise RuntimeError("invalid worker measurement")
                    break
                else:
                    raise RuntimeError(f"unexpected worker record {kind}")
            if len(hits) > 4096 or hits != sorted(set(hits)) or any(i < 0 or i >= count for i in hits):
                raise RuntimeError("invalid worker candidate indexes")
            coordinates = [(a, b) for a, b, _ in digests]
            expected_coordinates = [(a, b) for a in range(probes) for b in range(self.contexts)]
            if coordinates != expected_coordinates:
                raise RuntimeError("missing, duplicate, or unordered digest coordinates")
            done["ipc_roundtrip_seconds"] = time.perf_counter() - started
            done["kernel_event_seconds"] = done.get("kernel_event_seconds")
            return hits, digests, done
        except BaseException:
            self.close()
            raise

    def close(self):
        if self._closed:
            return
        self._closed = True
        if self.process is not None:
            if self.process.poll() is None:
                try:
                    self._write(bytes(8), time.monotonic() + 0.2)
                    self.process.wait(timeout=0.5)
                except (OSError, TimeoutError, subprocess.TimeoutExpired):
                    try:
                        os.killpg(self.process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    self.process.wait(timeout=2)
            self.process.stdin.close()
            self.process.stdout.close()
        self._stderr.close()
        self._temp.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def invoke(binary: Path, job: bytes, nonces: bytes, probes=0, threads=2, timeout=120):
    """One-request adapter with PQSB-01's invoke signature, useful for its oracle."""
    with PersistentWorker(binary, job, max_count=max(1, len(nonces) // 32),
                          threads=threads, timeout=timeout) as worker:
        result = worker.invoke(nonces, probes=probes, timeout=timeout)
        result[2]["startup_seconds"] = worker.startup_seconds
        return result
