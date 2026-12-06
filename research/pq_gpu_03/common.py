"""Shared telemetry, budget enforcement, statistics, and JSONL logging for PQ-GPU-03."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import statistics
import subprocess
import threading
import time
from typing import Any

VRAM_CAP_MIB = 12 * 1024  # 12 GiB hard cap per EXECUTION_BUNDLE.md
GPU_BUDGET_SECONDS = 7200.0  # 2 hours GPU wall-time cap for first pass


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path | str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class GpuTelemetrySampler:
    """Samples RTX 5080 power, VRAM, temp, SM clock, and utilization via nvidia-smi --loop-ms."""

    def __init__(self, interval_ms: int = 200, vram_cap_mib: float = VRAM_CAP_MIB):
        self.interval_ms = interval_ms
        self.vram_cap_mib = vram_cap_mib
        self._proc: subprocess.Popen[str] | None = None
        self._thread: threading.Thread | None = None
        self._samples: list[dict[str, float]] = []
        self._stop = threading.Event()
        self.vram_cap_exceeded = False

    def __enter__(self) -> "GpuTelemetrySampler":
        self.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.stop()

    def start(self) -> None:
        self._samples.clear()
        self._stop.clear()
        self.vram_cap_exceeded = False
        cmd = [
            "nvidia-smi",
            "--query-gpu=power.draw,memory.used,temperature.gpu,clocks.current.sm,utilization.gpu",
            "--format=csv,noheader,nounits",
            f"--loop-ms={self.interval_ms}",
        ]
        self._proc = subprocess.Popen(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1
        )
        self._thread = threading.Thread(target=self._reader, daemon=True)
        self._thread.start()

    def _reader(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        for line in self._proc.stdout:
            if self._stop.is_set():
                break
            parts = [p.strip() for p in line.strip().split(",")]
            if len(parts) != 5:
                continue
            try:
                power = float(parts[0])
                vram = float(parts[1])
                temp = float(parts[2])
                sm_clk = float(parts[3])
                util = float(parts[4])
            except ValueError:
                continue
            t = time.monotonic()
            self._samples.append(
                {
                    "t": t,
                    "power_w": power,
                    "vram_mib": vram,
                    "temp_c": temp,
                    "sm_clock_mhz": sm_clk,
                    "gpu_util_pct": util,
                }
            )
            if vram > self.vram_cap_mib:
                self.vram_cap_exceeded = True

    def stop(self) -> dict[str, Any]:
        self._stop.set()
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3)
            except Exception:
                try:
                    self._proc.kill()
                    self._proc.wait(timeout=2)
                except Exception:
                    pass
            self._proc = None
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None
        return self.summary()

    def summary(self, elapsed_s: float | None = None) -> dict[str, Any]:
        if not self._samples:
            return {
                "samples": 0,
                "peak_vram_mib": None,
                "mean_power_w": None,
                "peak_power_w": None,
                "energy_j": None,
                "mean_temp_c": None,
                "peak_temp_c": None,
                "mean_sm_clock_mhz": None,
                "peak_sm_clock_mhz": None,
                "mean_gpu_util_pct": None,
                "vram_cap_mib": self.vram_cap_mib,
                "vram_cap_ok": True,
            }
        powers = [s["power_w"] for s in self._samples]
        vrams = [s["vram_mib"] for s in self._samples]
        temps = [s["temp_c"] for s in self._samples]
        clks = [s["sm_clock_mhz"] for s in self._samples]
        utils = [s["gpu_util_pct"] for s in self._samples]
        # Trapezoidal integration of energy over sample span; extrapolate gently to elapsed_s if shorter
        energy_j = 0.0
        if len(self._samples) >= 2:
            for a, b in zip(self._samples[:-1], self._samples[1:]):
                dt = max(0.0, b["t"] - a["t"])
                energy_j += 0.5 * (a["power_w"] + b["power_w"]) * dt
            span = self._samples[-1]["t"] - self._samples[0]["t"]
            if elapsed_s is not None and span > 0 and elapsed_s > span:
                energy_j += statistics.fmean(powers) * (elapsed_s - span)
        elif elapsed_s is not None:
            energy_j = powers[0] * elapsed_s
        return {
            "samples": len(self._samples),
            "peak_vram_mib": round(max(vrams), 2),
            "mean_power_w": round(statistics.fmean(powers), 2),
            "peak_power_w": round(max(powers), 2),
            "energy_j": round(energy_j, 3),
            "mean_temp_c": round(statistics.fmean(temps), 1),
            "peak_temp_c": round(max(temps), 1),
            "mean_sm_clock_mhz": round(statistics.fmean(clks), 1),
            "peak_sm_clock_mhz": round(max(clks), 1),
            "mean_gpu_util_pct": round(statistics.fmean(utils), 1),
            "vram_cap_mib": self.vram_cap_mib,
            "vram_cap_ok": not self.vram_cap_exceeded and max(vrams) <= self.vram_cap_mib,
        }


def percentile(vals: list[float], p: float) -> float | None:
    if not vals:
        return None
    s = sorted(vals)
    if len(s) == 1:
        return float(s[0])
    k = (len(s) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return float(s[int(k)])
    return float(s[f] * (c - k) + s[c] * (k - f))


def summarize_series(vals: list[float]) -> dict[str, Any]:
    if not vals:
        return {"n": 0}
    mean = statistics.fmean(vals)
    sd = statistics.stdev(vals) if len(vals) >= 2 else 0.0
    se = sd / math.sqrt(len(vals)) if len(vals) >= 2 else 0.0
    return {
        "n": len(vals),
        "min": round(min(vals), 6),
        "p50": round(percentile(vals, 50.0), 6),
        "p90": round(percentile(vals, 90.0), 6),
        "max": round(max(vals), 6),
        "mean": round(mean, 6),
        "stdev": round(sd, 6),
        "se_mean": round(se, 6),
        "ci95_halfwidth": round(1.96 * se, 6),
    }


def append_jsonl(path: Path | str, record: dict[str, Any]) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())


def gpu_budget_used_seconds(jsonl_path: Path | str) -> float:
    path = Path(jsonl_path)
    if not path.exists():
        return 0.0
    total = 0.0
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if rec.get("device_kind") == "gpu":
                total += float(rec.get("wall_s") or 0.0)
    return total


SECRET_PATTERNS = [
    re.compile(r"/home/[A-Za-z0-9_.-]+"),
    re.compile(r"C:\\\\Users\\\\[A-Za-z0-9_.-]+", re.IGNORECASE),
    re.compile(r"hf_[A-Za-z0-9]{20,}"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r'"(seed|privkey|private_key|scalars|secrets|xprv|wif)"\s*:', re.IGNORECASE),
]


def scrub_local_paths(text: str) -> str:
    text = re.sub(r"/home/[^/\s\"']+", "<HOME>", text)
    text = re.sub(r"C:\\Users\\[^\\\s\"']+", "<USER_HOME>", text, flags=re.IGNORECASE)
    return text


def audit_no_secrets(root: Path) -> list[str]:
    """Scan all text/json/md/csv files under root for local paths or secret keys."""
    findings: list[str] = []
    skip_suffixes = {".pyc", ".sqlite", ".bin"}
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix in skip_suffixes or "__pycache__" in p.parts:
            continue
        if p.name == "common.py":
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for pat in SECRET_PATTERNS:
            m = pat.search(text)
            if m:
                findings.append(f"{p.relative_to(root)}: matched {pat.pattern} ({m.group(0)[:40]})")
    return findings
