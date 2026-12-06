#!/usr/bin/env python3
"""Collect reproducible machine.json and upstream-lock.json metadata for PQ-GPU-03."""
from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import scrub_local_paths, sha256_file, utc_now


def cmd_out(cmd: list[str]) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return (r.stdout or r.stderr).strip()
    except Exception as exc:
        return f"unavailable: {exc}"


def main() -> None:
    out_dir = Path(__file__).resolve().parent
    cuda_prop = json.loads(Path(os.path.expanduser("~/pq-gpu-03/logs/cuda_device_prop.json")).read_text())

    # CPU info
    cpu_model = ""
    cpu_flags = []
    with open("/proc/cpuinfo") as f:
        for ln in f:
            if ln.startswith("model name") and not cpu_model:
                cpu_model = ln.split(":", 1)[1].strip()
            if ln.startswith("flags") and not cpu_flags:
                all_flags = set(ln.split(":", 1)[1].split())
                cpu_flags = sorted(all_flags & {"sha_ni", "avx2", "avx512f", "avx512bw", "avx512vl", "sse4_1", "aes", "bmi2", "adx"})

    mem_kb = 0
    with open("/proc/meminfo") as f:
        for ln in f:
            if ln.startswith("MemTotal:"):
                mem_kb = int(ln.split()[1])
                break

    nvsmi_csv = cmd_out([
        "nvidia-smi",
        "--query-gpu=name,driver_version,memory.total,power.limit,power.max_limit,temperature.gpu,clocks.max.sm,clocks.max.mem",
        "--format=csv,noheader",
    ])
    nvsmi_fields = [x.strip() for x in nvsmi_csv.split(",")]

    machine = {
        "schema": "pq-gpu-03.machine.v1",
        "captured_utc": utc_now(),
        "environment": "WSL2 Ubuntu-24.04 on Windows host",
        "os": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "distro": cmd_out(["bash", "-lc", ". /etc/os-release && echo $PRETTY_NAME"]),
        },
        "cpu": {
            "model": cpu_model,
            "logical_cpus": os.cpu_count(),
            "relevant_isa_flags": cpu_flags,
        },
        "memory": {
            "ram_total_gib": round(mem_kb / (1024 * 1024), 2),
        },
        "gpu": {
            "cuda_device_prop": cuda_prop,
            "nvidia_smi_summary": {
                "name": nvsmi_fields[0] if len(nvsmi_fields) > 0 else None,
                "driver_version": nvsmi_fields[1] if len(nvsmi_fields) > 1 else None,
                "memory_total": nvsmi_fields[2] if len(nvsmi_fields) > 2 else None,
                "power_limit": nvsmi_fields[3] if len(nvsmi_fields) > 3 else None,
                "power_max_limit": nvsmi_fields[4] if len(nvsmi_fields) > 4 else None,
                "idle_temp_c": nvsmi_fields[5] if len(nvsmi_fields) > 5 else None,
                "max_sm_clock": nvsmi_fields[6] if len(nvsmi_fields) > 6 else None,
                "max_mem_clock": nvsmi_fields[7] if len(nvsmi_fields) > 7 else None,
            },
        },
        "toolchains": {
            "nvcc": cmd_out(["/usr/local/cuda/bin/nvcc", "--version"]).splitlines()[-2:],
            "ncu": cmd_out(["/usr/local/cuda/bin/ncu", "--version"]).splitlines()[-1],
            "nsys": cmd_out(["/usr/local/cuda/bin/nsys", "--version"]),
            "g++": cmd_out(["g++", "--version"]).splitlines()[0],
            "rustc": cmd_out([os.path.expanduser("~/.cargo/bin/rustc"), "--version"]),
            "cargo": cmd_out([os.path.expanduser("~/.cargo/bin/cargo"), "--version"]),
            "python3": platform.python_version(),
            "lean": cmd_out([os.path.expanduser("~/.elan/bin/lean"), "--version"]),
            "bitcoind": cmd_out([os.path.expanduser("~/shz-char02-core/bitcoin-31.1/bin/bitcoind"), "--version"]).splitlines()[0],
        },
        "caps": {
            "vram_cap_gib": 12.0,
            "gpu_wall_budget_hours": 2.0,
            "cloud_spend_usd": 0.0,
            "production_custody_enabled": False,
        },
    }
    (out_dir / "machine.json").write_text(json.dumps(machine, indent=2, sort_keys=True) + "\n")

    pqsb_dir = Path(os.path.expanduser("~/pq-gpu-03/upstreams/PQSB"))
    pqb_dir = Path(os.path.expanduser("~/pq-gpu-03/upstreams/pqb"))
    builds = Path(os.path.expanduser("~/pq-gpu-03/builds"))

    lock = {
        "schema": "pq-gpu-03.upstream-lock.v1",
        "captured_utc": utc_now(),
        "base_repo": {
            "repository": "patrickdugan/SatsHedgeZero",
            "branch": "research/pq-gpu-03",
            "base_commit": "2bb1ebd0a6078f15d93f53c28e13fa6c5edf7ada",
            "pqsb_02_base_commit": "25a1a03653c556de95c2f6fd0678b7997768a18d",
        },
        "upstreams": {
            "espresso_pqsb": {
                "url": "https://github.com/EspressoSystems/PQSB",
                "commit": cmd_out(["git", "-C", str(pqsb_dir), "rev-parse", "HEAD"]),
                "commit_subject": cmd_out(["git", "-C", str(pqsb_dir), "log", "-1", "--pretty=%s"]),
                "dirty": bool(cmd_out(["git", "-C", str(pqsb_dir), "status", "--porcelain"])),
                "layout_root": "pqai-btc-everything/implementation-app",
                "solver_source_sha256": sha256_file(pqsb_dir / "pqai-btc-everything/implementation-app/solver/search.cu"),
                "shared_header_sha256": sha256_file(pqsb_dir / "pqai-btc-everything/implementation-app/solver/shared.h"),
                "builds": {
                    "search_sm120": {
                        "flags": "nvcc -O3 -arch=sm_120 -Xptxas -v -o search_sm120 search.cu",
                        "sha256": sha256_file(builds / "pqsb/search_sm120"),
                    },
                    "search_ptx_default": {
                        "flags": "nvcc -O3 -Xptxas -v -o search_ptx_default search.cu",
                        "sha256": sha256_file(builds / "pqsb/search_ptx_default"),
                    },
                    "search_shani_cpu": {
                        "flags": "g++ -O2 -std=gnu++17 -x c++ -DQSB_HOST_BUILD -DQSB_X86_SHA -msha -msse4.1 -pthread -o search_shani_cpu search.cu",
                        "sha256": sha256_file(builds / "pqsb/search_shani_cpu"),
                    },
                    "search_cpu": {
                        "flags": "g++ -O2 -std=gnu++17 -x c++ -DQSB_HOST_BUILD -pthread -o search_cpu search.cu",
                        "sha256": sha256_file(builds / "pqsb/search_cpu"),
                    },
                    "qsb_verify": {
                        "flags": "cargo build --locked --release --manifest-path verifier/Cargo.toml",
                        "sha256": sha256_file(builds / "pqsb/verifier-target/release/qsb_verify"),
                    },
                },
            },
            "fireblocks_pqb": {
                "url": "https://github.com/fireblocks-labs/pqb",
                "commit": cmd_out(["git", "-C", str(pqb_dir), "rev-parse", "HEAD"]),
                "commit_subject": cmd_out(["git", "-C", str(pqb_dir), "log", "-1", "--pretty=%s"]),
                "dirty": bool(cmd_out(["git", "-C", str(pqb_dir), "status", "--porcelain"])),
                "grinder_files_sha256": {
                    "grind.cu": sha256_file(pqb_dir / "grinder/grind.cu"),
                    "common.cuh": sha256_file(pqb_dir / "grinder/common.cuh"),
                    "ptx_field.cuh": sha256_file(pqb_dir / "grinder/ptx_field.cuh"),
                },
                "published_config_id": "PQB-v1",
                "published_research_row": "R5c",
                "builds": {
                    "grind_sm120": {
                        "flags": "nvcc -O3 -std=c++17 -gencode arch=compute_120,code=sm_120 -Xptxas -v -o grind_sm120 grind.cu",
                        "sha256": sha256_file(builds / "pqb/grind_sm120"),
                    },
                    "grind_ptx89": {
                        "flags": "nvcc -O3 -std=c++17 -gencode arch=compute_89,code=compute_89 -Xptxas -v -o grind_ptx89 grind.cu",
                        "sha256": sha256_file(builds / "pqb/grind_ptx89"),
                    },
                    "grind_emu": {
                        "flags": "g++ -O2 -std=c++17 -DQG_EMU -x c++ -pthread -o grind_emu grind.cu",
                        "sha256": sha256_file(builds / "pqb/grind_emu"),
                    },
                },
            },
        },
        "pqsb_01_nonce_builds": {
            "nonce_search_sm120_sha256": sha256_file(builds / "pqsb01/nonce_search_sm120"),
            "nonce_search_cpu_sha256": sha256_file(builds / "pqsb01/nonce_search_cpu"),
        },
    }
    (out_dir / "upstream-lock.json").write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")
    print("Wrote machine.json and upstream-lock.json cleanly.")


if __name__ == "__main__":
    main()
