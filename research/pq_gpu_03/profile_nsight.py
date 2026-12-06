#!/usr/bin/env python3
"""Phase C: Optimization reconnaissance (ptxas static analysis, nsys timelines, ncu hardware counters,
and PQB/PQSB isolated stage micro-ablations on Blackwell sm_120)."""
from __future__ import annotations

import csv
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
PQSB_APP = Path(os.path.expanduser("~/pq-gpu-03/work/pqsb-app"))
PQB_SRC = Path(os.path.expanduser("~/pq-gpu-03/upstreams/pqb/pqb/src"))
sys.path.insert(0, str(PQSB_APP))
sys.path.insert(0, str(PQB_SRC))

from common import scrub_local_paths, utc_now

LOGS = Path(os.path.expanduser("~/pq-gpu-03/logs"))
BUILDS = Path(os.path.expanduser("~/pq-gpu-03/builds"))
PQB_GRINDER = Path(os.path.expanduser("~/pq-gpu-03/upstreams/pqb/grinder"))
OUT_PATH = HERE / "receipts" / "phase_c_profiling.json"


def parse_ptxas_log(path: Path) -> list[dict[str, Any]]:
    """Parse nvcc -Xptxas -v output into structured kernel resource records."""
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8", errors="replace")
    entries: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for ln in text.splitlines():
        m_entry = re.search(r"Compiling entry function '([^']+)' for '([^']+)'", ln)
        if m_entry:
            if cur:
                entries.append(cur)
            cur = {
                "symbol": m_entry.group(1),
                "arch": m_entry.group(2),
                "stack_frame_bytes": 0,
                "spill_stores_bytes": 0,
                "spill_loads_bytes": 0,
                "registers": 0,
                "barriers": 0,
                "smem_bytes": 0,
                "cmem_bytes": 0,
            }
            continue
        if not cur:
            continue
        m_stk = re.search(r"(\d+) bytes stack frame, (\d+) bytes spill stores, (\d+) bytes spill loads", ln)
        if m_stk:
            cur["stack_frame_bytes"] = int(m_stk.group(1))
            cur["spill_stores_bytes"] = int(m_stk.group(2))
            cur["spill_loads_bytes"] = int(m_stk.group(3))
        m_reg = re.search(r"Used (\d+) registers, used (\d+) barriers", ln)
        if m_reg:
            cur["registers"] = int(m_reg.group(1))
            cur["barriers"] = int(m_reg.group(2))
        m_smem = re.search(r"(\d+) bytes smem", ln)
        if m_smem:
            cur["smem_bytes"] = int(m_smem.group(1))
    if cur:
        entries.append(cur)
    # Compute theoretical SM occupancy on Blackwell sm_120 (65536 regs/SM, 48 warps/SM, 256-reg alloc granularity per warp)
    for e in entries:
        regs = e["registers"]
        if regs > 0:
            # Warp register allocation granularity: ceil(regs / 8) * 8 * 32 = regs_aligned * 32
            regs_per_warp = ((regs + 7) // 8) * 8 * 32
            max_warps_by_regs = 65536 // regs_per_warp
            # Assume 128 threads/block (4 warps) for PQB, 256 threads/block (8 warps) for PQSB
            tpb = 128 if any(k in e["symbol"] for k in ("ec_comb", "ec_menu", "zgen_pin", "zpre", "ztail", "hash_pts")) else 256
            warps_per_blk = tpb // 32
            blks_by_regs = max_warps_by_regs // warps_per_blk
            blks_by_warps = 48 // warps_per_blk
            active_warps = min(blks_by_regs, blks_by_warps) * warps_per_blk
            e["assumed_tpb"] = tpb
            e["theoretical_active_warps_per_sm"] = active_warps
            e["theoretical_occupancy_pct"] = round(100.0 * active_warps / 48.0, 2)
    return entries


def run_nsys_profile(label: str, cmd: list[str], timeout_s: int = 120) -> dict[str, Any]:
    """Run nsys profile + nsys stats CSV extraction for kernel, CUDA API, and memcpy breakdown."""
    with tempfile.TemporaryDirectory() as d:
        rep = os.path.join(d, label)
        p = subprocess.run(
            ["/usr/local/cuda/bin/nsys", "profile", "--force-overwrite=true", "-t", "cuda", "-o", rep] + cmd,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        if p.returncode != 0:
            return {"ok": False, "error": scrub_local_paths((p.stderr or p.stdout)[-600:])}
        rep_file = rep + ".nsys-rep"
        stats: dict[str, Any] = {"ok": True}
        for report in ("cuda_gpu_kern_sum", "cuda_api_sum", "cuda_gpu_mem_time_sum"):
            s = subprocess.run(
                ["/usr/local/cuda/bin/nsys", "stats", "--report", report, "--format", "csv", rep_file],
                capture_output=True,
                text=True,
                timeout=60,
            )
            rows = []
            # Find CSV header line (nsys prints status lines before CSV)
            lines = s.stdout.splitlines()
            hdr_idx = next((i for i, ln in enumerate(lines) if ln.startswith("Time (%)") or ln.startswith('"Time (%)')), None)
            if hdr_idx is not None:
                reader = csv.DictReader(io.StringIO("\n".join(lines[hdr_idx:])))
                for row in reader:
                    rows.append({k: v for k, v in row.items() if k is not None})
            stats[report] = rows[:12]
        return stats


def run_ncu_profile(label: str, cmd: list[str], kernel_regex: str | None = None, launch_count: int = 2) -> dict[str, Any]:
    """Run Nsight Compute hardware counter capture; gracefully reports WSL2 permission restrictions if denied."""
    metrics = ",".join([
        "sm__throughput.avg.pct_of_peak_sustained_elapsed",
        "gpu__compute_memory_throughput.avg.pct_of_peak_sustained_elapsed",
        "dram__throughput.avg.pct_of_peak_sustained_elapsed",
        "lts__t_sector_hit_rate.pct",
        "l1tex__t_sector_hit_rate.pct",
        "sm__warps_active.avg.pct_of_peak_sustained_active",
        "smsp__inst_executed.avg.per_cycle_active",
        "launch__registers_per_thread",
        "launch__occupancy_limit_registers",
        "launch__theoretical_occupancy",
        "smsp__sass_average_branch_targets_threads_uniform.pct",
        "smsp__average_warps_issue_stalled_long_scoreboard_per_issue_active.ratio",
        "smsp__average_warps_issue_stalled_short_scoreboard_per_issue_active.ratio",
        "smsp__average_warps_issue_stalled_wait_per_issue_active.ratio",
        "smsp__average_warps_issue_stalled_math_pipe_throttle_per_issue_active.ratio",
        "smsp__average_warps_issue_stalled_not_selected_per_issue_active.ratio",
        "smsp__average_warps_issue_stalled_lg_throttle_per_issue_active.ratio",
        "l1tex__t_sectors_pipe_lsu_mem_local_op_ld.sum",
        "l1tex__t_sectors_pipe_lsu_mem_local_op_st.sum",
    ])
    ncu_cmd = [
        "/usr/local/cuda/bin/ncu",
        "--csv",
        "--metrics", metrics,
        "--launch-skip", "1",
        "--launch-count", str(launch_count),
    ]
    if kernel_regex:
        ncu_cmd += ["--kernel-name", f"regex:{kernel_regex}"]
    ncu_cmd += cmd
    p = subprocess.run(ncu_cmd, capture_output=True, text=True, timeout=180)
    combined = (p.stdout or "") + "\n" + (p.stderr or "")
    if "ERR_NVGPUCTRPERM" in combined or p.returncode != 0:
        return {
            "ok": False,
            "permission_denied": "ERR_NVGPUCTRPERM" in combined,
            "returncode": p.returncode,
            "note": scrub_local_paths(combined[-800:]),
        }
    lines = p.stdout.splitlines()
    hdr_idx = next((i for i, ln in enumerate(lines) if '"ID","Process ID"' in ln or ln.startswith('"ID",')), None)
    if hdr_idx is None:
        return {"ok": False, "note": scrub_local_paths(combined[-800:])}
    parsed: dict[str, dict[str, Any]] = {}
    reader = csv.DictReader(io.StringIO("\n".join(lines[hdr_idx:])))
    for row in reader:
        kname = row.get("Kernel Name", "unknown")
        mname = row.get("Metric Name", "")
        mval = row.get("Metric Value", "")
        munit = row.get("Metric Unit", "")
        parsed.setdefault(kname, {})[mname] = {"value": mval, "unit": munit}
    return {"ok": True, "kernels": parsed}


def run_pqb_stage_ablation() -> dict[str, Any]:
    """Use Fireblocks' built-in -DQG_STAGE=k & -DQG_FUSE=0 / -DQG_TPB knobs (in a scratch dir,
    never modifying baseline binaries) to isolate exact per-stage GPU time on RTX 5080 sm_120!"""
    from pqb import cloudcli, gpu as pqb_gpu

    _, packets = cloudcli._synthetic_packets(["pin", "round0", "round1"])
    # Compare: baseline (QG_STAGE=99, FUSE=1, TPB=128) vs stage cuts (2=comb+Zinv, 4=menu_EC_only, 5=norm, 6=compressed_sha, 99=full)
    # plus diagnostic config variants (FUSE=0 unfused, TPB=64, LB_MENU=3) strictly for Phase C reconnaissance!
    variants = [
        ("stage2_comb_only", ["-DQG_STAGE=2"]),
        ("stage4_comb_plus_menu_ec", ["-DQG_STAGE=4"]),
        ("stage6_plus_sha_comp_only", ["-DQG_STAGE=6"]),
        ("baseline_full_fuse1_tpb128", ["-DQG_STAGE=99", "-DQG_FUSE=1", "-DQG_TPB=128"]),
        ("diag_unfused_fuse0_tpb128", ["-DQG_STAGE=99", "-DQG_FUSE=0", "-DQG_TPB=128"]),
        ("diag_fuse1_tpb64", ["-DQG_STAGE=99", "-DQG_FUSE=1", "-DQG_TPB=64"]),
        ("diag_fuse1_tpb128_lbmenu3", ["-DQG_STAGE=99", "-DQG_FUSE=1", "-DQG_TPB=128", "-DQG_LB_MENU=3"]),
    ]
    out: dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as d:
        prob_files = {}
        for p in packets:
            prob = pqb_gpu.problem_from_packet(p)
            pj = pqb_gpu.write_problem(prob, os.path.join(d, f"{prob['track']}.json"))
            prob_files[prob["track"]] = (pj, int(p["tries_per_nonce"]))

        for vname, defs in variants:
            exe = os.path.join(d, f"grind_{vname}")
            cmd_build = [
                "/usr/local/cuda/bin/nvcc", "-O3", "-std=c++17",
                "-gencode", "arch=compute_120,code=sm_120",
                "-I", str(PQB_GRINDER),
            ] + defs + ["-o", exe, str(PQB_GRINDER / "grind.cu")]
            print(f"  [PQB diag build] {vname}...", flush=True)
            b = subprocess.run(cmd_build, capture_output=True, text=True, timeout=180)
            if b.returncode != 0:
                out[vname] = {"build_ok": False, "error": scrub_local_paths(b.stderr[-400:])}
                continue
            tracks_res = {}
            for track, (pj, tpn) in prob_files.items():
                hits = os.path.join(d, f"{vname}_{track}.hits.txt")
                r = subprocess.run([exe, "--problem", pj, "--hits", hits, "--seconds", "4"],
                                   capture_output=True, text=True, timeout=60)
                if r.returncode != 0:
                    tracks_res[track] = {"ok": False, "error": scrub_local_paths(r.stderr[-300:])}
                    continue
                setup = {}
                batches = []
                for ln in r.stdout.splitlines():
                    if ln.startswith("@setup"):
                        setup = json.loads(ln[len("@setup") :])
                    elif ln.startswith("@batch"):
                        batches.append(json.loads(ln[len("@batch") :]))
                max_z = max((int(x["z"]) for x in batches), default=0)
                steady = [x for x in batches if int(x["z"]) >= max(1, max_z // 2)]
                if len(steady) > 2:
                    steady = steady[1:]
                sz = sum(int(x["z"]) for x in steady)
                sgpu_s = sum(float(x.get("gpu_ms", 0.0)) for x in steady) / 1000.0
                swall_s = sum(float(x.get("wall_ms", 0.0)) for x in steady) / 1000.0
                tracks_res[track] = {
                    "setup_regs": setup.get("regs"),
                    "setup_local_bytes": setup.get("local_bytes"),
                    "setup_max_tpb": setup.get("max_threads_per_tg"),
                    "steady_zblocks_per_s_gpu_event": round(sz / sgpu_s, 1) if sgpu_s > 0 else 0.0,
                    "steady_candidates_per_s_gpu_event": round(sz * tpn / sgpu_s, 1) if sgpu_s > 0 else 0.0,
                    "steady_candidates_per_s_wall": round(sz * tpn / swall_s, 1) if swall_s > 0 else 0.0,
                    "ms_per_1m_zblocks_gpu_event": round(1e6 * sgpu_s * 1000.0 / sz, 3) if sz > 0 else 0.0,
                }
            out[vname] = {"build_ok": True, "flags": defs, "tracks": tracks_res}
            p_r = tracks_res.get("pin", {}).get("steady_candidates_per_s_wall", 0) / 1e9
            r0_r = tracks_res.get("round0", {}).get("steady_candidates_per_s_wall", 0) / 1e9
            r1_r = tracks_res.get("round1", {}).get("steady_candidates_per_s_wall", 0) / 1e9
            print(f"    -> {vname}: pin={p_r:.3f}G/s round0={r0_r:.3f}G/s round1={r1_r:.3f}G/s", flush=True)
    return out


def main() -> None:
    print("=== Phase C: Optimization Reconnaissance on RTX 5080 (sm_120) ===", flush=True)
    result: dict[str, Any] = {
        "schema": "pq-gpu-03.phase-c-profiling.v1",
        "captured_utc": utc_now(),
        "ptxas_static": {
            "espresso_pqsb_sm120": parse_ptxas_log(LOGS / "build_pqsb_sm120.log"),
            "espresso_pqsb_ptx_sm52": parse_ptxas_log(LOGS / "build_pqsb_ptx.log"),
            "fireblocks_pqb_sm120": parse_ptxas_log(LOGS / "build_pqb_sm120.log"),
            "pqsb01_nonce_sm120": parse_ptxas_log(LOGS / "build_pqsb01_sm120.log"),
        },
        "nsys": {},
        "ncu": {},
        "pqb_stage_ablation": {},
    }

    # Prepare short reproducible profiling jobs for Espresso modes 4, 7, 8 and Fireblocks pin, round0, round1
    from qsb2 import legacy as qlegacy, legacy_four as qleg4, legacy_four_solver as ql4s, p2wsh_pins as qpins, solver as qsolver, tx as qtx
    from pqb import cloudcli, gpu as pqb_gpu

    with tempfile.TemporaryDirectory() as d:
        # Espresso jobs
        sw_lock = qpins.PinLock.level(80)
        sw_tx = qtx.Tx(2, 500_000_000)
        sw_tx.inputs.append(qtx.Input("22" * 32, 0, sequence=qtx.SEQ_NO_RELATIVE))
        sw_tx.outputs.append((95_000, b"\x00\x14" + bytes(20)))
        j_mode4 = os.path.join(d, "mode4.qsbjob")
        Path(j_mode4).write_bytes(qsolver.job(sw_lock, sw_tx, 100_000, count=1 << 27))

        leg_lock = qleg4.Lock.level(124)
        leg_fund = qtx.Tx(2, 0)
        leg_fund.inputs.append(qtx.Input("33" * 32, 0))
        leg_fund.outputs.append((100_000, leg_lock.script))
        pre = qlegacy._Pre((leg_fund.txid(), 0), [(95_000, b"\x00\x14" + bytes(20))])
        j_mode7 = os.path.join(d, "mode7.qsbjob")
        Path(j_mode7).write_bytes(ql4s.nonce_job(leg_lock, pre, 500_000_000, 0, 1 << 27))
        tl = pre.tail(7, 500_000_000)
        comp1 = ql4s.Component(leg_lock, 1, pre, tl, set())
        j_mode8 = os.path.join(d, "mode8.qsbjob")
        Path(j_mode8).write_bytes(ql4s.subset_job(comp1, 0, comp1.subsets))

        # Fireblocks jobs
        _, pkts = cloudcli._synthetic_packets(["pin", "round0", "round1"])
        pqb_jobs = {}
        for p in pkts:
            prob = pqb_gpu.problem_from_packet(p)
            pj = pqb_gpu.write_problem(prob, os.path.join(d, f"pqb_{prob['track']}.json"))
            pqb_jobs[prob["track"]] = pj

        search_bin = str(BUILDS / "pqsb/search_sm120")
        grind_bin = str(BUILDS / "pqb/grind_sm120")

        print("[1/3] Running Nsight Systems (nsys) timelines...", flush=True)
        nsys_targets = {
            "espresso_mode4_segwit80": [search_bin, j_mode4, "--batch", str(1 << 24), "--max-hits", "1000000"],
            "espresso_mode7_legacy124_nonce": [search_bin, j_mode7, "--batch", str(1 << 24), "--max-hits", "1000000", "--limit", str(1 << 27)],
            "espresso_mode8_legacy124_sub1": [search_bin, j_mode8, "--batch", str(1 << 21), "--max-hits", "1000000", "--limit", str(1 << 25)],
            "fireblocks_pin": [grind_bin, "--problem", pqb_jobs["pin"], "--hits", os.path.join(d, "h_pin.txt"), "--seconds", "2"],
            "fireblocks_round0": [grind_bin, "--problem", pqb_jobs["round0"], "--hits", os.path.join(d, "h_r0.txt"), "--seconds", "2"],
            "fireblocks_round1": [grind_bin, "--problem", pqb_jobs["round1"], "--hits", os.path.join(d, "h_r1.txt"), "--seconds", "2"],
        }
        for label, cmd in nsys_targets.items():
            print(f"  nsys {label}...", flush=True)
            result["nsys"][label] = run_nsys_profile(label, cmd)

        print("[2/3] Running Nsight Compute (ncu) hardware counters...", flush=True)
        ncu_targets = [
            ("espresso_mode4_segwit80", [search_bin, j_mode4, "--batch", str(1 << 22), "--max-hits", "1000000"], "kernel_pool", 1),
            ("espresso_mode7_legacy124", [search_bin, j_mode7, "--batch", str(1 << 22), "--max-hits", "1000000", "--limit", str(1 << 23)], "kernel_nonce4", 1),
            ("espresso_mode8_legacy124", [search_bin, j_mode8, "--batch", str(1 << 21), "--max-hits", "1000000", "--limit", str(1 << 22)], "kernel_subset_tiles", 1),
            ("fireblocks_pin", [grind_bin, "--problem", pqb_jobs["pin"], "--hits", os.path.join(d, "h_ncu_pin.txt"), "--seconds", "1"], "zgen_pin|ec_comb|ec_menu", 3),
            ("fireblocks_round0", [grind_bin, "--problem", pqb_jobs["round0"], "--hits", os.path.join(d, "h_ncu_r0.txt"), "--seconds", "1"], "zpre|ztail|ec_comb|ec_menu", 4),
            ("fireblocks_round1", [grind_bin, "--problem", pqb_jobs["round1"], "--hits", os.path.join(d, "h_ncu_r1.txt"), "--seconds", "1"], "zpre|ztail|ec_comb|ec_menu", 4),
        ]
        perm_denied = False
        for label, cmd, rx, cnt in ncu_targets:
            if perm_denied:
                result["ncu"][label] = {"ok": False, "permission_denied": True, "note": "skipped after earlier ERR_NVGPUCTRPERM"}
                continue
            print(f"  ncu {label}...", flush=True)
            r = run_ncu_profile(label, cmd, kernel_regex=rx, launch_count=cnt)
            result["ncu"][label] = r
            if r.get("permission_denied"):
                print("  [ncu] Host GPU performance counter permission denied (ERR_NVGPUCTRPERM); continuing with nsys + stage ablations.", flush=True)
                perm_denied = True

    print("[3/3] Running Fireblocks PQB -DQG_STAGE=k & launch-config diagnostic ablations...", flush=True)
    result["pqb_stage_ablation"] = run_pqb_stage_ablation()

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(f"Saved Phase C profiling results to {OUT_PATH}", flush=True)


if __name__ == "__main__":
    main()
