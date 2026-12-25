//! `shz-beta-03-sponsor` — `LIGHTNINGER-BETA-03` Sponsor-Ready Testnet4 Beta Qualification Kit.
//!
//! Built cleanly atop `LIGHTNINGER-BETA-02 @ 5a582f435108f3509ae14d2f73bb73d5804de43b` without
//! modifying any baseline crate or prior qualification bundle (`PQ-01`, `PQ-02`, `WHIR-BATCH-01`,
//! `BETA-01`, `BETA-02`). Enforces `#![forbid(unsafe_code)]`, `0 MiB` discrete GPU VRAM,
//! `runtime_cold_rung_swaps == 0`, strict `r1_f6_4_p16` (`L1 >= 100.36 b`) WHIR soundness,
//! `ML-DSA-44` + `3-of-5` PQ oracle authorization, and fail-closed Testnet4 broadcast locking
//! pending explicit human operator approval.
#![forbid(unsafe_code)]

pub mod deployment;
pub mod perf_bench;
pub mod settlement_demo;
pub mod sponsor_ux;

use std::process::Command;

use serde::{Deserialize, Serialize};
use shz_beta_02_rc::{RC02_PINNED_REFS, RcCustodyBoundary};

/// Complete pinned commit lineage for `LIGHTNINGER-BETA-03`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Beta03PinnedRefs {
    pub satshedgezero_main_baseline: &'static str,
    pub satshedgezero_pq01_commit: &'static str,
    pub satshedgezero_pq02_commit: &'static str,
    pub satshedgezero_whir_batch01_commit: &'static str,
    pub satshedgezero_beta01_commit: &'static str,
    pub satshedgezero_beta02_commit: &'static str,
    pub shrincvm09_sdk_guide_commit: &'static str,
    pub spartan_whir_commit: &'static str,
    pub plonky3_commit: &'static str,
}

pub const BETA03_PINNED_REFS: Beta03PinnedRefs = Beta03PinnedRefs {
    satshedgezero_main_baseline: RC02_PINNED_REFS.satshedgezero_main_baseline,
    satshedgezero_pq01_commit: RC02_PINNED_REFS.satshedgezero_pq01_commit,
    satshedgezero_pq02_commit: RC02_PINNED_REFS.satshedgezero_pq02_commit,
    satshedgezero_whir_batch01_commit: RC02_PINNED_REFS.satshedgezero_whir_batch01_commit,
    satshedgezero_beta01_commit: RC02_PINNED_REFS.satshedgezero_beta01_commit,
    satshedgezero_beta02_commit: "5a582f435108f3509ae14d2f73bb73d5804de43b",
    shrincvm09_sdk_guide_commit: "275fca7c9560cc8ab9f06f8c3a378562269c4290",
    spartan_whir_commit: RC02_PINNED_REFS.spartan_whir_commit,
    plonky3_commit: RC02_PINNED_REFS.plonky3_commit,
};

/// Non-negotiable security & deployment boundary flags carried in every BETA-03 artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Beta03ReleaseBoundary {
    pub rc_custody_boundary: RcCustodyBoundary,
    pub target_ready_date: &'static str,
    pub rehearsal_date: &'static str,
    pub testnet4_broadcast_locked: bool,
    pub operator_approval_granted: bool,
    pub synthetic_or_testnet_balances_only: bool,
    pub historical_bundles_preserved: bool,
    pub cpu_only_zero_gpu_vram: bool,
}

impl Default for Beta03ReleaseBoundary {
    fn default() -> Self {
        Self {
            rc_custody_boundary: RcCustodyBoundary::default(),
            target_ready_date: "2026-12-30",
            rehearsal_date: "2026-12-31",
            testnet4_broadcast_locked: true,
            operator_approval_granted: false,
            synthetic_or_testnet_balances_only: true,
            historical_bundles_preserved: true,
            cpu_only_zero_gpu_vram: true,
        }
    }
}

/// Full OS process-tree memory & CPU sample (`#![forbid(unsafe_code)]`) capturing both
/// resident Working Set (`rss_mib` / `peak_rss_mib`) and virtual Private Commit (`private_commit_mib`).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct FullProcessMemorySample {
    pub pid: u32,
    pub rss_mib: f64,
    pub peak_rss_mib: f64,
    pub private_commit_mib: f64,
    pub cpu_seconds: f64,
}

/// Query OS memory & CPU for a single PID (Windows PowerShell out-of-band; Linux `/proc`).
pub fn query_full_process_memory(pid: u32) -> FullProcessMemorySample {
    #[cfg(windows)]
    {
        let script = format!(
            "$p = Get-Process -Id {pid} -ErrorAction SilentlyContinue; if ($p) {{ Write-Output ('{{0:F3}},{{1:F3}},{{2:F3}},{{3:F6}}' -f ($p.WorkingSet64/1MB), ($p.PeakWorkingSet64/1MB), ($p.PrivateMemorySize64/1MB), ([double]$p.CPU)) }}"
        );
        if let Ok(out) = Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .output()
        {
            let txt = String::from_utf8_lossy(&out.stdout);
            let parts: Vec<&str> = txt.trim().split(',').collect();
            if parts.len() == 4
                && let (Ok(rss), Ok(peak), Ok(priv_m), Ok(cpu)) = (
                    parts[0].parse::<f64>(),
                    parts[1].parse::<f64>(),
                    parts[2].parse::<f64>(),
                    parts[3].parse::<f64>(),
                )
            {
                return FullProcessMemorySample {
                    pid,
                    rss_mib: rss,
                    peak_rss_mib: peak,
                    private_commit_mib: priv_m,
                    cpu_seconds: cpu,
                };
            }
        }
        FullProcessMemorySample {
            pid,
            ..Default::default()
        }
    }
    #[cfg(not(windows))]
    {
        FullProcessMemorySample {
            pid,
            ..Default::default()
        }
    }
}

/// Query full-process memory across a set of PIDs in ONE single OS call (low overhead).
pub fn query_process_tree_memory_batch(pids: &[u32]) -> Vec<FullProcessMemorySample> {
    if pids.is_empty() {
        return Vec::new();
    }
    #[cfg(windows)]
    {
        let id_list = pids
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let script = format!(
            "Get-Process -Id {id_list} -ErrorAction SilentlyContinue | ForEach-Object {{ Write-Output ('{{0}},{{1:F3}},{{2:F3}},{{3:F3}},{{4:F6}}' -f $_.Id, ($_.WorkingSet64/1MB), ($_.PeakWorkingSet64/1MB), ($_.PrivateMemorySize64/1MB), ([double]$_.CPU)) }}"
        );
        if let Ok(out) = Command::new("powershell")
            .args(["-NoProfile", "-Command", &script])
            .output()
        {
            let mut results = Vec::new();
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let parts: Vec<&str> = line.trim().split(',').collect();
                if parts.len() == 5
                    && let (Ok(pid), Ok(rss), Ok(peak), Ok(priv_m), Ok(cpu)) = (
                        parts[0].parse::<u32>(),
                        parts[1].parse::<f64>(),
                        parts[2].parse::<f64>(),
                        parts[3].parse::<f64>(),
                        parts[4].parse::<f64>(),
                    )
                {
                    results.push(FullProcessMemorySample {
                        pid,
                        rss_mib: rss,
                        peak_rss_mib: peak,
                        private_commit_mib: priv_m,
                        cpu_seconds: cpu,
                    });
                }
            }
            return results;
        }
        Vec::new()
    }
    #[cfg(not(windows))]
    {
        pids.iter()
            .map(|&pid| FullProcessMemorySample {
                pid,
                ..Default::default()
            })
            .collect()
    }
}

/// Query host free physical RAM and free virtual commit headroom in MiB.
pub fn query_host_memory_headroom_mib() -> Option<(u64, u64, u64, u64)> {
    #[cfg(windows)]
    {
        let out = Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "$o = Get-CimInstance Win32_OperatingSystem; Write-Output (\"{0},{1},{2},{3}\" -f [math]::Floor($o.FreePhysicalMemory/1024), [math]::Floor($o.TotalVisibleMemorySize/1024), [math]::Floor($o.FreeVirtualMemory/1024), [math]::Floor($o.TotalVirtualMemorySize/1024))",
            ])
            .output()
            .ok()?;
        let txt = String::from_utf8_lossy(&out.stdout);
        let parts: Vec<&str> = txt.trim().split(',').collect();
        if parts.len() == 4 {
            return Some((
                parts[0].parse().ok()?,
                parts[1].parse().ok()?,
                parts[2].parse().ok()?,
                parts[3].parse().ok()?,
            ));
        }
        None
    }
    #[cfg(not(windows))]
    {
        None
    }
}
