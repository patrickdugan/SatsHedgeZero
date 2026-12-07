# PQ-DLC-08: Prepared Pre-Event Candidate Settlement & Fenced Finalization

Self-contained execution artifacts, live Bitcoin Core `v31.1.0` regtest integration, RTX 5080 `sm_120` Target-80 prepared-settlement benchmarks, bounded Target-88 probes, emulated WAN PQ-mTLS 1.3 MPC benchmarks, Lean `4.19.0` conditional state-machine proofs, and reproducible archive for **PQ-DLC-08**.

> **Guardrails:** Synthetic keys only, isolated local `regtest` (`networkactive=false`, `connections=0`), ordinary `SIGHASH_ALL`, `<= 12 GiB` VRAM, `<= 120 min` GPU wall time, `\$0` cloud spend, **production custody disabled**. `research/pq_dlc_01..07`, `research/pqsb_01/custody.py`, and inherited handoff modules (`prepared_custody.py`, `core_bridge.py`, `preparation_model.py`) are preserved unmodified.

## Key Files

| Path | Description |
|---|---|
| `report.md` | Full scientific report (Tracks A, B, C, Lean `4.19.0`, real Core `v31.1.0` findings, blockers) |
| `receipt.json` | Canonical top-level PQ-DLC-08 execution receipt & SHA-256 inventory |
| `prepared_custody.py`, `core_bridge.py`, `preparation_model.py` | Unmodified PQ-DLC-08 CPU integration modules (verified against `CPU_HANDOFF_SHA256SUMS`) |
| `run_track_a_live_regtest.py` → `receipts/track_a_live_regtest.json` | Live Core `v31.1.0` + pinned PQSB + `qsb_verify` + all 3 live `SIGKILL` crash tests (smoke params) |
| `run_track_b_gpu_prepared.py` → `receipts/track_b_gpu_prepared.json` | RTX 5080 full Target-80 (`5` jobs × `4` configs) + bounded Target-88 throughput probes |
| `pq_mtls_proxy_wan.c`, `run_track_c_wan_and_audit.py` → `receipts/track_c_wan_and_audit.json` | Emulated WAN OpenSSL `3.6.3` PQ-mTLS 1.3 `MP-SPDZ v0.4.4` benchmarks, `-S 40/64/80` audit, disposable SQLite patch verification |
| `formal/PreparedSettlement.lean` → `receipts/lean_proof_check.txt` | Lean `4.19.0` conditional state-machine proofs (`8/8` theorems, zero `sorryAx`) |
| `test_pq_dlc_08_integration.py` + `test_*.py` | Full `47`-test verification suite (`41` inherited CPU + `6` integration/receipt/Lean/scrubbing tests) |
| `bundles/pq-dlc-08-bundle.tar.gz`, `bundles/manifest.json`, `bundles/SHA256SUMS` | Scrubbed reproducible execution bundle (`<= 100 MB`) |

## Reproduction Commands

```bash
# 1. Verify all 47 tests (41 inherited CPU + 6 PQ-DLC-08 integration/receipt/Lean/scrubbing)
python3 -W ignore::ResourceWarning -m unittest discover -s research/pq_dlc_08 -p 'test_*.py' -v

# 2. Verify Lean 4.19.0 proofs
(cd research/pq_dlc_08/formal && lean PreparedSettlement.lean)

# 3. Verify bundle archive integrity
(cd research/pq_dlc_08/bundles && sha256sum -c SHA256SUMS)

# 4. Re-run Track A (live Core 31.1 regtest + 3 live SIGKILL crashes, ~36s)
python3 -W ignore::ResourceWarning research/pq_dlc_08/run_track_a_live_regtest.py

# 5. Re-run Track C (emulated WAN PQ-mTLS 1.3 MPC + -S 40/64/80 + disposable SQLite patch check, ~2 min)
python3 research/pq_dlc_08/run_track_c_wan_and_audit.py

# 6. Re-run Track B (RTX 5080 full Target-80 prepared settlement + Target-88 probes, ~86 min, <= 12 GiB VRAM)
python3 -W ignore::ResourceWarning research/pq_dlc_08/run_track_b_gpu_prepared.py
```
