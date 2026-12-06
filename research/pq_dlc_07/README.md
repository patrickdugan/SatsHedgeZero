# PQ-DLC-07: Distributed Threshold Oracle Security & Native RTX 5080 80-Bit Signing

Executes all three tracks of [`EXECUTION_BUNDLE.md`](EXECUTION_BUNDLE.md) on top of `PQ-DLC-06` (`533a6f366cd1411482f98a708746833f4c3d2371`), preserving `PQ-DLC-01..06` completely untouched. Synthetic keys and isolated private regtest only; **production custody remains disabled**.

## Key Files
- **Track A (Distributed Oracle):**
  - [`pq_mtls_proxy.c`](pq_mtls_proxy.c) — OpenSSL `3.6.3` RFC 8446 mutual-TLS 1.3 (`TLS_AES_256_GCM_SHA384` + `MLKEM768` + `ML-DSA-65`) per-party tunnel.
  - [`oracle_setup_ccd.mpc`](oracle_setup_ccd.mpc) — MP-SPDZ `v0.4.4` `malicious-ccd-party.x` (`-N 4 -T 1 -S 40 -c`) circuit jointly computing `H = SHA256(S)`, linear `GF(2^8)^32` degree-1→degree-2 conversion, `C_0..C_3`, and OTP-masked private share delivery `share_j ⊕ m_j`.
  - [`distributed_oracle_party.py`](distributed_oracle_party.py) — Isolated per-party OS process (`SLH-DSA-SHA2-128s`, `ML-DSA-65`, SQLite `WAL+FULL` atomic anti-equivocation store).
  - [`run_track_a_distributed_oracle.py`](run_track_a_distributed_oracle.py) — Full 4-process Track A test harness & PQ-DLC-06 simulator audit → `receipts/track_a_distributed_oracle.json`.
- **Track B (Native RTX 5080 Signing & Core `v31.1.0` Regtest):**
  - [`persistent_nonce.cu`](persistent_nonce.cu), [`persistent_nonce.py`](persistent_nonce.py) — Verbatim PQ-GPU-04 host-piped persistent worker (`c33a3b72...`).
  - [`persistent_seeded_nonce.cu`](persistent_seeded_nonce.cu) — Persistent OS-seeded on-device `SHA256(seed||batch||idx)` 256-bit `OP_RETURN` worker calling unchanged `../pqsb_01/nonce_search.cu` primitives.
  - [`run_track_b_gpu_signing.py`](run_track_b_gpu_signing.py) — 4-way positive/negative parity, paired transport benchmark, 20 independent full 80-bit attempts on Core `v31.1.0`, and bounded 88/96-bit probes → `receipts/track_b_gpu_signing.json`, `receipts/track_b_attempts.jsonl`.
- **Track C (Frontier Corrections & Independent Security Review):**
  - [`track_c_frontier_and_review.py`](track_c_frontier_and_review.py) — `20,000`-sample MC unrounded frontier, PQ-DLC-06 corrections, multi-target/quantum complexity analysis, and measured RTX 5080 deadline budgets → `receipts/track_c_frontier_and_review.json`.
- **Formal Proofs, Tests, Report & Bundle:**
  - [`formal/DistributedOracleAudit.lean`](formal/DistributedOracleAudit.lean), [`formal/lean-toolchain`](formal/lean-toolchain) — 10 Lean `4.19.0` algebraic/state-machine theorems (`receipts/lean_proof_check.txt`).
  - [`test_pq_dlc_07.py`](test_pq_dlc_07.py), [`report.md`](report.md), [`receipt.json`](receipt.json), [`bundles/`](bundles/).

## Exact Rerun Commands
```bash
git checkout research/pq-dlc-07-distributed-oracle-audit-exec
python3 -m unittest discover -s research/pq_dlc_07 -p 'test_*.py' -v
sha256sum -c research/pq_dlc_07/bundles/SHA256SUMS
(cd research/pq_dlc_07/formal && lean DistributedOracleAudit.lean)
python3 research/pq_dlc_07/run_track_a_distributed_oracle.py
python3 research/pq_dlc_07/track_c_frontier_and_review.py
python3 research/pq_dlc_07/run_track_b_gpu_signing.py
```
