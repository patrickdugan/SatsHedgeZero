# PQ-DLC-08: Prepared Pre-Event Candidate Settlement, Fenced Finalization & Live RTX 5080 / Core 31.1 Execution

**Status:** COMPLETE (`research/pq-dlc-08-cpu-integration-exec`, based on `9811f940f10adddf7103135a220626ba001b969e`)  
**Hardware:** Local NVIDIA RTX 5080 Laptop GPU (Blackwell `sm_120`, 16 GiB VRAM; hard caps `<= 12 GiB` VRAM, `<= 120 min` GPU wall time) under WSL2 Ubuntu 24.04  
**Bitcoin Node:** Stock Bitcoin Core `/Satoshi:31.1.0/` isolated private `regtest` (`networkactive=false`, `connections=0`) + real `libbitcoinconsensus` (`qsb_verify`)  
**Custody / Spend:** Production custody **disabled**; synthetic ephemeral keys only; ordinary `SIGHASH_ALL`; **\$0 cloud spend**.

---

## 1. Executive Summary

PQ-DLC-08 moves 100% of post-quantum Espresso PQSB nonce search **off the post-attestation critical path** without weakening one-disclosure custody safety. Candidate transactions are prepared privately on GPU **before** oracle release (`witness_built_during_prep=false`, `oracle_secret_used_during_prep=false`, custody fence unclaimed). Upon oracle attestation, post-attestation finalization executes only `claim → build_witness → validate_structure → libbitcoinconsensus → SQLite cache → seal → testmempoolaccept → expose`, collapsing post-attestation latency from **minutes of GPU search** to **`147 ms – 1.54 s`** on live Bitcoin Core `v31.1.0` (`87.8× – 1,068.6×` critical-path reduction).

### Headline Verification Matrix

| Track | Scope | Result | Key Metrics |
|---|---|---|---|
| **CPU Handoff** | Verify `pq_dlc_08_cpu_integration.tar.gz` (`1ffeb26c...`), `SHA256SUMS`, reproduce all 41 CPU tests | **PASS (`41/41`)** | `17/17` SHA-256 hashes OK; `prepared_custody.py`, `core_bridge.py`, `preparation_model.py`, `research/pqsb_01/custody.py` unmodified |
| **Track A (Live Core `v31.1.0`, Smoke `D=(59,)*h`)** | Unmodified `prepared_custody.py` + `core_bridge.bind_finalizer` + pinned PQSB `944bc932` + `qsb_verify` + all 3 live `os.fork()`/`SIGKILL` crashes | **PASS (A1–A5)** | Beneficiary settle (`115–140 ms` post-attest), immediate recovery (`223–356 ms`) blocking post-expiry refund on shared owner fence, outage refund, all 3 `SIGKILL` crash checkpoints, concurrent race (`1` OK / `1` blocked), exact-byte reorg replay |
| **Track B (RTX 5080 Full Target-80 + Bounded Target-88)** | `5` independent jobs × `4` exact PQ-DLC-07 Target-80 configs (`20` jobs total) + sustained `67.1M`-cand Target-88 probes | **PASS (`15/20` mined, `5/20` right-censored)** | **`85.85 min`** GPU wall (`< 120 min`), peak VRAM **`5,391 MiB`** (`< 12 GiB`), `1.753T` candidates, `0` double disclosures; post-attest median **`226–891 ms`** across all 4 configs; Target-88 sustained **`507–547 M/s`** |
| **Track C (WAN PQ-mTLS MPC + `-S` Audit + Patch Check)** | Real 4-process `MP-SPDZ v0.4.4 malicious-ccd-party.x -N 4 -T 1 -c` over OpenSSL `3.6.3` PQ-mTLS 1.3 (`MLKEM768` + `ML-DSA-65`) with emulated WAN RTTs; `-S 40/64/80`; disposable SQLite patch test | **PASS** | `oracle_setup_ccd` (`15,700` rounds): `27.72 s` (`0 ms`), `33.18 s` (`1 ms`), `38.99 s` (`2 ms` RTT); **`-S 64` passed live** (`23.29 s`, `97.41 MB` wire, `+0%` overhead); `-S 80` hit `gf2n_short` max-64 limit; disposable patch passed `41/41` with `-W error::ResourceWarning` |
| **Formal Proofs (Lean `4.19.0`)** | `formal/PreparedSettlement.lean` conditional state-machine invariants | **PASS (`8/8`)** | Zero `sorryAx`, zero warnings; explicitly scoped to local custody state machine (not PQSB cryptography or consensus liveness) |
| **Full Automated Test Suite** | Inherited 41 CPU tests + 6 PQ-DLC-08 integration/receipt/Lean/scrubbing tests | **PASS (`47/47`)** | `Ran 47 tests in 2.113s, OK` |

---

## 2. Track A: Live Bitcoin Core `v31.1.0` Integration & Three `SIGKILL` Crash Scenarios (Smoke Parameters)

> [!IMPORTANT]
> Track A uses reduced-work smoke lengths `D = (59,)*h` solely to exercise real P2WSH script validation, `libbitcoinconsensus`, `testmempoolaccept`, reorgs, and `SIGKILL` crashes in `36.2 s`. Smoke runs are **not** security-parameter benchmarks; full Target-80 live Core runs are in Track B (Section 3).

Wired **unmodified** `prepared_custody.py` (`sha256: 8ba79a5e...`) and `core_bridge.bind_finalizer` (`sha256: d46dee9b...`) directly to pinned `EspressoSystems/PQSB` (`944bc932151ea61bfd4774b6855a36a2b96b62bb`), `qsb_verify`, RTX 5080 `persistent_seeded_nonce_sm120`, and isolated Bitcoin Core `/Satoshi:31.1.0/` (`networkactive=false`, `connections=0`):

- **A1 — Beneficiary Direct & Direct+Maturity Settlement:**
  - `compressed_direct_63_9_4`: GPU prep `392.3 ms` (`0` witnesses built); wrong-secret, pre-maturity, and corrupt-template checks rejected **pre-claim** (fence stayed unclaimed); post-attestation **`140.0 ms`** (`finalize=86.6 ms`, `release=53.5 ms`); mined `f38eed3d0a3f47dd...` (`1,388 vB`); exact-byte reorg replay re-mined with `assemble_calls=1`.
  - `compressed_direct_maturity_59_9_4`: GPU prep `335.9 ms`; post-attestation **`115.1 ms`** (`finalize=75.5 ms`, `release=39.6 ms`); mined `e682f903d6d114e2...` (`1,347 vB`); exact-byte reorg replay verified.
- **A2 — Immediate Owner Recovery & Shared Owner Fence:**
  - Both `immediate_recovery` and timeout `refund` prepared privately on the **same owner pool and custody fence** (`both_owner_candidates_prepared_unclaimed=true`, `assemble_calls=0`).
  - Fee-policy rejection before release retried cleanly with **0 re-signs**.
  - `compressed_imm_rec_6a_53_9_4`: post-attestation **`223.4 ms`**, mined `3f62c30ecea57aa8...` (`1,293 vB`, height `125 < expiry 132`); post-expiry prepared `refund` permanently blocked on shared owner fence.
  - `compressed_imm_rec_6a_maturity_75_7_6`: post-attestation **`355.9 ms`**, mined `a7268bc45ffac62d...` (`1,443 vB`, height `136 < expiry 143`); post-expiry prepared `refund` permanently blocked.
- **A3 — Timeout Refund Under Oracle Outage:**
  - Pre-expiry refund rejected unclaimed; after expiry (`h >= expiry`), new oracle-gated claim blocked; prepared timeout refund finalized and mined `a078dad1ebaa78af...` (`1,284 vB`).
- **A4 — All Three Live `os.fork()` + `SIGKILL` Crash/Restart Scenarios on Live Core `v31.1.0` UTXOs:**
  1. **`SIGKILL` before `claim`:** Fence remained unclaimed after crash → post-restart timeout refund mined `f60c812251e26e6c...` (`1,284 vB`).
  2. **`SIGKILL` inside claimed `assemble` before SQLite cache:** Fence durably claimed with `artifact_sha256=None` → burned **fail-closed** (both `release` and post-expiry `refund` permanently blocked; `0` second witness).
  3. **`SIGKILL` after SQLite cache commit, before `fence.seal`:** Post-restart `resume_seal()` ran real `libbitcoinconsensus` + real Core `testmempoolaccept`, mining the exact cached transaction `d825082b3fdd076c...` (`1,292 vB`, `post_restart_assemble_calls=0`, `411.4 ms`).
- **A5 — Concurrent Fence Race:** 2 concurrent threads racing on the same live Core funding UTXO yielded exactly `1` winner (`9dfdee7d5b40adf5...`), `1` blocked, `assemble_calls=1`.

### Real Bitcoin Core `v31.1.0` Reorg Observation (`core_bridge.observe_core`)

On stock Bitcoin Core `v31.1.0`, calling `invalidateblock` on a confirmed settlement block automatically reinserts the settled PQSB transaction into the local mempool. Because `core_bridge.observe_core()` queries `gettxout(txid, vout, include_mempool=True)`, Core returns `None` while the transaction sits in mempool, causing `finalizer.release()` to raise `CustodyError("funding output missing or mempool spent")`. `core_bridge.py` was preserved **unmodified** per handoff integrity rules; exact-byte replay via `VaultStore.release()` still succeeded with `0` additional witness assemblies and re-mined the identical `txid`/`wtxid`. Future `core_bridge.py` revisions should cross-check `getmempoolentry(artifact_txid)` when `gettxout(..., True)` returns `None` on a `SEALED` artifact.

---

## 3. Track B: RTX 5080 Full Target-80 Prepared Settlement & Bounded Target-88 Probes

All Target-80 runs used the **exact** PQ-DLC-07 parameter vectors `D` and cutoffs $\mu$, fresh synthetic commitment pools per job (`40` pools created, `15` disclosed once, `0` disclosed twice), per-job wall caps, and `persistent_seeded_nonce_sm120` with CPU/GPU candidate parity verified on every job. GPU preparation time was measured **strictly separately** from post-attestation finalization (`finalize + release`). Right-censored trials are retained verbatim with `fence_claimed=false`.

### 3.1 Full Target-80 Live Core `v31.1.0` Benchmark (`5` Independent Jobs / Config)

| Config (`layout`, classical bits) | Ready / Total | Right-Censored (Cap) | GPU Prep p50 (s) | GPU Prep MLE Mean (s) | Model Mean at Rate (s) | Seeded Wall Rate (M/s) | **Post-Attest Median (ms)** | **Post-Attest Range (ms)** | **Critical-Path Speedup** | Mined vSize (vB) | Energy (kJ) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `compressed_direct_63_9_4` (`80.09b`) | **4 / 5** (`80%`) | 1 (`360 s`) | `71.99` | `142.13` | `141.48` | `271.1`* | **`552.9`** | `147.2 – 1,112.3` | **`87.8×`** | `1,388` | `55.67` |
| `compressed_direct_maturity_59_9_4` (`80.09b`) | **4 / 5** (`80%`) | 1 (`450 s`) | `202.97` | `268.48` | `262.09` | `293.7`* | **`891.5`** | `190.1 – 1,537.8` | **`177.7×`** | `1,347` | `97.33` |
| `compressed_imm_rec_6a_53_9_4` (`80.13b`, settle/imm-rec/refund) | **4 / 5** (`80%`) | 1 (`540 s`) | `443.99` | `374.76` | `681.26` | `363.3` | **`226.3`** | `178.3 – 266.1` | **`1,068.6×`** | `1,283 – 1,292` | `139.97` |
| `compressed_imm_rec_6a_maturity_75_7_6` (`81.00b`, settle/imm-rec) | **3 / 5** (`60%`) | 2 (`540 s`) | `468.84` | `652.53` | `1,342.45` | `366.4` | **`273.3`** | `223.0 – 663.1` | **`756.7×`** | `1,442` | `183.42` |

*\*Note:* Early jobs in `63/9/4` and `59/9/4` overlapped briefly with Track C's initial CPU MP-SPDZ run (`250–294 M/s` host rate; `445–558 M/s` GPU kernel rate); once Track C finished, sustained host rates rose to `361–379 M/s` (`424–495 M/s` kernel) and post-attestation latency settled at **`178–273 ms`**.
- **Total Track B runtime:** `5,151.19 s` (`85.85 min`, strictly `< 120 min` cap); total trials `1.753T`; peak VRAM **`5,391 MiB`** (`< 12 GiB` cap); total energy `476.39 kJ` (`0.1323 kWh`).
- **Right-censored handling:** All `5` right-censored jobs stopped cleanly at their per-job cap with `oracle_secret_used_during_prep=false`, `witness_assembled_during_prep=false`, and `fence_claimed=false`.

### 3.2 Bounded Target-88 RTX 5080 Throughput Probes (`67.1M` Cands/Config, Model Projections — NOT Full Signing Runs)

| Config (`layout`, `target=88b`) | Measured Host Rate (M/s) | Measured Kernel Rate (M/s) | Projected Mean (hr) | Erlang `p99` 1-Job (hr) | Erlang `p99` 2-Job Serial (hr) | Model `P(ready < 144 blk / 1d)` |
|---|---:|---:|---:|---:|---:|---:|
| `compressed_direct_63_9_4` | `547.0` | `579.6` | `4.99` | `22.96` | `33.10` | `99.12%` |
| `compressed_direct_maturity_59_9_4` | `519.9` | `563.9` | `10.53` | `48.48` | `69.89` | `89.58%` |
| `compressed_imm_rec_6a_53_9_4` | `507.2` | `561.1` | `34.71` | `159.82` | `230.39` | `49.84%` |
| `compressed_imm_rec_6a_maturity_75_7_6` | `510.1` | `564.4` | `68.56` | `315.75` | `455.16` | `29.50%` |

Target-88 remains **infeasible for reactive post-attestation signing** on a single RTX 5080, but for `63/9/4` (`4.99 hr` mean) and `59/9/4` (`10.53 hr` mean) **multi-day pre-event private preparation** becomes operationally viable if prepared days ahead of expiry (`99.1%` / `89.6%` 1-day single-job readiness).

---

## 4. Track C: Emulated WAN PQ-mTLS MPC, `-S` Security Audit & Security Review

### 4.1 Emulated WAN Latency over Genuine OpenSSL `3.6.3` PQ-mTLS 1.3 (`MLKEM768` + `ML-DSA-65` + `TLS_AES_256_GCM_SHA384`)

Using `pq_mtls_proxy_wan.c` (full-duplex non-blocking per-burst delay queue on all 6 directional peer links) on idle CPU with `MP-SPDZ v0.4.4 malicious-ccd-party.x -N 4 -T 1 -c`:

| Program | `-S` | Rounds | Emulated RTT (ms) | MPC Time (s) | Wall Time (s) | PQ-mTLS Wire (MB) | Status |
|---|---:|---:|---:|---:|---:|---:|---|
| `test_sha_ccd` | `40` | `1,753` | `0.0` | `3.15` | `4.29` | `11.55` | PASS |
| `test_sha_ccd` | `40` | `1,753` | `5.0` | `7.58` | `8.30` | `11.55` | PASS |
| `test_sha_ccd` | `40` | `1,753` | `10.0` | `11.21` | `12.02` | `11.55` | PASS |
| `test_sha_ccd` | `40` | `1,753` | `20.0` | `19.99` | `21.05` | `11.57` | PASS |
| `oracle_setup_ccd` | `40` | `15,700` | `0.0` | `27.72` | `28.60` | `97.47` | PASS |
| `oracle_setup_ccd` | `40` | `15,700` | `1.0` | `33.18` | `33.84` | `97.41` | PASS |
| `oracle_setup_ccd` | `40` | `15,700` | `2.0` | `38.99` | `39.64` | `97.37` | PASS |
| **`oracle_setup_ccd`** | **`64`** | **`15,700`** | **`0.0`** | **`23.29`** | **`23.90`** | **`97.41`** | **PASS (`GF(2^64)`)** |
| `oracle_setup_ccd` | `80` | — | `0.0` | — | `1.57` | — | **REJECT (`gf2n_short` max `64`)** |

- **Empirical WAN slope:** `oracle_setup_ccd` scales at **`+5.635 s` per `ms` RTT** (`0.359` effective RTTs/round with full-duplex overlap). Extrapolated 2-outcome DLC setup (off the post-attestation critical path, pre-funding): `1.30 min` at `2 ms` RTT (metro), `2.80 min` at `10 ms`, `10.32 min` at `50 ms` (continental), `19.71 min` at `100 ms` (transatlantic) — note real internet links add jitter/loss/congestion control.
- **Statistical security parameter `-S` finding:** Stock `malicious-ccd-party.x` instantiates `GC::MaliciousCcdSecret<gf2n_short>` (`Machines/malicious-ccd-party.cpp:24`, max 64-bit word). Raising `-S 40` to **`-S 64`** runs cleanly on stock binaries with **zero extra wire traffic** (`97.41 MB`) and lowers the 204-batch cheating union bound from `~2^-32.33` (`1.86e-10`) to **`~2^-56.33` (`1.11e-17`)**. Reaching `-S 80` or `-S 128` requires recompiling `malicious-ccd-party.x` against `gf2n_long` (128-bit).

### 4.2 Disposable `sqlite-explicit-close.patch` Verification & Security Audit Highlights

- **Disposable SQLite patch check:** Applied `patches/sqlite-explicit-close.patch` to a disposable `/tmp` copy of `research/pqsb_01/custody.py` (leaving the repo's `custody.py` 100% untouched, `sha256: c0891d0f...`): all **`41/41`** CPU tests passed in `1.966 s` under `-W error::ResourceWarning` with **zero warnings**.
- **Selected-nonce confidentiality:** Prepared `(nSequence, op_return_salt)` and unsigned templates must stay private inside the preparing party's local `VaultStore` (`0600`) prior to release; leaking them does not disclose PQSB secret preimages (witness assembly is strictly post-claim), but would leak future transaction structure/sighash and enable censorship or fee-sniping.
- **Fee-drift & CPFP:** Freezing the template binds the fee rate at preparation time; post-attestation feerate spikes cannot mutate the prepared transaction without invalidating the GPU nonce (and are forbidden post-claim by the one-disclosure fence). Mitigations: (1) recipient **CPFP** on the settlement/recovery/refund output under Core `v31.1` package relay, (2) future 0-sat **P2A** ephemeral anchor (`+11 vB`), or (3) pre-preparing a small private fee-tier ladder before `claim()` (at linear prep cost).
- **Hash-preimage vs DLP oracle:** Pure SHA-256 commitments (`OP_SHA256 <H_out> OP_EQUALVERIFY`) + `SLH-DSA-SHA2-128s` + PQ-mTLS 1.3 eliminate secp256k1/Schnorr DLP assumptions; per-contract fresh MPC secrets avoid multi-target preimage collapse.

---

## 5. Formal Verification Scope (`formal/PreparedSettlement.lean`, Lean `4.19.0`)

Compiled cleanly with `lean 4.19.0` (`receipts/lean_proof_check.txt`, **8/8 theorems, zero `sorryAx`, zero warnings**):
1. `prepare_both_does_not_claim_or_expose` — private readiness never claims fence or exposes witness.
2. `claim_precedes_witness_assembly` — witness assembly occurs only after durable claim.
3. `frozen_template_binds_plan` — finalized transaction binds to the frozen template digest.
4. `owner_shared_fence_excludes_other_branch` — claiming `immediate_recovery` permanently blocks `refund` on the shared owner fence (and vice versa).
5. `crash_before_claim_preserves_refund_liveness` — Crash 1 leaves refund executable.
6. `crash_after_claim_before_cache_burns_closed` — Crash 2 burns fail-closed (`0` second witness).
7. `crash_after_cache_before_seal_resumes_identical_replay` — Crash 3 resumes exact cached artifact with `0` re-assembly.
8. `policy_rejection_preserves_exact_cached_retry` — local policy rejection before broadcast preserves identical-byte retry.

**Scope boundary:** These theorems prove **conditional local state-machine invariants** assuming atomic SQLite transactions and honest caller binding; they do **not** prove Espresso PQSB cryptographic unforgeability, MP-SPDZ MPC soundness, or Bitcoin consensus liveness.

---

## 6. Open Blockers Before Any Production Custody Consideration

1. **80-bit classical PQSB ceiling:** `80`-bit configurations are research-grade; moving to `88–96+` bits requires multi-hour/multi-day pre-event GPU preparation (`4.99–68.56 hr` mean at 88b on one RTX 5080) or multi-GPU clusters.
2. **`core_bridge.observe_core` post-reorg mempool reinsertion:** Add `getmempoolentry(artifact_txid)` check for `SEALED` artifacts in a future `core_bridge.py` update.
3. **MP-SPDZ WAN round complexity & `gf2n_long`:** `15,700` rounds project `~10–20 min` per 2-outcome setup at `50–100 ms` WAN RTT; adopt `-S 64` immediately and compile a `gf2n_long` binary for `-S 128` alongside round-reduced/batched SHA-256 preprocessing.
4. **Fee-drift resilience:** Validate CPFP / P2A package-relay bumping under Core `v31.1` TRUC/1p1c rules on regtest.
5. **Production custody remains explicitly disabled** (`production_custody_enabled: false`).
