# PQ-DLC-07 Report: Distributed Threshold Oracle Security, Native RTX 5080 80-Bit Signing, and Independent Frontier/Security Review

- **Repository / Base:** `patrickdugan/SatsHedgeZero`, child branch `research/pq-dlc-07-distributed-oracle-audit-exec` from `0ae24563984a9a15f6b6976602a4bd74a7525493` (on top of `PQ-DLC-06` @ `533a6f366cd1411482f98a708746833f4c3d2371`). All prior `PQ-DLC-01..06` experiments are preserved completely untouched.
- **Pinned Upstreams & Toolchains:**
  - `EspressoSystems/PQSB` @ `944bc932151ea61bfd4774b6855a36a2b96b62bb` + `PQ-GPU-04` @ `c33a3b72fcd3b456869614fb1b4b116dd84e793f`
  - `MP-SPDZ v0.4.4` (`mp-spdz-0.4.4.tar.xz` SHA-256 `73d6473526101b4433999fc4f7521fdfdc53ddf018e5f64480518d6293f62760`, `malicious-ccd-party.x` SHA-256 `8d421a13514c03f8e4a8b5d1eb906dbacca4c768a5c135b8fc983ca5b33ed95a`) + Bristol-Fashion circuits @ `1603ed6aa12348c2ef15ed8395b9b96e4c558b7f`
  - `OpenSSL 3.6.3 9 Jun 2026` (`MLKEM768`, `ML-DSA-65`, `SLH-DSA-SHA2-128s`, SHA-256 `61ec3dc7cbc1a33d7518e2bce0b4742275275371a881004586f7cb07ec7534dd`)
  - Stock Bitcoin Core `/Satoshi:31.1.0/` (`regtest`, `networkactive=false`, `0` peers) + `libbitcoinconsensus` (`qsb_verify`)
  - Local GPU: `NVIDIA GeForce RTX 5080 Laptop GPU` (`sm_120`, `CUDA 12.8`, `16,303 MiB` total, strictly `<= 12 GiB` VRAM cap)
  - Formal proofs: `leanprover/lean4:v4.19.0` (`10/10` theorems verified, zero `sorryAx`, zero warnings — algebraic/state-machine invariants only)
- **Resource & Custody Audit:** Track A CPU/distributed MPC = **`93.26 s`** (`1.55 min`); Track C frontier/review = **`~20 s`**; Track B RTX 5080 GPU = **`85.52 min`** (`5,131.4 s <= 7,200 s` cap, `533.8 kJ` / `0.148 kWh` integrated GPU energy); **`\$0.00`** cloud spend; ordinary **`SIGHASH_ALL`** only; **production custody remains disabled**.

---

## 1. Track A: PQ-DLC-06 Simulator Audit & Real 4-Process Distributed Oracle Execution

### 1.1 Source Audit of PQ-DLC-06 (`threshold_oracle.py`) — Classified `SIMULATED_TRUSTED_PREPROCESSING`
Source review and functional reproduction confirmed all five audit defects in `research/pq_dlc_06/threshold_oracle.py`:
1. **`A-01` (Critical for distributed claim):** `Authenticated4PartyBoolMpc` stores all `delta_shares` and global `delta` in one process, samples full Beaver triples centrally, and reauthenticates shifts/rotations/ANDs using global `delta`. Its reported `1.47 s` excluded preprocessing and distributed communication. Retained strictly as a circuit-correctness oracle (`SIMULATED_TRUSTED_PREPROCESSING`).
2. **`A-02` (Critical for distributed claim):** `_run_outcome_setup` holds all dealer polynomials, evaluations, and final shares centrally; checking a sum of syndromes alone does not prove individual dealer consistency in a distributed protocol.
3. **`A-03` (High):** `release_share` stored decisions in a volatile in-memory `_decided` list without crash/restart durability or concurrency locking.
4. **`A-04` (High — Empirically Reproduced!):** `verify_and_reconstruct` recorded `x_pt` in `seen_x` *before* validating `C_j`; submitting an unauthenticated corrupt share for `x=1` before Party 0's valid share permanently poisoned Party 0's slot and caused reconstruction failure.
5. **`A-05` (Model precision):** Publishing `C_j = SHA256(...)` shifts pre-release share secrecy from pure information-theoretic Shamir 2-privacy to computational SHA-256 hiding/preimage resistance; setup active security (`t=1` of 4) and release threshold (`3` of 4) are distinct adversary models.

### 1.2 Real 4-Process Malicious-Secure Distributed Setup (`MP-SPDZ v0.4.4 malicious-ccd-party.x` over OpenSSL `3.6.3` PQ-mTLS 1.3)
To eliminate centralized triples and elliptic-curve OT without inventing a custom channel protocol, PQ-DLC-07 evaluates **`MP-SPDZ v0.4.4 malicious-ccd-party.x -N 4 -T 1 -S 40 -c`** (published malicious-secure honest-majority binary Shamir/CCD MPC over `GF(2^40)` with Beaver-triple sacrifice and communication-checked openings; **zero OT, zero elliptic curves, zero centralized triples**) across **four isolated OS processes** (`distributed_oracle_party.py`), with every inter-party socket wrapped inside **reviewed OpenSSL `3.6.3` RFC 8446 mutual-authenticated TLS 1.3** (`pq_mtls_proxy.c`: `TLS_AES_256_GCM_SHA384` + NIST FIPS 203 **`MLKEM768`** + NIST FIPS 204 **`ML-DSA-65`** mutual peer certificates verifying `CN=P{j}`).

Inside ONE joint malicious-secure `t = 1` circuit (`oracle_setup_ccd.mpc`, `203,157` bit triples, `14,470` VM rounds):
- Each isolated party `k ∈ {0..3}` inputs ONLY its private `(a_{k,0}, a_{k,1}, a_{k,2}, m_k)` and public `ctx_hash` (binding `version, event_id, epoch, outcome, maturity, expiry, oracle_ids`), wiping its ephemeral input file immediately after setup.
- Jointly computes `S = ⊕_k a_{k,0}` (never opened), public **`H = SHA256(S)`**, **exact linear `GF(2^8)^32` degree-1 → degree-2 Shamir release conversion** (`0` AND gates!), public **`C_j = SHA256(ctx_hash || j || share_{j+1})`**, and **OTP-masked private outputs `masked_j = share_{j+1} ⊕ m_j`** (information-theoretically zero-leakage to peers and coordinator; each party locally unmasks `share_{j+1}` and verifies `C_j`).

| Metric (Isolated 4-Process Execution, `receipts/track_a_distributed_oracle.json`) | Event 1 — Outcome A | Event 1 — Outcome B | PQ-DLC-06 Simulator (`SIMULATED_TRUSTED_PREPROCESSING`) |
| :--- | ---: | ---: | ---: |
| **Execution Class** | Real 4-process `malicious-ccd` + PQ-mTLS 1.3 | Real 4-process `malicious-ccd` + PQ-mTLS 1.3 | Single-process centralized simulator |
| **Wall Time (End-to-End per Outcome)** | **`11.824 s`** | **`11.041 s`** | `2.047 s` (no network/prep/C_j) |
| **MP-SPDZ Distributed Preprocessing** | `1.173 s` (`16.35 MB` P0, `1,229` rounds) | `1.120 s` (`16.35 MB` P0, `1,229` rounds) | Simulated centrally (`0` comm) |
| **MP-SPDZ Online Evaluation (`203,157` triples)** | `10.164 s` (`6.57 MB` P0, `14,471` rounds) | `9.520 s` (`6.57 MB` P0, `14,471` rounds) | `6,192` word-ANDs (centralized MACs) |
| **MP-SPDZ Global Data Sent (All 4 Parties)** | **`85.16 MB`** | **`85.16 MB`** | `0 MB` |
| **PQ-mTLS 1.3 Wire Bytes (`MLKEM768` + `ML-DSA-65`)** | **`97.56 MB`** (`1.047×` overhead, `30` conns, `0.231 s` HS) | **`97.56 MB`** (`1.047×` overhead, `30` conns, `0.217 s` HS) | None |
| **Coordinator Saw Any Private Secret?** | **No** (public `H, C_j` only) | **No** (public `H, C_j` only) | Yes (single process held all secrets) |
| **`SLH-DSA-SHA2-128s` Transcript Auth (`7,856 B`)** | `0.244 s` mean sign / `0.029 s` verify 4 peers | Included in joint `(H_A, H_B, C_A, C_B)` transcript | Tested separately |

**All Track A Fault & Operational Gates Passed (`93.26 s` total):**
- **All 4 three-subsets (`{0,1,2}`, `{0,1,3}`, `{0,2,3}`, `{1,2,3}`)** reconstructed the exact unique `S_A` matching MPC `H_A`.
- **Withheld shares:** 1 offline succeeded; 2 offline rejected cleanly (`INSUFFICIENT_VALID_SHARES`).
- **Slot-poisoning defense (`A-04` fixed):** Forged P0 submission submitted FIRST was rejected (`invalid_slh_dsa_signature`) *without* poisoning P0's slot; honest P0+P1+P2 reconstructed exact `S_A` with `0` false equivocation accusations.
- **Durable SQLite WAL+FULL + concurrency + `SIGKILL` restart (`75.6 ms`):** 8-thread concurrent `A` vs `B` race yielded `1 RELEASED_NEW (A)`, `3 RELEASED_IDEMPOTENT_REPLAY`, `4 EQUIVOCATION_BLOCKED`; after `SIGKILL` and process restart, replay matched exact `SLH-DSA` signature and opposing outcome remained blocked. Cross-event replay from Event 1 to Event 2 rejected `3/3`.
- **Pre-funding aborts:** Active MPC `ctx_hash` mismatch localized culprit `[3]` and aborted; tampered `H_A` transcript aborted pre-funding and refused release (`REJECTED_UNVERIFIED_TRANSCRIPT`); rogue `ML-DSA-65` client cert rejected by OpenSSL `3.6.3` PQ-mTLS 1.3 server.

*Explicit Adversary & Channel Scope:* Setup security is **static active `t <= 1` of 4** with abort (NOT `t = 2` active corruption security; NO guaranteed output delivery without broadcast). Loopback PQ-mTLS 1.3 proves real cryptographic framing and wire volume (`97.56 MB` / `14,471` online rounds), NOT wide-area WAN latency (`14,471` sequential rounds at `20 ms` WAN RTT would add `~289 s` unless batched/constant-round garbled/BMR MPC is used!). Direct 4-hash independent oracle gate (`PQ-DLC-05`) remains retained as a setup-free baseline.

---

## 2. Track B: Native Local RTX 5080 (`sm_120`) Full 80-Bit Signing & Core `v31.1.0` Regtest

### 2.1 Pre-Benchmark Parity & Paired Transport Comparison
- **Stage B1 (All 4 compiled target-80 scripts from Track C regenerated receipt):** Independent opcode parsing (`<= 201` ops, `<= 3,600 B`, `CODESEPARATOR` offsets skipping `0xab` pushdata), BIP143 cross-check (`split_model.py` + `qsb2`), and **4-way positive & negative CPU/GPU parity** (`Python` == `nonce_search_cpu` == `nonce_search_sm120` == `persistent_nonce_sm120` == `persistent_seeded_nonce_sm120`) passed `100%` (`55, 45, 9, 1062` positive hits matched bit-for-bit across all engines!).
- **Stage B2 (Paired fixed-work transport on `63/9/4`, 5 windows × `2,097,152` candidates, identical OS buffers):**
  - Fresh-process `nonce_search_sm120` (PQSB-01): **`1.91 M/s`** with RNG (`2.62 M/s` host only)
  - Host-piped persistent `persistent_nonce_sm120` (PQ-GPU-04): **`4.74 M/s`** with RNG (`11.18 M/s` host only — **`4.84×`** speedup over fresh process, revealing a severe host `os.urandom` + stdin pipe + PCIe bottleneck for 32-byte nonces!)
  - On-device OS-seeded `persistent_seeded_nonce_sm120` (PQ-DLC-07, calling unchanged `nonce_search.cu` candidate primitives on `nonce[at] = SHA256(os_seed_32B || le64(batch_id) || le64(at))`): **`250.51 M/s`** at 2M batch (**`52.88×`** end-to-end speedup over host-piped persistent) and **`385.8–440.3 M/s`** sustained at 4M batch!

### 2.2 Live Full-Parameter 80-Bit RTX 5080 Signing Results (`85.52 min`, `16/20` Solved & Mined in Core `v31.1.0`)
Every attempt used a fresh synthetic commitment pool (`1` disclosure per pool, `0` multi-disclosure), fixed locktime & immutable outputs, ordinary `SIGHASH_ALL`, and explicit 256-bit `OP_RETURN` nonces. Every solved transaction passed `libbitcoinconsensus`, stock Bitcoin Core `/Satoshi:31.1.0/` standard relay & confirmation, local `VaultStore` + `IndependentFence` blocking second-witness/unilateral-RBF attempts, and exact-byte `invalidateblock` + `generateblock` reorg replay.

| Target-80 Config (`n/h/c`, exact `D`, `cutoff`) | Ops / B / vSize | Solved / Total (Censored) | Measured RTX 5080 Rate | Empirical `p50` (Caveated) | Censored MLE Mean vs Model Mean | Total Energy (`J`) | IID `P(<=10m)` / `P(<=1h)` |
| :--- | :--- | :---: | ---: | ---: | ---: | ---: | :---: |
| **`compressed_direct_63_9_4`** (`[56,59*8]`, `120`, `80.09b`) | `201` / `3,042 B` / **`1,388 vB`** (`1,379` ref) | **`5 / 5`** (`0` cens.) | **`440.3 M/s`** | `28.98 s` (`n=5`, uncensored) | **`82.67 s`** vs `87.10 s` | `44,590 J` | `99.9%` / `100%` |
| **`compressed_direct_maturity_59_9_4`** (`[56,59*8]`, `120`, `80.09b`) | `201` / `2,876 B` / **`1,347 vB`** | **`5 / 5`** (`0` cens.) | **`385.8 M/s`** | `209.02 s` (`n=5`, uncensored) | **`193.59 s`** vs `199.54 s` | `103,956 J` | `95.1%` / `100%` |
| **`compressed_imm_rec_6a_53_9_4`** (`[56,59*8]`, `120`, `80.09b`) | `201` / `2,655 B` / **`1,292 vB`** | **`3 / 5`** (`2` @ `540 s`) | **`391.7 M/s`** | `498.95 s` (`n=5`, `2` cens.) | **`670.10 s`** vs `631.93 s` | `211,115 J` | `61.3%` / `99.7%` |
| **`compressed_imm_rec_6a_maturity_75_7_6`** (`[56,58,59*5]`, `1`, `81.00b`) | `196` / `3,572 B` / **`1,442 vB`** | **`3 / 5`** (`2` @ `600 s`) | **`435.9 M/s`** | `220.46 s` (`n=5`, `2` cens.) | **`560.71 s`** vs `1,128.27 s` | `174,135 J` | `41.2%` / `95.9%` |

- **Live Core `v31.1.0` Special Policy/Consensus Gates Passed (`stage_b4_special_checks`):**
  - Pre-maturity `non-final` rejection confirmed on both `59/9/4` (`h=124 < mat=127`) and `75/7/6` (`h=161 < mat=164`).
  - Pre-expiry `wtxid` Branch-3 witness swap confirmed **BLOCKED** by `libbitcoinconsensus` (`swapped_branch3_consensus_ok = false`) for **BOTH** non-maturity `53/9/4` (`nLockTime = 0 < expiry = 163`) AND maturity-gated `75/7/6` (`nLockTime = 164 = maturity < expiry = 172`, nonfinal `sequence = 0xFFFFFFFE`)!
  - Note: Measured RTX 5080 sustained `OP_RETURN` rate (`386–440 M/s`) is **`~3.0–3.5×` slower** than PQ-DLC-06's borrowed `1.335 G/s` locktime-only rate — proving why borrowed locktime rates MUST NEVER be substituted for fixed-locktime 256-bit `OP_RETURN` workloads.

### 2.3 Bounded 88-Bit & 96-Bit Fixed-Work RTX 5080 Probes (128-Bit Strictly Model-Only)
Measured on compiled 88b/96b scripts (`33.55M` candidates per config, cold short-burst rate `~185–194 M/s` host / `605–671 M/s` kernel; sustained 4M rate `~390–440 M/s` would halve wall times):
- **88 classical bits (`~185–194 M/s` probe rate):** `63/9/4` = **`14.74 hr`** (`0.61 d`), `59/9/4` = **`28.40 hr`** (`1.18 d`), `53/9/4` = **`91.86 hr`** (`3.83 d`), `75/7/6` = **`180.27 hr`** (`7.51 d`).
- **96 classical bits (`~186–192 M/s` probe rate):** `63/9/4` = **`154.5 d`**, `59/9/4` = **`310.7 d`**, `53/9/4` = **`1,008.7 d`**, `75/7/6` = **`1,941.9 d`**.
- **128 classical bits:** Kept strictly model-only (`finite_model_work_confirmed = true`; exceeds 30-day single-GPU search budget in searched front-cosig layouts — NOT a universal 201-op P2WSH impossibility theorem).

---

## 3. Track C: Corrected Frontier, Independent Security Review & Measured Deadline Budgets

1. **Frontier Corrections from PQ-DLC-06:**
   - Fixed `report.md`'s Design 6A `80b` RTX 5090 projection typo: `2^37.84 / 4.05e9 = 60.75 s` (exact unrounded `20,000`-sample MC `trials_emp / 4.05e9 = 61.12 s` with `f = 0.8764`, 95% CI `[0.8695, 0.8829]`), NOT `45.5 s`.
   - Replaced `COMPUTATIONALLY_INFEASIBLE_IN_201OP_SEGWIT` with `EXCEEDS_30D_SINGLE_GPU_BUDGET_IN_SEARCHED_LAYOUTS`, explicitly separating budget limits on searched layouts from mathematical impossibility.
2. **Classical vs Multi-Target vs Quantum Query Complexity (Never Equate 80 Classical Bits with 80 Quantum Bits):**
   - **ECDSA front-cosig:** `0` quantum bits (broken by Shor's algorithm in polynomial quantum time). Post-quantum security relies exclusively on the PQSB one-disclosure predicate + 256-bit SHA-256 oracle preimage (`128` Grover query-exponent bits).
   - **Target-80 PQSB (`80.09b` single-target classical):** Drops to `70.13b` (`M = 10^3` simultaneous vaults) and `60.16b` (`M = 10^6`) under classical multi-target union bounds. Generic Grover query exponent is **`40.05` bits** (single target) and **`35.06` bits** (`M = 10^3`) — **BEFORE** multiplying by reversible double-SHA256 + secp256k1 modular-inversion circuit depth and Zalka's `sqrt(parallelism)` MAXDEPTH penalty.
3. **Measured RTX 5080 Combined Settle + Immediate Recovery Latency & Refund Deadline Budget (`receipts/track_c_frontier_and_review.json`):**
   - `63/9/4` (1 sig): mean `87.1 s` (95% CI `[86.6, 87.6] s`), IID `p95 = 260.9 s`, `p99 = 401.1 s` → min refund margin `>= 7` blocks (`~4,001 s` incl. 6-block conf buffer).
   - `59/9/4` (1 sig): mean `199.5 s`, `p95 = 597.8 s`, `p99 = 918.9 s` → min refund margin `>= 8` blocks (`~4,519 s`).
   - `53/9/4` (2 sequential sigs on 1 RTX 5080: settle + immediate recovery): mean **`1,263.9 s` (`21.1 min`)**, IID `p95 = 2,997.8 s` (`50.0 min`), `p99 = 4,195.0 s` (`69.9 min`) → min refund margin `>= 13` blocks (`~2.17 hr`; halved with 2 parallel GPUs).
   - `75/7/6` (2 sequential sigs on 1 RTX 5080): mean **`2,256.5 s` (`37.6 min`)**, IID `p95 = 5,352.4 s` (`89.2 min`), `p99 = 7,489.8 s` (`124.8 min`) → min refund margin `>= 19` blocks (`~3.08 hr`).
4. **Lean `4.19.0` Algebraic & State-Machine Invariants (`formal/DistributedOracleAudit.lean`):** `10/10` theorems verified with zero `sorryAx`, zero warnings (`t=1` vs `t=2` honest-majority thresholds, `F_5` degree-1→degree-2 linear conversion, OTP zero-leakage & unmasking, slot-poisoning prevention, durable crash/restart anti-equivocation, maturity vs `nLockTime=0` CLTV soundness, and single-fence no-RBF invariant). Explicitly scoped as algebraic/state-machine checks ONLY — **not** computational crypto or liveness proofs.

---

## 4. Open Blockers Before Any Production Custody Consideration
1. **WAN Round-Trip Latency in `malicious-ccd-party.x`:** Evaluating 9 SHA-256 blocks via interactive binary Beaver triples required `14,471` online rounds (`10.2 s` on loopback, but `~289 s` at `20 ms` WAN RTT). Production WAN deployments should benchmark constant-round malicious garbled/BMR honest-majority MPC (`mal-shamir-bmr-party.x`) or batched/pipelined SHA-256 circuits over real WAN links.
2. **Active Malicious Setup Threshold (`t = 1` vs `t = 2`):** Honest-majority `malicious-ccd-party.x` tolerates at most `t = 1` active corruption during setup (security with abort; no guaranteed output delivery without broadcast). Dishonest-majority setup (`t = 2` or `t = 3`) requires genuine post-quantum OT/LWE preprocessing (e.g., ML-KEM/LWE-based TinyOT/MASCOT — note MP-SPDZ's built-in `tinier-party.x` uses classical EC SimplestOT, NOT PQ OT!).
3. **Formal Cryptographic Protocol Proof & Quantum Security Margin:** Target-80 layouts (`~40` Grover query-exponent bits before circuit-depth factors) do NOT provide 80 quantum bits; production custody requires an independent reviewed UC/game-based cryptographic proof (covering multi-branch composition under a quantum/DLP oracle, SHA-256 `C_j` hiding, and one-disclosure fence isolation) plus hardware-backed external monotonic fencing outside the host rollback domain.
4. **88/96-Bit Signing Latency & Hardware Requirements:** Full 88-bit `53/9/4` immediate recovery projects to `~3.8 d` on a single RTX 5080 Laptop GPU (`~1.8 d` at sustained 4M rate), requiring multi-GPU / desktop Blackwell clusters or lifting the 201-op SegWit v0 limit for higher classical/quantum margins.
