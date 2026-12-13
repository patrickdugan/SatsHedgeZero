# SHZ-AUCTION-03: Blocker-Resolution Report

**Campaign**: `SHZ-AUCTION-03` (Follow-on to `SHZ-AUCTION-02`, branch `research/shz-auction-02`)  
**Parent Commits**:
- `SatsHedgeZero`: `296059f6883e2eda6408d3b4cc240c44c1c18f21`
- `zk-rusto-no-bitcoino`: `75df3082e6e5bac9cb0a217c3de591cf2aa55bc9`
- `BitVMArena`: `c98d6ee5fd0b789404e2e8e3f34fbaa21086f971`

**Hardware & Scheduler**: Local RTX 5080 Laptop GPU (WSL2), `<= 6,144 MiB` host RSS cap, `<= 12,288 MiB` VRAM cap (`3,072 MiB` active cap while co-scheduled via `vramorama`), zero paid cloud, zero CUDA linkage on pure-CPU cold verifier (`ldd` verified).  
**Safety Flags**: `production_ready = false`, `full_epoch_funded_verdict_binding = false`, `sampled_leaf_garbled_label_binding_verified_on_regtest = true`, `equivalent_to_shz_v2_600b_transcript = false`.

---

## Executive Blocker-Resolution Matrix (Before vs After)

| Blocker | SHZ-AUCTION-02 Baseline | SHZ-AUCTION-03 Resolved Result (Measured) | Honest Remaining Scope |
|---|---|---|---|
| **1. External BIP-340 / FROST & Oracle Auth** | All BIP-340/FROST & oracle signatures external to R1CS | **Real wrap-free KoalaBear R1CS BIP-340 verifier (`bip340_r1cs.rs`)** passing official BIP-340 CSV vectors 0–3 bit-exact + rejecting 8/8 adversarial forgeries (`|e_k| <= 0.4197 * P_koala`). Cold-verified RTX 5080 GPU proofs for: standalone single (`391k` cons, `6.82s`, `3.75 GiB`), dual Oracle+FROST (`782k` cons, `10.87s`, `5.71 GiB`), and combined **`V6P2SortedBtcBip340` (`M=64` clearing + BOTH real BIP-340 Oracle & FROST signatures in ONE proof: `994k` cons, `13.66s`, `5.79 GiB` RSS)**. Unpinned dynamic-pubkey cost quantified (`2.36M` cons, native R1CS satisfied, `6,186 MiB` RSS boundary). | Per-order unpinned participant BIP-340 sigs (`2M` legs × `2.36M` cons) remain external under 6 GiB RSS. |
| **2. Recursion Memory Ceiling** | `K=4` probe (`34k` cons); full 1-child `r2p24` recursion `7.86M` cons (`2^23`) | **16× larger 3-way balanced `RecProbe v2` (`K=64` openings, `490k` cons, `vdom=2^21`) proved on RTX 5080 in `6.97s` at `3.83 GiB` RSS** (`K=128` boundary preserved at `6,244 MiB`). Profile sensitivity quantifies `3×` compression (`7.86M -> ~2.7M` cons, `2^23 -> 2^22`) at rate-6 (`r6p24`). | Full 1-child transparent WHIR verification (`2^22`) still requires `~12–14 GiB` RAM (or `23.4 GiB` for M14 Groth16 wrapper); honestly kept `full_1child_transparent_whir_fits_6gib_rss = false`. |
| **3. Large-Batch RSS & Complete-Epoch BitVM3 Setup** | `M=128` max (`M=256` breached RSS); `12.5 fills/s`; `88.17 TiB` (`1,024` fills) / `705.32 TiB` (`8,192` fills); `UniqueDecoding` `152.34 TiB` | **`V5P2SortedBtcShaV3` 3-way `(A,B,C)` `nnz` balancing cuts `max_nnz` by `43.7%`**, halving SPARK `value_domain_size` at `M=256` (`2^22 -> 2^21`, `1,837,812`) and `M=512` (`2^23 -> 2^22`, `3,214,207`). Unlocks **`M=256 r2p24` (`7.58s` = `33.76 fills/s`, `3.84 GiB` RSS)**, **`M=256 r3p24_unique` (`14.77s`, `5.33 GiB` RSS)**, **`M=512 r1p16` (`14.73s`, `5.92 GiB` RSS)**, and TWO complete `1,024`-fill state-chained epochs: **`4×256` (`3/3` links, `23.07 fills/s`)** and **`2×512` (`1/1` link, `23.73s` total = `43.15 fills/s`, `3.45×` SHZ-02!)**. Complete-epoch BitVM3 setup **halved to `44.73 TiB` (`1,024` fills) / `357.87 TiB` (`8,192` fills)**; zero-conjecture `UniqueDecoding` cut **`2.20×` (`152.34 -> 69.33 TiB`)**. | Sub-10 TiB epoch setup requires single outer recursive SNARK proof (Blocker 2). |
| **4. Stock Bitcoin Core & Synthetic Dispute Preimages** | Regtest Taproot hashlocks used synthetic dummy SHA-256 preimages (`funded_verdict_binding: false`) | **LIVE cryptographic wire-label disputes on stock Bitcoin Core `/Satoshi:31.1.0/` regtest (`synthetic_dummy_preimages_used: false`)!** Extracted ACTUAL 16-byte `reject_label` and `(eq_label_0, eq_label_1)` (verified `XOR(eq_0, eq_1) == XOR(accept, reject) == Delta`) from `garbled-snark-verifier` over a real `370.6 MB` ZOO-03 bound `W=64` circuit of our RTX 5080-proved `V6P2SortedBtcBip340` proof. Confirmed honest settle, real reject-label slash (`txid 2c726a662c0e4cca...`), real equivocation slash (`txid 554b4eafa0c68eb6...`), and `4/4` negative controls rejected. | Stock Bitcoin Core lacks native WHIR verification; binding is verified on 1 sampled `W=64` leaf, not funded across all `~130k` N-of-N pre-signed epoch leaves (`full_epoch_funded_verdict_binding: false`). |
| **5. Canonical `LNMJNL01` Equivalence Separation** | No formal equivalence audit or canonical `LNMJNL01` header linkage | **Formal equivalence audit across all 8/8 `WHIR-GPU-ZOO-01` synthetic families (`F01..F08`)** verifying bit-exact `276B LNMJNL01` headers & `600B` row conservation + **`V5LnmJournalBridge`** ingesting & verifying `276B LNMJNL01` magic, `epoch`, `row_count`, `(coll, pay, fee)`, and `SHA256(journal_276b)` directly in-circuit (`M=128 r2p24`: `7.15s`, `3.79 GiB` RSS; `r3p24_unique`: `8.19s`, `5.26 GiB` RSS; only `+0.15%` Trace-VM V2 step overhead!). | Legacy `600B` per-row SHA-256 chain & per-row funding outpoint nullifiers are intentionally replaced by Poseidon2 account-delta tree (`equivalent_to_shz_v2_600b_transcript` remains `false`). |

---

## Measured RTX 5080 GPU Proving & Isolated Pure-CPU Cold Verification Summary

Total runs executed under `vramorama`: **36** (**20** cold-verified PASS under `<= 6 GiB` RSS, **16** preserved boundary/VRAM-cap/profile-mismatch receipts).

| Run | Relation / Variant | Profile | Fills | Prove (s) | Cold Ver (s) | Proof (B) | Peak RSS (MiB) | Peak VRAM (MiB) | Status |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| `v5v3_m128_r2p24` | `experimental/shz-auction-ledger-p2-btc/v3` | `r2_f6_4_p24` | 128 | 6.50 | 0.020 | 711,692 | 3708 | 1158.9 | PASS |
| `v5v3_m128_r3p24_unique` | `experimental/shz-auction-ledger-p2-btc/v3` | `r3_f6_4_p24_unique` | 128 | 7.84 | 0.033 | 1,174,396 | 5180 | 2314.9 | PASS |
| `v5v3_m256_r2p24` | `experimental/shz-auction-ledger-p2-btc/v3` | `r2_f6_4_p24` | 256 | 7.58 | 0.032 | 721,016 | 3843 | 1158.9 | PASS |
| `v5v3_m256_r2p24_unique` | `experimental/shz-auction-ledger-p2-btc/v3` | `r2_f6_4_p24_unique` | 256 | 9.58 | 0.033 | 1,244,584 | 3850 | 1158.9 | PASS |
| `v5v3_m512_r1p16` | `experimental/shz-auction-ledger-p2-btc/v3` | `r1_f6_4_p16` | 512 | 14.73 | 0.037 | 1,389,524 | 5919 | 1093.8 | PASS |
| `bip340_single_r2p24` | `experimental/shz-bip340-single/v1` | `r2_f6_4_p24` | - | 6.82 | 0.025 | 713,088 | 3749 | 1158.9 | PASS |
| `v5_lnmjnl01_bridge_m128_r2p24` | `experimental/shz-auction-ledger-lnmjnl01-bridge/v3` | `r2_f6_4_p24` | 128 | 7.15 | 0.021 | 711,080 | 3791 | 1158.9 | PASS |
| `recprobe_v2_q32_r2p24` | `experimental/shz-whir-recursive-probe/v2` | `r2_f6_4_p24` | - | 6.71 | 0.021 | 713,504 | 3706 | 1158.9 | PASS |
| `recprobe_v2_q64_r2p24` | `experimental/shz-whir-recursive-probe/v2` | `r2_f6_4_p24` | - | 6.97 | 0.021 | 719,564 | 3826 | 1158.9 | PASS |
| `bip340_oracle_frost_r1p16` | `experimental/shz-bip340-oracle-frost-auth/v1` | `r1_f6_4_p16` | - | 10.87 | 0.029 | 1,380,032 | 5713 | 1093.8 | PASS |
| `v6_bip340_m32_r1p16` | `experimental/shz-auction-ledger-p2-btc-bip340/v3` | `r1_f6_4_p16` | 32 | 13.59 | 0.030 | 1,375,884 | 5771 | 1093.8 | PASS |
| `v6_bip340_m64_r1p16` | `experimental/shz-auction-ledger-p2-btc-bip340/v3` | `r1_f6_4_p16` | 64 | 13.66 | 0.031 | 1,377,868 | 5789 | 1093.8 | PASS |
| `v5v3_m256_r3p24_unique` | `experimental/shz-auction-ledger-p2-btc/v3` | `r3_f6_4_p24_unique` | 256 | 14.77 | 0.030 | 1,188,488 | 5332 | 2314.9 | PASS |
| `v5_lnmjnl01_bridge_m128_r3p24_unique` | `experimental/shz-auction-ledger-lnmjnl01-bridge/v3` | `r3_f6_4_p24_unique` | 128 | 8.19 | 0.030 | 1,172,856 | 5261 | 2314.9 | PASS |
| `epoch1024_2x512_r1p16_s0` | `experimental/shz-auction-ledger-p2-btc/v3` | `r1_f6_4_p16` | 512 | 12.39 | 0.030 | 1,387,508 | 5932 | 1093.8 | PASS |
| `epoch1024_2x512_r1p16_s1` | `experimental/shz-auction-ledger-p2-btc/v3` | `r1_f6_4_p16` | 512 | 11.34 | 0.031 | 1,389,076 | 5923 | 1093.8 | PASS |
| `epoch1024_4x256_r1p16_s0` | `experimental/shz-auction-ledger-p2-btc/v3` | `r1_f6_4_p16` | 256 | 10.38 | 0.037 | 1,378,220 | 5647 | 1093.8 | PASS |
| `epoch1024_4x256_r1p16_s1` | `experimental/shz-auction-ledger-p2-btc/v3` | `r1_f6_4_p16` | 256 | 11.01 | 0.032 | 1,381,196 | 5649 | 1093.8 | PASS |
| `epoch1024_4x256_r1p16_s2` | `experimental/shz-auction-ledger-p2-btc/v3` | `r1_f6_4_p16` | 256 | 10.98 | 0.034 | 1,378,668 | 5661 | 1093.8 | PASS |
| `epoch1024_4x256_r1p16_s3` | `experimental/shz-auction-ledger-p2-btc/v3` | `r1_f6_4_p16` | 256 | 12.02 | 0.039 | 1,375,596 | 5658 | 1093.8 | PASS |

### Preserved Boundary & Negative-Control Receipts

| Run | Status | Peak RSS (MiB) | Note |
|---|---|---:|---|
| `v5v3_m128_r3p24` | `failed` | 5180 | Rate-3 JohnsonBound GPU-vs-CPU TranscriptMismatch (Rate-3 UniqueDecoding passed cleanly) |
| `v5v3_m128_r4p26` | `vram_cap_breached` | 3263 | Exceeded co-scheduled 3,072 MiB VRAM cap (fail-closed, zero CPU fallback) |
| `v5v3_m128_r6p24` | `rss_cap_breached` | 6196 | Exceeded 6,144 MiB host RSS cap |
| `v5v3_m256_r3p24` | `failed` | 5332 | Rate-3 JohnsonBound GPU-vs-CPU TranscriptMismatch (Rate-3 UniqueDecoding passed cleanly) |
| `v5v3_m512_r2p24` | `rss_cap_breached` | 6160 | Exceeded 6,144 MiB host RSS cap |
| `bip340_single_r3p24` | `failed` | 5221 | Rate-3 JohnsonBound GPU-vs-CPU TranscriptMismatch (Rate-3 UniqueDecoding passed cleanly) |
| `bip340_oracle_frost_r2p24` | `rss_cap_breached` | 6278 | Exceeded 6,144 MiB host RSS cap |
| `v6_bip340_m32_r2p24` | `rss_cap_breached` | 6174 | Exceeded 6,144 MiB host RSS cap |
| `v6_bip340_m64_r2p24` | `rss_cap_breached` | 6381 | Exceeded 6,144 MiB host RSS cap |
| `bip340_dynamic_r1p16` | `rss_cap_breached` | 6186 | Exceeded 6,144 MiB host RSS cap |
| `v5_lnmjnl01_bridge_m128_r3p24` | `failed` | 5260 | Rate-3 JohnsonBound GPU-vs-CPU TranscriptMismatch (Rate-3 UniqueDecoding passed cleanly) |
| `recprobe_v2_q128_r2p24` | `rss_cap_breached` | 6244 | Exceeded 6,144 MiB host RSS cap |
| `epoch1024_4x256_r2p24_s0` | `rss_cap_breached` | 6405 | Exceeded 6,144 MiB host RSS cap |
| `epoch1024_4x256_r2p24_s1` | `rss_cap_breached` | 6416 | Exceeded 6,144 MiB host RSS cap |
| `epoch1024_4x256_r2p24_s2` | `rss_cap_breached` | 6321 | Exceeded 6,144 MiB host RSS cap |
| `epoch1024_4x256_r2p24_s3` | `rss_cap_breached` | 6214 | Exceeded 6,144 MiB host RSS cap |

---

## Trace-VM V2 + ZOO-03 Bound Fused-64 Garbling Audit (9 Entries, 5 Fresh W=64 Garblings)

| Entry | Profile | Trace Steps | Single Shard (GiB) | 1,024-Fill Epoch 1-Copy (TiB) | 8,192-Fill Epoch 1-Copy (TiB) | Measured W=64 Leaf |
|---|---|---:|---:|---:|---:|---|
| `v5v3_m128_r2p24` | `r2_f6_4_p24` | 3,597,669 | 11,281.01 | **88.13** | **705.06** | — |
| `v5v3_m256_r2p24` | `r2_f6_4_p24` | 3,654,528 | 11,451.87 | **44.73** | **357.87** | 370.6 MB (`H=True, T=False, Z3=True/True`) |
| `v5v3_m256_r2p24_unique` | `r2_f6_4_p24_unique` | 6,736,464 | 19,664.13 | **76.81** | **614.50** | — |
| `v5v3_m256_r3p24_unique` | `r3_f6_4_p24_unique` | 6,074,728 | 17,748.31 | **69.33** | **554.63** | 370.6 MB (`H=True, T=False, Z3=True/True`) |
| `v5v3_m512_r1p16` | `r1_f6_4_p16` | 8,441,307 | 25,373.37 | **49.56** | **396.46** | 370.6 MB (`H=True, T=False, Z3=True/True`) |
| `bip340_single_r2p24` | `r2_f6_4_p24` | 3,599,019 | 11,279.82 | **11.02** | **11.02** | 247.3 MB (`H=True, T=False, Z3=True/True`) |
| `v6_bip340_m64_r1p16` | `r1_f6_4_p16` | 8,375,050 | 25,174.63 | **393.35** | **3146.83** | 370.6 MB (`H=True, T=False, Z3=True/True`) |
| `v5_lnmjnl01_bridge_m128_r2p24` | `r2_f6_4_p24` | 3,607,073 | 11,298.86 | **88.27** | **706.18** | — |
| `recprobe_v2_q64_r2p24` | `r2_f6_4_p24` | 3,628,843 | 11,389.43 | **11.12** | **11.12** | — |

---

## Updated 17-Session Venue-Scale Economics (Measured 1-GPU vs Linear Multi-GPU Extrapolations)

| Profile | 1-GPU Measured (fills/s) | Speedup vs SHZ-02 | 1-GPU Sessions Clear (/17) | 2-GPU (extrap) | 8-GPU (extrap) | 32-GPU (extrap) | 128-GPU (extrap) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `v5v3_m256_r2p24_1w` | **33.76** | 2.70× | 0/17 | 0/17 | 0/17 | 3/17 | 7/17 |
| `v5v3_2x512_r1p16_1w` | **43.15** | 3.45× | 0/17 | 0/17 | 0/17 | 3/17 | 11/17 |
| `v5v3_m256_r3p24_unique_1w` | **17.33** | 2.41× | 0/17 | 0/17 | 0/17 | 2/17 | 4/17 |

---

## Test Suite & Reproducibility Bundle Verification

- `shz-whir-batch-settlement` (CPU `--locked --offline`): **19/19 passed**
- `shz-whir-batch-settlement` (GPU `--features gpu --locked --offline` via `vramorama`): **test result: ok. 21 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 74.32s**
- `whir-bitvm` (`--locked --offline`): **8/8 passed**
- `test_whir_proving_shards.py`: **7/7 passed**
- Pure-CPU verifier CUDA linkage (`ldd`): **0 CUDA libraries linked** (`SHA-256: e809417bcba2a3c4c3c8ed8cae2e671e941dd458e6da2a7640be456231880a8b`)
- Public Reproducibility Bundle: `BitVMArena/verifier_zoo/evidence/shz_auction_03_repro_bundle/` (**6.58 MiB**, `<< 100 MiB` Git limit, zero proving keys or secrets).
