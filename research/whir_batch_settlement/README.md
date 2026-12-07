# SatsHedgeZero Transparent Spartan-WHIR Batch Settlement Prover (`shz-whir-batch-settlement`)

MIT-licensed prover and native verifier applying transparent **Spartan-WHIR SPARK**
(KoalaBear quintic extension `X^5 + X^2 - 1`, Poseidon2 widths `16/24`, `116`-bit classical
`JohnsonBound`, zero elliptic curves, zero pairings, zero Groth16 wrappers) to SatsHedgeZero's
multi-trade DLC collation and atomic batch settlement test cases in `shz-nova-bitvm`.

## Target SatsHedgeZero Test Cases

1. **3-Party, 3-Trade Multilateral DLC Clearing Ceremony** (`build_three_party_clearing_ceremony`):
   - **Trade 1 (`$50,000`)**: Alice (Long `$33,000`, 2x = `33,000,000` sats) vs Bob (Short `$33,000`, 1x = `66,000,000` sats)
   - **Trade 2 (`$55,000`)**: Bob (Long `$33,000`, 2x = `30,000,000` sats) vs Carol (Short `$33,000`, 1x = `60,000,000` sats)
   - **Trade 3 (`$60,000`)**: Alice (Short `$33,000`, 2x = `27,500,000` sats) vs Carol (Long `$33,000`, 2x = `27,500,000` sats)
   - **UTXORef Edmonds-Karp PnL Routing**: routes `+11,000,000` sats realized PnL (`6M` Bob + `5M` Carol) to Alice (`71,500,000` sats cleared payout), freeing `90,000,000` sats (`93.75%`) of Bob's collateral and `82,500,000` sats of Carol's collateral in one atomic 3-input, 4-output BIP-341 Taproot clearing transaction (`txid = c07337239b5d13ac7c3741d8b812173bfbc019a077043cbbc0a4ae167a39bb68`, equal to `journal.batch_txid`).
   - **Proved Relation**: exact `lnmarkets/sha256-transcript-accounting/v2` R1CS over KoalaBear binding the `276B` `LNMJNL01` journal, `3 x 600B` validated-signed-row transcripts, SHA-256 transcript chain (`initial_chain -> final_chain`), and `51/56`-bit collateral/payout/fee conservation (`244,003,990` collateral = `244,000,990` payout + `3,000` fee).
2. **2-Trade Demo Batch** (`demo_batch(2)`): `802,660` collateral = `800,660` payout + `2,000` fee (`batch_txid = 9b2a448c8cb1ea0903efbdf1e2db8fba8e426ae64f40c11a978dd820c953dd76`).

## Measured Proving & Native Verification Results (4-Thread CPU, 116-Bit Classical `JohnsonBound`)

| Artifact | Trades | Constraints | Nonzeros | WHIR Profile | Prove (s) | Native Verify (ms) | Proof Bytes | Native Mutations Rejected |
|---|---:|---:|---:|---|---:|---:|---:|---|
| [`artifacts/three_party_3trades`](artifacts/three_party_3trades/meta.json) | 3 | 1,548,161 | 8,531,764 | Upstream default (`pow=26/22`, `fold=8/6`) | 395.0 | 73.7 | 2,385,369 | 3/3 (witness chain, journal byte 0, final chain) |
| [`artifacts/three_party_3trades_gc`](artifacts/three_party_3trades_gc/meta.json) | 3 | 1,548,161 | 8,531,764 | BitVM3 GC-tuned (`pow=16`, `fold=7/4`) | **54.1** | **43.3** | **1,392,472** | 3/3 (witness chain, journal byte 0, final chain) |
| [`artifacts/demo_2trades`](artifacts/demo_2trades/meta.json) | 2 | 1,105,454 | 6,092,281 | Upstream default (`pow=26/22`, `fold=8/6`) | 522.7 | 58.9 | 2,386,169 | 3/3 (witness chain, journal byte 0, final chain) |
| [`artifacts/demo_2trades_gc`](artifacts/demo_2trades_gc/meta.json) | 2 | 1,105,454 | 6,092,281 | BitVM3 GC-tuned (`pow=16`, `fold=7/4`) | **54.1** | **41.0** | **1,390,136** | 3/3 (witness chain, journal byte 0, final chain) |

> [!NOTE]
> Both profiles enforce the exact same `SecurityConfig` (`116`-bit classical `JohnsonBound`, `116`-bit Merkle security). The BitVM3 GC-tuned folding schedule (`rest = 4`, `pow_bits = 16`) cuts proving time by `7.3×`, shrinks proof bytes by `41.6%`, and halves downstream BitVM3 garbled-circuit non-free gates.

## Sharded Multi-Trade Proving (`whir_shard_prover`)

Large batches exceed a single `6 GiB` worker RSS cap monolithically (live calibration kills `k = 4` at `6,160 MiB`). `src/r1cs.rs` + `src/shard.rs` + `src/bin/whir_shard_prover.rs` split any `N`-row settlement batch into:

1. **Journal Anchor** (`nova_journal_anchor`, `220,052` constraints, `~811 MiB` peak RSS): binds the `276B` `LNMJNL01` journal to `journal_sha256`, `initial_chain`, `total_rows`, and `56`-bit bounded final `[collateral, payout, fee]` totals.
2. **Uniform `k`-Row Shards** (`nova_shard_rows`, `k × ~442.7k` constraints, `~1.62 GiB` peak RSS at `k = 1`, `~3.24 GiB` at `k = 2`): enforces validated `600B` transcripts, SHA-256 chain transitions (`start_chain -> end_chain`), `51`-bit per-row conservation, `56`-bit running totals (`start_totals -> end_totals`), and public `transcript_shas[k]`. All equal-`k` shards share identical R1CS shape and SPARK PK/VK.
3. **Authenticated Cold Verification** (`cold-verify`): independently loads `spark_proof.bin`, `public_inputs.bin`, and `spark_vk.bin`, runs `vk.authenticate()` + `vk.verify()`, and decodes public boundary state directly from verified field elements.
4. **Persistent Warm Worker Mode (`warm-worker --role <prover|verifier>`) & Extended `64/128`-Row Batches (`WHIR-SHARD-02`)**:
   - `WarmProverState` retains one active hydrated `PoseidonProvingKey<EF>` + authenticated `PoseidonVerifyingKey<EF>` across shards (evicting prior key tags before allocating new ones to prevent RSS drift) and supports `prepare-batch` up to `4,096` rows (`demo-64`, `demo-128` deterministically expanded from native `demo_batch(32)` transcripts with recomputed `LNMJNL01` journals).
   - `WarmVerifierState` runs in a strictly isolated verifier-only worker process retaining authenticated VKs while reading `spark_proof.bin` and `public_inputs.bin` fresh from disk.

Orchestrated under bounded process-tree RAM (`<= 2,048 MiB`/worker, `<= 6,144 MiB` aggregate across all process trees) with content-addressed disk memoization and versioned ordered batch commitments (`whir-bitvm-batch-commitment/v1`) via `whir_proving_shards.py` in `patrickdugan/zk-rusto-no-bitcoino` (`integrations/bitvm3-nova/whir-bitvm/scripts/whir_proving_shards.py`):
- `demo-16` (`16` trades, `7.32M` constraints, `k = 1`, `parallel = 3`): cold `219.67 s` -> **warm `131.27 s` (`1.67×` faster, `13/16` in-memory PK/VK hits)** -> **memo resume `9.24 s` (`23.8×`)**, `4,899.1 MiB` peak aggregate RSS.
- `demo-32` (`32` trades, `14.42M` constraints): **warm `210.09 s` (`9.14 rows/min`)** / resume `9.84 s`, `4,910.0 MiB` peak aggregate RSS.
- `demo-64` (`64` trades, `28.62M` constraints): **warm `379.03 s` (`10.13 rows/min`)** / resume `8.84 s`, `4,927.0 MiB` peak aggregate RSS.
- **`demo-128` (`128` trades, `57.01M` constraints)**: **warm `714.58 s` (`10.75 rows/min`)** / resume `11.00 s` (`65×`), flat `1,642.7 MiB` peak/worker and **`4,927.6 MiB` peak aggregate RSS (`< 6 GiB`)**.

### Matched 116-Bit WHIR Profile Support (`--whir-profile`, `WHIR-BITVM-TRACE-03`)

`whir_shard_prover prove-shard` accepts `--whir-profile <gc-tuned|r2_f6_4_p24|r6_f7_4_p24|recommended>` (all enforcing identical `116`-bit classical `JohnsonBound` + `116`-bit Merkle security, preserving `--gc-tuned` backward compatibility). Empirical 4-thread CPU benchmarking under a hard `6,144 MiB` process-tree RSS cap (`demo-16`, `shard-000`, `k = 1`, `443,699` constraints):
- **`r1_f6_4_p16` (`gc-tuned`)**: **`49.04 s` cold / `44.62 s` warm**, **`1,620.9–1,630.4 MiB` peak HWM** (`1,095,482 B` proof) — fits comfortably in `6 GiB` and is verified interactively by `WHIR-BITVM-TRACE-03` with `<= 35.78 MiB` one-time garbled data.
- **`r2_f6_4_p24` (`2×` blowup, `pow=24`)**: `1,984.8 MiB` peak HWM, timed out at `360.3 s` due to `24`-bit PoW grinding across WHIR rounds on 4 CPU threads.
- **`r6_f7_4_p24` (`32×` blowup, monolithic `6.299B`-gate minimum)**: `setup_keys` alone consumes `5,081.5 MiB` in `292.15 s`, then `prove` breaches the `6,144 MiB` hard memory cap at **`6,156.0 MiB` (`318.17 s`, killed by watchdog)** — confirming that interactive trace bisection eliminates the need for high-RAM monolithic parameter blowup.

## License & Verification Boundary

- This crate is **MIT** and contains zero GPL-3.0 code.
- Native acceptance is reported separately (`native_verification: true`, `circuit_verification: false` in these MIT receipts).
- **Out-of-process BitVM3 in-circuit verification (`circuit_verification: true`)**: Verified in `patrickdugan/zk-rusto-no-bitcoino` (`integrations/bitvm3-nova/whir-bitvm`, commit `1cbdad837d3e623eded5c93ca68d5656b8be63d2`) on `artifacts/three_party_3trades_gc`: **`CIRCUIT ACCEPT = TRUE`** (`23,320,365,896` non-free gates, `1,802.1 s`, peak RSS `~4.34 GiB` < 6 GiB) + adversarial `mutated_journal_payout_byte_260` rejected in-circuit (`1,418.1 s`) -> [shz_3party_clearing_circuit.json](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/1cbdad837d3e623eded5c93ca68d5656b8be63d2/integrations/bitvm3-nova/whir-bitvm/receipts/shz_3party_clearing_circuit.json).
- **Explicit external checks not inside the R1CS**: 18 BIP-340 / FROST 3-of-5 trade, batch-consent, and oracle signatures (checked natively in `shz-nova-bitvm`), sparse nullifier tree non-membership, and L1 Bitcoin Taproot custody scripts.

## Reproducible Commands

```sh
# Fast R1CS satisfaction & adversarial mutation checks (monolithic + sharded 3-party and 8-trade continuity)
cargo test --manifest-path research/whir_batch_settlement/Cargo.toml --release

# Build the bounded shard prover CLI (`prepare-batch`, `prove-anchor`, `prove-shard`, `cold-verify`)
cargo build --manifest-path research/whir_batch_settlement/Cargo.toml --release --bin whir_shard_prover

# Generate & natively verify the BitVM3 GC-tuned 3-party, 3-trade Spartan-WHIR SPARK proof
cargo run --manifest-path research/whir_batch_settlement/Cargo.toml --release --bin prove_shz_clearing -- three-party research/whir_batch_settlement/artifacts/three_party_3trades_gc --gc-tuned

# Generate with upstream spartan-whir default WHIR folding parameters
cargo run --manifest-path research/whir_batch_settlement/Cargo.toml --release --bin prove_shz_clearing -- three-party research/whir_batch_settlement/artifacts/three_party_3trades
```
