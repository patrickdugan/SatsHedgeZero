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

## License & Verification Boundary

- This crate is **MIT** and contains zero GPL-3.0 code.
- Native acceptance is reported separately (`native_verification: true`, `circuit_verification: false` in these MIT receipts).
- **Out-of-process BitVM3 in-circuit verification (`circuit_verification: true`)**: Verified in `patrickdugan/zk-rusto-no-bitcoino` (`integrations/bitvm3-nova/whir-bitvm`, commit `1cbdad837d3e623eded5c93ca68d5656b8be63d2`) on `artifacts/three_party_3trades_gc`: **`CIRCUIT ACCEPT = TRUE`** (`23,320,365,896` non-free gates, `1,802.1 s`, peak RSS `~4.34 GiB` < 6 GiB) + adversarial `mutated_journal_payout_byte_260` rejected in-circuit (`1,418.1 s`) -> [shz_3party_clearing_circuit.json](https://github.com/patrickdugan/zk-rusto-no-bitcoino/blob/1cbdad837d3e623eded5c93ca68d5656b8be63d2/integrations/bitvm3-nova/whir-bitvm/receipts/shz_3party_clearing_circuit.json).
- **Explicit external checks not inside the R1CS**: 18 BIP-340 / FROST 3-of-5 trade, batch-consent, and oracle signatures (checked natively in `shz-nova-bitvm`), sparse nullifier tree non-membership, and L1 Bitcoin Taproot custody scripts.

## Reproducible Commands

```sh
# Fast R1CS satisfaction & adversarial mutation checks (3-party 3-trade + 2-trade demo)
cargo test --manifest-path research/whir_batch_settlement/Cargo.toml --release

# Generate & natively verify the BitVM3 GC-tuned 3-party, 3-trade Spartan-WHIR SPARK proof
cargo run --manifest-path research/whir_batch_settlement/Cargo.toml --release --bin prove_shz_clearing -- three-party research/whir_batch_settlement/artifacts/three_party_3trades_gc --gc-tuned

# Generate with upstream spartan-whir default WHIR folding parameters
cargo run --manifest-path research/whir_batch_settlement/Cargo.toml --release --bin prove_shz_clearing -- three-party research/whir_batch_settlement/artifacts/three_party_3trades
```
