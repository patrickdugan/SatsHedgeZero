# SatsHedgeZero

Non-custodial, zero-fee Lightning Discreet Log Contract (DLC) DEX for inverse-quoted BTC/USD derivatives settled on vanilla Bitcoin UTXOs (`P2TR`), with pluggable **TradeLayer VWAP** and **Pyth et al. NEAR-compatible Borsh relay** oracles, a **`t-of-n` FROST state oracle confederation**, and **slashable fraud proofs** if the confederation equivocates or attests off-market prices.

## Quick Start

```sh
cargo test --workspace
cargo run --bin shz -- verify-all
cargo run --bin shz -- nova-demo
cargo run --bin shz -- clearing-demo
cargo run --bin shz -- mnr02-regtest /path/to/bitcoind
cargo run --bin shz -- testnet-clearing /path/to/bitcoind [/path/to/lnm-nova] [bundle_out_dir]
cargo run --bin shz -- testnet4-live [wallet] [/path/to/lnm-nova] [bundle_out_dir]
cargo run --bin shz -- quote 2000 100000 10 1
cargo run --bin shz -- demo-dex
cargo run --bin shz -- demo-fraud

# Launch the zero-dependency Deribit + BitcornWisdom Pro Trading Terminal UI (http://127.0.0.1:4173)
npm --prefix ui test
npm --prefix ui start
```

## Workspace Crates & UI

| Component | Responsibility |
| --- | --- |
| [`crates/shz-margin`](crates/shz-margin) | Exact `u128` inverse BTC/USD payoff math (`$1` notional contracts settled in sats), `0 bps` fee conservation law, covered `1x` synthetic-USD (`SatsHedge`) detection, `CollateralAsset` (`VanillaBtc` active in v0 + `TaprootAsset` commitment leaf hook for v1), and $O(\text{CETs})$ monotonic dyadic binary-prefix CET compression. |
| [`crates/shz-dlc`](crates/shz-dlc) | Pure-Rust `secp256k1` BIP-340 Schnorr signatures, even/odd-Y normalized Schnorr adaptor signatures (`adaptor_sign`, `adaptor_verify`, `adaptor_complete`, `adaptor_extract_secret_verified` blocking `T` vs `-T` and unrelated-sig forgery), multi-digit DLC anticipation point derivation $T(\vec{b}) = \sum (R_j + e_j X_{\text{oracle}})$, `P2TR` descriptors, and the `LnDlcSubchannel` off-chain cooperative close + unilateral L1 CET state machine. |
| [`crates/shz-oracle`](crates/shz-oracle) | **TradeLayer VWAP** (`TradeLayerVwapProof`, `txType 14` `"tl"` `OP_RETURN` codec, wash-trade & median-outlier filters + binary SHA-256 Merkle inclusion proofs), **Pyth + multi-provider NEAR Borsh relay** (`NearRelayEnvelope`), **`t-of-n` FROST state confederation** (Shamir + Feldman VSS + threshold-shared per-digit nonces + identifiable abort), and **`NearBondedOracleVault`** (`TVL <= L * Stake`, `DOUBLE_USE_DLC` guard, Borsh `EquivocationFraudProof` & `DeviationFraudProof`). |
| [`crates/shz-utxoref`](crates/shz-utxoref) | Cross-repo vector-verified [`UTXORef`](https://github.com/patrickdugan/UTXO-Ref) BIP-341 NUMS `P2TR` funding & `TapSighash` engine, Edmonds-Karp capacitated PnL batch netting + durable pre-signing reservation book, and **`SHZ-MNR-02` Bob-offline multilateral closeout** (`0x83` `SIGHASH_SINGLE\|ANYONECANPAY` + two-tier `CLTV` Tapscript tree confirmed live on Bitcoin Core 31.1 regtest). |
| [`crates/shz-nova-bitvm`](crates/shz-nova-bitvm) | Clean-room MIT `#![forbid(unsafe_code)]` batch statement & zk-bridge engine: `LNMBAT01` witness + `276B` `LNMJNL01` journal + 256-depth sparse Merkle nullifier tree, `600B` Nova v2 `validated-signed-row/v1` transcript & 8-field Pallas folded state (`51-bit`/`56-bit` overflow checks), `Secq` BIP-340 single-sig claim bridge, and `304B` `UTXOREF_L2_SETTLEMENT_GROTH16_V0` BitVM3 settlement statement (`[uint128_be(d[0..16]), uint128_be(d[16..32])]`) with explicit honesty flags. |
| [`crates/shz-pq`](crates/shz-pq) | PQ-01/02: mandatory ML-DSA-65 + BIP340 authorization, versioned intents, replay admission, and distinct three-of-five oracle certificates. |
| [`crates/shz-hdc`](crates/shz-hdc) | PQ-04: compressed hashlocked contracts, authenticated oracle releases, and presigned unilateral P2WSH CET/refund paths exercised on Bitcoin Core regtest. |
| [`crates/shz-proof-runtime`](crates/shz-proof-runtime) | PQ-05: bounded scheduling and restart for pinned settlement leaves, exact Nova transcript export, and explicit backend qualification gates. |
| [`crates/shz-pq-channel`](crates/shz-pq-channel) | PQ-06: experimental SLH-DSA channel state, durable proposal signing fence, recovery checks, and witness fee accounting. |
| [`crates/shz-dex`](crates/shz-dex) | Decentralized BIP-340 signed P2P order intents, price-time priority `0 bps` maker/taker matching (`ZeroFeeOrderBook`), automatic `LnDlcSubchannel` offer materialization, and real-time mark-to-market position telemetry. |
| [`bins/shz-cli`](bins/shz-cli) | `shz` CLI for quoting inverse contracts, running deterministic P2P LN-DLC simulations, executing adversarial FROST slashing proofs, exporting Nova/BitVM3 transcripts, and running live Bitcoin Core regtest verification. |
| [`ui/`](ui) | Institutional Deribit-style dark trading desk powered by [`BitcornWisdom`](https://github.com/patrickdugan/BitcornWisdom) (`CandleChart`, `EMA/SMA/BB/RSI`, log/linear scale, animated cumulative L2 depth profile, drawings, Kraken/Coinbase federated `FeedRouter` + synthetic failover) & zero-dependency Node HTTP API server (`server.mjs`, `charts.js`, 4-tab protocol/proof blotter `workbench.js`) wired to `SatsHedgeZero` math, `SHZ-MNR-02` regtest receipts, and live Testnet4 3-party Nova/BitVM3 clearing proofs. |

## PQ migration work

The [PQ-01 through PQ-06 report](docs/SHZ_PQ_01_06.md) describes the implemented modules, measured evidence, and remaining deployment gates. The experiments include real hybrid and hash-based signatures, pinned PQB/SHRINCS runs, and confirmed hashlocked Bitcoin regtest spends. The [funding report](docs/SHZ_PQ_03_FUNDING.md) covers exposed-key inventory and activation-gated P2MR templates. On-chain PQ authorization and the GPU proof target require further qualification.

## Core Protocol Properties

### 1. Inverse-Quoted BTC/USD & 0-Fee Conservation (`shz-margin`)

Contracts are quoted in integer USD (`$1` per contract) and margined/settled strictly in satoshis (`VanillaBtc` in v0):

$$\text{PnL}_{\text{long}}(P_T) = \text{round}\!\left(Q_{\text{usd}} \cdot 10^8 \cdot \frac{P_T - P_0}{P_0 \cdot P_T}\right)$$

- **Strict Zero-Fee Conservation**: Across every compressed CET and off-chain Lightning update, `long_sats + short_sats == total_collateral_sats` (`maker_fee_bps = 0`, `taker_fee_bps = 0`, `settlement_fee_bps = 0`).
- **Covered `1x` Synthetic-USD (`SatsHedge`)**: When Short posts $\ge 1.0\times$ BTC value ($M_{\text{short}} \cdot P_0 \ge Q_{\text{usd}} \cdot 10^8$), `short_liquidation_price_usd()` is `None` — the short position cannot be liquidated at any upside BTC price and preserves constant USD value in sats across arbitrary BTC moves.
- **Monotonic Dyadic CET Compression**: Exploits monotonicity of clamped inverse payouts on $[0, 2^{20}-1]$ (`$0 .. $1,048,575`) to compress `1,048,576` price outcomes by `>99.4%` (e.g., `643` prefix CETs for a `10x/10x` `$1,000` contract at `<= 250 sats` max error, or `5,749` CETs for an unliquidatable `1x` `$2,000` SatsHedge spanning the full `$90,909 .. $1,048,575` domain at `<= 250 sats` error).

### 2. Non-Custodial Lightning Subchannels & TAP Extensibility (`shz-dlc`)

- **Instant Off-Chain Execution**: Counterparties lock margin inside a 2-of-2 `P2TR` Lightning subchannel buffer output, mutually verify BIP-340 adaptor signatures for every compressed dyadic CET prefix, and can cooperatively close or roll over at any agreed mark price in **0 L1 transactions** and **0 fees**.
- **Unilateral L1 Settlement**: Either peer can broadcast the buffer transaction and complete the counterparty's adaptor signature using $t = \sum_{j=0}^{m-1} s_j \pmod n$ from the oracle's BIP-340 digit attestation.
- **Taproot Asset (`TAP`) Hook**: `CollateralAsset::TaprootAsset` computes deterministic taptree commitment leaves while `validate_v0_funding()` enforces vanilla BTC UTXOs in v0.

### 3. Oracle Architecture & Bonded Fraud Proofs (`shz-oracle`)

- **TradeLayer L1 VWAP**: Aggregates block-windowed TradeLayer DEX fills, strips self-cross (`maker == taker`) wash trades and median-deviation spikes, commits accepted fills in a binary SHA-256 Merkle tree, and verifies indexer witness quorums.
- **Pyth et al. NEAR Relay**: Normalizes signed Pyth `(price, conf, expo)` updates alongside secondary feeds (`Switchboard`, `RedStone`, `Chronicle`) into canonical Borsh-encoded `NearRelayEnvelope` payloads.
- **`t-of-n` FROST Confederation + Dual Slashing**:
  1. **Nonce Equivocation (`EquivocationFraudProof`)**: Double-signing bits `0` and `1` on any pre-committed digit nonce $R_j$ algebraically leaks the confederation's `secp256k1` secret key $d = (s_0 - s_1)(e_0 - e_1)^{-1} \pmod n$, slashing 100% of the NEAR vault and unlocking L1 Bitcoin slash bonds.
  2. **Price Deviation (`DeviationFraudProof`)**: Collusive off-market attestations $P_{\text{frost}}$ (without nonce reuse) are proven fraudulent against Borsh-verified `Pyth` NEAR relay envelopes and/or `TradeLayer` VWAP proofs, slashing the confederation's NEAR bond, paying challenger bounties, and computing exact satoshi restitution for harmed DLC counterparties.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for detailed cryptographic and state-transition specifications.

## License

MIT — Copyright (c) 2026 Patrick Dugan
