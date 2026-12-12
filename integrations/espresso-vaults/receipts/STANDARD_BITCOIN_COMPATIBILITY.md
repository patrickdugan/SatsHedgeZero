# SHZ-ESPRESSO-01 Standard Bitcoin Compatibility Report

- **Bitcoin Core Version:** `/Satoshi:31.1.0/` (`310100`, `-acceptnonstdtxn=0` active)
- **Nonstandard Relay Probe Rejected:** `True` (`scriptpubkey`)
- **Security Qualification:** `UNVERIFIED` | **Release Qualified:** `false`
- **Ordinary Relay Criterion:** Every indispensable transaction MUST pass `testmempoolaccept` under stock Core 31.1 default policy; custom miner policy is a failed deployment criterion.

## Per-Transaction-Role Compatibility Matrix

| Role | Profile | Script | Consensus Valid | Standard Relay | Weight (WU) | vSize (vB) | Witness Script (B) | Ops / Cap | Witness Items / Max Item (B) | Fee (sats) | Confirmations / Maturity | Required Auth Parties | Independent Proof Obligations |
|---|---|---|---|---|---:|---:|---:|---|---|---:|---|---|---|
| `1_espresso_vault_funding_p2wsh` | `espresso_standalone_p2wsh_l64` | `p2wsh` | `True` | `True` | `657` | `165` | `2686` | `201/201` | `2/73B` | `3300` | 1 confirmation observed on Core 31.1 regtest | Funding wallet (synthetic regtest faucet) | UTXO outpoint, value (200,000 sats), and P2WSH scriptPubKey match registered vault policy |
| `2_espresso_epoch_split_and_rollover_p2wsh` | `espresso_standalone_p2wsh_l64` | `p2wsh` | `True` | `True` | `4891` | `1223` | `2686` | `201/201` | `45/72B` | `2500` | Confirmed in 1 block; fresh rollover domain (135,909 sats) zero pool overlap; solved in 0.735s | One-time PQSB vault signer (sticky pre-disclosure reservation enforced) | SHZ payoff split + rollover output conservation (61,591 + 135,909 + 2,500 = 200,000 sats); off-chain proof not enforced by PQSB Script alone |
| `3_terminal_withdrawal_wallet_bip68_comparator` | `wallet_p2wpkh_bip68_comparator` | `p2wpkh` | `True` | `True` | `437` | `110` | `0` | `0/201` | `2/73B` | `2500` | Premature rejected (non-BIP68-final); mature confirmed at +6 blocks; restart & invalidate/reconsider reorg verified | Test wallet key (COMPARATOR ONLY — not proof-conditioned BitVM enforcement) | Matches pqgc05 terminal release statement (61,591 -> 59,091 sats, CSV 6); off-chain proof does not gate wallet signature |
| `4a_espresso_reduced_wrapper_reserve_422_n74` | `espresso_reserve_reduced_422_n74` | `p2wsh` | `True` | `True` | `5712` | `1428` | `3573` | `195/201` | `46/73B` | `3000` | Fits <=3,600B / <=201 ops / <=100 witness items / <=80B item; 19/19 Core 31.1 wrapper refinement controls preserved | One-time reduced dual-pool PQSB signer (n=74); BitVM on-chain enforcement BLOCKED_UNFUNDED | Reduced n=74 cryptographic qualification remains UNVERIFIED; requires separate arrangement/QROM proofs |
| `4b_espresso_reduced_wrapper_assertion_422_n74` | `espresso_assertion_reduced_422_n74` | `p2wsh` | `True` | `True` | `5716` | `1429` | `3578` | `199/201` | `46/73B` | `3000` | CSV(6) honest branch + SHA256 disprove branch (wrong preimage rejected on Core 31.1) | Asserter + Challenger (disprove preimage) + one-time PQSB signer; BitVM on-chain enforcement BLOCKED_UNFUNDED | Garbled disprove label binding to complete settlement verifier remains open (W5 80-bit fallback only; garbled Flock compiler blocked) |
| `5_shz_conventional_taproot_dlc_p2tr_v0` | `shz_taproot_dlc_p2tr_v0` | `p2tr` | `True` | `True` | `616` | `154` | `73` | `4/201` | `4/97B` | `3100` | Confirmed on Core 31.1 regtest (UTXORef BIP-341 NUMS P2TR 5120b9e8d1bb...); preserved separately from PQSB | 2-of-2 secp256k1/BIP-340 counterparties + FROST/DLC oracle adaptor | Conventional elliptic-curve DLC rail; NOT post-quantum safe once secp256k1 signing authority fails |

## Scope Separation: Wallet Comparator vs. Proof-Conditioned Settlement

The `wallet_p2wpkh_bip68_comparator` spend confirms BIP68 relative-timelock maturity, exact satoshi conservation, Core 31.1 restart durability, and reorg recovery. It is **NOT** a Bitcoin-enforced BitVM settlement: its signature comes from a test wallet rather than an on-chain disprove/challenge covenant. The proof-conditioned BitVM authorization path remains explicitly **`BLOCKED_BITVM_ONCHAIN_ENFORCEMENT_UNFUNDED`** (`custody_authorized = false`).
