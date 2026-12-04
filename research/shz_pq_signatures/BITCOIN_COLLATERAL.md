# SIG-03 Bitcoin collateral and reserve migration

## Settlement policies

| Version 1 policy | Availability | Spend and recovery |
| --- | --- | --- |
| `p2tr_utxoref` | Existing UTXORef funding | The existing tweaked NUMS output and two Schnorr paths. The descriptors reproduce the existing spend leaf and CSV refund leaf with valid BIP341 control blocks. |
| `p2wsh_reserve` | Existing Bitcoin consensus | Two independent compressed ECDSA keys authorize an immediate spend. A third independent key can spend alone after the configured height-based CSV delay. The output commits to the entire script by SHA-256. |
| `p2mr_slh_dsa` | Experimental private regtest | An immediate SLH-DSA-SHA2-128s key and an independent CSV recovery key. Both leaves use the pinned experimental `OP_CHECKSLHSIG` byte `0xd3` in version `0xc0`, and both are at depth one. |

The Taproot fixture matches the signing target in UTXO-Ref commit `2950af69a539423a4bf6bf9f3acc8f2180c617b6`. The source vector blob is `07a03d0ba1851c13e694f777a7d63d8be1e333fd`. The test verifies both control blocks independently with rust-bitcoin as well as matching the funded script and the existing sighash fixture. [Pinned UTXO-Ref vectors](https://github.com/patrickdugan/UTXO-Ref/blob/2950af69a539423a4bf6bf9f3acc8f2180c617b6/native/dlc-signer/tests/signing_target_vectors.json)

An unknown classical discrete logarithm for a NUMS point does not remove the Taproot key path. The public output is still an elliptic-curve point, so a sufficient Shor implementation could recover its tweaked scalar directly. The migration inventory marks such outputs as key-exposed even when the spending wallet uses only scripts. P2WSH with unreused keys and a private witness script reduces long-term exposure. An ECDSA spend reveals the script and all three keys. A fast enough adversary could exploit exposure before confirmation or use the same keys against other outputs. Keep the original and replacement reserve keys separate, including any wallet keys exposed on other chains or through backups. [BIP341](https://github.com/bitcoin/bips/blob/5fd96e901f0e92c94ed22d6f8e38222384fede09/bip-0341.mediawiki) · [BIP360, security discussion](https://github.com/bitcoin/bips/blob/5fd96e901f0e92c94ed22d6f8e38222384fede09/bip-0360.mediawiki#security)

The regular reserve funding API and unsigned planner reject P2MR as a funding destination. The native P2TR and P2WSH signers also refuse unassigned native witness outputs. The feature-gated prototype consumes actual RPC status from a pinned patched node started offline with networking disabled. The regtest driver requires both `p2mr` and `pqsig` activation before it funds an output. A node with neither deployment gives a witness v2 output no script protection. BIP360 also permits a depth-zero path without evaluating its script, and future leaf versions have their own activation requirements. A Merkle commitment or an address alone says nothing about whether the network enforces the desired signature. [BIP360, validation](https://github.com/bitcoin/bips/blob/5fd96e901f0e92c94ed22d6f8e38222384fede09/bip-0360.mediawiki#script-validation) · [Pinned experimental implementation](https://github.com/DarkincStudio/bitcoin-pq-softfork/tree/486de726b3e60d3f075b860e0c6fe84af09d02df)

## Source and status review

| Specification | Revision and consensus status |
| --- | --- |
| BIP360 / P2MR | Draft 0.12.1, `5fd96e901f0e92c94ed22d6f8e38222384fede09`, the 2026-12-02 text used by the pinned experimental build. Witness v2 commits to a script Merkle root and omits the key path. PQ signature rules require a separate activation. [BIP360](https://github.com/bitcoin/bips/blob/5fd96e901f0e92c94ed22d6f8e38222384fede09/bip-0360.mediawiki) |
| BIP361 legacy signature sunset | Draft informational proposal at `da7cc678d522c7ff09d3d4e3b5de1a1ccc1e90c9`. Its phases depend on a PQ signature proposal and any consensus change would require separate activation. The reserve planner assumes no sunset height. [BIP361](https://github.com/bitcoin/bips/blob/da7cc678d522c7ff09d3d4e3b5de1a1ccc1e90c9/bip-0361.mediawiki) |
| SHRINCS and `OP_CHECKSHRINCS` | Cryptographic draft `ab78e53e09736576adc53a76a0e6aa0efbc8b6b7` with a small stateful path and a stateless fallback. The 2026-05-12 opcode sketch discusses how to enforce verification. Deploying one requires a consensus soft fork. Parameters in the opcode sketch predate the current draft. [Pinned SHRINCS draft](https://github.com/SHRINCS/shrincs-bip/blob/ab78e53e09736576adc53a76a0e6aa0efbc8b6b7/SHRINCS.md) · [Opcode sketch](https://blog.blockstream.com/op_checkshrincs-a-hash-based-signature-opcode-for-post-quantum-bitcoin) |
| SHRIMPS | Research proposal dated 2026-03-27 for compact signing on multiple devices restored from the same seed. The security argument bounds device initializations. The pinned Go experiment measured 2,564-byte compact and 4,052-byte fallback signatures. Bitcoin enforcement would require its own consensus integration. [SHRIMPS proposal](https://blog.blockstream.com/shrimps-2-5-kb-post-quantum-signatures-across-multiple-stateful-devices) · [Native SHRIMPS receipt](receipts/shrimps-native-windows.json) |
| PQ Tapscript leaves | The standalone `0xc2` proposal was read at PR #76 head `2c699150a1fb6d78fe4e28e281461db47f7acd45`. Its intended CHECKSIG upgrade and larger stack elements depend on agreed validation costs and activation. The Great Script Restoration also proposes `0xc2` for a broader suite. This experiment instead follows the pinned fork’s `0xc0` opcode rules. [Standalone leaf proposal](https://github.com/SHRINCS/shrincs-bip/tree/2c699150a1fb6d78fe4e28e281461db47f7acd45) · [Great Script Restoration](https://groups.google.com/g/bitcoindev/c/wTUXHpzpV60) |
| P2QR, P2TRv2, P2TRH | Output-design discussion from 2026-07-27. P2QR removes classical EC opcodes in the script-tree model from the outset. P2TRv2 retains a Taproot-like key path and introduces PQ-capable leaves, so the exposed key persists until a separate disabling rule. P2TRH hashes the output point and discusses recoverable Schnorr verification, which changes batch-verification assumptions. All need new consensus rules. [Original output-design discussion](https://delvingbitcoin.org/t/pqc-output-type-discussion/2749/1) |
| ML-DSA addresses and P2MR leaves | The witness-v3 ML-DSA-65 draft at `a6890b5429c5564067cf8fc9deb14b047463e61c` commits to a key-type byte and a public key. It uses `bc1r` and a distinct message tag. The P2MR ML-DSA-65 proposal at `e9592980e03e1c527f6c829ac4045cb1451cfee3` defines another authorization format. The ML-DSA-44 P2MR opcode proposal #2381 was read at head `918441076682a267de8fd2434a0fc6f4d5b2c7d9`. They are draft soft-fork alternatives and retain lattice assumptions. [Witness-v3 proposal](https://github.com/Zaenus/btc-safe/blob/a6890b5429c5564067cf8fc9deb14b047463e61c/docs/bip/0001-pq-address-format.md) · [P2MR ML-DSA-65](https://github.com/zhiran233/bitcoin-quantum-resilience/blob/e9592980e03e1c527f6c829ac4045cb1451cfee3/bip-p2mr-mldsa65.md) · [ML-DSA-44 draft](https://github.com/bitcoin/bips/pull/2381/commits/918441076682a267de8fd2434a0fc6f4d5b2c7d9) |
| FAEST and NAEST | FAEST v3.0 is a round-three candidate based on an AES secret and VOLE-in-the-head. NAEST, published 2026-11-30, proposes nested AES relations for watch-only wallets and stealth addresses. It would need full-relation domain binding so a viewing key cannot authorize ordinary spends. NAEST has research estimates and no deployed Bitcoin encoding. [FAEST v3.0](https://faest.info/faest-spec-v3.0.pdf) · [NAEST proposal](https://delvingbitcoin.org/t/introducing-naest-watch-only-wallets-and-stealth-addresses-for-post-quantum-bitcoin/3139/1) |
| SHRINCS compactification challenge | 2026-12-03 announcement. Signature bytes determine rank subject to runtime and machine-checked proof constraints. Results are research candidates. [Challenge rules announcement](https://blog.blockstream.com/shrincspl-us-challenge) |
| Output exposure classification | BIP362’s proposed history-based algorithm at PR #2294 head `e6550b9fc0383959ad75ec54017d8ceda4a41b08` is informational. The local inventory reports exposure from script type and supplied evidence. A chain-wide scanner and key-origin evidence are separate integrations. [BIP362 draft](https://github.com/bitcoin/bips/pull/2294/commits/e6550b9fc0383959ad75ec54017d8ceda4a41b08) |

## Planning inputs and constraints

`shz-reserve describe` reads a descriptor JSON object with `"version":"1"` and a `policy` object. `policy.type` selects the row above. For UTXORef P2TR, provide `party_keys` as two arrays of 32 public-key bytes and `refund_csv_blocks`. P2WSH uses two compressed public keys as hex strings in `party_keys`, a third compressed hex `recovery_key` and `recovery_csv_blocks`. The P2MR descriptor keeps `primary_key` and `recovery_key` as 32-byte arrays and exposes a research root through `describe`.

`shz-reserve inventory` reads an array of UTXO records. Each record supplies display-order hex `txid`, `vout`, `value_sats`, a byte array `script_pubkey`, `confirmations`, `coinbase`, `encumbered`, `known_exposure` (`unknown`, `seen` or `unseen`) and an optional `descriptor`. A match requires compiling the descriptor and comparing the output script byte for byte. `unseen` is relative to the inventory’s evidence. Requested migrations need an authenticated UTXO snapshot and a custody system that knows existing channel, escrow and presigned obligations. Mempool and wallet operations live outside the planner.

`shz-reserve plan` reads the chosen `source` record, a `destination` descriptor, `path` (`primary` or `recovery`), `sat_per_kvb`, and `max_fee_sats`. It produces a one-input unsigned sweep after validating the source, fresh replacement keys, confirmation depth and maturity. The estimated weight counts the unsigned body, witness marker and flag, and the path’s maximum witness. Destination value plus fees equals the input amount. The fee uses rounded-up virtual bytes, checked arithmetic and the stated ceiling. Dust and encumbered outpoints are refused. A recovery CSV of `d` requires at least `d` confirmations at planning time for inclusion in the next block. Separate coinbase maturity applies. The Lean model proves the abstract fee conservation and deployment predicates.

## Regtest measurements

Unmodified Bitcoin Core 31.1 confirmed both paths for P2TR and P2WSH on a private chain. The pinned experimental Bitcoin Core 32.1 build independently confirmed the same paths plus both SLH-DSA leaves. The table uses the experimental node’s measured weights for one-input sweeps to the same kind of P2WPKH destination. The experiment paid a fixed synthetic 20,000-sat fee per spend. [Stock Core receipt](receipts/reserve-regtest-stock-windows.json) · [Experimental Core receipt](receipts/reserve-regtest-p2mr-linux.json)

| Path | Weight | Virtual bytes | Witness bytes | Confirmed blocks after funding |
| --- | ---: | ---: | ---: | ---: |
| UTXORef P2TR primary | 596 WU | 149 | 266 | 1 |
| UTXORef P2TR recovery | 599 WU | 150 | 269 | 6 |
| P2WSH primary | 592 WU | 148 | 262 | 1 |
| P2WSH recovery | 517 WU | 130 | 187 | 6 |
| Experimental P2MR primary | 8,259 WU | 2,065 | 7,929 | 1 |
| Experimental P2MR recovery | 8,262 WU | 2,066 | 7,932 | 6 |

The native SLH-DSA signer took about 265 ms for the primary path and 300 ms for recovery, with local verification below 0.4 ms in each case. These are single measurements on the local CPU and include no peer-to-peer latency. The fresh experimental node and signer process peaked at about 67.3 MiB and 2.8 MiB respectively. The recorded experimental signature weight is suitable for planning this test profile. Network fees and real confirmation times depend on the network and current policy.

## Local reproduction

```sh
cargo test --release --locked -p shz-utxoref --all-features
cargo build --release --locked -p shz-utxoref --bin shz-reserve
cargo build --release --locked -p shz-utxoref --features experimental-p2mr --example pq_reserve_fixture
lean research/shz_pq_signatures/formal/ReserveMigration.lean

# Stock Core takes --stock and exercises the P2TR and P2WSH paths.
python research/shz_pq_signatures/reserve_regtest.py /path/to/stock/bitcoind \
  target/release/examples/pq_reserve_fixture /tmp/reserve-stock.json --stock

# Build the pinned experimental node in a fresh directory outside the worktree.
bash research/shz_pq_signatures/build_reserve_core.sh /tmp/shz-reserve-core
python research/shz_pq_signatures/reserve_regtest.py /tmp/shz-reserve-core/core-build/bin/bitcoind \
  target/release/examples/pq_reserve_fixture /tmp/reserve-experimental.json
```

The regtest driver checks native P2TR, P2WSH and experimental SLH-DSA signing against Core’s admission and block confirmation. It changes previously signed output amounts and signatures and flips control-block parity in both Merkle-tree profiles. The recovery checks cover both before and after CSV maturity. Reported signer timings are single samples per spend. The combined benchmark accepts `--reserve-core` and `--reserve-fixture` to include the experiment alongside authorization and oracle results.
