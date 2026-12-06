# Native Char to exact BitVM settlement

The BTC-only regtest fixture uses the same funded outpoints throughout native trading, reservation, proof, and Bitcoin settlement. It opens and then closes an inverse position using four signed orders, signed marks, and mandatory certified ingress windows. The original lane owners approve each sealed batch. The opening batch uses the existing three-party channel acknowledgements. The closing batch carries two nonzero, opposite clearing effects explicitly accepted in a native Char proposal. The two collateral inputs use the existing MNR-02 route leaves and their original owner, peer, and monitor keys. There is zero venue fee. The separate operator assertion bond funds the 2,000 sat miner fee.

## Claim and spend

Before signing, the adapter checks the accepted envelope and exact authorized effects against the live prepared batch. It recomputes the clearing plan and checks the active reservation, keys, head, funding scripts and values. It uses the canonical proposal bytes, asset code `BTC\0`, effect IDs and amounts, batch and clearing commitments, and reservation metadata to form a versioned tagged SHA-256 digest. The effect IDs remain stable across operators and block reorganizations.

The Nova step takes that digest as a witness. In-circuit SHA-256 binds it to the two Bitcoin-wire collateral outpoints and the two lane records, each ordered as five little-endian u64 fields `cap, paid, collected, pending, margin`. The versioned input prefix is `SHZ/CHAR/BITVM/BOUND/V1\0`. It constrains `pending ≥ margin`, `net = paid − collected`, the sum of the two nets to zero, each payout to `cap + net`, and the bond output to `bond − 2,000`. The 262-byte stripped transaction is reconstructed with three fixed-format inputs and three P2TR outputs. The assertion outpoint and every output key are public. The step hashes the complete ordered output vector, forms the 72-byte `SHZBND01 || context || SHA256(outputs)` boundary, and constrains its hash and the exact SHA256d transaction ID. The public UTXORef statement pins the regtest genesis, venue, boundary, assertion outpoint, settlement txid, program, verifier key, configuration, and ballot-derived epoch.

Bitcoin evaluates the assertion leaf's 72-byte opening, its six-block CSV delay, and the operator's BIP341 signature. The six lane signatures also use BIP341 `SIGHASH_DEFAULT`. Those signatures commit to every input and output of the transaction. A challenger with the committed opening can slash a different operator boundary through the MNR-05 disprove leaf. The existing collateral refund and other custody paths retain their scripts and keys.

The proof covers the bounded reservation-to-spend relation. Native acceptance, full signed order replay, and derivation of the clearing inputs are verified by the router outside Nova. The UTXORef envelope reuses the statement codec. Bitcoin Script verifies the boundary and the custody signatures. A permissionless on-chain Nova verifier and arbitrary-asset settlement remain open. The single-node, five-stake regtest environment establishes local integration. The closing batch remains fenced at Prepared while the fixture records both external effect completions.

## Evidence and reproduction

The adapter fsyncs the complete signed transaction before claiming the two native effect IDs. It claims them against the live native decision while the assertion bond is still in the mempool. Recovery opens the journal using its pinned tip and replays that original decision and both claims. It checks the original Char anchor and queries Core by the exact txid before submission or retry. No new authorization is issued during chain advancement. Both completed effect receipts carry the same txid. The three Bitcoin funding outpoints act as the chain's single-use identifiers. The proof commits to those exact outpoints. There is no separate per-asset nullifier tree in this BTC-only fixture. The reorg in this run detaches the settlement block while its original Char anchor stays active.

The closing effects were −200,000 and +200,000 sats. The 525 vB transaction confirmed at height 151 and reconfirmed with identical bytes in an alternate block at the same height. Core rejected an early spend with `non-BIP68-final`, the altered output vector with an invalid Schnorr signature, and an altered boundary at `OP_EQUALVERIFY`. The wrong-boundary challenge confirmed, while the challenge against the honest opening failed. The pinned journal rejected duplicate claims and attempts to replace either completed receipt. A live historical-roll lookup after block advancement failed the native proof-context check. The run reconciled the existing claims using their pinned journal and canonical Char anchor.

The compressed proof was 13,144 bytes over 399,633 primary and 10,538 secondary constraints. Setup, folding, compression, and verification took 9.31 s, 0.28 s, 32.22 s, and 0.54 s on the local CPU. The independent check regenerated the verifier key and rejected substitutions of the proposal and reservation commitment, boundary, transaction ID, collateral and assertion outpoints, amount, and payout script. The proving run also rejected a flipped proof.

Use the Char checkout at `36a0fa8a88cf4373d00f4a7973d19b223bed6952` with its local `bitcoind` and sibling `bitcoin-cli`. Build on a private Linux host, and run in a namespace that exposes loopback only. The runner creates and removes a fresh regtest datadir.

```sh
manifest=research/lightninger_bitvm3_clearing/Cargo.toml
cargo build --locked --release --manifest-path "$manifest" \
  --features char-stage6 --example char_bitvm_stage6
unshare -Urn sh -c 'ip link set lo up && exec "$@"' _ \
  research/lightninger_bitvm3_clearing/target/release/examples/char_bitvm_stage6 \
  /path/to/pinned/char /path/to/pinned/char/build/bin/bitcoind /tmp/shz-char-stage6
cargo run --locked --release --manifest-path "$manifest" \
  --features char-stage6 --example char_bitvm_stage6 -- verify /tmp/shz-char-stage6
```

The published bundle contains the native envelopes and command outcomes, reservation export, verifier input, proof bytes and key hash, exact signed transaction, Core mempool responses, confirmation and reconfirmation, and journal tips. An offline verifier derives the accepted metadata commitment and reconstructs the Nova key from source. It checks the proof and its public claim substitutions. Historical chain observations are retained as the raw regtest evidence. [Stage 6 proof and receipts](receipts/bitvm-char-stage6/)
