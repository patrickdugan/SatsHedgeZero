# CRR-04/05: Oracle authorization agility and test-network readiness
2026-11-30. Initial source inspection; isolated test harness, not a production or chain upgrade.

| Surface | Source Git blob | Current assumption |
| --- | --- | --- |
| crates/shz-dlc/src/lib.rs | 78b1bdc7b6cdb8befde55312b855205282f53c5a | BIP-340 64-byte signatures, 65-byte adaptor signatures, secp256k1 arithmetic and DLC/Taproot semantics |
| crates/shz-oracle/src/frost.rs | 37d208e660c7453d988bc47ced86010f10b5971a | FROST threshold group signatures, per-event nonce state and threshold attestation |
| crates/shz-oracle/src/pyth_near_relay.rs | 578586521e3b688dbcfcccbb501244daaeca96ab | BIP-340 feed observation verification and policy-controlled relay quorum |
| crates/shz-dex/src/lib.rs | 4ebcbff0f72164a04cdddd58aedfad2c58896b63 | BIP-340 signed order intent and v0 tagged order IDs |
| crates/shz-utxoref/src/lib.rs | ddb3f1777df22f497b1f041d8b1e8fadf5141cb5 | Taproot funding and sighash, signing reservation and watchtower surfaces |
| crates/shz-nova-bitvm/src/lib.rs | e577cdc8a3944b9a7bfc5d169365f07de126ea1a | Nova signed-row transcript, Secq BIP-340 claim, Groth16 settlement boundary; explicit verification honesty flags |
| crates/shz-frost-member/src/lib.rs | e457208929312baebfd6f4d0bd96b19d97c73ae3 | Member wire and persisted share/nonce/DLC/coordinator authentication state |
| crates/shz-wasm-sign/src/lib.rs | efc092003a869e3a7bd51df2ed3fc045fb8bc32b | Browser WASM key and signing interface; JS verification/hashing |
| Cargo.toml | b4997b94f19a370e4ba24c79d357cf32f911d108 | k256, ed25519-dalek, HMAC and hash dependencies; full caller inventory outstanding |

Changing an oracle signature envelope alone cannot replace the adaptor-signature relation, existing UTXO script rules, Lightning commitment funding, or proof-system assumptions. FROST is a threshold protocol on the underlying group, not an independent hardness assumption.

## Test-only authorization experiment
The integration test crates/shz-oracle/tests/crypto_agility.rs exercises a separate fixed-width, tagged digest domain. It binds an explicit version, algorithm code, test network, genesis, policy epoch, monotone sequence, approved signer and observation commitment. Only BIP-340 is implemented; unknown and unsupported codes fail closed. The gate accepts explicit expected observation and trusted policy parameters. It advances state only after actual existing BIP-340 verification. It uses generated fixture material and synthetic chain identities; it neither connects to a node nor changes current relay wire formats.

The experimental wire is exactly 213 bytes (149 signed header bytes and a 64-byte signature). The tests cover every truncated length, a trailing byte, one single-bit mutation at each byte position, failed checkpoint writes, stale concurrent workers, and recovery against an independently trusted complete head. The compare-and-swap checkpoint owner is an in-memory test double: verification and a successful modeled write must precede publication. It does not implement authenticated storage, actual crash durability or safe rollback without an independent trusted head.

Durable sequence persistence, threshold quorum, canonical production wire parser, production key rotation, actual testnet4/regtest node exercise, and recovery/rollback policy remain separate requirements. Do not use the prototype for real authorization. No new PQ signature or adaptor protocol is claimed.

## Migration gates
- Inventory provider and key policy per role, including historical recovery and externally verified proof dependencies.
- Pin reviewed algorithm implementations and wire schemas; test downgrade, wrong chain/genesis, wrong policy, replay, malformed inputs, and explicit legacy isolation.
- Stage separate approved post-quantum application authorization where appropriate; do not conflate it with Bitcoin spend authorization.
- Use a dedicated testnet-only or regtest environment with no production keys, no mainnet endpoints, and recorded node chain identity. Keep existing signed contracts recoverable under the agreed protocol rules.
- Require independent security review and a measured compatibility exercise before production migration.

## CRR-08: Authenticated administrative key rotation
The same isolated test harness now contains a rotation experiment. A trusted local checkpoint owner is provisioned with a separate 256-bit HMAC-SHA256 recovery secret in advance. A rotation intent binds the complete prior policy and next sequence, complete replacement policy, test network and genesis, schema and BIP-340 suite. The recovery MAC and replacement proof-of-possession signature use distinct tagged digest domains. The old signing key is not an authority for rotation. The owner validates the exact current head, same chain identity, next epoch, new nonzero policy ID and different signer; verifies the recovery MAC using the existing HMAC crate; and verifies the new key's BIP-340 possession proof. The state advances only after the modeled checkpoint write. The new epoch starts at sequence zero. Prior epoch observations and replayed or stale rotation intents fail closed.

Seven regression tests cover rotation on both synthetic test domains, an old-key-only caller, missing replacement possession, retargeted recovery authorization, wrong network/genesis or epoch/policy, stale workers and replay, and simulated persistence failure. These tests need compiler and CI replay. No new dependencies or production code were added.

The recovery MAC uses a symmetric secret, so its trusted verifier can authorize rotations. It is an administrative trust anchor for this experiment, not a publicly verifiable recovery signature or Bitcoin spending rule. A real deployment requires separate secret provisioning and storage, operator freeze during compromise, durable authenticated checkpoint and policy authorization, recovery-secret rotation and auditing. The model cannot repair past malicious observations. Recovery still needs a trusted current head; simultaneous valid old-epoch traffic can invalidate a prepared intent. The replacement key currently uses BIP-340, so the experiment does not protect normal signing against a general break of secp256k1. A reviewed post-quantum replacement and threshold or public recovery policy are separate work.
