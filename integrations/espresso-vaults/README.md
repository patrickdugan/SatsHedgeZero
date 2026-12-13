# SHZ-ESPRESSO-01 — SatsHedgeZero × Espresso Vaults Integration (Signet Causal BitVM Staging)

> **Qualification Status:** `security_qualification = "UNVERIFIED"`, `release_qualified = false`.
> **Signet Scope Policy:** Isolated BIP-325 custom Signet (`-signet -signetchallenge=51 -connect=0 -networkactive=0 -acceptnonstdtxn=0`) and read-only public default Signet observation (`pq-signet01`) are authorized; public Signet / mainnet broadcast remains strictly disabled (`broadcast_allowed: false`).

## 1. Single Reproducible Command

Run the complete isolated integration verification (Rust `shz-espresso-vault` 6/6 + `shz-cli` 8/8 tests, pending-without-receipt control, real hosted native Flock receipt + Signet causal BitVM dispute + real-GSV authority gym + optional Signet STARK & FM06 Flock boundary receipt audits, tampered-payout & tampered-Signet-dispute CLI rejections, Workbench UI Tab 5 + HTTP API + Explorer 15/15 tests, and SHA-256 bundle audit):

```bash
python3 integrations/espresso-vaults/run_demo.py
```

To launch the SatsHedgeZero Workbench UI locally and inspect **Tab 5: Espresso Vaults (PQSB)**:

```bash
node ui/server.mjs
# Open http://127.0.0.1:4173 and select "Espresso Vaults (PQSB)"
# REST endpoints: GET /api/espresso-vault | POST /api/espresso-vault/verify-proof
```

## 2. Cross-Repo Architecture & Canonical Digests

`crates/shz-espresso-vault` (`#![forbid(unsafe_code)]`, MIT) integrates directly with `shz-margin`, `shz-dlc`, `shz-utxoref`, `shz-dex`, and `shz-nova-bitvm`, achieving byte-for-byte digest parity with `EspressoVM`:

- **Vault Interface:** `espresso-vaults/v1` (`shz-esp-vault-01`, candidate `espresso_reserve_reduced_422_n74`, live PQSB `espresso_standalone_p2wsh_l64`)
- **Conventional Taproot/DLC Compatibility Profile:** `shz_taproot_dlc_p2tr_v0` (`5120b9e8d1bb16d684e2d08709a501a31c4a88f8bba4f6ae3cf4d1d1c9e891cf164d`) preserved separately
- **Owned-Data Trade Fixture:** `$100` BTC/USD `2x Long / 1x Covered Short` @ `$100,000` entry $\to$ `$110,000` synthetic oracle settlement
- **Exact Satoshi Accounting:** `200,000` funded = `59,091` withdrawn + `135,909` fresh rollover P2WSH vault + `2,500` PQSB L64 split fee + `2,500` terminal fee (`0` protocol fee)
- **Canonical Digests (Rust $\equiv$ Python byte-for-byte):**
  - `policy_digest`: `1a72e4d2af9b90cb1b0029b2743c2757fe0fa2c60fa93267a31524e7cda0681c`
  - `payout_commitment_sha256`: `98eb35297b7c8dd0afa6448f052d8d17eb807d411c6b4afd2c0a74e83354b372`
  - `terminal_metadata_root`: `90eaa4a2567a108cd93400cfd5120023e1f6d56cae174d1ce35e92bf195a30e8`
  - `public_192b_sha256`: `2322645898ce279f216d4c03257d0c8df0a338b7da5f1e329093741dce73fbe7`
  - `verifier_input_sha256`: `8587073cf5f714d6a3353f23e152f4687df5bc644eb99551d8bda4563ad361a3`

## 3. Discharged Assurance Evidence & Fail-Closed Auditors

- **Native Flock Circuit-Mode (`canonical_native_flock_receipt.json` & `flock_boundary_receipt.json`):** Real hosted `flock@d5050a6b` (`EspressoVM` CI [`49148596586`](https://github.com/patrickdugan/EspressoVM/actions/runs/49148596586)): `167,360 B` bounded `FM06` wire frame (`163,207 B` proof, `30` rows, `prove_ms = 1389`, `verify_ms = 967`), `15/15` malformed parser controls (`exit 2`), dual-copy outpoint substitution attack rejected (`exit 3`), `3/3` semantic negatives & `5/5` numeric boundaries (`offchain_verification_only = true`, `custody_authorized = false`).
- **Live BIP-325 Signet Causal BitVM Dispute (`signet_causal_dispute_receipt.json`):** Verified on both local Win64 and hosted Linux Core 31.1 CI ([`49148596586`](https://github.com/patrickdugan/EspressoVM/actions/runs/49148596586)): `118` real `0x1e0377ae` Signet blocks (`0xecc7daa2`, `-acceptnonstdtxn=0`, `tb1q...`) fed directly by real `GSV@af374b4a` separate-process evaluator wire labels (`shz_eq64`, `63` AND gates):
  - Branch A (Honest `59,091 == 59,091`): wrong-preimage slash rejected, premature CSV(6) rejected, honest CSV(6) release mined at depth 6, Signet restart + reorg recovery verified.
  - Branch B (Dishonest `59,092 != 59,091`): Garbler-alone setup slash rejected (`Signature must be zero for failed CHECK(MULTI)SIG operation`), causal Disprove Slash mined at depth 1 (`< 6`), slashed Asserter CSV(6) spend rejected (`missing-inputs`).
- **Real-GSV Output Authority Gym (`gsv_authority_gym_receipt.json`, `PQGC-06-A`):** Hosted Linux `--locked` run [`49148596586`](https://github.com/patrickdugan/EspressoVM/actions/runs/49148596586): `4/4` `and2`, `2/2` pre-HMAC swaps caught, identical-profile `or2_wrong_fn` counterexample preserved, `63`-AND `shz_eq64` sessions, branch-witness role table, and durable controller restart/crash/rollback controls.
- **Dedicated Signet RISC Zero 3.1.0 STARK (`pq_signet01_stark_receipt.json`):** Hosted Linux (`ubuntu-24.04`, `dev_mode = false`, `groth16_wrapper = false`) in `zk-rusto-no-bitcoino@0ef5d792` ([`49142750676`](https://github.com/patrickdugan/zk-rusto-no-bitcoino/actions/runs/49142750676)): `image_id = bf27675e29cab7db5ec8bc024666ca12f6619fa2e0694aac2508df9138562e19`, `signet_genesis` (`0..4`, `568,166 B`, `24.43 s`, `3/3` verify), `signet_tip` (`#334997..#335009` + BIP-325 `#335008` `0xecc7daa2`, `628,399 B`, `49.74 s`, `3/3` verify), `testnet4_genesis_rejected_control = true`.
- **Fail-Closed CLI & API Rejection:** Mutating `payout_amount_sats` (`+1` sat), setting `custody_authorized = true`, claiming `security_qualification = "VERIFIED"`, or setting `garbler_alone_setup_slash_rejected = false` fails closed in Rust (`shz-espresso-vault`, `shz espresso-vault-demo`) and HTTP API (`POST /api/espresso-vault/verify-proof` HTTP `400`).
- **Lean 4.19.0 (`EspressoVM`):** `6/6` reduced wrapper arrangement bounds + `QromExposureBounds.lean` (`<= 43`-bit idealized QROM vs 128-bit NIST-L1, zero `sorryAx`, zero custom axioms, hosted CI [`49148596572`](https://github.com/patrickdugan/EspressoVM/actions/runs/49148596572)), formally establishing why `UNVERIFIED` and `release_qualified = false` remain locked.
