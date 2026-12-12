# SHZ-ESPRESSO-01 — SatsHedgeZero × Espresso Vaults Integration

> **Qualification Status:** `security_qualification = "UNVERIFIED"`, `release_qualified = false`.
> **Signet Scope Gate:** Persistent target **Bitcoin Signet** remains strictly **read-only** (`broadcast_allowed: false`) pending formal revision of EspressoVM's regtest-only execution scope.

## 1. Single Reproducible Command

Run the complete isolated integration verification (Rust `shz-espresso-vault` + `shz-cli` tests, pending-without-receipt control, real hosted native Flock receipt consumption, tampered-receipt CLI rejection, Workbench UI Tab 5 + HTTP API tests, and SHA-256 bundle audit):

```bash
python3 integrations/espresso-vaults/run_demo.py
```

To launch the SatsHedgeZero Workbench UI locally and inspect **Tab 5: Espresso Vaults (PQSB)**:

```bash
node ui/server.mjs
# Open http://127.0.0.1:4173 and select the "Espresso Vaults (PQSB)" workbench tab
# REST endpoints: GET /api/espresso-vault | POST /api/espresso-vault/verify-proof
```

## 2. Cross-Repo Architecture & Canonical Digests

`crates/shz-espresso-vault` (`#![forbid(unsafe_code)]`, MIT) integrates directly with `shz-margin`, `shz-dlc`, `shz-utxoref`, `shz-dex`, and `shz-nova-bitvm`, achieving byte-for-byte digest parity with `EspressoVM`:

- **Vault Interface:** `espresso-vaults/v1` (`shz-esp-vault-01`, candidate `espresso_reserve_reduced_422_n74`, live regtest demo `espresso_standalone_p2wsh_l64`)
- **Conventional Taproot/DLC Compatibility Profile:** `shz_taproot_dlc_p2tr_v0` (`5120b9e8d1bb16d684e2d08709a501a31c4a88f8bba4f6ae3cf4d1d1c9e891cf164d`) preserved separately
- **Owned-Data Trade Fixture:** `$100` BTC/USD `2x Long / 1x Covered Short` @ `$100,000` entry $\to$ `$110,000` synthetic oracle settlement
- **Exact Satoshi Accounting:** `200,000` funded = `59,091` withdrawn + `135,909` fresh rollover P2WSH vault + `2,500` PQSB L64 split fee + `2,500` BIP68 CSV(6) fee (`0` protocol fee)
- **Canonical Digests (Rust $\equiv$ Python byte-for-byte):**
  - `policy_digest`: `1a72e4d2af9b90cb1b0029b2743c2757fe0fa2c60fa93267a31524e7cda0681c`
  - `payout_commitment_sha256`: `98eb35297b7c8dd0afa6448f052d8d17eb807d411c6b4afd2c0a74e83354b372`
  - `terminal_metadata_root`: `90eaa4a2567a108cd93400cfd5120023e1f6d56cae174d1ce35e92bf195a30e8`
  - `public_192b_sha256`: `2322645898ce279f216d4c03257d0c8df0a338b7da5f1e329093741dce73fbe7`
  - `verifier_input_sha256`: `8587073cf5f714d6a3353f23e152f4687df5bc644eb99551d8bda4563ad361a3`

## 3. Verifier Honesty & Fail-Closed Guarantees

- Running `shz espresso-vault-demo` without `--verifier-receipt` halts cleanly at `EPOCH_SETTLED` with `proof_status: null` (zero hardcoded acceptance).
- Supplying `receipts/canonical_native_flock_receipt.json` (produced live by `flock@d5050a6b` `pqgc05` on hosted Linux CI) verifies all binding digests and negative controls, then transitions withdrawal preparation with **`authorization_status: BLOCKED_BITVM_ONCHAIN_ENFORCEMENT_UNFUNDED`**, **`custody_authorized: false`**, **`security_qualification: UNVERIFIED`**, and **`release_qualified: false`**.
- Mutating `payout_amount_sats` by `+1` sat, setting `custody_authorized: true`, or claiming `security_qualification: "VERIFIED"` fails closed in Rust (`shz-espresso-vault`, `shz espresso-vault-demo`) AND in the HTTP API (`POST /api/espresso-vault/verify-proof` HTTP `400`).

## 4. Public Reproduction Bundle

Pinned receipts and hashes live under `integrations/espresso-vaults/`:
- `receipts/canonical_native_flock_receipt.json` — verbatim hosted Linux native Flock circuit-mode verifier receipt ([run `48998639944`](https://github.com/patrickdugan/EspressoVM/actions/runs/48998639944), `flock@d5050a6b`, `163,207 B` proof, `3/3` tampered inputs rejected)
- `receipts/hosted_linux_live_summary.json` — hosted Linux Core 31.1 + live regtest native Flock summary (`VERIFIED_LIVE`, `0.61 s` L64 solve, `custody_authorized: false`)
- `receipts/shz_espresso_01_receipt.json` — Bitcoin Core 31.1 regtest & Signet read-only dry-run integration receipt
- `receipts/STANDARD_BITCOIN_COMPATIBILITY.md` — full per-role weight, vSize, witnessScript, ops, fee & scope report
- `bundle.json` & `SHA256SUMS` — verified automatically by `python3 integrations/espresso-vaults/run_demo.py`
