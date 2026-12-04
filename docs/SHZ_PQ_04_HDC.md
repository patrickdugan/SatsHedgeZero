# PQ-04: hashlocked DLCs

`crates/shz-hdc` implements a bounded hashlocked settlement contract with authenticated oracle outcomes and pre-signed unilateral exits. Bitcoin Core 31.1 executed its four CET branches and refund path on regtest. The stored receipt is [`evidence/pq04_regtest.json`](../evidence/pq04_regtest.json).

The funding script authorizes transactions with classical 2-of-2 ECDSA. A quantum adversary that can recover the exposed funding keys can redirect a spend once the required hash openings become public. The `pq_transaction_authorization` and `production_ready` receipt fields remain false. PQ-04 supplies an executable research component for the migration plan.

## Implementation and evidence

| Component | Implementation | Evidence |
| --- | --- | --- |
| Payout compression | Monotonic binary prefix compression, bounded at 4,096 ranges | Exhaustive coverage and payout error checks on the fixture; parity with `shz-margin::compress_cet_ranges` |
| Oracle outcome | PQ-02 `VerifiedOracleCertificate`, with the pinned committee and exact event/epoch/price digest | Real hybrid signatures in unit tests and the regtest fixture |
| Hash release | Three to five distinct members that also signed the authenticated outcome | Duplicate, unknown, insufficient, wrong-range, and altered openings rejected |
| Funding ceremony | Pre-sign every CET and refund using BIP-143 `SIGHASH_ALL` | Fixture saves 35 templates, drops the funding signing keys, then completes seven spends |
| Bitcoin script | Native P2WSH, four CET branches, a CLTV refund, 3-of-5 SHA-256 conditions | Seven confirmed transactions and nine rejected adversarial transactions |
| Recovery | Pre-signed refund after expiry, including fallback from a prepared CET | Unit test covers an unconfirmed CET followed by refund preparation |

The test fixture uses five separately generated hybrid key pairs in one process. A deployed committee needs independent operators and signer storage.

The measured witness script is 1,156 bytes. Confirmed CET transactions range from 435 to 483 virtual bytes; the refund is 441 virtual bytes. The fixture reserves 10,000 sats for the miner for each spend. Those values describe this four-range example and its selected signatures.

## Frozen agreement

`HdcSchedule::new` validates the inverse contract and the caller's pinned `OraclePolicy`. The supplied committee IDs, policy hash, chain, deployment, and epoch must match that policy exactly. The contract also binds the event and contract identifiers, both funding keys, recipient scripts, block-height timelocks, and a fixed miner fee reserve.

Prices occupy the integer domain `[0, 2^price_bits - 1]`, with 4 through 30 bits supported. Out-of-domain prices produce an error. The entry price lies inside the same domain. Integer limits on collateral and notional keep the reused inverse-payout arithmetic within its checked bounds.

Compression starts with the full binary price domain. For a candidate interval, the endpoint payouts determine the maximum variation because the long payout increases monotonically with price. A midpoint payout replaces the interval when its worst error fits the agreed tolerance. Every range conserves total collateral. The traversal stops with `ScheduleTooLarge` after 4,096 ranges, before an unbounded schedule can allocate memory.

The context hash uses the domain `SHZ/HDC/Context/v1\0`. Integers use little-endian encoding; variable fields carry a four-byte length. Its payload includes the complete range table and all agreement fields. The finalized plan hash additionally commits to the full matrix of `(CET index, member ID, hash)` under `SHZ/HDC/Plan/v1\0`.

Members and funding keys have strict canonical ordering. `HdcPlan::new` requires five commitments for every range and rejects missing entries, changes to their order, and repeated commitment digests. Both parties must authenticate and pin the finalized plan hash during their funding ceremony.

## Outcome and opening binding

Each member retains an independent 32-byte seed. The helper derives an opening as:

```text
opening = HMAC-SHA256(member_seed,
    "SHZ/HDC/Opening/v1\0" || context_hash || member_id || cet_index_le32)
commitment = SHA256(opening)
```

Only the opening is released. The seed stays private. Revealing one opening therefore leaves the other range openings behind their HMAC derivations. Production seed generation belongs in the member's secure signing service; the example uses disclosed deterministic seeds for regtest.

The PQ oracle statement carries:

```text
outcome = SHA256("SHZ/HDC/Outcome/v1\0" || event_id || epoch_le64 || price_usd_le64)
```

`HdcSession::prepare_cet` accepts an opaque verified PQ-02 certificate. It checks the complete context again and evaluates the certificate's validity interval against the supplied current time. A previously verified receipt cannot bypass expiry. Every submitted opening must belong to a distinct member that authenticated this exact outcome. The opening must match that member's commitment for the selected compressed range.

The Bitcoin script checks the openings. PQ certificate verification takes place in the off-chain client. Bitcoin learns the payout range through the selected hashlock branch, while the full-price statement remains part of the client's evidence.

## Pre-signing and unilateral exit

`presign_cet_template` and `presign_refund_template` expose immutable unsigned transactions and their BIP-143 digests before the event resolves. Both parties sign these digests and retain the complete signature set. Funding must wait until each party verifies the funding transaction, all CET signatures, and the refund signatures.

Once a qualifying outcome arrives, either holder can prepare the chosen CET and supply the saved signatures to `PreparedSpend::finalize`. This method checks canonical low-S ECDSA signatures and requires the exact `SIGHASH_ALL` byte. The digest binds the funding outpoint, its amount, every output, and the transaction's locktime. Redirecting a payout or substituting another funding outpoint invalidates both pre-signed authorizations. [BIP-143](https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki) specifies this transaction digest.

At the refund height, either holder can prepare the refund from the saved signatures. A previously prepared CET can remain unconfirmed, so the session permits refund preparation after that CET reaches the refund deadline. The caller checks the current UTXO state before broadcasting. CETs remain consensus-valid after refund expiry; a CLTV refund introduces a competing path. Bitcoin's single-spend rule decides which transaction confirms.

`SessionState` records an in-memory preparation decision. It carries no claim of confirmation. Production integration requires atomic persistence of the funding agreement, saved signatures, selected transaction, and replay state. Chain reorganization handling belongs to that integration.

## Script bounds and remaining gates

The script compiler supports at most four compressed CET ranges. It checks the 3,600-byte standard P2WSH witness-script budget and the 201-opcode consensus budget, including the executed multisig key count. Each opening is 32 bytes. A larger off-chain schedule returns `ScriptCapacity` when a caller requests a native script.

The refund branch requires its CLTV height and both funding signatures. Each CET branch requires maturity, the same two transaction signatures, and at least three valid SHA-256 openings from the five fixed members. Each slot contributes at most one match.

The four-range bound keeps this implementation reviewable and measurable. Scaling to a large price schedule needs a separately reviewed transaction layout or a supported script/proof mechanism. CPFP and dynamic fee recovery, durable pre-signing storage, wallet key management, and Lightning state updates also require integration. Consensus support for a PQ transaction signature scheme remains a separate requirement for PQ custody.

## Comparison with lattice adaptor signatures

| Question | This HDC implementation | LAS |
| --- | --- | --- |
| Condition that unlocks settlement | Member-specific SHA-256 openings for one payout range | A witness that completes an adaptor signature |
| Cryptographic dependency for the lock | SHA-256 preimages and HMAC-SHA-256 opening derivation | Module-SIS and Module-LWE in the cited construction |
| Transaction signatures in this repository | Existing ECDSA, with explicit residual exposure | A lattice signature algorithm and matching verifier would need integration |
| Current Bitcoin experiment | Native P2WSH scripts executed on Bitcoin Core 31.1 regtest | A backend and compatible consensus verifier remain unimplemented |
| Scaling obligation | Hash commitments and supported branches grow with the compressed schedule | Protocol-specific pre-signature, extraction, and verification costs need measurement |

Esgin, Ersoy, and Erkin's [LAS paper](https://eprint.iacr.org/2020/845) gives an adaptor construction under Module-SIS and Module-LWE. Its application model assumes a blockchain with the corresponding lattice signature scheme. The comparison above follows those stated assumptions; this repository reports no LAS performance measurements.

The compression approach follows the same payout-interval principle described in the [DLC numeric outcome compression specification](https://github.com/discreetlogcontracts/dlcspecs/blob/master/NumericOutcomeCompression.md), with the bounded traversal and hash-release design implemented here.

## Reproduce

From the repository root:

```bash
cargo test --locked -p shz-hdc
cargo clippy --locked -p shz-hdc --all-targets -- -D warnings
cargo build --locked -p shz-hdc --example regtest_fixture
python3 research/pq_hdc/regtest.py \
  --bitcoind /tmp/bitcoin-31.1/bin/bitcoind \
  --output evidence/pq04_regtest.json
```

Use the existing Bitcoin Core 31.1 archive pin from repository CI:

```text
URL: https://bitcoincore.org/bin/bitcoin-core-31.1/bitcoin-31.1-x86_64-linux-gnu.tar.gz
SHA256: b80d9c3e04da78fb6f0569685673418cf686fadba9042d926d13fb87ff503f9e
```

The Python harness starts a fresh regtest node with peer discovery and outbound connections disabled. It uses generated regtest coins, checks actual mempool decisions, mines the accepted transactions, and records confirmations. The fixture's public test keys have no deployment role.
