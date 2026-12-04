# NEAR escrow for PQ oracle bonds

The experimental contract reserves actual sandbox NEAR balances against the oracle roster and equivocation wire types used by the Rust relay. A challenge invokes the shared SHAKE-SLH-DSA verifier for two distinct, canonically ordered statements from the same member over the same action, request and roster. The evidence identifier matches the off-chain verifier. The proof requires two valid PQ votes. The FROST receiver requirement in a dual-signature epoch still applies to released marks.

## Custody and timing

The contract deployer initializes it through a private call and names governance, treasury and an independently pinned 32-byte chain identifier. The deployment scope is SHA-256 of the ASCII tag `SHZ/ORACLE/NEAR-BOND/V1`, the chain identifier and the contract account bytes. Off-chain consumers need this exact scope and the activated roster fingerprint. Governance can stage a monotonically increasing epoch and attach the storage deposit shown by `settings`. Each of five member positions gets a distinct NEAR account, including revoked positions. An unrevoked slot supplies the exact bond from its assigned predecessor account. The roster activates only once every unrevoked position is funded. Funding is independently reserved for each epoch. Governance can cancel a proposal, and anyone can cancel it at or after its funding cutoff. Only a slot's account can claim its refund.

An activated roster has a finite signing horizon. Activation of a successor clips the old signing horizon at the current block if it was still open. The old roster and its remaining bonds are independently challengeable until the exclusive dispute cutoff. The contract accepts challenges at heights strictly below that cutoff. It permits innocent bond withdrawals at or above the cutoff, including if governance stops rotating. The vote wire proves conflicting decisions, without proving the height at which a vote was created. Receivers must stop selecting an expired roster and enforce their own mark freshness and event-maturity rules. Slashing preserves the pinned roster fingerprint for historical evidence. Governance revokes a member through a successor roster, and receivers must pin the finalized successor before accepting its certificates.

A successful challenge consumes the entire offending slot deposit before crediting the challenger half, rounded down. The treasury receives the remainder. The contract keeps one settlement record per slashed slot, so a reused proof or a different proof against the same consumed deposit cannot pay again. Funds are pulled by the account entitled to the relevant credit. While a transfer is pending, the pending flag fences a second withdrawal. A successful private callback clears the amount. A failed transfer callback clears the pending flag so the same account can retry. A permanently unexecuted callback would require independent receipt reconciliation before any new recovery path can safely clear the pending flag.

The challenger can submit a complete proof in one transaction or stage the lower canonical vote and submit the second vote separately. The first call verifies the vote with the pinned roster and stores its action and request under the epoch, member, challenger and decision fingerprint. It leaves the bond untouched. The second call verifies a distinct, higher decision for the same request and uses the same evidence ID and payout state as a complete proof. Staging leaves the dispute cutoff unchanged. The 256-byte storage payment is retained by the contract. A challenger can clear its own stage while it is live. Anyone can clear a stage after the deposit is consumed or the dispute expires.

The fixed 4,096-byte per-epoch storage payment remains with the contract to cover the bounded roster and evidence records. Historical state is retained. The deploying account separately funds the contract code and initial state. Governance chooses the roster, account bindings and timing. Signer and wallet custody must independently authorize deployments and protect the underlying NEAR account, contract upgrade authority and treasury. On a public network those account and network assumptions include classical cryptography. The evidence is public and this bounty rewards the first successful submitter, so a relay or block producer can copy an observed challenge. Operation on a public network would also need a specified publication and monitoring policy.

## Sandbox measurements

NEAR Sandbox 2.14.0 executed the release WASM built at optimization level 3. In the same environment, the size-optimized build exhausted a 300 TGas allowance for two SHAKE-128f votes on the attestation fixture. The speed-optimized build handled the ordinary attestation and wide mark in single transactions. The dense mark used staged verification because the full proof exhausted the same single-transaction allowance.

| Equivocation fixture | Evidence JSON bytes | Execution | Observed receipt gas |
| --- | ---: | --- | ---: |
| SHAKE-128f event attestation | 68,962 | Single transaction | 245.36 TGas |
| SHAKE-256s marks with long strings | 242,270 | Single transaction | 212.86 TGas |
| SHAKE-128f marks with dense arrays | 191,452 | Two transactions | 175.24 and 175.17 TGas |

The wide and dense cases use two marks of 60 KiB each, allowing one byte of rounding for array padding. The dense fixture's staged record occupied 158 bytes. Neither the wire limit nor these sampled shapes establish a worst-case gas bound across all valid encodings and signature profiles. The receipt covers exact joined evidence IDs, the rejected substitutions and replays, transfers to the challenger and treasury, and a refund after a staged vote expired without slashing. Lean checks the payout arithmetic, the disjoint challenge and refund cutoffs, and that a rotation can never extend the prior dispute window. [Sandbox receipt](../receipts/near-bond-sandbox-wsl.json) · [Lean model](../formal/OracleQuorum.lean)

## Reproduction

Run on Linux with Node 24 and Rust 1.99.0 including the `wasm32-unknown-unknown` target. When using WSL, put the sandbox npm working directory on its Linux filesystem so the binary downloader and temporary directory share a filesystem.

~~~sh
cargo test --release --locked
cargo build --release --locked --target wasm32-unknown-unknown
deployment=$(node --input-type=module -e 'import {createHash} from "node:crypto"; console.log(createHash("sha256").update("SHZ/ORACLE/NEAR-BOND/V1").update(Buffer.alloc(32, 7)).update("sandbox").digest("hex"));')
cargo run --release --locked --example equivocation -- "$deployment" > /tmp/shz-bond-fixture.json
npm ci --ignore-scripts --no-audit --no-fund
node sandbox.mjs target/wasm32-unknown-unknown/release/shz_near_pq_bond.wasm /tmp/shz-bond-fixture.json /tmp/shz-bond-sandbox.json
~~~

The optional final two arguments to `sandbox.mjs` are the paths to the built Rust relay and member binaries. The CPU workflow supplies both. The probe requires `curl`. The local run admitted three consecutive marks using finalized sandbox RPC state and reopened the journal after each admission with a separately retained tip. After rotation it refused the retired certificate, a revoked signer and a journal backup. After slashing it refused a pre-signed mark and accepted the same mark from the three still-funded members. The combined fixture uses a 1,200-block dispute window to allow for the relay subprocesses and advances the sandbox past the actual cutoff for expiry checks. [Bonded command usage](../ORACLE_QUORUM.md#finalized-near-roster-for-marks) · [Sandbox receipt](../receipts/near-bond-sandbox-wsl.json)

The native tests cover the exact cutoff, a failed transfer receipt, a retry and the expiry of an unfunded proposal. The sandbox fixture uses real native signatures from separate keys. It tests an attestation proof after a roster rotation, a wide 60 KiB mark and a dense mark through staged verification. All signing keys and deposits are synthetic. [NEAR Sandbox](https://github.com/near/near-sandbox) · [NEAR storage staking](https://docs.near.org/protocol/storage/storage-staking)
